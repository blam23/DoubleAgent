//! Local service: the latest verdicts, for the language server and other local clients.
//!
//! It listens on a Unix domain socket (AF_UNIX, on Windows too) in a folder only this user
//! can open: 0700 on Unix, an access list naming just this user (and SYSTEM) on Windows.
//! The operating system then decides who may connect, so there is no port for web pages or
//! other users to reach, nothing to take over while the service is down (nobody else can
//! create the socket there), and no secret to keep. Each connection carries one JSON
//! request line and gets one JSON answer.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

#[cfg(unix)]
use std::os::unix::net::{UnixListener, UnixStream};
#[cfg(windows)]
use uds_windows::{UnixListener, UnixStream};

/// Requests served at once; the rest are told the service is busy.
const MAX_CONNECTIONS: usize = 16;
/// Lookups name the files an editor has open or analyzed: a few hundred paths at most.
const MAX_REQUEST: u64 = 4 << 20;
const MAX_ANSWER: u64 = 256 << 20;
/// Time a client gets to send its whole request, and the service to write its answer.
const REQUEST_DEADLINE: Duration = Duration::from_secs(5);
/// Short: the language server asks from its main loop, so a stuck service must not stall it.
const CLIENT_TIMEOUT: Duration = Duration::from_millis(1500);
/// Socket paths are limited to 104 bytes on macOS, 108 elsewhere (with the closing NUL).
const MAX_SOCKET_PATH: usize = 100;
const BUSY: &[u8] = b"{\"status\":\"busy\"}\n";

/// Where the service listens: `ipc/service.sock` in the app folder. None when the user's
/// profile folders can't be found: the app folder would then fall back to the working
/// folder, which is no place for a socket.
pub fn default_socket() -> Option<PathBuf> {
    (dirs::data_local_dir().is_some() || dirs::home_dir().is_some()).then(|| crate::config::app_dir().join("ipc").join("service.sock"))
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum Request {
    Health,
    Reports,
    Lookup {
        paths: Vec<PathBuf>,
        #[serde(default)]
        etag: Option<String>,
    },
}

#[derive(Serialize, Deserialize, Default)]
struct Answer {
    /// "ok", "unchanged", "busy" or "error".
    status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    etag: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reports: Option<Vec<crate::model::Report>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    message: Option<String>,
}

/// Create the socket's folder for this user only. On Windows the folder gets an access list
/// of its own (not inherited), so it holds even where the app folder's doesn't.
fn private_socket_dir(dir: &Path) -> Result<()> {
    crate::config::create_private_dir(dir).with_context(|| format!("creating {}", dir.display()))?;
    // Ours alone, so made private even when it already existed.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    #[cfg(windows)]
    owner_only::restrict(dir).with_context(|| format!("restricting {} to this user", dir.display()))?;
    Ok(())
}

/// A bound socket, with the lock that says this process owns it.
pub struct Listener {
    socket: UnixListener,
    _lock: std::fs::File,
}

/// Bind `path`. Only the holder of `<path>.lock` may replace or create the socket file: a
/// second service fails here, and the file a stopped service left behind is replaced.
pub fn bind(path: &Path) -> Result<Listener> {
    anyhow::ensure!(
        path.as_os_str().len() <= MAX_SOCKET_PATH,
        "the socket path {} is too long for a local socket (at most {MAX_SOCKET_PATH} characters)",
        path.display()
    );
    if let Some(dir) = path.parent() {
        private_socket_dir(dir)?;
    }
    let lock_path = path.with_extension("lock");
    let lock = crate::config::private_file()
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)
        .with_context(|| format!("opening {}", lock_path.display()))?;
    if lock.try_lock().is_err() {
        bail!("a DoubleAgent service is already listening at {}", path.display());
    }
    if std::fs::symlink_metadata(path).is_ok() {
        std::fs::remove_file(path).with_context(|| format!("removing the stale socket {}", path.display()))?;
    }
    let socket = UnixListener::bind(path).with_context(|| format!("listening at {}", path.display()))?;
    Ok(Listener { socket, _lock: lock })
}

pub fn serve(listener: Listener, db_path: PathBuf) -> Result<()> {
    serve_with(listener, db_path, MAX_CONNECTIONS, REQUEST_DEADLINE)
}

fn serve_with(listener: Listener, db_path: PathBuf, max_connections: usize, deadline: Duration) -> Result<()> {
    let active = Arc::new(AtomicUsize::new(0));
    let turned_away = Arc::new(AtomicUsize::new(0));
    for incoming in listener.socket.incoming() {
        match incoming {
            Ok(stream) => {
                let Some(slot) = Slot::take(&active, max_connections) else {
                    // Told it's busy, so the client keeps the service as running. The request is
                    // read first: closing with it unread resets the connection on Windows, and the
                    // answer would be lost. Past a second cap, connections are just closed.
                    if let Some(slot) = Slot::take(&turned_away, 4 * MAX_CONNECTIONS) {
                        thread::spawn(move || {
                            let _slot = slot;
                            let by = Instant::now() + Duration::from_secs(1);
                            if read_request(&stream, by).is_ok() {
                                let _ = write_by(&stream, BUSY, by + Duration::from_secs(1));
                            }
                        });
                    }
                    continue;
                };
                let db = db_path.clone();
                thread::spawn(move || {
                    // Released when the thread ends, a panic included.
                    let _slot = slot;
                    if let Err(e) = handle(stream, &db, deadline) {
                        eprintln!("service request: {e:#}");
                    }
                });
            }
            Err(e) => eprintln!("service listener: {e}"),
        }
    }
    Ok(())
}

/// One of a limited number of places, given back when dropped.
struct Slot(Arc<AtomicUsize>);

impl Slot {
    fn take(counter: &Arc<AtomicUsize>, max: usize) -> Option<Slot> {
        if counter.fetch_add(1, Ordering::SeqCst) >= max {
            counter.fetch_sub(1, Ordering::SeqCst);
            return None;
        }
        Some(Slot(counter.clone()))
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Write all of `data` by `deadline` (in all, not per write), then end the stream.
fn write_by(stream: &UnixStream, data: &[u8], deadline: Instant) -> Result<()> {
    let mut rest = data;
    while !rest.is_empty() {
        let left = deadline.saturating_duration_since(Instant::now());
        anyhow::ensure!(!left.is_zero(), "answer not taken in time");
        stream.set_write_timeout(Some(left))?;
        let n = (&*stream).write(rest)?;
        anyhow::ensure!(n > 0, "connection closed while answering");
        rest = &rest[n..];
    }
    let _ = stream.shutdown(std::net::Shutdown::Write);
    Ok(())
}

/// The request line, read within `deadline` in all (not per read).
fn read_request(stream: &UnixStream, deadline: Instant) -> Result<Vec<u8>> {
    read_line(stream, deadline, MAX_REQUEST)
}

/// One line (without its `\n`), read within `deadline` in all, up to `limit` bytes. Both
/// sides read to the newline rather than to the end of the stream: on Windows, AF_UNIX
/// sometimes doesn't report the end of a connection closed right after a send.
fn read_line(stream: &UnixStream, deadline: Instant, limit: u64) -> Result<Vec<u8>> {
    let mut line = Vec::new();
    let mut chunk = [0u8; 65536];
    loop {
        anyhow::ensure!((line.len() as u64) < limit, "line longer than {limit} bytes");
        let left = deadline.saturating_duration_since(Instant::now());
        anyhow::ensure!(!left.is_zero(), "nothing complete received in time");
        // macOS refuses to change a socket's options once the other side has closed it
        // (EINVAL), although what it sent before closing can still be read: the service
        // answers and closes at once. The timeout set by the previous pass, or by the caller,
        // stays in force, and a closed socket doesn't block.
        if let Err(e) = stream.set_read_timeout(Some(left)) {
            if e.kind() != std::io::ErrorKind::InvalidInput {
                return Err(e.into());
            }
        }
        let n = (&*stream).read(&mut chunk)?;
        if n == 0 {
            return Ok(line);
        }
        if let Some(end) = chunk[..n].iter().position(|&b| b == b'\n') {
            line.extend_from_slice(&chunk[..end]);
            return Ok(line);
        }
        line.extend_from_slice(&chunk[..n]);
    }
}

fn handle(stream: UnixStream, db_path: &Path, deadline: Duration) -> Result<()> {
    let line = read_request(&stream, Instant::now() + deadline)?;
    let answer = match serde_json::from_slice::<Request>(&line) {
        Ok(request) => answer(request, db_path).unwrap_or_else(|e| Answer {
            status: "error".into(),
            message: Some(format!("{e:#}")),
            ..Answer::default()
        }),
        Err(e) => Answer {
            status: "error".into(),
            message: Some(format!("not a request: {e}")),
            ..Answer::default()
        },
    };
    let mut out = serde_json::to_vec(&answer)?;
    out.push(b'\n');
    // The answer has its own deadline, so a client that stops reading can't hold the slot.
    write_by(&stream, &out, Instant::now() + deadline)
}

fn answer(request: Request, db_path: &Path) -> Result<Answer> {
    let ok = |reports| Answer {
        status: "ok".into(),
        reports,
        ..Answer::default()
    };
    Ok(match request {
        Request::Health => ok(None),
        Request::Reports => {
            let store = crate::store::Store::open(db_path)?;
            ok(Some(store.latest_reports(crate::model::Severity::Info)?))
        }
        Request::Lookup { paths, etag } => {
            let wanted: std::collections::HashSet<String> = paths.iter().map(|p| path_key(p)).collect();
            let store = crate::store::Store::open(db_path)?;
            let reports = store.latest_reports_where(|p| wanted.contains(&path_key(Path::new(p))))?;
            let tag = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(serde_json::to_vec(&reports)?))[..32].to_string();
            if etag.as_deref() == Some(tag.as_str()) {
                Answer {
                    status: "unchanged".into(),
                    etag: Some(tag),
                    ..Answer::default()
                }
            } else {
                Answer {
                    etag: Some(tag),
                    ..ok(Some(reports))
                }
            }
        }
    })
}

/// How the service and its clients compare paths: `/` separators, and on Windows any case
/// (editors report `c:\…` where the store keeps `C:\…`).
pub fn path_key(path: &Path) -> String {
    let text = path.to_string_lossy().replace('\\', "/");
    if cfg!(windows) {
        text.to_lowercase()
    } else {
        text
    }
}

/// Listen at the default socket and serve from a background thread.
pub fn start(db_path: PathBuf) -> Result<PathBuf> {
    let path = default_socket().context("no home or local data folder to put the service's socket in")?;
    let listener = bind(&path)?;
    thread::Builder::new().name("doubleagent-ipc".into()).spawn(move || {
        if let Err(e) = serve(listener, db_path) {
            eprintln!("service: {e:#}");
        }
    })?;
    Ok(path)
}

/// Connect, trying again briefly when the service is up but momentarily can't take the
/// connection: macOS refuses an AF_UNIX connect outright (instead of waiting, as Linux does)
/// while the listener's queue is busy.
fn connect(socket: &Path) -> Result<UnixStream> {
    let mut last = None;
    for wait in [0, 10, 50] {
        if wait > 0 {
            thread::sleep(Duration::from_millis(wait));
        }
        match UnixStream::connect(socket) {
            Ok(stream) => return Ok(stream),
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                ) =>
            {
                last = Some(e)
            }
            Err(e) => return Err(e).with_context(|| format!("connecting to {}", socket.display())),
        }
    }
    Err(last.expect("tried at least once")).with_context(|| format!("connecting to {}", socket.display()))
}

fn call(socket: &Path, request: &Request) -> Result<Answer> {
    let stream = connect(socket)?;
    stream.set_read_timeout(Some(CLIENT_TIMEOUT))?;
    stream.set_write_timeout(Some(CLIENT_TIMEOUT))?;
    let mut line = serde_json::to_vec(request)?;
    line.push(b'\n');
    (&stream).write_all(&line)?;
    let answer = read_line(&stream, Instant::now() + CLIENT_TIMEOUT, MAX_ANSWER).context("reading the service's answer")?;
    let answer: Answer = serde_json::from_slice(&answer).context("reading the service's answer")?;
    if answer.status == "error" {
        bail!("the DoubleAgent service: {}", answer.message.unwrap_or_default());
    }
    Ok(answer)
}

/// `call`, for requests that need an answer now: a busy service is an error to retry later.
fn call_now(socket: &Path, request: &Request) -> Result<Answer> {
    let answer = call(socket, request)?;
    if answer.status == "busy" {
        bail!("the DoubleAgent service is busy");
    }
    Ok(answer)
}

/// Client side: is a DoubleAgent service (daemon or desktop app) listening at `socket`?
/// A busy one is still running.
pub fn probe(socket: &Path) -> bool {
    call(socket, &Request::Health).is_ok_and(|a| a.status == "ok" || a.status == "busy")
}

/// Latest verdicts held by a running service.
pub fn fetch_reports(socket: &Path) -> Result<Vec<crate::model::Report>> {
    Ok(call_now(socket, &Request::Reports)?.reports.unwrap_or_default())
}

/// The answer to [`lookup_reports`].
pub enum Lookup {
    /// Same answer as the one tagged with the ETag that was sent.
    Unchanged,
    Reports {
        reports: Vec<crate::model::Report>,
        etag: Option<String>,
    },
}

/// Latest verdicts for just these files. With the ETag of the previous answer, a service
/// whose answer is the same replies without the reports.
pub fn lookup_reports(socket: &Path, paths: &[PathBuf], etag: Option<&str>) -> Result<Lookup> {
    let request = Request::Lookup {
        paths: paths.to_vec(),
        etag: etag.map(str::to_owned),
    };
    let answer = call_now(socket, &request)?;
    Ok(if answer.status == "unchanged" {
        Lookup::Unchanged
    } else {
        Lookup::Reports {
            reports: answer.reports.unwrap_or_default(),
            etag: answer.etag,
        }
    })
}

/// A protected access list for one folder: full control for the current user and SYSTEM,
/// nothing for anyone else, and nothing inherited from the folders above.
#[cfg(windows)]
mod owner_only {
    use anyhow::{bail, Result};
    use std::path::Path;
    use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, HANDLE};
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::{
        GetTokenInformation, SetFileSecurityW, TokenUser, DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
        PSECURITY_DESCRIPTOR, TOKEN_QUERY, TOKEN_USER,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(Some(0)).collect()
    }

    /// The current user's SID as text (`S-1-5-21-…`).
    pub(super) fn user_sid() -> Result<String> {
        // SAFETY: every out-pointer is valid for the call; the token handle and the string the
        // SID conversion allocates are released below; the buffer is u64-aligned for TOKEN_USER.
        unsafe {
            let mut token: HANDLE = std::ptr::null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
                bail!("OpenProcessToken: {}", std::io::Error::last_os_error());
            }
            let mut len = 0u32;
            GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut len);
            let mut buf = vec![0u64; (len as usize).div_ceil(8)];
            let ok = GetTokenInformation(token, TokenUser, buf.as_mut_ptr().cast(), len, &mut len);
            let err = std::io::Error::last_os_error();
            CloseHandle(token);
            if ok == 0 {
                bail!("GetTokenInformation: {err}");
            }
            let user = &*(buf.as_ptr() as *const TOKEN_USER);
            let mut text: *mut u16 = std::ptr::null_mut();
            if ConvertSidToStringSidW(user.User.Sid, &mut text) == 0 {
                bail!("ConvertSidToStringSidW: {}", std::io::Error::last_os_error());
            }
            let n = (0..).take_while(|&i| *text.add(i) != 0).count();
            let sid = String::from_utf16_lossy(std::slice::from_raw_parts(text, n));
            LocalFree(text.cast());
            Ok(sid)
        }
    }

    pub fn restrict(dir: &Path) -> Result<()> {
        let sddl = wide(&format!("D:P(A;OICI;FA;;;{})(A;OICI;FA;;;SY)", user_sid()?));
        // The path as Windows has it, not via a lossy UTF-8 round trip.
        let path: Vec<u16> = {
            use std::os::windows::ffi::OsStrExt;
            dir.as_os_str().encode_wide().chain(Some(0)).collect()
        };
        // SAFETY: NUL-terminated wide strings; the descriptor the conversion allocates is
        // freed after use.
        unsafe {
            let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
            if ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(), SDDL_REVISION_1, &mut sd, std::ptr::null_mut()) == 0 {
                bail!(
                    "ConvertStringSecurityDescriptorToSecurityDescriptorW: {}",
                    std::io::Error::last_os_error()
                );
            }
            let ok = SetFileSecurityW(path.as_ptr(), DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, sd);
            let err = std::io::Error::last_os_error();
            LocalFree(sd.cast());
            if ok == 0 {
                bail!("SetFileSecurityW: {err}");
            }
        }
        Ok(())
    }
}

pub fn write_service_files(directory: &Path, executable: &Path) -> Result<Vec<PathBuf>> {
    std::fs::create_dir_all(directory).with_context(|| format!("creating {}", directory.display()))?;
    let exe = executable.display().to_string();
    #[cfg(target_os = "linux")]
    let files = vec![("doubleagent.service", format!("[Unit]\nDescription=DoubleAgent agent-instruction monitor\nAfter=default.target\n\n[Service]\nType=simple\nExecStart=\"{}\" daemon\nRestart=on-failure\n\n[Install]\nWantedBy=default.target\n", exe.replace('\\', "\\\\").replace('"', "\\\"")))];
    #[cfg(target_os = "macos")]
    let files = vec![("com.doubleagent.monitor.plist", format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\"><dict><key>Label</key><string>com.doubleagent.monitor</string><key>ProgramArguments</key><array><string>{}</string><string>daemon</string></array><key>RunAtLoad</key><true/><key>KeepAlive</key><true/></dict></plist>\n", exe.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")))];
    #[cfg(windows)]
    let files = {
        let vbs_exe = exe.replace('"', "\"\"");
        let runner = format!("Set shell = CreateObject(\"WScript.Shell\")\ncommand = \"\"\"\" & \"{vbs_exe}\" & \"\"\" daemon\nshell.Run command, 0, False\n");
        let script = "$runner = Join-Path $PSScriptRoot 'run-doubleagent-hidden.vbs'\n$action = New-ScheduledTaskAction -Execute \"$env:WINDIR\\System32\\wscript.exe\" -Argument \"//B //NoLogo `\"$runner`\"\"\n$trigger = New-ScheduledTaskTrigger -AtLogOn\n$settings = New-ScheduledTaskSettingsSet -Hidden -ExecutionTimeLimit ([TimeSpan]::Zero)\nRegister-ScheduledTask -TaskName 'DoubleAgent' -Action $action -Trigger $trigger -Settings $settings -Description 'Monitor agent instruction files' -Force\n";
        vec![
            ("install-doubleagent-task.ps1", script.to_owned()),
            ("run-doubleagent-hidden.vbs", runner),
        ]
    };
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    let files: Vec<(&str, String)> = vec![];
    let mut paths = Vec::new();
    for (name, content) in files {
        let path = directory.join(name);
        std::fs::write(&path, content)?;
        paths.push(path);
    }
    Ok(paths)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A service on a socket in a fresh temp folder.
    fn running() -> (tempfile::TempDir, PathBuf, crate::store::Store) {
        let temp = tempfile::Builder::new().prefix("doubleagent-test-").tempdir().unwrap();
        let db = temp.path().join("state.db");
        let store = crate::store::Store::open(&db).unwrap();
        let socket = temp.path().join("ipc").join("s.sock");
        let listener = bind(&socket).unwrap();
        thread::spawn(move || {
            let _ = serve(listener, db);
        });
        (temp, socket, store)
    }

    fn report(path: &Path) -> crate::model::Report {
        crate::model::Report {
            path: path.to_path_buf(),
            sha256: "aa11".into(),
            effective_sha256: None,
            size: 1,
            truncated: false,
            scanned_at: String::new(),
            severity: crate::model::Severity::Medium,
            scores: crate::model::Scores {
                content: 40,
                provenance: 0,
                shadow: 0,
                final_score: 40,
            },
            findings: vec![],
            provenance_reasons: vec![],
            shadow_reasons: vec![],
            context: Default::default(),
            disposition: None,
            suppressed: false,
            changed_since_last_scan: false,
            actions: vec![],
            rule_pack_hash: None,
            accepted: 0,
            needs_review: false,
            ml: None,
        }
    }

    #[test]
    fn concurrent_clients_all_get_their_answers_promptly() {
        let servers: Vec<_> = (0..2).map(|_| running()).collect();
        let sockets: Vec<PathBuf> = servers.iter().map(|s| s.1.clone()).collect();
        let handles: Vec<_> = (0..4)
            .map(|t| {
                let socket = sockets[t % 2].clone();
                thread::spawn(move || {
                    let mut slow = Vec::new();
                    for i in 0..150 {
                        let start = Instant::now();
                        // The answer itself, so a failure says what went wrong.
                        let answer = call(&socket, &Request::Health).map(|a| a.status);
                        let took = start.elapsed();
                        if answer.as_deref().ok() != Some("ok") || took > Duration::from_secs(2) {
                            slow.push(format!("thread {t} call {i}: {answer:?} took={took:?}"));
                        }
                    }
                    slow
                })
            })
            .collect();
        let slow: Vec<String> = handles.into_iter().flat_map(|h| h.join().unwrap()).collect();
        assert!(slow.is_empty(), "{slow:#?}");
    }

    #[test]
    fn client_detects_and_reads_a_running_service() {
        let (temp, socket, _store) = running();
        assert!(probe(&socket));
        assert!(fetch_reports(&socket).unwrap().is_empty());
        assert!(!probe(&temp.path().join("ipc").join("nothing.sock")));
    }

    #[test]
    fn a_bad_request_gets_an_error_not_a_crash() {
        let (_temp, socket, _store) = running();
        let stream = UnixStream::connect(&socket).unwrap();
        (&stream).write_all(b"GET / HTTP/1.1\r\n\r\n").unwrap();
        // To the newline, as the client reads, not to the end of the stream.
        let answer = read_line(&stream, Instant::now() + Duration::from_secs(5), MAX_ANSWER).unwrap();
        let answer = String::from_utf8_lossy(&answer);
        assert!(answer.contains("\"status\":\"error\""), "{answer}");
        assert!(probe(&socket), "the service keeps serving");
    }

    #[test]
    fn over_the_cap_a_client_hears_busy_and_the_service_still_counts_as_running() {
        let temp = tempfile::Builder::new().prefix("doubleagent-test-").tempdir().unwrap();
        let db = temp.path().join("state.db");
        crate::store::Store::open(&db).unwrap();
        let socket = temp.path().join("ipc").join("s.sock");
        let listener = bind(&socket).unwrap();
        thread::spawn(move || serve_with(listener, db, 0, REQUEST_DEADLINE));
        assert!(probe(&socket), "busy is still running");
        // With every cause, so a failure says why the answer wasn't read.
        let err = format!("{:#}", fetch_reports(&socket).unwrap_err());
        assert!(err.contains("busy"), "{err}");
    }

    #[test]
    fn a_request_must_arrive_within_the_deadline_in_all() {
        let temp = tempfile::Builder::new().prefix("doubleagent-test-").tempdir().unwrap();
        let db = temp.path().join("state.db");
        crate::store::Store::open(&db).unwrap();
        let socket = temp.path().join("ipc").join("s.sock");
        let listener = bind(&socket).unwrap();
        thread::spawn(move || serve_with(listener, db, 4, Duration::from_millis(300)));
        // A byte at a time, each well inside the deadline, never finishing the line.
        let stream = UnixStream::connect(&socket).unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let started = Instant::now();
        let mut closed = false;
        for _ in 0..40 {
            if (&stream).write_all(b" ").is_err() {
                closed = true;
                break;
            }
            thread::sleep(Duration::from_millis(50));
            let mut buf = [0u8; 16];
            stream.set_nonblocking(true).unwrap();
            let read = (&stream).read(&mut buf);
            stream.set_nonblocking(false).unwrap();
            if matches!(read, Ok(0)) || matches!(&read, Err(e) if e.kind() != std::io::ErrorKind::WouldBlock) {
                closed = true;
                break;
            }
        }
        assert!(closed, "the trickling client was not cut off");
        assert!(started.elapsed() < Duration::from_secs(3), "{:?}", started.elapsed());
    }

    #[test]
    fn a_socket_path_too_long_for_the_os_is_a_clear_error() {
        let temp = tempfile::Builder::new().prefix("doubleagent-test-").tempdir().unwrap();
        let socket = temp.path().join("x".repeat(120)).join("s.sock");
        let Err(err) = bind(&socket) else {
            panic!("bound a socket path the OS would truncate");
        };
        assert!(err.to_string().contains("too long"), "{err}");
    }

    #[test]
    fn lookup_returns_only_the_asked_files_and_nothing_when_unchanged() {
        let (temp, socket, store) = running();
        let wanted = temp.path().join("repo").join("AGENTS.md");
        let other = temp.path().join("other").join("CLAUDE.md");
        store.record_report(&report(&wanted), "id1", 5).unwrap();
        store.record_report(&report(&other), "id2", 5).unwrap();

        // Editors may spell the path with other separators (and, on Windows, other case).
        let asked = wanted.to_string_lossy().replace('\\', "/");
        let asked = PathBuf::from(if cfg!(windows) { asked.to_uppercase() } else { asked });
        let missing = temp.path().join("nowhere").join("AGENTS.md");
        let Lookup::Reports { reports, etag } = lookup_reports(&socket, &[asked.clone(), missing], None).unwrap() else {
            panic!("expected reports");
        };
        assert_eq!(reports.len(), 1);
        assert_eq!(reports[0].path, wanted);
        let etag = etag.expect("an ETag");
        assert!(matches!(
            lookup_reports(&socket, std::slice::from_ref(&asked), Some(&etag)).unwrap(),
            Lookup::Unchanged
        ));

        // A new verdict changes the answer.
        let mut newer = report(&wanted);
        newer.sha256 = "bb22".into();
        store.record_report(&newer, "id1", 6).unwrap();
        let Lookup::Reports { reports, etag: next } = lookup_reports(&socket, &[asked], Some(&etag)).unwrap() else {
            panic!("expected new reports");
        };
        assert_eq!(reports[0].sha256, "bb22");
        assert_ne!(next.as_deref(), Some(etag.as_str()));
    }

    #[test]
    fn a_stale_socket_is_replaced_and_a_live_one_is_not() {
        let (temp, socket, _store) = running();
        let Err(err) = bind(&socket) else {
            panic!("a second service bound a live socket");
        };
        let err = err.to_string();
        assert!(err.contains("already listening"), "{err}");

        let stale = temp.path().join("ipc").join("stale.sock");
        drop(bind(&stale).unwrap());
        assert!(std::fs::symlink_metadata(&stale).is_ok(), "the file outlives its listener");
        // A process another test forks at the same moment holds a copy of the lock file's
        // descriptor until it execs, and with it the lock: give that a moment to pass.
        let by = Instant::now() + Duration::from_secs(5);
        let listener = loop {
            match bind(&stale) {
                Ok(l) => break l,
                Err(e) if Instant::now() < by && e.to_string().contains("already listening") => thread::sleep(Duration::from_millis(50)),
                Err(e) => panic!("a stale socket is replaced: {e:#}"),
            }
        };
        drop(listener);
    }

    #[test]
    fn the_socket_folder_is_private() {
        let (temp, socket, _store) = running();
        let dir = temp.path().join("ipc");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777, 0o700);
            assert!(socket.starts_with(&dir), "the socket is inside the private folder");
        }
        #[cfg(windows)]
        {
            // Access lists as SDDL (not translated, unlike icacls' account names).
            let sddl_of = |p: &Path| {
                let saved = temp.path().join("acl.txt");
                let out = std::process::Command::new("icacls")
                    .arg(p)
                    .arg("/save")
                    .arg(&saved)
                    .output()
                    .unwrap();
                assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stdout));
                let raw = std::fs::read(&saved).unwrap();
                let units: Vec<u16> = raw.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).collect();
                let text = String::from_utf16_lossy(&units);
                text.lines()
                    .find(|l| l.starts_with("D:"))
                    .unwrap_or_else(|| panic!("{text}"))
                    .to_owned()
            };
            // Windows writes well-known accounts back as their SDDL alias: the built-in
            // Administrator (RID 500, as on CI runners) comes back as `LA`.
            let sid = owner_only::user_sid().unwrap();
            let user = |sddl: &str| sddl.contains(&format!(";;;{sid})")) || (sid.ends_with("-500") && sddl.contains(";;;LA)"));
            // The folder: protected from inheritance, granting only this user and SYSTEM.
            let sddl = sddl_of(&dir);
            assert!(sddl.starts_with("D:P"), "inheritance blocked: {sddl}");
            assert_eq!(sddl.matches("(A;").count(), 2, "{sddl}");
            assert!(sddl.contains(";;;SY)") && user(&sddl), "{sddl}");
            assert!(!sddl.contains("(D;"), "{sddl}");
            // The socket file inherits just those two entries.
            let sddl = sddl_of(&socket);
            assert_eq!(sddl.matches("(A;").count(), 2, "{sddl}");
            assert!(sddl.contains(";;;SY)") && user(&sddl), "{sddl}");
        }
    }

    #[test]
    fn service_files_are_generated_for_current_platform() {
        let temp = tempfile::Builder::new().prefix("doubleagent-test-").tempdir().unwrap();
        let executable = temp.path().join("doubleagent.exe");
        let files = write_service_files(temp.path(), &executable).unwrap();
        #[cfg(windows)]
        {
            assert_eq!(files.len(), 2);
            let task = std::fs::read_to_string(&files[0]).unwrap();
            let runner = std::fs::read_to_string(&files[1]).unwrap();
            assert!(task.contains("wscript.exe"));
            assert!(task.contains("-Hidden"));
            assert!(runner.contains("shell.Run command, 0, False"));
        }
        #[cfg(not(windows))]
        {
            assert_eq!(files.len(), 1);
            let text = std::fs::read_to_string(&files[0]).unwrap();
            assert!(text.contains("daemon"));
        }
    }
}
