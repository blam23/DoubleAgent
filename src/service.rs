//! Local daemon HTTP/JSON IPC.
//!
//! Every request and answer is authenticated with a per-user key kept in the app folder
//! (`service.key`): the client sends an HMAC over a fresh nonce and the request line, and
//! the service answers with an HMAC over the nonce, status and body. Other users can't read
//! the key, so they can't read verdicts, and a program that takes the port while the
//! service is down can't pass itself off as it. The key itself never crosses the socket.

use anyhow::{Context, Result};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use crate::hmac::{hmac_hex, random_hex, same};

pub const DEFAULT_ADDR: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 47831);

const NONCE_HEADER: &str = "X-DoubleAgent-Nonce";
const AUTH_HEADER: &str = "X-DoubleAgent-Auth";
/// Requests served at once; the rest are closed unanswered.
const MAX_CONNECTIONS: usize = 16;
/// Time a client gets to send its whole request.
const REQUEST_DEADLINE: Duration = Duration::from_secs(5);

/// The shared secret between the service and its clients.
#[derive(Clone)]
pub struct Key(String);

impl Key {
    pub fn default_path() -> PathBuf {
        crate::config::app_dir().join("service.key")
    }

    /// The key in `path`, if there is a well-formed one.
    pub fn load(path: &Path) -> Option<Key> {
        let text = std::fs::read_to_string(path).ok()?;
        let text = text.trim();
        (text.len() == 64 && text.bytes().all(|b| b.is_ascii_hexdigit())).then(|| Key(text.to_owned()))
    }

    /// The key in `path`, creating it (readable by this user only) if there is none.
    pub fn load_or_create(path: &Path) -> Result<Key> {
        if let Some(key) = Self::load(path) {
            return Ok(key);
        }
        if let Some(dir) = path.parent() {
            crate::config::create_private_dir(dir).with_context(|| format!("creating {}", dir.display()))?;
        }
        let key = Self::random()?;
        // A malformed file is replaced; two services starting at once agree on whichever lands.
        let _ = std::fs::remove_file(path);
        match crate::config::private_file().write(true).create_new(true).open(path) {
            Ok(mut f) => f
                .write_all(key.0.as_bytes())
                .with_context(|| format!("writing {}", path.display()))?,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e).with_context(|| format!("creating {}", path.display())),
        }
        Self::load(path).with_context(|| format!("reading {}", path.display()))
    }

    pub fn random() -> Result<Key> {
        Ok(Key(random_hex(32)?))
    }

    fn mac(&self, message: &str) -> String {
        hmac_hex(self.0.as_bytes(), message.as_bytes())
    }

    fn client_proof(&self, nonce: &str, request: &str) -> String {
        self.mac(&format!("client\n{nonce}\n{request}"))
    }

    fn server_proof(&self, nonce: &str, status: u16, body: &[u8]) -> String {
        let digest = hex::encode(<sha2::Sha256 as sha2::Digest>::digest(body));
        self.mac(&format!("server\n{nonce}\n{status}\n{digest}"))
    }
}

pub fn serve(listener: TcpListener, db_path: PathBuf, key: Key) -> Result<()> {
    let active = Arc::new(AtomicUsize::new(0));
    for incoming in listener.incoming() {
        match incoming {
            Ok(stream) => {
                if active.fetch_add(1, Ordering::SeqCst) >= MAX_CONNECTIONS {
                    active.fetch_sub(1, Ordering::SeqCst);
                    continue;
                }
                let (db, key, active) = (db_path.clone(), key.clone(), active.clone());
                thread::spawn(move || {
                    if let Err(e) = handle(stream, &db, &key) {
                        eprintln!("daemon request: {e:#}");
                    }
                    active.fetch_sub(1, Ordering::SeqCst);
                });
            }
            Err(e) => eprintln!("daemon listener: {e}"),
        }
    }
    Ok(())
}

/// Read from `stream` into `buf` until `done(buf)` or `limit` bytes, within `deadline`.
fn read_until(stream: &mut TcpStream, buf: &mut Vec<u8>, limit: usize, deadline: Instant, done: impl Fn(&[u8]) -> bool) -> Result<()> {
    let mut chunk = [0u8; 4096];
    while buf.len() < limit && !done(buf) {
        let left = deadline.saturating_duration_since(Instant::now());
        anyhow::ensure!(!left.is_zero(), "request not received in time");
        stream.set_read_timeout(Some(left))?;
        let n = stream.read(&mut chunk[..(limit - buf.len()).min(4096)])?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    Ok(())
}

fn handle(mut stream: TcpStream, db_path: &Path, key: &Key) -> Result<()> {
    let deadline = Instant::now() + REQUEST_DEADLINE;
    let mut request = Vec::with_capacity(1024);
    read_until(&mut stream, &mut request, 8192, deadline, |r| {
        r.windows(4).any(|w| w == b"\r\n\r\n")
    })?;
    let header_end = request.windows(4).position(|w| w == b"\r\n\r\n").map_or(request.len(), |i| i + 4);
    let head = String::from_utf8_lossy(&request[..header_end]).into_owned();
    let route = head.lines().next().unwrap_or("");
    let header = |name: &str| {
        head.lines()
            .skip(1)
            .filter_map(|l| l.split_once(':'))
            .find(|(k, _)| k.trim().eq_ignore_ascii_case(name))
            .map(|(_, v)| v.trim().to_owned())
    };
    let mut etag = None;
    // A web page can reach this port too. DNS rebinding makes its requests same-origin, but
    // they still name the page's host; browsers also mark cross-site requests with Origin,
    // which local clients (the language server, the desktop app) never send.
    let port = stream.local_addr()?.port();
    let local_client = header("host").is_some_and(|h| loopback_host(&h, port)) && header("origin").is_none();
    let nonce = header(NONCE_HEADER).filter(|n| (16..=128).contains(&n.len()));
    let request_line = route.rsplit_once(' ').map_or(route, |(line, _version)| line);
    let authorized = match (&nonce, header(AUTH_HEADER)) {
        (Some(nonce), Some(proof)) => same(&key.client_proof(nonce, request_line), &proof),
        _ => false,
    };
    let (status, content_type, body) = if !local_client {
        (403, "text/plain; charset=utf-8", "forbidden".to_owned())
    } else if !authorized {
        (401, "text/plain; charset=utf-8", "unauthorized".to_owned())
    } else {
        match route {
            "GET /health HTTP/1.1" | "GET /health HTTP/1.0" => (200, "application/json", "{\"status\":\"ok\"}".to_owned()),
            "GET /api/reports HTTP/1.1" | "GET /api/reports HTTP/1.0" => {
                let store = crate::store::Store::open(db_path)?;
                let reports = store.latest_reports(crate::model::Severity::Info)?;
                (200, "application/json", serde_json::to_string(&reports)?)
            }
            "POST /api/reports/lookup HTTP/1.1" | "POST /api/reports/lookup HTTP/1.0" => {
                let length: usize = header("content-length").and_then(|v| v.parse().ok()).unwrap_or(0);
                anyhow::ensure!(length <= MAX_LOOKUP_BODY, "lookup request too large ({length} bytes)");
                // Grown as the body arrives, not allocated from what the client claims.
                let mut body = request[header_end..].to_vec();
                read_until(&mut stream, &mut body, length, deadline, |_| false)?;
                anyhow::ensure!(body.len() >= length, "lookup request ended early");
                body.truncate(length);
                let lookup: LookupRequest = serde_json::from_slice(&body).context("reading the lookup request")?;
                let wanted: std::collections::HashSet<String> = lookup.paths.iter().map(|p| path_key(p)).collect();
                let store = crate::store::Store::open(db_path)?;
                let reports = store.latest_reports_where(|p| wanted.contains(&path_key(Path::new(p))))?;
                let json = serde_json::to_string(&reports)?;
                let tag = format!(
                    "\"{}\"",
                    &hex::encode(<sha2::Sha256 as sha2::Digest>::digest(json.as_bytes()))[..32]
                );
                let unchanged = header("if-none-match").is_some_and(|v| v == tag);
                etag = Some(tag);
                if unchanged {
                    (304, "application/json", String::new())
                } else {
                    (200, "application/json", json)
                }
            }
            _ => (404, "text/plain; charset=utf-8", "not found".to_owned()),
        }
    };
    let reason = match status {
        200 => "OK",
        304 => "Not Modified",
        401 => "Unauthorized",
        403 => "Forbidden",
        _ => "Not Found",
    };
    let etag = etag.map(|t| format!("ETag: {t}\r\n")).unwrap_or_default();
    let proof = nonce
        .filter(|_| local_client)
        .map(|n| format!("{AUTH_HEADER}: {}\r\n", key.server_proof(&n, status, body.as_bytes())))
        .unwrap_or_default();
    write!(stream, "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n{etag}{proof}Connection: close\r\nX-Content-Type-Options: nosniff\r\n\r\n{body}", body.len())?;
    Ok(())
}

/// Is `host` (a Host header) this machine's loopback name, on our port if it names one?
fn loopback_host(host: &str, port: u16) -> bool {
    let (name, given) = match host.rsplit_once(':') {
        Some((name, p)) if !name.is_empty() && !p.contains(']') => (name, Some(p)),
        _ => (host, None),
    };
    let name = name.to_ascii_lowercase();
    matches!(name.as_str(), "127.0.0.1" | "localhost" | "[::1]") && given.is_none_or(|p| p.parse() == Ok(port))
}

/// Lookups name the files an editor has open or analyzed: a few hundred paths at most.
const MAX_LOOKUP_BODY: usize = 4 << 20;

#[derive(serde::Serialize, serde::Deserialize)]
struct LookupRequest {
    paths: Vec<PathBuf>,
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

pub fn start(db_path: PathBuf) -> Result<SocketAddr> {
    let key = Key::load_or_create(&Key::default_path())?;
    let listener = TcpListener::bind(DEFAULT_ADDR).with_context(|| format!("binding local daemon at {DEFAULT_ADDR}"))?;
    let addr = listener.local_addr()?;
    thread::Builder::new().name("doubleagent-ipc".into()).spawn(move || {
        if let Err(e) = serve(listener, db_path, key) {
            eprintln!("daemon server: {e:#}");
        }
    })?;
    Ok(addr)
}

/// An authenticated answer from the service.
struct Answer {
    status: u16,
    etag: Option<String>,
    body: Vec<u8>,
}

/// Send one request and check that the answer comes from a holder of `key`.
fn call(addr: SocketAddr, key: &Key, method: &str, path: &str, json: Option<&[u8]>, etag: Option<&str>) -> Result<Answer> {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_millis(1500)))
        .http_status_as_error(false)
        .max_redirects(0)
        .build()
        .into();
    let nonce = random_hex(16)?;
    let proof = key.client_proof(&nonce, &format!("{method} {path}"));
    let url = format!("http://{addr}{path}");
    let mut response = match json {
        Some(body) => {
            let mut request = agent
                .post(url)
                .header(NONCE_HEADER, &nonce)
                .header(AUTH_HEADER, &proof)
                .header("Content-Type", "application/json");
            if let Some(etag) = etag {
                request = request.header("If-None-Match", etag);
            }
            request.send(body)
        }
        None => agent.get(url).header(NONCE_HEADER, &nonce).header(AUTH_HEADER, &proof).call(),
    }
    .context("asking the DoubleAgent service")?;
    let status = response.status().as_u16();
    let header = |name: &str| response.headers().get(name).and_then(|v| v.to_str().ok()).map(str::to_owned);
    let (etag, their_proof) = (header("etag"), header(AUTH_HEADER));
    let body = response
        .body_mut()
        .with_config()
        .limit(256 << 20)
        .read_to_vec()
        .context("reading the service's answer")?;
    anyhow::ensure!(
        their_proof.is_some_and(|p| same(&key.server_proof(&nonce, status, &body), &p)),
        "the program at {addr} is not this user's DoubleAgent service"
    );
    Ok(Answer { status, etag, body })
}

/// Client side: is this user's DoubleAgent service (daemon or desktop app) listening at `addr`?
pub fn probe(addr: SocketAddr, key: &Key) -> bool {
    call(addr, key, "GET", "/health", None, None)
        .is_ok_and(|a| a.status == 200 && String::from_utf8_lossy(&a.body).contains("\"status\":\"ok\""))
}

/// Latest verdicts held by a running service.
pub fn fetch_reports(addr: SocketAddr, key: &Key) -> Result<Vec<crate::model::Report>> {
    let answer = call(addr, key, "GET", "/api/reports", None, None)?;
    anyhow::ensure!(answer.status == 200, "the DoubleAgent service answered {}", answer.status);
    serde_json::from_slice(&answer.body).context("reading the service's reports")
}

/// The answer to [`lookup_reports`].
pub enum Lookup {
    /// Same answer as the one tagged with the ETag that was sent.
    Unchanged,
    Reports {
        reports: Vec<crate::model::Report>,
        etag: Option<String>,
    },
    /// The service predates lookups; use [`fetch_reports`].
    Unsupported,
}

/// Latest verdicts for just these files. With the ETag of the previous answer, a service
/// whose answer is the same replies with no body.
pub fn lookup_reports(addr: SocketAddr, key: &Key, paths: &[PathBuf], etag: Option<&str>) -> Result<Lookup> {
    let request = serde_json::to_vec(&LookupRequest { paths: paths.to_vec() })?;
    let answer = call(addr, key, "POST", "/api/reports/lookup", Some(&request), etag)?;
    match answer.status {
        304 => Ok(Lookup::Unchanged),
        404 => Ok(Lookup::Unsupported),
        200 => Ok(Lookup::Reports {
            reports: serde_json::from_slice(&answer.body).context("reading the service's reports")?,
            etag: answer.etag,
        }),
        status => anyhow::bail!("the DoubleAgent service answered {status}"),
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
    use std::net::TcpStream;

    /// The authentication headers a client sends for `request` ("GET /health").
    fn signed(key: &Key, request: &str) -> String {
        let nonce = "0123456789abcdef0123456789abcdef";
        format!("{NONCE_HEADER}: {nonce}\r\n{AUTH_HEADER}: {}\r\n", key.client_proof(nonce, request))
    }

    #[test]
    fn local_ipc_serves_health_and_reports_without_html() {
        let temp = tempfile::Builder::new().prefix("doubleagent-test-").tempdir().unwrap();
        let db = temp.path().join("state.db");
        crate::store::Store::open(&db).unwrap();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let db_for_server = db.clone();
        let key = Key::random().unwrap();
        let server_key = key.clone();
        let server = thread::spawn(move || {
            for _ in 0..3 {
                let (stream, _) = listener.accept().unwrap();
                handle(stream, &db_for_server, &server_key).unwrap();
            }
        });
        for (path, expected) in [("/health", "{\"status\":\"ok\"}"), ("/api/reports", "[]"), ("/", "404 Not Found")] {
            let mut stream = TcpStream::connect(addr).unwrap();
            let auth = signed(&key, &format!("GET {path}"));
            write!(stream, "GET {path} HTTP/1.1\r\nHost: localhost\r\n{auth}\r\n").unwrap();
            let mut response = Vec::new();
            let mut chunk = [0u8; 1024];
            loop {
                match stream.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => response.extend_from_slice(&chunk[..n]),
                }
            }
            let response = String::from_utf8_lossy(&response);
            assert!(response.contains(expected), "{response}");
        }
        server.join().unwrap();
    }

    #[test]
    fn only_local_clients_are_answered() {
        assert!(loopback_host("127.0.0.1:47831", 47831));
        assert!(loopback_host("LOCALHOST", 47831));
        assert!(loopback_host("[::1]:47831", 47831));
        assert!(!loopback_host("127.0.0.1:80", 47831));
        assert!(!loopback_host("rebound.example:47831", 47831));
        assert!(!loopback_host("localhost.example", 47831));
        assert!(!loopback_host("", 47831));

        let temp = tempfile::Builder::new().prefix("doubleagent-test-").tempdir().unwrap();
        let db = temp.path().join("state.db");
        crate::store::Store::open(&db).unwrap();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let key = Key::random().unwrap();
        let auth = signed(&key, "GET /api/reports");
        let wrong = signed(&Key::random().unwrap(), "GET /api/reports");
        let requests = [
            format!("Host: 127.0.0.1:{}\r\n{auth}", addr.port()),
            format!("Host: rebound.example:47831\r\n{auth}"),
            format!("Host: localhost\r\nOrigin: http://localhost:3000\r\n{auth}"),
            auth.clone(),
            "Host: localhost\r\n".to_owned(),
            format!("Host: localhost\r\n{wrong}"),
            // A proof for another request doesn't carry over.
            format!("Host: localhost\r\n{}", signed(&key, "GET /health")),
        ];
        let n = requests.len();
        let server = thread::spawn(move || {
            for _ in 0..n {
                let (stream, _) = listener.accept().unwrap();
                handle(stream, &db, &key).unwrap();
            }
        });
        let mut statuses = Vec::new();
        for headers in &requests {
            let mut stream = TcpStream::connect(addr).unwrap();
            write!(stream, "GET /api/reports HTTP/1.1\r\n{headers}\r\n").unwrap();
            let mut response = String::new();
            let _ = stream.read_to_string(&mut response);
            statuses.push(response.lines().next().unwrap_or("").to_owned());
        }
        server.join().unwrap();
        assert_eq!(
            statuses,
            [
                "HTTP/1.1 200 OK",
                "HTTP/1.1 403 Forbidden",
                "HTTP/1.1 403 Forbidden",
                "HTTP/1.1 403 Forbidden",
                "HTTP/1.1 401 Unauthorized",
                "HTTP/1.1 401 Unauthorized",
                "HTTP/1.1 401 Unauthorized"
            ]
        );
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
        }
    }

    #[test]
    fn lookup_returns_only_the_asked_files_and_nothing_when_unchanged() {
        let temp = tempfile::Builder::new().prefix("doubleagent-test-").tempdir().unwrap();
        let db = temp.path().join("state.db");
        let store = crate::store::Store::open(&db).unwrap();
        let wanted = temp.path().join("repo").join("AGENTS.md");
        let other = temp.path().join("other").join("CLAUDE.md");
        store.record_report(&report(&wanted), "id1", 5).unwrap();
        store.record_report(&report(&other), "id2", 5).unwrap();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let key = Key::random().unwrap();
        let server_key = key.clone();
        thread::spawn(move || {
            let _ = serve(listener, db, server_key);
        });

        // Editors may spell the path with other separators (and, on Windows, other case).
        let asked = wanted.to_string_lossy().replace('\\', "/");
        let asked = PathBuf::from(if cfg!(windows) { asked.to_uppercase() } else { asked });
        let missing = temp.path().join("nowhere").join("AGENTS.md");
        let Lookup::Reports { reports, etag } = lookup_reports(addr, &key, &[asked.clone(), missing], None).unwrap() else {
            panic!("expected reports");
        };
        assert_eq!(reports.len(), 1);
        assert_eq!(reports[0].path, wanted);
        let etag = etag.expect("an ETag");
        assert!(matches!(
            lookup_reports(addr, &key, std::slice::from_ref(&asked), Some(&etag)).unwrap(),
            Lookup::Unchanged
        ));

        // A new verdict changes the answer.
        let mut newer = report(&wanted);
        newer.sha256 = "bb22".into();
        store.record_report(&newer, "id1", 6).unwrap();
        let Lookup::Reports { reports, etag: next } = lookup_reports(addr, &key, &[asked], Some(&etag)).unwrap() else {
            panic!("expected new reports");
        };
        assert_eq!(reports[0].sha256, "bb22");
        assert_ne!(next.as_deref(), Some(etag.as_str()));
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

    #[test]
    fn the_key_is_created_once_and_reused() {
        let temp = tempfile::Builder::new().prefix("doubleagent-test-").tempdir().unwrap();
        let path = temp.path().join("app").join("service.key");
        assert!(Key::load(&path).is_none());
        let first = Key::load_or_create(&path).unwrap();
        assert_eq!(Key::load_or_create(&path).unwrap().0, first.0);
        std::fs::write(&path, "not a key").unwrap();
        assert_ne!(Key::load_or_create(&path).unwrap().0, first.0, "a malformed key is replaced");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        }
    }

    #[test]
    fn client_detects_and_reads_a_running_service() {
        let temp = tempfile::Builder::new().prefix("doubleagent-test-").tempdir().unwrap();
        let db = temp.path().join("state.db");
        crate::store::Store::open(&db).unwrap();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let key = Key::random().unwrap();
        let server_key = key.clone();
        thread::spawn(move || {
            let _ = serve(listener, db, server_key);
        });
        assert!(probe(addr, &key));
        assert!(fetch_reports(addr, &key).unwrap().is_empty());

        // A program holding the port without this user's key is not taken for the service.
        let impostor = Key::random().unwrap();
        assert!(!probe(addr, &impostor));
        let err = fetch_reports(addr, &impostor).unwrap_err();
        assert!(format!("{err:#}").contains("not this user's DoubleAgent service"), "{err:#}");

        let closed = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let closed_addr = closed.local_addr().unwrap();
        drop(closed);
        assert!(!probe(closed_addr, &key));
    }
}
