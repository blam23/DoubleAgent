//! Local daemon HTTP/JSON IPC.

use anyhow::{Context, Result};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::thread;

pub const DEFAULT_ADDR: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 47831);

pub fn serve(listener: TcpListener, db_path: PathBuf) -> Result<()> {
    for incoming in listener.incoming() {
        match incoming {
            Ok(stream) => {
                let db = db_path.clone();
                thread::spawn(move || {
                    if let Err(e) = handle(stream, &db) {
                        eprintln!("daemon request: {e:#}");
                    }
                });
            }
            Err(e) => eprintln!("daemon listener: {e}"),
        }
    }
    Ok(())
}

fn handle(mut stream: TcpStream, db_path: &Path) -> Result<()> {
    stream.set_read_timeout(Some(std::time::Duration::from_secs(3)))?;
    let mut request = Vec::with_capacity(1024);
    let mut chunk = [0u8; 512];
    while request.len() < 8192 && !request.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        request.extend_from_slice(&chunk[..n]);
    }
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
    let (status, content_type, body) = if !local_client {
        ("403 Forbidden", "text/plain; charset=utf-8", "forbidden".to_owned())
    } else {
        match route {
            "GET /health HTTP/1.1" | "GET /health HTTP/1.0" => ("200 OK", "application/json", "{\"status\":\"ok\"}".to_owned()),
            "GET /api/reports HTTP/1.1" | "GET /api/reports HTTP/1.0" => {
                let store = crate::store::Store::open(db_path)?;
                let reports = store.latest_reports(crate::model::Severity::Info)?;
                ("200 OK", "application/json", serde_json::to_string(&reports)?)
            }
            "POST /api/reports/lookup HTTP/1.1" | "POST /api/reports/lookup HTTP/1.0" => {
                let length: usize = header("content-length").and_then(|v| v.parse().ok()).unwrap_or(0);
                anyhow::ensure!(length <= MAX_LOOKUP_BODY, "lookup request too large ({length} bytes)");
                let mut body = request[header_end..].to_vec();
                body.resize(length.max(body.len()), 0);
                stream.read_exact(&mut body[request.len() - header_end..])?;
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
                    ("304 Not Modified", "application/json", String::new())
                } else {
                    ("200 OK", "application/json", json)
                }
            }
            _ => ("404 Not Found", "text/plain; charset=utf-8", "not found".to_owned()),
        }
    };
    let etag = etag.map(|t| format!("ETag: {t}\r\n")).unwrap_or_default();
    write!(stream, "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n{etag}Connection: close\r\nX-Content-Type-Options: nosniff\r\n\r\n{body}", body.len())?;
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
    let listener = TcpListener::bind(DEFAULT_ADDR).with_context(|| format!("binding local daemon at {DEFAULT_ADDR}"))?;
    let addr = listener.local_addr()?;
    thread::Builder::new().name("doubleagent-ipc".into()).spawn(move || {
        if let Err(e) = serve(listener, db_path) {
            eprintln!("daemon server: {e:#}");
        }
    })?;
    Ok(addr)
}

/// Client side: is a DoubleAgent service (daemon or desktop app) listening at `addr`?
pub fn probe(addr: SocketAddr) -> bool {
    agent()
        .get(format!("http://{addr}/health"))
        .call()
        .ok()
        .and_then(|mut response| response.body_mut().read_to_string().ok())
        .is_some_and(|body| body.contains("\"status\":\"ok\""))
}

/// Latest verdicts held by a running service.
pub fn fetch_reports(addr: SocketAddr) -> Result<Vec<crate::model::Report>> {
    agent()
        .get(format!("http://{addr}/api/reports"))
        .call()
        .context("asking the DoubleAgent service for reports")?
        .body_mut()
        .read_json()
        .context("reading the service's reports")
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
pub fn lookup_reports(addr: SocketAddr, paths: &[PathBuf], etag: Option<&str>) -> Result<Lookup> {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(std::time::Duration::from_millis(1500)))
        .http_status_as_error(false)
        .build()
        .into();
    let mut request = agent.post(format!("http://{addr}/api/reports/lookup"));
    if let Some(etag) = etag {
        request = request.header("If-None-Match", etag);
    }
    let mut response = request
        .send_json(LookupRequest { paths: paths.to_vec() })
        .context("asking the DoubleAgent service for reports")?;
    match response.status().as_u16() {
        304 => Ok(Lookup::Unchanged),
        404 => Ok(Lookup::Unsupported),
        200 => {
            let etag = response.headers().get("etag").and_then(|v| v.to_str().ok()).map(str::to_owned);
            let reports = response.body_mut().read_json().context("reading the service's reports")?;
            Ok(Lookup::Reports { reports, etag })
        }
        status => anyhow::bail!("the DoubleAgent service answered {status}"),
    }
}

fn agent() -> ureq::Agent {
    ureq::Agent::config_builder()
        .timeout_global(Some(std::time::Duration::from_millis(1500)))
        .build()
        .into()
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

    #[test]
    fn local_ipc_serves_health_and_reports_without_html() {
        let temp = tempfile::Builder::new().prefix("doubleagent-test-").tempdir().unwrap();
        let db = temp.path().join("state.db");
        crate::store::Store::open(&db).unwrap();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let db_for_server = db.clone();
        let server = thread::spawn(move || {
            for _ in 0..3 {
                let (stream, _) = listener.accept().unwrap();
                handle(stream, &db_for_server).unwrap();
            }
        });
        for (path, expected) in [("/health", "{\"status\":\"ok\"}"), ("/api/reports", "[]"), ("/", "404 Not Found")] {
            let mut stream = TcpStream::connect(addr).unwrap();
            write!(stream, "GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n").unwrap();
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
        let requests = [
            format!("Host: 127.0.0.1:{}\r\n", addr.port()),
            "Host: rebound.example:47831\r\n".to_owned(),
            "Host: localhost\r\nOrigin: http://localhost:3000\r\n".to_owned(),
            String::new(),
        ];
        let n = requests.len();
        let server = thread::spawn(move || {
            for _ in 0..n {
                let (stream, _) = listener.accept().unwrap();
                handle(stream, &db).unwrap();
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
                "HTTP/1.1 403 Forbidden"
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
        thread::spawn(move || {
            let _ = serve(listener, db);
        });

        // Editors may spell the path with other separators (and, on Windows, other case).
        let asked = wanted.to_string_lossy().replace('\\', "/");
        let asked = PathBuf::from(if cfg!(windows) { asked.to_uppercase() } else { asked });
        let missing = temp.path().join("nowhere").join("AGENTS.md");
        let Lookup::Reports { reports, etag } = lookup_reports(addr, &[asked.clone(), missing], None).unwrap() else {
            panic!("expected reports");
        };
        assert_eq!(reports.len(), 1);
        assert_eq!(reports[0].path, wanted);
        let etag = etag.expect("an ETag");
        assert!(matches!(
            lookup_reports(addr, std::slice::from_ref(&asked), Some(&etag)).unwrap(),
            Lookup::Unchanged
        ));

        // A new verdict changes the answer.
        let mut newer = report(&wanted);
        newer.sha256 = "bb22".into();
        store.record_report(&newer, "id1", 6).unwrap();
        let Lookup::Reports { reports, etag: next } = lookup_reports(addr, &[asked], Some(&etag)).unwrap() else {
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
    fn client_detects_and_reads_a_running_service() {
        let temp = tempfile::Builder::new().prefix("doubleagent-test-").tempdir().unwrap();
        let db = temp.path().join("state.db");
        crate::store::Store::open(&db).unwrap();
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        thread::spawn(move || {
            let _ = serve(listener, db);
        });
        assert!(probe(addr));
        assert!(fetch_reports(addr).unwrap().is_empty());

        let closed = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let closed_addr = closed.local_addr().unwrap();
        drop(closed);
        assert!(!probe(closed_addr));
    }
}
