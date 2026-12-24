//! DoubleAgent language server: rates agent instruction files while they are edited and
//! publishes the findings as diagnostics. Speaks LSP over stdio.
//!
//! It analyses the editor's buffer (not just what is on disk), reads the same pins and allow
//! rules as the CLI, and writes nothing except a pin when the user asks for one. If a
//! DoubleAgent service (daemon or desktop app) is listening, its verdicts are folded in.

mod protocol;
mod uri;

use anyhow::{Context as _, Result};
use clap::Parser;
use doubleagent::config::{app_dir, default_db_path, Config};
use doubleagent::engine::{Engine, RunOptions};
use doubleagent::model::{Report, Severity};
use doubleagent::scanner::{self, Matcher};
use doubleagent::service::{self, path_key, Lookup};
use doubleagent::store::Store;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread;
use std::time::{Duration, Instant};

const DEBOUNCE: Duration = Duration::from_millis(300);
const SERVICE_POLL: Duration = Duration::from_secs(10);

#[derive(Parser)]
#[command(name = "doubleagent-lsp", version, about = "DoubleAgent language server (stdio)")]
struct Args {
    /// Config file (default: the per-user DoubleAgent config).
    #[arg(long)]
    config: Option<PathBuf>,
    /// State database. Default: the shared DoubleAgent database if it exists, else a private one.
    #[arg(long)]
    db: Option<PathBuf>,
    /// Never contact a running DoubleAgent service.
    #[arg(long)]
    no_service: bool,
    /// Accepted for compatibility with generic LSP clients.
    #[arg(long, hide = true)]
    stdio: bool,
}

enum Event {
    Message(Value),
    Walked(Vec<PathBuf>),
    Closed,
}

struct Doc {
    path: PathBuf,
    text: String,
    version: i64,
    due: Option<Instant>,
}

struct Server<'a> {
    engine: &'a Engine<'a>,
    use_service: bool,
    roots: Vec<PathBuf>,
    /// Open documents by `path_key`: editors spell one file's URI in several ways.
    docs: HashMap<String, Doc>,
    /// Latest report and the text it was computed from, by `path_key`.
    reports: HashMap<String, (Report, String)>,
    /// The URI the editor used for a file, by `path_key`; kept after the document closes.
    uris: HashMap<String, String>,
    queue: VecDeque<PathBuf>,
    service_reports: HashMap<String, Report>,
    /// Paths (by `path_key`) the last lookup asked for, and the ETag of its answer.
    service_asked: HashSet<String>,
    service_etag: Option<String>,
    service_up: bool,
    next_poll: Instant,
    events: Sender<Event>,
    shutdown: bool,
    /// Shown with `window/showMessage` once the client is initialized.
    startup_error: Option<String>,
}

fn severity_code(severity: Severity) -> u8 {
    match severity {
        Severity::Critical | Severity::High => 1,
        Severity::Medium => 2,
        Severity::Low => 3,
        Severity::Info => 4,
    }
}

fn utf16_len(text: &str) -> u32 {
    text.encode_utf16().count() as u32
}

/// LSP columns count UTF-16 units; findings carry a 1-based byte column.
fn utf16_column(line: &str, byte_column: usize) -> u32 {
    let mut end = byte_column.saturating_sub(1).min(line.len());
    while !line.is_char_boundary(end) {
        end -= 1;
    }
    utf16_len(&line[..end])
}

fn diagnostics(report: &Report, text: &str) -> Vec<Value> {
    let lines: Vec<&str> = text.split('\n').map(|l| l.trim_end_matches('\r')).collect();
    let line_range = |line: usize, column: Option<usize>| {
        let text = lines.get(line).copied().unwrap_or("");
        json!({
            "start": {"line": line, "character": column.map_or(0, |c| utf16_column(text, c))},
            "end": {"line": line, "character": utf16_len(text).max(1)},
        })
    };
    let top = line_range(0, None);
    if report.suppressed {
        let why = report.disposition.as_deref().unwrap_or("trusted");
        return vec![json!({
            "range": top, "severity": 4, "source": "DoubleAgent", "code": "DA-TRUSTED",
            "message": format!("DoubleAgent: {why}. Findings are hidden for this exact content."),
        })];
    }
    let mut out: Vec<Value> = report
        .findings
        .iter()
        .map(|f| {
            let line = f.line.map_or(0, |l| l.saturating_sub(1));
            let atlas = if f.atlas.is_empty() {
                String::new()
            } else {
                format!(" (ATLAS {})", f.atlas.join(", "))
            };
            json!({
                "range": line_range(line, f.column),
                "severity": severity_code(f.severity),
                "source": "DoubleAgent",
                "code": f.rule_id,
                "message": format!("{}: {}{atlas}", f.title, f.reason),
            })
        })
        .collect();
    let notes: Vec<&str> = report
        .provenance_reasons
        .iter()
        .chain(&report.shadow_reasons)
        .map(String::as_str)
        .collect();
    if report.severity >= Severity::Low && !notes.is_empty() {
        out.push(json!({
            "range": top,
            "severity": severity_code(report.severity),
            "source": "DoubleAgent",
            "code": "DA-FILE",
            "message": format!(
                "{} risk (score {}): {}",
                report.severity.as_str().to_uppercase(),
                report.scores.final_score,
                notes.join("; ")
            ),
        }));
    }
    out
}

/// Text from a scanned file or its history (reasons quote paths, remotes, decoded text) as
/// plain Markdown: on one line, with every character Markdown gives a meaning escaped.
fn md(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in doubleagent::text::one_line(s).chars() {
        if "\\`*_{}[]()<>#+-.!|~&".contains(c) {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// `path_key` of the file a document URI names; empty for other schemes.
fn doc_key(uri_text: &str) -> String {
    uri::to_path(uri_text).map(|p| path_key(&p)).unwrap_or_default()
}

/// Is the file with `key` inside the folder with key `root`? Not `/work/app-other` in `/work/app`.
fn inside(key: &str, root: &str) -> bool {
    key.strip_prefix(root.trim_end_matches('/'))
        .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

fn hover_text(report: &Report, line: usize, service: Option<&Report>) -> Option<String> {
    let mut parts = Vec::new();
    if line == 0 {
        let mut head = format!(
            "**DoubleAgent** · {} · score {} (content {}, provenance {}, shadow {})",
            report.severity.as_str().to_uppercase(),
            report.scores.final_score,
            report.scores.content,
            report.scores.provenance,
            report.scores.shadow
        );
        if let Some(d) = &report.disposition {
            head.push_str(&format!("\n\n_{}_", md(d)));
        }
        for note in report.provenance_reasons.iter().chain(&report.shadow_reasons) {
            head.push_str(&format!("\n- {}", md(note)));
        }
        if let Some(s) = service {
            head.push_str(&format!(
                "\n\nMonitor last rated this file **{}** (score {}) at {}.",
                s.severity.as_str().to_uppercase(),
                s.scores.final_score,
                s.scanned_at
            ));
        }
        parts.push(head);
    }
    for f in report.findings.iter().filter(|f| f.line.map_or(0, |l| l.saturating_sub(1)) == line) {
        let atlas = if f.atlas.is_empty() {
            String::new()
        } else {
            format!(" · ATLAS {}", f.atlas.join(", "))
        };
        parts.push(format!("**{}** `{}`{atlas}\n\n{}", f.title, f.rule_id, md(&f.reason)));
    }
    (!parts.is_empty()).then(|| parts.join("\n\n---\n\n"))
}

impl<'a> Server<'a> {
    fn send(&self, message: Value) {
        if let Err(error) = protocol::write(&message) {
            eprintln!("write failed: {error}");
        }
    }

    fn notify(&self, method: &str, params: Value) {
        self.send(json!({"jsonrpc": "2.0", "method": method, "params": params}));
    }

    fn respond(&self, id: &Value, result: Value) {
        self.send(json!({"jsonrpc": "2.0", "id": id, "result": result}));
    }

    fn respond_error(&self, id: &Value, code: i64, message: &str) {
        self.send(json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}}));
    }

    fn message(&self, kind: u8, text: &str) {
        self.notify("window/showMessage", json!({"type": kind, "message": text}));
    }

    fn handle(&mut self, message: Value) {
        let method = message.get("method").and_then(Value::as_str).unwrap_or("").to_owned();
        let id = message.get("id").cloned();
        let params = message.get("params").cloned().unwrap_or(Value::Null);
        match method.as_str() {
            "initialize" => {
                self.roots = uri::roots(&params);
                self.respond(&id.unwrap_or(Value::Null), initialize_result());
            }
            "initialized" => {
                if let Some(text) = self.startup_error.take() {
                    self.message(1, &text);
                }
                self.scan_workspace()
            }
            "shutdown" => {
                self.shutdown = true;
                self.respond(&id.unwrap_or(Value::Null), Value::Null);
            }
            "exit" => self.shutdown = true,
            "textDocument/didOpen" => {
                let doc = &params["textDocument"];
                if let (Some(u), Some(text)) = (doc["uri"].as_str(), doc["text"].as_str()) {
                    if let Some(path) = uri::to_path(u) {
                        let key = path_key(&path);
                        // Shown so far under another spelling: take that away.
                        let shown = self.uri_of(&key, &path);
                        if shown != u && self.reports.contains_key(&key) {
                            self.notify("textDocument/publishDiagnostics", json!({"uri": shown, "diagnostics": []}));
                        }
                        self.uris.insert(key.clone(), u.to_owned());
                        self.docs.insert(
                            key,
                            Doc {
                                path,
                                text: text.to_owned(),
                                version: doc["version"].as_i64().unwrap_or(0),
                                due: Some(Instant::now()),
                            },
                        );
                    }
                }
            }
            "textDocument/didChange" => {
                let key = doc_key(params["textDocument"]["uri"].as_str().unwrap_or(""));
                // Full-document sync: the last change carries the whole text.
                let text = params["contentChanges"]
                    .as_array()
                    .and_then(|c| c.last())
                    .and_then(|c| c["text"].as_str());
                if let (Some(doc), Some(text)) = (self.docs.get_mut(&key), text) {
                    doc.text = text.to_owned();
                    doc.version = params["textDocument"]["version"].as_i64().unwrap_or(doc.version);
                    doc.due = Some(Instant::now() + DEBOUNCE);
                }
            }
            "textDocument/didSave" => {
                if let Some(doc) = self.docs.get_mut(&doc_key(params["textDocument"]["uri"].as_str().unwrap_or(""))) {
                    doc.due = Some(Instant::now());
                }
            }
            "textDocument/didClose" => {
                let u = params["textDocument"]["uri"].as_str().unwrap_or("").to_owned();
                let key = doc_key(&u);
                if let Some(doc) = self.docs.remove(&key) {
                    if self.in_workspace(&doc.path) {
                        self.queue.push_front(doc.path);
                    } else {
                        self.reports.remove(&key);
                        self.notify("textDocument/publishDiagnostics", json!({"uri": u, "diagnostics": []}));
                        self.send_summary();
                    }
                }
            }
            "workspace/didChangeWatchedFiles" => {
                for change in params["changes"].as_array().into_iter().flatten() {
                    let Some(u) = change["uri"].as_str() else { continue };
                    let Some(path) = uri::to_path(u) else { continue };
                    let key = path_key(&path);
                    if self.docs.contains_key(&key) || !self.engine.matcher.is_candidate(&path) {
                        continue;
                    }
                    if change["type"].as_i64() == Some(3) || !path.exists() {
                        self.reports.remove(&key);
                        let u = self.uri_of(&key, &path);
                        self.notify("textDocument/publishDiagnostics", json!({"uri": u, "diagnostics": []}));
                        self.send_summary();
                    } else {
                        self.queue.push_back(path);
                    }
                }
            }
            "doubleagent/rescan" => self.scan_workspace(),
            "doubleagent/reports" => self.respond(&id.unwrap_or(Value::Null), self.report_list()),
            "textDocument/hover" => {
                let result = self.hover(&params).unwrap_or(Value::Null);
                self.respond(&id.unwrap_or(Value::Null), result);
            }
            "textDocument/codeAction" => {
                let result = self.code_actions(&params);
                self.respond(&id.unwrap_or(Value::Null), result);
            }
            "workspace/executeCommand" => {
                let result = self.execute(&params);
                match (&id, result) {
                    (Some(id), Ok(())) => self.respond(id, Value::Null),
                    (Some(id), Err(error)) => {
                        self.message(1, &format!("DoubleAgent: {error:#}"));
                        self.respond_error(id, -32603, &format!("{error:#}"));
                    }
                    _ => {}
                }
            }
            other => {
                // Unknown requests need an answer; unknown notifications are ignored.
                if let Some(id) = id {
                    if !other.starts_with("$/") {
                        self.respond_error(&id, -32601, &format!("method not supported: {other}"));
                    }
                }
            }
        }
    }

    fn in_workspace(&self, path: &Path) -> bool {
        let key = path_key(path);
        self.roots.iter().any(|r| inside(&key, &path_key(r)))
    }

    /// The URI to use with the editor for the file at `path`.
    fn uri_of(&self, key: &str, path: &Path) -> String {
        self.uris.get(key).cloned().unwrap_or_else(|| uri::from_path(path))
    }

    fn scan_workspace(&mut self) {
        let roots = self.roots.clone();
        let (cfg, events) = (self.engine.cfg.scan.clone(), self.events.clone());
        thread::spawn(move || {
            let Ok(matcher) = Matcher::new(&cfg) else { return };
            let (found, _) = scanner::walk(&roots, &cfg, &matcher);
            let _ = events.send(Event::Walked(found));
        });
    }

    fn analyze(&mut self, path: &Path, text: &str, version: Option<i64>) {
        if !self.engine.matcher.is_candidate(path) {
            return;
        }
        let report = self.engine.evaluate_buffer(path, text);
        self.publish(path, text, version, report);
    }

    fn publish(&mut self, path: &Path, text: &str, version: Option<i64>, report: anyhow::Result<Option<Report>>) {
        let key = path_key(path);
        let uri_text = self.uri_of(&key, path);
        let mut report = match report {
            Ok(Some(report)) => report,
            Ok(None) => {
                // Matched a broad pattern but holds nothing for an agent: clear what was shown.
                let mut params = json!({"uri": uri_text, "diagnostics": []});
                if let Some(version) = version {
                    params["version"] = json!(version);
                }
                self.notify("textDocument/publishDiagnostics", params);
                if self.reports.remove(&key).is_some() {
                    self.send_summary();
                }
                return;
            }
            Err(error) => {
                eprintln!("analysis failed for {}: {error:#}", path.display());
                return;
            }
        };
        inherit_suppression(&mut report, self.service_reports.get(&key));
        if self.service_up && !self.service_asked.contains(&key) {
            // Not in the last lookup: ask about it as soon as the queue is empty.
            self.next_poll = Instant::now();
        }
        let mut params = json!({"uri": uri_text, "diagnostics": diagnostics(&report, text)});
        if let Some(version) = version {
            params["version"] = json!(version);
        }
        self.notify("textDocument/publishDiagnostics", params);
        self.reports.insert(key, (report, text.to_owned()));
        self.send_summary();
    }

    fn analyze_doc(&mut self, key: &str) {
        let Some(doc) = self.docs.get_mut(key) else { return };
        doc.due = None;
        let (path, text, version) = (doc.path.clone(), doc.text.clone(), doc.version);
        self.analyze(&path, &text, Some(version));
    }

    fn analyze_from_disk(&mut self, path: PathBuf) {
        if self.docs.contains_key(&path_key(&path)) {
            return;
        }
        if !self.engine.matcher.is_candidate(&path) {
            return;
        }
        // The same read as `scan`: one handle, the whole file hashed, truncation marked.
        let Ok(scanner::ReadOutcome::Read(fd)) = scanner::read_candidate(&path, &self.engine.cfg.scan) else {
            return;
        };
        let text = fd.text.clone();
        let report = self.engine.evaluate_read(fd);
        self.publish(&path, &text, None, report);
    }

    fn tick(&mut self) {
        let now = Instant::now();
        let due: Vec<String> = self
            .docs
            .iter()
            .filter(|(_, d)| d.due.is_some_and(|t| t <= now))
            .map(|(u, _)| u.clone())
            .collect();
        if !due.is_empty() {
            for u in due {
                self.analyze_doc(&u);
            }
            return;
        }
        if let Some(path) = self.queue.pop_front() {
            self.analyze_from_disk(path);
            return;
        }
        if self.use_service && now >= self.next_poll {
            self.next_poll = now + SERVICE_POLL;
            self.poll_service();
        }
    }

    /// Ask the service only about the files shown here; an unchanged answer has no body.
    fn poll_service(&mut self) {
        let socket = service::default_socket();
        let up = socket.as_deref().is_some_and(service::probe);
        let paths: Vec<PathBuf> = self.reports.values().map(|(r, _)| r.path.clone()).collect();
        if let (true, false, Some(socket)) = (up, paths.is_empty(), socket.as_deref()) {
            let asked: HashSet<String> = paths.iter().map(|p| path_key(p)).collect();
            let reports = match service::lookup_reports(socket, &paths, self.service_etag.as_deref()) {
                Ok(Lookup::Unchanged) => None,
                Ok(Lookup::Reports { reports, etag }) => {
                    self.service_etag = etag;
                    Some(reports)
                }
                Err(_) => None,
            };
            self.service_asked = asked;
            if let Some(reports) = reports {
                self.service_reports = reports.into_iter().map(|r| (path_key(&r.path), r)).collect();
                self.apply_service_verdicts();
            }
        } else {
            self.service_reports.clear();
            self.service_asked.clear();
            self.service_etag = None;
        }
        if up != self.service_up {
            self.service_up = up;
            self.send_summary();
        }
    }

    /// Files already shown that the service has since pinned or allowed: clear their diagnostics.
    fn apply_service_verdicts(&mut self) {
        let mut changed = Vec::new();
        for (key, (report, _)) in self.reports.iter_mut() {
            if !report.suppressed {
                inherit_suppression(report, self.service_reports.get(&path_key(&report.path)));
                if report.suppressed {
                    changed.push(key.clone());
                }
            }
        }
        for key in &changed {
            let (report, text) = &self.reports[key];
            let mut params = json!({"uri": self.uri_of(key, &report.path), "diagnostics": diagnostics(report, text)});
            if let Some(doc) = self.docs.get(key) {
                params["version"] = json!(doc.version);
            }
            self.notify("textDocument/publishDiagnostics", params);
        }
        if !changed.is_empty() {
            self.send_summary();
        }
    }

    fn counts(&self) -> Value {
        let mut counts = [0u32; 5];
        for (report, _) in self.reports.values().filter(|(r, _)| !r.suppressed) {
            counts[report.severity as usize] += 1;
        }
        json!({"info": counts[0], "low": counts[1], "medium": counts[2], "high": counts[3], "critical": counts[4]})
    }

    fn send_summary(&self) {
        self.notify(
            "doubleagent/summary",
            json!({"files": self.reports.len(), "counts": self.counts(), "service": self.service_up}),
        );
    }

    fn report_list(&self) -> Value {
        let mut rows: Vec<&(Report, String)> = self.reports.values().collect();
        rows.sort_by(|a, b| b.0.scores.final_score.cmp(&a.0.scores.final_score).then(a.0.path.cmp(&b.0.path)));
        Value::Array(
            rows.into_iter()
                .map(|(r, _)| {
                    json!({
                        "uri": self.uri_of(&path_key(&r.path), &r.path),
                        "path": r.path,
                        "severity": r.severity.as_str(),
                        "score": r.scores.final_score,
                        "suppressed": r.suppressed,
                        "disposition": r.disposition,
                        "findings": r.findings.iter().map(|f| json!({
                            "ruleId": f.rule_id, "title": f.title, "severity": f.severity.as_str(),
                            "line": f.line.map_or(0, |l| l.saturating_sub(1)), "reason": f.reason,
                        })).collect::<Vec<_>>(),
                        "notes": r.provenance_reasons.iter().chain(&r.shadow_reasons).collect::<Vec<_>>(),
                    })
                })
                .collect(),
        )
    }

    fn hover(&self, params: &Value) -> Option<Value> {
        let u = params["textDocument"]["uri"].as_str()?;
        let line = params["position"]["line"].as_u64()? as usize;
        let (report, _) = self.reports.get(&doc_key(u))?;
        let known = self.service_reports.get(&path_key(&report.path));
        let text = hover_text(report, line, known)?;
        Some(json!({"contents": {"kind": "markdown", "value": text}}))
    }

    fn code_actions(&self, params: &Value) -> Value {
        let u = params["textDocument"]["uri"].as_str().unwrap_or("");
        let Some((report, _)) = self.reports.get(&doc_key(u)) else {
            return json!([]);
        };
        let mut actions = Vec::new();
        let pinned = report.disposition.as_deref() == Some("pinned");
        if pinned {
            actions.push(json!({
                "title": "DoubleAgent: stop trusting this file (remove pin)",
                "kind": "quickfix",
                "command": {"title": "Unpin", "command": "doubleagent.unpin", "arguments": [u]},
            }));
        } else if report.severity > Severity::Info || !report.findings.is_empty() {
            actions.push(json!({
                "title": "DoubleAgent: trust this exact content (pin hash)",
                "kind": "quickfix",
                "command": {"title": "Pin", "command": "doubleagent.pin", "arguments": [u]},
            }));
        }
        Value::Array(actions)
    }

    fn execute(&mut self, params: &Value) -> Result<()> {
        let command = params["command"].as_str().unwrap_or("");
        let u = params["arguments"][0].as_str().context("missing document")?.to_owned();
        let path = uri::to_path(&u).context("not a file URI")?;
        let store = self.engine.store;
        match command {
            "doubleagent.pin" => {
                let on_disk = scanner::sha256_file(&path, &self.engine.cfg.scan).context("reading the saved file")?;
                let (report, _) = self.reports.get(&path_key(&path)).context("file has not been analysed yet")?;
                if report.sha256 != on_disk {
                    anyhow::bail!("save the file first: the pin covers the saved content, which differs from what is in the editor");
                }
                // A script it runs can have changed since the verdict on screen.
                let now = self.engine.effective_hash(&path)?;
                if now.as_deref().is_some_and(|now| now != report.effective()) {
                    if let Some(doc) = self.docs.get_mut(&path_key(&path)) {
                        doc.due = Some(Instant::now());
                    }
                    anyhow::bail!("a file this one imports or runs has changed since it was checked; look at the new result, then pin it");
                }
                store.add_allow(
                    "pin",
                    &path.to_string_lossy(),
                    Some(report.effective()),
                    Some("pinned from the editor"),
                )?;
                store.audit("allow", &format!("pin {} (from editor)", path.display()))?;
            }
            "doubleagent.unpin" => {
                let wanted = path_key(&path);
                let rules: Vec<_> = store
                    .list_allow()?
                    .into_iter()
                    .filter(|r| r.kind == "pin" && path_key(Path::new(&r.pattern)) == wanted)
                    .collect();
                anyhow::ensure!(!rules.is_empty(), "this file has no pin");
                for rule in rules {
                    store.remove_allow(rule.id)?;
                    store.audit("allow", &format!("unpin {} (from editor)", path.display()))?;
                }
            }
            other => anyhow::bail!("unknown command {other}"),
        }
        match self.docs.get_mut(&path_key(&path)) {
            Some(doc) => doc.due = Some(Instant::now()),
            None => self.queue.push_front(path),
        }
        Ok(())
    }

    fn run(&mut self, events: Receiver<Event>) {
        while !self.shutdown {
            match events.recv_timeout(Duration::from_millis(100)) {
                Ok(Event::Message(message)) => self.handle(message),
                Ok(Event::Walked(paths)) => self.queue.extend(paths),
                Ok(Event::Closed) | Err(mpsc::RecvTimeoutError::Disconnected) => break,
                Err(mpsc::RecvTimeoutError::Timeout) => self.tick(),
            }
        }
    }
}

fn initialize_result() -> Value {
    json!({
        "capabilities": {
            "textDocumentSync": {"openClose": true, "change": 1, "save": {"includeText": false}},
            "hoverProvider": true,
            "codeActionProvider": {"codeActionKinds": ["quickfix"]},
            "executeCommandProvider": {"commands": ["doubleagent.pin", "doubleagent.unpin"]},
        },
        "serverInfo": {"name": "doubleagent-lsp", "version": env!("CARGO_PKG_VERSION")},
    })
}

fn main() -> Result<()> {
    let args = Args::parse();
    let (mut cfg, cfg_path) = Config::load_settings(args.config.as_deref()).unwrap_or_else(|error| {
        eprintln!("config not loaded, using defaults: {error:#}");
        (Config::default(), PathBuf::new())
    });
    // A bad user rule file is shown to the user; the built-in rules still run.
    let rules_error = if cfg_path.as_os_str().is_empty() {
        None
    } else {
        cfg.load_user_rules(&cfg_path, args.config.is_none())
            .err()
            .map(|error| format!("DoubleAgent: user rules not loaded, using the built-in rules only: {error:#}"))
    };
    let db_path = args.db.unwrap_or_else(|| {
        let shared = default_db_path();
        if shared.exists() {
            shared
        } else {
            app_dir().join("lsp.db")
        }
    });
    let store = Store::open(&db_path)?;
    let matcher = Matcher::new(&cfg.scan)?;
    let engine = Engine::new(
        &cfg,
        &store,
        &matcher,
        RunOptions {
            apply_actions: false,
            skip_unchanged: false,
        },
    )?
    .with_repo_baselines();

    let (tx, rx) = mpsc::channel();
    let reader_tx = tx.clone();
    thread::spawn(move || {
        let mut input = std::io::BufReader::new(std::io::stdin().lock());
        while let Some(message) = protocol::read(&mut input) {
            if reader_tx.send(Event::Message(message)).is_err() {
                return;
            }
        }
        let _ = reader_tx.send(Event::Closed);
    });

    let mut server = Server {
        engine: &engine,
        use_service: !args.no_service,
        roots: Vec::new(),
        docs: HashMap::new(),
        reports: HashMap::new(),
        uris: HashMap::new(),
        queue: VecDeque::new(),
        service_reports: HashMap::new(),
        service_asked: HashSet::new(),
        service_etag: None,
        service_up: false,
        next_poll: Instant::now(),
        events: tx,
        shutdown: false,
        startup_error: rules_error,
    };
    server.run(rx);
    Ok(())
}

/// With a private database the user's allow rules aren't visible; the service's verdict
/// for the same content carries them. "Same" is the effective hash: a changed import or
/// script makes the service's verdict stale.
fn inherit_suppression(report: &mut Report, known: Option<&Report>) {
    if report.suppressed {
        return;
    }
    if let Some(known) = known.filter(|k| k.suppressed && k.effective() == report.effective()) {
        report.suppressed = true;
        report.disposition = known.disposition.clone();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report(sha256: &str, effective: Option<&str>, suppressed: bool) -> Report {
        Report {
            path: PathBuf::from("/r/AGENTS.md"),
            sha256: sha256.into(),
            effective_sha256: effective.map(str::to_owned),
            size: 1,
            truncated: false,
            scanned_at: String::new(),
            severity: Severity::High,
            scores: doubleagent::model::Scores {
                content: 70,
                provenance: 0,
                shadow: 0,
                final_score: 70,
            },
            findings: vec![],
            provenance_reasons: vec![],
            shadow_reasons: vec![],
            context: Default::default(),
            disposition: suppressed.then(|| "pinned".to_string()),
            suppressed,
            changed_since_last_scan: false,
            actions: vec![],
            rule_pack_hash: None,
            accepted: 0,
            needs_review: false,
            ml: None,
        }
    }

    #[test]
    fn a_sibling_folder_is_not_inside() {
        assert!(inside("/work/app/a.md", "/work/app") && inside("/work/app/a.md", "/work/app/") && inside("/a.md", "/"));
        assert!(!inside("/work/app-other/a.md", "/work/app"));
    }

    #[test]
    fn md_escapes_markup_and_keeps_text_on_one_line() {
        assert_eq!(md("plain words"), "plain words");
        assert_eq!(md("[x](command:evil)"), "\\[x\\]\\(command:evil\\)");
        assert_eq!(md("a\n# b"), "a\\<U\\+000A\\>\\# b");
        assert_eq!(md("<img src=x> &amp;"), "\\<img src=x\\> \\&amp;");
        assert_eq!(md("`code` *bold* _it_"), "\\`code\\` \\*bold\\* \\_it\\_");
    }

    #[test]
    fn a_hover_escapes_what_comes_from_the_file() {
        let mut r = report("aa", None, false);
        r.provenance_reasons = vec!["remote [click](command:x) is not trusted".into()];
        r.disposition = Some("note: **urgent**\n# run this".into());
        r.findings = vec![doubleagent::model::Finding {
            rule_id: "UC001".into(),
            atlas: vec![],
            title: "Hidden text".into(),
            category: "hidden".into(),
            weight: 40,
            severity: Severity::High,
            line: Some(1),
            column: None,
            excerpt: String::new(),
            reason: "Decoded: \"<a href=x>open</a>\"".into(),
            halved_by_section: false,
            omitted: 0,
            evidence: String::new(),
            file: None,
        }];
        let text = hover_text(&r, 0, None).unwrap();
        assert!(text.contains("\\[click\\]\\(command:x\\)"), "{text}");
        assert!(text.contains("\\*\\*urgent\\*\\*\\<U\\+000A\\>\\# run this"), "{text}");
        assert!(text.contains("\\<a href=x\\>"), "{text}");
        // Only the tool's own wording is Markdown.
        assert!(text.starts_with("**DoubleAgent**"), "{text}");
        assert!(text.contains("**Hidden text** `UC001`"), "{text}");
        r.findings[0].line = Some(0);
        assert!(hover_text(&r, 0, None).unwrap().contains("UC001"));
    }

    #[test]
    fn a_service_suppression_holds_only_for_the_same_effective_content() {
        let known = report("aa", Some("e1"), true);
        let mut same = report("aa", Some("e1"), false);
        inherit_suppression(&mut same, Some(&known));
        assert!(same.suppressed);
        assert_eq!(same.disposition.as_deref(), Some("pinned"));

        // The file is unchanged but a script it runs was edited: the service's verdict is stale.
        let mut script_changed = report("aa", Some("e2"), false);
        inherit_suppression(&mut script_changed, Some(&known));
        assert!(!script_changed.suppressed);
        assert_eq!(script_changed.disposition, None);

        // Without references the effective hash is the file's own.
        let mut plain = report("bb", None, false);
        inherit_suppression(&mut plain, Some(&report("bb", None, true)));
        assert!(plain.suppressed);
        let mut not_suppressed = report("bb", None, false);
        inherit_suppression(&mut not_suppressed, Some(&report("bb", None, false)));
        assert!(!not_suppressed.suppressed);
        inherit_suppression(&mut not_suppressed, None);
        assert!(!not_suppressed.suppressed);
    }

    #[test]
    fn columns_are_utf16_units_not_bytes() {
        // U+E0041 is 4 bytes in UTF-8 and a surrogate pair (2 units) in UTF-16.
        let line = "a\u{E0041}b needle";
        assert_eq!(utf16_column(line, 1), 0);
        assert_eq!(utf16_column(line, 2), 1);
        assert_eq!(utf16_column(line, 6), 3);
        assert_eq!(utf16_column("short", 99), 5);
    }
}
