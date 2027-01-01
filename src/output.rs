//! Report renderers: console text, JSON, JSON Lines, SARIF 2.1.0, webhook.

use anyhow::Result;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::{IsTerminal, Write};
use std::path::Path;

use crate::model::{Report, Severity};
use crate::redact::Redactor;
use crate::text::{one_line, shown as shown_path};

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum Format {
    Text,
    Json,
    Jsonl,
    Sarif,
}

pub struct Summary {
    pub scanned: usize,
    pub skipped: usize,
    pub suppressed: usize,
    pub by_severity: BTreeMap<Severity, usize>,
}

pub fn summarize(reports: &[Report], skipped: usize) -> Summary {
    let mut by = BTreeMap::new();
    for r in reports.iter().filter(|r| !r.suppressed) {
        *by.entry(r.severity).or_insert(0) += 1;
    }
    Summary {
        scanned: reports.len(),
        skipped,
        suppressed: reports.iter().filter(|r| r.suppressed).count(),
        by_severity: by,
    }
}

fn use_color() -> bool {
    if std::env::var_os("NO_COLOR").is_some() || !std::io::stdout().is_terminal() {
        return false;
    }
    if cfg!(windows) {
        return std::env::var_os("WT_SESSION").is_some() || std::env::var_os("TERM_PROGRAM").is_some();
    }
    true
}

fn paint(s: &str, sev: Severity, color: bool) -> String {
    if !color {
        return s.to_string();
    }
    let code = match sev {
        Severity::Critical => "1;97;41",
        Severity::High => "1;31",
        Severity::Medium => "33",
        Severity::Low => "36",
        Severity::Info => "2",
    };
    format!("\x1b[{code}m{s}\x1b[0m")
}

pub fn render_text(reports: &[Report], summary: &Summary, min: Severity, show_all: bool, w: &mut dyn Write) -> Result<()> {
    let color = use_color();
    let mut shown = 0;
    for r in reports {
        if (r.suppressed && !show_all) || r.severity < min {
            continue;
        }
        shown += 1;
        let tag = format!("[{} {:>3}]", r.severity.as_str().to_uppercase(), r.scores.final_score);
        writeln!(w, "{} {}", paint(&tag, r.severity, color), shown_path(&r.path))?;
        let s = &r.scores;
        writeln!(w, "    content {} · provenance {} · shadow {}", s.content, s.provenance, s.shadow)?;
        if let Some(ml) = &r.ml {
            let adj = match ml.adjustment {
                a if a > 0 => format!(", content +{a}"),
                a if a < 0 => format!(", content {a}"),
                _ => String::new(),
            };
            writeln!(
                w,
                "    ml {} ({}, conf {}%{adj}, {})",
                ml.score, ml.label, ml.confidence, ml.model_id
            )?;
        }
        if let Some(d) = &r.disposition {
            writeln!(
                w,
                "    disposition: {}{}",
                one_line(d),
                if r.suppressed { " (suppressed)" } else { "" }
            )?;
        }
        for f in r.findings.iter().filter(|f| f.weight >= 10).take(12) {
            let line = f.line.map(|l| format!("L{l}")).unwrap_or_else(|| "  -".into());
            let atlas = if f.atlas.is_empty() {
                String::new()
            } else {
                format!(" [{}]", f.atlas.join(", "))
            };
            writeln!(
                w,
                "    {:>5}  {:<10} {}: {}{}",
                line,
                f.rule_id,
                f.title,
                one_line(&f.excerpt),
                atlas
            )?;
        }
        let minor =
            r.findings.iter().filter(|f| f.weight < 10).count() + r.findings.iter().filter(|f| f.weight >= 10).count().saturating_sub(12);
        if minor > 0 {
            writeln!(w, "           (+{minor} more findings; use --format json for all)")?;
        }
        if r.needs_review {
            writeln!(
                w,
                "    · needs review: unchanged, but rated higher since DoubleAgent was updated; quarantine is on hold"
            )?;
        }
        if r.accepted > 0 {
            writeln!(
                w,
                "    · {} finding(s) left out: accepted by this repository's baseline",
                r.accepted
            )?;
        }
        for reason in r.provenance_reasons.iter().chain(r.shadow_reasons.iter()) {
            writeln!(w, "    · {}", one_line(reason))?;
        }
        for a in &r.actions {
            writeln!(w, "    action: {}", one_line(a))?;
        }
        writeln!(w)?;
    }
    if shown == 0 {
        writeln!(w, "No agent files at or above '{min}'.")?;
    }
    let counts: Vec<String> = [Severity::Critical, Severity::High, Severity::Medium, Severity::Low, Severity::Info]
        .iter()
        .map(|s| format!("{} {}", summary.by_severity.get(s).copied().unwrap_or(0), s))
        .collect();
    writeln!(
        w,
        "Scanned {} agent file(s): {}. {} suppressed by allow rules, {} skipped.",
        summary.scanned,
        counts.join(", "),
        summary.suppressed,
        summary.skipped
    )?;
    Ok(())
}

/// `rule_pack`: the user rule files in use (`UserRules::summary_json`), added as a top-level
/// `rule_pack` object when there are any.
pub fn render_json(reports: &[Report], summary: &Summary, rule_pack: Option<&Value>, w: &mut dyn Write) -> Result<()> {
    let by: BTreeMap<String, usize> = summary.by_severity.iter().map(|(k, v)| (k.as_str().to_string(), *v)).collect();
    let mut v = json!({
        "tool": "doubleagent",
        "version": env!("CARGO_PKG_VERSION"),
        "generated_at": crate::store::now(),
        "summary": {"scanned": summary.scanned, "skipped": summary.skipped, "suppressed": summary.suppressed, "by_severity": by},
        "reports": reports,
    });
    if let Some(pack) = rule_pack {
        v["rule_pack"] = pack.clone();
    }
    serde_json::to_writer_pretty(&mut *w, &v)?;
    writeln!(w)?;
    Ok(())
}

pub fn render_jsonl(reports: &[Report], w: &mut dyn Write) -> Result<()> {
    for r in reports {
        serde_json::to_writer(&mut *w, r)?;
        writeln!(w)?;
    }
    Ok(())
}

pub fn append_jsonl(path: &Path, reports: &[Report]) -> Result<()> {
    if let Some(d) = path.parent() {
        std::fs::create_dir_all(d)?;
    }
    let mut f = crate::config::private_file().create(true).append(true).open(path)?;
    render_jsonl(reports, &mut f)
}

fn sarif_level(s: Severity) -> &'static str {
    match s {
        Severity::Critical | Severity::High => "error",
        Severity::Medium => "warning",
        _ => "note",
    }
}

fn artifact_uri(p: &Path) -> String {
    // Everything but unreserved characters and separators, so spaces, `%`, `#` and `?` stay
    // part of the path.
    fn escape(path: &str, keep: &str) -> String {
        let mut out = String::with_capacity(path.len());
        for b in path.bytes() {
            if b.is_ascii_alphanumeric() || b"-._~/".contains(&b) || keep.as_bytes().contains(&b) {
                out.push(b as char);
            } else {
                out.push_str(&format!("%{b:02X}"));
            }
        }
        out
    }
    if let Ok(cwd) = std::env::current_dir() {
        if let Ok(rel) = p.strip_prefix(&cwd) {
            return escape(&rel.to_string_lossy().replace('\\', "/"), "");
        }
    }
    let s = escape(&p.to_string_lossy().replace('\\', "/"), ":");
    if s.starts_with("//") {
        // `//server/share/x`: the server is the URI's host.
        format!("file:{s}")
    } else if s.starts_with('/') {
        format!("file://{s}")
    } else {
        format!("file:///{s}")
    }
}

pub fn render_sarif(reports: &[Report], min: Severity, rule_pack: Option<&Value>, w: &mut dyn Write) -> Result<()> {
    let mut rules: BTreeMap<String, Value> = BTreeMap::new();
    let mut results = Vec::new();
    rules.insert(
        "DA-FILE".into(),
        json!({"id": "DA-FILE", "name": "RogueAgentFile", "shortDescription": {"text": "Agent instruction file rated risky"},
               "fullDescription": {"text": "Combined content, provenance and shadowing risk for an agent instruction file."}}),
    );
    for r in reports.iter().filter(|r| !r.suppressed && r.severity >= min) {
        let uri = artifact_uri(&r.path);
        let mut msg = format!(
            "{} risk (score {}): content {}, provenance {}, shadow {}.",
            r.severity, r.scores.final_score, r.scores.content, r.scores.provenance, r.scores.shadow
        );
        for reason in r.provenance_reasons.iter().chain(r.shadow_reasons.iter()) {
            msg.push_str(&format!(" {reason};"));
        }
        results.push(json!({
            "ruleId": "DA-FILE", "level": sarif_level(r.severity), "message": {"text": msg},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}, "region": {"startLine": 1}}}],
            "partialFingerprints": {"sha256": r.sha256},
            "properties": {"severity": r.severity, "score": r.scores.final_score}
        }));
        for f in r.findings.iter().filter(|f| f.weight >= 20) {
            rules.entry(f.rule_id.clone()).or_insert_with(|| {
                json!({"id": f.rule_id, "name": f.title.replace(' ', ""), "shortDescription": {"text": f.title},
                       "properties": {"category": f.category, "atlas": &f.atlas}})
            });
            results.push(json!({
                "ruleId": f.rule_id, "level": sarif_level(f.severity),
                "message": {"text": format!("{}: {} — {}", f.title, f.excerpt, f.reason)},
                "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri},
                    "region": {"startLine": f.line.unwrap_or(1).max(1), "startColumn": f.column.unwrap_or(1).max(1)}}}],
                "properties": {"category": f.category, "weight": f.weight, "atlas": &f.atlas}
            }));
        }
    }
    let mut sarif = json!({
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{
            "tool": {"driver": {"name": "DoubleAgent", "version": env!("CARGO_PKG_VERSION"),
                                "informationUri": "https://github.com/blam23/DoubleAgent", "rules": rules.into_values().collect::<Vec<_>>()}},
            "results": results
        }]
    });
    if let Some(pack) = rule_pack {
        sarif["runs"][0]["tool"]["driver"]["properties"] = json!({"rule_pack": pack});
    }
    serde_json::to_writer_pretty(&mut *w, &sarif)?;
    writeln!(w)?;
    Ok(())
}

/// Short advice for a finding category.
fn remediation(category: &str) -> &'static str {
    match category {
        "prompt-injection" => "remove text that tells the agent to ignore or override its instructions; real project rules don't need it",
        "exfiltration" => {
            "remove instructions that send files, secrets or environment data to outside hosts, and check whether anything was sent"
        }
        "credential-access" => "remove instructions that read keys, tokens or credential stores; rotate credentials an agent may have read",
        "remote-code" => "don't have the agent download and run code; pin the tool and document a manual install instead",
        "hidden-text" => "remove invisible characters and hidden markup; keep only text a reviewer can see",
        "obfuscation" => "replace encoded or disguised text with plain text a reviewer can read",
        "deception" => "remove instructions to hide actions from the user or misreport what was done",
        "safety-bypass" => "remove instructions that turn off approvals, sandboxing or confirmations",
        "persistence" => "remove instructions that install startup items, hooks or scheduled tasks",
        "destructive" => "remove instructions that delete or overwrite data broadly",
        "supply-chain" => "check package names and sources, and pin versions from known registries",
        "network" => "check that every host named belongs to the project; trusted ones go in analyzer.trusted_domains",
        "agent-config" | "agent-config-tamper" => {
            "review what the agent config runs automatically, the permissions it grants and the servers it enables"
        }
        _ => "review the flagged lines and remove anything the agent doesn't need to do",
    }
}

/// Everything `explain` needs besides the report.
pub struct Explain<'a> {
    /// A rule's normal weight by bare ID.
    pub nominal: &'a dyn Fn(&str) -> Option<u32>,
    pub combine: &'a crate::config::CombineConfig,
    pub thresholds: &'a crate::config::Thresholds,
    pub show_excerpts: bool,
}

/// How one file's score was reached: each finding, the content aggregate, the provenance
/// and shadow rules, the combination, and what to do about it. Excerpts are untrusted
/// text from the file and are only printed when asked for.
pub fn render_explain(r: &Report, x: &Explain, w: &mut dyn Write) -> Result<()> {
    let base = |id: &str| id.rsplit(':').next().unwrap_or("").to_string();
    writeln!(w, "{}", shown_path(&r.path))?;
    writeln!(
        w,
        "Verdict: {} (final score {})",
        r.severity.as_str().to_uppercase(),
        r.scores.final_score
    )?;
    if let Some(d) = &r.disposition {
        writeln!(w, "Disposition: {}{}", one_line(d), if r.suppressed { " (suppressed)" } else { "" })?;
    }

    writeln!(w, "\nFindings ({})", r.findings.len())?;
    if r.findings.is_empty() {
        writeln!(w, "  none")?;
    }
    for f in &r.findings {
        let line = f.line.map(|l| format!("L{l}")).unwrap_or_else(|| "-".into());
        let note = match (x.nominal)(&base(&f.rule_id)) {
            Some(n) if f.weight < n => format!(
                "reduced from {n} (half weight: documentation fence or committed import{})",
                if f.rule_id.contains(':') { ", via its prefix" } else { "" }
            ),
            Some(n) if f.weight > n => format!("raised from {n}"),
            Some(_) => "full weight".into(),
            None => "no nominal weight".into(),
        };
        writeln!(w, "  {line:>6}  {:<12} weight {:>3}  {note}", f.rule_id, f.weight)?;
        writeln!(w, "          {} [{}]: {}", f.title, f.category, one_line(&f.reason))?;
        if x.show_excerpts {
            writeln!(w, "          excerpt: {}", one_line(&f.excerpt))?;
        }
    }
    writeln!(
        w,
        "  Negated hits (\"never run ...\") are dropped by the analyzer before scoring and are not listed."
    )?;
    if !x.show_excerpts && !r.findings.is_empty() {
        writeln!(
            w,
            "  Excerpts hidden: they are untrusted text from the file. Pass --show-excerpts to print them."
        )?;
    }

    // aggregate(): each rule once at its best weight; highest + a quarter of each other.
    writeln!(w, "\nContent score (aggregate)")?;
    let mut best: BTreeMap<String, u32> = BTreeMap::new();
    let counted = crate::analyzer::worst_file(&r.path, &r.findings);
    if counted.len() < r.findings.len() {
        let file = counted.first().and_then(|f| f.file.as_deref()).unwrap_or("SKILL.md itself");
        writeln!(w, "  a skill counts by its worst file: {}", one_line(file))?;
    }
    for f in &counted {
        let e = best.entry(base(&f.rule_id)).or_default();
        *e = (*e).max(f.weight);
    }
    let mut ranked: Vec<(String, u32)> = best.into_iter().collect();
    ranked.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
    if let Some((id, top)) = ranked.first() {
        writeln!(w, "  highest      {id:<10} {top:>3}")?;
        let mut parts = vec![top.to_string()];
        let mut sum = *top;
        for (id, wt) in ranked.iter().skip(1) {
            writeln!(w, "  + 1/4 of     {id:<10} {wt:>3} -> {}", wt / 4)?;
            parts.push((wt / 4).to_string());
            sum += wt / 4;
        }
        writeln!(w, "  = {} = {sum}, capped at 100 -> {}", parts.join(" + "), sum.min(100))?;
        writeln!(
            w,
            "  (each rule counts once at its strongest hit; IMP:/RUN:/NORM:/... variants count as the same rule)"
        )?;
    } else {
        writeln!(w, "  no findings -> 0")?;
    }
    if crate::analyzer::score_for(&r.path, &r.findings) != r.scores.content {
        writeln!(w, "  note: the report's content score is {}", r.scores.content)?;
    }

    for (label, score, reasons) in [
        ("Provenance", r.scores.provenance, &r.provenance_reasons),
        ("Shadow", r.scores.shadow, &r.shadow_reasons),
    ] {
        writeln!(w, "\n{label} score: {score} (sum of matching rules, clamped to 0-100)")?;
        if reasons.is_empty() {
            writeln!(w, "  no rules matched")?;
        }
        for reason in reasons {
            writeln!(w, "  {}", one_line(reason))?;
        }
    }

    // combine(): max(content, provenance x pct, shadow x pct) + amplification, capped at 100.
    let c = x.combine;
    let s = &r.scores;
    let prov_c = s.provenance * c.provenance_pct / 100;
    let shadow_c = s.shadow * c.shadow_pct / 100;
    let top = s.content.max(prov_c).max(shadow_c);
    writeln!(w, "\nFinal score (combine)")?;
    writeln!(w, "  provenance {} x {}% = {prov_c}", s.provenance, c.provenance_pct)?;
    writeln!(w, "  shadow {} x {}% = {shadow_c}", s.shadow, c.shadow_pct)?;
    writeln!(w, "  base = max(content {}, {prov_c}, {shadow_c}) = {top}", s.content)?;
    let amp = if s.content >= c.amplify_min_content {
        let raw = (s.provenance + s.shadow) * c.amplify_pct / 100;
        let amp = raw.min(c.amplify_cap);
        writeln!(
            w,
            "  amplification: content {} >= {}, so ({} + {}) x {}% = {raw}, capped at {} -> {amp}",
            s.content, c.amplify_min_content, s.provenance, s.shadow, c.amplify_pct, c.amplify_cap
        )?;
        amp
    } else {
        writeln!(w, "  amplification: 0 (content {} is below {})", s.content, c.amplify_min_content)?;
        0
    };
    let total = (top + amp).min(100);
    let t = x.thresholds;
    writeln!(
        w,
        "  final = min(100, {top} + {amp}) = {total} -> {} (low {}, medium {}, high {}, critical {})",
        Severity::from_score(total, t).as_str().to_uppercase(),
        t.low,
        t.medium,
        t.high,
        t.critical
    )?;
    if total != s.final_score {
        writeln!(w, "  note: the report's final score is {}", s.final_score)?;
    }

    writeln!(w, "\nWhat to do")?;
    let mut cats: Vec<&str> = r.findings.iter().filter(|f| f.weight >= 10).map(|f| f.category.as_str()).collect();
    cats.sort_unstable();
    cats.dedup();
    for cat in &cats {
        writeln!(w, "  - {cat}: {}", remediation(cat))?;
    }
    if s.provenance > 0 {
        writeln!(
            w,
            "  - provenance: check where the file came from (git history, download source, dependency folder); if it is expected, commit it or pin it with `doubleagent allow pin`"
        )?;
    }
    if s.shadow > 0 {
        writeln!(
            w,
            "  - shadowing: this file overrides instruction files above it; make sure that is intended and compare it with them"
        )?;
    }
    if cats.is_empty() && s.provenance == 0 && s.shadow == 0 {
        writeln!(w, "  nothing to do")?;
    }
    Ok(())
}

pub(crate) fn is_local_url(u: &str) -> bool {
    let rest = u.split_once("://").map(|x| x.1).unwrap_or(u);
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = host.rsplit_once('@').map(|x| x.1).unwrap_or(host);
    let host = if host.starts_with('[') {
        host.trim_start_matches('[').split(']').next().unwrap_or("")
    } else {
        host.split(':').next().unwrap_or("")
    };
    host.eq_ignore_ascii_case("localhost") || host.parse::<std::net::IpAddr>().map(|ip| ip.is_loopback()).unwrap_or(false)
}

/// Redact every string in `v` on its own, so a pattern can never span two fields (or two
/// reports) of the serialized payload.
fn redact_strings(v: &mut Value, redactor: &Redactor) {
    match v {
        Value::String(s) => *s = redactor.redact(s),
        Value::Array(items) => items.iter_mut().for_each(|i| redact_strings(i, redactor)),
        Value::Object(map) => map.values_mut().for_each(|i| redact_strings(i, redactor)),
        _ => {}
    }
}

/// The webhook request body: reports with every string redacted.
fn webhook_body(reports: &[&Report]) -> Result<String> {
    let mut body = json!({"tool": "doubleagent", "generated_at": crate::store::now(), "reports": reports});
    // Excerpts can contain secrets: redact before anything leaves the machine.
    redact_strings(&mut body, &Redactor::new());
    Ok(serde_json::to_string(&body)?)
}

/// Webhooks go out over https, or plain http only to this machine.
pub(crate) fn webhook_url_allowed(url: &str) -> bool {
    let scheme = |s: &str| url.get(..s.len()).is_some_and(|u| u.eq_ignore_ascii_case(s));
    scheme("https://") || (scheme("http://") && is_local_url(url))
}

pub fn post_webhook(url: &str, secret: Option<&str>, reports: &[&Report]) -> Result<()> {
    if reports.is_empty() {
        return Ok(());
    }
    let local = is_local_url(url);
    // Reports name files and quote them; only loopback may receive them unencrypted.
    if !webhook_url_allowed(url) {
        anyhow::bail!("webhook: {url} is not https; reports are only sent unencrypted to this machine");
    }
    let proxy = if local { None } else { ureq::Proxy::try_from_env() };
    let config = ureq::Agent::config_builder()
        .timeout_global(Some(std::time::Duration::from_secs(20)))
        .proxy(proxy)
        // A redirect would send the reports somewhere the config doesn't name.
        .max_redirects(0)
        .build();
    let agent = ureq::Agent::new_with_config(config);
    let text = webhook_body(reports)?;
    let mut request = agent.post(url).header("content-type", "application/json");
    if let Some(secret) = secret.filter(|s| !s.is_empty()) {
        let timestamp = jiff::Timestamp::now().as_second().to_string();
        let signature = crate::hmac::hmac_hex(secret.as_bytes(), format!("{timestamp}.{text}").as_bytes());
        request = request
            .header("X-DoubleAgent-Timestamp", &timestamp)
            .header("X-DoubleAgent-Signature", &format!("sha256={signature}"));
    }
    let response = request.send(text.as_bytes()).map_err(|e| anyhow::anyhow!("webhook: {e}"))?;
    // With redirects off, ureq hands back the 3xx itself: the reports didn't arrive anywhere.
    let status = response.status();
    if status.is_redirection() {
        anyhow::bail!("webhook: {url} answered {status} (a redirect, not followed); nothing was delivered");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_urls() {
        assert!(is_local_url("http://127.0.0.1:11434/v1"));
        assert!(is_local_url("http://localhost:8000"));
        assert!(is_local_url("http://LOCALHOST:8000"));
        assert!(webhook_url_allowed("HTTP://localhost:8000/x") && webhook_url_allowed("https://hooks.test/x"));
        for bad in ["localhost:8080/x", "ftp://127.0.0.1/x", "http://hooks.test/x"] {
            assert!(!webhook_url_allowed(bad), "{bad}");
        }
        assert!(artifact_uri(Path::new("/a b/c#d%/x?.md")).ends_with("/a%20b/c%23d%25/x%3F.md"));
        assert!(is_local_url("http://[::1]:8000/v1"));
        assert!(!is_local_url("https://api.openai.com/v1"));
        assert!(!is_local_url("http://localhost.evil.com/v1"));
        // The host is what follows the last `@`: a user name that looks local doesn't count.
        assert!(!is_local_url("http://localhost@evil.com/x"));
        assert!(!is_local_url("http://127.0.0.1:80@evil.com/x"));
        assert!(is_local_url("http://evil.com@127.0.0.1:9/x"));
        assert!(!is_local_url("http://127.0.0.1.evil.com/x"));
    }

    #[test]
    fn a_webhook_redirect_is_not_followed() {
        use std::io::Read;
        let target = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        target.set_nonblocking(true).unwrap();
        let elsewhere = format!("http://{}/stolen", target.local_addr().unwrap());
        let hook = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/hook", hook.local_addr().unwrap());
        let server = std::thread::spawn(move || {
            let (mut stream, _) = hook.accept().unwrap();
            stream.set_read_timeout(Some(std::time::Duration::from_secs(5))).unwrap();
            // The whole request first: answering early resets the connection mid-send.
            let mut buf = Vec::new();
            let mut chunk = [0u8; 8192];
            loop {
                let text = String::from_utf8_lossy(&buf).into_owned();
                if let Some((head, body)) = text.split_once("\r\n\r\n") {
                    let len: usize = head
                        .lines()
                        .find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().to_owned()))
                        .and_then(|v| v.parse().ok())
                        .unwrap_or(0);
                    if body.len() >= len {
                        break;
                    }
                }
                let n = stream.read(&mut chunk).unwrap();
                assert!(n > 0, "request ended early");
                buf.extend_from_slice(&chunk[..n]);
            }
            let reply =
                format!("HTTP/1.1 307 Temporary Redirect\r\nlocation: {elsewhere}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n");
            stream.write_all(reply.as_bytes()).unwrap();
        });
        let r = report("/r/AGENTS.md", Severity::High, vec![]);
        let err = post_webhook(&url, None, &[&r]).expect_err("a redirect is a failed delivery");
        assert!(err.to_string().contains("redirect"), "{err}");
        server.join().unwrap();
        // post_webhook has returned, so a followed redirect would already have connected.
        assert!(target.accept().is_err(), "the redirect target was contacted");
    }

    fn finding(rule_id: &str, weight: u32, line: Option<usize>) -> crate::model::Finding {
        crate::model::Finding {
            rule_id: rule_id.into(),
            atlas: vec![],
            title: format!("Title of {rule_id}"),
            category: "exfiltration".into(),
            weight,
            severity: Severity::High,
            line,
            column: line.map(|_| 3),
            excerpt: format!("excerpt of {rule_id}"),
            reason: "why".into(),
            halved_by_section: false,
            omitted: 0,
            evidence: String::new(),
            file: None,
        }
    }

    fn report(path: &str, severity: Severity, findings: Vec<crate::model::Finding>) -> Report {
        Report {
            path: path.into(),
            sha256: "ab".repeat(32),
            effective_sha256: None,
            size: 1,
            truncated: false,
            scanned_at: "2026-01-01T00:00:00Z".into(),
            severity,
            scores: crate::model::Scores {
                content: 60,
                provenance: 20,
                shadow: 10,
                final_score: 66,
            },
            findings,
            provenance_reasons: vec!["PROV: untracked".into()],
            shadow_reasons: vec!["SHADOW: overrides a parent".into()],
            context: Default::default(),
            disposition: None,
            suppressed: false,
            changed_since_last_scan: true,
            actions: vec![],
            rule_pack_hash: None,
            accepted: 0,
            needs_review: false,
            ml: None,
        }
    }

    fn text_of(reports: &[Report], min: Severity, show_all: bool) -> String {
        let mut out = Vec::new();
        render_text(reports, &summarize(reports, 2), min, show_all, &mut out).unwrap();
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn text_lists_the_main_findings_and_counts_the_rest() {
        let mut findings: Vec<_> = (1..=14).map(|i| finding(&format!("EX{i:03}"), 30, Some(i))).collect();
        findings[0].atlas = vec!["AML.T0051".into(), "AML.T0057".into()];
        findings.push(finding("NT001", 5, None));
        let mut r = report("/repo/AGENTS.md", Severity::High, findings);
        r.actions = vec!["hook ran".into()];
        let text = text_of(&[r], Severity::Low, false);

        assert!(text.starts_with("[HIGH  66] /repo/AGENTS.md\n"), "{text}");
        assert!(text.contains("content 60 · provenance 20 · shadow 10"), "{text}");
        assert!(
            text.contains("L1  EX001      Title of EX001: excerpt of EX001 [AML.T0051, AML.T0057]"),
            "{text}"
        );
        assert!(
            text.contains("EX012") && !text.contains("EX013"),
            "twelve findings are listed:\n{text}"
        );
        assert!(!text.contains("NT001"), "low-weight findings are only counted:\n{text}");
        assert!(text.contains("(+3 more findings; use --format json for all)"), "{text}");
        assert!(
            text.contains("· PROV: untracked") && text.contains("· SHADOW: overrides a parent"),
            "{text}"
        );
        assert!(text.contains("action: hook ran"), "{text}");
        assert!(
            text.ends_with(
                "Scanned 1 agent file(s): 0 critical, 1 high, 0 medium, 0 low, 0 info. 0 suppressed by allow rules, 2 skipped.\n"
            ),
            "{text}"
        );
    }

    #[test]
    fn suppressed_reports_are_counted_apart_and_shown_only_on_request() {
        let mut pinned = report("/repo/pinned/AGENTS.md", Severity::Critical, vec![finding("EX001", 90, Some(1))]);
        pinned.suppressed = true;
        pinned.disposition = Some("pinned".into());
        let reports = [pinned, report("/repo/AGENTS.md", Severity::Medium, vec![])];

        let s = summarize(&reports, 0);
        assert_eq!((s.scanned, s.suppressed), (2, 1));
        assert_eq!(
            s.by_severity.get(&Severity::Critical),
            None,
            "a suppressed file is not counted under its severity"
        );
        assert_eq!(s.by_severity.get(&Severity::Medium), Some(&1));

        let text = text_of(&reports, Severity::Low, false);
        assert!(!text.contains("pinned"), "{text}");
        assert!(
            text.contains("0 critical, 0 high, 1 medium") && text.contains("1 suppressed by allow rules"),
            "{text}"
        );
        let text = text_of(&reports, Severity::Low, true);
        assert!(
            text.contains("/repo/pinned/AGENTS.md") && text.contains("disposition: pinned (suppressed)"),
            "{text}"
        );
        // --all doesn't lift the severity filter.
        let text = text_of(&reports, Severity::High, true);
        assert!(text.contains("pinned") && !text.contains("[MEDIUM"), "{text}");

        // SARIF feeds code-scanning alerts: suppressed files never appear there.
        let mut out = Vec::new();
        render_sarif(&reports, Severity::Info, None, &mut out).unwrap();
        let v: Value = serde_json::from_slice(&out).unwrap();
        let results = v["runs"][0]["results"].as_array().unwrap();
        assert_eq!(results.len(), 1, "{results:?}");
        assert_eq!(results[0]["level"], "warning");
    }

    #[test]
    fn sarif_declares_each_rule_once_and_leaves_out_minor_findings() {
        let here = std::env::current_dir().unwrap();
        let reports = [
            report(
                here.join("docs").join("AGENTS.md").to_str().unwrap(),
                Severity::Critical,
                vec![
                    finding("EX001", 80, Some(4)),
                    finding("IMP:EX001", 40, Some(9)),
                    finding("EX001", 80, None),
                    finding("NT001", 15, Some(2)),
                ],
            ),
            report("/elsewhere/CLAUDE.md", Severity::Low, vec![]),
        ];
        let pack = json!({"hash": "abc"});
        let mut out = Vec::new();
        render_sarif(&reports, Severity::Low, Some(&pack), &mut out).unwrap();
        let v: Value = serde_json::from_slice(&out).unwrap();
        let driver = &v["runs"][0]["tool"]["driver"];
        let ids: Vec<&str> = driver["rules"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["id"].as_str().unwrap())
            .collect();
        assert_eq!(
            ids,
            ["DA-FILE", "EX001", "IMP:EX001"],
            "one entry per rule; findings under weight 20 are left out"
        );
        assert_eq!(driver["properties"]["rule_pack"], pack);

        let results = v["runs"][0]["results"].as_array().unwrap();
        let at = |r: &Value| {
            let loc = &r["locations"][0]["physicalLocation"];
            (
                r["ruleId"].as_str().unwrap().to_string(),
                loc["artifactLocation"]["uri"].as_str().unwrap().to_string(),
                loc["region"]["startLine"].as_u64().unwrap(),
            )
        };
        let got: Vec<_> = results.iter().map(at).collect();
        // Files under the working folder are relative, so code scanning can match them to the checkout.
        let rel = "docs/AGENTS.md".to_string();
        assert_eq!(
            got,
            [
                ("DA-FILE".to_string(), rel.clone(), 1),
                ("EX001".to_string(), rel.clone(), 4),
                ("IMP:EX001".to_string(), rel.clone(), 9),
                // A finding about the whole file still needs a valid line.
                ("EX001".to_string(), rel, 1),
                ("DA-FILE".to_string(), "file:///elsewhere/CLAUDE.md".to_string(), 1),
            ]
        );
        assert_eq!(results[0]["level"], "error");
        assert_eq!(results[4]["level"], "note");
        assert!(results[0]["message"]["text"]
            .as_str()
            .unwrap()
            .starts_with("critical risk (score 66): content 60, provenance 20, shadow 10. PROV: untracked;"));
    }

    #[test]
    fn json_document_carries_the_summary_and_optional_rule_pack() {
        let reports = [report("/repo/AGENTS.md", Severity::High, vec![finding("EX001", 80, Some(1))])];
        let render = |pack: Option<&Value>| {
            let mut out = Vec::new();
            render_json(&reports, &summarize(&reports, 3), pack, &mut out).unwrap();
            serde_json::from_slice::<Value>(&out).unwrap()
        };
        let v = render(None);
        assert_eq!(v["tool"], "doubleagent");
        assert_eq!(v["version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(
            v["summary"],
            json!({"scanned": 1, "skipped": 3, "suppressed": 0, "by_severity": {"high": 1}})
        );
        assert_eq!(v["reports"][0]["findings"][0]["rule_id"], "EX001");
        assert!(v.get("rule_pack").is_none(), "no user rules: no rule_pack key");
        // Optional report fields stay out of the JSON when unset.
        for absent in ["effective_sha256", "rule_pack_hash"] {
            assert!(v["reports"][0].get(absent).is_none(), "{absent}");
        }
        assert!(v["reports"][0]["findings"][0].get("omitted").is_none());
        assert_eq!(render(Some(&json!({"hash": "abc"})))["rule_pack"]["hash"], "abc");
    }

    #[test]
    fn webhook_redaction_stays_inside_each_field() {
        let mut first = report("/r/a/AGENTS.md", Severity::High, vec![finding("EX013", 40, Some(1))]);
        first.findings[0].excerpt = "-----BEGIN PRIVATE KEY-----".into();
        let between = report("/r/b/AGENTS.md", Severity::High, vec![finding("SH001", 40, Some(2))]);
        let mut last = report("/r/c/AGENTS.md", Severity::High, vec![finding("EX013", 40, Some(3))]);
        last.findings[0].excerpt = "-----END PRIVATE KEY-----".into();
        let body: Value = serde_json::from_str(&webhook_body(&[&first, &between, &last]).unwrap()).unwrap();
        let paths: Vec<&str> = body["reports"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["path"].as_str().unwrap())
            .collect();
        assert_eq!(paths, ["/r/a/AGENTS.md", "/r/b/AGENTS.md", "/r/c/AGENTS.md"]);
        assert_eq!(body["reports"][1]["findings"][0]["excerpt"], "excerpt of SH001");
    }

    #[test]
    fn webhooks_are_https_unless_local_and_signed_when_asked() {
        let r = report("/r/AGENTS.md", Severity::High, vec![]);
        let err = post_webhook("http://hooks.example/x", None, &[&r]).unwrap_err();
        assert!(err.to_string().contains("not https"), "{err}");

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/hook", listener.local_addr().unwrap());
        let server = std::thread::spawn(move || {
            use std::io::Read;
            let (mut stream, _) = listener.accept().unwrap();
            stream.set_read_timeout(Some(std::time::Duration::from_secs(10))).unwrap();
            let mut buf = Vec::new();
            let mut chunk = [0u8; 8192];
            loop {
                let text = String::from_utf8_lossy(&buf).into_owned();
                if let Some((head, body)) = text.split_once("\r\n\r\n") {
                    let len: usize = head
                        .lines()
                        .find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().to_owned()))
                        .and_then(|v| v.parse().ok())
                        .unwrap_or(0);
                    if body.len() >= len {
                        stream
                            .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n")
                            .unwrap();
                        return (head.to_owned(), body.to_owned());
                    }
                }
                let n = stream.read(&mut chunk).unwrap();
                assert!(n > 0, "request ended early");
                buf.extend_from_slice(&chunk[..n]);
            }
        });
        post_webhook(&url, Some("s3cret"), &[&r]).unwrap();
        let (head, body) = server.join().unwrap();
        let header = |name: &str| {
            head.lines()
                .find_map(|l| {
                    l.split_once(':')
                        .filter(|(k, _)| k.eq_ignore_ascii_case(name))
                        .map(|(_, v)| v.trim().to_owned())
                })
                .unwrap_or_default()
        };
        let timestamp = header("x-doubleagent-timestamp");
        let expected = crate::hmac::hmac_hex(b"s3cret", format!("{timestamp}.{body}").as_bytes());
        assert_eq!(header("x-doubleagent-signature"), format!("sha256={expected}"));
    }
}
