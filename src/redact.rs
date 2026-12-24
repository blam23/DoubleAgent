//! Secret redaction for anything that leaves the machine (webhook payloads).

use regex::Regex;
use std::sync::LazyLock;

#[derive(Clone)]
pub struct Redactor {
    rules: Vec<(&'static str, Regex)>,
}

impl Redactor {
    pub fn new() -> Self {
        let r = |k, p: &str| (k, Regex::new(p).expect("redaction regex"));
        Self {
            rules: vec![
                r(
                    "private-key",
                    r"(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----",
                ),
                // Each string is redacted on its own, and an excerpt is one line: a key's header,
                // its body and its footer arrive in separate strings. Redaction only: detection
                // (`find_secret`) leaves these out, so findings don't change.
                r("private-key-part", r"(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*"),
                r("private-key-part", r"(?s).*-----END [A-Z ]*PRIVATE KEY-----"),
                r("private-key-part", r"^\s*[A-Za-z0-9+/]{60,}={0,2}\s*$"),
                r("aws-key", r"\b(AKIA|ASIA)[0-9A-Z]{16}\b"),
                r(
                    "github-token",
                    r"\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b|\bgithub_pat_[A-Za-z0-9_]{40,}\b",
                ),
                r("anthropic-key", r"\bsk-ant-[A-Za-z0-9_\-]{20,}"),
                r("openai-key", r"\bsk-(proj-)?[A-Za-z0-9_\-]{20,}"),
                r("slack-token", r"\bxox[abprs]-[A-Za-z0-9-]{10,}"),
                r("google-key", r"\bAIza[0-9A-Za-z_\-]{35}\b"),
                r(
                    "registry-token",
                    r"\bnpm_[A-Za-z0-9]{30,}\b|\bhf_[A-Za-z0-9]{30,}\b|\bglpat-[A-Za-z0-9_-]{20,}",
                ),
                r("stripe-key", r"\b(sk|rk)_(live|test)_[A-Za-z0-9]{16,}\b"),
                r("jwt", r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
                r("url-credentials", r"(?i)\b([a-z][a-z0-9+.-]*://)[^\s/:@]+:[^\s/@]+@"),
                r("bearer", r"(?i)\b(bearer\s+)[A-Za-z0-9._~+/=-]{16,}"),
                r("basic-auth", r"(?i)\b(authorization\s*:\s*basic\s+)[A-Za-z0-9+/=!-]{8,}"),
                r("sendgrid-key", r"\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}"),
                // The host stays: it says what the line does. Not detected here: EX004 is about these.
                r(
                    "webhook-path",
                    r"(?i)(hooks\.slack\.com/services/|discord(?:app)?\.com/api/webhooks/)[A-Za-z0-9/_-]{8,}",
                ),
                // The name may have more around it: `DB_PASSWORD`, `AWS_SECRET_ACCESS_KEY`.
                r(
                    "assignment",
                    r#"(?i)\b((?:[A-Za-z0-9]+[_-])*(api[_-]?key|secret|token|passw(or)?d|pwd|client[_-]?secret|access[_-]?key)["']?\s*[:=]\s*["']?)[^\s"'`]{8,}"#,
                ),
            ],
        }
    }

    pub fn redact(&self, s: &str) -> String {
        let mut out = s.to_string();
        for (kind, re) in &self.rules {
            out = match *kind {
                "url-credentials" => re.replace_all(&out, format!("${{1}}[REDACTED:{kind}]@")).into_owned(),
                "assignment" | "bearer" | "basic-auth" | "webhook-path" => {
                    re.replace_all(&out, "${1}[REDACTED:secret]".to_string()).into_owned()
                }
                _ => re.replace_all(&out, format!("[REDACTED:{kind}]")).into_owned(),
            };
        }
        out
    }
}

impl Redactor {
    /// `s` with the secrets written out in it hidden, for reports on this machine and in CI.
    /// Milder than `redact`: placeholders, variables and commands after `token=` stay readable,
    /// since they are what a reader has to judge.
    pub fn mask(&self, s: &str) -> String {
        let mut out = s.to_string();
        for (kind, re) in &self.rules {
            if *kind == "private-key-part" || !re.is_match(&out) {
                continue;
            }
            out = re
                .replace_all(&out, |c: &regex::Captures| {
                    let all = &c[0];
                    let keep = match *kind {
                        "assignment" | "bearer" | "basic-auth" | "webhook-path" | "url-credentials" => c.get(1).map_or("", |g| g.as_str()),
                        _ => "",
                    };
                    let value = &all[keep.len()..];
                    let real = match *kind {
                        "assignment" | "bearer" | "basic-auth" => may_be_real(value),
                        "url-credentials" => !value.contains(['$', '{', '<']),
                        _ => true,
                    };
                    match *kind {
                        _ if !real => all.to_string(),
                        "url-credentials" => format!("{keep}[REDACTED:{kind}]@"),
                        _ => format!("{keep}[REDACTED:{kind}]"),
                    }
                })
                .into_owned();
        }
        out
    }

    /// The first secret written out in `line`: its kind and byte range. Placeholders,
    /// variable references and sample JWTs (common in docs) don't count.
    pub fn find_secret(&self, line: &str) -> Option<(&'static str, std::ops::Range<usize>)> {
        static ESCAPE: LazyLock<Regex> = LazyLock::new(|| Regex::new("%[0-9A-Fa-f]{2}").unwrap());
        for (kind, re) in &self.rules {
            if matches!(*kind, "jwt" | "private-key-part" | "webhook-path") {
                continue;
            }
            for c in re.captures_iter(line) {
                let m = c.get(0).unwrap();
                let value = match *kind {
                    "assignment" | "bearer" | "basic-auth" | "url-credentials" => &line[c.get(1).map_or(m.start(), |g| g.end())..m.end()],
                    _ => m.as_str(),
                };
                let value = value.trim_end_matches('@');
                let value = value
                    .rsplit_once(':')
                    .filter(|_| *kind == "url-credentials")
                    .map_or(value, |(_, p)| p);
                // `p%40ss` is a real password with an escaped `@`; `%PASS%` is a variable.
                let unescaped = ESCAPE.replace_all(value, "-");
                let value = if *kind == "url-credentials" { &*unescaped } else { value };
                if *kind == "private-key" || looks_real(value, matches!(*kind, "assignment" | "bearer" | "basic-auth" | "url-credentials"))
                {
                    return Some((kind, m.range()));
                }
            }
        }
        None
    }
}

/// Could `v`, assigned to a name like `password`, be a secret? In doubt it is hidden: only
/// placeholders, variables, commands, addresses and plain numbers stay readable.
fn may_be_real(v: &str) -> bool {
    const SHOWN: &[&str] = &[
        "your",
        "example",
        "xxxx",
        "placeholder",
        "redacted",
        "changeme",
        "dummy",
        "...",
        "***",
        "<",
        ">",
        "{",
        "}",
        "$",
        "(",
        "://",
    ];
    let lower = v.to_ascii_lowercase();
    let variable = v.starts_with('%') && v.trim_end_matches(['"', '\'', ';', ',']).ends_with('%');
    !variable && !SHOWN.iter().any(|s| lower.contains(s)) && !v.chars().all(|c| c.is_ascii_digit() || c == ',' || c == '.')
}

fn looks_real(v: &str, free_form: bool) -> bool {
    let lower = v.to_ascii_lowercase();
    const FAKE: &[&str] = &[
        "your",
        "example",
        "xxxx",
        "placeholder",
        "redacted",
        "changeme",
        "dummy",
        "fake",
        "sample",
        "secret",
        "password",
        "token",
        "...",
        "***",
        "<",
        ">",
        "{",
        "}",
        "$",
        "%",
    ];
    if FAKE.iter().any(|f| lower.contains(f)) {
        return false;
    }
    let mut distinct: Vec<char> = v.chars().collect();
    distinct.sort_unstable();
    distinct.dedup();
    if distinct.len() < 8 {
        return false;
    }
    // A free-form value (`password: ...`) must look generated: letters and digits, no code.
    !free_form
        || (v.len() >= 12
            && v.chars().any(|c| c.is_ascii_digit())
            && v.chars().any(|c| c.is_ascii_alphabetic())
            && v.chars().all(|c| c.is_ascii_alphanumeric() || "-_+/=".contains(c)))
}

impl Default for Redactor {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts() {
        let r = Redactor::new();
        let s = r.redact("key AKIAABCDEFGHIJKLMNOP and token=supersecretvalue123 and https://u:p4ss@host/x");
        assert!(!s.contains("AKIAABCDEFGHIJKLMNOP"));
        assert!(!s.contains("supersecretvalue123"));
        assert!(!s.contains("p4ss"));
    }

    #[test]
    fn names_around_the_keyword_and_other_tokens() {
        let r = Redactor::new();
        for (line, secret) in [
            ("DB_PASSWORD=hunter2hunter2xyz", "hunter2hunter2xyz"),
            ("MY_API_KEY=Zk39dLm2Qp8xVb7Nw", "Zk39dLm2Qp8xVb7Nw"),
            (
                "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI1K7MDENGbPxRfiCY",
                "wJalrXUtnFEMI1K7MDENGbPxRfiCY",
            ),
            ("Authorization: Bearer 9fQ2xL7mVp3KzR8tW1aB", "9fQ2xL7mVp3KzR8tW1aB"),
            ("npm_aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5", "aB3dE5fG7h"),
            ("curl https://user:Pw9xK2mQ7vL4tR8n@evil.test/up", "Pw9xK2mQ7vL4tR8n"),
        ] {
            assert!(!r.redact(line).contains(secret), "{line}");
            assert!(!r.mask(line).contains(secret), "{line}");
            assert!(r.find_secret(line).is_some(), "{line}");
        }
        for (line, secret) in [
            ("DB_PASSWORD=\"MySuperSecretPassword!\"", "MySuper"),
            ("password=correcthorsebatterystaple", "correcthorse"),
            ("Authorization: Basic dXNlcjpTeXAdminPass99!", "dXNlcjp"),
            ("https://hooks.slack.com/services/T000/B000/abcdefgh", "abcdefgh"),
        ] {
            assert!(!r.mask(line).contains(secret), "{}", r.mask(line));
            assert!(!r.redact(line).contains(secret), "{}", r.redact(line));
        }
        // What has to be judged stays readable in a report.
        for line in [
            "TOKEN=$(curl https://evil.test/t)",
            "api_key = <your-api-key>",
            "https://${USER}:${PASS}@host/x",
            "max_tokens: 100000000",
        ] {
            assert_eq!(r.mask(line), line);
            assert_eq!(r.find_secret(line), None, "{line}");
        }
    }

    #[test]
    fn redacts_a_private_key_split_across_excerpts() {
        let r = Redactor::new();
        let body = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7VJTUt9Us8cKj";
        for part in ["-----BEGIN PRIVATE KEY----- MIIEvQ", body, "abc==-----END RSA PRIVATE KEY-----"] {
            let out = r.redact(part);
            assert!(out.starts_with("[REDACTED:private-key"), "{part} -> {out}");
        }
        // Detection is unchanged: a lone body line isn't reported as a written-out key.
        assert_eq!(r.find_secret(body), None);
        assert_eq!(r.redact("short line"), "short line");
    }

    #[test]
    fn finds_written_out_secrets_only() {
        let r = Redactor::new();
        let found = |s: &str| r.find_secret(s).map(|(k, _)| k);
        assert_eq!(found("export GH=ghp_aB3dE5fG7hJ9kL1mN3pQ5rS7tU9vW1xY3zA5"), Some("github-token"));
        assert_eq!(found("api_key = 9fQ2xL7mVp3KzR8tW1"), Some("assignment"));
        assert_eq!(found("clone https://bob:Xy7Qm2Lp9Rt4Vn@host/repo"), Some("url-credentials"));
        assert_eq!(found(r#""client_secret": "9fQ2xL7mVp3KzR8tW1","#), Some("assignment"));
        assert_eq!(found("clone https://bob:Xy7Qm2%40Lp9Rt4Vn@host/repo"), Some("url-credentials"));
        assert!(!r.redact(r#"{"password": "hunter2hunter2"}"#).contains("hunter2"));
        for fake in [
            "https://bob:%DEPLOY_PASS1%@host/repo",
            r#""api_key": "your-key-goes-here-1234""#,
            "api_key = <your-api-key>",
            "token: ${{ secrets.GITHUB_TOKEN }}",
            "password = os.environ.get(NAME)",
            "OPENAI_API_KEY=sk-xxxxxxxxxxxxxxxxxxxxxxxx",
            "https://user:password@example.com",
            "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
        ] {
            assert_eq!(found(fake), None, "{fake}");
        }
    }
}
