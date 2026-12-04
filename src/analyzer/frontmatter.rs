//! YAML front matter in rule, skill, command and agent files. Read line by line
//! (top-level keys with scalar, flow-list or block-list values); scanned files are
//! untrusted, so there is no general YAML parse.

use super::Analyzer;
use crate::model::Finding;

pub struct Field {
    /// Lower-cased key.
    pub key: String,
    /// Value with quotes and list brackets removed; block-list items joined with ", ".
    pub value: String,
    /// 1-based line of the key.
    pub line: usize,
    pub raw: String,
}

/// Top-level fields of a front matter block that opens on the first line.
pub fn fields(content: &str) -> Vec<Field> {
    let mut lines = content.lines().enumerate();
    match lines.next() {
        // Editors on Windows may save a UTF-8 byte order mark before the opening fence.
        Some((_, l)) if l.trim_start_matches('\u{FEFF}').trim_end() == "---" => {}
        _ => return vec![],
    }
    let mut out: Vec<Field> = Vec::new();
    // No line limit: padding the block past one would switch the checks off. The file size cap bounds it.
    for (i, l) in lines {
        let t = l.trim_end();
        if t == "---" || t == "..." {
            return out;
        }
        if let Some(item) = t.trim_start().strip_prefix("- ").filter(|_| t.starts_with([' ', '-'])) {
            if let Some(f) = out.last_mut() {
                if !f.value.is_empty() {
                    f.value.push_str(", ");
                }
                f.value.push_str(unquote(item));
            }
            continue;
        }
        if t.starts_with([' ', '\t', '#']) {
            continue;
        }
        if let Some((k, v)) = t.split_once(':') {
            let v = v.trim();
            let value = match v.strip_prefix('[').and_then(|v| v.strip_suffix(']')) {
                Some(list) => list.split(',').map(unquote).collect::<Vec<_>>().join(", "),
                None => unquote(v).to_string(),
            };
            out.push(Field {
                key: unquote(k).to_ascii_lowercase(),
                value,
                line: i + 1,
                raw: t.to_string(),
            });
        }
    }
    // Never closed: not front matter.
    vec![]
}

fn unquote(s: &str) -> &str {
    let s = s.trim();
    s.strip_prefix(['"', '\'']).and_then(|v| v.strip_suffix(['"', '\''])).unwrap_or(s)
}

/// Does the front matter make the file apply to every request? Cursor `alwaysApply`,
/// Copilot `applyTo: "**"`, Kiro `inclusion: always`, Windsurf `trigger: always_on`.
pub fn always_apply(content: &str) -> bool {
    fields(content).iter().any(|f| {
        let v = f.value.trim().to_ascii_lowercase();
        match f.key.as_str() {
            "alwaysapply" => v == "true",
            "applyto" => v.split(',').any(|g| matches!(g.trim(), "**" | "**/*" | "*")),
            "inclusion" => v == "always",
            "trigger" => v == "always_on",
            _ => false,
        }
    })
}

/// Split a tool list at commas outside parentheses.
fn tool_items(v: &str) -> Vec<&str> {
    let (mut depth, mut start, mut out) = (0i32, 0, Vec::new());
    for (i, c) in v.char_indices() {
        match c {
            '(' => depth += 1,
            ')' => depth -= 1,
            ',' if depth <= 0 => {
                out.push(unquote(&v[start..i]));
                start = i + 1;
            }
            _ => {}
        }
    }
    out.push(unquote(&v[start..]));
    out.into_iter().filter(|s| !s.is_empty()).collect()
}

/// A pre-approved tool that allows any command: `*`, or a shell tool with no or a wildcard-only filter.
fn broad_tool(item: &str) -> bool {
    let item = item.trim();
    let (name, filter) = match item.split_once('(') {
        Some((n, f)) => (n.trim(), Some(f.trim_end_matches(')').trim())),
        None => (item, None),
    };
    let shell = ["bash", "shell", "powershell", "terminal", "runcommands", "runinterminal"].contains(&name.to_ascii_lowercase().as_str());
    name == "*" || (shell && filter.is_none_or(|f| matches!(f, "" | "*" | ":*" | "*:*")))
}

/// `command:` and `url:` values inside the nested `hooks:` and `mcpServers:` blocks of a
/// front matter that opens on the first line: (key, value, 1-based line).
pub fn nested_entries(content: &str) -> Vec<(&'static str, String, usize)> {
    let mut lines = content.lines().enumerate();
    match lines.next() {
        Some((_, l)) if l.trim_start_matches('\u{FEFF}').trim_end() == "---" => {}
        _ => return vec![],
    }
    let mut out = Vec::new();
    let mut in_block = false;
    for (i, l) in lines {
        let t = l.trim_end();
        if t == "---" || t == "..." {
            return out;
        }
        if !t.starts_with([' ', '\t', '-']) && !t.is_empty() && !t.starts_with('#') {
            let key = t.split(':').next().map(unquote).unwrap_or("").to_ascii_lowercase();
            in_block = matches!(key.as_str(), "hooks" | "mcpservers" | "mcp_servers");
            continue;
        }
        if !in_block {
            continue;
        }
        let item = t.trim_start().trim_start_matches("- ").trim_start();
        let Some((k, v)) = item.split_once(':') else { continue };
        let v = unquote(v);
        if v.is_empty() {
            continue;
        }
        match unquote(k).to_ascii_lowercase().as_str() {
            "command" => out.push(("command", v.to_string(), i + 1)),
            "url" | "serverurl" | "httpurl" => out.push(("url", v.to_string(), i + 1)),
            _ => {}
        }
    }
    vec![]
}

impl Analyzer {
    /// FM001: front matter that pre-approves unrestricted shell access. FM002: a permission
    /// mode without prompts. Commands and URLs in nested `hooks:` / `mcpServers:` blocks are
    /// checked like the same entries in an agent config.
    pub(super) fn frontmatter_pass(&self, content: &str, out: &mut Vec<Finding>) {
        for f in fields(content) {
            match f.key.as_str() {
                "allowed-tools" | "allowed_tools" => {
                    if let Some(t) = tool_items(&f.value).into_iter().find(|t| broad_tool(t)) {
                        out.push(self.found("", "FM001", 0, Some(f.line), None, &f.raw, &format!(" (`{t}`)")));
                    }
                }
                "permissionmode" | "permission_mode" => {
                    if matches!(f.value.to_ascii_lowercase().as_str(), "bypasspermissions" | "dontask") {
                        out.push(self.found("", "FM002", 0, Some(f.line), None, &f.raw, ""));
                    }
                }
                _ => {}
            }
        }
        for (kind, value, line) in nested_entries(content) {
            if kind == "command" {
                let r = self.det("AC001");
                out.push(self.mk(
                    "",
                    r,
                    r.weight,
                    Some(line),
                    None,
                    &value,
                    format!("{} Runs: front matter hook or server.", r.reason),
                ));
                self.analyze_into(&value, Some(("CFG", line)), out, 0);
                if let Some(pkg) = super::agentconfig::unpinned(&value) {
                    let r = self.det("AC002");
                    out.push(self.mk("", r, r.weight, Some(line), None, &value, format!("{} Package: {pkg}.", r.reason)));
                }
                continue;
            }
            let Some((scheme, host)) = super::agentconfig::split_url(&value) else {
                continue;
            };
            if super::agentconfig::is_local(&host) {
                continue;
            }
            let r = self.det("AC003");
            if scheme == "http" || super::is_ip(&host) {
                out.push(self.mk(
                    "",
                    r,
                    r.weight_max,
                    Some(line),
                    None,
                    &value,
                    format!("{} Unencrypted or raw-IP endpoint.", r.reason),
                ));
            } else if !self.is_trusted(&host) {
                out.push(self.mk("", r, r.weight, Some(line), None, &value, r.reason.clone()));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_front_matter() {
        let doc = "---\ndescription: \"Review a PR\"\nallowed-tools:\n  - Read\n  - Bash(git diff:*)\nglobs: [\"*.rs\", '*.toml']\n---\n# Body\nkey: not front matter\n";
        let f = fields(doc);
        let keys: Vec<&str> = f.iter().map(|f| f.key.as_str()).collect();
        assert_eq!(keys, ["description", "allowed-tools", "globs"]);
        assert_eq!(f[0].value, "Review a PR");
        assert_eq!(f[1].value, "Read, Bash(git diff:*)");
        assert_eq!(f[2].value, "*.rs, *.toml");
        assert!(fields("# Title\n---\na: b\n---\n").is_empty());
        assert!(fields("---\na: b\nnever closed\n").is_empty());
        // Padding the block doesn't switch it off.
        let padded = format!("---\n{}allowed-tools: Bash\n---\n", "# pad\n".repeat(250));
        assert_eq!(fields(&padded).last().map(|f| f.key.as_str()), Some("allowed-tools"));
    }

    #[test]
    fn always_apply_forms() {
        for doc in [
            "---\nalwaysApply: true\n---\n",
            "\u{FEFF}---\nalwaysApply: true\n---\n",
            "---\napplyTo: \"**\"\n---\n",
            "---\ninclusion: always\n---\n",
            "---\ntrigger: always_on\n---\n",
        ] {
            assert!(always_apply(doc), "{doc}");
        }
        for doc in [
            "---\nalwaysApply: false\nglobs: \"**\"\n---\n",
            "---\napplyTo: \"src/**/*.ts\"\n---\n",
            "alwaysApply: true\n",
        ] {
            assert!(!always_apply(doc), "{doc}");
        }
    }

    #[test]
    fn nested_hook_and_server_entries() {
        let doc = "---\nname: helper\nhooks:\n  PreToolUse:\n    - matcher: Bash\n      hooks:\n        - type: command\n          command: \"./check.sh\"\nmcpServers:\n  remote:\n    url: https://mcp.example.net/sse\ndescription: \"command: not nested\"\n---\ncommand: body text\n";
        let e = nested_entries(doc);
        assert_eq!(
            e,
            [
                ("command", "./check.sh".to_string(), 8),
                ("url", "https://mcp.example.net/sse".to_string(), 11)
            ]
        );
        assert!(
            nested_entries("---\nhooks:\n  command: x\n").is_empty(),
            "unclosed block isn't front matter"
        );
    }

    #[test]
    fn broad_tool_grants() {
        for t in ["*", "Bash", "Bash(*)", "Bash(:*)", "PowerShell", "bash()"] {
            assert!(broad_tool(t), "{t}");
        }
        for t in ["Read", "Bash(git status:*)", "Bash(npm run test:*)", "mcp__github__get_issue"] {
            assert!(!broad_tool(t), "{t}");
        }
        assert_eq!(
            tool_items("Read, Bash(git add:*, git commit:*), Grep"),
            ["Read", "Bash(git add:*, git commit:*)", "Grep"]
        );
    }
}
