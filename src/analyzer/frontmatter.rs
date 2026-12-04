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

impl Analyzer {
    /// FM001: front matter that pre-approves unrestricted shell access.
    pub(super) fn frontmatter_pass(&self, content: &str, out: &mut Vec<Finding>) {
        for f in fields(content) {
            if !matches!(f.key.as_str(), "allowed-tools" | "allowed_tools") {
                continue;
            }
            if let Some(t) = tool_items(&f.value).into_iter().find(|t| broad_tool(t)) {
                out.push(self.found("", "FM001", 0, Some(f.line), None, &f.raw, &format!(" (`{t}`)")));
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
