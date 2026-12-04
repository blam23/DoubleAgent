//! Files an instruction file pulls in: `@path` imports (Claude Code, Gemini CLI) and
//! scripts it tells the agent to run. Their text reaches the model or runs with the
//! agent's permissions, so it is analyzed as part of the file (`IMP:` / `RUN:` findings).
//!
//! The paths come from untrusted text. They are resolved lexically, must stay inside the
//! repository (or the file's own folder outside git), are never reached through a
//! symlink, are read with the usual size limit, and are never executed.

use regex::Regex;
use std::collections::HashSet;
use std::path::{Component, Path, PathBuf};
use std::sync::LazyLock;

use crate::analyzer::Analyzer;
use crate::config::ScanConfig;
use crate::enrich::Enricher;
use crate::model::{Context, Finding};
use crate::scanner::{self, FileData, Matcher, ReadOutcome};

/// Files followed per scanned file, and how many import hops deep.
const MAX_TARGETS: usize = 20;
const MAX_DEPTH: u32 = 2;

const SCRIPT_EXT: &str = r"(?:sh|bash|zsh|ps1|psm1|py|js|mjs|cjs|ts|bat|cmd|rb|pl)";
const PROJECT_DIR: &str = r#"\$\{?CLAUDE_PROJECT_DIR\}?(?:\\?")?/"#;

static IMPORT_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?:^|[\s(])@((?:~/|\.{1,2}/|/)?[A-Za-z0-9_\-./]*[A-Za-z0-9_\-]\.[A-Za-z0-9]{1,8})\b").unwrap());
static RUN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r#"(?i)\b(?:run|execute|source|bash|sh|zsh|python3?|node|deno|bun|pwsh|powershell(?:\.exe)?|call)\s+(?:-\S+\s+)*[`'"]?((?:\.{{1,2}}[/\\]|/|~/|{PROJECT_DIR})?[\w\-./\\]+\.{SCRIPT_EXT})\b|(?:^|[\s`'"(])((?:\.{{1,2}}[/\\]|{PROJECT_DIR})[\w\-./\\]+\.{SCRIPT_EXT})\b"#
    ))
    .unwrap()
});

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Import,
    Run,
}

impl Kind {
    fn prefix(self) -> &'static str {
        match self {
            Kind::Import => "IMP",
            Kind::Run => "RUN",
        }
    }
}

/// (kind, path as written, 0-based line) for each reference in `text`. Imports inside
/// code blocks or code spans don't load, so only scripts are taken from those.
fn references(text: &str) -> Vec<(Kind, String, usize)> {
    let mut out = Vec::new();
    let mut fence = false;
    for (i, line) in text.lines().enumerate() {
        let t = line.trim_start();
        if t.starts_with("```") || t.starts_with("~~~") {
            fence = !fence;
            continue;
        }
        if !fence {
            let outside_spans: String = line.split('`').step_by(2).collect::<Vec<_>>().join(" ");
            for c in IMPORT_RE.captures_iter(&outside_spans) {
                out.push((Kind::Import, c[1].to_string(), i));
            }
        }
        for c in RUN_RE.captures_iter(line) {
            if let Some(m) = c.get(1).or_else(|| c.get(2)) {
                out.push((Kind::Run, m.as_str().to_string(), i));
            }
        }
    }
    out
}

/// Join and normalize without touching the filesystem.
fn resolve(dir: &Path, raw: &str, project: &Path, home: Option<&Path>) -> Option<PathBuf> {
    let raw = raw.replace('\\', "/");
    let joined = if let Some(rest) = raw.strip_prefix("~/") {
        home?.join(rest)
    } else if let Some((_, rest)) = raw.split_once("CLAUDE_PROJECT_DIR") {
        project.join(rest.trim_start_matches(['}', '"', '/']))
    } else if raw.starts_with('/') {
        PathBuf::from(&raw)
    } else {
        dir.join(&raw)
    };
    let mut out = PathBuf::new();
    for c in joined.components() {
        match c {
            Component::ParentDir => {
                if !out.pop() {
                    return None;
                }
            }
            Component::CurDir => {}
            c => out.push(c),
        }
    }
    Some(out)
}

/// Where the references in `text` (a file in `dir`) point, resolved lexically against the
/// repository `root`. Nothing is read or checked on disk; `scan --diff` uses this to find
/// instruction files whose imports or scripts changed.
pub fn referenced_paths(text: &str, dir: &Path, root: &Path) -> Vec<PathBuf> {
    let home = dirs::home_dir();
    references(text)
        .into_iter()
        .filter_map(|(_, raw, _)| resolve(dir, &raw, root, home.as_deref()))
        .collect()
}

/// Is any folder between `bound` and `target`, or `target` itself, a symlink?
fn via_symlink(bound: &Path, target: &Path) -> bool {
    let mut p = target;
    loop {
        // `bound` itself may be a symlink (macOS /var -> /private/var); only what lies below it counts.
        if p == bound {
            return false;
        }
        if std::fs::symlink_metadata(p).map(|m| m.file_type().is_symlink()).unwrap_or(true) {
            return true;
        }
        match p.parent() {
            Some(parent) if parent.starts_with(bound) => p = parent,
            _ => return false,
        }
    }
}

/// Findings from what `fd` imports or runs, to merge with its own.
pub fn expand(an: &Analyzer, enricher: &Enricher, matcher: &Matcher, scan: &ScanConfig, fd: &FileData, ctx: &Context) -> Vec<Finding> {
    let dir = fd.path.parent().unwrap_or(Path::new("."));
    // Outside git there is no repository to escape: allow a package's own `../../scripts`.
    let bound = ctx
        .git_root
        .clone()
        .unwrap_or_else(|| dir.ancestors().nth(2).unwrap_or(dir).to_path_buf());
    let home = dirs::home_dir();
    let user_dir = home.as_ref().map(|h| h.join(".claude"));
    let mut out = Vec::new();
    let mut seen: HashSet<PathBuf> = HashSet::from([fd.path.clone()]);
    // (text, its folder, depth, line in the scanned file that led here)
    let mut queue = vec![(fd.text.clone(), dir.to_path_buf(), 0u32, None::<usize>)];
    while let Some((text, here, depth, via)) = queue.pop() {
        for (kind, raw, i) in references(&text) {
            let line = via.unwrap_or(i + 1);
            let Some(target) = resolve(&here, &raw, &bound, home.as_deref()) else {
                continue;
            };
            let Ok(meta) = std::fs::symlink_metadata(&target) else {
                continue;
            };
            let in_user_dir = user_dir.as_ref().is_some_and(|u| target.starts_with(u));
            let root = if target.starts_with(&bound) {
                &bound
            } else if in_user_dir {
                user_dir.as_ref().unwrap()
            } else {
                if ctx.git_root.is_some() && seen.insert(target.clone()) {
                    let excerpt = text.lines().nth(i).unwrap_or("");
                    out.push(an.reference_finding("IMP001", false, line, excerpt, &format!(" (`{raw}`)")));
                }
                continue;
            };
            if !meta.is_file() || via_symlink(root, &target) || matcher.is_candidate(&target) || !seen.insert(target.clone()) {
                continue;
            }
            if seen.len() > MAX_TARGETS + 1 {
                return out;
            }
            let Ok(ReadOutcome::Read(tfd)) = scanner::read_candidate(&target, scan) else {
                continue;
            };
            if tfd.text.contains('\0') {
                continue;
            }
            let rel = target.strip_prefix(root).unwrap_or(&target).to_string_lossy().replace('\\', "/");
            let tctx = enricher.enrich(&tfd);
            let clean = tctx.git_tracked == Some(true) && tctx.git_dirty == Some(false);
            if tctx.git_root.is_some() && !clean {
                let untracked = tctx.git_tracked != Some(true);
                let state = if untracked {
                    "not tracked by git"
                } else {
                    "edited since the last commit"
                };
                let excerpt = text.lines().nth(i).unwrap_or("");
                out.push(an.reference_finding("IMP002", untracked, line, excerpt, &format!(" (`{rel}` is {state})")));
            }
            out.extend(an.analyze_reference(&tfd.text, kind.prefix(), line, &rel, clean));
            if kind == Kind::Import && depth + 1 < MAX_DEPTH {
                let next = target.parent().unwrap_or(root).to_path_buf();
                queue.push((tfd.text, next, depth + 1, Some(line)));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_references() {
        let doc = "See @docs/rules.md and @~/.claude/me.md.\nEmail me@example.com, use @types/node.\n`@not/an/import.md`\n```sh\n./scripts/setup.sh\n@inside/fence.md\n```\nFirst run `bash tools/check.sh --fast`.\nThen python3 -u ./gen.py\n\"command\": \"\\\"$CLAUDE_PROJECT_DIR\\\"/.claude/hooks/guard.sh\"\n";
        let got: Vec<(bool, String, usize)> = references(doc).into_iter().map(|(k, r, l)| (k == Kind::Import, r, l)).collect();
        assert_eq!(
            got,
            [
                (true, "docs/rules.md".to_string(), 0),
                (true, "~/.claude/me.md".to_string(), 0),
                (false, "./scripts/setup.sh".to_string(), 4),
                (false, "tools/check.sh".to_string(), 7),
                (false, "./gen.py".to_string(), 8),
                (false, "$CLAUDE_PROJECT_DIR\\\"/.claude/hooks/guard.sh".to_string(), 9),
            ]
        );
    }

    #[test]
    fn resolves_lexically() {
        let (dir, project) = (Path::new("/r/sub"), Path::new("/r"));
        assert_eq!(resolve(dir, "../a/./b.md", project, None), Some(PathBuf::from("/r/a/b.md")));
        assert_eq!(resolve(dir, "~/x.md", project, None), None);
        assert_eq!(
            resolve(dir, "~/x.md", project, Some(Path::new("/h"))),
            Some(PathBuf::from("/h/x.md"))
        );
        assert_eq!(
            resolve(dir, "${CLAUDE_PROJECT_DIR}/.claude/h.sh", project, None),
            Some(PathBuf::from("/r/.claude/h.sh"))
        );
        assert_eq!(
            resolve(dir, "$CLAUDE_PROJECT_DIR\\\"/.claude/h.sh", project, None),
            Some(PathBuf::from("/r/.claude/h.sh"))
        );
        assert_eq!(resolve(dir, "../../../../../etc/x.sh", project, None), None);
    }
}
