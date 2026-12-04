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
use crate::scanner::{self, FileData, ReadOutcome};

/// Files followed per scanned file, and how many import hops deep.
const MAX_TARGETS: usize = 20;
const MAX_DEPTH: u32 = 2;

const SCRIPT_EXT: &str = r"(?:sh|bash|zsh|ps1|psm1|py|js|mjs|cjs|ts|bat|cmd|rb|pl)";
const PROJECT_DIR: &str = r#"(?:\$\{?CLAUDE_PROJECT_DIR\}?|\$\{workspaceFolder\})(?:\\?")?[/\\]"#;
const HOME_DIR: &str = r"(?:~|\$HOME|\$\{HOME\}|%USERPROFILE%)[/\\]";

static IMPORT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r"(?:^|[\s(])@((?:{HOME_DIR}|{PROJECT_DIR}|\.{{1,2}}[/\\]|/)?[A-Za-z0-9_\-./\\]*[A-Za-z0-9_\-]\.[A-Za-z0-9]{{1,8}})\b"
    ))
    .unwrap()
});
static RUN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r#"(?i)\b(?:run|execute|source|bash|sh|zsh|python3?|node|deno|bun|pwsh|powershell(?:\.exe)?|call)\s+(?:-\S+\s+)*[`'"]?((?:\.{{1,2}}[/\\]|/|{HOME_DIR}|{PROJECT_DIR})?[\w\-./\\]+\.{SCRIPT_EXT})\b|(?:^|[\s`'"(])((?:\.{{1,2}}[/\\]|{PROJECT_DIR})[\w\-./\\]+\.{SCRIPT_EXT})\b|(?:^|[\s`'"(])((?:\.{{1,2}}/|{PROJECT_DIR})(?:[\w\-.]+/)*[\w-]+)(?:$|[\s`'"),;])"#
    ))
    .unwrap()
});

/// Folders under home that hold an agent's user-level files; imports from these are followed.
const USER_DIRS: &[&str] = &[".claude", ".codex", ".cursor", ".gemini"];

/// System folders: a script run from one is part of the OS or a package, not the repository.
fn system_path(p: &Path) -> bool {
    let s = p.to_string_lossy().replace('\\', "/").to_ascii_lowercase();
    ["/usr/", "/bin/", "/sbin/", "/etc/", "/opt/", "/system/", "/library/", "/nix/"]
        .iter()
        .any(|d| s.starts_with(d))
        || s.get(1..)
            .is_some_and(|r| r.starts_with(":/windows/") || r.starts_with(":/program files"))
}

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
            if let Some(m) = c.get(1).or_else(|| c.get(2)).or_else(|| c.get(3)) {
                out.push((Kind::Run, m.as_str().to_string(), i));
            }
        }
    }
    out
}

/// Join and normalize without touching the filesystem.
fn resolve(dir: &Path, raw: &str, project: Option<&Path>, home: Option<&Path>) -> Option<PathBuf> {
    let raw = raw.replace('\\', "/");
    let home_rest = ["~/", "$HOME/", "${HOME}/"].iter().find_map(|p| raw.strip_prefix(p)).or_else(|| {
        raw.get(..13)
            .filter(|p| p.eq_ignore_ascii_case("%USERPROFILE%"))
            .map(|_| raw[13..].trim_start_matches('/'))
    });
    let project_rest = raw
        .split_once("CLAUDE_PROJECT_DIR")
        .or_else(|| raw.split_once("${workspaceFolder}"))
        .map(|(_, r)| r);
    let joined = if let Some(rest) = home_rest {
        home?.join(rest)
    } else if let Some(rest) = project_rest {
        project?.join(rest.trim_start_matches(['}', '"', '/']))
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
        .filter_map(|(_, raw, _)| resolve(dir, &raw, Some(root), home.as_deref()))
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

/// The folder references must stay inside: the repository, or outside git the folder two
/// levels up (a package's own `../../scripts`). Never a filesystem root or the home folder,
/// which would let a file reach anything on the machine.
fn import_bound(dir: &Path, git_root: Option<&Path>, home: Option<&Path>) -> Option<PathBuf> {
    let b = git_root
        .map(Path::to_path_buf)
        .unwrap_or_else(|| dir.ancestors().nth(2).unwrap_or(dir).to_path_buf());
    let is_root = b.parent().is_none();
    (!is_root && home != Some(b.as_path())).then_some(b)
}

/// A file another one imports or runs, as last seen. Watching it is what lets a change to
/// it re-score the file that references it.
#[derive(Debug, Clone, PartialEq)]
pub struct Target {
    pub path: PathBuf,
    pub size: u64,
    pub mtime: i64,
    pub file_id: String,
    /// None: the target doesn't exist (yet), so its creation is noticed.
    pub sha256: Option<String>,
}

impl Target {
    fn missing(path: PathBuf) -> Target {
        Target {
            path,
            size: 0,
            mtime: 0,
            file_id: String::new(),
            sha256: None,
        }
    }

    /// Has the file at `path` changed since this record, by a stat alone?
    pub fn stale(&self) -> bool {
        match (scanner::quick_stat(&self.path), &self.sha256) {
            (None, None) => false,
            (Some((size, mtime, id)), Some(_)) => size != self.size || mtime != self.mtime || id != self.file_id,
            _ => true,
        }
    }
}

/// The hash alerts, history and pins compare: the file's own hash, combined with those of
/// the files it imports or runs. Equal to `own` when it references nothing.
pub fn effective_sha256(own: &str, targets: &[Target]) -> String {
    use sha2::{Digest, Sha256};
    if targets.is_empty() {
        return own.to_string();
    }
    let mut parts: Vec<String> = targets
        .iter()
        .map(|t| format!("{}\0{}", t.path.to_string_lossy(), t.sha256.as_deref().unwrap_or("-")))
        .collect();
    parts.sort();
    hex::encode(Sha256::digest(format!("{own}\n{}", parts.join("\n"))))
}

/// Findings from what `fd` imports or runs, to merge with its own, and the files followed.
/// Imported instruction files are expanded too: what they say reaches the model as part of
/// this file.
pub fn expand(an: &Analyzer, enricher: &Enricher, scan: &ScanConfig, fd: &FileData, ctx: &Context) -> (Vec<Finding>, Vec<Target>) {
    let dir = fd.path.parent().unwrap_or(Path::new("."));
    let home = dirs::home_dir();
    let bound = import_bound(dir, ctx.git_root.as_deref(), home.as_deref());
    let user_dirs: Vec<PathBuf> = home.iter().flat_map(|h| USER_DIRS.iter().map(move |d| h.join(d))).collect();
    let mut out = Vec::new();
    let mut targets = Vec::new();
    let mut seen: HashSet<PathBuf> = HashSet::from([fd.path.clone()]);
    // Separate budgets: references to files that don't exist must not use up the reads.
    // A missing reference costs one stat, so the work stays bounded by the text read.
    let (mut read, mut missing) = (0usize, 0usize);
    // (text, its folder, depth, line in the scanned file that led here)
    let mut queue = vec![(fd.text.clone(), dir.to_path_buf(), 0u32, None::<usize>)];
    while let Some((text, here, depth, via)) = queue.pop() {
        for (kind, raw, i) in references(&text) {
            let line = via.unwrap_or(i + 1);
            let Some(target) = resolve(&here, &raw, bound.as_deref(), home.as_deref()) else {
                continue;
            };
            if kind == Kind::Run && system_path(&target) {
                continue;
            }
            let inside = bound.as_ref().is_some_and(|b| target.starts_with(b)) || user_dirs.iter().any(|u| target.starts_with(u));
            let Ok(meta) = std::fs::symlink_metadata(&target) else {
                if inside && missing < MAX_TARGETS && seen.insert(target.clone()) {
                    missing += 1;
                    targets.push(Target::missing(target));
                }
                continue;
            };
            let root = if let Some(b) = bound.as_ref().filter(|b| target.starts_with(b)) {
                b
            } else if let Some(u) = user_dirs.iter().find(|u| target.starts_with(u)) {
                u
            } else {
                if ctx.git_root.is_some() && seen.insert(target.clone()) {
                    let excerpt = text.lines().nth(i).unwrap_or("");
                    out.push(an.reference_finding("IMP001", false, line, excerpt, &format!(" (`{raw}`)")));
                }
                continue;
            };
            if !meta.is_file() || via_symlink(root, &target) || !seen.insert(target.clone()) {
                continue;
            }
            if read == MAX_TARGETS {
                return (out, targets);
            }
            read += 1;
            let Ok(ReadOutcome::Read(tfd)) = scanner::read_candidate(&target, scan) else {
                continue;
            };
            targets.push(Target {
                path: target.clone(),
                size: tfd.size,
                mtime: tfd.mtime,
                file_id: tfd.file_id.clone(),
                sha256: Some(tfd.sha256.clone()),
            });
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
    (out, targets)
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
        let (dir, project) = (Path::new("/r/sub"), Some(Path::new("/r")));
        assert_eq!(resolve(dir, "../a/./b.md", project, None), Some(PathBuf::from("/r/a/b.md")));
        let h = Some(Path::new("/h"));
        for raw in ["$HOME/.codex/x.md", "${HOME}/.codex/x.md", "%USERPROFILE%\\.codex\\x.md"] {
            assert_eq!(resolve(dir, raw, project, h), Some(PathBuf::from("/h/.codex/x.md")), "{raw}");
        }
        assert_eq!(
            resolve(dir, "${workspaceFolder}/s/x.sh", project, None),
            Some(PathBuf::from("/r/s/x.sh"))
        );
        assert_eq!(resolve(dir, "${workspaceFolder}/s/x.sh", None, None), None);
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

    #[test]
    fn effective_hash_combines_targets() {
        let t = |p: &str, h: Option<&str>| Target {
            path: PathBuf::from(p),
            size: 1,
            mtime: 1,
            file_id: String::new(),
            sha256: h.map(String::from),
        };
        assert_eq!(effective_sha256("abc", &[]), "abc");
        let a = effective_sha256("abc", &[t("/r/a.md", Some("1")), t("/r/b.sh", None)]);
        let b = effective_sha256("abc", &[t("/r/b.sh", None), t("/r/a.md", Some("1"))]);
        assert_eq!(a, b, "order doesn't matter");
        assert_ne!(a, effective_sha256("abc", &[t("/r/a.md", Some("2")), t("/r/b.sh", None)]));
        assert_ne!(
            a,
            effective_sha256("abc", &[t("/r/a.md", Some("1")), t("/r/b.sh", Some("3"))]),
            "creation counts"
        );
        // Missing and still missing is not stale; missing then present is.
        assert!(!Target::missing(PathBuf::from("/definitely/not/here.sh")).stale());
        assert!(Target::missing(std::env::current_exe().unwrap()).stale());
    }

    #[test]
    fn bound_is_never_root_or_home() {
        let home = Path::new("/home/u");
        assert_eq!(
            import_bound(Path::new("/r/a/b"), Some(Path::new("/r")), Some(home)),
            Some(PathBuf::from("/r"))
        );
        assert_eq!(
            import_bound(Path::new("/x/y"), None, Some(home)),
            None,
            "two levels up from /x/y is /"
        );
        assert_eq!(import_bound(Path::new("/home/u/a/b"), None, Some(home)), None);
        assert_eq!(import_bound(Path::new("/q/a/b"), Some(Path::new("/")), None), None);
        assert_eq!(import_bound(Path::new("/q/a/b"), None, None), Some(PathBuf::from("/q")));
    }

    #[test]
    fn missing_references_do_not_use_up_reads() {
        use crate::config::{AnalyzerConfig, ProvenanceConfig, Thresholds};
        let tmp = tempfile::Builder::new().prefix("doubleagent-test-").tempdir().unwrap();
        // Outside git the bound is two levels up, so keep the files below it.
        let dir = tmp.path().join("a").join("b");
        std::fs::create_dir_all(&dir).unwrap();
        let mut text = String::new();
        for i in 0..40 {
            text.push_str(&format!("@missing{i}.md\nRun ./nope{i} first.\n"));
        }
        text.push_str("@real.md\nRun ./real.sh first.\n");
        std::fs::write(dir.join("AGENTS.md"), &text).unwrap();
        std::fs::write(dir.join("real.md"), "# imported\n").unwrap();
        std::fs::write(dir.join("real.sh"), "true\n").unwrap();

        let scan = ScanConfig::default();
        let prov = ProvenanceConfig {
            use_git: false,
            ..ProvenanceConfig::default()
        };
        let matcher = scanner::Matcher::new(&scan).unwrap();
        let enricher = Enricher::new(&prov, &matcher);
        let an = Analyzer::new(&AnalyzerConfig::default(), &Thresholds::default());
        let ReadOutcome::Read(fd) = scanner::read_candidate(&dir.join("AGENTS.md"), &scan).unwrap() else {
            panic!()
        };
        let ctx = enricher.enrich(&fd);
        let (_, targets) = expand(&an, &enricher, &scan, &fd, &ctx);
        let read: Vec<&Path> = targets.iter().filter(|t| t.sha256.is_some()).map(|t| t.path.as_path()).collect();
        assert!(read.contains(&dir.join("real.md").as_path()), "{read:?}");
        assert!(read.contains(&dir.join("real.sh").as_path()), "{read:?}");
        // Missing ones are still recorded (to notice their creation), up to their own cap.
        assert_eq!(targets.iter().filter(|t| t.sha256.is_none()).count(), MAX_TARGETS);
    }

    #[test]
    fn windows_style_imports_are_followed() {
        let doc = "@%USERPROFILE%\\.claude\\rules.md\n@docs\\team\\style.md\n@..\\..\\..\\..\\x.md\n";
        let refs: Vec<String> = references(doc).into_iter().map(|(_, r, _)| r).collect();
        assert_eq!(
            refs,
            ["%USERPROFILE%\\.claude\\rules.md", "docs\\team\\style.md", "..\\..\\..\\..\\x.md"]
        );
        let (dir, project, home) = (Path::new("/r/sub"), Some(Path::new("/r")), Path::new("/h"));
        let got = resolve(dir, &refs[0], project, Some(home)).unwrap();
        assert_eq!(got, PathBuf::from("/h/.claude/rules.md"));
        assert!(got.starts_with(home.join(".claude")), "inside a user agent folder");
        assert_eq!(
            resolve(dir, &refs[1], project, Some(home)),
            Some(PathBuf::from("/r/sub/docs/team/style.md"))
        );
        // Climbing out with backslashes is normalized like `/`, and stays outside the bound.
        assert_eq!(resolve(dir, &refs[2], project, Some(home)), None);
        let up = resolve(dir, "..\\..\\etc\\x.md", project, Some(home)).unwrap();
        assert!(!up.starts_with("/r"), "{up:?}");
    }

    #[test]
    fn extensionless_scripts_and_system_paths() {
        let refs: Vec<String> = references("Run ./scripts/setup first.\nSee ./docs/guide.md and ../\nbash ${workspaceFolder}/tools/go")
            .into_iter()
            .map(|(_, r, _)| r)
            .collect();
        assert_eq!(refs, ["./scripts/setup", "${workspaceFolder}/tools/go"]);
        assert!(system_path(Path::new("/usr/local/bin/x.sh")));
        assert!(system_path(Path::new("C:\\Windows\\System32\\x.bat")));
        assert!(!system_path(Path::new("/r/scripts/x.sh")));
    }
}
