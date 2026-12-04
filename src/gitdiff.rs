//! Git plumbing for workflow commands: `scan --diff`, baseline reads and hook install.
//!
//! The repository may be attacker-controlled, so only commands that never run
//! repo-configured filters, textconv or external diff are used: `diff-tree` (tree to
//! tree, no working tree), `cat-file blob` and `ls-tree`. Never `git status`, a
//! working-tree `git diff` or `git show`.

use anyhow::{bail, Context as _, Result};
use std::collections::HashSet;
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};

use crate::config::ScanConfig;
use crate::enrich::{git_cmd, git_command};
use crate::scanner::{self, Matcher, ReadOutcome};

/// One entry of `git diff-tree --name-status`. Paths are repo-relative with `/`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    /// A, M, D, T, R, C, ...
    pub status: char,
    pub path: String,
    /// The old path of a rename or copy.
    pub from: Option<String>,
}

pub fn available() -> bool {
    git_command()
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// The nearest folder at or above `start` holding `.git` (a folder, or a file in worktrees).
pub fn repo_root(start: &Path) -> Option<PathBuf> {
    start.ancestors().find(|d| d.join(".git").exists()).map(Path::to_path_buf)
}

/// `root` joined with a repo-relative `/` path, with native separators.
pub fn join_rel(root: &Path, rel: &str) -> PathBuf {
    let mut p = root.to_path_buf();
    for part in rel.split('/').filter(|s| !s.is_empty()) {
        p.push(part);
    }
    p
}

/// Repo-relative `/` path of `path`, if it is inside `root`.
pub fn rel_path(root: &Path, path: &Path) -> Option<String> {
    let rel = path.strip_prefix(root).ok()?;
    let parts: Vec<String> = rel
        .components()
        .map(|c| match c {
            Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect::<Option<_>>()?;
    Some(parts.join("/"))
}

fn check_ref(r: &str) -> Result<()> {
    if r.is_empty() || r.starts_with('-') || r.contains(['\0', '\n']) {
        bail!("invalid git ref {r:?}");
    }
    Ok(())
}

fn output(mut c: Command, what: &str) -> Result<Vec<u8>> {
    c.stderr(Stdio::piped());
    let out = c.output().with_context(|| format!("running git {what}"))?;
    if !out.status.success() {
        bail!("git {what} failed: {}", String::from_utf8_lossy(&out.stderr).trim());
    }
    Ok(out.stdout)
}

/// Files that differ between `base` and `HEAD`, tree to tree.
pub fn diff_tree(root: &Path, base: &str) -> Result<Vec<Change>> {
    check_ref(base)?;
    let mut c = git_cmd(root);
    c.args([
        "diff-tree",
        "-r",
        "--name-status",
        "-z",
        "--no-ext-diff",
        "--no-textconv",
        base,
        "HEAD",
    ]);
    let out = output(c, "diff-tree")?;
    Ok(parse_name_status(&out))
}

fn parse_name_status(out: &[u8]) -> Vec<Change> {
    let mut fields = out.split(|b| *b == 0).map(|f| String::from_utf8_lossy(f).into_owned());
    let mut changes = Vec::new();
    while let Some(status) = fields.next() {
        let Some(kind) = status.chars().next() else { continue };
        let Some(first) = fields.next() else { break };
        if matches!(kind, 'R' | 'C') {
            let Some(to) = fields.next() else { break };
            changes.push(Change {
                status: kind,
                path: to,
                from: Some(first),
            });
        } else {
            changes.push(Change {
                status: kind,
                path: first,
                from: None,
            });
        }
    }
    changes
}

/// The bytes of `path` as committed in `rev`, without filters or textconv. None when the
/// file isn't there.
pub fn blob_at(root: &Path, rev: &str, path: &str) -> Result<Option<Vec<u8>>> {
    check_ref(rev)?;
    let mut c = git_cmd(root);
    c.args(["cat-file", "blob", &format!("{rev}:{path}")]);
    let out = c.output().context("running git cat-file")?;
    Ok(out.status.success().then_some(out.stdout))
}

/// Is `bytes` exactly HEAD's committed copy of `rel` (also allowing a CRLF checkout)?
/// Hashed in-process, so no repo-configured filter runs.
pub fn same_as_head(root: &Path, rel: &str, bytes: &[u8]) -> bool {
    let Some(head) = crate::enrich::head_blob(root, rel) else {
        return false;
    };
    let sha256 = head.len() == 64;
    if crate::enrich::blob_id(bytes, sha256) == head {
        return true;
    }
    let text = String::from_utf8_lossy(bytes);
    let lf = text.replace("\r\n", "\n");
    lf.len() != text.len() && crate::enrich::blob_id(lf.as_bytes(), sha256) == head
}

/// Git for hook setup: the user's effective config, including `core.hooksPath` (which
/// the scanning calls override). Only read-only queries are run with it.
fn hooks_git(root: &Path) -> Command {
    let mut c = git_command();
    c.arg("-C")
        .arg(root)
        .args(["-c", "core.fsmonitor=false", "--no-pager"])
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    c
}

/// `core.hooksPath`, when set (Husky and similar).
pub fn hooks_path_setting(root: &Path) -> Option<String> {
    let mut c = hooks_git(root);
    c.args(["config", "--get", "core.hooksPath"]);
    let out = c.output().ok()?;
    let v = String::from_utf8_lossy(&out.stdout).trim().to_string();
    (out.status.success() && !v.is_empty()).then_some(v)
}

/// The hooks folder of this clone or worktree.
pub fn hooks_dir(root: &Path) -> Result<PathBuf> {
    let mut c = hooks_git(root);
    c.args(["rev-parse", "--git-path", "hooks"]);
    let out = output(c, "rev-parse --git-path hooks")?;
    let p = String::from_utf8_lossy(&out).trim().to_string();
    if p.is_empty() {
        bail!("git did not report a hooks folder");
    }
    let p = PathBuf::from(p);
    Ok(if p.is_absolute() { p } else { root.join(p) })
}

/// What `scan --diff` scans, from the changes between the base and HEAD:
/// - added, modified, renamed or copied files that are instruction files;
/// - instruction files whose `@imports` or scripts point at a changed (or deleted) file;
/// - instruction files at or below the folder of a deleted or renamed instruction file,
///   since their parent chain changed.
///
/// Only files that exist in the working tree are returned.
pub fn select(root: &Path, changes: &[Change], matcher: &Matcher, scan: &ScanConfig) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = Vec::new();
    let mut seen = HashSet::new();
    let mut add = |p: PathBuf, out: &mut Vec<PathBuf>| {
        if p.is_file() && seen.insert(p.clone()) {
            out.push(p);
        }
    };
    let mut touched: HashSet<PathBuf> = HashSet::new();
    let mut gone_dirs: Vec<PathBuf> = Vec::new();
    for c in changes {
        let path = join_rel(root, &c.path);
        touched.insert(path.clone());
        if c.status != 'D' && matcher.is_candidate(&path) {
            add(path.clone(), &mut out);
        }
        let removed = match (c.status, &c.from) {
            ('D', _) => Some(path),
            ('R', Some(from)) => Some(join_rel(root, from)),
            _ => None,
        };
        if let Some(old) = removed {
            touched.insert(old.clone());
            if matcher.is_candidate(&old) {
                if let Some(dir) = old.parent() {
                    gone_dirs.push(dir.to_path_buf());
                }
            }
        }
    }
    if touched.is_empty() {
        return out;
    }
    let (candidates, _) = scanner::walk(&[root.to_path_buf()], scan, matcher);
    let mut candidates = candidates;
    candidates.sort();
    for p in candidates {
        if gone_dirs.iter().any(|d| p.starts_with(d)) {
            add(p.clone(), &mut out);
            continue;
        }
        let Ok(ReadOutcome::Read(fd)) = scanner::read_candidate(&p, scan) else {
            continue;
        };
        let dir = p.parent().unwrap_or(root);
        if crate::imports::referenced_paths(&fd.text, dir, root)
            .iter()
            .any(|r| touched.contains(r))
        {
            add(p, &mut out);
        }
    }
    out
}

/// Hooks `git-hook install` sets up, and whether a finding blocks the git operation.
pub const HOOKS: [(&str, bool); 3] = [("post-checkout", false), ("post-merge", false), ("pre-commit", true)];
const MARKER: &str = "# doubleagent-hook";

fn sh_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

/// The commands a hook runs. `exe` is the doubleagent binary.
pub fn hook_body(exe: &Path, blocking: bool) -> String {
    let exe = sh_quote(&exe.to_string_lossy().replace('\\', "/"));
    let scan = if blocking {
        format!("{exe} scan --fail-on high --min-severity high \"$root\"")
    } else {
        format!("{exe} scan --min-severity medium \"$root\" || true")
    };
    format!(
        "root=\"$(git rev-parse --show-toplevel)\" || exit 0\n[ -x {exe} ] || {{ echo \"doubleagent not found at {exe}; skipping scan\" >&2; exit 0; }}\n{scan}\n"
    )
}

fn hook_script(exe: &Path, blocking: bool) -> String {
    format!(
        "#!/bin/sh\n{MARKER}: installed by `doubleagent git-hook install`. Delete this file to remove it.\n{}",
        hook_body(exe, blocking)
    )
}

/// The line that calls our `<name>.doubleagent` script from an existing hook.
pub fn chain_line(name: &str, blocking: bool) -> String {
    let call = format!("\"$(dirname \"$0\")/{name}.doubleagent\" \"$@\"");
    if blocking {
        format!("{call} || exit $?")
    } else {
        call
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum HookOutcome {
    /// No hook was there; ours was written.
    Written(PathBuf),
    /// Ours was there and was refreshed (or already current).
    Updated(PathBuf),
    /// Another hook was there. It was left alone; ours was written next to it as
    /// `ours`, and `existing` needs `line` added to run it (unless it already calls it).
    Chained {
        existing: PathBuf,
        ours: PathBuf,
        line: String,
        already_called: bool,
    },
}

fn write_hook(path: &Path, text: &str) -> Result<()> {
    std::fs::write(path, text).with_context(|| format!("writing {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755))?;
    }
    Ok(())
}

/// Install the hooks into `dir`. Never overwrites a hook that isn't ours: ours goes
/// next to it as `<name>.doubleagent`, and the caller tells the user what line to add.
pub fn install_hooks(dir: &Path, exe: &Path) -> Result<Vec<HookOutcome>> {
    std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    let mut out = Vec::new();
    for (name, blocking) in HOOKS {
        let path = dir.join(name);
        let script = hook_script(exe, blocking);
        match std::fs::read(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                write_hook(&path, &script)?;
                out.push(HookOutcome::Written(path));
            }
            Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
            Ok(existing) => {
                let existing = String::from_utf8_lossy(&existing);
                if existing.contains(MARKER) {
                    write_hook(&path, &script)?;
                    out.push(HookOutcome::Updated(path));
                } else {
                    let ours = dir.join(format!("{name}.doubleagent"));
                    write_hook(&ours, &script)?;
                    out.push(HookOutcome::Chained {
                        already_called: existing.contains(&format!("{name}.doubleagent")),
                        existing: path,
                        ours,
                        line: chain_line(name, blocking),
                    });
                }
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hooks_never_clobber() {
        let tmp = tempfile::Builder::new().prefix("doubleagent-test-").tempdir().unwrap();
        let dir = tmp.path().join("hooks");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("pre-commit"), "#!/bin/sh\necho mine\n").unwrap();
        let exe = Path::new("/opt/it's/doubleagent");
        let got = install_hooks(&dir, exe).unwrap();
        assert!(matches!(&got[0], HookOutcome::Written(_)));
        assert!(matches!(&got[2], HookOutcome::Chained { already_called: false, .. }));
        assert_eq!(std::fs::read_to_string(dir.join("pre-commit")).unwrap(), "#!/bin/sh\necho mine\n");
        let ours = std::fs::read_to_string(dir.join("pre-commit.doubleagent")).unwrap();
        assert!(ours.contains("--fail-on high") && ours.contains(r"'/opt/it'\''s/doubleagent'"));
        let again = install_hooks(&dir, exe).unwrap();
        assert!(matches!(&again[0], HookOutcome::Updated(_)));
    }

    #[test]
    fn parses_name_status() {
        let raw = b"M\0AGENTS.md\0R087\0old/CLAUDE.md\0new/CLAUDE.md\0D\0x y/a.md\0A\0b.sh\0";
        let got = parse_name_status(raw);
        assert_eq!(got.len(), 4);
        assert_eq!(got[0].status, 'M');
        assert_eq!(got[1].path, "new/CLAUDE.md");
        assert_eq!(got[1].from.as_deref(), Some("old/CLAUDE.md"));
        assert_eq!(got[2].path, "x y/a.md");
        assert_eq!(got[3].status, 'A');
    }

    #[test]
    fn rejects_option_like_refs() {
        assert!(check_ref("--output=/tmp/x").is_err());
        assert!(check_ref("HEAD~1").is_ok());
    }

    #[test]
    fn relative_paths() {
        let root = Path::new("/r");
        assert_eq!(rel_path(root, &join_rel(root, "a/b/AGENTS.md")).as_deref(), Some("a/b/AGENTS.md"));
        assert_eq!(rel_path(root, Path::new("/elsewhere/x")), None);
    }
}
