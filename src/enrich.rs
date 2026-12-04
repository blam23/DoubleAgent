//! Context enricher: git provenance, dependency folders, parent/sibling
//! instruction files, symlinks and permissions.
//!
//! Git is run defensively: a cloned repo is attacker-controlled, and repo-local
//! config such as `core.fsmonitor` can execute programs. Every git call disables
//! fsmonitor, hooks and pagers, and only read-only plumbing commands are used.

use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::config::ProvenanceConfig;
use crate::model::Context;
use crate::scanner::{FileData, Matcher};

#[derive(Clone, Debug)]
struct GitRepo {
    root: PathBuf,
    remote: Option<String>,
}

pub struct Enricher<'a> {
    cfg: &'a ProvenanceConfig,
    matcher: &'a Matcher,
    git_ok: bool,
    repos: Mutex<HashMap<PathBuf, Option<GitRepo>>>,
    dir_listing: Mutex<HashMap<PathBuf, Vec<PathBuf>>>,
}

fn git_command() -> Command {
    let mut c = Command::new("git");
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        c.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    c
}

fn git_cmd(dir: &Path) -> Command {
    let mut c = git_command();
    c.arg("-C")
        .arg(dir)
        .args([
            "-c",
            "core.fsmonitor=false",
            "-c",
            "core.untrackedCache=false",
            "-c",
            "core.hooksPath=",
            "--no-pager",
        ])
        .env("GIT_OPTIONAL_LOCKS", "0")
        // Never inherit our stdin: a host (like the language server) may be blocked reading it.
        .stdin(Stdio::null())
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    c
}

fn run_git(dir: &Path, args: &[&str]) -> Option<(bool, String)> {
    let out = git_cmd(dir).args(args).output().ok()?;
    Some((out.status.success(), String::from_utf8_lossy(&out.stdout).trim().to_string()))
}

/// HEAD's blob ID for `rel`, if it is a regular file there.
fn head_blob(root: &Path, rel: &str) -> Option<String> {
    let (true, entry) = run_git(root, &["ls-tree", "HEAD", "--", rel])? else {
        return None;
    };
    let mut f = entry.split_whitespace();
    match (f.next(), f.next(), f.next()) {
        (Some(mode), Some("blob"), Some(id)) if mode.starts_with("100") => Some(id.to_string()),
        _ => None,
    }
}

/// Git blob ID of `bytes`: SHA-1, or SHA-256 for repos that use that object format.
fn blob_id(bytes: &[u8], sha256: bool) -> String {
    let header = format!("blob {}\0", bytes.len());
    if sha256 {
        hex::encode(Sha256::new().chain_update(&header).chain_update(bytes).finalize())
    } else {
        hex::encode(Sha1::new().chain_update(&header).chain_update(bytes).finalize())
    }
}

/// Are the analyzed bytes HEAD's copy? Hashed here rather than by `git hash-object`,
/// so no repo-configured filter runs and the bytes are exactly the ones analyzed.
/// Also tried with CRLF turned back into LF, for core.autocrlf checkouts.
/// None when only part of the file was read.
fn same_as_head(head: &str, fd: &FileData) -> Option<bool> {
    if fd.truncated {
        return None;
    }
    let sha256 = head.len() == 64;
    if blob_id(fd.text.as_bytes(), sha256) == head {
        return Some(true);
    }
    let lf = fd.text.replace("\r\n", "\n");
    Some(lf.len() != fd.text.len() && blob_id(lf.as_bytes(), sha256) == head)
}

/// Where the OS recorded that the file was downloaded from: the Windows Mark of the
/// Web (`Zone.Identifier` stream, Internet or Untrusted zone) or the macOS quarantine
/// attribute. Query strings are dropped from URLs.
fn downloaded_from(path: &Path) -> Option<String> {
    #[cfg(windows)]
    {
        let mut stream = path.as_os_str().to_owned();
        stream.push(":Zone.Identifier");
        let text = std::fs::read_to_string(&stream).ok()?;
        let field = |k: &str| text.lines().find_map(|l| l.trim().strip_prefix(k).map(|v| v.trim().to_string()));
        let zone: u32 = field("ZoneId=")?.parse().ok()?;
        if zone < 3 {
            return None;
        }
        let source = field("HostUrl=")
            .filter(|u| u != "about:internet")
            .or_else(|| field("ReferrerUrl="))
            .map(|u| u.split(['?', '#']).next().unwrap_or("").to_string())
            .filter(|u| !u.is_empty());
        Some(source.unwrap_or_else(|| format!("(zone {zone}, no source recorded)")))
    }
    #[cfg(target_os = "macos")]
    {
        let out = Command::new("xattr")
            .args(["-p", "com.apple.quarantine"])
            .arg(path)
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        // flags;timestamp;agent;uuid
        let v = String::from_utf8_lossy(&out.stdout);
        let agent = v.trim().split(';').nth(2).filter(|a| !a.is_empty()).unwrap_or("unknown app");
        Some(format!("(quarantined by {agent})"))
    }
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        let _ = path;
        None
    }
}

/// Files that don't apply to the folder they sit in: agent configs (settings, MCP lists)
/// and skills, which load only when invoked.
fn unscoped(path: &Path) -> bool {
    crate::analyzer::is_agent_config(path)
        || path.file_name().is_some_and(|n| n.eq_ignore_ascii_case("SKILL.md"))
        || crate::scanner::is_on_demand(path)
        || crate::scanner::is_memory_file(path)
}

/// Strip credentials from a remote URL before it is stored or reported.
fn sanitize_remote(u: &str) -> String {
    if let Some((scheme, rest)) = u.split_once("://") {
        if let Some((_, host)) = rest.split_once('@') {
            return format!("{scheme}://{host}");
        }
    }
    u.to_string()
}

impl<'a> Enricher<'a> {
    pub fn new(cfg: &'a ProvenanceConfig, matcher: &'a Matcher) -> Self {
        let git_ok = cfg.use_git
            && git_command()
                .arg("--version")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
        Self {
            cfg,
            matcher,
            git_ok,
            repos: Mutex::new(HashMap::new()),
            dir_listing: Mutex::new(HashMap::new()),
        }
    }

    fn find_git_root(start: &Path) -> Option<PathBuf> {
        let mut cur = Some(start);
        while let Some(d) = cur {
            if d.join(".git").exists() {
                return Some(d.to_path_buf());
            }
            cur = d.parent();
        }
        None
    }

    fn repo_for(&self, dir: &Path) -> Option<GitRepo> {
        let root = Self::find_git_root(dir)?;
        if let Some(r) = self.repos.lock().unwrap().get(&root) {
            return r.clone();
        }
        let remote = if self.git_ok {
            run_git(&root, &["config", "--get", "remote.origin.url"])
                .filter(|(ok, _)| *ok)
                .map(|(_, s)| sanitize_remote(&s))
                .filter(|s| !s.is_empty())
        } else {
            None
        };
        let repo = Some(GitRepo {
            root: root.clone(),
            remote,
        });
        self.repos.lock().unwrap().insert(root, repo.clone());
        repo
    }

    /// Instruction files directly inside `dir` (cached).
    fn instruction_files_in(&self, dir: &Path) -> Vec<PathBuf> {
        if let Some(v) = self.dir_listing.lock().unwrap().get(dir) {
            return v.clone();
        }
        let mut v: Vec<PathBuf> = std::fs::read_dir(dir)
            .map(|rd| {
                rd.filter_map(|e| e.ok())
                    .filter(|e| e.file_type().map(|t| t.is_file() || t.is_symlink()).unwrap_or(false))
                    .filter(|e| self.matcher.is_candidate_name(&e.file_name().to_string_lossy()))
                    .map(|e| e.path())
                    .filter(|p| !unscoped(p))
                    .collect()
            })
            .unwrap_or_default();
        v.sort();
        self.dir_listing.lock().unwrap().insert(dir.to_path_buf(), v.clone());
        v
    }

    /// Dependency / vendor trees and risky locations, from the path alone.
    fn locate(&self, path: &Path, ctx: &mut Context) {
        let lower: Vec<String> = path.components().map(|c| c.as_os_str().to_string_lossy().to_lowercase()).collect();
        let deps: Vec<String> = self.cfg.dependency_dirs.iter().map(|d| d.to_lowercase()).collect();
        ctx.dependency_dir = lower.iter().find(|c| deps.contains(c)).cloned();
        if lower.iter().any(|c| c == "downloads") {
            ctx.location_hint = Some("downloads".into());
        } else if lower.iter().any(|c| c == "temp" || c == "tmp") {
            ctx.location_hint = Some("temp".into());
        }
    }

    fn recent(&self, mtime: i64) -> bool {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        mtime > 0 && now - mtime < (self.cfg.recent_hours as i64) * 3600
    }

    /// Context for an entry inside `archive`: where the archive sits and came from. There is
    /// no git state, parent chain or symlink for a file that hasn't been unpacked.
    pub fn enrich_archived(&self, fd: &FileData, archive: &Path) -> Context {
        let mut ctx = Context::default();
        self.locate(archive, &mut ctx);
        ctx.downloaded_from = downloaded_from(archive);
        ctx.recently_modified = self.recent(fd.mtime);
        ctx.archive = Some(archive.to_path_buf());
        ctx
    }

    pub fn enrich(&self, fd: &FileData) -> Context {
        let path = &fd.path;
        let dir = path.parent().unwrap_or(Path::new("."));
        let mut ctx = Context::default();

        if let Some(repo) = self.repo_for(dir) {
            ctx.git_root = Some(repo.root.clone());
            ctx.git_remote = repo.remote.clone();
            if self.git_ok {
                if let Ok(rel) = path.strip_prefix(&repo.root) {
                    let rel = rel.to_string_lossy().replace('\\', "/");
                    let in_index = run_git(&repo.root, &["ls-files", "--error-unmatch", "--", &rel]).map(|(ok, _)| ok);
                    let head = head_blob(&repo.root, &rel);
                    let same = head.as_deref().and_then(|h| same_as_head(h, fd));
                    // Some tools leave a clone with an empty or stale index, so `ls-files` can
                    // miss a committed file: count it as tracked when its bytes are HEAD's.
                    ctx.git_tracked = match in_index {
                        Some(false) if same == Some(true) => Some(true),
                        t => t,
                    };
                    if ctx.git_tracked == Some(true) {
                        // Staged but never committed, or edited since the last commit.
                        ctx.git_dirty = match (&head, same) {
                            (None, _) => Some(true),
                            (Some(_), s) => s.map(|s| !s),
                        };
                        ctx.last_commit = run_git(
                            &repo.root,
                            &["log", "-1", "--no-show-signature", "--format=%an <%ae> %cI %h", "--", &rel],
                        )
                        .filter(|(ok, s)| *ok && !s.is_empty())
                        .map(|(_, s)| s);
                    }
                }
            }
        }

        self.locate(path, &mut ctx);
        ctx.symlink_target = fd.symlink_target.clone();
        ctx.world_writable = fd.world_writable;
        ctx.downloaded_from = downloaded_from(path);
        ctx.recently_modified = self.recent(fd.mtime);

        // Parent chain: instruction files in ancestor folders up to the git root
        // (or the filesystem root when the file isn't in a repo). A file at the repo
        // root has none: folders above it belong to another project.
        // Agent configs and skills neither override nor are overridden by folder instruction files.
        let stop = ctx.git_root.clone();
        let config = unscoped(path);
        let mut cur = if config || stop.as_deref() == Some(dir) {
            None
        } else {
            dir.parent()
        };
        while let Some(d) = cur {
            for p in self.instruction_files_in(d) {
                ctx.parents.push(p);
            }
            if stop.as_deref() == Some(d) {
                break;
            }
            cur = d.parent();
        }
        if !config {
            ctx.siblings = self.instruction_files_in(dir).into_iter().filter(|p| p != path).collect();
        }
        ctx
    }
}

#[cfg(test)]
mod tests {
    use super::sanitize_remote;
    #[test]
    fn strips_creds() {
        assert_eq!(sanitize_remote("https://user:tok@github.com/a/b.git"), "https://github.com/a/b.git");
        assert_eq!(sanitize_remote("git@github.com:a/b.git"), "git@github.com:a/b.git");
    }
}
