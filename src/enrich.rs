//! Context enricher: git provenance, dependency folders, parent/sibling
//! instruction files, symlinks and permissions.
//!
//! Git is run defensively: a cloned repo is attacker-controlled, and repo-local
//! config such as `core.fsmonitor` can execute programs. Every git call disables
//! fsmonitor, hooks and pagers, and only read-only plumbing commands are used.

use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::config::ProvenanceConfig;
use crate::model::Context;
use crate::scanner::{FileData, Matcher};

#[derive(Clone, Debug)]
struct GitRepo {
    root: PathBuf,
    remote: Option<String>,
}

/// A run batches its git lookups for a repo only when it has more candidates there than
/// this; smaller runs (watch batches, editor buffers) keep the per-file calls.
const BATCH_THRESHOLD: usize = 32;

/// Rough budget for the paths on one batched git command line, well under Windows' 32K limit.
const BATCH_ARG_CHARS: usize = 16_000;

/// Index and HEAD answers for a set of paths in one repo, fetched in a few git calls.
/// A part is None when its git call failed; lookups then fall back to per-file calls.
#[derive(Debug, Default)]
struct BatchAnswers {
    in_index: Option<HashSet<String>>,
    head: Option<HashMap<String, String>>,
}

/// Paths registered by `prefetch` for one repo; the git calls run once, on first use.
struct PendingBatch {
    rels: Vec<String>,
    wanted: HashSet<String>,
    answers: OnceLock<BatchAnswers>,
}

pub struct Enricher<'a> {
    cfg: &'a ProvenanceConfig,
    matcher: &'a Matcher,
    git_ok: bool,
    batch_threshold: usize,
    repos: Mutex<HashMap<PathBuf, Option<GitRepo>>>,
    batches: Mutex<HashMap<PathBuf, Arc<PendingBatch>>>,
    dir_listing: Mutex<HashMap<PathBuf, Vec<PathBuf>>>,
}

pub(crate) fn git_command() -> Command {
    let mut c = Command::new("git");
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        c.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    c
}

pub(crate) fn git_cmd(dir: &Path) -> Command {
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
pub(crate) fn head_blob(root: &Path, rel: &str) -> Option<String> {
    let (true, entry) = run_git(root, &["ls-tree", "HEAD", "--", rel])? else {
        return None;
    };
    let mut f = entry.split_whitespace();
    match (f.next(), f.next(), f.next()) {
        (Some(mode), Some("blob"), Some(id)) if mode.starts_with("100") => Some(id.to_string()),
        _ => None,
    }
}

/// Paths from `git ls-files -z` output.
fn parse_ls_files_z(out: &[u8]) -> HashSet<String> {
    out.split(|&b| b == 0)
        .filter(|p| !p.is_empty())
        .map(|p| String::from_utf8_lossy(p).into_owned())
        .collect()
}

/// Blob IDs of the regular files in `git ls-tree -z` output (`<mode> <type> <id>\t<path>`).
/// Symlinks (120000), gitlinks (160000) and trees are left out, as in `head_blob`.
fn parse_ls_tree_z(out: &[u8]) -> HashMap<String, String> {
    out.split(|&b| b == 0)
        .filter_map(|rec| {
            let rec = String::from_utf8_lossy(rec);
            let (meta, path) = rec.split_once('\t')?;
            let mut f = meta.split_whitespace();
            match (f.next(), f.next(), f.next()) {
                (Some(mode), Some("blob"), Some(id)) if mode.starts_with("100") => Some((path.to_string(), id.to_string())),
                _ => None,
            }
        })
        .collect()
}

/// Run `git <args> -- <rels>` in chunks that keep each command line short, concatenating
/// stdout. None if any chunk fails. Pathspecs are literal, so names with `*` or `[` match only themselves.
fn run_git_paths(root: &Path, args: &[&str], rels: &[String]) -> Option<Vec<u8>> {
    let mut all = Vec::new();
    let mut i = 0;
    while i < rels.len() {
        let mut cmd = git_cmd(root);
        cmd.env("GIT_LITERAL_PATHSPECS", "1").args(args).arg("--");
        let mut chars = 0;
        while i < rels.len() && (chars == 0 || chars + rels[i].len() + 3 <= BATCH_ARG_CHARS) {
            chars += rels[i].len() + 3;
            cmd.arg(&rels[i]);
            i += 1;
        }
        let out = cmd.output().ok()?;
        if !out.status.success() {
            return None;
        }
        all.extend_from_slice(&out.stdout);
    }
    Some(all)
}

fn fetch_batch(root: &Path, rels: &[String]) -> BatchAnswers {
    BatchAnswers {
        in_index: run_git_paths(root, &["ls-files", "-z"], rels).map(|o| parse_ls_files_z(&o)),
        head: run_git_paths(root, &["ls-tree", "-z", "HEAD"], rels).map(|o| parse_ls_tree_z(&o)),
    }
}

/// Git blob ID of `bytes`: SHA-1, or SHA-256 for repos that use that object format.
pub(crate) fn blob_id(bytes: &[u8], sha256: bool) -> String {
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
/// None when only part of the file was read, or when it isn't valid UTF-8 (the analyzed
/// text then holds replacement characters, so it can't be compared with git's bytes).
fn same_as_head(head: &str, fd: &FileData) -> Option<bool> {
    if fd.truncated || fd.text.contains('\u{FFFD}') {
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

/// Folders under home holding user-level agent settings, rules and memory.
const USER_AGENT_DIRS: &[&str] = &[
    ".claude",
    ".codex",
    ".gemini",
    ".cursor",
    ".codeium",
    ".config/goose",
    ".config/opencode",
];

/// A user-level agent file outside any repository: `~/.claude.json`, files under the
/// agents' home folders, Copilot's memory under app data. Such files are rewritten by the
/// tools themselves and never live in a repo, so repo-based provenance doesn't apply.
pub fn is_global(path: &Path, ctx: &Context) -> bool {
    if ctx.git_root.is_some() || ctx.archive.is_some() {
        return false;
    }
    if crate::analyzer::is_home_claude_json(path) || crate::scanner::slash_path(path).contains("/GitHub.copilot-chat/") {
        return true;
    }
    dirs::home_dir().is_some_and(|h| USER_AGENT_DIRS.iter().any(|d| path.starts_with(h.join(d))))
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
            batch_threshold: BATCH_THRESHOLD,
            repos: Mutex::new(HashMap::new()),
            batches: Mutex::new(HashMap::new()),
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
        // `origin`, or else the first other remote (a fork's `upstream`, a renamed remote).
        let remote = if self.git_ok {
            run_git(&root, &["config", "--get-regexp", r"^remote\..*\.url$"])
                .filter(|(ok, _)| *ok)
                .and_then(|(_, s)| {
                    let urls: Vec<(String, String)> = s
                        .lines()
                        .filter_map(|l| l.split_once(' ').map(|(k, v)| (k.to_string(), v.trim().to_string())))
                        .collect();
                    urls.iter()
                        .find(|(k, _)| k == "remote.origin.url")
                        .or_else(|| urls.first())
                        .map(|(_, v)| sanitize_remote(v))
                })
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

    /// Register the candidates of a run so that repos holding more than `BATCH_THRESHOLD`
    /// of them answer index and HEAD lookups from a few path-limited git calls instead of
    /// two per file. The calls run on the first `enrich` in that repo, once.
    pub fn prefetch(&self, paths: &[PathBuf]) {
        if !self.git_ok {
            return;
        }
        let mut by_repo: HashMap<PathBuf, Vec<String>> = HashMap::new();
        let mut roots: HashMap<PathBuf, Option<PathBuf>> = HashMap::new();
        for path in paths {
            let dir = path.parent().unwrap_or(Path::new("."));
            let root = roots.entry(dir.to_path_buf()).or_insert_with(|| Self::find_git_root(dir));
            let Some(root) = root else { continue };
            if let Ok(rel) = path.strip_prefix(&*root) {
                by_repo
                    .entry(root.clone())
                    .or_default()
                    .push(rel.to_string_lossy().replace('\\', "/"));
            }
        }
        let mut batches = self.batches.lock().unwrap();
        for (root, mut rels) in by_repo {
            rels.sort();
            rels.dedup();
            if rels.len() > self.batch_threshold && !batches.contains_key(&root) {
                let wanted = rels.iter().cloned().collect();
                batches.insert(
                    root,
                    Arc::new(PendingBatch {
                        rels,
                        wanted,
                        answers: OnceLock::new(),
                    }),
                );
            }
        }
    }

    /// Prefetched (in_index, head blob) for `rel`, or None to ask git per file.
    /// A part is None inside when that batched call failed.
    fn batched(&self, root: &Path, rel: &str) -> Option<(Option<bool>, Option<Option<String>>)> {
        let batch = self.batches.lock().unwrap().get(root).cloned()?;
        if !batch.wanted.contains(rel) {
            return None;
        }
        // Lock released: workers that arrive together wait here on one fetch.
        let a = batch.answers.get_or_init(|| fetch_batch(root, &batch.rels));
        Some((
            a.in_index.as_ref().map(|s| s.contains(rel)),
            a.head.as_ref().map(|h| h.get(rel).cloned()),
        ))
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

    /// Folder-wide rule files kept in subfolders of `dir` (`.github/instructions/`,
    /// `.cursor/rules/`, ...): they apply to `dir` like its own instruction files (cached).
    fn rule_folder_files_in(&self, dir: &Path) -> Vec<PathBuf> {
        let key = dir.join("\0rule-folders");
        if let Some(v) = self.dir_listing.lock().unwrap().get(&key) {
            return v.clone();
        }
        let mut v: Vec<PathBuf> = Vec::new();
        let copilot = dir.join(".github").join("copilot-instructions.md");
        if copilot.is_file() {
            v.push(copilot);
        }
        for sub in [".github/instructions", ".cursor/rules", ".claude/rules", ".windsurf/rules"] {
            if let Ok(rd) = std::fs::read_dir(dir.join(sub)) {
                v.extend(
                    rd.filter_map(|e| e.ok())
                        .filter(|e| e.file_type().map(|t| t.is_file()).unwrap_or(false))
                        .map(|e| e.path())
                        .filter(|p| self.matcher.is_candidate(p) && !unscoped(p)),
                );
            }
        }
        v.sort();
        self.dir_listing.lock().unwrap().insert(key, v.clone());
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
                    let (cached_index, cached_head) = self.batched(&repo.root, &rel).unwrap_or((None, None));
                    let in_index =
                        cached_index.or_else(|| run_git(&repo.root, &["ls-files", "--error-unmatch", "--", &rel]).map(|(ok, _)| ok));
                    let head = cached_head.unwrap_or_else(|| head_blob(&repo.root, &rel));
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
            // Not the file itself or its peers in the same rules folder: they don't shadow each other.
            for p in self.rule_folder_files_in(d) {
                if p != *path && p.parent() != Some(dir) {
                    ctx.parents.push(p);
                }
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
    use super::*;
    use crate::config::ScanConfig;
    use crate::scanner::{read_candidate, ReadOutcome};

    #[test]
    fn rule_folders_in_ancestors_are_parents() {
        let tmp = tempfile::Builder::new().prefix("doubleagent-test-").tempdir().unwrap();
        let r = tmp.path();
        for f in [
            ".github/copilot-instructions.md",
            ".cursor/rules/style.mdc",
            "sub/AGENTS.md",
            "sub/.cursor/rules/a.mdc",
            "sub/.cursor/rules/b.mdc",
        ] {
            std::fs::create_dir_all(r.join(f).parent().unwrap()).unwrap();
            std::fs::write(r.join(f), "x\n").unwrap();
        }
        let cfg = ProvenanceConfig {
            use_git: false,
            ..ProvenanceConfig::default()
        };
        let scan = ScanConfig::default();
        let matcher = Matcher::new(&scan).unwrap();
        let en = Enricher::new(&cfg, &matcher);
        let parents = |f: &str| {
            let ReadOutcome::Read(fd) = read_candidate(&r.join(f), &scan).unwrap() else {
                panic!()
            };
            en.enrich(&fd).parents
        };
        let p = parents("sub/AGENTS.md");
        assert!(p.contains(&r.join(".github/copilot-instructions.md")), "{p:?}");
        assert!(p.contains(&r.join(".cursor/rules/style.mdc")), "{p:?}");
        // A rules file is not shadowed by itself or its peers.
        let p = parents("sub/.cursor/rules/a.mdc");
        assert!(
            !p.contains(&r.join("sub/.cursor/rules/a.mdc")) && !p.contains(&r.join("sub/.cursor/rules/b.mdc")),
            "{p:?}"
        );
        assert!(p.contains(&r.join("sub/AGENTS.md")), "{p:?}");
    }

    #[test]
    fn parses_ls_files_z() {
        let got = parse_ls_files_z(b"AGENTS.md\0a b/CLAUDE.md\0dir/with\ttab.md\0");
        let want: HashSet<String> = ["AGENTS.md", "a b/CLAUDE.md", "dir/with	tab.md"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        assert_eq!(got, want);
        assert!(parse_ls_files_z(b"").is_empty());
    }

    #[test]
    fn parses_ls_tree_z_regular_files_only() {
        let out = b"100644 blob 1111111111111111111111111111111111111111\ta b/AGENTS.md\x00100755 blob 2222222222222222222222222222222222222222\trun me.md\x00120000 blob 3333333333333333333333333333333333333333\tlink/CLAUDE.md\x00160000 commit 4444444444444444444444444444444444444444\tsub\x00040000 tree 5555555555555555555555555555555555555555\tdocs\x00";
        let got = parse_ls_tree_z(out);
        assert_eq!(got.len(), 2);
        assert_eq!(got["a b/AGENTS.md"], "1111111111111111111111111111111111111111");
        assert_eq!(got["run me.md"], "2222222222222222222222222222222222222222");
    }

    fn git(dir: &Path, args: &[&str]) {
        let ok = git_command()
            .arg("-C")
            .arg(dir)
            .args([
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@example.invalid",
                "-c",
                "commit.gpgsign=false",
            ])
            .args(args)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        assert!(ok, "git {args:?} failed");
    }

    #[test]
    fn batched_answers_match_per_file() {
        let prov = ProvenanceConfig::default();
        let scan = ScanConfig::default();
        let matcher = Matcher::new(&scan).unwrap();
        let per_file = Enricher::new(&prov, &matcher);
        if !per_file.git_ok {
            eprintln!("git not on PATH; skipping");
            return;
        }
        let tmp = tempfile::Builder::new().prefix("doubleagent-test-").tempdir().unwrap();
        let root = tmp.path();
        git(root, &["init", "-q"]);
        let write = |rel: &str, text: &str| {
            let p = root.join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, text).unwrap();
        };
        write(
            "AGENTS.md",
            "# root
",
        );
        write(
            "a b/CLAUDE.md",
            "# spaced
",
        );
        write(
            "modified/AGENTS.md",
            "# before
",
        );
        write(
            "stale/AGENTS.md",
            "# dropped from the index
",
        );
        git(root, &["add", "-A"]);
        git(root, &["commit", "-q", "-m", "init"]);
        write(
            "modified/AGENTS.md",
            "# after
",
        );
        write(
            "staged/AGENTS.md",
            "# staged
",
        );
        git(root, &["add", "staged/AGENTS.md"]);
        git(root, &["rm", "-q", "--cached", "stale/AGENTS.md"]);
        write(
            "untracked/AGENTS.md",
            "# untracked
",
        );

        let rels = [
            "AGENTS.md",
            "a b/CLAUDE.md",
            "modified/AGENTS.md",
            "stale/AGENTS.md",
            "staged/AGENTS.md",
            "untracked/AGENTS.md",
        ];
        let paths: Vec<PathBuf> = rels.iter().map(|r| root.join(r)).collect();
        let mut batched = Enricher::new(&prov, &matcher);
        batched.batch_threshold = 0;
        batched.prefetch(&paths);

        let mut got = Vec::new();
        for p in &paths {
            let ReadOutcome::Read(fd) = read_candidate(p, &scan).unwrap() else {
                panic!("{} not read", p.display())
            };
            let a = per_file.enrich(&fd);
            let b = batched.enrich(&fd);
            assert_eq!(
                (a.git_tracked, a.git_dirty, &a.last_commit),
                (b.git_tracked, b.git_dirty, &b.last_commit),
                "{}",
                p.display()
            );
            got.push((b.git_tracked, b.git_dirty));
        }
        assert_eq!(
            got,
            [
                (Some(true), Some(false)),
                (Some(true), Some(false)),
                (Some(true), Some(true)),
                (Some(true), Some(false)),
                (Some(true), Some(true)),
                (Some(false), None),
            ]
        );

        // The batch really answered: both calls succeeded and saw the spaced path.
        let batches = batched.batches.lock().unwrap();
        let answers = batches.values().next().unwrap().answers.get().unwrap();
        assert!(answers.in_index.as_ref().unwrap().contains("a b/CLAUDE.md"));
        assert!(answers.head.as_ref().unwrap().contains_key("a b/CLAUDE.md"));
    }

    #[test]
    fn strips_creds() {
        assert_eq!(sanitize_remote("https://user:tok@github.com/a/b.git"), "https://github.com/a/b.git");
        assert_eq!(sanitize_remote("git@github.com:a/b.git"), "git@github.com:a/b.git");
    }
}
