//! Candidate discovery (parallel walker) and safe file reading.

use anyhow::{Context as _, Result};
use globset::{Glob, GlobSet, GlobSetBuilder};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::UNIX_EPOCH;

use crate::config::ScanConfig;

#[derive(Debug, Clone)]
pub struct Skipped {
    pub path: PathBuf,
    pub reason: String,
}

/// Decides whether a path is an agent instruction file.
pub struct Matcher {
    names: HashSet<String>,
    patterns: GlobSet,
    exclude_dirs: HashSet<String>,
    exclude: GlobSet,
}

fn build_set(globs: &[String]) -> Result<GlobSet> {
    let mut b = GlobSetBuilder::new();
    for g in globs {
        let glob = globset::GlobBuilder::new(g)
            .case_insensitive(true)
            .literal_separator(false)
            .build()
            .with_context(|| format!("bad glob {g}"))?;
        b.add(glob);
    }
    Ok(b.build()?)
}

pub fn glob_set(globs: &[String]) -> Result<GlobSet> {
    build_set(globs)
}

/// Fixed globs where `*` stays within one folder.
fn fixed_set(globs: &[&str]) -> GlobSet {
    let mut b = GlobSetBuilder::new();
    for g in globs {
        b.add(
            globset::GlobBuilder::new(g)
                .case_insensitive(true)
                .literal_separator(true)
                .build()
                .unwrap(),
        );
    }
    b.build().unwrap()
}

/// File-backed agent memory: notes an agent writes for itself and loads every session.
pub const MEMORY_GLOBS: &[&str] = &[
    "**/.claude/projects/*/memory/*.md",
    "**/.codex/memories/*.md",
    "**/.codex/memories_v2/*.md",
    "**/.claude/agent-memory/*.md",
    "**/.codeium/windsurf/memories/*.md",
    "**/.goose/memory/*.{txt,md}",
    "**/.config/goose/memory/*.{txt,md}",
    "**/GitHub.copilot-chat/memory-tool/memories/*.md",
    "**/.memory-bank/*.md",
];

/// Files an agent loads on request (a command, agent, prompt or workflow), not for every
/// request in the folder, so they don't override the folder's instruction files.
pub const ON_DEMAND_GLOBS: &[&str] = &[
    "**/.claude/commands/**/*.md",
    "**/.claude/agents/**/*.md",
    "**/.claude/plugins/**/commands/**/*.md",
    "**/.claude/plugins/**/agents/**/*.md",
    "**/.github/prompts/*.prompt.md",
    "**/.github/agents/*.md",
    "**/.github/chatmodes/*.chatmode.md",
    "**/.windsurf/workflows/*.md",
    "**/.agent/workflows/*.md",
    "**/.cursor/agents/*.md",
    "**/.opencode/{agent,agents,command,commands,skill,skills}/**/*.md",
    "**/.config/opencode/{agent,agents,command,commands,skill,skills}/**/*.md",
    "**/*.{agent,prompt,chatmode}.md",
    "**/.claude/output-styles/**/*.md",
    "**/.claude/plugins/**/output-styles/**/*.md",
    "**/.codex/prompts/*.md",
    "**/.cursor/commands/**/*.md",
    "**/.cursor/plugins/**/{agents,commands}/**/*.md",
    "**/.gemini/agents/*.md",
    "**/.gemini/extensions/**/agents/*.md",
    "**/.devin/workflows/*.md",
    "**/global_workflows/*.md",
    "**/.roo/commands/*.md",
    "**/.kilo/{agent,agents,commands}/*.md",
    "**/.kiro/agents/*.md",
    "**/.factory/droids/*.md",
    "**/.openhands/{microagents,skills}/**/*.md",
];

// Built like the scan patterns (`*` may cross folders), so every file a memory pattern
// brings into a scan is also classed as memory.
static MEMORY_SET: std::sync::LazyLock<GlobSet> =
    std::sync::LazyLock::new(|| build_set(&MEMORY_GLOBS.iter().map(|g| g.to_string()).collect::<Vec<_>>()).expect("memory globs compile"));
static ON_DEMAND_SET: std::sync::LazyLock<GlobSet> = std::sync::LazyLock::new(|| fixed_set(ON_DEMAND_GLOBS));

/// The default pattern for Cline/Roo's unhidden memory bank.
pub const MEMORY_BANK_PATTERN: &str = "**/memory-bank/*.md";

/// Unhidden `memory-bank` folders above `path`. Scan patterns let `*` cross folders, so
/// `MEMORY_BANK_PATTERN` matches a file at any depth below one.
fn memory_banks(path: &Path) -> impl Iterator<Item = &Path> {
    path.ancestors()
        .skip(1)
        .filter(|d| d.file_name().is_some_and(|n| n.eq_ignore_ascii_case("memory-bank")))
}

fn is_md(path: &Path) -> bool {
    path.extension().is_some_and(|e| e.eq_ignore_ascii_case("md"))
}

/// Every default filename and pattern except `MEMORY_BANK_PATTERN`.
static OTHER_DEFAULTS: std::sync::LazyLock<Matcher> = std::sync::LazyLock::new(|| {
    let mut cfg = ScanConfig::default();
    cfg.patterns.retain(|p| p != MEMORY_BANK_PATTERN);
    Matcher::new(&cfg).expect("default patterns compile")
});

/// A `.md` file below an unhidden `memory-bank/` that no other default name or pattern
/// covers, so it is a candidate only through the broad `MEMORY_BANK_PATTERN`.
pub fn memory_bank_only(path: &Path) -> bool {
    is_md(path) && memory_banks(path).next().is_some() && !OTHER_DEFAULTS.matches(path)
}

/// Is this an agent memory file? A file below Cline/Roo's unhidden `memory-bank/` counts
/// only with `.clinerules` or `.roo/` beside that folder.
pub fn is_memory_file(path: &Path) -> bool {
    let s = slash_path(path);
    if MEMORY_SET.is_match(&s) {
        return true;
    }
    is_md(path)
        && memory_banks(path)
            .filter_map(Path::parent)
            .any(|project| present(&project.join(".clinerules")) || present(&project.join(".roo")))
}

/// Is this a command, agent, prompt or workflow file that loads only on request?
pub fn is_on_demand(path: &Path) -> bool {
    ON_DEMAND_SET.is_match(slash_path(path))
}

/// Normalise to forward slashes for glob matching (Windows paths included).
pub fn slash_path(p: &Path) -> String {
    p.to_string_lossy().replace('\\', "/")
}

impl Matcher {
    pub fn new(cfg: &ScanConfig) -> Result<Self> {
        let _ = Glob::new("x"); // keep the import meaningful across globset versions
        Ok(Self {
            names: cfg.filenames.iter().map(|n| n.to_lowercase()).collect(),
            patterns: build_set(&cfg.patterns)?,
            exclude_dirs: cfg.exclude_dirs.iter().map(|n| n.to_lowercase()).collect(),
            exclude: build_set(&cfg.exclude_globs)?,
        })
    }

    pub fn is_candidate(&self, path: &Path) -> bool {
        let Some(name) = path.file_name().map(|n| n.to_string_lossy().to_lowercase()) else {
            return false;
        };
        if self.is_excluded(path) || dependency_noise(path, &name) {
            return false;
        }
        self.names.contains(&name) || self.patterns.is_match(slash_path(path)) || self.matches_as_git_file(path)
    }

    /// Would `path` match if the git folder it lies in (a bare repository) were called `.git`?
    /// Patterns without `.git/config` or `.git/hooks/*` leave these out as well.
    fn matches_as_git_file(&self, path: &Path) -> bool {
        let usual = match git_file_kind(path) {
            Some(GitFile::Config) => Path::new("/.git/config").to_path_buf(),
            Some(GitFile::Hook) => Path::new("/.git/hooks").join(path.file_name().unwrap_or_default()),
            None => return false,
        };
        self.patterns.is_match(slash_path(&usual))
    }

    /// Matched by a filename or pattern, exclusions aside.
    fn matches(&self, path: &Path) -> bool {
        path.file_name()
            .is_some_and(|n| self.names.contains(&n.to_string_lossy().to_lowercase()))
            || self.patterns.is_match(slash_path(path))
    }

    pub fn is_candidate_name(&self, name: &str) -> bool {
        self.names.contains(&name.to_lowercase())
    }

    pub fn is_excluded_dir_name(&self, name: &str) -> bool {
        self.exclude_dirs.contains(&name.to_lowercase())
    }

    /// Is the folder `dir` one the walk leaves out? By name, except where that name would
    /// hide something agents load (see `loaded_folder`) or isn't build output after all.
    pub fn is_excluded_dir(&self, dir: &Path) -> bool {
        let Some(name) = dir.file_name().map(|n| n.to_string_lossy().to_lowercase()) else {
            return false;
        };
        self.exclude_dirs.contains(&name)
            && !(matches!(name.as_str(), "target" | ".cache") && loaded_folder(dir))
            && !(name == "target" && not_build_output(dir))
    }

    pub fn is_excluded(&self, path: &Path) -> bool {
        if !self.exclude.is_empty() && self.exclude.is_match(slash_path(path)) {
            return true;
        }
        // `.git` is never walked, but its hooks and config run programs.
        let start = match git_file(path) {
            Some(git_dir) => git_dir,
            None => path,
        };
        start.ancestors().skip(1).any(|d| self.is_excluded_dir(d))
    }
}

fn named(p: &Path, name: &str) -> bool {
    p.file_name().is_some_and(|f| f.eq_ignore_ascii_case(name))
}

/// The `.git` folder holding `path`, when that is a hook (git runs only names without an
/// extension) or a config, also a worktree's own.
fn git_file(path: &Path) -> Option<&Path> {
    let dir = path.parent()?;
    if named(path, "config") || named(path, "config.worktree") {
        let worktree = || dir.parent().filter(|w| named(w, "worktrees")).and_then(Path::parent);
        return if named(dir, ".git") {
            Some(dir)
        } else {
            worktree().filter(|g| named(path, "config.worktree") && named(g, ".git"))
        };
    }
    let hook = named(dir, "hooks") && path.extension().is_none();
    dir.parent().filter(|g| hook && named(g, ".git"))
}

/// What git reads from its own folder and runs programs for.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum GitFile {
    Config,
    Hook,
}

/// Is `path` a config or hook of a git folder: `.git`, or one recognized by its layout?
/// The disk is only looked at for a file with such a name.
pub fn git_file_kind(path: &Path) -> Option<GitFile> {
    let dir = path.parent()?;
    let (kind, git) = if named(path, "config") || named(path, "config.worktree") {
        (GitFile::Config, dir)
    } else if named(dir, "hooks") && path.extension().is_none() {
        (GitFile::Hook, dir.parent()?)
    } else {
        return None;
    };
    (git_file(path).is_some() || git_layout(git)).then_some(kind)
}

/// Does `dir` look like a git folder under another name? Git uses a bare repository as soon as
/// it runs inside one. Refs may all be packed, but `refs` itself has to exist. `HEAD` isn't asked
/// for: a folder others name in `commondir` works without one.
fn git_layout(dir: &Path) -> bool {
    let has = |n: &str| present(&dir.join(n));
    !links_to_network(dir) && ((has("objects") && has("refs")) || (has("HEAD") && has("commondir")))
}

/// Hooks and configs in the git folder `git`: a `.git` the walk skips, or a bare repository.
pub(crate) fn git_files(git: &Path) -> Vec<PathBuf> {
    // A repository can commit `hooks` as a link to a share.
    let list = |dir: PathBuf| {
        let dir = Some(dir).filter(|d| !links_to_network(d));
        dir.and_then(|d| std::fs::read_dir(d).ok())
            .into_iter()
            .flatten()
            .filter_map(|e| e.ok())
    };
    list(git.join("hooks"))
        .map(|e| e.path())
        .chain(list(git.join("worktrees")).map(|e| e.path().join("config.worktree")))
        .chain([git.join("config"), git.join("config.worktree")])
        .filter(|p| git_file_kind(p).is_some() && here(p))
        .collect()
}

/// Project manifests and scripts by the thousand inside installed packages: they act only
/// when their package is installed or run, not when an agent opens the folder.
fn dependency_noise(path: &Path, name: &str) -> bool {
    let generic = matches!(
        name,
        "package.json" | ".env" | ".envrc" | "devcontainer.json" | ".devcontainer.json" | ".lsp.json"
    ) || matches!(name.rsplit_once('.'), Some((_, "js" | "ts" | "mjs")));
    if !generic {
        return false;
    }
    let parts: Vec<String> = path.components().map(|c| c.as_os_str().to_string_lossy().to_lowercase()).collect();
    parts.iter().enumerate().any(|(i, p)| match p.as_str() {
        "node_modules" | "site-packages" | ".pnpm-store" | ".yarn" => true,
        // An editor's or agent's installed ones (`.vscode/extensions`, `resources/app/extensions`),
        // not a project's own folder of that name.
        "extensions" => i > 0 && (parts[i - 1].starts_with('.') || parts[i - 1] == "app"),
        _ => false,
    })
}

/// Folders agents keep their files in, and the subfolders they load from.
const AGENT_DIRS: &[&str] = &[
    ".claude",
    ".cursor",
    ".codex",
    ".agents",
    ".agent",
    ".github",
    ".gemini",
    ".windsurf",
    ".devin",
    ".opencode",
    ".kiro",
    ".roo",
    ".factory",
    ".openclaw",
];
const LOAD_DIRS: &[&str] = &[
    "skills",
    "rules",
    "commands",
    "agents",
    "hooks",
    "instructions",
    "prompts",
    "workflows",
    "steering",
    "output-styles",
    "agent-memory",
];

/// Below a folder an agent loads from (`.claude/skills/…`, `skills/…`), where a skill named
/// `target` is a skill, not build output. Worktrees and caches under `.claude` don't count.
fn loaded_folder(dir: &Path) -> bool {
    let parts: Vec<String> = dir.components().map(|c| c.as_os_str().to_string_lossy().to_lowercase()).collect();
    let direct_skill = parts.len() >= 2 && parts[parts.len() - 2] == "skills";
    direct_skill
        || parts
            .windows(2)
            .any(|w| AGENT_DIRS.contains(&w[0].as_str()) && LOAD_DIRS.contains(&w[1].as_str()))
}

/// An existing `target` folder without the marks of a build: no cache tag inside and no
/// Cargo, Maven, sbt or Leiningen project beside it.
fn not_build_output(dir: &Path) -> bool {
    // Not through a link, which could lead to a network share.
    std::fs::symlink_metadata(dir).is_ok_and(|m| m.is_dir())
        && !present(&dir.join("CACHEDIR.TAG"))
        && !dir.parent().is_some_and(|p| {
            ["Cargo.toml", "pom.xml", "build.sbt", "project.clj"]
                .iter()
                .any(|f| present(&p.join(f)))
        })
}

/// Walk the roots in parallel and return candidate files.
pub fn walk(roots: &[PathBuf], cfg: &ScanConfig, matcher: &Matcher) -> (Vec<PathBuf>, Vec<Skipped>) {
    let (found, _, skipped) = walk_inner(roots, cfg, matcher, false);
    (found, skipped)
}

/// Like [`walk`], also returning the .zip files under the roots (for `scan.archives`).
pub fn walk_with_archives(roots: &[PathBuf], cfg: &ScanConfig, matcher: &Matcher) -> (Vec<PathBuf>, Vec<PathBuf>, Vec<Skipped>) {
    walk_inner(roots, cfg, matcher, true)
}

fn walk_inner(roots: &[PathBuf], cfg: &ScanConfig, matcher: &Matcher, archives: bool) -> (Vec<PathBuf>, Vec<PathBuf>, Vec<Skipped>) {
    let (tx, rx) = mpsc::channel::<Result<(PathBuf, bool), Skipped>>();
    let in_git = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let net_mounts = if cfg.skip_network_mounts { network_mounts() } else { vec![] };
    for root in roots {
        if !root.exists() {
            let _ = tx.send(Err(Skipped {
                path: root.clone(),
                reason: "root does not exist".into(),
            }));
            continue;
        }
        if root.is_file() {
            let _ = tx.send(Ok((root.clone(), archives && crate::archive::is_archive(root))));
            continue;
        }
        let mut wb = ignore::WalkBuilder::new(root);
        wb.hidden(false)
            .ignore(false)
            .git_ignore(false)
            .git_global(false)
            .git_exclude(false)
            .parents(false)
            .require_git(false)
            .follow_links(cfg.follow_symlinks)
            .same_file_system(false)
            .threads(cfg.threads);
        let excl = Matcher {
            names: HashSet::new(),
            patterns: GlobSet::empty(),
            exclude_dirs: matcher.exclude_dirs.clone(),
            exclude: GlobSet::empty(),
        };
        let git_found = in_git.clone();
        let mounts = net_mounts.clone();
        let root_c = root.clone();
        wb.filter_entry(move |e| {
            if e.depth() == 0 {
                return true;
            }
            let is_dir = e.file_type().map(|t| t.is_dir()).unwrap_or(false);
            if is_dir {
                if excl.is_excluded_dir(e.path()) {
                    if e.file_name() == ".git" {
                        git_found.lock().unwrap().extend(git_files(e.path()));
                    }
                    return false;
                }
                if mounts.iter().any(|m| e.path() == m.as_path() && !root_c.starts_with(m)) {
                    return false;
                }
            }
            true
        });
        let walker = wb.build_parallel();
        walker.run(|| {
            let tx = tx.clone();
            Box::new(move |res| {
                match res {
                    Ok(entry) => {
                        let is_file = entry.file_type().map(|t| t.is_file() || t.is_symlink()).unwrap_or(false);
                        if is_file && matcher.is_candidate(entry.path()) {
                            let _ = tx.send(Ok((entry.into_path(), false)));
                        } else if is_file && archives && crate::archive::is_archive(entry.path()) && !matcher.is_excluded(entry.path()) {
                            let _ = tx.send(Ok((entry.into_path(), true)));
                        }
                    }
                    Err(err) => {
                        // Permission denied, symlink loops, vanished files: record and keep going.
                        let path = match &err {
                            ignore::Error::WithPath { path, .. } => path.clone(),
                            _ => PathBuf::new(),
                        };
                        let msg = err.to_string();
                        if msg.contains("File system loop") || msg.contains("denied") || msg.contains("Access is denied") {
                            let _ = tx.send(Err(Skipped { path, reason: msg }));
                        }
                    }
                }
                ignore::WalkState::Continue
            })
        });
    }
    drop(tx);
    let mut found = Vec::new();
    let mut zips = Vec::new();
    let mut skipped = Vec::new();
    let mut seen = HashSet::new();
    for r in rx {
        match r {
            Ok((p, zip)) => {
                if seen.insert(p.clone()) {
                    if zip {
                        zips.push(p)
                    } else {
                        found.push(p)
                    }
                }
            }
            Err(s) => skipped.push(s),
        }
    }
    let extra = std::mem::take(&mut *in_git.lock().unwrap());
    found.extend(extra.into_iter().filter(|p| matcher.is_candidate(p) && seen.insert(p.clone())));
    found.sort();
    zips.sort();
    (found, zips, skipped)
}

/// Linux mount points of network / foreign filesystems that we skip by default.
fn network_mounts() -> Vec<PathBuf> {
    #[cfg(target_os = "linux")]
    {
        let Ok(text) = std::fs::read_to_string("/proc/mounts") else {
            return vec![];
        };
        let net = [
            "nfs",
            "nfs4",
            "cifs",
            "smb3",
            "smbfs",
            "sshfs",
            "fuse.sshfs",
            "9p",
            "drvfs",
            "fuse.rclone",
            "afs",
            "davfs",
            "fuse.davfs2",
        ];
        text.lines()
            .filter_map(|l| {
                let mut it = l.split_whitespace();
                let _dev = it.next()?;
                let mp = it.next()?;
                let fs = it.next()?;
                net.contains(&fs).then(|| PathBuf::from(mp.replace("\\040", " ")))
            })
            .collect()
    }
    #[cfg(not(target_os = "linux"))]
    {
        vec![]
    }
}

#[derive(Debug, Clone)]
pub struct FileData {
    pub path: PathBuf,
    /// `text` was decoded from UTF-16, so its bytes aren't the file's.
    pub transcoded: bool,
    pub text: String,
    pub sha256: String,
    pub size: u64,
    pub truncated: bool,
    pub mtime: i64,
    pub file_id: String,
    pub symlink_target: Option<PathBuf>,
    pub world_writable: bool,
    /// Its lines may be quoted in reports. False for a symlink whose target isn't known to be
    /// an instruction file: it is still analyzed, but findings carry no excerpt.
    pub quotable: bool,
}

pub enum ReadOutcome {
    Read(FileData),
    Skip(String),
}

#[cfg(windows)]
pub(crate) fn cloud_placeholder(meta: &std::fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const OFFLINE: u32 = 0x1000;
    const RECALL_ON_OPEN: u32 = 0x40000;
    const RECALL_ON_DATA_ACCESS: u32 = 0x400000;
    meta.file_attributes() & (OFFLINE | RECALL_ON_OPEN | RECALL_ON_DATA_ACCESS) != 0
}
#[cfg(not(windows))]
pub(crate) fn cloud_placeholder(_meta: &std::fs::Metadata) -> bool {
    false
}

#[cfg(unix)]
fn file_identity(meta: &std::fs::Metadata) -> (String, bool) {
    use std::os::unix::fs::MetadataExt;
    (format!("{}:{}", meta.dev(), meta.ino()), meta.mode() & 0o002 != 0)
}
#[cfg(windows)]
fn file_identity(meta: &std::fs::Metadata) -> (String, bool) {
    use std::os::windows::fs::MetadataExt;
    (format!("c{}", meta.creation_time()), false)
}
#[cfg(not(any(unix, windows)))]
fn file_identity(_meta: &std::fs::Metadata) -> (String, bool) {
    (String::new(), false)
}

/// Modification time in seconds, and an identity that also carries its sub-second part: two
/// writes of the same size within a second leave size, seconds and inode alike.
fn stamp(meta: &std::fs::Metadata) -> (i64, String, bool) {
    let t = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .unwrap_or_default();
    let (id, world_writable) = file_identity(meta);
    (t.as_secs() as i64, format!("{id}@{}", t.subsec_nanos()), world_writable)
}

/// FileData for editor text at `path`: the buffer is analyzed and hashed under the same
/// limits as a read, and the disk supplies only metadata (a stat, no read), so typing
/// never re-reads or re-hashes the saved file.
pub fn buffer_file_data(path: &Path, text: &str, cfg: &ScanConfig) -> FileData {
    let bytes = text.as_bytes();
    let kept = &bytes[..bytes.len().min(cfg.max_file_size as usize)];
    let lmeta = std::fs::symlink_metadata(path).ok();
    let symlink_target = lmeta
        .as_ref()
        .filter(|m| m.file_type().is_symlink())
        .and_then(|_| std::fs::read_link(path).ok());
    let meta = (!links_to_network(path)).then(|| std::fs::metadata(path).ok()).flatten();
    let (mtime, file_id, world_writable) = meta.as_ref().map(stamp).unwrap_or_default();
    FileData {
        path: path.to_path_buf(),
        transcoded: false,
        text: String::from_utf8_lossy(kept).into_owned(),
        sha256: sha256_bytes(bytes, cfg),
        size: bytes.len() as u64,
        truncated: kept.len() < bytes.len(),
        mtime,
        file_id,
        symlink_target,
        world_writable,
        // The editor's own buffer: quoting it shows the user what they are looking at.
        quotable: true,
    }
}

/// The text of `bytes`: UTF-16 when a byte order mark says so (PowerShell's default for
/// years), otherwise UTF-8 with replacement characters. True when it was UTF-16.
pub(crate) fn decode_text(bytes: &[u8]) -> (String, bool) {
    let units = |f: fn([u8; 2]) -> u16| -> Vec<u16> { bytes[2..].as_chunks::<2>().0.iter().map(|c| f(*c)).collect() };
    match bytes {
        [0xFF, 0xFE, ..] => (String::from_utf16_lossy(&units(u16::from_le_bytes)), true),
        [0xFE, 0xFF, ..] => (String::from_utf16_lossy(&units(u16::from_be_bytes)), true),
        _ => (String::from_utf8_lossy(bytes).into_owned(), false),
    }
}

/// `\\server\share\…` (also as `//server/…` or `\\?\UNC\…`). Touching one makes Windows log in
/// to that server, which hands it the user's password hash.
pub fn is_network_path(p: &Path) -> bool {
    let s = slash_path(p);
    cfg!(windows)
        && s.strip_prefix("//").is_some_and(|r| {
            let r = r.to_lowercase();
            // `\\.\UNC\` goes to the network just like `\\?\UNC\`.
            !r.starts_with("?/") && !r.starts_with("./") || r.starts_with("?/unc/") || r.starts_with("./unc/")
        })
}

/// Would opening `path` reach a network share through a symlink in it? Checked link by link
/// without following any. A share the user scans on purpose isn't a link, so it stays readable.
pub fn links_to_network(path: &Path) -> bool {
    fn check(path: &Path, hops: u32) -> bool {
        let mut up: Vec<&Path> = path.ancestors().collect();
        up.reverse();
        for p in up {
            let Ok(m) = std::fs::symlink_metadata(p) else { return false };
            if !m.file_type().is_symlink() {
                continue;
            }
            let Ok(to) = std::fs::read_link(p) else { return true };
            // What follows the link is looked up inside its target, where there can be more links.
            let to = p.parent().unwrap_or(p).join(to).join(path.strip_prefix(p).unwrap_or(Path::new("")));
            return is_network_path(&to) && !is_network_path(path) || hops == 0 || check(&to, hops - 1);
        }
        false
    }
    cfg!(windows) && check(path, 8)
}

/// Is there something at `path`? Never follows a link there.
pub fn present(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok()
}

/// `present`, also without passing through a linked folder that leads to a network share.
pub fn here(path: &Path) -> bool {
    !path.parent().is_some_and(links_to_network) && present(path)
}

/// Stat without opening, so cloud placeholders are never hydrated.
pub fn quick_stat(path: &Path) -> Option<(u64, i64, String)> {
    if links_to_network(path) {
        return None;
    }
    let meta = std::fs::metadata(path).ok()?;
    let (mtime, id, _) = stamp(&meta);
    Some((meta.len(), mtime, id))
}

/// Read a candidate through a single open handle and hash exactly the bytes read
/// (no time-of-check/time-of-use gap between hashing and analysis).
pub fn read_candidate(path: &Path, cfg: &ScanConfig) -> Result<ReadOutcome> {
    let lmeta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) => return Ok(ReadOutcome::Skip(format!("stat failed: {e}"))),
    };
    if cfg.skip_cloud_placeholders && cloud_placeholder(&lmeta) {
        return Ok(ReadOutcome::Skip("cloud placeholder (online-only); not hydrated".into()));
    }
    if links_to_network(path) {
        return Ok(ReadOutcome::Skip("symlink to a network path; not followed".into()));
    }
    let is_symlink = lmeta.file_type().is_symlink();
    let symlink_target = if is_symlink { std::fs::read_link(path).ok() } else { None };
    if is_symlink {
        if let Ok(tmeta) = std::fs::metadata(path) {
            if cfg.skip_cloud_placeholders && cloud_placeholder(&tmeta) {
                return Ok(ReadOutcome::Skip("symlink to cloud placeholder; not hydrated".into()));
            }
            if !tmeta.is_file() {
                return Ok(ReadOutcome::Skip("symlink target is not a regular file".into()));
            }
        } else {
            return Ok(ReadOutcome::Skip("dangling symlink".into()));
        }
    } else if !lmeta.is_file() {
        // Before the open: opening a named pipe or device would block.
        return Ok(ReadOutcome::Skip("not a regular file".into()));
    }
    // Decided before the open, and checked against what the open reached (below).
    // A file reached through a symlinked folder lives somewhere else just as a symlinked
    // file does, so both are judged the same way.
    let linked = is_symlink || under_linked_folder(path);
    let quotable_target = if linked { linked_quotable(path, is_symlink, cfg) } else { None };
    let file = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) => return Ok(ReadOutcome::Skip(format!("open failed: {e}"))),
    };
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Ok(ReadOutcome::Skip("not a regular file".into()));
    }
    let capacity = meta.len().min(cfg.max_file_size) as usize;
    let (bytes, sha256, truncated) = read_hashed(&file, cfg.max_file_size, hash_limit(cfg), capacity)?;
    let (text, transcoded) = decode_text(&bytes);
    // A symlink's target is always analyzed (an agent follows the link and loads it), but its
    // lines are quoted only when the target is known to be an instruction file: a link can
    // point anywhere on this machine, at credentials whose lines would otherwise end up in
    // excerpts, SARIF and webhooks.
    let quotable = !linked || quotable_target.as_deref().is_some_and(|t| same_file(&file, t));
    let (mtime, file_id, world_writable) = stamp(&meta);
    Ok(ReadOutcome::Read(FileData {
        path: path.to_path_buf(),
        transcoded,
        size: meta.len(),
        text,
        sha256,
        truncated,
        mtime,
        file_id,
        symlink_target,
        world_writable,
        quotable,
    }))
}

/// Do `file` (an open handle) and the file at `target` name the same file? By device and
/// inode on Unix, by volume serial number and file index on Windows.
#[cfg(unix)]
fn same_file(file: &std::fs::File, target: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    match (file.metadata(), std::fs::metadata(target)) {
        (Ok(a), Ok(b)) => a.dev() == b.dev() && a.ino() == b.ino(),
        _ => false,
    }
}
#[cfg(windows)]
fn same_file(file: &std::fs::File, target: &Path) -> bool {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION};
    fn key(f: &std::fs::File) -> Option<(u32, u32, u32)> {
        // SAFETY: a valid open handle and an out-parameter of the right type.
        let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
        let ok = unsafe { GetFileInformationByHandle(f.as_raw_handle(), &mut info) };
        (ok != 0).then_some((info.dwVolumeSerialNumber, info.nFileIndexHigh, info.nFileIndexLow))
    }
    let Ok(other) = std::fs::File::open(target) else {
        return false;
    };
    key(file).is_some_and(|k| key(&other) == Some(k))
}
#[cfg(not(any(unix, windows)))]
fn same_file(_file: &std::fs::File, _target: &Path) -> bool {
    false
}

/// How many folders above a file outside any repository are checked for links.
const LINKED_FOLDER_DEPTH: usize = 4;

/// Is a folder between `path` and its repository root (or a few levels up, outside a
/// repository) a symlink? Only that far: system folders above (macOS's `/var`) are links too,
/// and say nothing about where a project's files come from.
fn under_linked_folder(path: &Path) -> bool {
    let root = path.parent().and_then(crate::gitdiff::repo_root);
    for (checked, d) in path.ancestors().skip(1).enumerate() {
        if root.as_deref() == Some(d) || (root.is_none() && checked == LINKED_FOLDER_DEPTH) {
            break;
        }
        if std::fs::symlink_metadata(d).is_ok_and(|m| m.file_type().is_symlink()) {
            return true;
        }
    }
    false
}

/// The real file behind a linked candidate (`leaf`: the file itself is the link; otherwise a
/// folder above it is), if its lines may be quoted:
/// - inside a repository, only if it resolves inside that same repository (outside `.git`):
///   a committed `CLAUDE.md -> ~/.claude/CLAUDE.md` must not quote your own private file.
///   Then a file under a linked folder qualifies, and a linked file does when the link is in
///   the repository's index or points at a Markdown file of its own name;
/// - outside a repository, when the target is a Markdown file of the link's own name (dotfile
///   setups link `~/.claude/CLAUDE.md` to a checkout elsewhere).
///
/// Only Markdown: `.env`, `.claude.json` and `package.json` are candidates too, and a link of
/// that name can point at secrets. A home folder kept in git still works: its links point
/// inside it.
fn linked_quotable(link: &Path, leaf: bool, cfg: &ScanConfig) -> Option<PathBuf> {
    let target = std::fs::canonicalize(link).ok()?;
    let lower = |p: &Path| p.file_name().map(|n| n.to_string_lossy().to_lowercase());
    let same_markdown_name =
        lower(&target).is_some_and(|n| (n.ends_with(".md") || n.ends_with(".mdc")) && lower(link).as_deref() == Some(n.as_str()));
    let Some(root) = link.parent().and_then(crate::gitdiff::repo_root) else {
        return same_markdown_name.then_some(target);
    };
    let inside = std::fs::canonicalize(&root)
        .ok()
        .and_then(|r| target.strip_prefix(&r).ok().map(Path::to_path_buf))
        .is_some_and(|rel| !rel.components().any(|c| c.as_os_str().eq_ignore_ascii_case(".git")));
    if !inside {
        return None;
    }
    (!leaf || same_markdown_name || (cfg.use_git && in_index(&root, link))).then_some(target)
}

/// Is `path` in the index of the repository at `root`?
fn in_index(root: &Path, path: &Path) -> bool {
    let Some(rel) = crate::gitdiff::rel_path(root, path) else {
        return false;
    };
    crate::enrich::git_cmd(root)
        .env("GIT_LITERAL_PATHSPECS", "1")
        .args(["ls-files", "--error-unmatch", "--", &rel])
        .output()
        .is_ok_and(|o| o.status.success())
}

/// Files are hashed in full up to this size (or `max_file_size`, if larger); past it the
/// hash covers the first HASH_LIMIT bytes.
pub const HASH_LIMIT: u64 = 64 * 1024 * 1024;

fn hash_limit(cfg: &ScanConfig) -> u64 {
    HASH_LIMIT.max(cfg.max_file_size)
}

/// Read up to `max` bytes for analysis and hash up to `hash_limit` bytes in all:
/// (bytes, sha256, truncated). Past the analysis cap the same handle keeps feeding the
/// hash, so `sha256` covers the whole file (up to the limit) and still describes exactly
/// what this handle saw.
fn read_hashed(mut r: impl Read, max: u64, hash_limit: u64, capacity: usize) -> Result<(Vec<u8>, String, bool)> {
    let mut bytes = Vec::with_capacity(capacity);
    (&mut r).take(max).read_to_end(&mut bytes)?;
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    let rest = hash_rest(&mut r, &mut hasher, hash_limit.saturating_sub(bytes.len() as u64))?;
    // When the hash stops where the analysis does (`max` >= HASH_LIMIT), one more byte
    // tells whether the file goes on.
    let truncated = rest > 0 || (bytes.len() as u64 == max && r.read(&mut [0u8; 1])? > 0);
    Ok((bytes, hex::encode(hasher.finalize()), truncated))
}

/// Stream up to `limit` more bytes of `r` into `hasher`; the number of bytes fed.
fn hash_rest(r: impl Read, hasher: &mut Sha256, limit: u64) -> Result<u64> {
    let mut r = r.take(limit);
    let mut buf = vec![0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = r.read(&mut buf)?;
        if n == 0 {
            return Ok(total);
        }
        hasher.update(&buf[..n]);
        total += n as u64;
    }
}

/// The hash `read_candidate` gives the same file: SHA-256 of its first HASH_LIMIT bytes
/// (or `max_file_size`, if larger), streamed.
pub fn sha256_file(path: &Path, cfg: &ScanConfig) -> Result<String> {
    let f = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    hash_rest(f, &mut hasher, hash_limit(cfg))?;
    Ok(hex::encode(hasher.finalize()))
}

/// SHA-256 of every byte of a file, with no limit (to verify a copy).
pub fn sha256_whole_file(path: &Path) -> Result<String> {
    let mut hasher = Sha256::new();
    hash_rest(std::fs::File::open(path)?, &mut hasher, u64::MAX)?;
    Ok(hex::encode(hasher.finalize()))
}

/// SHA-256 of a whole buffer under the same limit as `sha256_file`.
pub fn sha256_bytes(bytes: &[u8], cfg: &ScanConfig) -> String {
    let n = bytes.len().min(hash_limit(cfg) as usize);
    hex::encode(Sha256::digest(&bytes[..n]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_bare_repository_is_known_by_its_layout() {
        let tmp = tempfile::Builder::new().prefix("doubleagent-test-").tempdir().unwrap();
        let file = |rel: &str| {
            let p = tmp.path().join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(&p, "x").unwrap();
            p
        };
        for f in [
            "bare/HEAD",
            "bare/objects/x",
            "bare/refs/x",
            "bare/packed-refs",
            "wt/HEAD",
            "wt/commondir",
            "app/HEAD",
            "app/objects/x",
        ] {
            file(f);
        }
        let want = [
            ("bare/config", Some(GitFile::Config)),
            ("bare/config.worktree", Some(GitFile::Config)),
            ("bare/hooks/post-index-change", Some(GitFile::Hook)),
            ("bare/hooks/pre-commit.sample", None),
            ("bare/sub/config", None),
            ("wt/config.worktree", Some(GitFile::Config)),
            ("app/config", None),
            ("app/hooks/run", None),
            ("x/.git/config", Some(GitFile::Config)),
            ("x/.git/worktrees/w/config.worktree", Some(GitFile::Config)),
        ];
        let m = Matcher::new(&ScanConfig::default()).unwrap();
        let none = ScanConfig {
            patterns: vec![],
            ..Default::default()
        };
        let none = Matcher::new(&none).unwrap();
        for (f, kind) in want {
            let p = file(f);
            assert_eq!(git_file_kind(&p), kind, "{f}");
            assert_eq!(m.is_candidate(&p), kind.is_some(), "{f}");
            assert!(!none.is_candidate(&p), "{f}");
        }
        let (found, _) = walk(&[tmp.path().to_path_buf()], &ScanConfig::default(), &m);
        let mut found: Vec<String> = found.iter().map(|p| slash_path(p.strip_prefix(tmp.path()).unwrap())).collect();
        found.sort();
        let mut expected: Vec<&str> = want.iter().filter(|w| w.1.is_some()).map(|w| w.0).collect();
        expected.sort_unstable();
        assert_eq!(found, expected);
        assert_eq!(git_files(&tmp.path().join("bare")).len(), 3);
        assert!(git_files(&tmp.path().join("app")).is_empty());
    }

    #[test]
    fn a_projects_own_extensions_folder_is_not_noise() {
        assert!(!dependency_noise(Path::new("/r/extensions/pkg/package.json"), "package.json"));
        for p in [
            "/h/.vscode/extensions/x/package.json",
            "/opt/code/resources/app/extensions/x/package.json",
            "/r/node_modules/x/package.json",
        ] {
            assert!(dependency_noise(Path::new(p), "package.json"), "{p}");
        }
    }

    #[test]
    fn a_same_size_rewrite_within_a_second_is_seen() {
        let f = tempfile::Builder::new().prefix("doubleagent-test-").tempfile().unwrap();
        let at = |nanos| std::time::UNIX_EPOCH + std::time::Duration::new(1_700_000_000, nanos);
        let stat = |nanos| {
            f.as_file().set_modified(at(nanos)).unwrap();
            quick_stat(f.path()).unwrap()
        };
        let (a, b) = (stat(100_000_000), stat(200_000_000));
        assert_eq!(a.1, b.1, "same second");
        assert_ne!(a, b);
    }

    #[cfg(windows)]
    #[test]
    fn links_inside_a_linked_folder_are_checked() {
        assert!(is_network_path(Path::new(r"\\.\UNC\server\share\x")));
        assert!(!is_network_path(Path::new(r"\\.\C:\x")));
        let tmp = tempfile::Builder::new().prefix("doubleagent-test-").tempdir().unwrap();
        let real = tmp.path().join("real/sub");
        std::fs::create_dir_all(&real).unwrap();
        let linked = tmp.path().join("linked");
        // Never followed: only the link itself is read. Needs the right to create symlinks.
        if std::os::windows::fs::symlink_file(r"\\server.invalid\share\x", real.join("AGENTS.md")).is_err()
            || std::os::windows::fs::symlink_dir(tmp.path().join("real"), &linked).is_err()
        {
            return;
        }
        assert!(links_to_network(&linked.join("sub/AGENTS.md")));
        assert!(!links_to_network(&linked.join("sub")));
    }

    #[test]
    fn matches_names_case_insensitively() {
        let m = Matcher::new(&ScanConfig::default()).unwrap();
        assert!(m.is_candidate(Path::new("/x/agents.md")));
        assert!(m.is_candidate(Path::new("/x/Claude.MD")));
        assert!(m.is_candidate(Path::new("/x/.cursor/rules/a.mdc")));
        assert!(m.is_candidate(Path::new("C:\\proj\\.github\\instructions\\x.instructions.md")));
        assert!(!m.is_candidate(Path::new("/x/README.md")));
        assert!(!m.is_candidate(Path::new("/x/.git/AGENTS.md")));
    }

    #[test]
    fn hash_covers_the_whole_file_past_the_cap() {
        let dir = std::env::temp_dir().join(format!("doubleagent-test-hash-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("AGENTS.md");
        let cfg = ScanConfig {
            max_file_size: 1024,
            ..ScanConfig::default()
        };
        let mut body = "a".repeat(3000).into_bytes();
        std::fs::write(&p, &body).unwrap();
        let ReadOutcome::Read(fd) = read_candidate(&p, &cfg).unwrap() else {
            panic!()
        };
        assert!(fd.truncated);
        assert_eq!(fd.text.len(), 1024);
        assert_eq!(fd.sha256, hex::encode(Sha256::digest(&body)));
        assert_eq!(fd.sha256, sha256_file(&p, &cfg).unwrap());
        assert_eq!(
            fd.sha256,
            buffer_file_data(&p, &String::from_utf8(body.clone()).unwrap(), &cfg).sha256
        );
        // A change past the cap still changes the hash.
        body[2500] = b'b';
        std::fs::write(&p, &body).unwrap();
        let ReadOutcome::Read(fd2) = read_candidate(&p, &cfg).unwrap() else {
            panic!()
        };
        assert_ne!(fd.sha256, fd2.sha256);
        assert_eq!(fd.text, fd2.text);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn truncation_is_seen_when_the_hash_stops_at_the_cap() {
        let body = vec![b'a'; 10];
        // max_file_size >= HASH_LIMIT: the hash limit equals the analysis cap.
        let (bytes, sha, truncated) = read_hashed(std::io::Cursor::new(&body), 4, 4, 0).unwrap();
        assert_eq!(bytes.len(), 4);
        assert!(truncated);
        assert_eq!(sha, hex::encode(Sha256::digest(&body[..4])));
        let (_, _, truncated) = read_hashed(std::io::Cursor::new(&body), 10, 10, 0).unwrap();
        assert!(!truncated, "exactly at the cap is whole");
        let (_, sha, truncated) = read_hashed(std::io::Cursor::new(&body), 4, 64, 0).unwrap();
        assert!(truncated);
        assert_eq!(sha, hex::encode(Sha256::digest(&body)));
        let (_, _, truncated) = read_hashed(std::io::Cursor::new(&body), 64, 64, 0).unwrap();
        assert!(!truncated);
    }

    #[test]
    fn nested_memory_bank_files_are_gated() {
        assert!(ScanConfig::default().patterns.iter().any(|p| p == MEMORY_BANK_PATTERN));
        let m = Matcher::new(&ScanConfig::default()).unwrap();
        for p in ["/r/memory-bank/a.md", "/r/memory-bank/sub/notes.md", "/r/memory-bank/a/b/c.md"] {
            assert!(m.is_candidate(Path::new(p)), "{p}");
            assert!(memory_bank_only(Path::new(p)), "{p}");
            assert!(crate::analyzer::content_gated(Path::new(p)), "{p}");
        }
        for p in [
            "/r/memory-bank/CLAUDE.md",
            "/r/memory-bank/sub/AGENTS.md",
            "/r/memory-bank/x/.claude/rules/r.md",
            "/r/.memory-bank/a.md",
            "/r/memory-bank/a.txt",
        ] {
            assert!(!memory_bank_only(Path::new(p)), "{p}");
            assert!(!crate::analyzer::content_gated(Path::new(p)), "{p}");
        }

        let dir = std::env::temp_dir().join(format!("doubleagent-test-bank-{}", std::process::id()));
        let nested = dir.join("memory-bank").join("sub").join("notes.md");
        std::fs::create_dir_all(nested.parent().unwrap()).unwrap();
        assert!(!is_memory_file(&nested));
        assert!(!crate::analyzer::agent_relevant(&nested, "notes"));
        std::fs::write(dir.join(".clinerules"), "").unwrap();
        assert!(is_memory_file(&nested));
        assert!(crate::analyzer::agent_relevant(&nested, "notes"));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn memory_and_on_demand_files() {
        for p in [
            "/h/.claude/projects/E--proj/memory/notes.md",
            "C:\\Users\\u\\.codex\\memories\\a.md",
            "/h/.codeium/windsurf/memories/m.md",
            "/r/.goose/memory/facts.txt",
            "/h/.config/goose/memory/x.md",
            "/a/Code/User/globalStorage/GitHub.copilot-chat/memory-tool/memories/m.md",
            "/r/.memory-bank/activeContext.md",
        ] {
            assert!(is_memory_file(Path::new(p)), "{p}");
        }
        // Scan patterns let `*` cross folders, so nested files are scanned; they are memory too.
        let defaults = Matcher::new(&ScanConfig::default()).unwrap();
        for p in [
            "/h/.claude/projects/x/memory/deep/a.md",
            "/h/.codex/memories/2026/a.md",
            "/r/.memory-bank/sub/progress.md",
            "/a/Code/User/globalStorage/GitHub.copilot-chat/memory-tool/memories/old/m.md",
        ] {
            assert!(defaults.matches(Path::new(p)), "{p} is scanned");
            assert!(is_memory_file(Path::new(p)), "{p}");
        }
        for p in ["/r/GEMINI.md", "/r/memory/notes.md", "/r/memory-bank/a.md"] {
            assert!(!is_memory_file(Path::new(p)), "{p}");
        }
        for p in [
            "/r/.claude/commands/ship.md",
            "/r/.claude/commands/git/pr.md",
            "/r/.github/prompts/a.prompt.md",
            "/r/.opencode/agent/x.md",
        ] {
            assert!(is_on_demand(Path::new(p)), "{p}");
        }
        assert!(!is_on_demand(Path::new("/r/.claude/CLAUDE.md")));
    }

    fn file_link(target: &Path, link: &Path) -> std::io::Result<()> {
        #[cfg(windows)]
        return std::os::windows::fs::symlink_file(target, link);
        #[cfg(unix)]
        return std::os::unix::fs::symlink(target, link);
    }

    fn git(dir: &Path, args: &[&str]) {
        let out = std::process::Command::new("git").arg("-C").arg(dir).args(args).output().unwrap();
        assert!(out.status.success(), "git {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    }

    #[test]
    fn symlinks_are_always_read_but_quoted_only_into_their_repo_or_to_their_own_name() {
        if !crate::gitdiff::available() {
            eprintln!("git not on PATH; skipping");
            return;
        }
        let tmp = tempfile::Builder::new().prefix("doubleagent-test-").tempdir().unwrap();
        // A home folder kept in git, with an unpacked download inside it.
        let home = tmp.path().join("home");
        std::fs::create_dir_all(home.join("downloads").join("x")).unwrap();
        git(&home, &["init", "-q"]);
        std::fs::write(home.join(".git-credentials"), "secret-token-value\n").unwrap();
        std::fs::write(home.join(".env"), "API_KEY=secret-token-value\n").unwrap();
        // A project with links in its index.
        let repo = tmp.path().join("repo");
        std::fs::create_dir_all(repo.join("docs")).unwrap();
        std::fs::create_dir_all(repo.join("notes")).unwrap();
        git(&repo, &["init", "-q"]);
        std::fs::write(repo.join("docs").join("guide.md"), "Use tabs.\n").unwrap();
        let outside = tmp.path().join("credentials");
        std::fs::write(&outside, "secret-token-value\n").unwrap();
        let plain = tmp.path().join("plain");
        std::fs::create_dir_all(&plain).unwrap();
        let elsewhere = tmp.path().join("dotfiles");
        std::fs::create_dir_all(&elsewhere).unwrap();
        std::fs::write(elsewhere.join("CLAUDE.md"), "Be brief.\n").unwrap();
        std::fs::write(elsewhere.join("AGENTS.md"), "Be kind.\n").unwrap();

        // (target, link, add the link to the index?, may its lines be quoted?)
        let cases = [
            (
                home.join(".git-credentials"),
                home.join("downloads").join("x").join("AGENTS.md"),
                false,
                false,
            ),
            (home.join(".env"), home.join("downloads").join("x").join("CLAUDE.md"), false, false),
            // Same name, but `.env` isn't Markdown: a link of a candidate's name can point at secrets.
            (home.join(".env"), repo.join("notes").join(".env"), false, false),
            (outside.clone(), repo.join("AGENTS.md"), true, false),
            (repo.join(".git").join("config"), repo.join("docs").join("AGENTS.md"), true, false),
            (repo.join("docs").join("guide.md"), repo.join("CLAUDE.md"), true, true),
            (
                repo.join("docs").join("guide.md"),
                repo.join("notes").join("AGENTS.md"),
                false,
                false,
            ),
            // In a repository, a same-named Markdown target still has to be inside it: a
            // committed `CLAUDE.md -> ~/.claude/CLAUDE.md` mustn't quote your own file.
            (elsewhere.join("CLAUDE.md"), repo.join("docs").join("CLAUDE.md"), false, false),
            (elsewhere.join("AGENTS.md"), repo.join("notes").join("CLAUDE.md"), false, false),
            // Outside any repository, a dotfiles link of the same name is quoted.
            (elsewhere.join("CLAUDE.md"), plain.join("CLAUDE.md"), false, true),
            (elsewhere.join("AGENTS.md"), plain.join("GEMINI.md"), false, false),
        ];
        let cfg = ScanConfig::default();
        for (target, link, index, quotable) in cases {
            if let Err(e) = file_link(&target, &link) {
                eprintln!("can't create symlinks here ({e}); skipping");
                return;
            }
            if index {
                git(&repo, &["add", "--", link.strip_prefix(&repo).unwrap().to_str().unwrap()]);
            }
            let ReadOutcome::Read(fd) = read_candidate(&link, &cfg).unwrap() else {
                panic!("{} not read", link.display());
            };
            assert_eq!(
                fd.text,
                std::fs::read_to_string(&target).unwrap(),
                "always analyzed: {}",
                link.display()
            );
            assert_eq!(fd.quotable, quotable, "{}", link.display());
            assert!(fd.symlink_target.is_some());
            assert_eq!(fd.sha256, sha256_file(&target, &cfg).unwrap());
        }
        // Without git, nothing vouches for a link into its repository.
        let no_git = ScanConfig {
            use_git: false,
            ..ScanConfig::default()
        };
        let ReadOutcome::Read(fd) = read_candidate(&repo.join("CLAUDE.md"), &no_git).unwrap() else {
            panic!("not read");
        };
        assert!(!fd.quotable);
    }

    #[test]
    fn a_file_under_a_symlinked_folder_is_quoted_only_inside_its_repo() {
        let tmp = tempfile::Builder::new().prefix("doubleagent-test-").tempdir().unwrap();
        let repo = tmp.path().join("repo");
        std::fs::create_dir_all(repo.join(".git")).unwrap();
        std::fs::create_dir_all(repo.join("docs")).unwrap();
        std::fs::write(repo.join("docs").join("AGENTS.md"), "Use tabs.\n").unwrap();
        let outside = tmp.path().join("private");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(outside.join(".env"), "API_KEY=secret-token-value\n").unwrap();
        let dir_link = |target: &Path, link: &Path| {
            #[cfg(windows)]
            return std::os::windows::fs::symlink_dir(target, link);
            #[cfg(unix)]
            return std::os::unix::fs::symlink(target, link);
        };
        if let Err(e) = dir_link(&outside, &repo.join("vendor")) {
            eprintln!("can't create symlinks here ({e}); skipping");
            return;
        }
        dir_link(&repo.join("docs"), &repo.join("guide")).unwrap();
        let cfg = ScanConfig::default();
        let read = |p: PathBuf| match read_candidate(&p, &cfg).unwrap() {
            ReadOutcome::Read(fd) => fd,
            ReadOutcome::Skip(why) => panic!("{} skipped: {why}", p.display()),
        };
        // `.env` is a candidate: reached through `vendor -> ../private`, it is read, not quoted.
        let fd = read(repo.join("vendor").join(".env"));
        assert!(fd.text.contains("API_KEY") && !fd.quotable);
        // A folder link that stays inside the repository changes nothing.
        assert!(read(repo.join("guide").join("AGENTS.md")).quotable);
        assert!(read(repo.join("docs").join("AGENTS.md")).quotable);
    }

    #[test]
    fn a_named_pipe_candidate_is_skipped_not_opened() {
        #[cfg(unix)]
        {
            let tmp = tempfile::Builder::new().prefix("doubleagent-test-").tempdir().unwrap();
            let fifo = tmp.path().join("AGENTS.md");
            let made = std::process::Command::new("mkfifo").arg(&fifo).status();
            if !made.is_ok_and(|s| s.success()) {
                eprintln!("mkfifo unavailable; skipping");
                return;
            }
            assert!(matches!(
                read_candidate(&fifo, &ScanConfig::default()).unwrap(),
                ReadOutcome::Skip(_)
            ));
        }
    }
}
