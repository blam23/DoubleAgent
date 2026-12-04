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
    "**/.opencode/agent/*.md",
    "**/.opencode/command/*.md",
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
            .any(|project| project.join(".clinerules").exists() || project.join(".roo").is_dir())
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
        if self.is_excluded(path) {
            return false;
        }
        self.names.contains(&name) || self.patterns.is_match(slash_path(path))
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

    pub fn is_excluded(&self, path: &Path) -> bool {
        if !self.exclude.is_empty() && self.exclude.is_match(slash_path(path)) {
            return true;
        }
        path.parent()
            .map(|p| p.components().any(|c| self.is_excluded_dir_name(&c.as_os_str().to_string_lossy())))
            .unwrap_or(false)
    }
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
        let excl: HashSet<String> = cfg.exclude_dirs.iter().map(|s| s.to_lowercase()).collect();
        let mounts = net_mounts.clone();
        let root_c = root.clone();
        wb.filter_entry(move |e| {
            if e.depth() == 0 {
                return true;
            }
            let is_dir = e.file_type().map(|t| t.is_dir()).unwrap_or(false);
            if is_dir {
                let n = e.file_name().to_string_lossy().to_lowercase();
                if excl.contains(&n) {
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
    pub text: String,
    pub sha256: String,
    pub size: u64,
    pub truncated: bool,
    pub mtime: i64,
    pub file_id: String,
    pub symlink_target: Option<PathBuf>,
    pub world_writable: bool,
}

pub enum ReadOutcome {
    Read(FileData),
    Skip(String),
}

#[cfg(windows)]
fn cloud_placeholder(meta: &std::fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const OFFLINE: u32 = 0x1000;
    const RECALL_ON_OPEN: u32 = 0x40000;
    const RECALL_ON_DATA_ACCESS: u32 = 0x400000;
    meta.file_attributes() & (OFFLINE | RECALL_ON_OPEN | RECALL_ON_DATA_ACCESS) != 0
}
#[cfg(not(windows))]
fn cloud_placeholder(_meta: &std::fs::Metadata) -> bool {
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
    let meta = std::fs::metadata(path).ok();
    let mtime = meta
        .as_ref()
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let (file_id, world_writable) = meta.as_ref().map(file_identity).unwrap_or_default();
    FileData {
        path: path.to_path_buf(),
        text: String::from_utf8_lossy(kept).into_owned(),
        sha256: sha256_bytes(bytes, cfg),
        size: bytes.len() as u64,
        truncated: kept.len() < bytes.len(),
        mtime,
        file_id,
        symlink_target,
        world_writable,
    }
}

/// Stat without opening, so cloud placeholders are never hydrated.
pub fn quick_stat(path: &Path) -> Option<(u64, i64, String)> {
    let meta = std::fs::metadata(path).ok()?;
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    Some((meta.len(), mtime, file_identity(&meta).0))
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
    }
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
    let text = String::from_utf8_lossy(&bytes).into_owned();
    let mtime = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let (file_id, world_writable) = file_identity(&meta);
    Ok(ReadOutcome::Read(FileData {
        path: path.to_path_buf(),
        size: meta.len(),
        text,
        sha256,
        truncated,
        mtime,
        file_id,
        symlink_target,
        world_writable,
    }))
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
}
