//! Policy engine: maps final severity to actions. Default is report-only.
//! Optional: OS notification, hook command, quarantine (move, never delete).

use anyhow::{bail, Context as _, Result};
use notify_rust::Notification;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::config::{app_dir, Config};
use crate::model::{Report, Severity};
use crate::scanner::{sha256_file, sha256_whole_file};
use crate::store::{QuarantineRow, Store};

pub fn quarantine_dir(cfg: &Config) -> PathBuf {
    cfg.policy.quarantine_dir.clone().unwrap_or_else(|| app_dir().join("quarantine"))
}

/// The notifications of one run: a few on their own, the rest in one summary, so a first scan
/// with many findings doesn't bury the screen.
pub struct Notices {
    at: Option<Severity>,
    /// Asked for in the config. The default stays quiet where there is no desktop to show it.
    asked: bool,
    shown: usize,
    more: usize,
    failed: bool,
}

impl Notices {
    const EACH: usize = 3;

    pub fn new(cfg: &Config, monitor: bool) -> Notices {
        Notices {
            at: cfg.policy.notify_level(monitor),
            asked: cfg.policy.notify_at.is_some(),
            shown: 0,
            more: 0,
            failed: false,
        }
    }

    pub fn on(&self) -> bool {
        self.at.is_some()
    }

    /// Announce `report` if it is due. None when it isn't.
    fn announce(&mut self, report: &Report) -> Option<String> {
        if self.at.is_none_or(|at| report.severity < at) || self.failed {
            return None;
        }
        if self.shown == Self::EACH {
            self.more += 1;
            return Some("notified".into());
        }
        let msg = format!(
            "{} risk ({}) agent file: {}",
            report.severity.as_str().to_uppercase(),
            report.scores.final_score,
            report.path.display()
        );
        match notify(&msg) {
            Ok(()) => {
                self.shown += 1;
                Some("notified".into())
            }
            Err(e) => {
                self.failed = true;
                self.asked.then(|| format!("notify failed: {e}"))
            }
        }
    }

    /// Announce the ones counted but not shown.
    pub fn finish(self) {
        if self.more > 0 {
            let _ = notify(&format!("{} more agent files need a look.", self.more));
        }
    }
}

/// Apply configured actions to one report. Returns a description of each action taken.
pub fn apply(report: &mut Report, cfg: &Config, store: &Store, fresh: bool, notices: &mut Notices) -> Vec<String> {
    let mut done = Vec::new();
    if report.suppressed {
        return done;
    }
    let sev = report.severity;
    if fresh {
        done.extend(notices.announce(report));
    }
    if fresh && cfg.policy.hook_at.map(|t| sev >= t).unwrap_or(false) && !cfg.policy.hook_command.is_empty() {
        match run_hook(&cfg.policy.hook_command, report, HOOK_WAIT) {
            Ok(()) => done.push("hook ran".to_string()),
            Err(e) => done.push(format!("hook failed: {e}")),
        }
    }
    // New rules don't move files that were already here; the user decides.
    if !report.needs_review && cfg.policy.quarantine_at.map(|t| sev >= t).unwrap_or(false) {
        match quarantine(&report.path, &report.sha256, cfg, store, report, false) {
            Ok((id, dest)) => {
                done.push(format!(
                    "quarantined as #{id} → {} (restore with `doubleagent restore {id}`)",
                    dest.display()
                ));
                report.disposition = Some("quarantined".into());
            }
            Err(e) => done.push(format!("quarantine skipped: {e}")),
        }
    }
    for a in &done {
        let _ = store.audit("action", &format!("{} {}", report.path.display(), a));
    }
    done
}

pub fn notify(msg: &str) -> Result<()> {
    let mut n = Notification::new();
    n.summary("DoubleAgent").body(msg);
    #[cfg(windows)]
    if let Some(id) = toast_app::id() {
        n.app_id(id);
    }
    n.show()?;
    Ok(())
}

/// Windows shows a toast under the app ID it is sent with; without one, notify-rust uses
/// PowerShell's. An unpackaged app gets its own name and icon by registering an ID under
/// HKCU\Software\Classes\AppUserModelId.
#[cfg(windows)]
mod toast_app {
    use std::sync::OnceLock;
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyExW, RegSetValueExW, HKEY, HKEY_CURRENT_USER, KEY_SET_VALUE, REG_OPTION_NON_VOLATILE, REG_SZ,
    };

    const APP_ID: &str = "DoubleAgent.DoubleAgent";
    const ICON: &[u8] = include_bytes!("../assets/icons/png/doubleagent-jade-256.png");

    /// The registered app ID, or None (use the default) if registering failed.
    pub fn id() -> Option<&'static str> {
        static REGISTERED: OnceLock<bool> = OnceLock::new();
        REGISTERED.get_or_init(|| register().is_some()).then_some(APP_ID)
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(Some(0)).collect()
    }

    fn register() -> Option<()> {
        let icon = crate::config::app_dir().join("notification-icon.png");
        if std::fs::read(&icon).ok().as_deref() != Some(ICON) {
            std::fs::create_dir_all(icon.parent()?).ok()?;
            std::fs::write(&icon, ICON).ok()?;
        }
        let key_path = wide(&format!(r"Software\Classes\AppUserModelId\{APP_ID}"));
        let mut key: HKEY = std::ptr::null_mut();
        // SAFETY: valid NUL-terminated strings and out-pointer; the key is closed below.
        let created = unsafe {
            RegCreateKeyExW(
                HKEY_CURRENT_USER,
                key_path.as_ptr(),
                0,
                std::ptr::null(),
                REG_OPTION_NON_VOLATILE,
                KEY_SET_VALUE,
                std::ptr::null(),
                &mut key,
                std::ptr::null_mut(),
            )
        };
        if created != ERROR_SUCCESS {
            return None;
        }
        let set = |name: &str, value: &str| {
            let (name, value) = (wide(name), wide(value));
            // SAFETY: `key` is open; the data is a NUL-terminated UTF-16 string of the given byte length.
            unsafe { RegSetValueExW(key, name.as_ptr(), 0, REG_SZ, value.as_ptr().cast(), (value.len() * 2) as u32) == ERROR_SUCCESS }
        };
        let ok = set("DisplayName", "DoubleAgent") && set("IconUri", &icon.to_string_lossy());
        // SAFETY: closes the key opened above.
        unsafe { RegCloseKey(key) };
        ok.then_some(())
    }
}

/// How long a scan waits for one hook.
const HOOK_WAIT: Duration = Duration::from_secs(60);

fn run_hook(cmd: &[String], report: &Report, wait: Duration) -> Result<()> {
    let (prog, args) = cmd.split_first().context("empty hook_command")?;
    let mut child = Command::new(prog)
        .args(args)
        .env("DA_PATH", &report.path)
        .env("DA_SEVERITY", report.severity.as_str())
        .env("DA_SCORE", report.scores.final_score.to_string())
        .env("DA_SHA256", &report.sha256)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .with_context(|| format!("starting {prog}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        // From a thread: a hook that doesn't read its input would block a large write.
        let json = serde_json::to_string(report)?;
        std::thread::spawn(move || {
            let _ = stdin.write_all(json.as_bytes());
        });
    }
    // The monitor waits for its hooks, but not forever. A slow one keeps running.
    let until = Instant::now() + wait;
    let st = loop {
        if let Some(st) = child.try_wait()? {
            break st;
        }
        if Instant::now() >= until {
            bail!("still running after {} s; not waiting for it", wait.as_secs());
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    if !st.success() {
        bail!("exited with {st}");
    }
    Ok(())
}

fn move_file(src: &Path, dst: &Path) -> Result<()> {
    if std::fs::rename(src, dst).is_ok() {
        return Ok(());
    }
    // Cross-volume: copy, verify, then remove the original (a move, not a delete).
    std::fs::copy(src, dst)?;
    let a = sha256_whole_file(src)?;
    let b = sha256_whole_file(dst)?;
    if a != b {
        let _ = std::fs::remove_file(dst);
        bail!("copy verification failed");
    }
    std::fs::remove_file(src)?;
    Ok(())
}

/// Move `src` to `dst` without ever replacing something at `dst` (a file or link that
/// appeared since it was checked): a hard link where the volume allows, else a copy into a
/// newly created file.
fn place_new(src: &Path, dst: &Path) -> Result<()> {
    if std::fs::hard_link(src, dst).is_err() {
        let mut from = std::fs::File::open(src)?;
        let meta = from.metadata()?;
        let mut to = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(dst)
            .with_context(|| format!("creating {}", dst.display()))?;
        // Keep what a move would keep: permissions (the executable bit) and the modified time.
        let copied = std::io::copy(&mut from, &mut to)
            .and_then(|_| to.set_permissions(meta.permissions()))
            .and_then(|_| meta.modified().and_then(|t| to.set_modified(t)))
            .and_then(|_| to.sync_all());
        if let Err(e) = copied {
            drop(to);
            let _ = std::fs::remove_file(dst);
            return Err(e.into());
        }
        if sha256_whole_file(src)? != sha256_whole_file(dst)? {
            let _ = std::fs::remove_file(dst);
            bail!("copy verification failed");
        }
    }
    std::fs::remove_file(src)?;
    Ok(())
}

/// Is the stored copy what was quarantined? The recorded hash covers the whole file, or its
/// first part for a file larger than the hash limit in use then (64 MB by default, more if
/// `max_file_size` was raised), so try the whole file and then the default limit.
fn matches_quarantined(stored: &Path, sha256: &str) -> bool {
    sha256_whole_file(stored).ok().as_deref() == Some(sha256)
        || sha256_file(stored, &crate::config::ScanConfig::default()).ok().as_deref() == Some(sha256)
}

/// Claim a free `<stem>[-n].quarantined` name in `dir` by creating it empty. The same file
/// found in two folders in the same second gets the same stem; creating the name with
/// `create_new` (rather than checking it exists) means two quarantines running at once can't
/// both pick it, so neither move replaces the copy the other stored. The move then replaces
/// only our own empty placeholder (rename, or the cross-volume copy).
fn reserve(dir: &Path, stem: &str) -> Result<PathBuf> {
    for n in 0..10_000u32 {
        let dest = if n == 0 {
            dir.join(format!("{stem}.quarantined"))
        } else {
            dir.join(format!("{stem}-{n}.quarantined"))
        };
        match crate::config::private_file().write(true).create_new(true).open(&dest) {
            Ok(_) => return Ok(dest),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e).with_context(|| format!("creating {}", dest.display())),
        }
    }
    bail!("no free name for {stem} in {}", dir.display())
}

/// `name` cut so that the stored name, which is longer, still fits a file system's limit (255
/// bytes or characters): a long name must not keep a file out of quarantine. The full path is
/// kept in the store.
fn short_name(name: &str) -> &str {
    let mut end = name.len().min(120);
    while !name.is_char_boundary(end) {
        end -= 1;
    }
    &name[..end]
}

pub fn quarantine(path: &Path, expected_sha: &str, cfg: &Config, store: &Store, report: &Report, manual: bool) -> Result<(i64, PathBuf)> {
    if let Some(archive) = &report.context.archive {
        bail!("inside archive {}; quarantine or delete the archive itself", archive.display());
    }
    hold(path, expected_sha, cfg, store, Some(report), manual)
}

/// Move the file at `path` into quarantine and record it, with its verdict if there is one.
fn hold(path: &Path, expected_sha: &str, cfg: &Config, store: &Store, report: Option<&Report>, manual: bool) -> Result<(i64, PathBuf)> {
    // Re-hash right before moving: if the file changed since it was rated, don't act on stale data.
    let now_sha = sha256_file(path, &cfg.scan)?;
    if now_sha != expected_sha {
        bail!("file changed since it was scanned; will re-evaluate on the next scan");
    }
    let dir = quarantine_dir(cfg);
    crate::config::create_private_dir(&dir).with_context(|| format!("creating {}", dir.display()))?;
    // The default folder is ours, so it is made private even if an older version created it;
    // a folder the user chose keeps its mode.
    if cfg.policy.quarantine_dir.is_none() {
        crate::config::make_private(&dir)?;
    }
    let stamp = jiff::Timestamp::now().strftime("%Y%m%dT%H%M%S");
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file".into());
    let stem = format!("{stamp}-{}-{}", &expected_sha[..12], short_name(&name));
    let dest = reserve(&dir, &stem)?;
    let is_link = std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink());
    // A link is moved as a link, which only a rename does: the cross-volume copy would store
    // its target's bytes instead.
    let moved = if is_link {
        std::fs::rename(path, &dest).context("a symlink is only quarantined to a folder on the same volume")
    } else {
        move_file(path, &dest)
    };
    if let Err(e) = moved {
        let _ = std::fs::remove_file(&dest);
        return Err(e);
    }
    // The move brings the file's own mode (a rename keeps the inode, a copy copies it).
    if !is_link {
        let _ = crate::config::make_private(&dest);
    }
    // The move goes by path, so a folder swapped for a link since the hash could have moved
    // another file. Check what arrived. Something else is kept here and recorded under its
    // own hash, not copied back: it may be a file from elsewhere the swap pointed at. (A moved
    // link may no longer resolve, so links are taken as they are.)
    let arrived = if is_link { None } else { sha256_file(&dest, &cfg.scan).ok() };
    let changed = arrived.as_deref().is_some_and(|h| h != expected_sha);
    let sha = if changed {
        arrived.as_deref().unwrap_or(expected_sha)
    } else {
        expected_sha
    };
    let meta = serde_json::json!({"original_path": path, "sha256": sha, "quarantined_at": crate::store::now(), "manual": manual});
    let _ = crate::config::write_private(&dest.with_extension("json"), serde_json::to_string_pretty(&meta)?.as_bytes());
    let id = store.add_quarantine(path, &dest, sha, manual, report)?;
    store.audit("quarantine", &format!("#{id} {} -> {}", path.display(), dest.display()))?;
    if changed {
        store.audit(
            "quarantine",
            &format!("#{id} held content other than what was rated; kept for review"),
        )?;
        bail!("file changed while being quarantined; what was moved is kept as #{id} for review");
    }
    Ok((id, dest))
}

/// Put a quarantined link back as the same link. Creating a link fails if anything is at
/// `orig`, so nothing that appeared there since the check is replaced. Where Windows won't let
/// this user create links (no Developer Mode), the link is moved back instead, after checking
/// the path is still free.
fn restore_link(stored: &Path, orig: &Path) -> Result<()> {
    let to = std::fs::read_link(stored).with_context(|| format!("reading the link {}", stored.display()))?;
    #[cfg(unix)]
    let made = std::os::unix::fs::symlink(&to, orig);
    #[cfg(windows)]
    let made = {
        use std::os::windows::fs::FileTypeExt;
        let is_dir = std::fs::symlink_metadata(stored).is_ok_and(|m| m.file_type().is_symlink_dir());
        if is_dir {
            std::os::windows::fs::symlink_dir(&to, orig)
        } else {
            std::os::windows::fs::symlink_file(&to, orig)
        }
    };
    match made {
        Ok(()) => std::fs::remove_file(stored).with_context(|| format!("removing {}", stored.display()))?,
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => bail!("{} already exists; move it aside first", orig.display()),
        Err(_) => {
            if std::fs::symlink_metadata(orig).is_ok() {
                bail!("{} already exists; move it aside first", orig.display());
            }
            std::fs::rename(stored, orig).with_context(|| format!("moving the link back to {}", orig.display()))?;
        }
    }
    Ok(())
}

/// The entry `id`, if its copy is still held.
fn held_entry(id: i64, store: &Store) -> Result<QuarantineRow> {
    let row = store
        .list_quarantine()?
        .into_iter()
        .find(|q| q.id == id)
        .with_context(|| format!("no quarantine entry #{id}"))?;
    if row.restored {
        bail!("entry #{id} was already restored");
    }
    if row.deleted {
        bail!("entry #{id} was deleted");
    }
    Ok(row)
}

/// A quarantined symlink was moved as a link: its target may not resolve from the quarantine
/// folder, so there is no content to check. Anything else must still be what was quarantined.
/// Returns whether the stored copy is a link.
fn check_stored(row: &QuarantineRow) -> Result<bool> {
    let stored = Path::new(&row.stored_path);
    let is_link = std::fs::symlink_metadata(stored).is_ok_and(|m| m.file_type().is_symlink());
    if !is_link && !matches_quarantined(stored, &row.sha256) {
        bail!("the quarantined copy {} no longer matches what was quarantined", stored.display());
    }
    Ok(is_link)
}

/// Restore `id` where another file now is: that file is quarantined first, so neither is lost.
/// Returns the path and the new entry's id, if there was a file to move aside.
pub fn restore_replacing(id: i64, cfg: &Config, store: &Store) -> Result<(PathBuf, Option<i64>)> {
    let row = held_entry(id, store)?;
    // Before the current file is moved: a copy that can't be restored must leave it alone.
    check_stored(&row)?;
    let orig = PathBuf::from(&row.original_path);
    let aside = match std::fs::symlink_metadata(&orig) {
        Ok(m) if m.is_dir() => bail!("{} is a folder; move it aside first", orig.display()),
        Ok(_) => {
            let sha = sha256_file(&orig, &cfg.scan)?;
            let report = store.report_for(&orig, &sha)?;
            Some(hold(&orig, &sha, cfg, store, report.as_ref(), true)?.0)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(e).with_context(|| format!("checking {}", orig.display())),
    };
    let path = restore(id, store).with_context(|| match aside {
        Some(n) => format!("the file that was there is kept as quarantine entry #{n}"),
        None => format!("restoring #{id}"),
    })?;
    Ok((path, aside))
}

/// Delete a quarantined copy for good. Only ever on the user's request: no policy does this.
pub fn delete(id: i64, store: &Store) -> Result<PathBuf> {
    let row = held_entry(id, store)?;
    let stored = Path::new(&row.stored_path);
    // Removes a link itself, never its target. A copy that is already gone just clears the entry.
    match std::fs::remove_file(stored) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            return Err(e).with_context(|| format!("deleting {}", stored.display()));
        }
        _ => {}
    }
    let _ = std::fs::remove_file(stored.with_extension("json"));
    store.mark_deleted(id)?;
    store.audit("delete", &format!("#{id} {}", row.original_path))?;
    Ok(PathBuf::from(row.original_path))
}

pub fn restore(id: i64, store: &Store) -> Result<PathBuf> {
    let row = held_entry(id, store)?;
    let orig = PathBuf::from(&row.original_path);
    let stored = Path::new(&row.stored_path);
    // `symlink_metadata`, so a dangling link at the original path counts as something there.
    if std::fs::symlink_metadata(&orig).is_ok() {
        bail!("{} already exists; move it aside first", orig.display());
    }
    let is_link = check_stored(&row)?;
    if let Some(p) = orig.parent() {
        std::fs::create_dir_all(p)?;
    }
    if is_link {
        restore_link(stored, &orig)?;
    } else {
        place_new(stored, &orig)?;
    }
    let _ = std::fs::remove_file(Path::new(&row.stored_path).with_extension("json"));
    store.mark_restored(id)?;
    store.audit("restore", &format!("#{id} -> {}", orig.display()))?;
    Ok(orig)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Scores;

    fn apply(report: &mut Report, cfg: &Config, store: &Store, fresh: bool) -> Vec<String> {
        super::apply(report, cfg, store, fresh, &mut Notices::new(cfg, false))
    }

    #[test]
    fn monitors_notify_by_default_and_scans_do_not() {
        let mut p = Config::default().policy;
        assert_eq!((p.notify_level(true), p.notify_level(false)), (Some(Severity::High), None));
        p.notify_at = Some(Severity::Medium);
        assert_eq!(p.notify_level(false), Some(Severity::Medium));
        p.notify = false;
        assert_eq!(p.notify_level(true), None);
    }

    struct Fixture {
        tmp: tempfile::TempDir,
        cfg: Config,
        store: Store,
        file: PathBuf,
    }

    /// A file on disk, a store, and a config that quarantines high results into the temp folder.
    fn fixture() -> Fixture {
        let tmp = tempfile::Builder::new().prefix("doubleagent-test-").tempdir().unwrap();
        let mut cfg = Config::default();
        cfg.policy.quarantine_at = Some(Severity::High);
        cfg.policy.quarantine_dir = Some(tmp.path().join("quarantine"));
        let store = Store::open(&tmp.path().join("state.db")).unwrap();
        let file = tmp.path().join("repo").join("AGENTS.md");
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&file, "as scanned\n").unwrap();
        Fixture { tmp, cfg, store, file }
    }

    /// A report for the fixture's file as it is on disk now.
    fn report(f: &Fixture, severity: Severity) -> Report {
        Report {
            path: f.file.clone(),
            sha256: sha256_file(&f.file, &f.cfg.scan).unwrap(),
            effective_sha256: None,
            size: 11,
            truncated: false,
            scanned_at: crate::store::now(),
            severity,
            scores: Scores {
                content: 90,
                provenance: 0,
                shadow: 0,
                final_score: 90,
            },
            findings: vec![],
            provenance_reasons: vec![],
            shadow_reasons: vec![],
            context: Default::default(),
            disposition: None,
            suppressed: false,
            changed_since_last_scan: true,
            actions: vec![],
            rule_pack_hash: None,
            accepted: 0,
            needs_review: false,
            ml: None,
        }
    }

    fn nothing_moved(f: &Fixture) {
        assert!(f.file.exists(), "the file stays where it was");
        assert!(!f.tmp.path().join("quarantine").exists(), "nothing was put in quarantine");
        assert!(f.store.list_quarantine().unwrap().is_empty());
    }

    #[test]
    fn a_file_that_changed_after_it_was_rated_is_left_alone() {
        let f = fixture();
        let mut r = report(&f, Severity::Critical);
        std::fs::write(&f.file, "edited after the scan\n").unwrap();

        let done = apply(&mut r, &f.cfg, &f.store, true);
        assert_eq!(done.len(), 1, "{done:?}");
        assert!(
            done[0].starts_with("quarantine skipped: file changed since it was scanned"),
            "{done:?}"
        );
        assert_eq!(r.disposition, None);
        nothing_moved(&f);
        assert_eq!(std::fs::read_to_string(&f.file).unwrap(), "edited after the scan\n");
        // The decision not to act is on record too.
        let audit = f.store.audit_entries(10).unwrap();
        assert!(
            audit.iter().any(|e| e.2 == "action" && e.3.contains("quarantine skipped")),
            "{audit:?}"
        );
    }

    #[test]
    fn only_unsuppressed_results_at_the_threshold_are_quarantined() {
        let f = fixture();
        let mut below = report(&f, Severity::Medium);
        assert!(apply(&mut below, &f.cfg, &f.store, true).is_empty());
        let mut pinned = report(&f, Severity::Critical);
        pinned.suppressed = true;
        assert!(apply(&mut pinned, &f.cfg, &f.store, true).is_empty());
        let mut off = Config::default();
        off.policy.quarantine_dir = f.cfg.policy.quarantine_dir.clone();
        assert!(
            apply(&mut report(&f, Severity::Critical), &off, &f.store, true).is_empty(),
            "the default policy is report-only"
        );
        nothing_moved(&f);

        // At the threshold, and already seen (not fresh): quarantine still applies.
        let mut r = report(&f, Severity::High);
        let done = apply(&mut r, &f.cfg, &f.store, false);
        assert!(done.len() == 1 && done[0].starts_with("quarantined as #1"), "{done:?}");
        assert_eq!(r.disposition.as_deref(), Some("quarantined"));
        assert!(!f.file.exists());
        let rows = f.store.list_quarantine().unwrap();
        assert_eq!(rows.len(), 1);
        assert!(!rows[0].manual);
        assert_eq!(std::fs::read_to_string(&rows[0].stored_path).unwrap(), "as scanned\n");
        assert_eq!(
            rows[0].report.as_ref().map(|r| r.severity),
            Some(Severity::High),
            "the reason is kept with the entry"
        );
    }

    #[test]
    fn a_long_name_does_not_prevent_quarantine() {
        assert_eq!(short_name("AGENTS.md"), "AGENTS.md");
        assert!(short_name(&"\u{e9}".repeat(120)).len() <= 120);
        let mut f = fixture();
        let long = PathBuf::from(format!(r"{}{}", if cfg!(windows) { r"\\?\" } else { "" }, f.file.display()))
            .with_file_name(format!("{}.mdc", "x".repeat(240)));
        std::fs::rename(&f.file, &long).unwrap();
        f.file = long;
        let r = report(&f, Severity::High);
        let (id, _) = quarantine(&f.file, &r.sha256, &f.cfg, &f.store, &r, true).unwrap();
        assert!(!f.file.exists());
        assert_eq!(restore(id, &f.store).unwrap(), f.file);
    }

    #[test]
    fn a_hook_that_does_not_finish_is_not_waited_for() {
        let f = fixture();
        let r = report(&f, Severity::High);
        let cmd: Vec<String> = if cfg!(windows) {
            ["ping", "-n", "6", "127.0.0.1"].map(String::from).to_vec()
        } else {
            ["sleep", "5"].map(String::from).to_vec()
        };
        let start = Instant::now();
        let e = run_hook(&cmd, &r, Duration::from_millis(300)).unwrap_err().to_string();
        assert!(e.contains("still running") && start.elapsed() < Duration::from_secs(4), "{e}");
    }

    #[test]
    fn entries_inside_archives_are_never_moved() {
        let f = fixture();
        let mut r = report(&f, Severity::Critical);
        r.context.archive = Some(f.tmp.path().join("bundle.zip"));
        let err = quarantine(&f.file, &r.sha256, &f.cfg, &f.store, &r, true).unwrap_err().to_string();
        assert!(err.contains("inside archive") && err.contains("bundle.zip"), "{err}");
        nothing_moved(&f);
    }

    #[test]
    fn a_reserved_name_is_never_handed_out_twice() {
        let tmp = tempfile::Builder::new().prefix("doubleagent-test-").tempdir().unwrap();
        let a = reserve(tmp.path(), "s").unwrap();
        let b = reserve(tmp.path(), "s").unwrap();
        assert_eq!(a, tmp.path().join("s.quarantined"));
        assert_eq!(b, tmp.path().join("s-1.quarantined"));
        // Released only by removal.
        std::fs::remove_file(&a).unwrap();
        assert_eq!(reserve(tmp.path(), "s").unwrap(), a);
    }

    #[test]
    fn twins_quarantined_at_the_same_moment_are_all_kept() {
        let f = fixture();
        let twins: Vec<PathBuf> = (0..8)
            .map(|i| {
                let p = f.tmp.path().join(format!("twin{i}")).join("AGENTS.md");
                std::fs::create_dir_all(p.parent().unwrap()).unwrap();
                std::fs::write(
                    &p,
                    "as scanned
",
                )
                .unwrap();
                p
            })
            .collect();
        let db = f.tmp.path().join("state.db");
        let start = std::sync::Arc::new(std::sync::Barrier::new(twins.len()));
        let handles: Vec<_> = twins
            .iter()
            .map(|p| {
                let (p, db, cfg, start) = (p.clone(), db.clone(), f.cfg.clone(), start.clone());
                let mut r = report(&f, Severity::High);
                r.path = p.clone();
                std::thread::spawn(move || {
                    let store = Store::open(&db).unwrap();
                    start.wait();
                    quarantine(&p, &r.sha256, &cfg, &store, &r, false)
                        .map(|(_, d)| d)
                        .map_err(|e| e.to_string())
                })
            })
            .collect();
        let mut stored: Vec<PathBuf> = handles.into_iter().map(|h| h.join().unwrap().unwrap()).collect();
        stored.sort();
        stored.dedup();
        assert_eq!(stored.len(), twins.len(), "each twin has its own name: {stored:?}");
        for d in &stored {
            assert_eq!(
                std::fs::read_to_string(d).unwrap(),
                "as scanned
"
            );
        }
        assert!(twins.iter().all(|p| !p.exists()));
    }

    #[test]
    fn manual_quarantine_is_marked_and_restores_into_a_missing_folder() {
        let f = fixture();
        let r = report(&f, Severity::Low);
        let (id, dest) = quarantine(&f.file, &r.sha256, &f.cfg, &f.store, &r, true).unwrap();
        assert!(dest.starts_with(f.tmp.path().join("quarantine")));
        assert!(f.store.list_quarantine().unwrap()[0].manual);
        let note: serde_json::Value = serde_json::from_slice(&std::fs::read(dest.with_extension("json")).unwrap()).unwrap();
        assert_eq!(note["manual"], true);

        // The folder it came from has since been removed: restore recreates it.
        std::fs::remove_dir(f.file.parent().unwrap()).unwrap();
        assert_eq!(restore(id, &f.store).unwrap(), f.file);
        assert_eq!(std::fs::read_to_string(&f.file).unwrap(), "as scanned\n");
        assert!(!dest.exists() && !dest.with_extension("json").exists());
        assert!(f.store.audit_verify().is_ok());
    }

    #[test]
    fn restore_checks_the_stored_copy_and_never_replaces_anything() {
        let f = fixture();
        let r = report(&f, Severity::High);
        let (id, dest) = quarantine(&f.file, &r.sha256, &f.cfg, &f.store, &r, true).unwrap();

        // Something (here a file) appeared at the original path: left alone.
        std::fs::write(&f.file, "newer\n").unwrap();
        assert!(restore(id, &f.store).unwrap_err().to_string().contains("already exists"));
        assert_eq!(std::fs::read_to_string(&f.file).unwrap(), "newer\n");
        std::fs::remove_file(&f.file).unwrap();

        // The stored copy was changed after it was quarantined: not put back.
        std::fs::write(&dest, "tampered\n").unwrap();
        let err = restore(id, &f.store).unwrap_err().to_string();
        assert!(err.contains("no longer matches"), "{err}");
        assert!(!f.file.exists());
        std::fs::write(&dest, "as scanned\n").unwrap();
        assert_eq!(restore(id, &f.store).unwrap(), f.file);
        assert_eq!(std::fs::read_to_string(&f.file).unwrap(), "as scanned\n");
    }

    /// A file replaced and quarantined again leaves two entries for one path: each can still be
    /// restored over the other, or deleted.
    #[test]
    fn two_entries_for_one_path_can_both_be_resolved() {
        let f = fixture();
        let first = std::fs::read(&f.file).unwrap();
        let r = report(&f, Severity::Critical);
        let (a, _) = quarantine(&f.file, &r.sha256, &f.cfg, &f.store, &r, true).unwrap();
        std::fs::write(&f.file, "a newer download").unwrap();
        let r = report(&f, Severity::Critical);
        let (b, b_stored) = quarantine(&f.file, &r.sha256, &f.cfg, &f.store, &r, true).unwrap();
        restore(a, &f.store).unwrap();
        assert!(restore(b, &f.store).unwrap_err().to_string().contains("already exists"));

        // A copy that was tampered with is refused before the current file is moved.
        let second = std::fs::read(&b_stored).unwrap();
        std::fs::write(&b_stored, "something else").unwrap();
        assert!(restore_replacing(b, &f.cfg, &f.store).is_err());
        assert_eq!(std::fs::read(&f.file).unwrap(), first);
        assert_eq!(f.store.list_quarantine().unwrap().len(), 2);
        std::fs::write(&b_stored, &second).unwrap();

        let (_, aside) = restore_replacing(b, &f.cfg, &f.store).unwrap();
        assert_eq!(std::fs::read(&f.file).unwrap(), second);
        let c = aside.expect("the file that was there is kept");
        let c_stored = PathBuf::from(&f.store.list_quarantine().unwrap().last().unwrap().stored_path);
        assert_eq!(std::fs::read(&c_stored).unwrap(), first);

        delete(c, &f.store).unwrap();
        assert!(!c_stored.exists() && !c_stored.with_extension("json").exists());
        assert_eq!(std::fs::read(&f.file).unwrap(), second, "delete leaves the original path alone");
        assert!(restore(c, &f.store).unwrap_err().to_string().contains("was deleted"));
        assert!(delete(c, &f.store).is_err());
        assert!(delete(a, &f.store).is_err(), "a restored entry holds nothing to delete");
    }

    #[test]
    fn an_entry_whose_copy_is_gone_can_be_deleted() {
        let f = fixture();
        let r = report(&f, Severity::Critical);
        let (id, stored) = quarantine(&f.file, &r.sha256, &f.cfg, &f.store, &r, true).unwrap();
        std::fs::remove_file(stored).unwrap();
        delete(id, &f.store).unwrap();
        assert!(f.store.list_quarantine().unwrap()[0].deleted);
    }

    #[test]
    fn a_quarantined_symlink_is_restored_as_the_same_link() {
        let f = fixture();
        let link = f.file.with_file_name("CLAUDE.md");
        #[cfg(windows)]
        let made = std::os::windows::fs::symlink_file("AGENTS.md", &link);
        #[cfg(unix)]
        let made = std::os::unix::fs::symlink("AGENTS.md", &link);
        if let Err(e) = made {
            eprintln!("can't create symlinks here ({e}); skipping");
            return;
        }
        let mut r = report(&f, Severity::High);
        r.path = link.clone();
        let (id, dest) = quarantine(&link, &r.sha256, &f.cfg, &f.store, &r, true).unwrap();
        assert!(
            std::fs::symlink_metadata(&dest).unwrap().file_type().is_symlink(),
            "moved as a link"
        );
        assert!(f.file.exists(), "the link's target stays where it was");

        // From the quarantine folder the relative link no longer resolves; restore still works.
        assert_eq!(restore(id, &f.store).unwrap(), link);
        assert_eq!(std::fs::read_link(&link).unwrap(), Path::new("AGENTS.md"));
        assert_eq!(std::fs::read_to_string(&link).unwrap(), "as scanned\n");
    }

    #[test]
    fn place_new_never_replaces() {
        let tmp = tempfile::Builder::new().prefix("doubleagent-test-").tempdir().unwrap();
        let (a, b) = (tmp.path().join("a"), tmp.path().join("b"));
        std::fs::write(&a, "a").unwrap();
        std::fs::write(&b, "b").unwrap();
        assert!(place_new(&a, &b).is_err());
        assert_eq!(std::fs::read_to_string(&b).unwrap(), "b");
        assert!(a.exists());
        std::fs::remove_file(&b).unwrap();
        place_new(&a, &b).unwrap();
        assert!(!a.exists());
        assert_eq!(std::fs::read_to_string(&b).unwrap(), "a");
    }
}
