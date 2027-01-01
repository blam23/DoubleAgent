//! Live monitor: native watcher (inotify / FSEvents / ReadDirectoryChangesW),
//! debounced and coalesced, with a periodic reconcile scan to catch dropped
//! events and a polling fallback.

use anyhow::Result;
use notify::event::{AccessKind, AccessMode, ModifyKind, RenameMode};
use notify::{Event, EventKind, RecursiveMode, Watcher};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use crate::engine::{Engine, Outcome};
use crate::scanner::{self, Matcher};

/// A batch waits at most this many debounce periods, however busy the tree is.
const MAX_WAIT_DEBOUNCES: u32 = 4;

/// Files a full scan processes before it stops to handle live events and commands. Small
/// enough that a change is rated within seconds during a long scan, large enough that each
/// part still keeps every worker busy.
const SCAN_PART: usize = 512;

/// Commands accepted by a controllable monitor, such as the desktop app.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WatchCommand {
    ScanNow,
    Pause,
    Resume,
    Quit,
}

/// Work collected from watcher events.
#[derive(Debug, Default, PartialEq, Eq)]
struct Batch {
    /// Agent files that were created, changed or removed.
    files: HashSet<PathBuf>,
    /// Directories that appeared (a clone, an extracted archive, a folder moved in).
    dirs: HashSet<PathBuf>,
    /// Other paths that disappeared. They may have been directories holding agent files.
    gone: HashSet<PathBuf>,
}

/// Turns raw events into batches: keeps only the events that matter, waits for
/// `debounce` of quiet, but never longer than `max_wait` from the first event.
///
/// Only kept events restart the quiet period. Windows in particular reports a
/// steady stream of events from busy folders (AppData, build output), and a
/// "modified" event on every directory whose contents change; letting those
/// reset the timer, or walking those directories, starves real work.
struct Batcher {
    debounce: Duration,
    max_wait: Duration,
    batch: Batch,
    first: Option<Instant>,
    last: Option<Instant>,
    /// Files that instruction files import or run (`ref_key`), and the files referencing
    /// them. A change to one re-scans those. Targets outside the watched roots raise no
    /// events; the reconcile scan catches them.
    referenced: HashMap<String, Vec<PathBuf>>,
}

/// Path key for the referenced-target set: case-insensitive where the file system is.
fn ref_key(p: &Path) -> String {
    let s = p.to_string_lossy().replace('\\', "/");
    if cfg!(windows) || cfg!(target_os = "macos") {
        s.to_lowercase()
    } else {
        s
    }
}

impl Batcher {
    fn new(debounce: Duration) -> Batcher {
        Batcher {
            debounce,
            max_wait: debounce * MAX_WAIT_DEBOUNCES,
            batch: Batch::default(),
            first: None,
            last: None,
            referenced: HashMap::new(),
        }
    }

    /// Replace the referenced-target set: (target, file that references it).
    fn set_referenced(&mut self, pairs: Vec<(PathBuf, PathBuf)>) {
        self.referenced.clear();
        for (target, parent) in pairs {
            self.referenced.entry(ref_key(&target)).or_default().push(parent);
        }
    }

    fn add(&mut self, ev: &Event, matcher: &Matcher, now: Instant) {
        // inotify reports reads, including our own: only a close after writing can change a verdict.
        if matches!(ev.kind, EventKind::Access(k) if k != AccessKind::Close(AccessMode::Write)) {
            return;
        }
        let appeared = matches!(
            ev.kind,
            EventKind::Create(_)
                | EventKind::Modify(ModifyKind::Name(RenameMode::To | RenameMode::Both | RenameMode::Any))
                | EventKind::Any
        );
        let vanished = matches!(
            ev.kind,
            EventKind::Remove(_)
                | EventKind::Modify(ModifyKind::Name(RenameMode::From | RenameMode::Both | RenameMode::Any))
                | EventKind::Any
        );
        let mut kept = false;
        for p in &ev.paths {
            if let Some(parents) = self.referenced.get(&ref_key(p)) {
                // An imported or executed file changed: re-scan what references it.
                self.batch.files.extend(parents.iter().cloned());
                kept = true;
                if !matcher.is_candidate(p) {
                    continue;
                }
            }
            if matcher.is_excluded(p) {
                continue;
            }
            // The folders that make a bare repository can arrive after its config and hooks.
            if appeared
                && p.file_name()
                    .is_some_and(|n| ["objects", "refs", "HEAD", "commondir"].iter().any(|g| n == *g))
            {
                let git = p.parent().map(scanner::git_files).unwrap_or_default();
                let git = git.into_iter().filter(|f| matcher.is_candidate(f));
                let known = self.batch.files.len();
                self.batch.files.extend(git);
                kept |= self.batch.files.len() > known;
            }
            let set = if matcher.is_candidate(p) {
                &mut self.batch.files
            } else if appeared && !scanner::links_to_network(p) && p.is_dir() {
                &mut self.batch.dirs
            } else if vanished && !scanner::here(p) {
                &mut self.batch.gone
            } else {
                // A non-agent file changing, or a directory's own "modified" event:
                // neither can change a verdict, so drop it without touching the timer.
                continue;
            };
            set.insert(p.clone());
            kept = true;
        }
        if kept {
            self.first.get_or_insert(now);
            self.last = Some(now);
        }
    }

    fn take(&mut self, now: Instant) -> Option<Batch> {
        let (first, last) = (self.first?, self.last?);
        if now.duration_since(last) < self.debounce && now.duration_since(first) < self.max_wait {
            return None;
        }
        self.first = None;
        self.last = None;
        Some(std::mem::take(&mut self.batch))
    }

    fn clear(&mut self) {
        let referenced = std::mem::take(&mut self.referenced);
        *self = Batcher::new(self.debounce);
        self.referenced = referenced;
    }
}

pub fn run(engine: &Engine, roots: &[PathBuf], mut on_outcome: impl FnMut(&Outcome, &str)) -> Result<()> {
    run_inner(engine, roots, None, &mut on_outcome)
}

/// Run the monitor until its command channel closes or receives `Quit`.
pub fn run_controlled(
    engine: &Engine,
    roots: &[PathBuf],
    commands: mpsc::Receiver<WatchCommand>,
    mut on_outcome: impl FnMut(&Outcome, &str),
) -> Result<()> {
    run_inner(engine, roots, Some(commands), &mut on_outcome)
}

fn run_inner(
    engine: &Engine,
    roots: &[PathBuf],
    commands: Option<mpsc::Receiver<WatchCommand>>,
    on_outcome: &mut impl FnMut(&Outcome, &str),
) -> Result<()> {
    let cfg = engine.cfg;
    check_inotify_limits();

    let (tx, rx) = mpsc::channel::<notify::Result<Event>>();
    let mut native: Option<notify::RecommendedWatcher> = None;
    let mut poll: Option<notify::PollWatcher> = None;
    let mut mode = "native";

    if !cfg.watch.force_polling {
        match notify::recommended_watcher(tx.clone()) {
            Ok(mut w) => {
                let mut ok = true;
                for r in roots {
                    if let Err(e) = w.watch(r, RecursiveMode::Recursive) {
                        eprintln!("native watch failed for {}: {e}", r.display());
                        ok = false;
                        break;
                    }
                }
                if ok {
                    native = Some(w);
                }
            }
            Err(e) => eprintln!("native watcher unavailable: {e}"),
        }
    }
    if native.is_none() {
        mode = "polling";
        let pcfg = notify::Config::default()
            .with_poll_interval(Duration::from_secs(cfg.watch.poll_interval_secs.max(2)))
            .with_follow_symlinks(cfg.scan.follow_symlinks);
        let mut w = notify::PollWatcher::new(tx.clone(), pcfg)?;
        for r in roots {
            w.watch(r, RecursiveMode::Recursive)?;
        }
        poll = Some(w);
    }
    eprintln!(
        "Watching {} root(s) with {mode} events; reconcile every {} min. Press Ctrl+C to stop.",
        roots.len(),
        cfg.watch.reconcile_minutes
    );

    let mut live = Live {
        events: &rx,
        commands: commands.as_ref(),
        aliases: root_aliases(roots),
        batcher: Batcher::new(Duration::from_millis(cfg.watch.debounce_ms.max(100))),
        need_full: false,
        paused: false,
        quit: false,
        scanning: false,
    };
    // Initial reconcile so the store reflects the current state.
    reconcile(engine, roots, on_outcome, "initial scan", &mut live)?;
    live.batcher.set_referenced(engine.store.referenced_targets()?);
    let reconcile_every = Duration::from_secs(cfg.watch.reconcile_minutes.max(1) * 60);
    let mut last_reconcile = Instant::now();

    while !live.quit {
        live.take_commands();
        if live.quit || live.receive(Duration::from_millis(100), engine.matcher) == Received::Gone {
            break;
        }
        if live.paused {
            if live.batcher.take(Instant::now()).is_some() {
                live.need_full = true;
            }
            continue;
        }
        if live.need_full || last_reconcile.elapsed() >= reconcile_every {
            live.batcher.clear();
            live.need_full = false;
            if reconcile(engine, roots, on_outcome, "reconcile", &mut live)? {
                last_reconcile = Instant::now();
            } else {
                // Paused or quit part-way: the next scan starts over.
                live.need_full = true;
            }
            live.batcher.set_referenced(engine.store.referenced_targets()?);
            continue;
        }

        if let Some(batch) = live.batcher.take(Instant::now()) {
            apply(engine, batch, on_outcome, false)?;
            live.batcher.set_referenced(engine.store.referenced_targets()?);
        }
    }
    drop(native);
    drop(poll);
    Ok(())
}

#[derive(Debug, PartialEq, Eq)]
enum Received {
    Event,
    Nothing,
    /// The watcher is gone (its channel closed).
    Gone,
}

/// The monitor's inputs: watcher events, batched, and the controller's commands.
struct Live<'a> {
    events: &'a mpsc::Receiver<notify::Result<Event>>,
    commands: Option<&'a mpsc::Receiver<WatchCommand>>,
    aliases: Vec<(PathBuf, PathBuf)>,
    batcher: Batcher,
    need_full: bool,
    paused: bool,
    quit: bool,
    /// A full scan is running: Scan now has nothing to add.
    scanning: bool,
}

impl Live<'_> {
    fn take_commands(&mut self) {
        let Some(rx) = self.commands else { return };
        loop {
            match rx.try_recv() {
                Ok(WatchCommand::ScanNow) => {
                    self.paused = false;
                    self.need_full |= !self.scanning;
                }
                Ok(WatchCommand::Pause) => self.paused = true,
                Ok(WatchCommand::Resume) => {
                    self.paused = false;
                    self.need_full = true;
                }
                Ok(WatchCommand::Quit) | Err(mpsc::TryRecvError::Disconnected) => {
                    self.quit = true;
                    return;
                }
                Err(mpsc::TryRecvError::Empty) => return,
            }
        }
    }

    /// Wait up to `wait` for one watcher event and batch it.
    fn receive(&mut self, wait: Duration, matcher: &Matcher) -> Received {
        let next = if wait.is_zero() {
            self.events.try_recv().map_err(|e| match e {
                mpsc::TryRecvError::Empty => mpsc::RecvTimeoutError::Timeout,
                mpsc::TryRecvError::Disconnected => mpsc::RecvTimeoutError::Disconnected,
            })
        } else {
            self.events.recv_timeout(wait)
        };
        match next {
            Ok(Ok(mut ev)) => {
                if ev.need_rescan() {
                    self.need_full = true;
                }
                for p in &mut ev.paths {
                    *p = as_given(p, &self.aliases);
                }
                self.batcher.add(&ev, matcher, Instant::now());
            }
            Ok(Err(e)) => {
                eprintln!("watcher error: {e}; scheduling reconcile");
                self.need_full = true;
            }
            Err(mpsc::RecvTimeoutError::Timeout) => return Received::Nothing,
            Err(mpsc::RecvTimeoutError::Disconnected) => return Received::Gone,
        }
        Received::Event
    }

    /// Between parts of a full scan: take commands and events, and rate changes that are due.
    /// False when the scan should stop (Pause, Quit, or the watcher is gone).
    fn between_parts(&mut self, engine: &Engine, on_outcome: &mut impl FnMut(&Outcome, &str)) -> Result<bool> {
        self.take_commands();
        loop {
            match self.receive(Duration::ZERO, engine.matcher) {
                Received::Event => {}
                Received::Nothing => break,
                Received::Gone => self.quit = true,
            }
            if self.quit {
                break;
            }
        }
        if self.quit || self.paused {
            return Ok(false);
        }
        if let Some(batch) = self.batcher.take(Instant::now()) {
            apply(engine, batch, on_outcome, true)?;
            self.batcher.set_referenced(engine.store.referenced_targets()?);
        }
        Ok(true)
    }
}

/// Rate what a batch of events touched. `quietly` during a full scan, whose progress is shown.
fn apply(engine: &Engine, batch: Batch, on_outcome: &mut impl FnMut(&Outcome, &str), quietly: bool) -> Result<()> {
    let mut candidates = HashSet::new();
    for p in batch.files {
        // Links are read (or skipped) like in a scan, not followed here.
        if scanner::here(&p) {
            candidates.insert(p);
        } else if engine.store.get_file(&p)?.is_some() {
            removed(engine, &p.to_string_lossy())?;
        }
    }
    if !batch.gone.is_empty() {
        let gone: Vec<PathBuf> = batch.gone.into_iter().collect();
        for p in engine.store.present_files_under(&gone)? {
            if !scanner::here(Path::new(&p)) {
                removed(engine, &p)?;
            }
        }
    }
    if !batch.dirs.is_empty() {
        let dirs: Vec<PathBuf> = batch.dirs.into_iter().collect();
        let (found, _) = scanner::walk(&dirs, &engine.cfg.scan, engine.matcher);
        candidates.extend(found);
    }
    if !candidates.is_empty() {
        let mut v: Vec<PathBuf> = candidates.into_iter().collect();
        v.sort();
        let out = if quietly {
            engine.process_changed_quietly(v)?
        } else {
            engine.process_changed(v)?
        };
        on_outcome(&out, "change");
    }
    Ok(())
}

fn removed(engine: &Engine, path: &str) -> Result<()> {
    engine.store.mark_missing(path)?;
    engine.store.audit("removed", path)?;
    eprintln!("removed: {}", crate::text::one_line(path));
    Ok(())
}

/// Watched roots that resolve elsewhere, as (resolved, as given). macOS reports events under
/// the resolved path (`/private/var/...` for a root under `/var`, or wherever a symlinked root
/// points); scans and the store use the path as given, so events are mapped back to it.
fn root_aliases(roots: &[PathBuf]) -> Vec<(PathBuf, PathBuf)> {
    roots
        .iter()
        .filter_map(|r| {
            let resolved = std::fs::canonicalize(r).ok()?;
            (resolved != *r).then(|| (resolved, r.clone()))
        })
        .collect()
}

/// `p` under the root as given, if it came in under a root's resolved path.
fn as_given(p: &Path, aliases: &[(PathBuf, PathBuf)]) -> PathBuf {
    for (resolved, given) in aliases {
        if p.starts_with(given) {
            break;
        }
        if let Ok(rest) = p.strip_prefix(resolved) {
            return given.join(rest);
        }
    }
    p.to_path_buf()
}

/// Walk the roots and rate what changed, in parts of `SCAN_PART` files. Between parts, live
/// changes are rated and commands taken, so a long scan doesn't hold up either. Returns false
/// when Pause or Quit stopped it part-way; what was rated so far is still reported.
fn reconcile(
    engine: &Engine,
    roots: &[PathBuf],
    on_outcome: &mut impl FnMut(&Outcome, &str),
    label: &str,
    live: &mut Live,
) -> Result<bool> {
    engine.report_progress(crate::engine::ScanProgress {
        phase: "walking",
        done: 0,
        total: 0,
        current: None,
    });
    let (found, skipped) = scanner::walk(roots, &engine.cfg.scan, engine.matcher);
    let found_set: HashSet<String> = found.iter().map(|p| p.to_string_lossy().into_owned()).collect();
    for p in engine.store.present_files_under(roots)? {
        if !found_set.contains(&p) {
            engine.store.mark_missing(&p)?;
            engine.store.audit("removed", &p)?;
        }
    }
    let total = found.len();
    let parts: Vec<&[PathBuf]> = found.chunks(SCAN_PART).collect();
    let mut out = Outcome::default();
    let mut done = 0;
    let mut finished = true;
    live.scanning = true;
    for (i, part) in parts.iter().enumerate() {
        out.merge(engine.process_part(part.to_vec(), done, total)?);
        done += part.len();
        if i + 1 < parts.len() && !live.between_parts(engine, on_outcome)? {
            finished = false;
            break;
        }
    }
    live.scanning = false;
    out.skipped.extend(skipped);
    on_outcome(&out, label);
    Ok(finished)
}

fn check_inotify_limits() {
    #[cfg(target_os = "linux")]
    {
        if let Ok(s) = std::fs::read_to_string("/proc/sys/fs/inotify/max_user_watches") {
            if let Ok(n) = s.trim().parse::<u64>() {
                if n < 65_536 {
                    eprintln!(
                        "warning: fs.inotify.max_user_watches is {n}. Large trees may exceed it; the reconcile scan still catches changes. \
                         Raise it with: sudo sysctl fs.inotify.max_user_watches=524288"
                    );
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ScanConfig;
    use notify::event::{CreateKind, DataChange, RemoveKind};

    #[test]
    fn events_under_a_resolved_root_are_mapped_to_the_root_as_given() {
        let tmp = tempfile::Builder::new().prefix("doubleagent-test-").tempdir().unwrap();
        let real = tmp.path().join("real");
        std::fs::create_dir_all(&real).unwrap();
        let via = tmp.path().join("via");
        #[cfg(windows)]
        let made = std::os::windows::fs::symlink_dir(&real, &via);
        #[cfg(unix)]
        let made = std::os::unix::fs::symlink(&real, &via);
        if let Err(e) = made {
            eprintln!("can't create symlinks here ({e}); skipping");
            return;
        }
        let aliases = root_aliases(std::slice::from_ref(&via));
        let resolved = std::fs::canonicalize(&via).unwrap();
        assert_eq!(
            as_given(&resolved.join("pkg").join("AGENTS.md"), &aliases),
            via.join("pkg").join("AGENTS.md")
        );
        // Already under the root as given, or under no root: unchanged.
        assert_eq!(as_given(&via.join("AGENTS.md"), &aliases), via.join("AGENTS.md"));
        let elsewhere = tmp.path().join("other").join("AGENTS.md");
        assert_eq!(as_given(&elsewhere, &aliases), elsewhere);
    }

    const DEBOUNCE: Duration = Duration::from_millis(300);

    fn ev(kind: EventKind, paths: &[&Path]) -> Event {
        paths.iter().fold(Event::new(kind), |e, p| e.add_path(p.to_path_buf()))
    }

    fn setup() -> (tempfile::TempDir, Matcher, Batcher, Instant) {
        let tmp = tempfile::Builder::new().prefix("doubleagent-test-").tempdir().unwrap();
        (
            tmp,
            Matcher::new(&ScanConfig::default()).unwrap(),
            Batcher::new(DEBOUNCE),
            Instant::now(),
        )
    }

    const MODIFY: EventKind = EventKind::Modify(ModifyKind::Any);

    #[test]
    fn waits_for_quiet_then_flushes() {
        let (tmp, m, mut b, t0) = setup();
        let f = tmp.path().join("AGENTS.md");
        b.add(&ev(MODIFY, &[&f]), &m, t0);
        b.add(&ev(MODIFY, &[&f]), &m, t0 + Duration::from_millis(200));
        assert_eq!(b.take(t0 + Duration::from_millis(400)), None, "only 200ms since the last event");
        let batch = b.take(t0 + Duration::from_millis(500)).unwrap();
        assert_eq!(batch.files, HashSet::from([f]));
        assert_eq!(b.take(t0 + Duration::from_secs(5)), None, "batch was drained");
    }

    #[test]
    fn a_git_folder_completed_after_its_config_is_rated() {
        let (tmp, m, mut b, t0) = setup();
        let config = tmp.path().join("data").join("config");
        std::fs::create_dir(tmp.path().join("data")).unwrap();
        std::fs::write(&config, "x").unwrap();
        let create = EventKind::Create(CreateKind::Any);
        b.add(&ev(create, &[&config]), &m, t0);
        assert_eq!(b.take(t0 + Duration::from_secs(1)), None, "an ordinary file called config");
        for part in ["objects", "refs"] {
            let dir = tmp.path().join("data").join(part);
            std::fs::create_dir(&dir).unwrap();
            b.add(&ev(create, &[&dir]), &m, t0);
        }
        assert_eq!(b.take(t0 + Duration::from_secs(1)).unwrap().files, HashSet::from([config]));
    }

    #[test]
    fn steady_agent_file_events_flush_after_max_wait() {
        let (tmp, m, mut b, t0) = setup();
        let f = tmp.path().join("AGENTS.md");
        let mut t = t0;
        let mut flushed_at = None;
        while t < t0 + Duration::from_secs(3) {
            b.add(&ev(MODIFY, &[&f]), &m, t);
            if b.take(t).is_some() {
                flushed_at = Some(t - t0);
                break;
            }
            t += Duration::from_millis(100);
        }
        assert_eq!(flushed_at, Some(DEBOUNCE * MAX_WAIT_DEBOUNCES));
    }

    #[test]
    fn noise_does_not_postpone_a_pending_change() {
        let (tmp, m, mut b, t0) = setup();
        let noise_dir = tmp.path().join("AppData");
        std::fs::create_dir(&noise_dir).unwrap();
        let noise_file = noise_dir.join("cache.bin");
        std::fs::write(&noise_file, "x").unwrap();
        let f = tmp.path().join("AGENTS.md");
        b.add(&ev(MODIFY, &[&f]), &m, t0);
        for i in 1..10 {
            let t = t0 + Duration::from_millis(30 * i);
            b.add(&ev(EventKind::Modify(ModifyKind::Data(DataChange::Any)), &[&noise_file]), &m, t);
            // ReadDirectoryChangesW also reports the parent directory as modified.
            b.add(&ev(MODIFY, &[&noise_dir]), &m, t);
            b.add(&ev(EventKind::Create(CreateKind::Any), &[&noise_file]), &m, t);
        }
        let batch = b.take(t0 + DEBOUNCE).expect("noise must not reset the quiet period");
        assert_eq!(
            batch,
            Batch {
                files: HashSet::from([f]),
                ..Batch::default()
            }
        );
    }

    #[test]
    fn a_referenced_file_rescans_what_references_it() {
        let (tmp, m, mut b, t0) = setup();
        let script = tmp.path().join("scripts").join("setup.sh");
        let agents = tmp.path().join("AGENTS.md");
        b.set_referenced(vec![(script.clone(), agents.clone())]);
        // Same path in another case: matches where the file system ignores case.
        let event_path = if cfg!(windows) {
            PathBuf::from(script.to_string_lossy().to_uppercase())
        } else {
            script.clone()
        };
        b.add(&ev(MODIFY, &[&event_path]), &m, t0);
        let batch = b.take(t0 + DEBOUNCE).expect("the change is kept");
        assert_eq!(batch.files, HashSet::from([agents]));
        assert!(batch.gone.is_empty() && batch.dirs.is_empty());
        // The set survives `clear` (a reconcile), and other non-agent files stay noise.
        b.clear();
        b.add(&ev(MODIFY, &[&tmp.path().join("other.sh")]), &m, t0);
        assert_eq!(b.take(t0 + Duration::from_secs(10)), None);
        b.add(&ev(MODIFY, &[&script]), &m, t0);
        assert!(b.take(t0 + DEBOUNCE).is_some());
    }

    #[test]
    fn noise_alone_never_schedules_work() {
        let (tmp, m, mut b, t0) = setup();
        let dir = tmp.path().join("build");
        std::fs::create_dir(&dir).unwrap();
        let file = dir.join("out.o");
        std::fs::write(&file, "x").unwrap();
        b.add(&ev(MODIFY, &[&dir]), &m, t0);
        b.add(&ev(MODIFY, &[&file]), &m, t0);
        b.add(&ev(EventKind::Create(CreateKind::Any), &[&file]), &m, t0);
        assert_eq!(b.take(t0 + Duration::from_secs(10)), None);
    }

    #[test]
    fn reads_are_ignored_but_a_close_after_writing_is_kept() {
        let (tmp, m, mut b, t0) = setup();
        let f = tmp.path().join("AGENTS.md");
        for kind in [
            AccessKind::Open(AccessMode::Read),
            AccessKind::Read,
            AccessKind::Close(AccessMode::Read),
            AccessKind::Any,
        ] {
            b.add(&ev(EventKind::Access(kind), &[&f]), &m, t0);
        }
        assert_eq!(
            b.take(t0 + Duration::from_secs(10)),
            None,
            "reading a file (as a scan does) is not a change"
        );
        b.add(&ev(EventKind::Access(AccessKind::Close(AccessMode::Write)), &[&f]), &m, t0);
        assert_eq!(b.take(t0 + DEBOUNCE).unwrap().files, HashSet::from([f]));
    }

    #[test]
    fn new_directories_are_walked_but_modified_ones_are_not() {
        let (tmp, m, mut b, t0) = setup();
        let created = tmp.path().join("clone");
        let renamed = tmp.path().join("moved-in");
        let modified = tmp.path().join("existing");
        for d in [&created, &renamed, &modified] {
            std::fs::create_dir(d).unwrap();
        }
        b.add(&ev(EventKind::Create(CreateKind::Folder), &[&created]), &m, t0);
        b.add(&ev(EventKind::Modify(ModifyKind::Name(RenameMode::To)), &[&renamed]), &m, t0);
        b.add(&ev(MODIFY, &[&modified]), &m, t0);
        let batch = b.take(t0 + DEBOUNCE).unwrap();
        assert_eq!(batch.dirs, HashSet::from([created, renamed]));
    }

    #[test]
    fn vanished_paths_are_kept_for_removal() {
        let (tmp, m, mut b, t0) = setup();
        let moved_out = tmp.path().join("repo"); // never created: it is gone
        let deleted = tmp.path().join("old");
        let still_there = tmp.path().join("kept");
        std::fs::create_dir(&still_there).unwrap();
        let agent = tmp.path().join("sub").join("CLAUDE.md");
        b.add(&ev(EventKind::Modify(ModifyKind::Name(RenameMode::From)), &[&moved_out]), &m, t0);
        b.add(&ev(EventKind::Remove(RemoveKind::Any), &[&deleted, &still_there]), &m, t0);
        b.add(&ev(EventKind::Remove(RemoveKind::File), &[&agent]), &m, t0);
        let batch = b.take(t0 + DEBOUNCE).unwrap();
        assert_eq!(batch.gone, HashSet::from([moved_out, deleted]));
        assert_eq!(batch.files, HashSet::from([agent]));
    }

    #[test]
    fn rename_pair_and_untyped_events() {
        // inotify reports an in-tree rename as one event with [from, to]; polling and
        // some backends report EventKind::Any.
        let (tmp, m, mut b, t0) = setup();
        let from = tmp.path().join("a");
        let to = tmp.path().join("b");
        std::fs::create_dir(&to).unwrap();
        b.add(&ev(EventKind::Modify(ModifyKind::Name(RenameMode::Both)), &[&from, &to]), &m, t0);
        let other = tmp.path().join("c");
        std::fs::create_dir(&other).unwrap();
        b.add(&ev(EventKind::Any, &[&other]), &m, t0);
        let batch = b.take(t0 + DEBOUNCE).unwrap();
        assert_eq!(batch.gone, HashSet::from([from]));
        assert_eq!(batch.dirs, HashSet::from([to, other]));
    }

    #[test]
    fn excluded_paths_are_ignored() {
        let (tmp, m, mut b, t0) = setup();
        let f = tmp.path().join("node").join(".git").join("AGENTS.md");
        b.add(&ev(EventKind::Create(CreateKind::File), &[&f]), &m, t0);
        assert_eq!(b.take(t0 + Duration::from_secs(10)), None);
    }
}
