//! SQLite state store: files, verdict history, allow rules, quarantine
//! records and a hash-chained audit log.

use anyhow::{bail, Context as _, Result};
use rusqlite::{params, Connection, OptionalExtension};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

use crate::imports::Target;
use crate::model::{Report, Severity};

pub type ToolHashes = std::collections::BTreeMap<String, String>;

pub struct Store {
    conn: Connection,
}

#[derive(Debug, Clone)]
#[allow(dead_code)] // full row kept for future `report` views
pub struct FileRow {
    pub path: String,
    pub file_id: String,
    pub size: u64,
    pub mtime: i64,
    pub sha256: String,
    /// The hash change detection compares (`Report::effective`); `sha256` in rows written
    /// before it existed.
    pub effective_sha256: String,
    pub first_seen: String,
    pub last_seen: String,
    pub last_severity: Option<String>,
    pub last_score: Option<u32>,
    /// Fingerprint of the baseline entries applied when it was last rated ("" for none).
    pub baseline_key: String,
    /// The scanner that made the verdict (`Engine::ruleset`); "" before this was recorded.
    pub ruleset: String,
    /// The rating rose only because the scanner changed, and the user hasn't decided yet.
    pub held: bool,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct AllowRule {
    pub id: i64,
    pub kind: String, // path | remote | pin | repo
    pub pattern: String,
    pub sha256: Option<String>,
    pub note: Option<String>,
    pub created: String,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct QuarantineRow {
    pub id: i64,
    pub original_path: String,
    pub stored_path: String,
    pub sha256: String,
    pub ts: String,
    pub restored: bool,
    /// The stored copy was deleted for good.
    pub deleted: bool,
    /// Quarantined by hand from the desktop app rather than by policy.
    pub manual: bool,
    /// The verdict that led to the quarantine (findings and provenance).
    pub report: Option<Report>,
}

pub fn now() -> String {
    stamp(jiff::Timestamp::now())
}

/// A time as the store keeps it: RFC 3339 in UTC, whole seconds. Stored times are compared as
/// text and hashed into the audit log, so this format must not change.
pub(crate) fn stamp(t: jiff::Timestamp) -> String {
    format!("{t:.0}")
}

fn key(p: &Path) -> String {
    p.to_string_lossy().into_owned()
}

/// Add a column that databases from older versions lack. A "duplicate column" error means
/// another process added it first, which is what was wanted.
fn add_column(conn: &Connection, table: &str, column: &str, ddl: &str) -> Result<()> {
    let has: bool = conn.query_row(
        "SELECT COUNT(*) > 0 FROM pragma_table_info(?1) WHERE name=?2",
        params![table, column],
        |r| r.get(0),
    )?;
    if has {
        return Ok(());
    }
    match conn.execute_batch(&format!("ALTER TABLE {table} ADD COLUMN {column} {ddl}")) {
        Err(e) if e.to_string().contains("duplicate column name") => Ok(()),
        r => r.with_context(|| format!("adding {table}.{column}")),
    }
}

/// Switch to WAL. The switch needs the database to itself and SQLite answers "busy" without
/// waiting while another connection is opening it, so retry for as long as `busy_timeout`.
fn enable_wal(conn: &Connection) -> Result<()> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        match conn.query_row("PRAGMA journal_mode=WAL", [], |r| r.get::<_, String>(0)) {
            Err(rusqlite::Error::SqliteFailure(e, _))
                if e.code == rusqlite::ErrorCode::DatabaseBusy && std::time::Instant::now() < deadline =>
            {
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            r => return r.map(|_| ()).context("switching the database to WAL"),
        }
    }
}

impl Store {
    pub fn open(path: &Path) -> Result<Store> {
        // Reports quote the files they rate: a new database (and the folder made for it) is
        // readable by this user only. SQLite gives its -wal and -shm files the same mode.
        if let Some(d) = path.parent().filter(|d| !d.as_os_str().is_empty() && !d.exists()) {
            crate::config::create_private_dir(d).with_context(|| format!("creating {}", d.display()))?;
        }
        if !path.exists() {
            let _ = crate::config::private_file().write(true).create_new(true).open(path);
        }
        // The default database and its folder are ours: made private even if an older version
        // created them readable by others (SQLite gives -wal and -shm the database's mode
        // when it creates them, so those follow).
        if path == crate::config::default_db_path() {
            for p in [path.parent(), Some(path)].into_iter().flatten() {
                let _ = crate::config::make_private(p);
            }
            for side in ["-wal", "-shm"] {
                let mut name = path.as_os_str().to_owned();
                name.push(side);
                if Path::new(&name).exists() {
                    let _ = crate::config::make_private(Path::new(&name));
                }
            }
        }
        let conn = Connection::open(path).with_context(|| format!("opening {}", path.display()))?;
        conn.busy_timeout(std::time::Duration::from_secs(10))?;
        enable_wal(&conn)?;
        conn.execute_batch("PRAGMA foreign_keys=ON;")?;
        // Schema setup and upgrades in one write transaction: another process opening the same
        // database waits here instead of racing the column checks below.
        let tx = rusqlite::Transaction::new_unchecked(&conn, rusqlite::TransactionBehavior::Immediate)?;
        tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS files(
               path TEXT PRIMARY KEY, file_id TEXT, size INTEGER, mtime INTEGER, sha256 TEXT,
               first_seen TEXT, last_seen TEXT, last_severity TEXT, last_score INTEGER, present INTEGER DEFAULT 1);
             CREATE TABLE IF NOT EXISTS content_revisions(
               id INTEGER PRIMARY KEY, path TEXT NOT NULL, sha256 TEXT NOT NULL, ts TEXT NOT NULL);
             CREATE INDEX IF NOT EXISTS content_revisions_path ON content_revisions(path, id);
             INSERT INTO content_revisions(path,sha256,ts)
               SELECT f.path,f.sha256,f.last_seen FROM files f
               WHERE f.sha256 IS NOT NULL AND NOT EXISTS(
                 SELECT 1 FROM content_revisions c WHERE c.path=f.path);
             CREATE TABLE IF NOT EXISTS verdicts(
               id INTEGER PRIMARY KEY, path TEXT, sha256 TEXT, ts TEXT, severity TEXT, score INTEGER, report TEXT);
             CREATE INDEX IF NOT EXISTS verdicts_path ON verdicts(path, id);
             DROP TABLE IF EXISTS ai_cache;
             DROP TABLE IF EXISTS ai_usage;
             CREATE TABLE IF NOT EXISTS allow_rules(id INTEGER PRIMARY KEY, kind TEXT, pattern TEXT, sha256 TEXT, note TEXT, created TEXT);
             CREATE TABLE IF NOT EXISTS quarantine(id INTEGER PRIMARY KEY, original_path TEXT, stored_path TEXT, sha256 TEXT, ts TEXT, restored INTEGER DEFAULT 0, manual INTEGER DEFAULT 0, report TEXT);
             CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY, ts TEXT, action TEXT, detail TEXT, prev_hash TEXT, hash TEXT);
             CREATE TABLE IF NOT EXISTS file_references(
               path TEXT NOT NULL, target TEXT NOT NULL, size INTEGER, mtime INTEGER, file_id TEXT, sha256 TEXT,
               PRIMARY KEY(path, target));
             CREATE INDEX IF NOT EXISTS file_references_target ON file_references(target);
             CREATE TABLE IF NOT EXISTS mcp_snapshots(source TEXT PRIMARY KEY, observed TEXT NOT NULL, approved TEXT);
             CREATE TABLE IF NOT EXISTS config_entries(path TEXT NOT NULL, name TEXT NOT NULL, hash TEXT NOT NULL, PRIMARY KEY(path, name));",
        )?;
        add_column(&tx, "files", "effective_sha256", "TEXT")?;
        add_column(&tx, "files", "agent_relevant", "INTEGER DEFAULT 1")?;
        add_column(&tx, "files", "baseline_key", "TEXT")?;
        add_column(&tx, "files", "ruleset", "TEXT")?;
        add_column(&tx, "files", "held", "INTEGER DEFAULT 0")?;
        tx.execute_batch("CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT);")?;
        // Databases created before manual / report existed.
        add_column(&tx, "quarantine", "manual", "INTEGER DEFAULT 0")?;
        add_column(&tx, "quarantine", "report", "TEXT")?;
        add_column(&tx, "quarantine", "deleted", "INTEGER DEFAULT 0")?;
        tx.commit()?;
        Ok(Store { conn })
    }

    // ---------- files ----------
    pub fn get_file(&self, path: &Path) -> Result<Option<FileRow>> {
        Ok(self
            .conn
            .query_row(
                "SELECT path,file_id,size,mtime,sha256,first_seen,last_seen,last_severity,effective_sha256,baseline_key,ruleset,held,last_score FROM files WHERE path=?1",
                params![key(path)],
                |r| {
                    let sha256 = r.get::<_, Option<String>>(4)?.unwrap_or_default();
                    Ok(FileRow {
                        path: r.get(0)?,
                        file_id: r.get::<_, Option<String>>(1)?.unwrap_or_default(),
                        size: r.get::<_, i64>(2)? as u64,
                        mtime: r.get(3)?,
                        effective_sha256: r.get::<_, Option<String>>(8)?.unwrap_or_else(|| sha256.clone()),
                        sha256,
                        first_seen: r.get(5)?,
                        last_seen: r.get(6)?,
                        last_severity: r.get(7)?,
                        last_score: r.get(12)?,
                        baseline_key: r.get::<_, Option<String>>(9)?.unwrap_or_default(),
                        ruleset: r.get::<_, Option<String>>(10)?.unwrap_or_default(),
                        held: r.get::<_, Option<bool>>(11)?.unwrap_or_default(),
                    })
                },
            )
            .optional()?)
    }

    pub fn present_files_under(&self, roots: &[PathBuf]) -> Result<Vec<String>> {
        let mut st = self.conn.prepare("SELECT path FROM files WHERE present=1")?;
        let rows = st.query_map([], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for p in rows {
            let p = p?;
            if roots.iter().any(|r| Path::new(&p).starts_with(r)) {
                out.push(p);
            }
        }
        Ok(out)
    }

    pub fn mark_missing(&self, path: &str) -> Result<()> {
        self.conn.execute("UPDATE files SET present=0 WHERE path=?1", params![path])?;
        Ok(())
    }

    pub fn record_report(&self, r: &Report, file_id: &str, mtime: i64) -> Result<()> {
        self.record_rating(r, file_id, mtime, false)
    }

    /// `same_content`: the effective hash differs only because the scanner now reads more
    /// files, so this isn't a revision of the file.
    pub fn record_rating(&self, r: &Report, file_id: &str, mtime: i64, same_content: bool) -> Result<()> {
        let ts = &r.scanned_at;
        let p = key(&r.path);
        let previous_hash: Option<String> = self
            .conn
            .query_row(
                "SELECT COALESCE(effective_sha256, sha256) FROM files WHERE path=?1",
                params![p],
                |row| row.get(0),
            )
            .optional()?
            .flatten();
        if !same_content && previous_hash.as_deref() != Some(r.effective()) {
            self.conn.execute(
                "INSERT INTO content_revisions(path,sha256,ts) VALUES(?1,?2,?3)",
                params![p, r.effective(), ts],
            )?;
        }
        self.conn.execute(
            "INSERT INTO files(path,file_id,size,mtime,sha256,first_seen,last_seen,last_severity,last_score,present,effective_sha256)
             VALUES(?1,?2,?3,?4,?5,?6,?6,?7,?8,1,?9)
             ON CONFLICT(path) DO UPDATE SET file_id=?2,size=?3,mtime=?4,sha256=?5,last_seen=?6,last_severity=?7,last_score=?8,present=1,
               effective_sha256=?9,agent_relevant=1",
            params![
                p,
                file_id,
                r.size as i64,
                mtime,
                r.sha256,
                ts,
                r.severity.as_str(),
                r.scores.final_score as i64,
                r.effective()
            ],
        )?;
        // Only append verdict history when the content or verdict changed.
        let last: Option<(String, String)> = self
            .conn
            .query_row(
                "SELECT sha256, severity FROM verdicts WHERE path=?1 ORDER BY id DESC LIMIT 1",
                params![p],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        if last.as_ref() != Some(&(r.sha256.clone(), r.severity.as_str().to_string())) {
            self.conn.execute(
                "INSERT INTO verdicts(path,sha256,ts,severity,score,report) VALUES(?1,?2,?3,?4,?5,?6)",
                params![
                    p,
                    r.sha256,
                    ts,
                    r.severity.as_str(),
                    r.scores.final_score as i64,
                    serde_json::to_string(r)?
                ],
            )?;
        } else {
            self.conn.execute(
                "UPDATE verdicts SET report=?2, ts=?3, score=?4 WHERE id=(SELECT id FROM verdicts WHERE path=?1 ORDER BY id DESC LIMIT 1)",
                params![p, serde_json::to_string(r)?, ts, r.scores.final_score as i64],
            )?;
        }
        Ok(())
    }

    /// Remember which scanner rated the file, and whether its rating awaits the user.
    pub fn set_ruleset(&self, path: &Path, ruleset: &str, held: bool) -> Result<()> {
        self.conn.execute(
            "UPDATE files SET ruleset=?2, held=?3 WHERE path=?1",
            params![key(path), ruleset, held],
        )?;
        Ok(())
    }

    /// When this database first met the scanner `ruleset`, if an older one had rated files in
    /// it before. None for a new database.
    pub fn updated_at(&self, ruleset: &str) -> Result<Option<String>> {
        let get = |k: &str| -> Result<Option<String>> {
            Ok(self
                .conn
                .query_row("SELECT value FROM meta WHERE key=?1", params![k], |r| r.get(0))
                .optional()?)
        };
        if get("ruleset")?.as_deref() == Some(ruleset) {
            return Ok(get("ruleset_since")?.filter(|s| !s.is_empty()));
        }
        let used: bool = self.conn.query_row("SELECT EXISTS(SELECT 1 FROM files)", [], |r| r.get(0))?;
        let since = if used { now() } else { String::new() };
        for (k, v) in [("ruleset", ruleset), ("ruleset_since", since.as_str())] {
            self.conn
                .execute("INSERT OR REPLACE INTO meta(key,value) VALUES(?1,?2)", params![k, v])?;
        }
        Ok(Some(since).filter(|s| !s.is_empty()))
    }

    /// Pin a file at the content this report is about, and have the next scan rate it again. If
    /// the file changed in the meantime, the pin doesn't cover it.
    pub fn allow_reviewed(&self, r: &Report, note: Option<&str>) -> Result<()> {
        self.add_allow("pin", &key(&r.path), Some(r.effective()), note)?;
        self.set_ruleset(&r.path, "", false)
    }

    /// Remember which baseline entries the file's stored verdict was rated with.
    pub fn set_baseline_key(&self, path: &Path, baseline_key: &str) -> Result<()> {
        self.conn
            .execute("UPDATE files SET baseline_key=?2 WHERE path=?1", params![key(path), baseline_key])?;
        Ok(())
    }

    /// A file matched only by a broad pattern that holds nothing for an agent: remembered
    /// (so reconcile skips it while unchanged) and hidden from reports. Its last verdict is
    /// cleared, so an old severity can't keep it due for quarantine.
    pub fn mark_not_agent(&self, path: &Path, size: u64, mtime: i64, file_id: &str, sha256: &str) -> Result<()> {
        let ts = now();
        self.conn.execute(
            "INSERT INTO files(path,file_id,size,mtime,sha256,first_seen,last_seen,present,agent_relevant,effective_sha256)
             VALUES(?1,?2,?3,?4,?5,?6,?6,1,0,?5)
             ON CONFLICT(path) DO UPDATE SET file_id=?2,size=?3,mtime=?4,sha256=?5,last_seen=?6,present=1,agent_relevant=0,
               effective_sha256=?5,last_severity=NULL,last_score=NULL",
            params![key(path), file_id, size as i64, mtime, sha256, ts],
        )?;
        self.conn.execute("DELETE FROM file_references WHERE path=?1", params![key(path)])?;
        Ok(())
    }

    /// Replace the files `path` imports or runs, as last seen.
    pub fn set_references(&self, path: &Path, targets: &[Target]) -> Result<()> {
        let p = key(path);
        let tx = self.conn.unchecked_transaction()?;
        tx.execute("DELETE FROM file_references WHERE path=?1", params![p])?;
        for t in targets {
            tx.execute(
                "INSERT OR REPLACE INTO file_references(path,target,size,mtime,file_id,sha256) VALUES(?1,?2,?3,?4,?5,?6)",
                params![p, key(&t.path), t.size as i64, t.mtime, t.file_id, t.sha256],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Has an inventory been approved for `source`?
    pub fn tools_approved(&self, source: &str) -> Result<bool> {
        let sql = "SELECT EXISTS(SELECT 1 FROM mcp_snapshots WHERE source=?1 AND approved IS NOT NULL)";
        Ok(self.conn.query_row(sql, [source], |r| r.get(0))?)
    }

    /// Empty inventories are real observations. Approval persists until explicitly replaced.
    pub fn observe_tools(&self, source: &str, current: &ToolHashes, approve: bool) -> Result<Option<ToolHashes>> {
        let tx = self.conn.unchecked_transaction()?;
        let previous: Option<String> = tx
            .query_row(
                "SELECT coalesce(approved,observed) FROM mcp_snapshots WHERE source=?1",
                [source],
                |r| r.get(0),
            )
            .optional()?;
        let before = previous.map(|s| serde_json::from_str(&s)).transpose()?;
        let json = serde_json::to_string(current)?;
        tx.execute(
            "INSERT INTO mcp_snapshots(source,observed,approved) VALUES (?1,?2,?3)
            ON CONFLICT(source) DO UPDATE SET observed=excluded.observed, approved=coalesce(excluded.approved,mcp_snapshots.approved)",
            params![source, json, approve.then_some(&json)],
        )?;
        tx.commit()?;
        Ok(before)
    }

    /// Remember the MCP servers and hooks defined under `source`, as hashes.
    pub fn set_entries(&self, source: &str, entries: &[(String, String)]) -> Result<()> {
        let tx = self.conn.unchecked_transaction()?;
        tx.execute("DELETE FROM config_entries WHERE path=?1", params![source])?;
        for (name, hash) in entries {
            tx.execute(
                "INSERT OR REPLACE INTO config_entries(path,name,hash) VALUES(?1,?2,?3)",
                params![source, name, hash],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Entries defined under `source` that are new or different since it was last recorded.
    /// Empty the first time.
    pub fn changed_entries(&self, source: &str, entries: &[(String, String)]) -> Result<Vec<String>> {
        let mut st = self.conn.prepare("SELECT name,hash FROM config_entries WHERE path=?1")?;
        let before = st
            .query_map(params![source], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?
            .collect::<std::result::Result<std::collections::HashMap<_, _>, _>>()?;
        if before.is_empty() {
            return Ok(vec![]);
        }
        let changed = entries.iter().filter(|(n, h)| before.get(n) != Some(h));
        Ok(changed.map(|(n, _)| n.clone()).collect())
    }

    /// The files `path` imported or ran when it was last scanned.
    pub fn references(&self, path: &Path) -> Result<Vec<Target>> {
        let mut st = self
            .conn
            .prepare("SELECT target,size,mtime,file_id,sha256 FROM file_references WHERE path=?1")?;
        let rows = st.query_map(params![key(path)], |r| {
            Ok(Target {
                path: PathBuf::from(r.get::<_, String>(0)?),
                size: r.get::<_, i64>(1)? as u64,
                mtime: r.get(2)?,
                file_id: r.get::<_, Option<String>>(3)?.unwrap_or_default(),
                sha256: r.get(4)?,
            })
        })?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    /// (target, file that references it) for every present file.
    pub fn referenced_targets(&self) -> Result<Vec<(PathBuf, PathBuf)>> {
        let mut st = self
            .conn
            .prepare("SELECT r.target, r.path FROM file_references r JOIN files f ON f.path=r.path WHERE f.present=1")?;
        let rows = st.query_map([], |r| {
            Ok((PathBuf::from(r.get::<_, String>(0)?), PathBuf::from(r.get::<_, String>(1)?)))
        })?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    /// Latest report per present file.
    pub fn latest_reports(&self, min: Severity) -> Result<Vec<Report>> {
        let mut st = self.conn.prepare(
            "SELECT v.report FROM verdicts v JOIN files f ON f.path=v.path
             WHERE f.present=1 AND COALESCE(f.agent_relevant,1)=1 AND v.id=(SELECT MAX(id) FROM verdicts WHERE path=v.path)",
        )?;
        let rows = st.query_map([], |r| r.get::<_, String>(0))?;
        let mut out = Vec::new();
        for row in rows {
            if let Ok(rep) = serde_json::from_str::<Report>(&row?) {
                if rep.severity >= min {
                    out.push(rep);
                }
            }
        }
        out.sort_by(|a, b| b.scores.final_score.cmp(&a.scores.final_score).then(a.path.cmp(&b.path)));
        Ok(out)
    }

    /// Latest report for each present file whose stored path `wanted` accepts, sorted by path.
    /// Only the matching files' reports are read.
    pub fn latest_reports_where(&self, wanted: impl Fn(&str) -> bool) -> Result<Vec<Report>> {
        let mut st = self
            .conn
            .prepare("SELECT path FROM files WHERE present=1 AND COALESCE(agent_relevant,1)=1")?;
        let mut paths: Vec<String> = st
            .query_map([], |r| r.get::<_, String>(0))?
            .collect::<std::result::Result<Vec<_>, _>>()?
            .into_iter()
            .filter(|p| wanted(p))
            .collect();
        paths.sort();
        let mut latest = self
            .conn
            .prepare("SELECT report FROM verdicts WHERE path=?1 ORDER BY id DESC LIMIT 1")?;
        let mut out = Vec::new();
        for path in paths {
            let report: Option<String> = latest.query_row(params![path], |r| r.get(0)).optional()?;
            if let Some(rep) = report.and_then(|r| serde_json::from_str::<Report>(&r).ok()) {
                out.push(rep);
            }
        }
        Ok(out)
    }

    pub fn history(&self, path: &Path) -> Result<Vec<(String, String, String, u32)>> {
        let mut st = self
            .conn
            .prepare("SELECT ts, sha256, severity, score FROM verdicts WHERE path=?1 ORDER BY id")?;
        let rows = st.query_map(params![key(path)], |r| {
            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get::<_, i64>(3)? as u32))
        })?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    /// Count distinct content revisions observed since an RFC3339 cutoff.
    /// Repeated verdicts for the same hash do not count as changes.
    pub fn content_changes_since(&self, path: &Path, cutoff: &str) -> Result<u32> {
        let mut st = self
            .conn
            .prepare("SELECT ts, sha256 FROM content_revisions WHERE path=?1 ORDER BY id")?;
        let rows = st.query_map(params![key(path)], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
        let mut previous: Option<String> = None;
        let mut changes = 0u32;
        for row in rows {
            let (ts, sha256) = row?;
            if previous.as_ref().is_some_and(|p| p != &sha256) && ts.as_str() >= cutoff {
                changes = changes.saturating_add(1);
            }
            previous = Some(sha256);
        }
        Ok(changes)
    }

    // ---------- allow rules ----------
    pub fn add_allow(&self, kind: &str, pattern: &str, sha256: Option<&str>, note: Option<&str>) -> Result<i64> {
        if matches!(kind, "pin" | "repo") {
            // Windows spells one path in several cases; the pin it replaces must go either way.
            let same = if cfg!(windows) {
                "DELETE FROM allow_rules WHERE kind=?1 AND pattern=?2 COLLATE NOCASE"
            } else {
                "DELETE FROM allow_rules WHERE kind=?1 AND pattern=?2"
            };
            self.conn.execute(same, params![kind, pattern])?;
        }
        self.conn.execute(
            "INSERT INTO allow_rules(kind,pattern,sha256,note,created) VALUES(?1,?2,?3,?4,?5)",
            params![kind, pattern, sha256, note, now()],
        )?;
        let id = self.conn.last_insert_rowid();
        match kind {
            "path" => {
                let set = crate::scanner::glob_set(std::slice::from_ref(&pattern.to_string()))?;
                self.rate_again(|r| set.is_match(crate::scanner::slash_path(&r.path)))?;
            }
            "remote" => {
                let remote = |r: &Report| r.context.git_remote.clone().unwrap_or_default();
                self.rate_again(|r| crate::score::remote_matches(&remote(r), pattern))?;
            }
            // Whoever pins has the file rated again; a trusted repository changes its baseline key.
            _ => {}
        }
        self.audit("allow-add", &format!("{kind} {pattern} {}", sha256.unwrap_or("")))?;
        Ok(id)
    }

    /// Have the next scan rate the files `covered` picks, changed or not: monitors skip files that
    /// haven't changed, so a new or removed allow rule would not reach them.
    fn rate_again(&self, covered: impl Fn(&Report) -> bool) -> Result<()> {
        for r in self.latest_reports(Severity::Info)?.iter().filter(|r| covered(r)) {
            self.conn
                .execute("UPDATE files SET ruleset='' WHERE path=?1", params![key(&r.path)])?;
        }
        Ok(())
    }

    pub fn list_allow(&self) -> Result<Vec<AllowRule>> {
        let mut st = self
            .conn
            .prepare("SELECT id,kind,pattern,sha256,note,created FROM allow_rules ORDER BY id")?;
        let rows = st.query_map([], |r| {
            Ok(AllowRule {
                id: r.get(0)?,
                kind: r.get(1)?,
                pattern: r.get(2)?,
                sha256: r.get(3)?,
                note: r.get(4)?,
                created: r.get(5)?,
            })
        })?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }
    pub fn remove_allow(&self, id: i64) -> Result<bool> {
        let rules = self.list_allow()?;
        let Some(rule) = rules.iter().find(|r| r.id == id) else {
            return Ok(false);
        };
        // Before the rule goes, so a failure can't leave its files hidden without it.
        self.rate_again(|r| match rule.kind.as_str() {
            "pin" => crate::whitelist::same_path(&rule.pattern, &r.path),
            _ => crate::whitelist::rule_id(r) == Some(id),
        })?;
        let n = self.conn.execute("DELETE FROM allow_rules WHERE id=?1", params![id])?;
        if n > 0 {
            self.audit("allow-remove", &id.to_string())?;
        }
        Ok(n > 0)
    }

    /// Change or, with None, clear the note on an allow rule.
    pub fn set_allow_note(&self, id: i64, note: Option<&str>) -> Result<bool> {
        let n = self.conn.execute("UPDATE allow_rules SET note=?2 WHERE id=?1", params![id, note])?;
        if n > 0 {
            self.audit("allow-note", &format!("#{id} {}", note.unwrap_or("")))?;
        }
        Ok(n > 0)
    }

    // ---------- quarantine ----------
    pub fn add_quarantine(&self, original: &Path, stored: &Path, sha: &str, manual: bool, report: Option<&Report>) -> Result<i64> {
        let report = report.map(serde_json::to_string).transpose()?;
        self.conn.execute(
            "INSERT INTO quarantine(original_path,stored_path,sha256,ts,manual,report) VALUES(?1,?2,?3,?4,?5,?6)",
            params![key(original), key(stored), sha, now(), manual, report],
        )?;
        Ok(self.conn.last_insert_rowid())
    }
    pub fn list_quarantine(&self) -> Result<Vec<QuarantineRow>> {
        let mut st = self
            .conn
            .prepare("SELECT id,original_path,stored_path,sha256,ts,restored,manual,report,deleted FROM quarantine ORDER BY id")?;
        let rows = st.query_map([], |r| {
            Ok(QuarantineRow {
                id: r.get(0)?,
                original_path: r.get(1)?,
                stored_path: r.get(2)?,
                sha256: r.get(3)?,
                ts: r.get(4)?,
                restored: r.get::<_, i64>(5)? != 0,
                manual: r.get::<_, Option<i64>>(6)?.unwrap_or(0) != 0,
                report: r.get::<_, Option<String>>(7)?.and_then(|text| serde_json::from_str(&text).ok()),
                deleted: r.get::<_, Option<i64>>(8)?.unwrap_or(0) != 0,
            })
        })?;
        let mut rows: Vec<QuarantineRow> = rows.collect::<std::result::Result<_, _>>()?;
        // Entries from before the reason was stored: fall back to the verdict recorded for that content.
        for row in rows.iter_mut().filter(|row| row.report.is_none()) {
            row.report = self.verdict_for(&row.original_path, &row.sha256)?;
        }
        Ok(rows)
    }
    /// The stored report for `path` when its content hashed to `sha256`.
    pub fn report_for(&self, path: &Path, sha256: &str) -> Result<Option<Report>> {
        self.verdict_for(&key(path), sha256)
    }
    fn verdict_for(&self, path: &str, sha256: &str) -> Result<Option<Report>> {
        let text: Option<String> = self
            .conn
            .query_row(
                "SELECT report FROM verdicts WHERE path=?1 AND sha256=?2 ORDER BY id DESC LIMIT 1",
                params![path, sha256],
                |r| r.get(0),
            )
            .optional()?;
        Ok(text.and_then(|t| serde_json::from_str(&t).ok()))
    }
    pub fn mark_restored(&self, id: i64) -> Result<()> {
        self.conn.execute("UPDATE quarantine SET restored=1 WHERE id=?1", params![id])?;
        Ok(())
    }

    pub fn mark_deleted(&self, id: i64) -> Result<()> {
        self.conn.execute("UPDATE quarantine SET deleted=1 WHERE id=?1", params![id])?;
        Ok(())
    }

    // ---------- audit log (hash chained) ----------
    pub fn audit(&self, action: &str, detail: &str) -> Result<()> {
        // Reading the last hash and appending must be one write transaction: the daemon and a
        // CLI run appending at once would otherwise both chain onto the same entry.
        let own = self.conn.is_autocommit();
        if own {
            self.conn.execute_batch("BEGIN IMMEDIATE")?;
        }
        let append = || -> Result<()> {
            let prev: String = self
                .conn
                .query_row("SELECT hash FROM audit ORDER BY id DESC LIMIT 1", [], |r| r.get(0))
                .optional()?
                .unwrap_or_else(|| "0".repeat(64));
            let ts = now();
            let hash = chain_hash(&prev, &ts, action, detail);
            self.conn.execute(
                "INSERT INTO audit(ts,action,detail,prev_hash,hash) VALUES(?1,?2,?3,?4,?5)",
                params![ts, action, detail, prev, hash],
            )?;
            Ok(())
        };
        let result = append();
        if own {
            if result.is_ok() {
                self.conn.execute_batch("COMMIT")?;
            } else {
                // SQLite may have rolled back already (disk full, I/O error); the append's own
                // error is the one worth reporting.
                let _ = self.conn.execute_batch("ROLLBACK");
            }
        }
        result
    }

    pub fn audit_entries(&self, limit: usize) -> Result<Vec<(i64, String, String, String)>> {
        let mut st = self
            .conn
            .prepare("SELECT id,ts,action,detail FROM audit ORDER BY id DESC LIMIT ?1")?;
        let rows = st.query_map(params![limit as i64], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?;
        let mut v: Vec<_> = rows.collect::<std::result::Result<_, _>>()?;
        v.reverse();
        Ok(v)
    }

    /// Returns number of entries verified, or an error naming the first broken link.
    pub fn audit_verify(&self) -> Result<usize> {
        let mut st = self
            .conn
            .prepare("SELECT id,ts,action,detail,prev_hash,hash FROM audit ORDER BY id")?;
        let rows = st.query_map([], |r| {
            Ok((
                r.get::<_, i64>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, String>(2)?,
                r.get::<_, String>(3)?,
                r.get::<_, String>(4)?,
                r.get::<_, String>(5)?,
            ))
        })?;
        let mut prev = "0".repeat(64);
        let mut n = 0;
        for row in rows {
            let (id, ts, action, detail, p, h) = row?;
            if p != prev {
                bail!("audit chain broken at entry {id}: prev_hash does not match previous entry");
            }
            if chain_hash(&p, &ts, &action, &detail) != h {
                bail!("audit entry {id} was modified (hash mismatch)");
            }
            prev = h;
            n += 1;
        }
        Ok(n)
    }
}

fn chain_hash(prev: &str, ts: &str, action: &str, detail: &str) -> String {
    let mut h = Sha256::new();
    for part in [prev, ts, action, detail] {
        h.update((part.len() as u64).to_le_bytes());
        h.update(part.as_bytes());
    }
    hex::encode(h.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recent_content_changes_ignore_repeated_hashes_and_old_revisions() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute(
            "CREATE TABLE content_revisions(id INTEGER PRIMARY KEY, path TEXT, ts TEXT, sha256 TEXT)",
            [],
        )
        .unwrap();
        for (ts, hash) in [
            ("2026-10-01T00:00:00Z", "a"),
            ("2026-10-20T00:00:00Z", "b"),
            ("2026-10-21T00:00:00Z", "b"),
            ("2026-10-22T00:00:00Z", "c"),
            ("2026-10-23T00:00:00Z", "b"),
        ] {
            conn.execute("INSERT INTO content_revisions(path,ts,sha256) VALUES('f',?1,?2)", params![ts, hash])
                .unwrap();
        }
        let store = Store { conn };
        assert_eq!(store.content_changes_since(Path::new("f"), "2026-10-19T00:00:00Z").unwrap(), 3);
        assert_eq!(store.content_changes_since(Path::new("f"), "2026-10-22T12:00:00Z").unwrap(), 1);
    }

    #[test]
    fn mcp_history_distinguishes_empty_approved_and_unseen() {
        let (_tmp, store) = temp_store();
        let empty = ToolHashes::new();
        let one = ToolHashes::from([("a".to_string(), "1".to_string())]);
        assert_eq!(store.observe_tools("a", &empty, true).unwrap(), None);
        assert_eq!(store.observe_tools("b", &one, false).unwrap(), None);
        assert!(store.tools_approved("a").unwrap() && !store.tools_approved("b").unwrap() && !store.tools_approved("c").unwrap());
        for _ in 0..2 {
            assert_eq!(store.observe_tools("a", &one, false).unwrap(), Some(empty.clone()));
        }
        assert_eq!(store.observe_tools("b", &empty, false).unwrap(), Some(one));
        assert_eq!(store.observe_tools("b", &empty, false).unwrap(), Some(empty));
    }

    fn temp_store() -> (tempfile::TempDir, Store) {
        let tmp = tempfile::Builder::new().prefix("doubleagent-test-").tempdir().unwrap();
        let store = Store::open(&tmp.path().join("state.db")).unwrap();
        (tmp, store)
    }

    #[test]
    fn concurrent_writers_keep_the_audit_chain_whole() {
        let (tmp, store) = temp_store();
        store.audit("start", "x").unwrap();
        let db = tmp.path().join("state.db");
        let writers: Vec<_> = (0..4)
            .map(|w| {
                let db = db.clone();
                std::thread::spawn(move || {
                    let store = Store::open(&db).unwrap();
                    for i in 0..25 {
                        store.audit("test", &format!("writer {w} entry {i}")).unwrap();
                    }
                })
            })
            .collect();
        for w in writers {
            w.join().unwrap();
        }
        assert_eq!(store.audit_verify().unwrap(), 101);
    }

    #[cfg(unix)]
    #[test]
    fn a_new_database_and_its_folder_are_private_and_existing_folders_are_left_alone() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = tempfile::Builder::new().prefix("doubleagent-test-").tempdir().unwrap();
        let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        let existing = tmp.path().join("mine");
        std::fs::create_dir(&existing).unwrap();
        std::fs::set_permissions(&existing, std::fs::Permissions::from_mode(0o755)).unwrap();
        let db = existing.join("new").join("state.db");
        Store::open(&db).unwrap();
        assert_eq!(mode(&db), 0o600);
        assert_eq!(mode(db.parent().unwrap()), 0o700);
        assert_eq!(mode(&existing), 0o755, "a folder that was already there keeps its mode");
    }

    #[test]
    fn audit_verify_names_edited_and_removed_entries() {
        let (_tmp, store) = temp_store();
        assert_eq!(store.audit_verify().unwrap(), 0, "an empty log is intact");
        for i in 1..=4 {
            store.audit("scan", &format!("{i} files")).unwrap();
        }
        assert_eq!(store.audit_verify().unwrap(), 4);
        let shown = store.audit_entries(2).unwrap();
        assert_eq!(
            shown.iter().map(|e| e.3.as_str()).collect::<Vec<_>>(),
            ["3 files", "4 files"],
            "the newest entries, oldest first"
        );

        // Rewriting what an entry says.
        store.conn.execute("UPDATE audit SET detail='0 files' WHERE id=2", []).unwrap();
        let err = store.audit_verify().unwrap_err().to_string();
        assert!(err.contains("entry 2") && err.contains("modified"), "{err}");
        store.conn.execute("UPDATE audit SET detail='2 files' WHERE id=2", []).unwrap();
        assert_eq!(store.audit_verify().unwrap(), 4);

        // Backdating an entry.
        let ts: String = store.conn.query_row("SELECT ts FROM audit WHERE id=3", [], |r| r.get(0)).unwrap();
        store
            .conn
            .execute("UPDATE audit SET ts='2020-01-01T00:00:00Z' WHERE id=3", [])
            .unwrap();
        assert!(store.audit_verify().unwrap_err().to_string().contains("entry 3"));
        store.conn.execute("UPDATE audit SET ts=?1 WHERE id=3", params![ts]).unwrap();

        // Removing an entry breaks the link from the one after it.
        store.conn.execute("DELETE FROM audit WHERE id=2", []).unwrap();
        let err = store.audit_verify().unwrap_err().to_string();
        assert!(err.contains("chain broken at entry 3"), "{err}");

        // Later entries don't paper over the break.
        store.audit("scan", "5 files").unwrap();
        assert!(store.audit_verify().is_err());
    }

    #[test]
    fn a_rewritten_entry_with_a_recomputed_hash_still_breaks_the_chain() {
        let (_tmp, store) = temp_store();
        for i in 1..=3 {
            store.audit("scan", &format!("{i} files")).unwrap();
        }
        let (ts, prev): (String, String) = store
            .conn
            .query_row("SELECT ts, prev_hash FROM audit WHERE id=2", [], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap();
        let forged = chain_hash(&prev, &ts, "scan", "0 files");
        store
            .conn
            .execute("UPDATE audit SET detail='0 files', hash=?1 WHERE id=2", params![forged])
            .unwrap();
        let err = store.audit_verify().unwrap_err().to_string();
        assert!(err.contains("chain broken at entry 3"), "{err}");
    }

    /// A report as 0.1 stored it: none of the fields added since.
    const OLD_REPORT: &str = r#"{"path":"/repo/AGENTS.md","sha256":"aa11","size":10,"truncated":false,
        "scanned_at":"2026-01-01T00:00:00Z","severity":"high",
        "scores":{"content":70,"provenance":10,"shadow":0,"final_score":72},
        "findings":[{"rule_id":"PI001","title":"t","category":"prompt-injection","weight":70,"severity":"high",
                     "line":1,"column":1,"excerpt":"e","reason":"r"}],
        "provenance_reasons":[],"shadow_reasons":[],
        "context":{"git_root":null,"git_remote":null,"git_tracked":null,"last_commit":null,"dependency_dir":null,
                   "location_hint":null,"symlink_target":null,"world_writable":false,"recently_modified":false,
                   "parents":[],"siblings":[]},
        "disposition":null,"suppressed":false,"changed_since_last_scan":true,"actions":[]}"#;

    #[test]
    fn a_database_from_an_older_version_opens_with_its_data() {
        let tmp = tempfile::Builder::new().prefix("doubleagent-test-").tempdir().unwrap();
        let db = tmp.path().join("state.db");
        {
            let conn = Connection::open(&db).unwrap();
            conn.execute_batch(
                "CREATE TABLE files(path TEXT PRIMARY KEY, file_id TEXT, size INTEGER, mtime INTEGER, sha256 TEXT,
                   first_seen TEXT, last_seen TEXT, last_severity TEXT, last_score INTEGER, present INTEGER DEFAULT 1);
                 CREATE TABLE verdicts(id INTEGER PRIMARY KEY, path TEXT, sha256 TEXT, ts TEXT, severity TEXT, score INTEGER, report TEXT);
                 CREATE TABLE ai_cache(k TEXT);
                 CREATE TABLE allow_rules(id INTEGER PRIMARY KEY, kind TEXT, pattern TEXT, sha256 TEXT, note TEXT, created TEXT);
                 CREATE TABLE quarantine(id INTEGER PRIMARY KEY, original_path TEXT, stored_path TEXT, sha256 TEXT, ts TEXT,
                   restored INTEGER DEFAULT 0);
                 CREATE TABLE audit(id INTEGER PRIMARY KEY, ts TEXT, action TEXT, detail TEXT, prev_hash TEXT, hash TEXT);
                 INSERT INTO files VALUES('/repo/AGENTS.md','id1',10,5,'aa11','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z','high',72,1);
                 INSERT INTO allow_rules(kind,pattern,sha256,note,created)
                   VALUES('pin','/repo/AGENTS.md','aa11',NULL,'2026-01-01T00:00:00Z');
                 INSERT INTO quarantine(original_path,stored_path,sha256,ts)
                   VALUES('/repo/AGENTS.md','/q/x.quarantined','aa11','2026-01-02T00:00:00Z');",
            )
            .unwrap();
            conn.execute(
                "INSERT INTO verdicts(path,sha256,ts,severity,score,report)
                 VALUES('/repo/AGENTS.md','aa11','2026-01-01T00:00:00Z','high',72,?1)",
                params![OLD_REPORT],
            )
            .unwrap();
        }
        // Twice: the upgrade must also be safe to repeat.
        for _ in 0..2 {
            let store = Store::open(&db).unwrap();
            let path = Path::new("/repo/AGENTS.md");
            let row = store.get_file(path).unwrap().expect("the file row survives");
            assert_eq!((row.sha256.as_str(), row.size, row.mtime), ("aa11", 10, 5));
            assert_eq!(
                row.effective_sha256, "aa11",
                "rows from before effective hashes compare by their own hash"
            );
            assert_eq!(row.last_severity.as_deref(), Some("high"));

            let reports = store.latest_reports(Severity::Info).unwrap();
            assert_eq!(reports.len(), 1, "stored reports still parse");
            assert_eq!(reports[0].effective(), "aa11");
            assert_eq!(reports[0].findings[0].rule_id, "PI001");
            assert!(store.latest_reports(Severity::Critical).unwrap().is_empty());

            let pins = store.list_allow().unwrap();
            assert_eq!((pins[0].kind.as_str(), pins[0].sha256.as_deref()), ("pin", Some("aa11")));
            let held = store.list_quarantine().unwrap();
            assert_eq!(held.len(), 1);
            assert!(!held[0].manual && !held[0].restored);
            let why = held[0].report.as_ref().expect("the verdict for that content explains the entry");
            assert_eq!(why.severity, Severity::High);

            // The content seen before the upgrade is the starting point for change counting.
            assert_eq!(store.content_changes_since(path, "2000-01-01T00:00:00Z").unwrap(), 0);
        }
    }
    fn old_report(score: u32, severity: Severity) -> Report {
        let mut r: Report = serde_json::from_str(OLD_REPORT).unwrap();
        r.scores.final_score = score;
        r.severity = severity;
        r
    }

    #[test]
    fn history_shows_the_latest_score_within_a_severity_band() {
        let (_tmp, store) = temp_store();
        let path = Path::new("/repo/AGENTS.md");
        store.record_report(&old_report(72, Severity::High), "id1", 5).unwrap();
        store.record_report(&old_report(78, Severity::High), "id1", 5).unwrap();
        let h = store.history(path).unwrap();
        assert_eq!(h.len(), 1, "same content and severity: one history entry");
        assert_eq!(h[0].3, 78, "its score is the latest");
        assert_eq!(store.latest_reports(Severity::Info).unwrap()[0].scores.final_score, 78);
    }

    #[test]
    fn a_file_that_stops_being_agent_relevant_loses_its_last_verdict() {
        let (_tmp, store) = temp_store();
        let path = Path::new("/repo/AGENTS.md");
        store.record_report(&old_report(95, Severity::Critical), "id1", 5).unwrap();
        assert_eq!(store.get_file(path).unwrap().unwrap().last_severity.as_deref(), Some("critical"));
        store.mark_not_agent(path, 3, 6, "id1", "bb22").unwrap();
        let row = store.get_file(path).unwrap().unwrap();
        assert_eq!(row.last_severity, None, "an old severity must not keep it due for quarantine");
        let score: Option<i64> = store
            .conn
            .query_row("SELECT last_score FROM files WHERE path=?1", params![key(path)], |r| r.get(0))
            .unwrap();
        assert_eq!(score, None);
        assert!(store.latest_reports(Severity::Info).unwrap().is_empty());
    }

    #[test]
    fn processes_opening_an_old_database_together_all_succeed() {
        for _ in 0..10 {
            let tmp = tempfile::Builder::new().prefix("doubleagent-test-").tempdir().unwrap();
            let db = tmp.path().join("state.db");
            Connection::open(&db)
                .unwrap()
                .execute_batch(
                    "CREATE TABLE files(path TEXT PRIMARY KEY, file_id TEXT, size INTEGER, mtime INTEGER, sha256 TEXT,
                       first_seen TEXT, last_seen TEXT, last_severity TEXT, last_score INTEGER, present INTEGER DEFAULT 1);
                     CREATE TABLE quarantine(id INTEGER PRIMARY KEY, original_path TEXT, stored_path TEXT, sha256 TEXT, ts TEXT,
                       restored INTEGER DEFAULT 0);",
                )
                .unwrap();
            let start = std::sync::Arc::new(std::sync::Barrier::new(8));
            let handles: Vec<_> = (0..8)
                .map(|_| {
                    let (db, start) = (db.clone(), start.clone());
                    std::thread::spawn(move || {
                        start.wait();
                        Store::open(&db).map(|_| ()).map_err(|e| format!("{e:#}"))
                    })
                })
                .collect();
            for h in handles {
                h.join().unwrap().expect("every concurrent open upgrades or sees the upgrade");
            }
            let store = Store::open(&db).unwrap();
            assert!(store.get_file(Path::new("/x")).unwrap().is_none());
        }
    }

    #[test]
    fn stored_times_keep_their_format() {
        let at = |s: &str| stamp(s.parse().unwrap());
        assert_eq!(at("2026-12-06T12:00:00Z"), "2026-12-06T12:00:00Z");
        assert_eq!(at("2026-12-06T12:00:59.999999999Z"), "2026-12-06T12:00:59Z", "cut, not rounded");
        assert_eq!(at("2026-12-06T00:30:00+01:00"), "2026-12-05T23:30:00Z", "in UTC");
        assert_eq!(now().len(), "2026-12-06T12:00:00Z".len());
    }
}
