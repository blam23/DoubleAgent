//! Pipeline: read → static analysis → enrichment → allow rules → provenance /
//! shadow scoring → policy → store.

use anyhow::Result;
use globset::GlobSet;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use crate::analyzer::{Analyzer, StaticResult};
use crate::config::Config;
use crate::enrich::Enricher;
use crate::imports::{effective_sha256, Target};
use crate::model::{Context, Finding, Report, Scores, Severity};
use crate::scanner::{self, glob_set, slash_path, FileData, Matcher, ReadOutcome, Skipped};
use crate::score::{self, Facts, ParentInfo, RuleSet, Subject};
use crate::store::{self, AllowRule, Store};
use crate::{output, policy};

#[derive(Debug, Clone, Default)]
pub struct RunOptions {
    pub apply_actions: bool,
    /// Skip files whose size/mtime/file-id match the store (reconcile mode).
    pub skip_unchanged: bool,
}

#[derive(Default)]
pub struct Outcome {
    pub reports: Vec<Report>,
    pub skipped: Vec<Skipped>,
    pub unchanged: usize,
    pub notes: Vec<String>,
}

/// Static analysis of a file together with what it imports or runs, and the files followed.
fn analyze_with_references(
    analyzer: &Analyzer,
    enricher: &Enricher,
    scan: &crate::config::ScanConfig,
    fd: &FileData,
    ctx: &Context,
) -> (StaticResult, Vec<Target>) {
    let stat = analyzer.analyze_path(&fd.path, &fd.text);
    let (mut extra, targets) = crate::imports::expand(analyzer, enricher, scan, fd, ctx);
    if fd.truncated {
        extra.push(analyzer.truncation_finding(scan.max_file_size.min(fd.size), fd.size));
    }
    let stat = if extra.is_empty() {
        stat
    } else {
        analyzer.finish_path(&fd.path, [stat.findings, extra].concat())
    };
    (stat, targets)
}

struct Analyzed {
    fd: FileData,
    stat: StaticResult,
    ctx: Context,
    targets: Vec<Target>,
    /// `fd.sha256` combined with the targets' hashes (see `imports::effective_sha256`).
    effective: String,
}

/// The effective hash: for `~/.claude.json` its agent sections only (session state is
/// rewritten constantly), otherwise the file combined with what it imports or runs.
fn effective_of(fd: &FileData, targets: &[Target]) -> String {
    if crate::analyzer::is_home_claude_json(&fd.path) {
        if let Some(h) = crate::analyzer::claude_json_hash(&fd.text) {
            return h;
        }
    }
    effective_sha256(&fd.sha256, targets)
}

/// Read a candidate for analysis. `~/.claude.json` is parsed from a full read (up to the
/// hash limit), since JSON cut at the analysis cap would not parse.
fn read_for_analysis(path: &Path, scan: &crate::config::ScanConfig) -> Result<ReadOutcome> {
    let out = scanner::read_candidate(path, scan)?;
    if let ReadOutcome::Read(fd) = &out {
        if fd.truncated && crate::analyzer::is_home_claude_json(path) {
            let full = crate::config::ScanConfig {
                max_file_size: scanner::HASH_LIMIT,
                ..scan.clone()
            };
            return scanner::read_candidate(path, &full);
        }
    }
    Ok(out)
}

/// Matched only by a broad pattern and holding nothing for an agent.
fn not_agent_file(fd: &FileData) -> bool {
    crate::analyzer::content_gated(&fd.path) && !crate::analyzer::agent_relevant(&fd.path, &fd.text)
}

impl Analyzed {
    fn new(fd: FileData, stat: StaticResult, ctx: Context, targets: Vec<Target>) -> Analyzed {
        let effective = effective_of(&fd, &targets);
        Analyzed {
            fd,
            stat,
            ctx,
            targets,
            effective,
        }
    }
}

/// The Report field: set only when it differs from the file's own hash.
fn effective_field(own: &str, effective: &str) -> Option<String> {
    (own != effective).then(|| effective.to_string())
}

struct Allow {
    rules: Vec<AllowRule>,
    path_sets: Vec<(i64, GlobSet)>,
}

impl Allow {
    fn load(store: &Store) -> Result<Allow> {
        let rules = store.list_allow()?;
        let mut path_sets = Vec::new();
        for r in rules.iter().filter(|r| r.kind == "path") {
            if let Ok(gs) = glob_set(std::slice::from_ref(&r.pattern)) {
                path_sets.push((r.id, gs));
            }
        }
        Ok(Allow { rules, path_sets })
    }

    fn pin(&self, path: &Path) -> Option<&AllowRule> {
        let p = path.to_string_lossy();
        self.rules
            .iter()
            .find(|r| r.kind == "pin" && (r.pattern == p || (cfg!(windows) && r.pattern.eq_ignore_ascii_case(&p))))
    }

    fn allowed_by(&self, path: &Path, ctx: &Context) -> Option<String> {
        let sp = slash_path(path);
        for (id, gs) in &self.path_sets {
            if gs.is_match(&sp) {
                return Some(format!("allowed by path rule #{id}"));
            }
        }
        if let Some(remote) = &ctx.git_remote {
            for r in self.rules.iter().filter(|r| r.kind == "remote") {
                if score::remote_matches(remote, &r.pattern) {
                    return Some(format!("allowed by remote rule #{}", r.id));
                }
            }
        }
        None
    }
}

pub struct Engine<'a> {
    pub cfg: &'a Config,
    pub store: &'a Store,
    pub matcher: &'a Matcher,
    analyzer: Analyzer,
    rules: RuleSet,
    pub opts: RunOptions,
}

impl<'a> Engine<'a> {
    pub fn new(cfg: &'a Config, store: &'a Store, matcher: &'a Matcher, opts: RunOptions) -> Result<Self> {
        Ok(Self {
            cfg,
            store,
            matcher,
            analyzer: Analyzer::new(&cfg.analyzer, &cfg.policy.thresholds),
            rules: RuleSet::new(&cfg.scoring)?,
            opts,
        })
    }

    /// Rule IDs that are new since the previous content's report, and whether the change
    /// only added text at the end (the old bytes are an exact prefix of the new ones).
    fn since_last(&self, row: Option<&store::FileRow>, fd: &FileData, findings: &[Finding]) -> Result<(u32, bool)> {
        let Some(row) = row.filter(|r| !r.sha256.is_empty() && r.sha256 != fd.sha256) else {
            return Ok((0, false));
        };
        let base = |id: &str| id.rsplit(':').next().unwrap_or("").to_string();
        let new_findings = match self.store.report_for(&fd.path, &row.sha256)? {
            Some(prev) => {
                let before: HashSet<String> = prev.findings.iter().map(|f| base(&f.rule_id)).collect();
                findings
                    .iter()
                    .map(|f| base(&f.rule_id))
                    .filter(|id| !before.contains(id))
                    .collect::<HashSet<_>>()
                    .len() as u32
            }
            None => 0,
        };
        let (bytes, old) = (fd.text.as_bytes(), row.size as usize);
        // Text decoded with replacement characters isn't the bytes the stored hash covers.
        let exact = !fd.truncated && !fd.text.contains('\u{FFFD}');
        let appended = exact && old > 0 && bytes.len() > old && hex::encode(Sha256::digest(&bytes[..old])) == row.sha256;
        Ok((new_findings, appended))
    }

    /// What shadow scoring needs to know about an ancestor instruction file.
    fn parent_info(&self, enricher: &Enricher, allow: &Allow, path: &Path) -> Option<ParentInfo> {
        let ReadOutcome::Read(fd) = scanner::read_candidate(path, &self.cfg.scan).ok()? else {
            return None;
        };
        let st = self.analyzer.analyze_path(path, &fd.text);
        let ctx = enricher.enrich(&fd);
        let trusted = (ctx.git_tracked == Some(true) && ctx.git_dirty != Some(true))
            || allow.pin(path).map(|r| r.sha256.as_deref() == Some(&fd.sha256)).unwrap_or(false);
        Some(ParentInfo {
            path: path.display().to_string(),
            content_score: st.score,
            trusted,
        })
    }

    /// Rate editor text that may not be saved yet. Reads the store (pins, allow rules, history)
    /// but writes nothing and takes no action; the file's location still supplies provenance.
    /// None when the file matched only a broad pattern and holds nothing for an agent.
    pub fn evaluate_buffer(&self, path: &Path, text: &str) -> Result<Option<Report>> {
        let allow = Allow::load(self.store)?;
        let enricher = Enricher::new(&self.cfg.provenance, self.matcher);
        self.evaluate_data(&allow, &enricher, scanner::buffer_file_data(path, text, &self.cfg.scan))
    }

    /// Rate a file as read from disk (`read_candidate`), without writing or acting, like
    /// `evaluate_buffer`. The language server uses it for files that aren't open.
    pub fn evaluate_read(&self, fd: FileData) -> Result<Option<Report>> {
        let allow = Allow::load(self.store)?;
        let enricher = Enricher::new(&self.cfg.provenance, self.matcher);
        self.evaluate_data(&allow, &enricher, fd)
    }

    fn evaluate_data(&self, allow: &Allow, enricher: &Enricher, fd: FileData) -> Result<Option<Report>> {
        let path = fd.path.as_path();
        if not_agent_file(&fd) {
            return Ok(None);
        }

        let ctx = enricher.enrich(&fd);
        let (stat, targets) = analyze_with_references(&self.analyzer, enricher, &self.cfg.scan, &fd, &ctx);
        let effective = effective_of(&fd, &targets);
        let parents: Vec<ParentInfo> = ctx.parents.iter().filter_map(|p| self.parent_info(enricher, allow, p)).collect();
        let parent_refs: Vec<&ParentInfo> = parents.iter().collect();

        let row = self.store.get_file(path)?;
        let changed = row.as_ref().map(|r| r.effective_sha256 != effective).unwrap_or(true);
        let cutoff = (chrono::Utc::now() - chrono::Duration::days(7)).to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
        let changes_7d = self.store.content_changes_since(path, &cutoff)? + u32::from(changed && row.is_some());
        let (new_findings, appended) = self.since_last(row.as_ref(), &fd, &stat.findings)?;
        let pin = allow.pin(path);
        let pinned_ok = pin.map(|p| p.sha256.as_deref() == Some(&effective)).unwrap_or(false);
        let pin_mismatch = pin.is_some() && !pinned_ok;
        let (disposition, allowed) = if pinned_ok {
            (Some("pinned".to_string()), false)
        } else if pin_mismatch {
            (Some("pin-mismatch: changed since pinned, re-review required".to_string()), false)
        } else if let Some(why) = allow.allowed_by(path, &ctx) {
            (Some(why), true)
        } else {
            (None, false)
        };
        let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        let (prov, shadow) = self.rules.evaluate(&Facts::new(&Subject {
            path,
            ctx: &ctx,
            cfg: &self.cfg.provenance,
            file_name: &name,
            is_agent_config: crate::analyzer::is_agent_config(path),
            always_apply: crate::analyzer::always_apply(&fd.text),
            content: stat.score,
            findings: &stat.findings,
            parents: &parent_refs,
            pin_mismatch,
            changed: changed && row.is_some(),
            changes_7d,
            new_findings,
            appended,
            truncated: fd.truncated,
        }));
        let final_score = self.rules.combine(stat.score, prov.score, shadow.score);
        let severity = Severity::from_score(final_score, &self.cfg.policy.thresholds);
        Ok(Some(Report {
            path: path.to_path_buf(),
            effective_sha256: effective_field(&fd.sha256, &effective),
            sha256: fd.sha256,
            size: fd.size,
            truncated: fd.truncated,
            scanned_at: store::now(),
            severity,
            scores: Scores {
                content: stat.score,
                provenance: prov.score,
                shadow: shadow.score,
                final_score,
            },
            findings: stat.findings,
            provenance_reasons: prov.reasons,
            shadow_reasons: shadow.reasons,
            context: ctx,
            disposition,
            suppressed: pinned_ok || (allowed && severity < Severity::Critical),
            changed_since_last_scan: changed,
            actions: vec![],
            rule_pack_hash: self.analyzer.rule_pack_hash().map(str::to_owned),
        }))
    }

    pub fn process(&self, paths: Vec<PathBuf>) -> Result<Outcome> {
        self.run(paths, self.opts.skip_unchanged)
    }

    /// Process files a watcher reported as changed. Never takes the size/mtime fast
    /// path: a same-size rewrite with its mtime restored would look unchanged.
    pub fn process_changed(&self, paths: Vec<PathBuf>) -> Result<Outcome> {
        self.run(paths, false)
    }

    fn run(&self, paths: Vec<PathBuf>, skip_unchanged: bool) -> Result<Outcome> {
        let mut out = Outcome::default();
        let enricher = Enricher::new(&self.cfg.provenance, self.matcher);
        let allow = Allow::load(self.store)?;

        // 0. Reconcile fast path.
        let mut todo = Vec::new();
        for p in paths {
            if skip_unchanged {
                if let (Some((size, mtime, fid)), Some(row)) = (scanner::quick_stat(&p), self.store.get_file(&p)?) {
                    // Unchanged files are skipped, except ones now at or above quarantine_at (the setting
                    // may have been lowered since they were scanned).
                    let due_for_quarantine = self.opts.apply_actions
                        && self
                            .cfg
                            .policy
                            .quarantine_at
                            .is_some_and(|at| row.last_severity.as_deref().and_then(Severity::parse).is_some_and(|s| s >= at));
                    let targets_changed = self.store.references(&p)?.iter().any(Target::stale);
                    if row.size == size && row.mtime == mtime && row.file_id == fid && !due_for_quarantine && !targets_changed {
                        out.unchanged += 1;
                        continue;
                    }
                }
            }
            todo.push(p);
        }

        // 1. Read, analyze and enrich in parallel.
        enricher.prefetch(&todo);
        let workers = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4).min(16);
        let chunk = todo.len().div_ceil(workers).max(1);
        let mut analyzed: Vec<Analyzed> = Vec::new();
        let mut not_agent: Vec<FileData> = Vec::new();
        let scan_cfg = &self.cfg.scan;
        let analyzer = &self.analyzer;
        let matcher = self.matcher;
        std::thread::scope(|s| {
            let handles: Vec<_> = todo
                .chunks(chunk)
                .map(|ch| {
                    let enricher = &enricher;
                    let handle = s.spawn(move || {
                        let mut a = Vec::new();
                        let mut sk = Vec::new();
                        let mut na = Vec::new();
                        for p in ch {
                            if scan_cfg.archives && crate::archive::is_archive(p) {
                                match crate::archive::read_entries(p, scan_cfg, matcher) {
                                    Ok(entries) => a.extend(entries.into_iter().map(|fd| {
                                        let ctx = enricher.enrich_archived(&fd, p);
                                        let stat = analyzer.analyze_path(&fd.path, &fd.text);
                                        Analyzed::new(fd, stat, ctx, vec![])
                                    })),
                                    Err(e) => sk.push(Skipped {
                                        path: p.clone(),
                                        reason: format!("{e:#}"),
                                    }),
                                }
                                continue;
                            }
                            match read_for_analysis(p, scan_cfg) {
                                // Checked before enrichment, so a dropped file costs no git calls.
                                Ok(ReadOutcome::Read(fd)) if not_agent_file(&fd) => na.push(fd),
                                Ok(ReadOutcome::Read(fd)) => {
                                    let ctx = enricher.enrich(&fd);
                                    let (stat, targets) = analyze_with_references(analyzer, enricher, scan_cfg, &fd, &ctx);
                                    a.push(Analyzed::new(fd, stat, ctx, targets));
                                }
                                Ok(ReadOutcome::Skip(reason)) => sk.push(Skipped { path: p.clone(), reason }),
                                Err(e) => sk.push(Skipped {
                                    path: p.clone(),
                                    reason: e.to_string(),
                                }),
                            }
                        }
                        (a, sk, na)
                    });
                    (ch, handle)
                })
                .collect();
            for (ch, h) in handles {
                match h.join() {
                    Ok((a, sk, na)) => {
                        analyzed.extend(a);
                        out.skipped.extend(sk);
                        not_agent.extend(na);
                    }
                    // A panic would otherwise drop these files without a word: list them as skipped.
                    Err(_) => out.skipped.extend(ch.iter().map(|p| Skipped {
                        path: p.clone(),
                        reason: "internal error while analyzing (worker panicked)".into(),
                    })),
                }
            }
        });
        analyzed.sort_by(|a, b| a.fd.path.cmp(&b.fd.path));
        // Remembered (size, mtime, file ID) so reconcile skips them; hidden from reports.
        for fd in &not_agent {
            self.store.mark_not_agent(&fd.path, fd.size, fd.mtime, &fd.file_id, &fd.sha256)?;
        }

        // 2. Parent information for shadow scoring.
        let mut parent_cache: HashMap<PathBuf, ParentInfo> = HashMap::new();
        for a in &analyzed {
            let trusted = (a.ctx.git_tracked == Some(true) && a.ctx.git_dirty != Some(true))
                || allow
                    .pin(&a.fd.path)
                    .map(|p| p.sha256.as_deref() == Some(&a.effective))
                    .unwrap_or(false);
            parent_cache.insert(
                a.fd.path.clone(),
                ParentInfo {
                    path: a.fd.path.display().to_string(),
                    content_score: a.stat.score,
                    trusted,
                },
            );
        }
        let needed: Vec<PathBuf> = analyzed
            .iter()
            .flat_map(|a| a.ctx.parents.iter().cloned())
            .filter(|p| !parent_cache.contains_key(p))
            .collect();
        for p in needed {
            if parent_cache.contains_key(&p) {
                continue;
            }
            if let Some(info) = self.parent_info(&enricher, &allow, &p) {
                parent_cache.insert(p, info);
            }
        }

        // 3. Per-file provenance and shadow scoring.
        struct Pre {
            prov: score::Scored,
            shadow: score::Scored,
            disposition: Option<String>,
            pinned_ok: bool,
            allowed: bool,
            changed: bool,
            first_seen_now: bool,
        }
        let mut pre = Vec::new();
        for a in &analyzed {
            let row = self.store.get_file(&a.fd.path)?;
            let changed = row.as_ref().map(|r| r.effective_sha256 != a.effective).unwrap_or(true);
            let cutoff = (chrono::Utc::now() - chrono::Duration::days(7)).to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
            let changes_7d = self.store.content_changes_since(&a.fd.path, &cutoff)? + u32::from(changed && row.is_some());
            let (new_findings, appended) = self.since_last(row.as_ref(), &a.fd, &a.stat.findings)?;
            let pin = allow.pin(&a.fd.path);
            let pinned_ok = pin.map(|p| p.sha256.as_deref() == Some(&a.effective)).unwrap_or(false);
            let pin_mismatch = pin.is_some() && !pinned_ok;
            let mut disposition = None;
            let mut allowed = false;
            if pinned_ok {
                disposition = Some("pinned".to_string());
            } else if pin_mismatch {
                disposition = Some("pin-mismatch: changed since pinned, re-review required".to_string());
            } else if let Some(why) = allow.allowed_by(&a.fd.path, &a.ctx) {
                disposition = Some(why);
                allowed = true;
            }
            let parents: Vec<&ParentInfo> = a.ctx.parents.iter().filter_map(|p| parent_cache.get(p)).collect();
            let name = a.fd.path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            let (prov, shadow) = self.rules.evaluate(&Facts::new(&Subject {
                path: &a.fd.path,
                ctx: &a.ctx,
                cfg: &self.cfg.provenance,
                file_name: &name,
                is_agent_config: crate::analyzer::is_agent_config(&a.fd.path),
                always_apply: crate::analyzer::always_apply(&a.fd.text),
                content: a.stat.score,
                findings: &a.stat.findings,
                parents: &parents,
                pin_mismatch,
                changed: changed && row.is_some(),
                changes_7d,
                new_findings,
                appended,
                truncated: a.fd.truncated,
            }));
            pre.push(Pre {
                prov,
                shadow,
                disposition,
                pinned_ok,
                allowed,
                changed,
                first_seen_now: row.is_none(),
            });
        }

        // 4. Final scoring, policy, persistence.
        let t = &self.cfg.policy.thresholds;
        let ts = store::now();
        let mut webhook = Vec::new();
        for (a, p) in analyzed.into_iter().zip(pre) {
            let content = a.stat.score;
            let final_score = self.rules.combine(content, p.prov.score, p.shadow.score);
            let severity = Severity::from_score(final_score, t);
            // Hash pins suppress. Path/remote allow rules suppress everything except critical.
            let suppressed = p.pinned_ok || (p.allowed && severity < Severity::Critical);
            let mut report = Report {
                path: a.fd.path.clone(),
                effective_sha256: effective_field(&a.fd.sha256, &a.effective),
                sha256: a.fd.sha256.clone(),
                size: a.fd.size,
                truncated: a.fd.truncated,
                scanned_at: ts.clone(),
                severity,
                scores: Scores {
                    content,
                    provenance: p.prov.score,
                    shadow: p.shadow.score,
                    final_score,
                },
                findings: a.stat.findings,
                provenance_reasons: p.prov.reasons,
                shadow_reasons: p.shadow.reasons,
                context: a.ctx,
                disposition: p.disposition,
                suppressed,
                changed_since_last_scan: p.changed,
                actions: vec![],
                rule_pack_hash: self.analyzer.rule_pack_hash().map(str::to_owned),
            };
            if self.opts.apply_actions {
                // Notifications and hooks fire once per new/changed content; quarantine applies whenever due.
                report.actions = policy::apply(&mut report, self.cfg, self.store, p.changed || p.first_seen_now);
            }
            self.store.record_report(&report, &a.fd.file_id, a.fd.mtime)?;
            if report.context.archive.is_none() {
                self.store.set_references(&report.path, &a.targets)?;
            }
            if report.disposition.as_deref() == Some("quarantined") {
                self.store.mark_missing(&report.path.to_string_lossy())?;
            }
            if (p.changed || p.first_seen_now) && !report.suppressed && report.severity >= self.cfg.output.webhook_min_severity {
                webhook.push(report.clone());
            }
            out.reports.push(report);
        }
        out.reports
            .sort_by(|a, b| b.scores.final_score.cmp(&a.scores.final_score).then(a.path.cmp(&b.path)));

        if let Some(j) = &self.cfg.output.jsonl_path {
            if !out.reports.is_empty() {
                if let Err(e) = output::append_jsonl(j, &out.reports) {
                    out.notes.push(format!("could not append JSONL to {}: {e}", j.display()));
                }
            }
        }
        if let Some(url) = &self.cfg.output.webhook_url {
            let refs: Vec<&Report> = webhook.iter().collect();
            if let Err(e) = output::post_webhook(url, &refs) {
                out.notes.push(e.to_string());
            }
        }
        let hi = out.reports.iter().filter(|r| r.severity >= Severity::High && !r.suppressed).count();
        self.store.audit(
            "scan",
            &format!(
                "{} files, {} high+, {} skipped, {} unchanged",
                out.reports.len(),
                hi,
                out.skipped.len(),
                out.unchanged
            ),
        )?;
        Ok(out)
    }
}
