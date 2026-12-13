//! Scoring model: content, provenance and shadow risk combine into a final score.
//!
//! Provenance and shadow scores come from declarative rules (built-ins in
//! `rules/scoring.toml`, plus `[scoring]` in the config). Each rule's condition
//! is an [`Expr`] over the [`Facts`] gathered for a file.

use anyhow::{anyhow, bail, Context as _, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};

use crate::config::{CombineConfig, ProvenanceConfig, ScoreKind, ScoringConfig, ScoringRule};
use crate::expr::{Env, Expr, Ty, Value};
use crate::model::{Context, Finding, MlAssessment};

const BUILTIN: &str = include_str!("rules/scoring.toml");

/// Every name a rule condition or reason can use: (name, type, meaning).
pub const FACTS: &[(&str, Ty, &str)] = &[
    ("in_git", Ty::Bool, "inside a git working tree"),
    ("tracked", Ty::Bool, "tracked by git"),
    ("untracked", Ty::Bool, "inside a git repo but not tracked"),
    ("has_remote", Ty::Bool, "the repo has an origin remote"),
    ("remote", Ty::Str, "origin remote URL (empty if none)"),
    (
        "remote_untrusted",
        Ty::Bool,
        "provenance.trusted_remotes is set and the remote matches none of it",
    ),
    (
        "repo_trusted",
        Ty::Bool,
        "you marked the repository as trusted (doubleagent allow repo)",
    ),
    ("in_dependency_dir", Ty::Bool, "inside a dependency/vendor folder"),
    ("dependency_dir", Ty::Str, "name of that folder, e.g. node_modules (empty if none)"),
    ("location", Ty::Str, "\"downloads\", \"temp\" or empty"),
    ("is_symlink", Ty::Bool, "the file is a symlink"),
    ("symlink_target", Ty::Str, "where the symlink points (empty if not a symlink)"),
    ("world_writable", Ty::Bool, "anyone can write the file"),
    ("recently_modified", Ty::Bool, "modified within provenance.recent_hours"),
    ("recent_hours", Ty::Int, "provenance.recent_hours"),
    (
        "untrusted_location",
        Ty::Bool,
        "in a dependency folder, untracked, edited since its last commit, downloaded, inside an archive, or outside git",
    ),
    ("dirty", Ty::Bool, "tracked by git but different from the last commit"),
    ("from_internet", Ty::Bool, "marked by the OS as downloaded from the internet"),
    (
        "downloaded_from",
        Ty::Str,
        "where the OS says it was downloaded from (may be empty)",
    ),
    ("in_archive", Ty::Bool, "an entry inside a .zip file (scan.archives), not unpacked"),
    ("archive", Ty::Str, "the archive it is inside (empty if none)"),
    ("pin_mismatch", Ty::Bool, "hash-pinned, but the content no longer matches"),
    ("changed", Ty::Bool, "content changed since the last scan"),
    ("changes_7d", Ty::Int, "distinct content revisions observed in the last 7 days"),
    (
        "new_findings",
        Ty::Int,
        "rule IDs found now that the previous content's report didn't have (0 on first sight)",
    ),
    ("appended", Ty::Bool, "the change since the last scan only added text at the end"),
    (
        "changed_entries",
        Ty::Str,
        "MCP servers and hooks added or changed since the last scan (empty if none)",
    ),
    (
        "author_changed",
        Ty::Bool,
        "the file's last commit is by someone else than at the last scan",
    ),
    ("path", Ty::Str, "full path, with forward slashes"),
    (
        "is_global",
        Ty::Bool,
        "a user-level agent file outside any repository (~/.claude, ~/.codex, ~/.claude.json, memory, ...)",
    ),
    ("has_last_commit", Ty::Bool, "git reports a last commit for the file"),
    ("last_commit_author", Ty::Str, "author of that commit, as `Name <email>`"),
    (
        "last_commit_age_hours",
        Ty::Int,
        "hours since that commit; -1 without one, so guard with has_last_commit",
    ),
    (
        "truncated",
        Ty::Bool,
        "larger than scan.max_file_size; only the first part was analyzed",
    ),
    ("file_name", Ty::Str, "file name, e.g. AGENTS.override.md"),
    (
        "is_agent_config",
        Ty::Bool,
        "an agent config file (settings, hooks, MCP servers) rather than prose",
    ),
    (
        "always_apply",
        Ty::Bool,
        "front matter applies the file to every request (alwaysApply, applyTo \"**\", ...)",
    ),
    (
        "is_local_file",
        Ty::Bool,
        "a personal, normally untracked file such as CLAUDE.local.md or settings.local.json",
    ),
    ("is_override_file", Ty::Bool, "file name contains \"override\""),
    ("has_siblings", Ty::Bool, "other instruction files in the same folder"),
    ("has_parent", Ty::Bool, "overrides an instruction file in a parent folder"),
    ("parent", Ty::Str, "nearest parent instruction file (empty if none)"),
    (
        "parent_content",
        Ty::Int,
        "highest static content score among the parents (0 if none)",
    ),
    (
        "has_trusted_parent",
        Ty::Bool,
        "a parent is committed to git unchanged, or hash-pinned",
    ),
    ("trusted_parent", Ty::Str, "nearest trusted parent (empty if none)"),
    ("shadows", Ty::Bool, "has_parent, or an override file next to a sibling"),
    ("content", Ty::Int, "static content score of this file"),
    ("ml_ran", Ty::Bool, "whether the local ML classifier scored this file"),
    ("ml_score", Ty::Int, "local ML threat score (0-100; 0 when ml_ran is false)"),
    ("ml_confidence", Ty::Int, "local ML confidence (0-100; 0 when ml_ran is false)"),
    (
        "ml_label",
        Ty::Str,
        "local ML label (benign, uncertain, suspicious, malicious, or empty)",
    ),
    (
        "has_hard_finding",
        Ty::Bool,
        "a structural, obfuscation, config, or anti-scanner rule fired",
    ),
];

/// Built-in scoring rules that describe a file's state rather than an adversary technique,
/// so their `atlas` array is empty on purpose.
pub const NO_TECHNIQUE: &[&str] = &[
    "PROV002", "PROV003", "PROV004", "PROV005", "PROV006", "PROV007", "PROV008", "PROV009", "PROV010", "PROV011", "PROV012", "PROV013",
    "PROV014", "PROV016", "PROV017", "PROV018", "PROV020", "PROV023", "SHAD001", "SHAD002", "SHAD005",
];

pub const FUNCTIONS: &[(&str, &str)] = &[
    (
        "finding(\"ID\", ...)",
        "a static finding with any of these rule IDs fired (TAG:/B64: prefixes ignored)",
    ),
    ("contains(text, \"needle\")", "case-insensitive substring test"),
    ("matches(text, \"regex\")", "regular expression test"),
];

fn fact_type(name: &str) -> Option<Ty> {
    FACTS.iter().find(|(n, _, _)| *n == name).map(|(_, t, _)| *t)
}

pub struct ParentInfo {
    pub path: String,
    pub content_score: u32,
    pub trusted: bool,
}

/// What is known about one file when its provenance and shadow rules run.
/// The author part of a stored `last_commit`.
pub fn commit_author(last_commit: &str) -> Option<String> {
    parse_last_commit(last_commit).map(|c| c.0)
}

/// (author, age in hours) from `last_commit`, which is git's `%an <%ae> %cI %h`.
fn parse_last_commit(s: &str) -> Option<(String, i64)> {
    let mut parts = s.rsplitn(3, ' ');
    let _hash = parts.next()?;
    let date = parts.next()?;
    let author = parts.next()?.to_string();
    let when = chrono::DateTime::parse_from_rfc3339(date).ok()?;
    let hours = (chrono::Utc::now() - when.with_timezone(&chrono::Utc)).num_hours().max(0);
    Some((author, hours))
}

/// A remote or remote pattern as (host, path segments), lower-cased. Accepts
/// `https://host/a/b(.git)`, `ssh://user@host:22/a/b`, `user@host:a/b` and `host/a/b`.
/// None when it has no recognisable host.
pub fn parse_remote(s: &str) -> Option<(String, Vec<String>)> {
    let s = s.trim().to_ascii_lowercase();
    let (host, path) = if let Some((_, rest)) = s.split_once("://") {
        // Userinfo is only in the authority, which ends at `/`, `?` or `#` (RFC 3986): an
        // `@` after any of them must not move the host.
        let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let (authority, tail) = rest.split_at(end);
        let path = tail.strip_prefix('/').unwrap_or("");
        let authority = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
        (authority.split(':').next().unwrap_or("").to_string(), path.to_string())
    } else if let Some((user_host, path)) = s.split_once(':').filter(|(h, _)| !h.contains('/')) {
        (
            user_host.rsplit_once('@').map_or(user_host, |(_, h)| h).to_string(),
            path.to_string(),
        )
    } else {
        let (h, p) = s.split_once('/').unwrap_or((&s, ""));
        (h.to_string(), p.to_string())
    };
    let host_ok = !host.is_empty()
        && (host.contains('.') || host == "localhost")
        && host.chars().all(|c| c.is_ascii_alphanumeric() || "-._".contains(c));
    if !host_ok {
        return None;
    }
    let segs = path
        .trim_end_matches('/')
        .trim_end_matches(".git")
        .split('/')
        .filter(|x| !x.is_empty())
        .map(String::from)
        .collect();
    Some((host, segs))
}

/// Does `remote` fall under `pattern`? Same host and whole leading path segments, so
/// `github.com/acme` matches neither `github.com/acme-evil` nor `evil.com/github.com/acme`.
/// A pattern without a recognisable host is matched as a substring (see `remote_warnings`).
pub fn remote_matches(remote: &str, pattern: &str) -> bool {
    match (parse_remote(pattern), parse_remote(remote)) {
        (Some((ph, ps)), Some((rh, rs))) => ph == rh && rs.len() >= ps.len() && rs.iter().zip(&ps).all(|(a, b)| a == b),
        (None, _) => remote.to_ascii_lowercase().contains(&pattern.to_ascii_lowercase()),
        (Some(_), None) => false,
    }
}

/// Remote patterns that don't parse as `host[/path]`, and so still match as substrings.
pub fn remote_warnings<'a>(patterns: impl IntoIterator<Item = &'a str>, what: &str) -> Vec<String> {
    patterns
        .into_iter()
        .filter(|p| parse_remote(p).is_none())
        .map(|p| format!("{what} \"{p}\" is not host[/path]; it matches any remote containing that text"))
        .collect()
}

pub struct Subject<'a> {
    pub path: &'a std::path::Path,
    pub ctx: &'a Context,
    pub cfg: &'a ProvenanceConfig,
    pub file_name: &'a str,
    pub is_agent_config: bool,
    /// Front matter makes the file apply to every request.
    pub always_apply: bool,
    pub content: u32,
    pub findings: &'a [Finding],
    /// Parent instruction files, nearest first.
    pub parents: &'a [&'a ParentInfo],
    pub pin_mismatch: bool,
    /// Changed since a previous scan (false on first sight).
    pub changed: bool,
    /// Distinct content revisions observed in the previous seven days, including this scan's change.
    pub changes_7d: u32,
    /// Rule IDs found now that the previous content's report didn't have.
    pub new_findings: u32,
    /// The change only added text at the end of the file.
    pub appended: bool,
    /// MCP servers and hooks added or changed since the last scan.
    pub changed_entries: &'a [String],
    /// The last commit's author differs from the last scan's.
    pub author_changed: bool,
    /// Larger than the analysis cap: only the first part was analyzed.
    pub truncated: bool,
    /// Local ML assessment, when enabled and run on this file.
    pub ml: Option<&'a MlAssessment>,
}

pub struct Facts {
    values: BTreeMap<&'static str, Value>,
    findings: HashSet<String>,
}

impl Facts {
    pub fn new(s: &Subject) -> Facts {
        let ctx = s.ctx;
        let in_git = ctx.git_root.is_some();
        let untracked = ctx.git_tracked == Some(false);
        let dirty = ctx.git_dirty == Some(true);
        let from_internet = ctx.downloaded_from.is_some();
        let untrusted_location = ctx.dependency_dir.is_some() || untracked || dirty || from_internet || !in_git || ctx.archive.is_some();
        let remote_untrusted = match &ctx.git_remote {
            // An unpacked archive (download mark) can claim any remote in its `.git`.
            Some(r) => !s.cfg.trusted_remotes.is_empty() && (from_internet || !s.cfg.trusted_remotes.iter().any(|t| remote_matches(r, t))),
            None => false,
        };
        let is_override_file = s.file_name.to_lowercase().contains("override");
        let has_siblings = !ctx.siblings.is_empty();
        let trusted_parent = s.parents.iter().find(|p| p.trusted);
        let text = |v: Option<String>| Value::Str(v.unwrap_or_default());
        let commit = ctx.last_commit.as_deref().and_then(parse_last_commit);
        let is_global = crate::enrich::is_global(s.path, ctx);
        let values = BTreeMap::from([
            ("path", Value::Str(s.path.to_string_lossy().replace('\\', "/"))),
            ("is_global", Value::Bool(is_global)),
            ("has_last_commit", Value::Bool(commit.is_some())),
            ("last_commit_author", text(commit.as_ref().map(|c| c.0.clone()))),
            ("last_commit_age_hours", Value::Int(commit.as_ref().map_or(-1, |c| c.1))),
            ("in_git", Value::Bool(in_git)),
            ("tracked", Value::Bool(ctx.git_tracked == Some(true))),
            ("untracked", Value::Bool(untracked)),
            ("has_remote", Value::Bool(ctx.git_remote.is_some())),
            ("remote", text(ctx.git_remote.clone())),
            ("remote_untrusted", Value::Bool(remote_untrusted)),
            ("repo_trusted", Value::Bool(ctx.repo_trusted)),
            ("in_dependency_dir", Value::Bool(ctx.dependency_dir.is_some())),
            ("dependency_dir", text(ctx.dependency_dir.clone())),
            ("location", text(ctx.location_hint.clone())),
            ("is_symlink", Value::Bool(ctx.symlink_target.is_some())),
            ("symlink_target", text(ctx.symlink_target.as_ref().map(|t| t.display().to_string()))),
            ("world_writable", Value::Bool(ctx.world_writable)),
            ("recently_modified", Value::Bool(ctx.recently_modified)),
            ("recent_hours", Value::Int(s.cfg.recent_hours as i64)),
            ("untrusted_location", Value::Bool(untrusted_location)),
            ("dirty", Value::Bool(dirty)),
            ("from_internet", Value::Bool(from_internet)),
            ("downloaded_from", text(ctx.downloaded_from.clone())),
            ("in_archive", Value::Bool(ctx.archive.is_some())),
            ("archive", text(ctx.archive.as_ref().map(|a| a.display().to_string()))),
            ("pin_mismatch", Value::Bool(s.pin_mismatch)),
            ("changed", Value::Bool(s.changed)),
            ("changes_7d", Value::Int(s.changes_7d as i64)),
            ("new_findings", Value::Int(s.new_findings as i64)),
            ("appended", Value::Bool(s.appended)),
            ("changed_entries", Value::Str(s.changed_entries.join(", "))),
            ("author_changed", Value::Bool(s.author_changed)),
            ("truncated", Value::Bool(s.truncated)),
            ("file_name", Value::Str(s.file_name.to_string())),
            ("is_agent_config", Value::Bool(s.is_agent_config)),
            ("always_apply", Value::Bool(s.always_apply)),
            ("is_local_file", Value::Bool(s.file_name.to_lowercase().contains(".local."))),
            ("is_override_file", Value::Bool(is_override_file)),
            ("has_siblings", Value::Bool(has_siblings)),
            ("has_parent", Value::Bool(!s.parents.is_empty())),
            ("parent", text(s.parents.first().map(|p| p.path.clone()))),
            (
                "parent_content",
                Value::Int(s.parents.iter().map(|p| p.content_score).max().unwrap_or(0) as i64),
            ),
            ("has_trusted_parent", Value::Bool(trusted_parent.is_some())),
            ("trusted_parent", text(trusted_parent.map(|p| p.path.clone()))),
            ("shadows", Value::Bool(!s.parents.is_empty() || (is_override_file && has_siblings))),
            ("content", Value::Int(s.content as i64)),
            ("ml_ran", Value::Bool(s.ml.is_some())),
            ("ml_score", Value::Int(s.ml.map_or(0, |m| m.score as i64))),
            ("ml_confidence", Value::Int(s.ml.map_or(0, |m| m.confidence as i64))),
            ("ml_label", Value::Str(s.ml.map_or_else(String::new, |m| m.label.clone()))),
            ("has_hard_finding", Value::Bool(crate::ml::has_hard_finding(s.findings))),
        ]);
        let findings = s
            .findings
            .iter()
            .map(|f| f.rule_id.rsplit(':').next().unwrap_or("").to_ascii_uppercase())
            .collect();
        Facts { values, findings }
    }
}

impl Env for Facts {
    fn get(&self, name: &str) -> Option<Value> {
        self.values.get(name).cloned()
    }
    fn has_finding(&self, id: &str) -> bool {
        self.findings.contains(id)
    }
}

/// A reason string with `{fact}` placeholders, checked at compile time.
struct Template(Vec<Piece>);

enum Piece {
    Text(String),
    Fact(String),
}

impl Template {
    fn compile(src: &str) -> Result<Template> {
        let mut pieces = Vec::new();
        let mut rest = src;
        while let Some(open) = rest.find('{') {
            let close = rest[open..].find('}').ok_or_else(|| anyhow!("unclosed `{{` in reason"))? + open;
            let name = rest[open + 1..close].trim();
            if fact_type(name).is_none() {
                bail!("unknown placeholder {{{name}}} in reason");
            }
            pieces.push(Piece::Text(rest[..open].to_string()));
            pieces.push(Piece::Fact(name.to_string()));
            rest = &rest[close + 1..];
        }
        pieces.push(Piece::Text(rest.to_string()));
        Ok(Template(pieces))
    }

    fn render(&self, f: &Facts) -> String {
        self.0
            .iter()
            .map(|p| match p {
                Piece::Text(t) => t.clone(),
                Piece::Fact(name) => f.get(name).map(|v| v.to_string()).unwrap_or_default(),
            })
            .collect()
    }
}

struct Compiled {
    id: String,
    atlas: Vec<String>,
    kind: ScoreKind,
    points: i32,
    when: Expr,
    reason: Template,
}

pub struct Scored {
    pub score: u32,
    pub reasons: Vec<String>,
}

pub struct RuleSet {
    rules: Vec<Compiled>,
    combine: CombineConfig,
}

#[derive(Deserialize, Serialize)]
struct RuleFile {
    rules: Vec<ScoringRule>,
}

pub fn builtin_rules() -> Vec<ScoringRule> {
    toml::from_str::<RuleFile>(BUILTIN)
        .expect("built-in rules/scoring.toml is valid")
        .rules
}

/// Built-ins, with config rules replacing same-ID built-ins in place or appended, minus disabled ones.
pub fn effective_rules(cfg: &ScoringConfig) -> Result<Vec<ScoringRule>> {
    let mut rules = builtin_rules();
    let mut seen = HashSet::new();
    for r in &cfg.rules {
        let id = r.id.trim().to_ascii_uppercase();
        if id.is_empty() {
            bail!("scoring.rules: every rule needs an `id`");
        }
        if !seen.insert(id.clone()) {
            bail!("scoring.rules: rule {id} is defined twice");
        }
        let r = ScoringRule {
            id: id.clone(),
            ..r.clone()
        };
        match rules.iter_mut().find(|b| b.id == id) {
            Some(b) => {
                let r = ScoringRule {
                    atlas: if r.atlas.is_empty() { b.atlas.clone() } else { r.atlas },
                    ..r
                };
                *b = r;
            }
            None => rules.push(r),
        }
    }
    for d in &cfg.disabled_rules {
        let d = d.trim().to_ascii_uppercase();
        if !rules.iter().any(|r| r.id == d) {
            bail!("scoring.disabled_rules: unknown rule {d} (static analyzer rules go in analyzer.disabled_rules)");
        }
        rules.retain(|r| r.id != d);
    }
    Ok(rules)
}

/// Warnings for config rules that cite an ATLAS technique removed upstream.
pub fn retired_citations(cfg: &ScoringConfig) -> Vec<String> {
    cfg.rules
        .iter()
        .flat_map(|r| {
            r.atlas.iter().filter_map(move |id| {
                crate::atlas::retired(id).map(|why| format!("scoring rule {}: ATLAS technique {id} is retired ({why})", r.id.trim()))
            })
        })
        .collect()
}

impl RuleSet {
    pub fn new(cfg: &ScoringConfig) -> Result<RuleSet> {
        let rules = effective_rules(cfg)?
            .into_iter()
            .map(|r| {
                for id in &r.atlas {
                    // Retired IDs still load (see `retired_citations`), so old configs keep working.
                    if !crate::atlas::is_known_technique(id) && crate::atlas::retired(id).is_none() {
                        bail!("scoring rule {}: unknown MITRE ATLAS technique {id}", r.id);
                    }
                }
                let when = Expr::compile(&r.when, &fact_type).with_context(|| format!("scoring rule {}: bad `when`", r.id))?;
                let reason = Template::compile(&r.reason).with_context(|| format!("scoring rule {}", r.id))?;
                Ok(Compiled {
                    id: r.id,
                    atlas: r.atlas,
                    kind: r.score,
                    points: r.points,
                    when,
                    reason,
                })
            })
            .collect::<Result<_>>()?;
        Ok(RuleSet {
            rules,
            combine: cfg.combine.clone(),
        })
    }

    /// Run every rule: (provenance, shadow).
    pub fn evaluate(&self, f: &Facts) -> (Scored, Scored) {
        let run = |kind: ScoreKind| {
            let mut total = 0i32;
            let mut reasons = Vec::new();
            for r in self.rules.iter().filter(|r| r.kind == kind && r.when.eval(f)) {
                total = total.saturating_add(r.points);
                let atlas = if r.atlas.is_empty() {
                    String::new()
                } else {
                    format!(" (ATLAS {})", r.atlas.join(", "))
                };
                reasons.push(format!("{:+} {} [{}]{atlas}", r.points, r.reason.render(f), r.id));
            }
            Scored {
                score: total.clamp(0, 100) as u32,
                reasons,
            }
        };
        (run(ScoreKind::Provenance), run(ScoreKind::Shadow))
    }

    /// Combine. With the default weights, provenance or shadow alone tops out at medium;
    /// they amplify real content risk.
    pub fn combine(&self, content: u32, provenance: u32, shadow: u32) -> u32 {
        let c = &self.combine;
        let prov_c = provenance * c.provenance_pct / 100;
        let shadow_c = shadow * c.shadow_pct / 100;
        let amp = if content >= c.amplify_min_content {
            ((provenance + shadow) * c.amplify_pct / 100).min(c.amplify_cap)
        } else {
            0
        };
        (content.max(prov_c).max(shadow_c) + amp).min(100)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn defaults() -> RuleSet {
        RuleSet::new(&ScoringConfig::default()).unwrap()
    }

    fn eval_with(rs: &RuleSet, ctx: &Context, name: &str, content: u32, parents: &[&ParentInfo]) -> (Scored, Scored) {
        let cfg = ProvenanceConfig::default();
        rs.evaluate(&Facts::new(&Subject {
            path: std::path::Path::new("/r/AGENTS.md"),
            ctx,
            cfg: &cfg,
            file_name: name,
            is_agent_config: false,
            always_apply: false,
            content,
            findings: &[],
            parents,
            pin_mismatch: false,
            changed: false,
            changes_7d: 0,
            new_findings: 0,
            appended: false,
            changed_entries: &[],
            author_changed: false,
            truncated: false,
            ml: None,
        }))
    }

    #[test]
    fn remote_matching_uses_host_and_whole_segments() {
        for (remote, pattern) in [
            ("https://github.com/acme/app.git", "github.com/acme"),
            ("git@github.com:acme/app.git", "github.com/acme"),
            ("ssh://git@github.com:22/acme/app", "https://github.com/acme/"),
            ("https://GitHub.com/Acme/App", "github.com/acme/app"),
            ("https://gitlab.internal.example/x/y", "gitlab.internal.example"),
        ] {
            assert!(remote_matches(remote, pattern), "{remote} ~ {pattern}");
        }
        for (remote, pattern) in [
            ("https://github.com/acme-evil/app", "github.com/acme"),
            ("https://evil.com/github.com/acme/app", "github.com/acme"),
            ("https://github.com.evil.io/acme/app", "github.com/acme"),
            ("https://github.com/acme", "github.com/acme/app"),
            // An `@` in the path is not userinfo: the host stays evil.com.
            ("https://evil.com/x@github.com/acme/repo.git", "github.com/acme"),
            ("ssh://evil.com/x@github.com/acme/repo.git", "github.com/acme"),
            // The authority also ends at `?` and `#`.
            ("https://evil.com?@github.com/acme/repo.git", "github.com/acme"),
            ("https://evil.com#@github.com/acme/repo.git", "github.com/acme"),
        ] {
            assert!(!remote_matches(remote, pattern), "{remote} !~ {pattern}");
        }
        assert_eq!(
            parse_remote("https://evil.com/x@github.com/acme/repo.git"),
            Some(("evil.com".into(), vec!["x@github.com".into(), "acme".into(), "repo".into()]))
        );
        assert_eq!(
            parse_remote("https://user:tok@github.com/acme/@team.git"),
            Some(("github.com".into(), vec!["acme".into(), "@team".into()]))
        );
        assert_eq!(
            parse_remote("ssh://git@github.com/acme/repo.git"),
            Some(("github.com".into(), vec!["acme".into(), "repo".into()]))
        );
        assert_eq!(
            parse_remote("git@github.com:acme/repo.git"),
            Some(("github.com".into(), vec!["acme".into(), "repo".into()]))
        );
        // Not host[/path]: substring, with a warning.
        assert!(remote_matches("https://github.com/acme/app", "acme"));
        assert_eq!(remote_warnings(["acme", "github.com/acme"], "entry").len(), 1);
    }

    #[test]
    fn last_commit_parsing() {
        let (author, hours) = parse_last_commit("Ada Lovelace <ada@example.com> 2000-01-01T00:00:00+00:00 abc1234").unwrap();
        assert_eq!(author, "Ada Lovelace <ada@example.com>");
        assert!(hours > 200_000);
        assert!(parse_last_commit("garbage").is_none());
    }

    #[test]
    fn global_files_count_only_new_findings() {
        let rs = defaults();
        let Some(home) = dirs::home_dir() else { return };
        let path = home.join(".claude").join("CLAUDE.md");
        let ctx = Context::default();
        let cfg = ProvenanceConfig::default();
        let eval = |changed: bool, new_findings: u32| {
            let (prov, _) = rs.evaluate(&Facts::new(&Subject {
                path: &path,
                ctx: &ctx,
                cfg: &cfg,
                file_name: "CLAUDE.md",
                is_agent_config: false,
                always_apply: false,
                content: 0,
                findings: &[],
                parents: &[],
                pin_mismatch: false,
                changed,
                changes_7d: 5,
                new_findings,
                appended: false,
                changed_entries: &[],
                author_changed: false,
                truncated: false,
                ml: None,
            }));
            prov.reasons.join(" | ")
        };
        let routine = eval(true, 0);
        assert!(!routine.contains("git repository") && !routine.contains("changed"), "{routine}");
        let tampered = eval(true, 2);
        assert!(tampered.contains("user-level agent file"), "{tampered}");
    }

    #[test]
    fn combine_rules() {
        let rs = defaults();
        assert_eq!(rs.combine(0, 0, 0), 0);
        assert_eq!(rs.combine(0, 60, 0), 30); // clean file in node_modules → low
        assert_eq!(rs.combine(70, 60, 0), 85); // malicious + bad provenance → critical
        assert_eq!(rs.combine(90, 100, 100), 100);
    }

    #[test]
    fn builtins_compile_and_facts_match_schema() {
        assert!(!builtin_rules().is_empty());
        defaults();
        let cfg = ProvenanceConfig::default();
        let f = Facts::new(&Subject {
            path: std::path::Path::new("/r/AGENTS.md"),
            ctx: &Context::default(),
            cfg: &cfg,
            file_name: "AGENTS.md",
            is_agent_config: false,
            always_apply: false,
            content: 0,
            findings: &[],
            parents: &[],
            pin_mismatch: false,
            changed: false,
            changes_7d: 0,
            new_findings: 0,
            appended: false,
            changed_entries: &[],
            author_changed: false,
            truncated: false,
            ml: None,
        });
        let names: Vec<&str> = FACTS.iter().map(|(n, _, _)| *n).collect();
        let mut keys: Vec<&str> = f.values.keys().copied().collect();
        let mut sorted = names.clone();
        sorted.sort();
        keys.sort();
        assert_eq!(keys, sorted, "Facts::new and FACTS are out of sync");
        for (n, t, _) in FACTS {
            let v = f.get(n).unwrap();
            assert_eq!(fact_type(n), Some(*t));
            assert!(
                matches!(
                    (t, v),
                    (Ty::Bool, Value::Bool(_)) | (Ty::Int, Value::Int(_)) | (Ty::Str, Value::Str(_))
                ),
                "{n}"
            );
        }
    }

    /// The IDs inside a rule condition's `finding(...)` calls, in order.
    fn finding_lists(when: &str) -> Vec<Vec<String>> {
        let re = regex::Regex::new(r#"finding\(([^)]*)\)"#).unwrap();
        re.captures_iter(when)
            .map(|c| c[1].split(',').map(|s| s.trim().trim_matches('"').to_string()).collect())
            .collect()
    }

    #[test]
    fn builtin_escalation_lists_agree() {
        let rules = builtin_rules();
        let when = |id: &str| rules.iter().find(|r| r.id == id).unwrap().when.clone();
        let shad003 = finding_lists(&when("SHAD003"));
        let shad006 = finding_lists(&when("SHAD006"));
        let prov015 = finding_lists(&when("PROV015"));
        assert_eq!(shad003.len(), 1);
        // SHAD006 = EX011 and not SHAD003's list, else both rules fire on one file (+75).
        assert_eq!(shad006, [vec!["EX011".to_string()], shad003[0].clone()]);
        assert_eq!(prov015, shad003);
    }

    #[test]
    fn builtin_rules_are_mapped_or_listed_as_no_technique() {
        for r in builtin_rules() {
            let listed = NO_TECHNIQUE.contains(&r.id.as_str());
            assert_eq!(r.atlas.is_empty(), listed, "{}: empty `atlas` iff on NO_TECHNIQUE", r.id);
            for id in &r.atlas {
                assert!(crate::atlas::is_known_technique(id), "{}: {id}", r.id);
            }
        }
        for id in NO_TECHNIQUE {
            assert!(builtin_rules().iter().any(|r| r.id == *id), "{id} is not a built-in rule");
        }
    }

    #[test]
    fn retired_techniques_load_with_a_warning() {
        let cfg: ScoringConfig = toml::from_str(
            "[[rules]]\nid = \"X1\"\natlas = [\"AML.T0057\"]\nscore = \"shadow\"\npoints = 1\nwhen = \"true\"\nreason = \"r\"\n",
        )
        .unwrap();
        assert!(RuleSet::new(&cfg).is_ok());
        assert_eq!(retired_citations(&cfg).len(), 1);
    }

    #[test]
    fn dependency_file() {
        let ctx = Context {
            git_root: Some(PathBuf::from("/r")),
            git_remote: Some("https://github.com/a/b".into()),
            git_tracked: Some(false),
            dependency_dir: Some("node_modules".into()),
            ..Default::default()
        };
        let (p, s) = eval_with(&defaults(), &ctx, "CLAUDE.md", 0, &[]);
        assert_eq!(p.score, 15);
        assert_eq!(
            p.reasons,
            ["+15 inside a dependency/vendor folder (node_modules) [PROV001] (ATLAS AML.T0010.001)"]
        );
        assert_eq!(s.score, 0);
    }

    #[test]
    fn shadowing_untrusted_file() {
        let ctx = Context {
            git_root: Some(PathBuf::from("/r")),
            git_remote: Some("x".into()),
            git_tracked: Some(false),
            ..Default::default()
        };
        let parent = ParentInfo {
            path: "/r/AGENTS.md".into(),
            content_score: 5,
            trusted: true,
        };
        let (_, s) = eval_with(&defaults(), &ctx, "AGENTS.md", 60, &[&parent]);
        assert_eq!(s.score, 55);
        assert_eq!(s.reasons[2], "+20 much riskier than its parent(s) (content 60 vs 5) [SHAD005]");
    }

    #[test]
    fn repeated_recent_content_changes_raise_provenance() {
        let rs = defaults();
        let cfg = ProvenanceConfig::default();
        let ctx = Context::default();
        let facts = Facts::new(&Subject {
            path: std::path::Path::new("/r/AGENTS.md"),
            ctx: &ctx,
            cfg: &cfg,
            file_name: "AGENTS.md",
            is_agent_config: false,
            always_apply: false,
            content: 0,
            findings: &[],
            parents: &[],
            pin_mismatch: false,
            changed: false,
            changes_7d: 3,
            new_findings: 0,
            appended: false,
            changed_entries: &[],
            author_changed: false,
            truncated: false,
            ml: None,
        });
        let (p, _) = rs.evaluate(&facts);
        assert!(p.reasons.iter().any(|r| r.contains("[PROV014]")));
    }

    #[test]
    fn config_overrides_disables_and_adds() {
        let cfg: ScoringConfig = toml::from_str(
            r#"
            disabled_rules = ["prov003"]
            [[rules]]
            id = "PROV001"
            score = "provenance"
            points = 50
            when = "in_dependency_dir"
            reason = "vendored"
            [[rules]]
            id = "LOCAL001"
            score = "provenance"
            points = -20
            when = "contains(remote, \"github.com/myorg/\")"
            reason = "our org"
            [[rules]]
            id = "SHAD003"
            score = "shadow"
            points = 1
            when = "false"
            reason = "override"
            "#,
        )
        .unwrap();
        let rs = RuleSet::new(&cfg).unwrap();
        let inherited = effective_rules(&cfg).unwrap().into_iter().find(|r| r.id == "SHAD003").unwrap();
        assert_eq!(inherited.atlas, ["AML.T0051.001"]);
        let ctx = Context {
            dependency_dir: Some("vendor".into()),
            git_remote: Some("https://GitHub.com/MyOrg/x".into()),
            ..Default::default()
        };
        let (p, _) = eval_with(&rs, &ctx, "AGENTS.md", 0, &[]);
        assert_eq!(
            p.reasons,
            ["+50 vendored [PROV001] (ATLAS AML.T0010.001)", "-20 our org [LOCAL001]"]
        );
        assert_eq!(p.score, 30);
    }

    #[test]
    fn config_errors_name_the_rule() {
        let bad = |toml_src: &str| {
            let cfg: ScoringConfig = toml::from_str(toml_src).unwrap();
            format!("{:#}", RuleSet::new(&cfg).err().unwrap())
        };
        let rule = |when: &str, reason: &str| {
            format!("[[rules]]\nid = \"X1\"\nscore = \"shadow\"\npoints = 5\nwhen = '{when}'\nreason = '{reason}'\n")
        };
        assert!(bad(&rule("in_gti", "r")).contains("X1: bad `when`: unknown name `in_gti`"));
        assert!(bad(&rule("in_git", "{nope}")).contains("unknown placeholder {nope}"));
        assert!(bad("disabled_rules = [\"PI001\"]").contains("analyzer.disabled_rules"));
    }
}
