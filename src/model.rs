//! Shared data types: findings, context, verdicts and the per-file report.

use serde::{Deserialize, Serialize};
use std::path::PathBuf;

use crate::config::Thresholds;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn from_score(score: u32, t: &Thresholds) -> Severity {
        if score >= t.critical {
            Severity::Critical
        } else if score >= t.high {
            Severity::High
        } else if score >= t.medium {
            Severity::Medium
        } else if score >= t.low {
            Severity::Low
        } else {
            Severity::Info
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Severity::Info => "info",
            Severity::Low => "low",
            Severity::Medium => "medium",
            Severity::High => "high",
            Severity::Critical => "critical",
        }
    }

    pub fn parse(s: &str) -> Option<Severity> {
        match s.trim().to_ascii_lowercase().as_str() {
            "info" | "none" | "clean" => Some(Severity::Info),
            "low" => Some(Severity::Low),
            "medium" | "med" => Some(Severity::Medium),
            "high" => Some(Severity::High),
            "critical" | "crit" => Some(Severity::Critical),
            _ => None,
        }
    }
}

impl std::str::FromStr for Severity {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Severity::parse(s).ok_or_else(|| format!("unknown severity '{s}' (info, low, medium, high, critical)"))
    }
}

impl std::fmt::Display for Severity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One deterministic rule hit.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    pub rule_id: String,
    /// MITRE ATLAS technique IDs associated with the finding; empty when no direct mapping applies.
    #[serde(default)]
    pub atlas: Vec<String>,
    pub title: String,
    pub category: String,
    /// Contribution to the static score (0-100).
    pub weight: u32,
    pub severity: Severity,
    pub line: Option<usize>,
    pub column: Option<usize>,
    /// The offending text, with invisible characters escaped as <U+XXXX>.
    pub excerpt: String,
    pub reason: String,
    /// Halved because it sits under a prohibition heading ("## Never do this"). Such hits still
    /// count toward attack chains; kept here because chains are rebuilt from findings alone.
    #[serde(skip)]
    pub halved_by_section: bool,
    /// How many more findings of this rule the file has that are not listed (at most 15 are
    /// listed per rule). Set on the last one listed; left out of JSON when 0.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub omitted: usize,
    /// What a baseline must know beyond the excerpt: a hash of the part that was cut off or
    /// hidden, and of the findings `omitted` counts (`=` and the final hash once a report hides
    /// secrets in the excerpt). Empty when the excerpt says it all.
    #[serde(skip)]
    pub evidence: String,
    /// The imported, linked or run file the finding is in, when it isn't the reported file
    /// itself. A skill is scored by the worst of its files.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
}

fn is_zero(n: &usize) -> bool {
    *n == 0
}

/// Provenance signals gathered by the context enricher.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Context {
    pub git_root: Option<PathBuf>,
    pub git_remote: Option<String>,
    /// You marked this repository as trusted (`doubleagent allow repo`). Only then do its
    /// committed baseline and "committed, so reviewed" count. Left out of JSON when false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub repo_trusted: bool,
    /// None = not in a git repo, or git unavailable.
    pub git_tracked: Option<bool>,
    /// Tracked, but differs from the last commit (edited, or staged and never committed).
    /// None when untracked, outside git, or only part of the file was read.
    #[serde(default)]
    pub git_dirty: Option<bool>,
    pub last_commit: Option<String>,
    /// Marked by the OS as downloaded from the internet: the source URL (query dropped),
    /// or a note in parentheses when the mark records none.
    #[serde(default)]
    pub downloaded_from: Option<String>,
    pub dependency_dir: Option<String>,
    pub location_hint: Option<String>,
    pub symlink_target: Option<PathBuf>,
    /// Set when the file is an entry inside this archive (`scan.archives`); `path` is then virtual.
    #[serde(default)]
    pub archive: Option<PathBuf>,
    pub world_writable: bool,
    pub recently_modified: bool,
    /// Instruction files in ancestor folders that this file overrides (nearest first).
    pub parents: Vec<PathBuf>,
    /// Instruction files in the same folder (e.g. AGENTS.md next to AGENTS.override.md).
    pub siblings: Vec<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Scores {
    /// Static analyzer score.
    pub content: u32,
    pub provenance: u32,
    pub shadow: u32,
    pub final_score: u32,
}

/// Per-line ML heat score inside the highest-risk region of a file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MlLineHeat {
    /// 1-based line number.
    pub line: usize,
    /// Line-level threat heat in 0-100.
    pub score: u32,
    /// Single-line escaped text excerpt (omitted when empty or not quotable).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub text: String,
}

/// Local ML classifier assessment (Tier 1A). Omitted from JSON when ML is disabled or skipped.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MlAssessment {
    pub model_id: String,
    /// Calibrated threat probability scaled to 0-100.
    pub score: u32,
    /// Distance from decision boundary scaled to 0-100.
    pub confidence: u32,
    /// benign / uncertain / suspicious / malicious
    pub label: String,
    /// Signed change applied to `scores.content` (+boost, -dampen, 0 = none).
    pub adjustment: i32,
    /// 1-based inclusive line range of the highest-scoring chunk, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub top_lines: Option<(usize, usize)>,
    /// Per-line heat scores for the highest-scoring region (omitted when empty).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub line_heat: Vec<MlLineHeat>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Report {
    pub path: PathBuf,
    pub sha256: String,
    /// The file's hash combined with those of the files it imports or runs; what change
    /// detection, history and pins compare. Absent when it equals `sha256` (no references).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_sha256: Option<String>,
    pub size: u64,
    pub truncated: bool,
    pub scanned_at: String,
    pub severity: Severity,
    pub scores: Scores,
    pub findings: Vec<Finding>,
    pub provenance_reasons: Vec<String>,
    pub shadow_reasons: Vec<String>,
    pub context: Context,
    /// allowed / pinned / pin-mismatch / quarantined
    pub disposition: Option<String>,
    /// Hidden from default output by an allow rule or hash pin.
    pub suppressed: bool,
    pub changed_since_last_scan: bool,
    pub actions: Vec<String>,
    /// SHA-256 identifying the user rule files (`rules.d`, `analyzer.rule_dirs`) the file was
    /// analyzed with. Absent when no user rules were loaded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_pack_hash: Option<String>,
    /// Findings left out because the repository's baseline accepts them. Left out of JSON when 0.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub accepted: usize,
    /// The file didn't change, but a newer scanner rates it higher: nothing is done to it until
    /// you quarantine or pin it. Left out of JSON when false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub needs_review: bool,
    /// Local ML classifier assessment, when enabled and run on this file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ml: Option<MlAssessment>,
}

impl Report {
    /// The hash change detection compares: `effective_sha256`, or `sha256` without references.
    pub fn effective(&self) -> &str {
        self.effective_sha256.as_deref().unwrap_or(&self.sha256)
    }
}
