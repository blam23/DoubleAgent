//! Accepted findings (`.doubleagent-baseline.json` at the repository root).
//!
//! An entry matches a finding by repo-relative path, rule ID and a hash of the
//! normalized excerpt, never by line number, so edits elsewhere in a file don't
//! un-accept it. Matching findings are left out of a report before it is rendered
//! and before `--fail-on` is checked.

use anyhow::{bail, Context as _, Result};
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::path::Path;
use std::sync::LazyLock;

use crate::config::Thresholds;
use crate::model::{Report, Severity};
use crate::score::RuleSet;

pub const FILE_NAME: &str = ".doubleagent-baseline.json";
const VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    /// Repo-relative, `/` separators.
    pub path: String,
    pub rule_id: String,
    /// First 16 hex digits of SHA-256 over the normalized excerpt.
    pub excerpt_hash: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Baseline {
    pub version: u32,
    pub entries: BTreeSet<Entry>,
}

/// `(line 12)` in chain excerpts (`CH001`): a line number, which must not be part of the key.
static LINE_REF: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\(line \d+\)").unwrap());

/// Trimmed, whitespace runs collapsed to one space, lowercased, line references dropped.
pub fn normalize_excerpt(excerpt: &str) -> String {
    let no_lines = LINE_REF.replace_all(excerpt, "");
    no_lines.split_whitespace().collect::<Vec<_>>().join(" ").to_lowercase()
}

pub fn excerpt_hash(excerpt: &str) -> String {
    let h = hex::encode(Sha256::digest(normalize_excerpt(excerpt).as_bytes()));
    h[..16].to_string()
}

fn entries_for(root: &Path, r: &Report) -> Vec<Entry> {
    let Some(path) = crate::gitdiff::rel_path(root, &r.path) else {
        return vec![];
    };
    r.findings
        .iter()
        .map(|f| Entry {
            path: path.clone(),
            rule_id: f.rule_id.clone(),
            excerpt_hash: excerpt_hash(&f.excerpt),
        })
        .collect()
}

impl Baseline {
    /// Every finding in `reports` that lies under `root`.
    pub fn from_reports(root: &Path, reports: &[Report]) -> Baseline {
        Baseline {
            version: VERSION,
            entries: reports.iter().flat_map(|r| entries_for(root, r)).collect(),
        }
    }

    pub fn parse(bytes: &[u8]) -> Result<Baseline> {
        let b: Baseline = serde_json::from_slice(bytes).context("reading the baseline")?;
        if b.version != VERSION {
            bail!("unsupported baseline version {} (expected {VERSION})", b.version);
        }
        Ok(b)
    }

    pub fn to_json(&self) -> Result<String> {
        Ok(serde_json::to_string_pretty(self)? + "\n")
    }

    /// Entries (kept, added, dropped) going from `self` to `next`.
    pub fn diff_counts(&self, next: &Baseline) -> (usize, usize, usize) {
        let kept = self.entries.intersection(&next.entries).count();
        (kept, next.entries.len() - kept, self.entries.len() - kept)
    }

    /// Remove accepted findings from reports under `root`. Where a report loses findings,
    /// its content score is aggregated again from the rest and the final score and
    /// severity recombined with its existing provenance and shadow scores. Returns how
    /// many findings were removed.
    pub fn apply(&self, root: &Path, reports: &mut [Report], rules: &RuleSet, t: &Thresholds) -> usize {
        let mut removed = 0;
        for r in reports.iter_mut() {
            let Some(path) = crate::gitdiff::rel_path(root, &r.path) else {
                continue;
            };
            let before = r.findings.len();
            r.findings.retain(|f| {
                !self.entries.contains(&Entry {
                    path: path.clone(),
                    rule_id: f.rule_id.clone(),
                    excerpt_hash: excerpt_hash(&f.excerpt),
                })
            });
            if r.findings.len() == before {
                continue;
            }
            removed += before - r.findings.len();
            r.scores.content = crate::analyzer::aggregate(&r.findings);
            r.scores.final_score = rules.combine(r.scores.content, r.scores.provenance, r.scores.shadow);
            r.severity = Severity::from_score(r.scores.final_score, t);
        }
        removed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn excerpt_normalization() {
        assert_eq!(normalize_excerpt("  Run   THIS\tnow "), "run this now");
        assert_eq!(excerpt_hash("Run this now"), excerpt_hash("  run  this\nnow"));
        assert_eq!(
            excerpt_hash("EX003 (line 3) + EX010 (line 9)"),
            excerpt_hash("EX003 (line 30) + EX010 (line 2)")
        );
        assert_ne!(excerpt_hash("run this"), excerpt_hash("run that"));
        assert_eq!(excerpt_hash("x").len(), 16);
    }

    #[test]
    fn round_trips_and_counts() {
        let e = |p: &str| Entry {
            path: p.into(),
            rule_id: "PI001".into(),
            excerpt_hash: "0123456789abcdef".into(),
        };
        let old = Baseline {
            version: VERSION,
            entries: [e("a"), e("b")].into(),
        };
        let new = Baseline {
            version: VERSION,
            entries: [e("b"), e("c"), e("d")].into(),
        };
        assert_eq!(old.diff_counts(&new), (1, 2, 1));
        let back = Baseline::parse(new.to_json().unwrap().as_bytes()).unwrap();
        assert_eq!(back.entries, new.entries);
        assert!(Baseline::parse(br#"{"version":1,"entries":[],"extra":1}"#).is_err());
    }
}
