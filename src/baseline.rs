//! Accepted findings (`.doubleagent-baseline.json` at the repository root).
//!
//! An entry matches a finding by repo-relative path, rule ID and a hash of the
//! normalized excerpt, never by line number, so edits elsewhere in a file don't
//! un-accept it. Matching findings are left out before a file is scored, so they
//! affect neither its severity, actions, stored verdict and outputs, nor `--fail-on`.

use anyhow::{bail, Context as _, Result};
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::path::Path;
use std::sync::LazyLock;

use crate::model::{Finding, Report};

pub const FILE_NAME: &str = ".doubleagent-baseline.json";
const VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Entry {
    /// Repo-relative, `/` separators.
    pub path: String,
    pub rule_id: String,
    /// First 16 hex digits of SHA-256 over the normalized excerpt, and over what it leaves out
    /// (see `finding_hash`).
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

/// `excerpt_hash` of a finding, with what its excerpt leaves out (`Finding::evidence`).
pub fn finding_hash(f: &Finding) -> String {
    if let Some(hash) = f.evidence.strip_prefix('=') {
        // Taken before a secret in the excerpt was hidden.
        hash.to_string()
    } else if f.evidence.is_empty() {
        excerpt_hash(&f.excerpt)
    } else {
        excerpt_hash(&format!("{} {}", f.excerpt, f.evidence))
    }
}

/// The baseline file of `root` as bytes; None when there is none. Never read through a link,
/// which could lead anywhere, and only up to a size no baseline reaches.
pub fn read_file(root: &Path) -> Result<Option<Vec<u8>>> {
    use std::io::Read;
    const MAX: u64 = 32 * 1024 * 1024;
    let file = root.join(FILE_NAME);
    let Ok(meta) = std::fs::symlink_metadata(&file) else {
        return Ok(None);
    };
    if !meta.is_file() {
        bail!("{} is not a regular file", file.display());
    }
    let mut bytes = Vec::new();
    std::fs::File::open(&file)
        .and_then(|f| f.take(MAX + 1).read_to_end(&mut bytes))
        .with_context(|| format!("reading {}", file.display()))?;
    if bytes.len() as u64 > MAX {
        bail!("{} is larger than {} MB", file.display(), MAX >> 20);
    }
    Ok(Some(bytes))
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
            excerpt_hash: finding_hash(f),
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

    /// Remove the findings this baseline accepts from `findings` of the file at `path`, if
    /// it lies under `root`. Returns how many were removed. The engine calls this before
    /// scoring, so accepted findings take no part in severity, actions or stored verdicts.
    pub fn accept(&self, root: &Path, path: &Path, findings: &mut Vec<Finding>) -> usize {
        if self.entries.is_empty() {
            return 0;
        }
        let Some(path) = crate::gitdiff::rel_path(root, path) else {
            return 0;
        };
        let before = findings.len();
        findings.retain(|f| {
            !self.entries.contains(&Entry {
                path: path.clone(),
                rule_id: f.rule_id.clone(),
                excerpt_hash: finding_hash(f),
            })
        });
        before - findings.len()
    }

    /// A short fingerprint of the entries for the file at `path` under `root`; "" when
    /// there are none. Changes whenever an entry for that file is added or removed.
    pub fn key_for(&self, root: &Path, path: &Path) -> String {
        let Some(rel) = crate::gitdiff::rel_path(root, path) else {
            return String::new();
        };
        let from = Entry {
            path: rel.clone(),
            rule_id: String::new(),
            excerpt_hash: String::new(),
        };
        let mut h = Sha256::new();
        let mut any = false;
        for e in self.entries.range(from..).take_while(|e| e.path == rel) {
            any = true;
            h.update(e.rule_id.as_bytes());
            h.update([0]);
            h.update(e.excerpt_hash.as_bytes());
            h.update([0]);
        }
        if any {
            hex::encode(h.finalize())[..16].to_string()
        } else {
            String::new()
        }
    }
}

/// The baseline of the repository at `root`. It counts only when it is committed and
/// unchanged since HEAD: an edited or untracked one could accept findings nobody reviewed.
/// `Ok(None)` when there is none; `Err` (a warning to show) when it is ignored.
pub fn committed(root: &Path) -> std::result::Result<Option<Baseline>, String> {
    let file = root.join(FILE_NAME);
    let Some(bytes) = read_file(root).map_err(|e| format!("{e:#}; ignoring it"))? else {
        return Ok(None);
    };
    if !crate::gitdiff::available() || !crate::gitdiff::same_as_head(root, FILE_NAME, &bytes) {
        return Err(format!(
            "{} is not committed or differs from HEAD; ignoring it (commit it to use it)",
            file.display()
        ));
    }
    Baseline::parse(&bytes)
        .map(Some)
        .map_err(|e| format!("{}: {e:#}; ignoring it", file.display()))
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
