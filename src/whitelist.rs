//! What the allow rules cover, for the Whitelist page and `allow list`.

use std::path::{Path, PathBuf};

use anyhow::Result;

use crate::config::Config;
use crate::model::Report;
use crate::scanner::{glob_set, slash_path};
use crate::score::remote_matches;
use crate::store::{AllowRule, Store};

/// Whether a pinned file is still the one that was pinned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Current,
    /// The file, or one it imports or runs, changed: the pin no longer covers it.
    Changed,
    Missing,
    /// No scan has rated the file, so what it imports or runs isn't known.
    Unscanned,
}

impl State {
    pub fn label(self) -> &'static str {
        match self {
            State::Current => "unchanged",
            State::Changed => "changed since",
            State::Missing => "missing",
            State::Unscanned => "not scanned yet",
        }
    }
}

pub fn same_path(pattern: &str, path: &Path) -> bool {
    let p = path.to_string_lossy();
    pattern == p || (cfg!(windows) && pattern.eq_ignore_ascii_case(&p))
}

/// The pin on `path`. The newest: an older version could leave one behind under another spelling.
pub fn pin_for<'a>(rules: &'a [AllowRule], path: &Path) -> Option<&'a AllowRule> {
    rules.iter().rev().find(|r| r.kind == "pin" && same_path(&r.pattern, path))
}

/// The path or remote rule that hid this report when it was rated.
pub fn rule_id(report: &Report) -> Option<i64> {
    let text = report.disposition.as_deref().filter(|_| report.suppressed)?;
    text.strip_prefix("allowed by ")?.rsplit_once('#')?.1.parse().ok()
}

/// Bring stored reports in line with the rules as they are now: a rule added or removed since
/// they were rated counts at once, not only after the next scan.
pub fn apply(rules: &[AllowRule], reports: &mut [Report]) {
    let globs: Vec<_> = rules
        .iter()
        .filter(|r| r.kind == "path")
        .filter_map(|r| Some((r.id, glob_set(std::slice::from_ref(&r.pattern)).ok()?)))
        .collect();
    // A removed rule's number can go to a new one, so the number alone proves nothing.
    let still_hidden = |r: &Report| {
        let Some(rule) = rule_id(r).and_then(|id| rules.iter().find(|rule| rule.id == id)) else {
            return false;
        };
        match rule.kind.as_str() {
            "path" => globs.iter().any(|(id, g)| *id == rule.id && g.is_match(slash_path(&r.path))),
            "remote" => r.context.git_remote.as_deref().is_some_and(|m| remote_matches(m, &rule.pattern)),
            _ => false,
        }
    };
    for r in reports {
        if pin_for(rules, &r.path).is_some_and(|pin| pin.sha256.as_deref() == Some(r.effective())) {
            r.suppressed = true;
            r.needs_review = false;
            r.disposition = Some("pinned".into());
        } else if r.suppressed && !still_hidden(r) {
            r.suppressed = false;
            r.disposition = None;
        }
    }
}

/// The state of a pin, from the file as it is on disk now.
pub fn state(pin: &AllowRule, store: &Store, cfg: &Config) -> Result<State> {
    let path = PathBuf::from(&pin.pattern);
    if let Err(e) = std::fs::symlink_metadata(&path) {
        if e.kind() == std::io::ErrorKind::NotFound {
            return Ok(State::Missing);
        }
    }
    let now = crate::engine::hash_now(store, &cfg.scan, &path)?;
    Ok(if now.is_some() && now == pin.sha256 {
        State::Current
    } else if store.get_file(&path)?.is_none() {
        State::Unscanned
    } else {
        State::Changed
    })
}
