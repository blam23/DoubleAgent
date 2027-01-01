//! Sorting and time filtering for the Verdicts and Quarantine lists.

use jiff::{SignedDuration, Timestamp};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SortBy {
    /// Highest score first.
    #[default]
    Risk,
    Newest,
    Oldest,
    Name,
}

impl SortBy {
    pub const ALL: [SortBy; 4] = [SortBy::Risk, SortBy::Newest, SortBy::Oldest, SortBy::Name];

    pub fn label(self) -> &'static str {
        match self {
            SortBy::Risk => "Highest risk",
            SortBy::Newest => "Newest first",
            SortBy::Oldest => "Oldest first",
            SortBy::Name => "Name",
        }
    }
}

/// How far back the list reaches.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Window {
    #[default]
    All,
    TenMinutes,
    Hour,
    Day,
    Week,
    Month,
}

impl Window {
    pub const ALL: [Window; 6] = [
        Window::All,
        Window::TenMinutes,
        Window::Hour,
        Window::Day,
        Window::Week,
        Window::Month,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Window::All => "All time",
            Window::TenMinutes => "Last 10 minutes",
            Window::Hour => "Last hour",
            Window::Day => "Last 24 hours",
            Window::Week => "Last 7 days",
            Window::Month => "Last 30 days",
        }
    }

    /// The phrase used in "Nothing … in the last hour".
    pub fn phrase(self) -> &'static str {
        match self {
            Window::All => "",
            Window::TenMinutes => "in the last 10 minutes",
            Window::Hour => "in the last hour",
            Window::Day => "in the last 24 hours",
            Window::Week => "in the last 7 days",
            Window::Month => "in the last 30 days",
        }
    }

    fn span(self) -> Option<SignedDuration> {
        match self {
            Window::All => None,
            Window::TenMinutes => Some(SignedDuration::from_mins(10)),
            Window::Hour => Some(SignedDuration::from_hours(1)),
            Window::Day => Some(SignedDuration::from_hours(24)),
            Window::Week => Some(SignedDuration::from_hours(7 * 24)),
            Window::Month => Some(SignedDuration::from_hours(30 * 24)),
        }
    }

    /// Whether an RFC 3339 timestamp falls inside the window. Unreadable timestamps only
    /// show under "All time".
    pub fn contains(self, ts: &str, now: Timestamp) -> bool {
        match self.span() {
            None => true,
            Some(span) => parse(ts).is_some_and(|t| now.duration_since(t) <= span),
        }
    }
}

/// Sort and time filter for one list.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ListView {
    pub sort: SortBy,
    pub window: Window,
}

/// What a list entry offers for sorting and filtering.
pub struct Entry<'a> {
    pub ts: &'a str,
    pub score: u32,
    pub name: &'a str,
    pub path: &'a str,
}

fn parse(ts: &str) -> Option<Timestamp> {
    ts.parse().ok()
}

impl ListView {
    /// Indices of the entries to show, in display order.
    pub fn apply<'a>(&self, entries: impl IntoIterator<Item = Entry<'a>>, now: Timestamp) -> Vec<usize> {
        let mut shown: Vec<(usize, Entry<'a>)> = entries
            .into_iter()
            .enumerate()
            .filter(|(_, e)| self.window.contains(e.ts, now))
            .collect();
        let by_path = |a: &Entry, b: &Entry| a.path.cmp(b.path);
        let time = |e: &Entry| parse(e.ts);
        shown.sort_by(|(_, a), (_, b)| match self.sort {
            SortBy::Risk => b.score.cmp(&a.score).then_with(|| by_path(a, b)),
            SortBy::Newest => time(b).cmp(&time(a)).then_with(|| by_path(a, b)),
            // Entries without a readable time go last either way.
            SortBy::Oldest => match (time(a), time(b)) {
                (Some(x), Some(y)) => x.cmp(&y),
                (a_time, b_time) => b_time.is_some().cmp(&a_time.is_some()),
            }
            .then_with(|| by_path(a, b)),
            SortBy::Name => a.name.to_lowercase().cmp(&b.name.to_lowercase()).then_with(|| by_path(a, b)),
        });
        shown.into_iter().map(|(index, _)| index).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry<'a>(ts: &'a str, score: u32, name: &'a str) -> Entry<'a> {
        Entry {
            ts,
            score,
            name,
            path: name,
        }
    }

    #[test]
    fn filters_by_window_and_sorts() {
        let now = parse("2026-12-06T12:00:00Z").unwrap();
        let entries = || {
            [
                entry("2026-12-06T11:55:00Z", 30, "b.md"),
                entry("2026-12-06T11:00:00Z", 80, "a.md"),
                entry("2026-11-01T12:00:00Z", 50, "C.md"),
                entry("not a time", 90, "d.md"),
            ]
        };
        let view = |sort, window| ListView { sort, window }.apply(entries(), now);
        assert_eq!(view(SortBy::Risk, Window::All), [3, 1, 2, 0]);
        assert_eq!(view(SortBy::Risk, Window::TenMinutes), [0]);
        assert_eq!(view(SortBy::Risk, Window::Hour), [1, 0]);
        assert_eq!(view(SortBy::Newest, Window::Month), [0, 1]);
        assert_eq!(view(SortBy::Oldest, Window::All), [2, 1, 0, 3]);
        assert_eq!(view(SortBy::Newest, Window::All), [0, 1, 2, 3]);
        assert_eq!(view(SortBy::Name, Window::All), [1, 0, 2, 3]);
    }
}
