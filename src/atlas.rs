//! MITRE ATLAS technique IDs and names, for the rule crosswalk and user rules.

use std::sync::LazyLock;

pub const VERSION: &str = "2026.12";

/// Every technique in that release, one `ID name` per line.
const LIST: &str = include_str!("rules/atlas-techniques.txt");

static TECHNIQUES: LazyLock<Vec<(&'static str, &'static str)>> = LazyLock::new(|| {
    LIST.lines()
        .filter(|l| !l.starts_with('#'))
        .filter_map(|l| l.trim().split_once(' '))
        .collect()
});

/// Techniques removed upstream. User rules that cite one still load, with a warning.
const RETIRED: &[(&str, &str)] = &[
    (
        "AML.T0051.002",
        "LLM Prompt Injection: Triggered, replaced by AML.T0157 in ATLAS 2026.12",
    ),
    ("AML.T0057", "LLM Data Leakage, removed in ATLAS 2026.10"),
];

pub fn is_known_technique(id: &str) -> bool {
    TECHNIQUES.iter().any(|(t, _)| *t == id)
}

/// Why a retired technique ID is no longer current, if `id` is one.
pub fn retired(id: &str) -> Option<&'static str> {
    RETIRED.iter().find(|(r, _)| *r == id).map(|(_, why)| *why)
}

/// The official name of a technique (a sub-technique's own name, without its parent's).
pub fn name(id: &str) -> Option<&'static str> {
    TECHNIQUES.iter().find(|(t, _)| *t == id).map(|(_, n)| *n)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn technique_ids_are_well_formed_and_current() {
        let re = regex::Regex::new(r"^AML\.T\d{4}(\.\d{3})?$").unwrap();
        for (id, _) in TECHNIQUES.iter() {
            assert!(re.is_match(id), "{id}");
            assert!(retired(id).is_none(), "{id} is both current and retired");
        }
        let mut sorted: Vec<&str> = TECHNIQUES.iter().map(|(t, _)| *t).collect();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), TECHNIQUES.len(), "duplicate technique ID");
        assert_eq!(sorted.len(), 240, "ATLAS 2026.12 has 240 techniques and sub-techniques");
    }

    /// Each row of the crosswalk document names its technique as ATLAS does.
    #[test]
    fn mapping_doc_uses_official_names() {
        let doc = include_str!("../docs/atlas-mapping.md");
        let mut rows = 0;
        for l in doc.lines().filter(|l| l.starts_with("| `AML.")) {
            let mut cells = l.split('|').map(str::trim).skip(1);
            let id = cells.next().unwrap().trim_matches('`');
            let own = name(id).unwrap_or_else(|| panic!("{id} is not in ATLAS"));
            let want = match id.rsplit_once('.').filter(|_| id.matches('.').count() == 2) {
                Some((parent, _)) => format!("{}: {own}", name(parent).unwrap()),
                None => own.to_string(),
            };
            assert_eq!(cells.next().unwrap(), want, "{id}");
            rows += 1;
        }
        assert!(rows > 20);
    }
}
