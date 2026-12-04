//! MITRE ATLAS technique IDs used by the built-in rule crosswalk.

pub const VERSION: &str = "2026.11";

const TECHNIQUES: &[&str] = &[
    "AML.T0010.001",
    "AML.T0010.005",
    "AML.T0011.001",
    "AML.T0025",
    "AML.T0050",
    "AML.T0051.001",
    "AML.T0054",
    "AML.T0055",
    "AML.T0068",
    "AML.T0072",
    "AML.T0073",
    "AML.T0074",
    "AML.T0077",
    "AML.T0080",
    "AML.T0080.000",
    "AML.T0081",
    "AML.T0083",
    "AML.T0086",
    "AML.T0098",
    "AML.T0101",
    "AML.T0123",
    "AML.T0127",
    "AML.T0136",
    "AML.T0142",
];

/// Techniques removed upstream. User rules that cite one still load, with a warning.
const RETIRED: &[(&str, &str)] = &[("AML.T0057", "LLM Data Leakage, removed in ATLAS 2026.10")];

pub fn is_known_technique(id: &str) -> bool {
    TECHNIQUES.contains(&id)
}

/// Why a retired technique ID is no longer current, if `id` is one.
pub fn retired(id: &str) -> Option<&'static str> {
    RETIRED.iter().find(|(r, _)| *r == id).map(|(_, why)| *why)
}

/// Every current technique ID.
pub fn techniques() -> &'static [&'static str] {
    TECHNIQUES
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn technique_ids_are_well_formed_and_current() {
        let re = regex::Regex::new(r"^AML\.T\d{4}(\.\d{3})?$").unwrap();
        for id in TECHNIQUES {
            assert!(re.is_match(id), "{id}");
            assert!(retired(id).is_none(), "{id} is both current and retired");
        }
        let mut sorted = TECHNIQUES.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), TECHNIQUES.len(), "duplicate technique ID");
    }
}
