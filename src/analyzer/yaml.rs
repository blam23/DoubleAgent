//! Settings files in YAML, read into the same JSON tree as the other formats.

use std::fmt;

use serde::de::{Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};
use serde_saphyr::options::{DuplicateKeyPolicy, MergeKeyPolicy, NonFiniteFloatPolicy};

/// Above what a file of `scan.max_file_size` (4 MiB) can hold, so padding can't push a file past
/// the limit and out of analysis. Aliases have a lower limit of their own (`AliasLimits`).
const MAX_NODES: usize = 10_000_000;
const MAX_DEPTH: usize = 128;
/// The parser recurses, and `MAX_DEPTH` levels take up to 4 MiB in a debug build: more than the
/// main thread has on Windows. Overflowing would end the whole scan.
const STACK: usize = 16 * 1024 * 1024;

pub(super) fn parse(raw: &str) -> Result<Value, String> {
    std::thread::scope(|s| {
        let parser = std::thread::Builder::new().stack_size(STACK).spawn_scoped(s, || parse_here(raw));
        parser
            .map_err(|e| format!("starting the YAML parser: {e}"))?
            .join()
            .unwrap_or_else(|_| Err("the YAML parser failed".into()))
    })
}

fn parse_here(raw: &str) -> Result<Value, String> {
    let options = serde_saphyr::options! {
        budget: serde_saphyr::budget! {
            max_events: MAX_NODES,
            max_nodes: MAX_NODES,
            max_depth: MAX_DEPTH,
        },
        duplicate_keys: DuplicateKeyPolicy::Error,
        merge_keys: MergeKeyPolicy::AsOrdinary,
        // YAML 1.2, as in GitHub workflows: `on` and `yes` are text.
        strict_booleans: true,
        non_finite_float_policy: NonFiniteFloatPolicy::PassThrough,
        ignore_binary_tag_for_string: true,
        bom_inside_document_as_content: true,
        // The message goes into a finding, which must not quote the file.
        with_snippet: false,
    };
    serde_saphyr::from_str_with_options::<Node>(raw, options)
        .map(|n| n.0)
        .map_err(|e| e.to_string())
}

struct Node(Value);

impl<'de> Deserialize<'de> for Node {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(Tree).map(Node)
    }
}

struct Tree;

impl<'de> Visitor<'de> for Tree {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a YAML value")
    }

    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_none<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_some<D: Deserializer<'de>>(self, d: D) -> Result<Value, D::Error> {
        d.deserialize_any(Tree)
    }

    fn visit_bool<E>(self, v: bool) -> Result<Value, E> {
        Ok(v.into())
    }

    fn visit_i64<E>(self, v: i64) -> Result<Value, E> {
        Ok(v.into())
    }

    fn visit_u64<E>(self, v: u64) -> Result<Value, E> {
        Ok(v.into())
    }

    fn visit_f64<E>(self, v: f64) -> Result<Value, E> {
        Ok(v.into())
    }

    fn visit_str<E>(self, v: &str) -> Result<Value, E> {
        Ok(v.into())
    }

    fn visit_string<E>(self, v: String) -> Result<Value, E> {
        Ok(v.into())
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut out = Vec::new();
        while let Some(Node(v)) = seq.next_element()? {
            out.push(v);
        }
        Ok(Value::Array(out))
    }

    /// YAML allows keys of any type; they become text here.
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let mut out = Map::new();
        while let Some((Node(k), Node(v))) = map.next_entry()? {
            if let Some(k) = super::agentconfig::scalar(&k) {
                out.insert(k, v);
            }
        }
        Ok(Value::Object(out))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn values_follow_yaml_1_2() {
        for (yaml, want) in [
            (
                "on: push\na: yes\nb: True\nc: ~\nd:",
                json!({"on": "push", "a": "yes", "b": true, "c": null, "d": null}),
            ),
            ("1: a\ntrue: b\n1.5: c", json!({"1": "a", "true": "b", "1.5": "c"})),
            ("? [a, b]\n: 1\nc: 2", json!({"c": 2})),
            (
                "a: 0x1F\nb: 1.10\nc: 2026-01-01\nd: .inf",
                json!({"a": 31, "b": 1.1, "c": "2026-01-01", "d": null}),
            ),
            (
                "a: !custom x\nb: !custom {c: 1}\nc: !!binary aGk=",
                json!({"a": "x", "b": {"c": 1}, "c": "aGk="}),
            ),
            (
                "a: &x {run: one}\nb: *x\nc:\n  <<: *x",
                json!({"a": {"run": "one"}, "b": {"run": "one"}, "c": {"<<": {"run": "one"}}}),
            ),
            ("run: |\n  one\n  two\n", json!({"run": "one\ntwo\n"})),
            ("a: \u{FEFF}x", json!({"a": "\u{FEFF}x"})),
            ("", Value::Null),
        ] {
            assert_eq!(parse(yaml).unwrap(), want, "{yaml:?}");
        }
    }

    #[test]
    fn invalid_files_are_errors_that_do_not_quote_them() {
        for yaml in ["a: 1\na: 2", "a: *missing", "a: 1\n---\nb: 2", "a:\n\tb: 1", "a: [s3cret-value"] {
            let e = parse(yaml).unwrap_err();
            assert!(!e.contains("s3cret-value") && !e.contains('\n'), "{e}");
        }
    }

    #[test]
    fn padding_does_not_exceed_the_limits() {
        // A node takes at least a byte, so a whole file fits.
        assert!(MAX_NODES as u64 > 2 * crate::config::Config::default().scan.max_file_size);
        // Past the parser's own default of a million.
        let yaml = format!("[{}a]", "a,".repeat(1_000_001));
        assert_eq!(parse(&yaml).unwrap().as_array().unwrap().len(), 1_000_002);
    }

    #[test]
    fn nesting_and_alias_expansion_are_limited() {
        let nested = |n: usize| format!("{}1{}", "[".repeat(n), "]".repeat(n));
        let indented = |n: usize| (0..n).map(|i| format!("{}a:\n", " ".repeat(i))).collect::<String>();
        for yaml in [nested(MAX_DEPTH - 1), indented(MAX_DEPTH - 1)] {
            assert!(parse(&yaml).is_ok());
        }
        // Each alias adds 60 levels to the one before it.
        let mut chain = String::from("a0: &a0 1\n");
        for i in 1..20 {
            chain += &format!("a{i}: &a{i} {}*a{}{}\n", "[".repeat(60), i - 1, " ]".repeat(60));
        }
        for yaml in [nested(200), nested(10_000), indented(1000), chain] {
            assert!(parse(&yaml).is_err());
        }
        let mut bomb = String::from("a0: &a0 [x,x,x,x,x,x,x,x,x]\n");
        for i in 1..10 {
            bomb += &format!("a{i}: &a{i} [{}]\n", vec![format!("*a{}", i - 1); 9].join(","));
        }
        assert!(parse(&bomb).is_err());
    }
}
