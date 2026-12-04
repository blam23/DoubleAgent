//! User line rules: `.toml` files in `rules.d` folders and `analyzer.rule_dirs`. Add-only:
//! every ID starts with `USR`, and nothing here can change or switch off a built-in rule.

use anyhow::{bail, Context, Result};
use regex::{Regex, RegexBuilder};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::PathBuf;
use std::sync::LazyLock;

use super::{load_rules, RuleDef, BUILTIN};

static ID_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^USR[A-Z0-9_-]+$").unwrap());

/// A folder of rule files. A missing `required` folder (one named in `rule_dirs`) is an
/// error; the default `rules.d` may simply not exist.
#[derive(Debug, Clone)]
pub struct RuleDir {
    pub path: PathBuf,
    pub required: bool,
}

#[derive(Debug, Clone)]
pub struct UserRuleFile {
    pub path: PathBuf,
    /// SHA-256 of the file's bytes.
    pub sha256: String,
    pub(super) rules: Vec<RuleDef>,
}

impl UserRuleFile {
    pub fn rule_ids(&self) -> impl Iterator<Item = &str> {
        self.rules.iter().map(|r| r.id.as_str())
    }
}

/// The loaded user rules, in load order (folder order, then file name).
#[derive(Debug, Clone, Default)]
pub struct UserRules {
    pub files: Vec<UserRuleFile>,
    /// Loaded, but worth a look (retired ATLAS IDs, empty files).
    pub warnings: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileDef {
    #[serde(default)]
    line_rules: Vec<RuleDef>,
}

impl UserRules {
    /// Every `*.toml` file directly inside `dirs`, sorted by name within each folder.
    pub fn load(dirs: &[RuleDir]) -> Result<Self> {
        let mut paths: Vec<PathBuf> = Vec::new();
        let mut names: HashMap<String, PathBuf> = HashMap::new();
        for dir in dirs {
            if !dir.path.exists() {
                if dir.required {
                    bail!("rule folder not found: {}", dir.path.display());
                }
                continue;
            }
            let mut found = Vec::new();
            for entry in std::fs::read_dir(&dir.path).with_context(|| format!("reading rule folder {}", dir.path.display()))? {
                let path = entry?.path();
                let is_toml = path.extension().is_some_and(|e| e.eq_ignore_ascii_case("toml"));
                if is_toml && path.is_file() {
                    found.push(path);
                }
            }
            found.sort();
            for path in found {
                let name = path.file_name().unwrap_or_default().to_string_lossy().to_lowercase();
                if let Some(first) = names.get(&name) {
                    bail!(
                        "rule file {} has the same name as {}; rename one of them",
                        path.display(),
                        first.display()
                    );
                }
                names.insert(name, path.clone());
                paths.push(path);
            }
        }
        Self::load_files(&paths)
    }

    /// These files, checked against the built-in rules and each other.
    pub fn load_files(paths: &[PathBuf]) -> Result<Self> {
        let builtin = builtin_ids();
        let mut out = UserRules::default();
        let mut owner: HashMap<String, PathBuf> = HashMap::new();
        for path in paths {
            let bytes = std::fs::read(path).with_context(|| format!("reading rule file {}", path.display()))?;
            let text = std::str::from_utf8(&bytes).with_context(|| format!("rule file {} is not UTF-8", path.display()))?;
            let (rules, warnings) = parse(text, &builtin).with_context(|| format!("rule file {}", path.display()))?;
            if rules.is_empty() {
                out.warnings.push(format!("rule file {} has no [[line_rules]]", path.display()));
            }
            for w in warnings {
                out.warnings.push(format!("rule file {}: {w}", path.display()));
            }
            for r in &rules {
                if let Some(first) = owner.insert(r.id.clone(), path.clone()) {
                    bail!(
                        "rule file {}: rule {} is already defined in {}",
                        path.display(),
                        r.id,
                        first.display()
                    );
                }
            }
            out.files.push(UserRuleFile {
                path: path.clone(),
                sha256: hex::encode(Sha256::digest(&bytes)),
                rules,
            });
        }
        Ok(out)
    }

    pub fn is_empty(&self) -> bool {
        self.files.is_empty()
    }

    /// `rule_pack_hash`: SHA-256 of the sorted file hashes (hex, one per line). None
    /// without user rule files, so reports stay as they were.
    pub fn hash(&self) -> Option<String> {
        if self.files.is_empty() {
            return None;
        }
        let mut hashes: Vec<&str> = self.files.iter().map(|f| f.sha256.as_str()).collect();
        hashes.sort_unstable();
        let mut h = Sha256::new();
        for s in hashes {
            h.update(s.as_bytes());
            h.update(b"\n");
        }
        Some(hex::encode(h.finalize()))
    }

    /// `{"hash": …, "files": {path: sha256}}` for JSON and SARIF output; None without user rules.
    pub fn summary_json(&self) -> Option<serde_json::Value> {
        let files: BTreeMap<String, &str> = self
            .files
            .iter()
            .map(|f| (f.path.display().to_string(), f.sha256.as_str()))
            .collect();
        Some(serde_json::json!({"hash": self.hash()?, "files": files}))
    }
}

/// Built-in analyzer and scoring rule IDs.
fn builtin_ids() -> HashSet<String> {
    let (lines, detectors) = load_rules(BUILTIN).unwrap_or_else(|e| panic!("built-in rules/analyzer.toml: {e}"));
    lines
        .into_iter()
        .map(|r| r.id)
        .chain(detectors.into_keys())
        .chain(crate::score::builtin_rules().into_iter().map(|r| r.id))
        .collect()
}

/// One file's rules, checked; also returns warnings.
fn parse(text: &str, builtin: &HashSet<String>) -> Result<(Vec<RuleDef>, Vec<String>)> {
    let file: FileDef = toml::from_str(text).context("parsing")?;
    let mut warnings = Vec::new();
    let mut seen = HashSet::new();
    for r in &file.line_rules {
        let id = &r.id;
        if builtin.contains(id) {
            bail!("rule {id}: this ID belongs to a built-in rule; user rules can only add rules");
        }
        if !ID_RE.is_match(id) {
            bail!("rule {id}: user rule IDs must match ^USR[A-Z0-9_-]+$ (for example USR001)");
        }
        if !seen.insert(id.clone()) {
            bail!("rule {id}: duplicate rule ID");
        }
        let Some(pattern) = &r.pattern else {
            bail!("rule {id}: line rules need a pattern");
        };
        RegexBuilder::new(pattern)
            .case_insensitive(true)
            .build()
            .map_err(|e| anyhow::anyhow!("rule {id}: bad pattern: {e}"))?;
        if r.weight == 0 || r.weight > 100 {
            bail!("rule {id}: weight must be 1 to 100");
        }
        if r.weight_max.is_some() {
            bail!("rule {id}: `weight_max` is only used by built-in detectors");
        }
        if r.credential {
            bail!("rule {id}: `credential` feeds the built-in EX010 and is not available to user rules");
        }
        for t in &r.atlas {
            if let Some(why) = crate::atlas::retired(t) {
                warnings.push(format!("rule {id}: ATLAS technique {t} is retired ({why})"));
            } else if !crate::atlas::is_known_technique(t) {
                bail!(
                    "rule {id}: unknown MITRE ATLAS technique {t} (ATLAS {} IDs are accepted)",
                    crate::atlas::VERSION
                );
            }
        }
    }
    Ok((file.line_rules, warnings))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(id: &str, extra: &str) -> String {
        format!("[[line_rules]]\nid = \"{id}\"\ntitle = \"t\"\ncategory = \"c\"\nweight = 30\nreason = \"r\"\npattern = 'internal-only'\n{extra}\n")
    }

    fn err(text: &str) -> String {
        format!("{:#}", parse(text, &builtin_ids()).err().unwrap())
    }

    #[test]
    fn checks_ids_patterns_and_fields() {
        assert!(parse(&rule("USR001", ""), &builtin_ids()).is_ok());
        let (example, _) = parse(include_str!("../../examples/rules.d/team.toml"), &builtin_ids()).unwrap();
        assert_eq!(example.len(), 2);
        assert!(parse(&rule("USR_TEAM-7", "negatable = true"), &builtin_ids()).is_ok());
        assert!(err(&rule("PI001", "")).contains("PI001: this ID belongs to a built-in rule"));
        assert!(err(&rule("PROV001", "")).contains("built-in"));
        assert!(err(&rule("ZZ001", "")).contains("must match ^USR"));
        assert!(err(&rule("USR:1", "")).contains("must match ^USR"));
        assert!(err(&rule("usr001", "")).contains("must match ^USR"));
        assert!(err(&format!("{}{}", rule("USR001", ""), rule("USR001", ""))).contains("duplicate"));
        assert!(err(&rule("USR001", "").replace("'internal-only'", "'('")).contains("bad pattern"));
        assert!(err(&rule("USR001", "bogus = 1")).contains("unknown field"));
        assert!(err(&rule("USR001", "weight_max = 50")).contains("weight_max"));
        assert!(err(&rule("USR001", "credential = true")).contains("credential"));
        assert!(err(&rule("USR001", "").replace("weight = 30", "weight = 101")).contains("weight"));
        assert!(err(&rule("USR001", "atlas = [\"AML.T9999\"]")).contains("unknown MITRE ATLAS technique AML.T9999"));
        assert!(err("[[detectors]]\nid = \"USR001\"\n").contains("unknown field"));
        let (_, warnings) = parse(&rule("USR001", "atlas = [\"AML.T0057\"]"), &builtin_ids()).unwrap();
        assert!(warnings[0].contains("AML.T0057 is retired"), "{warnings:?}");
    }

    #[test]
    fn loads_folders_and_hashes_the_set() {
        let dir = tempfile::Builder::new().prefix("doubleagent-test-").tempdir().unwrap();
        let (a, b) = (dir.path().join("a"), dir.path().join("b"));
        std::fs::create_dir_all(&a).unwrap();
        std::fs::create_dir_all(&b).unwrap();
        std::fs::write(a.join("one.toml"), rule("USR001", "")).unwrap();
        std::fs::write(a.join("notes.txt"), "not a rule file").unwrap();
        std::fs::write(b.join("two.toml"), rule("USR002", "")).unwrap();
        let dirs = |required: bool| {
            vec![
                RuleDir { path: a.clone(), required },
                RuleDir { path: b.clone(), required },
                RuleDir {
                    path: dir.path().join("missing"),
                    required,
                },
            ]
        };
        let pack = UserRules::load(&dirs(false)).unwrap();
        assert_eq!(pack.files.len(), 2);
        let hash = pack.hash().unwrap();
        assert_eq!(hash.len(), 64);
        assert!(UserRules::default().hash().is_none());
        assert!(format!("{:#}", UserRules::load(&dirs(true)).err().unwrap()).contains("rule folder not found"));

        // The hash depends on content, not on folder order.
        let reversed = UserRules::load(&[
            RuleDir {
                path: b.clone(),
                required: true,
            },
            RuleDir {
                path: a.clone(),
                required: true,
            },
        ])
        .unwrap();
        assert_eq!(reversed.hash().unwrap(), hash);
        std::fs::write(b.join("two.toml"), rule("USR002", "negatable = true")).unwrap();
        assert_ne!(UserRules::load(&dirs(false)).unwrap().hash().unwrap(), hash);

        // Same ID in two files, and the same file name in two folders.
        std::fs::write(b.join("two.toml"), rule("USR001", "")).unwrap();
        let e = format!("{:#}", UserRules::load(&dirs(false)).err().unwrap());
        assert!(e.contains("USR001 is already defined in") && e.contains("one.toml"), "{e}");
        std::fs::write(b.join("two.toml"), rule("USR002", "")).unwrap();
        std::fs::write(b.join("ONE.toml"), rule("USR003", "")).unwrap();
        let e = format!("{:#}", UserRules::load(&dirs(false)).err().unwrap());
        assert!(e.contains("has the same name as"), "{e}");
    }
}
