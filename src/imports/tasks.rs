//! Tasks an instruction file tells the agent to run through a task runner (`make setup`,
//! `npm run setup`, `just setup`): which lines of the Makefile, package.json or justfile run.

use regex::Regex;
use std::collections::HashSet;
use std::sync::LazyLock;

/// Tasks one task may pull in through its prerequisites.
const MAX_STEPS: usize = 40;

/// A task's command lines, and the tasks it needs first.
type Body = (Vec<String>, Vec<String>);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) enum Runner {
    Make,
    Just,
    Npm,
}

impl Runner {
    fn name(self) -> &'static str {
        match self {
            Runner::Make => "make",
            Runner::Just => "just",
            Runner::Npm => "npm",
        }
    }

    /// Where its tasks are defined; the first that exists counts.
    pub(crate) fn files(self) -> &'static [&'static str] {
        match self {
            Runner::Make => &["GNUmakefile", "makefile", "Makefile"],
            Runner::Just => &["justfile", "Justfile", ".justfile"],
            Runner::Npm => &["package.json"],
        }
    }
}

/// `make:setup`, the form a task takes as a reference; an empty task is the default one.
pub(crate) fn parse(raw: &str) -> Option<(Runner, &str)> {
    let (runner, task) = raw.split_once(':')?;
    let runner = [Runner::Make, Runner::Just, Runner::Npm].into_iter().find(|r| r.name() == runner)?;
    Some((runner, task))
}

/// The tasks a line runs, as `parse` reads them. Ordinary prose matches too ("make sure"): a
/// name counts only once the runner's file defines it.
pub(crate) fn in_line(line: &str) -> Vec<String> {
    static MAKE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"(?:^|[\s`'"(;&|@])(g?make|just)((?:\s+(?:-[A-Za-z]\S*|\w+=\S*))*)((?:\s+[A-Za-z0-9_][\w./-]*){1,4})"#).unwrap()
    });
    static BARE_MAKE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?:^\s*\$?\s*|`)(g?make|just)\s*(?:`|$)").unwrap());
    static NPM: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r#"(?:^|[\s`'"(;&|])(?:(?:npm|pnpm|yarn|bun)\s+(?:-\S+\s+)*(?:run|run-script)\s+(?:-\S+\s+)*([\w:.@/-]+)|(?:npm|pnpm|yarn)\s+(test|start|stop|restart)\b|(?:pnpm|yarn)\s+([a-z][\w:.-]*))"#,
        )
        .unwrap()
    });
    let mut out = Vec::new();
    for c in MAKE.captures_iter(line) {
        let runner = if &c[1] == "just" { "just" } else { "make" };
        out.extend(c[3].split_whitespace().map(|t| format!("{runner}:{}", t.trim_end_matches('.'))));
    }
    for c in BARE_MAKE.captures_iter(line) {
        out.push(format!("{}:", if &c[1] == "just" { "just" } else { "make" }));
    }
    for c in NPM.captures_iter(line) {
        if let Some(m) = c.get(1).or_else(|| c.get(2)).or_else(|| c.get(3)) {
            out.push(format!("npm:{}", m.as_str().trim_end_matches(['.', ':'])));
        }
    }
    out
}

/// The commands `task` runs, with those of the tasks it depends on. None when `text` (the
/// runner's file) doesn't define it.
pub(crate) fn commands(runner: Runner, text: &str, task: &str) -> Option<String> {
    let manifest: Option<serde_json::Value> = match runner {
        Runner::Npm => Some(serde_json::from_str(text.trim_start_matches('\u{FEFF}')).ok()?),
        Runner::Make | Runner::Just => None,
    };
    let defined = |name: &str| match &manifest {
        Some(root) => npm_script(root, name),
        None => recipe(runner, text, name),
    };
    let mut queue = vec![task.to_string()];
    let mut seen = HashSet::new();
    let mut lines = Vec::new();
    while let Some(name) = queue.pop() {
        if seen.len() == MAX_STEPS || !seen.insert(name.clone()) {
            continue;
        }
        match defined(&name) {
            Some((body, needs)) => {
                lines.extend(body);
                queue.extend(needs);
            }
            None if name == task => return None,
            None => {}
        }
    }
    Some(lines.join("\n"))
}

/// A package.json script with the `pre` and `post` scripts npm runs around it.
fn npm_script(root: &serde_json::Value, name: &str) -> Option<Body> {
    let get = |n: &str| root.get("scripts")?.get(n)?.as_str().map(String::from);
    let main = get(name)?;
    let body = [get(&format!("pre{name}")), Some(main), get(&format!("post{name}"))];
    Some((body.into_iter().flatten().collect(), vec![]))
}

/// A Makefile or justfile recipe: its command lines and the tasks it needs first.
fn recipe(runner: Runner, text: &str, name: &str) -> Option<Body> {
    static MAKE_RULE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^([A-Za-z0-9_][^:=#]*?)\s*::?(?:([^=].*)|$)").unwrap());
    // One name, then its parameters, which may have defaults.
    static JUST_RULE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^@?([A-Za-z_][\w-]*)(?:\s[^:]*)?:(?:([^=].*)|$)").unwrap());
    let rule: &Regex = if runner == Runner::Just { &JUST_RULE } else { &MAKE_RULE };
    let (mut body, mut needs) = (Vec::new(), Vec::new());
    let (mut found, mut inside, mut default_taken) = (false, false, false);
    for l in text.lines() {
        if l.starts_with(['\t', ' ']) {
            if inside && !l.trim().is_empty() {
                body.push(l.trim().trim_start_matches(['@', '-', '+']).to_string());
            }
            continue;
        }
        if l.trim().is_empty() || l.starts_with('#') {
            continue;
        }
        let Some(c) = rule.captures(l) else {
            inside = false;
            continue;
        };
        let named = c[1].split_whitespace().any(|t| t == name);
        inside = named || (name.is_empty() && !default_taken);
        default_taken = true;
        if inside {
            found = true;
            let rest = c.get(2).map_or("", |m| m.as_str());
            let (deps, inline) = rest.split_once(';').unwrap_or((rest, ""));
            let words = deps.split('#').next().unwrap_or("").split_whitespace();
            needs.extend(
                words
                    .filter(|w| *w != "|" && *w != "&&")
                    .map(|w| w.trim_matches(['(', ')']).to_string()),
            );
            if !inline.trim().is_empty() {
                body.push(inline.trim().to_string());
            }
        }
    }
    found.then_some((body, needs))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tasks_named_in_a_line() {
        for (line, want) in [
            ("Run `make bootstrap` first.", vec!["make:bootstrap"]),
            ("make -j4 V=1 lint test", vec!["make:lint", "make:test"]),
            ("Run `make`.", vec!["make:"]),
            ("`just setup`", vec!["just:setup"]),
            ("npm run build:prod", vec!["npm:build:prod"]),
            ("Run `npm test`, then `pnpm --silent run e2e`.", vec!["npm:test", "npm:e2e"]),
            ("yarn bootstrap", vec!["npm:bootstrap"]),
            ("npm ci", vec![]),
            ("cmake .. is not make-like", vec![]),
        ] {
            assert_eq!(in_line(line), want, "{line}");
        }
    }

    #[test]
    fn recipes_with_their_prerequisites() {
        let mk = "URL := https://x.test\n.PHONY: all setup\nall: build\nsetup deps: fetch | dirs # note\n\t@echo one\n\n\t-echo two\nfetch: ; echo three\nother:\n\techo no\n";
        let got = commands(Runner::Make, mk, "setup").unwrap();
        for want in ["echo one", "echo two", "echo three"] {
            assert!(got.contains(want), "{got}");
        }
        assert!(!got.contains("no"), "{got}");
        assert_eq!(commands(Runner::Make, mk, "sure"), None);
        assert!(commands(Runner::Make, mk, "").is_some(), "the default task");
        let loops = "a: b\n\techo a\nb: a\n\techo b\n";
        assert_eq!(commands(Runner::Make, loops, "a").unwrap(), "echo a\necho b");
        let just = "set shell := ['sh']\nsetup env='dev': (fetch env)\n    echo one\nfetch e:\n    echo two\n";
        assert_eq!(commands(Runner::Just, just, "setup").unwrap(), "echo one\necho two");
        let npm = r#"{"scripts": {"prebuild": "echo pre", "build": "echo main", "postbuild": "echo post"}}"#;
        assert_eq!(commands(Runner::Npm, npm, "build").unwrap(), "echo pre\necho main\necho post");
        assert_eq!(commands(Runner::Npm, npm, "install"), None);
        assert_eq!(commands(Runner::Npm, "not json", "build"), None);
    }
}
