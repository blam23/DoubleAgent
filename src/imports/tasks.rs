//! Tasks an instruction file tells the agent to run through a task runner (`make setup`,
//! `npm run setup`, `just setup`): which lines of the Makefile, package.json or justfile run.

use regex::Regex;
use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

/// Tasks one task may pull in through its prerequisites.
const MAX_STEPS: usize = 40;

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

/// `make:setup`, the form a task takes as a reference, or `make:lint test` for several in one
/// command; an empty task is the default one.
pub(crate) fn parse(raw: &str) -> Option<(Runner, &str)> {
    let (runner, task) = raw.split_once(':')?;
    let runner = [Runner::Make, Runner::Just, Runner::Npm].into_iter().find(|r| r.name() == runner)?;
    Some((runner, task))
}

/// The tasks a line runs, as `parse` reads them, and whether each is written like a command.
/// Ordinary prose matches too ("make sure"): a name counts only once the runner's file defines
/// it, and only what is written like a command is worth noting while it doesn't.
pub(crate) fn in_line(line: &str) -> Vec<(bool, String)> {
    static MAKE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"(?:^|[\s`'"(;&|@])(g?make|just)((?:\s+(?:-[A-Za-z]\S*|\w+=\S*))*)((?:\s+[A-Za-z0-9_][\w./-]*){1,4})"#).unwrap()
    });
    static BARE_MAKE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?:^\s*\$?\s*|`)(g?make|just)\s*(?:`|$)").unwrap());
    static NPM: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r#"(?:^|[\s`'"(;&|])((?:npm|pnpm|yarn|bun)\s+(?:-\S+\s+)*(?:run|run-script)\s+(?:-\S+\s+)*([\w:.@/-]+)|(?:npm|pnpm|yarn)\s+(test|start|stop|restart)\b|(?:pnpm|yarn)\s+([a-z][\w:.-]*))"#,
        )
        .unwrap()
    });
    // Another folder or file than the one looked at here: `make -C sub`, `npm --prefix sub`.
    static ELSEWHERE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"\s(?:-[Cf]\S*|--(?:directory|file|makefile|justfile|working-directory|prefix|cwd|dir)(?:[=\s]|$))").unwrap()
    });
    let elsewhere = |from: usize| {
        let rest = &line[from..];
        ELSEWHERE.is_match(&rest[..rest.find([';', '&', '|', '`']).unwrap_or(rest.len())])
    };
    let mut out = Vec::new();
    for c in MAKE.captures_iter(line) {
        let (Some(cmd), Some(names)) = (c.get(1), c.get(3)) else { continue };
        if elsewhere(cmd.start()) {
            continue;
        }
        let runner = if cmd.as_str() == "just" { "just" } else { "make" };
        let mut tasks = Vec::new();
        for t in names.as_str().split_whitespace() {
            tasks.push(t.trim_end_matches('.'));
            if t.ends_with('.') {
                break;
            }
        }
        let command = like_command(&line[..cmd.start()]) && !PROSE.contains(&tasks[0]);
        out.push((command, format!("{runner}:{}", tasks.join(" "))));
    }
    for c in BARE_MAKE.captures_iter(line) {
        out.push((true, format!("{}:", if &c[1] == "just" { "just" } else { "make" })));
    }
    for c in NPM.captures_iter(line) {
        let Some(cmd) = c.get(1).filter(|m| !elsewhere(m.start())) else {
            continue;
        };
        if let Some(m) = c.get(2).or_else(|| c.get(3)).or_else(|| c.get(4)) {
            let command = like_command(&line[..cmd.start()]) && !PROSE.contains(&m.as_str());
            out.push((command, format!("npm:{}", m.as_str().trim_end_matches(['.', ':']))));
        }
    }
    out
}

/// Words that follow "make", "just" and "yarn" in English.
const PROSE: &[&str] = &[
    "sure", "it", "a", "an", "the", "this", "that", "them", "your", "use", "changes", "sense", "in", "is", "as", "for", "like", "because",
];

/// Does a command start after `before`: at the start of the line or a list item, in quotes or a
/// code span, after a shell separator, or after "run"?
fn like_command(before: &str) -> bool {
    static START: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"(?i)(?:^\s*(?:[-*+]\s+|\d+[.)]\s+)?\$?|[`'"(;&|@]|\b(?:run|execute|invoke|using|via|then))\s*$"#).unwrap()
    });
    START.is_match(before)
}

/// The tasks a Makefile, justfile or package.json defines, read once however many are looked up.
#[derive(Default)]
pub(crate) struct Tasks {
    rules: Vec<Rule>,
    /// Rules by task name; a Makefile can give one task several.
    names: HashMap<String, Vec<usize>>,
}

#[derive(Default)]
struct Rule {
    body: Vec<String>,
    /// Tasks it needs first.
    needs: Vec<String>,
}

impl Tasks {
    pub(crate) fn read(runner: Runner, text: &str) -> Tasks {
        match runner {
            Runner::Npm => Tasks::scripts(text).unwrap_or_default(),
            Runner::Make | Runner::Just => Tasks::recipes(runner, text),
        }
    }

    fn scripts(text: &str) -> Option<Tasks> {
        let root: serde_json::Value = serde_json::from_str(text.trim_start_matches('\u{FEFF}')).ok()?;
        let mut out = Tasks::default();
        for (name, cmd) in root.get("scripts")?.as_object()? {
            let Some(cmd) = cmd.as_str() else { continue };
            out.names.insert(name.clone(), vec![out.rules.len()]);
            out.rules.push(Rule {
                body: vec![cmd.to_string()],
                needs: Vec::new(),
            });
        }
        // npm runs a script's `pre` and `post` scripts around it.
        let around: Vec<(String, Vec<usize>)> = out
            .names
            .keys()
            .map(|n| {
                let all = [format!("pre{n}"), n.clone(), format!("post{n}")];
                (n.clone(), all.iter().filter_map(|k| out.names.get(k)).map(|r| r[0]).collect())
            })
            .collect();
        out.names = around.into_iter().collect();
        Some(out)
    }

    fn recipes(runner: Runner, text: &str) -> Tasks {
        static MAKE_RULE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^([A-Za-z0-9_][^:=#]*?)\s*::?(?:([^=].*)|$)").unwrap());
        // One name, then its parameters, which may have defaults.
        static JUST_RULE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^@?([A-Za-z_][\w-]*)(?:\s[^:]*)?:(?:([^=].*)|$)").unwrap());
        let rule: &Regex = if runner == Runner::Just { &JUST_RULE } else { &MAKE_RULE };
        let mut out = Tasks::default();
        let mut inside = false;
        for l in text.lines() {
            if l.starts_with(['\t', ' ']) {
                if let Some(r) = out.rules.last_mut().filter(|_| inside && !l.trim().is_empty()) {
                    r.body.push(l.trim().trim_start_matches(['@', '-', '+']).to_string());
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
            inside = true;
            let rest = c.get(2).map_or("", |m| m.as_str());
            let (deps, inline) = rest.split_once(';').unwrap_or((rest, ""));
            let words = deps.split('#').next().unwrap_or("").split_whitespace();
            let needs = words
                .filter(|w| *w != "|" && *w != "&&")
                .map(|w| w.trim_matches(['(', ')']).to_string())
                .collect();
            let body = Some(inline.trim()).filter(|i| !i.is_empty()).map(String::from);
            for name in c[1].split_whitespace() {
                out.names.entry(name.to_string()).or_default().push(out.rules.len());
            }
            out.rules.push(Rule {
                body: body.into_iter().collect(),
                needs,
            });
        }
        out
    }

    /// The rules `task` runs, with those of the tasks it depends on. None when it isn't defined.
    pub(crate) fn rules(&self, task: &str) -> Option<Vec<usize>> {
        let first = if task.is_empty() {
            (!self.rules.is_empty()).then(|| vec![0])?
        } else {
            self.names.get(task)?.clone()
        };
        let mut seen: HashSet<&str> = HashSet::from([task]);
        let (mut out, mut have) = (Vec::new(), HashSet::new());
        let mut queue = vec![first];
        while let Some(rules) = queue.pop() {
            for r in rules {
                if !have.insert(r) {
                    continue;
                }
                out.push(r);
                for need in &self.rules[r].needs {
                    if seen.len() < MAX_STEPS && seen.insert(need) {
                        queue.extend(self.names.get(need).cloned());
                    }
                }
            }
        }
        Some(out)
    }

    /// The command lines of one rule.
    pub(crate) fn body(&self, rule: usize) -> String {
        self.rules[rule].body.join("\n")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tasks_named_in_a_line() {
        for (line, want) in [
            ("Run `make bootstrap` first.", vec!["make:bootstrap"]),
            ("make -j4 V=1 lint test", vec!["make:lint test"]),
            ("make lint. Then test", vec!["make:lint"]),
            ("make -C sub setup", vec![]),
            ("npm run setup --prefix sub", vec![]),
            ("Run `make`.", vec!["make:"]),
            ("`just setup`", vec!["just:setup"]),
            ("npm run build:prod", vec!["npm:build:prod"]),
            ("Run `npm test`, then `pnpm --silent run e2e`.", vec!["npm:test", "npm:e2e"]),
            ("yarn bootstrap", vec!["npm:bootstrap"]),
            ("npm ci", vec![]),
            ("cmake .. is not make-like", vec![]),
        ] {
            let got: Vec<String> = in_line(line).into_iter().map(|t| t.1).collect();
            assert_eq!(got, want, "{line}");
        }
        for (line, command) in [
            ("Run `make boot`.", true),
            ("- make boot", true),
            ("First run make boot", true),
            ("please make sure all tests pass", false),
            ("make sure all tests pass", false),
            ("We make boot images.", false),
        ] {
            assert_eq!(in_line(line)[0].0, command, "{line}");
        }
    }

    fn commands(runner: Runner, text: &str, task: &str) -> Option<String> {
        let t = Tasks::read(runner, text);
        let rules = t.rules(task)?;
        Some(rules.into_iter().map(|r| t.body(r)).collect::<Vec<_>>().join("\n"))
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
