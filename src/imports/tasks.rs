//! Tasks an instruction file tells the agent to run through a task runner (`make setup`,
//! `npm run setup`, `just setup`): which lines of the Makefile, package.json or justfile run.

use regex::Regex;
use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

/// Tasks one task may pull in through its prerequisites.
const MAX_STEPS: usize = 1000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) enum Runner {
    Make,
    Just,
    Npm,
}

impl Runner {
    pub(crate) fn name(self) -> &'static str {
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

/// A task reference, taken apart.
pub(crate) struct Call<'a> {
    pub runner: Runner,
    /// The folder or file named by `make -C sub`, `npm --prefix sub`, `make -f x.mk`.
    pub at: Option<&'a str>,
    /// `lint test`: several in one command; empty for the default task.
    pub names: &'a str,
}

/// Read a reference as `in_line` writes it: `make:setup`, `make@sub:lint test`, `make:`.
pub(crate) fn parse(raw: &str) -> Option<Call<'_>> {
    let (head, names) = raw.split_once(':')?;
    let (runner, at) = head.split_once('@').map_or((head, None), |(r, at)| (r, Some(at)));
    let runner = [Runner::Make, Runner::Just, Runner::Npm].into_iter().find(|r| r.name() == runner)?;
    Some(Call { runner, at, names })
}

/// The tasks a line runs, as `parse` reads them, and whether each is written like a command.
/// Ordinary prose matches too ("make sure"): a name counts only once the runner's file defines
/// it, and only what is written like a command is worth noting while it doesn't.
pub(crate) fn in_line(line: &str) -> Vec<(bool, String)> {
    static HEAD: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"(?:^|[\s`'"(;&|@])(g?make|just|npm|pnpm|yarn|bun)\b"#).unwrap());
    static FOLDER: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"\s(?:-C\s*|--(?:directory|working-directory|prefix|cwd|dir)[=\s]\s*)["']?([\w./\\-]+)["']?"#).unwrap()
    });
    static FILE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r#"\s(?:-f\s*|--(?:file|makefile|justfile)[=\s]\s*)["']?([\w./\\-]+)["']?"#).unwrap());
    // Other options whose value would pass for a task.
    static VALUE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\s-(?:[IoW]\s+\S+|[jl]\s+[0-9.]+)").unwrap());
    static MAKE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^\S+(?:\s+(?:--?[A-Za-z]\S*|\w+=\S*))*((?:\s+[A-Za-z0-9_][\w./-]*){1,4})").unwrap());
    static NPM: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r"^(?:(?:npm|pnpm|yarn|bun)\s+(?:-\S+\s+)*(?:run|run-script)\s+(?:-\S+\s+)*([\w:.@/-]+)|(?:npm|pnpm|yarn)\s+(?:-\S+\s+)*(test|start|stop|restart)\b|(?:pnpm|yarn|bun)\s+(?:-\S+\s+)*([a-z][\w:.-]*))",
        )
        .unwrap()
    });
    let mut out = Vec::new();
    for c in HEAD.captures_iter(line) {
        let Some(head) = c.get(1) else { continue };
        let rest = &line[head.start()..];
        let end = rest.find([';', '&', '|', '`']).unwrap_or(rest.len());
        let (whole, before) = (&rest[..end], &line[..head.start()]);
        let npm = !matches!(head.as_str(), "make" | "gmake" | "just");
        let named = |re: &Regex| re.captures(whole).map(|c| c[1].replace('\\', "/"));
        let mut at = named(&FOLDER);
        let mut cmd = FOLDER.replace_all(whole, " ").into_owned();
        if !npm {
            at = match (at, named(&FILE)) {
                (Some(d), Some(f)) => Some(format!("{d}/{f}")),
                (d, f) => d.or(f),
            };
            cmd = VALUE.replace_all(&FILE.replace_all(&cmd, " "), " ").into_owned();
        }
        let at = at.map(|a| format!("@{a}")).unwrap_or_default();
        if npm {
            if let Some(m) = NPM.captures(&cmd).and_then(|c| c.get(1).or_else(|| c.get(2)).or_else(|| c.get(3))) {
                let command = like_command(before) && !PROSE.contains(&m.as_str());
                out.push((command, format!("npm{at}:{}", m.as_str().trim_end_matches(['.', ':']))));
            }
            continue;
        }
        let runner = if head.as_str() == "just" { "just" } else { "make" };
        let mut tasks = Vec::new();
        if let Some(c) = MAKE.captures(&cmd) {
            for t in c.get(1).map_or("", |m| m.as_str()).split_whitespace() {
                tasks.push(t.trim_end_matches('.').to_string());
                if t.ends_with('.') {
                    break;
                }
            }
        }
        if let Some(first) = tasks.first() {
            let command = like_command(before) && !PROSE.contains(&first.as_str());
            out.push((command, format!("{runner}{at}:{}", tasks.join(" "))));
        } else if cmd.split_whitespace().skip(1).all(|w| w.starts_with('-') || w.contains('=')) {
            // On its own, it runs the default task.
            let b = before.trim_end();
            if b.is_empty() || b == "$" || b.ends_with('`') {
                out.push((true, format!("{runner}{at}:")));
            }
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
    /// The task run when none is named, if the file says so (`.DEFAULT_GOAL`).
    default: Option<String>,
    /// Files a Makefile includes, as written.
    pub(crate) includes: Vec<String>,
}

/// Lines with a trailing `\\` joined to the next as make does it: in a recipe the shell sees one
/// line without the break (and without the next line's tab); elsewhere the break is a space.
fn joined(text: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut open = false;
    for l in text.lines() {
        let l = l.trim_end_matches('\r');
        let more = l.ends_with('\\') && !l.ends_with("\\\\");
        let part = if more { &l[..l.len() - 1] } else { l };
        match out.last_mut().filter(|_| open) {
            Some(last) if last.starts_with('\t') => last.push_str(part.strip_prefix('\t').unwrap_or(part)),
            Some(last) => {
                last.push(' ');
                last.push_str(part.trim());
            }
            None => out.push(part.to_string()),
        }
        open = more;
    }
    out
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
        static INCLUDE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^(?:-?include|sinclude)\s+(.+)$").unwrap());
        static CONDITION: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\s*(?:ifeq|ifneq|ifdef|ifndef|else|endif)\b").unwrap());
        static GOAL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\.DEFAULT_GOAL\s*[:?]?=\s*(\S+)").unwrap());
        static ALIAS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^alias\s+([\w-]+)\s*:=\s*([\w-]+)").unwrap());
        let mut out = Tasks::default();
        let mut inside = false;
        let mut aliases = Vec::new();
        for l in &joined(text) {
            if runner == Runner::Make {
                // Both branches count: which one runs depends on the machine.
                if CONDITION.is_match(l) && !l.starts_with('\t') {
                    continue;
                }
                if let Some(c) = INCLUDE.captures(l) {
                    out.includes
                        .extend(c[1].split('#').next().unwrap_or("").split_whitespace().map(String::from));
                    inside = false;
                    continue;
                }
                if let Some(c) = GOAL.captures(l) {
                    out.default = Some(c[1].to_string());
                    inside = false;
                    continue;
                }
            } else if let Some(c) = ALIAS.captures(l) {
                aliases.push((c[1].to_string(), c[2].to_string()));
                inside = false;
                continue;
            }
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
        for (alias, task) in aliases {
            if let Some(rules) = out.names.get(&task).cloned() {
                out.names.insert(alias, rules);
            }
        }
        out
    }

    /// The rules `task` runs, with those of the tasks it depends on. None when it isn't defined.
    pub(crate) fn rules(&self, task: &str) -> Option<Vec<usize>> {
        let default = self.default.as_ref().and_then(|d| self.names.get(d));
        let first = if let (true, Some(rules)) = (task.is_empty(), default) {
            rules.clone()
        } else if task.is_empty() {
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
            ("make -C sub setup", vec!["make@sub:setup"]),
            ("make --directory=sub -f x.mk -j 4 setup", vec!["make@sub/x.mk:setup"]),
            ("make --silent setup", vec!["make:setup"]),
            ("`make -C sub`", vec!["make@sub:"]),
            ("npm run setup --prefix sub", vec!["npm@sub:setup"]),
            ("npm --prefix sub run setup", vec!["npm@sub:setup"]),
            ("bun boot", vec!["npm:boot"]),
            ("Run `make`.", vec!["make:"]),
            ("`just setup`", vec!["just:setup"]),
            ("npm run build:prod", vec!["npm:build:prod"]),
            ("Run `npm test`, then `pnpm --silent run e2e`.", vec!["npm:test", "npm:e2e"]),
            ("yarn bootstrap", vec!["npm:bootstrap"]),
            ("npm ci", vec![]),
            ("npm install", vec![]),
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
        let forms = ".DEFAULT_GOAL := b\nifeq (1,1)\na: x \\\n  y\n\techo one\nelse\n\techo two\nendif\nb:\n\tcu\\\n\trl three\ny:\n\techo why\ninclude more.mk # x\n";
        let got = commands(Runner::Make, forms, "a").unwrap();
        assert!(["one", "two", "why"].iter().all(|w| got.contains(w)), "{got}");
        assert_eq!(commands(Runner::Make, forms, "").unwrap(), "curl three");
        assert_eq!(Tasks::read(Runner::Make, forms).includes, ["more.mk"]);
        let many: String = (0..60).map(|i| format!("p{i}:\n\techo n{i}\n")).collect();
        let many = format!("all: {}\n{many}", (0..60).map(|i| format!("p{i} ")).collect::<String>());
        assert!(commands(Runner::Make, &many, "all").unwrap().contains("n59"));
        assert_eq!(
            commands(Runner::Just, "alias b := build\nbuild:\n    echo one\n", "b").unwrap(),
            "echo one"
        );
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
