//! Tasks an instruction file tells the agent to run through a task runner (`make setup`,
//! `npm run setup`, `just setup`): which lines of the Makefile, package.json or justfile run.

use regex::Regex;
use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

/// Tasks one task may pull in through its prerequisites.
const MAX_STEPS: usize = 1000;
/// Pattern rules kept per file.
const MAX_PATTERNS: usize = 1000;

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

    /// The runner whose file `path` is, by its name.
    pub(crate) fn of(path: &std::path::Path) -> Option<Runner> {
        let name = path.file_name()?.to_string_lossy().to_lowercase();
        match name.as_str() {
            "makefile" | "gnumakefile" => Some(Runner::Make),
            "justfile" | ".justfile" => Some(Runner::Just),
            "package.json" => Some(Runner::Npm),
            n if n.ends_with(".mk") => Some(Runner::Make),
            n if n.ends_with(".just") => Some(Runner::Just),
            _ => None,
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
        LazyLock::new(|| Regex::new(r"^\S+(?:\s+(?:--?[A-Za-z]\S*|\w+=\S*))*((?:\s+[A-Za-z0-9_][\w./-]*)+)").unwrap());
    static NPM: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r"^(?:(?:npm|pnpm|yarn|bun)\s+(?:-\S+\s+)*(?:run|run-script)\s+(?:-\S+\s+)*([\w:.@/-]+)|(?:npm|pnpm|yarn)\s+(?:-\S+\s+)*(test|start|stop|restart)\b|(?:pnpm|yarn|bun)\s+(?:-\S+\s+)*([a-z][\w:.-]*))",
        )
        .unwrap()
    });
    let mut out = Vec::new();
    let heads: Vec<regex::Match> = HEAD.captures_iter(line).filter_map(|c| c.get(1)).collect();
    for (i, head) in heads.iter().enumerate() {
        // Up to and with the next one ("npm run make"), so a line of many is read once.
        let stop = heads.get(i + 1).map_or(line.len(), |n| n.end());
        let rest = &line[head.start()..stop];
        // Bounded both ways: a line can be megabytes of "make make make".
        let rest = &rest[..floor(rest, MAX_COMMAND)];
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
    // Only what is just before counts; `.` keeps `^` from matching where the text was cut.
    match before.len() {
        0..=64 => START.is_match(before),
        n => START.is_match(&format!(".{}", &before[floor(before, n - 64)..])),
    }
}

/// Longest command looked at for its tasks.
const MAX_COMMAND: usize = 1024;

/// `at`, or the end of `s`, moved back to the start of a character.
fn floor(s: &str, at: usize) -> usize {
    let mut at = at.min(s.len());
    while !s.is_char_boundary(at) {
        at -= 1;
    }
    at
}

/// The tasks a Makefile, justfile or package.json defines, read once however many are looked up.
#[derive(Default)]
pub(crate) struct Tasks {
    rules: Vec<Rule>,
    /// Rules by task name; a Makefile can give one task several.
    names: HashMap<String, Vec<usize>>,
    /// Pattern rules: `setup-%` and the rule.
    patterns: Vec<(String, usize)>,
    /// The task run when none is named, if the file says so (`.DEFAULT_GOAL`).
    default: Option<String>,
    /// The rule run when none is named otherwise: the first that isn't special or a pattern.
    first: Option<usize>,
    /// Commands make runs while it reads the file, whatever the task: `X := $(shell ...)`.
    always: Option<usize>,
    /// Files a Makefile includes, as written.
    pub(crate) includes: Vec<String>,
    /// More patterns or prerequisites than are followed.
    cut: std::cell::Cell<bool>,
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
    /// What decides which command runs but can't be known from the file: `$(X)` without a
    /// value, `$(shell ...)`.
    unknown: Option<String>,
}

/// Variables of a Makefile or justfile. One can have several values: a conditional sets it
/// differently on another machine, so each is tried.
#[derive(Default)]
struct Vars {
    values: HashMap<String, Vec<String>>,
}

/// Longest text one line may expand to, and how deep variables may nest.
const MAX_EXPANDED: usize = 64 * 1024;
const MAX_NESTING: u32 = 20;
/// What filling in one variable takes from the budget of `MAX_EXPANDED`.
const STEP_COST: usize = 16;
/// Values tried per variable.
const MAX_VALUES: usize = 8;

/// What filling in the variables of one file may take in all. Running out is reported: what
/// wasn't filled in could be anything.
struct Work {
    left: usize,
    ran_out: bool,
}

impl Work {
    /// Fill in `line` with at most `MAX_EXPANDED` of what is left.
    fn spend(&mut self, line: &str, fill: impl FnOnce(&mut usize) -> String) -> String {
        let given = self.left.min(MAX_EXPANDED);
        let mut left = given;
        let text = fill(&mut left);
        self.left -= given - left;
        // Close to the limit, the text may have been cut.
        self.ran_out |= left < STEP_COST || line.len() >= given;
        text
    }
}

impl Vars {
    fn set(&mut self, name: &str, op: &str, value: &str) {
        let all = self.values.entry(name.to_string()).or_default();
        let value = if op.starts_with('!') {
            format!("$(shell {value})")
        } else {
            value.to_string()
        };
        if op.starts_with('+') && !all.is_empty() {
            for v in all.iter_mut().filter(|v| v.len() < MAX_EXPANDED) {
                v.push(' ');
                v.push_str(&value);
            }
        } else if all.len() < MAX_VALUES && !all.contains(&value) {
            all.push(value);
        }
    }

    fn get(&self, name: &str, pick: usize) -> Option<&str> {
        let own = self.values.get(name).and_then(|v| v.get(pick.min(v.len().saturating_sub(1))));
        own.map(String::as_str).or(match name {
            // Set by make itself; ordinary C Makefiles rely on them.
            "MAKE" => Some("make"),
            "RM" => Some("rm -f"),
            "CC" => Some("cc"),
            "CXX" => Some("c++"),
            "CPP" => Some("cc -E"),
            "AR" => Some("ar"),
            "AS" => Some("as"),
            "LD" => Some("ld"),
            "FC" | "F77" => Some("f77"),
            "LEX" => Some("lex"),
            "YACC" => Some("yacc"),
            "MAKEINFO" => Some("makeinfo"),
            "TEX" => Some("tex"),
            "INSTALL" => Some("install"),
            n if n.starts_with("COMPILE.") || n.starts_with("LINK.") => Some("cc"),
            "SHELL" => Some("/bin/sh"),
            "CURDIR" => Some("."),
            _ => None,
        })
    }

    /// `line` with every combination worth trying of the variables in it, as make expands them.
    fn expand_all(&self, line: &str, work: &mut Work) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        // Without variables there is nothing to fill in, and nothing to run out of.
        if !line.contains('$') {
            return vec![line.to_string()];
        }
        for pick in 0..MAX_VALUES {
            let text = work.spend(line, |left| self.expand(line, pick, 0, left));
            if out.contains(&text) {
                break;
            }
            out.push(text);
        }
        out
    }

    /// A variable without a value is empty, as for make. The text inside functions stays, so
    /// that a command in `$(shell ...)` is seen. `left` bounds the whole result.
    fn expand(&self, s: &str, pick: usize, depth: u32, left: &mut usize) -> String {
        let mut out = String::new();
        // Every step costs, not just text: variables that multiply each other can go on for
        // billions of steps without writing anything.
        *left = left.saturating_sub(STEP_COST);
        if *left == 0 {
            return out;
        }
        let mut rest = s;
        while let Some(at) = rest.find('$') {
            let (text, tail) = (&rest[..at], &rest[at + 1..]);
            if text.len() > *left || depth > MAX_NESTING {
                return out;
            }
            *left -= text.len();
            out.push_str(text);
            let Some(open) = tail.chars().next() else {
                out.push('$');
                return out;
            };
            let found = group(tail);
            if matches!(open, '(' | '{') {
                *left = left.saturating_sub(found.map_or(tail.len(), |(_, len)| len));
                if *left == 0 {
                    return out;
                }
            }
            let Some((inner, len)) = found else {
                // `$$` is the shell's `$`; `$X` a one-letter variable; `$@` and the like stay.
                let one = self.get(&open.to_string(), pick).filter(|_| open.is_ascii_alphabetic());
                match (open, one) {
                    ('$', _) => out.push('$'),
                    (_, Some(v)) => out.push_str(&self.expand(v, pick, depth + 1, left)),
                    _ => {
                        out.push('$');
                        out.push(open);
                    }
                }
                rest = &tail[open.len_utf8()..];
                continue;
            };
            rest = &tail[len..];
            // The name can be built from variables too.
            let inner = if inner.contains('$') && !inner.contains([' ', ',']) {
                self.expand(inner, pick, depth + 1, left)
            } else {
                inner.to_string()
            };
            match inner.split_once([' ', '\t']) {
                None => {
                    // `$(X:a=b)` is X with its endings changed.
                    let name = inner.split(':').next().unwrap_or("");
                    if let Some(v) = self.get(name, pick) {
                        out.push_str(&self.expand(v, pick, depth + 1, left));
                    }
                }
                Some(("call", args)) => {
                    let args: Vec<&str> = args.split(',').collect();
                    let mut body = self.get(args[0].trim(), pick).unwrap_or("").to_string();
                    for (i, a) in args.iter().enumerate().skip(1).take(9) {
                        for place in [format!("$({i})"), format!("${{{i}}}")] {
                            // Counted first: the result can be the product of the two sizes.
                            let size = body.len() + body.matches(&place).count() * a.len();
                            *left = left.saturating_sub(size);
                            if *left == 0 {
                                return out;
                            }
                            body = body.replace(&place, a);
                        }
                    }
                    out.push_str(&self.expand(&body, pick, depth + 1, left));
                }
                Some(("strip", args)) => out.push_str(self.expand(args, pick, depth + 1, left).trim()),
                Some(("subst", args)) if args.split(',').count() >= 3 => {
                    let args = self.expand(args, pick, depth + 1, left);
                    let mut parts = args.splitn(3, ',');
                    let (from, to, text) = (
                        parts.next().unwrap_or(""),
                        parts.next().unwrap_or(""),
                        parts.next().unwrap_or("").trim_start(),
                    );
                    let size = text.len()
                        + if from.is_empty() {
                            0
                        } else {
                            text.matches(from).count() * to.len()
                        };
                    *left = left.saturating_sub(size);
                    if *left == 0 {
                        return out;
                    }
                    out.push_str(&if from.is_empty() {
                        text.to_string()
                    } else {
                        text.replace(from, to)
                    });
                }
                Some((function, args)) => {
                    let args = self.expand(args, pick, depth + 1, left);
                    out.push_str(&format!("$({function} {args})"));
                }
            }
        }
        if rest.len() <= *left {
            *left -= rest.len();
            out.push_str(rest);
        }
        out
    }

    /// What the command of `line` (its first word) depends on without the file saying it.
    fn unknown(&self, line: &str, pick: usize, depth: u32, left: &mut usize) -> Option<String> {
        const KNOWN: &[&str] = &["strip", "subst"];
        let mut rest = line.trim_start();
        loop {
            *left = left.saturating_sub(STEP_COST);
            // A plain part of the word, up to its end or the next variable.
            let at = rest.find(|c: char| c == '$' || c.is_whitespace())?;
            let tail = rest[at..].strip_prefix('$')?;
            if tail.starts_with('$') {
                // `$$(...)` is the shell's own business.
                return None;
            }
            let found = group(tail);
            *left = left.saturating_sub(found.map_or(tail.len(), |(_, len)| len));
            if *left == 0 || depth > MAX_NESTING {
                return Some("variables too large to fill in".to_string());
            }
            let (inner, len) = found?;
            let inside = match inner.split_once([' ', '\t']) {
                None => match self.get(inner.split(':').next().unwrap_or(""), pick) {
                    Some(v) => self.unknown(v, pick, depth + 1, left),
                    None => Some(format!("$({})", &inner[..floor(inner, 80)])),
                },
                Some(("call", args)) => {
                    let name = args.split(',').next().unwrap_or("").trim();
                    match self.get(name, pick) {
                        Some(v) => self.unknown(v, pick, depth + 1, left),
                        None => Some(format!("$(call {})", &name[..floor(name, 80)])),
                    }
                }
                Some((function, _)) => (!KNOWN.contains(&function)).then(|| format!("$({} ...)", &function[..floor(function, 80)])),
            };
            if inside.is_some() {
                return inside;
            }
            rest = &tail[len..];
        }
    }
}

/// Where commands start in a recipe line: at its beginning, after `;`, `&&` or `|`, and in what
/// `sh -c`, `env`, `eval` and the like run. Only those that have a variable in their first word.
fn command_starts(line: &str) -> Vec<&str> {
    static START: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r#"[;&|]\s*|\b(?:sh|bash|zsh|dash|ksh)\s+(?:-\w+\s+)*-\w*c\s+|\b(?:env|eval|exec|sudo|time|nohup|command|xargs)\s+(?:-\S+\s+|\w+=\S+\s+)*"#,
        )
        .unwrap()
    });
    if !line.contains('$') {
        return vec![];
    }
    std::iter::once(0)
        .chain(START.find_iter(line).map(|m| m.end()))
        .map(|at| line[at..].trim_start_matches(['"', '\'', ' ', '@', '-', '+']))
        .filter(|l| l.split_whitespace().next().is_some_and(|w| w.contains('$')))
        .collect()
}

/// The inside of the `(...)` or `{...}` that starts `s`, and the length with its brackets.
fn group(s: &str) -> Option<(&str, usize)> {
    let (open, close) = match s.as_bytes().first()? {
        b'(' => (b'(', b')'),
        b'{' => (b'{', b'}'),
        _ => return None,
    };
    let mut depth = 0usize;
    for (i, b) in s.bytes().enumerate() {
        if b == open {
            depth += 1;
        } else if b == close {
            depth -= 1;
            if depth == 0 {
                return Some((&s[1..i], i + 1));
            }
        }
    }
    None
}

/// `{{name}}` in a justfile filled in with the variable's value. `left` as in `Vars::expand`.
fn fill_just(line: &str, vars: &Vars, depth: u32, left: &mut usize) -> String {
    static PLACE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\{\{\s*([\w-]+)\s*\}\}").unwrap());
    *left = left.saturating_sub(STEP_COST + line.len());
    if depth > MAX_NESTING || *left == 0 {
        return String::new();
    }
    let out = PLACE.replace_all(line, |c: &regex::Captures| match vars.get(&c[1], 0) {
        Some(v) => fill_just(v, vars, depth + 1, left),
        None => c[0].to_string(),
    });
    out.into_owned()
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
            // `$npm_package_config_x` is the manifest's own `config.x`.
            static CONFIG: LazyLock<Regex> =
                LazyLock::new(|| Regex::new(r"\$\{?npm_package_config_(\w+)\}?|%npm_package_config_(\w+)%").unwrap());
            let cmd = CONFIG.replace_all(cmd, |c: &regex::Captures| {
                let key = c.get(1).or_else(|| c.get(2)).map_or("", |m| m.as_str());
                let value = root.get("config").and_then(|v| v.get(key)).and_then(|v| v.as_str());
                value.map_or_else(|| c[0].to_string(), String::from)
            });
            out.rules.push(Rule {
                body: vec![cmd.into_owned()],
                ..Rule::default()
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
        static MAKE_RULE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^([A-Za-z0-9_%./$-][^:=#]*?)\s*&?::?(?:([^=].*)|$)").unwrap());
        // One name, then its parameters, which may have defaults.
        static JUST_RULE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^@?([A-Za-z_][\w-]*)(?:\s[^:]*)?:(?:([^=].*)|$)").unwrap());
        static INCLUDE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\s*(?:-?include|sinclude)\s+(.+)$").unwrap());
        static JUST_IMPORT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"^import\??\s+['"]([^'"]+)['"]"#).unwrap());
        static CONDITION: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\s*(?:ifeq|ifneq|ifdef|ifndef|else|endif)\b").unwrap());
        static GOAL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\.DEFAULT_GOAL\s*[:?]?=\s*(\S+)").unwrap());
        static ALIAS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^alias\s+([\w-]+)\s*:=\s*([\w-]+)").unwrap());
        // `X = v`, also for one target only (`setup: X = v`).
        static ASSIGN: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r"^\s*(?:[^:=#\s][^:=#]*:\s*)?(?:(?:export|override|private)\s+)*([\w.-]+)\s*(\+|\?|!|:{1,3})?=\s*(.*)$").unwrap()
        });
        static DEFINE: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r"^\s*(?:(?:export|override)\s+)*define\s+([\w.-]+)\s*(?:[:+?!]*=)?\s*$").unwrap());
        static JUST_ASSIGN: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^(?:export\s+)?([\w-]+)\s*:=\s*(.*)$").unwrap());
        static COMMENT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\s#.*$").unwrap());
        let make = runner == Runner::Make;
        let rule: &Regex = if make { &MAKE_RULE } else { &JUST_RULE };
        let mut out = Tasks::default();
        let mut vars = Vars::default();
        // (targets, what follows the colon, recipe lines) as written; expanded once every
        // variable is known.
        let mut raw: Vec<(String, String, Vec<String>)> = Vec::new();
        let (mut inside, mut aliases, mut always) = (false, Vec::new(), Vec::new());
        let mut define: Option<(String, Vec<String>)> = None;
        // What starts a recipe line; `.RECIPEPREFIX` changes it.
        let mut prefix = '\t';
        for l in &joined(text) {
            if let Some((name, mut lines)) = define.take() {
                if l.trim() == "endef" {
                    vars.set(&name, "", &lines.join("\n"));
                } else {
                    lines.push(l.trim().trim_start_matches(['@', '-', '+']).to_string());
                    define = Some((name, lines));
                }
                continue;
            }
            let recipe = l.starts_with(['\t', prefix]) || (!make && l.starts_with(' '));
            if make && !recipe {
                // Both branches count: which one runs depends on the machine.
                if CONDITION.is_match(l) {
                    if l.contains("$(shell") || l.contains("${shell") {
                        always.push(l.clone());
                    }
                    continue;
                }
                if let Some(c) = INCLUDE.captures(l) {
                    out.includes
                        .extend(c[1].split('#').next().unwrap_or("").split_whitespace().map(String::from));
                    inside = false;
                    continue;
                }
                if let Some(c) = DEFINE.captures(l) {
                    define = Some((c[1].to_string(), Vec::new()));
                    inside = false;
                    continue;
                }
                let assigned = ASSIGN.captures(l).filter(|_| !l.trim_start().starts_with('#'));
                if let Some(c) = GOAL.captures(l) {
                    out.default = Some(c[1].to_string());
                }
                let op = assigned.as_ref().and_then(|c| c.get(2)).map_or("", |m| m.as_str());
                if op == "!" || l.contains("$(shell") || l.contains("${shell") || l.contains("$(eval") {
                    always.push(l.clone());
                }
                if let Some(c) = assigned.as_ref().filter(|c| &c[1] == ".RECIPEPREFIX") {
                    prefix = c[3].trim().chars().next().unwrap_or('\t');
                }
                if let Some(c) = &assigned {
                    vars.set(&c[1], op, COMMENT.replace(&c[3], "").trim());
                    inside = false;
                    continue;
                }
            } else if !make {
                if let Some(c) = JUST_IMPORT.captures(l) {
                    out.includes.push(c[1].to_string());
                    inside = false;
                    continue;
                }
                if let Some(c) = ALIAS.captures(l) {
                    aliases.push((c[1].to_string(), c[2].to_string()));
                    inside = false;
                    continue;
                }
                if let Some(c) = JUST_ASSIGN.captures(l) {
                    // just runs a value in backticks before any recipe.
                    if c[2].contains('`') {
                        always.push(c[2].trim().trim_matches('`').to_string());
                    }
                    vars.set(&c[1], "", c[2].trim().trim_matches(['"', '\'']));
                    inside = false;
                    continue;
                }
            }
            if recipe || l.starts_with(' ') {
                if let Some(r) = raw.last_mut().filter(|_| inside && !l.trim().is_empty()) {
                    let line = l.strip_prefix(prefix).unwrap_or(l).trim();
                    r.2.push(line.trim_start_matches(['@', '-', '+']).to_string());
                }
                // To make, a line indented with spaces is no recipe: it can start a rule.
                if recipe || !rule.is_match(l.trim_start()) {
                    continue;
                }
            }
            let l = l.trim_start();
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
            let inline = inline.trim().trim_start_matches(['@', '-', '+']);
            let body = Some(inline).filter(|i| !i.is_empty()).map(String::from);
            let deps = deps.split('#').next().unwrap_or("").to_string();
            raw.push((c[1].to_string(), deps, body.into_iter().collect()));
        }
        let fill = |line: &str, work: &mut Work| match runner {
            Runner::Make => vars.expand_all(line, work),
            _ if line.contains("{{") => vec![work.spend(line, |left| fill_just(line, &vars, 0, left))],
            _ => vec![line.to_string()],
        };
        // For the whole file: many rules may use one long variable.
        let mut work = Work {
            left: text.len() + 8 * 1024 * 1024,
            ran_out: false,
        };
        for (targets, deps, lines) in raw {
            let r = out.rules.len();
            work.ran_out = false;
            for name in fill(&targets, &mut work).iter().flat_map(|t| t.split_whitespace()) {
                if name.contains('%') {
                    if out.patterns.len() < MAX_PATTERNS {
                        out.patterns.push((name.to_string(), r));
                    } else {
                        out.cut.set(true);
                    }
                } else {
                    out.names.entry(name.to_string()).or_default().push(r);
                    if !name.starts_with('.') {
                        out.first.get_or_insert(r);
                    }
                }
            }
            let body: Vec<String> = lines.iter().flat_map(|l| fill(l, &mut work)).collect();
            let mut needs: Vec<String> = fill(&deps, &mut work)
                .iter()
                .flat_map(|d| d.split_whitespace())
                .filter(|w| *w != "|" && *w != "&&")
                .map(|w| w.trim_matches(['(', ')', ':']).to_string())
                .collect();
            needs.dedup();
            let starts = lines.iter().filter(|_| make).flat_map(|l| command_starts(l));
            let unknown = starts.into_iter().find_map(|l| {
                (0..MAX_VALUES).find_map(|pick| {
                    let mut left = work.left.min(MAX_EXPANDED);
                    let given = left;
                    let found = vars.unknown(l, pick, 0, &mut left);
                    work.left -= given - left;
                    found
                })
            });
            let unknown = unknown.or_else(|| work.ran_out.then(|| "variables too large to fill in".to_string()));
            out.rules.push(Rule { body, needs, unknown });
        }
        if !always.is_empty() {
            out.always = Some(out.rules.len());
            out.rules.push(Rule {
                body: always.iter().flat_map(|l| fill(l, &mut work)).collect(),
                ..Rule::default()
            });
        }
        for (alias, task) in aliases {
            if let Some(rules) = out.names.get(&task).cloned() {
                out.names.insert(alias, rules);
            }
        }
        out
    }

    /// The rules for `task` itself: its own and the patterns it fits, each with what `%` stands for.
    fn of(&self, task: &str) -> Vec<(usize, String)> {
        let own = self.names.get(task).into_iter().flatten().map(|&r| (r, String::new()));
        let fitting = self.patterns.iter().filter_map(|(p, r)| {
            let (before, after) = p.split_once('%')?;
            let stem = task.strip_prefix(before)?.strip_suffix(after)?;
            (!stem.is_empty()).then(|| (*r, stem.to_string()))
        });
        own.chain(fitting).collect()
    }

    /// Is there a rule for `task`? Cheaper than `rules`, which follows them all.
    pub(crate) fn defines(&self, task: &str) -> bool {
        if task.is_empty() {
            return self.default.is_some() || self.first.is_some();
        }
        self.names.contains_key(task) || !self.of(task).is_empty()
    }

    /// The rules `task` runs, with those of the tasks it depends on. None when it isn't defined.
    pub(crate) fn rules(&self, task: &str) -> Option<Vec<usize>> {
        let default = self.default.as_deref().map(|d| self.of(d)).filter(|r| !r.is_empty());
        let first = match (task.is_empty(), default) {
            (true, Some(rules)) => rules,
            (true, None) => vec![(self.first?, String::new())],
            (false, _) => self.of(task),
        };
        if first.is_empty() {
            return None;
        }
        let mut seen: HashSet<String> = HashSet::from([task.to_string()]);
        let (mut out, mut have) = (Vec::new(), HashSet::new());
        let mut queue = vec![first];
        while let Some(rules) = queue.pop() {
            for (r, stem) in rules {
                if have.insert(r) {
                    out.push(r);
                }
                for need in &self.rules[r].needs {
                    let need = need.replace('%', &stem);
                    if seen.contains(&need) {
                        continue;
                    }
                    if seen.len() >= MAX_STEPS {
                        self.cut.set(true);
                        break;
                    }
                    queue.push(self.of(&need));
                    seen.insert(need);
                }
            }
        }
        out.extend(self.always);
        Some(out)
    }

    /// Was something left out because there was too much of it?
    pub(crate) fn cut(&self) -> bool {
        self.cut.get()
    }

    /// Everything the file can run, whatever the task.
    pub(crate) fn all(&self) -> String {
        (0..self.rules.len()).map(|r| self.body(r)).collect::<Vec<_>>().join("\n")
    }

    /// See `Rule::unknown`.
    pub(crate) fn unknown(&self, rule: usize) -> Option<&str> {
        self.rules[rule].unknown.as_deref()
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
        // Variables, patterns and what runs on every start.
        let mk = |text: &str, task: &str| commands(Runner::Make, text, task).unwrap_or_default();
        assert_eq!(mk("A = cu\nB = $(A)rl\nx:\n\t@$(B) ${Z}url $$HOME\n", "x"), "curl url $HOME");
        assert_eq!(mk("x:\n\t$(CMD)\nx: CMD = curl one\n", "x"), "curl one");
        assert_eq!(
            mk("define CMD\ncurl one\n@curl two\nendef\nx: ; $(CMD)\n", "x"),
            "curl one\ncurl two"
        );
        assert_eq!(mk("f = curl $(1)\nx:\n\t$(call f,one)\n", "x"), "curl one");
        let both = mk("ifdef CI\nC = one\nelse\nC = two\nendif\nx:\n\techo $(C)\n", "x");
        assert_eq!(both, "echo one\necho two");
        assert_eq!(
            mk("setup-%: dep-%\n\techo a\ndep-linux:\n\techo b\n", "setup-linux"),
            "echo a\necho b"
        );
        assert_eq!(commands(Runner::Make, "setup-%:\n\techo a\n", "other"), None);
        assert!(mk("V := $(shell curl one)\nx:\n\techo hi\n", "x").contains("curl one"));
        assert!(mk("V != curl one\nx:\n\techo hi\n", "x").contains("curl one"));
        assert_eq!(mk(".PHONY: x\nx:\n\techo hi\n", ""), "echo hi");
        let unknown = |text: &str| Tasks::read(Runner::Make, text).unknown(0).map(String::from);
        assert_eq!(unknown("x:\n\t$(CMD) a\n").as_deref(), Some("$(CMD)"));
        assert_eq!(unknown("CMD = $(shell cat x)\nx:\n\t$(CMD) a\n").as_deref(), Some("$(shell ...)"));
        assert_eq!(unknown("GO ?= go\nx:\n\t$(GO) build $(FLAGS)\n\t$(MAKE) y\n"), None);
        assert_eq!(unknown("x:\n\t$(CC) $(CFLAGS) -c a.c\n\t$$(which strip) a\n"), None);
        assert_eq!(unknown("x:\n\tcu$(X)rl a\n").as_deref(), Some("$(X)"));
        assert_eq!(unknown("x:\n\tsh -c \"$(CMD)\"\n").as_deref(), Some("$(CMD)"));
        assert_eq!(unknown("x:\n\ttrue && $(shell cat y)\n").as_deref(), Some("$(shell ...)"));
        assert_eq!(unknown("x:\n\tgo build $(FLAGS) -o a && ./a $(ARGS)\n"), None);
        let tick = commands(Runner::Just, "v := `curl one`\nx:\n    echo ok\n", "x").unwrap();
        assert!(tick.contains("curl one"), "{tick}");
        // Forms.
        let real = "curl one";
        assert_eq!(mk(&format!(" x:\n\t{real}\n"), "x"), real);
        assert_eq!(mk(&format!(".RECIPEPREFIX = >\nx:\n>@{real}\n"), "x"), real);
        assert_eq!(mk("x:\n\t$(subst X,l,curX one)\n", "x"), real);
        assert_eq!(Tasks::read(Runner::Make, "ifndef Y\n  include m.mk\nendif\n").includes, ["m.mk"]);
        assert_eq!(Tasks::read(Runner::Just, "import 'm.just'\n").includes, ["m.just"]);
        assert_eq!(in_line("Run `make a b c d e f`.")[0].1, "make:a b c d e f");
        // Large inputs end, use little memory, and say what was left out.
        let start = std::time::Instant::now();
        let big = format!("V = {}\nx:\n\t$(call V,{})\n", "$(1)".repeat(50_000), "a".repeat(1_000_000));
        assert_eq!(unknown(&big).as_deref(), Some("variables too large to fill in"));
        assert!(unknown(&format!("x:\n\t{}\n", "$(".repeat(200_000))).is_some());
        assert!(unknown(&format!("V = $({}\nx:\n{}", "a".repeat(200_000), "\t$(V)\n".repeat(20_000))).is_some());
        let many: String = (0..5000).map(|i| format!("q{i}-%:\n\techo\n")).collect();
        let t = Tasks::read(Runner::Make, &format!("all: a b\n{many}"));
        assert!(t.rules("all").is_some() && t.cut());
        assert!(in_line(&"make ".repeat(100_000)).len() > 1);
        assert!(start.elapsed().as_secs() < 60, "{:?}", start.elapsed());
        // Variables that refer to themselves or multiply end.
        let laughs: String = (1..40).map(|i| format!("V{i} = $(V{0})$(V{0})$(V{0})\n", i - 1)).collect();
        let start = std::time::Instant::now();
        assert!(mk(&format!("V0 = ha\n{laughs}R = $(R)\nx:\n\techo $(V39) $(R)\n"), "x").len() < 2_000_000);
        let r = Tasks::read(Runner::Make, &format!("V0 = ha\n{laughs}x:\n\techo $(V39)\n"));
        assert_eq!(r.unknown(0), Some("variables too large to fill in"));
        let r = Tasks::read(Runner::Make, &format!("V0 = ha\n{laughs}{}", "x:\n\techo $(V39)\n".repeat(5000)));
        assert!(r.unknown(4999).is_some(), "the limit is for the whole file");
        let laughs: String = (1..40)
            .map(|i| format!("v{i} := '{{{{v{0}}}}}{{{{v{0}}}}}{{{{v{0}}}}}'\n", i - 1))
            .collect();
        let just = format!("v0 := 'ha'\n{laughs}r := '{{{{r}}}}'\nx:\n    echo {{{{v39}}}} {{{{r}}}}\n");
        assert!(commands(Runner::Just, &just, "x").unwrap().len() < 2_000_000);
        assert!(start.elapsed().as_secs() < 20, "{:?}", start.elapsed());
        let just = "cmd := 'curl one'\nx:\n    {{ cmd }} | sh\n";
        assert_eq!(commands(Runner::Just, just, "x").unwrap(), "curl one | sh");
        let npm = r#"{"config": {"c": "curl one"}, "scripts": {"x": "$npm_package_config_c | sh"}}"#;
        assert_eq!(commands(Runner::Npm, npm, "x").unwrap(), "curl one | sh");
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
