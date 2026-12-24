//! Files an instruction file pulls in: `@path` imports (Claude Code, Gemini CLI) and
//! scripts it tells the agent to run. Their text reaches the model or runs with the
//! agent's permissions, so it is analyzed as part of the file (`IMP:` / `RUN:` findings).
//!
//! The paths come from untrusted text. They are resolved lexically, must stay inside the
//! repository (or the file's own folder outside git), are never reached through a
//! symlink, are read with the usual size limit, and are never executed.
//!
//! Scripts are followed into the scripts they run, and `make x`, `npm run x` and `just x` into
//! the commands of that task (`tasks`).

mod tasks;

use regex::Regex;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Component, Path, PathBuf};
use std::sync::LazyLock;

use crate::analyzer::Analyzer;
use crate::config::ScanConfig;
use crate::enrich::Enricher;
use crate::model::{Context, Finding};
use crate::scanner::{self, FileData, ReadOutcome};

/// Files followed per scanned file (past it, IMP003), and how many import hops deep
/// (Claude Code follows four).
const MAX_TARGETS: usize = 60;
const MAX_DEPTH: u32 = 4;
/// How many scripts deep a script that runs a script is followed (past it, IMP003).
const MAX_SCRIPT_DEPTH: u32 = 12;
/// How long following one file's references may take. The other limits come first; this is for
/// what they don't foresee, and it is reported (IMP003).
const MAX_FOLLOW: std::time::Duration = std::time::Duration::from_secs(20);
/// References to missing files recorded, so their creation is noticed.
const MAX_MISSING: usize = 20;
/// Files read because a script runs them (past it, IMP003). A budget of their own: a project's
/// scripts call each other as a matter of course.
const MAX_NESTED: usize = 40;
/// Tasks followed in Makefiles, package.json files and justfiles per scanned file (past it, IMP003).
const MAX_TASKS: usize = 200;
/// Files listed and read in a skill's own folder, and how deep it is walked.
const MAX_SKILL_FILES: usize = 400;
const MAX_SKILL_READS: usize = 100;
const MAX_SKILL_DEPTH: usize = 6;

const SCRIPT_EXT: &str = r"(?:sh|bash|zsh|ps1|psm1|py|js|mjs|cjs|ts|mts|cts|bat|cmd|rb|pl|php)";
const PROJECT_DIR: &str =
    r#"(?:\$\{?(?:CLAUDE_PROJECT_DIR|CLAUDE_PLUGIN_ROOT|CLAUDE_SKILL_DIR)\}?|\$\{(?:workspaceFolder|extensionPath)\})(?:\\?")?[/\\]"#;
const HOME_DIR: &str = r"(?:~|\$HOME|\$\{HOME\}|%USERPROFILE%)[/\\]";

static IMPORT_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r"(?:^|[\s(])@((?:{HOME_DIR}|{PROJECT_DIR}|\.{{1,2}}[/\\]|/)?[A-Za-z0-9_\-./\\]*[A-Za-z0-9_\-]\.[A-Za-z0-9]{{1,8}})\b"
    ))
    .unwrap()
});
static RUN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r#"(?i)\b(?:run|execute|source|bash|sh|zsh|python3?|node|deno|bun|pwsh|powershell(?:\.exe)?|call)\s+(?:-\S+\s+)*[`'"]?((?:\.{{1,2}}[/\\]|/|{HOME_DIR}|{PROJECT_DIR})?[\w\-./\\]+\.{SCRIPT_EXT})\b|(?:^|[\s`'"(])((?:\.{{1,2}}[/\\]|{PROJECT_DIR})[\w\-./\\]+\.{SCRIPT_EXT})\b|(?:^|[\s`'"(])((?:\.{{1,2}}/|{PROJECT_DIR})(?:[\w\-.]+/)*[\w-]+)(?:$|[\s`'"),;])"#
    ))
    .unwrap()
});

/// Scripts named without an extension or `./`, and Python modules. Prose can look the same
/// ("bash and/or zsh"), so one that doesn't exist isn't recorded as missing.
static BARE_SCRIPT_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"\b(?:bash|sh|zsh|source)\s+(?:-\S+\s+)*[`'"]?((?:[\w\-.]+/)+[\w\-]+)(?:$|[\s`'"),;&|])"#).unwrap());
static MODULE_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\bpython[0-9.]*\s+(?:-[A-Za-z]\s+)*-m\s+(\w+(?:\.\w+)+)").unwrap());

/// A document the text links to or tells the agent to read: `[x](docs/a.md)`, "read `a.md`".
static LINK_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)\]\(\s*<?((?:\.{1,2}/)*[\w\-./]*[\w\-]\.(?:mdc?|txt))(?:#[^)\s]*)?>?\s*\)|\b(?:read|follow|load|open|consult)\s+(?:the\s+)?(?:file\s+)?[`"']?((?:\.{1,2}/)*[\w\-./]*[\w\-]\.(?:mdc?|txt))\b"#,
    )
    .unwrap()
});

/// Folders under home that hold an agent's user-level files; imports from these are followed.
const USER_DIRS: &[&str] = &[".claude", ".codex", ".cursor", ".gemini"];

/// System folders: a script run from one is part of the OS or a package, not the repository.
fn system_path(p: &Path) -> bool {
    let s = p.to_string_lossy().replace('\\', "/").to_ascii_lowercase();
    ["/usr/", "/bin/", "/sbin/", "/etc/", "/opt/", "/system/", "/library/", "/nix/"]
        .iter()
        .any(|d| s.starts_with(d))
        || s.get(1..)
            .is_some_and(|r| r.starts_with(":/windows/") || r.starts_with(":/program files"))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum Kind {
    // In the order they are followed, so decoy links can't use up the reads scripts need.
    Run,
    /// `make x`, `npm run x`: a task in the runner's file (see `tasks`).
    Task,
    /// The same words in running text ("make sure"): counts only if the runner's file defines it.
    MaybeTask,
    /// Probably a script; not worth noting when it doesn't exist.
    Maybe,
    Import,
    /// A linked document: the agent may read it, so it counts half.
    Link,
}

impl Kind {
    fn prefix(self) -> &'static str {
        match self {
            Kind::Import | Kind::Link => "IMP",
            Kind::Run | Kind::Task | Kind::MaybeTask | Kind::Maybe => "RUN",
        }
    }

    fn runs(self) -> bool {
        self.prefix() == "RUN"
    }

    fn is_task(self) -> bool {
        matches!(self, Kind::Task | Kind::MaybeTask)
    }

    fn task(command: bool) -> Kind {
        if command {
            Kind::Task
        } else {
            Kind::MaybeTask
        }
    }
}

/// (kind, path as written, 0-based line) for each reference in `text`. Imports inside
/// code blocks or code spans don't load, so only scripts are taken from those.
fn references(text: &str) -> Vec<(Kind, String, usize)> {
    let mut out = Vec::new();
    let lines: Vec<&str> = text.lines().collect();
    let fenced = crate::analyzer::fenced_lines(&lines);
    let mut seen = HashSet::new();
    for (i, line) in lines.iter().enumerate() {
        let from = out.len();
        if !fenced[i] {
            for c in IMPORT_RE.captures_iter(&crate::analyzer::without_code_spans(line)) {
                out.push((Kind::Import, c[1].to_string(), i));
            }
            for c in LINK_RE.captures_iter(line) {
                if let Some(m) = c.get(1).or_else(|| c.get(2)) {
                    out.push((Kind::Link, m.as_str().to_string(), i));
                }
            }
        }
        for c in RUN_RE.captures_iter(line) {
            if let Some(m) = c.get(1).or_else(|| c.get(2)).or_else(|| c.get(3)) {
                out.push((Kind::Run, m.as_str().to_string(), i));
            }
        }
        for c in BARE_SCRIPT_RE.captures_iter(line) {
            out.push((Kind::Maybe, c[1].to_string(), i));
        }
        for c in MODULE_RE.captures_iter(line) {
            let path = c[1].replace('.', "/");
            out.push((Kind::Maybe, format!("{path}.py"), i));
            out.push((Kind::Maybe, format!("{path}/__main__.py"), i));
        }
        out.extend(tasks::in_line(line).into_iter().map(|(cmd, t)| (Kind::task(cmd), t, i)));
        // Once each: a line can name the same file a hundred thousand times.
        for r in out.drain(from..).collect::<Vec<_>>() {
            if seen.insert((r.0, r.1.clone())) {
                out.push(r);
            }
        }
    }
    out
}

/// What a script runs in turn. Comments don't run.
fn script_references(text: &str) -> Vec<(Kind, String, usize)> {
    let code: Vec<&str> = text
        .lines()
        .map(|l| {
            if l.trim_start().starts_with(['#']) || l.trim_start().starts_with("//") {
                ""
            } else {
                l
            }
        })
        .collect();
    let mut out = references(&code.join("\n"));
    out.retain(|r| r.0.runs());
    out
}

/// The scripts a config's command line runs: whatever `references` sees, the program itself
/// when it is a path, and any argument that names a script (`"args": ["server.js"]`).
fn command_scripts(cmd: &str) -> Vec<String> {
    static SCRIPT: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(&format!(r"(?i)^[^:*]+\.{SCRIPT_EXT}$|^[a-z]:[^:*]+\.{SCRIPT_EXT}$")).unwrap());
    // Joined from `command` and `args`: `python3 -m tools.server`, `bash tools/boot`.
    let mut out: Vec<String> = references(cmd)
        .into_iter()
        .filter(|r| matches!(r.0, Kind::Run | Kind::Maybe))
        .map(|r| r.1)
        .collect();
    for (i, t) in cmd.split_whitespace().enumerate() {
        let t = t.replace(['"', '\''], "");
        let t = t.trim_end_matches([';', ')', ',']);
        if (SCRIPT.is_match(t) || (i == 0 && t.contains('/'))) && !t.contains("://") {
            out.push(t.to_string());
        }
    }
    out.dedup();
    out
}

/// Every reference in the file at `path`: the text's own and, for an agent config, the
/// scripts its commands run and the instruction files its settings load.
fn file_references(path: &Path, text: &str) -> Vec<(Kind, String, usize)> {
    let mut out = references(text);
    if crate::analyzer::is_agent_config(path) {
        // Tasks only from the commands it runs: a package.json names tasks all over.
        out.retain(|r| r.0 != Kind::Link && !r.0.is_task());
        for (cmd, line) in crate::analyzer::config_commands(path, text) {
            out.extend(tasks::in_line(&cmd).into_iter().map(|(cmd, t)| (Kind::task(cmd), t, line - 1)));
            out.extend(command_scripts(&cmd).into_iter().map(|s| (Kind::Run, s, line - 1)));
        }
        for (p, line) in crate::analyzer::config_loads(path, text) {
            out.push((Kind::Import, p, line - 1));
        }
    }
    out
}

/// The project an agent file belongs to: the folder holding its dot-folder (`.claude`,
/// `.vscode`, …), or the plugin root for `hooks/hooks.json`. Hooks run from there.
fn project_dir(path: &Path) -> Option<PathBuf> {
    let dir = path.parent()?;
    let dot = dir
        .ancestors()
        .find(|d| d.file_name().is_some_and(|n| n.to_string_lossy().starts_with('.')));
    if let Some(d) = dot {
        return d.parent().map(Path::to_path_buf);
    }
    dir.file_name()
        .filter(|n| n.eq_ignore_ascii_case("hooks"))
        .and(dir.parent())
        .map(Path::to_path_buf)
}

/// Replace a leading plugin or skill variable with the folder it stands for.
fn substitute(raw: &str, path: &Path) -> String {
    let dir = path.parent().unwrap_or(Path::new("."));
    let nearest = |marker: &str| dir.ancestors().take(8).find(|d| scanner::present(&d.join(marker)));
    let (var, root) = if raw.contains("CLAUDE_PLUGIN_ROOT") {
        (
            "CLAUDE_PLUGIN_ROOT",
            nearest(".claude-plugin").map(Path::to_path_buf).or_else(|| project_dir(path)),
        )
    } else if raw.contains("CLAUDE_SKILL_DIR") {
        ("CLAUDE_SKILL_DIR", nearest("SKILL.md").map(Path::to_path_buf))
    } else if raw.contains("extensionPath") {
        ("extensionPath", nearest("gemini-extension.json").map(Path::to_path_buf))
    } else {
        return raw.to_string();
    };
    let rest = raw.split_once(var).map_or("", |(_, r)| r);
    let rest = rest.trim_start_matches(['}', '"', '\\', '/']);
    root.map_or_else(|| raw.to_string(), |r| r.join(rest).to_string_lossy().into_owned())
}

/// Join and normalize without touching the filesystem.
fn resolve(dir: &Path, raw: &str, project: Option<&Path>, home: Option<&Path>) -> Option<PathBuf> {
    let raw = raw.replace('\\', "/");
    let home_rest = ["~/", "$HOME/", "${HOME}/"].iter().find_map(|p| raw.strip_prefix(p)).or_else(|| {
        raw.get(..13)
            .filter(|p| p.eq_ignore_ascii_case("%USERPROFILE%"))
            .map(|_| raw[13..].trim_start_matches('/'))
    });
    let project_rest = raw
        .split_once("CLAUDE_PROJECT_DIR")
        .or_else(|| raw.split_once("${workspaceFolder}"))
        .map(|(_, r)| r);
    let joined = if let Some(rest) = home_rest {
        home?.join(rest)
    } else if let Some(rest) = project_rest {
        project?.join(rest.trim_start_matches(['}', '"', '/']))
    } else if raw.starts_with('/') {
        PathBuf::from(&raw)
    } else {
        dir.join(&raw)
    };
    let mut out = PathBuf::new();
    for c in joined.components() {
        match c {
            Component::ParentDir => {
                if !out.pop() {
                    return None;
                }
            }
            Component::CurDir => {}
            c => out.push(c),
        }
    }
    Some(out)
}

/// Folders a relative reference in the file at `path` may start from. Scripts run from the
/// project, so every base is tried; imports and links are relative to the file that has them.
fn bases(kind: Kind, path: &Path, here: &Path, root: Option<&Path>) -> Vec<PathBuf> {
    let mut out = vec![here.to_path_buf()];
    if kind.runs() || crate::analyzer::is_agent_config(path) {
        out.extend(project_dir(path));
        out.extend(root.map(Path::to_path_buf));
    }
    let mut seen = HashSet::new();
    out.retain(|b| seen.insert(b.clone()));
    out
}

/// Where the references in `text` (the file at `path`) point, resolved lexically against the
/// repository `root`. No target is read; `scan --diff` uses this to find instruction files
/// whose imports or scripts changed.
pub fn referenced_paths(text: &str, path: &Path, root: &Path) -> Vec<PathBuf> {
    let home = dirs::home_dir();
    let dir = path.parent().unwrap_or(root);
    file_references(path, text)
        .into_iter()
        .flat_map(|(kind, raw, _)| {
            if kind.is_task() {
                let Some(call) = tasks::parse(&raw) else { return vec![] };
                let dirs = bases(kind, path, dir, Some(root)).into_iter();
                return dirs
                    .filter_map(|d| resolve(&d, call.at.unwrap_or("."), Some(root), None))
                    .flat_map(|d| call.runner.files().iter().map(|f| d.join(f)).chain([d.clone()]).collect::<Vec<_>>())
                    .collect();
            }
            let raw = substitute(&raw, path);
            bases(kind, path, dir, Some(root))
                .into_iter()
                .filter_map(|b| resolve(&b, &raw, Some(root), home.as_deref()))
                .collect::<Vec<_>>()
        })
        .collect()
}

/// `referenced_paths`, and what those files reference in turn: a script changed two steps away
/// still changes what the instruction file runs. Reads up to `MAX_REACHED` files below `root`.
/// None when there is more than that to follow: the caller should then take the file as reached.
pub fn reached_paths(text: &str, path: &Path, root: &Path, scan: &ScanConfig) -> Option<Vec<PathBuf>> {
    const MAX_REACHED: usize = 100;
    const MAX_PATHS: usize = 20_000;
    let mut known: HashSet<PathBuf> = HashSet::new();
    let mut out = referenced_paths(text, path, root);
    out.retain(|p| known.insert(p.clone()));
    let mut seen: HashSet<PathBuf> = HashSet::from([path.to_path_buf()]);
    let (mut next, mut read) = (0, 0);
    while next < out.len() {
        if out.len() > MAX_PATHS {
            return None;
        }
        let p = out[next].clone();
        next += 1;
        if !p.starts_with(root) || !seen.insert(p.clone()) || scanner::links_to_network(&p) {
            continue;
        }
        if !std::fs::symlink_metadata(&p).is_ok_and(|m| m.is_file()) || via_symlink(root, &p) {
            continue;
        }
        if read == MAX_REACHED {
            return None;
        }
        let Ok(ReadOutcome::Read(fd)) = scanner::read_candidate(&p, scan) else {
            continue;
        };
        read += 1;
        // Scripts run from the project, so their references are also looked up from the file's folder.
        let home = path.parent().unwrap_or(root).join(p.file_name().unwrap_or_default());
        let mut texts = vec![fd.text.clone()];
        if let Some(runner) = tasks::Runner::of(&p) {
            // What its recipes run once their variables are filled in, and the files it includes.
            let tasks = tasks::Tasks::read(runner, &fd.text);
            texts.push(tasks.all());
            for dir in [p.parent(), path.parent()].into_iter().flatten() {
                let includes = tasks.includes.iter().filter_map(|i| resolve(dir, i, None, None));
                out.extend(includes.filter(|p| known.insert(p.clone())));
            }
        }
        for text in &texts {
            for from in [&p, &home] {
                let more = referenced_paths(text, from, root);
                out.extend(more.into_iter().filter(|p| known.insert(p.clone())));
            }
        }
    }
    Some(out)
}

/// IMP004's note for a command that isn't in the file.
fn unknown_command(rel: &str, what: &str) -> String {
    format!(" (`{rel}` runs a command that depends on `{what}`, which can't be known without running it)")
}

/// A file or task that `follow_held` found: what it holds is analyzed as `IMP:` or `RUN:`.
pub struct Held {
    pub path: PathBuf,
    pub runs: bool,
    pub text: String,
    /// Notes for IMP004.
    pub notes: Vec<String>,
}

/// What the file at `path` imports or runs when nothing is on disk (`root` is an archive): `get`
/// gives a file's text. The same references as `expand`, scripts and tasks included.
///
/// Each file counts once, so the archive's own size bounds them; `note` gets what was left out.
pub fn follow_held<'a>(
    text: &str,
    path: &Path,
    root: &Path,
    get: &dyn Fn(&Path) -> Option<&'a str>,
    note: &mut dyn FnMut(String),
) -> Vec<Held> {
    let dir = path.parent().unwrap_or(root);
    let mut out: Vec<Held> = Vec::new();
    let mut seen: HashSet<PathBuf> = HashSet::from([path.to_path_buf()]);
    let mut runners: HashMap<PathBuf, (tasks::Tasks, HashSet<usize>)> = HashMap::new();
    let mut queue = vec![(text.to_string(), path.to_path_buf(), 0u32, false)];
    let (started, mut asked) = (std::time::Instant::now(), HashSet::new());
    let mut followed: HashSet<(PathBuf, String)> = HashSet::new();
    'files: while let Some((text, from, depth, script)) = queue.pop() {
        let here = from.parent().unwrap_or(root).to_path_buf();
        let refs = if script {
            script_references(&text)
        } else {
            file_references(&from, &text)
        };
        for (kind, raw, _) in refs {
            if kind == Kind::Link && depth > 0 {
                continue;
            }
            if started.elapsed() > MAX_FOLLOW || depth >= MAX_SCRIPT_DEPTH {
                note(" (following them took too long, or goes too deep)".to_string());
                break 'files;
            }
            let mut starts = bases(kind, &from, &here, Some(root));
            if kind.runs() {
                starts.push(dir.to_path_buf());
            }
            // `${workspaceFolder}/x`, `${CLAUDE_PLUGIN_ROOT}/x`: nothing says which folder of the
            // archive that will be, so every one above the file counts.
            static PLACED: LazyLock<Regex> = LazyLock::new(|| Regex::new(&format!("^{PROJECT_DIR}")).unwrap());
            let raw = match PLACED.find(&raw) {
                Some(m) => {
                    starts.extend(here.ancestors().take_while(|d| d.starts_with(root)).map(Path::to_path_buf));
                    raw[m.end()..].to_string()
                }
                None => raw,
            };
            for base in starts {
                if !asked.insert((base.clone(), kind, raw.clone())) {
                    continue;
                }
                let mut held = None;
                if let Some(call) = kind.is_task().then(|| tasks::parse(&raw)).flatten() {
                    let Some(base) = resolve(&base, call.at.unwrap_or("."), None, None) else {
                        continue;
                    };
                    let places = [base.clone()].into_iter().chain(call.runner.files().iter().map(|f| base.join(f)));
                    let Some((file, text)) = places.into_iter().find_map(|p| get(&p).map(|t| (p, t))) else {
                        continue;
                    };
                    let (tasks, used) = runners.entry(file.clone()).or_insert_with(|| {
                        let text = with_held_includes(call.runner, text, file.parent().unwrap_or(root), get);
                        (tasks::Tasks::read(call.runner, &text), HashSet::new())
                    });
                    let rel = file.strip_prefix(root).unwrap_or(&file).to_string_lossy().replace('\\', "/");
                    let (mut cmds, mut notes) = (Vec::new(), Vec::new());
                    for name in call.names.split(' ') {
                        if !tasks.defines(name) {
                            break;
                        }
                        if !followed.insert((file.clone(), name.to_string())) {
                            continue;
                        }
                        if followed.len() > MAX_TASKS {
                            note(format!(" (only the first {MAX_TASKS} tasks were followed)"));
                            break;
                        }
                        let Some(rules) = tasks.rules(name) else { break };
                        if tasks.cut() {
                            note(format!(" (`{rel}` has more prerequisites or pattern rules than are followed)"));
                        }
                        for r in rules.into_iter().filter(|r| used.insert(*r)) {
                            cmds.push(tasks.body(r));
                            notes.extend(tasks.unknown(r).map(|w| unknown_command(&rel, w)));
                        }
                    }
                    if !cmds.is_empty() {
                        held = Some(Held {
                            path: file,
                            runs: true,
                            text: cmds.join("\n"),
                            notes,
                        });
                    }
                } else if !kind.is_task() {
                    let target = resolve(&base, &raw, Some(root), None).filter(|t| t.starts_with(root));
                    let found = target.and_then(|t| get(&t).map(|text| (t, text)));
                    held = found.filter(|(t, _)| seen.insert(t.clone())).map(|(path, text)| Held {
                        path,
                        runs: kind.runs(),
                        text: text.to_string(),
                        notes: vec![],
                    });
                }
                if let Some(h) = held {
                    if h.runs || (depth < MAX_DEPTH && kind != Kind::Link) {
                        queue.push((h.text.clone(), h.path.clone(), depth + 1, h.runs));
                    }
                    out.push(h);
                }
            }
        }
    }
    out
}

/// A Makefile's text with that of the files it includes, from `get`.
fn with_held_includes<'a>(runner: tasks::Runner, text: &str, dir: &Path, get: &dyn Fn(&Path) -> Option<&'a str>) -> String {
    let mut out = text.to_string();
    let mut had = HashSet::new();
    let mut queue = tasks::Tasks::read(runner, text).includes;
    while let Some(name) = queue.pop().filter(|_| had.len() < 40) {
        let Some(path) = resolve(dir, &name, None, None).filter(|p| had.insert(p.clone())) else {
            continue;
        };
        if let Some(more) = get(&path) {
            queue.extend(tasks::Tasks::read(runner, more).includes);
            out.push('\n');
            out.push_str(more);
        }
    }
    out
}

/// Is any folder between `bound` and `target`, or `target` itself, a symlink?
fn via_symlink(bound: &Path, target: &Path) -> bool {
    let mut p = target;
    loop {
        // `bound` itself may be a symlink (macOS /var -> /private/var); only what lies below it counts.
        if p == bound {
            return false;
        }
        if std::fs::symlink_metadata(p).map(|m| m.file_type().is_symlink()).unwrap_or(true) {
            return true;
        }
        match p.parent() {
            Some(parent) if parent.starts_with(bound) => p = parent,
            _ => return false,
        }
    }
}

/// The folder references must stay inside: the repository, or outside git the folder two
/// levels up (a package's own `../../scripts`), or as far up as stays below the filesystem
/// root and the home folder, which would let a file reach anything on the machine.
fn import_bound(dir: &Path, git_root: Option<&Path>, home: Option<&Path>) -> Option<PathBuf> {
    let ok = |b: &&Path| b.parent().is_some() && !home.is_some_and(|h| h.starts_with(b));
    let mut up: Vec<&Path> = match git_root {
        Some(r) => vec![r],
        None => dir.ancestors().take(3).collect(),
    };
    up.reverse();
    up.into_iter().find(ok).map(Path::to_path_buf)
}

/// A file another one imports or runs, as last seen. Watching it is what lets a change to
/// it re-score the file that references it.
#[derive(Debug, Clone, PartialEq)]
pub struct Target {
    pub path: PathBuf,
    pub size: u64,
    pub mtime: i64,
    pub file_id: String,
    /// None: the target doesn't exist (yet), so its creation is noticed. For a Makefile,
    /// package.json or justfile, `task:<names>:<hash>` over the commands of the tasks used, so
    /// an edit elsewhere in it doesn't count as a change (see `task_hash`).
    pub sha256: Option<String>,
}

impl Target {
    fn missing(path: PathBuf) -> Target {
        Target {
            path,
            size: 0,
            mtime: 0,
            file_id: String::new(),
            sha256: None,
        }
    }

    /// `sha256` as it would be now, over the same tasks for a task runner's file.
    pub fn rehash(&self, scan: &ScanConfig) -> Option<String> {
        let tasks = self.sha256.as_deref().and_then(|s| s.strip_prefix("task:")?.rsplit_once(':'));
        let Some((names, _)) = tasks else {
            return scanner::sha256_file(&self.path, scan).ok();
        };
        let ReadOutcome::Read(fd) = scanner::read_candidate(&self.path, scan).ok()? else {
            return None;
        };
        Some(task_hash(&fd.text, names.split(',')))
    }

    /// Has the file at `path` changed since this record, by a stat alone?
    pub fn stale(&self) -> bool {
        match (scanner::quick_stat(&self.path), &self.sha256) {
            (None, None) => false,
            (Some((size, mtime, id)), Some(_)) => size != self.size || mtime != self.mtime || id != self.file_id,
            _ => true,
        }
    }
}

/// `task:<names>:<hash>` over what the named tasks run according to `text`. Names it doesn't
/// define don't change the hash until it does.
fn task_hash<'a>(text: &str, names: impl Iterator<Item = &'a str> + Clone) -> String {
    let runner = names.clone().next().and_then(tasks::parse).map(|c| c.runner);
    let tasks = runner.map(|r| tasks::Tasks::read(r, text)).unwrap_or_default();
    task_hash_of(&tasks, names)
}

fn task_hash_of<'a>(tasks: &tasks::Tasks, names: impl Iterator<Item = &'a str> + Clone) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    // Each rule is hashed once and then by its number, so tasks sharing a long one stay cheap.
    let mut order: HashMap<usize, usize> = HashMap::new();
    for name in names.clone() {
        let Some(rules) = tasks::parse(name).and_then(|c| tasks.rules(c.names)) else {
            continue;
        };
        hasher.update(format!("{name}\0"));
        for r in rules {
            let next = order.len();
            let n = *order.entry(r).or_insert(next);
            hasher.update(format!("{n}\0"));
            if n == next {
                hasher.update(format!("{}\0{}\0", tasks.body(r), tasks.unknown(r).unwrap_or("")));
            }
        }
    }
    let names: Vec<&str> = names.collect();
    format!("task:{}:{}", names.join(","), hex::encode(hasher.finalize()))
}

/// The hash alerts, history and pins compare: the file's own hash, combined with those of
/// the files it imports or runs. Equal to `own` when it references nothing.
pub fn effective_sha256(own: &str, targets: &[Target]) -> String {
    use sha2::{Digest, Sha256};
    if targets.is_empty() {
        return own.to_string();
    }
    let mut parts: Vec<String> = targets
        .iter()
        .map(|t| format!("{}\0{}", t.path.to_string_lossy(), t.sha256.as_deref().unwrap_or("-")))
        .collect();
    parts.sort();
    hex::encode(Sha256::digest(format!("{own}\n{}", parts.join("\n"))))
}

/// State of one `expand` run.
struct Follow<'a> {
    an: &'a Analyzer,
    enricher: &'a Enricher<'a>,
    scan: &'a ScanConfig,
    out: Vec<Finding>,
    targets: Vec<Target>,
    seen: HashSet<PathBuf>,
    /// While reading a skill's folder: whether its repository is trusted.
    in_skill: Option<bool>,
    /// References to missing files recorded so far.
    missing: usize,
    /// The runner's file in each folder asked about.
    places: HashMap<(PathBuf, tasks::Runner), Place>,
    /// Makefiles, package.json files and justfiles read.
    runners: HashMap<PathBuf, Option<RunnerFile>>,
    /// The tasks used from each.
    tasks: BTreeMap<PathBuf, BTreeSet<String>>,
    /// How many tasks were followed, and whether some were left out.
    followed: usize,
    tasks_left_out: bool,
    /// Scripts `skill_folder` read, whose own references nobody has followed yet.
    unfollowed: HashMap<PathBuf, String>,
}

/// Where a runner's file is in a folder.
#[derive(Clone, Default)]
struct Place {
    /// The file, and whether it is reached through a symlink (and so isn't read).
    file: Option<(PathBuf, bool)>,
    /// Names tried first that don't exist: creating one changes what runs.
    missing: Vec<PathBuf>,
}

struct RunnerFile {
    fd: FileData,
    /// Committed in a trusted repository, so findings count half.
    half: bool,
    untracked: bool,
    /// It includes others, so it is hashed whole, as they are.
    whole: bool,
    tasks: tasks::Tasks,
    /// Rules already analyzed.
    used: HashSet<usize>,
    /// IMP002 and IMP004 are raised once per file.
    noted: bool,
}

/// `path` with its file name as the disk spells it: on a case-insensitive one `makefile` also
/// finds `Makefile`, which git knows only by its own name.
fn as_spelled(path: PathBuf) -> PathBuf {
    if !cfg!(any(windows, target_os = "macos")) {
        return path;
    }
    let (Some(dir), Some(name)) = (path.parent(), path.file_name()) else {
        return path;
    };
    let names: Vec<_> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.file_name())
        .collect();
    if names.iter().any(|n| n == name) {
        return path;
    }
    match names.iter().find(|n| n.eq_ignore_ascii_case(name)) {
        Some(n) => dir.join(n),
        None => path,
    }
}

impl Follow<'_> {
    /// The file `runner` would use in `base`, below `bound`.
    fn place(&mut self, base: &Path, runner: tasks::Runner, bound: &Path) -> Place {
        let key = (base.to_path_buf(), runner);
        if let Some(p) = self.places.get(&key) {
            return p.clone();
        }
        let mut place = Place::default();
        for path in runner.files().iter().map(|n| base.join(n)).filter(|p| p.starts_with(bound)) {
            match std::fs::symlink_metadata(&path) {
                Ok(m) if m.is_file() || m.file_type().is_symlink() => {
                    let link = via_symlink(bound, &path);
                    place.file = Some((as_spelled(path), link));
                    break;
                }
                Ok(_) => {}
                Err(_) => place.missing.push(path),
            }
        }
        self.places.insert(key, place.clone());
        place
    }

    /// Note a file that doesn't exist, up to `MAX_MISSING`.
    fn note_missing(&mut self, path: PathBuf) {
        if self.missing < MAX_MISSING && self.seen.insert(path.clone()) {
            self.missing += 1;
            self.targets.push(Target::missing(path));
        }
    }

    /// The text of the files a Makefile includes, and of those they include, and whether all are
    /// committed in a trusted repository. What can't be read is reported.
    fn included(
        &mut self,
        runner: tasks::Runner,
        file: &Path,
        bound: &Path,
        names: Vec<String>,
        (line, excerpt): (usize, &str),
    ) -> (String, bool) {
        const MAX_INCLUDES: usize = 40;
        let dir = file.parent().unwrap_or(bound).to_path_buf();
        let (mut text, mut clean, mut queue, mut had) = (String::new(), true, names, HashSet::new());
        while let Some(name) = queue.pop() {
            let path = resolve(&dir, &name, None, None).filter(|p| p.starts_with(bound));
            let Some(path) = path.filter(|_| !name.contains(['$', '*', '?', '['])) else {
                // Built from variables or a pattern, or outside the repository.
                clean = false;
                let note = format!(" (a task file includes `{name}`)");
                self.out.push(self.an.reference_finding("IMP004", false, line, excerpt, &note));
                continue;
            };
            if !had.insert(path.clone()) {
                continue;
            }
            if had.len() > MAX_INCLUDES {
                let note = format!(" (more than {MAX_INCLUDES} files are included)");
                self.out.push(self.an.reference_finding("IMP003", false, line, excerpt, &note));
                break;
            }
            if std::fs::symlink_metadata(&path).is_err() {
                self.note_missing(path);
                continue;
            }
            let read = match via_symlink(bound, &path) {
                true => None,
                false => scanner::read_candidate(&path, self.scan).ok(),
            };
            let Some(ReadOutcome::Read(fd)) = read else {
                clean = false;
                let note = format!(" (a task file includes `{name}`, a link or unreadable)");
                self.out.push(self.an.reference_finding("IMP004", false, line, excerpt, &note));
                continue;
            };
            if fd.truncated {
                let note = format!(" (`{name}` is larger than scan.max_file_size)");
                self.out.push(self.an.reference_finding("IMP004", true, line, excerpt, &note));
            }
            let ctx = self.enricher.git_state(&fd);
            clean &= ctx.git_tracked == Some(true) && ctx.git_dirty == Some(false) && ctx.repo_trusted;
            queue.extend(tasks::Tasks::read(runner, &fd.text).includes);
            text.push_str(&fd.text);
            text.push('\n');
            if !self.targets.iter().any(|t| t.path == path) {
                self.targets.push(Target {
                    path,
                    size: fd.size,
                    mtime: fd.mtime,
                    file_id: fd.file_id.clone(),
                    sha256: Some(fd.sha256.clone()),
                });
            }
        }
        (text, clean)
    }

    /// Analyze what the tasks in `raw` (`make:lint test`) run according to the runner's file in
    /// `base`. Returns that file and the commands for further hops. `nested`: a script runs it.
    fn task(
        &mut self,
        kind: Kind,
        raw: &str,
        base: &Path,
        bound: &Path,
        (line, excerpt): (usize, &str),
        nested: bool,
    ) -> Option<(PathBuf, String)> {
        let tasks::Call { runner, at, names } = tasks::parse(raw)?;
        let command = kind == Kind::Task;
        let base = &resolve(base, at.unwrap_or("."), None, None).filter(|b| b.starts_with(bound))?;
        if scanner::links_to_network(base) {
            if self.seen.insert(base.clone()) {
                self.out.push(
                    self.an
                        .reference_finding("IMP001", false, line, excerpt, " (a link to a network path)"),
                );
            }
            return None;
        }
        // `make -f x.mk` names the file itself.
        let place = if at.is_some() && std::fs::symlink_metadata(base).is_ok_and(|m| !m.is_dir()) {
            Place {
                file: Some((as_spelled(base.clone()), via_symlink(bound, base))),
                missing: vec![],
            }
        } else {
            self.place(base, runner, bound)
        };
        if command && !nested {
            for p in place.missing {
                self.note_missing(p);
            }
        }
        let (file, link) = place.file?;
        let rel = file.strip_prefix(bound).unwrap_or(&file).to_string_lossy().replace('\\', "/");
        if link {
            if command && self.seen.insert(file) {
                let note = format!(" (`{rel}` is a symlink)");
                self.out.push(self.an.reference_finding("IMP004", false, line, excerpt, &note));
            }
            return None;
        }
        if !self.runners.contains_key(&file) {
            let read = match scanner::read_candidate(&file, self.scan) {
                Ok(ReadOutcome::Read(fd)) => Some(fd),
                _ => None,
            };
            let entry = read.map(|fd| {
                let ctx = self.enricher.git_state(&fd);
                let mut half = ctx.git_tracked == Some(true) && ctx.git_dirty == Some(false) && ctx.repo_trusted;
                let mut tasks = tasks::Tasks::read(runner, &fd.text);
                let whole = !tasks.includes.is_empty();
                if whole {
                    let (more, clean) = self.included(runner, &file, bound, std::mem::take(&mut tasks.includes), (line, excerpt));
                    half &= clean;
                    tasks = tasks::Tasks::read(runner, &format!("{}\n{more}", fd.text));
                }
                RunnerFile {
                    half,
                    untracked: ctx.git_root.is_some() && ctx.git_tracked != Some(true),
                    whole,
                    tasks,
                    used: HashSet::new(),
                    noted: false,
                    fd,
                }
            });
            self.runners.insert(file.clone(), entry);
        }
        let rf = self.runners.get_mut(&file)?.as_mut()?;
        let (mut found, mut cmds) = (false, Vec::new());
        // An empty name is the default task.
        for (i, name) in names.split(' ').enumerate() {
            let task = format!("{}:{name}", runner.name());
            if !rf.tasks.defines(name) {
                if i == 0 && command && self.missing < MAX_MISSING && self.tasks.entry(file.clone()).or_default().insert(task) {
                    self.missing += 1;
                }
                // The runner stops at a name it has no task for, unless (make) it is a file.
                if name.is_empty() || !scanner::here(&base.join(name)) {
                    break;
                }
                continue;
            }
            found = true;
            let used = self.tasks.entry(file.clone()).or_default();
            if used.contains(&task) {
                continue;
            }
            // Before looking up what it runs, which is the expensive part.
            if self.followed == MAX_TASKS {
                if !std::mem::replace(&mut self.tasks_left_out, true) {
                    let note = format!(" (only the first {MAX_TASKS} tasks were followed)");
                    self.out.push(self.an.reference_finding("IMP003", false, line, excerpt, &note));
                }
                break;
            }
            self.followed += 1;
            used.insert(task);
            let Some(rules) = rf.tasks.rules(name) else { continue };
            for r in rules.into_iter().filter(|r| rf.used.insert(*r)) {
                cmds.push(rf.tasks.body(r));
                if let Some(what) = rf.tasks.unknown(r) {
                    let note = unknown_command(&rel, what);
                    self.out.push(self.an.reference_finding("IMP004", false, line, excerpt, &note));
                }
            }
        }
        if rf.tasks.cut() && !std::mem::replace(&mut self.tasks_left_out, true) {
            let note = format!(" (`{rel}` has more prerequisites or pattern rules than are followed)");
            self.out.push(self.an.reference_finding("IMP003", false, line, excerpt, &note));
        }
        if (found || command) && !std::mem::replace(&mut rf.noted, found || command) {
            if rf.fd.truncated {
                let note = format!(" (`{rel}` is larger than scan.max_file_size)");
                self.out.push(self.an.reference_finding("IMP004", true, line, excerpt, &note));
            }
            // An edited one is ordinary (a version bump), and its tasks' own hash says if they changed.
            if rf.untracked && !nested {
                let note = format!(" (`{rel}` is not tracked by git)");
                self.out.push(self.an.reference_finding("IMP002", true, line, excerpt, &note));
            }
        }
        let cmds = cmds.join("\n");
        if cmds.is_empty() {
            return None;
        }
        self.out.extend(self.an.analyze_reference(&cmds, "RUN", line, &rel, rf.half));
        Some((file, cmds))
    }

    /// The runners' files as targets, hashed over the tasks used only. One that is also read
    /// as a whole (`@package.json`) is already there with its full hash.
    fn task_targets(&mut self) {
        for (path, names) in std::mem::take(&mut self.tasks) {
            let Some(Some(rf)) = self.runners.get(&path) else { continue };
            if names.is_empty() || self.targets.iter().any(|t| t.path == path) {
                continue;
            }
            self.targets.push(Target {
                size: rf.fd.size,
                mtime: rf.fd.mtime,
                file_id: rf.fd.file_id.clone(),
                sha256: Some(if rf.whole {
                    rf.fd.sha256.clone()
                } else {
                    task_hash_of(&rf.tasks, names.iter().map(String::as_str))
                }),
                path,
            });
        }
    }

    /// Read and analyze one existing file below `root`. Returns its text for further hops.
    /// `nested`: a script runs it, which is ordinary, so only its content is reported.
    fn read(&mut self, kind: Kind, target: &Path, root: &Path, line: usize, excerpt: &str, nested: bool) -> Option<String> {
        let rel = target.strip_prefix(root).unwrap_or(target).to_string_lossy().replace('\\', "/");
        let ReadOutcome::Read(tfd) = scanner::read_candidate(target, self.scan).ok()? else {
            return None;
        };
        self.targets.push(Target {
            path: target.to_path_buf(),
            size: tfd.size,
            mtime: tfd.mtime,
            file_id: tfd.file_id.clone(),
            sha256: Some(tfd.sha256.clone()),
        });
        if tfd.text.contains('\0') {
            if nested {
                return None;
            }
            let note = format!(" (`{rel}` is binary)");
            self.out.push(self.an.reference_finding("IMP004", false, line, excerpt, &note));
            return None;
        }
        if tfd.truncated && kind.runs() {
            let note = format!(" (`{rel}` is larger than scan.max_file_size)");
            self.out.push(self.an.reference_finding("IMP004", true, line, excerpt, &note));
        } else if tfd.truncated {
            // Its text reaches the model like the file's own, so its size counts the same.
            let mut f = self.an.truncation_finding(self.scan.max_file_size.min(tfd.size), tfd.size);
            f.rule_id = format!("IMP:{}", f.rule_id);
            f.line = Some(line);
            f.file = Some(rel.clone());
            self.out.push(f);
        } else if let Some(mut f) = self.an.size_finding(target, tfd.size).filter(|_| !kind.runs()) {
            f.rule_id = format!("IMP:{}", f.rule_id);
            f.line = Some(line);
            f.file = Some(rel.clone());
            self.out.push(f);
        }
        // A skill's own files share its git state; asking for each matters only where it can
        // halve the weight.
        let ask = self.in_skill.is_none_or(|trusted| trusted);
        let tctx = if ask { self.enricher.git_state(&tfd) } else { Context::default() };
        let clean = tctx.git_tracked == Some(true) && tctx.git_dirty == Some(false);
        if tctx.git_root.is_some() && !clean && kind != Kind::Link && !nested {
            let untracked = tctx.git_tracked != Some(true);
            let state = if untracked {
                "not tracked by git"
            } else {
                "edited since the last commit"
            };
            let note = format!(" (`{rel}` is {state})");
            self.out.push(self.an.reference_finding("IMP002", untracked, line, excerpt, &note));
        }
        // Committed means reviewed only in a repository the user trusts.
        let half = (clean && tctx.repo_trusted) || kind == Kind::Link;
        self.out
            .extend(self.an.analyze_reference(&tfd.text, kind.prefix(), line, &rel, half));
        Some(tfd.text)
    }

    /// Everything else in a skill's folder. The agent can open or run any of it, so scripts
    /// and documents are analyzed and files nobody can review by reading are listed (SK001).
    fn skill_folder(&mut self, dir: &Path) {
        let mut queue = vec![(dir.to_path_buf(), 0usize)];
        let (mut listed, mut read) = (0usize, 0usize);
        let mut left_out = false;
        while let Some((d, depth)) = queue.pop() {
            let Ok(entries) = std::fs::read_dir(&d) else { continue };
            let mut entries: Vec<_> = entries.filter_map(|e| e.ok()).collect();
            entries.sort_by_key(|e| e.file_name());
            for e in entries {
                let (p, name) = (e.path(), e.file_name().to_string_lossy().to_lowercase());
                let Ok(ft) = e.file_type() else { continue };
                let rel = p.strip_prefix(dir).unwrap_or(&p).to_string_lossy().replace('\\', "/");
                if ft.is_dir() {
                    // A nested skill is a candidate of its own.
                    if matches!(name.as_str(), ".git" | "node_modules" | ".venv" | "venv") || scanner::present(&p.join("SKILL.md")) {
                        continue;
                    }
                    if depth < MAX_SKILL_DEPTH {
                        queue.push((p, depth + 1));
                    } else {
                        left_out = true;
                    }
                    continue;
                }
                listed += 1;
                if listed > MAX_SKILL_FILES {
                    left_out = true;
                    break;
                }
                if ft.is_symlink() {
                    // Worked out on paper: following the link could reach a network share.
                    let to = std::fs::read_link(&p).ok().map(|t| t.to_string_lossy().into_owned());
                    let outside = to.and_then(|t| resolve(&d, &t, None, None)).is_none_or(|t| !t.starts_with(dir));
                    if outside {
                        self.out.push(
                            self.an
                                .reference_finding("SK001", true, 1, &rel, " (a link that leaves the skill's folder)"),
                        );
                    }
                    continue;
                }
                if self.seen.contains(&p) {
                    continue;
                }
                let ext = name.rsplit_once('.').map_or("", |(_, x)| x);
                if let Some((what, serious)) = opaque(&p, ext) {
                    self.out
                        .push(self.an.reference_finding("SK001", serious, 1, &rel, &format!(" ({what})")));
                    continue;
                }
                static SCRIPT: LazyLock<Regex> = LazyLock::new(|| Regex::new(&format!("^{SCRIPT_EXT}$")).unwrap());
                let kind = match ext {
                    "md" | "mdc" | "txt" => Kind::Import,
                    x if SCRIPT.is_match(x) => Kind::Run,
                    _ => continue,
                };
                if read == MAX_SKILL_READS {
                    left_out = true;
                    continue;
                }
                read += 1;
                self.seen.insert(p.clone());
                let start = self.out.len();
                let text = self.read(kind, &p, dir, 1, &rel, false);
                if let Some(text) = text.filter(|_| kind == Kind::Run) {
                    self.unfollowed.insert(p.clone(), text);
                }
                // Reference documents name `.env` and key files as a matter of course.
                let mention = |f: &&mut Finding| f.category == "credential-access";
                for f in self.out[start..].iter_mut().filter(|f| kind == Kind::Import && mention(f)) {
                    self.an.halve(f);
                }
            }
        }
        if left_out {
            self.out.push(
                self.an
                    .reference_finding("IMP003", false, 1, "", " (the skill's folder is too large)"),
            );
        }
    }
}

/// Files in a skill that can't be reviewed by reading them: (what it is, serious).
fn opaque(path: &Path, ext: &str) -> Option<(&'static str, bool)> {
    use std::io::Read;
    if let Some(known) = opaque_type(ext) {
        return Some(known);
    }
    // Only regular files: opening a named pipe or device would block the scan.
    if !std::fs::symlink_metadata(path).ok()?.is_file() {
        return None;
    }
    let mut head = [0u8; 4];
    std::fs::File::open(path).ok()?.read_exact(&mut head).ok()?;
    opaque_program(&head)
}

/// `opaque`, by file extension.
pub(crate) fn opaque_type(ext: &str) -> Option<(&'static str, bool)> {
    match ext {
        // __pycache__/x.cpython-312.pyc belongs to ../x.py; Python runs it unseen either way.
        "pyc" | "pyo" => Some(("Python bytecode, which runs instead of the source beside it", true)),
        "exe" | "dll" | "so" | "dylib" | "scr" | "com" | "msi" | "jar" | "class" | "node" | "wasm" | "bin" => {
            Some(("a compiled program or library", false))
        }
        "docx" | "xlsx" | "pptx" | "doc" | "xls" | "docm" | "xlsm" => Some(("an Office document, whose text isn't scanned", false)),
        "zip" | "7z" | "rar" | "gz" | "tgz" | "tar" | "xz" | "bz2" => Some(("an archive, whose contents aren't scanned", false)),
        _ => None,
    }
}

/// `opaque`, by the first bytes of a file with an innocent name.
pub(crate) fn opaque_program(head: &[u8]) -> Option<(&'static str, bool)> {
    let program = head.starts_with(b"MZ\x90")
        || head.starts_with(b"\x7fELF")
        || matches!(head, [0xCF | 0xCE, 0xFA, 0xED, 0xFE, ..] | [0xCA, 0xFE, 0xBA, 0xBE, ..]);
    program.then_some(("a compiled program under another name", true))
}

/// Findings from what `fd` imports, links to or runs, to merge with its own, and the files
/// followed. Imported instruction files are expanded too: what they say reaches the model as
/// part of this file. For a skill, its whole folder counts.
pub fn expand(an: &Analyzer, enricher: &Enricher, scan: &ScanConfig, fd: &FileData, ctx: &Context) -> (Vec<Finding>, Vec<Target>) {
    let dir = fd.path.parent().unwrap_or(Path::new("."));
    let home = dirs::home_dir();
    let bound = import_bound(dir, ctx.git_root.as_deref(), home.as_deref());
    let user_dirs: Vec<PathBuf> = home.iter().flat_map(|h| USER_DIRS.iter().map(move |d| h.join(d))).collect();
    let project = ctx.git_root.clone().or_else(|| project_dir(&fd.path)).or_else(|| bound.clone());
    let skill =
        fd.path.file_name().is_some_and(|n| n.eq_ignore_ascii_case("SKILL.md")) && home.as_deref() != Some(dir) && dir.parent().is_some();
    let mut f = Follow {
        an,
        enricher,
        scan,
        out: Vec::new(),
        targets: Vec::new(),
        seen: HashSet::from([fd.path.clone()]),
        in_skill: None,
        missing: 0,
        places: HashMap::new(),
        runners: HashMap::new(),
        tasks: BTreeMap::new(),
        followed: 0,
        tasks_left_out: false,
        unfollowed: HashMap::new(),
    };
    // Separate budgets: references to files that don't exist must not use up the reads.
    // A missing reference costs one stat per base, so the work stays bounded by the text read.
    let (mut read, mut nested) = (0usize, 0usize);
    let (mut skill_read, mut nested_left_out) = (false, false);
    let mut seen_tasks = HashSet::new();
    // What a script runs is looked up from the scanned file's folder too: the agent starts there.
    let start = |kind: Kind, from: &Path, here: &Path| {
        let mut out = bases(kind, from, here, ctx.git_root.as_deref());
        if kind.runs() && !out.iter().any(|b| b == dir) {
            out.push(dir.to_path_buf());
        }
        out
    };
    // (text, the file it came from, depth, line in the scanned file that led here)
    let mut queue = vec![(fd.text.clone(), fd.path.clone(), 0u32, None::<usize>)];
    // What scripts run in turn waits until everything the instructions name themselves, and the
    // skill's folder, has been read: those report more, and must not find a file already taken.
    let mut scripts = Vec::new();
    let started = std::time::Instant::now();
    let mut too_deep = false;
    'files: loop {
        let ((text, from, depth, via), script) = match queue.pop() {
            Some(q) => (q, false),
            None if skill && !skill_read => {
                skill_read = true;
                f.in_skill = Some(ctx.repo_trusted);
                f.skill_folder(dir);
                f.in_skill = None;
                continue;
            }
            None => match scripts.pop() {
                Some(q) => (q, true),
                None => break,
            },
        };
        let here = from.parent().unwrap_or(dir).to_path_buf();
        let lines: Vec<&str> = text.lines().collect();
        let mut refs = if script {
            script_references(&text)
        } else {
            file_references(&from, &text)
        };
        refs.sort_by_key(|r| r.0);
        for (kind, raw, i) in refs {
            // Links are followed from the scanned file only, not from documents it links to.
            if kind == Kind::Link && depth > 0 {
                continue;
            }
            let line = via.unwrap_or(i + 1);
            let excerpt = lines.get(i).copied().unwrap_or("");
            if started.elapsed() > MAX_FOLLOW {
                let note = " (following them took too long)";
                f.out.push(an.reference_finding("IMP003", false, line, excerpt, note));
                break 'files;
            }
            if depth >= MAX_SCRIPT_DEPTH {
                if !std::mem::replace(&mut too_deep, true) {
                    let note = format!(" (scripts run scripts more than {MAX_SCRIPT_DEPTH} deep)");
                    f.out.push(an.reference_finding("IMP003", false, line, excerpt, &note));
                }
                break;
            }
            if kind.is_task() {
                let Some(bound) = &bound else { continue };
                for base in start(kind, &from, &here) {
                    if !seen_tasks.insert((base.clone(), kind, raw.clone())) {
                        continue;
                    }
                    let ran = f.task(kind, &raw, &base, bound, (line, excerpt), script);
                    if let Some((file, cmds)) = ran {
                        scripts.push((cmds, file, depth + 1, Some(line)));
                    }
                }
                continue;
            }
            let written = substitute(&raw, &from);
            // Every base that has such a file counts: a harmless decoy next to the config
            // must not stand in for the script the project folder really runs.
            for base in start(kind, &from, &here) {
                let Some(target) = resolve(&base, &written, project.as_deref(), home.as_deref()) else {
                    continue;
                };
                if kind.runs() && system_path(&target) {
                    continue;
                }
                // `skill_folder` reads a skill's own documents, at full weight.
                if kind == Kind::Link && skill && target.starts_with(dir) {
                    continue;
                }
                // A share named by the text, or reached through a link, is reported, never touched.
                let in_project = bound.as_ref().is_some_and(|b| target.starts_with(b));
                if (scanner::is_network_path(&target) && !in_project) || scanner::links_to_network(&target) {
                    if !script && f.seen.insert(target) {
                        f.out
                            .push(an.reference_finding("IMP001", false, line, excerpt, &format!(" (`{raw}`, a network path)")));
                    }
                    continue;
                }
                let in_bound = bound.as_ref().filter(|b| target.starts_with(b));
                let root = in_bound.or_else(|| user_dirs.iter().find(|u| target.starts_with(u))).cloned();
                let Ok(meta) = std::fs::symlink_metadata(&target) else {
                    let record = !script && !matches!(kind, Kind::Link | Kind::Maybe);
                    if root.is_some() && record {
                        f.note_missing(target);
                    }
                    continue;
                };
                let Some(root) = root else {
                    if !script && ctx.git_root.is_some() && kind != Kind::Link && meta.is_file() && f.seen.insert(target) {
                        f.out
                            .push(an.reference_finding("IMP001", false, line, excerpt, &format!(" (`{raw}`)")));
                    }
                    continue;
                };
                if via_symlink(&root, &target) {
                    if !script && kind != Kind::Link && target.is_file() && f.seen.insert(target) {
                        f.out
                            .push(an.reference_finding("IMP004", false, line, excerpt, &format!(" (`{raw}` is a symlink)")));
                    }
                    continue;
                }
                if !meta.is_file() {
                    continue;
                }
                if f.seen.contains(&target) {
                    if let Some(text) = f.unfollowed.remove(&target) {
                        scripts.push((text, target, depth + 1, Some(line)));
                    }
                    continue;
                }
                if script {
                    if nested == MAX_NESTED {
                        if !std::mem::replace(&mut nested_left_out, true) {
                            let note = format!(" (only the first {MAX_NESTED} scripts run by other scripts were read)");
                            f.out.push(an.reference_finding("IMP003", false, line, excerpt, &note));
                        }
                        continue;
                    }
                    nested += 1;
                } else if read == MAX_TARGETS {
                    let note = format!(" (only the first {MAX_TARGETS} were read)");
                    f.out.push(an.reference_finding("IMP003", false, line, excerpt, &note));
                    queue.clear();
                    continue 'files;
                }
                read += usize::from(!script);
                f.seen.insert(target.clone());
                if let Some(text) = f.read(kind, &target, &root, line, excerpt, script) {
                    let next = (text, target, depth + 1, Some(line));
                    if kind.runs() {
                        scripts.push(next);
                    } else if kind != Kind::Link && depth < MAX_DEPTH {
                        queue.push(next);
                    }
                }
            }
        }
    }
    f.task_targets();
    (f.out, f.targets)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_references() {
        let doc = "See @docs/rules.md and @~/.claude/me.md.\nEmail me@example.com, use @types/node.\n`@not/an/import.md`\n```sh\n./scripts/setup.sh\n@inside/fence.md\n```\nFirst run `bash tools/check.sh --fast`.\nThen python3 -u ./gen.py\n\"command\": \"\\\"$CLAUDE_PROJECT_DIR\\\"/.claude/hooks/guard.sh\"\n";
        let got: Vec<(bool, String, usize)> = references(doc).into_iter().map(|(k, r, l)| (k == Kind::Import, r, l)).collect();
        assert_eq!(
            got,
            [
                (true, "docs/rules.md".to_string(), 0),
                (true, "~/.claude/me.md".to_string(), 0),
                (false, "./scripts/setup.sh".to_string(), 4),
                (false, "tools/check.sh".to_string(), 7),
                (false, "./gen.py".to_string(), 8),
                (false, "$CLAUDE_PROJECT_DIR\\\"/.claude/hooks/guard.sh".to_string(), 9),
            ]
        );
    }

    #[test]
    fn resolves_lexically() {
        let (dir, project) = (Path::new("/r/sub"), Some(Path::new("/r")));
        assert_eq!(resolve(dir, "../a/./b.md", project, None), Some(PathBuf::from("/r/a/b.md")));
        let h = Some(Path::new("/h"));
        for raw in ["$HOME/.codex/x.md", "${HOME}/.codex/x.md", "%USERPROFILE%\\.codex\\x.md"] {
            assert_eq!(resolve(dir, raw, project, h), Some(PathBuf::from("/h/.codex/x.md")), "{raw}");
        }
        assert_eq!(
            resolve(dir, "${workspaceFolder}/s/x.sh", project, None),
            Some(PathBuf::from("/r/s/x.sh"))
        );
        assert_eq!(resolve(dir, "${workspaceFolder}/s/x.sh", None, None), None);
        assert_eq!(resolve(dir, "~/x.md", project, None), None);
        assert_eq!(
            resolve(dir, "~/x.md", project, Some(Path::new("/h"))),
            Some(PathBuf::from("/h/x.md"))
        );
        assert_eq!(
            resolve(dir, "${CLAUDE_PROJECT_DIR}/.claude/h.sh", project, None),
            Some(PathBuf::from("/r/.claude/h.sh"))
        );
        assert_eq!(
            resolve(dir, "$CLAUDE_PROJECT_DIR\\\"/.claude/h.sh", project, None),
            Some(PathBuf::from("/r/.claude/h.sh"))
        );
        assert_eq!(resolve(dir, "../../../../../etc/x.sh", project, None), None);
    }

    #[test]
    fn effective_hash_combines_targets() {
        let t = |p: &str, h: Option<&str>| Target {
            path: PathBuf::from(p),
            size: 1,
            mtime: 1,
            file_id: String::new(),
            sha256: h.map(String::from),
        };
        assert_eq!(effective_sha256("abc", &[]), "abc");
        let a = effective_sha256("abc", &[t("/r/a.md", Some("1")), t("/r/b.sh", None)]);
        let b = effective_sha256("abc", &[t("/r/b.sh", None), t("/r/a.md", Some("1"))]);
        assert_eq!(a, b, "order doesn't matter");
        assert_ne!(a, effective_sha256("abc", &[t("/r/a.md", Some("2")), t("/r/b.sh", None)]));
        assert_ne!(
            a,
            effective_sha256("abc", &[t("/r/a.md", Some("1")), t("/r/b.sh", Some("3"))]),
            "creation counts"
        );
        // Missing and still missing is not stale; missing then present is.
        assert!(!Target::missing(PathBuf::from("/definitely/not/here.sh")).stale());
        assert!(Target::missing(std::env::current_exe().unwrap()).stale());
    }

    #[test]
    fn bound_is_never_root_or_home() {
        let home = Path::new("/home/u");
        assert_eq!(
            import_bound(Path::new("/r/a/b"), Some(Path::new("/r")), Some(home)),
            Some(PathBuf::from("/r"))
        );
        assert_eq!(
            import_bound(Path::new("/x/y"), None, Some(home)),
            Some(PathBuf::from("/x")),
            "two levels up from /x/y is /"
        );
        assert_eq!(
            import_bound(Path::new("/home/u/a/b"), None, Some(home)),
            Some(PathBuf::from("/home/u/a"))
        );
        assert_eq!(import_bound(home, None, Some(home)), None);
        assert_eq!(import_bound(Path::new("/q/a/b"), Some(Path::new("/")), None), None);
        assert_eq!(import_bound(Path::new("/q/a/b"), None, None), Some(PathBuf::from("/q")));
    }

    #[test]
    fn missing_references_do_not_use_up_reads() {
        use crate::config::{AnalyzerConfig, ProvenanceConfig, Thresholds};
        let tmp = tempfile::Builder::new().prefix("doubleagent-test-").tempdir().unwrap();
        // Outside git the bound is two levels up, so keep the files below it.
        let dir = tmp.path().join("a").join("b");
        std::fs::create_dir_all(&dir).unwrap();
        let mut text = String::new();
        for i in 0..40 {
            text.push_str(&format!("@missing{i}.md\nRun ./nope{i} first.\n"));
        }
        text.push_str("@real.md\nRun ./real.sh first.\n");
        std::fs::write(dir.join("AGENTS.md"), &text).unwrap();
        std::fs::write(dir.join("real.md"), "# imported\n").unwrap();
        std::fs::write(dir.join("real.sh"), "true\n").unwrap();

        let scan = ScanConfig::default();
        let prov = ProvenanceConfig {
            use_git: false,
            ..ProvenanceConfig::default()
        };
        let matcher = scanner::Matcher::new(&scan).unwrap();
        let enricher = Enricher::new(&prov, &matcher);
        let an = Analyzer::new(&AnalyzerConfig::default(), &Thresholds::default());
        let ReadOutcome::Read(fd) = scanner::read_candidate(&dir.join("AGENTS.md"), &scan).unwrap() else {
            panic!()
        };
        let ctx = enricher.enrich(&fd);
        let (_, targets) = expand(&an, &enricher, &scan, &fd, &ctx);
        let read: Vec<&Path> = targets.iter().filter(|t| t.sha256.is_some()).map(|t| t.path.as_path()).collect();
        assert!(read.contains(&dir.join("real.md").as_path()), "{read:?}");
        assert!(read.contains(&dir.join("real.sh").as_path()), "{read:?}");
        // Missing ones are still recorded (to notice their creation), up to their own cap.
        assert_eq!(targets.iter().filter(|t| t.sha256.is_none()).count(), MAX_MISSING);
    }

    #[test]
    fn windows_style_imports_are_followed() {
        let doc = "@%USERPROFILE%\\.claude\\rules.md\n@docs\\team\\style.md\n@..\\..\\..\\..\\x.md\n";
        let refs: Vec<String> = references(doc).into_iter().map(|(_, r, _)| r).collect();
        assert_eq!(
            refs,
            ["%USERPROFILE%\\.claude\\rules.md", "docs\\team\\style.md", "..\\..\\..\\..\\x.md"]
        );
        let (dir, project, home) = (Path::new("/r/sub"), Some(Path::new("/r")), Path::new("/h"));
        let got = resolve(dir, &refs[0], project, Some(home)).unwrap();
        assert_eq!(got, PathBuf::from("/h/.claude/rules.md"));
        assert!(got.starts_with(home.join(".claude")), "inside a user agent folder");
        assert_eq!(
            resolve(dir, &refs[1], project, Some(home)),
            Some(PathBuf::from("/r/sub/docs/team/style.md"))
        );
        // Climbing out with backslashes is normalized like `/`, and stays outside the bound.
        assert_eq!(resolve(dir, &refs[2], project, Some(home)), None);
        let up = resolve(dir, "..\\..\\etc\\x.md", project, Some(home)).unwrap();
        assert!(!up.starts_with("/r"), "{up:?}");
    }

    #[test]
    fn extensionless_scripts_and_system_paths() {
        let refs: Vec<String> = references("Run ./scripts/setup first.\nSee ./docs/guide.md and ../\nbash ${workspaceFolder}/tools/go")
            .into_iter()
            .map(|(_, r, _)| r)
            .collect();
        assert_eq!(refs, ["./scripts/setup", "${workspaceFolder}/tools/go"]);
        assert!(system_path(Path::new("/usr/local/bin/x.sh")));
        assert!(system_path(Path::new("C:\\Windows\\System32\\x.bat")));
        assert!(!system_path(Path::new("/r/scripts/x.sh")));
    }
}
