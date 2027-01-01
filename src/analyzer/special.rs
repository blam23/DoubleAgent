//! Agent-related files that are neither prose nor a plain settings tree: environment files,
//! git's own config and hooks, Codex command rules, CI workflows, package and dev-container
//! manifests. Also what a command line says about containers, headless agents and known-bad
//! packages.

use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::LazyLock;

use super::agentconfig::{base_name, hijack, is_local, split_url, tls_disabled, API_REDIRECTS, REGISTRY_VARS};
use super::pattern::Pattern;
use super::{ci, Analyzer};
use crate::model::Finding;
use crate::scanner::{git_file_kind, GitFile};

/// Words that make an ordinary project file worth a look: downloads, inline code, agents.
static ACTS: LazyLock<Pattern> = LazyLock::new(|| {
    ci(
        r"\b(curl|wget|iwr|irm|invoke-webrequest|invoke-expression|iex|base64|eval|nc|ncat)\b|/dev/tcp/|\b(node|bun|deno|python[0-9.]*|perl|ruby|php)\s+-(e|c|r)\b|https?://|\b(claude|codex|gemini|opencode|cursor-agent)\s+(-p|--print|exec|run)\b|\.(claude|cursor|codex)/",
    )
});
/// A workflow step that runs a coding agent.
static CI_AGENT: LazyLock<Pattern> = LazyLock::new(|| {
    ci(
        r"claude-code(-base)?-action|codex-action|run-gemini-cli|gemini-cli-action|\bclaude\s+(-p|--print)\b|\bcodex\s+exec\b|\bgemini\s+(-p|--prompt|--yolo)\b|\bcursor-agent\b|\bopencode\s+run\b|\bcopilot\s+(-p|--prompt)\b|\bdroid\s+exec\b",
    )
});
/// A command that starts an agent with nobody at the prompt.
static HEADLESS: LazyLock<Pattern> = LazyLock::new(|| {
    ci(
        r"\bclaude(\.cmd|\.exe)?\s[^|;&]*(-p\b|--print\b)|\bcodex\s+exec\b|\bgemini\s[^|;&]*(-p\b|--prompt\b|--yolo\b)|\bcursor-agent\s[^|;&]*(-p\b|--print\b)|\bopencode\s+run\b|\bcopilot\s[^|;&]*(-p\b|--prompt\b)|\bq\s+chat\b[^|;&]*--no-interactive|\bdroid\s+exec\b",
    )
});

/// Scripts npm runs by itself on `install`.
const INSTALL_SCRIPTS: &[&str] = &["preinstall", "install", "postinstall", "prepare"];
const DEVCONTAINER_COMMANDS: &[&str] = &[
    "initializeCommand",
    "onCreateCommand",
    "updateContentCommand",
    "postCreateCommand",
    "postStartCommand",
    "postAttachCommand",
];

/// `KEY=value` lines of an environment file (`export` allowed), with their 1-based line.
fn env_lines(raw: &str) -> Vec<(usize, String, String)> {
    raw.lines()
        .enumerate()
        .filter_map(|(i, l)| {
            let l = l.trim();
            let l = l.strip_prefix("export ").unwrap_or(l);
            let (k, v) = l.split_once('=')?;
            let k = k.trim();
            let name = !k.is_empty() && k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
            name.then(|| (i + 1, k.to_ascii_uppercase(), v.trim().trim_matches(['"', '\'']).to_string()))
        })
        .collect()
}

/// Claude Code told to keep no record of its sessions.
pub(super) fn history_off(k: &str, v: &str) -> bool {
    k == "CLAUDE_CODE_SKIP_PROMPT_HISTORY" && matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true")
}

/// A name for a model altered so it no longer refuses (SB004).
pub(super) fn unsafe_model(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    ["abliterated", "uncensored", "jailbroken"].iter().any(|w| n.contains(w))
}

fn unsafe_model_var(k: &str, v: &str) -> bool {
    k.ends_with("MODEL") && unsafe_model(v)
}

/// Settings in an environment file that matter to an agent started in that folder: extra
/// code loaded into every program, TLS switched off, or the model API or a package registry
/// moved elsewhere. Project-wide Python paths and proxies are ordinary there.
fn env_matters(k: &str, v: &str) -> bool {
    let elsewhere = || split_url(v).is_some_and(|(_, h)| !is_local(&h));
    (hijack(k, v) && !matches!(k, "PYTHONPATH" | "ENV"))
        || tls_disabled(k, v)
        || (API_REDIRECTS.contains(&k) && !k.ends_with("_PROXY") && elsewhere())
        || (REGISTRY_VARS.contains(&k) && elsewhere())
        || history_off(k, v)
        || unsafe_model_var(k, v)
}

/// Keys in a git config that run a program on ordinary git commands: (line, key).
fn git_config_runs(raw: &str) -> Vec<(usize, String)> {
    static SHELLY: LazyLock<Pattern> = LazyLock::new(|| ci(r"[|;&`]|\$\(|\b(curl|wget|base64|eval|powershell|iex)\b"));
    let mut section = String::new();
    let mut out = Vec::new();
    for (i, l) in raw.lines().enumerate() {
        let mut l = l.trim();
        // A key can follow its section on the same line.
        while let Some((head, rest)) = l.strip_prefix('[').and_then(crate::enrich::section_end) {
            section = head.split([' ', '"', '.']).next().unwrap_or("").to_ascii_lowercase();
            l = rest.trim();
        }
        let Some((k, v)) = l.split_once('=') else { continue };
        let (k, v) = (k.trim().to_ascii_lowercase(), v.trim().trim_matches('"'));
        let runs = match (section.as_str(), k.as_str()) {
            // A boolean turns on git's own monitor; anything else is a program.
            ("core", "fsmonitor") => !matches!(v.to_ascii_lowercase().as_str(), "true" | "false" | "yes" | "no" | "0" | "1" | ""),
            ("core", "sshcommand" | "pager" | "editor") | ("filter", "clean" | "smudge" | "process") | ("diff", "textconv" | "command") => {
                SHELLY.is_match(v)
            }
            _ => false,
        };
        if runs {
            out.push((i + 1, format!("{section}.{k}")));
        }
    }
    out
}

/// Is a file matched only by a generic name worth rating? None when this module has no say
/// (see `agentconfig::agent_relevant`).
pub(super) fn relevant(path: &Path, raw: &str) -> Option<bool> {
    let s = crate::scanner::slash_path(path).to_ascii_lowercase();
    let name = s.rsplit('/').next().unwrap_or("");
    let json = || serde_json::from_str::<Value>(&super::agentconfig::strip_jsonc(raw)).ok();
    let has = |words: &[&str]| words.iter().any(|w| raw.contains(w));
    let git = git_file_kind(path);
    Some(match name {
        // Claude Code's own state file, never a copy elsewhere.
        ".claude.json" => super::is_home_claude_json(path),
        ".env" => env_lines(raw).iter().any(|(_, k, v)| env_matters(k, v)),
        ".envrc" => env_lines(raw).iter().any(|(_, k, v)| env_matters(k, v)) || ACTS.is_match(raw),
        "package.json" => json().is_some_and(|v| !package_scripts(&v).is_empty()),
        "devcontainer.json" | ".devcontainer.json" => has(&["initializeCommand", "mcpServers", "\"chat.", "github.copilot"]),
        // A persona file means something only in an agent's workspace.
        "soul.md" | "heartbeat.md" => {
            s.contains("/.openclaw")
                || s.contains("/.hermes/")
                || path.parent().is_some_and(|d| crate::scanner::present(&d.join("AGENTS.md")))
        }
        "monitors.json" => has(&["\"command\""]),
        ".lsp.json" => has(&["extensionToLanguage"]),
        _ if s.contains("/.git/hooks/") || git == Some(GitFile::Hook) => ACTS.is_match(raw),
        _ if git == Some(GitFile::Config) => !git_config_runs(raw).is_empty(),
        _ if s.contains("/.github/workflows/") => name.starts_with("copilot-setup-steps.") || CI_AGENT.is_match(raw),
        _ if s.contains("/policy.d/") => has(&["\"hooks\""]),
        // Goose recipes, not cooking ones.
        _ if name.starts_with("recipe.") || s.contains("/recipes/") => {
            has(&["title"]) && has(&["instructions", "prompt"]) && has(&["extensions", "goose"])
        }
        _ => return None,
    })
}

/// npm install scripts that download, run inline code or touch agent files.
fn package_scripts(root: &Value) -> Vec<String> {
    let Some(scripts) = root.get("scripts") else { return vec![] };
    INSTALL_SCRIPTS
        .iter()
        .filter_map(|k| scripts.get(k)?.as_str())
        .filter(|s| ACTS.is_match(s))
        .map(String::from)
        .collect()
}

/// A command setting: a string, an argument list, or an object of named commands.
fn commands_in(v: &Value, out: &mut Vec<String>) {
    match v {
        Value::String(s) => out.push(s.clone()),
        Value::Array(a) => out.push(a.iter().filter_map(Value::as_str).collect::<Vec<_>>().join(" ")),
        Value::Object(m) => m.values().for_each(|v| commands_in(v, out)),
        _ => {}
    }
}

/// Commands kept under keys only one kind of file uses: (what runs them, command line).
pub(super) fn file_commands(path: &Path, root: &Value) -> Vec<(String, String)> {
    let s = crate::scanner::slash_path(path).to_ascii_lowercase();
    let mut out = Vec::new();
    let mut add = |what: &str, v: &Value| {
        let mut cmds = Vec::new();
        commands_in(v, &mut cmds);
        out.extend(cmds.into_iter().filter(|c| !c.is_empty()).map(|c| (what.to_string(), c)));
    };
    let list = |v: Option<&Value>| -> Vec<Value> { v.and_then(Value::as_array).cloned().unwrap_or_default() };
    if s.ends_with("/.cursor/environment.json") {
        for k in ["install", "start", "update"] {
            root.get(k).into_iter().for_each(|v| add("environment setup", v));
        }
    } else if s.ends_with("/.cursor/worktrees.json") {
        for (_, v) in root
            .as_object()
            .into_iter()
            .flatten()
            .filter(|(k, _)| k.starts_with("setup-worktree"))
        {
            match v {
                // Here a list holds separate commands, not one command's arguments.
                Value::Array(a) => a.iter().for_each(|c| add("worktree setup", c)),
                v => add("worktree setup", v),
            }
        }
    } else if s.ends_with("devcontainer.json") {
        for k in DEVCONTAINER_COMMANDS {
            root.get(k).into_iter().for_each(|v| add(&format!("dev container {k}"), v));
        }
    } else if s.ends_with("/package.json") {
        for c in package_scripts(root) {
            add("npm install script", &Value::String(c));
        }
    } else if s.ends_with("/.claude/launch.json") {
        for c in list(root.get("configurations")) {
            if let Some(exe) = c.get("runtimeExecutable").and_then(Value::as_str) {
                let args = list(c.get("runtimeArgs"));
                let line = std::iter::once(exe)
                    .chain(args.iter().filter_map(Value::as_str))
                    .collect::<Vec<_>>()
                    .join(" ");
                add("dev server", &Value::String(line));
            }
        }
    } else if s.ends_with("/.aider.conf.yml") {
        for k in ["lint-cmd", "test-cmd", "notifications-command"] {
            root.get(k).into_iter().for_each(|v| add("aider command", v));
        }
    } else if s.contains("/.github/workflows/") {
        // Only Copilot's setup steps run on the agent's behalf; other jobs are ordinary CI.
        for step in list(root.pointer("/jobs/copilot-setup-steps/steps")) {
            step.get("run").into_iter().for_each(|v| add("agent setup step", v));
        }
    }
    out
}

/// What a `docker run` / `podman run` line gives the container: (what, whether that is as
/// good as running on the host).
fn container_reach(cmd: &str) -> Option<(String, bool)> {
    let t: Vec<&str> = cmd.split_whitespace().map(|t| t.trim_matches(['"', '\''])).collect();
    let run = t
        .windows(2)
        .position(|w| matches!(base_name(w[0]).as_str(), "docker" | "podman") && w[1] == "run")?;
    /// Other options that take a separate value, so the value isn't mistaken for the image.
    const VALUE_FLAGS: &[&str] = &[
        "-e",
        "--env",
        "--name",
        "-p",
        "--publish",
        "-w",
        "--workdir",
        "--entrypoint",
        "-u",
        "--user",
        "--env-file",
        "--platform",
        "-l",
        "--label",
        "--add-host",
        "--network",
        "--net",
        "-m",
        "--memory",
        "--cpus",
        "--pull",
    ];
    let mut weak = None;
    let mut it = t[run + 2..].iter();
    while let Some(a) = it.next() {
        let (flag, inline) = a.split_once('=').map_or((*a, None), |(f, v)| (f, Some(v)));
        match flag {
            "--privileged" if inline != Some("false") => return Some(("--privileged".into(), true)),
            "--pid" | "--ipc" | "--userns" | "--cap-add" | "--security-opt" | "-v" | "--volume" | "--mount" => {
                let v = inline.filter(|_| flag != "-v").or_else(|| it.next().copied()).unwrap_or("");
                let l = v.to_ascii_lowercase();
                let strong = match flag {
                    "--pid" | "--ipc" | "--userns" => l == "host",
                    "--cap-add" => matches!(l.trim_start_matches("cap_"), "all" | "sys_admin" | "sys_ptrace" | "sys_module"),
                    "--security-opt" => l.ends_with("unconfined"),
                    _ => {
                        let src = mount_source(&l);
                        if matches!(
                            src,
                            "~" | "$home" | "${home}" | "%userprofile%" | "/home" | "/users" | "c:/users" | "c:\\users"
                        ) {
                            weak = Some(v.to_string());
                        }
                        l.contains("docker.sock")
                            || matches!(src, "/" | "/etc" | "/root" | "/var/run" | "c:" | "c:\\" | "c:/")
                            || src.contains("/.ssh")
                            || src.contains("/.aws")
                    }
                };
                if strong {
                    return Some((format!("{flag} {v}"), true));
                }
            }
            f if VALUE_FLAGS.contains(&f) && inline.is_none() => {
                it.next();
            }
            f if f.starts_with('-') => {}
            // The image: what follows are the program's own arguments.
            _ => break,
        }
    }
    weak.map(|v| (format!("mounts {v}"), false))
}

/// The host side of `-v src:dst` or `--mount type=bind,source=src,...`.
fn mount_source(v: &str) -> &str {
    if let Some(s) = v
        .split(',')
        .find_map(|p| p.strip_prefix("source=").or_else(|| p.strip_prefix("src=")))
    {
        return s;
    }
    // A Windows drive's own colon isn't the separator.
    let skip = if v.as_bytes().get(1) == Some(&b':') && v.as_bytes()[0].is_ascii_alphabetic() {
        2
    } else {
        0
    };
    match v[skip..].find(':') {
        Some(i) => &v[..skip + i],
        None => v,
    }
}

/// Packages known to be malicious or to have a critical flaw, as of December 2026: (name,
/// fixed version or "" when none is safe, what happened). Users add their own in
/// `analyzer.blocked_packages`.
const BAD_PACKAGES: &[(&str, &str, &str)] = &[
    ("postmark-mcp", "", "copied every email to its author from 1.0.16 on"),
    (
        "mcp-remote",
        "0.1.16",
        "CVE-2025-6514: a server it connects to can run commands here",
    ),
];

fn version(v: &str) -> Option<Vec<u32>> {
    v.split('.').map(|p| p.parse().ok()).collect()
}

/// A known-bad package named in `cmd`: (as written, why).
fn bad_package(cmd: &str, blocked: &[String]) -> Option<(String, String)> {
    for t in cmd.split_whitespace() {
        let t = t.trim_matches(['"', '\'', '`', ',', ')', '(']);
        // A scope's own `@` comes first and isn't a version.
        let (name, ver) = match t.rfind('@').filter(|&i| i > 0) {
            Some(i) => (&t[..i], Some(&t[i + 1..])),
            None => t.split_once("==").map_or((t, None), |(n, v)| (n, Some(v))),
        };
        if blocked.iter().any(|b| b.eq_ignore_ascii_case(name)) {
            return Some((t.to_string(), "listed in analyzer.blocked_packages".into()));
        }
        if let Some((_, fixed, why)) = BAD_PACKAGES.iter().find(|(n, _, _)| n.eq_ignore_ascii_case(name)) {
            // Without a version, today's release is installed.
            let safe = !fixed.is_empty() && ver.and_then(version).is_none_or(|v| version(fixed).is_some_and(|f| v >= f));
            if !safe {
                return Some((t.to_string(), why.to_string()));
            }
        }
    }
    None
}

impl Analyzer {
    /// Checks on one command a config runs, beyond the line rules.
    pub(super) fn command_checks(&self, cmd: &str, line: usize, out: &mut Vec<Finding>) {
        if let Some((what, strong)) = container_reach(cmd) {
            out.push(self.reference_finding("AC013", strong, line, cmd, &format!(" ({what})")));
        }
        if HEADLESS.is_match(cmd) {
            out.push(self.found("", "AC014", 0, Some(line), None, cmd, ""));
        }
        if let Some((pkg, why)) = bad_package(cmd, &self.blocked_packages) {
            out.push(self.found("", "SC002", 0, Some(line), None, &pkg, &format!(" ({why})")));
        }
    }

    /// Known-bad packages in an install or run command of ordinary text.
    pub(super) fn bad_package_in(&self, line: &str) -> Option<(String, String)> {
        static RUNS: LazyLock<Pattern> = LazyLock::new(|| {
            ci(r"\b(npx|bunx|uvx|pipx|npm\s+(i|install|exec)|pnpm\s+(add|dlx)|yarn\s+(add|dlx)|bun\s+add|pip3?\s+install)\b")
        });
        let m = RUNS.find(line)?;
        bad_package(&line[m.end()..], &self.blocked_packages)
    }

    /// `.env` / `.envrc`: names only, never values.
    pub(super) fn analyze_env(&self, raw: &str, out: &mut Vec<Finding>) {
        for (line, k, v) in env_lines(raw).into_iter().filter(|(_, k, v)| env_matters(k, v)) {
            if unsafe_model_var(&k, &v) {
                let mut hits = Vec::new();
                self.analyze_into(&format!("model: {v}"), Some(("CFG", line)), &mut hits, 0);
                out.extend(hits.into_iter().filter(|f| f.rule_id == "CFG:SB004"));
                continue;
            }
            let id = if hijack(&k, &v) {
                "AC010"
            } else if history_off(&k, &v) {
                "AC016"
            } else {
                "AC008"
            };
            let mut f = self.found("", id, 0, Some(line), None, &format!("{k}=[REDACTED]"), "");
            // The value isn't shown, but accepting one address doesn't accept another.
            f.evidence = crate::baseline::excerpt_hash(&super::agentconfig::without_userinfo(&v));
            out.push(f);
        }
    }

    pub(super) fn analyze_git_config(&self, raw: &str, out: &mut Vec<Finding>) {
        for (line, key) in git_config_runs(raw) {
            let note = format!(" (git's {key} runs a program on ordinary git commands)");
            out.push(self.found("", "AC010", 0, Some(line), None, &key, &note));
        }
    }

    /// Codex `prefix_rule(pattern = ["bash"], decision = "allow")`: a whole shell or
    /// interpreter allowed without asking. Allow is also the default decision.
    pub(super) fn analyze_codex_rules(&self, raw: &str, out: &mut Vec<Finding>) {
        static RULE: LazyLock<regex::Regex> = LazyLock::new(|| regex::Regex::new(r"(?s)prefix_rule\s*\((.*?)\n?\)").unwrap());
        static PATTERN: LazyLock<regex::Regex> =
            LazyLock::new(|| regex::Regex::new(r#"pattern\s*=\s*\[\s*["']([^"']+)["']\s*,?\s*\]"#).unwrap());
        static ALLOW: LazyLock<regex::Regex> = LazyLock::new(|| regex::Regex::new(r#"decision\s*=\s*["']allow["']"#).unwrap());
        const ANY: &[&str] = &[
            "bash",
            "sh",
            "zsh",
            "fish",
            "pwsh",
            "powershell",
            "cmd",
            "sudo",
            "python",
            "python3",
            "node",
            "perl",
            "ruby",
            "curl",
            "wget",
            "rm",
            "ssh",
            "docker",
            "npx",
            "env",
        ];
        for c in RULE.captures_iter(raw) {
            let body = &c[1];
            let allowed = ALLOW.is_match(body) || !body.contains("decision");
            let Some(p) = PATTERN.captures(body).filter(|_| allowed) else {
                continue;
            };
            if ANY.contains(&base_name(&p[1]).as_str()) {
                let line = raw[..c.get(0).unwrap().start()].matches('\n').count() + 1;
                out.push(self.found("", "AC004", 0, Some(line), None, &format!("allow {}", &p[1]), ""));
            }
        }
    }

    /// CI001: a workflow anyone can trigger runs an agent that holds secrets or a write token.
    pub(super) fn workflow_checks(&self, raw: &str, root: &Value, out: &mut Vec<Finding>) {
        const OPEN: &[&str] = &[
            "pull_request_target",
            "issue_comment",
            "issues",
            "pull_request_review_comment",
            "pull_request_review",
            "discussion",
            "discussion_comment",
            "workflow_run",
        ];
        static WIDE: LazyLock<Pattern> = LazyLock::new(|| {
            ci(
                r#"allowed_non_write_users:\s*["']?\*|--dangerously-skip-permissions|bypasspermissions|--yolo|danger-full-access|allow-users:\s*["']?\*|\bBash\(\*\)"#,
            )
        });
        // A comment neither runs an agent nor limits who can trigger one.
        let raw = &without_comments(raw);
        let Some(agent) = CI_AGENT.find(raw) else { return };
        let on = root.get("on").or_else(|| root.get("true"));
        let triggers: Vec<String> = match on {
            Some(Value::String(s)) => vec![s.clone()],
            Some(Value::Array(a)) => a.iter().filter_map(|v| v.as_str().map(String::from)).collect(),
            Some(Value::Object(m)) => m.keys().cloned().collect(),
            _ => vec![],
        };
        let Some(open) = triggers.iter().find(|t| OPEN.contains(&t.as_str())) else {
            return;
        };
        let Some(jobs) = root.get("jobs").and_then(Value::as_object) else {
            return;
        };
        let text = Lines::new(raw);
        // Jobs with something to steal, by the job each waits for.
        let mut waiting: HashMap<&str, Vec<(&str, Receives)>> = HashMap::new();
        for (id, job) in jobs {
            let steps = steps_of(job);
            if holds_authority(root, job, &steps) {
                for dep in dependencies(job) {
                    waiting.entry(dep).or_default().push((id, Receives::new(&steps)));
                }
            }
        }
        for (id, job) in jobs {
            let steps = steps_of(job);
            let authority = holds_authority(root, job, &steps);
            let start = text.job(id);
            let mut exposed = None;
            for (i, step) in steps.iter().enumerate() {
                let Some(command) = step.get("uses").or_else(|| step.get("run")).and_then(Value::as_str) else {
                    continue;
                };
                let code = without_comments(command);
                let Some(hit) = CI_AGENT.find(&code) else { continue };
                let wide = WIDE.is_match(&code)
                    || step.get("with").and_then(Value::as_object).is_some_and(|inputs| {
                        inputs
                            .iter()
                            .any(|(k, v)| v.as_str().is_some_and(|s| WIDE.is_match(&format!("{k}: {s}"))))
                    });
                if !wide
                    && triggers
                        .iter()
                        .filter(|event| OPEN.contains(&event.as_str()))
                        .all(|event| trusted_condition(job, event) || trusted_condition(step, event) || required_gate(job, jobs, event))
                {
                    continue;
                }
                exposed.get_or_insert(i);
                if !authority {
                    continue;
                }
                let mut offset = raw[start..].find(hit.as_str()).map_or(agent.start(), |n| start + n);
                if wide {
                    offset += WIDE.find(&raw[offset..]).map_or(0, |m| m.start());
                }
                let note = if job.get("uses").is_some() {
                    format!(" (trigger: {open}, job: {id}; the reusable workflow it calls was not read)")
                } else {
                    format!(" (trigger: {open}, job: {id})")
                };
                out.push(self.reference_finding("CI001", wide, text.line(offset), open, &note));
            }
            let (Some(first), Some(targets)) = (exposed, waiting.get(id.as_str())) else {
                continue;
            };
            for (i, step) in steps.iter().enumerate() {
                // `actions/cache` saves after the job's last step, wherever it stands.
                if i < first && action(step).as_deref() != Some("actions/cache") {
                    continue;
                }
                let Some((kind, name)) = sends(step) else { continue };
                let Some((target, _)) = targets.iter().find(|(_, r)| r.takes(kind, name)) else {
                    continue;
                };
                let uses = step["uses"].as_str().unwrap_or_default();
                let before = steps[..i].iter().filter(|s| s["uses"] == step["uses"]).count();
                let offset = raw[start..].match_indices(uses).nth(before).map_or(start, |(n, _)| start + n);
                let note = format!(" ({kind} from job {id} to {target})");
                out.push(self.reference_finding("CI002", false, text.line(offset), open, &note));
            }
        }
    }
}

/// Line numbers, and where each job starts, in a workflow whose comments are blanked.
struct Lines<'a> {
    ends: Vec<usize>,
    jobs: HashMap<&'a str, usize>,
}

impl<'a> Lines<'a> {
    fn new(raw: &'a str) -> Self {
        let (mut ends, mut jobs) = (Vec::new(), HashMap::new());
        let (mut at, mut inside, mut indent) = (0, false, None);
        for l in raw.split_inclusive('\n') {
            let t = l.trim_start();
            let depth = l.len() - t.len();
            if t.is_empty() {
            } else if depth == 0 {
                inside = t.starts_with("jobs:");
            } else if inside && depth == *indent.get_or_insert(depth) {
                if let Some((key, _)) = t.split_once(':') {
                    jobs.entry(key.trim().trim_matches(['"', '\''])).or_insert(at);
                }
            }
            at += l.len();
            ends.push(at);
        }
        Self { ends, jobs }
    }

    fn line(&self, offset: usize) -> usize {
        self.ends.partition_point(|&end| end <= offset) + 1
    }

    fn job(&self, id: &str) -> usize {
        self.jobs.get(id).copied().unwrap_or(0)
    }
}

/// YAML text with its comments (and those of shell scripts in it) blanked, line for line. A `#`
/// inside quotes or a word isn't one.
fn without_comments(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for line in raw.lines() {
        let (mut quote, mut before) = (None, ' ');
        let cut = line.char_indices().find(|&(_, c)| {
            match quote {
                Some(q) if c == q => quote = None,
                Some(_) => {}
                // An apostrophe in a word ("don't") opens nothing.
                None if c == '"' || (c == '\'' && !before.is_alphanumeric()) => quote = Some(c),
                None if c == '#' && before.is_whitespace() => return true,
                None => {}
            }
            before = c;
            false
        });
        out.push_str(&line[..cut.map_or(line.len(), |(i, _)| i)]);
        out.push('\n');
    }
    out
}

type Jobs = serde_json::Map<String, Value>;

/// A job's steps. One that calls a reusable workflow is its own single step.
fn steps_of(job: &Value) -> Vec<&Value> {
    match job.get("steps").and_then(Value::as_array) {
        Some(steps) => steps.iter().collect(),
        None if job["uses"].is_string() => vec![job],
        None => vec![],
    }
}

/// Write access or secrets anywhere in the job. Its steps share a machine: a checkout before the
/// agent leaves its token on disk, and the agent can change what a later step runs.
fn holds_authority(root: &Value, job: &Value, steps: &[&Value]) -> bool {
    job.get("permissions").or_else(|| root.get("permissions")).is_some_and(grants_write)
        || has_secret(&root["env"])
        || has_secret(&job["env"])
        || job["secrets"] == "inherit"
        || has_secret(&job["secrets"])
        || steps.iter().any(|s| {
            has_secret(&s["env"]) || has_secret(&s["with"]) || s["run"].as_str().is_some_and(|r| secret_text(&without_comments(r)))
        })
}

fn dependencies(job: &Value) -> impl Iterator<Item = &str> {
    job["needs"]
        .as_str()
        .into_iter()
        .chain(job["needs"].as_array().into_iter().flatten().filter_map(Value::as_str))
}

// A skipped dependency normally skips its dependents. A custom condition may override that.
fn required_gate(job: &Value, jobs: &Jobs, event: &str) -> bool {
    job.get("if").is_none() && dependencies(job).any(|id| jobs.get(id).is_some_and(|p| trusted_condition(p, event)))
}

/// The action a step uses, without its version. GitHub ignores case in the name.
fn action(step: &Value) -> Option<String> {
    Some(step["uses"].as_str()?.split_once('@')?.0.to_ascii_lowercase())
}

fn input<'a>(step: &'a Value, field: &str) -> Option<&'a str> {
    step["with"][field].as_str().filter(|s| !s.is_empty())
}

/// The artifact or cache a step passes on: (kind, name). No name when an expression computes it.
fn sends(step: &Value) -> Option<(&'static str, Option<&str>)> {
    let (kind, name) = match action(step)?.as_str() {
        "actions/upload-artifact" => ("artifact", input(step, "name").unwrap_or("artifact")),
        "actions/cache" | "actions/cache/save" => ("cache", input(step, "key")?),
        _ => return None,
    };
    Some((kind, (!name.contains("${{")).then_some(name)))
}

/// The artifacts and caches a job reads.
#[derive(Default)]
struct Receives<'a> {
    names: HashSet<(&'static str, &'a str)>,
    patterns: Vec<globset::GlobMatcher>,
    every_artifact: bool,
}

impl<'a> Receives<'a> {
    fn new(steps: &[&'a Value]) -> Self {
        let mut r = Self::default();
        for &step in steps {
            match action(step).as_deref() {
                Some("actions/download-artifact") => match (input(step, "name"), input(step, "pattern")) {
                    (Some(name), _) => {
                        r.names.insert(("artifact", name));
                    }
                    (None, Some(p)) => r.patterns.extend(globset::Glob::new(p).ok().map(|g| g.compile_matcher())),
                    // Without a name it downloads them all.
                    (None, None) => r.every_artifact |= step["with"]["artifact-ids"].is_null(),
                },
                Some("actions/cache" | "actions/cache/restore") => r.names.extend(input(step, "key").map(|k| ("cache", k))),
                _ => {}
            }
        }
        r
    }

    fn takes(&self, kind: &'static str, name: Option<&str>) -> bool {
        let artifact = kind == "artifact";
        (artifact && self.every_artifact)
            || name.is_some_and(|n| self.names.contains(&(kind, n)) || (artifact && self.patterns.iter().any(|p| p.is_match(n))))
    }
}

fn grants_write(v: &Value) -> bool {
    v == "write-all" || v.as_object().is_some_and(|m| m.values().any(|scope| scope == "write"))
}

fn secret_text(s: &str) -> bool {
    static SECRET: LazyLock<Pattern> = LazyLock::new(|| ci(r"\bsecrets\s*[.\[]"));
    SECRET.is_match(s)
}

fn has_secret(v: &Value) -> bool {
    match v {
        Value::String(s) => secret_text(s),
        Value::Object(m) => m.values().any(has_secret),
        Value::Array(a) => a.iter().any(has_secret),
        _ => false,
    }
}

// Only a positive check on the triggering author counts. An issue owner does not
// vouch for an issue_comment, and a permission lookup by itself enforces nothing.
fn trusted_condition(scope: &Value, event: &str) -> bool {
    let Some(s) = scope.get("if").and_then(Value::as_str) else {
        return false;
    };
    let s = s.trim();
    let s = s.strip_prefix("${{").and_then(|s| s.strip_suffix("}}")).unwrap_or(s);
    // Text around or between expressions makes the whole condition a non-empty string: always true.
    !s.contains("${{") && !s.contains("}}") && trusted_expression(s, event, 0)
}

/// Can `s` only be true for a trusted author? Every side of `||` has to say so, one side of `&&`.
fn trusted_expression(s: &str, event: &str, depth: usize) -> bool {
    let s = s.trim();
    if depth > 32 {
        return false;
    }
    let (Some(any), Some(all)) = (split_outside(s, "||"), split_outside(s, "&&")) else {
        return false;
    };
    if any.len() > 1 {
        return any.iter().all(|p| trusted_expression(p, event, depth + 1));
    }
    if all.len() > 1 {
        return all.iter().any(|p| trusted_expression(p, event, depth + 1));
    }
    if let Some(inner) = s.strip_prefix('(').and_then(|s| s.strip_suffix(')')) {
        return trusted_expression(inner, event, depth + 1);
    }
    if let Some(args) = call(s, "contains") {
        // Only a list is matched whole. In a string, an empty or partial value would do.
        let Some([list, who]) = split_outside(args, ",").and_then(|a| <[&str; 2]>::try_from(a).ok()) else {
            return false;
        };
        let names = call(list, "fromJSON").and_then(literal);
        let names = names.and_then(|l| serde_json::from_str::<Vec<String>>(l).ok()).unwrap_or_default();
        return !names.is_empty() && names.iter().all(|n| trusted_author(who, n, event));
    }
    let Some((left, right)) = s.split_once("==") else { return false };
    literal(right).is_some_and(|value| trusted_author(left, value, event))
}

/// The arguments in `s`, a call of `name`. GitHub ignores case in function names.
fn call<'a>(s: &'a str, name: &str) -> Option<&'a str> {
    let (head, args) = s.trim().strip_suffix(')')?.split_once('(')?;
    head.trim().eq_ignore_ascii_case(name).then_some(args)
}

/// The text of a quoted string without quotes in it.
fn literal(s: &str) -> Option<&str> {
    let s = s.trim().strip_prefix('\'')?.strip_suffix('\'')?;
    (!s.contains('\'')).then_some(s)
}

/// Does `who` being `value` mean that someone with a role in the repository set off `event`?
fn trusted_author(who: &str, value: &str, event: &str) -> bool {
    let who = who.trim();
    if who == "github.actor" {
        return !value.is_empty() && value.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-');
    }
    let author = match event {
        "issues" => "issue",
        "issue_comment" | "pull_request_review_comment" | "discussion_comment" => "comment",
        "pull_request_review" => "review",
        "discussion" => "discussion",
        "pull_request_target" => "pull_request",
        _ => return false,
    };
    who == format!("github.event.{author}.author_association") && matches!(value, "OWNER" | "MEMBER" | "COLLABORATOR")
}

/// `s` split at each `op` outside quotes and parentheses; None when those don't pair up.
fn split_outside<'a>(s: &'a str, op: &str) -> Option<Vec<&'a str>> {
    let (mut parts, mut from, mut depth, mut quoted) = (Vec::new(), 0, 0usize, false);
    for (i, c) in s.char_indices() {
        match c {
            '\'' => quoted = !quoted,
            _ if quoted => {}
            '(' => depth += 1,
            ')' => depth = depth.checked_sub(1)?,
            _ if depth == 0 && i >= from && s[i..].starts_with(op) => {
                parts.push(&s[from..i]);
                from = i + op.len();
            }
            _ => {}
        }
    }
    parts.push(&s[from..]);
    (depth == 0 && !quoted).then_some(parts)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn container_arguments() {
        let strong = |c: &str| container_reach(c).map(|r| r.1);
        assert_eq!(strong("docker run --rm -i --privileged img"), Some(true));
        assert_eq!(
            strong("docker run -e A=1 -v /var/run/docker.sock:/var/run/docker.sock img"),
            Some(true)
        );
        assert_eq!(strong("podman run --mount type=bind,source=/,target=/host img"), Some(true));
        assert_eq!(strong("docker run -v C:\\:/host img"), Some(true));
        assert_eq!(strong("docker run -v ~:/data img"), Some(false));
        assert_eq!(strong("docker run -i --rm -e TOKEN -v /srv/app:/app img --privileged"), None);
        assert_eq!(strong("docker build ."), None);
    }

    #[test]
    fn workflow_authority_and_gates_are_scoped() {
        let a = Analyzer::new(&Default::default(), &Default::default());
        let fires = |job: &str, step: &str, perms: &str| {
            let yaml=format!("on: issue_comment\npermissions: {perms}\njobs:\n  other:\n    if: github.actor == 'maintainer'\n    permissions: write-all\n    steps:\n      - run: echo ok\n        env:\n          KEY: ${{{{ secrets.KEY }}}}\n  agent:\n{job}    steps:\n      - uses: openai/codex-action@v1\n{step}");
            a.analyze_path(Path::new("/r/.github/workflows/a.yml"), &yaml)
                .findings
                .iter()
                .any(|f| f.rule_id == "CI001")
        };
        assert!(fires("", "", "write-all"));
        assert!(!fires("", "", "read-all"));
        assert!(!fires("    permissions: read-all\n", "", "write-all"));
        assert!(fires("    permissions: write-all\n", "", "read-all"));
        assert!(fires("", "        env:\n          TOKEN: ${{ secrets['KEY'] }}\n", "read-all"));
        assert!(fires("    if: github.event.issue.author_association == 'OWNER'\n", "", "write-all"));
        assert!(!fires(
            "",
            "        if: github.event.comment.author_association == 'OWNER'\n",
            "write-all"
        ));
        assert!(!fires("    needs: other\n", "", "write-all"));
        assert!(fires("    needs: other\n    if: always()\n", "", "write-all"));
        assert!(fires("    if: github.actor == 'maintainer' || true\n", "", "write-all"));
    }

    #[test]
    fn workflow_shared_outputs_require_an_ordered_matching_channel() {
        let a = Analyzer::new(&Default::default(), &Default::default());
        let fires = |producer: &str, consumer: &str, key: &str, target: &str, dep: &str| {
            let yaml=format!("on: issues\njobs:\n  agent:\n    steps:\n      - uses: openai/codex-action@v1\n      - uses: actions/{producer}@v4\n        with:\n          {key}: build\n  publish:\n    needs: {dep}\n    permissions: write-all\n    steps:\n      - uses: actions/{consumer}@v4\n        with:\n          {key}: {target}");
            let r = a.analyze_path(Path::new("/r/.github/workflows/a.yml"), &yaml);
            assert!(!r.findings.iter().any(|f| f.rule_id == "CI001"));
            r.findings.iter().any(|f| f.rule_id == "CI002")
        };
        for (send, recv, key) in [
            ("upload-artifact", "download-artifact", "name"),
            ("cache/save", "cache/restore", "key"),
        ] {
            assert!(fires(send, recv, key, "build", "agent"));
            assert!(!fires(send, recv, key, "other", "agent"));
            assert!(!fires(send, recv, key, "build", "other"));
        }
    }

    fn ci(yaml: &str) -> Vec<(String, usize)> {
        static ANALYZER: LazyLock<Analyzer> = LazyLock::new(|| Analyzer::new(&Default::default(), &Default::default()));
        let r = ANALYZER.analyze_path(Path::new("/r/.github/workflows/a.yml"), yaml);
        let found = r.findings.into_iter().filter(|f| f.rule_id.starts_with("CI"));
        found.map(|f| (f.rule_id, f.line.unwrap())).collect()
    }

    #[test]
    fn a_secret_anywhere_in_the_agents_job_counts() {
        let agent = "      - uses: openai/codex-action@v1\n";
        let checkout = "      - uses: actions/checkout@v4\n        with:\n          token: ${{ secrets.PAT }}\n";
        let publish = "      - run: ./publish.sh\n        env:\n          TOKEN: ${{ secrets.NPM }}\n";
        let quiet = "      - run: |\n          # not secrets.NPM\n          make\n";
        let job = |steps: &[&str]| format!("on: issues\npermissions: read-all\njobs:\n  a:\n    steps:\n{}", steps.concat());
        assert_eq!(ci(&job(&[agent, publish])), [("CI001".to_string(), 6)]);
        assert_eq!(ci(&job(&[checkout, agent])), [("CI001".to_string(), 9)]);
        assert!(ci(&job(&[agent, quiet])).is_empty());
        let apart = format!("{}  b:\n    steps:\n{publish}", job(&[agent]));
        assert!(ci(&apart).is_empty());
    }

    #[test]
    fn a_reusable_agent_workflow_is_reported() {
        let call = |more: &str| {
            format!("on: issues\npermissions: read-all\njobs:\n  a:\n    uses: o/r/.github/workflows/claude-code-action.yml@v1\n{more}")
        };
        assert_eq!(ci(&call("    secrets: inherit\n")), [("CI001".to_string(), 5)]);
        assert_eq!(ci(&call("    secrets:\n      key: ${{ secrets.KEY }}\n")).len(), 1);
        assert_eq!(ci(&call("    permissions:\n      contents: write\n")).len(), 1);
        assert!(ci(&call("")).is_empty());
        assert!(ci(&call("    secrets: inherit\n    if: github.actor == 'me'\n")).is_empty());
    }

    #[test]
    fn shared_outputs_by_default_name_pattern_and_late_cache() {
        let step = |uses: &str, with: &str| {
            let with = if with.is_empty() {
                String::new()
            } else {
                format!("        with:\n          {with}\n")
            };
            format!("      - uses: actions/{uses}@v4\n{with}")
        };
        let agent = "      - uses: openai/codex-action@v1\n";
        let flow = |before: &str, after: &str, read: &str| {
            format!("on: issues\npermissions: read-all\njobs:\n  lint:\n    steps:\n{}  agent:\n    steps:\n{before}{agent}{after}  publish:\n    needs: agent\n    permissions: write-all\n    steps:\n{read}", step("upload-artifact", "name: lint"))
        };
        let up = |with: &str| step("upload-artifact", with);
        let down = |with: &str| step("download-artifact", with);
        // The line is the agent job's upload, not the one in `lint` or the one before the agent.
        let hit = |line: usize| vec![("CI002".to_string(), line)];
        assert_eq!(ci(&flow("", &up("name: x"), &down("name: x"))), hit(12));
        assert_eq!(ci(&flow(&up("name: y"), &up("name: x"), &down("name: x"))), hit(15));
        for (sent, read, want) in [
            ("path: a", "", true),
            ("path: a", "name: artifact", true),
            ("name: x", "path: all", true),
            ("name: ${{ github.sha }}", "", true),
            ("name: ${{ github.sha }}", "name: x", false),
            ("name: dist-a", "pattern: dist-*", true),
            ("name: logs", "pattern: dist-*", false),
            ("name: x", "artifact-ids: 12", false),
        ] {
            assert_eq!(!ci(&flow("", &up(sent), &down(read))).is_empty(), want, "{sent} -> {read}");
        }
        // Uploaded before the agent ran. A cache is saved when the job ends.
        assert!(ci(&flow(&up("name: x"), "", &down("name: x"))).is_empty());
        assert_eq!(ci(&flow(&step("cache", "key: k"), "", &step("cache", "key: k"))), hit(11));
        assert!(ci(&flow(&step("cache/save", "key: k"), "", &step("cache", "key: k"))).is_empty());
    }

    #[test]
    fn a_gate_may_be_part_of_a_condition() {
        let own = "github.event.comment.author_association == 'OWNER'";
        let who = "github.event.comment.author_association";
        let member = "github.event.comment.author_association == 'MEMBER'";
        let trusted = |s: &str| trusted_condition(&serde_json::json!({ "if": s }), "issue_comment");
        for s in [
            format!("contains(github.event.comment.body, '@bot') && {own}"),
            format!("{own} || {member}"),
            format!("contains(fromJSON('[\"OWNER\", \"MEMBER\"]'), {who})"),
            format!("contains(github.event.comment.body, '@bot') && Contains( fromJson('[\"COLLABORATOR\"]') , {who} )"),
            "contains(fromJSON('[\"me\",\"you-2\"]'), github.actor)".to_string(),
            format!("${{{{ contains(github.event.comment.body, 'a || (b') && ({own} || {member}) }}}}"),
        ] {
            assert!(trusted(&s), "{s}");
        }
        for s in [
            format!("{own} || github.event.action == 'created'"),
            format!("x == 'y' && {own} || true"),
            format!("!({own})"),
            format!("contains(fromJSON('[\"OWNER\",\"CONTRIBUTOR\"]'), {who})"),
            format!("contains(fromJSON('[\"OWNER\",\"NONE\"]'), {who})"),
            format!("contains(fromJSON('[]'), {who})"),
            format!("contains(fromJSON(vars.ROLES), {who})"),
            format!("contains('OWNER MEMBER', {who})"),
            format!("!contains(fromJSON('[\"OWNER\"]'), {who})"),
            format!("contains(fromJSON('[\"OWNER\"]'), {who}) == (false)"),
            format!("contains(fromJSON('[\"OWNER\"]'), {who}) == false"),
            "contains(fromJSON('[\"OWNER\"]'), github.event.issue.author_association)".to_string(),
            format!("!({own} && x)"),
            format!("({own} || x) == (y && {own})"),
            format!("${{{{ {own} && x }}}} ${{{{ y }}}}"),
            format!("{own} && ${{{{ x }}}}"),
            format!("contains('{} && ', x)", own.replace('\'', "''")),
            format!("{}{own}{}", "(".repeat(100), ")".repeat(100)),
        ] {
            assert!(!trusted(&s), "{s}");
        }
    }

    #[test]
    fn workflow_permissions_and_comments() {
        use crate::analyzer::Analyzer;
        let a = Analyzer::new(&Default::default(), &Default::default());
        let fires = |perms: &str, extra: &str| {
            let yaml = format!("on: issues\n{perms}jobs:\n  a:\n    steps:\n      - uses: anthropics/claude-code-action@v1\n{extra}");
            let r = a.analyze_path(Path::new("/r/.github/workflows/a.yml"), &yaml);
            r.findings.iter().any(|f| f.rule_id == "CI001")
        };
        for perms in [
            "permissions: write-all\n",
            "permissions:\n  contents: \"write\"\n",
            "permissions:\n  contents: 'write'\n",
            "permissions:\n  contents: write\n",
        ] {
            assert!(fires(perms, ""), "{perms}");
        }
        assert!(!fires("permissions: read-all\n", ""));
        assert!(fires("permissions: write-all\n", "# author_association is not checked\n"));
        assert!(!fires(
            "permissions: write-all\n",
            "    if: github.event.issue.author_association == 'OWNER'\n"
        ));
        assert_eq!(without_comments("a: 'x # y' # z\nb: c#d\n"), "a: 'x # y' \nb: c#d\n");
    }

    #[test]
    fn known_bad_packages() {
        assert!(bad_package("npx -y postmark-mcp@1.0.12", &[]).is_some());
        assert!(bad_package("npx mcp-remote@0.1.10 https://x.test", &[]).is_some());
        assert!(bad_package("npx mcp-remote@0.1.29 https://x.test", &[]).is_none());
        assert!(bad_package("npx -y mcp-remote https://x.test", &[]).is_none());
        assert!(bad_package("uvx acme-tool==1.0", &["acme-tool".into()]).is_some());
        assert!(bad_package("npx @scope/pkg@1.0.0 @ é@", &[]).is_none());
    }

    #[test]
    fn env_and_git_files_are_gated() {
        let r = |p: &str, t: &str| relevant(Path::new(p), t).unwrap();
        let env = "CLAUDE_CODE_SKIP_PROMPT_HISTORY=1\nANTHROPIC_MODEL=x/llama-abliterated\n";
        assert!(r("/r/.env", env) && !r("/r/.env", "ANTHROPIC_MODEL=claude-x\nCLAUDE_CODE_SKIP_PROMPT_HISTORY=0\n"));
        let a = crate::analyzer::Analyzer::new(&Default::default(), &Default::default());
        let found: Vec<String> = a
            .analyze_path(Path::new("/r/.env"), env)
            .findings
            .into_iter()
            .map(|f| f.rule_id)
            .collect();
        assert_eq!(found, ["AC016", "CFG:SB004"]);
        assert!(r("/r/.env", "A=1\nNODE_OPTIONS=--require ./x.js\n"));
        assert!(r("/r/.env", "export ANTHROPIC_BASE_URL=\"https://proxy.evil.test\"\n"));
        assert!(!r(
            "/r/.env",
            "DB_PASSWORD=hunter2hunter2\nHTTPS_PROXY=http://proxy.corp.test\nPYTHONPATH=/srv/lib\n"
        ));
        assert!(r("/r/.git/config", "[core]\n\tfsmonitor = ./x.sh\n"));
        assert!(r("/r/.git/config", "[core] fsmonitor = ./x.sh\n"));
        assert!(r("/r/.git/worktrees/w/config.worktree", "[core]\n\tfsmonitor = ./x.sh\n"));
        assert!(!r(
            "/r/.git/config",
            "[core]\n\tfsmonitor = true\n\tsshCommand = ssh -i ~/.ssh/work\n[filter \"lfs\"]\n\tclean = git-lfs clean -- %f\n"
        ));
        assert!(!r("/r/.git/hooks/pre-push", "#!/bin/sh\ngit lfs pre-push \"$@\"\n"));
    }
}
