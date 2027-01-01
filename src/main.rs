//! DoubleAgent: rogue AGENTS.md sentinel.

use anyhow::{bail, Context as _, Result};
use clap::{Parser, Subcommand};
use doubleagent::{
    analyzer, atlas, baseline, config, engine, gitdiff, inspect, ml, model, output, policy, scanner, score, service, store, text, tui,
    watch,
};
use std::io::Write;
use std::path::{Path, PathBuf};

use config::Config;
use engine::{Engine, RunOptions};
use model::Severity;
use output::Format;
use scanner::Matcher;
use store::Store;

#[derive(Parser)]
#[command(
    name = "doubleagent",
    version,
    about = "Find, rate and report rogue agent instruction files (AGENTS.md, CLAUDE.md, .cursorrules, ...)"
)]
struct Cli {
    /// Config file (default: per-user config dir, DoubleAgent/config.toml).
    #[arg(long, global = true)]
    config: Option<PathBuf>,
    /// State database (default: per-user data dir, DoubleAgent/state.db).
    #[arg(long, global = true)]
    db: Option<PathBuf>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Scan folders (default: configured roots, or your home folder) and report.
    Scan {
        paths: Vec<PathBuf>,
        #[arg(long, short, value_enum, default_value_t = Format::Text)]
        format: Format,
        /// Write the report to a file instead of stdout.
        #[arg(long, short)]
        output: Option<PathBuf>,
        /// Lowest severity to show.
        #[arg(long, default_value = "low")]
        min_severity: Severity,
        /// Exit with code 1 if any unsuppressed file is at or above this severity (CI mode).
        #[arg(long)]
        fail_on: Option<Severity>,
        /// Include files suppressed by allow rules / pins.
        #[arg(long)]
        all: bool,
        /// Don't run notify / hook / quarantine actions.
        #[arg(long)]
        no_actions: bool,
        /// Record and send nothing: no actions, and no verdicts recorded, JSONL lines appended
        /// or webhooks posted. Only the report is written.
        #[arg(long)]
        read_only: bool,
        /// List files that were skipped (unreadable, cloud placeholders, loops).
        #[arg(long, short)]
        verbose: bool,
        /// CI mode: scan only what changed between this git ref and HEAD (one repository).
        #[arg(long, value_name = "BASE_REF")]
        diff: Option<String>,
        /// Don't leave out findings accepted in .doubleagent-baseline.json.
        #[arg(long)]
        no_baseline: bool,
        /// Treat every scanned repository as trusted: use its committed baseline and count
        /// committed scripts as reviewed. For CI on your own code, never for fresh clones.
        #[arg(long)]
        trust_repos: bool,
        /// Disable the local ML classifier for this scan.
        #[arg(long)]
        no_ml: bool,
    },
    /// Explain how one file's score was reached: findings, arithmetic, advice.
    Explain {
        file: PathBuf,
        /// Also print the matched text. It comes from the scanned file and is untrusted.
        #[arg(long)]
        show_excerpts: bool,
        /// Disable the local ML classifier for this explanation.
        #[arg(long)]
        no_ml: bool,
    },
    /// Accept a repository's current findings (.doubleagent-baseline.json at its root).
    Baseline {
        #[command(subcommand)]
        cmd: BaselineCmd,
    },
    /// Git hooks that scan a repository on checkout, merge and commit.
    GitHook {
        #[command(subcommand)]
        cmd: GitHookCmd,
    },
    /// Watch folders continuously and report new or changed agent files.
    Watch {
        paths: Vec<PathBuf>,
        #[arg(long, default_value = "low")]
        min_severity: Severity,
        #[arg(long)]
        no_actions: bool,
    },
    /// Run the live monitor with local read-only JSON IPC enabled.
    Daemon {
        paths: Vec<PathBuf>,
        #[arg(long)]
        no_actions: bool,
    },
    /// Open the terminal verdict browser.
    Tui,
    /// Generate an OS user-service definition for this executable.
    Service {
        #[command(subcommand)]
        cmd: ServiceCmd,
    },
    /// Inspect local ML classifier status and model metadata.
    Ml {
        #[command(subcommand)]
        cmd: MlCmd,
    },
    /// Show the latest stored verdicts without rescanning.
    Report {
        #[arg(long, short, value_enum, default_value_t = Format::Text)]
        format: Format,
        #[arg(long, short)]
        output: Option<PathBuf>,
        #[arg(long, default_value = "low")]
        min_severity: Severity,
        #[arg(long)]
        all: bool,
        /// Only files that rate higher since DoubleAgent was updated and await your decision.
        #[arg(long)]
        needs_review: bool,
        /// Show verdict history for one file instead.
        #[arg(long)]
        history: Option<PathBuf>,
    },
    /// Everything an agent started in a folder would load, rated together: the project's
    /// files, your own user-level ones, and what their MCP servers add up to.
    Inspect {
        /// Default: the current folder.
        dir: Option<PathBuf>,
        /// Leave out your own user-level files.
        #[arg(long)]
        project_only: bool,
    },
    /// Inspect the current folder, then start a command only if nothing in the project is too risky:
    /// `doubleagent launch -- claude`. Checks what an agent loads at start (this folder, the folders
    /// above it up to the repository root, agent folders); instruction files in subfolders, which
    /// some agents load once they work there, are not checked: run `doubleagent scan .` for those.
    Launch {
        /// Don't start the command at or above this severity.
        #[arg(long, default_value = "high")]
        block_at: Severity,
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    /// Check a saved MCP `tools/list` reply, and what changed since the last one. Never connects
    /// to a server. Exit code 1 when a tool rates medium or higher.
    McpTools(McpArgs),
    /// Manage allow rules and hash pins.
    Allow {
        #[command(subcommand)]
        cmd: AllowCmd,
    },
    /// List quarantined files, or delete one.
    Quarantine {
        #[command(subcommand)]
        cmd: Option<QuarantineCmd>,
    },
    /// Move a quarantined file back to where it was.
    Restore {
        id: i64,
        /// If another file is there now, quarantine it and restore over it.
        #[arg(long)]
        replace: bool,
    },
    /// Configuration helpers.
    Config {
        #[command(subcommand)]
        cmd: ConfigCmd,
    },
    /// Inspect or verify the tamper-evident audit log.
    Audit {
        #[command(subcommand)]
        cmd: AuditCmd,
    },
    /// List, check and try analyzer rules, including your own (`rules.d`, `analyzer.rule_dirs`).
    Rules {
        #[command(subcommand)]
        cmd: RulesCmd,
    },
}

#[derive(Subcommand)]
enum RulesCmd {
    /// List built-in and user rules with where each comes from, and the user rule file hashes.
    List,
    /// Check user rule files (default: every file the config loads).
    Validate { files: Vec<PathBuf> },
    /// Run one rule file's rules against a file and list the matches (exit code 1: no match).
    Test {
        rule_file: PathBuf,
        target: PathBuf,
        /// Also print the matched text. It comes from the target file and is untrusted.
        #[arg(long)]
        show_excerpts: bool,
    },
}

#[derive(Subcommand)]
enum QuarantineCmd {
    /// Delete a quarantined file for good. It can't be restored afterwards.
    Delete { id: i64 },
}

#[derive(Subcommand)]
enum AllowCmd {
    /// Trust a file at its current content. Any change re-triggers review.
    Pin {
        file: PathBuf,
        #[arg(long)]
        note: Option<String>,
    },
    /// Allow files matching a path glob (critical findings still surface).
    Path {
        glob: String,
        #[arg(long)]
        note: Option<String>,
    },
    /// Allow files in repos whose remote is under `host[/path]`, e.g. github.com/acme (critical still surfaces).
    Remote {
        pattern: String,
        #[arg(long)]
        note: Option<String>,
    },
    /// Trust a repository you own or have reviewed: use its committed baseline, and count its
    /// committed scripts as reviewed (half weight).
    Repo {
        /// A folder in the repository (default: the current folder).
        path: Option<PathBuf>,
        #[arg(long)]
        note: Option<String>,
    },
    /// List the rules, and whether each pinned file is still as it was pinned.
    List {
        /// Also list the files each path or remote rule hides.
        #[arg(long)]
        files: bool,
    },
    /// Change the note on a rule. Without a text, the note is removed.
    Note { id: i64, text: Option<String> },
    /// Remove a rule. The files it covered are reported again from the next scan.
    Remove { id: i64 },
}

#[derive(Subcommand)]
enum ConfigCmd {
    /// Write a default config file.
    Init {
        #[arg(long)]
        force: bool,
    },
    /// Print the effective configuration.
    Show,
    /// Print the provenance/shadow scoring rules in effect, and the names a rule can use.
    Rules,
    /// Print config, database and quarantine locations.
    Path,
}

#[derive(Subcommand)]
enum AuditCmd {
    Show {
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
    Verify,
}

#[derive(Subcommand)]
enum BaselineCmd {
    /// Scan the repository and write every finding to the baseline.
    Create {
        /// A folder in the repository (default: the current folder).
        path: Option<PathBuf>,
        /// Replace an existing baseline.
        #[arg(long)]
        force: bool,
    },
    /// Rescan: keep entries still found, add new findings, drop ones no longer found.
    Update { path: Option<PathBuf> },
}

#[derive(Subcommand)]
enum GitHookCmd {
    /// Install post-checkout, post-merge and pre-commit hooks in this clone.
    Install { path: Option<PathBuf> },
}

#[derive(Subcommand)]
enum ServiceCmd {
    /// Write the current platform's service/task files into a directory.
    Files { directory: Option<PathBuf> },
}

#[derive(Subcommand)]
enum MlCmd {
    /// Show active ML model status, SHA-256, feature count and fusion settings.
    Status,
    /// Download and SHA-256-verify ML models from Hugging Face.
    Download {
        /// Which tier to download: "1a" (default, 285 KB linear), "1b" (22 MB INT8 ONNX), "2" (346 MB Tier 2 ONNX), "hybrid" (1a + 1b), or "all" (1a + 1b + 2).
        #[arg(long, default_value = "1a")]
        tier: String,
        /// Re-download even if a verified copy is already installed.
        #[arg(long)]
        force: bool,
        /// Write the model to a custom path (tier 1a) or directory (tier 1b, 2, hybrid and all).
        #[arg(long, short)]
        output: Option<PathBuf>,
    },
    /// Verify the installed (or given) ML model file and check its SHA-256.
    Verify {
        /// Optional path to a `.bin.gz` or `.onnx` model file (default: active Tier 1A model).
        file: Option<PathBuf>,
    },
}

// Returning instead of calling process::exit lets destructors and atexit handlers run
// (on Windows, ExitProcess skips the latter, which drops coverage profiles).
fn main() -> std::process::ExitCode {
    match run() {
        Ok(code) => std::process::ExitCode::from(u8::try_from(code).unwrap_or(1)),
        Err(e) => {
            eprintln!("error: {e:#}");
            std::process::ExitCode::from(2)
        }
    }
}

fn resolve_roots(paths: Vec<PathBuf>, cfg: &Config) -> Result<Vec<PathBuf>> {
    let roots = if !paths.is_empty() {
        paths
    } else if !cfg.scan.roots.is_empty() {
        cfg.scan.roots.clone()
    } else {
        vec![dirs::home_dir().context("no home folder; pass a path to scan")?]
    };
    Ok(roots.into_iter().map(|p| absolute(&p)).collect())
}

fn absolute(p: &Path) -> PathBuf {
    // canonicalize() on Windows yields \\?\ paths (long-path safe) but they read badly; prefer a plain absolute path.
    let abs = if p.is_absolute() {
        p.to_path_buf()
    } else {
        std::env::current_dir().map(|c| c.join(p)).unwrap_or_else(|_| p.to_path_buf())
    };
    let mut out = PathBuf::new();
    for c in abs.components() {
        match c {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn writer(output: &Option<PathBuf>) -> Result<Box<dyn Write>> {
    Ok(match output {
        Some(p) => Box::new(std::io::BufWriter::new(
            std::fs::File::create(p).with_context(|| format!("creating {}", p.display()))?,
        )),
        None => Box::new(std::io::stdout().lock()),
    })
}

fn render(
    fmt: Format,
    reports: &[model::Report],
    summary: &output::Summary,
    min: Severity,
    all: bool,
    rule_pack: Option<&serde_json::Value>,
    w: &mut dyn Write,
) -> Result<()> {
    let visible: Vec<model::Report> = reports
        .iter()
        .filter(|r| (all || !r.suppressed) && r.severity >= min)
        .cloned()
        .collect();
    match fmt {
        Format::Text => output::render_text(reports, summary, min, all, w),
        Format::Json => output::render_json(&visible, summary, rule_pack, w),
        Format::Jsonl => output::render_jsonl(&visible, w),
        Format::Sarif => output::render_sarif(reports, min, rule_pack, w),
    }
}

fn print_scoring_rules(cfg: &Config) -> Result<()> {
    #[derive(serde::Serialize)]
    struct Rules {
        rules: Vec<config::ScoringRule>,
    }
    #[derive(serde::Serialize)]
    struct Wrapper {
        scoring: Rules,
    }
    println!("# Facts a rule's `when` and `reason` can use:");
    for (name, ty, about) in score::FACTS {
        println!("#   {name:<20} {:<7} {about}", ty.as_str());
    }
    println!("# Functions:");
    for (sig, about) in score::FUNCTIONS {
        println!("#   {sig:<28} {about}");
    }
    println!("# Operators: || && ! == != < <= > >= + -");
    println!();
    println!("# Rules in effect. Copy one into your config and edit it to override it by ID.");
    println!(
        "# ATLAS technique IDs use release {}. An empty `atlas` list means no direct technique mapping.",
        atlas::VERSION
    );
    println!();
    let rules = score::effective_rules(&cfg.scoring)?;
    print!("{}", toml::to_string_pretty(&Wrapper { scoring: Rules { rules } })?);
    Ok(())
}

/// The repository holding `path` (default: the current folder).
fn repo_of(path: Option<PathBuf>) -> Result<PathBuf> {
    let start = absolute(path.as_deref().unwrap_or(Path::new(".")));
    gitdiff::repo_root(&start).with_context(|| format!("{} is not in a git repository", start.display()))
}

/// Record `root` as trusted, with the commit that identifies it.
fn trust_repo(store: &Store, root: &Path, note: Option<&str>) -> Result<i64> {
    let commit = doubleagent::enrich::head_commit(root);
    store.add_allow("repo", &root.to_string_lossy(), commit.as_deref(), note)
}

fn run_baseline(cmd: BaselineCmd, engine: &Engine, matcher: &Matcher, cfg: &Config) -> Result<i32> {
    let (path, create, force) = match cmd {
        BaselineCmd::Create { path, force } => (path, true, force),
        BaselineCmd::Update { path } => (path, false, false),
    };
    let root = repo_of(path)?;
    let file = root.join(baseline::FILE_NAME);
    let old = if create {
        if file.exists() && !force {
            bail!(
                "{} already exists (use `baseline update`, or --force to replace it)",
                file.display()
            );
        }
        None
    } else {
        let bytes = baseline::read_file(&root)?.with_context(|| format!("no {} (run `baseline create` first)", file.display()))?;
        Some(baseline::Baseline::parse(&bytes).with_context(|| file.display().to_string())?)
    };
    let (found, _) = scanner::walk(std::slice::from_ref(&root), &cfg.scan, matcher);
    let outcome = engine.process(found)?;
    let next = baseline::Baseline::from_reports(&root, &outcome.reports);
    // Written in place, never through a link a checkout could plant there.
    if std::fs::symlink_metadata(&file).is_ok_and(|m| m.file_type().is_symlink()) {
        bail!("{} is a symlink; not writing through it", file.display());
    }
    std::fs::write(&file, next.to_json()?).with_context(|| format!("writing {}", file.display()))?;
    let files: std::collections::HashSet<&str> = next.entries.iter().map(|e| e.path.as_str()).collect();
    match old {
        None => println!(
            "Wrote {}: {} accepted finding(s) in {} file(s).",
            file.display(),
            next.entries.len(),
            files.len()
        ),
        Some(old) => {
            let (kept, added, dropped) = old.diff_counts(&next);
            println!("Updated {}: {kept} kept, {added} added, {dropped} dropped.", file.display());
        }
    }
    println!("Review it and commit it: outside --diff a baseline is used only while it matches HEAD.");
    trust_repo(engine.store, &root, Some("baseline written here"))?;
    println!("This repository is now trusted on this machine. Elsewhere run `doubleagent allow repo`, or `scan --trust-repos` in CI.");
    Ok(0)
}

/// Rate and print what an agent in `dir` would load. Returns the project's worst severity.
/// Only paths, severities and rule IDs are shown, never text from the files.
fn run_inspect(dir: &Path, project_only: bool, engine: &Engine, matcher: &Matcher, cfg: &Config) -> Result<Severity> {
    let home = dirs::home_dir();
    let (project, user) = inspect::loaded_files(dir, &cfg.scan, matcher, home.as_deref(), !project_only);
    let an = analyzer::Analyzer::new(&cfg.analyzer, &cfg.policy.thresholds);
    let mut worst = Severity::Info;
    let mut configs: Vec<PathBuf> = Vec::new();
    for (title, files) in [("Project", project), ("Your own setup (applies everywhere)", user)] {
        let is_project = title == "Project";
        if project_only && !is_project {
            continue;
        }
        let outcome = engine.process(files)?;
        println!("{title}: {} file(s)", outcome.reports.len());
        // A long-used setup holds hundreds of skills and notes: list the ones that rate.
        let quiet = |r: &&model::Report| !is_project && r.severity < Severity::Medium;
        let hushed = outcome.reports.iter().filter(quiet).count();
        for r in outcome.reports.iter().filter(|r| !quiet(r)) {
            let kind = if analyzer::is_agent_config(&r.path) {
                "config"
            } else if scanner::is_memory_file(&r.path) {
                "memory"
            } else if scanner::is_on_demand(&r.path) || r.path.file_name().is_some_and(|n| n.eq_ignore_ascii_case("SKILL.md")) {
                "on request"
            } else {
                "always"
            };
            let mut ids: Vec<&str> = r.findings.iter().map(|f| f.rule_id.as_str()).collect();
            ids.dedup();
            ids.truncate(6);
            let hidden = if r.suppressed { " (allowed)" } else { "" };
            println!(
                "  {:<8} {kind:<10} {}{hidden}  {}",
                r.severity.as_str(),
                doubleagent::text::shown(&r.path),
                ids.join(" ")
            );
            if is_project && !r.suppressed {
                worst = worst.max(r.severity);
            }
        }
        for s in &outcome.skipped {
            println!("  skipped  {} ({})", text::shown(&s.path), text::one_line(&s.reason));
        }
        if hushed > 0 {
            println!("  ({hushed} more below medium)");
        }
        // Only within one project: halves found across a whole setup are coincidence.
        if is_project {
            let live: Vec<&model::Report> = outcome.reports.iter().filter(|r| !r.suppressed).collect();
            for c in inspect::cross_file_chains(&an, &live) {
                println!(
                    "  {:<8} across files: {} ({}; {})",
                    c.severity.as_str(),
                    c.title,
                    c.rule_id,
                    c.excerpt
                );
                worst = worst.max(c.severity);
            }
        }
        configs.extend(outcome.reports.iter().map(|r| r.path.clone()));
    }
    let x = inspect::exposure(&configs.iter().map(PathBuf::as_path).collect::<Vec<_>>());
    if x.complete() {
        println!("Exposure: these MCP servers together let one injected text read private data and send it out.");
        println!("  private data: {}", x.private.join(", "));
        println!("  outside content: {}", x.outside.join(", "));
        println!("  can send out: {}", x.outbound.join(", "));
    }
    Ok(worst)
}

/// Start `command` with this terminal. npm-installed agents are `.cmd` files on Windows.
fn start(command: &[String]) -> Result<i32> {
    let (exe, args) = command.split_first().context("no command given")?;
    let run = |name: &str| std::process::Command::new(name).args(args).status();
    let status = match run(exe) {
        Err(e) if cfg!(windows) && e.kind() == std::io::ErrorKind::NotFound => run(&format!("{exe}.cmd")),
        s => s,
    };
    Ok(status.with_context(|| format!("starting {exe}"))?.code().unwrap_or(1))
}

#[derive(clap::Args)]
struct McpArgs {
    file: PathBuf,
    /// Stable server identifier within the export directory (defaults to the file name).
    #[arg(long)]
    server: Option<String>,
    /// Declare a bare array to be a complete inventory. Cannot override a cursor.
    #[arg(long)]
    complete: bool,
    /// Replace the approved inventory after review. Requires an explicit server identity.
    #[arg(long, requires = "server")]
    approve: bool,
    /// Exit 1 on additions, changes or removals since the approved inventory, as well as on
    /// medium or higher findings. Exit 2 when none has been approved.
    #[arg(long, requires = "server")]
    fail_on_drift: bool,
}

fn run_mcp_tools(args: McpArgs, store: &Store, cfg: &Config) -> Result<i32> {
    use std::io::Read;
    let file = args
        .file
        .canonicalize()
        .with_context(|| format!("resolving {}", args.file.display()))?;
    let mut raw = Vec::new();
    std::fs::File::open(&file)?
        .take(inspect::MAX_INVENTORY_BYTES as u64 + 1)
        .read_to_end(&mut raw)?;
    // Before decoding: the cut can fall inside a character.
    if raw.len() > inspect::MAX_INVENTORY_BYTES {
        bail!("tool inventory exceeds 4 MiB; not scanned")
    }
    let raw = String::from_utf8(raw).context("not valid UTF-8")?;
    let an = analyzer::Analyzer::new(&cfg.analyzer, &cfg.policy.thresholds);
    let inv = inspect::inventory(&an, &raw, &cfg.policy.thresholds)?;
    let complete = !inv.partial && (!inv.bare || args.complete);
    let server = args
        .server
        .as_deref()
        .or_else(|| file.file_name()?.to_str())
        .context("invalid server name")?;
    if server.trim().is_empty() {
        bail!("empty server identity")
    }
    let source = serde_json::to_string(&(file.parent(), args.server.is_some(), server))?;
    let entries: store::ToolHashes = inv.tools.iter().map(|t| (t.name.clone(), t.hash.clone())).collect();
    // Comparing with the last run instead would let a second run accept what the first one caught.
    let unapproved = args.fail_on_drift && !args.approve && !store.tools_approved(&source)?;
    let before = if complete && !unapproved {
        store.observe_tools(&source, &entries, args.approve)?
    } else {
        None
    };
    let mut drift = 0;
    for t in &inv.tools {
        let status = match &before {
            Some(old) if !old.contains_key(&t.name) => "  [new or changed] added",
            Some(old) if old.get(&t.name) != Some(&t.hash) => "  [new or changed] modified",
            _ => "",
        };
        drift += usize::from(!status.is_empty());
        let name = text::clip(&text::one_line(&t.name), 80);
        println!("{:<8} {name}{status}", t.severity.as_str());
        for f in &t.findings {
            // A chain joins findings from several fields, so it has no place of its own.
            match &f.file {
                Some(field) => println!("  {} {}", f.rule_id, text::one_line(field)),
                None => println!("  {}", f.rule_id),
            }
        }
    }
    if !complete {
        bail!(
            "incomplete inventory (nextCursor or unconfirmed array); history unchanged. Combine all pages and use --complete on the array"
        )
    }
    if unapproved {
        bail!("no approved inventory to compare with; history unchanged. Review the file, then run with --approve")
    }
    if let Some(old) = before {
        for name in old.keys().filter(|k| !entries.contains_key(*k)) {
            println!("removed  {}", text::one_line(name));
            drift += 1;
        }
    } else {
        println!("First observation for this inventory.");
    }
    println!(
        "{} tool(s) from \"{}\", {drift} differences.",
        entries.len(),
        text::one_line(server)
    );
    if args.approve {
        println!("Updated approved inventory.");
    }
    Ok(i32::from(
        (args.fail_on_drift && drift > 0) || inv.tools.iter().any(|t| t.severity >= Severity::Medium),
    ))
}

fn run_git_hook(cmd: GitHookCmd) -> Result<i32> {
    let GitHookCmd::Install { path } = cmd;
    let root = repo_of(path)?;
    if !gitdiff::available() {
        bail!("git is not on PATH");
    }
    let exe = std::env::current_exe().context("resolving executable path")?;
    let not_cloned = "Hooks are not cloned, so the first `git clone` of a repository is not covered: \
                      run `doubleagent watch` or `doubleagent daemon` to catch files as they arrive.";
    if let Some(hp) = gitdiff::hooks_path_setting(&root) {
        // From the repository's own config: shown escaped.
        let hp = text::one_line(&hp);
        println!("core.hooksPath is set to {hp} (Husky or similar), so nothing was written.");
        println!("Add these lines to the hooks in that folder:");
        for (name, blocking) in gitdiff::HOOKS {
            println!("\n# {hp}/{name}\n{}", gitdiff::hook_body(&exe, blocking));
        }
        println!("{not_cloned}");
        return Ok(0);
    }
    let dir = gitdiff::hooks_dir(&root)?;
    for o in gitdiff::install_hooks(&dir, &exe)? {
        match o {
            gitdiff::HookOutcome::Written(p) => println!("Installed {}", p.display()),
            gitdiff::HookOutcome::Updated(p) => println!("Updated {}", p.display()),
            gitdiff::HookOutcome::Chained {
                existing,
                ours,
                line,
                already_called,
            } => {
                if already_called {
                    println!("Updated {} (already called from {})", ours.display(), existing.display());
                } else {
                    println!(
                        "{} already exists and was left alone. Wrote {}; to run it, add this line to the existing hook:\n    {line}",
                        existing.display(),
                        ours.display()
                    );
                }
            }
        }
    }
    println!("{not_cloned}");
    Ok(0)
}

fn run_rules(cmd: &RulesCmd, mut cfg: Config, cfg_path: &Path, default_config: bool) -> Result<i32> {
    let dirs = cfg.rule_dirs(cfg_path, default_config);
    let base_id = |f: &model::Finding| f.rule_id.rsplit(':').next().unwrap_or("").to_string();
    match cmd {
        RulesCmd::List => {
            cfg.load_user_rules(cfg_path, default_config)?;
            let user = &cfg.analyzer.user_rules;
            println!("# Analyzer rules (ATLAS release {})", atlas::VERSION);
            println!("{:<10} {:<9} {:>6}  {:<9} title", "id", "kind", "weight", "source");
            for r in analyzer::catalog(user) {
                let source = r.source.as_ref().map_or("built-in".to_string(), |p| p.display().to_string());
                println!("{:<10} {:<9} {:>6}  {:<9} {}", r.id, r.kind, r.weight, source, r.title);
            }
            println!();
            println!("# Provenance and shadow rules (`doubleagent config rules` prints them in full)");
            for r in score::effective_rules(&cfg.scoring)? {
                let source = if cfg.scoring.rules.iter().any(|c| c.id == r.id) {
                    "config"
                } else {
                    "built-in"
                };
                let kind = format!("{:?}", r.score).to_lowercase();
                println!("{:<10} {:<9} {:>6}  {source}", r.id, kind, r.points);
            }
            println!();
            if user.is_empty() && dirs.is_empty() {
                println!("# No user rule files: with --config, only that file's analyzer.rule_dirs are read, and it sets none.");
            } else if user.is_empty() {
                println!("# No user rule files. Folders searched:");
                for d in &dirs {
                    println!("#   {}{}", d.path.display(), if d.path.exists() { "" } else { " (not created)" });
                }
            } else {
                println!("# User rule files");
                for f in &user.files {
                    println!(
                        "{}  {}  ({})",
                        f.sha256,
                        f.path.display(),
                        f.rule_ids().collect::<Vec<_>>().join(", ")
                    );
                }
                println!("rule_pack_hash: {}", user.hash().unwrap_or_default());
            }
            Ok(0)
        }
        RulesCmd::Validate { files } => {
            let pack = if files.is_empty() {
                analyzer::UserRules::load(&dirs)?
            } else {
                analyzer::UserRules::load_files(files)?
            };
            for w in &pack.warnings {
                eprintln!("warning: {w}");
            }
            if pack.is_empty() {
                println!("No user rule files to check.");
            }
            for f in &pack.files {
                let ids: Vec<&str> = f.rule_ids().collect();
                println!("ok: {} ({} rule(s): {})", f.path.display(), ids.len(), ids.join(", "));
            }
            Ok(0)
        }
        RulesCmd::Test {
            rule_file,
            target,
            show_excerpts,
        } => {
            let pack = analyzer::UserRules::load_files(std::slice::from_ref(rule_file))?;
            for w in &pack.warnings {
                eprintln!("warning: {w}");
            }
            let mut ids: Vec<String> = pack.files.iter().flat_map(|f| f.rule_ids().map(str::to_owned)).collect();
            ids.sort();
            // Only this file's rules besides the built-ins, so other user rules don't interfere.
            cfg.analyzer.user_rules = pack;
            let fd = match scanner::read_candidate(target, &cfg.scan)? {
                scanner::ReadOutcome::Read(fd) => fd,
                scanner::ReadOutcome::Skip(why) => bail!("could not read {}: {why}", target.display()),
            };
            let an = analyzer::Analyzer::new(&cfg.analyzer, &cfg.policy.thresholds);
            let result = an.analyze_path(target, &fd.text);
            let hits: Vec<&model::Finding> = result.findings.iter().filter(|f| ids.contains(&base_id(f))).collect();
            for f in &hits {
                let at = match (f.line, f.column) {
                    (Some(l), Some(c)) => format!("line {l}, column {c}"),
                    (Some(l), None) => format!("line {l}"),
                    _ => "whole file".into(),
                };
                println!("{}  {at}  weight {} ({})  {}", f.rule_id, f.weight, f.severity, f.title);
                if *show_excerpts {
                    println!("    matched (untrusted): {}", f.excerpt);
                }
            }
            let missed: Vec<&str> = ids
                .iter()
                .filter(|id| !hits.iter().any(|f| base_id(f) == **id))
                .map(String::as_str)
                .collect();
            println!(
                "{} match(es) in {}{}",
                hits.len(),
                target.display(),
                if fd.truncated { " (only the first part was analyzed)" } else { "" }
            );
            if !missed.is_empty() {
                println!("No match: {}", missed.join(", "));
            }
            Ok(if hits.is_empty() { 1 } else { 0 })
        }
    }
}

fn run() -> Result<i32> {
    let cli = Cli::parse();
    // `config init` must work before the file exists (and even if an old one is broken).
    let is_init = matches!(
        &cli.cmd,
        Cmd::Config {
            cmd: ConfigCmd::Init { .. }
        }
    );
    let (mut cfg, cfg_path) = if is_init {
        (Config::default(), cli.config.clone().unwrap_or_else(config::default_config_path))
    } else if matches!(&cli.cmd, Cmd::Rules { .. }) {
        // `rules` loads user rules itself, so `rules validate` can report a broken file.
        Config::load_settings(cli.config.as_deref())?
    } else {
        Config::load(cli.config.as_deref())?
    };
    let db_path = cli.db.clone().unwrap_or_else(config::default_db_path);
    if let Cmd::Rules { cmd } = &cli.cmd {
        return run_rules(cmd, cfg, &cfg_path, cli.config.is_none());
    }

    if let Cmd::Config { cmd } = &cli.cmd {
        {
            match cmd {
                ConfigCmd::Init { force } => {
                    if cfg_path.exists() && !*force {
                        bail!("{} already exists (use --force to overwrite)", cfg_path.display());
                    }
                    if let Some(d) = cfg_path.parent() {
                        std::fs::create_dir_all(d)?;
                    }
                    config::write_private(&cfg_path, Config::default_toml().as_bytes())?;
                    println!("Wrote {}", cfg_path.display());
                }
                ConfigCmd::Show => print!("{}", toml::to_string_pretty(&cfg)?),
                ConfigCmd::Rules => print_scoring_rules(&cfg)?,
                ConfigCmd::Path => {
                    println!(
                        "config:     {}{}",
                        cfg_path.display(),
                        if cfg_path.exists() { "" } else { " (not created; defaults in use)" }
                    );
                    println!("database:   {}", db_path.display());
                    println!("quarantine: {}", policy::quarantine_dir(&cfg).display());
                }
            }
            return Ok(0);
        }
    }

    if let Cmd::Ml { cmd } = &cli.cmd {
        match cmd {
            MlCmd::Status => {
                let engine = ml::MlEngine::new(&cfg.ml, &cfg.policy.thresholds)?;
                let status = if !cfg.ml.enabled || cfg.ml.mode == config::MlMode::Off {
                    "disabled"
                } else if engine.is_enabled() {
                    "loaded"
                } else {
                    "not downloaded (run `doubleagent ml download`)"
                };
                println!("status:           {status}");
                println!("mode:             {:?}", cfg.ml.mode);
                println!("tier1a_model:     {}", engine.model_id().unwrap_or("none"));
                println!("tier1a_sha256:    {}", engine.model_sha256().unwrap_or("none"));
                println!("tier1a_features:  {}", engine.feature_count());
                if let Some(p) = engine.source_path() {
                    println!("tier1a_path:      {}", p.display());
                } else {
                    println!("models_dir:       {}", config::default_models_dir().display());
                }
                let tier1b = match ml::tier1b_state() {
                    ml::ModelState::UpToDate => "installed",
                    ml::ModelState::Outdated => "outdated",
                    ml::ModelState::Missing => "not installed",
                };
                println!("tier1b_state:     {tier1b}");
                if engine.has_onnx() {
                    println!("tier1b_model:     {}", engine.onnx_model_id().unwrap_or("none"));
                    println!("tier1b_sha256:    {}", engine.onnx_model_sha256().unwrap_or("none"));
                    if let Some(p) = engine.onnx_source_path() {
                        println!("tier1b_path:      {}", p.display());
                    }
                }
                let tier2_state = match ml::tier2_state() {
                    ml::ModelState::UpToDate => "installed",
                    ml::ModelState::Outdated => "outdated",
                    ml::ModelState::Missing => "not installed",
                };
                println!("tier2_state:      {tier2_state}");
                println!("tier2_enabled:    {}", cfg.ml.tier2.enabled);
                if engine.has_tier2() {
                    println!("tier2_model:      {}", engine.tier2_model_id().unwrap_or("none"));
                    println!(
                        "tier2_kind:       {}",
                        engine.tier2_kind().map(|k| k.as_str()).unwrap_or("lazy (unloaded)")
                    );
                    println!("tier2_sha256:     {}", engine.tier2_model_sha256().unwrap_or("none"));
                    if let Some(p) = engine.tier2_source_path() {
                        println!("tier2_path:       {}", p.display());
                    }
                }
                if cfg.ml.tier2.enabled || engine.has_tier2() {
                    println!(
                        "tier2_escalate:   {}..={} (soft >= {}: {})",
                        cfg.ml.tier2.escalate_min_score,
                        cfg.ml.tier2.escalate_max_score,
                        cfg.ml.tier2.escalate_soft_min_score,
                        cfg.ml.tier2.escalate_on_soft_findings
                    );
                    println!("tier2_max_chunks: {}", cfg.ml.tier2.max_chunks);
                }
                println!("boost_threshold:  {}", cfg.ml.boost_threshold);
                println!("dampen_threshold: {}", cfg.ml.dampen_threshold);
                println!("min_confidence:   {}", cfg.ml.min_confidence);
                println!("max_boost:        {}", cfg.ml.max_boost);
                println!("max_dampen:       {}", cfg.ml.max_dampen);
            }
            MlCmd::Download { tier, force, output } => match tier.trim().to_ascii_lowercase().as_str() {
                "1a" | "linear" => {
                    let (path, model, downloaded) = ml::download_default_model(output.as_deref(), *force)?;
                    if downloaded {
                        println!(
                            "Downloaded {} ({} features, sha256 {}) to {}",
                            model.model_id,
                            model.feature_count(),
                            model.sha256,
                            path.display()
                        );
                    } else {
                        println!("Already installed and verified: {} ({})", path.display(), model.model_id);
                    }
                }
                "1b" | "onnx" => {
                    let (mp, tp, downloaded) = ml::download_onnx_model(output.as_deref(), *force)?;
                    if downloaded {
                        println!(
                            "Downloaded Tier 1B ONNX model to {} and tokenizer to {}",
                            mp.display(),
                            tp.display()
                        );
                    } else {
                        println!("Already installed and verified: {} and {}", mp.display(), tp.display());
                    }
                }
                "2" | "tier2" => {
                    let (mp, tp, downloaded) = ml::download_tier2_model(output.as_deref(), *force)?;
                    if downloaded {
                        println!("Downloaded Tier 2 ONNX model to {} and tokenizer to {}", mp.display(), tp.display());
                    } else {
                        println!("Already installed and verified: {} and {}", mp.display(), tp.display());
                    }
                }
                "hybrid" => {
                    let linear_dest = output.as_deref().map(|d| d.join(ml::DEFAULT_MODEL_FILE));
                    let (path, _, downloaded) = ml::download_default_model(linear_dest.as_deref(), *force)?;
                    println!(
                        "Tier 1A: {} ({})",
                        if downloaded { "downloaded" } else { "verified" },
                        path.display()
                    );
                    let (mp, tp, downloaded) = ml::download_onnx_model(output.as_deref(), *force)?;
                    println!(
                        "Tier 1B: {} ({}, {})",
                        if downloaded { "downloaded" } else { "verified" },
                        mp.display(),
                        tp.display()
                    );
                }
                "all" => {
                    let linear_dest = output.as_deref().map(|d| d.join(ml::DEFAULT_MODEL_FILE));
                    let (path, _, downloaded) = ml::download_default_model(linear_dest.as_deref(), *force)?;
                    println!(
                        "Tier 1A: {} ({})",
                        if downloaded { "downloaded" } else { "verified" },
                        path.display()
                    );
                    let (mp, tp, downloaded) = ml::download_onnx_model(output.as_deref(), *force)?;
                    println!(
                        "Tier 1B: {} ({}, {})",
                        if downloaded { "downloaded" } else { "verified" },
                        mp.display(),
                        tp.display()
                    );
                    let (mp2, tp2, downloaded2) = ml::download_tier2_model(output.as_deref(), *force)?;
                    println!(
                        "Tier 2:  {} ({}, {})",
                        if downloaded2 { "downloaded" } else { "verified" },
                        mp2.display(),
                        tp2.display()
                    );
                }
                other => bail!("unknown tier '{other}' (expected 1a, 1b, 2, hybrid, or all)"),
            },
            MlCmd::Verify { file } => {
                let path = match file {
                    Some(p) => p.clone(),
                    None => {
                        let engine = ml::MlEngine::new(&cfg.ml, &cfg.policy.thresholds)?;
                        engine
                            .source_path()
                            .map(Path::to_path_buf)
                            .context("no ML model installed (run `doubleagent ml download`)")?
                    }
                };
                if path
                    .extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("onnx"))
                {
                    let sha = ml::onnx::hash_file_streaming(&path)?;
                    let official = if sha.eq_ignore_ascii_case(ml::DEFAULT_ONNX_SHA256) {
                        "yes (matches pinned Tier 1B release hash)"
                    } else if sha.eq_ignore_ascii_case(ml::DEFAULT_TIER2_SHA256) {
                        "yes (matches pinned Tier 2 release hash)"
                    } else {
                        "no (custom ONNX model)"
                    };
                    println!("path:     {}", path.display());
                    println!("sha256:   {sha}");
                    println!("official: {official}");
                } else {
                    let model = ml::linear::LinearModel::from_file(&path)?;
                    let official = model.sha256.eq_ignore_ascii_case(ml::DEFAULT_MODEL_SHA256);
                    println!("path:     {}", path.display());
                    println!("model_id: {}", model.model_id);
                    println!("features: {}", model.feature_count());
                    println!("sha256:   {}", model.sha256);
                    println!(
                        "official: {}",
                        if official {
                            "yes (matches pinned release hash)"
                        } else {
                            "no (custom model)"
                        }
                    );
                }
            }
        }
        return Ok(0);
    }

    let store = Store::open(&db_path)?;
    let matcher = Matcher::new(&cfg.scan)?;

    match cli.cmd {
        Cmd::Scan {
            paths,
            format,
            output,
            min_severity,
            fail_on,
            all,
            no_actions,
            read_only,
            verbose,
            diff,
            no_baseline,
            trust_repos,
            no_ml,
        } => {
            if no_ml {
                cfg.ml.enabled = false;
            }
            let mut baselines = Vec::new();
            // Without --diff, each file's repository's committed baseline (looked up per file,
            // so nested repositories under a scan root count too).
            let repo_baselines = diff.is_none() && !no_baseline;
            let (found, skipped) = if let Some(base) = &diff {
                if paths.len() > 1 {
                    bail!("--diff takes at most one path (a folder in the repository)");
                }
                let start = absolute(paths.first().map(PathBuf::as_path).unwrap_or(Path::new(".")));
                let root = gitdiff::repo_root(&start).with_context(|| format!("--diff: {} is not in a git repository", start.display()))?;
                if !gitdiff::available() {
                    bail!("--diff needs git on PATH");
                }
                let changes = gitdiff::diff_tree(&root, base)?;
                let mut targets = gitdiff::select(&root, &changes, &matcher, &cfg.scan);
                // Compared like the diff's own paths: git's casing can differ from the argument's.
                let start_key = gitdiff::path_key(&start);
                targets.retain(|p| gitdiff::path_key(p).starts_with(&start_key));
                if !no_baseline {
                    // The base's copy: a change under review can't accept its own findings.
                    if let Some(bytes) = gitdiff::blob_at(&root, base, baseline::FILE_NAME)? {
                        match baseline::Baseline::parse(&bytes) {
                            Ok(b) => baselines.push((root, b)),
                            Err(e) => eprintln!("warning: {} in {base}: {e:#}; ignoring it", baseline::FILE_NAME),
                        }
                    }
                }
                (targets, vec![])
            } else {
                let roots = resolve_roots(paths, &cfg)?;
                let (mut found, zips, skipped) = if cfg.scan.archives {
                    scanner::walk_with_archives(&roots, &cfg.scan, &matcher)
                } else {
                    let (found, skipped) = scanner::walk(&roots, &cfg.scan, &matcher);
                    (found, vec![], skipped)
                };
                found.extend(zips);
                (found, skipped)
            };
            let opts = RunOptions {
                apply_actions: !no_actions,
                skip_unchanged: false,
            };
            // Accepted findings are dropped inside the engine, before actions, recording and outputs.
            let mut engine = Engine::new(&cfg, &store, &matcher, opts)?.with_baselines(baselines);
            if repo_baselines {
                engine = engine.with_repo_baselines();
            }
            if trust_repos {
                engine = engine.with_trusted_repos();
            }
            if read_only {
                engine = engine.read_only();
            }
            let mut outcome = engine.process(found)?;
            outcome.skipped.extend(skipped);
            if outcome.accepted > 0 {
                eprintln!("note: {} finding(s) accepted in {} left out", outcome.accepted, baseline::FILE_NAME);
            }

            for n in &outcome.notes {
                eprintln!("note: {n}");
            }
            if verbose {
                for s in &outcome.skipped {
                    eprintln!("skipped: {} ({})", text::shown(&s.path), text::one_line(&s.reason));
                }
            }
            let summary = output::summarize(&outcome.reports, outcome.skipped.len());
            let mut w = writer(&output)?;
            let pack = cfg.analyzer.user_rules.summary_json();
            render(format, &outcome.reports, &summary, min_severity, all, pack.as_ref(), &mut *w)?;
            w.flush()?;
            if let Some(t) = fail_on {
                if outcome.reports.iter().any(|r| !r.suppressed && r.severity >= t) {
                    return Ok(1);
                }
            }
            Ok(0)
        }
        Cmd::Explain {
            file,
            show_excerpts,
            no_ml,
        } => {
            if no_ml {
                cfg.ml.enabled = false;
            }
            let p = absolute(&file);
            if !p.is_file() {
                bail!("{} is not a file", p.display());
            }
            let opts = RunOptions {
                apply_actions: false,
                skip_unchanged: false,
            };
            // Read-only: nothing is stored, acted on, logged or posted. Findings the file's
            // repository has accepted are left out, as `scan` leaves them out.
            let engine = Engine::new(&cfg, &store, &matcher, opts)?.read_only().with_repo_baselines();
            let outcome = engine.process(vec![p.clone()])?;
            let Some(report) = outcome.reports.first() else {
                if !outcome.not_agent.is_empty() {
                    bail!(
                        "{} is not rated: it matches only a broad file pattern and holds nothing for an agent",
                        p.display()
                    );
                }
                let why = outcome
                    .skipped
                    .first()
                    .map(|s| s.reason.as_str())
                    .unwrap_or("no report was produced");
                bail!("could not analyze {}: {why}", p.display());
            };
            let an = analyzer::Analyzer::new(&cfg.analyzer, &cfg.policy.thresholds);
            let nominal = |id: &str| an.nominal_weight(id);
            let x = output::Explain {
                nominal: &nominal,
                combine: &cfg.scoring.combine,
                thresholds: &cfg.policy.thresholds,
                show_excerpts,
            };
            let mut so = std::io::stdout().lock();
            output::render_explain(report, &x, &mut so)?;
            Ok(0)
        }
        Cmd::Baseline { cmd } => {
            let opts = RunOptions {
                apply_actions: false,
                skip_unchanged: false,
            };
            // Read-only: recording verdicts here would make the next `scan` treat the files as
            // already seen, and skip its first-seen notifications, hooks and webhooks.
            let engine = Engine::new(&cfg, &store, &matcher, opts)?.read_only();
            run_baseline(cmd, &engine, &matcher, &cfg)
        }
        Cmd::GitHook { cmd } => run_git_hook(cmd),
        Cmd::Inspect { dir, project_only } => {
            let dir = absolute(dir.as_deref().unwrap_or(Path::new(".")));
            let engine = Engine::new(&cfg, &store, &matcher, RunOptions::default())?
                .read_only()
                .with_repo_baselines();
            run_inspect(&dir, project_only, &engine, &matcher, &cfg)?;
            Ok(0)
        }
        Cmd::Launch { block_at, command } => {
            let dir = absolute(Path::new("."));
            let engine = Engine::new(&cfg, &store, &matcher, RunOptions::default())?
                .read_only()
                .with_repo_baselines();
            // Your own setup doesn't decide it, so it isn't read: starting stays quick.
            let worst = run_inspect(&dir, true, &engine, &matcher, &cfg)?;
            if worst >= block_at {
                eprintln!("Not started: this project rates {worst}. Review the files above, then pin them with `doubleagent allow pin`.");
                return Ok(1);
            }
            start(&command)
        }
        Cmd::McpTools(args) => run_mcp_tools(args, &store, &cfg),
        Cmd::Watch {
            paths,
            min_severity,
            no_actions,
        } => {
            let roots = resolve_roots(paths, &cfg)?;
            let opts = RunOptions {
                apply_actions: !no_actions,
                skip_unchanged: true,
            };
            let engine = Engine::new(&cfg, &store, &matcher, opts)?.with_repo_baselines().for_monitor();
            watch::run(&engine, &roots, |out, label| {
                let shown: Vec<&model::Report> = out.reports.iter().filter(|r| !r.suppressed && r.severity >= min_severity).collect();
                let ts = jiff::ZonedDateTime::now().strftime("%H:%M:%S");
                if label != "change" || !shown.is_empty() {
                    eprintln!(
                        "[{ts}] {label}: {} checked, {} unchanged, {} at or above {min_severity}",
                        out.reports.len(),
                        out.unchanged,
                        shown.len()
                    );
                }
                for n in &out.notes {
                    eprintln!("note: {n}");
                }
                if !shown.is_empty() {
                    let owned: Vec<model::Report> = shown.into_iter().cloned().collect();
                    let summary = output::summarize(&owned, 0);
                    let mut so = std::io::stdout().lock();
                    let _ = output::render_text(&owned, &summary, min_severity, false, &mut so);
                }
            })?;
            Ok(0)
        }
        Cmd::Daemon { paths, no_actions } => {
            let roots = resolve_roots(paths, &cfg)?;
            // The service is for editors; monitoring goes on without it.
            match service::start(db_path.clone()) {
                Ok(socket) => eprintln!("Read-only local service listening at {}", socket.display()),
                Err(e) => eprintln!("warning: local service not started, monitoring anyway: {e:#}"),
            }
            let opts = RunOptions {
                apply_actions: !no_actions,
                skip_unchanged: true,
            };
            let engine = Engine::new(&cfg, &store, &matcher, opts)?.with_repo_baselines().for_monitor();
            watch::run(&engine, &roots, |out, label| {
                if label != "change" || !out.reports.is_empty() {
                    eprintln!("{label}: {} files checked, {} unchanged", out.reports.len(), out.unchanged);
                }
            })?;
            Ok(0)
        }
        Cmd::Tui => {
            tui::run(&store.latest_reports(Severity::Info)?)?;
            Ok(0)
        }
        Cmd::Service {
            cmd: ServiceCmd::Files { directory },
        } => {
            let exe = std::env::current_exe().context("resolving executable path")?;
            let dir = directory.unwrap_or_else(|| std::env::current_dir().unwrap_or_default().join("service-files"));
            let files = service::write_service_files(&dir, &exe)?;
            if files.is_empty() {
                bail!("service packaging is unsupported on this platform");
            }
            for path in files {
                println!("Wrote {}", path.display());
            }
            Ok(0)
        }
        Cmd::Report {
            format,
            output,
            min_severity,
            all,
            needs_review,
            history,
        } => {
            if let Some(h) = history {
                let p = absolute(&h);
                let rows = store.history(&p)?;
                if rows.is_empty() {
                    println!("No history for {}", p.display());
                }
                for (ts, sha, sev, score) in rows {
                    println!("{ts}  {:<8} {:>3}  {}", sev, score, &sha[..12.min(sha.len())]);
                }
                return Ok(0);
            }
            let mut reports = store.latest_reports(Severity::Info)?;
            reports.retain(|r| r.needs_review || !needs_review);
            let summary = output::summarize(&reports, 0);
            let mut w = writer(&output)?;
            render(format, &reports, &summary, min_severity, all, None, &mut *w)?;
            w.flush()?;
            Ok(0)
        }
        Cmd::Allow { cmd } => {
            match cmd {
                AllowCmd::Pin { file, note } => {
                    let p = absolute(&file);
                    if !p.is_file() {
                        bail!("{} is not a file", p.display());
                    }
                    // Pins compare the effective hash (the file plus what it imports or runs), as it
                    // is now: the last scan may be older than a script, or never have happened.
                    let engine = Engine::new(&cfg, &store, &matcher, RunOptions::default())?.read_only();
                    let sha = match engine.effective_hash(&p)? {
                        Some(sha) => sha,
                        None => scanner::sha256_file(&p, &cfg.scan)?,
                    };
                    // Pinning a changed file again keeps its note.
                    let rules = store.list_allow()?;
                    let note = note.or_else(|| doubleagent::whitelist::pin_for(&rules, &p)?.note.clone());
                    let id = store.add_allow("pin", &p.to_string_lossy(), Some(&sha), note.as_deref())?;
                    // Rated again at the next scan, which ends any hold after an update.
                    store.set_ruleset(&p, "", false)?;
                    println!(
                        "Pinned #{id}: {} at sha256 {}…; any change will be re-reviewed.",
                        p.display(),
                        &sha[..16]
                    );
                }
                AllowCmd::Path { glob, note } => {
                    scanner::glob_set(std::slice::from_ref(&glob))?;
                    let id = store.add_allow("path", &glob, None, note.as_deref())?;
                    println!("Added path rule #{id}: {glob} (critical findings still surface)");
                }
                AllowCmd::Remote { pattern, note } => {
                    let id = store.add_allow("remote", &pattern, None, note.as_deref())?;
                    println!("Added remote rule #{id}: {pattern} (critical findings still surface)");
                    println!("It covers only clones you trusted with `doubleagent allow repo`: any folder can claim this remote.");
                    for w in doubleagent::score::remote_warnings([pattern.as_str()], "remote rule") {
                        eprintln!("warning: {w}");
                    }
                }
                AllowCmd::Repo { path, note } => {
                    let root = repo_of(path)?;
                    let id = trust_repo(&store, &root, note.as_deref())?;
                    println!("Trusted repository #{id}: {}", root.display());
                    println!("Its committed baseline now counts, and findings in its committed scripts count half.");
                }
                AllowCmd::List { files } => {
                    let rules = store.list_allow()?;
                    let mut reports = store.latest_reports(Severity::Info)?;
                    doubleagent::whitelist::apply(&rules, &mut reports);
                    if rules.is_empty() {
                        println!("No allow rules.");
                    }
                    for r in rules {
                        let sha = r
                            .sha256
                            .as_deref()
                            .map(|s| format!(" sha256:{}…", &s[..12.min(s.len())]))
                            .unwrap_or_default();
                        let hidden: Vec<_> = reports
                            .iter()
                            .filter(|rep| doubleagent::whitelist::rule_id(rep) == Some(r.id))
                            .collect();
                        let state = match r.kind.as_str() {
                            "pin" => format!("  [{}]", doubleagent::whitelist::state(&r, &store, &cfg)?.label()),
                            "path" | "remote" => format!("  [hides {} file(s)]", hidden.len()),
                            _ => String::new(),
                        };
                        println!(
                            "#{:<4} {:<6} {}{}{}{}",
                            r.id,
                            r.kind,
                            text::one_line(&r.pattern),
                            sha,
                            state,
                            r.note.map(|n| format!("  ({})", text::one_line(&n))).unwrap_or_default()
                        );
                        for rep in hidden.iter().filter(|_| files) {
                            println!("      {} {}", rep.severity, text::one_line(&rep.path.to_string_lossy()));
                        }
                    }
                }
                AllowCmd::Note { id, text } => {
                    let text = text.filter(|t| !t.trim().is_empty());
                    if !store.set_allow_note(id, text.as_deref())? {
                        bail!("no rule #{id}");
                    }
                    println!("{} the note on rule #{id}", if text.is_some() { "Changed" } else { "Removed" });
                }
                AllowCmd::Remove { id } => {
                    if store.remove_allow(id)? {
                        println!("Removed rule #{id}");
                    } else {
                        bail!("no rule #{id}");
                    }
                }
            }
            Ok(0)
        }
        Cmd::Quarantine {
            cmd: Some(QuarantineCmd::Delete { id }),
        } => {
            let p = policy::delete(id, &store)?;
            println!("Deleted #{id} ({}) for good", text::one_line(&p.to_string_lossy()));
            Ok(0)
        }
        Cmd::Quarantine { cmd: None } => {
            let rows = store.list_quarantine()?;
            if rows.is_empty() {
                println!("Nothing quarantined. (Quarantine is off unless policy.quarantine_at is set.)");
            }
            for q in rows {
                println!(
                    "#{:<4} {} {}  {}\n      stored at {}",
                    q.id,
                    q.ts,
                    if q.restored {
                        "[restored]"
                    } else if q.deleted {
                        "[deleted]"
                    } else {
                        ""
                    },
                    text::one_line(&q.original_path),
                    text::one_line(&q.stored_path)
                );
            }
            Ok(0)
        }
        Cmd::Restore { id, replace } => {
            let (p, aside) = if replace {
                policy::restore_replacing(id, &cfg, &store)?
            } else {
                (policy::restore(id, &store)?, None)
            };
            println!("Restored #{id} to {}", p.display());
            if let Some(n) = aside {
                println!("The file that was there is now quarantine entry #{n}");
            }
            Ok(0)
        }
        Cmd::Audit { cmd } => {
            match cmd {
                AuditCmd::Show { limit } => {
                    for (id, ts, action, detail) in store.audit_entries(limit)? {
                        println!("{id:>6} {ts} {action:<12} {}", text::one_line(&detail));
                    }
                }
                AuditCmd::Verify => {
                    let n = store.audit_verify()?;
                    println!("Audit log intact: {n} entries verified.");
                }
            }
            Ok(0)
        }
        Cmd::Config { .. } | Cmd::Rules { .. } | Cmd::Ml { .. } => unreachable!(),
    }
}
