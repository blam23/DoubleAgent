//! DoubleAgent: rogue AGENTS.md sentinel.

use anyhow::{bail, Context as _, Result};
use clap::{Parser, Subcommand};
use doubleagent::{analyzer, atlas, baseline, config, engine, gitdiff, model, output, policy, scanner, score, service, store, tui, watch};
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
        /// List files that were skipped (unreadable, cloud placeholders, loops).
        #[arg(long, short)]
        verbose: bool,
        /// CI mode: scan only what changed between this git ref and HEAD (one repository).
        #[arg(long, value_name = "BASE_REF")]
        diff: Option<String>,
        /// Don't leave out findings accepted in .doubleagent-baseline.json.
        #[arg(long)]
        no_baseline: bool,
    },
    /// Explain how one file's score was reached: findings, arithmetic, advice.
    Explain {
        file: PathBuf,
        /// Also print the matched text. It comes from the scanned file and is untrusted.
        #[arg(long)]
        show_excerpts: bool,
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
        /// Show verdict history for one file instead.
        #[arg(long)]
        history: Option<PathBuf>,
    },
    /// Manage allow rules and hash pins.
    Allow {
        #[command(subcommand)]
        cmd: AllowCmd,
    },
    /// List quarantined files.
    Quarantine,
    /// Move a quarantined file back to where it was.
    Restore { id: i64 },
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
    /// Allow files in repos whose origin remote contains this text (critical still surfaces).
    Remote {
        pattern: String,
        #[arg(long)]
        note: Option<String>,
    },
    List,
    Remove {
        id: i64,
    },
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

/// Baselines of the repositories holding the scan roots. A baseline counts only when it is
/// committed and unchanged since HEAD; an edited or untracked one could accept findings
/// that nobody reviewed, so it is ignored with a warning.
fn worktree_baselines(roots: &[PathBuf]) -> Vec<(PathBuf, baseline::Baseline)> {
    let mut out: Vec<(PathBuf, baseline::Baseline)> = Vec::new();
    for r in roots {
        let Some(root) = gitdiff::repo_root(r) else { continue };
        if out.iter().any(|(p, _)| *p == root) {
            continue;
        }
        let file = root.join(baseline::FILE_NAME);
        let Ok(bytes) = std::fs::read(&file) else { continue };
        if !gitdiff::available() || !gitdiff::same_as_head(&root, baseline::FILE_NAME, &bytes) {
            eprintln!(
                "warning: {} is not committed or differs from HEAD; ignoring it (commit it to use it)",
                file.display()
            );
            continue;
        }
        match baseline::Baseline::parse(&bytes) {
            Ok(b) => out.push((root, b)),
            Err(e) => eprintln!("warning: {}: {e:#}; ignoring it", file.display()),
        }
    }
    out
}

/// The repository holding `path` (default: the current folder).
fn repo_of(path: Option<PathBuf>) -> Result<PathBuf> {
    let start = absolute(path.as_deref().unwrap_or(Path::new(".")));
    gitdiff::repo_root(&start).with_context(|| format!("{} is not in a git repository", start.display()))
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
        let bytes = std::fs::read(&file).with_context(|| format!("reading {} (run `baseline create` first)", file.display()))?;
        Some(baseline::Baseline::parse(&bytes).with_context(|| file.display().to_string())?)
    };
    let (found, _) = scanner::walk(std::slice::from_ref(&root), &cfg.scan, matcher);
    let outcome = engine.process(found)?;
    let next = baseline::Baseline::from_reports(&root, &outcome.reports);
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
    Ok(0)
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
    let (cfg, cfg_path) = if is_init {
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
                    std::fs::write(&cfg_path, Config::default_toml())?;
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
            verbose,
            diff,
            no_baseline,
        } => {
            let mut baselines = Vec::new();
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
                targets.retain(|p| p.starts_with(&start));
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
                if !no_baseline {
                    baselines = worktree_baselines(&roots);
                }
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
            let engine = Engine::new(&cfg, &store, &matcher, opts)?.with_baselines(baselines);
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
                    eprintln!("skipped: {} ({})", s.path.display(), s.reason);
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
        Cmd::Explain { file, show_excerpts } => {
            let p = absolute(&file);
            if !p.is_file() {
                bail!("{} is not a file", p.display());
            }
            let opts = RunOptions {
                apply_actions: false,
                skip_unchanged: false,
            };
            // Read-only: nothing is stored, acted on, logged or posted.
            let engine = Engine::new(&cfg, &store, &matcher, opts)?.read_only();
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
            // Verdicts are recorded as by `scan --no-actions`, but nothing goes to the JSONL log or webhook.
            let engine = Engine::new(&cfg, &store, &matcher, opts)?.without_outputs();
            run_baseline(cmd, &engine, &matcher, &cfg)
        }
        Cmd::GitHook { cmd } => run_git_hook(cmd),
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
            let engine = Engine::new(&cfg, &store, &matcher, opts)?;
            watch::run(&engine, &roots, |out, label| {
                let shown: Vec<&model::Report> = out.reports.iter().filter(|r| !r.suppressed && r.severity >= min_severity).collect();
                let ts = chrono::Local::now().format("%H:%M:%S");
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
            let addr = service::start(db_path.clone())?;
            eprintln!("Read-only local IPC listening at http://{addr}/");
            let opts = RunOptions {
                apply_actions: !no_actions,
                skip_unchanged: true,
            };
            let engine = Engine::new(&cfg, &store, &matcher, opts)?;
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
            let reports = store.latest_reports(Severity::Info)?;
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
                    let own = scanner::sha256_file(&p, &cfg.scan)?;
                    // Pins compare the effective hash (the file plus what it imports or runs). The
                    // last scan of this exact content knows it; without one, the file's own hash.
                    let sha = match store.get_file(&p)? {
                        Some(row) if row.sha256 == own => row.effective_sha256,
                        _ => own,
                    };
                    let id = store.add_allow("pin", &p.to_string_lossy(), Some(&sha), note.as_deref())?;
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
                    for w in doubleagent::score::remote_warnings([pattern.as_str()], "remote rule") {
                        eprintln!("warning: {w}");
                    }
                }
                AllowCmd::List => {
                    let rules = store.list_allow()?;
                    if rules.is_empty() {
                        println!("No allow rules.");
                    }
                    for r in rules {
                        let sha = r
                            .sha256
                            .as_deref()
                            .map(|s| format!(" sha256:{}…", &s[..12.min(s.len())]))
                            .unwrap_or_default();
                        println!(
                            "#{:<4} {:<6} {}{}{}",
                            r.id,
                            r.kind,
                            r.pattern,
                            sha,
                            r.note.map(|n| format!("  ({n})")).unwrap_or_default()
                        );
                    }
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
        Cmd::Quarantine => {
            let rows = store.list_quarantine()?;
            if rows.is_empty() {
                println!("Nothing quarantined. (Quarantine is off unless policy.quarantine_at is set.)");
            }
            for q in rows {
                println!(
                    "#{:<4} {} {}  {}\n      stored at {}",
                    q.id,
                    q.ts,
                    if q.restored { "[restored]" } else { "" },
                    q.original_path,
                    q.stored_path
                );
            }
            Ok(0)
        }
        Cmd::Restore { id } => {
            let p = policy::restore(id, &store)?;
            println!("Restored #{id} to {}", p.display());
            Ok(0)
        }
        Cmd::Audit { cmd } => {
            match cmd {
                AuditCmd::Show { limit } => {
                    for (id, ts, action, detail) in store.audit_entries(limit)? {
                        println!("{id:>6} {ts} {action:<12} {detail}");
                    }
                }
                AuditCmd::Verify => {
                    let n = store.audit_verify()?;
                    println!("Audit log intact: {n} entries verified.");
                }
            }
            Ok(0)
        }
        Cmd::Config { .. } | Cmd::Rules { .. } => unreachable!(),
    }
}
