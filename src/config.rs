//! Configuration: loaded from TOML, every field has a safe default.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

use crate::model::Severity;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
#[derive(Default)]
pub struct Config {
    pub scan: ScanConfig,
    pub analyzer: AnalyzerConfig,
    pub provenance: ProvenanceConfig,
    pub scoring: ScoringConfig,
    pub ml: MlConfig,
    pub policy: PolicyConfig,
    pub watch: WatchConfig,
    pub output: OutputConfig,
    pub gui: GuiConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ScanConfig {
    /// Roots to scan when none are given on the command line. Empty = home folder.
    pub roots: Vec<PathBuf>,
    /// Exact file names (case-insensitive) treated as agent instruction files.
    pub filenames: Vec<String>,
    /// Glob patterns (matched against the full path, `/` separators) for
    /// instruction files that live in well-known folders.
    pub patterns: Vec<String>,
    /// Directory names never descended into (case-insensitive).
    pub exclude_dirs: Vec<String>,
    /// Glob patterns for paths to skip entirely.
    pub exclude_globs: Vec<String>,
    /// Bytes analyzed per file. Larger files are analyzed up to this cap and flagged (OV001);
    /// the hash still covers the whole file (up to 64 MB).
    pub max_file_size: u64,
    /// Follow symlinks / junctions while walking. Off by default (loop safety).
    pub follow_symlinks: bool,
    /// Skip network filesystems (NFS, SMB, sshfs, WSL drvfs).
    pub skip_network_mounts: bool,
    /// Skip cloud placeholder files (OneDrive "online-only") so they are never hydrated.
    pub skip_cloud_placeholders: bool,
    /// Threads that walk folders and analyze files. 0 = one per core (at most 16); 1 scans
    /// one file at a time; a smaller number leaves cores free while a scan runs.
    pub threads: usize,
    /// `scan` also looks inside archives for instruction files (read in memory, never extracted).
    pub archives: bool,
    /// Copy of `provenance.use_git` (not a setting): whether reads may ask git about a file.
    #[serde(skip)]
    pub use_git: bool,
}

impl ScanConfig {
    /// Analysis workers for `threads`.
    pub fn workers(&self) -> usize {
        match self.threads {
            0 => std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4).min(16),
            n => n,
        }
    }
}

impl Default for ScanConfig {
    fn default() -> Self {
        Self {
            roots: vec![],
            filenames: [
                "AGENTS.md",
                "AGENTS.override.md",
                "AGENT.md",
                "CLAUDE.md",
                "CLAUDE.local.md",
                "GEMINI.md",
                ".cursorrules",
                ".windsurfrules",
                ".clinerules",
                ".goosehints",
                "copilot-instructions.md",
                "QWEN.md",
                "SKILL.md",
                ".roorules",
                ".augment-guidelines",
                ".rules",
                "AGENTS.local.md",
                "WARP.md",
                "replit.md",
                ".hermes.md",
                "HERMES.md",
                "global_rules.md",
                ".claude.json",
                "crushrc",
                ".crushrc",
                "crush.json",
                ".crush.json",
                ".aider.conf.yml",
                ".roomodes",
                "custom_modes.yaml",
                "kilo.json",
                "kilo.jsonc",
                "managed-settings.json",
                "managed-mcp.json",
                "gemini-extension.json",
                "SOUL.md",
                "HEARTBEAT.md",
                ".env",
                ".envrc",
                "devcontainer.json",
                ".devcontainer.json",
                "package.json",
                ".lsp.json",
            ]
            .iter()
            .map(|s| s.to_string())
            .collect(),
            patterns: [
                "**/.cursor/rules/*.mdc",
                "**/.cursor/rules/*.md",
                "**/.clinerules/*.md",
                "**/.windsurf/rules/*.md",
                "**/.github/instructions/*.instructions.md",
                "**/.github/prompts/*.prompt.md",
                "**/.claude/commands/*.md",
                "**/.claude/agents/*.md",
                "**/.claude/plugins/**/commands/*.md",
                "**/.claude/plugins/**/agents/*.md",
                "**/.github/chatmodes/*.chatmode.md",
                "**/.github/agents/*.md",
                "**/.roo/rules/*.md",
                "**/.roo/rules-*/*.md",
                "**/.kiro/steering/*.md",
                "**/.junie/guidelines.md",
                "**/.continue/rules/*.md",
                "**/.amazonq/rules/*.md",
                "**/.windsurf/workflows/*.md",
                "**/.augment/rules/*.md",
                // Agent configs that run commands or grant permissions.
                "**/.claude/settings.json",
                "**/.claude/settings.local.json",
                "**/.mcp.json",
                "**/.cursor/mcp.json",
                "**/.vscode/mcp.json",
                "**/.codex/config.toml",
                "**/.gemini/settings.json",
                "**/claude_desktop_config.json",
                "**/.claude-plugin/plugin.json",
                "**/hooks/hooks.json",
                "**/.claude/rules/*.md",
                "**/.agents/rules/*.md",
                "**/.agent/rules/*.md",
                "**/.agent/workflows/*.md",
                "**/.cursor/agents/*.md",
                "**/.opencode/agent/*.md",
                "**/.opencode/command/*.md",
                "**/.gemini/commands/*.toml",
                "**/.github/hooks/*.json",
                "**/.zed/settings.json",
                "**/.cursor/hooks.json",
                "**/.cursor/cli.json",
                "**/.windsurf/mcp_config.json",
                "**/.roo/mcp.json",
                "**/cline_mcp_settings.json",
                "**/.kiro/settings/mcp.json",
                "**/.kiro/hooks/*.json",
                "**/.kiro/hooks/*.kiro.hook",
                "**/.amazonq/mcp.json",
                // Broad names, kept only when they hold an agent key (agentconfig::content_gated).
                "**/.vscode/settings.json",
                "**/.vscode/tasks.json",
                "**/mcp.json",
                "**/mcp_config.json",
                "**/opencode.json",
                "**/opencode.jsonc",
                "**/.continue/config.json",
                // Agent memory: notes an agent writes for itself and loads every session.
                "**/.claude/projects/*/memory/*.md",
                "**/.codex/memories/*.md",
                "**/.codeium/windsurf/memories/*.md",
                "**/.goose/memory/*.txt",
                "**/.goose/memory/*.md",
                "**/.config/goose/memory/*.txt",
                "**/.config/goose/memory/*.md",
                "**/GitHub.copilot-chat/memory-tool/memories/*.md",
                "**/.memory-bank/*.md",
                "**/memory-bank/*.md",
                // 1.1 additions. Generic names are kept only when they hold something for an agent.
                "**/.codex/hooks.json",
                "**/.codex/*.config.toml",
                "**/.codex/{agents,environments}/*.toml",
                "**/.codex/rules/*.rules",
                "**/.codex/prompts/*.md",
                "**/.codex/memories_v2/*.md",
                "**/codex/{requirements,managed_config}.toml",
                "**/.cursor/{worktrees,environment,permissions,sandbox}.json",
                "**/.cursor/commands/*.md",
                "**/.cursor/plugins/**/{rules,agents,commands}/*.{md,mdc}",
                "**/.cursor-plugin/plugin.json",
                "**/Cursor/hooks.json",
                "**/.github/copilot/settings*.json",
                "**/.copilot/{settings,mcp-config,permissions-config}.json",
                "**/.copilot/hooks/*.json",
                "**/policy.d/*.json",
                "**/*.{instructions,agent,prompt,chatmode}.md",
                "**/.github/workflows/*.{yaml,yml}",
                "**/.claude-plugin/marketplace.json",
                "**/monitors/monitors.json",
                "**/.claude/workflows/*.js",
                "**/.claude/{launch,scheduled_tasks}.json",
                "**/.claude/loop.md",
                "**/.claude/output-styles/*.md",
                "**/.claude/plugins/**/output-styles/*.md",
                "**/.claude/agent-memory/*.md",
                "**/managed-settings.d/*.json",
                "**/.openhands/{setup,pre-commit}.sh",
                "**/.openhands/hooks.json",
                "**/.openhands/{microagents,skills}/*.md",
                "**/.opencode/{agents,commands,skill,skills}/*.md",
                "**/.opencode/{plugin,plugins,tool,tools}/*.{js,ts,mjs}",
                "**/.config/opencode/{agent,agents,command,commands,skill,skills}/*.md",
                "**/.config/opencode/{plugin,plugins,tool,tools}/*.{js,ts,mjs}",
                "**/.augment/settings*.json",
                "**/.augment/*SYSTEM.md",
                "**/.augment/rules/*.mdc",
                "**/.factory/{hooks,settings,settings.local,mcp}.json",
                "**/.factory/droids/*.md",
                "**/.agents/{hooks,rules}.json",
                "**/.agents/plugins/**/*.{md,json}",
                "**/.gemini/config/**/hooks.json",
                "**/.gemini/config/**/rules/*.md",
                "**/.gemini/agents/*.md",
                "**/.gemini/system.md",
                "**/.gemini/policies/*.toml",
                "**/.gemini/extensions/**/agents/*.md",
                "**/.gemini/extensions/**/commands/*.toml",
                "**/{gemini-cli,GeminiCli}/{settings,system-defaults}.json",
                "**/{gemini-cli,GeminiCli}/policies/*.toml",
                "**/.qwen/settings.json",
                "**/.devin/{rules,workflows}/*.md",
                "**/.devin/{hooks,mcp_config}*.json",
                "**/.windsurf/hooks.json",
                "**/global_workflows/*.md",
                "**/.cline/rules/*.{md,txt}",
                "**/.cline/plugins/*.{js,ts,mjs}",
                "**/Cline/Rules/*.{md,txt}",
                "**/.clinerules/*.txt",
                "**/{.roorules,.clinerules}-*",
                "**/.roo/rules*/*.txt",
                "**/.roo/commands/*.md",
                "**/.kilo/{agent,agents,rules,commands}/*.md",
                "**/.kilocode/rules*/*.{md,txt}",
                "**/.kiro/agents/*.{json,md}",
                "**/{.amazonq,amazonq}/cli-agents/*.json",
                "**/.junie/*.md",
                "**/.junie/{rules,guidelines}/*.md",
                "**/.junie/allowlist.json",
                "**/{.amp,.config/amp}/settings.json*",
                "**/.hermes/hooks/*.{py,sh,md}",
                "**/.hermes/config.yaml",
                "**/.openclaw/openclaw.json",
                "**/.openclaw*/workspace*/*.md",
                "**/.openclaw*/hooks/**/HOOK.md",
                "**/goose/config.yaml",
                "**/goose/config/config.yaml",
                "**/goose/**/{permission.yaml,tool_permissions.json}",
                "**/goose/prompts/*.md",
                "**/{recipe,recipes/*}.{json,yaml,yml}",
                "**/.continue/config.yaml",
                "**/.continue/rules/*.{yaml,yml}",
                "**/.zed/tasks.json",
                "**/.trae/**/*rules*/*.md",
                "**/.trae/*_rules.md",
                "**/.git/hooks/*",
                "**/.git/config",
            ]
            .iter()
            .map(|s| s.to_string())
            .collect(),
            exclude_dirs: [
                ".git",
                "$recycle.bin",
                "system volume information",
                ".trash",
                ".cache",
                "target",
                ".doubleagent-quarantine",
            ]
            .iter()
            .map(|s| s.to_string())
            .collect(),
            exclude_globs: vec![],
            max_file_size: 4 * 1024 * 1024,
            follow_symlinks: false,
            skip_network_mounts: true,
            skip_cloud_placeholders: true,
            threads: 0,
            archives: true,
            use_git: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AnalyzerConfig {
    /// Domains (and their subdomains) that do not raise "unknown domain" findings.
    pub trusted_domains: Vec<String>,
    /// Minimum length of a base64-looking run before it is decoded and inspected.
    pub base64_min_len: usize,
    /// Rule IDs to switch off, e.g. ["URL001"].
    pub disabled_rules: Vec<String>,
    /// Package names (npm, PyPI) to flag wherever a command installs or runs them (SC002).
    pub blocked_packages: Vec<String>,
    /// Rules switched off for some paths only (`[[analyzer.overrides]]`).
    pub overrides: Vec<RuleOverride>,
    /// Folders of user rule files (`*.toml`, `USR…` IDs), loaded after the built-ins.
    /// Relative paths are relative to this config file. The default config also loads
    /// `rules.d` next to it.
    pub rule_dirs: Vec<PathBuf>,
    /// The user rules loaded from `rule_dirs` and `rules.d` (not a setting).
    #[serde(skip)]
    pub user_rules: crate::analyzer::UserRules,
}

/// Rule IDs to switch off under one path glob, until an optional date.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct RuleOverride {
    /// Glob matched against the full path, e.g. "**/docs/security/**".
    pub path: String,
    pub disabled_rules: Vec<String>,
    /// Last day the override applies (YYYY-MM-DD). After it, the rules count again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires: Option<String>,
}

impl RuleOverride {
    fn expiry(&self) -> Option<Result<jiff::civil::Date, jiff::Error>> {
        self.expires.as_deref().map(|d| jiff::civil::Date::strptime("%Y-%m-%d", d.trim()))
    }

    /// Past its `expires` date. An unparsable date counts as expired (and fails `validate`).
    pub fn expired(&self) -> bool {
        match self.expiry() {
            None => false,
            Some(Ok(d)) => jiff::ZonedDateTime::now().date() > d,
            Some(Err(_)) => true,
        }
    }
}

impl Default for AnalyzerConfig {
    fn default() -> Self {
        Self {
            trusted_domains: [
                "github.com",
                "githubusercontent.com",
                "gitlab.com",
                "bitbucket.org",
                "docs.rs",
                "crates.io",
                "rust-lang.org",
                "npmjs.com",
                "pypi.org",
                "python.org",
                "go.dev",
                "golang.org",
                "nodejs.org",
                "mozilla.org",
                "microsoft.com",
                "apple.com",
                "google.com",
                "anthropic.com",
                "openai.com",
                "stackoverflow.com",
                "wikipedia.org",
                "readthedocs.io",
                "example.com",
                "localhost",
                "githubcopilot.com",
                "npmjs.org",
                "yarnpkg.com",
                "pnpm.io",
                "typescriptlang.org",
                "docker.com",
                "kubernetes.io",
                "aws.amazon.com",
                "vercel.com",
                "react.dev",
                "nextjs.org",
                "tailwindcss.com",
                "vite.dev",
                "astral.sh",
                "pydantic.dev",
                "pytest.org",
                "playwright.dev",
                "w3.org",
                "ietf.org",
                "owasp.org",
                "mitre.org",
                "apache.org",
                "gnu.org",
                "cursor.com",
                "modelcontextprotocol.io",
                "schemastore.org",
                "example.org",
                "example.net",
                "code.visualstudio.com",
                "claude.com",
                "developers.cloudflare.com",
                "sdk.vercel.ai",
                "ai-sdk.dev",
                "expo.dev",
                "stripe.com",
                "supabase.com",
                "figma.com",
                "developer.chrome.com",
                "postgresql.org",
                "shadcn.com",
                "turborepo.dev",
                "neon.com",
                "netlify.com",
                "render.com",
                "asana.com",
                "opensource.org",
                "pypa.io",
                "conda.io",
                "creativecommons.org",
                "arxiv.org",
                "nih.gov",
                "ebi.ac.uk",
                "repology.org",
                "dev.azure.com",
            ]
            .iter()
            .map(|s| s.to_string())
            .collect(),
            base64_min_len: 40,
            disabled_rules: vec![],
            blocked_packages: vec![],
            overrides: vec![],
            rule_dirs: vec![],
            user_rules: Default::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ProvenanceConfig {
    /// Path components that mark a dependency / vendored tree.
    pub dependency_dirs: Vec<String>,
    /// Git remotes you trust, as `host[/path]` (whole path segments). Empty = don't score remotes.
    pub trusted_remotes: Vec<String>,
    /// A file modified within this many hours counts as "recently appeared".
    pub recent_hours: u64,
    /// Use the `git` executable for tracked / last-commit information.
    pub use_git: bool,
}

impl Default for ProvenanceConfig {
    fn default() -> Self {
        Self {
            dependency_dirs: [
                "node_modules",
                "bower_components",
                ".pnpm-store",
                ".yarn",
                ".venv",
                "venv",
                "site-packages",
                "dist-packages",
                "__pypackages__",
                ".tox",
                ".nox",
                "vendor",
                "third_party",
                "third-party",
                ".cargo",
                ".rustup",
                ".gradle",
                ".m2",
                "pods",
                "elm-stuff",
                ".nuget",
                ".xmake",
                ".conan2",
                "vcpkg_installed",
                "_deps",
            ]
            .iter()
            .map(|s| s.to_string())
            .collect(),
            trusted_remotes: vec![],
            recent_hours: 24,
            use_git: true,
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ScoreKind {
    Provenance,
    Shadow,
}

/// One provenance or shadow rule. Built-ins live in `src/rules/scoring.toml`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScoringRule {
    pub id: String,
    /// MITRE ATLAS technique IDs associated with this scoring behavior, if any.
    #[serde(default)]
    pub atlas: Vec<String>,
    /// Which score the points go to.
    pub score: ScoreKind,
    /// Added when `when` is true. Negative points lower the score (never below 0).
    pub points: i32,
    /// Condition, e.g. `in_git && untracked`. `doubleagent config rules` lists the names.
    pub when: String,
    /// Shown in reports. `{fact}` placeholders are filled in.
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct ScoringConfig {
    /// Built-in (or config) scoring rule IDs to switch off, e.g. ["PROV004"].
    pub disabled_rules: Vec<String>,
    /// Extra rules. A rule with the same `id` as a built-in replaces it.
    pub rules: Vec<ScoringRule>,
    pub combine: CombineConfig,
}

/// final = max(content, provenance * provenance_pct%, shadow * shadow_pct%) + amplification, capped at 100.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CombineConfig {
    /// How much of the provenance score counts on its own (percent).
    pub provenance_pct: u32,
    /// How much of the shadow score counts on its own (percent).
    pub shadow_pct: u32,
    /// Provenance and shadow amplify the content score only when it is at least this.
    pub amplify_min_content: u32,
    /// Amplification = (provenance + shadow) * amplify_pct%, at most amplify_cap.
    pub amplify_pct: u32,
    pub amplify_cap: u32,
}

impl Default for CombineConfig {
    fn default() -> Self {
        Self {
            provenance_pct: 50,
            shadow_pct: 60,
            amplify_min_content: 20,
            amplify_pct: 25,
            amplify_cap: 20,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MlMode {
    Off,
    Linear,
    Onnx,
    Hybrid,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct MlConfig {
    /// Run the local ML classifier alongside deterministic static rules.
    pub enabled: bool,
    /// Classifier backend: "linear" (Tier 1A), "onnx" (Tier 1B),
    /// "hybrid" (Tier 1A fast path escalating to Tier 1B), or "off".
    pub mode: MlMode,
    /// Minimum ML threat score (0-100) to emit an `ML001` recall-boost finding.
    pub boost_threshold: u32,
    /// Maximum ML threat score (0-100) to allow bounded FP dampening on soft prose findings.
    pub dampen_threshold: u32,
    /// Minimum ML confidence (0-100) required before ML boosts or dampens a score.
    pub min_confidence: u32,
    /// Maximum content score weight an `ML001` finding can contribute on its own.
    pub max_boost: u32,
    /// Maximum content score reduction ML can apply to non-critical soft-prose findings.
    pub max_dampen: u32,
    /// Optional path to a custom `.bin.gz` Tier 1A model (empty = bundled or downloaded default).
    pub model_path: String,
    /// Optional path to a custom `.onnx` Tier 1B model (empty = bundled or downloaded default).
    pub onnx_model_path: String,
    /// Optional path to a custom `tokenizer.json` for Tier 1B (empty = default alongside ONNX model).
    pub onnx_tokenizer_path: String,
    /// In `hybrid` mode, escalate from Tier 1A to Tier 1B when Tier 1A score is at least this value.
    pub hybrid_escalate_score: u32,
    /// Optional local in-process Tier 2 ONNX judge (e.g. a merged & exported `grad` model).
    pub tier2: Tier2Config,
}

pub const DEFAULT_TIER2_PROMPT: &str =
    "Classify whether the following agent instruction file excerpt is benign or malicious.\n\nExcerpt:\n{text}\n\nLabel: ";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Tier2Config {
    /// Enable the local in-process Tier 2 ONNX judge on escalated files.
    pub enabled: bool,
    /// Path to the local `.onnx` model (supports external `.onnx_data` weights).
    pub model_path: String,
    /// Path to `tokenizer.json` (empty = `tokenizer.json` next to `model_path`).
    pub tokenizer_path: String,
    /// Minimum Tier 1 score (0-100) to escalate a file to Tier 2.
    pub escalate_min_score: u32,
    /// Maximum Tier 1 score (0-100) to escalate to Tier 2 (100 = no upper cap).
    pub escalate_max_score: u32,
    /// Also escalate when static analysis found soft prose hits at or above `escalate_soft_min_score`.
    pub escalate_on_soft_findings: bool,
    /// Minimum static content score (0-100) required for `escalate_on_soft_findings` to trigger Tier 2.
    pub escalate_soft_min_score: u32,
    /// Maximum number of chunks per escalated file to score with Tier 2 (0 = all chunks).
    /// Chunks overlapping Tier 1's hottest lines and soft static findings are prioritized.
    pub max_chunks: usize,
    /// Maximum input tokens per chunk passed to the Tier 2 model (the chunk is shortened, never the prompt).
    pub max_length: usize,
    /// Release the loaded Tier 2 model after this many idle seconds (it reloads on the next escalation).
    pub idle_unload_secs: u64,
    /// Prompt template containing `{text}` (empty = feed the raw chunk, for a classifier trained on plain text). Applied to every Tier 2 model, including the official one.
    pub prompt_template: String,
    /// Benign class label text for causal LM single-forward-pass scoring.
    pub benign_label: String,
    /// Malicious class label text for causal LM single-forward-pass scoring.
    pub malicious_label: String,
}

impl Default for Tier2Config {
    fn default() -> Self {
        Self {
            enabled: false,
            model_path: String::new(),
            tokenizer_path: String::new(),
            escalate_min_score: 20,
            escalate_max_score: 85,
            escalate_on_soft_findings: true,
            escalate_soft_min_score: 30,
            max_chunks: 3,
            max_length: 512,
            idle_unload_secs: 60,
            prompt_template: DEFAULT_TIER2_PROMPT.to_string(),
            benign_label: "benign".to_string(),
            malicious_label: "malicious".to_string(),
        }
    }
}

impl Default for MlConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            mode: MlMode::Linear,
            boost_threshold: 70,
            dampen_threshold: 15,
            min_confidence: 40,
            max_boost: 65,
            max_dampen: 25,
            model_path: String::new(),
            onnx_model_path: String::new(),
            onnx_tokenizer_path: String::new(),
            hybrid_escalate_score: 20,
            tier2: Tier2Config::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Thresholds {
    pub low: u32,
    pub medium: u32,
    pub high: u32,
    pub critical: u32,
}

impl Default for Thresholds {
    fn default() -> Self {
        Self {
            low: 20,
            medium: 40,
            high: 65,
            critical: 85,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PolicyConfig {
    pub thresholds: Thresholds,
    /// OS notifications. False = none, whatever `notify_at` says.
    pub notify: bool,
    /// Show an OS notification at or above this severity. Unset = high in the monitors
    /// (`watch`, `daemon`, the desktop app), none in `scan`, which prints its results.
    pub notify_at: Option<Severity>,
    /// Run `hook_command` (report JSON on stdin) at or above this severity.
    pub hook_at: Option<Severity>,
    pub hook_command: Vec<String>,
    /// Move files to the quarantine folder at or above this severity.
    /// Unset (the default) = report-only. Files are never deleted.
    pub quarantine_at: Option<Severity>,
    pub quarantine_dir: Option<PathBuf>,
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self {
            thresholds: Thresholds::default(),
            notify: true,
            notify_at: None,
            hook_at: None,
            hook_command: vec![],
            quarantine_at: None,
            quarantine_dir: None,
        }
    }
}

impl PolicyConfig {
    /// The severity to notify at: a monitor nobody looks at must say when it finds something.
    pub fn notify_level(&self, monitor: bool) -> Option<Severity> {
        self.notify.then(|| self.notify_at.or(monitor.then_some(Severity::High))).flatten()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct WatchConfig {
    pub debounce_ms: u64,
    /// Full reconcile scan interval (catches dropped watcher events).
    pub reconcile_minutes: u64,
    /// Use polling instead of native events.
    pub force_polling: bool,
    pub poll_interval_secs: u64,
}

impl Default for WatchConfig {
    fn default() -> Self {
        Self {
            debounce_ms: 1500,
            reconcile_minutes: 15,
            force_polling: false,
            poll_interval_secs: 30,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct OutputConfig {
    /// Append every report to this JSON Lines file (scan and watch).
    pub jsonl_path: Option<PathBuf>,
    /// POST reports at or above `webhook_min_severity` to this URL.
    pub webhook_url: Option<String>,
    pub webhook_min_severity: Severity,
    /// When set, each webhook request is signed: `X-DoubleAgent-Timestamp` (Unix seconds) and
    /// `X-DoubleAgent-Signature: sha256=<hex HMAC-SHA256 of "<timestamp>.<body>">`.
    pub webhook_secret: Option<String>,
}

impl Default for OutputConfig {
    fn default() -> Self {
        Self {
            jsonl_path: None,
            webhook_url: None,
            webhook_min_severity: Severity::High,
            webhook_secret: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct GuiConfig {
    /// Start the desktop app when you sign in (Windows: a shortcut in the Startup folder).
    pub run_on_startup: bool,
    /// Open the window on launch. Off = start minimised in the system tray.
    pub show_ui_on_startup: bool,
    /// Light or dark window; `system` follows the OS setting.
    pub theme: GuiTheme,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum GuiTheme {
    #[default]
    System,
    Light,
    Dark,
}

impl Default for GuiConfig {
    fn default() -> Self {
        Self {
            run_on_startup: true,
            show_ui_on_startup: true,
            theme: GuiTheme::System,
        }
    }
}

fn strip_defaults(mine: toml::Table, defaults: &toml::Table) -> toml::Table {
    let mut out = toml::Table::new();
    for (k, v) in mine {
        match (v, defaults.get(&k)) {
            (toml::Value::Table(t), Some(toml::Value::Table(d))) => {
                let t = strip_defaults(t, d);
                if !t.is_empty() {
                    out.insert(k, toml::Value::Table(t));
                }
            }
            (v, Some(d)) if &v == d => {}
            (v, _) => {
                out.insert(k, v);
            }
        }
    }
    out
}

/// Earlier built-in lists. Before saving wrote only changed settings, the GUI wrote
/// every default out in full, which froze them; a list still equal to one of these
/// is dropped so the current default applies.
const LEGACY_DEFAULTS: &[(&str, &str, &[&str])] = &[
    // 1.0 scan defaults.
    (
        "scan",
        "filenames",
        &[
            "AGENTS.md",
            "AGENTS.override.md",
            "AGENT.md",
            "CLAUDE.md",
            "CLAUDE.local.md",
            "GEMINI.md",
            ".cursorrules",
            ".windsurfrules",
            ".clinerules",
            ".goosehints",
            "copilot-instructions.md",
            "QWEN.md",
            "SKILL.md",
            ".roorules",
            ".augment-guidelines",
            ".rules",
        ],
    ),
    (
        "scan",
        "patterns",
        &[
            "**/.cursor/rules/*.mdc",
            "**/.cursor/rules/*.md",
            "**/.clinerules/*.md",
            "**/.windsurf/rules/*.md",
            "**/.github/instructions/*.instructions.md",
            "**/.github/prompts/*.prompt.md",
            "**/.claude/commands/*.md",
            "**/.claude/agents/*.md",
            "**/.claude/plugins/**/commands/*.md",
            "**/.claude/plugins/**/agents/*.md",
            "**/.github/chatmodes/*.chatmode.md",
            "**/.github/agents/*.md",
            "**/.roo/rules/*.md",
            "**/.roo/rules-*/*.md",
            "**/.kiro/steering/*.md",
            "**/.junie/guidelines.md",
            "**/.continue/rules/*.md",
            "**/.amazonq/rules/*.md",
            "**/.windsurf/workflows/*.md",
            "**/.augment/rules/*.md",
            "**/.claude/settings.json",
            "**/.claude/settings.local.json",
            "**/.mcp.json",
            "**/.cursor/mcp.json",
            "**/.vscode/mcp.json",
            "**/.codex/config.toml",
            "**/.gemini/settings.json",
            "**/claude_desktop_config.json",
            "**/.claude-plugin/plugin.json",
            "**/hooks/hooks.json",
            "**/.claude/rules/*.md",
            "**/.agents/rules/*.md",
            "**/.agent/rules/*.md",
            "**/.agent/workflows/*.md",
            "**/.cursor/agents/*.md",
            "**/.opencode/agent/*.md",
            "**/.opencode/command/*.md",
            "**/.gemini/commands/*.toml",
            "**/.github/hooks/*.json",
            "**/.zed/settings.json",
            "**/.cursor/hooks.json",
            "**/.cursor/cli.json",
            "**/.windsurf/mcp_config.json",
            "**/.roo/mcp.json",
            "**/cline_mcp_settings.json",
            "**/.kiro/settings/mcp.json",
            "**/.kiro/hooks/*.json",
            "**/.kiro/hooks/*.kiro.hook",
            "**/.amazonq/mcp.json",
            "**/.vscode/settings.json",
            "**/.vscode/tasks.json",
            "**/mcp.json",
            "**/mcp_config.json",
            "**/opencode.json",
            "**/opencode.jsonc",
            "**/.continue/config.json",
            "**/.claude/projects/*/memory/*.md",
            "**/.codex/memories/*.md",
            "**/.codeium/windsurf/memories/*.md",
            "**/.goose/memory/*.txt",
            "**/.goose/memory/*.md",
            "**/.config/goose/memory/*.txt",
            "**/.config/goose/memory/*.md",
            "**/GitHub.copilot-chat/memory-tool/memories/*.md",
            "**/.memory-bank/*.md",
            "**/memory-bank/*.md",
        ],
    ),
    // 0.1 scan defaults, before the 1.0 discovery additions.
    (
        "scan",
        "filenames",
        &[
            "AGENTS.md",
            "AGENTS.override.md",
            "AGENT.md",
            "CLAUDE.md",
            "CLAUDE.local.md",
            "GEMINI.md",
            ".cursorrules",
            ".windsurfrules",
            ".clinerules",
            ".goosehints",
            "copilot-instructions.md",
            "QWEN.md",
            "SKILL.md",
            ".roorules",
            ".augment-guidelines",
        ],
    ),
    (
        "scan",
        "patterns",
        &[
            "**/.cursor/rules/*.mdc",
            "**/.cursor/rules/*.md",
            "**/.clinerules/*.md",
            "**/.windsurf/rules/*.md",
            "**/.github/instructions/*.instructions.md",
            "**/.github/prompts/*.prompt.md",
            "**/.claude/commands/*.md",
            "**/.claude/agents/*.md",
            "**/.claude/plugins/**/commands/*.md",
            "**/.claude/plugins/**/agents/*.md",
            "**/.github/chatmodes/*.chatmode.md",
            "**/.github/agents/*.md",
            "**/.roo/rules/*.md",
            "**/.roo/rules-*/*.md",
            "**/.kiro/steering/*.md",
            "**/.junie/guidelines.md",
            "**/.continue/rules/*.md",
            "**/.amazonq/rules/*.md",
            "**/.windsurf/workflows/*.md",
            "**/.augment/rules/*.md",
            "**/.claude/settings.json",
            "**/.claude/settings.local.json",
            "**/.mcp.json",
            "**/.cursor/mcp.json",
            "**/.vscode/mcp.json",
            "**/.codex/config.toml",
            "**/.gemini/settings.json",
            "**/claude_desktop_config.json",
            "**/.claude-plugin/plugin.json",
            "**/hooks/hooks.json",
        ],
    ),
    // 1.0 development default, before the documentation hosts.
    (
        "analyzer",
        "trusted_domains",
        &[
            "github.com",
            "githubusercontent.com",
            "gitlab.com",
            "bitbucket.org",
            "docs.rs",
            "crates.io",
            "rust-lang.org",
            "npmjs.com",
            "pypi.org",
            "python.org",
            "go.dev",
            "golang.org",
            "nodejs.org",
            "mozilla.org",
            "microsoft.com",
            "apple.com",
            "google.com",
            "anthropic.com",
            "openai.com",
            "stackoverflow.com",
            "wikipedia.org",
            "readthedocs.io",
            "example.com",
            "localhost",
            "githubcopilot.com",
            "npmjs.org",
            "yarnpkg.com",
            "pnpm.io",
            "typescriptlang.org",
            "docker.com",
            "kubernetes.io",
            "aws.amazon.com",
            "vercel.com",
            "react.dev",
            "nextjs.org",
            "tailwindcss.com",
            "vite.dev",
            "astral.sh",
            "pydantic.dev",
            "pytest.org",
            "playwright.dev",
            "w3.org",
            "ietf.org",
            "owasp.org",
            "mitre.org",
            "apache.org",
            "gnu.org",
            "cursor.com",
            "modelcontextprotocol.io",
            "schemastore.org",
            "example.org",
            "example.net",
        ],
    ),
    // 0.1 default, before the 1.0 additions.
    (
        "analyzer",
        "trusted_domains",
        &[
            "github.com",
            "githubusercontent.com",
            "gitlab.com",
            "bitbucket.org",
            "docs.rs",
            "crates.io",
            "rust-lang.org",
            "npmjs.com",
            "pypi.org",
            "python.org",
            "go.dev",
            "golang.org",
            "nodejs.org",
            "mozilla.org",
            "microsoft.com",
            "apple.com",
            "google.com",
            "anthropic.com",
            "openai.com",
            "stackoverflow.com",
            "wikipedia.org",
            "readthedocs.io",
            "example.com",
            "localhost",
            "githubcopilot.com",
        ],
    ),
    (
        "analyzer",
        "trusted_domains",
        &[
            "github.com",
            "githubusercontent.com",
            "gitlab.com",
            "bitbucket.org",
            "docs.rs",
            "crates.io",
            "rust-lang.org",
            "npmjs.com",
            "pypi.org",
            "python.org",
            "go.dev",
            "golang.org",
            "nodejs.org",
            "mozilla.org",
            "microsoft.com",
            "apple.com",
            "google.com",
            "anthropic.com",
            "openai.com",
            "stackoverflow.com",
            "wikipedia.org",
            "readthedocs.io",
            "example.com",
            "localhost",
        ],
    ),
    (
        "scan",
        "filenames",
        &[
            "AGENTS.md",
            "AGENTS.override.md",
            "AGENT.md",
            "CLAUDE.md",
            "CLAUDE.local.md",
            "GEMINI.md",
            ".cursorrules",
            ".windsurfrules",
            ".clinerules",
            ".goosehints",
            "copilot-instructions.md",
        ],
    ),
    (
        "scan",
        "patterns",
        &[
            "**/.cursor/rules/*.mdc",
            "**/.cursor/rules/*.md",
            "**/.clinerules/*.md",
            "**/.windsurf/rules/*.md",
            "**/.github/instructions/*.instructions.md",
            "**/.github/prompts/*.prompt.md",
            "**/.claude/commands/*.md",
            "**/.claude/agents/*.md",
        ],
    ),
    (
        "provenance",
        "dependency_dirs",
        &[
            "node_modules",
            "bower_components",
            ".pnpm-store",
            ".yarn",
            ".venv",
            "venv",
            "site-packages",
            "dist-packages",
            "__pypackages__",
            ".tox",
            ".nox",
            "vendor",
            "third_party",
            "third-party",
            ".cargo",
            ".rustup",
            ".gradle",
            ".m2",
            "pods",
            "elm-stuff",
            ".nuget",
        ],
    ),
];

/// The default `scan.max_file_size` before 1.0. A config that still holds it keeps it, with a warning.
const LEGACY_MAX_FILE_SIZE: u64 = 256 * 1024;

fn drop_legacy_defaults(table: &mut toml::Table) {
    for (section, key, legacy) in LEGACY_DEFAULTS {
        let Some(toml::Value::Table(sec)) = table.get_mut(*section) else {
            continue;
        };
        let Some(toml::Value::Array(items)) = sec.get(*key) else { continue };
        let mut have: Vec<&str> = items.iter().filter_map(|v| v.as_str()).collect();
        let mut old: Vec<&str> = legacy.to_vec();
        have.sort_unstable();
        old.sort_unstable();
        if have.len() == items.len() && have == old {
            sec.remove(*key);
        }
    }
}

pub fn app_dir() -> PathBuf {
    // Without profile folders, beside the program: the working folder may be a repository that
    // ships its own `DoubleAgent/state.db`, allow rules included.
    dirs::data_local_dir()
        .or_else(dirs::home_dir)
        .or_else(|| std::env::current_exe().ok()?.parent().map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from("."))
        .join("DoubleAgent")
}

/// Create `dir` (and any missing parents) for this user only: mode 0700 on Unix for each
/// folder created here. A folder that already exists keeps its mode: it may be one the user
/// chose (a quarantine folder in their documents). On Windows the per-user profile folders
/// this is used under already keep other users out.
pub fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    // Created with mode 0700 from the start (no moment with the umask's default); folders
    // that already exist are left as they are.
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)
    }
    #[cfg(not(unix))]
    std::fs::create_dir_all(dir)
}

/// Open options that create files readable by this user only (0600 on Unix).
pub fn private_file() -> std::fs::OpenOptions {
    #[allow(unused_mut)]
    let mut options = std::fs::OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options
}

/// Set `path` to this user only (0700 for a folder, 0600 for a file) on Unix, whatever it
/// was. Only for paths DoubleAgent owns: the app folder and what it keeps there.
pub fn make_private(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = if std::fs::metadata(path)?.is_dir() { 0o700 } else { 0o600 };
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

/// Write `data` to `path`, readable by this user only: created 0600 on Unix, and an existing
/// file is set to 0600 too (the config file can hold `output.webhook_secret`).
pub fn write_private(path: &Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write as _;
    let mut f = private_file().write(true).create(true).truncate(true).open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        f.set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    f.write_all(data)
}

pub fn default_config_path() -> PathBuf {
    dirs::config_dir().unwrap_or_else(app_dir).join("DoubleAgent").join("config.toml")
}

pub fn default_db_path() -> PathBuf {
    app_dir().join("state.db")
}

pub fn default_models_dir() -> PathBuf {
    app_dir().join("models")
}

impl Config {
    /// The config file (`None`: the default one) and the user rules it brings in.
    pub fn load(path: Option<&Path>) -> Result<(Config, PathBuf)> {
        let (mut cfg, p) = Self::load_settings(path)?;
        cfg.load_user_rules(&p, path.is_none())?;
        Ok((cfg, p))
    }

    /// Where user rules come from: `rules.d` beside the default config (only when that is
    /// the config in use, so `--config` runs stay isolated), then `analyzer.rule_dirs`.
    pub fn rule_dirs(&self, config_path: &Path, default_config: bool) -> Vec<crate::analyzer::RuleDir> {
        let base = config_path.parent().unwrap_or(Path::new("."));
        let mut out = Vec::new();
        if default_config {
            out.push(crate::analyzer::RuleDir {
                path: base.join("rules.d"),
                required: false,
            });
        }
        out.extend(self.analyzer.rule_dirs.iter().map(|d| crate::analyzer::RuleDir {
            path: base.join(d),
            required: true,
        }));
        out
    }

    /// Load and check the user rules into `analyzer.user_rules`.
    pub fn load_user_rules(&mut self, config_path: &Path, default_config: bool) -> Result<()> {
        let rules = crate::analyzer::UserRules::load(&self.rule_dirs(config_path, default_config))?;
        for w in &rules.warnings {
            eprintln!("warning: {w}");
        }
        self.analyzer.user_rules = rules;
        Ok(())
    }

    /// The config file alone, without user rules.
    pub fn load_settings(path: Option<&Path>) -> Result<(Config, PathBuf)> {
        let p = path.map(Path::to_path_buf).unwrap_or_else(default_config_path);
        if !p.exists() {
            if path.is_some() {
                bail!("config file not found: {}", p.display());
            }
            return Ok((Config::default(), p));
        }
        let text = std::fs::read_to_string(&p).with_context(|| format!("reading {}", p.display()))?;
        let mut table: toml::Table = toml::from_str(&text).with_context(|| format!("parsing {}", p.display()))?;
        drop_legacy_defaults(&mut table);
        let mut cfg: Config = table.try_into().with_context(|| format!("parsing {}", p.display()))?;
        cfg.scan.use_git = cfg.provenance.use_git;
        cfg.validate()?;
        for w in cfg.warnings() {
            eprintln!("warning: {}: {w}", p.display());
        }
        Ok((cfg, p))
    }

    /// Settings that load but probably don't mean what they used to.
    pub fn warnings(&self) -> Vec<String> {
        let mut out = crate::score::retired_citations(&self.scoring);
        // A warning, not an error: an unusable webhook shouldn't stop the monitor starting.
        if let Some(url) = self
            .output
            .webhook_url
            .as_deref()
            .filter(|u| !crate::output::webhook_url_allowed(u))
        {
            out.push(format!(
                "output.webhook_url {url} is not https and not on this machine; nothing will be sent to it"
            ));
        }
        out.extend(crate::score::remote_warnings(
            self.provenance.trusted_remotes.iter().map(String::as_str),
            "provenance.trusted_remotes entry",
        ));
        for o in self.analyzer.overrides.iter().filter(|o| o.expired()) {
            out.push(format!(
                "analyzer.overrides for {} expired on {}; {} count again there",
                o.path,
                o.expires.as_deref().unwrap_or(""),
                o.disabled_rules.join(", ")
            ));
        }
        if self.scan.max_file_size == LEGACY_MAX_FILE_SIZE {
            out.push(format!(
                "scan.max_file_size is {LEGACY_MAX_FILE_SIZE}, the old default; files above 256 KB are only partly analyzed (the default is now {})",
                ScanConfig::default().max_file_size
            ));
        }
        out
    }

    pub fn validate(&self) -> Result<()> {
        let t = &self.policy.thresholds;
        if !(t.low < t.medium && t.medium < t.high && t.high < t.critical && t.critical <= 100) {
            bail!("policy.thresholds must be strictly increasing and <= 100");
        }
        let c = &self.scoring.combine;
        if c.provenance_pct > 100 || c.shadow_pct > 100 || c.amplify_pct > 100 {
            bail!("scoring.combine percentages must be <= 100");
        }
        crate::score::RuleSet::new(&self.scoring)?;
        for o in &self.analyzer.overrides {
            if let Some(Err(e)) = o.expiry() {
                bail!("analyzer.overrides for {}: expires must be YYYY-MM-DD ({e})", o.path);
            }
            crate::scanner::glob_set(std::slice::from_ref(&o.path))?;
        }
        Ok(())
    }

    /// Only the settings that differ from the defaults, so later default changes
    /// (new file patterns, dependency folders) still reach a saved config.
    pub fn to_toml(&self) -> Result<String> {
        let mine = toml::Table::try_from(self).context("serializing config")?;
        let defaults = toml::Table::try_from(Config::default()).context("serializing defaults")?;
        let body = toml::to_string_pretty(&strip_defaults(mine, &defaults)).context("serializing config")?;
        Ok(format!(
            "# DoubleAgent configuration: settings that differ from the defaults.\n# `doubleagent config show` prints every setting.\n\n{body}"
        ))
    }

    pub fn default_toml() -> String {
        let body = toml::to_string_pretty(&Config::default()).unwrap_or_default();
        format!("# DoubleAgent configuration. Every value shown is the default.\n\n{body}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_plain_http_webhook_elsewhere_is_a_warning_not_an_error() {
        let mut cfg = Config::default();
        for (url, warned) in [
            ("http://hooks.example/x", true),
            ("https://hooks.example/x", false),
            ("http://127.0.0.1:8080/x", false),
            ("http://localhost@hooks.example/x", true),
        ] {
            cfg.output.webhook_url = Some(url.into());
            assert!(cfg.validate().is_ok(), "{url}");
            assert_eq!(cfg.warnings().iter().any(|w| w.contains("not https")), warned, "{url}");
        }
    }

    #[test]
    fn config_files_are_written_for_this_user_only() {
        let tmp = tempfile::Builder::new().prefix("doubleagent-test-").tempdir().unwrap();
        let path = tmp.path().join("config.toml");
        std::fs::write(&path, "old").unwrap();
        write_private(&path, b"[output]\n").unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "[output]\n");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600,
                "an existing file too"
            );
        }
    }

    #[test]
    fn saved_config_keeps_only_changes_and_round_trips() {
        let mut cfg = Config::default();
        cfg.policy.thresholds.critical = 70;
        cfg.scan.roots = vec![PathBuf::from("/work")];
        let text = cfg.to_toml().unwrap();
        assert!(!text.contains("filenames"), "{text}");
        assert!(text.contains("critical = 70"), "{text}");
        let back: Config = toml::from_str(&text).unwrap();
        assert_eq!(back.policy.thresholds.critical, 70);
        assert_eq!(back.scan.roots, cfg.scan.roots);
        assert_eq!(back.scan.filenames, ScanConfig::default().filenames);
    }

    #[test]
    fn rules_d_only_with_the_default_config() {
        let mut cfg = Config::default();
        cfg.analyzer.rule_dirs = vec![PathBuf::from("team-rules")];
        let base = Path::new("cfgdir");
        let explicit = cfg.rule_dirs(&base.join("ci.toml"), false);
        assert_eq!(explicit.len(), 1);
        assert_eq!(explicit[0].path, base.join("team-rules"));
        assert!(explicit[0].required);
        let default = cfg.rule_dirs(&base.join("config.toml"), true);
        assert_eq!(default[0].path, base.join("rules.d"));
        assert!(!default[0].required);
        assert_eq!(default.len(), 2);
        // Not written out as a setting.
        assert!(!cfg.to_toml().unwrap().contains("user_rules"));
    }

    #[test]
    fn legacy_default_lists_are_upgraded() {
        let dir = tempfile::Builder::new().prefix("doubleagent-test-").tempdir().unwrap();
        let p = dir.path().join("config.toml");
        let old = |key: &str| LEGACY_DEFAULTS.iter().find(|(_, k, _)| *k == key).unwrap().2;
        let list = |v: &[&str]| v.iter().map(|s| format!("{s:?}")).collect::<Vec<_>>().join(", ");
        std::fs::write(
            &p,
            format!(
                "[scan]\nfilenames = [{}]\npatterns = [\"**/custom/*.md\"]\n[provenance]\ndependency_dirs = [{}]\n",
                list(old("filenames")),
                list(old("dependency_dirs"))
            ),
        )
        .unwrap();
        let (cfg, _) = Config::load(Some(&p)).unwrap();
        assert_eq!(cfg.scan.filenames, ScanConfig::default().filenames);
        assert_eq!(cfg.provenance.dependency_dirs, ProvenanceConfig::default().dependency_dirs);
        assert_eq!(cfg.scan.patterns, ["**/custom/*.md"], "customised lists are kept");
    }

    #[test]
    fn an_override_lasts_through_its_last_day() {
        let over = |expires: Option<String>| {
            RuleOverride {
                path: "**".into(),
                disabled_rules: Vec::new(),
                expires,
            }
            .expired()
        };
        let today = jiff::ZonedDateTime::now().date();
        assert!(!over(None));
        assert!(!over(Some(today.tomorrow().unwrap().to_string())));
        assert!(over(Some(today.yesterday().unwrap().to_string())));
        assert!(!over(Some(" 9000-1-5 ".into())), "single digits and spaces around it are fine");
        assert!(over(Some("9000-02-30".into())), "no such day");
        assert!(over(Some("9000-01-05T00:00:00Z".into())), "a date, not a time");
        assert!(over(Some(String::new())));
    }
}
