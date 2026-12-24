# DoubleAgent: Architecture

## 1. Problem framing

An `AGENTS.md` is an instruction file that coding agents read and obey automatically. Nested files typically override parent ones, so a planted file in a cloned repo, a dependency, or a downloaded archive can steer an agent into running commands or leaking secrets. "Rogue" means a file that is dangerous in **content**, suspicious in **provenance** (unexpected location, unknown origin), or **shadowing** a trusted file. The design scores these separately, because a clean-looking file inside `node_modules` is a different problem from a malicious file in your own repo.

## 2. High-level design

```
 ┌──────────────┐   ┌───────────────┐
 │ Initial Scan │   │ Live Monitor  │  inotify / FSEvents / ReadDirectoryChangesW
 │ (parallel    │   │ + periodic    │  + reconcile scan + polling fallback
 │  walker)     │   │ reconcile     │
 └──────┬───────┘   └──────┬────────┘
        └────────┬─────────┘
                 ▼
        ┌─────────────────┐
        │ Candidate Filter│  name patterns, size cap, allowlist/hash pins
        └────────┬────────┘
                 ▼
        ┌─────────────────┐     ┌──────────────────┐
        │ Context Enricher│────▶│  State Store     │
        │ git, parents,   │     │  (SQLite)        │
        │ symlinks, owner │     └──────────────────┘
        └────────┬────────┘              ▲
                 ▼                       │
        ┌─────────────────┐              │
        │ Static Analyzer │ deterministic rules, hidden-Unicode, URLs,
        │                 │ shell patterns → content score + findings
        └────────┬────────┘
                 ▼
        ┌─────────────────┐
        │ Scoring Rules   │ provenance + shadow rules → final score
        └────────┬────────┘
                 ▼
        ┌─────────────────┐
        │ Policy Engine   │ thresholds → actions
        └────────┬────────┘
                 ▼
   CLI / native egui app / system tray / notifications / JSONL / webhook / SARIF
```

## 3. Components

**Language and packaging.** Rust, shipped as a single binary with subcommands (`scan`, `explain`, `baseline`, `git-hook`, `watch`, `daemon`, `tui`, `service`, `report`, `allow`, `quarantine`, `restore`, `config`, `audit`, `rules`), plus `doubleagent-gui` and the `doubleagent-lsp` language server.

**Scanner.**
- Parallel directory walker with ignore rules and cycle detection (symlinks, Windows junctions).
- Match filenames case-insensitively, since macOS and Windows are case-insensitive by default.
- The filename list is configurable: `AGENTS.md`, `AGENTS.override.md`, `CLAUDE.md`, `GEMINI.md`, `.cursorrules`, `copilot-instructions.md`, and so on.
- Glob patterns come in three kinds. Narrow patterns (`.cursor/rules/*.mdc`, `.claude/agents/*.md`) always match. Broad patterns that also match ordinary files (`.vscode/settings.json`, `.vscode/tasks.json`, `~/.claude.json`) are **content-gated**: the file is read and kept only if it holds agent settings (MCP servers, hooks, folder-open tasks, agent instructions). Gated-out files are stored with `agent_relevant = 0` so they are not re-read until they change, and they never appear in reports. Memory files (`~/.claude/projects/*/memory/*.md`, `memory-bank/*.md` and similar) are matched like instruction files; the memory-write finding `CF004` is not raised inside them.
- Do not descend into archives by default. `scan.archives` opts `scan` into reading `.zip` entries in memory (size, entry and ratio limits, never extracted), reported under `<archive>.zip/<entry>` with `context.archive`.

**Monitor.**
- Native watchers per OS, debounced and coalesced.
- Watch limits and dropped events are real (inotify caps, buffer overflows), so a periodic reconcile scan compares mtime and file ID against the store, with polling as the fallback. Windows can use the NTFS USN journal for fast change detection.
- Watch directory creation events too, because a cloned repo arrives as a whole tree at once.

**State store (SQLite).** Per file: path, inode or file ID, size, mtime, SHA-256, effective SHA-256, whether it is agent-relevant, first and last seen, verdict history, and user disposition (allowed, quarantined, ignored). A `file_references` table records the files each instruction file imports or runs, with their hashes at the last scan. Also an append-only, hash-chained audit log of scans and actions.

**Hashing.** A file is read once, through one handle. The analyzer sees at most `scan.max_file_size` (default 4 MB); the same handle keeps streaming into SHA-256 up to 64 MB, so `sha256` covers the whole file and a change past the analysis cap still counts as a change. A file longer than the cap gets the `OV001` finding. The **effective hash** (`effective_sha256`) is the file's own hash combined with the sorted hashes of the files it imports or runs, so editing a referenced script changes the instruction file's effective hash. Change detection, hash pins and content revisions use the effective hash. For `~/.claude.json`, whose non-agent sections change constantly, both hashes cover only the agent sections (`mcpServers`, and each project's MCP servers and allowed tools).

**Context enricher.** Computes provenance signals:
- Git root, remote URL, whether the file is tracked, whether it differs from the last commit (hashed in-process, so no repo-configured filter runs), and who last committed it.
- The operating system's download mark (Windows Mark of the Web, macOS quarantine attribute).
- Whether it sits in a dependency or vendor directory (`node_modules`, `.venv`, `vendor`).
- The parent `AGENTS.md` chain, and rule folders (`.cursor/rules`, `.claude/rules`, …) in parent directories, so the tool can flag **shadowing** (a nested file overriding a trusted one).
- Whether the file is global: it lives in a user-level agent folder (`~/.claude`, `~/.codex`, `~/.gemini`, …) or in Copilot Chat's storage under a VS Code-family editor's app data (`<editor>/User/globalStorage/GitHub.copilot-chat/`), and applies to every project.
- Symlink target, file owner, and permissions.

**Static analyzer.** Cheap and deterministic. It detects:
- Hidden or invisible Unicode (zero-width characters, bidi controls, tag characters) and long base64 blobs.
- Shell patterns like `curl | sh`, and references to `.env`, SSH keys, or cloud credentials.
- Instructions to disable approvals or sandboxing, edit agent config, or add MCP servers.
- Unknown domains and classic "ignore previous instructions" phrasing.

Files the instruction file imports (`@path`) or tells the agent to run (`./setup.sh`, `bash tools/x.sh`) are analyzed with it (`src/imports.rs`). Paths are resolved lexically, must stay inside the repository (outside git, at most two folders up), are never reached through a symlink, and are never executed. At most 60 files are read and four import hops followed; past that `IMP003` says so. References to files that don't exist are recorded separately (up to 20, so their creation is noticed) and never use up the reads. Scripts named by hooks and MCP servers are looked up from the config's folder, the project folder and the repository root, and every match is read, so a decoy can't stand in for the real one. Findings carry an `IMP:` or `RUN:` prefix and count at half weight for linked documents and, in a trusted repository, for committed and unmodified targets. Scripts keep only remote-code, exfiltration, injection, hidden-text, bypass, persistence and obfuscation findings, plus whole-script checks (`EX015`, `CF005`, `OB001`). Scripts are followed into the scripts they run (up to 40, then `IMP003`; whether those are tracked or symlinked isn't reported), after everything the instruction file names itself and a skill's folder have been read, and `make x`, `npm run x` and `just x` into that task's commands and prerequisites in the Makefile, `package.json` or justfile beside the instruction file or at the repository root. Those files are hashed over the tasks used only, so a version bump in `package.json` is not a change to the instruction file. One that is untracked, symlinked or past the size limit is reported like a script. Not followed: tasks inside archives, `make -C`, `npm --prefix`, commands built from make variables, `include`d makefiles, recipe lines after an `ifeq`, prerequisites continued with `\`, a flag such as `--silent` before the task, `bun x` without `run`, and MCP `args` such as `["-m", "tools.server"]`. `scan --diff` notices a change to what an instruction file names itself, not to what those scripts run in turn. A `SKILL.md` brings in its whole folder. Paths may start at the project root (`${workspaceFolder}`, `/`-relative imports) or the home folder (`~/`, `$HOME/`, `%USERPROFILE%\`), with `/` or `\` separators; from home only the agents' own folders (`~/.claude`, `~/.codex`, `~/.cursor`, `~/.gemini`) are followed. The live monitor watches referenced files: a change to one requeues every instruction file that references it. Targets outside the watched roots are caught at the next reconcile, which re-checks each stored reference's hash.

Users add their own line rules in `rules.d` folders (`analyzer.rule_dirs`); they get `USR…` IDs and can never replace a built-in rule. `analyzer.overrides` disables rules for a path glob, optionally until an expiry date. Reports carry `rule_pack_hash`, a hash of the active rules, so a finding can be traced to the rule set that produced it.

It produces the content score and a list of findings, each with a rule ID. The content score is the highest finding weight plus a quarter of each other rule's strongest hit, capped at 100; repeats of one rule don't add up.

**Repository trust.** "Committed" means "reviewed" only in repositories the user trusts (`allow repo`). The rule stores the folder and the commit HEAD pointed at; that commit must still exist, so another repository in the same folder doesn't inherit the trust.

**Scanner updates.** Every stored verdict carries a fingerprint of the scanner: version, a build-time hash of the analyzer sources and rules (`build.rs`), user rules and rule settings. A different fingerprint means the file is rated again. It counts as unchanged when its own hash and those of the files the old scanner had read with it still give the stored effective hash; then no change, history or new-finding rule fires and a higher rating is `held` from quarantine until the user decides.

**Drift.** Each MCP server and the set of hooks in a config are stored as hashes (`config_entries`), never as text. One that is added or changes later raises `PROV022`.

**Policy engine.** Maps final severity to actions. Default is **report-only**. Optional actions are notify, run a hook, and quarantine (move to a holding directory with a restore command). Never delete. Allowlists are by path glob, repo remote, or **hash pin**, and a pinned file is re-reviewed automatically if its hash changes.

**Interfaces.** The scanner and analysis pipeline is a shared Rust library used by the CLI and the separate `doubleagent-gui` application. The GUI uses eframe/egui (OpenGL backend) with a Fluent Design theme in `src/gui/theme.rs` and `widgets.rs`, window-vibrancy for Mica, and tray-icon; it reads stored verdicts and controls its live watcher. `daemon` offers headless monitoring with a read-only JSON interface on a Unix domain socket in a folder only the user can open (`ipc/service.sock` in the app folder); it has no network port. `service files` generates a systemd user unit, launchd agent plist, or Windows logon task script for per-user startup. Outputs include native OS notifications, JSON Lines, webhooks, and SARIF for CI.

## 4. Scoring model

Three scores combine into a final severity:

| Score | Source |
|---|---|
| Content risk | Static analyzer findings |
| Provenance risk | Context enricher and stored history (untracked, in dependencies, unknown remote, recent changes, repeated content revisions) |
| Shadow risk | Overrides or contradicts a trusted parent file |

Provenance and shadow are computed by a small rule engine: each rule is an ID, a target score, points, a type-checked condition over facts about the file, and a reason template. Built-in rules ship as data (`src/rules/scoring.toml`). The config can disable, replace or add rules and tune the combine weights (`[scoring]`), without a rebuild.

## 5. Privacy

Scanned content never leaves the machine except through outputs you configure. Webhook payloads have secret-shaped strings redacted (`[REDACTED:kind]`) before they are sent.

## 6. Cross-platform gotchas

- **Windows:** long paths, junctions and reparse points, and cloud placeholders (OneDrive). Never trigger hydration of online-only files.
- **macOS:** privacy prompts (TCC) for Documents, Desktop, and Downloads, so the tool needs a guided Full Disk Access flow.
- **Linux:** raise or detect inotify limits, and handle bind mounts and container overlays.
- **WSL:** watching `/mnt/c` from Linux is unreliable. Run the scanner on the Windows side and treat WSL filesystems as a separate root.
- **Network mounts:** excluded by default.

## 7. Tool self-defense

Read files by file descriptor and hash exactly the bytes you read, to avoid time-of-check/time-of-use races. Never execute or follow instructions in any scanned file. Run as the normal user, not root. Keep the audit log tamper-evident (hash-chained entries).

## 8. Report stability (1.x)

`model::Report` JSON is a public interface for scripts, webhooks and SARIF users. Within 1.x, fields are only added, never renamed or removed, and an existing field keeps its type and meaning. New optional fields are omitted when empty. Rule IDs are never renumbered or reused. Scores and the set of findings for a given file can change between releases as rules improve; the CHANGELOG lists every such change.

## Decisions

- Report-only by default. Quarantine is opt-in and never deletes.
- Watched roots are configured explicitly; system paths are not scanned unless listed.
