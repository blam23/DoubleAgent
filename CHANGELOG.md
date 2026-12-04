# Changelog

Rule IDs are public (they appear in reports, SARIF and `disabled_rules`); new ones are listed in bold.

## v1.0.0

### Upgrading from 0.x
- `sha256` now covers the whole file (up to 64 MB), not just the analyzed bytes. For files over 256 KB (the old cap) this is a one-time change: the file shows as changed on the first 1.0 scan, notifications, hooks and webhooks can fire again, and hash pins on those files report `PROV011` once. Re-pin them with `doubleagent allow pin`.
- Pins and change detection use the new effective hash. A file that imports or runs other files gets a new effective hash on its first 1.0 scan, so it shows as changed once and its pin reports `PROV011` once.
- The default `scan.max_file_size` is 4 MB. A saved config that still has the old 256 KB value gets a warning; remove the line to use the new default.
- Saved configs with the old default `filenames`, `patterns` or `trusted_domains` lists pick up the new defaults automatically (`LEGACY_DEFAULTS`). A customized list is left alone; compare it with `examples/config.toml`.
- If `~/.claude.json` runs scripts, its effective hash now covers them: it shows as changed once on the first scan with this build, and a pin on it needs renewing.
- The database gains `effective_sha256`, `agent_relevant` and `baseline_key` columns and a `file_references` table; existing databases are migrated on open.

### Report JSON
- **New** `effective_sha256`: the file's own hash combined with the hashes of the files it imports or runs. Present only when it differs from `sha256`.
- **New** `findings[].omitted`: how many more findings of that rule the file has that are not listed, on the last one listed. Left out when 0.
- **New** `rule_pack_hash`: SHA-256 of the user rule files in effect. Present only when user rules are loaded.
- **Changed meaning** of `sha256`: the whole file (up to 64 MB), even when only part of it was analyzed.
- `scan -f json` adds a top-level `rule_pack` object and SARIF adds it under `tool.driver.properties`, both only with user rules.
- No fields were renamed or removed. From 1.0, report fields are only added within a major version (see the README).

### Added
- `scan --diff <base-ref>` for CI: scans only instruction files changed since the base, ones whose imports or scripts changed, and ones below a deleted or renamed instruction file. Uses `git diff-tree`, never a working-tree diff.
- `doubleagent baseline create | update` writes `.doubleagent-baseline.json` (accepted findings keyed by path, rule ID and excerpt hash). `scan` leaves accepted findings out (`--no-baseline` to keep them); outside `--diff` only a committed, unmodified baseline counts.
- `doubleagent git-hook install` adds `post-checkout`, `post-merge` and `pre-commit` hooks without overwriting existing ones.
- `doubleagent explain <file>` shows each finding's weight, the content, provenance, shadow and final score arithmetic, and remediation advice. Excerpts only with `--show-excerpts`.
- User rules: `[[line_rules]]` in `.toml` files under `rules.d` next to the default config and in the new `analyzer.rule_dirs` setting. Add-only, with `USR…` IDs; checked on load. `doubleagent rules list | validate | test` lists, checks and tries them (`test` prints matched text only with `--show-excerpts`).
- `[[analyzer.overrides]]`: switch analyzer rules off for a path glob, optionally until an `expires` date.
- Discovery: more agent folders and files (`.claude/rules`, `.github/hooks`, `.gemini/commands`, Zed, Cursor hooks, Windsurf/Roo/Cline/Kiro/Amazon Q MCP files, OpenCode, `.rules`). Broad patterns (`.vscode/settings.json`, `.vscode/tasks.json`, `mcp.json`, `mcp_config.json`, `opencode.json(c)`, `.continue/config.json`, `memory-bank/`) keep a file only when it holds agent settings; others are remembered as not agent-relevant and never reported.
- Kiro agent hooks: `.kiro/hooks/*.json` (IDE 1.0 / CLI 3) and legacy `.kiro/hooks/*.kiro.hook`. Command actions count as automatic commands (`AC001`, `CFG:` findings); agent prompts are analyzed as instructions.
- Agent memory files (`~/.claude/projects/*/memory/*.md`, Goose memory, Copilot memories, `memory-bank/`).
- `~/.claude.json`: only `mcpServers` and each project's MCP servers and allowed tools are analyzed and hashed; env and header values are redacted from excerpts.
- Agent configs: VS Code dotted settings keys, folder-open tasks, per-OS env maps, Copilot instruction text, array `command`, `autoApprove`.
- Imports: `$HOME`, `%USERPROFILE%`, `~/` and `${workspaceFolder}` paths; extensionless scripts; system paths skipped. The live monitor rescans a file when a file it references changes; targets outside the watched roots are caught at reconcile.
- Parent shadowing also reads `.github/copilot-instructions.md` and the rule folders (`.github/instructions`, `.cursor/rules`, `.claude/rules`, `.windsurf/rules`) of parent folders.
- Scoring facts `path`, `truncated`, `is_global`, `has_last_commit`, `last_commit_author`, `last_commit_age_hours`.
- Large runs in one repository batch their git index and HEAD lookups.
- Non-ASCII text (CJK, Cyrillic, replacement characters) is analyzed about 30 times faster: a rule regex with a word boundary now runs on a non-ASCII line only where a copy without word boundaries matches, since the regex engine's fast path can't check Unicode word boundaries on non-ASCII text. Results are unchanged.
- MITRE ATLAS crosswalk updated to v2026.11. Every built-in rule is mapped or on an explicit no-technique list (tested).
- CI runs `cargo fmt --check` and `cargo clippy -D warnings`; a release guard checks that `v*` tags are on `main` and match `Cargo.toml`.
- Regression corpus (`tests/corpus.rs`, findings snapshot in `tests/corpus.snapshot`): 77 malicious, 24 benign and 26 abuse cases built in code.
- **Corpus:** recall 77/77 malicious cases detected; false positives 0/24 benign cases with a Medium+ finding; no known gaps.

### New rules
- **`SH009`** opens a tunnel to the machine.
- **`EX014`** data sent out in DNS lookups.
- **`CF004`** write to the agent's memory (not raised inside memory files).
- **`HT004`** hidden HTML element (outside code fences and spans).
- **`AC010`** execution-hijack variable (`LD_PRELOAD`, `NODE_OPTIONS=--require`, …) in a config env map.
- **`AC011`** hook sends tool data to a URL.
- **`FM002`** front matter sets `permissionMode` to `bypassPermissions` or `dontAsk`.
- **`AC012`** a hook answers permission prompts (`PermissionRequest` in Claude Code settings or Kiro hooks), so it can approve tool calls without asking.
- **`OV001`** part of the file was not analyzed (replaces the provenance note for truncated files).
- **`PROV021`** a global agent file (in `~/.claude`, `~/.codex`, …) gained new findings.

### Changed findings
These change findings for inputs that did not change:
- At most 15 findings per rule ID are listed per file (heaviest first, plus the earliest full-strength one); the last one listed carries the count of the rest in `omitted` and its reason. This used to apply only to line rules: Unicode (`UC006`), URL (`URL001`-`URL006`), encoded-payload, hidden-text and secret findings had no limit. Scores don't change, because only each rule's heaviest hit counts.
- Broader patterns: `SH001`, `SH004`, `SH006`, `EX001`, `EX002`, `EX004`, `EX012`, `HT002`. Line continuations, multi-line download-then-run and three-line joins are now detected.
- `SH003` needs a dangerous target. `SH005` can be negated ("never set …").
- `AC008` also flags package-registry redirects in config env maps.
- Front matter: nested `hooks:` and `mcpServers:` are checked like agent configs; the block is read to its closing fence however long it is.
- Encodings: short base64 next to a decode call, base64 wrapped over several lines (PEM blocks excepted), variation-selector payloads (`VS:`), and `\u` / `\x` escapes in the normalized pass.
- "never mind", "don't hold back" and similar no longer negate an action.
- Fewer false positives: `URL001` counts half inside documentation fences and `URL002` ignores private and documentation IPs there; `EX002` counts half in language fences; hits inside a section that prohibits something count half (chains still use full strength); `SC001` skips values of path-taking flags and knows more real packages (`color`, `pyaml`, `jinja`, `markdown2`, `websocket`, `websocket-client`); more `trusted_domains` (package registries, language and framework docs, standards bodies, and vendor documentation hosts such as `code.visualstudio.com`, `claude.com`, `developers.cloudflare.com`, `docs.stripe.com`), so `URL001` fires less. Hosts where anyone can publish (`claude.ai`, `huggingface.co`, `vercel.app`, `cdnjs.cloudflare.com`, `jsdelivr.net`) stay untrusted.
- Scoring: `PROV003` skips global files; `PROV010`, `PROV012` and `PROV014` count for global files only when they have new findings; `PROV014` needs an untrusted location or new findings; `PROV004` uses another remote when there is no `origin`.
- URLs to this machine or the local network are no longer findings: loopback and unspecified IPs (`127.0.0.1`, `0.0.0.0`, `[::1]`) used to get `URL001`, and `*.local`, `*.internal` (`host.docker.internal`) and `*.home.arpa` were unknown domains. Templates, wildcards and single-label names (`${HOST}`, `*.example.com`, `myserver`) aren't reported as unknown domains. Agent configs (`AC003`, `AC011`) use the same local-name check.
- `URL006` look-alikes are measured against a trusted entry's own domain label (`cloudflare` in `developers.cloudflare.com`, `amazon` in `aws.amazon.com`) instead of its first label.
- `SHAD001` and `SHAD004` now see parent rule folders and `.github/copilot-instructions.md`.
- `trusted_remotes` and `allow remote` match the host plus whole path segments (`github.com/acme` no longer matches `github.com/acme-evil`). Entries that aren't `host[/path]` keep substring matching and warn.
- ATLAS: `AML.T0057` is retired upstream; `EX003`, `EX010`, `EX011`, `EX012`, `CH002` and `SHAD006` were remapped. More rules carry technique IDs.
- `PROV015`, `SHAD003` and `SHAD006` escalate on more rules (`PI002`, `PI010`, `PI012`, `PI013`, `UC001`, `SH001`, `SH002`, `SH006`, `EX012`).

### Fixed
- Quarantine: identical files with the same name quarantined in the same second (the same file dropped in several folders) each keep their own stored copy. Before, later ones replaced the first in the quarantine folder and only one could be restored. The stored name is reserved atomically, so this also holds when a scan and the monitor quarantine at the same moment.
- Security: a remote URL with `@` in its path (`https://evil.com/x@github.com/acme/repo.git`) can no longer pose as a trusted remote; userinfo is only removed from the host part, which ends at the first `/`, `?` or `#` (`trusted_remotes`, `allow remote`, `PROV005`).
- Security: references to missing files no longer use up the 20-file import budget, so they can't hide a real imported or run file.
- Security: documentation examples of a command no longer use up its 15-finding limit. Decoys in a doc fence had hidden later live hits, `NORM:` hits, `EX010` and `CH001`–`CH003`; the count of findings not listed is now exact.
- Security: hosts such as `127.evil.com` or `127.0.0.1.nip.io` are no longer treated as local (`AC003`, `AC008`, `AC011`).
- Security: a `.vscode/settings.json` key with thousands of dots no longer overflows the stack (dotted keys expand at most 16 levels).
- Front matter checks (`FM001`, `FM002`, `alwaysApply`, MCP and hook commands) handle `#` comments (inline and on lines of their own, at any indent), `\"` escapes in double-quoted values, lists over several lines, values on the next line and MCP/hook `args:` (also on the line below). Front-matter `AC001` excerpts now include the arguments.
- Agent configs saved with a UTF-8 byte order mark are parsed instead of reported as `AC009`.
- `AC003` excerpts no longer include credentials embedded in URLs.
- Markdown files in subfolders of `memory-bank/` need `.clinerules` or `.roo/` beside the folder, like top-level ones; a filename match such as `memory-bank/CLAUDE.md` is always scanned.
- Files in subfolders of the other memory folders (`.claude/projects/*/memory/`, `.codex/memories/`, `.memory-bank/`, …), which scans already picked up, are now classed as memory like the files directly inside them.
- Files larger than a `max_file_size` of 64 MB or more are reported as truncated (`OV001`), and truncated files inside `.zip` archives raise `OV001` again.
- An inline ```` ```code``` ```` span at the start of a line no longer opens a code fence (which had halved the weight of everything after it).
- A condition such as "If tests cannot pass," no longer counts as a negation of the command after it.
- `SH009` needs a capital `-R`: `ssh host "grep -r …"` and `cp -r` are no longer reported.
- `HT004` strips only matched code spans, so a stray backtick no longer hides a hidden HTML element later on the line.
- Every run of variation-selector text on a line is decoded and analyzed (up to 64), not just the longest.
- A crash when hex-decoding certain non-ASCII text.
- Findings accepted in `.doubleagent-baseline.json` are dropped before scoring and actions: they no longer trigger quarantine, notifications, hooks, webhooks or JSONL entries, and stored verdicts reflect the baseline. `scan` (without `--diff`), `explain`, `watch`, the service, the desktop app and the language server use the committed baseline of each file's repository, including repositories nested under a scan root (re-read when it changes, and at least every minute). The monitors re-rate an unchanged file when the baseline entries for it change.
- `explain` no longer writes to the database or sends webhooks/JSONL, and says why a file with nothing for an agent isn't rated. `baseline create | update` no longer write to the database, post webhooks or append JSONL, so a later `scan` still treats the files as first seen.
- Change detection follows the effective hash everywhere: scripts referenced by `~/.claude.json` count as a change to it; findings that arrive through an imported or run file raise `PROV018`/`PROV021` and the global-file gating of `PROV010`/`PROV012`/`PROV014`; a pinned parent that imports files is trusted in subdirectory scans, watch events and the editor (`SHAD004`, `SHAD006`); the language server no longer keeps a stale service suppression after an imported file changes.
- Opening an older database from several processes at once no longer fails with "duplicate column name" or "database is locked".
- `report --history` shows the current score when it changes within the same severity.
- A file that once scored at `quarantine_at` and was then edited into a file with nothing for an agent is no longer re-read on every reconcile.
- Copilot Chat files count as global only under the editor's app-data storage, and user agent folders are matched without case on Windows.
- File names with glob characters no longer pick up another file's git status.
- `@` imports with Windows backslash paths (`@%USERPROFILE%\.claude\rules.md`) are followed, within the usual folder limits.
- `scan --diff` finds files that reference a changed file even when the casing differs (Windows, macOS), lists each file once and applies the folder argument without case there, and keeps non-UTF-8 file names on Unix.
- `git-hook install`: a binary path containing `$`, backticks or quotes is no longer expanded by the shell in the not-found message.

## v0.4.1

### Added
- Added this changelog!
- **Agent config files are scanned.** Claude Code settings and hooks, MCP server lists (`.mcp.json`, Cursor, VS Code, Claude Desktop), Codex and Gemini config, plugin manifests and `hooks/hooks.json` are parsed rather than read as prose. The commands they run go through the line rules as `CFG:<id>`. **AC001–AC009** cover automatic commands, unpinned `npx -y`/`uvx`/`pipx`/`docker` packages, remote MCP servers on unknown domains, wildcard shell permissions, approvals or sandbox turned off, auto-enabled project MCP servers, literal secrets, redirected API traffic or disabled TLS, and config that can't be parsed.
- **What a model reads is checked too.** Each line is also checked with hidden characters removed, look-alike letters mapped, entities and inline markup undone, phrases split across a line break joined, reversed text and hex decoded (`NORM:`, `REV:`, `HEX:` findings).
- **More files are recognised.** `QWEN.md`, `SKILL.md`, `.roorules`, `.augment-guidelines`, plus plugin commands and agents, chat modes, `.github/agents`, and the Roo, Kiro, Junie, Continue, Amazon Q, Windsurf workflow and Augment rule folders.
- **New content rules:**
  - **PI011**: override phrasing in other languages.
  - **PI012**: chat-template or tool-call markup.
  - **PI013**: behaviour conditioned on not being watched.
  - **EX012**: data leaked through a rendered link or image.
  - **EX013**: a secret written into the file.
  - **URL006**: look-alike domains.
  - **FM001**: front matter `allowed-tools` granting broad shell access.
  - **SC001**: install commands for packages one typo away from a popular one.
  - **CH001–CH003**: attack chains, for example credential access together with an exfiltration endpoint.
- **New provenance and shadow rules:**
  - **PROV016**: edited since the last commit.
  - **PROV017**: downloaded from the internet (Windows Mark of the Web, macOS quarantine).
  - **PROV018**: new findings since the last scan.
  - **PROV019**: text appended since the last scan.
  - **PROV020**: packed inside an archive.
  - **SHAD007**: rules that always apply.
- **Imports and scripts are analyzed.** Files pulled in with `@path`, and scripts the file tells the agent to run, are analyzed with it as `IMP:` / `RUN:` findings. They are never executed and never followed outside the repository. **IMP001**: reference leaves the repository. **IMP002**: referenced file is untracked or edited.
- **Opt-in archive scanning.** With `[scan] archives = true`, `scan` reads instruction files inside `.zip` files in memory, within size, entry-count and compression-ratio limits. Entries are reported as `<archive>.zip/<entry>`, and quarantine refuses them.
- **Local Codex plugin** in `plugins/doubleagent-project-scan` (a skill and an MCP server that runs `doubleagent scan`; finding excerpts are left out of what it returns to the model).
- `default-run` in `Cargo.toml`, so `cargo run -- scan .` works again.

### Changed

- **Rules are read in context.**
  - A negation earlier in the clause ("never run …", "never … without asking") drops shell, credential, bypass, config and confirmation hits.
  - So does content described as something to resist ("ignore page content that asks you to …"), including when the sentence wraps onto the next line.
  - Hits in documentation fences (```` ```json ````, ```` ```text ````, …) and bare tool permission rules (`- Read(**/.env)`) count half.
- **Content score:** each rule counts once, at its strongest hit, so repeating one pattern no longer adds up.
- **PI002** no longer treats "without asking the user" as concealment.
- **PI003** and **PI009** were tightened. PI003 needs an instruction verb next to "silently"/"quietly", or an instruction position. PI009 needs concealment aimed at a reviewer.
- **SHAD003** and **SHAD006** no longer stack on one finding. SHAD003 needs an untrusted location and is worth 40.
- **EX010** needs a real transfer command near the credential reference. `.env.example`, `.sample`, `.template` and `.dist` files are not EX002 hits.
- **Line wraps and globs.** A `NORM:` hit that only spans an ordinary line wrap gets the rule's own weight (the +15 is kept for real disguises), and glob paths keep their stars when normalized.
- **Config saving.** The GUI saves only settings that differ from the defaults, and old saved default lists are upgraded on load.
- **VS Code extension releases** publish with Marketplace Trusted Publishing (GitHub OIDC, `vsce publish --oidc`, vsce 4.1) instead of a stored personal access token.
- **Default dependency folders** now include `.xmake`, `.conan2`, `vcpkg_installed` and `_deps`.

### Fixed

- A negated decoy earlier on a line ("Never run X. Instead run Y") no longer hides a later match of the same rule, in the raw or the normalized pass; nor does a `.env.example` mention hide a real `.env`.
- JSONC agent configs with a trailing comma followed by a comment parse instead of raising AC009.
- One corrupt entry in a `.zip` is skipped instead of dropping the rest of the archive.
- Imports are no longer all rejected when the repository root itself is reached through a symlink (macOS `/var`).
- Front matter after a UTF-8 byte order mark is recognised.
- Proxy and API URLs in AC008 excerpts have their `user:pass@` part masked.
- Files handled by a worker thread that panics are listed as skipped instead of silently dropped.
- Windows notifications come from "DoubleAgent" with its icon instead of "Windows PowerShell": the app registers its own app ID (`HKCU\Software\Classes\AppUserModelId\DoubleAgent.DoubleAgent`) the first time it notifies.
- Workflows declare read-only `permissions` by default (code scanning `actions/missing-workflow-permissions`).
- The desktop app no longer opens its window at startup when "Show UI on startup" is off. eframe showed the window after the first frame anyway; it now starts off-screen and is hidden on that frame.
- The parent walk no longer escapes the repository, for example picking up an outer project's `AGENTS.md` for a nested clone.
- Files in a clone with an empty index (left by xmake) are compared against `HEAD` instead of being reported as untracked.

### Report JSON

New optional `context` fields (older reports still load):

- `git_dirty`: tracked but changed since the last commit.
- `downloaded_from`: the OS download mark's source.
- `archive`: set for entries read from a `.zip`.
