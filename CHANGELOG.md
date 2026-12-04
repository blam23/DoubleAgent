# Changelog

Rule IDs are public (they appear in reports, SARIF and `disabled_rules`); new ones are listed in bold.

## Unreleased

### Added
- `scan --diff <base-ref>` for CI: scans only instruction files changed since the base, ones whose imports or scripts changed, and ones below a deleted or renamed instruction file. Uses `git diff-tree`, never a working-tree diff.
- `doubleagent baseline create | update` writes `.doubleagent-baseline.json` (accepted findings keyed by path, rule ID and excerpt hash). `scan` leaves accepted findings out (`--no-baseline` to keep them); outside `--diff` only a committed, unmodified baseline counts.
- `doubleagent git-hook install` adds `post-checkout`, `post-merge` and `pre-commit` hooks without overwriting existing ones.
- `doubleagent explain <file>` shows each finding's weight, the content, provenance, shadow and final score arithmetic, and remediation advice. Excerpts only with `--show-excerpts`.
- User rules: `[[line_rules]]` in `.toml` files under `rules.d` next to the default config and in the new `analyzer.rule_dirs` setting. Add-only, with `USR…` IDs; checked on load. `doubleagent rules list | validate | test` lists, checks and tries them (`test` prints matched text only with `--show-excerpts`).
- Report JSON: new optional `rule_pack_hash` on each report (present only when user rules are loaded). `scan -f json` adds a top-level `rule_pack` object (`hash`, `files`) and SARIF adds it under `tool.driver.properties`, both only with user rules.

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
