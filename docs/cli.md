# CLI Reference & Workflows

DoubleAgent ships as a single `doubleagent` binary with subcommands for scanning, monitoring, CI integration, baselines, allowlists, quarantine, rules, and ML inspection.

## Core commands

```powershell
doubleagent scan E:\code                 # scan a folder (default: your home folder)
doubleagent scan . --min-severity info   # show everything, including clean files
doubleagent scan . --no-ml               # disable the local ML classifier for this scan
doubleagent scan . -f json -o report.json
doubleagent scan . -f sarif -o da.sarif --fail-on high   # CI: exit code 1 at high or above
doubleagent scan . --read-only           # no actions, no DB writes, no JSONL/webhooks
doubleagent watch E:\code                # live monitor with periodic reconcile
doubleagent daemon E:\code               # headless monitor + local JSON IPC socket
doubleagent tui                          # interactive terminal verdict browser
doubleagent report                       # latest stored verdicts (no rescan)
doubleagent report --history .\AGENTS.md # full verdict history for one file
doubleagent explain .\AGENTS.md          # findings, score arithmetic, ML signal, advice
doubleagent inspect .                    # everything an agent started here would load
doubleagent launch -- claude             # check what the agent loads at start, then launch it
doubleagent mcp-tools tools.json         # rate a saved MCP tools/list response
doubleagent ml status                    # active ML tiers (1A/1B/2), SHA-256, features, escalation settings
doubleagent ml download --tier hybrid    # download & SHA-256-verify Tier 1A + Tier 1B from Hugging Face
doubleagent ml download --tier 2         # download & SHA-256-verify optional Tier 2 ONNX judge (346 MB)
doubleagent ml download --tier all       # download & SHA-256-verify all three tiers (1A + 1B + 2)
doubleagent ml verify [file]             # verify the installed (or given .bin.gz / .onnx) model hash
doubleagent config init                  # write a config file with every default
doubleagent config path                  # show config, database, and quarantine paths
doubleagent service files                # generate per-user startup service definitions
```

**Global flags:** `--config <path>` and `--db <path>` override the default config and SQLite database locations.

**Exit codes:**
- `0` — OK
- `1` — A file met `--fail-on` (or `rules test` found no match, or `launch` blocked startup)
- `2` — Error

## `explain`

`doubleagent explain <file>` prints every finding with its weight (noting whether it was halved in a documentation fence or committed import), the content aggregate, any ML assessment, matched provenance and shadow rules, final combination arithmetic, and category advice.

Excerpts are omitted unless you pass `--show-excerpts`, because they come from untrusted scanned text. Pass `--no-ml` to inspect the deterministic score alone.

## `inspect`, `launch`, and `mcp-tools`

- `doubleagent inspect [dir]` lists every instruction file, config, and memory file an agent started in `dir` would load.
- `doubleagent launch -- <cmd...>` checks the files an agent loads at startup (current folder, ancestor folders up to the repository root, and global agent folders) and refuses to start the command if any file meets the block severity. Subfolder instruction files loaded later are covered by `doubleagent scan .`.
- `doubleagent mcp-tools <file>` scores a saved MCP `tools/list` JSON response for hidden instructions and suspicious tool descriptions.

## CI, baselines, and git hooks

```powershell
doubleagent scan --diff origin/main --fail-on high   # scan only changes since base ref
doubleagent baseline create                          # accept the repo's current findings
doubleagent baseline update                          # refresh entries after a rescan
doubleagent git-hook install                         # install post-checkout, post-merge, pre-commit
```

### Diff scanning (`--diff`)

`scan --diff <base>` inspects changes using `git diff-tree <base> HEAD` (tree-to-tree, so no repository filter, textconv, or external diff runs). It scans:
- Instruction files added, modified, or renamed.
- Instruction files whose `@imports` or referenced scripts point to a changed file.
- Instruction files at or below the folder of a deleted or renamed instruction file.

### Baselines (`.doubleagent-baseline.json`)

- Stored at the repository root and keyed by repo-relative path, rule ID, and a normalized excerpt hash (trimmed, whitespace-collapsed, lowercased) — never by line number, so shifting lines elsewhere does not un-accept a finding.
- Accepted findings are removed before scoring, `--fail-on`, quarantine, notifications, hooks, webhooks, and JSONL output.
- With `--diff`, the baseline is read from `<base>` so a PR cannot accept its own findings.
- Outside `--diff`, a repository's committed baseline is used only when the repository is **trusted** on this machine and the baseline matches `HEAD` (an untracked or dirty baseline is ignored with a warning). Pass `--no-baseline` to ignore baselines.
- `explain`, `watch`, `daemon`, `doubleagent-gui`, and `doubleagent-lsp` all honor committed baselines. Monitors re-read baselines on change (and at least once per minute).

### Trusted repositories

Because a freshly cloned repository's git history may be attacker-controlled, its baseline is honored — and findings in its committed scripts count at half weight — only after you run `doubleagent allow repo <path>` (or click **Trust repository** in the desktop app). `baseline create` and `baseline update` automatically trust the repository they run in. In CI (where the database is empty), pass `scan --trust-repos` only for your own repositories.

### Git hooks (`git-hook install`)

Writes `post-checkout`, `post-merge`, and `pre-commit` hooks into the clone's hooks folder (`git rev-parse --git-path hooks`, supporting worktrees). Existing non-DoubleAgent hooks are never overwritten: DoubleAgent writes `<hook>.doubleagent` alongside and prints the line to add. If `core.hooksPath` is set (e.g. Husky), it prints the snippet to add there. `pre-commit` fails at High or above; the others report only. Initial `git clone` is not covered by hooks — use `watch` or `daemon` for that.

## Allow rules, hash pins, and quarantine

```powershell
doubleagent allow pin E:\code\app\AGENTS.md --note "reviewed 2026-12-13"
doubleagent allow path "**/my-monorepo/**"
doubleagent allow remote "github.com/acme/"
doubleagent allow repo E:\code\app
doubleagent allow list               # says whether each pinned file is unchanged, changed or missing
doubleagent allow list --files       # also list the files each path or remote rule hides
doubleagent allow note 3 "reviewed again"
doubleagent allow remove 3

doubleagent quarantine               # list quarantined files
doubleagent restore <id>             # restore a quarantined file
doubleagent restore <id> --replace   # quarantine the file now at its path, then restore
doubleagent quarantine delete <id>   # delete a quarantined file for good
```

See [`docs/config-and-policy.md`](config-and-policy.md) for how pins, allow rules, and quarantine policies behave.
