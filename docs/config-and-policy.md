# Configuration & Policy

DoubleAgent is configured via a TOML file (`%APPDATA%\DoubleAgent\config.toml` on Windows; per-user config directory on macOS/Linux). Every field has a safe default, so the file can be empty or omitted.

```powershell
doubleagent config init          # write a default config (--force to overwrite)
doubleagent config show          # print effective settings
doubleagent config path          # show config, database, and quarantine paths
doubleagent config rules         # print effective scoring rules and available facts
```

See [`examples/config.toml`](../examples/config.toml) for a complete annotated reference. Unknown keys and invalid values fail fast rather than being silently ignored. Saved configs that still hold a legacy default list (`filenames`, `patterns`, `trusted_domains`, `dependency_dirs`) automatically upgrade to the current defaults, while customized lists are preserved.

## ML configuration (`[ml]`)

```toml
[ml]
enabled = true                   # run the local ML classifier alongside rules
mode = "linear"                  # "linear" (Tier 1A), "onnx" (Tier 1B), "hybrid" (1A -> 1B), or "off"
boost_threshold = 70             # minimum ML score (0-100) to emit ML001
dampen_threshold = 15            # maximum ML score (0-100) for bounded FP dampening
min_confidence = 40              # minimum ML confidence (0-100) to boost or dampen
max_boost = 65                   # cap on ML001 content score contribution
max_dampen = 25                  # cap on soft-prose score reduction
model_path = ""                  # optional custom .bin.gz Tier 1A model (empty = bundled or downloaded default)
onnx_model_path = ""             # optional custom .onnx Tier 1B model (empty = downloaded default)
onnx_tokenizer_path = ""         # optional custom tokenizer.json for Tier 1B
hybrid_escalate_score = 20       # in hybrid mode, escalate Tier 1A -> Tier 1B at or above this score

[ml.tier2]
enabled = false                  # opt-in local Tier 2 ONNX judge (run `doubleagent ml download --tier 2`)
model_path = ""                  # optional custom .onnx Tier 2 model (empty = downloaded default)
tokenizer_path = ""              # optional custom tokenizer.json (empty = alongside model)
escalate_min_score = 20          # minimum Tier 1 score (0-100) to escalate to Tier 2
escalate_max_score = 85          # maximum Tier 1 score (0-100) to escalate to Tier 2 (100 = no upper cap)
escalate_on_soft_findings = true # also escalate soft static findings at or above escalate_soft_min_score
escalate_soft_min_score = 30     # minimum static content score for soft-finding escalation
max_chunks = 3                   # max chunks per escalated file (0 = all); prioritizes hottest/finding lines
max_length = 512                 # max input tokens per prompt; a long chunk is shortened, the prompt is never cut
idle_unload_secs = 60            # release the loaded model after this many idle seconds (reloads on demand)
benign_label = "benign"          # benign token text (causal-LM output mode)
malicious_label = "malicious"    # malicious token text (causal-LM output mode)
```

Changing `[ml]` settings or updating the model automatically updates the scanner ruleset fingerprint so unchanged files are safely re-rated without triggering false change alerts or auto-quarantine.

## Policy (report-only by default)

DoubleAgent never modifies or deletes files unless you opt in to actions under `[policy]`. The monitors (`watch`, `daemon`, the desktop app) show a notification for new high and critical results by default; `notify = false` turns that off, and `scan` notifies only when `notify_at` is set:

```toml
[policy]
notify = true               # false: no OS notifications at all
notify_at = "high"          # native OS notification; more than 3 in one run are summed up in one
hook_at = "high"            # run hook_command with report JSON on stdin (a scan waits up to 60 s for it)
hook_command = ["powershell", "-File", "C:/tools/on-rogue.ps1"]
quarantine_at = "critical"  # move to quarantine folder (never deletes)

[policy.thresholds]
low = 20
medium = 40
high = 65
critical = 85
```

- **Notifications and hooks** fire once per new or changed content revision.
- **Quarantine** re-verifies the file's hash immediately before moving it, saves a JSON record of its original path and verdict, and never deletes files.
- **Restore** with `doubleagent quarantine` (list) and `doubleagent restore <id>` (never overwrites a file that has since appeared at the original path; with `--replace` that file is quarantined first).
- **Delete** a quarantined file for good with `doubleagent quarantine delete <id>`. Only you can do this: no policy deletes anything.
- **Scanner updates:** If a file did not change on disk but rates higher after a DoubleAgent or ML model update, quarantine is held (`needs_review = true`) until you decide.

## Allow rules & hash pins

```powershell
doubleagent allow pin E:\code\app\AGENTS.md --note "reviewed 2026-12-13"   # trust exact content
doubleagent allow path "**/my-monorepo/**"                                 # trust a path tree
doubleagent allow remote "github.com/acme/"                                # trust repos by origin
doubleagent allow repo E:\code\app                                         # trust baseline & committed scripts
doubleagent allow list                                                     # and whether pinned files changed
doubleagent allow note 3 "reviewed again"
doubleagent allow remove 3
```

- **Hash pins (`pin`):** Suppress the file only while its **effective hash** (`effective_sha256` — its own content plus every imported or referenced script) matches. Any edit marks it `pin-mismatch`, raises provenance risk (`PROV011`), and brings it back for review.
- **Path & remote rules (`path`, `remote`):** Suppress findings below **Critical** (Critical is never suppressed). A remote is what the repository says about itself, and any folder can claim one, so remote rules apply only in clones you also trusted with `allow repo` (or `scan --trust-repos`), and there only to committed, unmodified files in repositories without a download mark, matching host and whole leading path segments (`github.com/acme` matches `github.com/acme/app`, not `github.com/acme-evil` or `evil.com/github.com/acme`). The same matching rules apply to `provenance.trusted_remotes`.
- **Changed files:** `allow list` shows whether each pinned file is unchanged, changed or missing. Run `allow pin` on a changed file again to accept it; its note is kept.
- **Viewing suppressed files:** Pass `--all` to `scan` or `report`, use `allow list --files`, or open the **Whitelist** page in the desktop app. Its **Verdicts** page leaves them out.

## Scanning archives

`doubleagent scan` looks inside `.zip`, `.skill`, `.vsix`, `.whl`, `.mcpb`, `.dxt`, `.nupkg`, `.tgz`, and `.tar.gz` archives (`scan.archives = false` turns this off):

- Entries are read in memory (never extracted) under strict size, entry-count, and compression-ratio limits (512 MB archive max, 50,000 entries, 32 MB read).
- Reported as `<archive>.zip/<entry>` with `context.archive` set, scored as untrusted (`PROV020`), and inheriting the archive's OS download mark if present.
- Quarantine refuses archive entries (remove the archive itself). Live monitors (`watch`/`daemon`) do not open archives.
