# Rules & Scoring Engine

DoubleAgent separates **static content rules** (what a file says) from **provenance and shadow scoring rules** (where it came from, how it changed, and what it overrides).

## Built-in static rules

Every built-in rule's ID, MITRE ATLAS mapping, title, weight, reason, and regex lives in [`src/rules/analyzer.toml`](../src/rules/analyzer.toml) (compiled into the binary).

- Rule IDs are public and never renumbered or reused.
- Disable a rule (including `ML001`) globally via `analyzer.disabled_rules`, or scope exclusions to specific paths with optional expiry dates:

```toml
[[analyzer.overrides]]
path = "**/docs/security/**"          # glob over the full path
disabled_rules = ["SH001", "EX001"]
expires = "2027-06-30"                # optional; ignored with a warning after expiry
```

### MITRE ATLAS crosswalk

Rules are cross-referenced to MITRE ATLAS v2026.12 where a direct technique mapping applies. Findings include ATLAS technique IDs in text, JSON, and SARIF output; an empty list means the rule is a scanner/provenance heuristic without a direct technique mapping. See [`docs/atlas-mapping.md`](atlas-mapping.md).

## Custom user rules (`rules.d`)

You can add custom line rules in `.toml` files using the same `[[line_rules]]` format as `analyzer.toml` (see [`examples/rules.d/team.toml`](../examples/rules.d/team.toml)).

- Loaded from `rules.d` next to the default config (`%APPDATA%\DoubleAgent\rules.d` on Windows) and any folders in `analyzer.rule_dirs` (resolved relative to the config file). With `--config`, only that config's `rule_dirs` are loaded.
- Rule files are **never** loaded from a scanned repository.
- User rules are additive only: IDs must match `USR[A-Z0-9_-]+` (e.g. `USR001`) and cannot redefine, reweight, or disable built-in rules.
- Patterns, duplicate IDs, filenames, ATLAS IDs, and field names are validated at load time. A broken rule file stops the CLI; `doubleagent-lsp` surfaces the error and falls back to built-in rules.

```powershell
doubleagent rules list                              # list built-in and user rules with sources
doubleagent rules validate .\team.toml              # validate rule files (default: all configured)
doubleagent rules test .\team.toml .\AGENTS.md      # test matches by rule and line (--show-excerpts optional)
```

Reports analyzed with user rules record `rule_pack_hash` (SHA-256 of sorted rule file hashes), and JSON/SARIF output includes per-file hashes under `rule_pack`.

## Provenance & shadow scoring rules

Provenance and shadow scores are computed by a type-checked rule engine defined in [`src/rules/scoring.toml`](../src/rules/scoring.toml). Every provenance/shadow reason in a report ends with its rule ID (e.g. `[PROV002]`, `[SHAD004]`).

Override, disable, or add rules in `config.toml` without rebuilding:

```toml
[scoring]
disabled_rules = ["PROV004"]          # switch a built-in rule off

[[scoring.rules]]                     # same ID as a built-in: replaces it
id = "PROV006"
score = "provenance"
points = 50
when = 'location == "downloads"'
reason = "inside a Downloads folder"

[[scoring.rules]]                     # new ID: runs after the built-ins
id = "LOCAL001"
score = "provenance"
points = -20                          # negative points lower the score (floored at 0)
when = 'in_git && tracked && contains(remote, "github.com/myorg/")'
reason = "tracked in an org repo ({remote})"

[scoring.combine]                     # how content, provenance, and shadow combine
provenance_pct = 50                   # provenance alone counts for at most 50
shadow_pct = 60
amplify_min_content = 20              # above this content score, provenance + shadow
amplify_pct = 25                      # add 25% of their sum, up to amplify_cap
amplify_cap = 20
```

### Rule condition language

`when` is a type-checked boolean expression over file facts using `&&`, `||`, `!`, comparisons, `+`, `-`, and helper functions:
- `finding("PI001", ...)` — true if any listed rule ID fired (ignoring `TAG:`/`B64:` prefixes)
- `contains(text, "needle")` — case-insensitive substring match
- `matches(text, "regex")` — regex match

Available facts include git state (`in_git`, `tracked`, `untracked`, `dirty`, `remote`, `repo_trusted`), location (`in_dependency_dir`, `location`, `is_symlink`, `from_internet`, `in_archive`, `is_global`), history (`changed`, `changes_7d`, `new_findings`, `appended`, `author_changed`), shadowing (`has_parent`, `has_trusted_parent`, `shadows`, `parent_content`), content (`content`), and **ML signals** (`ml_ran`, `ml_score`, `ml_confidence`, `ml_label`, `has_hard_finding`).

Run `doubleagent config rules` to list every fact and print the effective rule set ready to copy and edit.
