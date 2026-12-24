# Outputs, Reports & Stability

DoubleAgent supports four report formats via `-f` / `--format`:

- **`text`** (default) — colorized terminal summary showing severity, final score, content/provenance/shadow breakdown, ML assessment (when active), top findings with MITRE ATLAS IDs, and provenance/shadow reasons.
- **`json`** — structured JSON document with `tool`, `version`, `generated_at`, `summary`, optional `rule_pack`, and `reports`.
- **`jsonl`** — one compact JSON report object per line (also supported as an append-only log via `output.jsonl_path`).
- **`sarif`** — SARIF 2.1.0 for GitHub Code Scanning and CI security dashboards, including rule metadata and MITRE ATLAS tags.

## Continuous logging & webhooks

Configure automated sinks under `[output]` in `config.toml`:

```toml
[output]
jsonl_path = "C:/logs/doubleagent.jsonl"
webhook_url = "https://hooks.example.com/doubleagent"
webhook_secret = "..."            # optional HMAC signature header
webhook_min_severity = "high"
```

- Webhooks POST only new or changed unsuppressed reports at or above `webhook_min_severity`.
- Secret-shaped strings in excerpts are automatically redacted (`[REDACTED:kind]`) before webhook delivery. Reports in every format hide written-out secrets the same way, but leave placeholders and commands readable.
- `doubleagent scan --read-only` disables all actions, DB writes, JSONL appends, and webhook posts.

## Key report fields

- `scores` — `content`, `provenance`, `shadow`, and `final_score` (0–100).
- `ml` *(optional)* — present when the local ML classifier ran on the file: `model_id`, `score` (0–100), `confidence` (0–100), `label` (`benign` / `uncertain` / `suspicious` / `malicious`), `adjustment` (signed content delta), and `top_lines` (1-based line span of the hottest chunk).
- `findings` — up to 15 findings per rule per file (the heaviest plus earliest full-strength hit); overflow is counted in `omitted` without affecting scores.
- `sha256` & `effective_sha256` — whole-file hash (up to 64 MB) and combined hash including referenced imports/scripts (absent when equal to `sha256`).
- `context` — git metadata (`git_root`, `git_remote`, `git_tracked`, `git_dirty`, `last_commit`, `repo_trusted`), `downloaded_from` (OS download mark), `dependency_dir`, `location_hint`, `archive`, `parents`, `siblings`, `symlink_target`, `world_writable`, `recently_modified`.
- `rule_pack_hash` *(optional)* — SHA-256 of active user rule files when loaded.
- `accepted` & `needs_review` *(optional)* — count of baseline-accepted findings, and whether a scanner/model update raised the rating on an unchanged file.

## 1.x stability guarantee

Throughout DoubleAgent 1.x:
- Report JSON fields are **only added**, never renamed or removed, and existing fields keep their types and meanings.
- New optional fields are omitted when empty/absent (`ml`, `effective_sha256`, `rule_pack_hash`, `accepted`, `needs_review`).
- Rule IDs (including `ML001`) are never renumbered or reused.
- Scores and findings for a given file can evolve as rules and ML models improve; [`CHANGELOG.md`](../CHANGELOG.md) documents every such change.
