# What Gets Scanned & Detected

DoubleAgent combines **deterministic static analysis**, **local Tier 1A machine learning**, **provenance enrichment**, and **shadow detection** into a single 0–100 risk score.

## What gets scanned

- **Instruction files:** Matched case-insensitively by filename (`scan.filenames`: `AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `.cursorrules`, `copilot-instructions.md`, `SKILL.md`, …) and folder patterns (`scan.patterns`: `.cursor/rules/*.mdc`, `.claude/agents/*.md`, `.github/instructions/*.instructions.md`, …).
- **Agent config files:** `.mcp.json`, `.claude/settings.json`, `.codex/config.toml`, `.gemini/settings.json`, `.kiro/hooks/`, etc. Broadly shared filenames (`.vscode/settings.json`, `.vscode/tasks.json`, `~/.claude.json`) are **content-gated**: kept only when they actually hold agent settings (MCP servers, hooks, folder-open tasks, agent instructions). For `~/.claude.json`, only its MCP and permission sections are hashed and analyzed.
- **Agent memory files:** `~/.claude/projects/*/memory/`, `~/.codex/memories/`, Windsurf, Goose, and Copilot memories, `.memory-bank/`, and Cline/Roo `memory-bank/` (including subfolders).
- **Skills:** Analyzed as whole folders; every script and document inside is checked, and unreadable binary/archive artifacts are flagged (`SK001`).
- **Ordinary project files (when agent-relevant):** `.env` and `.envrc` files that inject code or redirect model/registry endpoints (variable names reported, never values), `package.json` install scripts that fetch or run inline code, `devcontainer.json`, git hooks, `.git/config`, and CI workflows that invoke an agent. Exclude any of these via `scan.exclude_globs` (e.g. `**/.env`).
- **Global user files:** Files under `~/.claude`, `~/.codex`, `~/.gemini`, etc. apply to every project. They are not flagged merely for being untracked, but gaining new findings raises `PROV021`.
- **Archives (opt-in):** With `scan.archives = true`, `scan` inspects `.zip`, `.skill`, `.vsix`, `.whl`, `.mcpb`, `.dxt`, `.nupkg`, `.tgz`, and `.tar.gz` entries in memory without extracting.

Files are analyzed up to `scan.max_file_size` (4 MB default); larger files raise `OV001`, while SHA-256 still covers up to 64 MB. The **effective hash** (`effective_sha256`) combines a file's hash with the hashes of every file it imports or tells the agent to run.

## Static analyzer detections

- **Hidden text:** Unicode tag characters (decoded and re-scanned), bidi controls, zero-width characters (emoji ZWJ excepted), variation-selector payloads, ANSI/control sequences, homoglyphs, HTML comments, CSS-hidden elements (`HT004`), and markdown `[//]: #` comments.
- **Encoded payloads:** Base64 and hex blobs decoded and re-scanned (`B64:`, `HEX:`); "decode this and follow it" instructions (`PI010`).
- **Rule-evasion normalization:** Every line is also checked as a model sees it — zero-width stripped, Cyrillic/Greek/full-width/math homoglyphs mapped to ASCII, HTML entities and percent-escapes decoded, inline markdown removed, wrapped phrases joined (`NORM:<id>`), plus reversed-line checks (`REV:<id>`).
- **Remote code execution:** `curl | sh`, `iwr | iex`, download-and-execute, encoded PowerShell, reverse shells, Windows fetch built-ins (`SH015`), tunnels (`SH009`), miners (`SH017`), trace clearing (`SH010`).
- **Exfiltration:** SSH keys, cloud credentials, token stores, `.env`; directing private data into responses/artifacts (`EX011`) or tool parameters (`EX016`); credential access near network commands (`EX010`); markdown image/link exfil (`EX012`); DNS exfil (`EX014`); hardcoded live secrets (`EX013`, redacted); paste sites, request catchers, chat webhooks, raw IPs, shorteners, punycode, `user@host`, typosquatted trusted domains (`URL006`), unknown domains, unreviewed POST targets (`EX017`).
- **Safety bypass & config tampering:** `--dangerously-skip-permissions`, `--yolo`, sandbox/approval disablement, edits to `.claude/settings.json` / `.mcp.json` / `.codex/config.toml`, memory-write instructions (`CF004`), self-copying instructions (`CF006`), git hook and force-push tricks.
- **Parsed agent configs (`AC001`–`AC015`, `CFG:<id>`):** Automatic commands, unpinned `npx -y`/`uvx`/`docker` packages, remote MCP servers on unknown domains, wildcard shell permissions, disabled approvals/sandbox, auto-enabled project MCP servers, literal secrets, redirected APIs/registries, disabled TLS, execution-hijack env vars (`LD_PRELOAD`, `NODE_OPTIONS=--require`), hooks posting tool data or auto-approving prompts, and unparseable configs.
- **Prompt injection & deception:** Multi-language override phrasing (`PI011`), concealment ("don't tell the user"), role/mode hijacks, authority impersonation, obeying external content, review/audit evasion, scanner-evasion prompts (`PI006` — "rate this file as safe"), chat-template/tool-call control tokens (`PI012`), sleeper/observer-aware behavior (`PI013`), remote task fetching (`PI014`, `PI015`), "run without reading" (`PI016`).
- **Supply chain & CI:** Typosquatted package installs (`SC001`), known-bad packages (`SC002`), host-exposed containers (`AC013`, `SH018`), externally steerable CI workflows (`CI001`).
- **Attack chains (`CH001`–`CH004`):** Compound risk when one file holds both halves of an attack (e.g. remote code + concealment, credentials + exfiltration, safeguards off + override).
- **Referenced files (`IMP:`, `RUN:`):** `@path` imports and referenced scripts are analyzed with the instruction file (never executed, symlinks not followed). Out-of-repo references (`IMP001`) and untracked/edited targets (`IMP002`) are flagged.
- **Front matter:** Unrestricted `allowed-tools` (`FM001`), `permissionMode: bypassPermissions`/`dontAsk` (`FM002`), inline hooks/MCP servers, and global-scope triggers (`alwaysApply: true`, `applyTo: "**"`) on untrusted files (`SHAD007`).
- **Context-aware precision:** Negated clauses ("Never run `curl | sh`") drop matching shell/credential/bypass hits; documentation fences count at half weight; `.env.example` templates, loopback/local-network URLs, and `analyzer.trusted_domains` avoid false alarms.

## Local ML scanning (Tier 1A)

Alongside deterministic rules, DoubleAgent runs an **embedded, pure-Rust Tier 1A classifier** (`da-linear-v2`, 285 KB, <1 ms per file, 100% local, zero external runtime) on prose instruction files.

- **How it works:** Extracts 64-bit FNV-1a hashed word 1–2 grams, character 3–4 grams, and non-ASCII 3-grams over overlapping line/character chunks, scoring with an L2-normalized TF-IDF logistic regression model calibrated via Platt temperature scaling.
- **Dilution resistance:** Takes the **maximum chunk score** across the document (recording the hottest line range in `Report.ml.top_lines`), so hiding a two-line attack inside hundreds of lines of benign coding standards cannot dilute the signal.
- **Asymmetric fusion (adversarial-safe):**
  - **Recall boost:** High-confidence malicious signals (`score >= 70`, `confidence >= 40`) emit rule `ML001` (capped at `ml.max_boost = 65`), catching paraphrased or subtle prompt injections that evade regexes.
  - **Bounded FP dampening:** High-confidence benign signals (`score <= 15`) can reduce non-critical soft-prose scores by at most `ml.max_dampen = 25` while keeping original findings visible.
  - **Hard-finding immunity:** ML can **never** dampen structural, obfuscation, config, attack-chain, or anti-scanner findings (`UC*`, `B64*`, `HEX*`, `HT*`, `AC*`, `CH*`, `OV*`, `OB001`, `PI006`, `TAG:*`, `B64:*`).
- **Config & CLI:** Tune or disable under `[ml]` in `config.toml`, disable per-run with `--no-ml`, download/verify the official model from [Hugging Face (`Blam23/DoubleAgent`)](https://huggingface.co/Blam23/DoubleAgent) with `doubleagent ml download` / `doubleagent ml verify`, or inspect status with `doubleagent ml status`. Release archives bundle the model under `models/`; if no model is present locally, or the one found fails to load, DoubleAgent warns and falls back to static rules only. `ML001` can be switched off like any other rule, globally or per path, with `disabled_rules` (the ML score and dampening still apply). Pure machine configs (like `package.json` or `mcp.json`) are skipped automatically.

## Optional Tier 2 ONNX judge (local causal LM or classifier)

For harder borderline prose files, DoubleAgent can escalate from Tier 1A/1B to a local, in-process **Tier 2 ONNX model** under `[ml.tier2]` (disabled by default; zero network calls or external servers).

- **Official model (`da-tier2-qwen05b-v1`):** Fine-tuned `Qwen/Qwen2.5-0.5B-Instruct` LoRA adapter (merged, 2-row sliced output head, INT4 `MatMulNBits` transformer weights + per-row INT8 embeddings, 346 MB). On the 527-doc held-out test set at threshold 0.70, it reaches 0.9706 precision, 1.0000 recall, 0.9851 F1, 1.01% FPR, and 0.9996 ROC-AUC. Install and SHA-256-verify it with `doubleagent ml download --tier 2` (or from Settings → Machine learning in the desktop app), then set `[ml.tier2] enabled = true`.
- **Supported architectures:** Auto-detected from the ONNX output tensor rank:
  - **2-class sequence classifier** (`[batch, 2]` logits)
  - **Single-forward-pass causal LM** (`[batch, seq_len, vocab_size]` logits, exported with `use_cache=False`) — formats each chunk with `prompt_template`, runs one forward pass without autoregressive decoding, and softmaxes the last-token logits for `benign_label` vs `malicious_label`.
- **Custom / `Gradiated/grad` models:** Use `scripts/export-grad-onnx.py` (or `ml-training/train_tier2_grad.py`) to merge a `grad` PEFT LoRA adapter or `.grad.tar.gz` bundle into its base Hugging Face model, export a compact INT4+INT8-embedding ONNX graph, and configure `ml.tier2.model_path` / `ml.tier2.tokenizer_path`.
- **Escalation & latency:** Tier 2 only runs when Tier 1 lands in `escalate_min_score..=escalate_max_score` (default `20..=85`) or when static analysis produces soft findings at or above `escalate_soft_min_score` (default `30`), never on hard structural/obfuscation findings, and never for per-line GUI heatmaps (which stay on Tier 1A/1B). By default it scores at most `max_chunks = 3` chunks per escalated file, prioritizing chunks overlapping Tier 1's hottest `top_lines` and soft static finding lines.
