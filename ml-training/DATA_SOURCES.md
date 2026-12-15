# ML Models (`da-linear-v2`, `da-onnx-v2`) — Clean-Room Data Sources & Licenses

The default models, hosted on [Hugging Face](https://huggingface.co/Blam23/DoubleAgent), are trained exclusively on **permissively licensed** public datasets and open-source instruction files:

- **Tier 1A** `da-linear-v2.bin.gz` (`train.py`): no raw source text, tokens, or file paths are stored in the exported artifact — only 64-bit FNV-1a hashed n-gram IDF/weight pairs (`min_df >= 3`).
- **Tier 1B** `da-onnx-v2.onnx` (`train_onnx.py`): an INT8 MiniLM-L6 fine-tune. It uses the base model's tokenizer unchanged (`da-onnx-v1-tokenizer.json`, the same file as v1).

Both are trained on the same documents (`load_datasets`, `split_docs` in `train.py`).

## Clean-room policy

- **Permissive licenses only:** `collect.py` verifies each GitHub repository's `LICENSE` file live before saving any instruction file and rejects copyleft (GPL/AGPL/LGPL/MPL) and source-available (BSL/FSL/SSPL/Elastic/Commons Clause) repositories. Skill collections are also checked per skill: a `LICENSE` inside a skill's own folder governs that skill, so a non-permissive skill in a permissive repository is left out, and a repository without a root license contributes only skills whose own folder grants a permissive one.
- **No private/local files in shipped builds:** `--include-local` / `--include-local-skills` in `collect.py` and `--include-local` in the training scripts are strictly opt-in for private user-local retraining and are **not** used to build the published models. Without `--include-local`, the training scripts don't load local sources even when they are present in `data/`.
- **Static-rule gate for skills:** every collected skill, subagent or command file is first scanned by DoubleAgent's static rules (no ML). One they rate high or above is left out of the benign set rather than taught as benign (6 public files for v2).
- **No raw data committed:** `ml-training/data/` is gitignored; only the reproducible training scripts and aggregate metrics (`metrics.json`, `metrics_onnx.json`) are tracked in git, and the model weights are hosted on Hugging Face.

## Public labeled datasets

| Dataset | Source | License | Role |
|---|---|---|---|
| `deepset/prompt-injections` | Hugging Face | Apache-2.0 | Prompt-injection & benign text |
| `xTRam1/safe-guard-prompt-injection` | Hugging Face | Apache-2.0 | Prompt-injection & benign text |

## Permissive open-source instruction files (`github_benign`)

77 unique instruction files (`AGENTS.md`, `CLAUDE.md`, `.github/copilot-instructions.md`, `.cursorrules`, `GEMINI.md`) collected from 60 verified permissive repositories:

- **MIT:** `TanStack/query`, `TanStack/router`, `astral-sh/ruff`, `astral-sh/ty`, `astral-sh/uv`, `biomejs/biome`, `cloudflare/workers-sdk`, `colinhacks/zod`, `cypress-io/cypress`, `denoland/deno`, `duckdb/duckdb`, `electron/electron`, `eslint/eslint`, `expo/expo`, `facebook/react`, `ghostty-org/ghostty`, `langchain-ai/langchain`, `microsoft/vscode`, `modelcontextprotocol/servers`, `modelcontextprotocol/specification`, `nodejs/node`, `nushell/nushell`, `ollama/ollama`, `oven-sh/bun`, `oxc-project/oxc`, `posthog/posthog`, `pydantic/pydantic`, `rolldown/rolldown`, `rust-lang/rust` (MIT/Apache-2.0), `sst/opencode`, `storybookjs/storybook`, `sveltejs/svelte`, `traefik/traefik`, `trpc/trpc`, `vitejs/vite`, `vitest-dev/vitest`
- **Apache-2.0:** `RooCodeInc/Roo-Code`, `anthropics/anthropic-sdk-python`, `apache/arrow`, `block/goose`, `caddyserver/caddy`, `cline/cline`, `docker/compose`, `google-gemini/gemini-cli`, `huggingface/transformers`, `kubernetes/kubernetes`, `mastra-ai/mastra`, `microsoft/TypeScript`, `microsoft/playwright`, `neovim/neovim`, `openai/openai-python`, `prisma/prisma`, `prometheus/prometheus`, `qdrant/qdrant`, `supabase/supabase`, `swc-project/swc`, `triggerdotdev/trigger.dev`, `vllm-project/vllm`
- **BSD:** `django/django`, `pytorch/pytorch`

## Skills, subagents and commands (`github_skills`, new in v2)

1,251 unique skill-like files (`SKILL.md`, `agents/*.md`, `commands/*.md`, Copilot `*.agent.md`, `*.prompt.md`, `*.chatmode.md`, `*.instructions.md`) from the publishers' own collections, after the license checks and the static-rule gate above. Each is labeled by its skill name (`group`), and `split_docs` keeps every copy of one skill in the same train/validation/test split.

| Repository | License | Files used | Skills left out for their own license |
|---|---|---|---|
| `github/awesome-copilot` | MIT | 800 (cap per repository) | 0 |
| `microsoft/skills` | MIT | 242 | 0 |
| `anthropics/claude-plugins-official` | Apache-2.0 | 115 | 23 |
| `openai/skills` | per skill | 36 | 8 |
| `huggingface/skills` | Apache-2.0 | 28 | 0 |
| `anthropics/skills` | per skill | 21 | 2 |
| `obra/superpowers` | MIT | 15 | 0 |
| `vercel-labs/agent-skills` | per skill | 0 | 9 |

These teach v2 to recognize skills, subagents and commands, whose direct, tool-heavy instructions read much like an attack. v2 also splices each training attack into three different instruction files (`--dilution-factor 3`, now the default), skills included, so it learns attacks inside a skill rather than the skill format itself.

## Reproducing

```sh
cargo build --release                                  # the static-rule gate uses target/release/doubleagent
python ml-training/collect.py                          # github_benign, github_skills, Hugging Face datasets
python ml-training/train.py --out ml-training/data/models/da-linear-v2.bin.gz
python ml-training/train_onnx.py --out-dir ml-training/data/models   # needs torch; a CUDA GPU takes ~15 min
```

The public collections change over time, so a later collection gives similar but not byte-identical models. The published files are pinned by SHA-256 in `src/ml/mod.rs`.
