# Tier 1A ML Model (`da-linear-v1`) — Clean-Room Data Sources & Licenses

The default Tier 1A model (`da-linear-v1.bin.gz`, hosted on [Hugging Face](https://huggingface.co/Blam23/DoubleAgent)) is trained exclusively on **permissively licensed** public datasets and open-source instruction files. No raw source text, tokens, or file paths are stored in the exported artifact — only 64-bit FNV-1a hashed n-gram IDF/weight pairs (`min_df >= 3`).

## Clean-room policy

- **Permissive licenses only:** `collect.py` verifies each GitHub repository's `LICENSE` file live before saving any instruction file and rejects copyleft (GPL/AGPL/LGPL/MPL) and source-available (BSL/FSL/SSPL/Elastic/Commons Clause) repositories.
- **No private/local files in shipped builds:** `--include-local` in `collect.py` is strictly opt-in for private user-local retraining and is **not** used to build the public `da-linear-v1.bin.gz`.
- **No raw data committed:** `ml-training/data/` is gitignored; only the reproducible training scripts and aggregate metrics (`metrics.json`) are tracked in git, and the compact hashed model weights are hosted on Hugging Face.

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
