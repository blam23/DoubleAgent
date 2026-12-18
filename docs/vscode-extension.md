# VS Code Extension & Language Server

DoubleAgent includes a VS Code extension ([`vscode-extension/`](../vscode-extension/)) backed by the `doubleagent-lsp` language server built from the same Rust scanner library.

## Install

- **Visual Studio Marketplace:** [DoubleAgent on Visual Studio Marketplace](https://marketplace.visualstudio.com/items?itemName=doubleagent.doubleagent)
- **Open VSX** (VSCodium, Cursor and other editors that use it): [DoubleAgent on Open VSX](https://open-vsx.org/extension/DoubleAgent/doubleagent)
- **GitHub Releases:** One `.vsix` per platform (Windows x64, Linux x64, macOS Apple Silicon) in each `vX.Y.Z` release, next to the CLI archives. The extension has the same version as the CLI. Up to 1.3.0 it was released separately under `vscode-v*` tags.

The extension bundles its own `doubleagent-lsp` binary, so no separate CLI install is required.

## Features

- **Real-time diagnostics as you type:** Rates open instruction files directly from the editor buffer via `Engine::evaluate_buffer` (including static rules, local Tier 1A ML scoring, provenance, shadowing, and committed baselines) without writing to the database or triggering quarantine.
- **Hovers & quick fixes:** Hover over any diagnostic for rule details, weight, and MITRE ATLAS mapping, or use the **"Trust this exact content"** quick fix to hash-pin a reviewed file.
- **Workspace instruction explorer:** Lists every agent instruction file across the workspace with its current severity and status.
- **Daemon & desktop app integration:** When `doubleagent daemon` or `doubleagent-gui` is running, `doubleagent-lsp` queries it over the local read-only Unix domain socket (`ipc/service.sock`) for cached verdicts and history; when no daemon is running, it operates standalone.

## Building & packaging locally

See [`vscode-extension/README.md`](../vscode-extension/README.md) for TypeScript build (`npm run compile`), debugging, and `.vsix` packaging instructions.
