# DoubleAgent for VS Code

Rates agent instruction files (`AGENTS.md`, `CLAUDE.md`, Cursor / Copilot / Windsurf rules, …) while you open and edit them, and shows what it finds as problems in the editor.

- **Diagnostics** on the exact lines that triggered a rule, plus one on line 1 when provenance or shadowing raises the risk. They update as you type, before you save.
- **Hover** line 1 for the score breakdown and provenance notes; hover a flagged line for the rule's reason and MITRE ATLAS technique.
- **Quick fix** "trust this exact content (pin hash)" and its inverse. The pin covers the saved content, so save first. If the file changes, the findings come back.
- **Explorer view** and **status bar** summarise every instruction file in the workspace, not just open ones.
- Files are only ever read. Nothing in them is executed or followed, and nothing is quarantined or deleted from the editor.

## How it finds its pieces

The extension starts `doubleagent-lsp` (a language server in this repository) over stdio. It looks for, in order: the `doubleagent.serverPath` setting, the binary bundled in the extension's `server/` folder, then `doubleagent-lsp` on your `PATH`. **No separate DoubleAgent install is needed** when using a packaged build.

It reads the same config and state database as the CLI and desktop app, so your thresholds, trusted domains, allow rules and pins apply. If you've never run DoubleAgent it uses a private database instead.

**A running DoubleAgent service is optional.** If the daemon or desktop app is running as the same user on this machine, the server notices (the status bar tooltip says so), shows the monitor's last verdict in the hover, and honours its allow rules for the same content. Turn that off with `doubleagent.useService`. Without a service everything still works.

## Building

```sh
cargo build --release --bin doubleagent-lsp
cd vscode-extension
npm install
npm run bundle-server          # copies the binary into server/<platform>-<architecture>/
npm run package                # one VSIX for this platform
```

For other platforms build `doubleagent-lsp` there and run `vsce package --target <win32-x64|linux-x64|darwin-arm64|…>`. To try it, open this folder in VS Code and press F5, or install the VSIX.

## Releases

The extension releases with the CLI: same version, same `vX.Y.Z` tag, same GitHub Release. `.github/workflows/build.yml` packages one VSIX per platform (Windows x64, Linux x64, macOS Apple Silicon) with the `doubleagent-lsp` from that platform's release build, on every pull request as well as on release. `.github/workflows/release.yml` attaches them to the GitHub Release and publishes them to the VS Code Marketplace and Open VSX. The version in `package.json` is set by `node scripts/bump-version.mjs X.Y.Z` from the repository root, never by hand.

## Settings

| Setting | Meaning |
|---|---|
| `doubleagent.serverPath` | Path to a `doubleagent-lsp` binary (machine-scoped; ignored in untrusted workspaces) |
| `doubleagent.configPath` | DoubleAgent config file (default: the per-user one) |
| `doubleagent.useService` | Use a running DoubleAgent service when there is one (default on) |
