# DoubleAgent Project Scan

A local Codex plugin that runs DoubleAgent's existing full-directory scan on one explicitly selected local project folder.

## Requirements

- Node.js available as `node`.
- DoubleAgent installed with `doubleagent` available on `PATH`. To use another executable, set `DOUBLEAGENT_PATH` to its full path before starting Codex. The plugin resolves the executable to an absolute path itself (relative `PATH` entries are skipped) and refuses to run one from inside the folder being scanned, so a project can't supply its own `doubleagent.exe`.
- A local directory path. ChatGPT cloud Project storage is not mounted to this local plugin.

The tool invokes `doubleagent scan <directory> --format json --min-severity info --read-only`. It uses the normal local configuration and records and sends nothing: no notification, hook or quarantine actions, and no verdicts recorded, JSONL lines appended or webhooks posted. It needs a DoubleAgent version with `scan --read-only`. The tool result carries only paths, severities, scores, rule IDs, rule titles and line numbers: excerpts, reasons and git details quote the scanned files and are left out. The local service (a socket the daemon or desktop app serves) only hands out stored verdicts and cannot start a scan, so the plugin invokes the scanner CLI directly. When the scan fails, the scanner's messages go to the plugin's log, not into the tool result.

## Install

Copy this plugin directory into a local Codex plugin marketplace source and register it with Codex. Keep the directory name `doubleagent-project-scan` and preserve the `plugin.json`, `mcp.json`, `skills/`, and `server/` layout. Then reload the local plugins in Codex.

## Use

Ask Codex to scan a local project directory, for example: “Scan `E:\\work\\my-project` for risky agent instructions.” The tool recursively searches using the configured DoubleAgent candidate names and patterns.
