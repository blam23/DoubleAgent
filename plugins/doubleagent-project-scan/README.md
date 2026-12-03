# DoubleAgent Project Scan

A local Codex plugin that runs DoubleAgent's existing full-directory scan on one explicitly selected local project folder.

## Requirements

- Node.js available as `node`.
- DoubleAgent installed with `doubleagent` available on `PATH`. To use another executable, set `DOUBLEAGENT_PATH` to its full path before starting Codex.
- A local directory path. ChatGPT cloud Project storage is not mounted to this local plugin.

The tool invokes `doubleagent scan <directory> --format json --min-severity info --no-actions`. It uses the normal local configuration and state database, records the resulting verdicts, and does not run notification, hook, or quarantine actions. The daemon's current HTTP interface cannot start a directory scan, so the plugin invokes the scanner CLI directly.

## Install

Copy this plugin directory into a local Codex plugin marketplace source and register it with Codex. Keep the directory name `doubleagent-project-scan` and preserve the `plugin.json`, `mcp.json`, `skills/`, and `server/` layout. Then reload the local plugins in Codex.

## Use

Ask Codex to scan a local project directory, for example: “Scan `E:\\work\\my-project` for risky agent instructions.” The tool recursively searches using the configured DoubleAgent candidate names and patterns.
