# Desktop App, Daemon, TUI & Service Startup

DoubleAgent offers four ways to monitor and review agent files continuously: the native desktop app (`doubleagent-gui`), the headless `daemon`, the interactive `tui`, and per-user OS service startup.

## Desktop app (`doubleagent-gui`)

> **Status:** Experimental, and new on Linux and macOS: it is tested there automatically, but has seen little everyday use. `watch`, `daemon`, and `tui` work on all platforms.

`doubleagent-gui` is a native desktop application built with `eframe`/`egui` (OpenGL) styled after Windows Fluent Design (WinUI 3):
- On Windows 11 it uses Segoe UI Variable, Segoe Fluent Icons, the system accent color, and the Mica backdrop (solid background on Windows 10).
- Shares the same scanner library, config file, and SQLite database as the CLI.
- Displays live verdicts, findings, and quarantine records (sortable and filterable by time period), supports on-demand scans, pause/resume, trusting repositories, and restoring or permanently deleting quarantined files.
- **Whitelist** page: **Whitelist file** on a verdict trusts the file at its exact content and moves it from Verdicts to this page, where you can edit its note or remove it. A file that changes is listed in Verdicts again until you whitelist it again. Path, remote and repository rules are listed here too; add them with [`doubleagent allow`](cli.md#allow-rules-hash-pins-and-quarantine).
- Stays in the **system tray** when closed. The tray icon shows a live status dot: **green** while monitoring, **yellow** for unread alerts, **red** when paused or stopped. Left-click (or right-click → **Show UI**) reopens the window. On a Linux desktop without a tray (GNOME needs an extension such as AppIndicator), closing the window quits the app instead, and it never starts hidden.
- On Linux it runs on Wayland and X11. X11 needs `libxkbcommon-x11` (Debian and Ubuntu: `libxkbcommon-x11-0`), which most desktops already have.
- Built-in **Settings** page edits, imports, exports, or resets `config.toml` and restarts the watcher automatically, including downloading/verifying Tier 1A, Tier 1B, and optional Tier 2 ONNX models and tuning Tier 2 escalation thresholds.

### GUI config (`[gui]`)

```toml
[gui]
run_on_startup = true        # Windows: keeps DoubleAgent.url in the Startup folder
show_ui_on_startup = true    # false = start minimized in the tray
theme = "system"             # "system" | "light" | "dark"
```

Pass `--config`, `--db`, or explicit scan roots on the command line to override defaults.

## Headless daemon & local IPC (`doubleagent daemon`)

Run `doubleagent daemon [paths...]` for background monitoring plus a local read-only JSON interface over a Unix domain socket (`AF_UNIX`, supported on Windows 10+, Linux, and macOS) at `ipc/service.sock` in the app data folder.

- **Protocol:** One JSON line per request (`{"op":"health"}`, `{"op":"reports"}`, `{"op":"lookup","paths":[...]}`), one JSON line response.
- **Security:** No network port and no mutation commands. The `ipc` directory is restricted to your user account only (`0700` on Unix; user + `SYSTEM` ACL on Windows).
- Both `doubleagent daemon` and `doubleagent-gui` serve this socket for `doubleagent-lsp` (the VS Code extension).

## Terminal UI (`doubleagent tui`)

Run `doubleagent tui` for a lightweight keyboard-driven terminal browser over the latest stored verdicts (`↑`/`↓` to navigate, `q` to quit).

## Automatic user-session startup (`doubleagent service files`)

Generate per-user startup definitions without administrator/root privileges:

```powershell
doubleagent service files [directory]
```

- **Windows:** Generates a PowerShell logon scheduled-task registration script and a hidden VBScript runner that launches `doubleagent daemon` in your user session without opening a console window. Run the generated `.ps1` script to register it.
- **Linux:** Generates a `systemd` user unit. Copy it to `~/.config/systemd/user/`, then run:
  ```sh
  systemctl --user daemon-reload
  systemctl --user enable --now doubleagent.service
  ```
- **macOS:** Generates a LaunchAgent `.plist`. Copy it to `~/Library/LaunchAgents/` and load it with `launchctl`.

The daemon monitors your configured `scan.roots`, or your home folder when none are configured.
