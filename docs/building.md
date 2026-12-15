# Building DoubleAgent

DoubleAgent is written in Rust and builds three separate executables from one shared scanner library:

- `doubleagent` — CLI, live watcher, headless daemon, and terminal UI
- `doubleagent-lsp` — stdio Language Server Protocol server (also bundled in the VS Code extension)
- `doubleagent-gui` — native desktop monitor with system tray icon (experimental, Windows-only for now)

The CLI and desktop app share one SQLite state database.

## Prerequisites

- **Rust toolchain:** Rust 1.95+ (`rust-version` in `Cargo.toml`).
- **Windows:** The MSVC toolchain (Visual Studio Build Tools with **"Desktop development with C++"**) is required because SQLite (`rusqlite` with `bundled`) is compiled from source.
- **Linux:** Standard C compiler (`cc`/`gcc`) and OpenGL/windowing headers if building `doubleagent-gui`. Release binaries need glibc 2.39+ (Ubuntu 24.04, Debian 13, Fedora 40 and later), because ONNX Runtime's prebuilt library needs glibc 2.38.
- **macOS:** Xcode Command Line Tools. Apple silicon only: there is no prebuilt ONNX Runtime for Intel Macs (see below). Release builds set `MACOSX_DEPLOYMENT_TARGET=13.4`, the version ONNX Runtime's prebuilt library is built for.
- **Network access to ONNX Runtime.** Every build links ONNX Runtime, so it can run Tier 1B (the model itself is downloaded separately). The `ort` crate downloads a prebuilt static library at build time and caches it (`ORT_CACHE_DIR`, by default under your user cache folder), so the first build needs network access.

### Building without the ONNX Runtime download

Offline, behind a proxy that blocks the download, or on a platform without a prebuilt library (Intel macOS), build or install ONNX Runtime yourself and point `ort` at it:

```sh
ORT_LIB_LOCATION=/path/to/onnxruntime/lib cargo build --release
```

`ORT_PREFER_DYNAMIC_LINK=1` links a shared `libonnxruntime` instead of a static one; the library must then be next to the binaries or on the loader path at run time. The `ort` crate's documentation covers the other linking options.

## Build and test

```powershell
cargo build --release
# binaries: target/release/doubleagent, doubleagent-gui, and doubleagent-lsp
```

Before submitting changes, run the full check suite:

```powershell
cargo build
cargo fmt --check                # rustfmt.toml: max_width = 140
cargo clippy --all-targets       # keep at zero warnings
cargo test                       # unit tests + e2e, cli, coverage, watch, monitor, lsp, workflow, corpus
```

## Embedded rules and ML model

- Static rules ([`src/rules/analyzer.toml`](../src/rules/analyzer.toml)) and scoring rules ([`src/rules/scoring.toml`](../src/rules/scoring.toml)) are compiled into the binary via `include_str!`. Editing either file requires a rebuild.
- The default Tier 1A ML model (`da-linear-v2.bin.gz`, ~285 KB) is hosted on [Hugging Face (`Blam23/DoubleAgent`)](https://huggingface.co/Blam23/DoubleAgent) and bundled into release archives under `models/`. When building from source, run `doubleagent ml download` to fetch and SHA-256-verify it into your user data directory (without it, DoubleAgent gracefully runs static rules only). To retrain it, see [`ml-training/collect.py`](../ml-training/collect.py) and [`ml-training/train.py`](../ml-training/train.py).

## Building the VS Code extension

```sh
cd vscode-extension
npm install
npm run compile
```

See [`docs/vscode-extension.md`](vscode-extension.md) and [`vscode-extension/README.md`](../vscode-extension/README.md) for packaging and release details.

## Upgrading from 0.x

See [`CHANGELOG.md`](../CHANGELOG.md) for one-time migration notes (whole-file hashes, `effective_sha256`, updated default `max_file_size`, and database columns).
