# Plan: ONNX always on, one build for CI and releases, one release for everything

Status: implemented on the `ci-release-unification` branch, not yet run in GitHub Actions (see Implementation notes). Follows the v1.3.0 release, whose first tag run failed on Linux.

## Decisions

- **Intel Macs are dropped from the release.** No `darwin-x64` CLI archive and no `darwin-x64` VSIX from the next release on. `ort` has no prebuilt ONNX Runtime for that target, and we won't keep a feature flag or a second build for it. Source builds there need a local ONNX Runtime (`ORT_LIB_LOCATION`, see `docs/building.md`).
- **CI time and cost: accepted.** Every PR and push to `main` runs the full release build on every shipped platform. No draft-PR shortcuts.
- **Hugging Face: trusted.** The model download is cached by its pinned hash and keeps its retries on a miss. No mirror unless it proves unreliable.
- **Linux glibc floor: 2.39.** Built on `ubuntu-24.04`; older distributions are not supported by the release archives. The floor check enforces it.

## Why

The `v1.3.0` tag run failed at the link step on Linux. The prebuilt ONNX Runtime library that `ort` downloads needs glibc 2.38, and the release built Linux on `ubuntu-22.04` (glibc 2.35). The PR's CI passed because it never built what the release builds. Two gaps hid the failure, and either one alone was enough:

1. **Different features.** `rust.yml` builds with default features. `ml-onnx` was off by default, so CI never linked ONNX Runtime. Only `release.yml` passed `--features ml-onnx`, and that runs only on a tag push or a manual run.
2. **Different runners.** CI built Linux on `ubuntu-latest` (24.04). The release built on `ubuntu-22.04`. The extension built its language server on `ubuntu-latest` again. Three workflows each kept their own runner list, install steps and build command.

The fix that shipped (`1392e10`) moved the Linux release build to `ubuntu-24.04`. These remain:

- CI and release still build differently, so the next difference will surface on a tag push too.
- The only way to test a release before tagging is to remember a manual workflow run.

## Goals

- A PR that would break a release fails in CI, on the PR.
- One definition of the platforms, runners, system packages, build command and packaging, used by CI and by both release workflows.
- Releasing only adds what can't run on a PR: the tag guard, attestation and publishing.
- One release for everything: one version, one tag, one workflow and one GitHub Release for the CLI archives, the desktop app and the VS Code extension (Part 3).
- No feature flag that changes what ships. A source build gets the same ML support as a release archive.

## Part 1: ONNX always built (remove the `ml-onnx` feature)

### Changes

- `Cargo.toml`: drop `[features] ml-onnx`, and make `ort` and `tokenizers` normal dependencies. Remove the `[features]` table if nothing else is left in it.
- `src/ml/mod.rs`: remove every `#[cfg(feature = "ml-onnx")]` and `#[cfg(not(feature = "ml-onnx"))]` branch (about 20), keeping the ONNX side. `pub mod onnx;` becomes unconditional. Remove `ONNX_COMPILED`.
- `src/ml/onnx.rs`: module doc no longer says "opt-in".
- `src/main.rs`: drop the `tier1b_compiled:` line from `ml status`. Show whether the Tier 1B model is installed instead.
- `src/gui/views.rs`: remove the "this build does not include the `ml-onnx` feature" note and the "ml-onnx not compiled" badge.
- `src/config.rs`: the `mode` doc comment no longer mentions `ml-onnx`.
- `release.yml`: drop `--features ml-onnx` (until Part 2 replaces the build step).
- Docs: `README.md` (two places), `docs/building.md`, `docs/detection.md`, the `CHANGELOG.md` entry for the next version, and `AGENTS.md`'s build section if it needs a note about the ONNX Runtime download.

### Blocker found during the v1.3.0 release: Intel Macs

`ort` has **no prebuilt ONNX Runtime for `x86_64-apple-darwin`**, so building with ONNX fails there outright (`no prebuilt binaries available for target x86_64-apple-darwin`). v1.3.0 ships the Intel macOS archive without Tier 1B (`onnx: false` in the release matrix). Removing the feature outright breaks Intel Mac builds that have no local ONNX Runtime. Options were a target `cfg` instead of a feature, building ONNX Runtime from source in CI, or dropping Intel macOS from the release.

**Decided: drop Intel macOS** (CLI archive and VSIX). The platform matrix is Windows x64, Linux x64 and macOS arm64.

Other lessons from the same night, already fixed on `main`:

- Apple silicon: the prebuilt library needs clang's runtime library (`___isPlatformVersionAtLeast`); `build.rs` passes `-fapple-link-rtlib` when ONNX is on. It is built for macOS 13.4, so macOS release builds set `MACOSX_DEPLOYMENT_TARGET=13.4`. Part 2's `build.yml` must keep both.
- Linux: the prebuilt library needs glibc 2.38, so Linux builds on `ubuntu-24.04`.
- `macos-latest` (arm64) runners are sometimes unavailable ("not acquired … capacity constraints"); a re-run fixes it. Part 2's PR builds will hit this too.
- With the feature gone, `build.rs` passes `-fapple-link-rtlib` on every macOS build, not only when a feature is on.

### Consequences to accept or handle

- **Every binary links ONNX Runtime**: the CLI, `doubleagent-lsp` and the desktop app. The binaries grow by the size of the static library (tens of MB). Measure before and after, and say so in the changelog.
- **The language server bundled in the VS Code extension needs glibc 2.38+ on Linux too.** It is built on `ubuntu-latest` today, so this matches what it already requires in practice. Say so in the extension's changelog.
- **Building now needs network access to the ONNX Runtime download.** `ort`'s `download-binaries` fetches the prebuilt library at build time. Source builds behind a proxy or offline will fail where they didn't before. Document the `ORT_LIB_LOCATION` / system-library route in `docs/building.md`.
- **Build time.** CI jobs get slower on a cold cache. Part 2's caching covers this.
- Clippy and tests now cover the ONNX code on every run, which is the point.

### Check

- `cargo build`, `cargo fmt --check`, `cargo clippy --all-targets` and `cargo test`, on Windows locally and on all four platforms in CI.
- `ml status` and the GUI settings page show no feature-flag wording.
- `git grep -n "ml-onnx\|ONNX_COMPILED"` returns nothing outside the changelog's history.

## Part 2: one build for CI and releases

### Shape

One reusable workflow, `build.yml` (`on: workflow_call`), owns everything that produces a shippable file. Two callers use it:

| Caller | Trigger | Adds on top of `build.yml` |
|---|---|---|
| `rust.yml` (CI) | push to `main`, pull requests | release dry run (below), advisories |
| `release.yml` | `v*` tag, manual | tag guard, attestation, GitHub Release, Marketplace/Open VSX publish (Part 3) |

A PR then builds the same archives and VSIX files, on the same runners and with the same commands, as a release. The only steps left untested on a PR are attestation and publishing, which don't depend on the code.

### `build.yml` contents

- **One platform matrix**, defined once: `windows-latest` (win32-x64, with the desktop app), `ubuntu-24.04` (linux-x64), and `macos-latest` (darwin-arm64). No Intel macOS (see Decisions). Pin the Linux image rather than using `ubuntu-latest`: the glibc floor is a product decision and should change only on purpose. `fail-fast: false`, so one platform's failure doesn't hide another's.
- **One system-package step** for Linux, taken from `rust.yml` (it has the timeouts and retries) plus `libxdo-dev` from `release.yml`.
- **Checks**: `cargo fmt --check` (Linux only), `cargo clippy --all-targets --locked -- -D warnings`, `cargo test --locked`.
- **Release build**: `cargo build --release --locked` for exactly the binaries each platform ships. Never a second, different build command for releases.
- **Release checks**, moved out of `release.yml` so every PR runs them:
  - the Linux "must not need desktop libraries" `ldd` check;
  - the smoke test (`--version` and a scan of the repository with the example config);
  - a glibc floor check on Linux, which reads the highest `GLIBC_x.y` symbol version the binaries need (`objdump -T`) and fails if it is above the documented floor. This turns a silent glibc bump into a deliberate one.
- **Packaging**: the CLI archive (binaries, `models/da-linear-v2.bin.gz`, README, CHANGELOG, LICENSE, example config) and the VSIX for that platform, built from the same `doubleagent-lsp` binary. The extension then ships the language server CI tested, instead of building its own on another runner.
- **Uploads**: archives and VSIX files as workflow artifacts. CI keeps them for a few days, so anyone can try a PR's build.
- **Caching**:
  - Cargo registry and `target/`, keyed by OS and `Cargo.lock` (Swatinem/rust-cache, pinned to a SHA like the other actions).
  - The ONNX Runtime download, if `ort` puts it outside `target/`.
  - The Tier 1A model file, keyed by its pinned SHA-256, so PRs don't download it from Hugging Face every run. The download keeps its retries for a cache miss.

Debug-profile tests and the release build both run in the same job. If that makes CI too slow, the fallback is running the tests on the release profile (`cargo test --release`) and dropping the debug build. Decide from measured times, not in advance.

### Release dry run in CI

A small job in `rust.yml` runs the checks the release guard runs, without a tag:

- `Cargo.toml` and `vscode-extension/package.json` (and its lockfile's top-level entries) carry the same version. See Part 3.
- `CHANGELOG.md` has a `## Unreleased` section or a `## vX.Y.Z` section for that version. When the version has no release tag yet, the `## vX.Y.Z` section must exist, so a version bump without release notes fails on the PR rather than on the tag.
- `release.yml` parses and its `needs` graph resolves (`actionlint`, pinned).

The tag guards (tag on `main`, tag matches the version) stay in `release.yml`: they need the tag.

Manual runs (`workflow_dispatch`) of `release.yml` keep working. They are no longer the only way to test a release.

## Part 3: one release for every platform and the VS Code extension

Today a release is two tags (`v1.3.0`, `vscode-v1.3.0`), two workflows (`release.yml`, `vscode.yml`), two GitHub Releases, and versions kept in step by hand. The VS Code extension ships the same language server as the CLI archives, so there is no reason for it to release separately.

### One version

- `Cargo.toml` is the single source of truth. `vscode-extension/package.json` and its lockfile always carry the same version; the CI dry run fails when they differ.
- A version bump is one commit that changes all three files and renames `## Unreleased` to `## vX.Y.Z`. Add a small script (`scripts/bump-version`, or an `xtask`) that does exactly that, so nobody edits the files by hand.

### One tag

- Releases are tagged `vX.Y.Z` only. `vscode-v*` tags are retired: the old ones stay for history, and the guard refuses any new `vscode-v*` tag with a message pointing at `vX.Y.Z`.
- The guard checks the tag is on `main`, matches `Cargo.toml` and `package.json`, and that `CHANGELOG.md` has its section. Today that is two guards in two workflows.

### One workflow, one GitHub Release

`release.yml` becomes: `guard` → `build.yml` (all platforms: archives and VSIX files) → `release`. `vscode.yml` is deleted.

The `release` job:

1. Downloads every artifact from `build.yml`: the three CLI archives and the three platform VSIX files.
2. Writes `SHA256SUMS` over all of them and attests build provenance for all of them in one step.
3. Creates one GitHub Release, `DoubleAgent vX.Y.Z`, with the notes from `CHANGELOG.md` and every archive, VSIX and `SHA256SUMS` attached.
4. Publishes the VSIX files to the VS Code Marketplace with the OIDC trusted publishing that `vscode.yml` uses today (`vsce publish --oidc --packagePath …`). **The Marketplace's trusted-publisher policy names the workflow file, so it must be changed from `vscode.yml` to `release.yml` before the first release.** Then the same VSIX files go to Open VSX (`ovsx publish --packagePath …`), new with this change.

### Partial failures

- Nothing is published until every platform has built, packaged and passed its checks. That is already true for the CLI and becomes true for the extension.
- Order the publishing so a failure is easy to finish by hand: the GitHub Release first (it can be edited or re-run), then the Marketplace. Each publishing step is idempotent: re-running skips a target that already has this version (`vsce --skip-duplicate`; the GitHub Release is updated in place), instead of failing.
- Finishing a failed publish without rebuilding is GitHub's "Re-run failed jobs": the build artifacts stay with the run. A `workflow_dispatch` input (`publish: none | github | all`, default `none`) controls what a manual run publishes; anything other than `none` needs the run to be started on a `vX.Y.Z` tag, and passes the same guard.

### Docs and rules to update

- `AGENTS.md`, Releases: one tag `vX.Y.Z` on a commit already on `main`, matching both versions; one `CHANGELOG.md` section. Remove the separate `vscode-v*` rules.
- `vscode-extension/README.md`: packaging and publishing now happen in `release.yml`.
- `CHANGELOG.md`: note that the extension now releases with the CLI under the same version and tag, and that `vscode-v*` tags are no longer used.

## Order of work

1. Part 1 as its own commits on this branch, so the ONNX change and the pipeline change can be judged separately.
2. Add `build.yml` and switch `rust.yml` to it. CI on the PR proves the matrix, caching and packaging, and it produces archives and VSIX files to download and try.
3. Part 3: switch `release.yml` to `build.yml`, move the extension's publishing into it, delete `vscode.yml`, and add the version bump script and the version-match check. Test with `workflow_dispatch` on the branch (no tag, `publish: none`), and compare the artifacts and archive contents with the v1.3.0 release.
4. Add the release dry run and the glibc floor check.
5. Update `AGENTS.md` (Build and check, Releases), `docs/building.md` and `vscode-extension/README.md` to describe the single pipeline and the single release.
6. The first release after this (v1.4.0 or v1.3.1) uses one tag. Watch it end to end, including the Marketplace and Open VSX listings.

## Implementation notes

What was built, and where it differs from the plan above:

- `build.yml` also runs the Codex plugin tests, since it sets up Node for the VSIX anyway; they run on every platform, as before.
- Caches: `Swatinem/rust-cache` (v2.9.3) for the registry and `target/`, saved on every run except tags; `actions/cache` (v5.1.0) for the ONNX Runtime download (`ORT_CACHE_DIR` under `$RUNNER_TEMP`, keyed by `Cargo.lock`) and for the Tier 1A model (keyed by its pinned SHA-256). Both pins were checked against the tags' commits.
- macOS builds on `macos-15` (arm64), pinned: on the first runs `macos-latest` jobs were twice not given a runner at all. `MACOSX_DEPLOYMENT_TARGET=13.4` is set for the whole macOS job, tests included, so the test and release builds share one cache entry.
- Each platform uploads one artifact, `release-<target>`, with its archive and `doubleagent-vscode-X.Y.Z-<target>.vsix`. CI keeps them 5 days, release runs 30.
- The release dry run is `scripts/release-check.mjs` (versions in `Cargo.toml`, `Cargo.lock`, `package.json` and its lockfile; release notes for an unreleased version, asked of the remote's tags so a shallow checkout works) plus `actionlint` 1.7.7 with shellcheck off. The release guard runs the same script with `--tag`, which also writes `release-notes.md`.
- `scripts/bump-version.mjs X.Y.Z` is the version bump.
- `release.yml` jobs: `guard` → `build` → `github-release` → `marketplace` → `open-vsx`. The `open-vsx` job runs in the `open-vsx` environment (`v*` tags only), with `ovsx` pinned to 1.4.0. v1.4.0 published the first version with an `OVSX_PAT` token (Open VSX registers a trusted publisher only for an extension that exists); since then the job uses trusted publishing (`id-token: write`, `--trusted-publishing`), registered for blam23/DoubleAgent, `release.yml`. `release-notes.md` is attached to each GitHub Release on purpose. `vscode-v*` tags still trigger it, only so the guard can refuse them with a message. The `publish` input defaults to `none`; anything else needs the run started on a `vX.Y.Z` tag. Re-running failed jobs finishes a release without rebuilding; `vsce publish --skip-duplicate` and the GitHub Release update make that safe.
- `vscode.yml` and the extension's `publish:all` npm script are gone.

Done outside the code: the Marketplace trusted-publisher policy ("Unified Release") names `release.yml` for `blam23/doubleagent`.

Still to do:

- Watch the first tagged release end to end, including the Marketplace and Open VSX.

Measured on the branch (`release.yml` by hand, `publish: none`, run 49540555426):

- Archive sizes match v1.3.0 (darwin-arm64 21.8 MB, linux-x64 26.8 MB, win32-x64 39.5 MB), with the same files. VSIX files: 10.7–12.6 MB, 8 files each.
- Job times with a warm cache: Linux about 10 minutes, Windows and macOS about 21 minutes each. Cold, Linux took about 15.

## Resolved questions

- **CI time and cost.** Accepted: the full matrix runs on every PR and push to `main`.
- **Hugging Face in CI.** Trusted, with the cache and retries. Mirror the model as a release asset only if downloads start failing.
- **Linux glibc floor.** 2.39, the `ubuntu-24.04` floor. Older distributions are out of scope; the options if that changes are building ONNX Runtime from source on an older image, `ort`'s `load-dynamic` with Microsoft's `libonnxruntime.so`, or a second Linux archive.
