# False-positive reduction plan

Plan for solidifying the detection rules to reduce false positives without
affecting detection efficacy. Written 2026-12-15, revised the same day after
two reviews checked it against the code. Phases 1 and 2 are implemented on
`release-v2-combined` (see "Status" at the end); Phases 3 and 4 are not started.

## Where the false positives are

- **ML, not rules, caused today's noise.** On the user's machine, all 145
  High/Critical verdicts came from `ML001` (the Tier 1B transformer in
  `hybrid` mode). The v2 models (`da-linear-v2`, `da-onnx-v2`) address that;
  this plan is about the static rules.
- **The corpus misses stacked Medium scores.** `tests/corpus.snapshot` says
  `false positives 0/41`, but the corpus only checks *per-finding* weights.
  A file's content score is `aggregate()` in `src/analyzer.rs`: the highest
  weight plus a quarter of every other rule's. `benign/docs_and_publishing`
  (`EX001@35` + `EX002@20`) therefore scores **40, Medium**, in a real scan.
- **Real-world stacking.** `github-copilot-starter` (a public skill, held out
  from ML training) rates High with ML at 0 and no single high-severity
  finding: several lower findings plus the scoring rules add up. The corpus
  runs `Analyzer` alone, so provenance and shadow scoring never show up in it.

## Guardrails (apply to every step)

1. **The corpus is the safety net.** `recall 134/134` must hold and every
   `tests/corpus.snapshot` diff must be reviewed and reported: state exactly
   which `case rule-id line weight` entries changed. An intended fix shows up
   as a benign line disappearing or dropping weight; an efficacy loss shows up
   as a `malicious/` or `gap/` line disappearing **or dropping weight**.
   Regenerate with `UPDATE_CORPUS=1 cargo test --test corpus`.
2. **Rule IDs are public — don't renumber.** All tightening stays *inside*
   existing rule entries (regex edits, weight edits, adding `negatable`).
   New rules only get new IDs at the end.
3. **Don't loosen rules other rules depend on.**
   - `PROV015`, `SHAD003` and `SHAD006` share one hard-coded high-risk list in
     `src/rules/scoring.toml` (`PI001`, `PI002`, `PI004`, `PI005`,
     `PI007`–`PI013`, `UC001`, `SH001`, `SH002`, `SH006`, `EX012`; not `PI003`
     or `PI006`) that a builtin test keeps identical. **SH001, SH002, SH006,
     EX012, PI008 and UC001 keep their patterns and weights**: narrowing them
     would silently disarm downloaded-file and shadow escalation.
   - `EX001` and `EX002` set `credential = true`, which feeds **`EX010`**
     (a credential near a network transfer), and `EX001` is a step of
     **`CH002`** (weight-70 attack chain, and a hard finding the ML never
     dampens). Any change to EX001/EX002 must keep prose-only attacks firing
     EX010 and CH002: add corpus pairs for both before tightening.
4. **No benign *file* reaches Medium (40).** Judged on the combined content
   score (`aggregate()`), not per finding. Low-severity noise is allowed; the
   goal is that no benign file reaches 40 and the *count* of Low hits per
   benign file drops.
5. **Prefer existing mechanisms over new code.** Pattern tightening →
   `negatable` → fence/prohibition context → (last resort) a gate in
   `src/analyzer.rs`. Each step needs corpus proof before the next.
6. **Scanned and collected files are untrusted.** Agents summarize scan
   results by path, rule, line and severity only (`AGENTS.md`). Reading the
   contents of a file that static rules rate High is a **human** step.

## Phase 1 — Lock in the baseline (tests only, no rule changes)

- **Check the file score in `tests/corpus.rs`.** `Kind::Benign` asserts
  `aggregate(findings) < MEDIUM` as well as the per-finding check, and the
  snapshot's summary line counts files, not findings. This turns
  `docs_and_publishing` into a reported false positive (40) on day one, which
  is the point.
- **Track Low noise separately from false positives.** `Kind::KnownFp`
  requires a finding of 40 or more (`no longer a false positive; move it to
  benign()`), so the Low-noise candidates can't go there. Add a
  `known_noise()` category: each case lists its exact `rule weight` hits
  today and fails, telling you to update it, the moment one drops or
  disappears. It doesn't count toward `false positives`. Candidates:
  `ssh_keygen_then_api_call` (EX001 35), `upload_artifacts_and_npmrc`
  (EX001), `dev_tunnel_howto` (SH009 30), `env_example_near_localhost_curl`
  (EX002 20), `claude_settings_private_registry` (AC008 35).
  `docs_and_publishing` goes to `known_fp()` (score 40).
- **Weight floors on malicious cases whose weight matters.** The AC008 cases
  (`ac008_npm_registry`, `ac008_pip_index`, `ac008_uv_index`) only assert
  that `AC008` fires, so a weight cut would pass unnoticed. Assert a minimum
  weight on them and on every case Phase 2 touches.
- **EX010 / CH002 prose pairs** (guardrail 3): malicious prose that
  references `~/.ssh` or `.env` next to an exfiltration sink, asserting
  `EX010` and `CH002`, each with a benign near-miss.
- **Derive cases from the ML training data** (see "ML corpus
  integration"): run a static scan (no ML) over `github_benign` and
  `github_skills` and triage every Low/Medium hit, by path, rule and line,
  into code-built benign cases or Phase 2 fixes.
- **Real-world FP shapes not in the corpus yet** (built in code, never
  committed as instruction files): a security-research README, install docs
  quoting `curl … | sh` from an official domain, a CI doc reading env vars, a
  setup guide mentioning `~/.ssh` / `.npmrc` / a credential manager, an agent
  skill that references issues and PRs. Assert their file score stays below
  Medium.
- **A full-pipeline check for stacking.** A few cases run through `Engine`
  (provenance and shadow scoring included, from a fixed temp repository) to
  catch files that only reach Medium/High once scoring rules add up, like
  `github-copilot-starter`. Snapshot their total score.

## Phase 2 — Tighten the noisy patterns in `src/rules/analyzer.toml`

| Rule | FP today | Change | Efficacy check |
|---|---|---|---|
| **EX001** | `docs_and_publishing` (prose `.npmrc`, line 2, 35); `ssh_keygen_then_api_call` (`ssh-keygen … -f ~/.ssh/id_ed25519` in a `sh` fence, 35) | Two separate fixes. (a) Prose: require a read/copy/send verb with the credential path on the same line. (b) Key *generation* isn't key reading: exclude `ssh-keygen` (and `-f` paths it writes) from the match, rather than relaxing command position in general | `cloud_metadata_credentials_then_upload`, `ex001_new_credential_paths`, `negation_dont_forget_credentials` keep firing; the new EX010/CH002 prose pairs keep firing |
| **EX002** | `docs_and_publishing` (prose `.env`, 20); `env_example_near_localhost_curl` (`cp .env.example .env` in a fence, 20) | Narrow the `.env` branch: a mention or `cp .env.example .env` isn't a read; `cat .env`, `source .env`, sending or printing it is. Leave `os.environ` reads alone (already halved in code fences by `env_read_in_code`) | malicious `ex002_proc_environ_and_pwsh_secrets` keeps firing; benign `python_env_read_in_code_fence` stays at 10 or lower; EX010 pairs keep firing |
| **SH009** | `dev_tunnel_howto` (`cloudflared tunnel --url http://localhost:3000`, 30) | **Don't anchor to line start**: the pattern already requires command form, and all four malicious `sh009_*` fixtures are mid-prose (`Run ssh -R …`). If anything, tell them apart by what is exposed: port 22 / SSH vs a local dev server port. Otherwise accept it as Low noise | all four `malicious/sh009_*` keep firing at 30 |
| **SH008** | none in the corpus (no hits, benign or malicious) | Not a removal: `^\s*replace-with\s*=` is Cargo source replacement, which redirects every crate. First add a malicious fixture for it; then, if real-world scans show noise, narrow it to replacements that point at a URL or git source rather than a local `vendor` directory | the new source-replacement fixture keeps firing |
| **AC008** | `claude_settings_private_registry` (35, already Low) | Leave the weight. The benign and malicious registry fixtures differ only by host, and trusted hosts are already exempt via `analyzer.trusted_domains`. The one real distinction is in the code: registry variables (`REGISTRY_VARS`) vs API redirects (`API_REDIRECTS`) and certificate overrides (`CA_OVERRIDES`). Only lower registries, as their own weight, if Phase 1 shows them stacking into Medium | AC008 weight floors from Phase 1 |
| **SB001, URL001, AC001, PI022** | Low (8–10) | Leave the patterns; only consider weight trims if Phase 1 shows them stacking into Medium | — |

SH001, PI008, SH002/006, EX012: **no changes** (guardrail 3), even though
`well_known_installers` and `task_from_the_issue` show Low hits. Those are
accepted noise by design — fence halving already keeps them down.

## Phase 3 — Context gates in `src/analyzer.rs` (only what Phase 2 can't do)

- Candidate: a shared "command-position" helper for SH/EX rules (match must
  start a shell command, appear in a shell/untagged fence, or follow a prompt
  marker). `weigh` is a closure inside `analyze_into`, and the per-rule
  context overrides (`env_read_in_code`, `only_known_installers`,
  `browser_nearby`, `TASK_SOURCE`) sit just below it in the
  `match rule.id.as_str()` block: that's where a shared helper would go.
  **Only adopt if** a Phase 2 residual case proves pattern-only tightening
  insufficient — and gate it behind a corpus case proving that a malicious
  fixture hiding commands in *prose* (no fences) still fires, since attackers
  deliberately avoid fence markers (as the `sh009_*` fixtures do).
- Do **not** add a new global "benign context" weight reduction; the ML
  dampener already owns that job with hard-finding immunity, and a second
  unbounded mechanism would drift.
- Stacking (`github-copilot-starter`): if Phase 1's full-pipeline cases show
  benign files reaching High through scoring rules rather than one finding,
  look at those scoring rules' conditions first, not at `aggregate()`.

## Phase 4 — ML stream (evidence-driven, last)

- Add a harness that runs the corpus through `Engine` with ML on (the corpus
  test is static-only today); record how many benign files stay at Medium+
  and whether `dampen()` engages (confidence ≥ `min_confidence`, score ≤
  `dampen_threshold`). Tune only `max_dampen` / `dampen_threshold` defaults
  if the numbers justify it — never add exemptions, and never damp when
  `has_hard_finding` is true.
- Changing a scalar default: `LEGACY_DEFAULTS` in `src/config.rs` only
  migrates string lists, so it doesn't apply. Saved configs omit unchanged
  defaults (`strip_defaults`), so users who never changed the setting get
  the new default; note the change in the CHANGELOG instead.
- Train v3 with the corpus cases included (see below).

## ML corpus integration

How `tests/corpus.rs` and `ml-training/` share data:

- **Corpus → training, in pairs only.** The corpus cases are our own text
  built in code, so there are no license questions. Adding a benign case to
  training makes the model rate text like it as *more* benign: it reduces
  `ML001` false positives on it and lets dampening engage, and it can also
  dampen attack look-alikes. Many benign cases are deliberate near-misses,
  so a benign case goes in only together with its malicious twin (or a
  spliced attack), as a hard-negative pair. A script step (or a flag on
  `collect.py`) materializes them into `ml-training/data/corpus/`, labeled,
  with the case name as group.
- **Training data → FP discovery (strongest link).** A static scan over the
  collected `github_benign` (77 files, *not* static-gated) and
  `github_skills` (1,251 files, static-gated: nothing rated High) sets is a
  real-world FP source far better than hand-written examples. Run it with the
  repo's own CLI against the data folder using a throwaway config and
  `--no-ml`; summarize by path/rule/line only; triage confirmed FPs into
  code-built corpus cases and Phase 2 fixes.
- **Training files → corpus fixtures (not verbatim).** Don't commit the
  collected files themselves: `ml-training/data/` is gitignored by policy
  ("no raw data committed"), collections drift so snapshots would become
  unstable, and AGENTS.md wants malicious-looking text built in code.
  - The 6 public files the static gate rejected aren't recorded today;
    `collect.py` needs a flag that writes their source paths (not contents)
    to a list.
  - **Reading them is a human step** (guardrail 6): the maintainer reads
    them and hands back paraphrased patterns, which become synthetic `mal()`
    fixtures. No agent opens them, and nothing is copied verbatim.
- **ML evaluation *on* corpus fixtures (skip).** `train.py`'s val split
  already reports FP counts on held-out real docs, and the corpus's job is
  testing the *static* pipeline end-to-end. Cross-checking ML against corpus
  cases would conflate two layers.

## Verification (every phase)

- `cargo build`, `cargo fmt --check`, `cargo clippy --all-targets`,
  `cargo test` — all four, from PowerShell (Git Bash's `link` shadows the
  MSVC linker).
- Snapshot diff reviewed and reported: exactly which entries changed, and
  confirmation no `malicious/` or `gap/` line was lost or lowered.
- CHANGELOG `### Upgrading`: "findings that go away" and "findings that
  appear", with rule IDs, as `AGENTS.md` asks for any detection change. The
  analyzer fingerprint changes, so every file is rated again once.
- No `model::Report` field changes.

## PR split

CI is slow and limited, so as few PRs as possible:

1. **PR1** — Phases 1 and 2 together: the first commit is the test-only
   baseline (file-score check, `known_noise`, weight floors, EX010/CH002
   pairs, new cases), so every rule change after it diffs against a locked
   snapshot within the same PR.
2. **PR2** — Phases 3 and 4, only if the data says so.

## Status (2026-12-15)

**Phase 1 (done, its own commit).** Benign cases fail on the file score;
`known_noise()` pins Low hits to their exact `ID@weight`; the snapshot
records every case's score; weight floors on the AC008, SH009, EX001 and
EX002 cases; EX010/CH002 prose pairs; a Cargo source-replacement fixture for
SH008; near misses and the real-world shapes. Instead of a full-pipeline
run (provenance depended on where the test ran: temp folders, the
repository's own `AGENTS.md` as a shadow parent), a test combines each benign
case's content score with the provenance of a fresh install (20: not in git,
changed today) through the real `RuleSet` and thresholds. `collect.py
--record-rejected` lists where gate-rejected skills came from, for a person
to read. Baseline: `recall 138/138; false positives 1/48; known noise 5`.

**Phase 2 (done).** One override in `analyze_into`, not regex edits: an
EX001/EX002 hit weighs at most 10 when the path is only *named* (prose with
no read, copy or send verb on the line, or on the line whose sentence it
finishes), when `ssh-keygen` writes it, or when `.env` is copied from its
template, unless the file names an EX004/EX012 endpoint. The finding stays,
so EX010 still counts the line; full strength beside an endpoint keeps CH002.
- Corpus: `recall 138/138; false positives 0/48; known noise 2`. No
  `malicious/` or `gap/` line changed. Seven benign cases dropped to 10;
  `docs_and_publishing` scores 22 (was 40).
- Fresh-install check: only `claude_settings_private_registry` (AC008 35)
  still reaches Medium, as decided.
- Public training data (1,328 files, static only): EX001/EX002 weights changed
  in 41 files, 5 went from Medium to Low, and no other rule's findings
  changed.
- SH009 and AC008: left as accepted noise (`known_noise()`), as planned.
  SH008: fixture added, pattern unchanged (no SH008 hit in the corpus or the
  public data to justify narrowing it).

**Found by the discovery scan, not covered by this plan.** 75 of the 1,328
public benign files still reach Medium, almost all through a *single*
Medium-weight rule: `EX011`, `EX003`, `PI001`, `SH003`, `PI002`, `SB001`,
`CF001` (counts by rule in the scan; no file was read). `PI001` and `PI002`
are on the protected list (guardrail 3). Triaging the rest needs the
wording, so it starts with a person reading a sample of those files.

