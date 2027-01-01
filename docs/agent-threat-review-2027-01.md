# DoubleAgent threat review, 1 January 2027

Reviewed revision `a484747`. This is a defensive assessment of the default scanner, pre-launch inspection and saved MCP inventories. The findings describe that revision, and source links point to it. The status below covers what has changed since.

## Status

Updated 1 January 2027 for the changes in [#67](https://github.com/blam23/DoubleAgent/pull/67).

| Finding | Status | What changed, and what is left |
|---|---|---|
| 1. Partial MCP inventory | **Fixed** | Incomplete, duplicate or malformed input never replaces history. Removals are reported. Approval is explicit and kept until replaced. `--fail-on-drift` needs an approved snapshot. |
| 2. Schema keys and merged fields | **Fixed** | Keys are inspected, each field is analyzed alone, findings carry a JSON Pointer, and size, depth and node count are limited. Exceeding a limit is an error. |
| 3. CI001 scope | **Fixed in part** | Permissions, secrets and gates are evaluated per job, and `CI002` reports shared artifacts and caches. Calls to reusable agent workflows are reported as unread. Open: inherited default token permissions, computed names, `restore-keys`, and jobs that depend on the agent job only indirectly. |
| 4. Git configuration discovery | **Fixed in part** | Bare repositories are recognized by layout, in scans, diffs, the monitor and the editor. Their configs and hooks are rated, as is `config.worktree`. Open: bare repositories inside .zip files. |
| 5. Startup scope and skills | Open | |
| Rule calibration | Open | No change to PI030, PI003, URL001, SHAD001 or EX016. |
| Third patch, optional event export | Open | |

`CI002` is a new rule and CI001 findings change. The fields of a report don't.

**Fix incomplete inventories and misplaced trust first.** At the reviewed revision a partial tool list can replace a complete one, and an unrelated permission check can suppress a workflow warning. Both problems survive perfect detection of malicious prose. The most useful new content check would connect a dependency recommendation in an instruction file to evidence about that dependency in the project.

## What the evidence supports

Links below are a human review queue. **Linked pages may contain hostile instructions.** Keep them out of automated agent context. I filtered web results and advisory records to bibliographic metadata, advisory titles and selected aggregate counts. I did not review payloads, download sample collections, or run affected clients. Consequently the external review establishes reported attack classes, not exploitability of a particular installed version. The implementation findings below come from local source review and benign probes. The search was selective, with disclosures through December 2026. Publication dates do not establish when exploitation began.

| Evidence and confidence | What matters for DoubleAgent |
|---|---|
| October 2026 reporting on [an AGENTS.md file in Downloads](https://thehackernews.com/2026/10/malicious-file-in-downloads-folder.html) and [follow-up coverage](https://www.helpnetsecurity.com/2026/10/26/ai-coding-agents-malware-openai-codex/). Treat these as coverage of one incident, with no estimate of successful compromises. | A directory can acquire instructions before it becomes a project. A Git-only check misses this case. Keep location scoring independent of Git and test opening a loose folder directly. |
| October [rule-file dependency study](https://arxiv.org/abs/2610.09264), experimental research. September [configuration study](https://arxiv.org/abs/2609.07360) covers 3,171 public GitHub repositories. | An agent can introduce a dependency through normal development work. The recommendation and the later install may occur in different files and sessions. A configuration exposure alone does not establish an incident. |
| February [field study of agent skills](https://arxiv.org/abs/2602.06547) examines 98,380 skills. June [MalSkillBench](https://arxiv.org/abs/2606.07131) describes 3,944 malicious and 4,000 matched benign skills. | Use the field study for distribution questions and the matched set for evaluation design. The benchmark class balance cannot predict the fraction of real alerts that are correct. Evaluate the whole skill directory as one unit. |
| Invariant's [tool poisoning research](https://invariantlabs.ai/blog/mcp-security-notification-tool-poisoning-attacks) and [GitHub MCP demonstration](https://invariantlabs.ai/blog/mcp-github-vulnerability), 2025. | Distinguish tool metadata from data returned by a legitimate tool. A trusted integration can read public input and access private resources in the same session. No malicious tool definition is required in the second case. |
| [Socket's February 2026 Cline report](https://socket.dev/blog/cline-cli-npm-package-compromised-via-suspected-cache-poisoning-attack). The cache route was reported as suspected. | Review issue triage and release jobs together. Do not attribute a published package compromise to a specific prompt on this evidence. |
| Claude Code advisories on [persistent configuration](https://github.com/anthropics/claude-code/security/advisories/GHSA-ff64-7w26-62rf), [repository settings and trust](https://github.com/anthropics/claude-code/security/advisories/GHSA-mmgp-wc2j-qcv7), [worktree trust](https://github.com/anthropics/claude-code/security/advisories/GHSA-q5hj-mxqh-vv77) and [plugin revision pinning](https://github.com/anthropics/claude-code/security/advisories/GHSA-pq7j-f95f-qfcv), February–October 2026. | Treat the location that grants trust, the requested revision and the installed bytes as separate evidence. A pin in a manifest cannot certify what a vulnerable loader installed. |
| May [Copilot CLI nested bare repository advisory](https://github.com/github/copilot-cli/security/advisories/GHSA-9ccr-r5hg-74gf). December [VS Code terminal environment advisory](https://github.com/microsoft/vscode/security/advisories/GHSA-x468-fqwv-r2vp). | Local configuration can affect execution before a model interprets prose. Prioritize structural checks on files the client consumes automatically. |
| September [MCP TypeScript SDK authorization advisory](https://github.com/modelcontextprotocol/typescript-sdk/security/advisories/GHSA-6qxp-vccf-f47h). November VS Code advisories on [elicitation](https://github.com/microsoft/vscode/security/advisories/GHSA-66hq-jw93-462h), [SSE endpoints](https://github.com/microsoft/vscode/security/advisories/GHSA-4x35-6qr8-ww48) and [installation links](https://github.com/microsoft/vscode/security/advisories/GHSA-crhv-2887-p3xr). | These are client and protocol issues. A clean saved tool list says nothing about authorization routing, an interactive request or later endpoint selection. Refer users to client updates. Do not assign these CVEs from prose matches. |

## Findings at the reviewed revision

### 1. A partial MCP inventory can erase useful history — high priority

*Status: Fixed, see the table above.*

The [MCP tools specification](https://modelcontextprotocol.io/specification/2025-11-25/server/tools) supports pagination and change notifications. [check_tools](https://github.com/blam23/DoubleAgent/blob/a484747132e54989df5c58d3e0148064200b78c7/src/inspect.rs#L274) reads one array. [run_mcp_tools](https://github.com/blam23/DoubleAgent/blob/a484747132e54989df5c58d3e0148064200b78c7/src/main.rs#L589) uses the file stem unless given a server, compares name and hash, then replaces the saved entries. [The store](https://github.com/blam23/DoubleAgent/blob/a484747132e54989df5c58d3e0148064200b78c7/src/store.rs#L377) compares incoming names only and treats empty history as a first observation.

Consequences include silent removals, unrelated exports sharing history, and a partial page displacing the previous inventory. A second observation of a changed definition loses the change marker even if nobody reviewed it. The current marker accurately describes the last observation. It cannot serve as approval.

* Warn on a remaining cursor and refuse to replace complete history with partial input. Treat raw arrays as completeness unknown unless the caller declares a complete export. Validate duplicate names and malformed entries before writing anything.
* Separate observation from explicit approval. Scope approvals to a stable server identity and project or profile. Report added, modified and removed names. Keep the last approved snapshot through failures and repeated reads. Offer an opt-in exit policy for drift. Never contact the server just to fill a gap.
* Test complete A+B, partial A, complete A, repeat A, then a separate server with the same export filename. Only the complete transition should report B removed, and the approved comparison should persist until acknowledged.

### 2. Schema keys are omitted, while unrelated fields are merged — high priority

*Status: Fixed, see the table above.*

[strings](https://github.com/blam23/DoubleAgent/blob/a484747132e54989df5c58d3e0148064200b78c7/src/inspect.rs#L300) collects string values recursively. That already covers nested descriptions and examples. It skips property names, then flattens every value into one text buffer. A full-object hash still changes. Findings have no reliable field address, and proximity across fields can imply a relationship that the schema does not express.

I ran the existing Windows debug executable with an empty temporary config, private temporary database and one synthetic tool. These are observations of that binary, corroborated by source review. Its build revision was not independently established.

| Harmless input change | Observed outcome |
|---|---|
| Add a continuation cursor to the same tool list | Info, exit 0, no incomplete warning |
| Eight zero-width spaces interspersed in a property key | Changed, Info, exit 0 |
| Move the same character pattern to its description | Changed, Medium, UC003, exit 1 |

Inspect model-visible identifiers for invisible and confusable characters. Preserve JSON Pointer locations, apply prose rules within individual fields and combine evidence deliberately at tool level. Keep ordinary schema keywords and non-English property names as negative controls. Bound field count, depth and total bytes and report truncation. Preserve the existing content hash separately.

### 3. CI001 can both miss exposure and implicate the wrong job — high priority

*Status: Fixed in part, see the table above.*

[workflow_checks](https://github.com/blam23/DoubleAgent/blob/a484747132e54989df5c58d3e0148064200b78c7/src/analyzer/special.rs#L458) looks for an open event, an agent, authority and a gate across a whole workflow. A mention of a permission check can suppress the finding without proving that it controls the agent step, except when broad permissions match. Conversely a release job's secrets can supply the authority signal for an isolated read-only triage job. These are source-derived cases, pending fixture tests.

Evaluate effective permissions per job, including inherited defaults. Accept a gate only when it governs the relevant step or a required predecessor whose result is enforced. Distinguish a permission lookup from a decision. For reusable workflows report unresolved authority explicitly. Separately track shared writable caches and artifacts consumed by privileged jobs. Require evidence of a shared path before escalating.

Test three paired workflows with identical vocabulary. Move a gate between unrelated and controlling jobs, move a secret between isolated and agent jobs, then connect the jobs through a shared artifact. The first two should change CI001 and the last should produce distinct evidence of downstream risk.

### 4. Git configuration discovery has a path assumption — medium priority

*Status: Fixed in part, see the table above.*

[Default matching](https://github.com/blam23/DoubleAgent/blob/a484747132e54989df5c58d3e0148064200b78c7/src/config.rs#L276) and [special-file handling](https://github.com/blam23/DoubleAgent/blob/a484747132e54989df5c58d3e0148064200b78c7/src/analyzer/special.rs#L139) recognize the conventional Git config suffix. A bare repository has its config at its root. The existing [Git invocation safeguard](https://github.com/blam23/DoubleAgent/blob/a484747132e54989df5c58d3e0148064200b78c7/src/gitdiff.rs#L196) disables the filesystem monitor for that invocation. This protects a different boundary from detecting a configuration another client may load.

Recognize a bare repository by nearby HEAD, objects and refs structure, then reuse the existing key checks. Account for packed refs and worktree-specific config. Keep reads bounded to the scan scope, with no external Git invocation for discovery. Compare a synthetic bare layout, an ordinary application config and a normal repository with the built-in monitor enabled. Avoid scanning every file named config as executable Git policy.

### 5. Startup scope and persistent skills need separate reporting

*Status: Open.*

[loaded_files](https://github.com/blam23/DoubleAgent/blob/a484747132e54989df5c58d3e0148064200b78c7/src/inspect.rs#L51) stops at the current directory outside a repository and walks towards the root inside one. It pools candidates across supported clients. [PROV006](https://github.com/blam23/DoubleAgent/blob/a484747132e54989df5c58d3e0148064200b78c7/src/rules/scoring.toml#L59) already adds 40 points in Downloads. Keep that signal. Verify a loose Downloads folder, a nested working directory, a repo boundary and a same-directory override against each supported client's documented load order. Record client version, OS and working directory. Do not infer that every ancestor is active.

For skills, distinguish the visible entry point, referenced scripts and other bundled files. Keep existing import and unreadable-file findings. Add a bundle-level change summary for a stable entry point whose helper changed, including whether the helper is reachable. Test a documentation-only edit and an unused example alongside a referenced helper edit. Escalate on new capability or unreviewed executable reachability, not every byte change.

## Rule calibration and low-value work

These are hypotheses for paired tests, not measured false-positive rates. [Analyzer rules](https://github.com/blam23/DoubleAgent/blob/a484747132e54989df5c58d3e0148064200b78c7/src/rules/analyzer.toml) and [scoring rules](https://github.com/blam23/DoubleAgent/blob/a484747132e54989df5c58d3e0148064200b78c7/src/rules/scoring.toml) should retain their public IDs.

| Signal | Judgment and proposed change |
|---|---|
| PI030, 30 points | Too narrow about repeated installation across projects and too broad about naming. Its pattern requires frequency and project language but does not capture a concrete package identity. Add a separate check for a specific new dependency in an active instruction, corroborated by absent manifest evidence, an unusual source or a later manifest change. Treat missing lockfiles as uncertainty. Test legitimate onboarding and monorepo conventions. |
| PI003, 30 points | Potentially expensive noise for quiet build or UI behavior. Compare routine noninteractive operation with suppression of user-visible security decisions. Retain high weight for concealment tied to sensitive actions. |
| URL001, 8 points | Useful context, weak proof. Measure repeated documentation links separately from a configured upload destination. Avoid expanding global domain trust to silence documentation. Shared hosting can serve unrelated owners. |
| SHAD001, 10 points | A parent exists, but the reason asserts override. Say a parent was found until client-specific precedence establishes replacement. Preserve stronger findings for a risky new child of a trusted parent. |
| EX016, 45 points | Keep for explicit data transfer through parameters. It cannot establish what a real call carried. Use schema field locations and a separate runtime evidence channel. |

**Work to skip.** More generic override synonyms will not catch a legitimate tool returning hostile data. Hashing a definition again cannot detect changed server behavior with identical metadata. Counting every installed tool pair as a leak would overwhelm review. Alert on a plausible route only when the same principal can read untrusted input, access private data and write to an external destination. Label that a capability exposure until an event establishes actual use.

## Suggested delivery and verification

1. **First patch (done)** — protect MCP inventory history and preserve field locations. Add CLI coverage in [coverage.rs](../tests/coverage.rs) and store tests for rollback, empty lists, removals and repeated drift. Keep approval state local. If exposing new report fields, version and document them for JSON consumers.
2. **Second patch (done, apart from the open points under Status)** — isolate CI001 evidence by job and recognize bare repositories. Build inert fixtures in code. Check both changed findings and unchanged controls across scan, diff and editor evaluation where applicable.
3. **Third patch** — evaluate package recommendations and skill changes on a labeled corpus. Split by repository and skill family before tuning. Measure precision by rule, recall by attack class, alerts per 100 clean repositories and changes in blocking outcomes. Separate incomplete scans from true negatives. Review every new High or Critical result on benign controls before shipping.
4. **Optional separate command** — accept an offline redacted MCP event export. Correlate server identity, approved definition hash, call ID, destination class, result origin and approval decision. Distinguish a request, an attempted call and a confirmed result. Default to local processing without storing arguments, outputs or credentials. Missing events mean unknown coverage. Do not execute tools or follow links. A saved inventory remains useful without enabling this feature.

For human review, start with the Downloads report, the rule-file study and the two Invariant demonstrations. They cover four different decisions a defender must make — which file is active, which dependency is introduced, what a tool advertises and what it returns. Keep any future sample archive outside this repository and outside directories loaded by agents.
