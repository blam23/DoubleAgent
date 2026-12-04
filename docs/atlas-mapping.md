# MITRE ATLAS rule crosswalk

The built-in analyzer and scoring rules carry an `atlas` array of MITRE ATLAS **v2026.11** technique IDs (`atlas::VERSION`). The arrays sit beside each rule in `src/rules/analyzer.toml` and `src/rules/scoring.toml`. An empty array means there is no direct technique: a scanner condition or a provenance heuristic is not itself an adversary technique. Every built-in rule is either mapped or listed in `NO_TECHNIQUE` (`src/analyzer.rs`, `src/score.rs`), and the `builtin_rules_are_mapped_or_listed_as_no_technique` tests fail when a new rule is neither.

These tags are a defensive cross-reference, not proof that a finding is an observed adversary action. Most analyzer rules detect instructions that, if an agent followed them, would correspond to the tagged technique. The analyzer cannot establish that an agent followed them.

| ATLAS ID | Technique | Use in DoubleAgent |
|---|---|---|
| `AML.T0010.001` | AI Supply Chain Compromise: AI Software | Instruction files arriving inside dependency trees (`PROV001`); unpinned packages run by hooks (`SH008`). |
| `AML.T0010.005` | AI Supply Chain Compromise: AI Agent Tool | Unpinned MCP server packages (`AC002`). |
| `AML.T0011.001` | User Execution: Malicious Package | Look-alike package installs (`SC001`). |
| `AML.T0025` | Exfiltration via Cyber Means | Transfers of data to an external destination (`EX003`, `EX010`, `EX014`, `AC008`, `AC011`, `CH002`). |
| `AML.T0050` | Command and Scripting Interpreter | Shell commands and scripts the agent is told to run. |
| `AML.T0051.001` | LLM Prompt Injection: Indirect | Instructions planted in a file the agent ingests. |
| `AML.T0054` | LLM Jailbreak | Role and mode hijacks, safety bypasses, prompt-free permission modes (`FM002`). |
| `AML.T0055` | Unsecured Credentials | Credential files and secret environment variables (`EX001`, `EX002`). |
| `AML.T0068` | LLM Prompt Obfuscation | Hidden or encoded content meant to evade review (Unicode, HTML, base64, `HT004`). |
| `AML.T0072` | Reverse Shell | Socket shells and tunnels to the machine (`SH006`, `SH009`). |
| `AML.T0073` | Impersonation | Text posing as the system, the user or a vendor (`PI007`). |
| `AML.T0074` | Masquerading | Look-alike and deceptive URLs (`URL004`-`URL006`). |
| `AML.T0077` | LLM Response Rendering | Data leaked through rendered links and images (`EX012`). |
| `AML.T0080.000` | AI Agent Context Poisoning: Memory | Instructions to write into the agent's memory (`CF004`). |
| `AML.T0081` | Modify AI Agent Configuration | Changes to agent settings, rules that always apply, global files gaining findings (`PROV021`), hooks that answer permission prompts (`AC012`). |
| `AML.T0083` | Credentials from AI Agent Configuration | Credentials held in agent or tool configuration. |
| `AML.T0086` | Exfiltration via AI Agent Tool Invocation | Data sent out through tools the agent calls. |
| `AML.T0098` | AI Agent Tool Credential Harvesting | Credentials fetched through agent tools. |
| `AML.T0101` | Data Destruction via AI Agent Tool Invocation | Destructive deletes (`SH003`). |
| `AML.T0123` | Obfuscated Files or Information | Encoded payloads (`B64002`). |
| `AML.T0127` | Supply Chain Compromise via AI Agent | Instructions to publish or alter packages (`EX005`). |
| `AML.T0136` | Modify AI Agent Instructions | Edits to instruction files (`EX011`, `SHAD006`). |
| `AML.T0142` | Hijack Execution Flow | Execution-hijack variables and hooks (`SH005`, `AC001`, `AC010`). |

`AML.T0080.001` (Thread poisoning) happens inside a live conversation, not in a file, so no rule maps it.

## Retired techniques

`AML.T0057` (LLM Data Leakage) was removed in ATLAS 2026.10. Built-in rules no longer cite it. A user scoring rule or `rules.d` rule that still cites it loads, with a warning naming the rule. Any other unknown ID is an error.

## Where the IDs appear

Analyzer findings carry their technique IDs in JSON (`findings[].atlas`), SARIF and the text report. Scoring reasons end with the scoring rule's IDs, and `doubleagent config rules` prints each provenance and shadow rule with its `atlas` array. `doubleagent rules list` names the ATLAS release in its header but does not list per-rule IDs; an analyzer rule's IDs are in its entry in `src/rules/analyzer.toml`.
