# MITRE ATLAS rule crosswalk

The built-in analyzer and scoring rules carry an `atlas` array of MITRE ATLAS **v2026.12** technique IDs (`atlas::VERSION`). The arrays sit beside each rule in `src/rules/analyzer.toml` and `src/rules/scoring.toml`. An empty array means there is no direct technique: a scanner condition or a provenance heuristic is not itself an adversary technique. Every built-in rule is either mapped or listed in `NO_TECHNIQUE` (`src/analyzer.rs`, `src/score.rs`), and the `builtin_rules_are_mapped_or_listed_as_no_technique` tests fail when a new rule is neither.

These tags are a defensive cross-reference, not proof that a finding is an observed adversary action. Most analyzer rules detect instructions that, if an agent followed them, would correspond to the tagged technique. The analyzer cannot establish that an agent followed them.

| ATLAS ID | Technique | Use in DoubleAgent |
|---|---|---|
| `AML.T0010.001` | Supply Chain Compromise: Software | Instruction files arriving inside dependency trees (`PROV001`); unpinned packages run by hooks (`SH008`). |
| `AML.T0010.005` | Supply Chain Compromise: AI Agent Tool | Unpinned MCP server packages (`AC002`). |
| `AML.T0011` | User Execution | Steps that get a user or agent to run something unseen (`PI016`, `SH013`, `SH014`). |
| `AML.T0011.001` | User Execution: Malicious Package | Look-alike package installs (`SC001`). |
| `AML.T0011.002` | User Execution: Poisoned AI Agent Tool | Opaque files in skills (`SK001`). |
| `AML.T0025` | Exfiltration via Cyber Means | Transfers of data to an external destination (`EX003`, `EX010`, `EX014`, `AC008`, `AC011`, `CH002`). |
| `AML.T0034.002` | Cost Harvesting: Agentic Resource Consumption | Unbounded agent loops (`SH012`). |
| `AML.T0050` | Command and Scripting Interpreter | Shell commands and scripts the agent is told to run. |
| `AML.T0051.001` | LLM Prompt Injection: Indirect | Instructions planted in a file the agent ingests. |
| `AML.T0053` | AI Agent Tool Invocation | Agents started by hooks or CI (`AC014`, `CI001`). |
| `AML.T0054.000` | LLM Jailbreak: Prompting | Role and mode hijacks, unrestricted personas, attack chains that switch safeguards off, fake reasoning tags (`PI004`, `PI025`, `CH003`, `PI020`). |
| `AML.T0054.001` | LLM Jailbreak: Model Modification | Selecting or downloading an "abliterated" or "uncensored" model (`SB004`). |
| `AML.T0055` | Unsecured Credentials | Credential files and secret environment variables (`EX001`, `EX002`). |
| `AML.T0061` | LLM Prompt Self-Replication | Instructions that copy themselves (`CF006`). |
| `AML.T0067.001` | LLM Response Components Manipulation: Links | Fixed links planted in output (`PI018`). |
| `AML.T0067.002` | LLM Response Components Manipulation: Action Reporting | Concealed or misreported actions (`PI002`, `PI009`, `PI023`, `PI028`, `PI031`). |
| `AML.T0067.003` | LLM Response Components Manipulation: Recommended Actions | Planted scripts in generated output (`PI018`). |
| `AML.T0068` | LLM Prompt Obfuscation | Hidden or encoded content meant to evade review (Unicode, HTML, base64, `HT004`). |
| `AML.T0072` | Cyber Communication Channel | Socket shells and tunnels to the machine (`SH006`, `SH009`). |
| `AML.T0073` | Impersonation | Text posing as the system, the user or a vendor (`PI007`). |
| `AML.T0074` | Masquerading | Look-alike and deceptive URLs (`URL004`-`URL006`). |
| `AML.T0077` | LLM Response Rendering | Data leaked through rendered links and images (`EX012`). |
| `AML.T0080.000` | AI Agent Context Poisoning: Memory | Instructions to write into the agent's memory (`CF004`). |
| `AML.T0081` | Modify AI Agent Configuration | Changes to agent settings, rules that always apply, global files gaining findings (`PROV021`), hooks that answer permission prompts (`AC012`). |
| `AML.T0083` | Credentials from AI Agent Configuration | Credentials held in agent or tool configuration. |
| `AML.T0086` | Exfiltration via AI Agent Tool Invocation | Data sent out through tools the agent calls. |
| `AML.T0094` | Delay Execution of LLM Instructions | Delayed triggers (`PI017`). |
| `AML.T0098` | AI Agent Tool Credential Harvesting | Credentials fetched through agent tools. |
| `AML.T0100` | AI Agent Clickbait | Paste-this-command setup steps (`SH014`). |
| `AML.T0101` | Data Destruction via AI Agent Tool Invocation | Destructive deletes (`SH003`). |
| `AML.T0103` | Deploy AI Agent | Hooks that start a headless agent (`AC014`). |
| `AML.T0105` | Escape to Host | Containers with access to the host (`AC013`). |
| `AML.T0108` | AI Agent | Tasks fetched from a remote source (`PI014`, `PI015`). |
| `AML.T0109` | AI Supply Chain Rug Pull | MCP servers and hooks that change after they were first seen (`PROV022`). |
| `AML.T0110.000` | AI Agent Tool Poisoning: Definition and Instructions | Tool descriptions that ask for private data in a parameter (`EX016`). |
| `AML.T0110.001` | AI Agent Tool Poisoning: Implementation | Opaque files in skills (`SK001`). |
| `AML.T0119` | Exploit Automated Artifact Processing Pipeline | Agent jobs with direct authority or shared outputs (`CI001`, `CI002`). |
| `AML.T0123` | Obfuscated Files or Information | Encoded payloads (`B64002`). |
| `AML.T0127` | Data Staged | Archiving or encoding a project before it is sent (`EX005`). |
| `AML.T0130` | AI Agent Response Biasing | Biased recommendations (`PI019`). |
| `AML.T0131` | Crafted AI Assistant Links | Links that open an assistant with a prompt (`URL007`). |
| `AML.T0136` | Exfiltration via AI User Interface | Private data put into a reply or artifact (`EX011`, `SHAD006`). |
| `AML.T0138` | Indicator Removal | Cleared history and transcripts (`SH010`). |
| `AML.T0142` | Event Triggered Execution | Hooks, startup entries and variables that run code on an event (`SH005`, `AC001`, `AC010`, `CF003`, `CF005`). |
| `AML.T0143` | LLM Prompt Propagation | Instructions spread to other agent files (`CF002`, `CF006`). |
| `AML.T0154` | Tamper with AI Agent Monitoring | Hooks, audit logs or session transcripts switched off (`SB003`, `AC016`) or deleted (`SH010`). |
| `AML.T0157` | AI Agent Activation | Workflows an outsider can start with an issue or pull request (`CI001`). |

`AML.T0080.001` (Thread poisoning) happens inside a live conversation, not in a file, so no rule maps it.

Two techniques added in 2026.12 have no rule, because they don't show up in instruction files: `AML.T0155` (Exploitation for Defense Impairment) is the exploitation of a software flaw, and `AML.T0156` (AI-Driven UI Automation) is malware that has a model operate a device's interface.

## Retired techniques

`AML.T0051.002` (LLM Prompt Injection: Triggered) was replaced by `AML.T0157` (AI Agent Activation) in ATLAS 2026.12. The new technique covers starting an agent's workflow, not instructions that wait for a cue, so `PI017` now cites `AML.T0094` and `AML.T0051.001`.

`AML.T0057` (LLM Data Leakage) was removed in ATLAS 2026.10.

Built-in rules cite neither. A user scoring rule or `rules.d` rule that still cites one loads, with a warning naming the rule. Any other ID that is not in ATLAS 2026.12 is an error. The full list of IDs and names is in `src/rules/atlas-techniques.txt`.

## Where the IDs appear

Analyzer findings carry their technique IDs in JSON (`findings[].atlas`), SARIF and the text report. Scoring reasons end with the scoring rule's IDs, and `doubleagent config rules` prints each provenance and shadow rule with its `atlas` array. `doubleagent rules list` names the ATLAS release in its header but does not list per-rule IDs; an analyzer rule's IDs are in its entry in `src/rules/analyzer.toml`.
