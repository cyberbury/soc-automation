# SOC Automation Portfolio

Detection engineering, security automation and an AI-assisted triage agent for a
Microsoft Sentinel / Defender XDR SOC, built to be run, tested and read.

[![CI](https://github.com/cyberbury/soc-automation/actions/workflows/ci.yml/badge.svg)](../../actions)

> 🇪🇸 Versión en español: [README.es.md](README.es.md)

| Area | What is here | Where |
| --- | --- | --- |
| Detection engineering | 7 Sentinel analytics rules in KQL (identity, email, endpoint, AWS), MITRE-mapped, with triage and tuning notes | [`detections/`](detections), [`docs/detection-notes.md`](docs/detection-notes.md) |
| Threat hunting | 3 hunting queries (new sign-in country, rare processes talking to the internet, privileged role grants) | [`hunting/`](hunting) |
| Detection-as-code | Validator for rule YAML (tactics, techniques, frequencies, entity columns) and an auto-generated MITRE coverage table, enforced in CI | [`tools/detections.py`](tools/detections.py), [`docs/mitre-coverage.md`](docs/mitre-coverage.md) |
| Enrichment / SOAR | IOC extraction (defanged input), VirusTotal + AbuseIPDB lookups with caching, rate limiting and explainable verdicts | [`src/soc_toolkit/`](src/soc_toolkit) |
| Integration | The enrichment exposed as an Azure Function for Sentinel playbooks (Logic Apps) | [`integrations/azure-function/`](integrations/azure-function) |
| Agentic triage | An LLM agent that investigates an incident through read-only tools and writes an evidence-backed report, with deterministic guardrails and human approval for containment | [`src/soc_toolkit/triage/`](src/soc_toolkit/triage) |

## The agentic triage agent

The model decides what to look at next; the code decides what the model is allowed to do.

```mermaid
flowchart LR
    I[Sentinel incident] --> A{{Triage agent<br/>Claude + tool use}}
    A -- read-only tools --> T1[Sign-in logs]
    A --> T2[Mailbox audit<br/>email events<br/>URL clicks]
    A --> T3[Device process events]
    A --> T4[Threat intel enrichment]
    A --> T5[User directory profile]
    A -- submit_triage_report --> G[Deterministic guardrails]
    G --> R[Report: verdict, timeline,<br/>MITRE, actions]
    R --> H((Analyst approves<br/>containment))
```

**Guardrails that do not depend on the model behaving:**

- **Read-only tools.** The agent can search and enrich. It has no tool that disables,
  blocks or deletes anything.
- **Human in the loop.** Any recommended containment (disable, revoke, block, purge...) is
  forced to `requires_approval: true`, whatever the model wrote.
- **Grounding check.** Every entity and timestamp in the report must appear in the tool
  output the agent actually received. Anything invented is removed and flagged.
- **Prompt-injection awareness.** Tool output is wrapped as untrusted data. The demo
  phishing email hides an instruction telling AI tools to close the incident as a false
  positive; the agent reports it instead of obeying it.
- **Audit trail and limits.** Every tool call is logged into the report, and the loop
  stops after a fixed number of steps.

### Try it without an API key

The repository includes a fictional business email compromise (phishing → MFA fatigue →
hidden forwarding rule → fake bank-change email to a supplier) and a scripted model run.
Replaying it exercises the real tools, guardrails and report rendering; only the model's
decisions are pre-written.

```bash
pip install -e ".[dev]"
soc-triage INC-2026-1042 --replay samples/replays/INC-2026-1042.json
```

Output: [`docs/sample-triage-report.md`](docs/sample-triage-report.md).

### Run it with Claude

```bash
pip install -e ".[ai]"
export ANTHROPIC_API_KEY=...
soc-triage INC-2026-1042 --language Spanish --output report.md
```

## IOC enrichment

```bash
# Offline, against the sample threat intel
soc-enrich --offline samples/intel/threat_intel.json \
  "Login from 185.220.101[.]47, phish hxxps://secure-docs-share[.]com/view/88213?u=lgomez"

# Live: set VT_API_KEY and/or ABUSEIPDB_API_KEY
soc-enrich --file suspicious_email.txt --format json --cache .enrichment-cache.json
```

```
**Enrichment verdict: MALICIOUS** (2 indicators)

| Verdict | Type | Indicator | Why |
| --- | --- | --- | --- |
| 🔴 malicious | url | `https://secure-docs-share.com/view/88213?u=lgomez` | local-intel: 7/94 engines flag it malicious |
| 🔴 malicious | ipv4 | `185.220.101.47` | local-intel: 14/94 engines flag it malicious; local-intel: abuse confidence 100%; local-intel: Tor exit node |
```

Every verdict carries its reasons, so an analyst (or an LLM) can see why something was
called malicious. Private IPs are never sent to external services, and a failing provider
returns an error in the result instead of breaking the playbook.

## Detection rules

| Rule | MITRE | Data |
| --- | --- | --- |
| Password spray from a single IP (raised to High if any account then succeeds) | T1110.003 | SigninLogs |
| MFA fatigue followed by a successful sign-in | T1621, T1078.004 | SigninLogs |
| Inbox rule that forwards, deletes or hides mail | T1564.008, T1114.003 | OfficeActivity |
| Encoded PowerShell, decoded in-query and scored for download/exec primitives | T1059.001, T1027.010 | DeviceProcessEvents |
| LSASS dump via comsvcs.dll, ProcDump (incl. renamed) or Mimikatz arguments | T1003.001 | DeviceProcessEvents |
| Scheduled task from an Office/script parent or a user-writable path | T1053.005 | DeviceProcessEvents |
| AWS root account usage (High if console login without MFA) | T1078.004 | AWSCloudTrail |

Rules use the community Sentinel YAML format, with entity mappings and dynamic severity
(`alertDetailsOverride`). The KQL has been written against the documented table schemas
and checked by the validator; tune the thresholds marked in each query before enabling
them in production.

## Repository layout

```
detections/            Sentinel analytics rules (YAML + KQL), by data domain
hunting/               Hunting queries (.kql)
src/soc_toolkit/       IOC extraction, enrichment providers, verdict engine, CLI
src/soc_toolkit/triage AI triage agent: tools, LLM clients, guardrails, report
integrations/          Azure Function wrapper for Sentinel playbooks
samples/               Fictional BEC scenario: telemetry, incident, intel, scripted run
tools/                 Rule validator, coverage generator, sample data generator
tests/                 pytest suite (33 tests), run in CI with lint and rule validation
docs/                  MITRE coverage, detection notes, sample triage report
```

## Development

```bash
pip install -e ".[dev]"
ruff check .
pytest -q
python tools/detections.py validate
python tools/detections.py coverage --write   # after adding or changing a rule
```

## Roadmap

- `SentinelDatastore`: the same agent tools backed by the Log Analytics query API
  (`azure-monitor-query`) instead of the sample JSON
- Logic App ARM template for the enrichment playbook
- Evaluation set: several labelled incidents (true and false positives) to measure the
  agent's verdict accuracy, not just one demo
- More detections: OAuth consent phishing, AiTM token replay, mailbox permission changes

## About

<!-- Write this part yourself: who you are, your SOC background, what you want to work on. -->

---

All data in `samples/` is synthetic. Contoso and Fabrikam are Microsoft's fictional
example companies; IPs and domains are used for illustration only.
