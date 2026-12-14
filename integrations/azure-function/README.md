# Enrichment as an Azure Function (for Sentinel playbooks)

This folder wraps `soc_toolkit` enrichment in an HTTP-triggered Azure Function so a
Microsoft Sentinel playbook (Logic App) can call it during an incident.

```mermaid
sequenceDiagram
    participant S as Sentinel incident
    participant AR as Automation rule
    participant LA as Logic App playbook
    participant F as Azure Function /api/enrich
    participant TI as VirusTotal / AbuseIPDB
    S->>AR: incident created
    AR->>LA: run playbook
    LA->>LA: Entities - Get IPs / URLs / FileHashes
    LA->>F: POST {"indicators": [...]}
    F->>TI: lookups (cached, rate limited)
    F-->>LA: verdicts + Markdown table
    LA->>S: Add comment to incident (Markdown)
    LA->>S: If malicious: add tag "TI-confirmed"
```

The playbook only reads and comments. It never closes, contains or changes severity on
its own: that stays with the analyst.

## API

`POST /api/enrich` with a function key (`x-functions-key` header).

| Body | Meaning |
| --- | --- |
| `{"text": "free text with IOCs"}` | IOCs are extracted (defanged is fine) |
| `{"indicators": ["1.2.3.4", "evil.com"]}` | Explicit list |

Response: `overall_verdict`, `indicators[]` (verdict and reasons for each), and `markdown`.
Errors: `400` bad body, `413` more than 50 indicators.

## Run locally

```bash
# from this folder
cp -r ../../src/soc_toolkit .              # the function needs the package next to it
cp local.settings.example.json local.settings.json
# set OFFLINE_INTEL_PATH to ../../samples/intel/threat_intel.json to try it without API keys
func start
curl -X POST localhost:7071/api/enrich -d '{"text":"beacon to 185.220.101[.]47"}'
```

## Deploy

```bash
cp -r ../../src/soc_toolkit .
func azure functionapp publish <your-function-app>
```

In production, keep `VT_API_KEY` and `ABUSEIPDB_API_KEY` in Key Vault and reference them
from app settings (`@Microsoft.KeyVault(SecretUri=...)`), and give the Logic App a
managed identity rather than a shared function key where possible.

## Tested

`handler.py` holds all the logic and is covered by `tests/test_azure_function_handler.py`.
`function_app.py` is a thin wrapper; it was smoke-tested locally with the
`azure-functions` package, not deployed to a live subscription.
