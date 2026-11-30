 <div align="center">
  <img src="./assets/osak-logo-black.png" alt="OSAK — Open Security Advisory Kosh" width="320" />
</div>

<div align="center">
# OSAK : Open Security Advisory Kosh
Free hosted MCP server and REST API that tell you which infrastructure component is vulnerable and have security advisories published that affect your devices. OSAK provides you verdict, exploit status (CISA KEV), fixed version and a vendor source for every fact. 
No install, no inventory stored.
  
![Animation GIF](animation.gif)

**Give your AI agent a security advisory desk it can query.**<br>
Tell it your vendor, OS and version. Get back which advisories apply, whether they are being exploited, and the release to upgrade to, with the vendor's source on every fact.

[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)
[![Hosted MCP](https://img.shields.io/badge/MCP-hosted%20%26%20free-b32d1a)](https://osak.lab.scogo.ai/quickstart)
[![Benchmark](https://img.shields.io/badge/benchmark-94%2F94%20cases%20agree-2c6a3b)](docs/QA.md)
[![False not_affected](https://img.shields.io/badge/false%20not__affected-0-2c6a3b)](docs/QA.md)

[**Get a free key**](https://osak.lab.scogo.ai/#get-key) · [Quickstart](https://osak.lab.scogo.ai/quickstart) · [Swagger](https://osak.lab.scogo.ai/docs) · [Website](https://osak.lab.scogo.ai)

---

## Add it to your agent in one command

OSAK runs a hosted [MCP](https://modelcontextprotocol.io) server. Nothing to install, nothing to run. Request a key, add one URL, and ask in plain English.

```sh
# Claude Code
claude mcp add --transport http osak https://osak.lab.scogo.ai/mcp \
  --header "Authorization: Bearer $OSAK_API_KEY"

# Codex
codex mcp add osak --url https://osak.lab.scogo.ai/mcp \
  --bearer-token-env-var OSAK_API_KEY
```

Any client that reads `.mcp.json` works too:

```json
{
  "mcpServers": {
    "osak": {
      "type": "http",
      "url": "https://osak.lab.scogo.ai/mcp",
      "headers": { "Authorization": "Bearer ${OSAK_API_KEY}" }
    }
  }
}
```

Then ask:

> **You:** Our FortiGate runs FortiOS 7.2.4 with the REST API on. What should I patch first, and why?
>
> **Agent** *(calls `osak · check_assets`)*: Upgrade to **7.2.14**. Start with two advisories that are exploited in the wild and used by ransomware campaigns. Both can be reached over the network with no login and no user interaction.
> **CVE-2024-21762** (FG-IR-24-015) lets an attacker execute unauthorized code or commands with specially crafted requests. CISA's deadline was 2024-02-16. Fixed in 7.2.7.
> **CVE-2023-27997** (FG-IR-23-097) may allow a remote attacker to execute arbitrary code or commands. Fixed in 7.2.5.
> Sources: fortiguard.com/psirt and CISA KEV.

That answer is built from fields in the response, not from the model's memory. Every claim carries a link you can check before you act.

### The eight tools

| Tool | What your agent uses it for |
|---|---|
| `check_assets` | A verdict, the threat context and the fix for each device in your inventory |
| `resolve_inventory` | Turn raw strings such as `FortiGate-100F v7.2.4 build1396` into vendor, product and version |
| `get_advisory` | One advisory or CVE, with its sources |
| `get_fix_options` | The upgrade targets and workarounds for a version |
| `explain_verdict` | Why a device came out affected, not affected or unknown |
| `list_new_advisories` | What the vendors published since a date |
| `get_eol` | End-of-life and end-of-support dates |
| `list_supported_products` | Which vendors, operating systems and aliases are covered |

---

## Why we built this

Every network team asks the same question each time a vendor bulletin lands: **does this affect the firmware we are running, and what do we change?**

Answering it by hand means opening a vendor portal, reading an advisory written in that vendor's format, working out whether `7.2.4` falls inside "7.2.0 through 7.2.13 when the REST API is enabled", finding the fixed release for your train, and then checking whether anyone is exploiting it. Repeated for every device, every bulletin.

We built OSAK to do that lookup once, deterministically, with the receipts attached, and to make it something an AI agent can call directly.

## Why the free advisory feeds are not enough

The data is public. The answer is not in it.

| Free source | What it gives you | What is missing |
|---|---|---|
| **NVD and CVE.org** | CVE records, CVSS, weakness types | Affected versions are often free text ("5.2 and below", "7.6.0 through 7.6.5"). The fixed release is usually only in prose ("Upgrade to FortiOS version 7.6.6 or above"). Neither says whether *your* version is inside the range. |
| **Vendor PSIRT pages and feeds** | The authoritative statement from Cisco, Fortinet or Arista | Three vendors, three formats. Meant to be read by a person, one advisory at a time. |
| **CISA KEV and FIRST EPSS** | Whether a CVE is exploited, and how likely it is to be | A signal about the CVE, not about your device. It has to be joined to the advisory yourself. |
| **Community NVD / CVE MCP servers** | A CVE lookup from inside your agent | Self-hosted, and CVE-level. Ask "is my 7.2.4 affected?" and the agent still has to do the matching, from memory. |

That last gap is the one we kept hitting. In an early test an agent told us its answer was *"inferred from the titles plus my own background knowledge of these CVEs, which I did not re-verify."* A confident wrong answer about a firewall is the expensive kind, so OSAK returns the publisher's facts instead and says `unknown` when it does not have them.

## How it compares

OSAK is not a scanner and does not try to replace one. It is the advisory-matching layer, available as a free hosted service.

| | Per-device answer | Needs your scan data or credentials | Cost | Agent-ready |
|---|:---:|:---:|---|:---:|
| **OSAK** | Yes | No, you send vendor, OS and version | Free hosted key, or self-host | Hosted MCP + REST |
| Vulnerability platforms (Tenable, Qualys, Rapid7 and similar) | Yes | Yes, scanners or agents with access to the devices | Commercial licence | MCP servers expose *your* platform data |
| NVD / CVE.org / vendor portals | No, CVE or advisory level | n/a | Free | No |
| Community NVD / CVE MCP servers | No, CVE lookup | n/a | Free, self-hosted | Yes |

Use a scanner to find what you run. Use OSAK to find out what the vendors say about it, from the same agent that is doing the rest of your triage. If you already run a platform, OSAK is a quick cross-check against the vendors' own statements.

## What you get back

Each affected finding carries the facts an analyst or an agent needs to act:

- **Verdict**: `affected`, `not_affected` or `unknown`, with the reasons.
- **`attack_outcome`**: what a successful attack lets the attacker do, quoted from the CVE or CISA description.
- **Threat**: attack vector, privileges required, user interaction, confidentiality, integrity and availability impact, CWE.
- **Exploitation**: `exploited_in_wild` from CISA KEV or an explicit vendor statement, ransomware use, the KEV due date and required action, EPSS.
- **Fix**: `recommended_target` for your release train, and a per-device `upgrade_target` that covers every advisory with a published fix. `summary.affected_without_fix` counts the rest.
- **Provenance**: the source of each fact, with its URL and retrieval time.

A trimmed response for FortiOS 7.2.4:

```json
{
  "results": [{
    "asset_ref": "lab-fortigate",
    "upgrade_target": "7.2.14",
    "summary": { "affected": 127, "kev_affected": 6 },
    "findings": [{
      "advisory_id": "CVE-2024-21762",
      "url": "https://fortiguard.com/psirt/FG-IR-24-015",
      "verdict": "affected",
      "recommended_target": "7.2.7",
      "priority": { "severity": "critical", "cvss": 9.6, "kev": true },
      "threat": {
        "attack_outcome": "Allows attacker to execute unauthorized code or commands via specifically crafted requests",
        "attack_vector": "network",
        "privileges_required": "none",
        "user_interaction": "none",
        "cwes": ["CWE-787"],
        "exploited_in_wild": true,
        "ransomware": true,
        "kev_due_date": "2024-02-16"
      }
    }]
  }]
}
```

**OSAK holds no exploit code and no links to exploits**, and it does not republish vendors' advisory text. It serves structured facts and links. Short summaries come only from CVE Program descriptions and CISA KEV.

## Principles

- **`unknown` is a valid answer.** A wrong "not affected" is the costly mistake, so a verdict needs vendor evidence. When the range cannot be parsed, a required feature or model was not supplied, or the data is missing, you get `unknown` and a reason.
- **Source attribution travels with every fact.**
- **Deterministic.** The matcher is plain code over published ranges. No model decides a verdict.
- **Zero Data Retention for inventories.** Your devices are processed in memory and never stored. Account records support key management, and request metadata for quotas and abuse prevention is kept for 90 days before aggregation. See [the retention policy](docs/ZDR.md).

## Coverage and accuracy

Hosted coverage today: **Cisco** (IOS XE, IOS, NX-OS, ASA), **Fortinet** (FortiGate / FortiOS) and **Arista** (EOS). More OEMs are planned; adding one is a connector, see [ADDING_AN_OEM](docs/ADDING_AN_OEM.md).

| Source | Used for | Hosted status |
|---|---|---|
| Fortinet PSIRT (FG-IR) | Advisories, fixes, exploitation statements | Live |
| Cisco PSIRT openVuln | Advisories and fixes | Live |
| CVE List V5 (Cisco, Fortinet, Arista CNAs) | Version ranges, fixes, descriptions, CWE, CVSS | Live |
| CISA KEV | Known exploited, ransomware use, due dates | Live |
| FIRST EPSS | Exploit likelihood | Live |
| NVD | CVSS and CWE enrichment | Live |
| endoflife.date (FortiOS) | End-of-life dates | Live |
| Arista CSAF, Cisco CSAF and EoX, ASA compatibility | Vendor-native feeds | Pending terms review |

`GET /api/v1/sources` reports what has synced and when.

The release gate is a set of **94 independent-oracle cases** (Cisco 32, FortiOS 29, Arista EOS 33) taken from vendor statements, with **0 false `not_affected`** results. The gate runs in Scogo's private release repository because its fixtures carry vendor licences. [QA](docs/QA.md) describes how the oracle cases are built and scored.

**Current limits.** Hardware models are not in the catalog yet. A model such as `FortiGate-70F` is accepted with a warning, and advisories that apply only to certain hardware come back `unknown`. Some advisories have no fixed release published; the response says so.

---

## Use the API

```sh
curl -fsS https://osak.lab.scogo.ai/api/v1/match \
  -H "X-API-Key: $OSAK_API_KEY" -H 'Content-Type: application/json' \
  -d '{
        "assets": [{
          "asset_ref": "lab-fortigate",
          "vendor": "fortinet", "os": "FortiOS",
          "version": "7.2.4", "features": ["rest_api"]
        }],
        "filters": { "min_severity": "high" }
      }'
```

By default only `affected` and actionable `unknown` findings come back, sorted by risk. Use `filters` to change the verdicts, minimum severity, KEV-only, provenance detail and data-gap handling. The full contract is in [`contracts/openapi.json`](contracts/openapi.json) and the live [Swagger UI](https://osak.lab.scogo.ai/docs).

## Run it yourself

Everything is open source under Apache-2.0. The local stack uses PostgreSQL 16 and Mailpit. This repository is the public source mirror and is updated at releases, so the hosted service can be a little ahead of it.

```sh
docker compose up --build -d
docker compose exec api osak seed --dev
```

Copy the printed test key into a temporary environment variable. Mailpit is at `http://localhost:8025`, Swagger at `http://localhost:8000/docs`.

```sh
read -rs OSAK_API_KEY
export OSAK_API_KEY
curl -fsS http://localhost:8000/api/v1/health
curl -fsS http://localhost:8000/api/v1/match \
  -H "X-API-Key: $OSAK_API_KEY" -H 'Content-Type: application/json' \
  -d '{"assets":[{"asset_ref":"local-firewall","vendor":"fortinet","os":"FortiOS","version":"7.2.5"}]}'
```

A new database has no advisory evidence, so results are `unknown` until the sources sync. For the local MCP endpoint use `http://localhost:8000/mcp`. To poll one source and publish a snapshot, see [CONNECTORS](docs/CONNECTORS.md).

## Offline matching

The `osak.match` and `osak.versions` modules run without a web server or database. Download the dataset from the authenticated `GET /api/v1/datasets/latest` manifest, verify its SHA-256 digest, and match locally.

```python
import json
from pathlib import Path

from osak.core.models import Asset, MatchRequest
from osak.match import load_dataset_jsonl, match_assets

manifest = json.loads(Path("latest.json").read_text())
dataset = load_dataset_jsonl(Path(manifest["dataset_path"]), manifest["sha256"])
asset = Asset(asset_ref="edge-firewall", vendor="fortinet", os="FortiOS", version="7.2.4")
print(match_assets(dataset, MatchRequest(assets=[asset])).model_dump_json(indent=2))
```

## Administer keys

On the local stack, create an account, use the returned user ID to issue a test key, and revoke by key ID. The create command prints the secret once.

```sh
docker compose exec api osak admin users create --name "Local Operator" --organization "Lab" --email operator@example.com
docker compose exec api osak admin keys create --user-id "$user_id" --environment test
docker compose exec api osak admin usage --user-id "$user_id"
docker compose exec api osak admin keys revoke --key-id "$key_id"
```

At the public edge, send your admin API key and the Cloudflare Access service token together. Create a key with `POST /api/v1/admin/keys` and revoke the returned ID with `DELETE /api/v1/admin/keys/{id}`. Rotate your own key with `POST /api/v1/keys/rotate`. See [the operations runbook](docs/RUNBOOK.md) for deployments, backups and recovery.

## Contributing

Install Python 3.12 and [uv](https://docs.astral.sh/uv/), then run `uv sync --locked`, `uv run pytest`, `uv run ruff check` and `uv run mypy src/osak/match src/osak/versions`. Read [CONTRIBUTING](CONTRIBUTING.md), [architecture](docs/ARCHITECTURE.md) and [connector development](docs/ADDING_AN_OEM.md). Report security issues as described in [SECURITY](SECURITY.md).

The most useful contribution is a new vendor connector plus its oracle cases.

## About

*Kosh* (कोष) means treasury: a store where valuable things are kept. OSAK is one store for what each vendor has said about its own products, kept in the vendor's words with the source attached.

Scogo.AI maintains OSAK. The code is licensed under [Apache-2.0](LICENSE). Source data has separate [licenses and attribution requirements](docs/DATA_SOURCES.md). This product uses data from the NVD API but is not endorsed or certified by the NVD.
