# OCT — Open Cyber Threat Platform (Community)

**Self-Hosted Threat Intelligence, IOC Enrichment & SOC Automation Platform**

OCT enables security teams to normalize, enrich, correlate, and operationalize indicators of compromise (IPs, CIDRs, domains, URLs, file hashes, CVEs) inside an isolated, evidence-first workspace without leaking internal sightings or logs to external services.

> [!NOTE]
> **License Status:** The open-source `LICENSE` file is pending formal release authorization and will be added before publishing to the public repository. See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) and [LICENSE_NOTICES.md](LICENSE_NOTICES.md) for third-party software and threat feed attributions.

---

## Key Capabilities

- **Zero External Data Leakage:** Internal logs, queries, and sightings never leave your environment by default (`egress=0` for log analysis and internal sightings).
- **Evidence-First Scoring:** No-hit equals `unknown`; historical research records are strictly separated from active threats; source failures never report clean.
- **License-Aware Ingestion & Export:** Per-source ingestion, storage, and redistribution policies are enforced fail-closed across API, UI, and exports.
- **Fail-Closed SOC Automation:** 10 declarative automation templates with dry-run simulation, cooldowns, notification deduplication, and payload-hash-bound human approvals. No automatic firewall blocking by default.
- **Universal Connect & Embeddability:** Quick Connect Wizard, Universal Source Builder (no arbitrary code execution), Python SDK, unified `oct` CLI, headless Docker profile, OpenAPI 3.1 spec, and STIX 2.1 / TAXII 2.1 / SIEM exports.
- **No MISP Dependency:** Pure Python 3.13 + PostgreSQL 17 + React/TypeScript architecture.

---

## Architecture

```mermaid
flowchart LR
    Analyst["SOC Analyst / API Client"] -->|HTTPS / 127.0.0.1:18400| Web["Nginx Reverse Proxy + React UI"]
    Web -->|/api/v1| API["FastAPI Backend (oct_internal)"]
    API <-->|SQLAlchemy 2 + GiST/Trigram| PG[("PostgreSQL 17")]
    Scheduler["Scheduler"] -->|FOR UPDATE SKIP LOCKED| PG
    Worker["Ingestion & Automation Worker"] <--> PG
    Worker -->|HTTPS 443 Allowlist Only| Proxy["Squid Egress Proxy (oct_egress)"]
    Proxy -->|TLS Verified / No Redirects| Feeds["Approved Threat Feeds"]
```

- **`oct_internal` (`internal: true`):** Hosts `postgres`, `api`, `worker`, `scheduler`, and `migrate` with zero direct internet route.
- **`oct_egress`:** Bridges `egress-proxy` (strict HTTPS 443 domain allowlist + DNS-rebinding protection) and `web` (unprivileged Nginx reverse proxy).

See [ARCHITECTURE.md](ARCHITECTURE.md) and [docs/learning/CALL_MAP.md](docs/learning/CALL_MAP.md) for module boundaries and execution traces.

---

## Screenshots

| Command Center (Mocha Light) | Deep IOC Lookup (Obsidian Dark) |
| :---: | :---: |
| ![Command Center](docs/screenshots/command-center-light.png) | ![Deep Lookup](docs/screenshots/lookup-dark.png) |

| Integration Hub & Quick Connect | Threat Feed Center |
| :---: | :---: |
| ![Integration Hub](docs/screenshots/integration-hub-light.png) | ![Feed Center](docs/screenshots/feed-center-dark.png) |

---

## Quick Start (Docker Compose)

### Prerequisites
- Docker & Docker Compose v2
- `make` (optional, standard `docker compose` commands work directly)

### 1. Configure Environment
```bash
cp .env.example .env
# Edit .env and set strong values for:
#   SENTINEL_DB_PASSWORD
#   SENTINEL_SESSION_SECRET
#   SENTINEL_BOOTSTRAP_TOKEN
```

### 2. Start the Stack
```bash
docker compose -f deploy/compose/docker-compose.yml --env-file .env up -d --build
```
The web UI and API are served locally at `http://127.0.0.1:18400`.

### 3. Headless Profile (API + Worker Only)
```bash
docker compose -p oct_headless -f integration-kit/headless/docker-compose.headless.yml --env-file .env up -d --build
```

See [QUICKSTART.md](QUICKSTART.md) for Windows/WSL2 details, initial admin bootstrap, and feed sync instructions.

---

## SDK, CLI & Integrations

- **CLI:** `oct normalize | lookup | bulk | export | sync` ([src/sentinel/cli.py](src/sentinel/cli.py))
- **Python SDK:** [integration-kit/python-sdk/oct_sdk.py](integration-kit/python-sdk/oct_sdk.py) and [sample_client_app.py](integration-kit/python-sdk/sample_client_app.py)
- **OpenAPI & Postman:** [openapi.json](integration-kit/openapi/openapi.json), [OCT_V1_Collection.json](integration-kit/postman/OCT_V1_Collection.json)
- **Multi-Language Examples:** cURL, PowerShell, JavaScript (`fetch`), C#, and Custom Adapter in [integration-kit/examples/](integration-kit/examples/)
- **Guides:** [INTEGRATION_GUIDE.md](INTEGRATION_GUIDE.md), [QUICK_CONNECT.md](QUICK_CONNECT.md), [SUPPORTED_INTEGRATIONS.md](SUPPORTED_INTEGRATIONS.md), [CONNECTOR_DEVELOPMENT.md](CONNECTOR_DEVELOPMENT.md), [integration-kit/INTEGRATE_IN_5_MINUTES.md](integration-kit/INTEGRATE_IN_5_MINUTES.md), [integration-kit/EMBEDDING_GUIDE.md](integration-kit/EMBEDDING_GUIDE.md)

---

## Documentation & Governance

- [SECURITY.md](SECURITY.md) — Threat model, network isolation, and vulnerability disclosure
- [CONTRIBUTING.md](CONTRIBUTING.md) — Development setup, testing, and Conventional Commits
- [CHANGELOG.md](CHANGELOG.md) — Release history
- [ROADMAP.md](ROADMAP.md) — Planned milestones
- [MAINTENANCE.md](MAINTENANCE.md) & [UPGRADE_ROLLBACK.md](UPGRADE_ROLLBACK.md) — Operations and rollback procedures
- [BACKUP_RESTORE.md](BACKUP_RESTORE.md) — PostgreSQL backup and recovery verification
- [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) — Dependency and threat intelligence feed licenses

---
*Author & Maintainer: Ege Çağın Tepe*
