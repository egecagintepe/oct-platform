<p align="center">
  <img src="docs/assets/oct-logo.svg" alt="OCT Logo" width="72" height="72" />
</p>

<h1 align="center">OCT — Open Cyber Threat Platform</h1>

<p align="center">
  <strong>Self-Hosted Threat Intelligence, IOC Enrichment &amp; Fail-Closed SOC Automation</strong>
</p>

<p align="center">
  <a href="https://github.com/egecagintepe/oct-platform/actions/workflows/ci.yml"><img src="https://github.com/egecagintepe/oct-platform/actions/workflows/ci.yml/badge.svg" alt="OCT CI" /></a>
  <a href="https://github.com/egecagintepe/oct-platform/actions/workflows/security.yml"><img src="https://github.com/egecagintepe/oct-platform/actions/workflows/security.yml/badge.svg" alt="Security &amp; SBOM" /></a>
  <a href="https://github.com/egecagintepe/oct-platform/releases/tag/v1.1.0"><img src="https://img.shields.io/badge/release-v1.1.0-blue" alt="Release v1.1.0" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue" alt="License Apache-2.0" /></a>
</p>

OCT normalizes, enriches, and correlates indicators of compromise inside an isolated PostgreSQL 17 + FastAPI + React/TypeScript workspace without leaking internal sightings, queries, or logs to external services.

> **Licensing:** OCT Community Edition source code is licensed under the [Apache License 2.0](LICENSE). Third-party software dependencies and external threat intelligence datasets retain their respective upstream licenses and terms of use; see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) and [LICENSE_NOTICES.md](LICENSE_NOTICES.md). OCT does not claim ownership over third-party threat intelligence datasets.

---

## Architecture

```mermaid
flowchart LR
    Analyst["SOC Analyst / API Client"] -->|127.0.0.1:18400| Web["Nginx Reverse Proxy + React UI"]
    Web -->|/api/v1| API["FastAPI Backend (oct_internal)"]
    API <-->|SQLAlchemy 2 + GiST/Trigram| PG[("PostgreSQL 17")]
    Scheduler["Scheduler"] -->|FOR UPDATE SKIP LOCKED| PG
    Worker["Ingestion & Automation Worker"] <--> PG
    Worker -->|HTTPS 443 Allowlist Only| Proxy["Squid Egress Proxy (oct_egress)"]
    Proxy -->|TLS Verified / No Redirects| Feeds["Approved Threat Feeds"]
```

- **`oct_internal` (`internal: true`):** Hosts `postgres`, `api`, `worker`, `scheduler`, and `migrate` with zero direct internet access.
- **`oct_egress`:** Bridges `egress-proxy` (strict HTTPS 443 allowlist + DNS-rebinding protection) and `web` (unprivileged Nginx reverse proxy).

---

## Screenshots (Mocha Light & Obsidian Dark)

| Command Center (Mocha Light) | Deep IOC Lookup (Obsidian Dark) |
| :---: | :---: |
| ![Command Center](docs/screenshots/command-center-light.png) | ![Deep Lookup](docs/screenshots/lookup-dark.png) |

| Integration Hub (Mocha Light) | Threat Feed Center (Obsidian Dark) |
| :---: | :---: |
| ![Integration Hub](docs/screenshots/integration-hub-light.png) | ![Feed Center](docs/screenshots/feed-center-dark.png) |

---

## Quick Start

### Option A: Docker Compose (Recommended)
```bash
cp .env.example .env
# Set strong values for SENTINEL_DB_PASSWORD, SENTINEL_SESSION_SECRET, SENTINEL_BOOTSTRAP_TOKEN
docker compose -p oct_prod -f deploy/compose/docker-compose.yml --env-file .env up -d --build
curl -fsS http://127.0.0.1:18400/api/v1/healthz
curl -fsS http://127.0.0.1:18400/api/v1/readyz
```
The `migrate` service runs `alembic upgrade head` and `python -m sentinel.store.bootstrap`, creating the initial `admin` user with `SENTINEL_BOOTSTRAP_TOKEN` as its initial password (default `admin/admin` is rejected with `401`).

### Option B: Native Windows (Development / Evaluation Only)
```powershell
uv sync --frozen --no-dev
cd web; npm ci; npm run build; cd ..
$env:PYTHONPATH = "$PWD\src"
.\.venv\Scripts\alembic.exe upgrade head
.\.venv\Scripts\python.exe -m sentinel.store.bootstrap
.\.venv\Scripts\uvicorn.exe sentinel.api.app:create_app --factory --host 127.0.0.1 --port 18401
```
> **Security Note:** Native Windows execution does not enforce Docker `internal: true` network isolation or Squid `egress-proxy` controls. Use Docker Compose for production or pilot deployments.

---

## Supported IOC Types & Source Policy

- **Observable Types:** `ipv4`, `ipv6`, `cidr` (v4/v6), `asn`, `domain`, `url`, `md5`, `sha1`, `sha256`, plus CVE context (`KEV`/`EPSS`).
- **Evidence-First Semantics:** No-hit returns `no_data` / `unknown` (never "clean"); historical research records (`eset_malware_ioc`) are separated from active threats; context-only feeds (`tor_exit_nodes`, `cloud_ip_ranges`, `cisa_kev`, `first_epss`, `mitre_attack`) never classify an IOC as malicious.
- **Fail-Closed Licensing:** Approved feeds (`cert_pl_domains`, `spamhaus_drop`, `spamhaus_drop_v6`, `spamhaus_asn_drop`, `et_compromised_ips` internal-only, `feodo_tracker` CC0, etc.) are enabled; restricted/non-commercial/retired feeds (`threatfox`, `urlhaus`, `malwarebazaar`, `sgb_usom`, `openphish_community`, `sans_dshield`, `sslbl`) remain disabled by default. See [docs/sources/SOURCE_CATALOG.md](docs/sources/SOURCE_CATALOG.md).

---

## API, CLI & Python SDK

- **Scoped Service Tokens:** `POST /api/v1/service-tokens` returns a one-time `token_once` (`snt_...`). Tokens enforce **deny-by-default** scopes (`lookup:read`, `export:read`, `sightings:write`, `sources:sync`).
- **REST API:**
  ```bash
  curl -s -X POST http://127.0.0.1:18400/api/v1/lookup \
    -H "Authorization: Bearer $OCT_TOKEN" -H "Content-Type: application/json" \
    -d '{"query":"1.10.16.42"}'
  ```
- **CLI (`oct`):**
  ```bash
  oct normalize "hxxps://evil[.]example[.]com/payload"
  oct lookup 1.10.16.42
  oct bulk 1.10.16.42 8.8.8.8
  oct export --format cef --limit 100
  ```
- **Python SDK:** Lightweight stdlib client in [API_INTEGRATION.md](API_INTEGRATION.md) (`OctClient`).

---

## Measured Performance (Local Docker Compose)

Measured on local Docker Compose (`4` uvicorn API workers, PostgreSQL 17, `156,257` observables, `156,275` evidence rows):
- **Concurrent HTTP `POST /api/v1/lookup` (`n=50`, `concurrency=10`):** `0` errors, `204.2 rps`, `p50 = 31.43 ms`, `p95 = 69.74 ms`, `p99 = 95.46 ms`, peak `24` active PostgreSQL connections (`max_connections = 100`).

---

## Integration Support Matrix

| Category | Status | Details |
| :--- | :--- | :--- |
| **Wazuh, Splunk, Elastic, Suricata, Zeek, n8n, STIX 2.1, TAXII 2.1 (read-only), CSV, JSON, Webhook** | `LOCAL_TESTED` | Export endpoints & HMAC webhook verified locally |
| **Shuffle, Tines, Generic REST** | `IMPLEMENTED` | Policy-validated REST/webhook templates |
| **Microsoft Sentinel, QRadar, Graylog, FortiGate, Palo Alto, Defender, CrowdStrike, Cortex XSOAR, TheHive, Jenkins, Teams, SMTP** | `CONFIG_REQUIRED` | Config templates only; require operator credentials & target validation |
| **Universal Source Builder (`CustomSourceDef`)** | `PARTIAL` | Schema & preview implemented; background scheduler sync not wired yet |
| **SFTP** | `NOT_SUPPORTED` | Not supported in v1.1 |

---

## Security Model & Automated Maintenance

- **Security:** Argon2id passwords, server-side `HttpOnly` sessions + CSRF (`hmac.compare_digest`), brute-force lockout, SSRF/DNS-rebinding guards, `allow_redirects=False`, CSV formula neutralization, hash-chained `audit_logs`, zero external telemetry, and isolated `InternalSighting` storage. See [SECURITY.md](SECURITY.md).
- **Maintenance:** Renovate (`renovate.json`), fail-closed `scripts/maintenance_pipeline.py` (`pip-audit`, `npm audit`, CycloneDX SBOM, Ed25519 signing/tamper check, `pytest`), persisted `maintenance_records`, GitHub Actions CI ([ci.yml](.github/workflows/ci.yml)), and security workflows ([security.yml](.github/workflows/security.yml)).

---

## Project Structure

```text
oct-platform/
├── .github/                 # CI, security scans, issue & PR templates
├── deploy/                  # Dockerfiles, docker-compose.yml, Squid & Nginx configs
├── docs/                    # ADRs, source catalog, design docs, screenshots, logo
├── migrations/              # Alembic migrations (0001 - 0004)
├── scripts/                 # Maintenance pipeline, SBOM, signing, recovery tools
├── src/sentinel/            # FastAPI API, core normalizer/scoring, ingest, jobs, exports, CLI
├── tests/                   # Unit, property, security, integration, and E2E tests
└── web/                     # React 19 + TypeScript + Vite UI (Mocha Light / Obsidian Dark)
```

---

## Governance & Documentation

- [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) • [CONTRIBUTING.md](CONTRIBUTING.md) • [SECURITY.md](SECURITY.md) • [CHANGELOG.md](CHANGELOG.md) • [ROADMAP.md](ROADMAP.md) • [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)
- [QUICKSTART.md](QUICKSTART.md) • [DEPLOYMENT.md](DEPLOYMENT.md) • [API_INTEGRATION.md](API_INTEGRATION.md) • [MAINTENANCE.md](MAINTENANCE.md) • [BACKUP_RESTORE.md](BACKUP_RESTORE.md) • [ARCHITECTURE.md](ARCHITECTURE.md)

---
*Author & Maintainer: Ege Çağın Tepe*
