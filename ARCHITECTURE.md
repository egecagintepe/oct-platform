# Architecture — OCT (Open Cyber Threat Platform)

OCT is a modular monolith in Python 3.13 backed by PostgreSQL 17 and a React/TypeScript UI (`Mocha Light` / `Obsidian Dark`).

## Network & Egress Isolation
- `sentinel_internal` (`internal: true`): Hosts `postgres`, `api`, `worker`, `scheduler`, `migrate`. Zero direct internet access.
- `sentinel_egress`: Bridges `egress-proxy` (Squid with strict HTTPS 443 domain allowlist) and `web` (unprivileged Nginx reverse proxy bound only to `127.0.0.1:18400`).

## Backend Layers (`src/sentinel/`)
- `core/`: Pure normalization, defang/refang, bounded extraction, and explainable evidence scoring. Zero DB/network imports.
- `sources/`: Adapter contracts (`plan`, `parse`) returning `RawRecord`s. Zero DB/network imports.
- `ingest/`: Hardened `aiohttp` fetch client (allowlist, no redirects, DNS-rebinding check) and batch PostgreSQL upsert pipeline with advisory locks, quality gates, and quarantine.
- `store/`: SQLAlchemy 2.x models, Alembic migrations, `bootstrap.py`, and `benchmark.py`.
- `jobs/`: `FOR UPDATE SKIP LOCKED` PostgreSQL job queue with lease expiry and monotonic fencing tokens.
- `services/`: Local lookup (exact + GiST CIDR containment + domain suffix), watchlists, investigations, allowlists, and streaming local log analyzer (`egress=0`).
- `automation/`: 10 declarative SOC templates, dry-run simulation, cooldowns, notification dedup, and payload-hash-bound approvals.
- `export/`: Fail-closed, license-aware export engine (`json`, `jsonl`, `csv` formula-safe, `txt`, `cef`, `stix2`, `wazuh_cdb`, `zeek_intel`, `suricata_iprep`, `splunk_csv`, `elastic_ndjson`) + read-only `TAXII 2.1`.
- `auth/` & `audit/`: Argon2id + server-side sessions + CSRF + RBAC (`viewer`, `analyst`, `lead`, `admin`, `service`) + hash-chained `audit_logs`.
