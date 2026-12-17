# Changelog

All notable changes to **OCT (Open Cyber Threat Platform)** are documented in this file.

## [1.1.0] — 2026-12-17

### Security & Reliability
- **ServiceToken Scope Enforcement:** Deny-by-default scope enforcement in `src/sentinel/auth/session.py` (`lookup:read`, `export:read`, `sightings:write`, `sources:sync`).
- **Fail-Closed Maintenance Gate:** `scripts/maintenance_pipeline.py` enforces exit codes and outputs of `pytest`, `pip-audit`, `npm audit`, CycloneDX SBOM, and Ed25519 signature verification; persists state to PostgreSQL `maintenance_records` (`0004_maintenance_state`).
- **Connector & Source Honesty:** Separated egress-policy/DNS validation from live TLS/HTTP checks (`tls_verified=false` unless handshake runs); labeled `CustomSourceDef` scheduler sync as `PARTIAL`.
- **Resilience & Performance:** Single-`JOIN` auth queries, bounded SQLAlchemy pool (`pool_size=10, max_overflow=10` for PostgreSQL `max_connections=100`), Docker DNS `resolver 127.0.0.11` in Nginx, exponential backoff + jitter with `429 Retry-After` in `http_client.py`.
- **Interoperability:** Added `cortex_xsoar`, `shuffle`, `tines`, `thehive` catalog templates, `txt` and `cef` exports, `splunk_csv` formula neutralization, and `CODE_OF_CONDUCT.md` / `BACKUP_RESTORE.md`.

## [1.0.0] — 2026-12-15

### Added
- **Core IOC Engine:** Pure normalization, defang/refang, bounded extraction, and explainable evidence-first scoring (`src/sentinel/core/`).
- **PostgreSQL 17 Storage & Job Queue:** SQLAlchemy 2.x schema, Alembic migrations (`0001`–`0003`), GiST CIDR containment & trigram indexes, `FOR UPDATE SKIP LOCKED` job queue with fencing tokens.
- **Feed Ingestion & Intelligence:** Hardened `aiohttp` client with allowlist, DNS-rebinding protection, quality gates, and adapters for approved public/research feeds (CERT Polska Warning List, Spamhaus DROP, ESET malware-ioc, abuse.ch Feodo Tracker, CISA KEV, FIRST EPSS, MITRE ATT&CK).
- **Workspace UI:** React 19 + TypeScript workspace with `Mocha Light` and `Obsidian Dark` themes, Command Center, Deep Lookup, Explorer, Smart Paste, Watchlists, Investigations, Local Log Analyzer (`egress=0`), Vulnerability Intelligence, Detection Center (YARA/Sigma structural validation), Feed Center, Maintenance Center, and Admin/Audit.
- **Auth, RBAC & Audit:** Argon2id password hashing, server-side sessions, CSRF protection, OIDC PKCE support, scoped service tokens, and hash-chained `audit_logs`.
- **SOC Automation & Exports:** 10 declarative automation templates with dry-run, cooldowns, deduplication, and payload-hash-bound approvals; license-aware exports (`json`, `jsonl`, `csv`, `stix2`, `taxii21`, `wazuh_cdb`, `zeek_intel`, `suricata_iprep`, `splunk_csv`, `elastic_ndjson`).
- **Universal Connect & Embeddability:** Single-core `community` / `enterprise` profile flag, 23-product Integration Hub catalog, Quick Connect Wizard, Universal Source Builder, isolated Internal Sightings, unified `oct` CLI, Python SDK, OpenAPI 3.1 spec, Postman collection, and headless Docker Compose profile.
