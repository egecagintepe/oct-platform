# Changelog — Operation Sentinel

## [0.1.0] — 2026-12-15
- **Phase 00**: Isolated git repo, ADRs, source catalog, lockfiles (`uv.lock`, `package-lock.json`), hardened Compose stack.
- **Phase 01**: Pure IOC normalizer/defanger, evidence scoring, PostgreSQL 17 schema + GiST/trigram indexes, batch ingestion pipeline, live sync of 140,000+ records from approved sources.
- **Phase 02**: Mocha Light & Obsidian Dark UI, Argon2id + server-side session + CSRF + RBAC, Command Center, Deep Lookup, Explorer, Smart Paste, Feed Center, Admin/Audit.
- **Phase 03**: Watchlists with hit dedup, Investigations with private notes, Allowlists, Saved Searches, Streaming Local Log Analyzer (`egress=0`).
- **Phase 04**: 10 declarative SOC automation templates, dry-run, Lead/Admin approvals, license-aware STIX 2.1 / SIEM exports, scoped service tokens.
- **Phase 05**: CISA KEV & FIRST EPSS Vulnerability Intelligence, bounded Entity/Relationship Graph, Event Timeline.
- **Phase 06**: `pip-audit` 0 CVEs, CycloneDX SBOM, `pg_dump` backup & `restore-test`, 100k seeded benchmark (`p95 = 2.62 ms`).
- **Phase 07**: Learning maps (`CALL_MAP.md`, `TECHNICAL_INTERVIEW.md`, `LIVE_DEMO.md`), `ACCEPTANCE.md`, `RESULTS.md`, and `Operation_Sentinel_Delivery.zip`.
