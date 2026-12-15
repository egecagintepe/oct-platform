# OCT (Codebase: `sentinel`) — Code Call Map & Architecture Walkthrough

This map documents the real implemented call chains, file paths, side effects, and tests for **OCT** (internal Python package `src/sentinel/`).

## 1. Feed Schedule -> Job Claim -> Fetch -> Parse -> Normalize -> Quality Gate -> Publish -> Assess
- **Scheduler**: `src/sentinel/jobs/scheduler.py::schedule_due_sources` -> calls `src/sentinel/jobs/queue.py::enqueue_job` (idempotent bucket key `sync:<source_id>:<bucket>`).
- **Worker**: `src/sentinel/jobs/worker.py::process_one_job` -> calls `claim_next_job` (`FOR UPDATE SKIP LOCKED`, increments `fencing_token`) -> calls `src/sentinel/ingest/pipeline.py::run_source_sync`.
- **Pipeline (`run_source_sync`)**:
  1. Checks `source.enabled` and `source.license_status == "approved"`.
  2. Acquires `pg_try_advisory_xact_lock` on `source_id`.
  3. Checks `fencing_token >= checkpoint.monotonic_seq`.
  4. Calls `adapter.plan(etag, last_modified)` (`src/sentinel/sources/adapters.py`).
  5. Calls `fetch_feed_bytes` (`src/sentinel/ingest/http_client.py`) -> enforces HTTPS, `allowed_hosts`, port 443, `allow_redirects=False`, DNS-rebinding check, `max_feed_bytes`.
  6. Calls `adapter.parse(resp.body, resp.content_type)` -> returns bounded `RawRecord`s.
  7. Quality Gate: empty without `allow_empty` -> `quarantined` (previous evidence untouched); valid empty (Feodo) -> `empty_valid`.
  8. Normalizes via `src/sentinel/core/normalize.py::normalize_observable` (pure, zero DB/network).
  9. Batch upserts `Observable`, `EvidenceCurrent` (unique `(source_id, claim_key, observable_id)`), `EvidenceEvent`, and calls `batch_recompute_assessments` -> `src/sentinel/core/scoring.py::evaluate_claims`.
  10. Commits `SourceCheckpoint` & `OutboxEvent` atomically.
- **Tests**: `tests/integration/test_pg_pipeline.py`, `tests/unit/test_adapters.py`, `tests/security/test_egress.py`.

## 2. Lookup -> Normalize -> Exact / CIDR / Suffix Matching -> Evidence -> Response
- **API**: `POST /api/v1/lookup` (`src/sentinel/api/app.py::api_lookup`) -> calls `src/sentinel/services/lookup.py::lookup_observable`.
- **Service (`lookup_observable`)**:
  1. Normalizes input via `normalize_observable`.
  2. Exact match on `Observable.stable_key` (B-tree).
  3. If IPv4/IPv6: PostgreSQL GiST `inet_value >> CAST(:ip_val AS inet)` (`MatchKind.CIDR_CONTAINMENT`).
  4. If Domain: parent label-boundary lookup down to `registrable_domain` (`MatchKind.DOMAIN_SUFFIX`).
  5. Fetches `EvidenceCurrent` joined with `Source` + `Assessment` (`no_data` if no hit).
- **Tests**: `tests/unit/test_normalize.py`, `tests/property/test_normalize_props.py`, `tests/integration/test_pg_pipeline.py`.

## 3. Smart Paste -> Extract -> Bulk Lookup
- **API**: `POST /api/v1/normalize/preview` -> `src/sentinel/core/normalize.py::extract_observables` (bounded 2MB, dedup, invalid reasons, `key=value` log token extraction).
- **API**: `POST /api/v1/lookup/bulk` -> `src/sentinel/services/lookup.py::bulk_lookup` (order-preserving, zero egress).

## 4. Watchlist -> Outbox / Dedup Hit
- **API**: `POST /api/v1/watchlists/{id}/items` (`src/sentinel/api/routes_velocity.py`) -> `src/sentinel/services/velocity.py::evaluate_watchlists`.
- **Dedup**: Computes `dedup_key = sha256(watchlist_id:observable_id:active)` so replay never triggers alert storms.

## 5. Automation -> Simulate -> Approval -> Action
- **Engine**: `src/sentinel/automation/engine.py`:
  - `simulate_rule`: dry-run (`is_dry_run=True`), sets `simulated_ok=True`, zero external side effects.
  - `execute_rule`: requires `enabled=True` and `simulated_ok=True`; creates `Approval` bound to `payload_sha256` for `export_proposal`; deduplicates `NotificationDelivery` by `group_key`.
  - `decide_approval`: requires `lead` or `admin` role, checks expiry, logs to hash-chained `AuditLog`.
- **Tests**: `tests/integration/test_phases_3_4_5.py`.

## 6. Export -> Eligible Evidence -> Format
- **Engine**: `src/sentinel/export/formats.py::query_export_eligible_claims` -> filters strictly by `Source.license_status == 'approved'`, `Source.export_policy IN (...)`, `is_context_only == False`, `EvidenceCurrent.state == 'active'`, non-expired.
- **Render**: `render_export` supports `json`, `jsonl`, `csv` (`sanitize_csv_cell`), `stix2` (`stix2.Bundle`), `wazuh_cdb`, `zeek_intel`, `suricata_iprep`, `splunk_csv`, `elastic_ndjson`.

## 7. Login -> Session -> RBAC -> Audit
- **Auth**: `src/sentinel/auth/session.py::authenticate_user` (Argon2id via `passwords.py`, 5-attempt lockout) -> `create_user_session` (HttpOnly, SameSite=Lax cookie + `csrf_token`) -> `get_current_user` (Bearer `ServiceToken` or Cookie + `X-CSRF-Token`) -> `require_role`.
- **Audit**: `src/sentinel/audit/logger.py::append_audit_log` (row-locked `FOR UPDATE` SHA-256 hash chain).

## 8. Detection Center, TAXII 2.1 & Maintenance (Ascension Additions)
- **Detection Rules**: `src/sentinel/api/routes_detection.py::create_detection_rule` -> `validate_detection_rule` (Sigma YAML / YARA syntax) -> `approve_detection_rule` (Lead/Admin) -> `export_detection_rule`.
- **TAXII 2.1**: `src/sentinel/api/routes_taxii.py` (`/api/v1/taxii2/` discovery, collections, objects) -> calls `query_export_eligible_claims` + `render_export(..., "stix2")`.
- **Maintenance**: `src/sentinel/api/routes_detection.py::get_maintenance_status` reads `evidence/phase06/sbom.cdx.json` and reports version, Renovate policy, and signing status.

## 9. Universal Connect, Quick Connect & Internal Sightings
- **Catalog & Quick Connect**: `src/sentinel/connect/catalog.py::CONNECTOR_CATALOG` + `generate_connector_config` -> `src/sentinel/api/routes_connect.py` (`/api/v1/connect/connectors`, `/test`, `/dry-run`, `/retry`, `/disconnect`). Enforces HTTPS & DNS-rebinding checks.
- **Universal Source Builder**: `/api/v1/connect/custom-sources` & `/preview` (JSON/CSV/TXT/JSONL/STIX/TAXII, zero arbitrary code execution).
- **Internal Sightings**: `/api/v1/internal/sightings` -> isolated `internal_sightings` table, excluded from external exports.
- **CLI & SDK**: `src/sentinel/cli.py` (`oct` CLI) + `integration-kit/python-sdk/oct_sdk.py`.
