# OCT (Codebase: `sentinel`) — Execution Trace (10 Core Call Chains)

This document traces the exact runtime call chains of **OCT** (internal Python package `src/sentinel/`) for technical code walkthroughs.

## 1. User Queries an IOC (`POST /api/v1/lookup`)
- **Entry:** `src/sentinel/api/app.py::api_lookup(body: LookupRequest, db: Session, _user: User)`
  - **Callers:** FastAPI router / Web UI (`LookupView.tsx`).
  - **Calls:** `src/sentinel/services/lookup.py::lookup_observable(session, body.query, hint=body.hint)`.
  - **Inside `lookup_observable`:**
    1. Calls `src/sentinel/core/normalize.py::normalize_observable(raw_query, hint)` -> returns `NormalizedObservable` (raises `NormalizationError` -> HTTP 422).
    2. Exact match: `session.scalar(select(Observable).where(Observable.stable_key == norm.stable_key))`.
    3. CIDR containment (IPv4/IPv6): `inet_value >> CAST(:ip_val AS inet)` using PostgreSQL GiST `inet_ops`.
    4. Domain suffix: parent label candidates down to `registrable_domain`.
    5. Calls `_fetch_evidence_for_obs` + reads `Assessment` (`no_data` if no hit).
  - **Side effects:** Zero external network egress; IOC stays in POST body (never URL logs).

## 2. Scheduler Triggers Feed Update
- **Entry:** `src/sentinel/jobs/scheduler.py::schedule_due_sources()`
  - **Calls:** `src/sentinel/jobs/queue.py::enqueue_job(session, "sync_source", src.id, {"source_id": src.id}, idempotency_key=...)`.
  - **Output:** Count of newly enqueued `Job` rows (`status="pending"`).

## 3. Adapter & Worker Fetch External Feed
- **Entry:** `src/sentinel/jobs/worker.py::process_one_job()`
  - **Calls:** `claim_next_job(session, worker_id)` (`FOR UPDATE SKIP LOCKED`, increments `fencing_token`) -> `src/sentinel/ingest/pipeline.py::run_source_sync(...)`.
  - **Inside `run_source_sync`:**
    1. Enforces `source.enabled` and `source.license_status == "approved"`.
    2. Acquires `pg_try_advisory_xact_lock` on `source_id`.
    3. Checks `fencing_token >= checkpoint.monotonic_seq`.
    4. Calls `adapter.plan(etag, last_modified)` -> `FetchPlan`.
    5. Calls `src/sentinel/ingest/http_client.py::fetch_feed_bytes(url, allowed_hosts, headers)` -> checks HTTPS/443, `allowed_hosts`, `allow_redirects=False`, DNS-rebinding IP check, `max_feed_bytes`.
    6. Calls `adapter.parse(resp.body, resp.content_type)` -> `ParseResult`.

## 4. IOC Normalization & Defanging
- **Entry:** `src/sentinel/core/normalize.py::normalize_observable(raw_input, hint=None)`
  - **Calls:** `src/sentinel/core/defang.py::refang()`, `_normalize_ip_address()`, `_normalize_domain()` (ASCII fast-path + IDNA UTS-46 + numeric TLD rejection), `defang()`.
  - **Errors:** Raises `NormalizationError` on invalid scheme, out-of-range port, bad IP, or invalid domain label.

## 5. Writing Records to PostgreSQL
- **Entry:** `src/sentinel/ingest/pipeline.py::run_source_sync`
  - **Batch Upsert (`BATCH_SIZE=2000`):**
    1. `pg_insert(Observable).on_conflict_do_nothing(index_elements=["stable_key"])`.
    2. `pg_insert(EvidenceCurrent).on_conflict_do_update(constraint="uq_evidence_claim_obs", ...)`.
    3. `pg_insert(EvidenceEvent)` for newly created claims.
    4. `batch_recompute_assessments(session, chunk_obs_ids, now)`.
    5. Updates `SourceCheckpoint` & `OutboxEvent` in the same atomic `session.commit()`.

## 6. Risk / Confidence / Freshness Assessment
- **Entry:** `src/sentinel/core/scoring.py::evaluate_claims(claims, now=None, has_active_allowlist=False)`
  - **Logic:** Separates `revoked`, `is_context_only`, `expired` (`expires_at <= now`), and `active` malicious claims. Counts unique `lineage_group`s (unknown lineage <= 1). Sets `is_disputed=True` if active malicious overlaps with context-only. Returns `AssessmentResult` (`ClaimState`, `ConfidenceBand`, `priority_score`, `rationale`).

## 7. Watchlist Hit Evaluation
- **Entry:** `src/sentinel/services/velocity.py::evaluate_watchlists(session)`
  - **Logic:** Iterates active `WatchlistItem`s on unmuted `Watchlist`s, checks `Observable.stable_key`, computes `dedup_key = sha256(wl_id:obs_id:active)`, inserts `WatchlistHit` only if `dedup_key` is absent.

## 8. Automation Rule Simulation & Execution
- **Entry:** `src/sentinel/automation/engine.py::simulate_rule` / `execute_rule`
  - **Calls:** `evaluate_conditions(conditions, payload)` (typed enum/numeric checks, no `eval`).
  - **Gating:** `execute_rule` requires `enabled=True` & `simulated_ok=True`; `export_proposal` creates `Approval` bound to `payload_sha256`; `decide_approval` requires `lead`/`admin` and logs to `AuditLog`.

## 9. License-Aware Export Generation
- **Entry:** `src/sentinel/api/routes_automation.py::export_feed` (or `routes_taxii.py::taxii_objects`)
  - **Calls:** `src/sentinel/export/formats.py::query_export_eligible_claims(session)` (filters strictly `license_status == 'approved'`, `export_policy IN ('internal_and_export', 'internal_and_attributed_export')`, `is_context_only == False`, `state == 'active'`, non-expired) -> `render_export(items, fmt)`.

## 10. Software Maintenance & Rollback
- **Entry:** `scripts/maintenance_pipeline.py::run_maintenance(simulate_failure=...)`
  - **Chain:** `pip_audit` -> `npm audit` -> `scripts/generate_sbom.py` -> `pytest` gate -> Ed25519 sign & tamper check -> updates `evidence/aegis03/maintenance_state.json`.
  - **Failure Gate:** If test or audit fails, blocks release promotion, retains `last_successful_release`, and appends to `rollback_history`. Exposed via `GET /api/v1/maintenance/status`.

## 11. Quick Connect, Source Builder & Internal Sightings
- **Quick Connect:** `src/sentinel/api/routes_connect.py::create_connector` -> validates product in `CATALOG_BY_KEY`, rejects `NOT_SUPPORTED` (`sftp`), hashes secret, generates `auto_config`. `test_connector_connection` runs `validate_egress_target` + `assert_public_dns_resolution`.
- **Internal Sightings:** `create_internal_sighting` -> normalizes IOC via `normalize_observable`, stores in `internal_sightings` (never queried by `query_export_eligible_claims`).
