# Technical Interview: 25 Real Codebase Questions

1. **Where does IOC normalization live, and can it access PostgreSQL or the network?**  
   In `src/sentinel/core/normalize.py` (`normalize_observable`). It is pure Python with zero DB or network imports.
2. **How are defanged IOCs handled safely?**  
   `src/sentinel/core/defang.py`: `refang()` converts `hxxp`/`[.]` for parsing, while `defang()` ensures UI/API responses render non-clickable strings by default.
3. **Why does `ipaddress` treat `198.51.100.42` as `is_private_or_reserved=True`?**  
   RFC 5737 TEST-NET-2 is flagged `is_private` by Python 3.13's `ipaddress`; `run_source_sync` rejects private/reserved IPs from global malicious feeds unless `is_context_only=True`.
4. **How does `lookup_observable` prevent IOCs from leaking into HTTP access logs?**  
   `POST /api/v1/lookup` (`src/sentinel/api/app.py`) accepts the IOC in the JSON request body, never in URL query parameters.
5. **How is CIDR containment implemented in PostgreSQL?**  
   `Observable.inet_value` uses PostgreSQL `INET` with a GiST `inet_ops` index (`ix_observables_inet_gist`), queried via `inet_value >> CAST(:ip_val AS inet)` in `src/sentinel/services/lookup.py`.
6. **How does domain suffix matching avoid matching unrelated TLDs?**  
   `lookup_observable` splits labels and checks parent candidates down to `registrable_domain` (eTLD+1) using label boundaries.
7. **Why does `EvidenceCurrent` use `(source_id, claim_key, observable_id)` as its unique constraint?**  
   So repeated feed syncs update `last_seen_in_feed` in-place via `ON CONFLICT DO UPDATE` instead of creating duplicate active rows.
8. **How does `evaluate_claims` avoid inflating confidence from duplicate or unknown-lineage feeds?**  
   `src/sentinel/core/scoring.py` counts unique non-empty `lineage_group` values and counts all unknown-lineage claims at most once total.
9. **What happens when a malicious IP also appears in `cloud_ip_ranges` (AWS)?**  
   `evaluate_claims` preserves the malicious claim and sets `is_disputed=True` (`ClaimState.DISPUTED`), never erasing malicious evidence.
10. **What does a `no-hit` lookup return?**  
    `MatchKind.NONE` and `state="no_data"` — never "clean" or "safe".
11. **How does `sentinel-api` prove it has zero internet egress?**  
    It attaches only to `sentinel_internal` (`internal: true` in `deploy/compose/docker-compose.yml`), verified by `socket.gaierror` when attempting outbound HTTPS.
12. **How does `fetch_feed_bytes` protect against SSRF and DNS rebinding?**  
    `src/sentinel/ingest/http_client.py` enforces HTTPS on port 443, `allowed_hosts`, `allow_redirects=False`, `max_feed_bytes`, and `assert_public_dns_resolution()`.
13. **What happens if an approved feed suddenly returns an empty `[]`?**  
    Unless `FetchPlan.allow_empty=True` (like `feodo_tracker`), `run_source_sync` marks the run `quarantined` and leaves all previously published evidence untouched.
14. **How are concurrent syncs on the same source prevented from deadlocking or overwriting?**  
    `run_source_sync` acquires `pg_try_advisory_xact_lock` on `source_id` and checks `fencing_token >= checkpoint.monotonic_seq`.
15. **How does the job queue avoid two workers claiming the same job?**  
    `src/sentinel/jobs/queue.py::claim_next_job` uses `SELECT ... FOR UPDATE SKIP LOCKED` and increments `fencing_token`.
16. **How does Sentinel prevent an `internal_only` source from leaking into STIX/SIEM exports?**  
    `src/sentinel/export/formats.py::query_export_eligible_claims` filters strictly on `Source.export_policy IN ('internal_and_export', 'internal_and_attributed_export')` and `license_status == 'approved'`.
17. **How is CSV formula injection prevented?**  
    `sanitize_csv_cell()` prefixes values starting with `=`, `+`, `-`, `@`, `\t`, or `\r` with `'`.
18. **How are passwords and service tokens stored?**  
    User passwords use Argon2id (`argon2-cffi`); service tokens are shown once and stored as SHA-256 hashes (`src/sentinel/auth/passwords.py`).
19. **How is CSRF enforced on mutating endpoints?**  
    `get_current_user` in `src/sentinel/auth/session.py` validates `X-CSRF-Token` against the server-side `UserSession.csrf_token` using `hmac.compare_digest`.
20. **How does the audit log detect tampering?**  
    `src/sentinel/audit/logger.py::append_audit_log` locks the latest row (`FOR UPDATE`) and computes `entry_hash = sha256(prev_hash + payload)`.
21. **How does the Local Log Analyzer protect sensitive log lines?**  
    `src/sentinel/services/velocity.py::analyze_local_log_stream` streams locally with `egress_bytes=0`, masks `password=`/`token=` via `mask_log_line()`, and does not persist raw logs.
22. **Why are all 10 automation templates disabled by default?**  
    `src/sentinel/automation/engine.py::execute_rule` enforces `enabled=True` AND `simulated_ok=True` (dry-run required first).
23. **How are high-risk export proposals gated?**  
    `execute_rule` creates an `Approval` record bound to `payload_sha256` requiring `lead` or `admin` role via `decide_approval()`.
24. **Why is CISA KEV / FIRST EPSS excluded from IOC counts?**  
    Both are marked `is_context_only=True` and stored as `obs_type='cve'`, separated from malicious IOC counters in `/api/v1/coverage`.
25. **How are database backups verified non-destructively?**  
    `.\scripts\sentinel.ps1 restore-test` restores the latest `pg_dump` into a temporary `sentinel_restore_test` database and verifies row counts before dropping it.
