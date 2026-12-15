"""Real PostgreSQL 17 integration tests for Phases 03, 04, and 05."""

from __future__ import annotations

import io
import json

import pytest
from sqlalchemy import select

from sentinel.automation.engine import decide_approval, execute_rule, simulate_rule
from sentinel.export.formats import query_export_eligible_claims, render_export, sanitize_csv_cell
from sentinel.ingest.http_client import FetchResponse
from sentinel.ingest.pipeline import run_source_sync
from sentinel.services.velocity import add_allowlist_entry, analyze_local_log_stream, evaluate_watchlists
from sentinel.sources.adapters import AwsIpRangesAdapter, SpamhausDropAdapter
from sentinel.store.bootstrap import seed_database
from sentinel.store.db import get_session_factory
from sentinel.store.models import (
    Approval,
    AutomationRuleVersion,
    SourceCheckpoint,
    User,
    Watchlist,
    WatchlistItem,
)


@pytest.mark.integration
@pytest.mark.asyncio
async def test_phase03_04_05_end_to_end() -> None:
    factory = get_session_factory()
    with factory() as session:
        seed_database(session)
        admin = session.scalar(select(User).where(User.role == "admin"))
        assert admin is not None

        # Ensure analyst user exists for RBAC negative test
        analyst = session.scalar(select(User).where(User.username == "e2e_analyst"))
        if analyst is None:
            analyst = User(username="e2e_analyst", display_name="E2E Analyst", role="analyst", is_active=True)
            session.add(analyst)
            session.commit()

        # Seed Spamhaus (export-permitted) and AWS (internal_only)
        cp_s = session.get(SourceCheckpoint, "spamhaus_drop")
        s_seq = (cp_s.monotonic_seq if cp_s else 0) + 10
        await run_source_sync(
            session,
            "spamhaus_drop",
            SpamhausDropAdapter(),
            fetcher=lambda u, h, hdr: _fake_resp(b'{"cidr":"1.10.16.0/20","sblid":"SBL1","rir":"apnic"}\n'),
            fencing_token=s_seq,
        )

        cp_a = session.get(SourceCheckpoint, "cloud_ip_ranges")
        a_seq = (cp_a.monotonic_seq if cp_a else 0) + 10
        await run_source_sync(
            session,
            "cloud_ip_ranges",
            AwsIpRangesAdapter(),
            fetcher=lambda u, h, hdr: _fake_resp(b'{"prefixes":[{"ip_prefix":"52.94.0.0/16","service":"S3","region":"us-east-1"}]}'),
            fencing_token=a_seq,
        )

        # Phase 03: Local Log Analyzer (masking + egress=0)
        log_bytes = b"2026-12-15 src=1.10.16.42 password=SuperSecretPassword123 token=tok_abc\n"
        log_res = analyze_local_log_stream(session, io.BytesIO(log_bytes))
        assert log_res["egress_bytes"] == 0
        assert log_res["match_count"] == 1
        assert "SuperSecretPassword123" not in log_res["matches"][0]["masked_context"]
        assert "[REDACTED]" in log_res["matches"][0]["masked_context"]

        # Phase 03: Watchlist dedup
        wl = Watchlist(name="Core Watch", owner_id=admin.id, is_shared=True)
        session.add(wl)
        session.flush()
        session.add(WatchlistItem(watchlist_id=wl.id, observable_key="cidr:1.10.16.0/20", obs_type="cidr"))
        session.commit()
        hits1 = evaluate_watchlists(session)
        hits2 = evaluate_watchlists(session)
        assert hits2 == 0  # Deduped!

        # Phase 04: 10 Automation Templates dry-run + approval RBAC
        rules = session.scalars(select(AutomationRuleVersion)).all()
        assert len(rules) == 10
        for r in rules:
            sim = simulate_rule(session, r.id, {"valid_count": 1, "hit_count": 1, "match_count": 1, "severity": 85, "confidence": "high", "status": "degraded", "state": "expired", "severity_label": "critical"})
            assert sim.is_dry_run is True

        export_rule = session.scalar(select(AutomationRuleVersion).where(AutomationRuleVersion.rule_key == "blocklist_export_proposal"))
        assert export_rule is not None
        export_rule.enabled = True
        session.commit()

        ex = execute_rule(session, export_rule.id, {"confidence": "high"})
        assert ex.status == "completed"
        appr_id = ex.step_results[0]["approval_id"]
        with pytest.raises(PermissionError):
            decide_approval(session, appr_id, "approved", analyst)
        appr = decide_approval(session, appr_id, "approved", admin)
        assert appr.status == "approved"

        # Phase 04: Mixed-license export negative test (internal_only AWS must NOT leak!)
        eligible = query_export_eligible_claims(session)
        source_ids = {it["source_id"] for it in eligible}
        assert "spamhaus_drop" in source_ids
        assert "cloud_ip_ranges" not in source_ids

        # CSV formula injection protection & format rendering
        assert sanitize_csv_cell("=CMD()") == "'=CMD()"
        for fmt in ("json", "jsonl", "csv", "stix2", "wazuh_cdb", "zeek_intel", "suricata_iprep", "splunk_csv", "elastic_ndjson"):
            ctype, body, etag = render_export(eligible, fmt)
            assert len(etag) == 32
            if fmt == "stix2":
                bundle = json.loads(body)
                assert bundle["type"] == "bundle"

        # Phase 03: Allowlist suppression
        add_allowlist_entry(session, "1.10.16.0/20", "False positive test", admin.id, admin.username)


async def _fake_resp(data: bytes) -> FetchResponse:
    return FetchResponse(200, data, None, None, "application/json")
