"""Real PostgreSQL 17 integration tests for ingestion, deduplication, lookup, and job fencing."""

from __future__ import annotations

import pytest
from sqlalchemy import func, select

from sentinel.core.types import MatchKind
from sentinel.ingest.http_client import FetchResponse
from sentinel.ingest.pipeline import run_source_sync
from sentinel.jobs.queue import claim_next_job, complete_job, enqueue_job
from sentinel.services.lookup import lookup_observable
from sentinel.sources.adapters import CertPlAdapter, FeodoTrackerAdapter, SpamhausDropAdapter
from sentinel.store.bootstrap import seed_database
from sentinel.store.db import get_session_factory
from sentinel.store.models import (
    Allowlist,
    EvidenceCurrent,
    EvidenceEvent,
    Observable,
    SourceCheckpoint,
)


@pytest.mark.integration
@pytest.mark.asyncio
async def test_pg_ingestion_dedup_quarantine_and_lookup() -> None:
    factory = get_session_factory()
    with factory() as session:
        seed_database(session)
        # Ensure no stale allowlist from previous test runs affects this test
        for al in session.scalars(select(Allowlist).where(Allowlist.observable_key == "cidr:1.10.16.0/20")).all():
            session.delete(al)
        session.commit()
        cp = session.get(SourceCheckpoint, "cert_pl_domains")
        base_seq = (cp.monotonic_seq if cp else 0) + 10

        # 1. Sync CERT PL fixture
        cert_payload = b'[{"RegisterPositionId": 1, "DomainAddress": "phish-gate.example.org", "InsertDate": "2026-12-10T00:00:00Z", "DeleteDate": null}]'

        async def mock_cert_fetch(url: str, hosts: list[str], headers: dict[str, str] | None) -> FetchResponse:
            return FetchResponse(200, cert_payload, '"etag-1"', None, "application/json")

        out1 = await run_source_sync(session, "cert_pl_domains", CertPlAdapter(), fetcher=mock_cert_fetch, fencing_token=base_seq)
        assert out1.status == "success"
        assert out1.records_published == 1

        # 2. Repeat sync (idempotency check)
        out2 = await run_source_sync(session, "cert_pl_domains", CertPlAdapter(), fetcher=mock_cert_fetch, fencing_token=base_seq + 1)
        assert out2.status == "success"

        obs = session.scalar(select(Observable).where(Observable.stable_key == "domain:phish-gate.example.org"))
        assert obs is not None
        ev_count = session.scalar(select(func.count(EvidenceCurrent.id)).where(EvidenceCurrent.observable_id == obs.id))
        assert ev_count == 1
        event_count = session.scalar(
            select(func.count(EvidenceEvent.id)).where(
                EvidenceEvent.evidence_id == session.scalar(select(EvidenceCurrent.id).where(EvidenceCurrent.observable_id == obs.id))
            )
        )
        assert event_count == 1  # No duplicate event on identical re-sync

        # 3. 304 Not Modified
        async def mock_304(url: str, hosts: list[str], headers: dict[str, str] | None) -> FetchResponse:
            return FetchResponse(304, b"", '"etag-1"', None, "")

        out304 = await run_source_sync(session, "cert_pl_domains", CertPlAdapter(), fetcher=mock_304, fencing_token=base_seq + 2)
        assert out304.status == "not_modified"

        # 4. Broken empty feed -> quarantined, previous evidence preserved!
        async def mock_empty_broken(url: str, hosts: list[str], headers: dict[str, str] | None) -> FetchResponse:
            return FetchResponse(200, b"[]", None, None, "application/json")

        out_q = await run_source_sync(session, "cert_pl_domains", CertPlAdapter(), fetcher=mock_empty_broken, fencing_token=base_seq + 3)
        assert out_q.status == "quarantined"
        assert session.scalar(select(func.count(EvidenceCurrent.id)).where(EvidenceCurrent.observable_id == obs.id)) == 1

        # 5. Valid empty feed (Feodo Tracker)
        cp_feodo = session.get(SourceCheckpoint, "feodo_tracker")
        feodo_seq = (cp_feodo.monotonic_seq if cp_feodo else 0) + 10
        out_feodo = await run_source_sync(session, "feodo_tracker", FeodoTrackerAdapter(), fetcher=mock_empty_broken, fencing_token=feodo_seq)
        assert out_feodo.status == "empty_valid"

        # 6. Spamhaus CIDR containment + lookup (public CIDR)
        spam_payload = b'{"cidr":"1.10.16.0/20","sblid":"SBL999","rir":"apnic"}\n'

        async def mock_spam(url: str, hosts: list[str], headers: dict[str, str] | None) -> FetchResponse:
            return FetchResponse(200, spam_payload, None, None, "application/json")

        cp_spam = session.get(SourceCheckpoint, "spamhaus_drop")
        spam_seq = (cp_spam.monotonic_seq if cp_spam else 0) + 10
        out_spam = await run_source_sync(session, "spamhaus_drop", SpamhausDropAdapter(), fetcher=mock_spam, fencing_token=spam_seq)
        assert out_spam.status == "success"

        ip_lookup = lookup_observable(session, "1.10.16.42")
        assert ip_lookup.match_kind == MatchKind.CIDR_CONTAINMENT
        assert ip_lookup.assessment["state"] == "active"

        # 7. Domain suffix lookup
        sub_lookup = lookup_observable(session, "login.phish-gate.example.org")
        assert sub_lookup.match_kind == MatchKind.DOMAIN_SUFFIX

        # 8. No-hit -> no_data
        no_hit = lookup_observable(session, "definitely-not-in-db-xyz.example")
        assert no_hit.match_kind == MatchKind.NONE
        assert no_hit.assessment["state"] == "no_data"

        # 9. Job queue SKIP LOCKED & fencing
        from sentinel.store.models import Job
        for old_j in session.scalars(select(Job).where(Job.status.in_(["pending", "running"]))).all():
            old_j.status = "completed"
        session.commit()
        j = enqueue_job(session, "test_job", "res_1", {"k": "v"})
        session.commit()
        claimed = claim_next_job(session, "worker-a", lease_seconds=60)
        assert claimed is not None and claimed.id == j.id
        assert complete_job(session, claimed.id, claimed.fencing_token) is True
        # Stale fencing token rejected
        assert complete_job(session, claimed.id, claimed.fencing_token - 1) is False
