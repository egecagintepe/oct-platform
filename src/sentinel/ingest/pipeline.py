"""Atomic feed ingestion pipeline: license gate, parse, quality gate, batch publish, assess."""

from __future__ import annotations

import hashlib
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import select, text
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from sentinel.core.normalize import NormalizationError, normalize_observable
from sentinel.core.scoring import ClaimEvidenceInput, evaluate_claims
from sentinel.core.types import ClaimState, ObservableType
from sentinel.ingest.http_client import EgressPolicyError, FetchResponse, fetch_feed_bytes
from sentinel.sources.base import SourceAdapter
from sentinel.store.models import (
    Allowlist,
    Assessment,
    EvidenceCurrent,
    EvidenceEvent,
    FeedRun,
    Observable,
    OutboxEvent,
    Source,
    SourceCheckpoint,
)

BATCH_SIZE = 2000


@dataclass(frozen=True, slots=True)
class SyncOutcome:
    source_id: str
    status: str
    records_parsed: int
    records_published: int
    records_rejected: int
    quarantine_reason: str | None = None


FetcherFn = Callable[[str, list[str], dict[str, str] | None], Awaitable[FetchResponse]]


def recompute_observable_assessment(session: Session, observable_id: int, now: datetime | None = None) -> Assessment:
    """Recompute Assessment row for an observable from all its EvidenceCurrent rows."""
    ref_now = now or datetime.now(UTC)
    obs = session.get(Observable, observable_id)
    assert obs is not None

    rows = session.scalars(
        select(EvidenceCurrent).where(EvidenceCurrent.observable_id == observable_id)
    ).all()

    sources_by_id = (
        {
            s.id: s
            for s in session.scalars(select(Source).where(Source.id.in_({r.source_id for r in rows}))).all()
        }
        if rows
        else {}
    )

    active_allow = session.scalar(
        select(Allowlist).where(
            Allowlist.observable_key == obs.stable_key,
            Allowlist.revoked_at.is_(None),
        )
    )
    has_allow = bool(active_allow and (active_allow.expires_at is None or active_allow.expires_at > ref_now))

    inputs = [
        ClaimEvidenceInput(
            source_id=r.source_id,
            lineage_group=r.lineage_group
            or (sources_by_id[r.source_id].lineage_group if r.source_id in sources_by_id else None),
            is_context_only=r.is_context_only,
            is_malicious_claim=r.is_malicious_claim,
            state=ClaimState(r.state),
            source_severity=r.source_severity,
            last_seen_in_feed=r.last_seen_in_feed,
            expires_at=r.expires_at,
        )
        for r in rows
    ]

    res = evaluate_claims(inputs, now=ref_now, has_active_allowlist=has_allow)
    existing = session.get(Assessment, observable_id)
    if existing is None:
        existing = Assessment(observable_id=observable_id)
        session.add(existing)

    existing.state = res.state.value
    existing.confidence_band = res.confidence_band.value
    existing.priority_score = res.priority_score
    existing.evidence_count = res.evidence_count
    existing.independent_lineage_count = res.independent_lineage_count
    existing.has_context_only = res.has_context_only
    existing.is_disputed = res.is_disputed
    existing.is_suppressed = res.is_suppressed
    existing.rationale = list(res.rationale)
    existing.policy_version = res.policy_version
    existing.computed_at = ref_now
    return existing


def batch_recompute_assessments(session: Session, obs_ids: list[int], now: datetime) -> None:
    """Batch-recompute assessments for a list of observable IDs."""
    if not obs_ids:
        return
    obs_rows = session.scalars(select(Observable).where(Observable.id.in_(obs_ids))).all()
    obs_key_by_id = {o.id: o.stable_key for o in obs_rows}

    ev_rows = session.scalars(select(EvidenceCurrent).where(EvidenceCurrent.observable_id.in_(obs_ids))).all()
    ev_by_obs: dict[int, list[EvidenceCurrent]] = {oid: [] for oid in obs_ids}
    source_ids: set[str] = set()
    for ev in ev_rows:
        ev_by_obs[ev.observable_id].append(ev)
        source_ids.add(ev.source_id)

    sources_by_id = (
        {s.id: s for s in session.scalars(select(Source).where(Source.id.in_(source_ids))).all()}
        if source_ids
        else {}
    )

    allow_keys = {
        a.observable_key
        for a in session.scalars(
            select(Allowlist).where(
                Allowlist.observable_key.in_(list(obs_key_by_id.values())),
                Allowlist.revoked_at.is_(None),
            )
        ).all()
        if a.expires_at is None or a.expires_at > now
    }

    ass_values: list[dict[str, Any]] = []
    for oid in obs_ids:
        claims = ev_by_obs.get(oid, [])
        inputs = [
            ClaimEvidenceInput(
                source_id=r.source_id,
                lineage_group=r.lineage_group
                or (sources_by_id[r.source_id].lineage_group if r.source_id in sources_by_id else None),
                is_context_only=r.is_context_only,
                is_malicious_claim=r.is_malicious_claim,
                state=ClaimState(r.state),
                source_severity=r.source_severity,
                last_seen_in_feed=r.last_seen_in_feed,
                expires_at=r.expires_at,
            )
            for r in claims
        ]
        res = evaluate_claims(inputs, now=now, has_active_allowlist=(obs_key_by_id.get(oid, "") in allow_keys))
        ass_values.append(
            {
                "observable_id": oid,
                "state": res.state.value,
                "confidence_band": res.confidence_band.value,
                "priority_score": res.priority_score,
                "evidence_count": res.evidence_count,
                "independent_lineage_count": res.independent_lineage_count,
                "has_context_only": res.has_context_only,
                "is_disputed": res.is_disputed,
                "is_suppressed": res.is_suppressed,
                "rationale": list(res.rationale),
                "policy_version": res.policy_version,
                "computed_at": now,
            }
        )

    stmt = pg_insert(Assessment).values(ass_values)
    stmt = stmt.on_conflict_do_update(
        index_elements=["observable_id"],
        set_={
            "state": stmt.excluded.state,
            "confidence_band": stmt.excluded.confidence_band,
            "priority_score": stmt.excluded.priority_score,
            "evidence_count": stmt.excluded.evidence_count,
            "independent_lineage_count": stmt.excluded.independent_lineage_count,
            "has_context_only": stmt.excluded.has_context_only,
            "is_disputed": stmt.excluded.is_disputed,
            "is_suppressed": stmt.excluded.is_suppressed,
            "rationale": stmt.excluded.rationale,
            "policy_version": stmt.excluded.policy_version,
            "computed_at": stmt.excluded.computed_at,
        },
    )
    session.execute(stmt)


async def run_source_sync(
    session: Session,
    source_id: str,
    adapter: SourceAdapter,
    fetcher: FetcherFn = fetch_feed_bytes,
    fencing_token: int = 1,
) -> SyncOutcome:
    """Execute one fenced, license-gated, transactional feed sync."""
    now = datetime.now(UTC)
    source = session.get(Source, source_id)
    if source is None:
        raise ValueError(f"Unknown source: {source_id}")

    if not source.enabled or source.license_status != "approved":
        return SyncOutcome(
            source_id=source_id,
            status="blocked_by_license_or_disabled",
            records_parsed=0,
            records_published=0,
            records_rejected=0,
        )

    lock_key = int.from_bytes(hashlib.sha256(source_id.encode("utf-8")).digest()[:8], "big", signed=True)
    acquired = session.scalar(text("SELECT pg_try_advisory_xact_lock(:k)").bindparams(k=lock_key))
    if not acquired:
        return SyncOutcome(
            source_id=source_id,
            status="locked_by_concurrent_sync",
            records_parsed=0,
            records_published=0,
            records_rejected=0,
        )

    checkpoint = session.get(SourceCheckpoint, source_id)
    if checkpoint is None:
        checkpoint = SourceCheckpoint(source_id=source_id, monotonic_seq=0)
        session.add(checkpoint)
        session.flush()

    if fencing_token < checkpoint.monotonic_seq:
        return SyncOutcome(
            source_id=source_id,
            status="fenced_stale_run",
            records_parsed=0,
            records_published=0,
            records_rejected=0,
        )

    run = FeedRun(source_id=source_id, status="running", fencing_token=fencing_token, started_at=now)
    session.add(run)
    source.last_attempt_at = now
    session.flush()

    plan = adapter.plan(etag=checkpoint.etag, last_modified=checkpoint.last_modified)

    try:
        resp = await fetcher(plan.url, source.allowed_hosts, plan.headers)
    except (EgressPolicyError, Exception) as exc:
        run.status = "failed"
        run.quarantine_reason = str(exc)[:500]
        run.finished_at = datetime.now(UTC)
        source.health_status = "degraded"
        source.last_error = str(exc)[:500]
        session.commit()
        return SyncOutcome(
            source_id=source_id,
            status="failed",
            records_parsed=0,
            records_published=0,
            records_rejected=0,
            quarantine_reason=str(exc),
        )

    run.http_status = resp.status_code

    if resp.status_code == 304:
        run.status = "not_modified"
        run.finished_at = datetime.now(UTC)
        source.health_status = "healthy"
        source.last_successful_fetch_at = now
        source.last_error = None
        checkpoint.monotonic_seq = max(checkpoint.monotonic_seq, fencing_token)
        checkpoint.updated_at = now
        session.commit()
        return SyncOutcome(source_id=source_id, status="not_modified", records_parsed=0, records_published=0, records_rejected=0)

    if resp.status_code >= 400:
        run.status = "failed"
        run.quarantine_reason = f"HTTP {resp.status_code}"
        run.finished_at = datetime.now(UTC)
        source.health_status = "degraded"
        source.last_error = f"HTTP {resp.status_code}"
        session.commit()
        return SyncOutcome(
            source_id=source_id,
            status="failed",
            records_parsed=0,
            records_published=0,
            records_rejected=0,
            quarantine_reason=run.quarantine_reason,
        )

    parsed = adapter.parse(resp.body, resp.content_type)
    all_records = list(parsed.records)
    all_errors = list(parsed.errors)

    for extra_url in plan.extra_urls:
        try:
            extra_resp = await fetcher(extra_url, source.allowed_hosts, None)
            if extra_resp.status_code == 200:
                extra_parsed = adapter.parse(extra_resp.body, extra_resp.content_type)
                all_records.extend(extra_parsed.records)
                all_errors.extend(extra_parsed.errors)
        except Exception as exc:
            all_errors.append(f"Extra URL failed ({extra_url}): {exc}")

    parsed = type(parsed)(records=all_records, errors=all_errors, is_valid_empty=parsed.is_valid_empty)
    run.records_parsed = len(parsed.records)

    if len(parsed.records) == 0 and not (plan.allow_empty and parsed.is_valid_empty):
        reason = "; ".join(parsed.errors[:5]) or "Unexpected empty feed"
        run.status = "quarantined"
        run.quarantine_reason = reason[:500]
        run.finished_at = datetime.now(UTC)
        source.health_status = "quarantined"
        source.last_error = reason[:500]
        session.commit()
        return SyncOutcome(
            source_id=source_id,
            status="quarantined",
            records_parsed=0,
            records_published=0,
            records_rejected=len(parsed.errors),
            quarantine_reason=reason,
        )

    if parsed.is_valid_empty and plan.allow_empty:
        run.status = "success"
        run.finished_at = datetime.now(UTC)
        source.health_status = "empty_valid"
        source.last_successful_fetch_at = now
        source.last_error = None
        checkpoint.etag = resp.etag or checkpoint.etag
        checkpoint.last_modified = resp.last_modified or checkpoint.last_modified
        checkpoint.monotonic_seq = max(checkpoint.monotonic_seq, fencing_token) + 1
        checkpoint.updated_at = now
        session.commit()
        return SyncOutcome(source_id=source_id, status="empty_valid", records_parsed=0, records_published=0, records_rejected=0)

    rejected = len(parsed.errors)
    future_cutoff = now + timedelta(hours=24)

    obs_map: dict[str, dict[str, Any]] = {}
    claim_map: dict[tuple[str, str], Any] = {}

    for rec in parsed.records:
        if rec.source_reported_at and rec.source_reported_at > future_cutoff:
            rejected += 1
            continue
        try:
            norm = normalize_observable(rec.raw_value, hint=rec.obs_hint)
        except NormalizationError:
            rejected += 1
            continue

        if norm.is_private_or_reserved and not rec.is_context_only:
            rejected += 1
            continue

        if norm.stable_key not in obs_map:
            inet_val = (
                norm.canonical_value
                if norm.obs_type in (ObservableType.IPV4, ObservableType.IPV6, ObservableType.CIDR)
                else None
            )
            obs_map[norm.stable_key] = {
                "obs_type": norm.obs_type.value,
                "canonical_value": norm.canonical_value,
                "stable_key": norm.stable_key,
                "defanged_value": norm.defanged_value,
                "registrable_domain": norm.registrable_domain,
                "inet_value": inet_val,
                "port": norm.port,
                "is_private_or_reserved": norm.is_private_or_reserved,
                "created_at": now,
            }
        claim_map[(norm.stable_key, rec.claim_key)] = rec

    obs_list = list(obs_map.values())
    key_to_id: dict[str, int] = {}
    for i in range(0, len(obs_list), BATCH_SIZE):
        chunk = obs_list[i : i + BATCH_SIZE]
        ins_stmt = pg_insert(Observable).values(chunk).on_conflict_do_nothing(index_elements=["stable_key"])
        session.execute(ins_stmt)
        keys = [c["stable_key"] for c in chunk]
        rows = session.execute(select(Observable.stable_key, Observable.id).where(Observable.stable_key.in_(keys))).all()
        for k, oid in rows:
            key_to_id[k] = oid

    claims_list = list(claim_map.items())
    published = 0
    for i in range(0, len(claims_list), BATCH_SIZE):
        chunk_claims = claims_list[i : i + BATCH_SIZE]
        ev_values = []
        chunk_obs_ids: list[int] = []
        for (stable_key, claim_key), rec in chunk_claims:
            oid = key_to_id[stable_key]
            chunk_obs_ids.append(oid)
            ev_values.append(
                {
                    "source_id": source_id,
                    "observable_id": oid,
                    "claim_key": claim_key,
                    "lineage_group": source.lineage_group,
                    "state": "active",
                    "is_malicious_claim": rec.is_malicious_claim,
                    "is_context_only": rec.is_context_only,
                    "source_severity": rec.source_severity,
                    "threat_label": rec.threat_label,
                    "tags": list(rec.tags),
                    "attributes": rec.attributes,
                    "source_reported_at": rec.source_reported_at,
                    "first_seen_at": now,
                    "last_seen_in_feed": now,
                    "last_change_at": now,
                    "expires_at": rec.expires_at,
                    "revision": 1,
                }
            )

        ev_insert = pg_insert(EvidenceCurrent).values(ev_values)
        ev_stmt = ev_insert.on_conflict_do_update(
            constraint="uq_evidence_claim_obs",
            set_={
                "last_seen_in_feed": now,
                "state": "active",
                "threat_label": ev_insert.excluded.threat_label,
                "expires_at": ev_insert.excluded.expires_at,
            },
        ).returning(EvidenceCurrent.id, EvidenceCurrent.first_seen_at, EvidenceCurrent.claim_key, EvidenceCurrent.threat_label)

        res_rows = session.execute(ev_stmt).all()
        event_values = [
            {
                "evidence_id": eid,
                "feed_run_id": run.id,
                "event_type": "created",
                "payload": {"claim_key": ckey, "threat_label": tlabel},
                "occurred_at": now,
            }
            for eid, fseen, ckey, tlabel in res_rows
            if fseen == now
        ]
        if event_values:
            session.execute(pg_insert(EvidenceEvent).values(event_values))

        batch_recompute_assessments(session, list(set(chunk_obs_ids)), now)
        published += len(ev_values)

    checkpoint.etag = resp.etag or checkpoint.etag
    checkpoint.last_modified = resp.last_modified or checkpoint.last_modified
    checkpoint.content_sha256 = hashlib.sha256(resp.body).hexdigest()
    checkpoint.monotonic_seq = max(checkpoint.monotonic_seq, fencing_token) + 1
    checkpoint.updated_at = now

    run.status = "success"
    run.records_published = published
    run.records_rejected = rejected
    run.finished_at = datetime.now(UTC)

    source.health_status = "healthy"
    source.last_successful_fetch_at = now
    source.last_error = None

    session.add(
        OutboxEvent(
            event_type="feed.published",
            aggregate_id=source_id,
            payload={"run_id": run.id, "published": published, "rejected": rejected},
        )
    )
    session.commit()

    return SyncOutcome(
        source_id=source_id,
        status="success",
        records_parsed=len(parsed.records),
        records_published=published,
        records_rejected=rejected,
    )
