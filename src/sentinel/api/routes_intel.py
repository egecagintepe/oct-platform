"""Phase 05 API Router: Vulnerability Intelligence (KEV/EPSS), Bounded Threat Graph, and Timeline."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.orm import Session

from sentinel.auth.session import require_role
from sentinel.store.db import get_db
from sentinel.store.models import (
    Entity,
    EvidenceCurrent,
    EvidenceEvent,
    Observable,
    Relationship,
    Source,
    User,
)

router = APIRouter(prefix="/api/v1", tags=["extended-intel"])


@router.get("/vulnerabilities")
def list_vulnerabilities(
    q: str | None = None,
    limit: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
    _user: User = Depends(require_role("viewer")),
) -> dict[str, Any]:
    """List CISA KEV & FIRST EPSS CVEs (context-only; excluded from IOC counts)."""
    stmt = (
        select(Observable, EvidenceCurrent)
        .join(EvidenceCurrent, EvidenceCurrent.observable_id == Observable.id)
        .where(Observable.obs_type == "cve")
    )
    if q:
        stmt = stmt.where(Observable.canonical_value.ilike(f"%{q.strip()}%"))

    rows = db.execute(stmt.order_by(EvidenceCurrent.source_severity.desc(), Observable.canonical_value.asc()).limit(limit)).all()
    return {
        "items": [
            {
                "cve": obs.canonical_value,
                "source_id": ev.source_id,
                "threat_label": ev.threat_label,
                "severity": ev.source_severity,
                "attributes": ev.attributes,
                "last_seen": ev.last_seen_in_feed.isoformat(),
            }
            for obs, ev in rows
        ]
    }


@router.get("/graph/entities")
def list_entities(
    limit: int = Query(default=100, ge=1, le=500),
    db: Session = Depends(get_db),
    _user: User = Depends(require_role("viewer")),
) -> dict[str, Any]:
    """Bounded graph entities & evidence-backed relationships (max 500 nodes)."""
    entities = db.scalars(
        select(Entity).where(Entity.is_revoked.is_(False)).order_by(Entity.id.desc()).limit(limit)
    ).all()
    rels = db.scalars(
        select(Relationship)
        .join(Source, Source.id == Relationship.source_id)
        .where(Source.license_status == "approved")
        .order_by(Relationship.id.desc())
        .limit(500)
    ).all()
    return {
        "nodes": [
            {"id": e.id, "entity_type": e.entity_type, "name": e.canonical_name, "source_id": e.source_id, "attributes": e.attributes}
            for e in entities
        ],
        "edges": [
            {
                "id": r.id,
                "src_kind": r.src_kind,
                "src_id": r.src_id,
                "rel_type": r.rel_type,
                "dst_kind": r.dst_kind,
                "dst_id": r.dst_id,
                "source_id": r.source_id,
                "confidence": r.confidence,
                "is_suggested": r.is_suggested,
            }
            for r in rels
        ],
    }


@router.get("/timeline/{obs_id}")
def observable_timeline(
    obs_id: int,
    db: Session = Depends(get_db),
    _user: User = Depends(require_role("viewer")),
) -> dict[str, Any]:
    """Timeline separating source-reported timestamps from local ingestion events."""
    rows = db.execute(
        select(EvidenceEvent, EvidenceCurrent)
        .join(EvidenceCurrent, EvidenceCurrent.id == EvidenceEvent.evidence_id)
        .where(EvidenceCurrent.observable_id == obs_id)
        .order_by(EvidenceEvent.occurred_at.desc())
        .limit(100)
    ).all()
    return {
        "events": [
            {
                "id": ev_evt.id,
                "event_type": ev_evt.event_type,
                "source_id": ev_cur.source_id,
                "source_reported_at": ev_cur.source_reported_at.isoformat() if ev_cur.source_reported_at else None,
                "ingested_at": ev_evt.occurred_at.isoformat(),
                "payload": ev_evt.payload,
            }
            for ev_evt, ev_cur in rows
        ]
    }
