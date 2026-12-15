"""Phase 03 API Router: Watchlists, Allowlists, Investigations, Saved Searches, Local Log Analyzer."""

from __future__ import annotations

import io
from datetime import UTC, datetime, timedelta
from typing import Any

from fastapi import APIRouter, Depends, File, HTTPException, UploadFile
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from sentinel.audit.logger import append_audit_log
from sentinel.auth.session import get_current_user, require_role
from sentinel.core.normalize import NormalizationError, normalize_observable
from sentinel.services.lookup import lookup_observable
from sentinel.services.velocity import add_allowlist_entry, analyze_local_log_stream, evaluate_watchlists
from sentinel.store.db import get_db
from sentinel.store.models import (
    Investigation,
    InvestigationItem,
    Note,
    Observable,
    SavedSearch,
    User,
    Watchlist,
    WatchlistHit,
    WatchlistItem,
)

router = APIRouter(prefix="/api/v1", tags=["velocity"])


class WatchlistCreate(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    is_shared: bool = False


class WatchlistItemAdd(BaseModel):
    observable: str = Field(min_length=1, max_length=1024)
    note: str = Field(default="", max_length=500)


class AllowlistCreate(BaseModel):
    observable: str = Field(min_length=1, max_length=1024)
    reason: str = Field(min_length=3, max_length=500)
    ttl_days: int = Field(default=30, ge=1, le=365)


class InvestigationCreate(BaseModel):
    title: str = Field(min_length=1, max_length=256)
    ticket_ref: str = Field(default="", max_length=128)
    tags: list[str] = Field(default_factory=list)


class InvestigationItemAdd(BaseModel):
    observable: str = Field(min_length=1, max_length=1024)


class NoteCreate(BaseModel):
    body: str = Field(min_length=1, max_length=5000)
    is_private: bool = True


class SavedSearchCreate(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    query_params: dict[str, Any] = Field(default_factory=dict)


@router.get("/watchlists")
def list_watchlists(db: Session = Depends(get_db), user: User = Depends(require_role("viewer"))) -> dict[str, Any]:
    wls = db.scalars(
        select(Watchlist).where((Watchlist.owner_id == user.id) | (Watchlist.is_shared.is_(True))).order_by(Watchlist.id.desc())
    ).all()
    hits = db.scalars(
        select(WatchlistHit).where(WatchlistHit.watchlist_id.in_([w.id for w in wls])).order_by(WatchlistHit.id.desc()).limit(50)
    ).all() if wls else []
    return {
        "watchlists": [{"id": w.id, "name": w.name, "is_shared": w.is_shared, "created_at": w.created_at.isoformat()} for w in wls],
        "hits": [
            {"id": h.id, "watchlist_id": h.watchlist_id, "observable_id": h.observable_id, "hit_reason": h.hit_reason, "acknowledged": h.acknowledged, "created_at": h.created_at.isoformat()}
            for h in hits
        ],
    }


@router.post("/watchlists")
def create_watchlist(body: WatchlistCreate, db: Session = Depends(get_db), user: User = Depends(require_role("analyst"))) -> dict[str, Any]:
    wl = Watchlist(name=body.name.strip(), owner_id=user.id, is_shared=body.is_shared)
    db.add(wl)
    db.commit()
    return {"id": wl.id, "name": wl.name, "is_shared": wl.is_shared}


@router.post("/watchlists/{watchlist_id}/items")
def add_watchlist_item(watchlist_id: int, body: WatchlistItemAdd, db: Session = Depends(get_db), user: User = Depends(require_role("analyst"))) -> dict[str, Any]:
    wl = db.get(Watchlist, watchlist_id)
    if wl is None or (wl.owner_id != user.id and not wl.is_shared and user.role != "admin"):
        raise HTTPException(status_code=404, detail="Watchlist not found")
    try:
        norm = normalize_observable(body.observable)
    except NormalizationError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    item = WatchlistItem(watchlist_id=wl.id, observable_key=norm.stable_key, obs_type=norm.obs_type.value, note=body.note)
    db.add(item)
    db.commit()
    new_hits = evaluate_watchlists(db)
    return {"id": item.id, "observable_key": item.observable_key, "new_hits": new_hits}


@router.post("/allowlists")
def create_allowlist(body: AllowlistCreate, db: Session = Depends(get_db), user: User = Depends(require_role("lead"))) -> dict[str, Any]:
    try:
        entry = add_allowlist_entry(db, body.observable, body.reason, user.id, user.username, body.ttl_days)
    except NormalizationError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return {"id": entry.id, "observable_key": entry.observable_key, "expires_at": entry.expires_at.isoformat() if entry.expires_at else None}


@router.get("/investigations")
def list_investigations(db: Session = Depends(get_db), user: User = Depends(require_role("viewer"))) -> dict[str, Any]:
    stmt = select(Investigation).order_by(Investigation.id.desc())
    if user.role not in ("lead", "admin"):
        stmt = stmt.where(Investigation.owner_id == user.id)
    invs = db.scalars(stmt).all()
    return {
        "investigations": [
            {"id": i.id, "title": i.title, "status": i.status, "ticket_ref": i.ticket_ref, "tags": i.tags, "created_at": i.created_at.isoformat()}
            for i in invs
        ]
    }


@router.post("/investigations")
def create_investigation(body: InvestigationCreate, db: Session = Depends(get_db), user: User = Depends(require_role("analyst"))) -> dict[str, Any]:
    inv = Investigation(title=body.title.strip(), ticket_ref=body.ticket_ref.strip(), owner_id=user.id, tags=body.tags)
    db.add(inv)
    db.flush()
    append_audit_log(db, user.id, user.username, "investigation.create", "investigation", str(inv.id))
    db.commit()
    return {"id": inv.id, "title": inv.title, "status": inv.status}


@router.get("/investigations/{inv_id}")
def get_investigation(inv_id: int, db: Session = Depends(get_db), user: User = Depends(require_role("viewer"))) -> dict[str, Any]:
    inv = db.get(Investigation, inv_id)
    if inv is None or (inv.owner_id != user.id and user.role not in ("lead", "admin")):
        raise HTTPException(status_code=404, detail="Investigation not found")
    items = db.scalars(select(InvestigationItem).where(InvestigationItem.investigation_id == inv.id)).all()
    notes = db.scalars(
        select(Note).where(Note.target_type == "investigation", Note.target_id == str(inv.id)).order_by(Note.id.asc())
    ).all()
    visible_notes = [n for n in notes if not n.is_private or n.author_id == user.id]
    return {
        "investigation": {"id": inv.id, "title": inv.title, "status": inv.status, "ticket_ref": inv.ticket_ref, "tags": inv.tags},
        "items": [{"id": it.id, "observable_key": it.observable_key, "evidence_snapshot": it.evidence_snapshot} for it in items],
        "notes": [{"id": n.id, "body": n.body, "is_private": n.is_private, "created_at": n.created_at.isoformat()} for n in visible_notes],
    }


@router.post("/investigations/{inv_id}/items")
def add_investigation_item(inv_id: int, body: InvestigationItemAdd, db: Session = Depends(get_db), user: User = Depends(require_role("analyst"))) -> dict[str, Any]:
    inv = db.get(Investigation, inv_id)
    if inv is None or (inv.owner_id != user.id and user.role not in ("lead", "admin")):
        raise HTTPException(status_code=404, detail="Investigation not found")
    try:
        res = lookup_observable(db, body.observable)
    except NormalizationError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    obs = db.scalar(select(Observable).where(Observable.stable_key == f"{res.obs_type}:{res.canonical_value}"))
    snap = {"defanged_value": res.defanged_value, "match_kind": res.match_kind.value, "assessment": res.assessment, "evidence_count": len(res.evidence)}
    item = InvestigationItem(
        investigation_id=inv.id,
        observable_id=obs.id if obs else None,
        observable_key=f"{res.obs_type}:{res.canonical_value}",
        evidence_snapshot=snap,
    )
    db.add(item)
    db.commit()
    return {"id": item.id, "observable_key": item.observable_key, "snapshot": snap}


@router.post("/investigations/{inv_id}/notes")
def add_investigation_note(inv_id: int, body: NoteCreate, db: Session = Depends(get_db), user: User = Depends(require_role("analyst"))) -> dict[str, Any]:
    inv = db.get(Investigation, inv_id)
    if inv is None or (inv.owner_id != user.id and user.role not in ("lead", "admin")):
        raise HTTPException(status_code=404, detail="Investigation not found")
    note = Note(target_type="investigation", target_id=str(inv.id), author_id=user.id, body=body.body.strip(), is_private=body.is_private)
    db.add(note)
    db.commit()
    return {"id": note.id, "is_private": note.is_private}


@router.get("/saved-searches")
def list_saved_searches(db: Session = Depends(get_db), user: User = Depends(require_role("viewer"))) -> dict[str, Any]:
    rows = db.scalars(select(SavedSearch).where(SavedSearch.owner_id == user.id).order_by(SavedSearch.id.desc())).all()
    return {"saved_searches": [{"id": r.id, "name": r.name, "query_params": r.query_params} for r in rows]}


@router.post("/saved-searches")
def create_saved_search(body: SavedSearchCreate, db: Session = Depends(get_db), user: User = Depends(require_role("analyst"))) -> dict[str, Any]:
    row = SavedSearch(name=body.name.strip(), owner_id=user.id, query_params=body.query_params)
    db.add(row)
    db.commit()
    return {"id": row.id, "name": row.name}


@router.post("/logs/analyze")
async def analyze_log_file(file: UploadFile = File(...), db: Session = Depends(get_db), _user: User = Depends(require_role("analyst"))) -> dict[str, Any]:
    content = await file.read()
    try:
        return analyze_local_log_stream(db, io.BytesIO(content))
    except ValueError as exc:
        raise HTTPException(status_code=413, detail=str(exc)) from exc
