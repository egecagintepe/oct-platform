"""FastAPI application factory for Operation Sentinel (/api/v1)."""

from __future__ import annotations

from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from sentinel.api.routes_automation import router as automation_router
from sentinel.api.routes_connect import router as connect_router
from sentinel.api.routes_detection import router as detection_router
from sentinel.api.routes_intel import router as intel_router
from sentinel.api.routes_taxii import router as taxii_router
from sentinel.api.routes_velocity import router as velocity_router
from sentinel.api.schemas import (
    BulkLookupRequest,
    ExtractPreviewRequest,
    LoginRequest,
    LookupRequest,
    PreferenceUpdateRequest,
    SourceToggleRequest,
)
from sentinel.audit.logger import append_audit_log
from sentinel.auth.session import (
    SESSION_COOKIE_NAME,
    authenticate_user,
    create_user_session,
    get_current_user,
    require_role,
)
from sentinel.core.normalize import NormalizationError, extract_observables, normalize_observable
from sentinel.jobs.queue import enqueue_job
from sentinel.services.lookup import bulk_lookup, lookup_observable
from sentinel.store.config import get_settings
from sentinel.store.db import get_db
from sentinel.store.models import (
    Assessment,
    AuditLog,
    EvidenceCurrent,
    FeedRun,
    Observable,
    Source,
    User,
    UserPreference,
    UserSession,
)


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(
        title="Operation Sentinel API",
        version="0.1.0",
        docs_url="/api/v1/docs",
        openapi_url="/api/v1/openapi.json",
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE"],
        allow_headers=["Content-Type", "X-CSRF-Token", "Authorization"],
    )

    @app.exception_handler(HTTPException)
    async def problem_http_handler(request: Request, exc: HTTPException) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status_code,
            media_type="application/problem+json",
            content={
                "type": f"https://sentinel.local/errors/{exc.status_code}",
                "title": exc.detail if isinstance(exc.detail, str) else "HTTP Error",
                "status": exc.status_code,
                "detail": exc.detail,
                "instance": str(request.url.path),
            },
        )

    @app.get("/api/v1/healthz")
    def healthz() -> dict[str, str]:
        return {"status": "ok", "service": "sentinel-api"}

    @app.get("/api/v1/readyz")
    def readyz(db: Session = Depends(get_db)) -> dict[str, Any]:
        db.execute(text("SELECT 1"))
        source_count = db.scalar(select(func.count(Source.id))) or 0
        return {"status": "ready", "db": "ok", "sources_seeded": source_count}

    # --- Auth & Preferences ---
    @app.post("/api/v1/auth/login")
    def login(body: LoginRequest, response: Response, db: Session = Depends(get_db)) -> dict[str, Any]:
        user = authenticate_user(db, body.username, body.password)
        sess = create_user_session(db, user)
        append_audit_log(db, user.id, user.username, "auth.login", "user", str(user.id))
        db.commit()
        response.set_cookie(
            key=SESSION_COOKIE_NAME,
            value=sess.id,
            httponly=True,
            samesite="lax",
            secure=settings.cookie_secure,
            max_age=12 * 3600,
            path="/",
        )
        return {
            "user": {"id": user.id, "username": user.username, "display_name": user.display_name, "role": user.role},
            "csrf_token": sess.csrf_token,
        }

    @app.post("/api/v1/auth/logout")
    def logout(request: Request, response: Response, db: Session = Depends(get_db), user: User = Depends(get_current_user)) -> dict[str, str]:
        sid = request.cookies.get(SESSION_COOKIE_NAME)
        if sid:
            sess = db.get(UserSession, sid)
            if sess:
                db.delete(sess)
        append_audit_log(db, user.id, user.username, "auth.logout", "user", str(user.id))
        db.commit()
        response.delete_cookie(SESSION_COOKIE_NAME, path="/")
        return {"status": "logged_out"}

    @app.get("/api/v1/auth/me")
    def me(request: Request, db: Session = Depends(get_db), user: User = Depends(get_current_user)) -> dict[str, Any]:
        pref = db.get(UserPreference, user.id)
        sid = request.cookies.get(SESSION_COOKIE_NAME)
        sess = db.get(UserSession, sid) if sid else None
        return {
            "user": {"id": user.id, "username": user.username, "display_name": user.display_name, "role": user.role},
            "csrf_token": sess.csrf_token if sess else None,
            "preferences": {
                "theme": pref.theme if pref else "system",
                "language": pref.language if pref else "en",
                "density": pref.density if pref else "comfortable",
            },
        }

    @app.put("/api/v1/auth/preferences")
    def update_preferences(body: PreferenceUpdateRequest, db: Session = Depends(get_db), user: User = Depends(get_current_user)) -> dict[str, str]:
        pref = db.get(UserPreference, user.id)
        if pref is None:
            pref = UserPreference(user_id=user.id)
            db.add(pref)
        pref.theme = body.theme
        pref.language = body.language
        pref.density = body.density
        db.commit()
        return {"theme": pref.theme, "language": pref.language, "density": pref.density}

    # --- Lookup & Normalization (POST bodies keep IOCs out of URL query logs) ---
    @app.post("/api/v1/lookup")
    def api_lookup(body: LookupRequest, db: Session = Depends(get_db), _user: User = Depends(require_role("viewer"))) -> dict[str, Any]:
        try:
            res = lookup_observable(db, body.query, hint=body.hint)
        except NormalizationError as exc:
            raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc
        return {
            "query_raw": res.query_raw,
            "obs_type": res.obs_type,
            "canonical_value": res.canonical_value,
            "defanged_value": res.defanged_value,
            "is_private_or_reserved": res.is_private_or_reserved,
            "match_kind": res.match_kind.value,
            "assessment": res.assessment,
            "evidence": [
                {
                    "source_id": e.source_id,
                    "source_name": e.source_name,
                    "claim_key": e.claim_key,
                    "state": e.state,
                    "is_malicious_claim": e.is_malicious_claim,
                    "is_context_only": e.is_context_only,
                    "source_severity": e.source_severity,
                    "threat_label": e.threat_label,
                    "tags": e.tags,
                    "attributes": e.attributes,
                    "first_seen_at": e.first_seen_at,
                    "last_seen_in_feed": e.last_seen_in_feed,
                    "expires_at": e.expires_at,
                    "attribution_text": e.attribution_text,
                }
                for e in res.evidence
            ],
            "matched_observables": res.matched_observables,
        }

    @app.post("/api/v1/lookup/bulk")
    def api_bulk_lookup(body: BulkLookupRequest, db: Session = Depends(get_db), _user: User = Depends(require_role("viewer"))) -> dict[str, Any]:
        results = bulk_lookup(db, body.items)
        return {"total": len(results), "results": results}

    @app.post("/api/v1/normalize/preview")
    def api_extract_preview(body: ExtractPreviewRequest, _user: User = Depends(require_role("viewer"))) -> dict[str, Any]:
        try:
            res = extract_observables(body.text)
        except NormalizationError as exc:
            raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc
        return {
            "valid": [
                {
                    "obs_type": v.obs_type.value,
                    "canonical_value": v.canonical_value,
                    "defanged_value": v.defanged_value,
                    "is_private_or_reserved": v.is_private_or_reserved,
                    "is_ambiguous": v.is_ambiguous,
                    "ambiguity_note": v.ambiguity_note,
                }
                for v in res.valid
            ],
            "invalid": res.invalid,
            "duplicate_count": res.duplicate_count,
        }

    # --- Intelligence Explorer ---
    @app.get("/api/v1/observables")
    def list_observables(
        obs_type: str | None = None,
        state: str | None = None,
        q: str | None = None,
        cursor: int = Query(default=0, ge=0),
        limit: int = Query(default=50, ge=1, le=200),
        db: Session = Depends(get_db),
        _user: User = Depends(require_role("viewer")),
    ) -> dict[str, Any]:
        stmt = (
            select(Observable, Assessment)
            .outerjoin(Assessment, Assessment.observable_id == Observable.id)
            .where(Observable.id > cursor)
        )
        if obs_type:
            stmt = stmt.where(Observable.obs_type == obs_type)
        if state:
            stmt = stmt.where(Assessment.state == state)
        if q:
            stmt = stmt.where(Observable.canonical_value.ilike(f"%{q.strip()}%"))

        rows = db.execute(stmt.order_by(Observable.id.asc()).limit(limit + 1)).all()
        has_more = len(rows) > limit
        page = rows[:limit]
        next_cursor = page[-1][0].id if has_more and page else None

        return {
            "items": [
                {
                    "id": obs.id,
                    "obs_type": obs.obs_type,
                    "canonical_value": obs.canonical_value,
                    "defanged_value": obs.defanged_value,
                    "state": ass.state if ass else "no_data",
                    "confidence_band": ass.confidence_band if ass else "low",
                    "priority_score": ass.priority_score if ass else 0,
                    "evidence_count": ass.evidence_count if ass else 0,
                    "is_disputed": ass.is_disputed if ass else False,
                }
                for obs, ass in page
            ],
            "next_cursor": next_cursor,
        }

    # --- Feed Center & Coverage ---
    @app.get("/api/v1/sources")
    def list_sources(db: Session = Depends(get_db), _user: User = Depends(require_role("viewer"))) -> dict[str, Any]:
        sources = db.scalars(select(Source).order_by(Source.id.asc())).all()
        return {
            "sources": [
                {
                    "id": s.id,
                    "name": s.name,
                    "description": s.description,
                    "license_status": s.license_status,
                    "health_status": s.health_status,
                    "export_policy": s.export_policy,
                    "is_context_only": s.is_context_only,
                    "is_historical_only": s.is_historical_only,
                    "enabled": s.enabled,
                    "sync_interval_minutes": s.sync_interval_minutes,
                    "last_successful_fetch_at": s.last_successful_fetch_at.isoformat() if s.last_successful_fetch_at else None,
                    "last_attempt_at": s.last_attempt_at.isoformat() if s.last_attempt_at else None,
                    "last_error": s.last_error,
                    "attribution_text": s.attribution_text,
                }
                for s in sources
            ]
        }

    @app.get("/api/v1/sources/{source_id}/runs")
    def list_source_runs(source_id: str, db: Session = Depends(get_db), _user: User = Depends(require_role("viewer"))) -> dict[str, Any]:
        runs = db.scalars(
            select(FeedRun).where(FeedRun.source_id == source_id).order_by(FeedRun.id.desc()).limit(25)
        ).all()
        return {
            "runs": [
                {
                    "id": r.id,
                    "status": r.status,
                    "http_status": r.http_status,
                    "records_parsed": r.records_parsed,
                    "records_published": r.records_published,
                    "records_rejected": r.records_rejected,
                    "quarantine_reason": r.quarantine_reason,
                    "started_at": r.started_at.isoformat(),
                    "finished_at": r.finished_at.isoformat() if r.finished_at else None,
                }
                for r in runs
            ]
        }

    @app.post("/api/v1/sources/{source_id}/toggle")
    def toggle_source(source_id: str, body: SourceToggleRequest, db: Session = Depends(get_db), user: User = Depends(require_role("admin"))) -> dict[str, Any]:
        src = db.get(Source, source_id)
        if src is None:
            raise HTTPException(status_code=404, detail="Source not found")
        if body.enabled and src.license_status != "approved":
            raise HTTPException(status_code=400, detail=f"Cannot enable source with license_status={src.license_status}")
        src.enabled = body.enabled
        append_audit_log(db, user.id, user.username, "source.toggle", "source", source_id, {"enabled": body.enabled})
        db.commit()
        return {"id": src.id, "enabled": src.enabled}

    @app.post("/api/v1/sources/{source_id}/sync", status_code=status.HTTP_202_ACCEPTED)
    def trigger_source_sync(source_id: str, db: Session = Depends(get_db), user: User = Depends(require_role("analyst"))) -> dict[str, Any]:
        src = db.get(Source, source_id)
        if src is None:
            raise HTTPException(status_code=404, detail="Source not found")
        if not src.enabled or src.license_status != "approved":
            raise HTTPException(status_code=400, detail="Source is disabled or not license-approved")
        job = enqueue_job(db, "sync_source", source_id, {"source_id": source_id})
        append_audit_log(db, user.id, user.username, "source.sync_requested", "source", source_id, {"job_id": job.id})
        db.commit()
        return {"job_id": job.id, "status": job.status}

    @app.get("/api/v1/coverage")
    def get_coverage(db: Session = Depends(get_db), _user: User = Depends(require_role("viewer"))) -> dict[str, Any]:
        rows = db.execute(
            select(Observable.obs_type, func.count(Observable.id))
            .group_by(Observable.obs_type)
            .order_by(Observable.obs_type.asc())
        ).all()
        counts = {obs_type: count for obs_type, count in rows}

        live_active_iocs = (
            db.scalar(
                select(func.count(func.distinct(EvidenceCurrent.observable_id)))
                .join(Source, Source.id == EvidenceCurrent.source_id)
                .where(
                    Source.is_context_only.is_(False),
                    Source.is_historical_only.is_(False),
                    EvidenceCurrent.state == "active",
                )
            )
            or 0
        )
        historical_iocs = (
            db.scalar(
                select(func.count(func.distinct(EvidenceCurrent.observable_id)))
                .join(Source, Source.id == EvidenceCurrent.source_id)
                .where(Source.is_historical_only.is_(True))
            )
            or 0
        )
        context_only_records = (
            db.scalar(
                select(func.count(func.distinct(EvidenceCurrent.observable_id)))
                .join(Source, Source.id == EvidenceCurrent.source_id)
                .where(Source.is_context_only.is_(True))
            )
            or 0
        )

        return {
            "observable_counts": counts,
            "breakdown": {
                "live_active_iocs": live_active_iocs,
                "historical_research_iocs": historical_iocs,
                "context_only_records": context_only_records,
                "total_unique_observables": sum(counts.values()),
            },
            "coverage_gaps": {
                "active_malware_hash": "Historical ESET research only; live malware hash feed (ThreatFox/MalwareBazaar) requires Auth-Key & commercial approval (BLOCKED_EXTERNAL)",
                "active_phishing_url": "Domain-level phishing via CERT Polska is live; live URL feed (URLhaus/USOM) requires approval (BLOCKED_EXTERNAL)",
            },
        }

    @app.get("/api/v1/audit-logs")
    def get_audit_logs(limit: int = Query(default=50, ge=1, le=200), db: Session = Depends(get_db), _user: User = Depends(require_role("admin"))) -> dict[str, Any]:
        logs = db.scalars(select(AuditLog).order_by(AuditLog.id.desc()).limit(limit)).all()
        return {
            "logs": [
                {
                    "id": l.id,
                    "actor_name": l.actor_name,
                    "action": l.action,
                    "target_type": l.target_type,
                    "target_id": l.target_id,
                    "details": l.details,
                    "entry_hash": l.entry_hash,
                    "created_at": l.created_at.isoformat(),
                }
                for l in logs
            ]
        }

    app.include_router(velocity_router)
    app.include_router(automation_router)
    app.include_router(intel_router)
    app.include_router(detection_router)
    app.include_router(taxii_router)
    app.include_router(connect_router)

    return app
