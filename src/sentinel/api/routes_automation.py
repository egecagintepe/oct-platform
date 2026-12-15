"""Phase 04 API Router: Automation rules, dry-run, approvals, notifications, service tokens, and exports."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from sentinel.audit.logger import append_audit_log
from sentinel.auth.passwords import generate_token, hash_token
from sentinel.auth.session import require_role
from sentinel.automation.engine import decide_approval, execute_rule, simulate_rule
from sentinel.export.formats import query_export_eligible_claims, render_export
from sentinel.store.db import get_db
from sentinel.store.models import (
    Approval,
    AutomationExecution,
    AutomationRuleVersion,
    ExportSnapshot,
    NotificationDelivery,
    ServiceToken,
    User,
)

router = APIRouter(prefix="/api/v1", tags=["automation-connect"])


class RuleSimulateRequest(BaseModel):
    trigger_payload: dict[str, Any] = Field(default_factory=dict)


class ApprovalDecisionRequest(BaseModel):
    decision: str = Field(pattern="^(approved|rejected)$")


class ServiceTokenCreate(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    scopes: list[str] = Field(default_factory=lambda: ["export:read"])
    ttl_days: int = Field(default=90, ge=1, le=365)


@router.get("/automation/rules")
def list_rules(db: Session = Depends(get_db), _user: User = Depends(require_role("viewer"))) -> dict[str, Any]:
    rules = db.scalars(select(AutomationRuleVersion).order_by(AutomationRuleVersion.id.asc())).all()
    return {
        "rules": [
            {
                "id": r.id,
                "rule_key": r.rule_key,
                "version": r.version,
                "name": r.name,
                "trigger_type": r.trigger_type,
                "conditions": r.conditions,
                "actions": r.actions,
                "enabled": r.enabled,
                "simulated_ok": r.simulated_ok,
                "cooldown_seconds": r.cooldown_seconds,
            }
            for r in rules
        ]
    }


@router.post("/automation/rules/{rule_id}/simulate")
def api_simulate_rule(rule_id: int, body: RuleSimulateRequest, db: Session = Depends(get_db), _user: User = Depends(require_role("analyst"))) -> dict[str, Any]:
    try:
        ex = simulate_rule(db, rule_id, body.trigger_payload)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return {"execution_id": ex.id, "is_dry_run": ex.is_dry_run, "status": ex.status, "step_results": ex.step_results}


@router.post("/automation/rules/{rule_id}/toggle")
def api_toggle_rule(rule_id: int, enabled: bool, db: Session = Depends(get_db), user: User = Depends(require_role("lead"))) -> dict[str, Any]:
    rule = db.get(AutomationRuleVersion, rule_id)
    if rule is None:
        raise HTTPException(status_code=404, detail="Rule not found")
    if enabled and not rule.simulated_ok:
        raise HTTPException(status_code=400, detail="Rule must pass dry-run simulation before enabling")
    rule.enabled = enabled
    append_audit_log(db, user.id, user.username, "automation.toggle", "rule", str(rule.id), {"enabled": enabled})
    db.commit()
    return {"id": rule.id, "enabled": rule.enabled}


@router.post("/automation/rules/{rule_id}/execute")
def api_execute_rule(rule_id: int, body: RuleSimulateRequest, db: Session = Depends(get_db), _user: User = Depends(require_role("analyst"))) -> dict[str, Any]:
    try:
        ex = execute_rule(db, rule_id, body.trigger_payload)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"execution_id": ex.id, "is_dry_run": ex.is_dry_run, "status": ex.status, "step_results": ex.step_results}


@router.get("/approvals")
def list_approvals(db: Session = Depends(get_db), _user: User = Depends(require_role("viewer"))) -> dict[str, Any]:
    rows = db.scalars(select(Approval).order_by(Approval.id.desc()).limit(50)).all()
    return {
        "approvals": [
            {
                "id": a.id,
                "execution_id": a.execution_id,
                "target_action": a.target_action,
                "payload_sha256": a.payload_sha256,
                "required_role": a.required_role,
                "status": a.status,
                "expires_at": a.expires_at.isoformat(),
            }
            for a in rows
        ]
    }


@router.post("/approvals/{approval_id}/decide")
def api_decide_approval(approval_id: int, body: ApprovalDecisionRequest, db: Session = Depends(get_db), user: User = Depends(require_role("lead"))) -> dict[str, Any]:
    try:
        appr = decide_approval(db, approval_id, body.decision, user)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    return {"id": appr.id, "status": appr.status}


@router.get("/notifications")
def list_notifications(db: Session = Depends(get_db), _user: User = Depends(require_role("viewer"))) -> dict[str, Any]:
    rows = db.scalars(select(NotificationDelivery).order_by(NotificationDelivery.id.desc()).limit(50)).all()
    return {
        "notifications": [
            {"id": n.id, "channel": n.channel, "group_key": n.group_key, "status": n.status, "summary": n.summary, "created_at": n.created_at.isoformat()}
            for n in rows
        ]
    }


@router.get("/service-tokens")
def list_service_tokens(db: Session = Depends(get_db), _user: User = Depends(require_role("admin"))) -> dict[str, Any]:
    rows = db.scalars(select(ServiceToken).order_by(ServiceToken.id.desc())).all()
    return {
        "tokens": [
            {"id": t.id, "name": t.name, "scopes": t.scopes, "revoked_at": t.revoked_at.isoformat() if t.revoked_at else None, "expires_at": t.expires_at.isoformat() if t.expires_at else None}
            for t in rows
        ]
    }


@router.post("/service-tokens")
def create_service_token(body: ServiceTokenCreate, db: Session = Depends(get_db), user: User = Depends(require_role("admin"))) -> dict[str, Any]:
    raw = "snt_" + generate_token(32)
    tok = ServiceToken(
        name=body.name.strip(),
        token_hash=hash_token(raw),
        scopes=body.scopes,
        created_by=user.id,
        expires_at=datetime.now(UTC) + timedelta(days=body.ttl_days),
    )
    db.add(tok)
    append_audit_log(db, user.id, user.username, "service_token.create", "service_token", body.name.strip())
    db.commit()
    return {"id": tok.id, "name": tok.name, "token_once": raw}


@router.delete("/service-tokens/{token_id}")
def revoke_service_token(token_id: int, db: Session = Depends(get_db), user: User = Depends(require_role("admin"))) -> dict[str, Any]:
    tok = db.get(ServiceToken, token_id)
    if tok is None:
        raise HTTPException(status_code=404, detail="Token not found")
    tok.revoked_at = datetime.now(UTC)
    append_audit_log(db, user.id, user.username, "service_token.revoke", "service_token", str(tok.id))
    db.commit()
    return {"id": tok.id, "revoked": True}


@router.get("/exports/{fmt}")
def export_feed(
    fmt: str,
    limit: int = Query(default=1000, ge=1, le=5000),
    db: Session = Depends(get_db),
    user: User = Depends(require_role("viewer")),
) -> Response:
    items = query_export_eligible_claims(db, limit=limit)
    try:
        ctype, body, etag = render_export(items, fmt)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    db.add(ExportSnapshot(format=fmt, etag=etag, record_count=len(items), created_by=user.id))
    append_audit_log(db, user.id, user.username, "export.pull", "export", fmt, {"count": len(items), "etag": etag})
    db.commit()
    return Response(content=body, media_type=ctype, headers={"ETag": f'"{etag}"'})
