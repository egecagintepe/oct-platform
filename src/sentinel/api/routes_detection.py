"""Detection Center (Sigma/YARA validation & approved rule export) + Maintenance Status."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import yaml
from fastapi import APIRouter, Depends, HTTPException, Response
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from sentinel import __version__
from sentinel.audit.logger import append_audit_log
from sentinel.auth.session import require_role
from sentinel.store.db import get_db
from sentinel.store.models import DetectionRule, MaintenanceRecord, User

router = APIRouter(prefix="/api/v1", tags=["detection-maintenance"])

_YARA_RULE_RE = re.compile(r"^\s*(?:private\s+)?rule\s+[A-Za-z_][A-Za-z0-9_]*\s*\{[\s\S]*condition\s*:[\s\S]*\}\s*$")


class DetectionRuleCreate(BaseModel):
    rule_format: str = Field(pattern="^(sigma|yara)$")
    name: str = Field(min_length=1, max_length=128)
    author: str = Field(default="local-soc", max_length=128)
    license_name: str = Field(default="DRL-1.1", max_length=64)
    content: str = Field(min_length=10, max_length=65536)


def validate_detection_rule(rule_format: str, content: str) -> tuple[bool, str]:
    if rule_format == "sigma":
        try:
            doc = yaml.safe_load(content)
        except yaml.YAMLError as exc:
            return False, f"Invalid YAML: {exc}"
        if not isinstance(doc, dict):
            return False, "Sigma rule must be a YAML mapping"
        for req in ("title", "logsource", "detection"):
            if req not in doc:
                return False, f"Sigma rule missing required field '{req}'"
        return True, "Valid Sigma structure"

    if rule_format == "yara":
        if not _YARA_RULE_RE.match(content):
            return False, "YARA rule must declare 'rule <ident> { ... condition: ... }'"
        return True, "Valid YARA structure"

    return False, "Unsupported rule format"


@router.get("/detection/rules")
def list_detection_rules(db: Session = Depends(get_db), _user: User = Depends(require_role("viewer"))) -> dict[str, Any]:
    rows = db.scalars(select(DetectionRule).order_by(DetectionRule.id.desc())).all()
    return {
        "rules": [
            {
                "id": r.id,
                "rule_format": r.rule_format,
                "name": r.name,
                "author": r.author,
                "license_name": r.license_name,
                "status": r.status,
                "version": r.version,
                "validation_ok": r.validation_ok,
                "created_at": r.created_at.isoformat(),
            }
            for r in rows
        ]
    }


@router.post("/detection/rules")
def create_detection_rule(body: DetectionRuleCreate, db: Session = Depends(get_db), user: User = Depends(require_role("analyst"))) -> dict[str, Any]:
    ok, msg = validate_detection_rule(body.rule_format, body.content)
    if not ok:
        raise HTTPException(status_code=422, detail=msg)
    rule = DetectionRule(
        rule_format=body.rule_format,
        name=body.name.strip(),
        author=body.author.strip(),
        license_name=body.license_name.strip(),
        status="draft",
        version=1,
        content=body.content,
        validation_ok=True,
        created_by=user.id,
    )
    db.add(rule)
    db.flush()
    append_audit_log(db, user.id, user.username, "detection_rule.create", "detection_rule", str(rule.id))
    db.commit()
    return {"id": rule.id, "status": rule.status, "validation_ok": rule.validation_ok, "message": msg}


@router.post("/detection/rules/{rule_id}/approve")
def approve_detection_rule(rule_id: int, db: Session = Depends(get_db), user: User = Depends(require_role("lead"))) -> dict[str, Any]:
    rule = db.get(DetectionRule, rule_id)
    if rule is None:
        raise HTTPException(status_code=404, detail="Detection rule not found")
    if not rule.validation_ok:
        raise HTTPException(status_code=400, detail="Rule failed validation")
    rule.status = "approved"
    append_audit_log(db, user.id, user.username, "detection_rule.approve", "detection_rule", str(rule.id))
    db.commit()
    return {"id": rule.id, "status": rule.status}


@router.get("/detection/rules/{rule_id}/export")
def export_detection_rule(rule_id: int, db: Session = Depends(get_db), _user: User = Depends(require_role("viewer"))) -> Response:
    rule = db.get(DetectionRule, rule_id)
    if rule is None:
        raise HTTPException(status_code=404, detail="Detection rule not found")
    if rule.status != "approved":
        raise HTTPException(status_code=403, detail="Only approved rules can be exported")
    ctype = "application/x-yaml" if rule.rule_format == "sigma" else "text/plain"
    return Response(content=rule.content, media_type=ctype)


@router.get("/maintenance/status")
def get_maintenance_status(db: Session = Depends(get_db), _user: User = Depends(require_role("viewer"))) -> dict[str, Any]:
    """Return real persisted maintenance, audit, SBOM, and release/rollback status (DB first, verified file fallback)."""
    rec = db.scalar(select(MaintenanceRecord).order_by(MaintenanceRecord.id.desc()))
    if rec is not None:
        pip_txt = "scan_failed" if rec.pip_audit_vulns < 0 else f"{rec.pip_audit_vulns} vulns"
        npm_txt = "scan_failed" if rec.npm_audit_vulns < 0 else f"{rec.npm_audit_vulns} vulns"
        return {
            "installed_version": rec.installed_version,
            "available_update": rec.available_update,
            "update_channel": rec.update_channel,
            "renovate_min_release_age_days": rec.renovate_min_release_age_days,
            "sbom_components": rec.sbom_components,
            "sbom_generated_at": rec.recorded_at.isoformat(),
            "security_status": f"pip-audit: {pip_txt} | npm-audit: {npm_txt}",
            "signing_status": (
                "Ed25519 local test verified; corporate KMS/OIDC cosign BLOCKED_EXTERNAL"
                if rec.signing_verified
                else "Not verified"
            ),
            "last_successful_release": rec.last_successful_release,
            "last_failed_update": rec.last_failed_update,
            "rollback_history": rec.rollback_history,
            "feed_vs_software_separated": True,
        }

    state_path = Path("evidence/aegis03/maintenance_state.json")
    if state_path.exists():
        try:
            data = json.loads(state_path.read_text(encoding="utf-8"))
            if data.get("installed_version") == __version__:
                pip_v = data.get("pip_audit_vulns", -1)
                npm_v = data.get("npm_audit_vulns", -1)
                pip_txt = "scan_failed" if not isinstance(pip_v, int) or pip_v < 0 else f"{pip_v} vulns"
                npm_txt = "scan_failed" if not isinstance(npm_v, int) or npm_v < 0 else f"{npm_v} vulns"
                return {
                    "installed_version": __version__,
                    "available_update": data.get("available_update"),
                    "update_channel": data.get("update_channel", "Renovate PR + CI + Staging + Manual Promotion"),
                    "renovate_min_release_age_days": data.get("renovate_min_release_age_days", 7),
                    "sbom_components": data.get("sbom_components", 0),
                    "sbom_generated_at": data.get("last_check_at"),
                    "security_status": f"pip-audit: {pip_txt} | npm-audit: {npm_txt}",
                    "signing_status": (
                        "Ed25519 local test verified; corporate KMS/OIDC cosign BLOCKED_EXTERNAL"
                        if data.get("signing_verified")
                        else "Not verified"
                    ),
                    "last_successful_release": data.get("last_successful_release"),
                    "last_failed_update": data.get("last_failed_update"),
                    "rollback_history": data.get("rollback_history", []),
                    "feed_vs_software_separated": True,
                }
        except Exception:  # noqa: S110 - unreadable legacy state falls through to the explicit "not_run" response
            pass

    return {
        "installed_version": __version__,
        "available_update": None,
        "update_channel": "Renovate PR + CI + Staging + Manual Promotion",
        "renovate_min_release_age_days": 7,
        "sbom_components": 0,
        "sbom_generated_at": None,
        "security_status": "not_run (execute scripts/maintenance_pipeline.py)",
        "signing_status": "not_run",
        "last_successful_release": None,
        "last_failed_update": None,
        "rollback_history": [],
        "feed_vs_software_separated": True,
    }


@router.post("/maintenance/record")
def record_maintenance_run(
    body: dict[str, Any],
    db: Session = Depends(get_db),
    user: User = Depends(require_role("admin")),
) -> dict[str, Any]:
    """Persist a verified maintenance pipeline run to PostgreSQL."""
    rec = MaintenanceRecord(
        installed_version=str(body.get("installed_version") or __version__)[:32],
        available_update=body.get("available_update"),
        sbom_components=int(body.get("sbom_components") or 0),
        pip_audit_vulns=int(body["pip_audit_vulns"]) if body.get("pip_audit_vulns") is not None else -1,
        npm_audit_vulns=int(body["npm_audit_vulns"]) if body.get("npm_audit_vulns") is not None else -1,
        signing_verified=bool(body.get("signing_verified", False)),
        last_successful_release=body.get("last_successful_release"),
        last_failed_update=body.get("last_failed_update"),
        rollback_history=list(body.get("rollback_history") or []),
    )
    db.add(rec)
    append_audit_log(db, user.id, user.username, "maintenance.record", "maintenance", rec.installed_version)
    db.commit()
    return {"id": rec.id, "installed_version": rec.installed_version}
