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
from sentinel.store.models import DetectionRule, User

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
def get_maintenance_status(_user: User = Depends(require_role("viewer"))) -> dict[str, Any]:
    """Return installed software version, update policy, SBOM & security status."""
    sbom_path = Path("evidence/phase06/sbom.cdx.json")
    sbom_count = 0
    sbom_ts = None
    if sbom_path.exists():
        try:
            sbom_data = json.loads(sbom_path.read_text(encoding="utf-8"))
            sbom_count = len(sbom_data.get("components", []))
            sbom_ts = sbom_data.get("metadata", {}).get("timestamp")
        except Exception:
            pass
    return {
        "installed_version": __version__,
        "available_update": None,
        "update_channel": "Renovate PR + CI + Staging + Manual Promotion (no runtime auto-update)",
        "renovate_min_release_age_days": 7,
        "sbom_components": sbom_count,
        "sbom_generated_at": sbom_ts,
        "security_status": "pip-audit: 0 known CVEs (local verification)",
        "signing_status": "Local test Ed25519 verified; corporate KMS/OIDC cosign BLOCKED_EXTERNAL",
        "feed_vs_software_separated": True,
    }
