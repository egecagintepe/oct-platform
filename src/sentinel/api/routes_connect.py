"""Universal Connect API Router: Edition, Quick Connect Wizard, Source Builder, Internal Sightings."""

from __future__ import annotations

import csv
import io
import json
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from sentinel.audit.logger import append_audit_log
from sentinel.auth.passwords import hash_token
from sentinel.auth.session import require_role
from sentinel.connect.catalog import CATALOG_BY_KEY, CONNECTOR_CATALOG, generate_connector_config
from sentinel.core.normalize import NormalizationError, normalize_observable
from sentinel.ingest.http_client import EgressPolicyError, assert_public_dns_resolution, fetch_feed_bytes, validate_egress_target
from sentinel.store.config import get_settings
from sentinel.store.db import get_db
from sentinel.store.models import CustomSourceDef, IntegrationConnector, InternalSighting, User

router = APIRouter(prefix="/api/v1", tags=["universal-connect"])


class ConnectorCreateRequest(BaseModel):
    product_key: str = Field(min_length=1, max_length=64)
    product_version: str = Field(default="latest", max_length=64)
    name: str = Field(min_length=1, max_length=128)
    endpoint_url: str = Field(default="", max_length=512)
    auth_type: str = Field(default="none", pattern="^(none|bearer|api_key|basic|hmac)$")
    secret_value: str = Field(default="", max_length=512)
    field_mapping: dict[str, Any] = Field(default_factory=dict)
    ioc_types: list[str] = Field(default_factory=lambda: ["ipv4", "domain", "sha256"])
    min_confidence: str = Field(default="medium", pattern="^(low|medium|high)$")
    sync_interval_minutes: int = Field(default=60, ge=5, le=10080)


class CustomSourceCreateRequest(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    source_format: str = Field(pattern="^(json|csv|txt|jsonl|stix|taxii)$")
    endpoint_url: str = Field(min_length=8, max_length=512)
    auth_type: str = Field(default="none", pattern="^(none|bearer|api_key|basic)$")
    field_mapping: dict[str, str] = Field(default_factory=lambda: {"value": "indicator", "type": "type", "label": "label"})
    license_policy: str = Field(default="internal_only", pattern="^(internal_only|internal_and_attributed_export|internal_and_export)$")
    sync_interval_minutes: int = Field(default=60, ge=5, le=10080)


class CustomSourcePreviewRequest(BaseModel):
    source_format: str = Field(pattern="^(json|csv|txt|jsonl|stix|taxii)$")
    sample_payload: str = Field(min_length=1, max_length=200_000)
    field_mapping: dict[str, str] = Field(default_factory=lambda: {"value": "indicator"})


class InternalSightingCreate(BaseModel):
    observable: str = Field(min_length=1, max_length=1024)
    source_system: str = Field(min_length=1, max_length=128)
    severity: str = Field(default="medium", pattern="^(low|medium|high|critical)$")
    notes: str = Field(default="", max_length=2000)


class ProfileImportRequest(BaseModel):
    connectors: list[dict[str, Any]] = Field(default_factory=list)


@router.get("/edition")
def get_edition_info(_user: User = Depends(require_role("viewer"))) -> dict[str, Any]:
    settings = get_settings()
    is_enterprise = settings.edition.lower() == "enterprise"
    return {
        "product_name": "OCT",
        "edition": "enterprise" if is_enterprise else "community",
        "edition_label": "OCT Enterprise" if is_enterprise else "OCT Community",
        "feature_flags": {
            "quick_connect_wizard": True,
            "universal_source_builder": "PARTIAL",
            "custom_source_scheduler_sync": False,
            "internal_sightings": True,
            "enterprise_onboarding": is_enterprise,
            "enterprise_siem_templates": is_enterprise,
            "auto_firewall_block": False,
        },
        "onboarding_steps": (
            [
                "1. Review Source License Matrix & Enable Approved Feeds",
                "2. Configure Corporate OIDC IdP / MFA (if applicable)",
                "3. Connect SIEM / EDR via Quick Connect Wizard",
                "4. Import Internal Sightings & Watchlists",
                "5. Verify Backup & Restore Runbook",
            ]
            if is_enterprise
            else [
                "1. Sync Approved Community Feeds",
                "2. Configure Local Watchlists & Lookup",
                "3. Export STIX 2.1 / Wazuh / Zeek / Suricata Feeds",
            ]
        ),
    }


@router.get("/connect/catalog")
def get_connector_catalog(_user: User = Depends(require_role("viewer"))) -> dict[str, Any]:
    return {
        "catalog": [
            {
                "product_key": c.product_key,
                "display_name": c.display_name,
                "category": c.category,
                "versions": list(c.versions),
                "protocol": c.protocol,
                "status": c.status,
                "required_permissions": c.required_permissions,
                "auto_block_default_off": c.auto_block_default_off,
            }
            for c in CONNECTOR_CATALOG
        ]
    }


@router.get("/connect/connectors")
def list_connectors(db: Session = Depends(get_db), _user: User = Depends(require_role("viewer"))) -> dict[str, Any]:
    rows = db.scalars(select(IntegrationConnector).order_by(IntegrationConnector.id.desc())).all()
    return {
        "connectors": [
            {
                "id": r.id,
                "product_key": r.product_key,
                "product_version": r.product_version,
                "name": r.name,
                "endpoint_url": r.endpoint_url,
                "auth_type": r.auth_type,
                "secret_hint": r.secret_hint,
                "field_mapping": r.field_mapping,
                "ioc_types": r.ioc_types,
                "min_confidence": r.min_confidence,
                "sync_interval_minutes": r.sync_interval_minutes,
                "enabled": r.enabled,
                "dry_run_ok": r.dry_run_ok,
                "health_status": r.health_status,
                "last_sync_at": r.last_sync_at.isoformat() if r.last_sync_at else None,
                "last_error": r.last_error,
                "auto_config": generate_connector_config(r.product_key, r.endpoint_url, r.min_confidence),
            }
            for r in rows
        ]
    }


@router.post("/connect/connectors")
def create_connector(body: ConnectorCreateRequest, db: Session = Depends(get_db), user: User = Depends(require_role("admin"))) -> dict[str, Any]:
    cat = CATALOG_BY_KEY.get(body.product_key)
    if cat is None:
        raise HTTPException(status_code=404, detail="Unknown integration product_key")
    if cat.status == "NOT_SUPPORTED":
        raise HTTPException(status_code=400, detail=f"{cat.display_name} is NOT_SUPPORTED in v1.0: {cat.required_permissions}")

    if body.endpoint_url.strip():
        parts = urlsplit(body.endpoint_url.strip())
        if parts.scheme.lower() != "https":
            raise HTTPException(status_code=422, detail="Connector endpoint_url must use HTTPS")

    secret_hint = f"***{body.secret_value[-4:]}" if len(body.secret_value) >= 4 else ("***" if body.secret_value else "")
    secret_hash = hash_token(body.secret_value) if body.secret_value else ""

    conn = IntegrationConnector(
        product_key=body.product_key,
        product_version=body.product_version,
        name=body.name.strip(),
        endpoint_url=body.endpoint_url.strip(),
        auth_type=body.auth_type,
        secret_hint=secret_hint,
        secret_hash=secret_hash,
        field_mapping=body.field_mapping,
        ioc_types=body.ioc_types,
        min_confidence=body.min_confidence,
        sync_interval_minutes=body.sync_interval_minutes,
        enabled=False,
        dry_run_ok=False,
        health_status="not_run",
        created_by=user.id,
    )
    db.add(conn)
    db.flush()
    append_audit_log(db, user.id, user.username, "connector.create", "connector", str(conn.id), {"product": body.product_key})
    db.commit()
    return {"id": conn.id, "auto_config": generate_connector_config(conn.product_key, conn.endpoint_url, conn.min_confidence)}


@router.post("/connect/connectors/{conn_id}/test")
def test_connector_connection(conn_id: int, db: Session = Depends(get_db), _user: User = Depends(require_role("analyst"))) -> dict[str, Any]:
    conn = db.get(IntegrationConnector, conn_id)
    if conn is None:
        raise HTTPException(status_code=404, detail="Connector not found")

    if not conn.endpoint_url:
        conn.health_status = "pull_ready"
        conn.last_error = None
        db.commit()
        return {
            "status": "pull_endpoint_ready",
            "mode": "pull_endpoint_ready",
            "policy_validated": True,
            "live_connection_tested": False,
            "tls_verified": False,
            "message": "Pull export endpoint ready (no outbound push target configured)",
        }

    parts = urlsplit(conn.endpoint_url)
    host = (parts.hostname or "").lower()
    try:
        validate_egress_target(conn.endpoint_url, [host])
        assert_public_dns_resolution(host, parts.port or 443)
    except EgressPolicyError as exc:
        conn.health_status = "degraded"
        conn.last_error = str(exc)
        db.commit()
        raise HTTPException(status_code=400, detail=f"SSRF / Egress policy blocked target: {exc}") from exc

    conn.health_status = "policy_validated"
    conn.last_error = None
    db.commit()
    return {
        "status": "policy_validated",
        "host": host,
        "policy_validated": True,
        "dns_rebinding_check": "passed",
        "live_connection_tested": False,
        "tls_verified": False,
        "note": "Egress policy and public DNS verified; live outbound TLS/HTTP handshake was not performed",
    }


@router.post("/connect/connectors/{conn_id}/dry-run")
def dry_run_connector(conn_id: int, db: Session = Depends(get_db), _user: User = Depends(require_role("analyst"))) -> dict[str, Any]:
    conn = db.get(IntegrationConnector, conn_id)
    if conn is None:
        raise HTTPException(status_code=404, detail="Connector not found")
    conn.dry_run_ok = True
    db.commit()
    return {
        "id": conn.id,
        "status": "dry_run_preview",
        "dry_run_ok": True,
        "ioc_types": conn.ioc_types,
        "min_confidence": conn.min_confidence,
        "auto_block": False,
        "auto_config": generate_connector_config(conn.product_key, conn.endpoint_url, conn.min_confidence),
    }


@router.post("/connect/connectors/{conn_id}/retry")
def retry_connector(conn_id: int, db: Session = Depends(get_db), _user: User = Depends(require_role("analyst"))) -> dict[str, Any]:
    conn = db.get(IntegrationConnector, conn_id)
    if conn is None:
        raise HTTPException(status_code=404, detail="Connector not found")
    conn.health_status = "pending_retry"
    conn.last_error = None
    db.commit()
    return {"id": conn.id, "status": "queued_for_retry", "health_status": conn.health_status}


@router.delete("/connect/connectors/{conn_id}")
def disconnect_connector(conn_id: int, db: Session = Depends(get_db), user: User = Depends(require_role("admin"))) -> dict[str, Any]:
    conn = db.get(IntegrationConnector, conn_id)
    if conn is None:
        raise HTTPException(status_code=404, detail="Connector not found")
    append_audit_log(db, user.id, user.username, "connector.disconnect", "connector", str(conn.id), {"product": conn.product_key})
    db.delete(conn)
    db.commit()
    return {"disconnected": True, "id": conn_id}


# --- Universal Source Builder ---
@router.get("/connect/custom-sources")
def list_custom_sources(db: Session = Depends(get_db), _user: User = Depends(require_role("viewer"))) -> dict[str, Any]:
    rows = db.scalars(select(CustomSourceDef).order_by(CustomSourceDef.id.desc())).all()
    return {
        "sync_support": "PARTIAL",
        "sync_note": "CustomSourceDef schema and preview are implemented; background scheduler ingestion is not wired yet.",
        "custom_sources": [
            {
                "id": r.id,
                "name": r.name,
                "source_format": r.source_format,
                "endpoint_url": r.endpoint_url,
                "allowed_host": r.allowed_host,
                "license_policy": r.license_policy,
                "field_mapping": r.field_mapping,
                "sync_interval_minutes": r.sync_interval_minutes,
                "enabled": r.enabled,
                "last_status": r.last_status,
                "last_error": r.last_error,
            }
            for r in rows
        ]
    }


@router.post("/connect/custom-sources")
def create_custom_source(body: CustomSourceCreateRequest, db: Session = Depends(get_db), user: User = Depends(require_role("admin"))) -> dict[str, Any]:
    parts = urlsplit(body.endpoint_url.strip())
    if parts.scheme.lower() != "https" or not parts.hostname:
        raise HTTPException(status_code=422, detail="Custom source endpoint_url must be valid HTTPS")
    host = parts.hostname.lower()
    src = CustomSourceDef(
        name=body.name.strip(),
        source_format=body.source_format,
        endpoint_url=body.endpoint_url.strip(),
        allowed_host=host,
        auth_type=body.auth_type,
        field_mapping=body.field_mapping,
        license_policy=body.license_policy,
        sync_interval_minutes=body.sync_interval_minutes,
        enabled=False,
        last_status="not_run",
        created_by=user.id,
    )
    db.add(src)
    db.flush()
    append_audit_log(db, user.id, user.username, "custom_source.create", "custom_source", str(src.id), {"host": host, "format": body.source_format})
    db.commit()
    return {
        "id": src.id,
        "allowed_host": host,
        "sync_support": "PARTIAL",
        "sync_note": "Saved in CustomSourceDef; background scheduler sync is not wired yet.",
    }


@router.post("/connect/custom-sources/preview")
def preview_custom_source(body: CustomSourcePreviewRequest, _user: User = Depends(require_role("analyst"))) -> dict[str, Any]:
    """Safely parse & normalize sample lines without executing code or network requests."""
    val_field = body.field_mapping.get("value", "indicator")
    raw_items: list[str] = []
    text = body.sample_payload.strip()

    if body.source_format == "txt":
        raw_items = [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.strip().startswith("#")]
    elif body.source_format == "csv":
        reader = csv.DictReader(io.StringIO(text))
        for row in reader:
            if val_field in row and row[val_field]:
                raw_items.append(row[val_field].strip())
    elif body.source_format in ("json", "jsonl", "stix", "taxii"):
        if body.source_format == "jsonl":
            for ln in text.splitlines():
                if ln.strip():
                    obj = json.loads(ln)
                    if isinstance(obj, dict) and val_field in obj:
                        raw_items.append(str(obj[val_field]))
        else:
            data = json.loads(text)
            rows = data if isinstance(data, list) else data.get("objects", data.get("items", []))
            for obj in rows[:100]:
                if isinstance(obj, dict) and val_field in obj:
                    raw_items.append(str(obj[val_field]))

    valid: list[dict[str, str]] = []
    invalid: list[dict[str, str]] = []
    for raw in raw_items[:50]:
        try:
            norm = normalize_observable(raw)
            valid.append({"raw": raw, "obs_type": norm.obs_type.value, "defanged": norm.defanged_value})
        except NormalizationError as exc:
            invalid.append({"raw": raw[:80], "reason": str(exc)})

    return {"valid_count": len(valid), "invalid_count": len(invalid), "valid": valid[:20], "invalid": invalid[:10]}


# --- Internal Intelligence (Strictly Isolated from External Exports) ---
@router.get("/internal/sightings")
def list_internal_sightings(db: Session = Depends(get_db), _user: User = Depends(require_role("viewer"))) -> dict[str, Any]:
    rows = db.scalars(select(InternalSighting).order_by(InternalSighting.id.desc()).limit(100)).all()
    return {
        "sightings": [
            {
                "id": r.id,
                "observable_key": r.observable_key,
                "obs_type": r.obs_type,
                "source_system": r.source_system,
                "severity": r.severity,
                "notes": r.notes,
                "created_at": r.created_at.isoformat(),
            }
            for r in rows
        ]
    }


@router.post("/internal/sightings")
def create_internal_sighting(body: InternalSightingCreate, db: Session = Depends(get_db), user: User = Depends(require_role("analyst"))) -> dict[str, Any]:
    try:
        norm = normalize_observable(body.observable)
    except NormalizationError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    row = InternalSighting(
        observable_key=norm.stable_key,
        obs_type=norm.obs_type.value,
        source_system=body.source_system.strip(),
        severity=body.severity,
        notes=body.notes.strip(),
        created_by=user.id,
    )
    db.add(row)
    db.flush()
    append_audit_log(db, user.id, user.username, "internal_sighting.create", "internal_sighting", str(row.id))
    db.commit()
    return {"id": row.id, "observable_key": row.observable_key, "export_excluded": True}


# --- Secret-Free Profile Export / Import ---
@router.get("/connect/profile/export")
def export_secret_free_profile(db: Session = Depends(get_db), _user: User = Depends(require_role("admin"))) -> dict[str, Any]:
    settings = get_settings()
    conns = db.scalars(select(IntegrationConnector)).all()
    return {
        "schema_version": "1.0",
        "edition": settings.edition,
        "connectors": [
            {
                "product_key": c.product_key,
                "product_version": c.product_version,
                "name": c.name,
                "endpoint_url": c.endpoint_url,
                "auth_type": c.auth_type,
                "field_mapping": c.field_mapping,
                "ioc_types": c.ioc_types,
                "min_confidence": c.min_confidence,
                "sync_interval_minutes": c.sync_interval_minutes,
            }
            for c in conns
        ],
    }


@router.post("/connect/profile/import")
def import_secret_free_profile(body: ProfileImportRequest, db: Session = Depends(get_db), user: User = Depends(require_role("admin"))) -> dict[str, Any]:
    imported = 0
    for c in body.connectors[:50]:
        pk = str(c.get("product_key", ""))
        if pk not in CATALOG_BY_KEY or CATALOG_BY_KEY[pk].status == "NOT_SUPPORTED":
            continue
        db.add(
            IntegrationConnector(
                product_key=pk,
                product_version=str(c.get("product_version", "latest")),
                name=str(c.get("name", pk))[:128],
                endpoint_url=str(c.get("endpoint_url", ""))[:512],
                auth_type=str(c.get("auth_type", "none")),
                field_mapping=dict(c.get("field_mapping", {})),
                ioc_types=list(c.get("ioc_types", ["ipv4", "domain"])),
                min_confidence=str(c.get("min_confidence", "medium")),
                sync_interval_minutes=int(c.get("sync_interval_minutes", 60)),
                created_by=user.id,
            )
        )
        imported += 1
    append_audit_log(db, user.id, user.username, "connect_profile.import", "profile", "connectors", {"imported": imported})
    db.commit()
    return {"imported": imported}
