"""Read-only TAXII 2.1 Discovery and Collection endpoints (license-gated)."""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from sqlalchemy.orm import Session

from sentinel.auth.session import require_role
from sentinel.export.formats import query_export_eligible_claims, render_export
from sentinel.store.db import get_db
from sentinel.store.models import User

router = APIRouter(prefix="/api/v1/taxii2", tags=["taxii2"])

COLLECTION_ID = "sentinel-approved-iocs-v1"


@router.get("/")
def taxii_discovery(_user: User = Depends(require_role("viewer"))) -> Response:
    body = {
        "title": "Operation Sentinel TAXII 2.1 Server (Read-Only)",
        "description": "License-gated STIX 2.1 IOC feed",
        "default": "/api/v1/taxii2/api-root/",
        "api_roots": ["/api/v1/taxii2/api-root/"],
    }
    import json
    return Response(content=json.dumps(body), media_type="application/taxii+json;version=2.1")


@router.get("/api-root/")
def taxii_api_root(_user: User = Depends(require_role("viewer"))) -> Response:
    import json
    body = {
        "title": "Sentinel Approved IOCs",
        "versions": ["application/taxii+json;version=2.1"],
        "max_content_length": 10485760,
    }
    return Response(content=json.dumps(body), media_type="application/taxii+json;version=2.1")


@router.get("/api-root/collections/")
def taxii_collections(_user: User = Depends(require_role("viewer"))) -> Response:
    import json
    body = {
        "collections": [
            {
                "id": COLLECTION_ID,
                "title": "Approved Export-Permitted IOCs",
                "can_read": True,
                "can_write": False,
                "media_types": ["application/stix+json;version=2.1"],
            }
        ]
    }
    return Response(content=json.dumps(body), media_type="application/taxii+json;version=2.1")


@router.get("/api-root/collections/{collection_id}/objects/")
def taxii_objects(
    collection_id: str,
    limit: int = Query(default=500, ge=1, le=2000),
    db: Session = Depends(get_db),
    _user: User = Depends(require_role("viewer")),
) -> Response:
    if collection_id != COLLECTION_ID:
        raise HTTPException(status_code=404, detail="Collection not found")
    items = query_export_eligible_claims(db, limit=limit)
    _, bundle_json, etag = render_export(items, "stix2")
    return Response(
        content=bundle_json,
        media_type="application/taxii+json;version=2.1",
        headers={"ETag": f'"{etag}"'},
    )
