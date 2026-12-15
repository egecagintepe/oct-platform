"""Universal Connect contract, RBAC, SSRF, Source Builder, Internal Sightings, and Edition tests."""

from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from sentinel.api.app import create_app
from sentinel.auth.passwords import hash_password
from sentinel.export.formats import query_export_eligible_claims
from sentinel.store.bootstrap import seed_database
from sentinel.store.db import get_session_factory
from sentinel.store.models import User


@pytest.mark.integration
def test_universal_connect_contracts_and_security() -> None:
    factory = get_session_factory()
    with factory() as session:
        seed_database(session)
        for uname, role in [("uc_admin", "admin"), ("uc_analyst", "analyst")]:
            if session.scalar(select(User).where(User.username == uname)) is None:
                session.add(
                    User(
                        username=uname,
                        display_name=uname,
                        role=role,
                        password_hash=hash_password("UcPass!2026"),
                        is_active=True,
                    )
                )
        session.commit()

    app = create_app()
    c_admin = TestClient(app)
    c_analyst = TestClient(app)

    ra = c_admin.post("/api/v1/auth/login", json={"username": "uc_admin", "password": "UcPass!2026"})
    assert ra.status_code == 200
    ha = {"X-CSRF-Token": ra.json()["csrf_token"]}

    rb = c_analyst.post("/api/v1/auth/login", json={"username": "uc_analyst", "password": "UcPass!2026"})
    assert rb.status_code == 200
    hb = {"X-CSRF-Token": rb.json()["csrf_token"]}

    # 1. Edition & Catalog
    ed = c_admin.get("/api/v1/edition")
    assert ed.status_code == 200 and ed.json()["product_name"] == "OCT"
    cat = c_admin.get("/api/v1/connect/catalog")
    assert cat.status_code == 200 and len(cat.json()["catalog"]) >= 20

    # 2. SFTP NOT_SUPPORTED rejected; analyst cannot create connector (403)
    assert c_analyst.post("/api/v1/connect/connectors", json={"product_key": "wazuh", "name": "w1"}, headers=hb).status_code == 403
    assert c_admin.post("/api/v1/connect/connectors", json={"product_key": "sftp", "name": "bad"}, headers=ha).status_code == 400

    # 3. Create Wazuh connector + dry-run + test + SSRF localhost blocked
    cw = c_admin.post("/api/v1/connect/connectors", json={"product_key": "wazuh", "name": "Wazuh Main"}, headers=ha)
    assert cw.status_code == 200
    cid = cw.json()["id"]
    assert "wazuh_cdb" in json.dumps(cw.json()["auto_config"])
    assert c_admin.post(f"/api/v1/connect/connectors/{cid}/test", headers=ha).status_code == 200
    assert c_admin.post(f"/api/v1/connect/connectors/{cid}/dry-run", headers=ha).status_code == 200

    ssrf_conn = c_admin.post(
        "/api/v1/connect/connectors",
        json={"product_key": "webhook", "name": "SSRF Test", "endpoint_url": "https://localhost/hook"},
        headers=ha,
    )
    assert ssrf_conn.status_code == 200
    assert c_admin.post(f"/api/v1/connect/connectors/{ssrf_conn.json()['id']}/test", headers=ha).status_code == 400

    # 4. Universal Source Builder preview & secret-free profile export/import
    prev = c_admin.post(
        "/api/v1/connect/custom-sources/preview",
        json={"source_format": "json", "sample_payload": '[{"indicator":"1.10.16.42"}]'},
        headers=ha,
    )
    assert prev.status_code == 200 and prev.json()["valid_count"] == 1

    prof = c_admin.get("/api/v1/connect/profile/export")
    assert prof.status_code == 200 and "secret_hash" not in prof.text

    # 5. Internal Sightings isolated from external exports
    sight = c_analyst.post(
        "/api/v1/internal/sightings",
        json={"observable": "internal-only-host-999.corp.local", "source_system": "edr", "severity": "high"},
        headers=hb,
    )
    assert sight.status_code == 200 and sight.json()["export_excluded"] is True
    with factory() as session:
        exported_vals = {it["value"] for it in query_export_eligible_claims(session)}
        assert "internal-only-host-999.corp.local" not in exported_vals
