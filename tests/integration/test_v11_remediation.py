"""PostgreSQL integration tests for V1.1 static-review remediation."""

from __future__ import annotations

from fastapi.testclient import TestClient

from sentinel.api.app import create_app
from sentinel.auth.passwords import hash_password
from sentinel.store.db import get_session_factory
from sentinel.store.models import User


def test_v11_service_token_scopes_connector_honesty_and_maintenance_db() -> None:
    app = create_app()
    client = TestClient(app)

    factory = get_session_factory()
    with factory() as s:
        if not s.query(User).filter_by(username="v11_admin").first():
            s.add(User(username="v11_admin", display_name="V11 Admin", role="admin", password_hash=hash_password("V11StrongPass!2026"), is_active=True))
            s.commit()

    r = client.post("/api/v1/auth/login", json={"username": "v11_admin", "password": "V11StrongPass!2026"})
    assert r.status_code == 200
    csrf = r.json()["csrf_token"]
    csrf_hdr = {"X-CSRF-Token": csrf}

    # 1. Create export-only ServiceToken owned by admin
    rtok = client.post("/api/v1/service-tokens", json={"name": "export-only", "scopes": ["export:read"]}, headers=csrf_hdr)
    assert rtok.status_code == 200
    tok = rtok.json()["token_once"]
    auth_hdr = {"Authorization": f"Bearer {tok}"}

    # Export works, admin/lookup/sync/connector/maintenance denied (403)
    assert client.get("/api/v1/exports/json", headers=auth_hdr).status_code == 200
    assert client.post("/api/v1/service-tokens", json={"name": "esc", "scopes": ["lookup:read"]}, headers=auth_hdr).status_code == 403
    assert client.post("/api/v1/lookup", json={"query": "1.1.1.1"}, headers=auth_hdr).status_code == 403
    assert client.post("/api/v1/connect/connectors", json={"product_key": "webhook", "name": "x"}, headers=auth_hdr).status_code == 403
    assert client.post("/api/v1/maintenance/record", json={"installed_version": "1.1.0"}, headers=auth_hdr).status_code == 403

    # 2. Connector test/dry-run/retry honesty & CustomSource PARTIAL label
    c = client.post("/api/v1/connect/connectors", json={"product_key": "webhook", "name": "Pull Test", "endpoint_url": ""}, headers=csrf_hdr)
    assert c.status_code == 200
    cid = c.json()["id"]

    t_res = client.post(f"/api/v1/connect/connectors/{cid}/test", headers=csrf_hdr)
    assert t_res.status_code == 200
    assert t_res.json()["tls_verified"] is False
    assert t_res.json()["live_connection_tested"] is False

    d_res = client.post(f"/api/v1/connect/connectors/{cid}/dry-run", headers=csrf_hdr)
    assert d_res.status_code == 200
    assert d_res.json()["status"] == "dry_run_preview"

    r_res = client.post(f"/api/v1/connect/connectors/{cid}/retry", headers=csrf_hdr)
    assert r_res.status_code == 200
    assert r_res.json()["health_status"] == "pending_retry"

    cs = client.get("/api/v1/connect/custom-sources")
    assert cs.status_code == 200
    assert cs.json()["sync_support"] == "PARTIAL"

    # 3. MaintenanceRecord DB write & failed-scan honesty
    m_rec = client.post(
        "/api/v1/maintenance/record",
        json={"installed_version": "1.1.0", "pip_audit_vulns": -1, "npm_audit_vulns": 0, "sbom_components": 92, "signing_verified": True},
        headers=csrf_hdr,
    )
    assert m_rec.status_code == 200
    m_st = client.get("/api/v1/maintenance/status")
    assert m_st.status_code == 200
    assert "scan_failed" in m_st.json()["security_status"]
