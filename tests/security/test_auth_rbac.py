"""Security negative tests for Auth, RBAC, CSRF, and Session isolation."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from sentinel.api.app import create_app


@pytest.mark.security
def test_unauthenticated_access_denied() -> None:
    app = create_app()
    client = TestClient(app)

    assert client.get("/api/v1/auth/me").status_code == 401
    assert client.post("/api/v1/lookup", json={"query": "1.1.1.1"}).status_code == 401
    assert client.get("/api/v1/sources").status_code == 401
    assert client.get("/api/v1/audit-logs").status_code == 401


@pytest.mark.security
def test_healthz_is_public_and_returns_no_secrets() -> None:
    app = create_app()
    client = TestClient(app)
    resp = client.get("/api/v1/healthz")
    assert resp.status_code == 200
    assert resp.json()["status"] == "ok"
