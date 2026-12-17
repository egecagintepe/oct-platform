"""Negative security tests for ServiceToken deny-by-default scope enforcement & maintenance gate."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from starlette.requests import Request

from sentinel.auth.session import _required_scope_for_request, require_role


def _fake_request(method: str, path: str, scopes: set[str] | None) -> Request:
    scope = {
        "type": "http",
        "method": method,
        "path": path,
        "headers": [],
        "query_string": b"",
        "server": ("testserver", 80),
    }
    req = Request(scope)
    req.state.service_token_scopes = scopes
    return req


@pytest.mark.security
def test_export_only_service_token_denied_on_admin_and_lookup_endpoints() -> None:
    admin_user = SimpleNamespace(id=1, username="admin", role="admin", is_active=True)
    export_scopes = {"export:read"}

    # Allowed on export endpoints
    dep_viewer = require_role("viewer")
    req_export = _fake_request("GET", "/api/v1/exports/json", export_scopes)
    assert dep_viewer(req_export, admin_user) is admin_user

    # Denied on admin, connector, maintenance, sync, and lookup endpoints (deny-by-default)
    dep_admin = require_role("admin")
    for method, path in [
        ("POST", "/api/v1/service-tokens"),
        ("DELETE", "/api/v1/service-tokens/1"),
        ("POST", "/api/v1/connect/connectors"),
        ("POST", "/api/v1/maintenance/record"),
        ("POST", "/api/v1/sources/spamhaus_drop/sync"),
        ("POST", "/api/v1/lookup"),
    ]:
        req = _fake_request(method, path, export_scopes)
        with pytest.raises(HTTPException) as exc:
            dep_admin(req, admin_user)
        assert exc.value.status_code == 403


@pytest.mark.security
def test_empty_scope_service_token_denied_everywhere() -> None:
    admin_user = SimpleNamespace(id=1, username="admin", role="admin", is_active=True)
    dep_viewer = require_role("viewer")
    for method, path in [
        ("GET", "/api/v1/exports/json"),
        ("POST", "/api/v1/lookup"),
        ("GET", "/api/v1/observables"),
        ("GET", "/api/v1/maintenance/status"),
    ]:
        req = _fake_request(method, path, set())
        with pytest.raises(HTTPException) as exc:
            dep_viewer(req, admin_user)
        assert exc.value.status_code == 403
        assert _required_scope_for_request("POST", "/api/v1/service-tokens") is None
