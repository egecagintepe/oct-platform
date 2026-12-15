"""AEGIS-05: Integration tests for TAXII 2.1, Detection Center, IDOR, Job Retry/Lease, and Audit Chain."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from sentinel.api.app import create_app
from sentinel.auth.passwords import hash_password
from sentinel.jobs.queue import claim_next_job, enqueue_job, fail_job
from sentinel.store.bootstrap import seed_database
from sentinel.store.db import get_session_factory
from sentinel.store.models import AuditLog, Job, User


@pytest.mark.integration
def test_taxii_detection_idor_job_retry_and_audit_chain() -> None:
    factory = get_session_factory()
    with factory() as session:
        seed_database(session)

        # Create two analysts (A and B) + one lead for RBAC/IDOR testing
        for uname, role in [("aegis_analyst_a", "analyst"), ("aegis_analyst_b", "analyst"), ("aegis_lead", "lead")]:
            u = session.scalar(select(User).where(User.username == uname))
            if u is None:
                session.add(
                    User(
                        username=uname,
                        display_name=uname,
                        role=role,
                        password_hash=hash_password("AegisTestPass!2026"),
                        is_active=True,
                    )
                )
        session.commit()

        # 1. Job Retry, Dead-Letter & Lease Expiry Recovery
        for old_j in session.scalars(select(Job).where(Job.status.in_(["pending", "running"]))).all():
            old_j.status = "completed"
        session.commit()
        j = enqueue_job(session, "test_retry", "res_retry", {"x": 1})
        j.max_attempts = 2
        session.commit()

        c1 = claim_next_job(session, "worker-1", lease_seconds=60)
        assert c1 is not None and c1.id == j.id
        tok1 = c1.fencing_token
        # Simulate worker-1 crash (expired lease)
        c1.lease_expires_at = datetime.now(UTC) - timedelta(seconds=10)
        session.commit()

        c2 = claim_next_job(session, "worker-2", lease_seconds=60)
        assert c2 is not None and c2.id == j.id
        assert c2.fencing_token > tok1
        fail_job(session, c2.id, c2.fencing_token, "simulated crash 2")
        refreshed = session.get(Job, j.id)
        assert refreshed is not None and refreshed.status == "dead_letter"

    app = create_app()
    client_a = TestClient(app)
    client_b = TestClient(app)
    client_lead = TestClient(app)

    # Login A, B, Lead
    ra = client_a.post("/api/v1/auth/login", json={"username": "aegis_analyst_a", "password": "AegisTestPass!2026"})
    assert ra.status_code == 200
    ha = {"X-CSRF-Token": ra.json()["csrf_token"]}

    rb = client_b.post("/api/v1/auth/login", json={"username": "aegis_analyst_b", "password": "AegisTestPass!2026"})
    assert rb.status_code == 200
    hb = {"X-CSRF-Token": rb.json()["csrf_token"]}

    rl = client_lead.post("/api/v1/auth/login", json={"username": "aegis_lead", "password": "AegisTestPass!2026"})
    assert rl.status_code == 200
    hl = {"X-CSRF-Token": rl.json()["csrf_token"]}

    # 2. Investigation IDOR check: A creates, B gets 404
    inv = client_a.post("/api/v1/investigations", json={"title": "Aegis Secret Case"}, headers=ha)
    assert inv.status_code == 200
    inv_id = inv.json()["id"]
    assert client_b.get(f"/api/v1/investigations/{inv_id}").status_code == 404
    assert client_b.post(f"/api/v1/investigations/{inv_id}/notes", json={"body": "idor"}, headers=hb).status_code == 404

    # 3. Detection Center: Sigma/YARA validation + draft export blocked + Lead approve -> export works
    bad_sigma = client_a.post(
        "/api/v1/detection/rules",
        json={"rule_format": "sigma", "name": "Bad Sigma", "content": "title: Missing Detection\nlogsource:\n  category: dns\n"},
        headers=ha,
    )
    assert bad_sigma.status_code == 422

    good_yara = client_a.post(
        "/api/v1/detection/rules",
        json={"rule_format": "yara", "name": "TestYara", "content": "rule TestYara { strings: $a = \"evil\" condition: $a }"},
        headers=ha,
    )
    assert good_yara.status_code == 200
    rid = good_yara.json()["id"]
    assert client_a.get(f"/api/v1/detection/rules/{rid}/export").status_code == 403
    assert client_a.post(f"/api/v1/detection/rules/{rid}/approve", headers=ha).status_code == 403
    assert client_lead.post(f"/api/v1/detection/rules/{rid}/approve", headers=hl).status_code == 200
    exp = client_a.get(f"/api/v1/detection/rules/{rid}/export")
    assert exp.status_code == 200 and "rule TestYara" in exp.text

    # 4. TAXII 2.1 Discovery, API Root, Collections, Objects
    disc = client_a.get("/api/v1/taxii2/")
    assert disc.status_code == 200
    assert "application/taxii+json" in disc.headers["content-type"]
    cols = client_a.get("/api/v1/taxii2/api-root/collections/")
    assert cols.status_code == 200
    col_id = cols.json()["collections"][0]["id"]
    objs = client_a.get(f"/api/v1/taxii2/api-root/collections/{col_id}/objects/")
    assert objs.status_code == 200
    bundle = json.loads(objs.text)
    assert bundle["type"] == "bundle"
    assert client_a.get("/api/v1/taxii2/api-root/collections/nonexistent/objects/").status_code == 404

    # 5. Audit log hash chain linkage check
    with factory() as session:
        logs = session.scalars(select(AuditLog).order_by(AuditLog.id.asc())).all()
        assert len(logs) >= 2
        for i in range(1, len(logs)):
            assert logs[i].prev_hash == logs[i - 1].entry_hash
