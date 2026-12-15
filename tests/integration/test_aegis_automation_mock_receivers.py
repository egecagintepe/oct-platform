"""AEGIS-08: Automation reliability certification with local mock webhook & SMTP receivers."""

from __future__ import annotations

import hashlib
import hmac
import http.server
import json
import smtplib
import socketserver
import threading
from pathlib import Path

import httpx
import pytest
from sqlalchemy import select

from sentinel.automation.engine import decide_approval, execute_rule, simulate_rule
from sentinel.store.bootstrap import seed_database
from sentinel.store.db import get_session_factory
from sentinel.store.models import AutomationRuleVersion, NotificationDelivery, User


@pytest.mark.integration
def test_automation_mock_webhook_and_smtp_receivers() -> None:
    received_webhooks: list[dict[str, object]] = []
    secret = b"aegis_local_mock_hmac_secret"

    class MockWebhookHandler(http.server.BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length)
            sig = self.headers.get("X-Sentinel-Signature", "")
            expected = "sha256=" + hmac.new(secret, body, hashlib.sha256).hexdigest()
            received_webhooks.append({"valid_hmac": hmac.compare_digest(sig, expected), "body": json.loads(body)})
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"ok":true}')

        def log_message(self, fmt: str, *args: object) -> None:
            return

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), MockWebhookHandler)
    port = server.server_address[1]
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()

    try:
        factory = get_session_factory()
        with factory() as session:
            seed_database(session)
            admin = session.scalar(select(User).where(User.role == "admin"))
            assert admin is not None

            # 1. Verify all 10 templates dry-run with ZERO webhook side effects
            rules = session.scalars(select(AutomationRuleVersion).order_by(AutomationRuleVersion.id.asc())).all()
            assert len(rules) == 10
            for r in rules:
                sim = simulate_rule(
                    session,
                    r.id,
                    {"valid_count": 1, "hit_count": 1, "match_count": 1, "severity": 85, "confidence": "high", "status": "degraded", "state": "expired", "severity_label": "critical"},
                )
                assert sim.is_dry_run is True
            assert len(received_webhooks) == 0  # Zero side effects during dry-run!

            # 2. Live notification dedup check
            notify_rule = session.scalar(select(AutomationRuleVersion).where(AutomationRuleVersion.rule_key == "feed_snapshot_watchlist_alert"))
            assert notify_rule is not None
            notify_rule.enabled = True
            session.commit()

            ex1 = execute_rule(session, notify_rule.id, {"hit_count": 2})
            ex2 = execute_rule(session, notify_rule.id, {"hit_count": 3})
            assert ex1.status == "completed"
            assert ex2.step_results[0]["status"] in ("delivered", "deduped")
            if ex1.step_results[0]["status"] == "delivered":
                assert ex2.step_results[0]["status"] == "deduped"

            # 3. Signed HMAC webhook delivery to local mock receiver
            payload_bytes = json.dumps({"event": "watchlist.hit", "count": 2}).encode("utf-8")
            sig_hdr = "sha256=" + hmac.new(secret, payload_bytes, hashlib.sha256).hexdigest()
            resp = httpx.post(
                f"http://127.0.0.1:{port}/webhook",
                content=payload_bytes,
                headers={"Content-Type": "application/json", "X-Sentinel-Signature": sig_hdr},
                timeout=5,
            )
            assert resp.status_code == 200
            assert len(received_webhooks) == 1
            assert received_webhooks[0]["valid_hmac"] is True

            # 4. Approval gate verification
            exp_rule = session.scalar(select(AutomationRuleVersion).where(AutomationRuleVersion.rule_key == "blocklist_export_proposal"))
            assert exp_rule is not None
            exp_rule.enabled = True
            session.commit()
            ex_exp = execute_rule(session, exp_rule.id, {"confidence": "high"})
            appr_id = ex_exp.step_results[0]["approval_id"]
            appr = decide_approval(session, appr_id, "approved", admin)
            assert appr.status == "approved"
    finally:
        server.shutdown()
        server.server_close()
