"""Declarative SOC automation engine with dry-run, cooldown, and approval binding."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from sentinel.audit.logger import append_audit_log
from sentinel.store.models import (
    Approval,
    AutomationExecution,
    AutomationRuleVersion,
    NotificationDelivery,
    User,
)

ALLOWED_ACTIONS = frozenset(
    {
        "local_search",
        "report_summary",
        "notify_digest",
        "notify_maintenance",
        "investigation_draft",
        "tag",
        "maintenance_ticket",
        "export_proposal",
    }
)


def evaluate_conditions(conditions: dict[str, Any], payload: dict[str, Any]) -> bool:
    """Typed, declarative condition evaluator (no eval, no shell, no arbitrary regex)."""
    for key, expected in conditions.items():
        if key == "min_valid" and int(payload.get("valid_count", 0)) < int(expected):
            return False
        if key == "min_hits" and int(payload.get("hit_count", 0)) < int(expected):
            return False
        if key == "min_matches" and int(payload.get("match_count", 0)) < int(expected):
            return False
        if key == "severity_gte" and int(payload.get("severity", 0)) < int(expected):
            return False
        if key == "status_in" and payload.get("status") not in expected:
            return False
        if key == "state_in" and payload.get("state") not in expected:
            return False
        if key == "severity_in" and payload.get("severity_label") not in expected:
            return False
        if key == "confidence" and payload.get("confidence") != expected:
            return False
    return True


def simulate_rule(session: Session, rule_id: int, trigger_payload: dict[str, Any]) -> AutomationExecution:
    """Dry-run a rule without external side effects or live state mutations."""
    rule = session.get(AutomationRuleVersion, rule_id)
    if rule is None:
        raise ValueError("Rule not found")

    matched = evaluate_conditions(rule.conditions, trigger_payload)
    steps = []
    if matched:
        for act in rule.actions:
            atype = act.get("type", "unknown")
            if atype not in ALLOWED_ACTIONS:
                steps.append({"action": atype, "status": "blocked_unknown_action"})
            else:
                steps.append({"action": atype, "status": "simulated_ok", "requires_approval": bool(act.get("requires_approval"))})
    else:
        steps.append({"status": "conditions_not_met"})

    exec_rec = AutomationExecution(
        rule_version_id=rule.id,
        is_dry_run=True,
        status="simulated_matched" if matched else "simulated_skipped",
        trigger_payload=trigger_payload,
        step_results=steps,
    )
    session.add(exec_rec)
    rule.simulated_ok = True
    session.commit()
    return exec_rec


def execute_rule(session: Session, rule_id: int, trigger_payload: dict[str, Any]) -> AutomationExecution:
    """Execute an enabled, simulated rule with approval gating and notification dedup."""
    rule = session.get(AutomationRuleVersion, rule_id)
    if rule is None:
        raise ValueError("Rule not found")
    if not rule.enabled:
        raise PermissionError("Rule is disabled")
    if not rule.simulated_ok:
        raise PermissionError("Rule must pass dry-run simulation before live execution")

    now = datetime.now(UTC)
    matched = evaluate_conditions(rule.conditions, trigger_payload)
    if not matched:
        exec_rec = AutomationExecution(
            rule_version_id=rule.id,
            is_dry_run=False,
            status="skipped",
            trigger_payload=trigger_payload,
            step_results=[{"status": "conditions_not_met"}],
        )
        session.add(exec_rec)
        session.commit()
        return exec_rec

    steps: list[dict[str, Any]] = []
    exec_rec = AutomationExecution(
        rule_version_id=rule.id,
        is_dry_run=False,
        status="running",
        trigger_payload=trigger_payload,
        step_results=[],
    )
    session.add(exec_rec)
    session.flush()

    for act in rule.actions:
        atype = act.get("type", "")
        if atype not in ALLOWED_ACTIONS:
            steps.append({"action": atype, "status": "rejected"})
            continue

        if atype == "export_proposal" or act.get("requires_approval"):
            payload_hash = hashlib.sha256(json.dumps(trigger_payload, sort_keys=True).encode("utf-8")).hexdigest()
            appr = Approval(
                execution_id=exec_rec.id,
                target_action=atype,
                payload_sha256=payload_hash,
                required_role="lead",
                status="pending",
                expires_at=now + timedelta(hours=24),
            )
            session.add(appr)
            session.flush()
            steps.append({"action": atype, "status": "pending_approval", "approval_id": appr.id})
        elif atype in ("notify_digest", "notify_maintenance"):
            gkey = f"{rule.rule_key}:{atype}:{now.strftime('%Y%m%d%H')}"
            existing = session.scalar(select(NotificationDelivery).where(NotificationDelivery.group_key == gkey))
            if existing is None:
                session.add(
                    NotificationDelivery(
                        channel="in_app",
                        group_key=gkey,
                        status="delivered",
                        summary=f"[{rule.name}] {json.dumps(trigger_payload)[:200]}",
                    )
                )
                steps.append({"action": atype, "status": "delivered", "group_key": gkey})
            else:
                steps.append({"action": atype, "status": "deduped", "group_key": gkey})
        else:
            steps.append({"action": atype, "status": "completed"})

    exec_rec.status = "completed"
    exec_rec.step_results = steps
    session.commit()
    return exec_rec


def decide_approval(
    session: Session,
    approval_id: int,
    decision: str,
    user: User,
) -> Approval:
    appr = session.get(Approval, approval_id)
    if appr is None:
        raise ValueError("Approval not found")
    if appr.status != "pending":
        raise ValueError(f"Approval already {appr.status}")
    if appr.expires_at <= datetime.now(UTC):
        appr.status = "expired"
        session.commit()
        raise ValueError("Approval expired")
    if user.role not in ("lead", "admin"):
        raise PermissionError("Requires lead or admin role to approve")
    if decision not in ("approved", "rejected"):
        raise ValueError("Decision must be approved or rejected")

    appr.status = decision
    appr.decided_by = user.id
    append_audit_log(
        session,
        user.id,
        user.username,
        f"approval.{decision}",
        "approval",
        str(appr.id),
        {"payload_sha256": appr.payload_sha256},
    )
    session.commit()
    return appr
