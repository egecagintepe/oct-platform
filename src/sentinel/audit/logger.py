"""Hash-chained audit log writer."""

from __future__ import annotations

import hashlib
import json
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from sentinel.store.models import AuditLog

GENESIS_HASH = "0" * 64


def append_audit_log(
    session: Session,
    actor_id: int | None,
    actor_name: str,
    action: str,
    target_type: str,
    target_id: str,
    details: dict[str, Any] | None = None,
) -> AuditLog:
    last_entry = session.scalar(
        select(AuditLog).order_by(AuditLog.id.desc()).limit(1).with_for_update()
    )
    prev_hash = last_entry.entry_hash if last_entry else GENESIS_HASH
    payload = details or {}
    raw = json.dumps(
        {
            "prev": prev_hash,
            "actor_id": actor_id,
            "actor_name": actor_name,
            "action": action,
            "target_type": target_type,
            "target_id": target_id,
            "details": payload,
        },
        sort_keys=True,
    )
    entry_hash = hashlib.sha256(raw.encode("utf-8")).hexdigest()
    entry = AuditLog(
        actor_id=actor_id,
        actor_name=actor_name,
        action=action,
        target_type=target_type,
        target_id=target_id,
        details=payload,
        prev_hash=prev_hash,
        entry_hash=entry_hash,
    )
    session.add(entry)
    session.flush()
    return entry
