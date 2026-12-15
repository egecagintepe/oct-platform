"""Periodic scheduler enqueuing due source syncs and maintenance checks."""

from __future__ import annotations

import time
from datetime import UTC, datetime, timedelta

from sqlalchemy import select

from sentinel.jobs.queue import enqueue_job
from sentinel.sources.adapters import ADAPTER_REGISTRY
from sentinel.store.db import get_session_factory
from sentinel.store.models import Source


def schedule_due_sources() -> int:
    factory = get_session_factory()
    now = datetime.now(UTC)
    enqueued = 0
    with factory() as session:
        sources = session.scalars(
            select(Source).where(Source.enabled.is_(True), Source.license_status == "approved")
        ).all()
        for src in sources:
            if src.id not in ADAPTER_REGISTRY or src.sync_interval_minutes <= 0:
                continue
            due = (
                src.last_attempt_at is None
                or (now - src.last_attempt_at) >= timedelta(minutes=src.sync_interval_minutes)
            )
            if due:
                bucket = int(now.timestamp() // max(60, src.sync_interval_minutes * 60))
                enqueue_job(
                    session,
                    job_type="sync_source",
                    resource_key=src.id,
                    payload={"source_id": src.id},
                    idempotency_key=f"sync:{src.id}:{bucket}",
                )
                enqueued += 1
        session.commit()
    return enqueued


if __name__ == "__main__":
    while True:
        schedule_due_sources()
        time.sleep(30)
