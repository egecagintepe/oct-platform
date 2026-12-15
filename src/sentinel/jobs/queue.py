"""PostgreSQL FOR UPDATE SKIP LOCKED job queue with lease & fencing token."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from sentinel.store.models import Job


def enqueue_job(
    session: Session,
    job_type: str,
    resource_key: str,
    payload: dict[str, Any] | None = None,
    idempotency_key: str | None = None,
) -> Job:
    if idempotency_key:
        existing = session.scalar(select(Job).where(Job.idempotency_key == idempotency_key))
        if existing is not None:
            return existing

    job = Job(
        job_type=job_type,
        resource_key=resource_key,
        payload=payload or {},
        status="pending",
        idempotency_key=idempotency_key,
    )
    session.add(job)
    session.flush()
    return job


def claim_next_job(
    session: Session,
    worker_id: str,
    lease_seconds: int = 120,
) -> Job | None:
    """Atomically claim a pending or expired-lease job with SKIP LOCKED."""
    now = datetime.now(UTC)
    stmt = (
        select(Job)
        .where(
            (Job.status == "pending")
            | ((Job.status == "running") & (Job.lease_expires_at < now))
        )
        .order_by(Job.id.asc())
        .limit(1)
        .with_for_update(skip_locked=True)
    )
    job = session.scalar(stmt)
    if job is None:
        return None

    job.status = "running"
    job.fencing_token += 1
    job.lease_owner = worker_id
    job.lease_expires_at = now + timedelta(seconds=lease_seconds)
    job.attempts += 1
    job.updated_at = now
    session.commit()
    return job


def complete_job(session: Session, job_id: int, fencing_token: int) -> bool:
    job = session.get(Job, job_id)
    if job is None or job.fencing_token != fencing_token:
        return False
    job.status = "completed"
    job.lease_expires_at = None
    job.updated_at = datetime.now(UTC)
    session.commit()
    return True


def fail_job(session: Session, job_id: int, fencing_token: int, error: str) -> bool:
    job = session.get(Job, job_id)
    if job is None or job.fencing_token != fencing_token:
        return False
    now = datetime.now(UTC)
    job.last_error = error[:1000]
    if job.attempts >= job.max_attempts:
        job.status = "dead_letter"
    else:
        job.status = "pending"
    job.lease_expires_at = None
    job.updated_at = now
    session.commit()
    return True
