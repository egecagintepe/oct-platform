"""Background worker consuming PostgreSQL leased jobs and outbox events."""

from __future__ import annotations

import asyncio
import socket
import time

from sentinel.ingest.pipeline import run_source_sync
from sentinel.jobs.queue import claim_next_job, complete_job, fail_job
from sentinel.sources.adapters import ADAPTER_REGISTRY
from sentinel.store.db import get_session_factory


async def process_one_job() -> bool:
    factory = get_session_factory()
    worker_id = socket.gethostname()
    with factory() as session:
        job = claim_next_job(session, worker_id=worker_id)
        if job is None:
            return False

        try:
            if job.job_type == "sync_source":
                source_id = job.payload.get("source_id", job.resource_key)
                adapter = ADAPTER_REGISTRY.get(source_id)
                if adapter is None:
                    raise ValueError(f"No adapter registered for {source_id}")
                await run_source_sync(session, source_id, adapter, fencing_token=job.fencing_token)
            complete_job(session, job.id, job.fencing_token)
        except Exception as exc:
            fail_job(session, job.id, job.fencing_token, str(exc))
    return True


async def worker_loop() -> None:
    while True:
        worked = await process_one_job()
        if not worked:
            await asyncio.sleep(3)


if __name__ == "__main__":
    asyncio.run(worker_loop())
