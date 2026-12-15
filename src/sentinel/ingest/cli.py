"""CLI for manual source syncs and live feed verification."""

from __future__ import annotations

import asyncio
import sys

from sqlalchemy import select

from sentinel.ingest.pipeline import run_source_sync
from sentinel.sources.adapters import ADAPTER_REGISTRY
from sentinel.store.db import get_session_factory
from sentinel.store.models import Source


async def sync_approved() -> None:
    factory = get_session_factory()
    with factory() as session:
        sources = session.scalars(
            select(Source).where(Source.enabled.is_(True), Source.license_status == "approved")
        ).all()
        for src in sources:
            adapter = ADAPTER_REGISTRY.get(src.id)
            if adapter is None:
                continue
            outcome = await run_source_sync(session, src.id, adapter)
            print(
                f"{outcome.source_id}: status={outcome.status} "
                f"parsed={outcome.records_parsed} published={outcome.records_published} "
                f"rejected={outcome.records_rejected}"
            )


async def sync_source(source_id: str) -> None:
    factory = get_session_factory()
    with factory() as session:
        adapter = ADAPTER_REGISTRY.get(source_id)
        if adapter is None:
            print(f"No adapter for {source_id}", file=sys.stderr)
            sys.exit(1)
        outcome = await run_source_sync(session, source_id, adapter, fencing_token=999999)
        print(
            f"{outcome.source_id}: status={outcome.status} "
            f"parsed={outcome.records_parsed} published={outcome.records_published} "
            f"rejected={outcome.records_rejected}"
        )


def main() -> None:
    cmd = sys.argv[1] if len(sys.argv) > 1 else "sync-approved"
    if cmd == "sync-approved":
        asyncio.run(sync_approved())
    elif cmd == "sync-source" and len(sys.argv) > 2:
        asyncio.run(sync_source(sys.argv[2]))
    else:
        print(f"Unknown command: {cmd}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
