"""Isolated PostgreSQL 17 performance benchmark (100k seeded IOCs, 1k bulk, 100 MB log)."""

from __future__ import annotations

import io
import json
import platform
import statistics
import time
from datetime import UTC, datetime

from sqlalchemy import text
from sqlalchemy.dialects.postgresql import insert as pg_insert

from sentinel.services.lookup import bulk_lookup, lookup_observable
from sentinel.services.velocity import analyze_local_log_stream
from sentinel.store.db import get_session_factory
from sentinel.store.models import Observable


def percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, max(0, int(len(sorted_vals) * pct)))
    return sorted_vals[idx]


def run_benchmark(seed_count: int = 100_000) -> dict[str, object]:
    factory = get_session_factory()
    now = datetime.now(UTC)

    with factory() as session:
        # Seed synthetic benchmark observables in chunks of 5000
        t0 = time.perf_counter()
        batch_size = 5000
        for start in range(0, seed_count, batch_size):
            rows = [
                {
                    "obs_type": "domain",
                    "canonical_value": f"bench-{i:07d}.synthetic.test",
                    "stable_key": f"domain:bench-{i:07d}.synthetic.test",
                    "defanged_value": f"bench-{i:07d}[.]synthetic[.]test",
                    "registrable_domain": "synthetic.test",
                    "is_private_or_reserved": False,
                    "created_at": now,
                }
                for i in range(start, min(seed_count, start + batch_size))
            ]
            session.execute(pg_insert(Observable).values(rows).on_conflict_do_nothing(index_elements=["stable_key"]))
        session.commit()
        seed_elapsed = time.perf_counter() - t0

        # 1. Exact lookup latency (100 iterations, warm)
        latencies_ms: list[float] = []
        for i in range(100):
            target = f"bench-{(i * 997) % seed_count:07d}.synthetic.test"
            s = time.perf_counter()
            lookup_observable(session, target)
            latencies_ms.append((time.perf_counter() - s) * 1000.0)
        latencies_ms.sort()

        # 2. 1k bulk lookup
        bulk_items = [f"bench-{i:07d}.synthetic.test" for i in range(1000)]
        b0 = time.perf_counter()
        bulk_lookup(session, bulk_items)
        bulk_1k_sec = time.perf_counter() - b0

        # 3. 100 MB local log stream scan
        line = b"2026-12-15T12:00:00Z host=ws01 msg=connection_ok user=alice status=200\n"
        repeats = (100 * 1024 * 1024) // len(line)
        log_buf = io.BytesIO(line * repeats)
        l0 = time.perf_counter()
        log_res = analyze_local_log_stream(session, log_buf, max_bytes=110 * 1024 * 1024)
        log_100mb_sec = time.perf_counter() - l0

        db_size = session.scalar(text("SELECT pg_size_pretty(pg_database_size(current_database()))"))

    return {
        "timestamp": now.isoformat(),
        "platform": platform.platform(),
        "seed_count": seed_count,
        "seed_seconds": round(seed_elapsed, 3),
        "exact_lookup_p50_ms": round(statistics.median(latencies_ms), 2),
        "exact_lookup_p95_ms": round(percentile(latencies_ms, 0.95), 2),
        "exact_lookup_p99_ms": round(percentile(latencies_ms, 0.99), 2),
        "bulk_1k_seconds": round(bulk_1k_sec, 3),
        "log_100mb_seconds": round(log_100mb_sec, 3),
        "log_100mb_lines": log_res["lines_scanned"],
        "db_size": db_size,
        "targets": {
            "exact_p95_ms_le_300": percentile(latencies_ms, 0.95) <= 300.0,
            "bulk_1k_sec_le_3": bulk_1k_sec <= 3.0,
            "log_100mb_sec_le_60": log_100mb_sec <= 60.0,
        },
    }


if __name__ == "__main__":
    print(json.dumps(run_benchmark(), indent=2))
