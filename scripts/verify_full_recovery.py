"""AEGIS-06: Full 14-table backup/restore integrity & checksum verification."""

from __future__ import annotations

import json
import subprocess
import time
from pathlib import Path

TABLES = [
    ("observables", "id, stable_key"),
    ("evidence_current", "id, claim_key"),
    ("sources", "id, license_status"),
    ("feed_runs", "id, status"),
    ("source_checkpoints", "source_id, monotonic_seq"),
    ("entities", "id, canonical_name"),
    ("users", "id, username"),
    ("watchlists", "id, name"),
    ("investigations", "id, title"),
    ("automation_rule_versions", "id, rule_key"),
    ("jobs", "id, status"),
    ("notification_deliveries", "id, group_key"),
    ("audit_logs", "id, entry_hash"),
    ("source_license_versions", "id, version_tag"),
]


def psql_query(db: str, sql: str) -> str:
    proc = subprocess.run(
        ["docker", "exec", "sentinel-postgres", "psql", "-U", "sentinel_app", "-d", db, "-t", "-A", "-c", sql],
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


def main() -> None:
    backup_dir = Path("backups")
    backup_dir.mkdir(exist_ok=True)
    dump_path = backup_dir / "aegis_recovery_verify.sql"

    t0 = time.perf_counter()
    with dump_path.open("wb") as f:
        subprocess.run(
            ["docker", "exec", "sentinel-postgres", "pg_dump", "-U", "sentinel_app", "sentinel"],
            stdout=f,
            check=True,
        )
    backup_sec = round(time.perf_counter() - t0, 3)

    # Create isolated recovery DB if needed (no DROP DATABASE in Python if avoided, or clean schema)
    exists = psql_query("postgres", "SELECT 1 FROM pg_database WHERE datname='sentinel_aegis_recovery';")
    if not exists:
        psql_query("postgres", "CREATE DATABASE sentinel_aegis_recovery;")
    else:
        psql_query("sentinel_aegis_recovery", "DROP SCHEMA public CASCADE; CREATE SCHEMA public;")

    t1 = time.perf_counter()
    sql_bytes = dump_path.read_bytes()
    subprocess.run(
        ["docker", "exec", "-i", "sentinel-postgres", "psql", "-U", "sentinel_app", "-d", "sentinel_aegis_recovery"],
        input=sql_bytes,
        capture_output=True,
        check=True,
    )
    restore_sec = round(time.perf_counter() - t1, 3)

    comparisons: list[dict[str, object]] = []
    all_match = True
    for tbl, cols in TABLES:
        q = f"SELECT count(*), coalesce(md5(string_agg(({cols})::text, '|' ORDER BY {cols.split(',')[0]})), 'empty') FROM {tbl};"
        orig = psql_query("sentinel", q).split("|")
        rest = psql_query("sentinel_aegis_recovery", q).split("|")
        match = (orig == rest)
        if not match:
            all_match = False
        comparisons.append({
            "table": tbl,
            "original_count": int(orig[0]),
            "restored_count": int(rest[0]),
            "original_md5": orig[1],
            "restored_md5": rest[1],
            "match": match,
        })

    report = {
        "backup_seconds": backup_sec,
        "restore_seconds": restore_sec,
        "dump_bytes": dump_path.stat().st_size,
        "all_14_tables_match": all_match,
        "tables": comparisons,
    }
    Path("evidence/aegis06/recovery_report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))
    if not all_match:
        raise RuntimeError("Backup/restore mismatch detected!")


if __name__ == "__main__":
    main()
