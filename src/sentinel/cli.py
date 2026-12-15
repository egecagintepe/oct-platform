"""Unified OCT CLI for local lookup, bulk lookup, feed sync, and export."""

from __future__ import annotations

import argparse
import asyncio
import json
import sys

from sentinel.core.normalize import normalize_observable
from sentinel.export.formats import query_export_eligible_claims, render_export
from sentinel.ingest.cli import sync_approved, sync_source
from sentinel.services.lookup import bulk_lookup, lookup_observable
from sentinel.store.db import get_session_factory


def main() -> None:
    parser = argparse.ArgumentParser(prog="oct", description="OCT Threat Intelligence CLI")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_norm = sub.add_parser("normalize", help="Normalize an IOC purely offline")
    p_norm.add_argument("ioc")

    p_lk = sub.add_parser("lookup", help="Lookup a single IOC in local PostgreSQL")
    p_lk.add_argument("ioc")

    p_bk = sub.add_parser("bulk", help="Bulk lookup IOCs from arguments")
    p_bk.add_argument("iocs", nargs="+")

    p_exp = sub.add_parser("export", help="Export license-permitted IOCs")
    p_exp.add_argument("--format", default="json")
    p_exp.add_argument("--limit", type=int, default=100)

    p_sync = sub.add_parser("sync", help="Sync approved feeds")
    p_sync.add_argument("--source", default=None)

    args = parser.parse_args()

    if args.cmd == "normalize":
        res = normalize_observable(args.ioc)
        print(json.dumps({"obs_type": res.obs_type.value, "canonical": res.canonical_value, "defanged": res.defanged_value}, indent=2))
        return

    if args.cmd == "sync":
        if args.source:
            asyncio.run(sync_source(args.source))
        else:
            asyncio.run(sync_approved())
        return

    factory = get_session_factory()
    with factory() as session:
        if args.cmd == "lookup":
            res = lookup_observable(session, args.ioc)
            print(json.dumps({"obs_type": res.obs_type, "defanged": res.defanged_value, "match_kind": res.match_kind.value, "assessment": res.assessment}, indent=2))
        elif args.cmd == "bulk":
            print(json.dumps(bulk_lookup(session, args.iocs), indent=2))
        elif args.cmd == "export":
            items = query_export_eligible_claims(session, limit=args.limit)
            _, body, _ = render_export(items, args.format)
            print(body)


if __name__ == "__main__":
    main()
