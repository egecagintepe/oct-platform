"""Independent sample client application verifying OCT SDK against live API."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from oct_sdk import OctClient


def main() -> None:
    base_url = os.environ.get("OCT_URL", "http://127.0.0.1:18400")
    token = os.environ.get("OCT_TOKEN", "")
    if not token:
        print("Set OCT_TOKEN env var (scoped ServiceToken) to run against live OCT API.", file=sys.stderr)
        sys.exit(1)

    client = OctClient(base_url, service_token=token)
    print("Health:", client.healthz())

    lk = client.lookup("1.10.16.42")
    print("Single Lookup:", lk["obs_type"], lk["defanged_value"], lk["match_kind"], lk["assessment"]["state"])

    bk = client.bulk_lookup(["1.10.16.42", "no-hit-sample.example"])
    print("Bulk Lookup total:", bk["total"])

    stix = json.loads(client.export_feed("stix2", limit=5))
    print("STIX 2.1 Bundle objects:", len(stix.get("objects", [])))


if __name__ == "__main__":
    main()
