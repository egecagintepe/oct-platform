"""Generate CycloneDX 1.5 JSON SBOM from installed Python distributions."""

from __future__ import annotations

import datetime
import importlib.metadata as m
import json
from pathlib import Path


def main() -> None:
    comps = [
        {
            "type": "library",
            "name": d.metadata["Name"],
            "version": d.version,
            "purl": f"pkg:pypi/{d.metadata['Name'].lower()}@{d.version}",
        }
        for d in m.distributions()
    ]
    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {"timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat()},
        "components": sorted(comps, key=lambda c: c["name"].lower()),
    }
    out = Path("evidence/phase06/sbom.cdx.json")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(sbom, indent=2), encoding="utf-8")
    print(f"SBOM written: {len(comps)} components -> {out}")


if __name__ == "__main__":
    main()
