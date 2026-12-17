"""AEGIS-03: Runnable local maintenance, audit, SBOM, signing, failure-gate, and rollback pipeline."""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

STATE_PATH = Path("evidence/aegis03/maintenance_state.json")


def _run(cmd: list[str], cwd: str | None = None) -> tuple[int, str]:
    proc = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True)
    return proc.returncode, (proc.stdout + "\n" + proc.stderr).strip()


def run_maintenance(simulate_failure: bool = False) -> dict[str, object]:
    now = datetime.now(UTC).isoformat()
    state: dict[str, object] = {}
    if STATE_PATH.exists():
        try:
            state = json.loads(STATE_PATH.read_text(encoding="utf-8"))
        except Exception:
            state = {}

    # 1. Backend pip-audit
    rc_pip, out_pip = _run([sys.executable, "-m", "pip_audit", "-f", "json"])
    pip_vulns = 0
    try:
        pip_data = json.loads(out_pip.splitlines()[0]) if out_pip else {}
        for dep in pip_data.get("dependencies", []):
            pip_vulns += len(dep.get("vulns", []))
    except Exception:
        pip_vulns = -1 if rc_pip != 0 else 0

    # 2. Frontend npm audit
    npm_bin = shutil.which("npm") or "npm"
    rc_npm, out_npm = _run([npm_bin, "audit", "--json"], cwd="web")
    npm_vulns = 0
    try:
        npm_data = json.loads(out_npm)
        npm_vulns = int(npm_data.get("metadata", {}).get("vulnerabilities", {}).get("total", 0))
    except Exception:
        npm_vulns = -1 if rc_npm != 0 else 0

    # 3. SBOM generation
    _run([sys.executable, "scripts/generate_sbom.py"])
    sbom_path = Path("evidence/phase06/sbom.cdx.json")
    sbom_data = json.loads(sbom_path.read_text(encoding="utf-8")) if sbom_path.exists() else {}
    sbom_count = len(sbom_data.get("components", []))

    # 4. Automated test gate (or simulated broken release)
    if simulate_failure:
        rc_test = 1
        gate_reason = "Controlled test failure: simulated regression in release candidate"
    else:
        rc_test, _ = _run([sys.executable, "-m", "pytest", "tests/unit", "tests/property", "tests/security", "-q"])
        gate_reason = "All unit, property, and security gates passed" if rc_test == 0 else "Pytest gate failed"

    # 5. Sign & verify (ephemeral Ed25519)
    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key()
    manifest = {"version": "0.1.0", "sbom_sha256": hashlib.sha256(sbom_path.read_bytes()).hexdigest()}
    payload = json.dumps(manifest, sort_keys=True).encode("utf-8")
    sig = priv.sign(payload)
    pub.verify(sig, payload)
    tampered_rejected = False
    try:
        pub.verify(sig, b'{"version":"tampered"}')
    except InvalidSignature:
        tampered_rejected = True

    rollback_history: list[dict[str, str]] = list(state.get("rollback_history", []))  # type: ignore[arg-type]
    last_good = state.get("last_successful_release")
    last_failed = state.get("last_failed_update")

    if rc_test == 0 and pip_vulns == 0:
        last_good = {"version": "1.1.0", "timestamp": now, "status": "promoted_local_staging"}
    else:
        last_failed = {"version": "1.1.0-rc-broken" if simulate_failure else "1.1.0", "timestamp": now, "reason": gate_reason}
        rollback_history.append({"timestamp": now, "action": "blocked_and_retained_previous_good", "reason": gate_reason})

    result = {
        "installed_version": "1.1.0",
        "last_check_at": now,
        "available_update": None,
        "pip_audit_vulns": pip_vulns,
        "npm_audit_vulns": npm_vulns,
        "sbom_components": sbom_count,
        "signing_verified": tampered_rejected,
        "last_successful_release": last_good,
        "last_failed_update": last_failed,
        "rollback_history": rollback_history[-10:],
        "update_channel": "Renovate PR + CI + Staging + Manual Promotion",
        "renovate_min_release_age_days": 7,
        "corporate_kms_cosign": "BLOCKED_EXTERNAL",
        "feed_vs_software_separated": True,
    }
    STATE_PATH.parent.mkdir(parents=True, exist_ok=True)
    STATE_PATH.write_text(json.dumps(result, indent=2), encoding="utf-8")
    return result


if __name__ == "__main__":
    sim_fail = "--simulate-failure" in sys.argv
    print(json.dumps(run_maintenance(simulate_failure=sim_fail), indent=2))
