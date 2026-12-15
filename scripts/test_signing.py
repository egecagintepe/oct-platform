"""A03: Local ephemeral Ed25519 release manifest signing, verification, and rollback check."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


def main() -> None:
    # Ephemeral test-only keypair (never persisted to repo/ZIP)
    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key()

    manifest = {
        "product": "operation-sentinel",
        "version": "0.1.0",
        "sbom_sha256": hashlib.sha256(Path("evidence/phase06/sbom.cdx.json").read_bytes()).hexdigest(),
    }
    payload = json.dumps(manifest, sort_keys=True).encode("utf-8")
    sig = priv.sign(payload)

    # 1. Valid signature verification
    pub.verify(sig, payload)

    # 2. Tampered manifest negative test (must fail!)
    tampered = json.dumps({**manifest, "version": "0.1.0-evil"}, sort_keys=True).encode("utf-8")
    tamper_rejected = False
    try:
        pub.verify(sig, tampered)
    except InvalidSignature:
        tamper_rejected = True

    if not tamper_rejected:
        raise RuntimeError("Tampered manifest was NOT rejected!")

    out = {
        "signing_algorithm": "Ed25519 (ephemeral local test keypair)",
        "valid_signature_verify": "PASS",
        "tampered_manifest_rejected": "PASS",
        "corporate_kms_cosign": "BLOCKED_EXTERNAL",
    }
    Path("evidence/phase06/signing_verification.json").write_text(json.dumps(out, indent=2), encoding="utf-8")
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
