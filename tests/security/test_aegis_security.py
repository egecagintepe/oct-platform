"""AEGIS-04: Comprehensive Security Audit regression tests."""

from __future__ import annotations

import gzip
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from sentinel.core.scoring import ClaimEvidenceInput, evaluate_claims
from sentinel.core.types import ClaimState
from sentinel.sources.adapters import FirstEpssAdapter


@pytest.mark.security
def test_compression_bomb_rejected_without_oom() -> None:
    # Build a small gzipped payload (~100KB compressed) that expands to 85MB (> 80MB cap)
    chunk = b"CVE-2024-0001,0.5,0.9\n" * 4_000_000  # ~88 MB
    gz = gzip.compress(chunk, compresslevel=1)
    res = FirstEpssAdapter().parse(gz)
    assert len(res.records) == 0
    assert any("compression bomb" in e.lower() or "max byte" in e.lower() for e in res.errors)


@pytest.mark.security
def test_expired_ioc_never_marked_active() -> None:
    now = datetime.now(UTC)
    expired_claim = ClaimEvidenceInput(
        source_id="cert_pl_domains",
        lineage_group="cert_pl",
        is_context_only=False,
        is_malicious_claim=True,
        state=ClaimState.ACTIVE,
        source_severity=80,
        last_seen_in_feed=now - timedelta(days=40),
        expires_at=now - timedelta(seconds=1),
    )
    res = evaluate_claims([expired_claim], now=now)
    assert res.state == ClaimState.EXPIRED


@pytest.mark.security
def test_frontend_no_unsafe_dom_or_secret_storage() -> None:
    for tsx in Path("web/src").rglob("*.ts*"):
        text = tsx.read_text(encoding="utf-8")
        assert "dangerouslySetInnerHTML" not in text, f"Unsafe HTML in {tsx}"
        assert "sessionStorage.setItem" not in text, f"sessionStorage used in {tsx}"
        for line in text.splitlines():
            if "localStorage.setItem" in line:
                assert "oct.language" in line, f"Non-locale localStorage.setItem in {tsx}: {line}"
