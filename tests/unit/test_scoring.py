"""Unit tests for evidence-based claim evaluation & scoring."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from sentinel.core.scoring import ClaimEvidenceInput, evaluate_claims
from sentinel.core.types import ClaimState, ConfidenceBand


def test_no_hit_returns_no_data() -> None:
    res = evaluate_claims([])
    assert res.state == ClaimState.NO_DATA
    assert res.confidence_band == ConfidenceBand.LOW
    assert res.priority_score == 0


def test_unknown_lineage_does_not_inflate_count() -> None:
    now = datetime.now(UTC)
    claims = [
        ClaimEvidenceInput("src_a", None, False, True, ClaimState.ACTIVE, 70, now, None),
        ClaimEvidenceInput("src_b", None, False, True, ClaimState.ACTIVE, 70, now, None),
    ]
    res = evaluate_claims(claims, now=now)
    assert res.independent_lineage_count == 1
    assert res.confidence_band == ConfidenceBand.MEDIUM


def test_two_independent_lineages_give_high_confidence() -> None:
    now = datetime.now(UTC)
    claims = [
        ClaimEvidenceInput("cert_pl", "cert_pl", False, True, ClaimState.ACTIVE, 75, now, None),
        ClaimEvidenceInput("spamhaus", "spamhaus", False, True, ClaimState.ACTIVE, 80, now, None),
    ]
    res = evaluate_claims(claims, now=now)
    assert res.state == ClaimState.ACTIVE
    assert res.independent_lineage_count == 2
    assert res.confidence_band == ConfidenceBand.HIGH


def test_context_overlap_flags_disputed_without_erasing_malicious() -> None:
    now = datetime.now(UTC)
    claims = [
        ClaimEvidenceInput("spamhaus", "spamhaus", False, True, ClaimState.ACTIVE, 80, now, None),
        ClaimEvidenceInput("aws_ip", "aws", True, False, ClaimState.ACTIVE, 0, now, None),
    ]
    res = evaluate_claims(claims, now=now)
    assert res.state == ClaimState.DISPUTED
    assert res.is_disputed is True
    assert res.priority_score >= 80


def test_expired_and_allowlist_states() -> None:
    now = datetime.now(UTC)
    expired = ClaimEvidenceInput("cert_pl", "cert_pl", False, True, ClaimState.ACTIVE, 75, now, now - timedelta(days=1))
    res_exp = evaluate_claims([expired], now=now)
    assert res_exp.state == ClaimState.EXPIRED

    active = ClaimEvidenceInput("cert_pl", "cert_pl", False, True, ClaimState.ACTIVE, 75, now, now + timedelta(days=1))
    res_allow = evaluate_claims([active], now=now, has_active_allowlist=True)
    assert res_allow.state == ClaimState.SUPPRESSED
    assert res_allow.is_suppressed is True
