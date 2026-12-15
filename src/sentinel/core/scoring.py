"""Evidence-based assessment and scoring policy (no uncalibrated probability)."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime

from sentinel.core.types import ClaimState, ConfidenceBand


@dataclass(frozen=True, slots=True)
class ClaimEvidenceInput:
    source_id: str
    lineage_group: str | None  # None = unknown lineage (does not inflate independent count)
    is_context_only: bool
    is_malicious_claim: bool
    state: ClaimState
    source_severity: int  # 0..100
    last_seen_in_feed: datetime | None
    expires_at: datetime | None


@dataclass(frozen=True, slots=True)
class AssessmentResult:
    state: ClaimState
    confidence_band: ConfidenceBand
    priority_score: int  # Internal sorting priority 0..100 (NOT probability)
    evidence_count: int
    independent_lineage_count: int
    has_context_only: bool
    is_disputed: bool
    is_suppressed: bool
    rationale: tuple[str, ...]
    policy_version: str = "v1.0"


def evaluate_claims(
    claims: list[ClaimEvidenceInput],
    now: datetime | None = None,
    has_active_allowlist: bool = False,
) -> AssessmentResult:
    """Compute transparent, explainable assessment from source claims."""
    ref_now = now or datetime.now(UTC)

    if not claims:
        return AssessmentResult(
            state=ClaimState.NO_DATA,
            confidence_band=ConfidenceBand.LOW,
            priority_score=0,
            evidence_count=0,
            independent_lineage_count=0,
            has_context_only=False,
            is_disputed=False,
            is_suppressed=has_active_allowlist,
            rationale=("no_evidence_recorded",),
        )

    active_malicious: list[ClaimEvidenceInput] = []
    stale_or_expired: list[ClaimEvidenceInput] = []
    revoked_claims: list[ClaimEvidenceInput] = []
    context_claims: list[ClaimEvidenceInput] = []

    for c in claims:
        if c.state == ClaimState.REVOKED:
            revoked_claims.append(c)
            continue
        if c.is_context_only:
            context_claims.append(c)
            continue
        if c.expires_at is not None and c.expires_at <= ref_now:
            stale_or_expired.append(c)
            continue
        if c.state in (ClaimState.EXPIRED, ClaimState.STALE):
            stale_or_expired.append(c)
            continue
        if c.is_malicious_claim and c.state == ClaimState.ACTIVE:
            active_malicious.append(c)

    # Known-good / cloud / CDN context does NOT erase malicious claims; it flags dispute if active
    has_context = len(context_claims) > 0
    is_disputed = len(active_malicious) > 0 and has_context

    # Independent lineage counting: unknown lineage counts at most once total
    known_lineages = {c.lineage_group for c in active_malicious if c.lineage_group}
    has_unknown_lineage = any(not c.lineage_group for c in active_malicious)
    independent_count = len(known_lineages) + (1 if has_unknown_lineage else 0)

    rationale: list[str] = []
    if has_active_allowlist:
        rationale.append("suppressed_by_active_allowlist")
    if active_malicious:
        rationale.append(f"active_malicious_claims:{len(active_malicious)}")
        rationale.append(f"independent_lineages:{independent_count}")
    if is_disputed:
        rationale.append("context_overlap_disputed")
    if stale_or_expired:
        rationale.append(f"stale_or_expired_claims:{len(stale_or_expired)}")
    if revoked_claims:
        rationale.append(f"revoked_claims:{len(revoked_claims)}")

    if has_active_allowlist:
        overall_state = ClaimState.SUPPRESSED
    elif is_disputed:
        overall_state = ClaimState.DISPUTED
    elif active_malicious:
        overall_state = ClaimState.ACTIVE
    elif stale_or_expired:
        overall_state = ClaimState.EXPIRED
    elif revoked_claims:
        overall_state = ClaimState.REVOKED
    elif context_claims:
        overall_state = ClaimState.ACTIVE
    else:
        overall_state = ClaimState.NO_DATA

    # Confidence band: calibrated qualitatively, never fake probability
    if independent_count >= 2:
        confidence = ConfidenceBand.HIGH
    elif independent_count == 1 and len(active_malicious) >= 1:
        confidence = ConfidenceBand.MEDIUM
    else:
        confidence = ConfidenceBand.LOW

    if active_malicious:
        max_sev = max(c.source_severity for c in active_malicious)
        priority = min(100, max_sev + (independent_count - 1) * 10)
    elif stale_or_expired:
        priority = 20
    else:
        priority = 0

    return AssessmentResult(
        state=overall_state,
        confidence_band=confidence,
        priority_score=priority,
        evidence_count=len(claims),
        independent_lineage_count=independent_count,
        has_context_only=has_context,
        is_disputed=is_disputed,
        is_suppressed=has_active_allowlist,
        rationale=tuple(rationale),
    )
