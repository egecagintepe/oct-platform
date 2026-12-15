"""Local evidence-backed IOC lookup service (zero external egress)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from sentinel.core.normalize import NormalizationError, normalize_observable
from sentinel.core.types import MatchKind, ObservableType
from sentinel.store.models import Assessment, EvidenceCurrent, Observable, Source


@dataclass(frozen=True, slots=True)
class EvidenceItem:
    source_id: str
    source_name: str
    claim_key: str
    state: str
    is_malicious_claim: bool
    is_context_only: bool
    source_severity: int
    threat_label: str
    tags: list[str]
    attributes: dict[str, Any]
    first_seen_at: str
    last_seen_in_feed: str
    expires_at: str | None
    attribution_text: str


@dataclass(frozen=True, slots=True)
class LookupResponse:
    query_raw: str
    obs_type: str
    canonical_value: str
    defanged_value: str
    is_private_or_reserved: bool
    match_kind: MatchKind
    assessment: dict[str, Any]
    evidence: list[EvidenceItem]
    matched_observables: list[dict[str, Any]]


def _fetch_evidence_for_obs(session: Session, obs_ids: list[int]) -> list[EvidenceItem]:
    if not obs_ids:
        return []
    rows = session.execute(
        select(EvidenceCurrent, Source)
        .join(Source, Source.id == EvidenceCurrent.source_id)
        .where(EvidenceCurrent.observable_id.in_(obs_ids))
        .order_by(EvidenceCurrent.source_severity.desc(), EvidenceCurrent.last_seen_in_feed.desc())
    ).all()
    items: list[EvidenceItem] = []
    for ev, src in rows:
        items.append(
            EvidenceItem(
                source_id=ev.source_id,
                source_name=src.name,
                claim_key=ev.claim_key,
                state=ev.state,
                is_malicious_claim=ev.is_malicious_claim,
                is_context_only=ev.is_context_only,
                source_severity=ev.source_severity,
                threat_label=ev.threat_label,
                tags=list(ev.tags or []),
                attributes=dict(ev.attributes or {}),
                first_seen_at=ev.first_seen_at.isoformat(),
                last_seen_in_feed=ev.last_seen_in_feed.isoformat(),
                expires_at=ev.expires_at.isoformat() if ev.expires_at else None,
                attribution_text=src.attribution_text,
            )
        )
    return items


def lookup_observable(session: Session, raw_query: str, hint: ObservableType | None = None) -> LookupResponse:
    """Perform local exact + CIDR containment + domain suffix lookup."""
    norm = normalize_observable(raw_query, hint=hint)

    # 1. Exact match
    exact_obs = session.scalar(select(Observable).where(Observable.stable_key == norm.stable_key))
    matched_ids: list[int] = []
    matched_meta: list[dict[str, Any]] = []
    match_kind = MatchKind.NONE

    if exact_obs is not None:
        matched_ids.append(exact_obs.id)
        matched_meta.append({"id": exact_obs.id, "canonical_value": exact_obs.canonical_value, "match_kind": MatchKind.EXACT.value})
        match_kind = MatchKind.EXACT

    # 2. CIDR containment for IPv4 / IPv6
    if norm.obs_type in (ObservableType.IPV4, ObservableType.IPV6):
        cidr_matches = session.scalars(
            select(Observable).where(
                Observable.obs_type == ObservableType.CIDR.value,
                text("inet_value >> CAST(:ip_val AS inet)").bindparams(ip_val=norm.canonical_value),
            )
        ).all()
        for c_obs in cidr_matches:
            if c_obs.id not in matched_ids:
                matched_ids.append(c_obs.id)
                matched_meta.append({"id": c_obs.id, "canonical_value": c_obs.canonical_value, "match_kind": MatchKind.CIDR_CONTAINMENT.value})
                if match_kind == MatchKind.NONE:
                    match_kind = MatchKind.CIDR_CONTAINMENT

    # 3. Domain suffix / parent label-boundary lookup down to registrable domain
    if norm.obs_type == ObservableType.DOMAIN:
        labels = norm.canonical_value.split(".")
        min_labels = len(norm.registrable_domain.split(".")) if norm.registrable_domain else 2
        parent_candidates = [
            f"domain:{'.'.join(labels[i:])}"
            for i in range(1, len(labels) - min_labels + 1)
        ]
        if parent_candidates:
            parent_obs_list = session.scalars(
                select(Observable).where(Observable.stable_key.in_(parent_candidates))
            ).all()
            for parent_obs in parent_obs_list:
                if parent_obs.id not in matched_ids:
                    matched_ids.append(parent_obs.id)
                    matched_meta.append(
                        {
                            "id": parent_obs.id,
                            "canonical_value": parent_obs.canonical_value,
                            "match_kind": MatchKind.DOMAIN_SUFFIX.value,
                        }
                    )
                    if match_kind == MatchKind.NONE:
                        match_kind = MatchKind.DOMAIN_SUFFIX

    evidence = _fetch_evidence_for_obs(session, matched_ids)

    assessment_dict: dict[str, Any] = {
        "state": "no_data",
        "confidence_band": "low",
        "priority_score": 0,
        "evidence_count": 0,
        "independent_lineage_count": 0,
        "has_context_only": False,
        "is_disputed": False,
        "is_suppressed": False,
        "rationale": ["no_evidence_recorded"],
    }
    if exact_obs is not None:
        ass = session.get(Assessment, exact_obs.id)
        if ass is not None:
            assessment_dict = {
                "state": ass.state,
                "confidence_band": ass.confidence_band,
                "priority_score": ass.priority_score,
                "evidence_count": ass.evidence_count,
                "independent_lineage_count": ass.independent_lineage_count,
                "has_context_only": ass.has_context_only,
                "is_disputed": ass.is_disputed,
                "is_suppressed": ass.is_suppressed,
                "rationale": list(ass.rationale),
            }
    elif matched_ids:
        # Inherit context summary from CIDR or parent domain match without claiming exact hit
        ass = session.get(Assessment, matched_ids[0])
        if ass is not None:
            assessment_dict = {
                "state": ass.state,
                "confidence_band": "low" if match_kind == MatchKind.DOMAIN_SUFFIX else ass.confidence_band,
                "priority_score": ass.priority_score,
                "evidence_count": len(evidence),
                "independent_lineage_count": ass.independent_lineage_count,
                "has_context_only": ass.has_context_only,
                "is_disputed": ass.is_disputed,
                "is_suppressed": ass.is_suppressed,
                "rationale": [f"matched_via:{match_kind.value}", *list(ass.rationale)],
            }

    return LookupResponse(
        query_raw=raw_query,
        obs_type=norm.obs_type.value,
        canonical_value=norm.canonical_value,
        defanged_value=norm.defanged_value,
        is_private_or_reserved=norm.is_private_or_reserved,
        match_kind=match_kind,
        assessment=assessment_dict,
        evidence=evidence,
        matched_observables=matched_meta,
    )


def bulk_lookup(session: Session, items: list[str]) -> list[dict[str, Any]]:
    """Order-preserving local bulk lookup with invalid reason reporting."""
    results: list[dict[str, Any]] = []
    for raw in items:
        try:
            res = lookup_observable(session, raw)
            results.append(
                {
                    "raw": raw,
                    "valid": True,
                    "obs_type": res.obs_type,
                    "canonical_value": res.canonical_value,
                    "defanged_value": res.defanged_value,
                    "match_kind": res.match_kind.value,
                    "assessment": res.assessment,
                    "evidence_count": len(res.evidence),
                }
            )
        except NormalizationError as exc:
            results.append(
                {
                    "raw": raw,
                    "valid": False,
                    "reason": str(exc),
                }
            )
    return results
