"""Phase 03 Analyst Velocity services: Watchlists, Allowlists, Investigations, Saved Searches, Local Log Analyzer."""

from __future__ import annotations

import hashlib
import re
from datetime import UTC, datetime, timedelta
from typing import Any, BinaryIO

from sqlalchemy import select
from sqlalchemy.orm import Session

from sentinel.audit.logger import append_audit_log
from sentinel.core.normalize import NormalizationError, extract_observables, normalize_observable
from sentinel.ingest.pipeline import recompute_observable_assessment
from sentinel.services.lookup import lookup_observable
from sentinel.store.models import (
    Allowlist,
    Investigation,
    InvestigationItem,
    Note,
    Observable,
    SavedSearch,
    Watchlist,
    WatchlistHit,
    WatchlistItem,
)

MAX_LOG_LINE_BYTES = 16_384
MAX_LOG_BYTES = 25 * 1024 * 1024  # 25 MiB API upload limit (100 MB CLI/streaming)
_MASK_SECRET_RE = re.compile(r"(?i)(password|token|secret|authorization|apikey|api_key)\s*[:=]\s*\S+")


def mask_log_line(line: str) -> str:
    """Redact potential credentials/tokens from log context before returning."""
    masked = _MASK_SECRET_RE.sub(lambda m: f"{m.group(1)}=[REDACTED]", line)
    return masked[:240]


def analyze_local_log_stream(
    session: Session,
    stream: BinaryIO,
    max_bytes: int = MAX_LOG_BYTES,
) -> dict[str, Any]:
    """Stream-analyze a local log file for known IOCs with zero external egress."""
    total_bytes = 0
    lines_scanned = 0
    matches: list[dict[str, Any]] = []
    seen_hits: set[tuple[int, str]] = set()

    for raw_line in stream:
        total_bytes += len(raw_line)
        if total_bytes > max_bytes:
            raise ValueError(f"Log exceeds max size ({max_bytes} bytes)")
        lines_scanned += 1
        text_line = raw_line[:MAX_LOG_LINE_BYTES].decode("utf-8", errors="replace").strip()
        if not text_line:
            continue

        extracted = extract_observables(text_line, max_items=50)
        for norm in extracted.valid:
            if norm.is_private_or_reserved:
                continue
            res = lookup_observable(session, norm.canonical_value, hint=norm.obs_type)
            if res.match_kind.value != "none" and res.evidence:
                key = (lines_scanned, res.canonical_value)
                if key not in seen_hits:
                    seen_hits.add(key)
                    matches.append(
                        {
                            "line_number": lines_scanned,
                            "obs_type": res.obs_type,
                            "defanged_value": res.defanged_value,
                            "match_kind": res.match_kind.value,
                            "state": res.assessment["state"],
                            "confidence_band": res.assessment["confidence_band"],
                            "masked_context": mask_log_line(text_line),
                        }
                    )
                    if len(matches) >= 500:
                        break
        if len(matches) >= 500:
            break

    return {
        "bytes_scanned": total_bytes,
        "lines_scanned": lines_scanned,
        "match_count": len(matches),
        "matches": matches,
        "egress_bytes": 0,
    }


def evaluate_watchlists(session: Session) -> int:
    """Evaluate active watchlist items against current observables with dedup."""
    now = datetime.now(UTC)
    items = session.scalars(select(WatchlistItem)).all()
    new_hits = 0

    for item in items:
        if item.expires_at and item.expires_at <= now:
            continue
        wl = session.get(Watchlist, item.watchlist_id)
        if wl is None or (wl.muted_until and wl.muted_until > now):
            continue

        obs = session.scalar(select(Observable).where(Observable.stable_key == item.observable_key))
        if obs is None:
            continue

        dedup_key = hashlib.sha256(f"{wl.id}:{obs.id}:active".encode("utf-8")).hexdigest()[:48]
        existing = session.scalar(select(WatchlistHit).where(WatchlistHit.dedup_key == dedup_key))
        if existing is None:
            session.add(
                WatchlistHit(
                    watchlist_id=wl.id,
                    observable_id=obs.id,
                    hit_reason=f"Matched watchlist '{wl.name}'",
                    dedup_key=dedup_key,
                )
            )
            new_hits += 1

    session.commit()
    return new_hits


def add_allowlist_entry(
    session: Session,
    raw_observable: str,
    reason: str,
    user_id: int,
    username: str,
    ttl_days: int = 30,
) -> Allowlist:
    norm = normalize_observable(raw_observable)
    now = datetime.now(UTC)
    entry = Allowlist(
        observable_key=norm.stable_key,
        reason=reason.strip(),
        created_by=user_id,
        expires_at=now + timedelta(days=ttl_days),
    )
    session.add(entry)
    session.flush()

    obs = session.scalar(select(Observable).where(Observable.stable_key == norm.stable_key))
    if obs is not None:
        recompute_observable_assessment(session, obs.id, now=now)

    append_audit_log(session, user_id, username, "allowlist.create", "observable", norm.stable_key, {"reason": reason, "ttl_days": ttl_days})
    session.commit()
    return entry
