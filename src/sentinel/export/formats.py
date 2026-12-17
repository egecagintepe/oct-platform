"""License-aware, fail-closed IOC export engine (JSON, CSV-safe, STIX 2.1, Wazuh, Zeek, Suricata, Splunk, Elastic)."""

from __future__ import annotations

import csv
import hashlib
import io
import json
from datetime import UTC, datetime
from typing import Any

import stix2
from sqlalchemy import select
from sqlalchemy.orm import Session

from sentinel.store.models import EvidenceCurrent, Observable, Source

ALLOWED_EXPORT_POLICIES = ("internal_and_export", "internal_and_attributed_export")
_CSV_DANGEROUS_PREFIXES = ("=", "+", "-", "@", "\t", "\r")


def sanitize_csv_cell(value: str) -> str:
    """Neutralize CSV formula injection for human-opened spreadsheets."""
    if value and value[0] in _CSV_DANGEROUS_PREFIXES:
        return "'" + value
    return value


def query_export_eligible_claims(session: Session, limit: int = 5000) -> list[dict[str, Any]]:
    """Fail-closed query: only approved, export-permitted, active, non-expired claims."""
    now = datetime.now(UTC)
    rows = session.execute(
        select(Observable, EvidenceCurrent, Source)
        .join(EvidenceCurrent, EvidenceCurrent.observable_id == Observable.id)
        .join(Source, Source.id == EvidenceCurrent.source_id)
        .where(
            Source.enabled.is_(True),
            Source.license_status == "approved",
            Source.export_policy.in_(ALLOWED_EXPORT_POLICIES),
            Source.is_context_only.is_(False),
            EvidenceCurrent.state == "active",
            EvidenceCurrent.is_malicious_claim.is_(True),
            (EvidenceCurrent.expires_at.is_(None) | (EvidenceCurrent.expires_at > now)),
        )
        .order_by(EvidenceCurrent.source_severity.desc(), Observable.id.asc())
        .limit(limit)
    ).all()

    items: list[dict[str, Any]] = []
    for obs, ev, src in rows:
        items.append(
            {
                "obs_type": obs.obs_type,
                "value": obs.canonical_value,
                "defanged": obs.defanged_value,
                "source_id": src.id,
                "attribution": src.attribution_text,
                "threat_label": ev.threat_label,
                "severity": ev.source_severity,
                "last_seen": ev.last_seen_in_feed.isoformat(),
                "expires_at": ev.expires_at.isoformat() if ev.expires_at else None,
            }
        )
    return items


def _stix_pattern(obs_type: str, value: str) -> str | None:
    escaped = value.replace("\\", "\\\\").replace("'", "\\'")
    if obs_type == "ipv4":
        return f"[ipv4-addr:value = '{escaped}']"
    if obs_type == "ipv6":
        return f"[ipv6-addr:value = '{escaped}']"
    if obs_type == "domain":
        return f"[domain-name:value = '{escaped}']"
    if obs_type == "url":
        return f"[url:value = '{escaped}']"
    if obs_type == "sha256":
        return f"[file:hashes.'SHA-256' = '{escaped}']"
    if obs_type == "md5":
        return f"[file:hashes.MD5 = '{escaped}']"
    if obs_type == "sha1":
        return f"[file:hashes.'SHA-1' = '{escaped}']"
    return None


def render_export(items: list[dict[str, Any]], fmt: str) -> tuple[str, str, str]:
    """Return (content_type, body, sha256_etag) for the requested export format."""
    if fmt == "json":
        body = json.dumps({"count": len(items), "items": items}, indent=2)
        ctype = "application/json"
    elif fmt == "jsonl":
        body = "\n".join(json.dumps(it) for it in items)
        ctype = "application/x-ndjson"
    elif fmt == "csv":
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(["obs_type", "value", "source_id", "threat_label", "severity", "attribution", "last_seen"])
        for it in items:
            writer.writerow(
                [
                    sanitize_csv_cell(it["obs_type"]),
                    sanitize_csv_cell(it["value"]),
                    sanitize_csv_cell(it["source_id"]),
                    sanitize_csv_cell(it["threat_label"]),
                    it["severity"],
                    sanitize_csv_cell(it["attribution"]),
                    it["last_seen"],
                ]
            )
        body = buf.getvalue()
        ctype = "text/csv"
    elif fmt == "stix2":
        indicators = []
        for it in items[:1000]:
            pat = _stix_pattern(it["obs_type"], it["value"])
            if not pat:
                continue
            indicators.append(
                stix2.Indicator(
                    name=f"{it['source_id']}: {it['value']}",
                    pattern=pat,
                    pattern_type="stix",
                    labels=[it["threat_label"] or "malicious-activity"],
                    valid_from=datetime.now(UTC),
                )
            )
        bundle = stix2.Bundle(objects=indicators, allow_custom=False)
        body = bundle.serialize(pretty=True)
        ctype = "application/stix+json"
    elif fmt == "wazuh_cdb":
        lines = [f"{it['value']}:{it['threat_label'] or it['source_id']}" for it in items if it["obs_type"] in ("ipv4", "domain", "md5", "sha256")]
        body = "\n".join(lines)
        ctype = "text/plain"
    elif fmt == "zeek_intel":
        lines = ["#fields\tindicator\tindicator_type\tmeta.source\tmeta.desc"]
        type_map = {"ipv4": "Intel::ADDR", "ipv6": "Intel::ADDR", "domain": "Intel::DOMAIN", "url": "Intel::URL", "sha256": "Intel::FILE_HASH", "md5": "Intel::FILE_HASH"}
        for it in items:
            zt = type_map.get(it["obs_type"])
            if zt:
                lines.append(f"{it['value']}\t{zt}\t{it['source_id']}\t{it['threat_label']}")
        body = "\n".join(lines)
        ctype = "text/tab-separated-values"
    elif fmt == "suricata_iprep":
        lines = [f"{it['value']},1,{it['severity']}" for it in items if it["obs_type"] == "ipv4"]
        body = "\n".join(lines)
        ctype = "text/plain"
    elif fmt in ("splunk_csv", "elastic_ndjson"):
        if fmt == "splunk_csv":
            buf = io.StringIO()
            w = csv.writer(buf)
            w.writerow(["indicator", "type", "source", "severity", "label"])
            for it in items:
                w.writerow([
                    sanitize_csv_cell(it["value"]),
                    sanitize_csv_cell(it["obs_type"]),
                    sanitize_csv_cell(it["source_id"]),
                    it["severity"],
                    sanitize_csv_cell(it["threat_label"]),
                ])
            body = buf.getvalue()
            ctype = "text/csv"
        else:
            body = "\n".join(json.dumps({"threat": {"indicator": {"type": it["obs_type"], "ip": it["value"] if it["obs_type"] in ("ipv4", "ipv6") else None, "marking": it["source_id"]}}}) for it in items)
            ctype = "application/x-ndjson"
    elif fmt == "txt":
        lines = [it.get("defanged") or it["value"] for it in items]
        body = "\n".join(lines)
        ctype = "text/plain"
    elif fmt == "cef":
        lines = [
            f"CEF:0|OCT|ThreatIntel|1.1|100|IOC Match|{max(1, min(10, int(it['severity']) // 10))}|"
            f"src={it['value']} cs1={it['obs_type']} cs1Label=IOCType cs2={it['source_id']} cs2Label=Source msg={it['threat_label'] or 'ioc'}"
            for it in items
        ]
        body = "\n".join(lines)
        ctype = "text/plain"
    else:
        raise ValueError(f"Unsupported export format: {fmt}")

    etag = hashlib.sha256(body.encode("utf-8")).hexdigest()[:32]
    return ctype, body, etag
