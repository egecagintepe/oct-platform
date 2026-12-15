"""Concrete source adapters for approved P0 and P1 feeds."""

from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime, timedelta
from typing import Any

from sentinel.core.types import ObservableType
from sentinel.sources.base import FetchPlan, ParseResult, RawRecord

MAX_RECORDS_PER_RUN = 250_000


def _parse_iso_dt(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=UTC)
        return dt
    except ValueError:
        return None


class CertPlAdapter:
    """CERT Polska Warning List (https://hole.cert.pl/domains/v2/domains.json)."""

    source_id = "cert_pl_domains"

    def plan(self, etag: str | None = None, last_modified: str | None = None) -> FetchPlan:
        headers: dict[str, str] = {}
        if etag:
            headers["If-None-Match"] = etag
        if last_modified:
            headers["If-Modified-Since"] = last_modified
        return FetchPlan(
            url="https://hole.cert.pl/domains/v2/domains.json",
            expected_host="hole.cert.pl",
            headers=headers,
            allow_empty=False,
        )

    def parse(self, payload: bytes, content_type: str = "") -> ParseResult:
        try:
            data = json.loads(payload.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            return ParseResult(records=[], errors=[f"Invalid JSON: {exc}"])

        if not isinstance(data, list):
            return ParseResult(records=[], errors=["Expected JSON array"])

        records: list[RawRecord] = []
        errors: list[str] = []
        for idx, item in enumerate(data[:MAX_RECORDS_PER_RUN]):
            if not isinstance(item, dict):
                errors.append(f"Row {idx}: expected object")
                continue
            domain = item.get("DomainAddress")
            if not isinstance(domain, str) or not domain.strip():
                errors.append(f"Row {idx}: missing DomainAddress")
                continue
            delete_date = item.get("DeleteDate")
            if delete_date:
                # Removed from active list
                continue
            insert_dt = _parse_iso_dt(item.get("InsertDate"))
            records.append(
                RawRecord(
                    claim_key=f"cert_pl:{domain.strip().lower()}",
                    raw_value=domain.strip(),
                    obs_hint=ObservableType.DOMAIN,
                    threat_label="phishing",
                    source_severity=75,
                    is_malicious_claim=True,
                    tags=("phishing", "cert_pl"),
                    attributes={"register_id": item.get("RegisterPositionId")},
                    source_reported_at=insert_dt,
                    expires_at=(datetime.now(UTC) + timedelta(days=30)),
                )
            )
        return ParseResult(records=records, errors=errors)


class SpamhausDropAdapter:
    """Spamhaus DROP JSON (https://www.spamhaus.org/drop/drop_v4.json)."""

    source_id = "spamhaus_drop"

    def plan(self, etag: str | None = None, last_modified: str | None = None) -> FetchPlan:
        headers: dict[str, str] = {}
        if etag:
            headers["If-None-Match"] = etag
        if last_modified:
            headers["If-Modified-Since"] = last_modified
        return FetchPlan(
            url="https://www.spamhaus.org/drop/drop_v4.json",
            expected_host="www.spamhaus.org",
            headers=headers,
            allow_empty=False,
        )

    def parse(self, payload: bytes, content_type: str = "") -> ParseResult:
        try:
            text = payload.decode("utf-8")
        except UnicodeDecodeError as exc:
            return ParseResult(records=[], errors=[f"UTF-8 decode error: {exc}"])

        records: list[RawRecord] = []
        errors: list[str] = []
        for idx, line in enumerate(text.splitlines()[:MAX_RECORDS_PER_RUN]):
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError as exc:
                errors.append(f"Line {idx}: {exc}")
                continue
            if obj.get("type") == "metadata":
                continue
            cidr = obj.get("cidr")
            sblid = obj.get("sblid", "")
            if isinstance(cidr, str) and cidr.strip():
                records.append(
                    RawRecord(
                        claim_key=f"spamhaus:{sblid}:{cidr.strip()}",
                        raw_value=cidr.strip(),
                        obs_hint=ObservableType.CIDR,
                        threat_label="spamhaus_drop_netblock",
                        source_severity=80,
                        is_malicious_claim=True,
                        tags=("drop", "spamhaus", "netblock"),
                        attributes={"sblid": sblid, "rir": obj.get("rir", "")},
                        expires_at=(datetime.now(UTC) + timedelta(days=14)),
                    )
                )
        return ParseResult(records=records, errors=errors)


class EsetMalwareIocAdapter:
    """ESET malware-ioc historical research feed (BSD-2-Clause, data-only)."""

    source_id = "eset_malware_ioc"

    # Curated stable research indicator file in ESET's official repo
    DEFAULT_URL = "https://raw.githubusercontent.com/eset/malware-ioc/master/amadey_stealc/samples.sha256"

    def plan(self, etag: str | None = None, last_modified: str | None = None) -> FetchPlan:
        headers: dict[str, str] = {}
        if etag:
            headers["If-None-Match"] = etag
        if last_modified:
            headers["If-Modified-Since"] = last_modified
        return FetchPlan(
            url=self.DEFAULT_URL,
            expected_host="raw.githubusercontent.com",
            headers=headers,
            allow_empty=False,
        )

    def parse(self, payload: bytes, content_type: str = "") -> ParseResult:
        try:
            text = payload.decode("utf-8")
        except UnicodeDecodeError as exc:
            return ParseResult(records=[], errors=[f"UTF-8 decode error: {exc}"])

        records: list[RawRecord] = []
        errors: list[str] = []
        for idx, line in enumerate(text.splitlines()[:MAX_RECORDS_PER_RUN]):
            val = line.strip()
            if not val or val.startswith("#"):
                continue
            token = val.split()[0].strip()
            if len(token) not in (32, 40, 64):
                errors.append(f"Line {idx}: unexpected hash length")
                continue
            records.append(
                RawRecord(
                    claim_key=f"eset_historical:{token.lower()}",
                    raw_value=token,
                    threat_label="eset_historical_malware_sample",
                    source_severity=65,
                    is_malicious_claim=True,
                    tags=("eset", "historical_research", "njrat"),
                    attributes={"historical": True, "license": "BSD-2-Clause"},
                    # Historical research does not carry active TTL
                    expires_at=None,
                )
            )
        return ParseResult(records=records, errors=errors)


class FeodoTrackerAdapter:
    """abuse.ch Feodo Tracker (CC0). Valid empty dataset per official FAQ."""

    source_id = "feodo_tracker"

    def plan(self, etag: str | None = None, last_modified: str | None = None) -> FetchPlan:
        headers: dict[str, str] = {}
        if etag:
            headers["If-None-Match"] = etag
        if last_modified:
            headers["If-Modified-Since"] = last_modified
        return FetchPlan(
            url="https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.json",
            expected_host="feodotracker.abuse.ch",
            headers=headers,
            allow_empty=True,
        )

    def parse(self, payload: bytes, content_type: str = "") -> ParseResult:
        try:
            data = json.loads(payload.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            return ParseResult(records=[], errors=[f"Invalid JSON: {exc}"])

        if not isinstance(data, list):
            return ParseResult(records=[], errors=["Expected JSON array"])

        if len(data) == 0:
            return ParseResult(records=[], errors=[], is_valid_empty=True)

        records: list[RawRecord] = []
        for item in data[:MAX_RECORDS_PER_RUN]:
            if not isinstance(item, dict):
                continue
            ip = item.get("ip_address")
            if isinstance(ip, str) and ip.strip():
                records.append(
                    RawRecord(
                        claim_key=f"feodo:{ip.strip()}",
                        raw_value=ip.strip(),
                        obs_hint=ObservableType.IPV4,
                        threat_label=str(item.get("malware", "feodo_c2")),
                        source_severity=85,
                        tags=("c2", "feodo"),
                        source_reported_at=_parse_iso_dt(item.get("first_seen")),
                    )
                )
        return ParseResult(records=records, errors=[], is_valid_empty=(len(records) == 0))


class AwsIpRangesAdapter:
    """AWS IP Ranges (context-only infrastructure)."""

    source_id = "cloud_ip_ranges"

    def plan(self, etag: str | None = None, last_modified: str | None = None) -> FetchPlan:
        headers: dict[str, str] = {}
        if etag:
            headers["If-None-Match"] = etag
        return FetchPlan(
            url="https://ip-ranges.amazonaws.com/ip-ranges.json",
            expected_host="ip-ranges.amazonaws.com",
            headers=headers,
        )

    def parse(self, payload: bytes, content_type: str = "") -> ParseResult:
        try:
            data = json.loads(payload.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            return ParseResult(records=[], errors=[f"Invalid JSON: {exc}"])

        prefixes = data.get("prefixes", []) if isinstance(data, dict) else []
        if not isinstance(prefixes, list):
            return ParseResult(records=[], errors=["Missing prefixes list"])

        records: list[RawRecord] = []
        for item in prefixes[:5000]:  # Bounded context slice
            cidr = item.get("ip_prefix")
            if isinstance(cidr, str) and cidr.strip():
                svc = item.get("service", "AWS")
                reg = item.get("region", "")
                records.append(
                    RawRecord(
                        claim_key=f"aws_ctx:{cidr.strip()}",
                        raw_value=cidr.strip(),
                        obs_hint=ObservableType.CIDR,
                        threat_label="cloud_infrastructure_context",
                        source_severity=0,
                        is_malicious_claim=False,
                        is_context_only=True,
                        tags=("cloud", "aws", str(svc).lower()),
                        attributes={"service": svc, "region": reg},
                    )
                )
        return ParseResult(records=records, errors=[])


class CisaKevAdapter:
    """CISA Known Exploited Vulnerabilities Catalog."""

    source_id = "cisa_kev"

    def plan(self, etag: str | None = None, last_modified: str | None = None) -> FetchPlan:
        headers: dict[str, str] = {}
        if etag:
            headers["If-None-Match"] = etag
        return FetchPlan(
            url="https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
            expected_host="www.cisa.gov",
            headers=headers,
        )

    def parse(self, payload: bytes, content_type: str = "") -> ParseResult:
        try:
            data = json.loads(payload.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            return ParseResult(records=[], errors=[f"Invalid JSON: {exc}"])

        vulns = data.get("vulnerabilities", []) if isinstance(data, dict) else []
        records: list[RawRecord] = []
        for v in vulns[:MAX_RECORDS_PER_RUN]:
            cve = v.get("cveID")
            if isinstance(cve, str) and cve.strip():
                records.append(
                    RawRecord(
                        claim_key=f"kev:{cve.strip().upper()}",
                        raw_value=cve.strip().upper(),
                        obs_hint=ObservableType.CVE,
                        threat_label="cisa_kev_exploited",
                        source_severity=85,
                        is_malicious_claim=False,
                        is_context_only=True,
                        tags=("kev", "exploited_vuln"),
                        attributes={
                            "vendor": v.get("vendorProject", ""),
                            "product": v.get("product", ""),
                            "vulnerability_name": v.get("vulnerabilityName", ""),
                            "date_added": v.get("dateAdded", ""),
                            "known_ransomware": v.get("knownRansomwareCampaignUse", "Unknown"),
                        },
                    )
                )
        return ParseResult(records=records, errors=[])


class FirstEpssAdapter:
    """FIRST EPSS top CVEs context feed."""

    source_id = "first_epss"

    def plan(self, etag: str | None = None, last_modified: str | None = None) -> FetchPlan:
        return FetchPlan(
            url="https://api.first.org/data/v1/epss?limit=500&order=!epss",
            expected_host="api.first.org",
            headers={"If-None-Match": etag} if etag else {},
        )

    def parse(self, payload: bytes, content_type: str = "") -> ParseResult:
        try:
            data = json.loads(payload.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            return ParseResult(records=[], errors=[f"Invalid JSON: {exc}"])

        rows = data.get("data", []) if isinstance(data, dict) else []
        records: list[RawRecord] = []
        for r in rows[:5000]:
            cve = r.get("cve")
            if isinstance(cve, str) and cve.strip():
                records.append(
                    RawRecord(
                        claim_key=f"epss:{cve.strip().upper()}",
                        raw_value=cve.strip().upper(),
                        obs_hint=ObservableType.CVE,
                        threat_label="epss_probability",
                        source_severity=0,
                        is_malicious_claim=False,
                        is_context_only=True,
                        tags=("epss",),
                        attributes={"epss": r.get("epss"), "percentile": r.get("percentile")},
                    )
                )
        return ParseResult(records=records, errors=[])


ADAPTER_REGISTRY: dict[str, Any] = {
    "cert_pl_domains": CertPlAdapter(),
    "spamhaus_drop": SpamhausDropAdapter(),
    "eset_malware_ioc": EsetMalwareIocAdapter(),
    "feodo_tracker": FeodoTrackerAdapter(),
    "cloud_ip_ranges": AwsIpRangesAdapter(),
    "cisa_kev": CisaKevAdapter(),
    "first_epss": FirstEpssAdapter(),
}


def stable_claim_hash(source_id: str, value: str) -> str:
    return hashlib.sha256(f"{source_id}:{value}".encode("utf-8")).hexdigest()[:32]
