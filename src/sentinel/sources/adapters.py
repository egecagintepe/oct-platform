"""Concrete source adapters for approved P0 and P1 feeds."""

from __future__ import annotations

import hashlib
import json
import zlib
from datetime import UTC, datetime, timedelta
from typing import Any

from sentinel.core.types import ObservableType
from sentinel.sources.base import FetchPlan, ParseResult, RawRecord

MAX_RECORDS_PER_RUN = 300_000
MAX_DECOMPRESSED_BYTES = 80_000_000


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

    # Curated stable research indicator files across ESET's official repo
    DEFAULT_URL = "https://raw.githubusercontent.com/eset/malware-ioc/master/amadey_stealc/samples.sha256"
    EXTRA_FAMILIES = (
        "GhostRedirector",
        "PlushDaemon",
        "ace_cryptor",
        "agrius",
        "amavaldo",
        "apt_c_60",
        "aridspy",
        "asylum_ambuscade",
        "asyncrat",
        "attor",
        "backdoordiplomacy",
        "badiis",
    )

    def plan(self, etag: str | None = None, last_modified: str | None = None) -> FetchPlan:
        headers: dict[str, str] = {}
        if etag:
            headers["If-None-Match"] = etag
        if last_modified:
            headers["If-Modified-Since"] = last_modified
        extra: list[str] = [
            "https://raw.githubusercontent.com/eset/malware-ioc/master/amadey_stealc/samples.sha1",
            "https://raw.githubusercontent.com/eset/malware-ioc/master/amadey_stealc/samples.md5",
        ]
        for fam in self.EXTRA_FAMILIES:
            extra.append(f"https://raw.githubusercontent.com/eset/malware-ioc/master/{fam}/samples.sha256")
            extra.append(f"https://raw.githubusercontent.com/eset/malware-ioc/master/{fam}/samples.sha1")
            extra.append(f"https://raw.githubusercontent.com/eset/malware-ioc/master/{fam}/samples.md5")
        return FetchPlan(
            url=self.DEFAULT_URL,
            expected_host="raw.githubusercontent.com",
            headers=headers,
            allow_empty=False,
            extra_urls=tuple(extra),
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
    """FIRST EPSS dataset (api.first.org top 10k or full gzip CSV)."""

    source_id = "first_epss"

    def plan(self, etag: str | None = None, last_modified: str | None = None) -> FetchPlan:
        return FetchPlan(
            url="https://api.first.org/data/v1/epss?limit=10000&order=!epss",
            expected_host="api.first.org",
            headers={"If-None-Match": etag} if etag else {},
        )

    def parse(self, payload: bytes, content_type: str = "") -> ParseResult:
        # Support both gzipped full CSV (with compression-bomb cap) and JSON API
        if payload[:2] == b"\x1f\x8b":
            try:
                decomp = zlib.decompressobj(16 + zlib.MAX_WBITS)
                raw_bytes = decomp.decompress(payload, MAX_DECOMPRESSED_BYTES + 1)
                if len(raw_bytes) > MAX_DECOMPRESSED_BYTES or decomp.unconsumed_tail:
                    return ParseResult(records=[], errors=["Decompressed EPSS CSV exceeds max byte limit (compression bomb guard)"])
            except Exception as exc:
                return ParseResult(records=[], errors=[f"Gzip decompress error: {exc}"])
            text = raw_bytes.decode("utf-8", errors="replace")
            records: list[RawRecord] = []
            for line in text.splitlines():
                if not line or line.startswith("#") or line.startswith("cve,"):
                    continue
                parts = line.split(",")
                if len(parts) < 3:
                    continue
                cve, epss_val, pct_val = parts[0].strip().upper(), parts[1].strip(), parts[2].strip()
                if not cve.startswith("CVE-"):
                    continue
                try:
                    epss_f = float(epss_val)
                except ValueError:
                    continue
                # Store high-signal EPSS scores (>= 0.01) or up to MAX_RECORDS_PER_RUN
                if epss_f >= 0.01 or len(records) < 50_000:
                    records.append(
                        RawRecord(
                            claim_key=f"epss:{cve}",
                            raw_value=cve,
                            obs_hint=ObservableType.CVE,
                            threat_label="epss_probability",
                            source_severity=int(epss_f * 100),
                            is_malicious_claim=False,
                            is_context_only=True,
                            tags=("epss",),
                            attributes={"epss": epss_val, "percentile": pct_val},
                        )
                    )
                if len(records) >= MAX_RECORDS_PER_RUN:
                    break
            return ParseResult(records=records, errors=[])

        try:
            data = json.loads(payload.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            return ParseResult(records=[], errors=[f"Invalid JSON: {exc}"])

        rows = data.get("data", []) if isinstance(data, dict) else []
        records_json: list[RawRecord] = []
        for r in rows[:20000]:
            cve = r.get("cve")
            if isinstance(cve, str) and cve.strip():
                records_json.append(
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
        return ParseResult(records=records_json, errors=[])


class SpamhausDropV6Adapter:
    """Spamhaus DROPv6 JSON."""

    source_id = "spamhaus_drop_v6"

    def plan(self, etag: str | None = None, last_modified: str | None = None) -> FetchPlan:
        return FetchPlan(
            url="https://www.spamhaus.org/drop/drop_v6.json",
            expected_host="www.spamhaus.org",
            headers={"If-None-Match": etag} if etag else {},
        )

    def parse(self, payload: bytes, content_type: str = "") -> ParseResult:
        text = payload.decode("utf-8", errors="replace")
        records: list[RawRecord] = []
        for line in text.splitlines()[:MAX_RECORDS_PER_RUN]:
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            if obj.get("type") == "metadata":
                continue
            cidr = obj.get("cidr")
            sblid = obj.get("sblid", "")
            if isinstance(cidr, str) and cidr.strip():
                records.append(
                    RawRecord(
                        claim_key=f"spamhaus_v6:{sblid}:{cidr.strip()}",
                        raw_value=cidr.strip(),
                        obs_hint=ObservableType.CIDR,
                        threat_label="spamhaus_dropv6_netblock",
                        source_severity=80,
                        is_malicious_claim=True,
                        tags=("dropv6", "spamhaus", "ipv6"),
                        attributes={"sblid": sblid, "rir": obj.get("rir", "")},
                        expires_at=(datetime.now(UTC) + timedelta(days=14)),
                    )
                )
        return ParseResult(records=records, errors=[])


class SpamhausAsnDropAdapter:
    """Spamhaus ASN-DROP JSON."""

    source_id = "spamhaus_asn_drop"

    def plan(self, etag: str | None = None, last_modified: str | None = None) -> FetchPlan:
        return FetchPlan(
            url="https://www.spamhaus.org/drop/asndrop.json",
            expected_host="www.spamhaus.org",
            headers={"If-None-Match": etag} if etag else {},
        )

    def parse(self, payload: bytes, content_type: str = "") -> ParseResult:
        text = payload.decode("utf-8", errors="replace")
        records: list[RawRecord] = []
        for line in text.splitlines()[:MAX_RECORDS_PER_RUN]:
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            if obj.get("type") == "metadata":
                continue
            asn = obj.get("asn")
            if asn is not None:
                asn_str = f"AS{asn}" if not str(asn).upper().startswith("AS") else str(asn).upper()
                records.append(
                    RawRecord(
                        claim_key=f"spamhaus_asn:{asn_str}",
                        raw_value=asn_str,
                        obs_hint=ObservableType.ASN,
                        threat_label="spamhaus_asn_drop",
                        source_severity=75,
                        is_malicious_claim=True,
                        tags=("asndrop", "spamhaus"),
                        attributes={"domain": obj.get("domain", ""), "cc": obj.get("cc", "")},
                        expires_at=(datetime.now(UTC) + timedelta(days=14)),
                    )
                )
        return ParseResult(records=records, errors=[])


class EtCompromisedIpsAdapter:
    """Emerging Threats Open Compromised IPs (BSD / internal enterprise defense only)."""

    source_id = "et_compromised_ips"

    def plan(self, etag: str | None = None, last_modified: str | None = None) -> FetchPlan:
        return FetchPlan(
            url="https://rules.emergingthreats.net/blockrules/compromised-ips.txt",
            expected_host="rules.emergingthreats.net",
            headers={"If-None-Match": etag} if etag else {},
        )

    def parse(self, payload: bytes, content_type: str = "") -> ParseResult:
        text = payload.decode("utf-8", errors="replace")
        records: list[RawRecord] = []
        for line in text.splitlines()[:MAX_RECORDS_PER_RUN]:
            val = line.strip()
            if not val or val.startswith("#"):
                continue
            records.append(
                RawRecord(
                    claim_key=f"et_comp:{val}",
                    raw_value=val,
                    obs_hint=ObservableType.IPV4,
                    threat_label="et_compromised_ip",
                    source_severity=70,
                    is_malicious_claim=True,
                    tags=("compromised_ip", "et_open"),
                    expires_at=(datetime.now(UTC) + timedelta(days=7)),
                )
            )
        return ParseResult(records=records, errors=[])


class TorExitNodesAdapter:
    """Tor Bulk Exit List (context-only; never marks an IP malicious or benign)."""

    source_id = "tor_exit_nodes"

    def plan(self, etag: str | None = None, last_modified: str | None = None) -> FetchPlan:
        return FetchPlan(
            url="https://check.torproject.org/torbulkexitlist",
            expected_host="check.torproject.org",
            headers={"If-None-Match": etag} if etag else {},
        )

    def parse(self, payload: bytes, content_type: str = "") -> ParseResult:
        text = payload.decode("utf-8", errors="replace")
        records: list[RawRecord] = []
        for line in text.splitlines()[:MAX_RECORDS_PER_RUN]:
            val = line.strip()
            if not val or val.startswith("#"):
                continue
            records.append(
                RawRecord(
                    claim_key=f"tor_exit:{val}",
                    raw_value=val,
                    obs_hint=ObservableType.IPV4,
                    threat_label="tor_exit_node_context",
                    source_severity=0,
                    is_malicious_claim=False,
                    is_context_only=True,
                    tags=("tor", "exit_node", "context"),
                )
            )
        return ParseResult(records=records, errors=[])


class MitreAttackAdapter:
    """MITRE ATT&CK Enterprise STIX 2.1 (Apache-2.0, context-only techniques/groups/software)."""

    source_id = "mitre_attack"

    def plan(self, etag: str | None = None, last_modified: str | None = None) -> FetchPlan:
        return FetchPlan(
            url="https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json",
            expected_host="raw.githubusercontent.com",
            headers={"If-None-Match": etag} if etag else {},
        )

    def parse(self, payload: bytes, content_type: str = "") -> ParseResult:
        try:
            data = json.loads(payload.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            return ParseResult(records=[], errors=[f"Invalid STIX JSON: {exc}"])

        objs = data.get("objects", []) if isinstance(data, dict) else []
        records: list[RawRecord] = []
        for obj in objs:
            if not isinstance(obj, dict):
                continue
            otype = obj.get("type")
            if otype not in ("attack-pattern", "intrusion-set", "malware"):
                continue
            if obj.get("revoked") or obj.get("x_mitre_deprecated"):
                continue
            ext_refs = obj.get("external_references") or []
            attack_id = None
            for ref in ext_refs:
                if isinstance(ref, dict) and ref.get("source_name") == "mitre-attack":
                    attack_id = ref.get("external_id")
                    break
            if not isinstance(attack_id, str) or not attack_id.strip():
                continue
            # Only T/S/G/M IDs matching core normalize regex
            aid = attack_id.strip().upper()
            if not (aid.startswith(("T", "S", "G", "M")) and len(aid) >= 5):
                continue
            records.append(
                RawRecord(
                    claim_key=f"mitre:{aid}",
                    raw_value=aid,
                    obs_hint=ObservableType.MITRE_ATTACK,
                    threat_label=str(obj.get("name", aid))[:120],
                    source_severity=0,
                    is_malicious_claim=False,
                    is_context_only=True,
                    tags=("mitre_attack", otype),
                    attributes={"stix_id": obj.get("id", ""), "stix_type": otype, "name": obj.get("name", "")},
                )
            )
            if len(records) >= MAX_RECORDS_PER_RUN:
                break
        return ParseResult(records=records, errors=[])


ADAPTER_REGISTRY: dict[str, Any] = {
    "cert_pl_domains": CertPlAdapter(),
    "spamhaus_drop": SpamhausDropAdapter(),
    "spamhaus_drop_v6": SpamhausDropV6Adapter(),
    "spamhaus_asn_drop": SpamhausAsnDropAdapter(),
    "et_compromised_ips": EtCompromisedIpsAdapter(),
    "tor_exit_nodes": TorExitNodesAdapter(),
    "eset_malware_ioc": EsetMalwareIocAdapter(),
    "feodo_tracker": FeodoTrackerAdapter(),
    "cloud_ip_ranges": AwsIpRangesAdapter(),
    "cisa_kev": CisaKevAdapter(),
    "first_epss": FirstEpssAdapter(),
    "mitre_attack": MitreAttackAdapter(),
}


def stable_claim_hash(source_id: str, value: str) -> str:
    return hashlib.sha256(f"{source_id}:{value}".encode("utf-8")).hexdigest()[:32]
