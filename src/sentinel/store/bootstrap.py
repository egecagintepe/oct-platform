"""Idempotent database bootstrap: sources, license versions, admin user, and automation templates."""

from __future__ import annotations

import secrets
import sys
from typing import cast

from sqlalchemy import select
from sqlalchemy.orm import Session

from sentinel.auth.passwords import hash_password
from sentinel.store.config import get_settings
from sentinel.store.db import get_session_factory
from sentinel.store.models import (
    AutomationRuleVersion,
    Source,
    SourceLicenseVersion,
    User,
    UserPreference,
)

INITIAL_SOURCES = [
    {
        "id": "cert_pl_domains",
        "name": "CERT Polska Warning List",
        "description": "Primary phishing domain warning list (commercial use permitted per official page).",
        "license_status": "approved",
        "export_policy": "internal_and_attributed_export",
        "lineage_group": "cert_pl",
        "allowed_hosts": ["hole.cert.pl"],
        "sync_interval_minutes": 15,
        "is_context_only": False,
        "is_historical_only": False,
        "raw_retention_allowed": True,
        "attribution_text": "CERT Polska (https://cert.pl/en/warning-list/)",
        "license_url": "https://cert.pl/en/warning-list/",
        "enabled": True,
    },
    {
        "id": "spamhaus_drop",
        "name": "Spamhaus DROP / DROPv6 / ASN-DROP",
        "description": "Hijacked/leased netblocks & ASNs (fair-use & attribution required).",
        "license_status": "approved",
        "export_policy": "internal_and_attributed_export",
        "lineage_group": "spamhaus",
        "allowed_hosts": ["www.spamhaus.org"],
        "sync_interval_minutes": 720,
        "is_context_only": False,
        "is_historical_only": False,
        "raw_retention_allowed": True,
        "attribution_text": "The Spamhaus Project (https://www.spamhaus.org/blocklists/drop-fair-use-policy/)",
        "license_url": "https://www.spamhaus.org/blocklists/drop-fair-use-policy/",
        "enabled": True,
    },
    {
        "id": "spamhaus_drop_v6",
        "name": "Spamhaus DROPv6",
        "description": "Hijacked IPv6 netblocks (fair-use & attribution required).",
        "license_status": "approved",
        "export_policy": "internal_and_attributed_export",
        "lineage_group": "spamhaus",
        "allowed_hosts": ["www.spamhaus.org"],
        "sync_interval_minutes": 720,
        "is_context_only": False,
        "is_historical_only": False,
        "raw_retention_allowed": True,
        "attribution_text": "The Spamhaus Project (https://www.spamhaus.org/blocklists/drop-fair-use-policy/)",
        "license_url": "https://www.spamhaus.org/blocklists/drop-fair-use-policy/",
        "enabled": True,
    },
    {
        "id": "spamhaus_asn_drop",
        "name": "Spamhaus ASN-DROP",
        "description": "Hijacked/rogue ASNs (fair-use & attribution required).",
        "license_status": "approved",
        "export_policy": "internal_and_attributed_export",
        "lineage_group": "spamhaus",
        "allowed_hosts": ["www.spamhaus.org"],
        "sync_interval_minutes": 720,
        "is_context_only": False,
        "is_historical_only": False,
        "raw_retention_allowed": True,
        "attribution_text": "The Spamhaus Project (https://www.spamhaus.org/blocklists/drop-fair-use-policy/)",
        "license_url": "https://www.spamhaus.org/blocklists/drop-fair-use-policy/",
        "enabled": True,
    },
    {
        "id": "et_compromised_ips",
        "name": "Emerging Threats Open Compromised IPs",
        "description": "Active compromised IPv4 list (BSD / internal enterprise defense only; no commercial resale).",
        "license_status": "approved",
        "export_policy": "internal_only",
        "lineage_group": "emerging_threats_open",
        "allowed_hosts": ["rules.emergingthreats.net"],
        "sync_interval_minutes": 360,
        "is_context_only": False,
        "is_historical_only": False,
        "raw_retention_allowed": True,
        "attribution_text": "Proofpoint Emerging Threats Open",
        "license_url": "https://rules.emergingthreats.net/blockrules/compromised-ips.txt",
        "enabled": True,
    },
    {
        "id": "tor_exit_nodes",
        "name": "Tor Bulk Exit Nodes (Context Only)",
        "description": "Public Tor exit node IPs for context only. Never marks an IP malicious or benign.",
        "license_status": "approved",
        "export_policy": "internal_only",
        "lineage_group": "tor_project",
        "allowed_hosts": ["check.torproject.org"],
        "sync_interval_minutes": 360,
        "is_context_only": True,
        "is_historical_only": False,
        "raw_retention_allowed": True,
        "attribution_text": "The Tor Project",
        "license_url": "https://check.torproject.org/torbulkexitlist",
        "enabled": True,
    },
    {
        "id": "eset_malware_ioc",
        "name": "ESET malware-ioc (Historical Research)",
        "description": "Historical research IOCs (hashes/domains/IPs). BSD-2-Clause. Not a live malware feed.",
        "license_status": "approved",
        "export_policy": "internal_and_attributed_export",
        "lineage_group": "eset_research",
        "allowed_hosts": ["raw.githubusercontent.com", "api.github.com"],
        "sync_interval_minutes": 1440,
        "is_context_only": False,
        "is_historical_only": True,
        "raw_retention_allowed": True,
        "attribution_text": "ESET malware-ioc (BSD-2-Clause)",
        "license_url": "https://github.com/eset/malware-ioc",
        "enabled": True,
    },
    {
        "id": "feodo_tracker",
        "name": "abuse.ch Feodo Tracker",
        "description": "C2 IP blocklist (CC0). Official FAQ notes active datasets are currently empty.",
        "license_status": "approved",
        "export_policy": "internal_and_export",
        "lineage_group": "abuse_ch_feodo",
        "allowed_hosts": ["feodotracker.abuse.ch"],
        "sync_interval_minutes": 360,
        "is_context_only": False,
        "is_historical_only": False,
        "raw_retention_allowed": True,
        "attribution_text": "abuse.ch Feodo Tracker (CC0)",
        "license_url": "https://feodotracker.abuse.ch/faq/",
        "enabled": True,
    },
    {
        "id": "cloud_ip_ranges",
        "name": "AWS Public IP Ranges (Context Only)",
        "description": "Cloud infrastructure IP ranges for context. Never marks an IP malicious or benign.",
        "license_status": "approved",
        "export_policy": "internal_only",
        "lineage_group": "aws_ip_ranges",
        "allowed_hosts": ["ip-ranges.amazonaws.com"],
        "sync_interval_minutes": 1440,
        "is_context_only": True,
        "is_historical_only": False,
        "raw_retention_allowed": True,
        "attribution_text": "Amazon Web Services IP Ranges",
        "license_url": "https://ip-ranges.amazonaws.com/ip-ranges.json",
        "enabled": True,
    },
    {
        "id": "cisa_kev",
        "name": "CISA KEV Catalog",
        "description": "Known Exploited Vulnerabilities (context only; excluded from IOC count).",
        "license_status": "approved",
        "export_policy": "internal_and_export",
        "lineage_group": "cisa_kev",
        "allowed_hosts": ["www.cisa.gov"],
        "sync_interval_minutes": 720,
        "is_context_only": True,
        "is_historical_only": False,
        "raw_retention_allowed": True,
        "attribution_text": "CISA KEV (US Gov Public Domain)",
        "license_url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
        "enabled": True,
    },
    {
        "id": "first_epss",
        "name": "FIRST EPSS",
        "description": "Exploit Prediction Scoring System probabilities (full daily dataset, context only).",
        "license_status": "approved",
        "export_policy": "internal_and_export",
        "lineage_group": "first_epss",
        "allowed_hosts": ["api.first.org", "epss.empiricalsecurity.com"],
        "sync_interval_minutes": 1440,
        "is_context_only": True,
        "is_historical_only": False,
        "raw_retention_allowed": True,
        "attribution_text": "FIRST EPSS",
        "license_url": "https://www.first.org/epss/",
        "enabled": True,
    },
    {
        "id": "mitre_attack",
        "name": "MITRE ATT&CK STIX 2.1",
        "description": "Enterprise ATT&CK techniques, groups, and software (Apache-2.0).",
        "license_status": "approved",
        "export_policy": "internal_and_export",
        "lineage_group": "mitre_attack",
        "allowed_hosts": ["raw.githubusercontent.com"],
        "sync_interval_minutes": 10080,
        "is_context_only": True,
        "is_historical_only": False,
        "raw_retention_allowed": True,
        "attribution_text": "MITRE ATT&CK (Apache-2.0)",
        "license_url": "https://github.com/mitre-attack/attack-stix-data",
        "enabled": True,
    },
    {
        "id": "sslbl",
        "name": "abuse.ch SSLBL (RETIRED)",
        "description": "Retired: no new entries after Dec 3, 2026; shutdown Feb 2, 2027.",
        "license_status": "retired",
        "export_policy": "none",
        "lineage_group": "abuse_ch_sslbl",
        "allowed_hosts": [],
        "sync_interval_minutes": 0,
        "is_context_only": False,
        "is_historical_only": True,
        "raw_retention_allowed": False,
        "attribution_text": "abuse.ch SSLBL",
        "license_url": "https://abuse.ch/blog/sslbl-is-being-retired/",
        "enabled": False,
    },
    {
        "id": "sgb_usom",
        "name": "SGB / USOM Zararli Baglantilar",
        "description": "Pending official API & storage/export license confirmation.",
        "license_status": "review_required",
        "export_policy": "none",
        "lineage_group": "usom",
        "allowed_hosts": ["www.usom.gov.tr"],
        "sync_interval_minutes": 60,
        "is_context_only": False,
        "is_historical_only": False,
        "raw_retention_allowed": False,
        "attribution_text": "USOM",
        "license_url": "https://www.usom.gov.tr/zararli-baglantilar",
        "enabled": False,
    },
    {
        "id": "threatfox",
        "name": "abuse.ch ThreatFox",
        "description": "Requires Auth-Key and commercial terms approval.",
        "license_status": "auth_required",
        "export_policy": "none",
        "lineage_group": "abuse_ch_threatfox",
        "allowed_hosts": ["threatfox-api.abuse.ch"],
        "sync_interval_minutes": 60,
        "is_context_only": False,
        "is_historical_only": False,
        "raw_retention_allowed": False,
        "attribution_text": "abuse.ch ThreatFox",
        "license_url": "https://abuse.ch/terms-of-use/",
        "enabled": False,
    },
    {
        "id": "urlhaus",
        "name": "abuse.ch URLhaus",
        "description": "Requires Auth-Key and commercial terms approval.",
        "license_status": "auth_required",
        "export_policy": "none",
        "lineage_group": "abuse_ch_urlhaus",
        "allowed_hosts": ["urlhaus-api.abuse.ch"],
        "sync_interval_minutes": 60,
        "is_context_only": False,
        "is_historical_only": False,
        "raw_retention_allowed": False,
        "attribution_text": "abuse.ch URLhaus",
        "license_url": "https://abuse.ch/terms-of-use/",
        "enabled": False,
    },
    {
        "id": "openphish_community",
        "name": "OpenPhish Community Feed",
        "description": "Disabled: strictly non-commercial license prohibits SOC/corporate use.",
        "license_status": "disabled",
        "export_policy": "none",
        "lineage_group": "openphish",
        "allowed_hosts": ["openphish.com"],
        "sync_interval_minutes": 0,
        "is_context_only": False,
        "is_historical_only": False,
        "raw_retention_allowed": False,
        "attribution_text": "OpenPhish",
        "license_url": "https://openphish.com/terms.html",
        "enabled": False,
    },
    {
        "id": "malwarebazaar",
        "name": "abuse.ch MalwareBazaar",
        "description": "Disabled by default: requires operator-supplied Auth-Key and commercial terms approval.",
        "license_status": "auth_required",
        "export_policy": "none",
        "lineage_group": "abuse_ch_malwarebazaar",
        "allowed_hosts": ["mb-api.abuse.ch"],
        "sync_interval_minutes": 60,
        "is_context_only": False,
        "is_historical_only": False,
        "raw_retention_allowed": False,
        "attribution_text": "abuse.ch MalwareBazaar",
        "license_url": "https://bazaar.abuse.ch/api/",
        "enabled": False,
    },
    {
        "id": "sans_dshield",
        "name": "SANS ISC DShield Top Attackers",
        "description": "Disabled by default: CC BY-NC-SA (non-commercial) prohibits commercial product bundling.",
        "license_status": "disabled",
        "export_policy": "none",
        "lineage_group": "sans_dshield",
        "allowed_hosts": ["feeds.dshield.org"],
        "sync_interval_minutes": 0,
        "is_context_only": False,
        "is_historical_only": False,
        "raw_retention_allowed": False,
        "attribution_text": "SANS Internet Storm Center (CC BY-NC-SA)",
        "license_url": "https://isc.sans.edu/api/",
        "enabled": False,
    },
]

INITIAL_AUTOMATION_TEMPLATES = [
    ("smart_paste_ticket_summary", "Smart Paste -> Local Lookup -> Ticket Summary", "manual", {"min_valid": 1}, [{"type": "local_search"}, {"type": "report_summary"}]),
    ("feed_snapshot_watchlist_alert", "New Feed Snapshot -> Watchlist Match -> Consolidated Alert", "feed.published", {"min_hits": 1}, [{"type": "notify_digest"}]),
    ("feed_health_maintenance_alarm", "Feed Health Degraded/Quarantined -> Maintenance Alarm", "feed.health_changed", {"status_in": ["degraded", "quarantined"]}, [{"type": "notify_maintenance"}]),
    ("ioc_expired_revoked_update", "IOC Expired/Revoked -> Notify Prior Watchlist Hits", "assessment.changed", {"state_in": ["expired", "revoked"]}, [{"type": "notify_digest"}]),
    ("morning_soc_digest", "Morning SOC Digest", "schedule.daily", {"hour_utc": 6}, [{"type": "notify_digest"}]),
    ("local_log_investigation_draft", "Local Log Match -> Investigation Draft Proposal", "log.matched", {"min_matches": 1}, [{"type": "investigation_draft"}]),
    ("cve_kev_product_watch", "CVE Added to KEV -> Product Watchlist Alert", "kev.added", {"severity_gte": 70}, [{"type": "tag"}, {"type": "notify_digest"}]),
    ("dependency_cve_maintenance_task", "New Dependency CVE -> Maintenance Ticket", "maintenance.cve", {"severity_in": ["critical", "high"]}, [{"type": "maintenance_ticket"}]),
    ("license_drift_review", "Source License Terms Changed -> Pause & Review", "source.license_drift", {}, [{"type": "notify_maintenance"}]),
    ("blocklist_export_proposal", "Approved Blocklist Proposal -> Versioned Export (Requires Approval)", "watchlist.hit", {"confidence": "high"}, [{"type": "export_proposal", "requires_approval": True}]),
]


def seed_database(session: Session) -> None:
    settings = get_settings()

    for src_data in INITIAL_SOURCES:
        existing = session.get(Source, src_data["id"])
        if existing is None:
            src = Source(**src_data)
            session.add(src)
            session.flush()
            session.add(
                SourceLicenseVersion(
                    source_id=src.id,
                    version_tag="2026-12-15",
                    license_name=src.license_status,
                    export_policy=src.export_policy,
                    approved_by="system_bootstrap",
                    notes="Initial catalog seed",
                )
            )
        else:
            existing.allowed_hosts = cast(list[str], src_data["allowed_hosts"])

    for _idx, (rule_key, name, trigger, cond, actions) in enumerate(INITIAL_AUTOMATION_TEMPLATES, start=1):
        exists = session.scalar(select(AutomationRuleVersion).where(AutomationRuleVersion.rule_key == rule_key))
        if exists is None:
            session.add(
                AutomationRuleVersion(
                    rule_key=rule_key,
                    version=1,
                    name=name,
                    trigger_type=trigger,
                    conditions=cond,
                    actions=actions,
                    enabled=False,
                    simulated_ok=False,
                    cooldown_seconds=300,
                )
            )

    admin_exists = session.scalar(select(User).where(User.role == "admin"))
    if admin_exists is None:
        token = settings.bootstrap_token.strip()
        if not token:
            token = secrets.token_urlsafe(24)
            print(f"[BOOTSTRAP] Created initial admin '{settings.bootstrap_admin_user}' with one-time password: {token}", file=sys.stderr)
        admin = User(
            username=settings.bootstrap_admin_user,
            display_name="Sentinel Administrator",
            role="admin",
            password_hash=hash_password(token),
            is_active=True,
        )
        session.add(admin)
        session.flush()
        session.add(UserPreference(user_id=admin.id, theme="system", language="en", density="comfortable"))

    session.commit()


def main() -> None:
    factory = get_session_factory()
    with factory() as session:
        seed_database(session)


if __name__ == "__main__":
    main()
