"""Integration Catalog & Auto-Config Generator (honest status per connector)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True, slots=True)
class CatalogEntry:
    product_key: str
    display_name: str
    category: str
    versions: tuple[str, ...]
    protocol: str
    status: str  # LOCAL_TESTED | IMPLEMENTED | CONFIG_REQUIRED | NOT_SUPPORTED
    required_permissions: str
    auto_block_default_off: bool = True


CONNECTOR_CATALOG: tuple[CatalogEntry, ...] = (
    CatalogEntry("wazuh", "Wazuh", "SIEM / XDR", ("4.7+", "4.9"), "HTTPS Pull (CDB List)", "LOCAL_TESTED", "OCT ServiceToken (export:read); Wazuh manager CDB reload"),
    CatalogEntry("splunk", "Splunk Enterprise", "SIEM", ("9.1+", "9.3"), "HTTPS Pull (Lookup CSV)", "LOCAL_TESTED", "OCT ServiceToken (export:read); Splunk lookup ingest"),
    CatalogEntry("elastic", "Elastic Security", "SIEM", ("8.12+", "8.16"), "HTTPS Pull (Threat NDJSON)", "LOCAL_TESTED", "OCT ServiceToken (export:read); Elastic threat intel integration"),
    CatalogEntry("microsoft_sentinel", "Microsoft Sentinel", "SIEM", ("2024-04-01-preview", "GA"), "STIX 2.1 Upload REST API", "CONFIG_REQUIRED", "Azure Entra ID App + Microsoft Sentinel Contributor"),
    CatalogEntry("qradar", "IBM QRadar", "SIEM", ("7.5",), "REST Reference Set API", "CONFIG_REQUIRED", "QRadar Authorized Service Token (Reference Data)"),
    CatalogEntry("graylog", "Graylog", "SIEM / Log", ("5.2+", "6.0"), "HTTPS Lookup Table (CSV/JSON)", "CONFIG_REQUIRED", "OCT ServiceToken (export:read); Graylog Data Adapter"),
    CatalogEntry("fortigate", "FortiGate (FortiOS)", "Firewall / EDL", ("7.2", "7.4", "7.6"), "HTTPS External Threat Feed (Text/IP)", "CONFIG_REQUIRED", "OCT ServiceToken (export:read); FortiOS External Connector (proposal-only, no auto-block)"),
    CatalogEntry("palo_alto", "Palo Alto (PAN-OS)", "Firewall / EDL", ("10.2", "11.1"), "HTTPS External Dynamic List (EDL)", "CONFIG_REQUIRED", "OCT ServiceToken (export:read); PAN-OS EDL (proposal-only, no auto-block)"),
    CatalogEntry("suricata", "Suricata", "NIDS", ("7.0+",), "HTTPS Pull (IPREP)", "LOCAL_TESTED", "OCT ServiceToken (export:read); Suricata iprep reload"),
    CatalogEntry("zeek", "Zeek", "NSM", ("6.0+", "7.0"), "HTTPS Pull (Intel TSV)", "LOCAL_TESTED", "OCT ServiceToken (export:read); Zeek Intel::read_files"),
    CatalogEntry("microsoft_defender", "Microsoft Defender for Endpoint", "EDR", ("v1.0",), "OAuth2 TiIndicators REST API", "CONFIG_REQUIRED", "Azure AD App + Ti.ReadWrite.All (requires Lead approval)"),
    CatalogEntry("crowdstrike", "CrowdStrike Falcon", "EDR", ("IOC API v2",), "OAuth2 Falcon IOC REST API", "CONFIG_REQUIRED", "Falcon API Client ID/Secret + IOCs:write (requires Lead approval)"),
    CatalogEntry("jenkins", "Jenkins", "CI/CD", ("2.4x LTS",), "HTTPS Webhook / REST", "CONFIG_REQUIRED", "Jenkins API Token + Build Trigger permission"),
    CatalogEntry("teams", "Microsoft Teams", "Notification", ("Workflows",), "HTTPS Adaptive Card Webhook", "CONFIG_REQUIRED", "Teams Workflows Incoming Webhook URL (HTTPS only)"),
    CatalogEntry("smtp", "SMTP Email", "Notification", ("RFC 5321 TLS",), "SMTP STARTTLS", "CONFIG_REQUIRED", "SMTP Host, Port 587, Relay Credentials"),
    CatalogEntry("n8n", "n8n", "SOAR / Workflow", ("1.x",), "HTTPS HMAC-SHA256 Webhook", "LOCAL_TESTED", "n8n Webhook URL + HMAC Shared Secret"),
    CatalogEntry("cortex_xsoar", "Palo Alto Cortex XSOAR", "SOAR", ("6.x", "8.x"), "HTTPS REST / Indicator Feed Pull", "CONFIG_REQUIRED", "OCT ServiceToken (export:read); XSOAR Generic Feed Integration"),
    CatalogEntry("shuffle", "Shuffle SOAR", "SOAR", ("1.x",), "HTTPS HMAC-SHA256 Webhook / REST", "IMPLEMENTED", "Shuffle Webhook URL + OCT ServiceToken (lookup:read, export:read)"),
    CatalogEntry("tines", "Tines", "SOAR", ("Tenant API",), "HTTPS Webhook / REST Action", "IMPLEMENTED", "Tines Webhook URL + OCT ServiceToken (lookup:read, export:read)"),
    CatalogEntry("thehive", "TheHive", "Case / Incident", ("5.x",), "HTTPS Case/Observable REST API", "CONFIG_REQUIRED", "TheHive API Key + Case/Alert write permissions"),
    CatalogEntry("generic_rest", "Generic REST API", "Generic", ("v1",), "HTTPS JSON/STIX REST", "IMPLEMENTED", "Endpoint URL (HTTPS 443 allowlisted) + Bearer/API-Key"),
    CatalogEntry("stix2", "STIX 2.1", "Standard", ("2.1",), "OASIS STIX 2.1 Bundle", "LOCAL_TESTED", "OCT ServiceToken (export:read)"),
    CatalogEntry("taxii2", "TAXII 2.1", "Standard", ("2.1",), "OASIS TAXII 2.1 Read-Only", "LOCAL_TESTED", "OCT ServiceToken (export:read)"),
    CatalogEntry("csv", "CSV Feed", "Standard", ("RFC 4180",), "Formula-Safe CSV Pull", "LOCAL_TESTED", "OCT ServiceToken (export:read)"),
    CatalogEntry("json", "JSON / JSONL", "Standard", ("RFC 8259",), "JSON / NDJSON Pull", "LOCAL_TESTED", "OCT ServiceToken (export:read)"),
    CatalogEntry("webhook", "HMAC Webhook", "Standard", ("v1",), "HTTPS POST + X-Sentinel-Signature", "LOCAL_TESTED", "Target HTTPS URL + HMAC Secret"),
    CatalogEntry("sftp", "SFTP", "File Transfer", ("SSH-2",), "SFTP", "NOT_SUPPORTED", "Not supported in v1.0 (use HTTPS Pull with scoped ServiceToken)"),
)

CATALOG_BY_KEY: dict[str, CatalogEntry] = {c.product_key: c for c in CONNECTOR_CATALOG}


def generate_connector_config(product_key: str, endpoint_url: str, min_confidence: str = "medium") -> dict[str, Any]:
    """Generate ready-to-use pull/push configuration snippet for the target product."""
    base_pull = "https://<oct-host>:18400/api/v1"
    if product_key == "wazuh":
        return {"pull_url": f"{base_pull}/exports/wazuh_cdb", "header": "Authorization: Bearer <SERVICE_TOKEN>", "wazuh_ossec_conf": "<list>etc/lists/oct-iocs</list>"}
    if product_key == "zeek":
        return {"pull_url": f"{base_pull}/exports/zeek_intel", "zeek_local": "redef Intel::read_files += { \"/opt/zeek/intel/oct.dat\" };"}
    if product_key == "suricata":
        return {"pull_url": f"{base_pull}/exports/suricata_iprep", "suricata_yaml": "reputation-categories-file: /etc/suricata/iprep/categories.txt"}
    if product_key in ("fortigate", "palo_alto"):
        return {"edl_pull_url": f"{base_pull}/exports/suricata_iprep", "auto_block": False, "note": "Proposal-only EDL; requires firewall admin approval"}
    if product_key == "taxii2":
        return {"discovery": f"{base_pull}/taxii2/", "collection_objects": f"{base_pull}/taxii2/api-root/collections/sentinel-approved-iocs-v1/objects/"}
    if product_key == "stix2":
        return {"bundle_url": f"{base_pull}/exports/stix2", "min_confidence": min_confidence}
    if product_key in ("cortex_xsoar", "shuffle", "tines"):
        return {
            "feed_pull_url": f"{base_pull}/exports/json",
            "lookup_url": f"{base_pull}/lookup",
            "header": "Authorization: Bearer <SERVICE_TOKEN>",
            "min_confidence": min_confidence,
        }
    if product_key == "thehive":
        return {
            "endpoint_url": endpoint_url or "https://<thehive-host>/api/v1/alert",
            "oct_pull_url": f"{base_pull}/exports/stix2",
            "tls_verify": True,
        }
    return {"endpoint_url": endpoint_url or f"{base_pull}/exports/json", "min_confidence": min_confidence, "tls_verify": True}
