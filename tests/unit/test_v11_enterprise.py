"""Unit and security regression tests for OCT V1.1 Enterprise Readiness additions."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime

from sentinel.connect.catalog import CATALOG_BY_KEY, generate_connector_config
from sentinel.export.formats import render_export
from sentinel.store.bootstrap import INITIAL_SOURCES


def test_restricted_sources_disabled_by_default() -> None:
    by_id = {s["id"]: s for s in INITIAL_SOURCES}
    for restricted in ("threatfox", "urlhaus", "malwarebazaar", "sgb_usom", "openphish_community", "sans_dshield", "sslbl"):
        assert restricted in by_id
        assert by_id[restricted]["enabled"] is False


def test_universal_connect_soar_connectors_present() -> None:
    for key in ("cortex_xsoar", "shuffle", "tines", "thehive", "wazuh", "splunk", "elastic", "microsoft_sentinel"):
        assert key in CATALOG_BY_KEY
        assert CATALOG_BY_KEY[key].auto_block_default_off is True
        cfg = generate_connector_config(key, "")
        assert isinstance(cfg, dict) and len(cfg) > 0


def test_export_cef_txt_and_splunk_csv_formula_sanitization() -> None:
    items = [
        {
            "obs_type": "ipv4",
            "value": "198.51.100.10",
            "defanged": "198[.]51[.]100[.]10",
            "source_id": "et_compromised_ips",
            "attribution": "ET Open",
            "threat_label": "=CMD|'/C calc'!A0",
            "severity": 80,
            "last_seen": datetime.now(UTC).isoformat(),
            "expires_at": None,
        }
    ]
    ctype_txt, body_txt, _ = render_export(items, "txt")
    assert ctype_txt == "text/plain"
    assert "198[.]51[.]100[.]10" in body_txt

    ctype_cef, body_cef, _ = render_export(items, "cef")
    assert ctype_cef == "text/plain"
    assert body_cef.startswith("CEF:0|OCT|ThreatIntel|1.1|")

    _, body_splunk, _ = render_export(items, "splunk_csv")
    assert "'=CMD|'/C calc'!A0" in body_splunk
