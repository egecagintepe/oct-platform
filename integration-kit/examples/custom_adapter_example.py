"""Example Custom SourceAdapter for OCT (zero DB/network imports in adapter)."""

from __future__ import annotations

import json
from sentinel.core.types import ObservableType
from sentinel.sources.base import FetchPlan, ParseResult, RawRecord


class ExampleVendorJsonAdapter:
    """Drop into src/sentinel/sources/ and register in ADAPTER_REGISTRY."""

    source_id = "example_vendor_feed"

    def plan(self, etag: str | None = None, last_modified: str | None = None) -> FetchPlan:
        return FetchPlan(
            url="https://feed.vendor.example/v1/iocs.json",
            expected_host="feed.vendor.example",
            headers={"If-None-Match": etag} if etag else {},
        )

    def parse(self, payload: bytes, content_type: str = "") -> ParseResult:
        data = json.loads(payload.decode("utf-8"))
        records = [
            RawRecord(
                claim_key=f"vendor:{item['id']}",
                raw_value=item["indicator"],
                obs_hint=ObservableType.DOMAIN,
                threat_label=item.get("malware", "suspicious"),
                source_severity=int(item.get("severity", 60)),
            )
            for item in data
            if isinstance(item, dict) and "indicator" in item
        ]
        return ParseResult(records=records, errors=[])
