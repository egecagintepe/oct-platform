"""Official OCT Python SDK (zero extra dependencies beyond stdlib)."""

from __future__ import annotations

import json
import urllib.request
from typing import Any


class OctClient:
    """Lightweight client for OCT REST API (/api/v1)."""

    def __init__(self, base_url: str, service_token: str | None = None, timeout: int = 15) -> None:
        self.base_url = base_url.rstrip("/")
        self.service_token = service_token
        self.timeout = timeout

    def _request(self, method: str, path: str, body: dict[str, Any] | None = None) -> tuple[int, str]:
        url = f"{self.base_url}/api/v1{path}"
        headers = {"Content-Type": "application/json"}
        if self.service_token:
            headers["Authorization"] = f"Bearer {self.service_token}"
        data = json.dumps(body).encode("utf-8") if body is not None else None
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            return resp.status, resp.read().decode("utf-8")

    def healthz(self) -> dict[str, Any]:
        _, txt = self._request("GET", "/healthz")
        return json.loads(txt)

    def lookup(self, indicator: str) -> dict[str, Any]:
        _, txt = self._request("POST", "/lookup", {"query": indicator})
        return json.loads(txt)

    def bulk_lookup(self, indicators: list[str]) -> dict[str, Any]:
        _, txt = self._request("POST", "/lookup/bulk", {"items": indicators})
        return json.loads(txt)

    def export_feed(self, fmt: str = "stix2", limit: int = 100) -> str:
        _, txt = self._request("GET", f"/exports/{fmt}?limit={limit}")
        return txt

    def record_internal_sighting(self, observable: str, source_system: str, severity: str = "medium", notes: str = "") -> dict[str, Any]:
        _, txt = self._request(
            "POST",
            "/internal/sightings",
            {"observable": observable, "source_system": source_system, "severity": severity, "notes": notes},
        )
        return json.loads(txt)
