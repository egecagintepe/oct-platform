"""Pure source adapter contract — zero network or database access."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Protocol

from sentinel.core.types import ObservableType


@dataclass(frozen=True, slots=True)
class FetchPlan:
    url: str
    expected_host: str
    method: str = "GET"
    headers: dict[str, str] = field(default_factory=dict)
    allow_empty: bool = False
    is_delta: bool = False
    extra_urls: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class RawRecord:
    claim_key: str
    raw_value: str
    obs_hint: ObservableType | None = None
    threat_label: str = ""
    source_severity: int = 50
    is_malicious_claim: bool = True
    is_context_only: bool = False
    tags: tuple[str, ...] = ()
    attributes: dict[str, Any] = field(default_factory=dict)
    source_reported_at: datetime | None = None
    expires_at: datetime | None = None


@dataclass(frozen=True, slots=True)
class ParseResult:
    records: list[RawRecord]
    errors: list[str]
    is_valid_empty: bool = False


class SourceAdapter(Protocol):
    source_id: str

    def plan(self, etag: str | None = None, last_modified: str | None = None) -> FetchPlan: ...

    def parse(self, payload: bytes, content_type: str = "") -> ParseResult: ...
