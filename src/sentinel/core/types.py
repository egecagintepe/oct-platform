"""Core domain enumerations and immutable value types for Sentinel."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum


class ObservableType(StrEnum):
    IPV4 = "ipv4"
    IPV6 = "ipv6"
    CIDR = "cidr"
    DOMAIN = "domain"
    URL = "url"
    MD5 = "md5"
    SHA1 = "sha1"
    SHA256 = "sha256"
    SHA512 = "sha512"
    ASN = "asn"
    EMAIL = "email"
    CVE = "cve"
    MITRE_ATTACK = "mitre_attack"
    UNKNOWN = "unknown"


class MatchKind(StrEnum):
    EXACT = "exact"
    CIDR_CONTAINMENT = "cidr_containment"
    DOMAIN_SUFFIX = "domain_suffix"
    CONTEXT = "context"
    NONE = "none"


class ClaimState(StrEnum):
    ACTIVE = "active"
    STALE = "stale"
    EXPIRED = "expired"
    REVOKED = "revoked"
    DISPUTED = "disputed"
    SUPPRESSED = "suppressed"
    NO_DATA = "no_data"


class ConfidenceBand(StrEnum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


class SourceLicenseStatus(StrEnum):
    UNREVIEWED = "unreviewed"
    APPROVED = "approved"
    DISABLED = "disabled"
    AUTH_REQUIRED = "auth_required"
    REVIEW_REQUIRED = "review_required"
    RETIRED = "retired"


class SourceHealthStatus(StrEnum):
    HEALTHY = "healthy"
    DEGRADED = "degraded"
    QUARANTINED = "quarantined"
    EMPTY_VALID = "empty_valid"
    UNREACHABLE = "unreachable"
    NOT_RUN = "not_run"


class ExportPolicy(StrEnum):
    NONE = "none"
    INTERNAL_ONLY = "internal_only"
    INTERNAL_AND_ATTRIBUTED_EXPORT = "internal_and_attributed_export"
    INTERNAL_AND_EXPORT = "internal_and_export"


@dataclass(frozen=True, slots=True)
class NormalizedObservable:
    obs_type: ObservableType
    canonical_value: str
    raw_value: str
    defanged_value: str
    port: int | None = None
    registrable_domain: str | None = None
    is_private_or_reserved: bool = False
    is_ambiguous: bool = False
    ambiguity_note: str | None = None
    normalization_notes: tuple[str, ...] = ()

    @property
    def stable_key(self) -> str:
        return f"{self.obs_type.value}:{self.canonical_value}"
