"""Pure IOC normalization, validation, and bounded text extraction."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import urlsplit, urlunsplit

import idna

from sentinel.core.defang import defang, refang
from sentinel.core.types import NormalizedObservable, ObservableType

_HASH_LENGTHS: dict[int, ObservableType] = {
    32: ObservableType.MD5,
    40: ObservableType.SHA1,
    64: ObservableType.SHA256,
    128: ObservableType.SHA512,
}

_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
_DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_ASN_RE = re.compile(r"^(?:AS)?(\d{1,10})$", re.IGNORECASE)
_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
_MITRE_RE = re.compile(r"^(?:T\d{4}(?:\.\d{3})?|S\d{4}|G\d{4}|M\d{4})$", re.IGNORECASE)
_IPV4_PORT_RE = re.compile(r"^(\d{1,3}(?:\.\d{1,3}){3}):(\d{1,5})$")
_IPV6_BRACKET_PORT_RE = re.compile(r"^\[([^\]]+)\]:(\d{1,5})$")
_EMAIL_RE = re.compile(r"^([^@\s]+)@([^@\s]+)$")

# Common multi-level public suffixes for registrable domain boundary
_MULTI_PART_TLDS = frozenset(
    {
        "co.uk",
        "org.uk",
        "ac.uk",
        "gov.uk",
        "com.tr",
        "org.tr",
        "net.tr",
        "gov.tr",
        "edu.tr",
        "com.au",
        "net.au",
        "org.au",
        "co.jp",
        "ne.jp",
        "or.jp",
        "com.br",
        "com.cn",
        "co.in",
    }
)

# Bounded extraction regexes (never executed with catastrophic backtracking)
_EXTRACT_TOKEN_RE = re.compile(r"[^\s,;\"'<>()]+")


class NormalizationError(ValueError):
    """Raised when an input cannot be normalized into a valid observable."""


def extract_registrable_domain(ascii_domain: str) -> str:
    """Return registrable domain (eTLD+1) using label-boundary rules."""
    parts = ascii_domain.split(".")
    if len(parts) <= 2:
        return ascii_domain
    last_two = ".".join(parts[-2:])
    if last_two in _MULTI_PART_TLDS and len(parts) >= 3:
        return ".".join(parts[-3:])
    return last_two


def _normalize_domain(raw: str) -> tuple[str, str, tuple[str, ...]]:
    notes: list[str] = []
    cleaned = raw.strip().rstrip(".")
    if not cleaned or len(cleaned) > 253 or " " in cleaned:
        raise NormalizationError("Invalid domain length or whitespace")
    if cleaned.isascii():
        ascii_domain = cleaned.lower()
    else:
        try:
            ascii_domain = idna.encode(cleaned, uts46=True).decode("ascii").lower()
        except idna.IDNAError as exc:
            raise NormalizationError(f"IDNA encoding failed: {exc}") from exc

        if ascii_domain != cleaned.lower():
            notes.append("idna_punycode_normalized")

    labels = ascii_domain.split(".")
    if len(labels) < 2:
        raise NormalizationError("Domain must contain at least two labels")
    if labels[-1].isdigit():
        raise NormalizationError("Top-level domain cannot be all-numeric")
    for label in labels:
        if not _DOMAIN_LABEL_RE.match(label):
            raise NormalizationError(f"Invalid domain label: {label}")

    reg = extract_registrable_domain(ascii_domain)
    return ascii_domain, reg, tuple(notes)


def _normalize_ip_address(
    addr: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> tuple[ObservableType, str, bool, tuple[str, ...]]:
    notes: list[str] = []
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
        notes.append("ipv4_mapped_unwrapped")

    obs_type = ObservableType.IPV4 if addr.version == 4 else ObservableType.IPV6
    is_priv = bool(
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    )
    return obs_type, addr.compressed, is_priv, tuple(notes)


def normalize_observable(
    raw_input: str,
    hint: ObservableType | None = None,
) -> NormalizedObservable:
    """Normalize and validate an arbitrary IOC string into a canonical observable."""
    if not raw_input or not raw_input.strip():
        raise NormalizationError("Empty observable input")

    raw_trimmed = raw_input.strip()
    if len(raw_trimmed) > 4096:
        raise NormalizationError("Observable exceeds max length (4096)")

    cleaned = refang(raw_trimmed)
    notes: list[str] = []
    if cleaned != raw_trimmed:
        notes.append("refanged")

    # 1. Explicit URL or scheme present
    if hint == ObservableType.URL or "://" in cleaned:
        parts = urlsplit(cleaned)
        scheme = parts.scheme.lower()
        if scheme not in ("http", "https"):
            raise NormalizationError(f"Unsupported URL scheme: {scheme or 'missing'}")
        if not parts.hostname:
            raise NormalizationError("URL missing hostname")

        host = parts.hostname.strip(".")
        port = parts.port
        if port is not None and (port < 1 or port > 65535):
            raise NormalizationError(f"Invalid URL port: {port}")
        if (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
            port = None
            notes.append("default_port_stripped")

        # Normalize host as IP or domain
        try:
            ip_obj = ipaddress.ip_address(host)
            _, norm_host, _, ip_notes = _normalize_ip_address(ip_obj)
            notes.extend(ip_notes)
            host_netloc = f"[{norm_host}]" if ":" in norm_host else norm_host
            reg_domain = None
        except ValueError:
            norm_host, reg_domain, dom_notes = _normalize_domain(host)
            notes.extend(dom_notes)
            host_netloc = norm_host

        netloc = f"{host_netloc}:{port}" if port is not None else host_netloc
        path = parts.path or "/"
        canonical_url = urlunsplit((scheme, netloc, path, parts.query, ""))
        return NormalizedObservable(
            obs_type=ObservableType.URL,
            canonical_value=canonical_url,
            raw_value=raw_trimmed,
            defanged_value=defang(canonical_url, ObservableType.URL),
            port=port,
            registrable_domain=reg_domain,
            normalization_notes=tuple(notes),
        )

    # 2. CIDR
    if "/" in cleaned and (hint in (None, ObservableType.CIDR)):
        try:
            net = ipaddress.ip_network(cleaned, strict=False)
            if str(net) != cleaned:
                notes.append("cidr_host_bits_masked")
            is_priv = bool(net.is_private or net.is_loopback or net.is_link_local or net.is_reserved)
            canon = str(net)
            return NormalizedObservable(
                obs_type=ObservableType.CIDR,
                canonical_value=canon,
                raw_value=raw_trimmed,
                defanged_value=canon,
                is_private_or_reserved=is_priv,
                normalization_notes=tuple(notes),
            )
        except ValueError:
            if hint == ObservableType.CIDR:
                raise NormalizationError("Invalid CIDR notation") from None

    # 3. IPv6 bracketed with port: [::1]:8080
    m_v6p = _IPV6_BRACKET_PORT_RE.match(cleaned)
    if m_v6p:
        ip_str, port_str = m_v6p.group(1), m_v6p.group(2)
        port = int(port_str)
        if port < 1 or port > 65535:
            raise NormalizationError(f"Invalid port: {port}")
        try:
            ip_obj = ipaddress.ip_address(ip_str)
        except ValueError as exc:
            raise NormalizationError(f"Invalid IPv6 address: {ip_str}") from exc
        obs_type, canon, is_priv, ip_notes = _normalize_ip_address(ip_obj)
        notes.extend(ip_notes)
        notes.append("port_extracted")
        return NormalizedObservable(
            obs_type=obs_type,
            canonical_value=canon,
            raw_value=raw_trimmed,
            defanged_value=defang(canon, obs_type),
            port=port,
            is_private_or_reserved=is_priv,
            normalization_notes=tuple(notes),
        )

    # 4. IPv4 with port: 192.0.2.1:8080
    m_v4p = _IPV4_PORT_RE.match(cleaned)
    if m_v4p:
        ip_str, port_str = m_v4p.group(1), m_v4p.group(2)
        port = int(port_str)
        if port < 1 or port > 65535:
            raise NormalizationError(f"Invalid port: {port}")
        try:
            ip_obj = ipaddress.ip_address(ip_str)
        except ValueError as exc:
            raise NormalizationError(f"Invalid IPv4 address: {ip_str}") from exc
        obs_type, canon, is_priv, ip_notes = _normalize_ip_address(ip_obj)
        notes.extend(ip_notes)
        notes.append("port_extracted")
        return NormalizedObservable(
            obs_type=obs_type,
            canonical_value=canon,
            raw_value=raw_trimmed,
            defanged_value=defang(canon, obs_type),
            port=port,
            is_private_or_reserved=is_priv,
            normalization_notes=tuple(notes),
        )

    # 5. Plain IPv4 / IPv6
    if hint in (None, ObservableType.IPV4, ObservableType.IPV6):
        try:
            ip_obj = ipaddress.ip_address(cleaned)
            obs_type, canon, is_priv, ip_notes = _normalize_ip_address(ip_obj)
            notes.extend(ip_notes)
            return NormalizedObservable(
                obs_type=obs_type,
                canonical_value=canon,
                raw_value=raw_trimmed,
                defanged_value=defang(canon, obs_type),
                is_private_or_reserved=is_priv,
                normalization_notes=tuple(notes),
            )
        except ValueError:
            if hint in (ObservableType.IPV4, ObservableType.IPV6):
                raise NormalizationError(f"Invalid IP address: {cleaned}") from None

    # 6. Hashes (MD5/SHA1/SHA256/SHA512)
    if (len(cleaned) in _HASH_LENGTHS and _HEX_RE.match(cleaned)) and hint in (
        None,
        ObservableType.MD5,
        ObservableType.SHA1,
        ObservableType.SHA256,
        ObservableType.SHA512,
    ):
        detected_type = _HASH_LENGTHS[len(cleaned)]
        if hint is not None and hint != detected_type:
            raise NormalizationError(f"Hash length {len(cleaned)} does not match {hint.value}")
        canon = cleaned.lower()
        return NormalizedObservable(
            obs_type=detected_type,
            canonical_value=canon,
            raw_value=raw_trimmed,
            defanged_value=canon,
            normalization_notes=tuple(notes),
        )

    # 7. CVE
    if _CVE_RE.match(cleaned) and hint in (None, ObservableType.CVE):
        canon = cleaned.upper()
        return NormalizedObservable(
            obs_type=ObservableType.CVE,
            canonical_value=canon,
            raw_value=raw_trimmed,
            defanged_value=canon,
            normalization_notes=tuple(notes),
        )

    # 8. MITRE ATT&CK ID
    if _MITRE_RE.match(cleaned) and hint in (None, ObservableType.MITRE_ATTACK):
        canon = cleaned.upper()
        return NormalizedObservable(
            obs_type=ObservableType.MITRE_ATTACK,
            canonical_value=canon,
            raw_value=raw_trimmed,
            defanged_value=canon,
            normalization_notes=tuple(notes),
        )

    # 9. ASN
    m_asn = _ASN_RE.match(cleaned)
    if m_asn and (hint == ObservableType.ASN or cleaned.upper().startswith("AS")):
        asn_num = int(m_asn.group(1))
        if asn_num <= 0 or asn_num > 4294967295:
            raise NormalizationError("ASN out of 32-bit range")
        canon = f"AS{asn_num}"
        return NormalizedObservable(
            obs_type=ObservableType.ASN,
            canonical_value=canon,
            raw_value=raw_trimmed,
            defanged_value=canon,
            normalization_notes=tuple(notes),
        )

    # 10. Email
    m_email = _EMAIL_RE.match(cleaned)
    if m_email and hint in (None, ObservableType.EMAIL):
        local, dom = m_email.group(1), m_email.group(2)
        norm_dom, reg_dom, dom_notes = _normalize_domain(dom)
        notes.extend(dom_notes)
        canon = f"{local}@{norm_dom}"
        return NormalizedObservable(
            obs_type=ObservableType.EMAIL,
            canonical_value=canon,
            raw_value=raw_trimmed,
            defanged_value=defang(canon, ObservableType.EMAIL),
            registrable_domain=reg_dom,
            is_ambiguous=True,
            ambiguity_note="Email local-part case sensitivity varies by mail server",
            normalization_notes=tuple(notes),
        )

    # 11. Domain
    if hint in (None, ObservableType.DOMAIN):
        norm_dom, reg_dom, dom_notes = _normalize_domain(cleaned)
        notes.extend(dom_notes)
        return NormalizedObservable(
            obs_type=ObservableType.DOMAIN,
            canonical_value=norm_dom,
            raw_value=raw_trimmed,
            defanged_value=defang(norm_dom, ObservableType.DOMAIN),
            registrable_domain=reg_dom,
            normalization_notes=tuple(notes),
        )

    raise NormalizationError(f"Could not normalize input as {hint or 'any observable'}")


@dataclass(frozen=True, slots=True)
class ExtractionResult:
    valid: list[NormalizedObservable]
    invalid: list[dict[str, str]]
    duplicate_count: int


def extract_observables(text: str, max_items: int = 2000) -> ExtractionResult:
    """Bounded extraction & deduplication of IOCs from mixed text/CSV/logs."""
    if len(text) > 2_000_000:
        raise NormalizationError("Input text exceeds 2MB limit")

    seen: set[str] = set()
    valid: list[NormalizedObservable] = []
    invalid: list[dict[str, str]] = []
    duplicate_count = 0

    for match in _EXTRACT_TOKEN_RE.finditer(text):
        if len(valid) >= max_items:
            break
        token = match.group(0).strip(".,;:!?\"'[]()")
        if "=" in token and "://" not in token.split("=", 1)[0]:
            token = token.split("=", 1)[1].strip(".,;:!?\"'[]()")
        if not token or len(token) < 3:
            continue
        # Only attempt tokens that look remotely like an IOC
        if not any(ch in token for ch in (".", ":", "@", "/")) and not (
            len(token) in _HASH_LENGTHS and _HEX_RE.match(token)
        ) and not _ASN_RE.match(token) and not _CVE_RE.match(token):
            continue
        try:
            norm = normalize_observable(token)
            if norm.stable_key in seen:
                duplicate_count += 1
            else:
                seen.add(norm.stable_key)
                valid.append(norm)
        except NormalizationError as exc:
            invalid.append({"raw": token[:128], "reason": str(exc)})

    return ExtractionResult(valid=valid, invalid=invalid, duplicate_count=duplicate_count)
