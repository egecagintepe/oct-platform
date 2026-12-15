"""Unit tests for pure IOC normalization, defanging, and bounded extraction."""

from __future__ import annotations

import pytest

from sentinel.core.defang import defang, refang
from sentinel.core.normalize import NormalizationError, extract_observables, normalize_observable
from sentinel.core.types import ObservableType


def test_ipv4_and_port_normalization() -> None:
    res = normalize_observable("93.184.216.34:8443")
    assert res.obs_type == ObservableType.IPV4
    assert res.canonical_value == "93.184.216.34"
    assert res.port == 8443
    assert res.defanged_value == "93[.]184[.]216[.]34"
    assert not res.is_private_or_reserved


def test_ipv6_compressed_and_mapped() -> None:
    v6 = normalize_observable("2001:0db8:0000:0000:0000:0000:0000:0001")
    assert v6.obs_type == ObservableType.IPV6
    assert v6.canonical_value == "2001:db8::1"

    mapped = normalize_observable("::ffff:198.51.100.10")
    assert mapped.obs_type == ObservableType.IPV4
    assert mapped.canonical_value == "198.51.100.10"
    assert "ipv4_mapped_unwrapped" in mapped.normalization_notes

    bracketed = normalize_observable("[2001:db8::2]:443")
    assert bracketed.obs_type == ObservableType.IPV6
    assert bracketed.canonical_value == "2001:db8::2"
    assert bracketed.port == 443


def test_cidr_host_bits_masked() -> None:
    res = normalize_observable("198.51.100.77/24")
    assert res.obs_type == ObservableType.CIDR
    assert res.canonical_value == "198.51.100.0/24"
    assert "cidr_host_bits_masked" in res.normalization_notes


def test_private_ip_flagged() -> None:
    res = normalize_observable("10.20.30.40")
    assert res.is_private_or_reserved is True


def test_domain_trailing_dot_and_idn() -> None:
    res = normalize_observable("Sub.Example.COM.")
    assert res.obs_type == ObservableType.DOMAIN
    assert res.canonical_value == "sub.example.com"
    assert res.registrable_domain == "example.com"
    assert res.defanged_value == "sub[.]example[.]com"

    idn = normalize_observable("münchen.de")
    assert idn.canonical_value == "xn--mnchen-3ya.de"
    assert "idna_punycode_normalized" in idn.normalization_notes


def test_url_preserves_path_case_and_query() -> None:
    res = normalize_observable("hxxps://Evil.Example.COM:443/Login/Auth?Token=AbC123&z=1")
    assert res.obs_type == ObservableType.URL
    assert res.canonical_value == "https://evil.example.com/Login/Auth?Token=AbC123&z=1"
    assert res.defanged_value == "hxxps://evil[.]example[.]com/Login/Auth?Token=AbC123&z=1"


def test_hash_uppercase_and_length_mismatch() -> None:
    sha = normalize_observable("A" * 64)
    assert sha.obs_type == ObservableType.SHA256
    assert sha.canonical_value == "a" * 64

    with pytest.raises(NormalizationError):
        normalize_observable("a" * 32, hint=ObservableType.SHA256)


def test_email_ambiguity_and_defang() -> None:
    res = normalize_observable("Analyst[@]Example[.]COM")
    assert res.obs_type == ObservableType.EMAIL
    assert res.canonical_value == "Analyst@example.com"
    assert res.is_ambiguous is True
    assert res.defanged_value == "Analyst[@]example[.]com"


def test_defang_refang_roundtrip() -> None:
    raw = "https://phish.example.org/login"
    d = defang(raw, ObservableType.URL)
    assert d == "hxxps://phish[.]example[.]org/login"
    assert refang(d) == raw


def test_bounded_extraction_dedup_and_invalid() -> None:
    text = """
    Alert on 198[.]51[.]100[.]9 and 198.51.100.9 (duplicate)
    and hxxps://bad.example.net/payload
    also invalid 999.999.999.999
    """
    res = extract_observables(text)
    keys = [v.stable_key for v in res.valid]
    assert "ipv4:198.51.100.9" in keys
    assert "url:https://bad.example.net/payload" in keys
    assert res.duplicate_count == 1
    assert len(res.invalid) >= 1
