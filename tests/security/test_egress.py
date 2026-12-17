"""Security negative tests for egress policy and DNS-rebinding protection."""

from __future__ import annotations

import pytest

from sentinel.ingest.http_client import (
    EgressPolicyError,
    assert_public_dns_resolution,
    validate_egress_target,
)


def test_egress_blocks_http_and_unapproved_host() -> None:
    with pytest.raises(EgressPolicyError):
        validate_egress_target("http://hole.cert.pl/domains.json", ["hole.cert.pl"])

    with pytest.raises(EgressPolicyError):
        validate_egress_target("https://evil.attacker.example/feed.json", ["hole.cert.pl"])

    with pytest.raises(EgressPolicyError):
        validate_egress_target("https://hole.cert.pl:8443/domains.json", ["hole.cert.pl"])


def test_dns_rebinding_localhost_blocked() -> None:
    with pytest.raises(EgressPolicyError):
        assert_public_dns_resolution("localhost", 443)
