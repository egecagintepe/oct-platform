"""Unit tests for source adapters using bounded offline fixtures."""

from __future__ import annotations

from sentinel.sources.adapters import (
    CertPlAdapter,
    EsetMalwareIocAdapter,
    FeodoTrackerAdapter,
    SpamhausDropAdapter,
)


def test_cert_pl_adapter_parse_and_deleted_skip() -> None:
    payload = b'[{"RegisterPositionId": 1, "DomainAddress": "phish.example.test", "InsertDate": "2026-12-01T10:00:00Z", "DeleteDate": null}, {"RegisterPositionId": 2, "DomainAddress": "old.example.test", "DeleteDate": "2026-12-02T10:00:00Z"}]'
    res = CertPlAdapter().parse(payload)
    assert len(res.records) == 1
    assert res.records[0].raw_value == "phish.example.test"


def test_spamhaus_drop_adapter() -> None:
    payload = b'{"type":"metadata","timestamp":1700000000}\n{"cidr":"198.51.100.0/24","sblid":"SBL123","rir":"ripencc"}\n'
    res = SpamhausDropAdapter().parse(payload)
    assert len(res.records) == 1
    assert res.records[0].raw_value == "198.51.100.0/24"


def test_eset_adapter() -> None:
    payload = b"# ESET comment\n" + (b"a" * 64) + b"\n"
    res = EsetMalwareIocAdapter().parse(payload)
    assert len(res.records) == 1


def test_feodo_valid_empty() -> None:
    res = FeodoTrackerAdapter().parse(b"[]")
    assert res.is_valid_empty is True
    assert len(res.records) == 0
    assert len(res.errors) == 0
