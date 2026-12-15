"""A05: Deep Security Audit regression tests (ReDoS, CSVi, Compose hardening, secret scan)."""

from __future__ import annotations

import time
from pathlib import Path

import pytest

from sentinel.core.normalize import extract_observables
from sentinel.export.formats import sanitize_csv_cell


@pytest.mark.security
def test_extract_observables_redos_bounded() -> None:
    # Craft pathological input with long non-matching repeated delimiters
    evil = ("a." * 25_000) + "!"
    t0 = time.perf_counter()
    res = extract_observables(evil, max_items=100)
    elapsed = time.perf_counter() - t0
    assert elapsed < 0.5
    assert len(res.valid) <= 100


@pytest.mark.security
def test_csv_injection_neutralized() -> None:
    for payload in ("=CMD|' /C calc'!A0", "+1+1", "-2+3", "@SUM(1+1)", "\tcmd", "\rcmd"):
        sanitized = sanitize_csv_cell(payload)
        assert sanitized.startswith("'")


@pytest.mark.security
def test_compose_hardening_present() -> None:
    compose = Path("deploy/compose/docker-compose.yml").read_text(encoding="utf-8")
    assert "internal: true" in compose
    assert "no-new-privileges:true" in compose
    assert "cap_drop:" in compose
    assert "read_only: true" in compose


@pytest.mark.security
def test_no_committed_secrets_in_env_example() -> None:
    env_ex = Path(".env.example").read_text(encoding="utf-8")
    assert "CHANGE_ME" in env_ex
    assert "sk-" not in env_ex
    assert "BEGIN PRIVATE KEY" not in env_ex
