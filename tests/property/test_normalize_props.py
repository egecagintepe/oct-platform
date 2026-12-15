"""Property-based tests for canonical normalization idempotence."""

from __future__ import annotations

import ipaddress

from hypothesis import given
from hypothesis import strategies as st

from sentinel.core.defang import defang, refang
from sentinel.core.normalize import normalize_observable


@given(st.ip_addresses())
def test_ip_normalization_idempotent(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> None:
    first = normalize_observable(str(ip))
    second = normalize_observable(first.canonical_value)
    assert first.canonical_value == second.canonical_value
    assert first.obs_type == second.obs_type

    defanged = defang(first.canonical_value, first.obs_type)
    assert normalize_observable(refang(defanged)).canonical_value == first.canonical_value


@given(
    st.lists(
        st.from_regex(r"[a-z]{2,8}", fullmatch=True),
        min_size=2,
        max_size=4,
    )
)
def test_domain_normalization_idempotent(labels: list[str]) -> None:
    dom = ".".join(labels)
    first = normalize_observable(dom.upper() + ".")
    second = normalize_observable(first.canonical_value)
    assert first.canonical_value == second.canonical_value
