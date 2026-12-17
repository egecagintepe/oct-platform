"""Centralized, hardened aiohttp fetch client with allowlist, no-redirect, and DNS-rebinding guards."""

from __future__ import annotations

import asyncio
import ipaddress
import random
import socket
from dataclasses import dataclass
from urllib.parse import urlsplit

import aiohttp

from sentinel.store.config import get_settings


class EgressPolicyError(RuntimeError):
    """Raised when a fetch violates host allowlist, scheme, redirect, or DNS-rebinding policy."""


@dataclass(frozen=True, slots=True)
class FetchResponse:
    status_code: int
    body: bytes
    etag: str | None
    last_modified: str | None
    content_type: str


def validate_egress_target(url: str, allowed_hosts: list[str]) -> tuple[str, int]:
    """Validate URL scheme, host allowlist, and port before any network call."""
    parts = urlsplit(url)
    if parts.scheme.lower() != "https":
        raise EgressPolicyError(f"Only HTTPS is permitted for external feeds (got {parts.scheme})")
    host = (parts.hostname or "").lower()
    if not host or host not in [h.lower() for h in allowed_hosts]:
        raise EgressPolicyError(f"Host '{host}' is not in source allowed_hosts")
    port = parts.port or 443
    if port != 443:
        raise EgressPolicyError(f"Only port 443 is permitted for external feeds (got {port})")
    return host, port


def assert_public_dns_resolution(host: str, port: int) -> None:
    """Prevent DNS rebinding to loopback, private, link-local, or reserved IPs."""
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise EgressPolicyError(f"DNS resolution failed for {host}: {exc}") from exc

    for _, _, _, _, sockaddr in infos:
        ip_str = sockaddr[0]
        ip_obj = ipaddress.ip_address(ip_str)
        if (
            ip_obj.is_private
            or ip_obj.is_loopback
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj.is_unspecified
        ):
            raise EgressPolicyError(f"DNS resolved {host} to non-public IP {ip_str}")


async def fetch_feed_bytes(
    url: str,
    allowed_hosts: list[str],
    headers: dict[str, str] | None = None,
    max_retries: int = 3,
) -> FetchResponse:
    """Perform a bounded, hardened HTTP GET with exponential backoff + jitter and 429 handling."""
    settings = get_settings()
    host, port = validate_egress_target(url, allowed_hosts)

    proxy = settings.egress_proxy.strip() or None
    if not proxy:
        # Direct DNS check when not delegating DNS to corporate/egress proxy
        assert_public_dns_resolution(host, port)

    timeout = aiohttp.ClientTimeout(total=settings.fetch_timeout_seconds)
    req_headers = {"User-Agent": "OCT-ThreatIntel/1.1 (isolated-soc)"}
    if headers:
        req_headers.update(headers)

    last_exc: Exception | None = None
    for attempt in range(max_retries):
        try:
            async with aiohttp.ClientSession(timeout=timeout) as client:
                async with client.get(
                    url,
                    headers=req_headers,
                    allow_redirects=False,
                    proxy=proxy,
                    ssl=True,
                ) as resp:
                    if resp.status in (301, 302, 303, 307, 308):
                        raise EgressPolicyError(f"Redirects are disabled for feed fetches (status {resp.status})")

                    if resp.status == 304:
                        return FetchResponse(
                            status_code=304,
                            body=b"",
                            etag=resp.headers.get("ETag"),
                            last_modified=resp.headers.get("Last-Modified"),
                            content_type=resp.headers.get("Content-Type", ""),
                        )

                    if resp.status in (429, 500, 502, 503, 504) and attempt < max_retries - 1:
                        retry_after = resp.headers.get("Retry-After")
                        delay = float(retry_after) if retry_after and retry_after.isdigit() else (0.5 * (2**attempt))
                        jitter = random.uniform(0.05, 0.35)  # noqa: S311 - retry jitter, not security-sensitive
                        await asyncio.sleep(min(delay, 10.0) + jitter)
                        continue

                    chunks: list[bytes] = []
                    total = 0
                    async for chunk in resp.content.iter_chunked(65536):
                        total += len(chunk)
                        if total > settings.max_feed_bytes:
                            raise EgressPolicyError(f"Feed exceeded max_feed_bytes ({settings.max_feed_bytes})")
                        chunks.append(chunk)

                    return FetchResponse(
                        status_code=resp.status,
                        body=b"".join(chunks),
                        etag=resp.headers.get("ETag"),
                        last_modified=resp.headers.get("Last-Modified"),
                        content_type=resp.headers.get("Content-Type", ""),
                    )
        except EgressPolicyError:
            raise
        except (aiohttp.ClientError, TimeoutError) as exc:
            last_exc = exc
            if attempt >= max_retries - 1:
                raise
            await asyncio.sleep(min(0.5 * (2**attempt), 5.0) + random.uniform(0.05, 0.25))  # noqa: S311 - retry jitter

    assert last_exc is not None
    raise last_exc
