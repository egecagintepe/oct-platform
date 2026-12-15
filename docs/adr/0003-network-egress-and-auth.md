# ADR-0003: Network Client, Egress Isolation, and Auth

- **Status:** Accepted
- **Date:** 2026-12-15

## Context
External threat feeds are untrusted inputs. API servers must never make outbound requests to user-supplied IOCs or external feeds.

## Decision
- Use `aiohttp` exclusively inside `sentinel.ingest.http_client` with explicit host+port allowlist, TLS verification, disabled redirects, and DNS-rebinding IP checks.
- Compose isolates `sentinel_internal` (`internal: true`) from `sentinel_egress`. `api` and `postgres` attach only to `sentinel_internal`; `egress-proxy` bridges `sentinel_internal` and `sentinel_egress` with an explicit domain allowlist.
- Local auth uses `Argon2id` (`argon2-cffi`) + server-side sessions stored in PostgreSQL with `HttpOnly`, `SameSite=Lax` cookies, CSRF protection, and brute-force rate limiting. OIDC (`authlib`) supports Authorization Code + PKCE when configured.

## Consequences
- Even if an API endpoint were compromised, it has no route to the internet.
- Local demo/dev works without an external IdP while remaining OIDC-ready.
