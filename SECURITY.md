# Security Policy — Operation Sentinel

## Threat Model & Isolation
- **No MISP**: Zero MISP code, connectors, or dependencies.
- **Egress Isolation**: `api` and `postgres` containers run on `sentinel_internal` (`internal: true`) with no internet route. Only `worker` can reach approved feed hosts via `egress-proxy` with host+port allowlist, TLS verification, disabled redirects, and DNS-rebinding protection.
- **Untrusted Feed Inputs**: All external feeds are parsed with strict byte, row, and timeout limits. No executable content, Git hooks, or arbitrary redirects are processed.
- **Authentication & RBAC**: Argon2id password hashing + server-side sessions (`HttpOnly`, `SameSite=Lax`, CSRF token, brute-force rate limiting). OIDC Authorization Code + PKCE supported. Roles: `viewer`, `analyst`, `lead`, `admin`, `service`.
- **No Sensitive Telemetry**: IOCs, internal logs, and API keys are never written to URL query strings, access logs, or external telemetry.

## Reporting Vulnerabilities
Contact the designated internal security maintainer. Do not commit secrets, credentials, or private keys to the repository.
