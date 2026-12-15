# Security Policy — OCT (Open Cyber Threat Platform)

## Threat Model & Isolation Controls

- **No MISP:** Zero MISP code, connectors, or dependencies.
- **Network & Egress Isolation:** `api` and `postgres` run on an internal Docker network (`internal: true`) with no direct internet route. Only `worker` reaches approved feed hosts via `egress-proxy` using a strict host/port allowlist, TLS verification, disabled redirects, and DNS-rebinding checks.
- **Untrusted Feed Handling:** External feeds are parsed with strict byte, row, and timeout limits. Formula/CSV injection neutralization, bounded regexes, and compression limits are enforced.
- **Authentication & RBAC:** Argon2id password hashing, server-side sessions (`HttpOnly`, `SameSite=Lax`), CSRF protection, brute-force rate limiting, OIDC Authorization Code + PKCE support, and scoped service tokens across roles (`viewer`, `analyst`, `lead`, `admin`, `service`).
- **Hash-Chained Audit Log:** Security-relevant actions are recorded in tamper-evident `audit_logs`.
- **Zero Sensitive Telemetry:** Internal sightings, local logs, and API keys are excluded from external exports and never logged to URL query strings.
- **No Arbitrary Code Execution:** Universal Source Builder uses declarative field mappings and validated endpoints only.

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `1.0.x` | Yes |
| `< 1.0` | No |

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

1. Report suspected vulnerabilities privately through GitHub Security Advisories (`Security -> Advisories -> Report a vulnerability`) or contact the repository maintainers directly.
2. Include steps to reproduce, affected component/version, and potential impact.
3. Never commit secrets, credentials, `.env` files, or private keys to the repository.
