# Dependency Inventory & Lifecycle Policy

**Last Verified:** 2026-12-15  
**Python Runtime:** 3.13 (`python:3.13-slim-bookworm`)  
**Node Runtime:** 24 LTS (`node:24-bookworm-slim`)  
**PostgreSQL:** 17 (`postgres:17-alpine`)

## Core Backend Dependencies

| Package | Version Constraint | License | Purpose | Exit / Fallback Plan |
|---|---|---|---|---|
| `fastapi` | `>=0.115.0,<1.0.0` | MIT | HTTP API & OpenAPI | Starlette / Litestar |
| `pydantic` | `>=2.10.0,<3.0.0` | MIT | Typed schemas & validation | dataclasses + marshmallow |
| `sqlalchemy` | `>=2.0.36,<3.0.0` | MIT | ORM & Core SQL | psycopg3 raw SQL |
| `alembic` | `>=1.14.0,<2.0.0` | MIT | Schema migrations | SQL migration runner |
| `psycopg[binary]` | `>=3.2.3,<4.0.0` | LGPL-3.0 | PostgreSQL 17 driver | asyncpg |
| `aiohttp` | `>=3.11.0,<4.0.0` | Apache-2.0 | Central feed HTTP client | httpx (via ADR) |
| `argon2-cffi` | `>=23.1.0,<26.0.0` | MIT | Password hashing | passlib / hashlib.scrypt |
| `authlib` | `>=1.4.0,<2.0.0` | BSD-3-Clause | OIDC PKCE client | python-oidc |
| `stix2` | `>=3.0.1,<4.0.0` | BSD-3-Clause | STIX 2.1 bundle export | Custom JSON schema builder |
| `structlog` | `>=24.4.0,<26.0.0` | Apache-2.0/MIT | Redacted structured logging | stdlib logging |
| `orjson` | `>=3.10.0,<4.0.0` | Apache-2.0/MIT | Fast JSON serialization | stdlib json |

## Core Frontend Dependencies
- `react` 19, `react-dom` 19 (MIT)
- `react-aria-components` (Apache-2.0, Adobe maintained)
- `@tanstack/react-query`, `@tanstack/react-table`, `@tanstack/react-virtual` (MIT)
- `i18next`, `react-i18next` (MIT)
- `lucide-react` (ISC)

## Maintenance Cadence
- Automated dependency updates via `renovate.json` (7-day minimum release age for routine updates; fast-track for critical CVEs).
- Weekly `pip-audit` / `npm audit` / OSV-Scanner & Syft SBOM generation in CI.
