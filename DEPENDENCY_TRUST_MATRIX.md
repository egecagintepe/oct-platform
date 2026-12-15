# Dependency Trust Matrix — Operation Sentinel V1.0 RC

**Last Verified:** 2026-12-15  
**Scan Status:** `pip-audit`: 0 known CVEs | `npm audit`: 0 known CVEs

| Component | Ecosystem | Version / Constraint | License | Maintainer / Backing | Known CVEs | Exit / Fallback Plan |
|---|---|---|---|---|---|---|
| `fastapi` | PyPI | `>=0.115.0,<1.0.0` | MIT | Tiangolo / FastAPI org | 0 | Starlette / Litestar |
| `pydantic` | PyPI | `>=2.10.0,<3.0.0` | MIT | Pydantic Services | 0 | dataclasses + marshmallow |
| `sqlalchemy` | PyPI | `>=2.0.36,<3.0.0` | MIT | SQLAlchemy org | 0 | psycopg3 raw SQL |
| `alembic` | PyPI | `>=1.14.0,<2.0.0` | MIT | SQLAlchemy org | 0 | SQL migration scripts |
| `psycopg[binary]` | PyPI | `>=3.2.3,<4.0.0` | LGPL-3.0 | Daniele Varrazzo / PostgreSQL | 0 | asyncpg |
| `aiohttp` | PyPI | `>=3.11.0,<4.0.0` | Apache-2.0 | aio-libs | 0 | httpx (isolated fetch layer) |
| `argon2-cffi` | PyPI | `>=23.1.0,<26.0.0` | MIT | Hynek Schlawack | 0 | stdlib hashlib.scrypt |
| `authlib` | PyPI | `>=1.4.0,<2.0.0` | BSD-3-Clause | Lepture | 0 | python-oidc |
| `stix2` | PyPI | `>=3.0.1,<4.0.0` | BSD-3-Clause | OASIS Open CTI | 0 | Direct STIX 2.1 JSON serializer |
| `react` / `react-dom` | npm | `^19.0.0` | MIT | Meta / React team | 0 | Standard web components |
| `react-aria-components` | npm | `^1.5.0` | Apache-2.0 | Adobe React Spectrum | 0 | Native HTML `<dialog>` / ARIA |
| `@tanstack/react-query` | npm | `^5.62.0` | MIT | TanStack | 0 | Native fetch + reducer |
| `i18next` | npm | `^27.2.13` | MIT | i18next org | 0 (patched from <26.3.4) | Static JSON translation map |
| `postgres:17-alpine` | Docker | `17-alpine` | PostgreSQL | Docker Official Image | Upstream tracked | Debian `postgres:17` |
| `nginxinc/nginx-unprivileged` | Docker | `1.27-alpine` | BSD-2-Clause | NGINX Inc | Upstream tracked | Caddy unprivileged |
