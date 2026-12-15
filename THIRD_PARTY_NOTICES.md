# Third-Party Notices & Attributions

OCT builds on open-source software and publicly documented threat intelligence feeds.

## Software Dependencies

- **Backend (Python):** FastAPI, SQLAlchemy, Alembic, Pydantic, `psycopg` (LGPL-3.0), `aiohttp`, `argon2-cffi`, `cryptography`, `stix2`, `orjson`, `httpx` — licensed primarily under MIT, BSD-3-Clause, Apache-2.0, and LGPL-3.0. See `pyproject.toml`, `uv.lock`, and `DEPENDENCIES.md`.
- **Frontend (Node/TypeScript):** React, Vite, `react-aria-components` (Apache-2.0), `lucide-react` (ISC), Tailwind CSS (MIT). See `web/package.json` and `web/package-lock.json`.

## Threat Intelligence & Reference Data Attributions

| Source | License / Policy | Reference |
| :--- | :--- | :--- |
| **CERT Polska Warning List** | Commercial use permitted per official policy | `https://cert.pl/en/warning-list/` |
| **Spamhaus DROP** | Fair-use & copyright attribution required | `https://www.spamhaus.org/blocklists/drop-fair-use-policy/` |
| **ESET malware-ioc** | BSD-2-Clause | `https://github.com/eset/malware-ioc` |
| **abuse.ch Feodo Tracker** | CC0 1.0 | `https://feodotracker.abuse.ch/faq/` |
| **CISA KEV** | US Government Public Domain | `https://www.cisa.gov/known-exploited-vulnerabilities-catalog` |
| **FIRST EPSS** | Public/internal use with attribution | `https://www.first.org/epss/` |
| **MITRE ATT&CK** | Apache-2.0 | `https://github.com/mitre-attack/attack-stix-data` |
