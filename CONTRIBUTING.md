# Contributing to OCT

Thank you for your interest in contributing to **OCT (Open Cyber Threat Platform)**.

## Development Setup

### Backend (Python 3.13 + `uv`)
```bash
uv sync --frozen --dev
uv run ruff check src tests
uv run mypy src
uv run pytest tests/unit tests/property tests/security -v
```

### Frontend (Node 24 + Vite + TypeScript)
```bash
cd web
npm ci
npm run typecheck
npm run build
```

### Integration Tests (PostgreSQL 17)
Integration tests require a running PostgreSQL 17 instance:
```bash
uv run pytest tests/integration -v
```

## Pull Request & Commit Guidelines

1. **Conventional Commits:** Use English Conventional Commits (`feat:`, `fix:`, `docs:`, `refactor:`, `test:`, `chore:`, `security:`).
2. **Keep Changes Atomic:** Group related changes into logical commits. Avoid unrelated edits.
3. **Security & Privacy:**
   - Never commit `.env` files, credentials, API keys, or personal file paths.
   - Do not disable TLS verification, SSRF/DNS-rebinding checks, or license export gates.
   - Do not add MISP dependencies or unmaintained packages.
4. **Tests Required:** Add unit, property, security, or integration tests for new features and bug fixes.
5. **Design System:** UI changes must pass `uv run python docs/design/check.py` and adhere to [docs/design/DESIGN_SYSTEM.md](docs/design/DESIGN_SYSTEM.md).
