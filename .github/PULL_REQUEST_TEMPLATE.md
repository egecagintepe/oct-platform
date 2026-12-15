## Summary

Describe what changed and why.

## Checklist

- [ ] Commit messages follow Conventional Commits (`feat:`, `fix:`, `docs:`, `chore:`, etc.)
- [ ] Backend checks pass (`uv run ruff check src tests`, `uv run mypy src`, `uv run pytest tests/unit tests/property tests/security`)
- [ ] Frontend checks pass (`npm run typecheck`, `npm run build`)
- [ ] Design boundary check passes (`uv run python docs/design/check.py`)
- [ ] No secrets, `.env` files, personal paths, or license-restricted feed data included
- [ ] Security controls (TLS verification, SSRF/DNS-rebinding checks, RBAC, license gates) remain intact
