# Maintenance & Dependency Lifecycle

## Update Channels
1. **Threat Data (Automated)**: Approved feeds sync on schedule through `sentinel-egress-proxy` after passing license and quality gates.
2. **Reference Data (Automated/Reviewed)**: CISA KEV, FIRST EPSS, and MITRE ATT&CK sync on schedule; schema changes require review.
3. **Application & Dependencies (Controlled PRs)**:
   - `renovate.json` enforces a **7-day minimum release age** for routine updates and immediate alerts for critical CVEs.
   - CI runs `ruff`, `mypy`, `pytest`, `pip-audit`, and `npm run build`.
   - Runtime `pip install`, `npm install`, and Docker socket self-updating are strictly prohibited.

## Weekly Health Checklist
- Run `pip-audit` and `npm audit`
- Review Feed Center for `quarantined` or `degraded` sources
- Verify `make backup` and `make restore-test`
