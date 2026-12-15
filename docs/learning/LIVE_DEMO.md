# Live Demo Runbook (5–10 Minutes) — Operation Sentinel

1. **Preflight & Stack Status** (`.\scripts\sentinel.ps1 doctor` and `.\scripts\sentinel.ps1 smoke`)
   - Expected: `Healthz: ok`, `Readyz: db=ok, sources_seeded=12`.
2. **Open UI**: `http://127.0.0.1:18400`
   - Sign in as `admin` with the one-time bootstrap password from `.env`.
   - Show **Command Center**: real PostgreSQL counts (`131,389` domains, `6,753` CIDRs, `2,326` CVEs), explicit `BLOCKED_EXTERNAL` coverage gaps.
3. **Deep Lookup & CIDR Containment**:
   - Press `Ctrl+K`, type `1.10.16.42`, press Enter -> shows `cidr_containment` match from Spamhaus DROP, defanged `1[.]10[.]16[.]42`.
   - Look up `no-hit-check.example` -> shows `no_data` ("Unknown does not mean clean").
4. **Smart Paste & Local Log Analyzer**:
   - Paste mixed ticket text in **Smart Paste & Bulk** -> Extract & Local Lookup -> Copy Markdown Ticket Summary.
   - Upload a sample `.log` in **Log Analyzer** -> show `External Egress: 0 bytes` and `[REDACTED]` password masking.
5. **Automation & Integration Hub**:
   - In **Automation**, click `Dry-Run` on any of the 10 templates.
   - In **Integration Hub**, preview `STIX 2.1 Bundle` or `Wazuh CDB List` (showing `internal_only` AWS ranges are excluded).
6. **Theme & Language**:
   - Toggle **Mocha Light** <-> **Obsidian Dark** and **EN** <-> **TR** in the top bar.
