# Operation Sentinel

**Autonomous Threat Intelligence & SOC Productivity Platform**

Sentinel enables security analysts to inspect IPs, domains, URLs, and file hashes from multiple trusted threat intelligence sources in a single isolated workspace, perform local evidence-backed matching without leaking internal data, and automate repetitive SOC triage workflows.

## Key Principles
- **Zero external data leakage**: Internal logs, queries, and sightings never leave the local environment by default.
- **Evidence-first**: No-hit = `unknown`; historical record != active threat; source failure != clean.
- **License-aware**: Ingestion, storage, and export permissions are enforced independently per source.
- **Fail-closed automation**: No automatic blocking; versioned export proposals require explicit human approval.

## Quick Start
See [QUICKSTART.md](QUICKSTART.md) for full Linux/WSL2 and Windows instructions.

```bash
cp .env.example .env
# Edit .env to set SENTINEL_DB_PASSWORD and SENTINEL_SESSION_SECRET
make doctor
make up
make smoke
```
