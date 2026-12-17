# Quickstart Guide — OCT (Open Cyber Threat Platform)

**Local Web UI:** `http://127.0.0.1:18400`  
**API Base:** `http://127.0.0.1:18400/api/v1`

## Prerequisites
- Docker Engine / Docker Desktop with Compose v2+
- Python 3.13 + `uv` (for local tests/packaging)
- Node.js 24 LTS (for frontend development)

## 1. Configure Environment (No Default Secrets)
```powershell
cp .env.example .env
# Generate strong random values for SENTINEL_DB_PASSWORD, SENTINEL_SESSION_SECRET, SENTINEL_BOOTSTRAP_TOKEN
```

## 2. Preflight Check & Start
```powershell
.\scripts\sentinel.ps1 doctor
.\scripts\sentinel.ps1 up
.\scripts\sentinel.ps1 smoke
```
(On Linux/WSL2: `make doctor && make up && make smoke`)

## 3. Sync Approved Live Threat Feeds
```powershell
.\scripts\sentinel.ps1 sync
```
This fetches approved feeds (`cert_pl_domains`, `spamhaus_drop`, `eset_malware_ioc`, `feodo_tracker`, `cloud_ip_ranges`, `cisa_kev`, `first_epss`) strictly through `sentinel-egress-proxy`.

## 4. Run Tests, Benchmark, Backup & Restore-Test
```powershell
.\scripts\sentinel.ps1 test
.\scripts\sentinel.ps1 benchmark
.\scripts\sentinel.ps1 backup
.\scripts\sentinel.ps1 restore-test
```

## 5. Stop Without Deleting Data
```powershell
.\scripts\sentinel.ps1 down
```
