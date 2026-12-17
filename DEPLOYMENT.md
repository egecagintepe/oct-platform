# OCT V1.1 — Deployment & Operations Guide

## 1. Prerequisites
- Docker Engine & Docker Compose v2
- Ports `18400` (Web/API reverse proxy, loopback-bound by default) available

## 2. Preflight & Credential Generation

### Linux / macOS (Bash)
```bash
cp .env.example .env
# Generate strong secrets:
python3 -c 'import secrets; print("DB:", secrets.token_urlsafe(24)); print("SESS:", secrets.token_urlsafe(48)); print("BOOT:", secrets.token_urlsafe(24))'
# Check port 18400 is free:
ss -ltn | grep 18400 || echo "Port 18400 available"
```

### Windows (PowerShell)
```powershell
Copy-Item .env.example .env
python -c "import secrets; print('DB:', secrets.token_urlsafe(24)); print('SESS:', secrets.token_urlsafe(48)); print('BOOT:', secrets.token_urlsafe(24))"
Test-NetConnection -ComputerName 127.0.0.1 -Port 18400
```

Set `SENTINEL_DB_PASSWORD`, `SENTINEL_SESSION_SECRET`, and `SENTINEL_BOOTSTRAP_TOKEN` in `.env` (never use `admin/admin`).

## 3. Start Stack & Verify Health
```bash
docker compose -p oct_prod -f deploy/compose/docker-compose.yml --env-file .env up -d --build
curl -fsS http://127.0.0.1:18400/api/v1/healthz
curl -fsS http://127.0.0.1:18400/api/v1/readyz
```
The `migrate` container runs `alembic upgrade head` and `python -m sentinel.store.bootstrap`, creating the initial `admin` account with `SENTINEL_BOOTSTRAP_TOKEN` as its initial password.

## 4. Initial Feed Sync
Log in via UI (`http://127.0.0.1:18400`) or API (`POST /api/v1/auth/login`), then trigger sync on approved sources (`cert_pl_domains`, `spamhaus_drop`, `et_compromised_ips`, `cisa_kev`, `first_epss`). Restricted sources (`threatfox`, `urlhaus`, `malwarebazaar`, `sgb_usom`, `openphish_community`, `sans_dshield`) remain disabled until explicitly approved/configured.

## 5. Backup, Restore & Clean Shutdown
See [BACKUP_RESTORE.md](BACKUP_RESTORE.md). To stop without deleting data:
```bash
docker compose -p oct_prod -f deploy/compose/docker-compose.yml --env-file .env down
```
