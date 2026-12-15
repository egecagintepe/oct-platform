# Runbook: Upgrade & Rollback

## Upgrade Procedure
1. Create a verified backup (`.\scripts\sentinel.ps1 backup`).
2. Pull the signed/verified release tag or image digest.
3. Run `docker compose -p sentinel -f deploy/compose/docker-compose.yml --env-file .env up -d --build`.
4. `sentinel-migrate` runs `alembic upgrade head` (expand/contract migrations only).
5. Verify `.\scripts\sentinel.ps1 smoke`.

## Rollback Procedure
1. Stop `api`, `worker`, `scheduler`, `web`: `docker compose -p sentinel -f deploy/compose/docker-compose.yml stop api worker scheduler web`.
2. Re-deploy the previous compatible image digest.
3. Destructive DB downgrades are never automatic; restore from pre-upgrade `pg_dump` if schema rollback is required.
