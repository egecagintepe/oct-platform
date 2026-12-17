# Backup and Restore

OCT stores all state (observables, evidence, sources, users, watchlists, investigations,
automation rules, jobs, notifications, audit logs, maintenance records) in one PostgreSQL 17
database. A logical dump of that database is the supported backup unit.

The commands below assume the default Compose project name used by `scripts/sentinel.ps1`
and the `Makefile` (`sentinel`) and the default database name and user (`sentinel` /
`sentinel_app`). If you started the stack with another project name, use the same `-p` value.

## Create a backup

PowerShell:

```powershell
.\scripts\sentinel.ps1 backup
```

Bash:

```bash
mkdir -p backups
docker compose -p sentinel -f deploy/compose/docker-compose.yml --env-file .env \
  exec -T postgres pg_dump -U sentinel_app sentinel > "backups/sentinel_$(date +%Y%m%d_%H%M%S).sql"
```

Backups contain user records (password hashes), audit logs and internal sightings. Treat
them as confidential: store them encrypted, restrict access, and never commit them.
`backups/` and `*.sql` are excluded from release archives.

## Verify a backup in a disposable database

PowerShell (restores the newest file in `backups/` into a temporary database, counts rows in
`sources`, then drops it):

```powershell
.\scripts\sentinel.ps1 restore-test
```

For a stronger check, `scripts/verify_full_recovery.py` compares row counts and
deterministic checksums for 14 tables (observables, evidence, sources, feed runs,
checkpoints, entities, users, watchlists, investigations, automation rules, jobs,
notifications, audit logs, license versions) between a source database and a restored copy.

## Restore into a fresh stack

1. Start a new stack (empty volume) and wait until `migrate` has exited successfully.
2. Stop the application containers so nothing writes during restore:

   ```bash
   docker compose -p sentinel -f deploy/compose/docker-compose.yml --env-file .env stop api worker scheduler web
   ```

3. Restore the dump. Replace the file name with your backup:

   ```bash
   docker compose -p sentinel -f deploy/compose/docker-compose.yml --env-file .env \
     exec -T postgres psql -U sentinel_app -d postgres -c "DROP DATABASE IF EXISTS sentinel;" \
                                                      -c "CREATE DATABASE sentinel OWNER sentinel_app;"
   cat backups/sentinel_YYYYMMDD_HHMMSS.sql | docker compose -p sentinel \
     -f deploy/compose/docker-compose.yml --env-file .env exec -T postgres psql -U sentinel_app -d sentinel
   ```

4. Start the services again and check readiness:

   ```bash
   docker compose -p sentinel -f deploy/compose/docker-compose.yml --env-file .env start api worker scheduler web
   curl -fsS http://127.0.0.1:18400/api/v1/readyz
   ```

The restore step drops the target database. Run it only against a stack you intend to
overwrite. Test restores on a disposable stack first.

## Recovery behaviour that has been exercised

During V1.1 verification the following were exercised on a local Docker Compose stack:
dump of a live database and restore into a disposable `postgres:17-alpine` container with
matching row counts for `sources`, `observables`, `evidence_current` and `users`; restart of
the `postgres` and `worker` containers followed by a successful `/api/v1/readyz`. These are
local checks, not a disaster-recovery certification.
