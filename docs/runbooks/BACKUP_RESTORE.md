# Runbook: Backup & Restore Verification

## Create Backup
```powershell
.\scripts\sentinel.ps1 backup
```
This dumps the `sentinel` PostgreSQL 17 database to `backups/sentinel_<timestamp>.sql`.

## Verify Restore (Non-Destructive)
```powershell
.\scripts\sentinel.ps1 restore-test
```
This creates a temporary `sentinel_restore_test` database, loads the latest SQL dump, verifies table row counts, and cleans up the temporary database. Live `sentinel` data is never overwritten.
