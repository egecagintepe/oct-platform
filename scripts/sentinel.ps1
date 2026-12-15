param(
    [Parameter(Position=0)]
    [ValidateSet("doctor", "up", "down", "smoke", "test", "sync", "demo", "benchmark", "backup", "restore-test", "package")]
    [string]$Command = "doctor"
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$ComposeFile = Join-Path $RepoRoot "deploy/compose/docker-compose.yml"
$EnvFile = Join-Path $RepoRoot ".env"

function Invoke-Doctor {
    Write-Host "=== Sentinel Preflight Doctor ===" -ForegroundColor Cyan
    $checks = @()
    $checks += [PSCustomObject]@{ Check = "Docker"; OK = [bool](Get-Command docker -ErrorAction SilentlyContinue) }
    $checks += [PSCustomObject]@{ Check = "uv"; OK = [bool](Get-Command uv -ErrorAction SilentlyContinue) }
    $checks += [PSCustomObject]@{ Check = "Node"; OK = [bool](Get-Command node -ErrorAction SilentlyContinue) }
    $checks += [PSCustomObject]@{ Check = ".env file"; OK = (Test-Path $EnvFile) }
    if (Test-Path $EnvFile) {
        $envText = Get-Content $EnvFile -Raw
        $hasDefaultPass = $envText -match "CHANGE_ME"
        $checks += [PSCustomObject]@{ Check = "No CHANGE_ME placeholders in .env"; OK = (-not $hasDefaultPass) }
    }
    $checks | Format-Table -AutoSize
    if ($checks.OK -contains $false) {
        Write-Warning "One or more preflight checks failed."
        exit 1
    }
    Write-Host "All preflight checks passed." -ForegroundColor Green
}

switch ($Command) {
    "doctor" { Invoke-Doctor }
    "up" { docker compose -p sentinel -f $ComposeFile --env-file $EnvFile up -d --build }
    "down" { docker compose -p sentinel -f $ComposeFile --env-file $EnvFile down }
    "smoke" {
        $port = 18400
        $res = Invoke-RestMethod -Uri "http://127.0.0.1:$port/api/v1/healthz" -TimeoutSec 5
        Write-Host "Healthz:" ($res | ConvertTo-Json -Compress)
        $ready = Invoke-RestMethod -Uri "http://127.0.0.1:$port/api/v1/readyz" -TimeoutSec 5
        Write-Host "Readyz:" ($ready | ConvertTo-Json -Compress)
    }
    "test" {
        Push-Location $RepoRoot
        try { uv run pytest -v } finally { Pop-Location }
    }
    "sync" { docker compose -p sentinel -f $ComposeFile --env-file $EnvFile exec worker python -m sentinel.ingest.cli sync-approved }
    "demo" {
        Push-Location $RepoRoot
        try { uv run python -m sentinel.services.demo_runner } finally { Pop-Location }
    }
    "benchmark" {
        docker compose -p sentinel -f $ComposeFile --env-file $EnvFile exec api python -m sentinel.store.benchmark
    }
    "backup" {
        $ts = Get-Date -Format "yyyyMMdd_HHmmss"
        $backupDir = Join-Path $RepoRoot "backups"
        New-Item -ItemType Directory -Force -Path $backupDir | Out-Null
        $outPath = Join-Path $backupDir "sentinel_$ts.sql"
        docker compose -p sentinel -f $ComposeFile --env-file $EnvFile exec -T postgres pg_dump -U sentinel_app sentinel > $outPath
        Write-Host "Backup written to $outPath"
    }
    "restore-test" {
        $latest = Get-ChildItem (Join-Path $RepoRoot "backups") -Filter "*.sql" | Sort-Object LastWriteTime -Descending | Select-Object -First 1
        if (-not $latest) { Write-Error "No backup found in backups/"; exit 1 }
        docker compose -p sentinel -f $ComposeFile --env-file $EnvFile exec -T postgres psql -U sentinel_app -d postgres -c "DROP DATABASE IF EXISTS sentinel_restore_test;"
        docker compose -p sentinel -f $ComposeFile --env-file $EnvFile exec -T postgres psql -U sentinel_app -d postgres -c "CREATE DATABASE sentinel_restore_test;"
        Get-Content $latest.FullName -Raw | docker compose -p sentinel -f $ComposeFile --env-file $EnvFile exec -T postgres psql -U sentinel_app -d sentinel_restore_test | Out-Null
        $count = docker compose -p sentinel -f $ComposeFile --env-file $EnvFile exec -T postgres psql -U sentinel_app -d sentinel_restore_test -t -c "SELECT count(*) FROM sources;"
        Write-Host "Restore-test succeeded. Sources row count in restored DB: $($count.Trim())"
        docker compose -p sentinel -f $ComposeFile --env-file $EnvFile exec -T postgres psql -U sentinel_app -d postgres -c "DROP DATABASE IF EXISTS sentinel_restore_test;"
    }
    "package" {
        Push-Location $RepoRoot
        try { uv run python scripts/build_delivery.py } finally { Pop-Location }
    }
}
