.PHONY: doctor up down smoke test sync demo benchmark backup restore-test package

COMPOSE := docker compose -p sentinel -f deploy/compose/docker-compose.yml --env-file .env

doctor:
	@powershell -NoProfile -ExecutionPolicy Bypass -File scripts/sentinel.ps1 doctor

up:
	$(COMPOSE) up -d --build

down:
	$(COMPOSE) down

smoke:
	@powershell -NoProfile -ExecutionPolicy Bypass -File scripts/sentinel.ps1 smoke

test:
	uv run pytest -v

sync:
	$(COMPOSE) exec worker python -m sentinel.ingest.cli sync-approved

demo:
	@powershell -NoProfile -ExecutionPolicy Bypass -File scripts/sentinel.ps1 demo

benchmark:
	@powershell -NoProfile -ExecutionPolicy Bypass -File scripts/sentinel.ps1 benchmark

backup:
	@powershell -NoProfile -ExecutionPolicy Bypass -File scripts/sentinel.ps1 backup

restore-test:
	@powershell -NoProfile -ExecutionPolicy Bypass -File scripts/sentinel.ps1 restore-test

package:
	@powershell -NoProfile -ExecutionPolicy Bypass -File scripts/sentinel.ps1 package
