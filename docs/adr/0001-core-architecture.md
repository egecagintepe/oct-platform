# ADR-0001: Core Architecture & Modular Monolith Boundaries

- **Status:** Accepted
- **Date:** 2026-12-15

## Context
Sentinel requires strict separation of pure domain logic (normalization, matching, evidence scoring), external feed ingestion, database persistence, background job scheduling, authentication/RBAC, and API presentation.

## Decision
We adopt a modular monolith in Python 3.13 (`src/sentinel/`) with unidirectional dependencies:
- `core`: Pure domain functions (normalize, defang/refang, match, scoring policy). Zero network or DB imports.
- `sources`: Adapter contracts (`SourceAdapter.plan`, `parse`) returning bounded `RawRecord`/`ParseError`. Zero network or DB imports.
- `ingest`: Central fetch, streaming parse, staging, quality/license gates, atomic publish.
- `store`: SQLAlchemy 2.x models, repositories, PostgreSQL transactions.
- `jobs`: PostgreSQL `FOR UPDATE SKIP LOCKED` queue, lease fencing, monotonic checkpoints, transactional outbox.
- `services`: Application use cases (lookup, bulk, investigations, watchlists, log analyzer, export).
- `api`: FastAPI `/api/v1` routers, OpenAPI schema, `problem+json` error handling. Never writes raw SQL.

## Consequences
- Single backend container image powers `api`, `worker`, `scheduler`, and `migrate` entrypoints.
- `api` has zero external egress; `worker` routes all approved external HTTP through a dedicated egress proxy.
