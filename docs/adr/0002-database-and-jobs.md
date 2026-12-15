# ADR-0002: Database, Jobs, and Evidence Provenance Model

- **Status:** Accepted
- **Date:** 2026-12-15

## Context
Sentinel needs native IP/CIDR containment, fast exact and suffix/trigram search, transactional outbox, and non-destructive evidence provenance without extra brokers (no Redis, Kafka, or RabbitMQ at launch).

## Decision
Use PostgreSQL 17 (`postgres:17-alpine` pinned by digest/tag) with:
- `inet` / `cidr` types + GiST indexes for IP/CIDR containment.
- B-tree indexes for exact canonical observable lookup.
- `pg_trgm` for bounded substring/search queries.
- `evidence_current` keyed by stable `(source_id, claim_key, observable_id)` so repeated syncs update `last_seen_in_feed` without inflating row count.
- `evidence_event` append-only history for sightings, revocations, and state transitions.
- `job` and `outbox_event` tables using `FOR UPDATE SKIP LOCKED` and fencing tokens.

## Consequences
- Single durable backing store simplifies backup, restore, and transactional consistency.
- PostgreSQL host port is closed by default in Compose; only internal Docker network can reach it.
