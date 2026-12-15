# ADR-0004: Source Licensing, Export Governance, and UI Design

- **Status:** Accepted
- **Date:** 2026-12-15

## Context
Threat feeds have heterogeneous licenses (commercial-allowed, fair-use, attribution-required, non-redistributable, retired). Mixing restricted source claims into general exports causes compliance failures.

## Decision
- Separate `health_status` from `license_status` (`unreviewed`, `approved`, `disabled`, `auth_required`, `review_required`, `retired`).
- Export engine recomputes eligibility per target from approved, non-expired, non-revoked, export-permitted claims only. Derived scores or tags from restricted sources cannot leak via an export-permitted source match.
- UI uses React + TypeScript + Vite + React Aria Components + TanStack Query/Table/Virtual + i18next (TR/EN) with two original themes: **Mocha Light** (`#F7F3EC` / `#FFFDF8` / `#2B1D14` / `#6F4E37`) and **Obsidian Dark** (`#121110` / `#1C1A18` / `#EDE6DA` / `#C49A74`).

## Consequences
- Fail-closed export guarantees license compliance.
- Accessible, keyboard-first, non-generic SOC workspace.
