"""Initial Sentinel PostgreSQL 17 schema.

Revision ID: 0001_initial_schema
Revises:
Create Date: 2026-12-15
"""
from __future__ import annotations

from alembic import op

from sentinel.store.db import Base
import sentinel.store.models  # noqa: F401

revision = "0001_initial_schema"
down_revision = None
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("CREATE EXTENSION IF NOT EXISTS pg_trgm")
    bind = op.get_bind()
    Base.metadata.create_all(bind=bind)
    op.execute(
        "CREATE INDEX IF NOT EXISTS ix_observables_canon_trgm "
        "ON observables USING gin (canonical_value gin_trgm_ops)"
    )


def downgrade() -> None:
    op.execute("DROP INDEX IF EXISTS ix_observables_canon_trgm")
    bind = op.get_bind()
    Base.metadata.drop_all(bind=bind)
