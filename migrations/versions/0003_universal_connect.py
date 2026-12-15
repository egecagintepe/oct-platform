"""Add integration_connectors, custom_sources, and internal_sightings for Universal Connect.

Revision ID: 0003_universal_connect
Revises: 0002_ascension_features
Create Date: 2026-12-15
"""
from __future__ import annotations

from alembic import op
import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

revision = "0003_universal_connect"
down_revision = "0002_ascension_features"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    insp = sa.inspect(bind)

    if not insp.has_table("integration_connectors"):
        op.create_table(
            "integration_connectors",
            sa.Column("id", sa.BigInteger(), autoincrement=True, nullable=False),
            sa.Column("product_key", sa.String(length=64), nullable=False),
            sa.Column("product_version", sa.String(length=64), nullable=False),
            sa.Column("name", sa.String(length=128), nullable=False),
            sa.Column("endpoint_url", sa.String(length=512), nullable=False),
            sa.Column("auth_type", sa.String(length=32), nullable=False),
            sa.Column("secret_hint", sa.String(length=64), nullable=False),
            sa.Column("secret_hash", sa.String(length=128), nullable=False),
            sa.Column("field_mapping", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
            sa.Column("ioc_types", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
            sa.Column("min_confidence", sa.String(length=16), nullable=False),
            sa.Column("sync_interval_minutes", sa.Integer(), nullable=False),
            sa.Column("enabled", sa.Boolean(), nullable=False),
            sa.Column("dry_run_ok", sa.Boolean(), nullable=False),
            sa.Column("health_status", sa.String(length=32), nullable=False),
            sa.Column("last_sync_at", sa.DateTime(timezone=True), nullable=True),
            sa.Column("last_error", sa.Text(), nullable=True),
            sa.Column("created_by", sa.BigInteger(), nullable=False),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.ForeignKeyConstraint(["created_by"], ["users.id"], ondelete="CASCADE"),
            sa.PrimaryKeyConstraint("id"),
        )
        op.create_index("ix_integration_connectors_product_key", "integration_connectors", ["product_key"])

    if not insp.has_table("custom_sources"):
        op.create_table(
            "custom_sources",
            sa.Column("id", sa.BigInteger(), autoincrement=True, nullable=False),
            sa.Column("name", sa.String(length=128), nullable=False),
            sa.Column("source_format", sa.String(length=16), nullable=False),
            sa.Column("endpoint_url", sa.String(length=512), nullable=False),
            sa.Column("allowed_host", sa.String(length=255), nullable=False),
            sa.Column("auth_type", sa.String(length=32), nullable=False),
            sa.Column("field_mapping", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
            sa.Column("license_policy", sa.String(length=64), nullable=False),
            sa.Column("sync_interval_minutes", sa.Integer(), nullable=False),
            sa.Column("enabled", sa.Boolean(), nullable=False),
            sa.Column("last_status", sa.String(length=32), nullable=False),
            sa.Column("last_error", sa.Text(), nullable=True),
            sa.Column("created_by", sa.BigInteger(), nullable=False),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.ForeignKeyConstraint(["created_by"], ["users.id"], ondelete="CASCADE"),
            sa.PrimaryKeyConstraint("id"),
            sa.UniqueConstraint("name"),
        )

    if not insp.has_table("internal_sightings"):
        op.create_table(
            "internal_sightings",
            sa.Column("id", sa.BigInteger(), autoincrement=True, nullable=False),
            sa.Column("observable_key", sa.String(length=512), nullable=False),
            sa.Column("obs_type", sa.String(length=32), nullable=False),
            sa.Column("source_system", sa.String(length=128), nullable=False),
            sa.Column("severity", sa.String(length=16), nullable=False),
            sa.Column("notes", sa.Text(), nullable=False),
            sa.Column("created_by", sa.BigInteger(), nullable=False),
            sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
            sa.ForeignKeyConstraint(["created_by"], ["users.id"], ondelete="CASCADE"),
            sa.PrimaryKeyConstraint("id"),
        )
        op.create_index("ix_internal_sightings_observable_key", "internal_sightings", ["observable_key"])


def downgrade() -> None:
    op.drop_table("internal_sightings")
    op.drop_table("custom_sources")
    op.drop_table("integration_connectors")
