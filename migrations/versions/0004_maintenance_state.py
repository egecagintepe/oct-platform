"""Add maintenance_records table for persisted Maintenance Center state."""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0004_maintenance_state"
down_revision = "0003_universal_connect"
branch_labels = None
depends_on = None


def upgrade() -> None:
    bind = op.get_bind()
    insp = sa.inspect(bind)
    if not insp.has_table("maintenance_records"):
        op.create_table(
            "maintenance_records",
            sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
            sa.Column("installed_version", sa.String(length=32), nullable=False, server_default="1.1.0"),
            sa.Column("available_update", sa.String(length=64), nullable=True),
            sa.Column("update_channel", sa.String(length=128), nullable=False),
            sa.Column("renovate_min_release_age_days", sa.Integer(), nullable=False, server_default="7"),
            sa.Column("sbom_components", sa.Integer(), nullable=False, server_default="0"),
            sa.Column("pip_audit_vulns", sa.Integer(), nullable=False, server_default="0"),
            sa.Column("npm_audit_vulns", sa.Integer(), nullable=False, server_default="0"),
            sa.Column("signing_verified", sa.Boolean(), nullable=False, server_default=sa.false()),
            sa.Column("last_successful_release", sa.JSON(), nullable=True),
            sa.Column("last_failed_update", sa.JSON(), nullable=True),
            sa.Column("rollback_history", sa.JSON(), nullable=False),
            sa.Column("recorded_at", sa.DateTime(timezone=True), nullable=False),
            sa.PrimaryKeyConstraint("id"),
        )


def downgrade() -> None:
    op.drop_table("maintenance_records")
