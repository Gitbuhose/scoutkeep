"""Services, tiles, categories, settings, admin user; scan state on scan_run

Revision ID: 0002
Revises: 0001
Create Date: 2026-12-20
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("scan_run") as b:
        b.add_column(sa.Column("status", sa.String(16), nullable=False, server_default="done"))
        b.add_column(sa.Column("trigger", sa.String(16), nullable=False, server_default="schedule"))
        b.add_column(sa.Column("new", sa.Integer(), nullable=False, server_default="0"))
        b.add_column(sa.Column("total", sa.Integer(), nullable=False, server_default="0"))
        b.add_column(sa.Column("done", sa.Integer(), nullable=False, server_default="0"))
        b.add_column(sa.Column("slow", sa.Integer(), nullable=False, server_default="0"))
        b.create_index("ix_scan_run_status", ["status"])

    op.create_table(
        "setting",
        sa.Column("key", sa.String(64), primary_key=True),
        sa.Column("value", sa.Text(), nullable=False),
    )
    op.create_table(
        "admin_user",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("name", sa.String(64), nullable=False, unique=True),
        sa.Column("password_hash", sa.String(255), nullable=False),
        sa.Column("created_at", sa.DateTime(), nullable=False),
    )
    op.create_table(
        "service",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("host", sa.String(45), nullable=False),
        sa.Column("port", sa.Integer(), nullable=False),
        sa.Column("scheme", sa.String(8), nullable=True),
        sa.Column("title", sa.String(255), nullable=True),
        sa.Column("server", sa.String(255), nullable=True),
        sa.Column("status_code", sa.Integer(), nullable=True),
        sa.Column("redirect", sa.String(500), nullable=True),
        sa.Column("fingerprint", sa.String(64), nullable=True),
        sa.Column("match_reason", sa.String(255), nullable=True),
        sa.Column("favicon", sa.LargeBinary(), nullable=True),
        sa.Column("favicon_type", sa.String(64), nullable=True),
        sa.Column("state", sa.String(16), nullable=False),
        sa.Column("first_seen", sa.DateTime(), nullable=False),
        sa.Column("last_seen", sa.DateTime(), nullable=False),
        sa.Column("state_changed_at", sa.DateTime(), nullable=False),
        sa.UniqueConstraint("host", "port", name="uq_service_host_port"),
    )
    op.create_index("ix_service_state", "service", ["state"])
    op.create_table(
        "category",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("name", sa.String(64), nullable=False, unique=True),
        sa.Column("position", sa.Integer(), nullable=False),
    )
    op.create_table(
        "tile",
        sa.Column("id", sa.Integer(), primary_key=True, autoincrement=True),
        sa.Column("name", sa.String(100), nullable=False),
        sa.Column("url", sa.String(500), nullable=False),
        sa.Column("category_id", sa.Integer(), sa.ForeignKey("category.id"), nullable=False),
        sa.Column("position", sa.Integer(), nullable=False),
        sa.Column("icon_kind", sa.String(16), nullable=False),
        sa.Column("icon_ref", sa.String(100), nullable=True),
        sa.Column(
            "service_id",
            sa.Integer(),
            sa.ForeignKey("service.id", ondelete="SET NULL"),
            nullable=True,
            unique=True,
        ),
        sa.Column("online", sa.Boolean(), nullable=True),
        sa.Column("latency_ms", sa.Float(), nullable=True),
        sa.Column("checked_at", sa.DateTime(), nullable=True),
        sa.Column("last_seen", sa.DateTime(), nullable=True),
        sa.Column("created_at", sa.DateTime(), nullable=False),
    )


def downgrade() -> None:
    op.drop_table("tile")
    op.drop_table("category")
    op.drop_index("ix_service_state", table_name="service")
    op.drop_table("service")
    op.drop_table("admin_user")
    op.drop_table("setting")
    with op.batch_alter_table("scan_run") as b:
        b.drop_index("ix_scan_run_status")
        for col in ("slow", "done", "total", "new", "trigger", "status"):
            b.drop_column(col)
