"""Remember when a service was probed

Revision ID: 0003
Revises: 0002
Create Date: 2026-12-22
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0003"
down_revision = "0002"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("service") as b:
        b.add_column(sa.Column("probed_at", sa.DateTime(), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table("service") as b:
        b.drop_column("probed_at")
