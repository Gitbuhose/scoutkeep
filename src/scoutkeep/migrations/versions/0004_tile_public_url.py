"""Optional second address of a tile (e.g. a subdomain) that a click opens instead of the found one

Revision ID: 0004
Revises: 0003
Create Date: 2026-12-24
"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0004"
down_revision = "0003"
branch_labels = None
depends_on = None


def upgrade() -> None:
    with op.batch_alter_table("tile") as b:
        b.add_column(sa.Column("public_url", sa.String(500), nullable=True))


def downgrade() -> None:
    with op.batch_alter_table("tile") as b:
        b.drop_column("public_url")
