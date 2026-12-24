"""Remember when a service was probed; scan settings with the old default ports get the new ones

Revision ID: 0003
Revises: 0002
Create Date: 2026-12-22
"""

from __future__ import annotations

import json

import sqlalchemy as sa
from alembic import op

revision = "0003"
down_revision = "0002"
branch_labels = None
depends_on = None

OLD_PORTS = [80, 443, 3000, 5000, 8000, 8006, 8080, 8096, 8123, 8443, 9000, 9443]
NEW_PORTS = [
    80, 81, 443, 1880, 2283, 3000, 3001, 5000, 5001, 7575, 8000, 8006, 8007, 8080, 8096, 8123, 8443,
    9000, 9001, 9090, 9443, 32400,
]  # fmt: skip


def upgrade() -> None:
    with op.batch_alter_table("service") as b:
        b.add_column(sa.Column("probed_at", sa.DateTime(), nullable=True))
    # Saved scan settings keep their port list and parallelism. Where they are still the old defaults
    # (nobody changed them), they become the new ones; a list someone changed stays as it is.
    conn = op.get_bind()
    setting = sa.table("setting", sa.column("key", sa.String), sa.column("value", sa.Text))  # quotes "key"
    row = conn.execute(sa.select(setting.c.value).where(setting.c.key == "scan")).first()
    if row is None:
        return
    cfg = json.loads(row[0])
    changed = False
    if sorted(cfg.get("ports", [])) == OLD_PORTS:
        cfg["ports"], changed = list(NEW_PORTS), True
    if cfg.get("concurrency") == 64:
        cfg["concurrency"], changed = 128, True
    if changed:
        value = json.dumps(cfg, ensure_ascii=False)
        conn.execute(sa.update(setting).where(setting.c.key == "scan").values(value=value))


def downgrade() -> None:
    with op.batch_alter_table("service") as b:
        b.drop_column("probed_at")
