"""MySQL/MariaDB: all tables in utf8mb4, whatever the database was created with

In a database with the character set utf8mb3 (or latin1) a single page title with an emoji made every
scan fail. SQLite stores any character and needs nothing.

Revision ID: 0005
Revises: 0004
Create Date: 2026-12-26
"""

from __future__ import annotations

from alembic import op

revision = "0005"
down_revision = "0004"
branch_labels = None
depends_on = None

TABLES = ("worker_heartbeat", "scan_run", "setting", "admin_user", "service", "category", "tile")


def upgrade() -> None:
    conn = op.get_bind()
    if conn.dialect.name not in ("mysql", "mariadb"):
        return
    rows = conn.exec_driver_sql(
        "SELECT table_name, table_collation FROM information_schema.tables WHERE table_schema = DATABASE()"
    )
    collations = {name: collation or "" for name, collation in rows}
    for table in TABLES:
        if not collations.get(table, "").startswith("utf8mb4"):
            conn.exec_driver_sql(f"ALTER TABLE `{table}` CONVERT TO CHARACTER SET utf8mb4")


def downgrade() -> None:
    pass  # utf8mb4 holds everything the old character set could
