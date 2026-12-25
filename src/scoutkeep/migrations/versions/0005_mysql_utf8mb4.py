"""MySQL/MariaDB: all tables in utf8mb4, whatever the database was created with

In a database with the character set utf8mb3 (or latin1) a single page title with an emoji made every
scan fail. SQLite stores any character and needs nothing. A later migration that creates a table should
pass mysql_charset="utf8mb4", otherwise it gets the character set of the database again.

Revision ID: 0005
Revises: 0004
Create Date: 2026-12-25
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
    known = {
        row[0] for row in conn.exec_driver_sql("SELECT collation_name FROM information_schema.collations")
    }
    for table in TABLES:
        old = collations.get(table, "")
        if old.startswith("utf8mb4"):
            continue
        # the same rules for comparing (utf8mb3_bin -> utf8mb4_bin), so that names that were different
        # stay different and the unique keys keep fitting
        new = "utf8mb4_" + old.partition("_")[2]
        collate = f" COLLATE {new}" if new in known else ""
        conn.exec_driver_sql(f"ALTER TABLE `{table}` CONVERT TO CHARACTER SET utf8mb4{collate}")


def downgrade() -> None:
    pass  # utf8mb4 holds everything the old character set could
