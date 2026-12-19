"""Alembic environment. scoutkeep.db.migrate passes its own connection; there is no ini file."""

from __future__ import annotations

from alembic import context
from sqlalchemy import Connection

from scoutkeep.models import Base

config = context.config
target_metadata = Base.metadata


def run(connection: Connection) -> None:
    # render_as_batch: SQLite cannot ALTER most things, batch mode copies the table instead.
    context.configure(connection=connection, target_metadata=target_metadata, render_as_batch=True)
    with context.begin_transaction():
        context.run_migrations()


connection = config.attributes.get("connection")
if connection is not None:
    run(connection)
else:  # e.g. "alembic revision --autogenerate" by hand: use the configured database
    from scoutkeep.db import get_engine

    with get_engine().begin() as conn:
        run(conn)
