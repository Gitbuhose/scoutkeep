"""Engine, sessions and schema migrations.

SQLite runs in WAL mode so that the web process and the worker can use the file at the same time.
Only the web process (and scoutkeep-migrate) upgrades the schema; the worker waits for it.
"""

from __future__ import annotations

import logging
import threading
from functools import lru_cache
from pathlib import Path

from alembic import command
from alembic.config import Config
from alembic.runtime.migration import MigrationContext
from alembic.script import ScriptDirectory
from sqlalchemy import Connection, Engine, create_engine, event, make_url
from sqlalchemy.orm import Session, sessionmaker

from .config import get_settings

log = logging.getLogger(__name__)

MIGRATIONS = Path(__file__).parent / "migrations"  # shipped inside the package


def make_engine(url: str) -> Engine:
    if make_url(url).get_backend_name() == "sqlite":
        path = make_url(url).database
        if path and path != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        engine = create_engine(url, connect_args={"check_same_thread": False, "timeout": 30})

        @event.listens_for(engine, "connect")
        def _pragmas(dbapi_conn, _record):
            cur = dbapi_conn.cursor()
            cur.execute("PRAGMA journal_mode=WAL")
            cur.execute("PRAGMA foreign_keys=ON")
            cur.execute("PRAGMA busy_timeout=30000")
            cur.close()

        return engine
    return create_engine(url, pool_pre_ping=True, pool_recycle=3600)


@lru_cache
def get_engine() -> Engine:
    return make_engine(get_settings().db_url)


@lru_cache
def _sessionmaker() -> sessionmaker[Session]:
    return sessionmaker(get_engine(), expire_on_commit=False)


def session() -> Session:
    return _sessionmaker()()


def alembic_config(connection: Connection | None = None) -> Config:
    """Alembic runs on our own engine (and so with the SQLite pragmas, busy timeout included)."""
    cfg = Config()
    cfg.set_main_option("script_location", str(MIGRATIONS))
    cfg.attributes["connection"] = connection
    return cfg


def migrate(engine: Engine | None = None) -> None:
    """Bring the schema to the newest revision (safe to run again)."""
    with (engine or get_engine()).begin() as conn:
        command.upgrade(alembic_config(conn), "head")


def head_revision() -> str | None:
    return ScriptDirectory.from_config(alembic_config()).get_current_head()


def schema_is_current(engine: Engine) -> bool:
    with engine.connect() as conn:
        return MigrationContext.configure(conn).get_current_revision() == head_revision()


def wait_for_schema(
    engine: Engine, poll: float = 2.0, timeout: float | None = None, stop: threading.Event | None = None
) -> bool:
    """Block until the web process has migrated the database. False if stop was set first."""
    stop = stop or threading.Event()
    waited = 0.0
    while not schema_is_current(engine):
        if timeout is not None and waited >= timeout:
            raise TimeoutError("database schema is not current")
        log.info("waiting for the database schema (scoutkeep-web or scoutkeep-migrate migrates it)")
        if stop.wait(poll):
            return False
        waited += poll
    return True


def migrate_main() -> None:
    logging.basicConfig(level=get_settings().log_level)
    migrate()
    log.info("database schema is current")
