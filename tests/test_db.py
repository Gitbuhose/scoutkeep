from __future__ import annotations

import os
import threading
from datetime import datetime

import pytest
from sqlalchemy import inspect, text

from scoutkeep import db, worker
from scoutkeep.config import get_settings
from scoutkeep.models import Tile

TEST_DB = os.environ.get("SCOUTKEEP_TEST_DATABASE_URL", "")
sqlite_only = pytest.mark.skipif(bool(TEST_DB), reason="SQLite only")


@sqlite_only
def test_default_url_is_sqlite_in_data_dir(data_dir):
    assert db.get_engine().url.database == str(data_dir / "scoutkeep.db")


def test_migrate_creates_tables_and_is_repeatable():
    db.migrate()
    db.migrate()
    engine = db.get_engine()
    assert {"worker_heartbeat", "scan_run", "alembic_version"} <= set(inspect(engine).get_table_names())
    assert db.schema_is_current(engine)


@sqlite_only
def test_sqlite_uses_wal():
    with db.get_engine().connect() as conn:
        assert conn.execute(text("PRAGMA journal_mode")).scalar() == "wal"


def test_worker_waits_for_schema():
    engine = db.get_engine()
    assert not db.schema_is_current(engine)
    with pytest.raises(TimeoutError):
        db.wait_for_schema(engine, poll=0.01, timeout=0.05)


def test_worker_stops_while_waiting_for_schema():
    stop = threading.Event()
    stop.set()
    assert db.wait_for_schema(db.get_engine(), poll=30, stop=stop) is False
    worker.run(stop)  # returns at once instead of waiting for a schema that never comes


def test_config_file_and_env_precedence(data_dir, monkeypatch):
    conf = data_dir / "config.env"
    conf.write_text("SCOUTKEEP_WEB_PORT=9000\nSCOUTKEEP_SCAN_INTERVAL=120\nSCOUTKEEP_LOG_LEVEL=debug\n")
    monkeypatch.setenv("SCOUTKEEP_CONFIG", str(conf))
    monkeypatch.setenv("SCOUTKEEP_SCAN_INTERVAL", "300")
    s = get_settings.__wrapped__()
    assert (s.web_port, s.scan_interval, s.log_level) == (9000, 300, "DEBUG")


def test_downgrade_and_upgrade_again():
    from alembic import command

    db.migrate()
    with db.get_engine().begin() as conn:
        command.downgrade(db.alembic_config(conn), "base")
    assert set(inspect(db.get_engine()).get_table_names()) <= {"alembic_version"}
    db.migrate()
    assert db.schema_is_current(db.get_engine())


def test_worker_writes_heartbeat():
    db.migrate()
    worker.beat(started_at=datetime(2026, 1, 1))
    worker.beat(started_at=datetime(2026, 1, 1))
    with db.get_engine().connect() as conn:
        assert conn.execute(text("SELECT count(*) FROM worker_heartbeat")).scalar() == 1


@pytest.mark.parametrize(
    ("stored", "expected_ports", "expected_concurrency"),
    [
        # the old defaults, untouched: they become the new ones
        ([80, 443, 3000, 5000, 8000, 8006, 8080, 8096, 8123, 8443, 9000, 9443], None, 128),
        # a list someone changed stays as it is
        ([80, 443, 8080], [80, 443, 8080], 128),
    ],
)
def test_migration_0003_brings_old_default_ports_up_to_date(stored, expected_ports, expected_concurrency):
    import json

    from alembic import command

    from scoutkeep.settings import DEFAULT_PORTS, load_scan

    with db.get_engine().begin() as conn:
        command.upgrade(db.alembic_config(conn), "0002")
    old = {"ranges": [{"name": "lan", "spec": "192.0.2.0/24"}], "exclusions": [], "ports": stored}
    old |= {"concurrency": 64, "rate": 200, "timeout": 1.0}
    with db.get_engine().begin() as conn:
        conn.execute(text("INSERT INTO setting VALUES ('scan', :v)"), {"v": json.dumps(old)})
    db.migrate()
    with db.session() as s:
        cfg = load_scan(s)
    assert cfg.ports == (expected_ports or DEFAULT_PORTS)
    assert cfg.concurrency == expected_concurrency and cfg.ranges[0].spec == "192.0.2.0/24"


def test_migration_0004_keeps_the_tiles():
    from alembic import command

    with db.get_engine().begin() as conn:
        command.upgrade(db.alembic_config(conn), "0003")
        conn.execute(text("INSERT INTO category (id, name, position) VALUES (1, 'Network', 0)"))
        conn.execute(
            text(
                "INSERT INTO tile (id, name, url, category_id, position, icon_kind, created_at) "
                "VALUES (1, 'Router', 'https://192.0.2.1/', 1, 0, 'letter', '2026-01-01 00:00:00')"
            )
        )
    db.migrate()
    with db.session() as s:
        tile = s.get(Tile, 1)
        assert (tile.name, tile.public_url, tile.link) == ("Router", None, "https://192.0.2.1/")


@pytest.mark.skipif(not TEST_DB, reason="MySQL only")
def test_migration_0005_converts_tables_of_an_old_character_set():
    from alembic import command

    engine = db.get_engine()
    with engine.begin() as conn:
        command.upgrade(db.alembic_config(conn), "0004")
        conn.execute(text("ALTER TABLE service CONVERT TO CHARACTER SET utf8mb3"))
        conn.execute(
            text(
                "INSERT INTO service (host, port, title, state, first_seen, last_seen, state_changed_at) "
                "VALUES ('192.0.2.10', 80, 'Übersicht', 'new', '2026-01-01', '2026-01-01', '2026-01-01')"
            )
        )
    db.migrate()
    with engine.begin() as conn:
        assert conn.execute(text("SELECT title FROM service")).scalar() == "Übersicht"
        conn.execute(text("UPDATE service SET title = 'Home 🏠'"))
        assert conn.execute(text("SELECT title FROM service")).scalar() == "Home 🏠"


def test_an_unknown_theme_does_not_stop_the_processes(monkeypatch, caplog):
    monkeypatch.setenv("SCOUTKEEP_THEME", "dark")
    assert get_settings.__wrapped__().theme == "warm"
    assert "SCOUTKEEP_THEME=dark" in caplog.text


@pytest.mark.skipif(not TEST_DB, reason="MySQL only")
def test_migration_0005_keeps_names_apart_that_were_different():
    from alembic import command

    with db.get_engine().begin() as conn:
        command.upgrade(db.alembic_config(conn), "0004")
        conn.execute(text("ALTER TABLE category CONVERT TO CHARACTER SET utf8mb3 COLLATE utf8mb3_bin"))
        conn.execute(text("INSERT INTO category (name, position) VALUES ('Tools', 0), ('tools', 1)"))
    db.migrate()
    with db.get_engine().connect() as conn:
        assert conn.execute(text("SELECT count(*) FROM category")).scalar() == 2
