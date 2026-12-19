from __future__ import annotations

import pytest

from scoutkeep import db
from scoutkeep.config import get_settings


@pytest.fixture(autouse=True)
def data_dir(tmp_path, monkeypatch):
    """Every test gets its own data directory and SQLite file."""
    monkeypatch.setenv("SCOUTKEEP_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("SCOUTKEEP_CONFIG", str(tmp_path / "missing.env"))
    monkeypatch.delenv("SCOUTKEEP_DATABASE_URL", raising=False)
    for f in (get_settings, db.get_engine, db._sessionmaker):
        f.cache_clear()
    yield tmp_path
    db.get_engine().dispose()
    for f in (get_settings, db.get_engine, db._sessionmaker):
        f.cache_clear()
