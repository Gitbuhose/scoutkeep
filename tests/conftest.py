from __future__ import annotations

import os

import pytest
from sqlalchemy import MetaData

from scoutkeep import db
from scoutkeep.config import get_settings

# Run the tests against MySQL/MariaDB instead of SQLite (the database is emptied before every test):
#   export SCOUTKEEP_TEST_DATABASE_URL=mysql+pymysql://user:password@localhost/scoutkeep_test
#   uv run --extra mysql pytest
TEST_DB = os.environ.get("SCOUTKEEP_TEST_DATABASE_URL", "")


@pytest.fixture(autouse=True)
def data_dir(tmp_path, monkeypatch):
    """Every test gets its own data directory and SQLite file (or an emptied test database)."""
    monkeypatch.setenv("SCOUTKEEP_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("SCOUTKEEP_CONFIG", str(tmp_path / "missing.env"))
    monkeypatch.delenv("SCOUTKEEP_DATABASE_URL", raising=False)
    for f in (get_settings, db.get_engine, db._sessionmaker):
        f.cache_clear()
    if TEST_DB:
        monkeypatch.setenv("SCOUTKEEP_DATABASE_URL", TEST_DB)
        get_settings.cache_clear()
        meta = MetaData()
        meta.reflect(db.get_engine())
        meta.drop_all(db.get_engine())
    yield tmp_path
    db.get_engine().dispose()
    for f in (get_settings, db.get_engine, db._sessionmaker):
        f.cache_clear()


@pytest.fixture(autouse=True)
def quick_probes(monkeypatch):
    """No pause between probes, except in the tests that measure it (they set their own)."""
    from scoutkeep.scanner import core

    monkeypatch.setattr(core, "PROBE_GAP", 0)
    monkeypatch.setattr(core, "PROBE_GAP_SLOW", 0)


# --- small HTTP servers on 127.0.0.1 for scanner tests ------------------------------------------

import http.server  # noqa: E402
import socket  # noqa: E402
import ssl  # noqa: E402
import threading  # noqa: E402
import time  # noqa: E402
from collections.abc import Callable  # noqa: E402

# path -> (status, headers, body)
Routes = dict[str, tuple[int, dict[str, str], bytes]]


class _Handler(http.server.BaseHTTPRequestHandler):
    routes: Routes = {}
    log: list[tuple[float, str]] | None = None

    def do_GET(self):  # noqa: N802
        if self.log is not None:
            self.log.append((time.monotonic(), self.path))
        status, headers, body = self.routes.get(self.path.split("?")[0], (404, {}, b"not found"))
        self.send_response_only(status)
        headers = {"content-type": "text/html; charset=utf-8", **headers}
        for k, v in headers.items():
            self.send_header(k, v)
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@pytest.fixture
def http_server() -> Callable[..., int]:
    """http_server(routes, tls_context=None, log=None, host="127.0.0.1") -> port; servers stop after
    the test. log: a list that gets (time.monotonic(), path) of every request."""
    servers = []

    def start(
        routes: Routes, tls: ssl.SSLContext | None = None, log: list | None = None, host: str = "127.0.0.1"
    ) -> int:
        handler = type("H", (_Handler,), {"routes": routes, "log": log})
        srv = http.server.ThreadingHTTPServer((host, 0), handler)
        if tls is not None:
            srv.socket = tls.wrap_socket(srv.socket, server_side=True)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        servers.append(srv)
        return srv.server_address[1]

    yield start
    for srv in servers:
        srv.shutdown()
        srv.server_close()


@pytest.fixture
def tls_context() -> ssl.SSLContext:
    trustme = pytest.importorskip("trustme")
    ca = trustme.CA()
    ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
    ca.issue_cert("127.0.0.1").configure_cert(ctx)
    return ctx


@pytest.fixture
def free_port() -> int:
    """A port on 127.0.0.1 where nothing listens."""
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture
def tcp_only_server() -> int:
    """Accepts TCP and closes at once without speaking HTTP."""
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(16)
    stop = threading.Event()

    def loop():
        srv.settimeout(0.2)
        while not stop.is_set():
            try:
                conn, _ = srv.accept()
                conn.close()
            except OSError:
                continue

    threading.Thread(target=loop, daemon=True).start()
    yield srv.getsockname()[1]
    stop.set()
    srv.close()
