"""Backup: everything the admin set up survives the way into an empty installation."""

from __future__ import annotations

import json
from datetime import datetime
from urllib.parse import unquote

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import delete, select
from sqlalchemy.exc import OperationalError

from scoutkeep import auth, backup, db, discovery
from scoutkeep.config import get_settings
from scoutkeep.models import Category, ScanRun, Service, Tile
from scoutkeep.scanner.core import Finding, ScanResult
from scoutkeep.settings import (
    Exclusion,
    ScanRange,
    ScanSettings,
    load_scan,
    load_scanned,
    save_scan,
    save_scanned,
)
from scoutkeep.web.app import create_app

PNG = b"\x89PNG\r\n\x1a\n rest"
OWN = 'id: own\nname: Own\nmatch:\n  - title: "^Öwn$"\n'
T1, T2, T3 = datetime(2026, 1, 2, 3, 4, 5), datetime(2026, 2, 3), datetime(2026, 3, 4)


def fill(folder) -> None:
    with db.session() as s, s.begin():
        s.add(Service(host="192.0.2.99", port=1, state="new"))  # so that ids do not start at 1
        svc = Service(
            host="192.0.2.10", port=3000, scheme="http", title="Grafana ü", server="nginx", status_code=200,
            redirect="http://192.0.2.10:3000/login", fingerprint="grafana", match_reason="title",
            probed_at=T1, favicon=PNG, favicon_type="image/png", state="accepted", first_seen=T1,
            last_seen=T2, state_changed_at=T3,
        )  # fmt: skip
        s.add(Service(host="192.0.2.11", port=80, state="ignored", last_seen=T1))
        s.add(Service(host="192.0.2.12", port=22, state="later"))
        first, second = Category(name="Tools", position=1), Category(name="Medien", position=0)
        s.add_all([first, second])
        s.add(Tile(name="B", url="https://b.example.com/", category=first, position=1, created_at=T1))
        s.add(
            Tile(
                name="A", url="http://192.0.2.10:3000/", public_url="https://a.example.com", category=first,
                position=0, icon_kind="lib", icon_ref="grafana", service=svc, online=True, latency_ms=3.0,
                last_seen=T2, created_at=T1,
            )
        )  # fmt: skip
        s.add(Tile(name="C", url="http://192.0.2.77/", category=second, position=0))
        save_scan(
            s,
            ScanSettings(
                [ScanRange("Server", "192.0.2.0/24")],
                [Exclusion("192.0.2.1", "Gateway")],
                [80, 443],
                7,
                8,
                0.5,
            ),
        )
    folder.mkdir()
    (folder / "own.yaml").write_text(OWN, encoding="utf-8")


def content() -> dict:
    """What counts, without ids."""
    with db.session() as s:
        cats = s.scalars(select(Category).order_by(Category.position))
        return {
            "tiles": [
                (c.name, [
                    (t.name, t.url, t.public_url, t.icon_kind, t.icon_ref, t.last_seen, t.created_at,
                     t.service and t.service.address)
                    for t in c.tiles
                ])
                for c in cats
            ],
            "services": sorted(
                tuple(str(getattr(x, k)) for k in (*backup.SERVICE_FIELDS, "favicon", "favicon_type"))
                for x in s.scalars(select(Service))
            ),
            "scan": load_scan(s),
        }  # fmt: skip


def dump(folder) -> bytes:
    with db.session() as s:
        return backup.dump(s, folder)


def restore(data: bytes, folder) -> None:
    with db.session() as s, s.begin():
        backup.restore(s, backup.read(data), folder)


def empty() -> None:
    with db.session() as s, s.begin():
        for table in (Tile, Category, Service, ScanRun):
            s.execute(delete(table))
        save_scan(s, ScanSettings())


@pytest.fixture(autouse=True)
def schema():
    db.migrate()


def test_round_trip_into_an_empty_installation(tmp_path):
    fill(tmp_path / "a")
    before, data = content(), dump(tmp_path / "a")
    empty()
    assert content() != before
    restore(data, tmp_path / "b")
    assert content() == before
    assert (tmp_path / "b" / "own.yaml").read_text(encoding="utf-8") == OWN
    with db.session() as s:
        assert [t.online for t in s.scalars(select(Tile))] == [None] * 3  # not checked yet
    again = json.loads(dump(tmp_path / "b"))
    assert {**again, "created_at": 0} == {**json.loads(data), "created_at": 0}


def test_restore_replaces_and_uses_new_ids(tmp_path):
    fill(tmp_path / "a")
    data = dump(tmp_path / "a")
    with db.session() as s, s.begin():
        old = set(s.scalars(select(Service.id)))
        s.add(Service(host="192.0.2.200", port=80, state="new"))
        s.add(Tile(name="New", url="http://192.0.2.200/", category=Category(name="New")))
        s.flush()
        old_tiles, old_cats = set(s.scalars(select(Tile.id))), set(s.scalars(select(Category.id)))
        save_scanned(s, load_scan(s))
        run = discovery.request_scan(s)
        s.flush()
        run_id = run.id
    (tmp_path / "a" / "other.yaml").write_text("x")
    restore(data, tmp_path / "a")
    with db.session() as s:
        assert "New" not in set(s.scalars(select(Tile.name))) | set(s.scalars(select(Category.name)))
        services = list(s.scalars(select(Service)))
        assert "192.0.2.200" not in {x.host for x in services}
        # browsers keep /icons/service/<id> for an hour: an id must not get another icon
        assert not old & {x.id for x in services}
        # and a page that is still open must not delete or rename something else
        assert not old_tiles & set(s.scalars(select(Tile.id)))
        assert not old_cats & set(s.scalars(select(Category.id)))
        assert load_scanned(s) is None  # the map must not say "nothing found" for what was not tried
        assert s.get(ScanRun, run_id).status == "cancelled"
    assert (tmp_path / "a" / "other.yaml").exists()


@pytest.mark.parametrize(("interval", "ranges", "runs"), [("3600", 1, 1), ("0", 1, 0), ("3600", 0, 0)])
def test_interval_scan_goes_on_in_a_new_installation(tmp_path, monkeypatch, interval, ranges, runs):
    """The first scan of an installation is started by hand; without one the interval never begins."""
    monkeypatch.setenv("SCOUTKEEP_SCAN_INTERVAL", interval)
    get_settings.cache_clear()
    data = dump(tmp_path)
    if ranges:
        data = change(data, "scan/ranges", [{"name": "x", "spec": "192.0.2.0/24"}])
    restore(data, tmp_path)
    with db.session() as s:
        assert [r.status for r in s.scalars(select(ScanRun))] == ["queued"] * runs


def test_scan_that_ends_while_a_backup_is_loaded_stores_nothing(tmp_path, monkeypatch):
    fill(tmp_path / "a")
    data, before = dump(tmp_path / "a"), content()

    async def scan(*_args, **_kw):  # the worker has not seen the cancel yet
        restore(data, tmp_path / "a")
        found = Finding(host="192.0.2.50", port=80, latency_ms=1.0)
        return ScanResult(findings=[found], tried=1, seconds=1.0, slow=0, cancelled=False)

    monkeypatch.setattr(discovery, "scan", scan)
    with db.session() as s, s.begin():
        run = discovery.request_scan(s)
        s.flush()
        run_id = run.id
    assert discovery.run_full(run_id).status == "cancelled"
    assert content() == before
    with db.session() as s:
        assert load_scanned(s) is None
        # and the scan of the loaded ranges waits its turn, although the old one was still ending
        assert s.scalars(select(ScanRun.status).order_by(ScanRun.id)).all() == ["cancelled", "queued"]


def test_categories_the_database_takes_for_the_same_are_merged(tmp_path):
    """SQLite tells "Tools" from "tools", MySQL does not (and refuses the second one)."""
    tile = {"url": "http://192.0.2.5/", "created_at": "2026-01-01T00:00:00Z"}
    names = ("Tools", "Other", "tools", "Tools")
    cats = [{"name": n, "tiles": [{**tile, "name": str(i)}]} for i, n in enumerate(names)]
    restore(change(dump(tmp_path), "categories", cats), tmp_path)
    with db.session() as s:
        got = [
            (c.name, [t.name for t in c.tiles])
            for c in s.scalars(select(Category).order_by(Category.position))
        ]
        mysql = s.get_bind().dialect.name == "mysql"
    merged = [("Tools", ["0", "2", "3"]), ("Other", ["1"])]
    assert got == (merged if mysql else [("Tools", ["0", "3"]), ("Other", ["1"]), ("tools", ["2"])])


@pytest.mark.parametrize("in_the_way", [".b.yaml.tmp", "b.yaml"])
def test_fingerprints_are_written_all_or_none(tmp_path, in_the_way):
    (tmp_path / "a.yaml").write_text("old")
    (tmp_path / in_the_way).mkdir()
    data = change(dump(tmp_path), "fingerprints", {"a.yaml": "new", "b.yaml": "new", "c.yaml": "new"})
    with pytest.raises(OSError):
        restore(data, tmp_path)
    assert (tmp_path / "a.yaml").read_text() == "old"
    assert not (tmp_path / ".a.yaml.tmp").exists() and not (tmp_path / "c.yaml").exists()


def test_a_strange_icon_name_is_dropped(tmp_path):
    fill(tmp_path / "a")
    data = change(dump(tmp_path / "a"), "categories/1/tiles/0/icon_ref", "../../etc/passwd")
    restore(data, tmp_path / "a")
    with db.session() as s:
        assert set(s.scalars(select(Tile.icon_ref))) == {None}


def test_no_secrets_and_every_column_is_considered(tmp_path):
    with db.session() as s, s.begin():
        user = auth.set_password(s, "secret-password")
        cookie, key = auth.make_cookie(s, user), auth.secret_key(s)
        hashed = user.password_hash
    text = dump(tmp_path).decode()
    assert key not in text and hashed not in text and "secret" not in text
    assert set(json.loads(text)) == {
        "app", "format", "version", "created_at", "scan", "categories", "services", "fingerprints",
    }  # fmt: skip
    restore(text.encode(), tmp_path)
    with db.session() as s:
        assert auth.read_cookie(s, cookie)  # password and login stay
    # a new column has to go into the backup or onto this list
    left_out = {"id", "position", "category_id", "service_id", "online", "latency_ms", "checked_at"}
    assert {c.key for c in Tile.__table__.columns} == {*backup.TILE_FIELDS, *left_out}
    left_out = {"id", "favicon", "favicon_type"}  # the favicon is there, its type is read from the image
    assert {c.key for c in Service.__table__.columns} == {*backup.SERVICE_FIELDS, *left_out}


def change(data: bytes, path: str, value: object) -> bytes:
    d = json.loads(data)
    *way, last = [int(x) if x.isdigit() else x for x in path.split("/")]
    at = d
    for k in way:
        at = at[k]
    at[last] = value
    return json.dumps(d).encode()


BAD = [
    ("categories/1/tiles/0/url", "javascript:alert(1)"),
    ("categories/1/tiles/0/public_url", "javascript:alert(1)"),
    ("categories/1/tiles/0/name", ""),
    ("categories/1/tiles/0/created_at", "0001-01-01T00:00:00+14:00"),
    ("services/1/host", "evil.example.com/"),
    ("services/1/scheme", "ftp"),
    ("services/1/port", 70000),
    ("services/1/state", "other"),
    ("scan/ranges/0/spec", "192.0.0.0/8"),
    ("scan/ports", []),
    ("scan/timeout", float("nan")),
    ("fingerprints", {"../evil.yaml": "x"}),
    ("fingerprints", {"evil.sh": "x"}),
    ("fingerprints", {".hidden.yaml": "x"}),
    ("services", None),
]


@pytest.mark.parametrize(("path", "value"), BAD)
def test_damaged_backup_is_refused(tmp_path, path, value):
    fill(tmp_path / "a")
    data = dump(tmp_path / "a")
    backup.read(data)
    with pytest.raises(backup.BackupError, match="damaged"):
        backup.read(change(data, path, value))


def test_foreign_and_newer_files(tmp_path):
    for data in (
        b"",
        b"no json",
        b"[]",
        b"{}",
        b'{"app": "heimdall", "format": 1}',
        b"\xff\xfe",
        b"[" * 100_000,
    ):
        with pytest.raises(backup.BackupError, match="not a ScoutKeep backup"):
            backup.read(data)
    data = dump(tmp_path)
    with pytest.raises(backup.BackupError, match="newer version"):
        backup.read(change(data, "format", backup.FORMAT + 1))
    backup.read(change(data, "later_field", 1))  # of a later version with the same format: skipped


def test_too_large(tmp_path, monkeypatch):
    data = dump(tmp_path)
    monkeypatch.setattr(backup, "MAX_BYTES", len(data) - 1)
    with pytest.raises(backup.BackupError, match="larger"):
        backup.read(data)


def test_what_is_no_image_is_no_favicon(tmp_path):
    fill(tmp_path / "a")
    data = dump(tmp_path / "a")
    i = next(i for i, x in enumerate(json.loads(data)["services"]) if x["favicon"])
    for value in ("PGh0bWw+", "%%%", "ü"):
        restore(change(data, f"services/{i}/favicon", value), tmp_path / "a")
        with db.session() as s:
            assert s.scalars(select(Service.favicon_type)).all() == [None] * 4, value


# --- over the web UI ----------------------------------------------------------------------------


def upload(c, data: bytes, **form):
    return c.post("/settings/backup", files={"file": ("b.json", data)}, data={"replace": "1", **form})


@pytest.fixture
def web(tmp_path):
    with TestClient(create_app(), follow_redirects=False) as c:
        c.post("/setup", data={"password": "secret-password", "password2": "secret-password"})
        yield c


def test_download_and_load(tmp_path, web):
    fill(tmp_path / "fingerprints")
    before = content()
    r = web.get("/settings/backup")
    assert r.status_code == 200 and r.headers["cache-control"] == "no-store"
    assert r.headers["content-disposition"].startswith('attachment; filename="scoutkeep-backup-')
    empty()
    (tmp_path / "fingerprints" / "own.yaml").unlink()
    r2 = upload(web, r.content)
    assert r2.headers["location"] == "/?toast=loaded"
    assert "The backup is loaded." in web.get("/?toast=loaded").text
    assert content() == before
    assert (tmp_path / "fingerprints" / "own.yaml").exists()
    for path in ("/", "/map", "/discovered", "/scans", "/settings"):
        assert web.get(path).status_code == 200, path


def test_only_for_the_admin(tmp_path, web):
    fill(tmp_path / "fingerprints")
    data, before = web.get("/settings/backup").content, content()
    web.post("/logout")
    assert web.get("/settings/backup").headers["location"].startswith("/login")
    assert upload(web, change(data, "categories", [])).headers["location"].startswith("/login")
    assert content() == before


def locked(*_args):
    raise OperationalError("DELETE", {}, Exception("locked"))


def test_nothing_changes_when_loading_fails(tmp_path, web, monkeypatch, caplog):
    fill(tmp_path / "fingerprints")
    data, before = web.get("/settings/backup").content, content()
    fewer = change(data, "categories", [])

    def error(r) -> str:
        assert r.status_code == 303 and content() == before
        return unquote(r.headers["location"].split("error=")[1].split("&es=")[0])

    assert "confirm" in error(upload(web, fewer, replace=""))
    assert "choose a backup file" in error(web.post("/settings/backup", data={"replace": "1"}))
    assert "not a ScoutKeep backup" in error(upload(web, b"x"))
    d = json.loads(data)
    twice = change(data, "services", [*d["services"], d["services"][0]])
    assert "the database refuses" in error(upload(web, twice))
    assert (
        "loading the backup failed" in caplog.text and "192.0.2.99" not in caplog.text
    )  # the log does not get the content of the file
    with monkeypatch.context() as m:
        m.setattr(backup, "restore", locked)
        assert "database is busy" in error(upload(web, fewer))
    folder = tmp_path / "fingerprints"
    (folder / "own.yaml").unlink()
    folder.rmdir()
    folder.write_text("a file where the folder should be")
    assert "could not be loaded" in error(upload(web, fewer))


# --- the copy of what was there -------------------------------------------------------------------


def copies(tmp_path) -> list:
    return sorted((tmp_path / "backups").glob("*"))


def test_what_was_there_is_kept_before_a_backup_replaces_it(tmp_path, web):
    fill(tmp_path / "fingerprints")
    data, before = web.get("/settings/backup").content, content()
    assert upload(web, change(data, "categories", [])).headers["location"] == "/?toast=loaded"
    assert content() != before
    (kept,) = copies(tmp_path)
    assert kept.name.startswith("before-restore-") and kept.stat().st_mode & 0o777 == 0o600
    # the copy is a backup like any other: loading it brings everything back
    assert upload(web, kept.read_bytes()).headers["location"] == "/?toast=loaded"
    assert content() == before
    assert len(copies(tmp_path)) == 2 and copies(tmp_path)[0] == kept  # in the same second: both stay
    assert "backups of the data directory" in web.get("/settings").text
    assert "Ordner backups" in web.get("/settings?lang=de").text


def test_a_new_installation_keeps_no_copy_and_old_copies_go(tmp_path, web):
    data = web.get("/settings/backup").content
    assert upload(web, data).headers["location"] == "/?toast=loaded"
    assert not (tmp_path / "backups").exists()
    # own ports alone are worth keeping
    with db.session() as s, s.begin():
        save_scan(s, ScanSettings(ports=[8123]))
    assert upload(web, data).headers["location"] == "/?toast=loaded"
    assert len(copies(tmp_path)) == 1 and b"8123" in copies(tmp_path)[0].read_bytes()
    copies(tmp_path)[0].unlink()
    fill(tmp_path / "fingerprints")
    data = web.get("/settings/backup").content
    made: list = []
    for _ in range(backup.KEEP_COPIES + 2):
        assert upload(web, data).headers["location"] == "/?toast=loaded"
        made += [p for p in copies(tmp_path) if p not in made[-backup.KEEP_COPIES :]]
    assert len(made) == backup.KEEP_COPIES + 2
    assert copies(tmp_path) == made[-backup.KEEP_COPIES :]  # the newest stay
    assert not list((tmp_path / "backups").glob(".*"))


def test_a_backup_is_not_loaded_when_the_copy_cannot_be_written(tmp_path, web):
    fill(tmp_path / "fingerprints")
    data, before = web.get("/settings/backup").content, content()
    (tmp_path / "backups").write_text("a file where the folder should be")
    r = upload(web, change(data, "categories", []))
    assert "could not be loaded" in unquote(r.headers["location"]) and content() == before


def test_a_refused_file_leaves_no_copy(tmp_path, web):
    fill(tmp_path / "fingerprints")
    assert "error=" in upload(web, b"x").headers["location"]
    assert not (tmp_path / "backups").exists()
