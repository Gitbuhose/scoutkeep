"""The guards in front of the web UI: size of requests, host names, headers, and what else keeps
people without a login from slowing ScoutKeep down."""

from __future__ import annotations

import asyncio
import json

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import event
from sqlalchemy.exc import OperationalError

from scoutkeep import backup, db
from scoutkeep.config import get_settings
from scoutkeep.models import Category, Tile
from scoutkeep.settings import ScanRange, load_scan, save_scan
from scoutkeep.web import app as webapp
from scoutkeep.web.app import create_app
from scoutkeep.web.guard import MAX_BODY, BodyLimit, host_allowed, host_name, parse_hosts, parse_origins

PASSWORD = "secret-password"


def client(**kw) -> TestClient:
    return TestClient(create_app(**kw), follow_redirects=False)


@pytest.fixture
def admin():
    with client() as c:
        assert c.post("/setup", data={"password": PASSWORD, "password2": PASSWORD}).status_code == 303
        yield c


# --- size of requests ---------------------------------------------------------------------------


def test_large_requests_are_refused_before_they_are_read():
    big = b"x" * (MAX_BODY + 1)
    with client() as c:
        assert c.post("/login", content=big).status_code == 413
        assert c.post("/login", files={"file": ("f", big)}, data={"password": "x"}).status_code == 413
        assert (
            c.post("/tiles/order", content=big, headers={"content-type": "application/json"}).status_code
            == 413
        )
        # without Content-Length (sent in chunks): refused as soon as too much has arrived
        form = {"content-type": "application/x-www-form-urlencoded"}
        r = c.post("/login", content=iter([b"x" * 4096] * 300), headers=form)
        assert "content-length" not in r.request.headers
        assert (r.status_code, r.text) == (413, "request too large")
        assert c.post("/login", data={"password": "x" * 1000}).status_code == 200  # the login page again
        assert c.post("/login", headers={"content-length": "abc"}).status_code == 400
        # a foreign name is refused as such, whatever it sends
        assert c.post("/login", content=big, headers={"host": "evil.example.com"}).status_code == 400


def run_limit(limit: int, declared: str | None, pieces: list[bytes], answer_first: bool) -> list:
    """BodyLimit in front of an app that reads the whole body; what it sent and what the app saw."""
    seen: list = []

    async def app(scope, receive, send):
        if answer_first:
            await send({"type": "http.response.start", "status": 200, "headers": []})
        while True:
            message = await receive()
            seen.append(message["type"])
            if message["type"] != "http.request" or not message.get("more_body"):
                break
        if not answer_first:
            await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b"read"})

    async def limit_for(scope):
        return limit

    todo = [{"type": "http.request", "body": p, "more_body": True} for p in pieces]

    async def receive():
        return todo.pop(0) if todo else {"type": "http.request", "body": b"", "more_body": False}

    sent: list = []

    async def send(message):
        sent.append(message.get("status", message.get("body")))

    headers = [(b"content-length", declared.encode())] if declared is not None else []
    scope = {"type": "http", "method": "POST", "path": "/", "headers": headers}
    asyncio.run(BodyLimit(app, limit_for)(scope, receive, send))
    return [sent, seen]


def test_the_limit_in_front_of_any_app():
    assert run_limit(10, "4", [b"abcd"], False) == [[200, b"read"], ["http.request", "http.request"]]
    assert run_limit(10, "11", [], False) == [[413, b"request too large"], []]
    assert run_limit(10, "²", [], False)[0][0] == 400  # a digit for Python, no number
    # sent in pieces without saying how much: 413 as soon as it is too much
    assert run_limit(10, None, [b"abcdef", b"ghijkl"], False)[0] == [413, b"request too large"]
    # the answer is already under way (a stream): nothing to refuse any more, the app sees the client leave
    assert run_limit(10, None, [b"abcdef", b"ghijkl"], True) == [
        [200, b"read"],
        ["http.request", "http.disconnect"],
    ]


def padded_backup(c: TestClient) -> bytes:
    """A valid backup that is larger than other requests may be (a field ScoutKeep does not know)."""
    data = json.loads(c.get("/settings/backup").content)
    data["padding"] = "x" * (2 * MAX_BODY)
    return json.dumps(data).encode()


def test_only_the_admin_may_send_a_large_backup(admin):
    with db.session() as s, s.begin():
        save_scan(s, load_scan(s).__class__(ranges=[ScanRange(name="a", spec="192.0.2.0/28")]))
    file = padded_backup(admin)
    upload = {"files": {"file": ("backup.json", file, "application/json")}, "data": {"replace": "1"}}
    assert admin.post("/settings/backup", **upload).headers["location"] == "/?toast=loaded"
    with client() as stranger:
        r = stranger.post("/settings/backup", **upload)
        assert r.status_code == 303 and r.headers["location"] == "/login?next=/settings"
        small = {"files": {"file": ("backup.json", b"{}", "application/json")}, "data": {"replace": "1"}}
        assert stranger.post("/settings/backup", **small).headers["location"].startswith("/login")
    too_big = b"x" * (backup.MAX_BYTES + 2 * MAX_BODY)
    assert admin.post("/settings/backup", files={"file": ("b.json", too_big)}).status_code == 413


def test_the_order_of_tiles_checks_the_login_before_the_body(admin):
    with client() as stranger:
        r = stranger.post("/tiles/order", content=b"not json", headers={"content-type": "application/json"})
        assert r.status_code == 403
    # a number JSON allows but no id can be
    # and brackets nested deeper than anything can be read
    for bad in ('{"categories": [{"id": Infinity, "tiles": []}]}', "[" * 100_000):
        r = admin.post("/tiles/order", content=bad, headers={"content-type": "application/json"})
        assert r.status_code == 400


# --- event streams and database connections -----------------------------------------------------


@pytest.mark.parametrize(
    "path", ["/", "/?theme=leitstand", "/scans", "/part/scan-status", "/map", "/healthz"]
)
def test_a_page_holds_one_database_connection_at_a_time(admin, path, monkeypatch):
    """Two at a time, in many requests at once, use up the pool: each waits for its second one."""
    held = most = 0
    pool = db.get_engine().pool

    def out(*_):
        nonlocal held, most
        held += 1
        most = max(most, held)

    def back(*_):
        nonlocal held
        held -= 1

    event.listen(pool, "checkout", out)
    event.listen(pool, "checkin", back)
    try:
        assert admin.get(path).status_code == 200
    finally:
        event.remove(pool, "checkout", out)
        event.remove(pool, "checkin", back)
    assert most == 1


def test_all_event_streams_share_one_look_at_the_database(monkeypatch):
    calls = []
    monkeypatch.setattr(
        webapp.TokenCache, "_compute", staticmethod(lambda scope, latency: calls.append(scope) or "token")
    )

    async def many():
        cache = webapp.TokenCache()
        return await asyncio.gather(*(cache.get("dashboard", False) for _ in range(50)))

    assert asyncio.run(many()) == ["token"] * 50
    assert calls == ["dashboard"]


def test_the_token_is_computed_again_after_half_a_poll(monkeypatch):
    calls = []
    monkeypatch.setattr(
        webapp.TokenCache,
        "_compute",
        staticmethod(lambda scope, latency: calls.append(scope) or str(len(calls))),
    )
    monkeypatch.setattr(webapp, "EVENTS_POLL", 0.1)

    async def twice():
        cache = webapp.TokenCache()
        first = await cache.get("map", False)
        await asyncio.sleep(0.08)
        return first, await cache.get("map", False), await cache.get("scans", False)

    assert asyncio.run(twice()) == ("1", "2", "3")


def test_event_streams_are_limited(monkeypatch):
    with client(events_limit=1) as c:
        assert c.get("/events").status_code == 200
        assert c.get("/events?scope=anything").status_code == 200  # counts as the dashboard
        monkeypatch.setattr(webapp, "MAX_STREAMS", 0)
        r = c.get("/events")  # full: ends at once, the browser comes back in half a minute
        assert (r.status_code, r.text) == (200, "retry: 30000\n\n")
        monkeypatch.setattr(webapp, "MAX_STREAMS", 1)
        assert "event: changed" in c.get("/events").text  # the streams before were counted down again
        monkeypatch.setattr(webapp, "MAX_STREAMS_PER_CLIENT", 0)  # one address cannot take all places
        assert c.get("/events").text == "retry: 30000\n\n"
        monkeypatch.setattr(webapp, "MAX_STREAMS_PER_CLIENT", 1)
        assert "event: changed" in c.get("/events").text
        assert "event: changed" in c.get("/events").text


# --- host names ---------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "header",
    ["192.0.2.63", "192.0.2.63:8080", "[2001:db8::1]:80", "localhost:8080", "scoutkeep", "nas.local",
     "Scout.LAN:80", "scout.home.arpa", "scout.internal.", "testserver", ""],
)  # fmt: skip
def test_addresses_and_local_names_need_no_setting(header):
    assert host_allowed(header, frozenset())


@pytest.mark.parametrize("header", ["evil.example.com", "192.0.2.63.example.com", "lan.example.com:80"])
def test_other_names_have_to_be_listed(header):
    assert not host_allowed(header, frozenset())
    assert host_allowed(header, parse_hosts("scout.example.org, .example.com"))
    assert host_allowed(header, parse_hosts("*"))
    assert not host_allowed(header, parse_hosts("example.org  other.example.net"))


def test_host_names_are_compared_without_port_and_case():
    assert host_name("Scout.Example.COM.:8080") == "scout.example.com"
    assert parse_hosts("Scout.Example.com:8080") == {"scout.example.com"}
    # spelled as people do
    assert parse_hosts("https://scout.example.com/, *.example.org *") == {
        "scout.example.com",
        ".example.org",
        "*",
    }


def test_a_foreign_host_name_gets_no_page(monkeypatch, caplog):
    with client() as c:
        r = c.get("/", headers={"host": "evil.example.com"})
        assert r.status_code == 400 and "SCOUTKEEP_ALLOWED_HOSTS" in r.text and "No services" not in r.text
        assert "antwortet nicht unter dem Namen" in r.text  # no language is known yet: both
        c.get("/", headers={"host": "evil.example.com"})
        assert caplog.text.count("'evil.example.com' was refused") == 1  # the admin finds it in the log, once
        r = c.post(
            "/setup", data={"password": PASSWORD, "password2": PASSWORD}, headers={"host": "evil.example.com"}
        )
        assert r.status_code == 400
        assert c.get("/", headers={"host": "192.0.2.63"}).status_code == 200
    monkeypatch.setenv("SCOUTKEEP_ALLOWED_HOSTS", "scout.example.com")
    get_settings.cache_clear()
    with client() as c:
        assert c.get("/", headers={"host": "scout.example.com"}).status_code == 200
        assert c.get("/", headers={"host": "evil.example.com"}).status_code == 400


# --- headers and messages -----------------------------------------------------------------------


def test_pages_allow_no_inline_script_and_no_frame(admin):
    with db.session() as s, s.begin():
        cat = Category(name="Infra", position=1)
        s.add(Tile(name="Up", url="http://192.0.2.2/", category=cat, icon_kind="lib", icon_ref="grafana"))
    for path in (
        "/",
        "/?theme=leitstand",
        "/?edit=1",
        "/scans",
        "/settings",
        "/tiles/new",
        "/map",
        "/discovered",
    ):
        r = admin.get(path)
        csp = r.headers["content-security-policy"]
        assert "default-src 'self'" in csp and "frame-ancestors 'none'" in csp and "script-src" not in csp
        assert r.headers["x-frame-options"] == "DENY" and r.headers["x-content-type-options"] == "nosniff"
        assert r.headers["referrer-policy"] == "same-origin"
        assert " onerror=" not in r.text and " onclick=" not in r.text and "<script>" not in r.text, path
    assert "data-letters=" in admin.get("/").text  # scoutkeep.js shows them when the icon does not load
    assert "frame-ancestors" in admin.get("/healthz").headers["content-security-policy"]
    assert "frame-ancestors" in admin.get("/static/scoutkeep.js").headers["content-security-policy"]


def test_pages_named_in_the_settings_may_show_scoutkeep_in_a_frame(monkeypatch, caplog):
    assert parse_origins("https://home.example.com/, http://192.0.2.5:8123") == (
        "https://home.example.com",
        "http://192.0.2.5:8123",
    )
    assert parse_origins("home.example.com; script-src *, 'none'") == ()  # nothing else gets into the header
    assert "left out" in caplog.text
    monkeypatch.setenv("SCOUTKEEP_FRAME_ANCESTORS", "https://home.example.com")
    get_settings.cache_clear()
    with client() as c:
        r = c.get("/login")
        assert "frame-ancestors 'self' https://home.example.com" in r.headers["content-security-policy"]
        assert "x-frame-options" not in r.headers


def test_an_error_text_from_a_link_is_not_shown(admin):
    text = "Your session has expired."
    for page in ("/scans", "/settings", "/discovered", "/tiles/new"):
        assert text not in admin.get(page, params={"error": text}).text
        assert text not in admin.get(page, params={"error": text, "es": "0" * 16}).text
    r = admin.post("/scans/ports", data={"ports": "http"})
    assert "not a port: http" in admin.get(r.headers["location"]).text  # ScoutKeep's own text is
    # but only on the page it was made for
    assert "not a port: http" not in admin.get(r.headers["location"].replace("/scans", "/settings")).text


def test_logging_out_ends_the_session_on_the_server(admin):
    cookie = admin.cookies.get("scoutkeep_session")
    assert admin.post("/logout").status_code == 303
    with client() as copy:
        copy.cookies.set("scoutkeep_session", cookie)
        assert copy.get("/scans").headers["location"].startswith("/login")


def test_logging_out_works_for_the_browser_when_the_database_does_not(admin, monkeypatch, caplog):
    def locked(*_args):
        raise OperationalError("INSERT", {}, Exception("database is locked"))

    monkeypatch.setattr(webapp.auth, "end_session", locked)
    r = admin.post("/logout")
    assert r.status_code == 303 and 'scoutkeep_session=""' in r.headers["set-cookie"]
    assert "could not be ended" in caplog.text


# --- icons --------------------------------------------------------------------------------------


def test_without_login_only_icons_of_tiles_are_fetched(admin, data_dir, monkeypatch):
    import httpx

    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request.url.path)
        return httpx.Response(200, content=b"<svg xmlns='http://www.w3.org/2000/svg'/>")

    real = httpx.AsyncClient
    monkeypatch.setattr(httpx, "AsyncClient", lambda **kw: real(transport=httpx.MockTransport(handler), **kw))
    with db.session() as s, s.begin():
        cat = Category(name="Infra", position=1)
        s.add(Tile(name="Up", url="http://192.0.2.2/", category=cat, icon_kind="lib", icon_ref="grafana"))
    with client() as stranger:
        assert stranger.get("/icons/lib/plex").status_code == 404
        assert calls == [] and not (data_dir / "icons").exists()
        assert stranger.get("/icons/lib/grafana").status_code == 200
        assert len(calls) == 1
    assert admin.get("/icons/lib/plex").status_code == 200  # the admin chooses from the whole collection
