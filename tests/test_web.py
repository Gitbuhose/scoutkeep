from __future__ import annotations

import hashlib
import re
from datetime import datetime, timedelta
from urllib.parse import unquote

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import delete, select

from scoutkeep import auth, db, discovery, worker
from scoutkeep.models import Category, ScanRun, Service, Tile
from scoutkeep.settings import Exclusion, ScanRange, load_scan, save_scan, save_scanned
from scoutkeep.web.app import ASSET_FILES, HERE, create_app, state_token

PASSWORD = "secret-password"


def client(**kw) -> TestClient:
    return TestClient(create_app(**kw), follow_redirects=False)


@pytest.fixture
def admin():
    """A client that is logged in as admin."""
    with client() as c:
        r = c.post("/setup", data={"password": PASSWORD, "password2": PASSWORD})
        assert r.status_code == 303
        yield c


def add_service(**kw) -> int:
    with db.session() as s, s.begin():
        svc = Service(**{"host": "192.0.2.10", "port": 3000, "scheme": "http", "state": "new", **kw})
        s.add(svc)
        s.flush()
        return svc.id


def test_healthz_migrates_and_answers():
    with client() as c:
        r = c.get("/healthz")
    assert r.status_code == 200
    assert r.json()["status"] == "ok"
    assert r.json()["worker_running"] is False


def test_dashboard_english_by_default_and_public():
    with client() as c:
        r = c.get("/", headers={"accept-language": "fr"})
    assert r.status_code == 200
    assert "No services yet." in r.text
    assert "Log in" in r.text


def test_dashboard_german_from_browser_and_switch():
    with client() as c:
        assert "Noch keine Dienste." in c.get("/", headers={"accept-language": "de-DE,de;q=0.9"}).text
        r = c.get("/?lang=en", headers={"accept-language": "de"})
        assert "No services yet." in r.text
        assert r.cookies.get("lang") == "en"


def test_dashboard_can_require_login(monkeypatch):
    monkeypatch.setenv("SCOUTKEEP_PUBLIC_DASHBOARD", "false")
    from scoutkeep.config import get_settings

    get_settings.cache_clear()
    with client() as c:
        assert c.get("/").headers["location"] == "/setup"
        c.post("/setup", data={"password": PASSWORD, "password2": PASSWORD})
        assert c.get("/").status_code == 200
        c.post("/logout")
        assert c.get("/").headers["location"].startswith("/login")


def test_admin_pages_need_login_and_setup_comes_first():
    with client() as c:
        assert c.get("/scans").headers["location"] == "/setup"
        assert c.get("/login").headers["location"] == "/setup"
        r = c.post("/setup", data={"password": PASSWORD, "password2": "other"})
        assert "differ" in r.text
        r = c.post("/setup", data={"password": "short", "password2": "short"})
        assert "8 characters" in r.text
        c.post("/setup", data={"password": PASSWORD, "password2": PASSWORD})
        assert c.get("/scans").status_code == 200
        assert c.get("/setup").headers["location"] == "/login"  # only once
        c.post("/logout")
        assert c.get("/discovered").headers["location"] == "/login?next=/discovered"


def test_login(admin):
    admin.post("/logout")
    r = admin.post("/login", data={"name": "admin", "password": "wrong", "next": "/scans"})
    assert r.status_code == 200 and "wrong" in r.text
    r = admin.post("/login", data={"name": "admin", "password": PASSWORD, "next": "//evil.example.com"})
    assert r.headers["location"] == "/"  # no open redirect
    r = admin.post("/login", data={"name": "admin", "password": PASSWORD, "next": "/scans"})
    assert r.headers["location"] == "/scans"
    assert admin.get("/scans").status_code == 200


def test_foreign_origin_is_refused(admin):
    r = admin.post("/scans/start", headers={"origin": "https://evil.example.com"})
    assert r.status_code == 403
    r = admin.post("/scans/ports", data={"ports": "80"}, headers={"origin": "http://testserver"})
    assert r.status_code == 303


def test_scan_settings(admin):
    assert "Add a scan range first." in admin.post("/scans/start").headers["location"].replace("%20", " ")
    admin.post("/scans/ranges", data={"name": "Server network", "spec": "192.0.2.0/24"})
    r = admin.post("/scans/ranges", data={"name": "huge", "spec": "192.0.0.0/8"})
    assert "error=" in r.headers["location"]
    admin.post("/scans/exclusions", data={"address": "192.0.2.1", "note": "Gateway"})
    admin.post("/scans/ports", data={"ports": "80, 443 8000-8002"})
    assert "error=" in admin.post("/scans/ports", data={"ports": "http"}).headers["location"]
    admin.post("/scans/speed", data={"concurrency": "5000", "rate": "50", "timeout": "0.5"})
    with db.session() as s:
        cfg = load_scan(s)
    assert [r.spec for r in cfg.ranges] == ["192.0.2.0/24"]
    assert [(e.address, e.note) for e in cfg.exclusions] == [("192.0.2.1", "Gateway")]
    assert cfg.ports == [80, 443, 8000, 8001, 8002]
    assert (cfg.concurrency, cfg.rate, cfg.timeout) == (256, 50, 0.5)
    page = admin.get("/scans").text
    assert "Server network" in page and "254 addresses in all." in page

    admin.post("/scans/start")
    admin.post("/scans/start")  # no second queued scan
    with db.session() as s:
        runs = list(s.scalars(select(ScanRun)))
    assert [(r.status, r.trigger) for r in runs] == [("queued", "manual")]
    admin.post("/scans/cancel")
    with db.session() as s:
        assert s.scalars(select(ScanRun)).one().status == "cancelled"
    admin.post("/scans/ranges/0/delete", data={"old": "192.0.2.0/24"})
    with db.session() as s:
        assert load_scan(s).ranges == []


def test_scans_page_shows_worker_state(admin):
    assert "The scanner is not running." in admin.get("/scans").text
    worker.beat(started_at=datetime(2026, 1, 1))
    assert "The scanner is not running." not in admin.get("/scans").text


def test_discovered_accept_and_undo(admin):
    sid = add_service(title="Grafana", fingerprint="grafana", match_reason="title")
    page = admin.get("/discovered").text
    assert "Grafana" in page and "Recognised by its fingerprint: the page title." in page
    form = admin.get(f"/discovered/{sid}/accept", headers={"hx-request": "true"}).text
    assert 'value="Grafana"' in form and 'value="grafana"' in form and 'value="Monitoring"' in form
    r = admin.post(
        f"/discovered/{sid}/accept",
        data={
            "name": "Grafana",
            "category": "Monitoring",
            "url": "http://192.0.2.10:3000/",
            "icon_kind": "lib",
            "icon_ref": "grafana",
        },
    )
    assert "toast=accepted" in r.headers["location"]
    with db.session() as s:
        tile = s.scalars(select(Tile)).one()
        assert (tile.name, tile.category.name, tile.icon_kind, tile.icon_ref) == (
            "Grafana",
            "Monitoring",
            "lib",
            "grafana",
        )
        assert s.get(Service, sid).state == "accepted"
    dash = admin.get("/").text
    assert "Grafana" in dash and "/icons/lib/grafana" in dash
    # undo: the tile and its (now empty) category go again
    admin.post(f"/discovered/{sid}/state", data={"state": "new"})
    with db.session() as s:
        assert s.scalars(select(Tile)).first() is None
        assert s.scalars(select(Category)).first() is None
        assert s.get(Service, sid).state == "new"


def test_accept_validates(admin):
    sid = add_service()
    r = admin.post(
        f"/discovered/{sid}/accept", data={"name": "x", "category": "c", "url": "javascript:alert(1)"}
    )
    assert "error=" in r.headers["location"]
    page = admin.get(r.headers["location"]).text
    assert "The address has to start with http:// or https://." in page
    with db.session() as s:
        assert s.scalars(select(Tile)).first() is None


def test_later_ignore_restore(admin):
    sid = add_service()
    r = admin.post(f"/discovered/{sid}/state", data={"state": "later", "tab": "new"})
    assert "prev=new" in r.headers["location"]
    assert "Later · 1" in admin.get("/discovered?tab=later").text
    admin.post(f"/discovered/{sid}/state", data={"state": "ignored"})
    assert "Hidden · 1" in admin.get("/discovered").text
    admin.post(f"/discovered/{sid}/state", data={"state": "new"})
    assert admin.post(f"/discovered/{sid}/state", data={"state": "accepted"}).status_code == 400
    with db.session() as s:
        assert s.get(Service, sid).state == "new"


def test_redirecting_start_page_is_not_suggested(admin):
    add_service(port=80, redirect="https://192.0.2.10/")
    add_service(port=443, scheme="https", title="Proxmox")
    add_service(port=8080, redirect="https://sso.example.com/")
    page = admin.get("/discovered").text
    assert "192.0.2.10:443" in page and "192.0.2.10:8080" in page
    assert "192.0.2.10:80<" not in page


def test_banner_on_dashboard(admin):
    add_service(fingerprint="grafana")
    add_service(port=5000, title="Index of /")
    r = admin.get("/", headers={"accept-language": "de"})
    assert "Schau mal, 2 neue Dienste!" in r.text and "Grafana und 1 weitere." in r.text


def test_tiles_by_hand_edit_order_delete(admin):
    r = admin.post(
        "/tiles",
        data={"name": "Router", "category": "Network", "url": "https://192.0.2.1/", "icon_kind": "letter"},
    )
    assert r.headers["location"] == "/?edit=1"
    admin.post("/tiles", data={"name": "NAS", "category": "Storage", "url": "http://192.0.2.5:5000/"})
    with db.session() as s:
        router, nas = s.scalars(select(Tile).order_by(Tile.id)).all()
        net, storage = router.category_id, nas.category_id
    assert "Router" in admin.get("/?edit=1").text
    admin.post(
        f"/tiles/{nas.id}",
        data={
            "name": "NAS 2",
            "category": "Network",
            "url": "http://192.0.2.5:5000/",
            "icon_kind": "lib",
            "icon_ref": "synology",
        },
    )
    with db.session() as s:
        nas2 = s.get(Tile, nas.id)
        assert (nas2.name, nas2.category_id, nas2.icon_ref) == ("NAS 2", net, "synology")
        assert s.get(Category, storage) is None  # empty category is gone
    r = admin.post("/tiles/order", json={"categories": [{"id": net, "tiles": [nas.id, router.id]}]})
    assert r.json() == {"ok": True}
    with db.session() as s:
        assert [t.id for t in s.scalars(select(Tile).order_by(Tile.position))] == [nas.id, router.id]
    admin.post(f"/categories/{net}", data={"name": "Netzwerk"})
    admin.post(f"/tiles/{router.id}/delete")
    with db.session() as s:
        assert s.get(Category, net).name == "Netzwerk"
        assert [t.name for t in s.scalars(select(Tile))] == ["NAS 2"]
    assert admin.post("/tiles/order", json={"bad": 1}).status_code == 400


def tabs_and_sections(page: str) -> tuple[list[str], list[str], list[str]]:
    """The tab names, the chosen tab(s) and the categories whose tiles show."""
    tabs = re.findall(r'<a id="cat-tab-[^>]*>([^<]+)</a>', page)
    chosen = re.findall(r'<a id="cat-tab-[^>]*aria-current="page"[^>]*>([^<]+)</a>', page)
    shown = [
        re.search(r'class="cat-name"[^>]*>([^<]+)<', body).group(1)
        for attrs, body in re.findall(r'<section class="cat"([^>]*)>(.*?)</section>', page, re.S)
        if "hidden" not in attrs
    ]
    return tabs, chosen, shown


def category_options(html: str) -> tuple[list[tuple[str, str]], list[str]]:
    """The choices for the category as (value, text), and the values of the selected ones."""
    box = html.split('<select name="category"')[1].split("</select>")[0]
    found = re.findall(r'<option value="([^"]*)"([^>]*)>([^<]*)</option>', box)
    return [(v, text) for v, _, text in found], [v for v, attrs, _ in found if "selected" in attrs]


def test_the_tile_form_offers_the_categories_to_choose_from(admin):
    new = ("", "New category …")
    # nothing there yet: the suggestion says that it would be a new category
    assert category_options(admin.get("/tiles/new").text) == ([("Tools", "Tools (new)"), new], ["Tools"])
    for name in ("Network", "Storage", "smart home"):
        admin.post("/tiles", data={"name": name, "category": name, "url": "http://192.0.2.5/"})
    there = [(c, c) for c in ("Network", "Storage", "smart home")]
    with db.session() as s:
        nas = s.scalars(select(Tile).where(Tile.name == "Storage")).one()
    assert category_options(admin.get(f"/tiles/{nas.id}/edit").text) == ([*there, new], ["Storage"])
    sid = add_service(title="Grafana", fingerprint="grafana")
    page = admin.get(f"/discovered/{sid}/accept", headers={"hx-request": "true"}).text
    assert category_options(page) == ([*there, ("Monitoring", "Monitoring (new)"), new], ["Monitoring"])
    # "Smart home" is suggested, "smart home" is there: that one is meant
    sid = add_service(port=8123, title="Home Assistant", fingerprint="home-assistant")
    page = admin.get(f"/discovered/{sid}/accept", headers={"hx-request": "true"}).text
    assert category_options(page) == ([*there, new], ["smart home"])


def test_a_new_category_from_the_tile_form(admin):
    tile = {"name": "NAS", "category": "", "url": "http://192.0.2.5/"}
    r = admin.post("/tiles", data=tile | {"new_category": "  My   things "})
    assert r.headers["location"] == "/?edit=1"
    # the same name typed again, in other letters, is no second category
    admin.post("/tiles", data=tile | {"new_category": "my things"})
    # a chosen category wins over a name that is left in the hidden field
    admin.post("/tiles", data=tile | {"category": "My things", "new_category": "Left over"})
    with db.session() as s:
        assert [(c.name, len(c.tiles)) for c in s.scalars(select(Category))] == [("My things", 3)]
        tid = s.scalars(select(Tile.id)).first()
    # no name: nothing is saved, on all three ways to a tile
    sid = add_service()
    for url in ("/tiles", f"/tiles/{tid}", f"/discovered/{sid}/accept"):
        r = admin.post(url, data=tile | {"name": "Changed", "new_category": " "})
        assert "Please give the new category a name." in admin.get(r.headers["location"]).text
    with db.session() as s:
        assert {t.name for t in s.scalars(select(Tile))} == {"NAS"}
        assert s.get(Service, sid).state == "new"
    admin.post(f"/tiles/{tid}", data=tile | {"new_category": "Storage"})
    admin.post(f"/discovered/{sid}/accept", data=tile | {"new_category": "Found"})
    with db.session() as s:
        assert [c.name for c in s.scalars(select(Category).order_by(Category.id))] == [
            "My things",
            "Storage",
            "Found",
        ]


def test_category_tabs(admin):
    def add(name: str, category: str) -> None:
        admin.post("/tiles", data={"name": name, "category": category, "url": f"http://{name}.example.com/"})

    add("router", "Network")
    assert tabs_and_sections(admin.get("/").text)[0] == []  # one category: nothing to choose
    add("nas", "Storage")
    add("hub", "Smart home")  # a new category gets its tab by itself
    with db.session() as s:
        ids = {c.name: c.id for c in s.scalars(select(Category))}

    every = ["Network", "Storage", "Smart home"]
    assert tabs_and_sections(admin.get("/").text) == (["All", *every], ["All"], every)
    page = admin.get(f"/?cat={ids['Storage']}").text
    assert tabs_and_sections(page) == (["All", *every], ["Storage"], ["Storage"])
    assert 'data-name="router"' in page  # hidden, but the search still finds it
    assert "Alle</a>" in admin.get("/", headers={"accept-language": "de"}).text
    # visitors who are not logged in get the tabs, too
    assert tabs_and_sections(client().get("/").text)[0] == ["All", *every]

    for bad in ("999", "x", "", "-1"):
        assert tabs_and_sections(admin.get(f"/?cat={bad}").text) == (["All", *every], ["All"], every)

    # edit mode: no tabs, every category there (its order is saved as a whole)
    page = admin.get(f"/?edit=1&cat={ids['Storage']}").text
    assert "cat-tab-" not in page
    assert len(re.findall(r'<section class="cat" data-cat="\d+">', page)) == 3  # none hidden


def test_hand_made_tile_takes_over_a_suggestion(admin):
    sid = add_service(port=8123)
    admin.post("/tiles", data={"name": "HA", "category": "Home", "url": "http://192.0.2.10:8123/"})
    with db.session() as s:
        assert s.get(Service, sid).state == "accepted"


def test_deleting_a_tile_puts_the_service_under_later(admin):
    sid = add_service()
    admin.post(
        f"/discovered/{sid}/accept", data={"name": "G", "category": "C", "url": "http://192.0.2.10:3000/"}
    )
    with db.session() as s:
        tid = s.scalars(select(Tile.id)).one()
    admin.post(f"/tiles/{tid}/delete")
    with db.session() as s:
        assert s.get(Service, sid).state == "later"


def test_order_needs_login():
    with client() as c:
        assert c.post("/tiles/order", json={"categories": []}).status_code == 403


def test_tile_status_on_dashboard(admin):
    with db.session() as s, s.begin():
        cat = Category(name="Infra", position=1)
        s.add(Tile(name="Up", url="http://192.0.2.2/", category=cat, online=True, latency_ms=3.2))
        s.add(
            Tile(
                name="Gone",
                url="http://192.0.2.3/",
                category=cat,
                online=False,
                last_seen=datetime(2020, 1, 1),
            )
        )
    page = admin.get("/", headers={"accept-language": "de"}).text
    assert "1 von 2 Diensten sind wach" in page
    assert ">wach<" in page and "schläft seit" in page and 'class="tile off"' in page


def test_service_favicon_is_served_safely(admin):
    sid = add_service(favicon=b"<svg xmlns='http://www.w3.org/2000/svg'/>", favicon_type="image/svg+xml")
    r = admin.get(f"/icons/service/{sid}")
    assert r.status_code == 200 and r.headers["content-type"] == "image/svg+xml"
    assert "sandbox" in r.headers["content-security-policy"]
    assert admin.get(f"/icons/service/{add_service(port=1)}").status_code == 404


def test_library_icon_from_cache_and_bad_names(admin, data_dir):
    (data_dir / "icons").mkdir()
    (data_dir / "icons" / "grafana.svg").write_bytes(b"<svg/>")
    r = admin.get("/icons/lib/grafana")
    assert (
        r.status_code == 200 and r.content == b"<svg/>" and "sandbox" in r.headers["content-security-policy"]
    )
    assert admin.get("/icons/lib/..%2Fscoutkeep.db").status_code == 404
    assert admin.get("/icons/lib/UPPER").status_code == 404


def test_library_icon_is_fetched_once(admin, data_dir, monkeypatch):
    import httpx

    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(str(request.url))
        if request.url.path.endswith(".svg") or "dashy" not in request.url.path:
            return httpx.Response(404)
        return httpx.Response(200, content=b"\x89PNG fake")

    real = httpx.AsyncClient
    monkeypatch.setattr(httpx, "AsyncClient", lambda **kw: real(transport=httpx.MockTransport(handler), **kw))
    assert admin.get("/icons/lib/dashy").content == b"\x89PNG fake"
    assert admin.get("/icons/lib/dashy").status_code == 200
    assert [c.rsplit("/", 2)[-2:] for c in calls] == [["svg", "dashy.svg"], ["png", "dashy.png"]]
    assert (data_dir / "icons" / "dashy.png").is_file()
    assert admin.get("/icons/lib/nothing-here").status_code == 404
    n = len(calls)
    assert admin.get("/icons/lib/nothing-here").status_code == 404
    assert len(calls) == n  # a miss is remembered for a while


def test_events_stream():
    with TestClient(create_app(events_limit=1)) as c:
        r = c.get("/events")
    assert r.headers["content-type"].startswith("text/event-stream")
    assert "event: changed" in r.text


def test_parts(admin):
    assert 'id="dashboard-body"' in admin.get("/part/dashboard").text
    assert 'id="awake"' in admin.get("/part/dashboard").text
    assert 'id="scan-status"' in admin.get("/part/scan-status").text


def test_static_files():
    with client() as c:
        for path in (
            "/static/vendor/htmx-2.0.11.min.js",
            "/static/vendor/sortable-1.15.7.min.js",
            "/static/vendor/nunito-latin-wght.woff2",
            "/static/scoutkeep.css",
            "/static/scoutkeep.js",
        ):
            assert c.get(path).status_code == 200, path


def test_admin_cli(monkeypatch, capsys):
    answers = iter([PASSWORD, PASSWORD])
    monkeypatch.setattr(auth.getpass, "getpass", lambda _prompt: next(answers))
    assert auth.admin_main(["set-password"]) == 0
    with db.session() as s:
        assert auth.authenticate(s, "admin", PASSWORD)


def test_tile_edit_with_bad_input_goes_back_to_the_form(admin):
    admin.post("/tiles", data={"name": "Router", "category": "Network", "url": "https://192.0.2.1/"})
    with db.session() as s:
        tid = s.scalars(select(Tile.id)).one()
    r = admin.post(f"/tiles/{tid}", data={"name": "", "category": "Network", "url": "https://192.0.2.1/"})
    assert r.status_code == 303 and r.headers["location"].startswith(f"/tiles/{tid}/edit?error=")


def test_setup_refuses_a_sandboxed_foreign_page():
    with client() as c:
        r = c.post("/setup", data={"password": PASSWORD, "password2": PASSWORD}, headers={"origin": "null"})
        assert r.status_code == 403
        with db.session() as s:
            assert not auth.admin_exists(s)


def test_origin_behind_a_reverse_proxy(admin):
    h = {"origin": "https://scout.example.com", "x-forwarded-host": "scout.example.com, inner.example.com"}
    assert admin.post("/scans/ports", data={"ports": "80"}, headers=h).status_code == 303


def test_range_errors_are_german(admin):
    r = admin.post(
        "/scans/ranges", data={"name": "x", "spec": "192.0.0.0/8"}, headers={"accept-language": "de"}
    )
    page = admin.get(r.headers["location"], headers={"accept-language": "de"}).text
    assert "mehr als 4096 Adressen" in page


def test_icons_and_events_follow_the_login_rule(monkeypatch):
    monkeypatch.setenv("SCOUTKEEP_PUBLIC_DASHBOARD", "false")
    from scoutkeep.config import get_settings

    get_settings.cache_clear()
    sid = None
    with client() as c:
        sid = add_service(favicon=b"\x89PNG", favicon_type="image/png", state="accepted")  # a tile's
        assert c.get(f"/icons/service/{sid}").status_code == 403
        assert c.get("/icons/lib/grafana").status_code == 403
        assert c.get("/events").status_code == 403


def test_favicon_of_a_suggestion_needs_login():
    with client() as c:
        sid = add_service(favicon=b"\x89PNG", favicon_type="image/png")
        assert c.get(f"/icons/service/{sid}").status_code == 403  # not on the dashboard yet
        with db.session() as s, s.begin():
            s.get(Service, sid).state = "accepted"
        assert c.get(f"/icons/service/{sid}").status_code == 200


def test_pages_carry_the_state_the_live_stream_compares_with(admin):
    from scoutkeep.web.app import state_token

    with db.session() as s:
        dash, scans = state_token(s), state_token(s, "scans")
    assert f'<body data-state="{dash}">' in admin.get("/").text
    assert f'<body data-state="{scans}">' in admin.get("/scans").text
    admin.post("/logout", headers={"origin": "http://testserver"})
    assert '<body data-state="">' in admin.get("/login").text  # nothing to learn for outsiders


def test_dashboard_events_ignore_scan_progress():
    from scoutkeep import discovery
    from scoutkeep.web.app import state_token

    with client():
        pass  # migrates
    with db.session() as s, s.begin():
        run = discovery.request_scan(s)
        run.status = "running"
    with db.session() as s:
        dash, scans = state_token(s), state_token(s, "scans")
    with db.session() as s, s.begin():
        s.get(ScanRun, run.id).done = 500
    with db.session() as s:
        assert state_token(s) == dash
        assert state_token(s, "scans") != scans


def test_subdomain_of_a_tile_is_opened_first(admin):
    sid = add_service()
    ip = "http://192.0.2.10:3000/"
    assert 'name="public_url" value=""' in admin.get(f"/discovered?accept={sid}").text
    form = {"name": "Grafana", "category": "Monitoring", "url": ip}
    admin.post(f"/discovered/{sid}/accept", data={**form, "public_url": " grafana.example.com "})
    with db.session() as s:
        tile = s.scalars(select(Tile)).one()
        tid = tile.id
        assert (tile.url, tile.public_url) == (ip, "https://grafana.example.com")  # bare name: https
        assert discovery.tile_target(tile) == ("192.0.2.10", 3000)
    page = admin.get("/").text
    assert 'href="https://grafana.example.com"' in page and f'href="{ip}"' not in page
    assert f'data-url="https://grafana.example.com {ip}"' in page  # the search finds both
    assert 'value="https://grafana.example.com"' in admin.get(f"/tiles/{tid}/edit").text
    # taken out again: back to the IP address
    admin.post(f"/tiles/{tid}", data={**form, "public_url": ""})
    page = admin.get("/").text
    assert f'href="{ip}"' in page and "grafana.example.com" not in page


def test_status_check_of_a_hand_made_tile_ignores_the_subdomain(admin):
    data = {"name": "NAS", "category": "Storage", "url": "http://192.0.2.5:5000/"}
    admin.post("/tiles", data={**data, "public_url": "http://nas.example.com:8443/login"})
    with db.session() as s:
        tile = s.scalars(select(Tile)).one()
        assert tile.link == "http://nas.example.com:8443/login"
        assert discovery.tile_target(tile) == ("192.0.2.5", 5000)


@pytest.mark.parametrize(
    "bad",
    [
        "javascript:alert(1)",
        "javascript://x/%0aalert(1)",
        "ftp://a.example.com",
        "https://",
        "a b",
        "x" * 500,
    ],
)
def test_bad_subdomain_is_refused(admin, bad):
    data = {"name": "NAS", "category": "Storage", "url": "http://192.0.2.5:5000/", "public_url": bad}
    r = admin.post("/tiles", data=data)
    assert r.headers["location"].startswith("/tiles/new?error=")
    assert "The subdomain is not a valid address" in admin.get(r.headers["location"]).text
    with db.session() as s:
        assert s.scalars(select(Tile)).first() is None


def test_open_dashboards_notice_a_new_subdomain(admin):
    admin.post("/tiles", data={"name": "NAS", "category": "Storage", "url": "http://192.0.2.5/"})
    with db.session() as s, s.begin():
        before = state_token(s)
        s.scalars(select(Tile)).one().public_url = "https://nas.example.com"
        s.flush()
        assert state_token(s) != before


def test_edit_a_range(admin):
    admin.post("/scans/ranges", data={"name": "Servers", "spec": "192.0.2.0/24"})
    admin.post("/scans/ranges", data={"name": "Second", "spec": "198.51.100.0/24"})
    page = admin.get("/scans").text
    assert 'action="/scans/ranges/0"' in page and 'value="192.0.2.0/24"' in page

    r = admin.post("/scans/ranges/0", data={"name": "Low", "spec": " 192.0.2.1-74 ", "old": "192.0.2.0/24"})
    assert "toast=saved" in r.headers["location"]
    with db.session() as s:
        got = [(r.name, r.spec) for r in load_scan(s).ranges]
    assert got == [("Low", "192.0.2.1-74"), ("Second", "198.51.100.0/24")]
    assert "328 addresses in all." in admin.get("/scans").text  # 74 + 254


@pytest.mark.parametrize(
    ("index", "spec", "old"),
    [
        (0, "192.0.2.74-1", "192.0.2.0/24"),  # not a range
        (0, "", "192.0.2.0/24"),
        (0, "192.0.2.1-74", "198.51.100.0/24"),  # the form is older than the settings
        (1, "192.0.2.1-74", "192.0.2.0/24"),  # removed in another tab
    ],
)
def test_bad_or_outdated_range_edit_changes_nothing(admin, index, spec, old):
    admin.post("/scans/ranges", data={"name": "Servers", "spec": "192.0.2.0/24"})
    r = admin.post(f"/scans/ranges/{index}", data={"name": "x", "spec": spec, "old": old})
    assert "error=" in r.headers["location"]
    with db.session() as s:
        assert [(r.name, r.spec) for r in load_scan(s).ranges] == [("Servers", "192.0.2.0/24")]


def test_range_edit_needs_login():
    with client() as c:
        assert c.post("/scans/ranges/0", data={"spec": "192.0.2.1-74"}).headers["location"] == "/setup"


def test_spaces_in_a_range_are_refused_but_a_stored_one_still_works(admin):
    spaced = "192.0.2.1 - 192.0.2.71"
    de = {"accept-language": "de"}
    r = admin.post("/scans/ranges", data={"spec": spaced}, headers=de)
    assert "ohne Leerzeichen" in unquote(r.headers["location"])
    assert "error=" in admin.post("/scans/exclusions", data={"address": spaced}).headers["location"]
    with db.session() as s, s.begin():
        cfg = load_scan(s)
        assert cfg.ranges == [] and cfg.exclusions == []
        cfg.ranges.append(ScanRange("Servers", spaced))  # as saved by an earlier version
        save_scan(s, cfg)
    page = admin.get("/scans").text
    assert "71 addresses in all." in page
    assert 'name="spec" value="192.0.2.1-192.0.2.71"' in page  # the form offers the accepted spelling
    admin.post("/scans/ranges/0", data={"name": "New", "spec": "192.0.2.1-192.0.2.71", "old": spaced})
    with db.session() as s:
        assert load_scan(s).ranges == [ScanRange("New", "192.0.2.1-192.0.2.71")]


def test_a_suggestion_removed_meanwhile_is_explained(admin):
    gone = "no longer scanned"
    assert gone in unquote(admin.post("/discovered/7/accept", data={}).headers["location"])
    assert gone in unquote(admin.post("/discovered/7/state", data={"state": "later"}).headers["location"])
    r = admin.get("/discovered/7/accept", headers={"hx-request": "true"})
    assert r.status_code == 200 and gone in unquote(r.headers["hx-redirect"])
    assert gone in admin.get(unquote(r.headers["hx-redirect"])).text


def test_own_static_files_get_a_new_address_when_they_change(admin):
    """?v= must follow the content: with only the version in it, browsers kept the old CSS after an
    update within the same version."""
    page = admin.get("/scans").text
    assert sorted(ASSET_FILES) == sorted(p.name for p in (HERE / "static").iterdir() if p.is_file())
    data = b"".join((HERE / "static" / n).read_bytes() for n in ASSET_FILES)
    v = hashlib.sha256(data).hexdigest()[:12]
    for name in ("scoutkeep.css", "scoutkeep.js", "logo.svg"):
        assert f"/static/{name}?v={v}" in page
    page = admin.get("/scans?theme=leitstand").text
    for name in ("scoutkeep.css", "leitstand.css", "scoutkeep.js", "logo-leitstand.svg"):
        assert f"/static/{name}?v={v}" in page


# --- theme Leitstand --------------------------------------------------------------------------------


def set_theme(monkeypatch, value: str) -> None:
    from scoutkeep.config import get_settings

    monkeypatch.setenv("SCOUTKEEP_THEME", value)
    get_settings.cache_clear()


def test_theme_is_chosen_per_browser(admin):
    page = admin.get("/scans").text
    assert 'data-theme="warm"' in page and "leitstand.css" not in page
    assert "Appearance" not in page
    r = admin.get("/scans?theme=leitstand")
    assert r.cookies.get("theme") == "leitstand"
    for path in ("/", "/scans", "/discovered", "/tiles/new"):  # remembered, on every page
        page = admin.get(path).text
        assert 'data-theme="leitstand"' in page and "/static/leitstand.css" in page, path
    with client() as other:
        assert 'data-theme="warm"' in other.get("/").text
    admin.get("/?theme=nonsense")
    assert 'data-theme="leitstand"' in admin.get("/").text
    assert 'data-theme="warm"' in admin.get("/?theme=warm").text
    assert 'data-theme="warm"' in admin.get("/").text


def test_look_is_chosen_under_settings(admin):
    def looks(page):
        return re.findall(r'class="look-choice" href="([^"]*)"( aria-current="true")?', page)

    warm, dark, on = "?theme=warm", "?theme=leitstand", ' aria-current="true"'
    for path in ("/", "/?edit=1", "/map", "/discovered", "/scans", "/tiles/new"):
        head = admin.get(path).text.split("</header>")[0]
        assert 'href="/settings"' in head and "?theme=" not in head, path
    assert looks(admin.get("/settings").text) == [(warm, on), (dark, "")]
    admin.get("/settings?theme=leitstand")
    assert looks(admin.get("/settings").text) == [(warm, ""), (dark, on)]
    with client() as visitor:  # no login needed, but then there is nothing else on the page
        for path in ("/", "/login"):
            assert 'href="/settings"' in visitor.get(path).text, path
        page = visitor.get("/settings").text
        assert looks(page) == [(warm, on), (dark, "")]
        assert "/settings/backup" not in page and "/settings/password" not in page


def test_default_theme_comes_from_the_configuration(monkeypatch):
    with client() as c:
        for value, theme in ((" Leitstand ", "leitstand"), ("", "warm")):
            set_theme(monkeypatch, value)
            assert f'data-theme="{theme}"' in c.get("/").text, value
        set_theme(monkeypatch, "leitstand")
        assert 'data-theme="warm"' in c.get("/?theme=warm").text  # the browser's choice wins
        assert 'data-theme="warm"' in c.get("/").text


def test_a_refresh_keeps_the_theme_of_its_page(admin):
    """Two tabs, the other one switched the theme: the part still fits the page around it and does not
    switch back."""
    assert 'hx-get="/part/dashboard?theme=warm"' in admin.get("/").text
    admin.get("/?theme=leitstand")
    r = admin.get("/part/dashboard?theme=warm")
    assert 'class="scope' not in r.text and 'id="awake"' in r.text
    assert "theme" not in r.cookies
    assert 'data-theme="leitstand"' in admin.get("/").text


def test_radar_dashboard(admin):
    admin.post("/scans/ranges", data={"name": "Server network", "spec": "192.0.2.0/24"})
    ids = [add_service(port=3000 + i, title=f"App {i}") for i in range(6)]
    add_service(port=4000, state="ignored")
    for name in ("Fast", "Gone", "Fresh"):
        admin.post(
            "/tiles", data={"name": name, "category": "Tools", "url": f"http://{name.lower()}.example.com/"}
        )
    with db.session() as s, s.begin():
        fast, gone, _fresh = s.scalars(select(Tile).order_by(Tile.id))
        fast.online, fast.latency_ms = True, 4.6
        gone.online, gone.last_seen = False, discovery.utcnow() - timedelta(days=3)
    page = admin.get("/?theme=leitstand").text
    assert "Sector 192.0.2.0/24" in page and "Scan the sector now" in page
    assert '<span class="state">5 ms</span>' in page
    assert '<span class="state">lost for 3 days</span>' in page
    assert '<span class="state">not checked yet</span>' in page
    scope = page[page.index('<div class="scope') : page.index('<p class="legend"')]
    assert re.findall(r'class="blip([^"]*)"', scope) == ["", " lost", " unknown"] + [" new"] * 6
    assert page.count('action="/discovered/') == 5 and "1 more" in page  # five of six contacts
    r = admin.post(f"/discovered/{ids[0]}/state", data={"state": "ignored"})
    assert r.status_code == 303 and "toast=ignored" in r.headers["location"]
    assert "radar-col" not in admin.get("/?edit=1").text  # sorting needs the room
    assert "awake" in admin.get("/?theme=warm").text


def test_radar_tells_visitors_nothing_of_the_admin(admin):
    admin.post("/scans/ranges", data={"name": "Server network", "spec": "192.0.2.0/24"})
    add_service(title="Secret app")
    worker.beat(discovery.utcnow())
    with db.session() as s, s.begin():
        now = discovery.utcnow()
        s.add(ScanRun(kind="full", status="done", started_at=now, finished_at=now + timedelta(seconds=43)))
    page = admin.get("/?theme=leitstand").text
    private = (
        "192.0.2.10:3000",
        "Sector",
        "New contacts",
        "new contact",
        "Last sweep",
        "43.0 s",
        "Next sweep",
    )
    assert [p for p in private if p not in page] == []
    with client() as visitor:
        for path in ("/", "/part/dashboard"):
            page = visitor.get(f"{path}?theme=leitstand").text
            assert 'class="scope' in page
            assert [p for p in (*private, "192.0.2.", "Secret app", "/scans") if p in page] == [], path


def test_controls_keep_the_focus_over_a_refresh(admin):
    """The radar page is replaced with every status check; htmx only gives the focus back to an element
    with an id."""
    admin.post("/scans/ranges", data={"name": "Server network", "spec": "192.0.2.0/24"})
    for i in range(6):
        add_service(port=3000 + i)
    for cat in ("Tools", "Media"):
        admin.post("/tiles", data={"name": cat, "category": cat, "url": f"http://{cat.lower()}.example.com/"})
    part = admin.get("/part/dashboard?theme=leitstand").text
    controls = re.findall(r"<(?:a|button)\b[^>]*>", part)
    assert len(controls) == 5 * 3 + 1 + 1 + 3 + 2  # contacts, "more", scan button, tabs, tiles
    assert [c for c in controls if " id=" not in c] == []


def test_radar_says_when_nothing_scans(admin):
    assert "scanner off" in admin.get("/?theme=leitstand").text
    worker.beat(discovery.utcnow())
    page = admin.get("/").text
    assert "scanner off" not in page and ">live<" in page
    with db.session() as s, s.begin():
        discovery.request_scan(s).status = "running"
    page = admin.get("/").text
    assert ">scanning<" in page and 'class="scope fast"' in page


def test_response_times_refresh_only_the_dashboard_that_shows_them(admin):
    def tokens():
        with TestClient(create_app(events_limit=1)) as c:
            return [
                c.get(f"/events?scope={scope}&theme={theme}").text
                for scope, theme in (
                    ("dashboard", "leitstand"),
                    ("dashboard", "warm"),
                    ("scans", "leitstand"),
                )
            ]

    admin.post("/tiles", data={"name": "App", "category": "Tools", "url": "http://app.example.com/"})
    before = tokens()
    # the page starts from the token its own stream sends, otherwise it reloads itself at once
    for i, theme in enumerate(("leitstand", "warm")):
        state = re.search(r'data-state="(\w+)"', admin.get(f"/?theme={theme}").text).group(1)
        assert f'"{state}"' in before[i]
    with db.session() as s, s.begin():
        s.scalars(select(Tile)).one().latency_ms = 7.0
    after = tokens()
    assert [a != b for a, b in zip(before, after, strict=True)] == [True, False, False]


# --- network map --------------------------------------------------------------------------------


def set_ranges(*specs: str, skip: tuple[tuple[str, str], ...] = (), scanned: bool = True) -> None:
    """Scan settings; scanned: as if a scan with them had finished."""
    with db.session() as s, s.begin():
        cfg = load_scan(s)
        cfg.ranges = [ScanRange(name="Servers", spec=x) for x in specs]
        cfg.exclusions = [Exclusion(address=a, note=n) for a, n in skip]
        save_scan(s, cfg)
        if scanned:
            save_scanned(s, cfg)


def add_tile(name: str, url: str, online: bool | None = True, **kw) -> int:
    with db.session() as s, s.begin():
        cat = s.scalars(select(Category)).first() or Category(name="Tools")
        tile = Tile(name=name, url=url, category=cat, online=online, **kw)
        s.add(tile)
        s.flush()
        return tile.id


def cells(page: str) -> dict[int, tuple[str, str]]:
    """Last part of the address -> (classes, label) of the squares on the map."""
    found = re.findall(r'class="cell ([^"]+)"(?: href="[^"]+")? title="([^"]+)"[^>]*>(\d+)<', page)
    return {int(n): (state, label) for state, label, n in found}


def test_map_needs_login():
    with client() as c:
        for url in ("/map", "/part/map"):
            assert c.get(url).status_code == 303
        assert 'href="/map"' not in c.get("/").text


def test_map_without_a_network(admin):
    page = admin.get("/map").text
    assert "No network yet." in page
    assert cells(page) == {}


def test_map_squares(admin):
    set_ranges("192.0.2.1-71", skip=(("192.0.2.1", "Gateway"), ("192.0.2.2", "")))
    add_tile("Wiki", "http://192.0.2.10/")
    add_tile("Git", "http://192.0.2.11:3000/", online=False)
    add_tile("Fresh", "http://192.0.2.12/", online=None)
    add_service(host="192.0.2.13", title="Hello")
    add_service(host="192.0.2.14", state="later")
    add_service(host="192.0.2.15", state="ignored")
    add_service(host="192.0.2.10", port=9000)  # a host on the dashboard with something new
    add_tile("Far", "http://192.0.2.200/")  # outside the range, but a tile
    got = cells(admin.get("/map").text)
    assert len(got) == 256
    assert got[10][0] == "active has-new" and got[10][1].startswith("192.0.2.10 · Wiki, ")
    assert got[11] == ("lost", "192.0.2.11 · Git · not reachable")
    assert got[12][0] == "active"
    assert got[13] == ("new", "192.0.2.13 · Hello · new")
    assert got[14][0] == "known"
    assert got[15] == ("known", "192.0.2.15 · hidden services only")
    assert got[1] == ("skipped", "192.0.2.1 · skipped (Gateway)")
    assert got[2] == ("skipped", "192.0.2.2 · skipped")
    assert got[71] == ("none", "192.0.2.71 · nothing found")
    # what is not scanned must not look like a free address
    for n in (0, 72, 199, 255):
        assert got[n] == ("out", f"192.0.2.{n} · not scanned")
    assert got[200][0] == "active"


def test_map_legend_counts_every_square(admin):
    set_ranges("192.0.2.1-71", skip=(("192.0.2.1", ""),))
    add_tile("Wiki", "http://192.0.2.10/")
    legend = re.search(r'class="net-legend">(.*?)</ul>', admin.get("/map").text, re.DOTALL).group(1)
    counts = {k: int(n) for k, n in re.findall(r'<i class="cell (\w+)".*?<strong>(\d+)<', legend)}
    assert counts == {"active": 1, "none": 69, "skipped": 1, "out": 185}


def test_map_says_when_a_range_was_not_scanned_yet(admin):
    set_ranges("192.0.2.1-71")
    set_ranges("192.0.2.1-99", scanned=False)
    got = cells(admin.get("/map").text)
    assert got[71] == ("none", "192.0.2.71 · nothing found")
    assert got[72] == ("out", "192.0.2.72 · not scanned yet")
    assert got[100] == ("out", "192.0.2.100 · not scanned")


def test_map_claims_nothing_after_scans_that_did_not_store_their_ranges(admin):
    """After an update from an older version nobody knows which addresses the last scan tried."""
    set_ranges("192.0.2.0/24", scanned=False)
    with db.session() as s, s.begin():
        s.add(ScanRun(kind="full", status="done", started_at=datetime(2026, 1, 1)))
    assert cells(admin.get("/map").text)[5][1] == "192.0.2.5 · not scanned yet"


def test_map_cards(admin):
    set_ranges("192.0.2.0/24")
    tile = add_tile("Wiki", "http://192.0.2.10:3000/", public_url="https://wiki.example.com")
    new = add_service(host="192.0.2.10", port=9000)
    add_service(host="192.0.2.10", port=9001, state="ignored", title="Do not show")
    add_service(host="192.0.2.15", state="ignored")
    page = admin.get("/map").text
    assert re.search(rf'id="entry-tile-{tile}" href="https://wiki.example.com"', page)
    assert f'href="/discovered?tab=new&accept={new}"' in page
    assert 'href="#ip-192.0.2.10"' in page and 'id="ip-192.0.2.10"' in page
    # hidden services: counted, not named, and without a card of their own
    assert "1 hidden" in page and "Do not show" not in page
    assert 'id="ip-192.0.2.15"' not in page
    assert re.search(r'id="cell-15"[^>]* href="/discovered\?tab=ignored"', page)


def test_map_controls_keep_the_focus_over_a_refresh(admin):
    set_ranges("192.0.2.0/24", "198.51.100.0/24")
    add_tile("Wiki", "http://192.0.2.10:3000/")
    add_service(host="192.0.2.10", port=9000)
    add_service(host="192.0.2.10", port=9001, state="ignored")
    controls = re.findall(r"<(?:a|button)\b[^>]*>", admin.get("/part/map").text)
    assert len(controls) == 2 + 2 + 1 + 4  # networks, ranges and scan, square, card
    assert [c for c in controls if " id=" not in c] == []


def test_map_with_several_networks(admin):
    set_ranges("192.0.2.0/24", "198.51.100.0/24")
    add_tile("Second", "http://198.51.100.7/")
    page = admin.get("/map").text  # opens where something was found
    assert "192.0.2.0/24 · 0" in page and "198.51.100.0/24 · 1" in page
    assert cells(page)[7][1] == "198.51.100.7 · Second"
    page = admin.get("/map?net=192.0.2.0").text
    assert cells(page)[7][1] == "192.0.2.7 · nothing found"
    assert "/part/map?theme=warm&net=192.0.2.0" in page  # a refresh stays in this network
    assert "Second" not in page
    assert cells(admin.get("/map?net=nonsense").text)[7][1] == "198.51.100.7 · Second"


def test_map_tiles_without_a_place(admin):
    set_ranges("192.0.2.0/24")
    add_tile("By name", "https://shop.example.com/")
    add_tile("Internet", "https://1.1.1.1/")
    page = admin.get("/map").text
    assert "net-tabs" not in page  # an address on the internet opens no network
    rest = page.split("Not on the map")[1]
    assert "By name" in rest and "Internet" in rest


def test_map_survives_a_stored_range_that_is_not_valid(admin):
    set_ranges("nonsense", "192.0.2.0/24")
    assert cells(admin.get("/map").text)[5][0] == "none"


def test_map_notices_what_the_dashboard_need_not(admin):
    set_ranges("192.0.2.1-71")
    svc = add_service(state="later")

    def tokens():
        with db.session() as s:
            return state_token(s), state_token(s, "map")

    dash, on_map = tokens()
    page = admin.get("/map").text
    assert f'data-state="{on_map}"' in page
    with db.session() as s, s.begin():
        s.get(Service, svc).state = "ignored"
    assert tokens()[0] == dash and tokens()[1] != on_map
    on_map = tokens()[1]
    set_ranges("192.0.2.1-99", scanned=False)
    assert tokens()[1] != on_map


def test_map_in_german_and_in_the_other_look(admin):
    set_ranges("192.0.2.1-71")
    page = admin.get("/map?lang=de&theme=leitstand").text
    assert "Netzkarte" in page and "nicht gescannt" in page and "leitstand.css" in page


def test_map_in_words_for_screen_readers(admin):
    set_ranges("192.0.2.1-71", skip=(("192.0.2.1", "Gateway"),))
    add_tile("Wiki", "http://192.0.2.10/")
    words = re.search(r'<p class="visually-hidden">(.*?)</p>', admin.get("/map").text, re.DOTALL).group(1)
    assert " ".join(words.split()) == (
        "192.0.2.0: not scanned; 192.0.2.1: skipped (Gateway); 192.0.2.2-9: nothing found; "
        "192.0.2.11-71: nothing found; 192.0.2.72-255: not scanned"
    )


def test_map_leaves_out_start_pages_that_only_redirect(admin):
    """Like the lists under Newly discovered, whatever the state."""
    set_ranges("192.0.2.0/24")
    add_service(port=443, scheme="https", state="later", title="Real")
    add_service(port=80, state="later", title="Jump", redirect="https://192.0.2.10/")
    page = admin.get("/map").text
    assert "Real" in page and "Jump" not in page


@pytest.mark.parametrize("scope", ["map", "scans"])
def test_live_streams_of_admin_pages_need_login(admin, scope):
    with client(events_limit=1) as c:
        assert c.get("/events").status_code == 200
        assert c.get(f"/events?scope={scope}").status_code == 403
        c.cookies = admin.cookies
        assert c.get(f"/events?scope={scope}").status_code == 200


def test_refresh_after_logout_goes_to_the_login_page(admin):
    """Not the login page inside the map, and after the login back to the whole page."""
    headers = {"hx-request": "true", "hx-current-url": "http://testserver/map?net=192.0.2.0"}
    with client() as c:
        for part in ("/part/map", "/part/scan-status"):
            r = c.get(part, headers=headers)
            assert r.status_code == 200 and r.text == ""
            assert r.headers["hx-redirect"] == "/login?next=/map%3Fnet%3D192.0.2.0"


# --- small points of the review -----------------------------------------------------------------


def test_a_cookie_with_other_characters_is_not_logged_in(admin):
    admin.cookies.clear()
    r = admin.get("/scans", headers={"cookie": "scoutkeep_session=1.2.3.ü".encode("latin-1")})
    assert r.status_code == 303 and r.headers["location"].startswith("/login")


def test_guessing_the_password_gets_slower(monkeypatch):
    async def no_sleep(_seconds):
        pass

    monkeypatch.setattr("scoutkeep.web.app.asyncio.sleep", no_sleep)
    throttle = auth.Throttle(clock=lambda: 1000.0)
    monkeypatch.setattr(auth, "Throttle", lambda: throttle)
    with client() as c:
        c.post("/setup", data={"password": PASSWORD, "password2": PASSWORD})
        c.post("/logout")
        codes = [c.post("/login", data={"password": "wrong"}).status_code for _ in range(7)]
        assert codes == [200] * 5 + [429] * 2
        r = c.post("/login", data={"password": PASSWORD}, headers={"accept-language": "de"})
    assert r.status_code == 429 and r.headers["retry-after"] == "2"
    assert "Zu viele Versuche. Bitte in" in r.text and "set-cookie" not in r.headers


def test_first_scan_is_offered_not_announced(admin):
    worker.beat(started_at=datetime(2026, 1, 1))
    set_ranges("192.0.2.0/24", scanned=False)
    page = admin.get("/scans").text
    assert "Ready for the first round." in page and "Enter it below first" in page
    assert "To the first round" in admin.get("/").text


def test_progress_says_when_only_the_probes_are_left(admin):
    worker.beat(started_at=datetime(2026, 1, 1))
    with db.session() as s, s.begin():
        run = ScanRun(
            kind="full", status="running", started_at=datetime(2026, 1, 1), total=100, done=99, found=7
        )
        s.add(run)
    assert "99 of 100 connections, 7 open ports so far" in admin.get("/scans").text
    with db.session() as s, s.begin():
        s.scalars(select(ScanRun)).one().done = 100
    page = admin.get("/scans").text
    assert "All 100 connections are tried, 7 ports are open." in page and "so far" not in page


def test_live_refresh_brings_the_last_rounds_too(admin):
    def rows(text: str) -> str:
        return re.search(r'<tbody id="scan-history"[^>]*>(.*?)</tbody>', text, re.S)[1]

    page = admin.get("/scans").text
    assert "No round yet." in rows(page) and "hx-swap-oob" not in page
    with db.session() as s, s.begin():
        run = discovery.request_scan(s)
        run.status = "running"
    part = admin.get("/part/scan-status").text
    assert '<template><tbody id="scan-history" hx-swap-oob="true">' in part
    assert "started by hand" in rows(part) and "running" in rows(part)
    with db.session() as s, s.begin():
        run = s.get(ScanRun, run.id)
        run.status, run.found, run.new, run.finished_at = "done", 14, 2, run.started_at
    part = admin.get("/part/scan-status").text
    assert "all good" in rows(part) and "2 new" in rows(part) and "running" not in rows(part)
    assert rows(part) == rows(admin.get("/scans").text)


def test_reason_of_a_failed_scan_is_translated(admin):
    with db.session() as s, s.begin():
        run_id = discovery.request_scan(s).id
    discovery.run_full(run_id)
    page = admin.get("/scans", headers={"accept-language": "de"}).text
    assert "Fehler: kein Scanbereich eingetragen" in page and "no scan range" not in page


def accepted_tile(admin, **kw) -> tuple[int, int]:
    sid = add_service(**kw)
    admin.post(
        f"/discovered/{sid}/accept",
        data={"name": "App", "category": "Tools", "url": "http://192.0.2.10:3000/"},
    )
    with db.session() as s:
        return s.scalars(select(Tile)).one().id, sid


def edit_tile(admin, tile_id: int, url: str, **kw) -> None:
    data = {"name": "App", "category": "Tools", "url": url, "icon_kind": "favicon", **kw}
    assert admin.post(f"/tiles/{tile_id}", data=data).headers["location"] == "/?edit=1"


def test_a_new_address_of_a_tile_moves_the_status_check(admin):
    tile_id, sid = accepted_tile(admin, favicon=b"\x89PNG", favicon_type="image/png")
    edit_tile(admin, tile_id, "http://192.0.2.10:3000/login")  # same host and port: nothing moves
    with db.session() as s:
        tile = s.get(Tile, tile_id)
        assert (tile.service_id, tile.online, tile.icon_kind) == (sid, True, "favicon")
    new = add_service(host="192.0.2.11", port=80)
    edit_tile(admin, tile_id, "http://192.0.2.11/")
    with db.session() as s:
        tile = s.get(Tile, tile_id)
        assert discovery.tile_target(tile) == ("192.0.2.11", 80)
        assert (tile.service_id, tile.online, tile.last_seen, tile.icon_kind) == (new, None, None, "letter")
        assert s.get(Service, sid).state == "later" and s.get(Service, new).state == "accepted"
    edit_tile(admin, tile_id, "https://192.0.2.12/")  # nothing known there yet
    with db.session() as s:
        tile = s.get(Tile, tile_id)
        assert tile.service_id is None and discovery.tile_target(tile) == ("192.0.2.12", 443)


def test_a_moved_tile_does_not_take_the_service_of_another(admin):
    tile_id, _sid = accepted_tile(admin)
    admin.post("/tiles", data={"name": "Other", "category": "Tools", "url": "http://192.0.2.11/"})
    other = add_service(host="192.0.2.11", port=80, state="accepted")
    with db.session() as s, s.begin():
        s.scalars(select(Tile).where(Tile.name == "Other")).one().service_id = other
    edit_tile(admin, tile_id, "http://192.0.2.11/")
    with db.session() as s:
        assert s.get(Tile, tile_id).service_id is None
        assert s.scalars(select(Tile).where(Tile.name == "Other")).one().service_id == other


def test_remove_from_an_outdated_page_removes_nothing(admin):
    set_ranges("192.0.2.0/28", "192.0.2.16/28", "192.0.2.32/28", skip=(("192.0.2.1", ""), ("192.0.2.2", "")))
    page = admin.get("/scans").text
    assert '<input type="hidden" name="old" value="192.0.2.16/28"><button' in page
    assert '<input type="hidden" name="old" value="192.0.2.2"><button' in page

    def specs():
        with db.session() as s:
            cfg = load_scan(s)
        return [r.spec for r in cfg.ranges], [e.address for e in cfg.exclusions]

    admin.post("/scans/ranges/0/delete", data={"old": "192.0.2.0/28"})
    r = admin.post("/scans/ranges/1/delete", data={"old": "192.0.2.16/28"})  # as the old page numbered it
    assert "changed in the meantime" in unquote(r.headers["location"])
    admin.post("/scans/exclusions/0/delete", data={"old": "192.0.2.1"})
    r = admin.post("/scans/exclusions/1/delete", data={"old": "192.0.2.2"})
    assert "changed in the meantime" in unquote(r.headers["location"])
    assert specs() == (["192.0.2.16/28", "192.0.2.32/28"], ["192.0.2.2"])


def test_a_range_without_a_name_is_shown_by_its_new_addresses(admin):
    admin.post("/scans/ranges", data={"spec": "192.0.2.0/28"})
    data = {"name": "192.0.2.0/28", "spec": "192.0.2.16/28", "old": "192.0.2.0/28"}  # as the form sends it
    admin.post("/scans/ranges/0", data=data)
    with db.session() as s:
        assert load_scan(s).ranges == [ScanRange("192.0.2.16/28", "192.0.2.16/28")]


@pytest.mark.parametrize("path", ["accept", "state"])
def test_a_suggestion_removed_during_the_request(admin, monkeypatch, path):
    from scoutkeep.web import app as web_app

    accepted_tile(admin)  # so the category exists and nothing is written before the other change
    sid = add_service(host="192.0.2.20")
    real = web_app.utcnow

    def scan_removes_it():
        with db.session() as s, s.begin():
            s.execute(delete(Service).where(Service.id == sid))
        return real()

    monkeypatch.setattr(web_app, "utcnow", scan_removes_it)
    data = {"name": "X", "category": "Tools", "url": "http://192.0.2.20/", "state": "later"}
    r = admin.post(f"/discovered/{sid}/{path}", data=data)
    assert r.status_code == 303 and "This suggestion is gone" in unquote(r.headers["location"])


def test_open_dashboards_notice_a_renamed_category_and_a_new_icon(admin):
    tile_id, _sid = accepted_tile(admin)

    def token() -> str:
        with db.session() as s:
            return state_token(s)

    seen = [token()]
    with db.session() as s:
        cat_id = s.scalars(select(Category)).one().id
    admin.post(f"/categories/{cat_id}", data={"name": "Renamed"})
    seen.append(token())
    edit_tile(
        admin, tile_id, "http://192.0.2.10:3000/", category="Renamed", icon_kind="lib", icon_ref="grafana"
    )
    seen.append(token())
    assert len(set(seen)) == 3 and token() == seen[-1]


def test_ignore_on_the_dashboard_stays_there_with_undo(admin):
    sid = add_service()
    page = admin.get("/?theme=leitstand").text
    assert '<input type="hidden" name="origin" value="dashboard">' in page
    r = admin.post(f"/discovered/{sid}/state", data={"state": "ignored", "origin": "dashboard"})
    assert r.headers["location"].startswith("/?toast=ignored")
    page = admin.get(r.headers["location"]).text
    assert "will not be shown again" in page and "Undo" in page
    assert '<input type="hidden" name="origin" value="dashboard">' in page
    with client() as visitor:
        assert "will not be shown again" not in visitor.get(r.headers["location"]).text


def test_map_opens_on_a_scanned_network(admin):
    set_ranges("198.51.100.0/28")
    add_tile("Elsewhere", "http://192.0.2.10/")
    assert "<h2>192.0.2.0/24</h2>" in admin.get("/map").text  # the only one with something in it
    add_service(host="198.51.100.5")
    assert "<h2>198.51.100.0/24</h2>" in admin.get("/map").text


def test_a_tile_edited_to_the_address_of_its_service_keeps_its_status(admin):
    sid = add_service()
    data = {"name": "App", "category": "Tools", "url": "http://git.example.com/"}
    admin.post(f"/discovered/{sid}/accept", data=data)
    with db.session() as s:
        tile_id = s.scalars(select(Tile)).one().id
    edit_tile(admin, tile_id, "http://192.0.2.10:3000/")
    with db.session() as s:
        tile = s.get(Tile, tile_id)
        assert (tile.service_id, tile.online, tile.url) == (sid, True, "http://192.0.2.10:3000/")


def test_a_refused_change_says_so(admin, monkeypatch, caplog):
    from sqlalchemy.exc import IntegrityError

    from scoutkeep.web import app as web_app

    sid = add_service()

    def refuse():
        raise IntegrityError("x", {}, Exception("duplicate"))

    monkeypatch.setattr(web_app, "utcnow", refuse)
    r = admin.post(f"/discovered/{sid}/state", data={"state": "later"})
    assert "something changed meanwhile" in unquote(r.headers["location"])
    assert "refused by the database" in caplog.text


def test_client_address_behind_a_trusted_proxy(monkeypatch):
    from scoutkeep.config import get_settings
    from scoutkeep.web import server

    monkeypatch.setenv("SCOUTKEEP_TRUSTED_PROXIES", "192.0.2.5")
    get_settings.cache_clear()
    got = {}
    monkeypatch.setattr(server.uvicorn, "run", lambda *a, **kw: got.update(kw))
    server.main()
    assert got["proxy_headers"] and got["forwarded_allow_ips"] == "192.0.2.5"


# --- settings ---------------------------------------------------------------------------------------


def error_of(r) -> str:
    assert r.status_code == 303 and "error=" in r.headers["location"], r.headers.get("location")
    return unquote(r.headers["location"].split("error=")[1].split("&es=")[0])


def test_look_can_be_chosen_without_login_on_a_private_dashboard(monkeypatch, admin):
    monkeypatch.setenv("SCOUTKEEP_PUBLIC_DASHBOARD", "false")
    from scoutkeep.config import get_settings

    get_settings.cache_clear()
    admin.post("/logout")
    assert admin.get("/").status_code == 303
    page = admin.get("/settings").text
    assert "look-choice" in page and "/settings/password" not in page


def test_an_icon_name_that_cannot_exist_is_not_stored(admin):
    for kind in ("letter", "lib"):
        tile = {"name": kind, "category": "Tools", "url": "http://192.0.2.5/"}
        tile |= {"icon_kind": kind, "icon_ref": "My Icon!"}
        admin.post("/tiles", data=tile)
    with db.session() as s:
        assert s.execute(select(Tile.icon_kind, Tile.icon_ref)).all() == [("letter", None)] * 2


def change_password(c, current=PASSWORD, new="another-password", again=None):
    return c.post("/settings/password", data={"current": current, "password": new, "password2": again or new})


def test_change_password(admin):
    with client() as other:
        other.post("/login", data={"password": PASSWORD})
        assert other.get("/scans").status_code == 200
        r = change_password(admin)
        assert r.headers["location"] == "/settings?toast=password"
        assert "The password is changed." in admin.get(r.headers["location"]).text  # still logged in
        assert other.get("/scans").headers["location"].startswith("/login")
        assert "wrong" in other.post("/login", data={"password": PASSWORD}).text
        assert other.post("/login", data={"password": "another-password"}).status_code == 303


def test_change_password_refused(admin):
    assert error_of(change_password(admin, current="wrong")) == "The current password is wrong."
    assert error_of(change_password(admin, again="different-one")) == "The two passwords differ."
    assert error_of(change_password(admin, new="short")) == "The password needs at least 8 characters."
    with db.session() as s:
        assert auth.authenticate(s, "admin", PASSWORD)
    shown = change_password(admin, current="wrong").headers["location"] + "&lang=de"
    assert "Das bisherige Passwort stimmt nicht." in admin.get(shown).text
    admin.post("/logout")
    r = change_password(admin)
    assert r.headers["location"] == "/login?next=/"  # not the address of the form, that is no page
    with db.session() as s:
        assert auth.authenticate(s, "admin", PASSWORD)


def test_guessing_the_current_password_has_the_same_brake_as_the_login(admin):
    for _ in range(auth.Throttle.FREE):
        assert error_of(change_password(admin, current="wrong")) == "The current password is wrong."
    assert error_of(change_password(admin)).startswith("Too many attempts.")  # the right one, too
    assert admin.post("/login", data={"password": PASSWORD}).status_code == 429


def test_every_message_of_the_settings_has_german():
    from scoutkeep.web.i18n import DE

    src = (HERE / "app.py").read_text()
    part = src[src.index("# --- settings ---") : src.index("# --- login ---")]
    texts = re.findall(r'(?:error=|None, |why = )"([^"]+)"', part)
    texts += re.findall(r'BackupError\(\s*"([^"]+)"', (HERE.parent / "backup.py").read_text())
    assert len(set(texts)) == 11, "pattern broken?"
    assert sorted(set(texts) - DE.keys()) == []
