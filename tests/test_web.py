from __future__ import annotations

from datetime import datetime

from fastapi.testclient import TestClient

from scoutkeep import worker
from scoutkeep.web.app import create_app


def client() -> TestClient:
    return TestClient(create_app())


def test_healthz_migrates_and_answers():
    with client() as c:
        r = c.get("/healthz")
    assert r.status_code == 200
    assert r.json()["status"] == "ok"
    assert r.json()["worker_running"] is False


def test_index_english_by_default():
    with client() as c:
        r = c.get("/", headers={"accept-language": "fr"})
    assert r.status_code == 200
    assert "No services yet." in r.text
    assert "not running" in r.text


def test_index_german_from_browser_and_switch():
    with client() as c:
        assert "Noch keine Dienste." in c.get("/", headers={"accept-language": "de-DE,de;q=0.9"}).text
        r = c.get("/?lang=en", headers={"accept-language": "de"})
        assert "No services yet." in r.text
        assert r.cookies.get("lang") == "en"


def test_index_shows_running_worker():
    with client() as c:
        worker.beat(started_at=datetime(2026, 1, 1))
        r = c.get("/")
        assert ">running<" in r.text
        assert c.get("/healthz").json()["worker_running"] is True


def test_static_files():
    with client() as c:
        assert c.get("/static/vendor/htmx-2.0.4.min.js").status_code == 200
        assert c.get("/static/scoutkeep.css").status_code == 200
