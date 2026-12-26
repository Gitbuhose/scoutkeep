"""Scans and status checks with the database, against servers on 127.0.0.1."""

from __future__ import annotations

import threading
from datetime import datetime, timedelta

import pytest
from sqlalchemy import func, select

from scoutkeep import db, discovery, worker
from scoutkeep.models import Category, ScanRun, Service, Tile, utcnow
from scoutkeep.scanner.core import Finding, HttpInfo, ScanResult
from scoutkeep.settings import Exclusion, ScanRange, ScanSettings, load_scan, load_scanned, save_scan


@pytest.fixture(autouse=True)
def schema():
    db.migrate()


def configure(**kw) -> None:
    with db.session() as s, s.begin():
        save_scan(s, ScanSettings(**kw))


def web(host, port, title="Grafana", fp=None) -> Finding:
    info = HttpInfo(
        "http", f"http://{host}:{port}/", 200, title, {"server": "x"}, "", None, b"\x89PNG", "image/png"
    )
    return Finding(host, port, 1.0, info, fp)


def test_record_new_existing_and_hand_made_tile():
    with db.session() as s, s.begin():
        cat = Category(name="Tools", position=1)
        s.add(Tile(name="Mine", url="https://192.0.2.20:8443/", category=cat, position=1))
        s.add(Service(host="192.0.2.10", port=80, state="ignored", title="old"))
    result = ScanResult(
        findings=[web("192.0.2.10", 80, "new title"), web("192.0.2.11", 3000), web("192.0.2.20", 8443)]
    )
    with db.session() as s, s.begin():
        assert discovery.record(s, result) == 1  # .10 known, .20 belongs to a tile
    with db.session() as s:
        svcs = {x.address: x for x in s.scalars(select(Service))}
        assert svcs["192.0.2.10:80"].state == "ignored"  # an ignored service stays ignored
        assert svcs["192.0.2.10:80"].title == "new title"
        assert svcs["192.0.2.11:3000"].state == "new" and svcs["192.0.2.11:3000"].favicon == b"\x89PNG"
        assert svcs["192.0.2.20:8443"].state == "accepted"
        assert s.scalars(select(Tile)).one().service.address == "192.0.2.20:8443"


def test_web_service_that_misses_one_http_answer_keeps_what_it_had():
    with db.session() as s, s.begin():
        discovery.record(s, ScanResult(findings=[web("192.0.2.10", 80, "Grafana")]))
    with db.session() as s, s.begin():
        discovery.record(s, ScanResult(findings=[Finding("192.0.2.10", 80, 1.0)]))
    with db.session() as s:
        svc = s.scalars(select(Service)).one()
        assert (svc.scheme, svc.title) == ("http", "Grafana")


def test_full_scan_end_to_end(http_server, free_port):
    port = http_server({"/": (200, {}, b"<title>Home Assistant</title>")})
    configure(ranges=[ScanRange("loop", "127.0.0.1")], ports=[port, free_port], rate=0)
    with db.session() as s, s.begin():
        run_id = discovery.request_scan(s).id
    run = discovery.run_full(run_id)
    assert (run.status, run.found, run.new, run.total, run.done) == ("done", 1, 1, 2, 2)
    with db.session() as s:
        svc = s.scalars(select(Service)).one()
        assert (svc.port, svc.fingerprint, svc.state) == (port, "home-assistant", "new")
    # second scan: nothing new
    with db.session() as s, s.begin():
        run_id = discovery.request_scan(s).id
    assert discovery.run_full(run_id).new == 0


def scan_now():
    with db.session() as s, s.begin():
        run_id = discovery.request_scan(s).id
    return discovery.run_full(run_id)


def test_probes_run_once_per_service_and_again_after_a_week(http_server):
    log: list = []
    routes = {"/": (200, {}, b"<title>Login</title>"), "/api/health": (200, {}, b'{"database": "ok"}')}
    port = http_server(routes, log=log)
    configure(ranges=[ScanRange("loop", "127.0.0.1")], ports=[port], rate=0)

    def probes() -> list[str]:
        sent = [p for _, p in log if p not in ("/", "/favicon.ico")]
        log.clear()
        return sent

    scan_now()
    assert "/api/health" in probes()
    with db.session() as s:
        svc = s.scalars(select(Service)).one()
        assert (svc.fingerprint, svc.match_reason) == ("grafana", "path:/api/health")
        assert svc.probed_at is not None
    scan_now()
    assert probes() == []
    with db.session() as s, s.begin():
        svc = s.scalars(select(Service)).one()
        assert (svc.fingerprint, svc.match_reason) == ("grafana", "path:/api/health")  # kept
        svc.probed_at = utcnow() - timedelta(days=8)
    scan_now()
    assert "/api/health" in probes()


def test_accepted_and_ignored_services_are_not_probed(http_server):
    log: list = []
    port = http_server({"/": (200, {}, b"<title>Login</title>")}, log=log)
    configure(ranges=[ScanRange("loop", "127.0.0.1")], ports=[port], rate=0)
    with db.session() as s, s.begin():
        s.add(Service(host="127.0.0.1", port=port, state="ignored", title="Login"))
    scan_now()
    assert [p for _, p in log if p not in ("/", "/favicon.ico")] == []


def test_what_is_kept_when_the_probes_are_skipped():
    from scoutkeep.scanner import fingerprints as fpmod

    then = utcnow() - timedelta(days=1)
    with db.session() as s, s.begin():
        s.add(Service(host="192.0.2.1", port=80, fingerprint="grafana", match_reason="path:/api/health"))
        s.add(Service(host="192.0.2.2", port=80, fingerprint="own", match_reason="body"))
        s.add(Service(host="192.0.2.3", port=80, fingerprint="own", match_reason="body", probed_at=then))
    skipped = [web("192.0.2.1", 80, "Login"), web("192.0.2.2", 80, "Login")]
    for f in skipped:
        f.probes_skipped = True
    broken = web("192.0.2.3", 80, "Login")  # probes neither skipped nor run to the end
    unknown = fpmod.parse({"id": "x", "name": "X", "match": [{"title": "^Login$"}]})
    passive = web("192.0.2.1", 80, "Login", unknown)
    with db.session() as s, s.begin():
        discovery.record(s, ScanResult(findings=[*skipped, broken]))
    with db.session() as s:
        svcs = {x.host: x for x in s.scalars(select(Service))}
        assert svcs["192.0.2.1"].fingerprint == "grafana"  # found by a probe: kept
        assert svcs["192.0.2.2"].fingerprint is None  # a passive hit the page no longer gives
        assert svcs["192.0.2.3"].probed_at is None  # probe again at the next scan
    with db.session() as s, s.begin():
        discovery.record(s, ScanResult(findings=[passive]))
    with db.session() as s:
        svc = s.scalars(select(Service).where(Service.host == "192.0.2.1")).one()
        assert (svc.fingerprint, svc.match_reason) == ("x", None)


def test_scan_without_range_fails_readably():
    with db.session() as s, s.begin():
        run_id = discovery.request_scan(s).id
    run = discovery.run_full(run_id)
    assert run.status == "failed" and "no scan range" in run.error


def test_request_scan_does_not_queue_twice_and_cancel():
    with db.session() as s, s.begin():
        a = discovery.request_scan(s)
        b = discovery.request_scan(s)
        assert a.id == b.id
        assert discovery.cancel_scan(s)
        assert a.status == "cancelled"
        assert not discovery.cancel_scan(s)


def test_cancel_while_running(http_server):
    configure(ranges=[ScanRange("loop", "127.0.0.1")], ports=list(range(40000, 40300)), rate=50)
    with db.session() as s, s.begin():
        run_id = discovery.request_scan(s).id

    def cancel_soon():
        import time

        time.sleep(1.2)
        with db.session() as s, s.begin():
            discovery.cancel_scan(s)

    threading.Thread(target=cancel_soon).start()
    run = discovery.run_full(run_id)
    assert run.status == "cancelled" and 0 < run.done < 300


def test_worker_stop_ends_a_running_scan():
    configure(ranges=[ScanRange("loop", "127.0.0.1")], ports=list(range(40000, 40300)), rate=50)
    with db.session() as s, s.begin():
        run_id = discovery.request_scan(s).id
    stop = threading.Event()
    stop.set()
    run = discovery.run_full(run_id, stop)
    assert run.status == "cancelled" and run.error == "worker stopped during the scan"


def test_status_check_marks_tiles(http_server, free_port):
    port = http_server({"/": (200, {}, b"ok")})
    with db.session() as s, s.begin():
        cat = Category(name="Tools", position=1)
        svc = Service(host="127.0.0.1", port=port, state="accepted")
        s.add(Tile(name="Up", url="http://whatever/", category=cat, service=svc))
        s.add(
            Tile(
                name="Down",
                url=f"http://127.0.0.1:{free_port}/",
                category=cat,
                last_seen=datetime(2026, 1, 1),
            )
        )
        s.add(Tile(name="Bad", url="not a url", category=cat))
    assert discovery.status_check(timeout=1) == 2
    with db.session() as s:
        tiles = {t.name: t for t in s.scalars(select(Tile))}
        assert tiles["Up"].online is True and tiles["Up"].latency_ms is not None
        assert tiles["Up"].service.last_seen > utcnow() - timedelta(minutes=1)
        assert tiles["Down"].online is False and tiles["Down"].last_seen == datetime(2026, 1, 1)
        assert tiles["Bad"].online is None


def test_narrowing_a_range_removes_only_open_suggestions_outside(http_server):
    port = http_server({"/": (200, {}, b"<title>Home Assistant</title>")})
    outside = http_server({"/": (200, {}, b"<title>Outside</title>")}, host="127.0.0.80")
    ports = [port, outside]
    configure(ranges=[ScanRange("all", "127.0.0.1-80")], ports=ports, rate=0)
    assert scan_now().found == 2
    with db.session() as s, s.begin():
        svc = Service(host="127.0.0.80", port=81, state="accepted")
        s.add(Tile(name="Outside", url="http://127.0.0.80:81/", category=Category(name="T"), service=svc))
        s.add(Service(host="127.0.0.80", port=82, state="later"))
        s.add(Service(host="127.0.0.80", port=83, state="ignored"))
        s.add(Service(host="127.0.0.5", port=84, state="new"))  # does not answer, but is in the range
        s.add(Service(host="127.0.0.90", port=85, state="new"))  # in the second range

    second = ScanRange("second", "127.0.0.90")
    configure(ranges=[ScanRange("part", "127.0.0.1-74"), second], ports=ports, rate=0)
    run = scan_now()
    assert (run.status, run.total, run.found) == ("done", 75 * 2, 1)
    assert states() == {
        f"127.0.0.1:{port}": "new",
        "127.0.0.80:81": "accepted",
        "127.0.0.80:82": "later",
        "127.0.0.80:83": "ignored",
        "127.0.0.5:84": "new",
        "127.0.0.90:85": "new",
    }
    assert discovery.status_check(timeout=1) == 1  # the tile is still checked

    configure(ranges=[ScanRange("all", "127.0.0.1-80")], ports=ports, rate=0)
    assert scan_now().new == 1  # back in the range: suggested again
    assert states()[f"127.0.0.80:{outside}"] == "new"


def states() -> dict[str, str]:
    with db.session() as s:
        return {x.address: x.state for x in s.scalars(select(Service))}


def test_excluded_addresses_lose_their_open_suggestions():
    configure(
        ranges=[ScanRange("part", "192.0.2.0/24")],
        exclusions=[Exclusion("192.0.2.20-30")],
    )
    with db.session() as s, s.begin():
        s.add(Service(host="192.0.2.19", port=80, state="new"))
        s.add(Service(host="192.0.2.20", port=80, state="new"))
        assert discovery.drop_outside(s, {"192.0.2.19"}) == 1
    assert states() == {"192.0.2.19:80": "new"}


def test_range_changed_during_a_scan_keeps_what_either_covers():
    configure(ranges=[ScanRange("now", "192.0.2.20")])
    with db.session() as s, s.begin():
        for host in ("192.0.2.10", "192.0.2.20", "192.0.2.30"):
            s.add(Service(host=host, port=80, state="new"))
        assert discovery.drop_outside(s, {"192.0.2.10"}) == 1
    assert states() == {"192.0.2.10:80": "new", "192.0.2.20:80": "new"}


@pytest.mark.parametrize("ranges", [[], [ScanRange("part", "127.0.0.1")]])
def test_no_range_or_a_cancelled_scan_removes_nothing(ranges):
    configure(ranges=ranges, ports=list(range(40000, 40300)), rate=50)
    with db.session() as s, s.begin():
        s.add(Service(host="192.0.2.10", port=80, state="new"))
        run_id = discovery.request_scan(s).id
    stop = threading.Event()
    stop.set()
    assert discovery.run_full(run_id, stop).status == ("cancelled" if ranges else "failed")
    assert states() == {"192.0.2.10:80": "new"}


def test_a_finished_scan_remembers_its_ranges(free_port):
    """The network map tells "nothing found" from "not scanned yet" with it."""
    configure(ranges=[ScanRange("one", "127.0.0.1")], ports=[free_port])
    with db.session() as s, s.begin():
        assert load_scanned(s) is None
        run_id = discovery.request_scan(s).id
    assert discovery.run_full(run_id).status == "done"
    configure(ranges=[ScanRange("more", "127.0.0.1-9")], ports=list(range(40000, 40300)), rate=50)
    stop = threading.Event()
    stop.set()
    with db.session() as s, s.begin():
        run_id = discovery.request_scan(s).id
    assert discovery.run_full(run_id, stop).status == "cancelled"
    with db.session() as s:
        assert [r.spec for r in load_scanned(s).ranges] == ["127.0.0.1"]


def test_recover_marks_left_over_runs_failed():
    with db.session() as s, s.begin():
        s.add(ScanRun(kind="full", status="running", trigger="manual", started_at=utcnow(), found=0))
    with db.session() as s, s.begin():
        assert discovery.recover(s) == 1
    with db.session() as s:
        assert s.scalars(select(ScanRun)).one().status == "failed"


def test_schedule(monkeypatch):
    monkeypatch.setenv("SCOUTKEEP_SCAN_INTERVAL", "3600")
    now = utcnow()
    assert worker.next_job(now, 3600) is None  # no range: nothing to do
    configure(ranges=[ScanRange("net", "192.0.2.0/30")])
    assert worker.next_job(now, 3600) is None  # the first scan is started by hand (time for exclusions)
    with db.session() as s, s.begin():
        first = discovery.request_scan(s).id
    assert worker.next_job(now, 3600) == first  # still queued
    with db.session() as s, s.begin():
        s.get(ScanRun, first).status = "done"
    assert worker.next_job(now + timedelta(minutes=30), 3600) is None
    assert worker.next_job(now + timedelta(minutes=61), 3600) not in (None, first)
    assert worker.next_job(now, 0) is not None  # a queued run still runs with the interval off


def test_old_history_is_trimmed(monkeypatch):
    monkeypatch.setattr(discovery, "KEEP_RUNS", 3)
    configure(ranges=[ScanRange("loop", "127.0.0.1")], ports=[1], rate=0)
    for _ in range(5):
        with db.session() as s, s.begin():
            run_id = discovery.request_scan(s).id
        discovery.run_full(run_id)
    with db.session() as s:
        assert s.scalar(select(func.count()).select_from(ScanRun)) == 3


def test_scan_settings_round_trip():
    configure(ranges=[ScanRange("a", "192.0.2.0/24")], ports=[80], concurrency=8)
    with db.session() as s:
        cfg = load_scan(s)
    assert (cfg.ranges[0].spec, cfg.ports, cfg.concurrency, cfg.rate) == ("192.0.2.0/24", [80], 8, 200)


def test_a_failure_while_storing_marks_the_run_failed(http_server, monkeypatch):
    port = http_server({"/": (200, {}, b"<title>x</title>")})
    configure(ranges=[ScanRange("loop", "127.0.0.1")], ports=[port], rate=0)
    with db.session() as s, s.begin():
        run_id = discovery.request_scan(s).id

    def boom(*a, **kw):
        raise RuntimeError("database went away")

    monkeypatch.setattr(discovery, "record", boom)
    run = discovery.run_full(run_id)
    assert run.status == "failed" and "database went away" in run.error
    with db.session() as s:
        assert discovery.active_run(s) is None


def test_cancel_and_start_do_not_overwrite_each_other():
    configure(ranges=[ScanRange("loop", "127.0.0.1")], ports=[1], rate=0)
    with db.session() as s, s.begin():
        run_id = discovery.request_scan(s).id
        discovery.cancel_scan(s)  # cancelled while still queued
    run = discovery.run_full(run_id)  # the worker picks it up a moment too late
    assert run.status == "cancelled" and run.done == 0


def test_open_suggestions_not_seen_for_a_week_go_away():
    now = utcnow()
    old, recent = now - timedelta(days=8), now - timedelta(days=6)
    with db.session() as s, s.begin():
        for port, state, seen in [
            (1, "new", old),
            (2, "new", recent),
            (3, "later", old),
            (4, "ignored", old),
            (5, "accepted", old),
            (6, "new", old),  # answers again in this scan
        ]:
            s.add(Service(host="192.0.2.10", port=port, state=state, last_seen=seen))
        run = discovery.request_scan(s)
        run_id = run.id
    cfg = ScanSettings(ranges=[ScanRange("net", "192.0.2.0/24")])
    configure(ranges=cfg.ranges)
    hosts = {"192.0.2.10"}

    def finish(result: ScanResult) -> None:
        discovery._set(run_id, status="running")  # as run_full leaves it before the scan
        discovery._finish(run_id, result, None, hosts, cfg)

    # a cancelled scan says nothing about what is gone, one miss after a long time without scans little
    finish(ScanResult(cancelled=True))
    with db.session() as s:
        assert set(s.scalars(select(Service.port))) == {1, 2, 3, 4, 5, 6}
    finish(ScanResult(findings=[web("192.0.2.10", 6)]))
    with db.session() as s, s.begin():
        assert set(s.scalars(select(Service.port))) == {1, 2, 3, 4, 5, 6}
        run_id = discovery.request_scan(s).id
    finish(ScanResult(findings=[web("192.0.2.10", 6)]))
    with db.session() as s:
        assert set(s.scalars(select(Service.port))) == {2, 3, 4, 5, 6}


def test_status_check_does_not_write_to_a_tile_edited_meanwhile(monkeypatch):
    with db.session() as s, s.begin():
        cat = Category(name="Tools", position=1)
        s.add(Tile(id=1, name="Mine", url="http://192.0.2.20/", category=cat, position=1))

    async def edited(targets, timeout):
        from scoutkeep.scanner.core import TcpResult

        with db.session() as s, s.begin():
            s.get(Tile, 1).url = "http://192.0.2.21/"
        return [TcpResult(h, p, True, 1.0) for h, p in targets]

    monkeypatch.setattr(discovery, "check_many", edited)
    discovery.status_check()
    with db.session() as s:
        assert s.get(Tile, 1).online is None  # the answer came from the old address


def test_a_title_with_any_character_is_stored():
    with db.session() as s, s.begin():
        discovery.record(s, ScanResult(findings=[web("192.0.2.10", 80, "Home 🏠")]))
    with db.session() as s:
        assert s.scalars(select(Service)).one().title == "Home 🏠"
