"""The scanner against small servers on 127.0.0.1 (no network needed)."""

from __future__ import annotations

import asyncio
import json
import ssl
import time

import pytest

from scoutkeep.scanner import cli
from scoutkeep.scanner import fingerprints as fpmod
from scoutkeep.scanner.core import (
    RateLimiter,
    _decode,
    extract_title,
    icon_links,
    scan,
    sniff_image,
    tcp_check,
)

FPS = fpmod.load(fpmod.SHIPPED)
PNG = b"\x89PNG\r\n\x1a\n" + b"\0" * 16


def page(title: str, extra: str = "") -> bytes:
    return f"<html><head><title>{title}</title>{extra}</head><body>hi</body></html>".encode()


def run(*args, **kw):
    return asyncio.run(scan(*args, **kw))


def test_title_icon_links_and_sniffing():
    assert extract_title("<TITLE lang=x>\n  Caf&eacute;  &amp; Co\n</title>") == "Café & Co"
    assert extract_title("<html>no title</html>") is None
    raw = (
        b'<link rel="mask-icon" href="/mask.svg"><link rel="apple-touch-icon" href="/apple.png">'
        b"<link href='/fav.ico' rel='shortcut icon'><link rel=stylesheet href=/x.css>"
    )
    assert icon_links(raw) == ["/fav.ico", "/apple.png"]
    assert sniff_image(PNG) == "image/png"
    assert sniff_image(b"\0\0\1\0rest") == "image/x-icon"
    assert sniff_image(b'<?xml version="1.0"?>\n<svg xmlns="..."/>') == "image/svg+xml"
    assert sniff_image(b"<html>not found</html>") is None


def test_tcp_check_open_and_closed(http_server, free_port):
    port = http_server({"/": (200, {}, b"ok")})
    assert asyncio.run(tcp_check("127.0.0.1", port, 1)).open
    closed = asyncio.run(tcp_check("127.0.0.1", free_port, 1))
    assert not closed.open and not closed.timed_out


def test_scan_finds_web_service_with_title_favicon_and_fingerprint(http_server, free_port):
    port = http_server(
        {
            "/": (200, {"server": "test/1.0"}, page("Grafana", '<link rel="icon" href="/f.png">')),
            "/f.png": (200, {}, PNG),
        }
    )
    result = run(["127.0.0.1"], [port, free_port], FPS, rate=0)
    assert result.tried == 2 and len(result.findings) == 1
    f = result.findings[0]
    assert (f.port, f.scheme, f.http.status, f.http.title) == (port, "http", 200, "Grafana")
    assert f.http.headers["server"] == "test/1.0"
    assert (f.http.favicon, f.http.favicon_type) == (PNG, "image/png")
    assert (f.fingerprint.id, f.reason) == ("grafana", "title")


def test_unknown_service_and_favicon_fallback(http_server):
    port = http_server({"/": (200, {}, page("Index of /")), "/favicon.ico": (200, {}, b"\0\0\1\0icon")})
    f = run(["127.0.0.1"], [port], FPS, rate=0).findings[0]
    assert f.fingerprint is None and f.http.title == "Index of /"
    assert f.http.favicon_type == "image/x-icon"


def test_redirect_on_same_host_is_followed(http_server):
    port = http_server({"/": (302, {"location": "/login"}, b""), "/login": (200, {}, page("Uptime Kuma"))})
    f = run(["127.0.0.1"], [port], FPS, rate=0).findings[0]
    assert f.http.redirect == f"http://127.0.0.1:{port}/login"
    assert f.http.title == "Uptime Kuma" and f.fingerprint.id == "uptime-kuma"


def test_redirect_to_another_host_is_not_followed(http_server):
    port = http_server({"/": (302, {"location": "https://sso.example.com/"}, b"")})
    f = run(["127.0.0.1"], [port], FPS, rate=0).findings[0]
    assert f.http.status == 302 and f.http.redirect == "https://sso.example.com/"


def test_probe_when_nothing_matched_passively(http_server):
    port = http_server({"/": (200, {}, page("Login")), "/api/health": (200, {}, b'{"database": "ok"}')})
    f = run(["127.0.0.1"], [port], FPS, rate=0).findings[0]
    assert (f.fingerprint.id, f.reason) == ("grafana", "path:/api/health")


def test_https_with_self_signed_certificate(http_server, tls_context):
    port = http_server({"/": (200, {}, page("Portainer"))}, tls=tls_context)
    f = run(["127.0.0.1"], [port], FPS, rate=0).findings[0]
    assert f.scheme == "https" and f.fingerprint.id == "portainer"


def test_open_port_that_does_not_speak_http(tcp_only_server):
    f = run(["127.0.0.1"], [tcp_only_server], FPS, rate=0, timeout=0.5).findings[0]
    assert f.http is None and f.scheme is None


def test_progress_and_cancel(http_server):
    port = http_server({"/": (200, {}, page("x"))})
    calls = []
    result = run(
        ["127.0.0.1"] * 1,
        list(range(port, port + 1)),
        FPS,
        rate=0,
        progress=lambda d, t, f: calls.append((d, t, f)),
    )
    assert calls[-1] == (1, 1, 1) and not result.cancelled
    # a slow scan (rate limit), cancelled at the first progress tick
    result = run(
        ["127.0.0.1"], range(40000, 40200), FPS, rate=20, cancelled=lambda: True, progress_every=0.05
    )
    assert result.cancelled and result.tried < 20 and result.findings == []


def test_rate_limiter_spaces_connections():
    async def go():
        lim = RateLimiter(50)
        start = time.monotonic()
        for _ in range(11):
            await lim.wait()
        return time.monotonic() - start

    assert 0.18 < asyncio.run(go()) < 0.6  # 10 intervals of 20 ms


def test_cli_json(http_server, free_port, capsys):
    port = http_server({"/": (200, {}, page("Jellyfin"))})
    assert cli.main(["127.0.0.1", "--ports", f"{port},{free_port}", "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["tried"] == 2
    assert [(r["address"], r["fingerprint"]) for r in out["found"]] == [(f"127.0.0.1:{port}", "jellyfin")]
    assert cli.main(["192.0.2.0/8"]) == 2


def test_progress_errors_do_not_stop_cancelling():
    calls = []

    def progress(*_):
        raise RuntimeError("database locked")

    def cancelled():
        calls.append(1)
        return len(calls) > 2

    result = run(
        ["127.0.0.1"],
        range(40000, 40200),
        FPS,
        rate=20,
        progress=progress,
        cancelled=cancelled,
        progress_every=0.05,
    )
    assert result.cancelled


def test_https_service_on_an_unusual_port_answering_400_over_http(http_server, tls_context, monkeypatch):
    """Apache and Go answer plain HTTP on a TLS port with 400 and their own text: try HTTPS too."""
    import scoutkeep.scanner.core as core

    port = http_server({"/": (200, {}, page("Portainer"))}, tls=tls_context)
    real_get = core._get

    async def fake_get(client, url, limit=core.BODY_LIMIT):
        if url.startswith("http://"):
            import httpx

            return httpx.Response(
                400, request=httpx.Request("GET", url)
            ), b"Client sent an HTTP request to an HTTPS server."
        return await real_get(client, url, limit)

    monkeypatch.setattr(core, "_get", fake_get)
    f = run(["127.0.0.1"], [port], FPS, rate=0).findings[0]
    assert f.scheme == "https" and f.http.status == 200


def test_slow_dripping_service_does_not_hold_the_scan(monkeypatch, http_server):
    import scoutkeep.scanner.core as core

    monkeypatch.setattr(core, "HTTP_DEADLINE", 0.3)

    async def slow(*a, **kw):
        await asyncio.sleep(5)

    monkeypatch.setattr(core, "fetch_http", slow)
    port = http_server({"/": (200, {}, b"x")})
    start = time.monotonic()
    result = run(["127.0.0.1"], [port], FPS, rate=0, timeout=0.03)
    assert time.monotonic() - start < 2 and result.findings[0].http is None


def probe_fp(fid: str, path: str, ports=()) -> fpmod.Fingerprint:
    return fpmod.parse({"id": fid, "name": fid, "ports": list(ports), "probe": [{"path": path}]})


def test_hanging_probes_keep_the_page(monkeypatch, http_server):
    import scoutkeep.scanner.core as core

    monkeypatch.setattr(core, "PROBE_DEADLINE", 0.3)
    monkeypatch.setattr(core, "PROBE_GAP", 0)
    real = core._get

    async def get(client, url, limit=core.BODY_LIMIT):
        if url.endswith("/a"):
            await asyncio.sleep(5)
        return await real(client, url, limit)

    monkeypatch.setattr(core, "_get", get)
    log: list = []
    port = http_server({"/": (200, {}, page("Login"))}, log=log)
    start = time.monotonic()
    f = run(["127.0.0.1"], [port], [probe_fp("a", "/a"), probe_fp("b", "/b")], rate=0).findings[0]
    assert time.monotonic() - start < 2
    assert f.http.title == "Login" and f.fingerprint is None
    assert f.probed and "/b" not in [p for _, p in log]  # given up on this service until next week


def test_probes_to_one_host_are_spaced(monkeypatch, http_server):
    import scoutkeep.scanner.core as core

    monkeypatch.setattr(core, "PROBE_GAP", 0.2)
    monkeypatch.setattr(core, "PROBE_GAP_SLOW", 0.2)
    log: list = []
    port = http_server({"/": (200, {}, page("Login"))}, log=log)
    port2 = http_server({"/": (200, {}, page("Login"))}, log=log)
    fps = [probe_fp(f"p{i}", f"/probe{i}") for i in range(3)]
    found = run(["127.0.0.1"], [port, port2], fps, rate=0).findings
    times = sorted(t for t, path in log if path.startswith("/probe"))
    assert len(times) == 6  # 3 probes on each of the two ports of the same host
    assert all(b - a >= 0.18 for a, b in zip(times, times[1:], strict=False))
    assert all(f.probed and f.fingerprint is None for f in found)


def test_an_unknown_service_gets_the_shipped_probes_spaced(monkeypatch, http_server):
    import scoutkeep.scanner.core as core

    monkeypatch.setattr(core, "PROBE_GAP", 0.05)
    monkeypatch.setattr(core, "PROBE_GAP_SLOW", 0.05)
    log: list = []
    port = http_server({"/": (200, {}, page("Index of /"))}, log=log)
    run(["127.0.0.1"], [port], FPS, rate=0)
    paths = [p for _, p in log]
    rules = sum(len(fp.probe) for fp in FPS)
    assert paths[:2] == ["/", "/favicon.ico"] and len(paths) == 2 + rules
    times = [t for t, p in log[2:]]
    assert all(b - a >= 0.04 for a, b in zip(times, times[1:], strict=False))


def test_probes_never_fill_the_crowdsec_bucket(monkeypatch, http_server):
    """CrowdSec http-probing, time scaled by 1/100: leaky bucket, capacity 10, one out every 0.1 s,
    distinct paths answered with 404/403/400. 14 probe rules on a service whose start page is a 404."""
    import scoutkeep.scanner.core as core

    monkeypatch.setattr(core, "PROBE_GAP", 0.02)
    monkeypatch.setattr(core, "PROBE_GAP_SLOW", 0.1)
    log: list = []
    port = http_server({}, log=log)  # everything 404, also / and /favicon.ico
    run(["127.0.0.1"], [port], [probe_fp(f"p{i:02}", f"/probe{i}") for i in range(14)], rate=0)
    assert len(log) == 16
    level, seen, top, prev = 0.0, set(), 0.0, log[0][0]
    for t, path in log:
        level = max(0.0, level - (t - prev) / 0.1)
        prev = t
        if path not in seen and path != "/favicon.ico":  # CrowdSec does not count static files
            seen.add(path)
            level += 1
            top = max(top, level)
    assert top <= 10


def test_cancel_does_not_wait_for_the_next_probe(monkeypatch, http_server):
    import scoutkeep.scanner.core as core

    monkeypatch.setattr(core, "PROBE_GAP", 30)
    log: list = []
    port = http_server({"/": (200, {}, page("Login"))}, log=log)
    start = time.monotonic()
    result = run(
        ["127.0.0.1"], [port], [probe_fp("a", "/a")], rate=0,
        cancelled=lambda: time.monotonic() - start > 0.5, progress_every=0.1,
    )  # fmt: skip
    assert result.cancelled and time.monotonic() - start < 2
    assert "/a" not in [p for _, p in log]


def test_probes_for_the_port_come_first(http_server):
    log: list = []
    routes = {"/": (200, {}, page("Login")), "/b": (200, {}, b"")}
    port = http_server(routes, log=log)
    f = run(["127.0.0.1"], [port], [probe_fp("a", "/a"), probe_fp("b", "/b", [port])], rate=0).findings[0]
    assert (f.fingerprint.id, f.reason) == ("b", "path:/b")
    assert [p for _, p in log if p in ("/a", "/b")] == ["/b"]


def test_known_pages_are_not_probed_again(http_server):
    log: list = []
    port = http_server({"/": (200, {"server": "x"}, page("Login"))}, log=log)
    key, fps = ("127.0.0.1", port), [probe_fp("a", "/a")]

    def probes(skip):
        log.clear()
        f = run(["127.0.0.1"], [port], fps, rate=0, skip_probes=skip).findings[0]
        return f, [p for _, p in log if p == "/a"]

    f, sent = probes({key: ("Login", "x")})  # probed before, page unchanged
    assert (f.probed, f.probes_skipped, sent) == (False, True, [])
    f, sent = probes({key: ("Login", "y")})  # the page changed: maybe another program now
    assert (f.probed, f.probes_skipped, sent) == (True, False, ["/a"])
    f, sent = probes({key: None})  # accepted or ignored: never
    assert (f.probed, f.probes_skipped, sent) == (False, True, [])


def test_out_of_file_descriptors_fails_the_scan(monkeypatch):
    import errno

    import pytest

    async def emfile(*a, **kw):
        raise OSError(errno.EMFILE, "Too many open files")

    monkeypatch.setattr(asyncio, "open_connection", emfile)
    with pytest.raises(OSError):
        run(["127.0.0.1"], [80], FPS, rate=0)


@pytest.mark.parametrize(
    ("content_type", "head", "encoding"),
    [
        ("text/html; charset=ISO-8859-1", "", "cp1252"),
        ('text/html; charset="iso-8859-15"', "", "iso-8859-15"),
        ("text/html", '<meta charset="iso-8859-1">', "cp1252"),
        ("text/html", '<meta http-equiv=Content-Type content="text/html; charset=windows-1252">', "cp1252"),
        ("text/html", "", "cp1252"),  # declares nothing
        ("text/html", "", "utf-8"),
        ("text/html; charset=nonsense", "", "utf-8"),
        ("text/html; charset=utf-16", "", "utf-16"),
        # not a declaration, and one that cannot be true
        ("text/html", '<meta name="description" content="charset=latin1"><meta charset="utf-8">', "utf-8"),
        ("text/html", '<meta charset="utf-16">', "utf-8"),
        # the header wins over the page
        ("text/html; charset=utf-8", '<meta charset="iso-8859-1">', "utf-8"),
    ],
)
def test_title_in_the_character_set_of_the_page(http_server, content_type, head, encoding):
    body = f"<html><head>{head}<title>Übersicht Gerät</title>".encode(encoding)
    port = http_server({"/": (200, {"content-type": content_type}, body)})
    f = run(["127.0.0.1"], [port], [], rate=0).findings[0]
    assert f.http.title == "Übersicht Gerät"


def test_a_page_cut_in_the_middle_of_a_character_stays_utf8():
    assert _decode("Gerät".encode()[:4], "text/html") == "Ger\ufffd"


@pytest.mark.parametrize("charset", ["hex", "idna", "utf-7"])
def test_odd_character_sets_give_text_a_database_can_store(charset):
    _decode(b"<title>+2AA- \xff</title>", f"text/html; charset={charset}").encode()


@pytest.mark.parametrize("version", ["TLSv1", "TLSv1_1"])
@pytest.mark.filterwarnings("ignore:ssl.TLSVersion:DeprecationWarning")
def test_devices_that_only_speak_old_tls_are_read(http_server, tls_context, version):
    tls_context.set_ciphers("DEFAULT:@SECLEVEL=0")
    tls_context.minimum_version = tls_context.maximum_version = ssl.TLSVersion[version]
    port = http_server({"/": (200, {}, page("Old switch"))}, tls=tls_context)
    f = run(["127.0.0.1"], [port], [], rate=0).findings[0]
    assert f.scheme == "https" and f.http.title == "Old switch"
