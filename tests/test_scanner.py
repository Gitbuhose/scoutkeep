"""The scanner against small servers on 127.0.0.1 (no network needed)."""

from __future__ import annotations

import asyncio
import gzip
import json
import ssl
import time
import tracemalloc
import zlib

import pytest

from scoutkeep.scanner import cli
from scoutkeep.scanner import fingerprints as fpmod
from scoutkeep.scanner.core import (
    BODY_LIMIT,
    MAX_TAG,
    RateLimiter,
    _decode,
    _tags,
    _Unpacker,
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


# --- pages that are built to cost time or memory ------------------------------------------------


# Every device in the network can answer with such a page, and the worker reads all pages in one
# thread: with the expressions of 0.1.0 the first of these took minutes, the heartbeat stood still.
def link(inside: bytes, size: int) -> bytes:
    """One <link> tag of `size` bytes, filled with `inside` again and again."""
    return b"<link " + (inside * (size // len(inside)))[: size - 7] + b">"


HOSTILE = {
    "a link of one long name, larger than any tag is read": link(b"a", BODY_LIMIT),
    "a link of one long name": link(b"a", MAX_TAG - 1),
    "a link of names without values": link(b"a ", MAX_TAG - 1),
    "a link of open quotes": link(b'a="', MAX_TAG - 1),
    "a link of spaces": link(b" ", MAX_TAG - 1),
    "two links of long names": link(b"a", MAX_TAG - 1) * 2,
    "links that never end": b"<link " * (BODY_LIMIT // 6),
    "links that end with the page": b"<link " * (BODY_LIMIT // 6 - 1) + b">",
    "titles that never end": b"<title>" * (BODY_LIMIT // 7),
    "titles without a bracket": b"<title " * (BODY_LIMIT // 7),
    "end of the title without a bracket": b"<title>x" + b"</title " * (BODY_LIMIT // 8 - 1),
    "a title of entities": b"<title>" + b"&amp" * (BODY_LIMIT // 4 - 4) + b"</title>",
    "meta tags without end": b"<meta " * (BODY_LIMIT // 6),
    # Python has codecs under names no browser knows as a character set; this one is slow
    "a page that says it is punycode": b"<meta charset=punycode>-" + b"1" * (BODY_LIMIT - 24),
}


@pytest.mark.parametrize("shape", HOSTILE)
def test_a_page_built_to_cost_time_is_read_in_the_time_of_any_page(shape):
    raw = HOSTILE[shape]
    assert len(raw) <= BODY_LIMIT  # so a real page can look like this
    start = time.perf_counter()
    icon_links(raw)
    text = _decode(raw, "text/html")
    extract_title(text)
    fpmod.match_passive(FPS, None, {}, text)
    assert time.perf_counter() - start < 2  # measured: below 0.1 s


def test_tags_are_found_as_before():
    assert list(_tags(b'<LINK a=1><linked b=2><link\nc="3>4"><link', b"link")) == [
        b"<LINK a=1>",
        b'<link\nc="3>',
    ]
    assert list(_tags(b"<link/><link>", b"link")) == [b"<link/>", b"<link>"]
    assert list(_tags(b"no tags here", b"link")) == []
    # an icon inside the page (a data: address) may be large; what is larger than any icon is left out
    icon = b'<link rel="icon" href="data:image/png;base64,' + b"A" * 80_000 + b'">'
    assert icon_links(b"<head>" + icon + b"</head>") == ["data:image/png;base64," + "A" * 80_000]
    huge = b'<link rel="icon" href="' + b"A" * MAX_TAG + b'">'
    assert icon_links(huge + b'<link rel="icon" href="/real.png">') == ["/real.png"]
    # names that only end like an attribute do not count
    assert icon_links(b'<link data-rel="icon" data-href="/no.png" rel="icon" href="/yes.png">') == [
        "/yes.png"
    ]
    assert extract_title("<title>a</title><title>b</title>") == "a"
    assert extract_title("<titles>a</titles><title>b</title >") == "b"
    assert extract_title("<title>never closed") is None
    # a character number with thousands of digits is none (Python refuses to read it)
    endless = "&#" + "9" * 5000 + ";"
    assert extract_title(f"<title>{endless}</title>") == "\ufffd"  # of what is looked at of a title
    assert icon_links(f'<link rel="icon" href="{endless}"><link rel="icon" href="/ok.png">'.encode()) == [
        "/ok.png"
    ]


def test_character_sets_browsers_know_under_other_names():
    raw = "<title>設定①</title>".encode("cp932")
    assert extract_title(_decode(raw, "text/html; charset=Windows-31J")) == "設定①"
    assert _decode("ราคา".encode("cp874"), "text/html; charset=windows-874") == "ราคา"
    raw = "<title>한글</title>".encode("cp949")
    assert extract_title(_decode(raw, "text/html; charset=cp949")) == "한글"


@pytest.mark.parametrize("charset", ["punycode", "hex", "idna", "rot13", "unicode_escape", "undefined"])
def test_only_character_sets_are_taken_from_the_page(charset):
    raw = "<title>Grüße</title>".encode()
    assert _decode(raw, f"text/html; charset={charset}") == "<title>Grüße</title>"
    assert _decode(b"<meta charset=" + charset.encode() + b">" + raw, "text/html").endswith("Grüße</title>")


def packed_page(method: str) -> tuple[bytes, dict[str, str]]:
    """A page of 64 MiB that is 64 kB on the wire. "raw": deflate without the zlib header around it,
    which old servers and devices send under the name deflate."""
    body = page("Grafana") + b" " * (64 * 1024 * 1024)
    if method == "gzip":
        packed = gzip.compress(body, 6)
    else:
        pack = zlib.compressobj(6, zlib.DEFLATED, -15 if method == "raw" else 15)
        packed = pack.compress(body) + pack.flush()
    assert len(packed) < 100_000
    return packed, {"content-encoding": "gzip" if method == "gzip" else "deflate"}


@pytest.mark.parametrize("method", ["gzip", "deflate", "raw"])
def test_a_packed_page_is_unpacked_only_up_to_the_limit(http_server, method):
    packed, headers = packed_page(method)
    port = http_server({"/": (200, headers, packed)})
    tracemalloc.start()
    try:
        f = run(["127.0.0.1"], [port], FPS, rate=0).findings[0]
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert (f.http.title, f.fingerprint.id) == ("Grafana", "grafana")
    assert peak < 16 * 1024 * 1024  # 0.1.0 unpacked all of it: 64 MiB and more


def test_what_follows_a_packed_page_is_not_read(http_server):
    """Bytes after the end of the packed data are no page; reading them would go on for megabytes."""
    packed = gzip.compress(page("Grafana")) + b"\0" * (8 * 1024 * 1024)
    port = http_server({"/": (200, {"content-encoding": "gzip"}, packed)})
    tracemalloc.start()
    try:
        f = run(["127.0.0.1"], [port], FPS, rate=0).findings[0]
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert f.http.title == "Grafana" and peak < 4 * 1024 * 1024


@pytest.mark.parametrize("first", [1, 2, 5])
@pytest.mark.parametrize("wbits", [15, -15])
def test_deflate_with_and_without_header_whatever_the_first_piece(first, wbits):
    pack = zlib.compressobj(6, zlib.DEFLATED, wbits)
    packed = pack.compress(page("Old box") * 50) + pack.flush()
    unpack = _Unpacker("deflate")
    out = unpack.feed(packed[:first], 10**6) + unpack.feed(packed[first:], 10**6)
    assert out == page("Old box") * 50 and unpack.done
    assert _Unpacker("deflate").feed(packed, 100) == (page("Old box") * 50)[:100]  # never more than asked


def test_addresses_that_are_none_do_not_lose_the_page(http_server):
    bad = '<link rel="icon" href="//[x/i.png"><link rel="icon" href="/a\x01b.png">'
    bad += '<link rel="icon" href="/' + "a" * 70_000 + '"><link rel="icon" href="/ok.png">'
    port = http_server({"/": (200, {}, page("Grafana", bad)), "/ok.png": (200, {}, PNG)})
    f = run(["127.0.0.1"], [port], FPS, rate=0).findings[0]
    assert (f.http.title, f.http.favicon) == ("Grafana", PNG)
    # and a redirect to nowhere: the page that sent it stays
    port = http_server({"/": (302, {"location": "//[x/"}, page("Moved"))})
    f = run(["127.0.0.1"], [port], FPS, rate=0).findings[0]
    assert (f.http.status, f.http.title) == (302, "Moved")


def test_a_page_that_is_not_packed_as_it_says_is_still_a_finding(http_server):
    port = http_server(
        {
            "/": (200, {"content-encoding": "gzip"}, page("Plain after all")),
            "/favicon.ico": (200, {"content-encoding": "gzip"}, gzip.compress(PNG)),
        }
    )
    f = run(["127.0.0.1"], [port], FPS, rate=0).findings[0]
    assert f.http.status == 200 and f.http.title is None
    assert (f.http.favicon, f.http.favicon_type) == (PNG, "image/png")


def test_probes_stay_on_the_service(http_server):
    """The path of a probe is put behind the address as it is, never read as another address."""
    log: list = []
    # (the test server makes one slash of two, so the request is listed with one)
    port = http_server({"/": (200, {}, page("Login")), "/other.example.com/x": (200, {}, b"found")}, log=log)
    rule = fpmod.Rule(body=fpmod._rx("found", "test"))
    rule.path, rule.status = "//other.example.com/x", 200  # parse() refuses such a path
    fp = fpmod.Fingerprint(id="odd", name="Odd", probe=[rule])
    f = run(["127.0.0.1"], [port], [fp], rate=0).findings[0]
    assert [path for _, path in log] == ["/", "/favicon.ico", "/other.example.com/x"]
    assert f.fingerprint.id == "odd"
