"""The scanner: addresses and ports in, findings out. Knows nothing about the database.

1. TCP connect to every address:port (no root, no NET_RAW, works with hosts that block ping), with
   limited parallelism, a rate limit and a timeout per connection.
2. For every open port: HTTP(S) page, title, Server header, favicon (self-signed certificates are
   accepted, only reading). Redirects are followed on the same host only.
3. Fingerprints: passive rules on what was loaded anyway, then probes for what is still unknown:
   one request at a time per host, PROBE_GAP apart, so an IDS or CrowdSec ("http-probing": more
   than 10 different paths answered with 404 within a short time) has no reason to block us.
"""

from __future__ import annotations

import asyncio
import base64
import codecs
import contextlib
import errno
import html
import logging
import re
import ssl
import time
from collections.abc import Awaitable, Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from ipaddress import IPv4Address
from urllib.parse import urljoin, urlsplit

import httpx

from .fingerprints import Fingerprint, Rule, match_passive

log = logging.getLogger(__name__)

# Ports where HTTPS is tried before HTTP.
HTTPS_FIRST = {443, 5001, 8006, 8007, 8443, 9090, 9443}
BODY_LIMIT = 256 * 1024
FAVICON_LIMIT = 60_000  # fits a MySQL BLOB
MAX_REDIRECTS = 3
HTTP_CONCURRENCY = 16
# Seconds at most for one open port: the start page (with redirects), the favicon and the probes each
# get their own deadline, so a device that hangs on probes keeps its title and favicon.
HTTP_DEADLINE = 20.0
FAVICON_DEADLINE = 10.0
PROBE_DEADLINE = 10.0  # one probe request; a service that hangs on one is not probed further
# Probe requests to one host: the first PROBE_BURST PROBE_GAP apart, then PROBE_GAP_SLOW apart. CrowdSec
# "http-probing" is a leaky bucket (capacity 10, one out every 10 s, distinct paths with 404/403/400):
# a burst of 4 plus one request per 10 s afterwards never fills it, however many probe rules exist.
PROBE_GAP = 2.0
PROBE_BURST = 4
PROBE_GAP_SLOW = 10.0
MAX_CONCURRENCY = 256  # stays well below the usual limit of 1024 open files
USER_AGENT = "ScoutKeep (service discovery; self-hosted)"

TITLE = re.compile(r"<title[^>]*>(.*?)</title\s*>", re.IGNORECASE | re.DOTALL)
LINK = re.compile(rb"<link\b[^>]*>", re.IGNORECASE)
ATTR = re.compile(rb"""([a-zA-Z-]+)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))""")
CHARSET = re.compile(r"""charset\s*=\s*["']?([\w:.-]+)""", re.IGNORECASE)
META = re.compile(rb"<meta\b[^>]*>", re.IGNORECASE)


@dataclass
class TcpResult:
    host: str
    port: int
    open: bool
    latency_ms: float | None = None
    timed_out: bool = False


@dataclass
class HttpInfo:
    scheme: str
    url: str  # final URL after same-host redirects
    status: int
    title: str | None
    headers: dict[str, str]
    body: str
    redirect: str | None = None  # first Location, if the start page redirected
    favicon: bytes | None = None
    favicon_type: str | None = None


@dataclass
class Finding:
    host: str
    port: int
    latency_ms: float | None
    http: HttpInfo | None = None
    fingerprint: Fingerprint | None = None
    reason: str | None = None  # what matched, e.g. "title" or "path:/api/health"
    probed: bool = False  # the probes ran this time (to the end, or given up on a hanging service)
    probes_skipped: bool = False  # probed before and the page is the same: what was learned stays

    @property
    def scheme(self) -> str | None:
        return self.http.scheme if self.http else None


@dataclass
class ScanResult:
    findings: list[Finding] = field(default_factory=list)
    tried: int = 0
    slow: int = 0  # connections that ran into the timeout (filtered port or slow host)
    cancelled: bool = False
    seconds: float = 0.0


class RateLimiter:
    """At most `rate` acquisitions per second, evenly spaced."""

    def __init__(self, rate: float):
        self.interval = 1.0 / rate if rate > 0 else 0.0
        self.next = 0.0
        self.lock = asyncio.Lock()

    async def wait(self) -> None:
        if not self.interval:
            return
        async with self.lock:
            now = time.monotonic()
            delay = self.next - now
            self.next = max(now, self.next) + self.interval
        if delay > 0:
            await asyncio.sleep(delay)


async def tcp_check(host: str, port: int, timeout: float) -> TcpResult:
    start = time.monotonic()
    try:
        _reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout)
    except TimeoutError:
        return TcpResult(host, port, False, timed_out=True)
    except OSError as e:
        if e.errno in (errno.EMFILE, errno.ENFILE):
            raise  # out of file descriptors: the scan must fail, not report closed ports
        return TcpResult(host, port, False)
    latency = (time.monotonic() - start) * 1000
    writer.close()
    with contextlib.suppress(OSError, TimeoutError):
        await asyncio.wait_for(writer.wait_closed(), 1)
    return TcpResult(host, port, True, round(latency, 1))


def _attrs(tag: bytes) -> dict[str, str]:
    return {
        m.group(1).lower().decode(): (m.group(2) or m.group(3) or m.group(4) or b"").decode(
            "utf-8", "replace"
        )
        for m in ATTR.finditer(tag)
    }


def _charset(raw: bytes, content_type: str) -> str | None:
    """The declared character set: Content-Type first, then a <meta> at the start of the page."""
    if m := CHARSET.search(content_type):
        return m.group(1)
    for tag in META.findall(raw[:4096]):
        attrs = _attrs(tag)
        found = attrs.get("charset", "").strip()
        if not found and attrs.get("http-equiv", "").lower() == "content-type":
            m = CHARSET.search(attrs.get("content", ""))
            found = m.group(1) if m else ""
        if found:  # a page whose <meta> can be read byte by byte is not in UTF-16
            return "utf-8" if found.lower().startswith(("utf-16", "utf-32")) else found
    return None


def _decode(raw: bytes, content_type: str) -> str:
    """The page as text, the way browsers read it: ISO-8859-1 means Windows-1252, and a page that
    declares nothing and is not UTF-8 is Windows-1252, too."""
    declared = _charset(raw, content_type)
    try:
        enc = codecs.lookup(declared).name if declared else None
    except LookupError:
        enc = None
    if enc in ("iso8859-1", "ascii"):
        enc = "cp1252"
    if enc is None:
        try:  # not final: the page may be cut off at BODY_LIMIT in the middle of a character
            codecs.getincrementaldecoder("utf-8")().decode(raw)
            enc = "utf-8"
        except UnicodeDecodeError:
            enc = "cp1252"
    try:
        text = raw.decode(enc, errors="replace")
    except (LookupError, ValueError):  # a codec that is no character set, e.g. "hex"
        text = raw.decode("utf-8", errors="replace")
    # half a surrogate pair (possible with UTF-7) cannot be stored in any database
    return text.encode("utf-8", "replace").decode("utf-8")


def extract_title(page: str) -> str | None:
    m = TITLE.search(page)
    if not m:
        return None
    text = html.unescape(m.group(1))
    text = " ".join(text.split())
    return text[:255] or None


def icon_links(raw: bytes) -> list[str]:
    """hrefs of <link rel="icon" ...> in page order; "apple-touch-icon" last, "mask-icon" never."""
    found: list[tuple[int, str]] = []
    for tag in LINK.findall(raw):
        attrs = _attrs(tag)
        rel = attrs.get("rel", "").lower().split()
        href = attrs.get("href", "").strip()
        if not href or "icon" not in " ".join(rel) or "mask-icon" in rel:
            continue
        found.append((1 if "apple-touch-icon" in rel else 0, html.unescape(href)))
    return [href for _, href in sorted(found, key=lambda x: x[0])]


def sniff_image(data: bytes, declared: str = "") -> str | None:
    """Image type from the first bytes; None if it is not an image we show."""
    head = data[:256].lstrip()
    if data.startswith(b"\x00\x00\x01\x00"):
        return "image/x-icon"
    if data.startswith(b"\x89PNG"):
        return "image/png"
    if data.startswith(b"GIF8"):
        return "image/gif"
    if data.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "image/webp"
    if head.startswith(b"<svg") or (head.startswith(b"<?xml") and b"<svg" in data[:1024]):
        return "image/svg+xml"
    return None


def same_host(url: str, host: str) -> bool:
    return (urlsplit(url).hostname or "") == host


def _client(timeout: float) -> httpx.AsyncClient:
    # verify=False: self-signed certificates are the rule in a server network; we only read.
    # trust_env=False: never send scans through an HTTP proxy from the environment.
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    # old appliances (switches, iLO) still speak TLS 1.0 or 1.1 only
    ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
    ctx.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
    return httpx.AsyncClient(
        verify=ctx,
        trust_env=False,
        timeout=httpx.Timeout(timeout * 3, connect=timeout * 2),
        headers={"user-agent": USER_AGENT, "accept": "text/html,*/*;q=0.8"},
        follow_redirects=False,
    )


async def _get(client: httpx.AsyncClient, url: str, limit: int = BODY_LIMIT) -> tuple[httpx.Response, bytes]:
    async with client.stream("GET", url) as resp:
        chunks: list[bytes] = []
        size = 0
        async for chunk in resp.aiter_bytes():
            chunks.append(chunk)
            size += len(chunk)
            if size >= limit:
                break
        return resp, b"".join(chunks)[:limit]


async def fetch_http(client: httpx.AsyncClient, host: str, port: int) -> HttpInfo | None:
    order = ["https", "http"] if port in HTTPS_FIRST else ["http", "https"]
    fallback: tuple[str, httpx.Response, bytes] | None = None
    for scheme in order + [None]:
        if scheme is None:  # HTTPS did not answer either: keep the 400 over HTTP
            if fallback is None:
                return None
            scheme, resp, raw = fallback
        else:
            url = f"{scheme}://{host}:{port}/"
            try:
                resp, raw = await _get(client, url)
            except (httpx.HTTPError, ssl.SSLError, OSError) as e:
                log.debug("%s: %s", url, e)
                continue
            # A TLS port answers plain HTTP with 400 (nginx: "plain HTTP request was sent to HTTPS
            # port", Apache and Go with other texts): try HTTPS before taking the 400.
            if scheme == "http" and resp.status_code == 400 and "https" in order[order.index("http") :]:
                fallback = (scheme, resp, raw)
                continue
        first_redirect = None
        for _ in range(MAX_REDIRECTS):
            loc = resp.headers.get("location")
            if not (resp.is_redirect and loc):
                break
            target = urljoin(str(resp.url), loc)
            first_redirect = first_redirect or target
            if not same_host(target, host):
                break
            try:
                resp, raw = await _get(client, target)
            except (httpx.HTTPError, ssl.SSLError, OSError):
                break
        headers = {k.lower(): v for k, v in resp.headers.items()}
        page = _decode(raw, headers.get("content-type", ""))
        info = HttpInfo(
            scheme=scheme,
            url=str(resp.url),
            status=resp.status_code,
            title=extract_title(page),
            headers=headers,
            body=page,
            redirect=first_redirect,
        )
        with contextlib.suppress(TimeoutError):
            await asyncio.wait_for(fetch_favicon(client, info, raw, host), FAVICON_DEADLINE)
        return info
    return None


async def fetch_favicon(client: httpx.AsyncClient, info: HttpInfo, raw: bytes, host: str) -> None:
    candidates = [urljoin(info.url, href) for href in icon_links(raw)] + [urljoin(info.url, "/favicon.ico")]
    for url in candidates[:4]:
        data: bytes | None = None
        if url.startswith("data:image/") and ";base64," in url:
            try:
                data = base64.b64decode(url.split(",", 1)[1], validate=False)
            except ValueError:
                continue
        elif urlsplit(url).scheme in ("http", "https") and same_host(url, host):
            try:
                resp, data = await _get(client, url, FAVICON_LIMIT + 1)
            except (httpx.HTTPError, ssl.SSLError, OSError):
                continue
            if resp.status_code != 200:
                continue
        if not data or len(data) > FAVICON_LIMIT:
            continue
        kind = sniff_image(data)
        if kind:
            info.favicon, info.favicon_type = data, kind
            return


def probe_rules(fingerprints: list[Fingerprint], port: int) -> list[tuple[Fingerprint, Rule]]:
    """All probes, those of services that usually listen on this port first."""
    first = [fp for fp in fingerprints if fp.probe and port in fp.ports]
    rest = [fp for fp in fingerprints if fp.probe and port not in fp.ports]
    return [(fp, rule) for fp in first + rest for rule in fp.probe]


async def probe(
    client: httpx.AsyncClient,
    fingerprints: list[Fingerprint],
    base: str,
    port: int,
    pace: Callable[[], Awaitable[None]] | None = None,
    stop: asyncio.Event | None = None,
) -> tuple[tuple[Fingerprint, str] | None, bool]:
    """(hit, finished): finished is False only when stop was set before all probes were tried."""
    for fp, rule in probe_rules(fingerprints, port):
        if stop is not None and stop.is_set():
            return None, False
        if pace is not None:
            await pace()
            if stop is not None and stop.is_set():
                return None, False
        try:
            resp, raw = await asyncio.wait_for(_get(client, urljoin(base, rule.path)), PROBE_DEADLINE)
        except TimeoutError:
            log.info("%s: probe %s took longer than %s s, no more probes", base, rule.path, PROBE_DEADLINE)
            return None, True
        except (httpx.HTTPError, ssl.SSLError, OSError):
            continue
        headers = {k.lower(): v for k, v in resp.headers.items()}
        body = _decode(raw, headers.get("content-type", ""))
        if rule.matches(extract_title(body), headers, body, resp.status_code):
            return (fp, rule.reason()), True
    return None, True


async def analyse(
    client: httpx.AsyncClient,
    tcp: TcpResult,
    fingerprints: list[Fingerprint],
    deadline: float | None = None,
) -> Finding:
    """Start page, favicon and the passive rules; probes come later (see scan)."""
    deadline = deadline or HTTP_DEADLINE
    finding = Finding(tcp.host, tcp.port, tcp.latency_ms)
    try:
        info = await asyncio.wait_for(fetch_http(client, tcp.host, tcp.port), deadline)
    except TimeoutError:  # e.g. a device that drips its page byte by byte
        log.info("%s:%s: no complete page within %s s", tcp.host, tcp.port, deadline)
        return finding
    finding.http = info
    if info is None:
        return finding
    hit = match_passive(fingerprints, info.title, info.headers, info.body)
    if hit:
        finding.fingerprint, finding.reason = hit
    info.body = ""  # matched; do not keep up to 256 KiB per service until the scan ends
    return finding


def page_key(info: HttpInfo) -> tuple[str | None, str | None]:
    """What tells whether a page is still the one that was probed: title and Server header (as
    stored, at most 255 characters)."""
    return info.title, (info.headers.get("server") or "")[:255] or None


async def probe_all(
    client: httpx.AsyncClient,
    findings: list[Finding],
    fingerprints: list[Fingerprint],
    skip: Mapping[tuple[str, int], tuple[str | None, str | None] | None],
    limiter: RateLimiter,
    sem: asyncio.Semaphore,
    stop: asyncio.Event,
) -> None:
    """Probes for web services nothing recognised: hosts in parallel, one request at a time per host,
    paced (see PROBE_GAP). skip: (host, port) -> None (never probe: accepted or ignored) or the page_key
    of the last probing (probe again only if the page changed)."""
    todo: dict[str, list[Finding]] = {}
    for f in findings:
        if f.http is None or f.fingerprint is not None:
            continue
        key = (f.host, f.port)
        if key in skip and (skip[key] is None or skip[key] == page_key(f.http)):
            f.probes_skipped = True
            continue
        todo.setdefault(f.host, []).append(f)

    async def host(items: list[Finding]) -> None:
        last = time.monotonic()  # the start page and favicon were just loaded
        sent = 0

        async def pace() -> None:
            nonlocal last, sent
            delay = last + (PROBE_GAP if sent < PROBE_BURST else PROBE_GAP_SLOW) - time.monotonic()
            if delay > 0:  # a cancel or the worker stopping ends the wait at once
                with contextlib.suppress(TimeoutError):
                    await asyncio.wait_for(stop.wait(), delay)
            await limiter.wait()
            last, sent = time.monotonic(), sent + 1

        async with sem:
            for f in items:
                base = f"{f.http.scheme}://{f.host}:{f.port}/"
                try:
                    hit, f.probed = await probe(client, fingerprints, base, f.port, pace, stop)
                except Exception:  # one odd service must not end the scan
                    log.exception("probing %s failed", base)
                    continue
                if hit:
                    f.fingerprint, f.reason = hit

    await asyncio.gather(*(host(items) for items in todo.values()))


async def scan(
    hosts: Iterable[IPv4Address | str],
    ports: Iterable[int],
    fingerprints: list[Fingerprint],
    *,
    concurrency: int = 64,
    rate: float = 200,
    timeout: float = 1.0,
    progress: Callable[[int, int, int], None] | None = None,
    cancelled: Callable[[], bool] | None = None,
    progress_every: float = 1.0,
    skip_probes: Mapping[tuple[str, int], tuple[str | None, str | None] | None] | None = None,
) -> ScanResult:
    """Scan all hosts x ports. progress(done, total, found) and cancelled() are called from the event
    loop about every progress_every seconds; keep them quick (or they run in a thread, see worker).
    skip_probes: see probe_all."""
    started = time.monotonic()
    host_list = [str(h) for h in hosts]
    port_list = sorted(set(ports))
    total = len(host_list) * len(port_list)
    pairs: Iterator[tuple[str, int]] = ((h, p) for h in host_list for p in port_list)
    result = ScanResult()
    open_ports: list[TcpResult] = []
    limiter = RateLimiter(rate)
    stop = asyncio.Event()

    async def tcp_worker() -> None:
        for host, port in pairs:
            if stop.is_set():
                return
            await limiter.wait()
            if stop.is_set():
                return
            r = await tcp_check(host, port, timeout)
            result.tried += 1
            result.slow += r.timed_out
            if r.open:
                open_ports.append(r)

    async def reporter() -> None:
        while True:
            await asyncio.sleep(progress_every)
            try:  # one failed database round trip must not end cancelling or progress for good
                if cancelled and await asyncio.to_thread(cancelled):
                    result.cancelled = True
                    stop.set()
                    return
                if progress:
                    await asyncio.to_thread(progress, result.tried, total, len(open_ports))
            except Exception:
                log.exception("progress update failed")

    rep = asyncio.create_task(reporter())
    try:
        workers = max(1, min(concurrency, MAX_CONCURRENCY, total or 1))
        await asyncio.gather(*(tcp_worker() for _ in range(workers)))
        if not result.cancelled and open_ports:
            sem = asyncio.Semaphore(HTTP_CONCURRENCY)
            async with _client(timeout) as client:

                async def one(t: TcpResult) -> Finding:
                    async with sem:
                        if stop.is_set():
                            return Finding(t.host, t.port, t.latency_ms)
                        await limiter.wait()
                        try:
                            # the start page may take two attempts (HTTP and HTTPS) with slow timeouts
                            return await analyse(
                                client, t, fingerprints, deadline=max(HTTP_DEADLINE, timeout * 8)
                            )
                        except Exception:  # one odd service must not end the scan
                            log.exception("analysing %s:%s failed", t.host, t.port)
                            return Finding(t.host, t.port, t.latency_ms)

                result.findings = list(await asyncio.gather(*(one(t) for t in open_ports)))
                if not stop.is_set():
                    await probe_all(
                        client, result.findings, fingerprints, skip_probes or {}, limiter, sem, stop
                    )
        else:
            result.findings = [Finding(t.host, t.port, t.latency_ms) for t in open_ports]
    finally:
        rep.cancel()
    if result.cancelled:
        result.findings = []  # a part of a scan says nothing about what is gone
    if progress and not result.cancelled:
        progress(result.tried, total, len(open_ports))
    result.findings.sort(key=lambda f: (host_key(f.host), f.port))
    result.seconds = round(time.monotonic() - started, 2)
    return result


def host_key(host: str) -> tuple[int, int, str]:
    """Sort addresses numerically, names after them."""
    try:
        return (0, int(IPv4Address(host)), "")
    except ValueError:
        return (1, 0, host)


async def check_many(
    targets: Iterable[tuple[str, int]], timeout: float, concurrency: int = 32
) -> list[TcpResult]:
    """The quick status check of known services: TCP connect only."""
    sem = asyncio.Semaphore(concurrency)

    async def one(host: str, port: int) -> TcpResult:
        async with sem:
            return await tcp_check(host, port, timeout)

    return list(await asyncio.gather(*(one(h, p) for h, p in targets)))
