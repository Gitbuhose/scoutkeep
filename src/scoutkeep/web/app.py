"""The web UI. Reads and writes the database; it never scans (that is the worker's job).

Pages: dashboard (/), Newly discovered (/discovered), Scans (/scans), Settings (/settings),
login. Plain forms with redirects; htmx loads the accept form beside the cards and refreshes parts of a
page when the server-sent events stream (/events) says that something changed.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import hmac
import ipaddress
import json
import logging
import math
import re
import secrets
import time
from collections import Counter
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from urllib.parse import quote, urlsplit

import httpx
from fastapi import FastAPI, Form, Request, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from sqlalchemy import func, select
from sqlalchemy.exc import DBAPIError, IntegrityError, OperationalError
from sqlalchemy.orm import Session, selectinload
from sqlalchemy.orm.exc import StaleDataError
from starlette.concurrency import run_in_threadpool

from .. import __version__, auth, backup, db, discovery
from ..config import THEMES, get_settings
from ..models import AdminUser, Category, ScanRun, Service, Tile, WorkerHeartbeat, utcnow
from ..scanner import fingerprints as fpmod
from ..scanner.core import MAX_CONCURRENCY, host_key
from ..scanner.targets import SPEC_PATTERN, RangeError, clean_spec, expand, parse, parse_ports
from ..settings import Exclusion, ScanRange, load_scan, load_scanned, save_scan
from .fmt import Fmt, color, initials, now_local
from .guard import MAX_BODY, BodyLimit, HostCheck, SecurityHeaders, parse_hosts, parse_origins
from .i18n import pick_lang, translator

log = logging.getLogger(__name__)

HERE = Path(__file__).parent
templates = Jinja2Templates(directory=HERE / "templates")

# The worker beats every 15 s; after this long without a beat it counts as not running.
WORKER_STALE = timedelta(seconds=60)
STATES = ("new", "later", "ignored")
ICON_KINDS = ("lib", "favicon", "letter")
# The live stream of a page: what counts as a change differs, see state_token.
SCOPES = {"dashboard.html": "dashboard", "scans.html": "scans", "map.html": "map"}
SLUG = re.compile(r"^[a-z0-9][a-z0-9-]{0,99}$")
SAFE_IMAGE_HEADERS = {
    # An SVG opened directly must not run scripts; images in <img> never do.
    "content-security-policy": "default-src 'none'; style-src 'unsafe-inline'; sandbox",
    "x-content-type-options": "nosniff",
}
# Changes with the files, so a browser does not keep old styles with a new page after an update.
ASSET_FILES = ("scoutkeep.css", "leitstand.css", "scoutkeep.js", "logo.svg", "logo-leitstand.svg")
ASSETS = hashlib.sha256(b"".join((HERE / "static" / n).read_bytes() for n in ASSET_FILES)).hexdigest()[:12]
EVENTS_POLL = 2.0
EVENTS_KEEPALIVE = 15.0
# Open event streams at the same time, in all and from one address (people behind a reverse proxy
# that is not in SCOUTKEEP_TRUSTED_PROXIES count as one address). A browser beyond that is asked to
# come back after EVENTS_RETRY_FULL seconds and has no live refresh until a place is free.
MAX_STREAMS = 200
MAX_STREAMS_PER_CLIENT = 50
EVENTS_RETRY_FULL = 30


class EventStream(StreamingResponse):
    """An event stream that gives its place back when it ends, however it ends."""

    def __init__(self, *args, release, **kw):
        super().__init__(*args, **kw)
        self.release = release

    async def __call__(self, scope, receive, send) -> None:
        try:
            await super().__call__(scope, receive, send)
        finally:
            self.release()


class Redirect(Exception):
    def __init__(self, url: str):
        self.url = url


def worker_status(s: Session) -> dict:
    """In the session of the caller: a second connection per request can use up the pool."""
    row = s.scalars(select(WorkerHeartbeat).where(WorkerHeartbeat.name == "scanner")).first()
    if row is None:
        return {"running": False, "seen_at": None, "version": None}
    now = datetime.now(UTC).replace(tzinfo=None)
    return {"running": now - row.seen_at < WORKER_STALE, "seen_at": row.seen_at, "version": row.version}


# --- view models --------------------------------------------------------------------------------


def category_name(t, name: str | None) -> str:
    """Suggested categories of the shipped fingerprints are English; offer them translated."""
    return t(name) if name else t("Tools")


def tile_view(tile: Tile, cat_index: int, f: Fmt) -> dict:
    col, tint = color(cat_index)
    icon = None
    if tile.icon_kind == "lib" and tile.icon_ref and get_settings().icon_url:
        icon = f"/icons/lib/{tile.icon_ref}"
    elif tile.icon_kind == "favicon" and tile.service_id and tile.service and tile.service.favicon_type:
        icon = f"/icons/service/{tile.service_id}"
    if tile.online is True:
        status = f.t("awake")
    elif tile.online is False:
        status = f.t("asleep {ago}", ago=f.ago(tile.last_seen)) if tile.last_seen else f.t("not reachable")
    else:
        status = f.t("not checked yet")
    title = f"{tile.public_url} · {tile.url}" if tile.public_url else tile.url
    if tile.latency_ms is not None and tile.online:
        title += f" · {f.num(tile.latency_ms, 0)} ms"
    return {
        "id": tile.id,
        "name": tile.name,
        "url": tile.link,
        "search": f"{tile.public_url} {tile.url}" if tile.public_url else tile.url,
        "icon": icon,
        "initials": initials(tile.name),
        "color": col,
        "tint": tint,
        "online": tile.online,
        "status": status,
        "title": title,
        "reading": reading(tile, f),
        "address": tile.link.split("://", 1)[-1].rstrip("/"),
        "blip": blip(tile.id),
    }


def reading(tile: Tile, f: Fmt) -> str:
    """The status of a tile in the theme Leitstand: an instrument reading instead of awake/asleep."""
    if tile.online is True:
        return f"{f.num(tile.latency_ms, 0)} ms" if tile.latency_ms is not None else f.t("active")
    if tile.online is False:
        return f.t("lost {ago}", ago=f.ago(tile.last_seen)) if tile.last_seen else f.t("not reachable")
    return f.t("not checked yet")


def blip(number: int, rim: bool = False) -> str:
    """Where a dot sits on the radar, as CSS. It follows from the id (golden angle), so a dot keeps its
    place when others come and go; it says nothing about the network. rim: the ring of new contacts."""
    angle = math.radians(number * 137.5 % 360)
    radius = 45 if rim else 12 + number * 23 % 30
    return f"left: {50 + radius * math.cos(angle):.1f}%; top: {50 + radius * math.sin(angle):.1f}%"


def dashboard_data(s: Session, f: Fmt) -> dict:
    cats = list(
        s.scalars(
            select(Category)
            .options(selectinload(Category.tiles).selectinload(Tile.service))
            .order_by(Category.position, Category.id)
        )
    )
    views = []
    online = total = 0
    for i, cat in enumerate(cats):
        tiles = [tile_view(t, i, f) for t in cat.tiles]
        col, tint = color(i)
        views.append({"id": cat.id, "name": cat.name, "color": col, "tint": tint, "tiles": tiles})
        total += len(tiles)
        online += sum(1 for t in tiles if t["online"])
    return {"categories": views, "online": online, "total": total}


def new_services(s: Session) -> list[Service]:
    """Suggestions, without a start page that only redirects to another found service on the same host."""
    all_services = list(s.scalars(select(Service)))
    known = {(svc.host, svc.port) for svc in all_services}
    out = []
    for svc in all_services:
        if svc.redirect:
            u = urlsplit(svc.redirect)
            try:
                port = u.port or {"http": 80, "https": 443}.get(u.scheme)
            except ValueError:
                port = None
            if u.hostname == svc.host and port != svc.port and (svc.host, port) in known:
                continue
        out.append(svc)
    return out


def service_view(svc: Service, fps: dict[str, fpmod.Fingerprint], f: Fmt, index: int) -> dict:
    fp = fps.get(svc.fingerprint or "")
    known = fp is not None
    if known:
        name = fp.name
    elif svc.scheme:
        name = f.t("Web service on {address}", address=svc.address)
    else:
        name = f.t("Service on {address}", address=svc.address)
    reason = svc.match_reason or ""
    if not known:
        how = (
            f.t("ScoutKeep does not know this one yet. It read the title and favicon anyway.")
            if svc.scheme
            else f.t("The port is open, but it does not answer HTTP.")
        )
    elif reason == "title":
        how = f.t("Recognised by its fingerprint: the page title.")
    elif reason == "server":
        how = f.t("Recognised by its fingerprint: the server names itself.")
    elif reason == "body":
        how = f.t("Recognised by its fingerprint: the content of the page.")
    elif reason.startswith("path:"):
        how = f.t("Recognised by its fingerprint: {path} answers like it.", path=reason[5:])
    else:
        how = f.t("Recognised by its fingerprint: a header.")
    col = color(index)[0] if known else color(None)[0]
    return {
        "id": svc.id,
        "name": name,
        "known": known,
        "how": how,
        "address": svc.address,
        "url": svc.url,
        "title": svc.title,
        "server": svc.server,
        "seen": f.when(svc.last_seen),
        "state": svc.state,
        "initials": initials(fp.name) if fp else "?",
        "color": col,
        "favicon": f"/icons/service/{svc.id}" if svc.favicon_type else None,
        "icon_slug": fp.icon if fp else None,
        "card_icon": (
            f"/icons/lib/{fp.icon}"
            if fp and fp.icon and get_settings().icon_url
            else (f"/icons/service/{svc.id}" if svc.favicon_type else None)
        ),
        "category": category_name(f.t, fp.category if fp else None),
        "suggested_name": fp.name if fp else (svc.title or svc.address),
    }


def fingerprints() -> dict[str, fpmod.Fingerprint]:
    return fpmod.by_id(fpmod.load(fpmod.SHIPPED, get_settings().data_dir / "fingerprints"))


def scan_view(s: Session, f: Fmt) -> dict:
    cfg = load_scan(s)
    active = discovery.active_run(s)
    last = s.scalars(
        select(ScanRun)
        .where(ScanRun.kind == "full", ScanRun.status.in_(("done", "cancelled", "failed")))
        .order_by(ScanRun.id.desc())
    ).first()
    history = list(
        s.scalars(select(ScanRun).where(ScanRun.kind == "full").order_by(ScanRun.id.desc()).limit(10))
    )
    interval = get_settings().scan_interval
    nxt = None
    if cfg.ranges and interval > 0:
        start = discovery.last_scheduled_start(s)
        nxt = (start + timedelta(seconds=interval)) if start else None  # the first one is started by hand
    percent = 0
    if active and active.total:
        percent = min(100, round(active.done * 100 / active.total))
    return {
        "cfg": cfg,
        "spec_pattern": rf"\s*{SPEC_PATTERN}\s*",
        "active": active,
        "last": last,
        "history": history,
        "next": nxt,
        "percent": percent,
        "worker": worker_status(s),
        "addresses": sum(_count(r.spec) for r in cfg.ranges),
        "interval": interval,
        "status_interval": get_settings().status_interval,
    }


def _count(spec: str) -> int:
    try:
        return len(parse(spec))
    except RangeError:
        return 0


# --- network map --------------------------------------------------------------------------------


def _expanded(specs: list[str]) -> set[int]:
    """The addresses of all ranges as numbers; a stored range that is not valid counts as empty."""
    out: set[int] = set()
    for spec in specs:
        try:
            out.update(int(a) for a in expand([spec]))
        except RangeError:
            continue
    return out


def _ipv4(host: str) -> ipaddress.IPv4Address | None:
    try:
        return ipaddress.IPv4Address(host)
    except ValueError:
        return None


def map_data(s: Session, f: Fmt, wanted: str | None) -> dict:
    """The network map: one /24 as a grid of addresses and a card for every address with services.

    A square says only what ScoutKeep knows. "Nothing found" is for addresses the last finished scan
    really tried; everything else is "not scanned", so it does not look free."""
    cfg, before = load_scan(s), load_scanned(s)
    last = s.scalars(
        select(ScanRun).where(ScanRun.kind == "full", ScanRun.status == "done").order_by(ScanRun.id.desc())
    ).first()
    ranges = _expanded([r.spec for r in cfg.ranges])
    skipped: dict[int, str] = {}
    for e in cfg.exclusions:
        for n in _expanded([e.address]):
            skipped[n] = skipped.get(n) or e.note
    tried: set[int] = set()  # stays empty after scans of an older version, which did not store their ranges
    if before is not None:
        tried = _expanded([r.spec for r in before.ranges]) - _expanded([e.address for e in before.exclusions])

    # host -> its services; "tile" is what the dashboard shows, "service" a suggestion or a hidden one
    hosts: dict[str, list[dict]] = {}
    cats = s.scalars(
        select(Category)
        .options(selectinload(Category.tiles).selectinload(Tile.service))
        .order_by(Category.position, Category.id)
    )
    for i, cat in enumerate(cats):
        for tile in cat.tiles:
            host, port = discovery.tile_target(tile) or (urlsplit(tile.url).netloc, None)
            hosts.setdefault(host, []).append({"kind": "tile", "port": port, **tile_view(tile, i, f)})
    fps = fingerprints()
    found = [svc for svc in new_services(s) if svc.state in STATES]
    for i, svc in enumerate(found):
        view = service_view(svc, fps, f, i)
        if not view["known"]:  # the address is there already
            view["name"] = svc.title or (f.t("Web service") if svc.scheme else f.t("Service"))
        hosts.setdefault(svc.host, []).append({"kind": svc.state, "port": svc.port, **view})

    # The networks: those of the scan ranges, and those of services found elsewhere. A public address
    # outside the ranges (a tile for something on the internet) opens no network of its own.
    nets = {n >> 8 for n in ranges}
    for host in hosts:
        if (ip := _ipv4(host)) and not ip.is_global:
            nets.add(int(ip) >> 8)
    on_map: dict[int, dict] = {}
    elsewhere = []
    for host in sorted(hosts, key=host_key):
        entries = sorted(hosts[host], key=lambda e: (e["port"] or 0, e["name"].lower()))
        view = map_host(host, entries, f)
        ip = _ipv4(host)
        if ip and int(ip) >> 8 in nets:
            on_map[int(ip)] = view
        else:
            elsewhere.append(view)

    tabs = []
    for net in sorted(nets):
        base = str(ipaddress.IPv4Address(net << 8))
        count = sum(1 for n in on_map if n >> 8 == net)
        tabs.append({"net": net, "id": base, "spec": f"{base}/24", "hosts": count})
    chosen = next((x for x in tabs if x["id"] == wanted), None)
    if chosen is None:  # the first network where something was found, if possible one that is scanned
        scanned = {n >> 8 for n in ranges}
        chosen = min(tabs, key=lambda x: (not x["hosts"], x["net"] not in scanned), default=None)
    cells, counts, looked = [], {}, []
    if chosen:
        first = chosen["net"] << 8
        for n in range(first, first + 256):
            cell = map_cell(n, on_map.get(n), n in ranges, n in tried, skipped.get(n), f)
            cells.append(cell)
            counts[cell["state"]] = counts.get(cell["state"], 0) + 1
        for r in cfg.ranges:
            if any(n >> 8 == chosen["net"] for n in _expanded([r.spec])):
                looked.append(r.spec if r.name == r.spec else f"{r.spec} ({r.name})")
    return {
        "tabs": tabs,
        "chosen": chosen,
        "cells": cells,
        "counts": counts,
        "looked": looked,
        "hosts": [v for n, v in on_map.items() if chosen and n >> 8 == chosen["net"] and v["entries"]],
        "elsewhere": [v for v in elsewhere if v["entries"]],
        "last": last,
        "has_ranges": bool(cfg.ranges),
        "active": discovery.active_run(s),
        "new_count": sum(1 for svc in found if svc.state == "new"),
        "words": map_words(cells),
    }


def map_words(cells: list[dict]) -> str:
    """The squares without services for screen readers, neighbours together: 192.0.2.2-9: nothing found."""
    runs: list[list] = []
    for c in cells:
        if c["href"]:
            continue
        if runs and runs[-1][2] == c["text"] and runs[-1][1]["last"] == c["last"] - 1:
            runs[-1][1] = c
        else:
            runs.append([c, c, c["text"]])
    return "; ".join(
        a["address"] + (f"-{b['last']}" if b is not a else "") + f": {text}" for a, b, text in runs
    )


def map_host(host: str, entries: list[dict], f: Fmt) -> dict:
    """One address. What the admin hid is only counted: it was not to be shown again."""
    shown = [e for e in entries if e["kind"] != "ignored"]
    tiles = [e for e in shown if e["kind"] == "tile"]
    new = any(e["kind"] == "new" for e in shown)
    if any(e["online"] is not False for e in tiles):
        state = "active"
    elif new:
        state = "new"
    elif tiles:
        state = "lost"
    else:
        state = "known"
    names = [e["name"] for e in shown]
    text = ", ".join(names[:4]) + (" …" if len(names) > 4 else "")
    if not shown:
        text = f.t("hidden services only")
    elif state == "lost":
        text += " · " + f.t("not reachable")
    elif new:
        text += " · " + f.t("new")
    return {
        "address": host,
        "state": state,
        "extra_new": new and state == "active",
        "entries": shown,
        "hidden": len(entries) - len(shown),
        "text": text,
    }


def map_cell(n: int, host: dict | None, in_range: bool, was_tried: bool, skipped: str | None, f: Fmt) -> dict:
    """One square. skipped: the note of the exclusion, None if the address is not excluded."""
    address = str(ipaddress.IPv4Address(n))
    if host is not None:
        state, text = host["state"], host["text"]
    elif skipped is not None:
        state, text = "skipped", f.t("skipped") + (f" ({skipped})" if skipped else "")
    elif not in_range:
        state, text = "out", f.t("not scanned")
    elif not was_tried:
        state, text = "out", f.t("not scanned yet")
    else:
        state, text = "none", f.t("nothing found")
    return {
        "address": address,
        "last": n & 255,
        "state": state,
        "extra_new": bool(host and host["extra_new"]),
        "text": text,
        "label": f"{address} · {text}",
        "href": (f"#ip-{address}" if host["entries"] else "/discovered?tab=ignored") if host else None,
    }


def state_token(s: Session, scope: str = "dashboard", latency: bool = False) -> str:
    """Changes whenever something on screen should change; the events stream compares it. The
    progress of a running scan only counts for the Scans page (scope "scans"), every service and the
    scan ranges for the network map (scope "map"), the response times only for the dashboard in the
    theme Leitstand, which shows them (latency=True)."""
    new = s.scalar(select(func.count()).select_from(Service).where(Service.state == "new"))
    tiles = s.execute(
        select(
            Tile.id, Tile.online, Tile.category_id, Tile.position, Tile.name, Tile.url, Tile.public_url,
            Tile.icon_kind, Tile.icon_ref,
        ).order_by(Tile.id)
    ).all()  # fmt: skip
    cats = s.execute(select(Category.id, Category.name, Category.position).order_by(Category.id)).all()
    run = discovery.active_run(s)
    last = s.scalar(select(func.max(ScanRun.id)).where(ScanRun.kind == "full"))
    w = worker_status(s)["running"]
    scan = run and (run.id, run.status, run.done if scope == "scans" else None)
    raw = repr((new, tiles, cats, scan, last, w))
    if scope == "map":
        services = s.execute(select(Service.id, Service.state, Service.fingerprint, Service.title)).all()
        cfg, before = load_scan(s), load_scanned(s)
        raw += repr((sorted(services, key=lambda x: x.id), cfg.ranges, cfg.exclusions))
        raw += repr(before and (before.ranges, before.exclusions))
    if latency:
        raw += repr(
            sorted((i, round(ms)) for i, ms in s.execute(select(Tile.id, Tile.latency_ms)) if ms is not None)
        )
    return hashlib.sha256(raw.encode()).hexdigest()[:16]


class TokenCache:
    """The state token of each kind of page, for all event streams together: however many browsers
    listen, the database is asked at most once per EVENTS_POLL / 2 for each kind."""

    def __init__(self) -> None:
        self.values: dict[tuple, tuple[float, str]] = {}
        self.locks: dict[tuple, asyncio.Lock] = {}

    async def get(self, scope: str, latency: bool) -> str:
        key = (scope, latency)
        async with self.locks.setdefault(key, asyncio.Lock()):
            at, token = self.values.get(key, (0.0, ""))
            if not token or time.monotonic() - at >= EVENTS_POLL / 2:
                token = await run_in_threadpool(self._compute, scope, latency)
                self.values[key] = (time.monotonic(), token)
            return token

    @staticmethod
    def _compute(scope: str, latency: bool) -> str:
        with db.session() as s:
            return state_token(s, scope, latency=latency)


# --- the app ------------------------------------------------------------------------------------


def create_app(migrate: bool = True, events_limit: int | None = None) -> FastAPI:
    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        if migrate:
            db.migrate()
        yield

    app = FastAPI(title="ScoutKeep", version=__version__, lifespan=lifespan, docs_url=None, redoc_url=None)
    app.mount("/static", StaticFiles(directory=HERE / "static"), name="static")

    @app.exception_handler(Redirect)
    async def _redirect(request: Request, exc: Redirect) -> Response:
        if request.headers.get("hx-request"):  # htmx would load the target into the part
            return Response(headers={"hx-redirect": exc.url})
        return RedirectResponse(exc.url, status_code=303)

    @app.exception_handler(IntegrityError)
    @app.exception_handler(StaleDataError)
    def _conflict(request: Request, exc: Exception) -> Response:
        """A scan removed the suggestion, or another tab accepted it, while this request was changing it."""
        service_id = request.path_params.get("service_id")
        if service_id is None:
            raise exc
        with db.session() as s:
            if s.get(Service, service_id) is None:
                return suggestion_gone(request)
        log.warning("%s refused by the database", request.url.path, exc_info=exc)
        return back("/discovered", error="That did not work, something changed meanwhile. Please try again.")

    @app.middleware("http")
    async def same_origin(request: Request, call_next):
        """Forms only from our own pages: a POST with a foreign Origin is refused (CSRF)."""
        if request.method not in ("GET", "HEAD", "OPTIONS"):
            origin = request.headers.get("origin")
            # behind a reverse proxy that rewrites Host, X-Forwarded-Host names the outside name
            fwd = request.headers.get("x-forwarded-host", "").split(",")[0].strip()  # first proxy wins
            hosts = {request.headers.get("host"), fwd} - {None, ""}
            # "null": a sandboxed frame or a data: page; never one of our own forms
            if origin and (origin == "null" or urlsplit(origin).netloc not in hosts):
                return Response("cross-site request refused", status_code=403)
        return await call_next(request)

    def lang_of(request: Request) -> str:
        return pick_lang(
            request.headers.get("accept-language"),
            request.query_params.get("lang") or request.cookies.get("lang"),
        )

    def theme_of(request: Request) -> str:
        """?theme= or the cookie if valid, otherwise the default of the configuration."""
        for wanted in (request.query_params.get("theme"), request.cookies.get("theme")):
            if wanted in THEMES:
                return wanted
        return get_settings().theme

    def user_of(request: Request, s: Session) -> AdminUser | None:
        return auth.read_cookie(s, request.cookies.get(auth.COOKIE))

    def require_admin(request: Request, s: Session) -> AdminUser:
        user = user_of(request, s)
        if user is None:
            if not auth.admin_exists(s):
                raise Redirect("/setup")
            here = request.url
            if request.headers.get("hx-request"):  # a part: come back to the page around it
                here = urlsplit(request.headers.get("hx-current-url", "/"))
            nxt = here.path + (f"?{here.query}" if here.query else "")
            if request.method == "POST":  # the address of a form is no page to come back to
                nxt = "/"
            raise Redirect(f"/login?next={quote(nxt)}")
        return user

    def render(request: Request, name: str, s: Session | None = None, **ctx: object) -> HTMLResponse:
        lang, theme = lang_of(request), theme_of(request)
        f = Fmt(lang)
        user = ctx.pop("user", None)
        if user is None and s is not None:
            user = user_of(request, s)
        new_count = ctx.pop("new_count", None)
        if new_count is None and s is not None and user is not None:
            new_count = len([x for x in new_services(s) if x.state == "new"])
        # what the page shows, for the live stream of a tab that was loaded in the background; only on
        # the pages with a stream (their routes already checked who may see them)
        scope = SCOPES.get(name)
        state = ""
        if s is not None and scope:
            state = state_token(s, scope, latency=scope == "dashboard" and theme == "leitstand")
        resp = templates.TemplateResponse(
            request,
            name,
            {
                "t": translator(lang),
                "f": f,
                "lang": lang,
                "theme": theme,
                "version": __version__,
                "assets": ASSETS,
                "user": user,
                "new_count": new_count,
                "path": request.url.path,
                "state": state,
                **ctx,
            },
        )
        if request.query_params.get("lang") == lang:
            resp.set_cookie("lang", lang, max_age=365 * 86400, samesite="lax")
        # A part names the theme of the page around it (another tab may have switched meanwhile); that
        # is not a choice.
        if request.query_params.get("theme") == theme and not name.startswith("_"):
            resp.set_cookie("theme", theme, max_age=365 * 86400, samesite="lax")
        return resp

    # The text of an error travels in the address of the page that shows it. It is signed, so that only
    # a text from ScoutKeep is shown, not one somebody put into a link. The key lives as long as the
    # process: such an address is used once, right after the redirect.
    flash_key = secrets.token_bytes(32)

    def error_sig(path: str, text: str) -> str:
        """For this text on this page."""
        return hmac.new(flash_key, f"{path}\0{text}".encode(), hashlib.sha256).hexdigest()[:16]

    def error_of(request: Request) -> str | None:
        text, sig = request.query_params.get("error"), request.query_params.get("es", "")
        if text and hmac.compare_digest(sig.encode(), error_sig(request.url.path, text).encode()):
            return text
        return None

    def back(url: str, **params: object) -> RedirectResponse:
        if params.get("error") is not None:
            params["es"] = error_sig(url.split("?")[0], str(params["error"]))
        q = "&".join(f"{k}={quote(str(v))}" for k, v in params.items() if v is not None)
        return RedirectResponse(url + (("&" if "?" in url else "?") + q if q else ""), status_code=303)

    # --- dashboard --------------------------------------------------------------------------

    def dashboard_context(request: Request, s: Session) -> dict:
        user = user_of(request, s)
        if user is None and not get_settings().public_dashboard:
            require_admin(request, s)
        f = Fmt(lang_of(request))
        data = dashboard_data(s, f)
        editing = bool(user) and request.query_params.get("edit") == "1"
        # The chosen tab (?cat=3). Unknown or gone: all. The edit mode always needs every category,
        # to drag tiles from one into another.
        wanted = request.query_params.get("cat")
        tab = next((c["id"] for c in data["categories"] if str(c["id"]) == wanted and not editing), None)
        news = []
        if user is not None:
            fps = fingerprints()
            pending = [x for x in new_services(s) if x.state == "new"]
            news = [service_view(x, fps, f, i) for i, x in enumerate(pending)]
        return {
            "user": user,
            "data": data,
            "news": news,
            "news_known": [n["name"] for n in news if n["known"]][:3],
            "editing": editing,
            "tab": tab,
            "new_count": len(news),
            "has_ranges": discovery.has_ranges(s),
            "scanned": discovery.last_scheduled_start(s) is not None,
            # the radar panel beside the tiles
            "scan": scan_view(s, f) if theme_of(request) == "leitstand" and not editing else None,
            "blip": blip,
        }

    @app.get("/", response_class=HTMLResponse)
    def dashboard(request: Request) -> HTMLResponse:
        with db.session() as s:
            ctx = dashboard_context(request, s)
            # what a toast says about a service is the admin's business
            toast = toast_args(request, s) if ctx["user"] else {}
            return render(request, "dashboard.html", s, **ctx, **toast)

    @app.get("/part/dashboard", response_class=HTMLResponse)
    def dashboard_part(request: Request) -> HTMLResponse:
        with db.session() as s:
            return render(request, "_dashboard_body.html", s, oob=True, **dashboard_context(request, s))

    # --- network map ------------------------------------------------------------------------

    def map_context(request: Request, s: Session) -> dict:
        user = require_admin(request, s)
        data = map_data(s, Fmt(lang_of(request)), request.query_params.get("net"))
        return {"user": user, "map": data, "new_count": data["new_count"]}

    @app.get("/map", response_class=HTMLResponse)
    def network_map(request: Request) -> HTMLResponse:
        with db.session() as s:
            return render(request, "map.html", s, **map_context(request, s))

    @app.get("/part/map", response_class=HTMLResponse)
    def network_map_part(request: Request) -> HTMLResponse:
        with db.session() as s:
            return render(request, "_map_body.html", s, **map_context(request, s))

    # --- newly discovered -------------------------------------------------------------------

    def discovered_context(request: Request, s: Session, tab: str) -> dict:
        user = require_admin(request, s)
        f = Fmt(lang_of(request))
        fps = fingerprints()
        services = [x for x in new_services(s) if x.state in STATES]
        services.sort(key=lambda x: (host_key(x.host), x.port))
        services.sort(key=lambda x: x.state_changed_at, reverse=True)  # stable: newest first, then by address
        counts = {st: sum(1 for x in services if x.state == st) for st in STATES}
        new_count = counts["new"]
        items = [service_view(x, fps, f, i) for i, x in enumerate(services) if x.state == tab]
        last_scan = s.scalars(
            select(ScanRun)
            .where(ScanRun.kind == "full", ScanRun.status == "done")
            .order_by(ScanRun.id.desc())
        ).first()
        return {
            "user": user,
            "tab": tab,
            "counts": counts,
            "items": items,
            "last_scan": last_scan,
            "new_count": new_count,
        }

    @app.get("/discovered", response_class=HTMLResponse)
    def discovered(request: Request, tab: str = "new") -> HTMLResponse:
        tab = tab if tab in STATES else "new"
        with db.session() as s:
            ctx = discovered_context(request, s, tab)
            accept = request.query_params.get("accept")
            form = None
            if accept and accept.isdigit():
                form = accept_form(s, int(accept), Fmt(lang_of(request)))
            return render(request, "discovered.html", s, form=form, **ctx, **toast_args(request, s))

    def categories(s: Session) -> list[Category]:
        return list(s.scalars(select(Category).order_by(Category.position, Category.id)))

    def find_category(cats: list[Category], name: str) -> Category | None:
        """The category of this name, else one that only differs in upper and lower case."""
        same = [c for c in cats if c.name.casefold() == name.casefold()]
        return next((c for c in same if c.name == name), same[0] if same else None)

    def category_choice(s: Session, name: str) -> dict:
        """For the tile form: the categories to choose from, and the chosen or suggested one."""
        cats = categories(s)
        found = find_category(cats, name)
        return {"category": found.name if found else name, "categories": [c.name for c in cats]}

    def accept_form(s: Session, service_id: int, f: Fmt) -> dict | None:
        svc = s.get(Service, service_id)
        if svc is None:
            return None
        v = service_view(svc, fingerprints(), f, 0)
        return {
            "action": f"/discovered/{svc.id}/accept",
            "name": v["suggested_name"],
            **category_choice(s, v["category"]),
            "url": svc.url,
            "public_url": "",
            "icon_kind": "lib" if v["icon_slug"] else ("favicon" if v["favicon"] else "letter"),
            "icon_ref": v["icon_slug"] or "",
            "favicon": v["favicon"],
            "service_id": svc.id,
        }

    def suggestion_gone(request: Request) -> Response:
        """The page was open while a scan removed the suggestion (see discovery.drop_outside, drop_unseen)."""
        text = "This suggestion is gone: its address is no longer scanned, or it did not answer for a week."
        resp = back("/discovered", error=text)
        if request.headers.get("hx-request"):  # htmx would load the page into the side column
            return Response(headers={"hx-redirect": resp.headers["location"]})
        return resp

    @app.get("/discovered/{service_id:int}/accept", response_class=HTMLResponse)
    def accept_get(request: Request, service_id: int) -> HTMLResponse:
        with db.session() as s:
            require_admin(request, s)
            form = accept_form(s, service_id, Fmt(lang_of(request)))
            if form is None:
                return suggestion_gone(request)
            if request.headers.get("hx-request"):
                return render(request, "_tile_form.html", s, form=form)
            raise Redirect(f"/discovered?accept={service_id}")

    def get_category(s: Session, name: str) -> Category:
        cats, clean = categories(s), " ".join(name.split())[:64]
        cat = find_category(cats, name) or find_category(cats, clean)
        if cat is None:  # MySQL also takes names that only differ in accents for the same
            cat = s.scalars(select(Category).where(Category.name == clean)).first()
        if cat is None:
            pos = s.scalar(select(func.max(Category.position))) or 0
            cat = Category(name=clean, position=pos + 1)
            s.add(cat)
            s.flush()
        return cat

    def clean_category(category: str, new_category: str) -> str:
        """The chosen category; the choice "New category" is empty, then the name is in the text field."""
        name = category if category.strip() else new_category
        if not name.strip():
            raise ValueError("Please give the new category a name.")
        return name

    def clean_tile_form(
        name: str, url: str, icon_kind: str, icon_ref: str
    ) -> tuple[str, str, str, str | None]:
        name = " ".join(name.split())[:100]
        url = url.strip()[:500]
        if not name:
            raise ValueError("Please give the tile a name.")
        if urlsplit(url).scheme not in ("http", "https") or not urlsplit(url).netloc:
            raise ValueError("The address has to start with http:// or https://.")
        icon_kind = icon_kind if icon_kind in ICON_KINDS else "letter"
        ref = icon_ref.strip().lower() or None
        if not (ref and SLUG.match(ref)):
            icon_kind, ref = "letter" if icon_kind == "lib" else icon_kind, None
        return name, url, icon_kind, ref

    def clean_public_url(text: str) -> str | None:
        """The optional subdomain of a tile; a bare name (wiki.example.com) means https."""
        text = text.strip()
        if not text:
            return None
        url = text if "://" in text else f"https://{text}"
        try:
            u = urlsplit(url)
            ok = u.scheme in ("http", "https") and bool(u.hostname) and (u.port is None or u.port > 0)
        except ValueError:  # e.g. a port that is not a number
            ok = False
        if not ok or len(url) > 500 or any(c.isspace() for c in url):
            raise ValueError("The subdomain is not a valid address, e.g. wiki.example.com.")
        return url

    def append_position(s: Session, cat: Category) -> int:
        return (s.scalar(select(func.max(Tile.position)).where(Tile.category_id == cat.id)) or 0) + 1

    @app.post("/discovered/{service_id:int}/accept")
    def accept_post(
        request: Request,
        service_id: int,
        name: str = Form(""),
        category: str = Form(""),
        new_category: str = Form(""),
        url: str = Form(""),
        public_url: str = Form(""),
        icon_kind: str = Form("letter"),
        icon_ref: str = Form(""),
    ):
        with db.session() as s, s.begin():
            require_admin(request, s)
            svc = s.get(Service, service_id)
            if svc is None:
                return suggestion_gone(request)
            try:
                name, url, icon_kind, ref = clean_tile_form(name, url, icon_kind, icon_ref)
                public = clean_public_url(public_url)
                category = clean_category(category, new_category)
            except ValueError as e:
                return back(f"/discovered?accept={service_id}", error=str(e))
            if svc.tile is None:
                cat = get_category(s, category)
                tile = Tile(
                    name=name,
                    url=url,
                    public_url=public,
                    category=cat,
                    position=append_position(s, cat),
                    icon_kind=icon_kind,
                    icon_ref=ref,
                    service=svc,
                    online=True,
                    last_seen=svc.last_seen,
                    checked_at=svc.last_seen,
                )
                s.add(tile)
            prev = svc.state
            svc.state, svc.state_changed_at = "accepted", utcnow()
            return back(
                "/discovered", tab=prev if prev in STATES else "new", toast="accepted", svc=svc.id, prev=prev
            )

    @app.post("/discovered/{service_id:int}/state")
    def set_state(
        request: Request,
        service_id: int,
        state: str = Form(...),
        tab: str = Form("new"),
        origin: str = Form(""),
    ):
        """origin="dashboard": the button is on the dashboard, so that is where it leads back to."""
        if state not in STATES:
            return Response(status_code=400)
        with db.session() as s, s.begin():
            require_admin(request, s)
            svc = s.get(Service, service_id)
            if svc is None:
                return suggestion_gone(request)
            prev = svc.state
            if prev == "accepted" and svc.tile is not None:  # undo of "accept": the tile goes again
                cat = svc.tile.category
                s.delete(svc.tile)
                s.flush()
                drop_empty(s, cat)
            svc.state, svc.state_changed_at = state, utcnow()
            toast = {"later": "later", "ignored": "ignored", "new": "restored"}[state]
            if prev == "accepted":
                toast = "undone"
            home = origin == "dashboard"
            return back(
                "/" if home else "/discovered",
                tab=None if home else (tab if tab in STATES else "new"),
                toast=toast,
                svc=svc.id,
                prev=prev if prev in STATES and prev != state else None,
            )

    def toast_args(request: Request, s: Session) -> dict:
        key = request.query_params.get("toast")
        sid = request.query_params.get("svc")
        if not key:
            return {"toast": None, "error": error_of(request)}
        t = translator(lang_of(request))
        name = ""
        if sid and sid.isdigit() and (svc := s.get(Service, int(sid))):
            fp = fingerprints().get(svc.fingerprint or "")
            name = svc.tile.name if svc.tile else (fp.name if fp else svc.address)
        texts = {
            "accepted": t("“{name}” is on the dashboard now.", name=name),
            "later": t("{name} waits under Later.", name=name),
            "ignored": t("{name} will not be shown again.", name=name),
            "restored": t("{name} is back under New.", name=name),
            "undone": t("{name} is off the dashboard again.", name=name),
            "saved": t("Saved."),
            "deleted": t("Tile deleted."),
            "scan": t("ScoutKeep is having a look."),
            "cancelled": t("The scan stops."),
            "password": t("The password is changed. Other browsers have to log in again."),
            "loaded": t(
                "The backup is loaded. ScoutKeep now checks what is running, that can take a few minutes."
            ),
        }
        prev = request.query_params.get("prev")
        undo = None
        if sid and sid.isdigit() and prev in STATES:
            undo = {"action": f"/discovered/{sid}/state", "state": prev}
            if request.url.path == "/":
                undo["origin"] = "dashboard"
        return {"toast": texts.get(key), "undo": undo, "error": error_of(request)}

    # --- tiles --------------------------------------------------------------------------------

    def drop_empty(s: Session, cat: Category | None) -> None:
        if cat is not None and not s.scalars(select(Tile.id).where(Tile.category_id == cat.id)).first():
            s.delete(cat)

    def link_service(s: Session, tile: Tile) -> None:
        """An address the scanner already knows: link its service, so the suggestion goes away."""
        target = discovery.url_target(tile.url)
        if target is None:
            return
        svc = s.scalars(select(Service).where(Service.host == target[0], Service.port == target[1])).first()
        if svc is not None and svc.tile is None:
            tile.service, svc.state, svc.state_changed_at = svc, "accepted", utcnow()

    def move_tile(s: Session, tile: Tile, url: str) -> None:
        """A new address for a tile. If host or port change, the status check and the map have to follow:
        the service at the old address goes back to "Later", as when a tile is deleted."""
        same = (discovery.url_target(tile.url), discovery.tile_target(tile))
        tile.url = url
        if discovery.url_target(url) in same:
            return
        old, tile.service = tile.service, None
        if old is not None:
            old.state, old.state_changed_at = "later", utcnow()
        tile.online = tile.latency_ms = tile.checked_at = tile.last_seen = None
        s.flush()
        link_service(s, tile)

    @app.get("/tiles/new", response_class=HTMLResponse)
    def tile_new(request: Request) -> HTMLResponse:
        with db.session() as s:
            require_admin(request, s)
            t = translator(lang_of(request))
            form = {
                "action": "/tiles",
                "name": "",
                **category_choice(s, t("Tools")),
                "url": "https://",
                "public_url": "",
                "icon_kind": "letter",
                "icon_ref": "",
                "favicon": None,
                "service_id": None,
            }
            return render(request, "tile_page.html", s, form=form, error=error_of(request))

    @app.post("/tiles")
    def tile_create(
        request: Request,
        name: str = Form(""),
        category: str = Form(""),
        new_category: str = Form(""),
        url: str = Form(""),
        public_url: str = Form(""),
        icon_kind: str = Form("letter"),
        icon_ref: str = Form(""),
    ):
        with db.session() as s, s.begin():
            require_admin(request, s)
            try:
                name, url, icon_kind, ref = clean_tile_form(name, url, icon_kind, icon_ref)
                public = clean_public_url(public_url)
                category = clean_category(category, new_category)
            except ValueError as e:
                return back("/tiles/new", error=str(e))
            if icon_kind == "favicon":
                icon_kind = "letter"
            cat = get_category(s, category)
            tile = Tile(
                name=name,
                url=url,
                public_url=public,
                category=cat,
                position=append_position(s, cat),
                icon_kind=icon_kind,
                icon_ref=ref,
            )
            s.add(tile)
            s.flush()
            link_service(s, tile)
        return back("/?edit=1")

    @app.get("/tiles/{tile_id:int}/edit", response_class=HTMLResponse)
    def tile_edit(request: Request, tile_id: int) -> HTMLResponse:
        with db.session() as s:
            require_admin(request, s)
            tile = s.get(Tile, tile_id)
            if tile is None:
                return Response(status_code=404)
            form = {
                "action": f"/tiles/{tile.id}",
                "name": tile.name,
                **category_choice(s, tile.category.name),
                "url": tile.url,
                "public_url": tile.public_url or "",
                "icon_kind": tile.icon_kind,
                "icon_ref": tile.icon_ref or "",
                "favicon": f"/icons/service/{tile.service_id}"
                if tile.service and tile.service.favicon_type
                else None,
                "service_id": tile.service_id,
                "tile_id": tile.id,
            }
            return render(request, "tile_page.html", s, form=form, error=error_of(request))

    @app.post("/tiles/{tile_id:int}")
    def tile_update(
        request: Request,
        tile_id: int,
        name: str = Form(""),
        category: str = Form(""),
        new_category: str = Form(""),
        url: str = Form(""),
        public_url: str = Form(""),
        icon_kind: str = Form("letter"),
        icon_ref: str = Form(""),
    ):
        with db.session() as s, s.begin():
            require_admin(request, s)
            tile = s.get(Tile, tile_id)
            if tile is None:
                return Response(status_code=404)
            try:
                name, url, icon_kind, ref = clean_tile_form(name, url, icon_kind, icon_ref)
                public = clean_public_url(public_url)
                category = clean_category(category, new_category)
            except ValueError as e:
                return back(f"/tiles/{tile_id}/edit", error=str(e))
            move_tile(s, tile, url)
            if icon_kind == "favicon" and not (tile.service and tile.service.favicon_type):
                icon_kind = "letter"
            old_cat = tile.category
            tile.name, tile.icon_kind, tile.icon_ref = name, icon_kind, ref
            tile.public_url = public
            cat = get_category(s, category)
            if cat.id != old_cat.id:
                tile.category, tile.position = cat, append_position(s, cat)
                s.flush()
                drop_empty(s, old_cat)
        return back("/?edit=1")

    @app.post("/tiles/{tile_id:int}/delete")
    def tile_delete(request: Request, tile_id: int):
        with db.session() as s, s.begin():
            require_admin(request, s)
            tile = s.get(Tile, tile_id)
            if tile is None:
                return Response(status_code=404)
            cat, svc = tile.category, tile.service
            if svc is not None:  # back to the suggestions, under "Later"
                svc.state, svc.state_changed_at = "later", utcnow()
            s.delete(tile)
            s.flush()
            drop_empty(s, cat)
        return back("/?edit=1")

    @app.post("/tiles/order")
    async def tile_order(request: Request):
        """{"categories": [{"id": 3, "tiles": [5, 2]}, ...]} from drag and drop."""

        def logged_in() -> bool:
            with db.session() as s:
                return user_of(request, s) is not None

        if not await run_in_threadpool(logged_in):  # before the body is read
            return JSONResponse({"ok": False}, status_code=403)
        try:
            body = await request.json()
            wanted = [(int(c["id"]), [int(t) for t in c["tiles"]]) for c in body["categories"]]
        # OverflowError: int(Infinity); RecursionError: brackets nested thousands deep
        except (ValueError, KeyError, TypeError, OverflowError, RecursionError):
            return JSONResponse({"ok": False}, status_code=400)

        def save() -> Response:
            with db.session() as s, s.begin():
                if user_of(request, s) is None:
                    return JSONResponse({"ok": False}, status_code=403)
                cats = {c.id: c for c in s.scalars(select(Category))}
                tiles = {t.id: t for t in s.scalars(select(Tile))}
                for cpos, (cid, tids) in enumerate(wanted):
                    cat = cats.get(cid)
                    if cat is None:
                        continue
                    cat.position = cpos
                    for tpos, tid in enumerate(tids):
                        if tid in tiles:
                            tiles[tid].category_id, tiles[tid].position = cid, tpos
                s.flush()
                for cat in cats.values():
                    drop_empty(s, cat)
            return JSONResponse({"ok": True})

        return await run_in_threadpool(save)

    @app.post("/categories/{cat_id:int}")
    def category_rename(request: Request, cat_id: int, name: str = Form("")):
        with db.session() as s, s.begin():
            require_admin(request, s)
            cat = s.get(Category, cat_id)
            name = " ".join(name.split())[:64]
            if (
                cat is not None
                and name
                and not s.scalars(select(Category).where(Category.name == name)).first()
            ):
                cat.name = name
        return back("/?edit=1")

    # --- scans --------------------------------------------------------------------------------

    @app.get("/scans", response_class=HTMLResponse)
    def scans(request: Request) -> HTMLResponse:
        with db.session() as s:
            user = require_admin(request, s)
            return render(
                request,
                "scans.html",
                s,
                user=user,
                scan=scan_view(s, Fmt(lang_of(request))),
                **toast_args(request, s),
            )

    @app.get("/part/scan-status", response_class=HTMLResponse)
    def scan_status_part(request: Request) -> HTMLResponse:
        with db.session() as s:
            user = require_admin(request, s)
            return render(
                request, "_scan_part.html", s, oob=True, user=user, scan=scan_view(s, Fmt(lang_of(request)))
            )

    @app.post("/scans/start")
    def scan_start(request: Request):
        with db.session() as s, s.begin():
            require_admin(request, s)
            if not discovery.has_ranges(s):
                return back("/scans", error="Add a scan range first.")
            discovery.request_scan(s, trigger="manual")
        return back("/scans", toast="scan")

    @app.post("/scans/cancel")
    def scan_cancel(request: Request):
        with db.session() as s, s.begin():
            require_admin(request, s)
            discovery.cancel_scan(s)
        return back("/scans", toast="cancelled")

    def edit_scan(request: Request, change) -> Response:
        with db.session() as s, s.begin():
            require_admin(request, s)
            cfg = load_scan(s)
            try:
                change(cfg)
            except RangeError as e:  # translated here: the message carries values
                return back("/scans", error=translator(lang_of(request))(e.text, **e.params))
            except ValueError as e:
                return back("/scans", error=str(e))
            save_scan(s, cfg)
        return back("/scans", toast="saved")

    @app.post("/scans/ranges")
    def range_add(request: Request, name: str = Form(""), spec: str = Form("")):
        def change(cfg):
            got = clean_spec(spec)  # raises RangeError with a readable message
            cfg.ranges.append(ScanRange(name=" ".join(name.split())[:64] or got, spec=got))

        return edit_scan(request, change)

    @app.post("/scans/ranges/{index:int}")
    def range_update(
        request: Request, index: int, name: str = Form(""), spec: str = Form(""), old: str = Form("")
    ):
        """Only the setting changes: found services stay, also those outside the new range."""

        def change(cfg):
            # old: what the form showed; another tab may have removed or changed ranges since
            if index >= len(cfg.ranges) or cfg.ranges[index].spec != old:
                raise ValueError("The ranges have changed in the meantime. Please try again.")
            got = clean_spec(spec)
            label = " ".join(name.split())[:64]
            if label == old[:64]:  # a range without a name of its own shows its addresses instead
                label = ""
            cfg.ranges[index] = ScanRange(name=label or got, spec=got)

        return edit_scan(request, change)

    @app.post("/scans/ranges/{index:int}/delete")
    def range_delete(request: Request, index: int, old: str = Form("")):
        def change(cfg):
            if index >= len(cfg.ranges) or cfg.ranges[index].spec != old:  # see range_update
                raise ValueError("The ranges have changed in the meantime. Please try again.")
            del cfg.ranges[index]

        return edit_scan(request, change)

    @app.post("/scans/exclusions")
    def exclusion_add(request: Request, address: str = Form(""), note: str = Form("")):
        def change(cfg):
            cfg.exclusions.append(Exclusion(address=clean_spec(address), note=" ".join(note.split())[:64]))

        return edit_scan(request, change)

    @app.post("/scans/exclusions/{index:int}/delete")
    def exclusion_delete(request: Request, index: int, old: str = Form("")):
        def change(cfg):
            if index >= len(cfg.exclusions) or cfg.exclusions[index].address != old:
                raise ValueError("The ranges have changed in the meantime. Please try again.")
            del cfg.exclusions[index]

        return edit_scan(request, change)

    @app.post("/scans/ports")
    def ports_set(request: Request, ports: str = Form("")):
        def change(cfg):
            got = parse_ports(ports)
            if not got:
                raise ValueError("At least one port is needed.")
            if len(got) > 200:
                raise ValueError("At most 200 ports.")
            cfg.ports = got

        return edit_scan(request, change)

    @app.post("/scans/speed")
    def speed_set(
        request: Request, concurrency: int = Form(64), rate: int = Form(200), timeout: float = Form(1.0)
    ):
        def change(cfg):
            cfg.concurrency = max(1, min(concurrency, MAX_CONCURRENCY))
            cfg.rate = max(1, min(rate, 10000))
            cfg.timeout = max(0.2, min(timeout, 10.0))

        return edit_scan(request, change)

    # --- settings -----------------------------------------------------------------------------

    @app.get("/settings", response_class=HTMLResponse)
    def settings_page(request: Request) -> HTMLResponse:
        """Without login only the look, which every browser chooses for itself, also on the login page."""
        with db.session() as s:
            user = user_of(request, s)
            toast = toast_args(request, s) if user else {}
            return render(request, "settings.html", s, user=user, **toast)

    @app.post("/settings/password")
    async def password_change(
        request: Request, current: str = Form(""), password: str = Form(""), password2: str = Form("")
    ) -> Response:
        address = request.client.host if request.client else ""

        def change() -> tuple[str | None, str]:
            """The new cookie, or None and what is wrong."""
            with db.session() as s, s.begin():
                user = require_admin(request, s)
                if password != password2:
                    return None, "The two passwords differ."
                if len(password) < auth.MIN_PASSWORD:
                    return None, "The password needs at least 8 characters."
                if wait := throttle.start(address):  # the same brake as for the login
                    t = translator(lang_of(request))
                    return None, t("Too many attempts. Please try again in {n} s.", n=wait)
                if not auth.check_password(current, user.password_hash):
                    return None, "The current password is wrong."
                return auth.make_cookie(s, auth.set_password(s, password, user.name)), ""

        cookie, error = await run_in_threadpool(change)
        if cookie is None:
            return back("/settings", error=error)
        throttle.success(address)
        return log_in(request, back("/settings", toast="password"), cookie)  # this browser stays logged in

    def fingerprints_dir() -> Path:
        return get_settings().data_dir / "fingerprints"

    @app.get("/settings/backup")
    def backup_download(request: Request) -> Response:
        with db.session() as s:
            require_admin(request, s)
            data = backup.dump(s, fingerprints_dir())
        name = f"scoutkeep-backup-{now_local():%Y-%m-%d-%H%M}.json"
        return Response(
            data,
            media_type="application/json",
            headers={"content-disposition": f'attachment; filename="{name}"', "cache-control": "no-store"},
        )

    @app.post("/settings/backup")
    def backup_load(request: Request, file: UploadFile | None = None, replace: str = Form("")) -> Response:
        t = translator(lang_of(request))
        try:
            with db.session() as s, s.begin():
                require_admin(request, s)
                if file is None or not file.filename:
                    return back("/settings", error="Please choose a backup file first.")
                if not replace:
                    return back("/settings", error="Please confirm that the backup replaces what is there.")
                loaded = backup.read(file.file.read(backup.MAX_BYTES + 1))
                backup.keep_copy(s, get_settings().data_dir / "backups", fingerprints_dir())
                backup.restore(s, loaded, fingerprints_dir())
        except backup.BackupError as e:  # translated here: the message carries values
            return back("/settings", error=t(e.text, **e.params))
        except (DBAPIError, OSError) as e:
            # not the text of a database error: it holds values from the file
            what = (type(e.orig).__name__, *e.orig.args[:1]) if isinstance(e, DBAPIError) else e
            log.warning("loading the backup failed: %s", what)
            if isinstance(e, OperationalError):  # e.g. locked by the worker
                why = "the database is busy, please try again"
            elif isinstance(e, DBAPIError):
                why = "a value the database refuses"
            else:
                why = e.strerror or "?"
            text = t("The backup could not be loaded: {why}. Nothing was changed.", why=t(why))
            return back("/settings", error=text)
        return back("/", toast="loaded")

    # --- login --------------------------------------------------------------------------------

    def safe_next(nxt: str | None) -> str:
        return nxt if nxt and nxt.startswith("/") and not nxt.startswith("//") else "/"

    def log_in(request: Request, resp: Response, cookie: str) -> Response:
        resp.set_cookie(
            auth.COOKIE,
            cookie,
            max_age=auth.SESSION_SECONDS,
            httponly=True,
            samesite="lax",
            secure=request.url.scheme == "https",
        )
        return resp

    @app.get("/login", response_class=HTMLResponse)
    def login_page(request: Request, next: str = "/") -> HTMLResponse:
        with db.session() as s:
            if not auth.admin_exists(s):
                raise Redirect("/setup")
            return render(request, "login.html", s, next=safe_next(next), error=None)

    throttle = auth.Throttle()

    @app.post("/login")
    async def login(
        request: Request, name: str = Form("admin"), password: str = Form(""), next: str = Form("/")
    ):
        def check():
            with db.session() as s, s.begin():
                user = auth.authenticate(s, name.strip(), password)
                return auth.make_cookie(s, user) if user else None

        address = request.client.host if request.client else ""
        if wait := throttle.start(address):
            with db.session() as s:
                page = render(request, "login.html", s, next=safe_next(next), error="wait", wait=wait)
            page.status_code, page.headers["retry-after"] = 429, str(wait)
            return page
        cookie = await run_in_threadpool(check)
        if cookie is None:
            await asyncio.sleep(1)  # slows down guessing
            with db.session() as s:
                return render(request, "login.html", s, next=safe_next(next), error="wrong")
        throttle.success(address)
        resp = RedirectResponse(safe_next(next), status_code=303)
        return log_in(request, resp, cookie)

    @app.post("/logout")
    def logout(request: Request) -> RedirectResponse:
        for attempt in (1, 2):  # twice: two logouts at once can be in each other's way (MySQL)
            try:
                with db.session() as s, s.begin():
                    auth.end_session(s, request.cookies.get(auth.COOKIE))
                break
            except DBAPIError as e:  # the browser forgets the cookie in any case
                if attempt == 2:
                    kind = type(e.orig).__name__
                    log.warning("logout: the session could not be ended in the database: %s", kind)
        with contextlib.suppress(DBAPIError), db.session() as s, s.begin():
            auth.forget_ended_sessions(s)  # tidying up; the next logout tries again
        resp = RedirectResponse("/", status_code=303)
        resp.delete_cookie(auth.COOKIE)
        return resp

    @app.get("/setup", response_class=HTMLResponse)
    def setup_page(request: Request) -> HTMLResponse:
        with db.session() as s:
            if auth.admin_exists(s):
                raise Redirect("/login")
            return render(request, "setup.html", s, error=None)

    @app.post("/setup")
    def setup(request: Request, password: str = Form(""), password2: str = Form("")):
        with db.session() as s, s.begin():
            if auth.admin_exists(s):
                raise Redirect("/login")
            if password != password2:
                return render(request, "setup.html", s, error="differ")
            try:
                user = auth.set_password(s, password)
            except ValueError:
                return render(request, "setup.html", s, error="short")
            cookie = auth.make_cookie(s, user)
        resp = RedirectResponse("/scans", status_code=303)
        return log_in(request, resp, cookie)

    # --- icons ----------------------------------------------------------------------------------

    def may_view(request: Request, s: Session, public: bool = True) -> bool:
        """Dashboard things: everybody if the dashboard is public, otherwise the admin."""
        return (public and get_settings().public_dashboard) or user_of(request, s) is not None

    @app.get("/icons/service/{service_id:int}")
    def service_icon(request: Request, service_id: int) -> Response:
        with db.session() as s:
            svc = s.get(Service, service_id)
            # a suggestion's favicon is the admin's business; a tile's is on the dashboard
            if not may_view(request, s, public=svc is not None and svc.state == "accepted"):
                return Response(status_code=403)
            if svc is None or not svc.favicon or not (svc.favicon_type or "").startswith("image/"):
                return Response(status_code=404)
            return Response(
                svc.favicon,
                media_type=svc.favicon_type,
                headers={**SAFE_IMAGE_HEADERS, "cache-control": "max-age=3600"},
            )

    icon_misses: dict[str, float] = {}

    @app.get("/icons/lib/{slug}")
    async def library_icon(request: Request, slug: str) -> Response:
        """An icon of the dashboard-icons collection, fetched once and kept in data_dir/icons."""

        def allowed() -> tuple[bool, bool]:
            """May see icons at all; may ask for any icon of the collection (the admin, in the tile
            form) or only for those the dashboard shows."""
            with db.session() as s:
                if user_of(request, s) is not None:
                    return True, True
                on_tile = select(Tile.id).where(Tile.icon_kind == "lib", Tile.icon_ref == slug)
                return may_view(request, s), s.scalars(on_tile).first() is not None

        may_see, known = await run_in_threadpool(allowed)
        if not may_see:
            return Response(status_code=403)
        base = get_settings().icon_url.rstrip("/")
        if not SLUG.match(slug) or not base or not known:
            return Response(status_code=404)
        folder = get_settings().data_dir / "icons"
        for ext, mime in (("svg", "image/svg+xml"), ("png", "image/png")):
            path = folder / f"{slug}.{ext}"
            if path.is_file():
                return Response(
                    path.read_bytes(),
                    media_type=mime,
                    headers={**SAFE_IMAGE_HEADERS, "cache-control": "max-age=86400"},
                )
        if time.time() - icon_misses.get(slug, 0) < 3600:  # do not ask the CDN on every page view
            return Response(status_code=404)
        async with httpx.AsyncClient(timeout=5, follow_redirects=True) as client:
            for ext in ("svg", "png"):
                try:
                    r = await client.get(f"{base}/{ext}/{slug}.{ext}")
                except httpx.HTTPError:
                    break
                ok = r.status_code == 200 and len(r.content) < 512 * 1024
                if ok and (
                    ext == "png"
                    and r.content.startswith(b"\x89PNG")
                    or ext == "svg"
                    and b"<svg" in r.content[:2048]
                ):
                    folder.mkdir(parents=True, exist_ok=True)
                    tmp = folder / f".{slug}.{ext}.tmp"
                    tmp.write_bytes(r.content)
                    tmp.replace(folder / f"{slug}.{ext}")
                    return Response(
                        r.content,
                        media_type="image/svg+xml" if ext == "svg" else "image/png",
                        headers={**SAFE_IMAGE_HEADERS, "cache-control": "max-age=86400"},
                    )
        if len(icon_misses) > 1000:
            icon_misses.clear()
        icon_misses[slug] = time.time()
        return Response(status_code=404)

    # --- events and health ------------------------------------------------------------------

    tokens = TokenCache()
    streams = {"open": 0}
    per_client: Counter[str] = Counter()

    @app.get("/events")
    async def events(request: Request, scope: str = "dashboard") -> Response:
        """scope=dashboard: tiles and suggestions; scans: also the progress of a running scan; map: also
        every service and the scan ranges."""
        scope = scope if scope in ("scans", "map") else "dashboard"
        latency = scope == "dashboard" and theme_of(request) == "leitstand"

        def allowed() -> bool:
            with db.session() as s:
                return may_view(request, s, public=scope == "dashboard")  # the others: pages of the admin

        if not await run_in_threadpool(allowed):
            return Response(status_code=403)
        address = request.client.host if request.client else ""
        headers = {"cache-control": "no-cache", "x-accel-buffering": "no"}
        if streams["open"] >= MAX_STREAMS or per_client[address] >= MAX_STREAMS_PER_CLIENT:
            # full: the stream ends at once, and the browser asks again by itself, but later
            text = f"retry: {EVENTS_RETRY_FULL * 1000}\n\n"
            return Response(text, media_type="text/event-stream", headers=headers)
        streams["open"] += 1
        per_client[address] += 1
        released = False

        def release() -> None:
            nonlocal released
            if not released:
                released = True
                streams["open"] -= 1
                per_client[address] -= 1
                if not per_client[address]:
                    del per_client[address]

        async def stream():
            last, quiet, sent = None, 0.0, 0
            yield "retry: 5000\n\n"
            while True:
                if await request.is_disconnected():
                    return
                tok = await tokens.get(scope, latency)
                if tok != last:
                    yield f"event: changed\ndata: {json.dumps(tok)}\n\n"
                    last, quiet, sent = tok, 0.0, sent + 1
                    if events_limit is not None and sent >= events_limit:
                        return
                elif quiet >= EVENTS_KEEPALIVE:
                    yield ": keepalive\n\n"
                    quiet = 0.0
                await asyncio.sleep(EVENTS_POLL)
                quiet += EVENTS_POLL

        return EventStream(stream(), media_type="text/event-stream", headers=headers, release=release)

    @app.get("/healthz")
    def healthz() -> JSONResponse:
        with db.session() as s:
            w = worker_status(s)
        return JSONResponse({"status": "ok", "version": __version__, "worker_running": w["running"]})

    # --- guards (see guard.py); the one added last sees a request first -------------------------

    async def body_limit(scope) -> int | Response:
        """1 MiB for everything; only the admin's backup file may be larger. Without a login such an
        upload is not read at all."""
        if scope["method"] != "POST" or scope["path"] != "/settings/backup":
            return MAX_BODY
        request = Request(scope)

        def logged_in() -> bool:
            with db.session() as s:
                return user_of(request, s) is not None

        if await run_in_threadpool(logged_in):
            return backup.MAX_BYTES + MAX_BODY  # the file and the rest of the form
        declared = request.headers.get("content-length", "")
        if declared.isascii() and declared.isdigit() and int(declared) <= MAX_BODY:
            return MAX_BODY  # small: the route itself sends the browser to the login
        return RedirectResponse("/login?next=/settings", status_code=303)

    app.add_middleware(BodyLimit, limit_for=body_limit)
    app.add_middleware(HostCheck, allowed=parse_hosts(get_settings().allowed_hosts))
    app.add_middleware(SecurityHeaders, frame_ancestors=parse_origins(get_settings().frame_ancestors))
    return app
