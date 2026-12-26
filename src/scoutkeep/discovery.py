"""Between scanner and database: full scans, the status check of known services, scan requests.

Runs in the worker process only (the web process never scans); the web UI asks for a scan by adding
a queued ScanRun (request_scan) and reads the results from the tables.
"""

from __future__ import annotations

import asyncio
import logging
import threading
from datetime import datetime, timedelta
from urllib.parse import urlsplit

from sqlalchemy import delete, select, update
from sqlalchemy.orm import Session

from . import db
from .config import get_settings
from .models import ScanRun, Service, Tile, utcnow
from .scanner import fingerprints as fpmod
from .scanner.core import Finding, ScanResult, check_many, scan
from .scanner.targets import RangeError, expand
from .settings import ScanSettings, load_scan, save_scanned

log = logging.getLogger(__name__)

KEEP_RUNS = 200  # scan history rows kept
FORGET_AFTER = timedelta(days=7)  # open suggestions that no scan has seen for this long go away
PROBE_AGAIN = timedelta(days=7)  # probes for an unchanged page; new own fingerprints get a chance


class NoRange(Exception):
    pass


# --- requests from the web UI -------------------------------------------------------------------


def active_run(s: Session) -> ScanRun | None:
    return s.scalars(
        select(ScanRun)
        .where(ScanRun.kind == "full", ScanRun.status.in_(("queued", "running", "cancel")))
        .order_by(ScanRun.id)
    ).first()


def request_scan(s: Session, trigger: str = "manual") -> ScanRun:
    """Queue a full scan unless one is queued or running already (then that one is returned)."""
    run = active_run(s)
    if run is None:
        run = ScanRun(kind="full", status="queued", trigger=trigger, started_at=utcnow(), found=0)
        s.add(run)
        s.flush()
    return run


def cancel_scan(s: Session) -> bool:
    """Conditional updates, so a scan the worker starts at the same moment is not overwritten."""
    run = active_run(s)
    if run is None:
        return False
    now = utcnow()
    if _move(s, run.id, "queued", status="cancelled", finished_at=now):
        return True
    return _move(s, run.id, "running", status="cancel")


def _move(s: Session, run_id: int, expected: str, **values) -> bool:
    """Set values only if the run still has status `expected` (one UPDATE ... WHERE)."""
    res = s.execute(update(ScanRun).where(ScanRun.id == run_id, ScanRun.status == expected).values(**values))
    if res.rowcount:
        s.expire_all()
    return bool(res.rowcount)


# --- full scan ----------------------------------------------------------------------------------


def tile_target(tile: Tile) -> tuple[str, int] | None:
    """Where the status check connects to: the service's address, or host and port of the URL."""
    if tile.service is not None:
        return tile.service.host, tile.service.port
    return url_target(tile.url)


def url_target(url: str) -> tuple[str, int] | None:
    try:
        u = urlsplit(url)
        port = u.port or {"http": 80, "https": 443}.get(u.scheme)
    except ValueError:
        return None
    if not u.hostname or not port:
        return None
    return u.hostname, port


def probe_skips(s: Session, now: datetime | None = None) -> dict[tuple[str, int], tuple | None]:
    """For scan(skip_probes=...): accepted and ignored services are never probed (the suggestion is
    gone), the others not again within PROBE_AGAIN while title and Server header stay the same."""
    now = now or utcnow()
    skip: dict[tuple[str, int], tuple | None] = {}
    rows = s.execute(
        select(Service.host, Service.port, Service.state, Service.probed_at, Service.title, Service.server)
    )
    for host, port, state, probed_at, title, server in rows:
        if state in ("accepted", "ignored"):
            skip[(host, port)] = None
        elif probed_at is not None and now - probed_at < PROBE_AGAIN:
            skip[(host, port)] = (title, server)
    return skip


def record(s: Session, result: ScanResult, now: datetime | None = None) -> int:
    """Store the findings of a scan; returns how many services are new."""
    now = now or utcnow()
    existing = {(svc.host, svc.port): svc for svc in s.scalars(select(Service))}
    loose_tiles = {}
    for tile in s.scalars(select(Tile).where(Tile.service_id.is_(None))):
        t = tile_target(tile)
        if t:
            loose_tiles.setdefault(t, tile)
    new = 0
    for f in result.findings:
        svc = existing.get((f.host, f.port))
        if svc is None:
            svc = Service(host=f.host, port=f.port, state="new", first_seen=now, state_changed_at=now)
            s.add(svc)
            existing[(f.host, f.port)] = svc
            tile = loose_tiles.get((f.host, f.port))
            if tile is not None:  # a tile made by hand for this address: link it, do not suggest
                svc.state = "accepted"
                tile.service = svc
            else:
                new += 1
        update_service(svc, f)
        svc.last_seen = now
        if f.probed:
            svc.probed_at = now
        if svc.tile is not None:
            svc.tile.online, svc.tile.last_seen, svc.tile.checked_at = True, now, now
            svc.tile.latency_ms = f.latency_ms
    return new


def drop_outside(s: Session, scanned: set[str]) -> int:
    """After a finished scan: open suggestions at addresses that are no longer scanned go away. If an
    address comes back into a range, the next scan suggests its services again. Tiles and what the
    admin put under Later or Hidden stay. Returns how many were removed."""
    cfg = load_scan(s)  # may have changed during the scan: what is in a range now stays, too
    try:
        now = expand([r.spec for r in cfg.ranges], [e.address for e in cfg.exclusions])
    except RangeError:
        return 0
    keep = scanned | {str(h) for h in now}
    rows = s.execute(select(Service.id, Service.host).where(Service.state == "new")).all()
    n = 0
    for sid, host in rows:
        if host not in keep:  # state again: accepted in the web UI in this very moment
            n += s.execute(delete(Service).where(Service.id == sid, Service.state == "new")).rowcount
    return n


def drop_unseen(s: Session, run_id: int, now: datetime) -> int:
    """After the finished scan run_id: open suggestions nobody decided on and that have not answered for
    FORGET_AFTER go away, if the finished scan before this one missed them, too (after weeks without a
    scan, one miss says little). If the service comes back, the next scan suggests it again. Tiles and
    what the admin put under Later or Hidden stay. Returns how many were removed."""
    before = s.scalars(
        select(ScanRun.started_at)
        .where(ScanRun.kind == "full", ScanRun.status == "done", ScanRun.id < run_id)
        .order_by(ScanRun.id.desc())
    ).first()
    if before is None:
        return 0
    limit = min(before, now - FORGET_AFTER)
    return s.execute(delete(Service).where(Service.state == "new", Service.last_seen < limit)).rowcount


def update_service(svc: Service, f: Finding) -> None:
    if f.http is None:
        if svc.scheme is None:
            svc.title = svc.server = None
        return  # a web service that did not answer HTTP this time keeps what was learned before
    h = f.http
    svc.scheme, svc.status_code, svc.title = h.scheme, h.status, h.title
    svc.server = (h.headers.get("server") or "")[:255] or None
    svc.redirect = h.redirect[:500] if h.redirect else None
    # probes skipped: keep what they found before, but not a passive hit the page no longer gives
    kept = f.fingerprint is None and f.probes_skipped and (svc.match_reason or "").startswith("path:")
    if not kept:
        svc.fingerprint = f.fingerprint.id if f.fingerprint else None
        svc.match_reason = f.reason[:255] if f.reason else None
    if f.fingerprint is None and not f.probed and not f.probes_skipped:
        svc.probed_at = None  # the probes broke off: try again at the next scan
    if h.favicon:
        svc.favicon, svc.favicon_type = h.favicon, h.favicon_type


def _set(run_id: int, **values) -> None:
    with db.session() as s, s.begin():
        run = s.get(ScanRun, run_id)
        for k, v in values.items():
            setattr(run, k, v)


def _status(run_id: int) -> str:
    with db.session() as s:
        return s.get(ScanRun, run_id).status


def run_full(run_id: int, stop: threading.Event | None = None) -> ScanRun | None:
    """Run the queued scan run_id to its end (done, cancelled or failed). stop: the worker is
    shutting down, end the scan early (like a cancel)."""
    with db.session() as s:
        cfg = load_scan(s)
    try:
        if not cfg.ranges:
            raise NoRange("no scan range configured")
        hosts = expand([r.spec for r in cfg.ranges], [e.address for e in cfg.exclusions])
        if not hosts or not cfg.ports:
            raise NoRange("the scan ranges hold no address or no port is set")
    except (RangeError, NoRange) as e:
        with db.session() as s, s.begin():
            _move(s, run_id, "queued", status="failed", error=str(e)[:1000], finished_at=utcnow())
        return _get(run_id)

    total = len(hosts) * len(cfg.ports)
    with db.session() as s, s.begin():
        started = _move(
            s, run_id, "queued", status="running", started_at=utcnow(), total=total, done=0, found=0
        )
    if not started:  # cancelled while it was waiting
        return _get(run_id)
    settings = get_settings()
    fps = fpmod.load(fpmod.SHIPPED, settings.data_dir / "fingerprints")
    with db.session() as s:
        skips = probe_skips(s)
    log.info("full scan %s: %s addresses x %s ports", run_id, len(hosts), len(cfg.ports))
    try:
        result = asyncio.run(
            scan(
                hosts,
                cfg.ports,
                fps,
                concurrency=cfg.concurrency,
                rate=cfg.rate,
                timeout=cfg.timeout,
                progress=lambda done, _total, found: _set(run_id, done=done, found=found),
                cancelled=lambda: bool(stop and stop.is_set()) or _status(run_id) == "cancel",
                skip_probes=skips,
            )
        )
    except Exception as e:
        log.exception("full scan %s failed", run_id)
        _set(run_id, status="failed", error=f"{type(e).__name__}: {e}"[:1000], finished_at=utcnow())
        return _get(run_id)

    try:
        _finish(run_id, result, stop, {str(h) for h in hosts}, cfg)
    except Exception as e:  # never leave the run "running": it would block every later scan
        log.exception("storing the results of scan %s failed", run_id)
        try:
            msg = f"storing results: {type(e).__name__}: {e}"[:1000]
            _set(run_id, status="failed", error=msg, finished_at=utcnow())
        except Exception:  # the database is really gone: recover() fixes the run at the next start
            log.exception("marking scan %s failed did not work either", run_id)
            return None
        return _get(run_id)
    log.info(
        "full scan %s %s in %s s: %s open, %s timed out",
        run_id,
        "cancelled" if result.cancelled else "done",
        result.seconds,
        len(result.findings),
        result.slow,
    )
    return _get(run_id)


def _finish(
    run_id: int, result: ScanResult, stop: threading.Event | None, scanned: set[str], cfg: ScanSettings
) -> None:
    with db.session() as s, s.begin():
        # A cancel in the last moment counts, too: after loading a backup the results would be wrong.
        cancelled = not _move(s, run_id, "running", finished_at=utcnow()) or result.cancelled
        run = s.get(ScanRun, run_id)
        run.finished_at = run.finished_at or utcnow()
        run.done, run.slow = result.tried, result.slow
        if cancelled:
            run.status = "cancelled"  # partial results are not stored: they would look like losses
            if stop and stop.is_set():
                run.error = "worker stopped during the scan"
        else:
            run.new = record(s, result, run.finished_at)
            run.found, run.status = len(result.findings), "done"
            save_scanned(s, cfg)
            if gone := drop_outside(s, scanned):
                log.info("full scan %s: %s suggestion(s) outside the scan ranges removed", run_id, gone)
            if gone := drop_unseen(s, run_id, run.finished_at):
                log.info("full scan %s: %s suggestion(s) not seen for a week removed", run_id, gone)
        old = list(
            s.scalars(
                select(ScanRun.id).where(ScanRun.kind == "full").order_by(ScanRun.id.desc()).offset(KEEP_RUNS)
            )
        )
        if old:
            s.execute(delete(ScanRun).where(ScanRun.id.in_(old)))


def _get(run_id: int) -> ScanRun:
    with db.session() as s:
        return s.get(ScanRun, run_id)


def recover(s: Session) -> int:
    """At worker start: runs left 'running' by a crashed or killed worker are failed."""
    n = 0
    for run in s.scalars(select(ScanRun).where(ScanRun.status.in_(("running", "cancel")))):
        run.status, run.finished_at, run.error = "failed", utcnow(), "worker restarted during the scan"
        n += 1
    return n


def last_scheduled_start(s: Session) -> datetime | None:
    return s.scalars(
        select(ScanRun.started_at).where(ScanRun.kind == "full").order_by(ScanRun.started_at.desc())
    ).first()


def has_ranges(s: Session) -> bool:
    return bool(load_scan(s).ranges)


# --- status check -------------------------------------------------------------------------------


def status_check(timeout: float = 2.0) -> int:
    """TCP connect to every tile's address; returns the number of tiles checked."""
    with db.session() as s:
        tiles = list(s.scalars(select(Tile)))
        targets = {t.id: tile_target(t) for t in tiles}
    wanted = {tid: t for tid, t in targets.items() if t}
    if not wanted:
        return 0
    unique = sorted(set(wanted.values()))
    results = {(r.host, r.port): r for r in asyncio.run(check_many(unique, timeout))}
    now = utcnow()
    with db.session() as s, s.begin():
        for tid, target in wanted.items():
            tile = s.get(Tile, tid)
            if tile is None or tile_target(tile) != target:  # deleted or edited in the meantime
                continue
            r = results[target]
            tile.online, tile.checked_at = r.open, now
            tile.latency_ms = r.latency_ms
            if r.open:
                tile.last_seen = now
                if tile.service is not None:
                    tile.service.last_seen = now
    return len(wanted)
