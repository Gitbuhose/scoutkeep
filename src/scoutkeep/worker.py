"""The worker process: runs scans and status checks so the web UI stays responsive.

- full scan whenever the web UI queues one ("Look now"), and after the first one by itself every
  SCOUTKEEP_SCAN_INTERVAL seconds
- status check (TCP connect) of every tile every SCOUTKEEP_STATUS_INTERVAL seconds
- heartbeat every 15 s in its own thread, so the UI sees the worker alive during a long scan
"""

from __future__ import annotations

import logging
import signal
import threading
from datetime import UTC, datetime, timedelta

from sqlalchemy import select

from . import __version__, db, discovery
from .config import get_settings
from .models import ScanRun, WorkerHeartbeat, utcnow

log = logging.getLogger("scoutkeep.worker")

NAME = "scanner"
HEARTBEAT_SECONDS = 15
TICK = 1.0  # how often the loop looks for queued scans


def beat(started_at: datetime) -> None:
    now = datetime.now(UTC).replace(tzinfo=None)
    with db.session() as s, s.begin():
        row = s.get(WorkerHeartbeat, NAME)
        if row is None:
            s.add(WorkerHeartbeat(name=NAME, version=__version__, started_at=started_at, seen_at=now))
        else:
            row.version, row.started_at, row.seen_at = __version__, started_at, now


def heartbeat_loop(started_at: datetime, stop: threading.Event) -> None:
    while not stop.is_set():
        try:
            beat(started_at)
        except Exception:
            log.exception("heartbeat failed")
        stop.wait(HEARTBEAT_SECONDS)


def next_job(now: datetime, scan_interval: int) -> int | None:
    """The id of the full scan to run now: a queued one, or a new scheduled one when it is due."""
    with db.session() as s, s.begin():
        queued = s.scalars(
            select(ScanRun).where(ScanRun.kind == "full", ScanRun.status == "queued").order_by(ScanRun.id)
        ).first()
        if queued is not None:
            return queued.id
        if scan_interval <= 0 or not discovery.has_ranges(s):
            return None
        last = discovery.last_scheduled_start(s)
        # The first scan is started by hand, so there is time to enter the addresses to skip.
        if last is None or now - last < timedelta(seconds=scan_interval):
            return None
        return discovery.request_scan(s, trigger="schedule").id


def tick(state: dict, now: datetime | None = None, stop: threading.Event | None = None) -> None:
    """One round of the loop; state keeps when the last status check ran."""
    settings = get_settings()
    now = now or utcnow()
    job = next_job(now, settings.scan_interval)
    if job is not None:
        discovery.run_full(job, stop)
        now = utcnow()
    last = state.get("status_at")
    if last is None or now - last >= timedelta(seconds=settings.status_interval):
        state["status_at"] = now
        discovery.status_check()


def run(stop: threading.Event) -> None:
    if not db.wait_for_schema(db.get_engine(), stop=stop):
        return
    started_at = utcnow()
    log.info("worker %s started", __version__)
    with db.session() as s, s.begin():
        if n := discovery.recover(s):
            log.warning("%s scan(s) were left running by the previous worker, marked failed", n)
    hb = threading.Thread(target=heartbeat_loop, args=(started_at, stop), name="heartbeat", daemon=True)
    hb.start()
    state: dict = {}
    while not stop.is_set():
        try:
            tick(state, stop=stop)
        except Exception:
            log.exception("worker round failed")
            stop.wait(10)
        stop.wait(TICK)
    hb.join(timeout=5)
    log.info("worker stopped")


def main() -> None:
    logging.basicConfig(level=get_settings().log_level, format="%(levelname)s %(name)s: %(message)s")
    logging.getLogger("httpx").setLevel(logging.WARNING)
    stop = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.set())
    run(stop)


if __name__ == "__main__":
    main()
