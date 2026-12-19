"""The worker process: runs scans and status checks so the web UI stays responsive.

For now it only keeps its heartbeat; the scanner follows in the next step (see docs/steckbrief.md).
"""

from __future__ import annotations

import logging
import signal
import threading
from datetime import UTC, datetime

from . import __version__, db
from .config import get_settings
from .models import WorkerHeartbeat

log = logging.getLogger("scoutkeep.worker")

NAME = "scanner"
HEARTBEAT_SECONDS = 15


def beat(started_at: datetime) -> None:
    now = datetime.now(UTC).replace(tzinfo=None)
    with db.session() as s, s.begin():
        row = s.get(WorkerHeartbeat, NAME)
        if row is None:
            s.add(WorkerHeartbeat(name=NAME, version=__version__, started_at=started_at, seen_at=now))
        else:
            row.version, row.started_at, row.seen_at = __version__, started_at, now


def run(stop: threading.Event) -> None:
    if not db.wait_for_schema(db.get_engine(), stop=stop):
        return
    started_at = datetime.now(UTC).replace(tzinfo=None)
    log.info("worker %s started", __version__)
    while not stop.is_set():
        try:
            beat(started_at)
        except Exception:
            log.exception("heartbeat failed")
        stop.wait(HEARTBEAT_SECONDS)
    log.info("worker stopped")


def main() -> None:
    logging.basicConfig(level=get_settings().log_level, format="%(levelname)s %(name)s: %(message)s")
    stop = threading.Event()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: stop.set())
    run(stop)


if __name__ == "__main__":
    main()
