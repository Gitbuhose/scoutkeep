"""scoutkeep-both: web process and worker in one container, for a single address.

Only for setups where both must share one address, such as one IP in a macvlan network (see
deploy/docker/compose.one-address.yaml). Two containers sharing one network namespace are no option
there: a restart of the container that owns the namespace leaves the other without network.

The two stay separate processes (the web process never scans). If one of them ends, the other is
stopped too and the exit code is passed on, so the container's restart policy brings both back.
SIGTERM and SIGINT go to both; the worker gets the time it needs to end a running scan.
"""

from __future__ import annotations

import signal
import subprocess
import sys
import time
from collections.abc import Sequence

COMMANDS = (
    [sys.executable, "-m", "scoutkeep.web.server"],  # first: it migrates the database
    [sys.executable, "-m", "scoutkeep.worker"],  # waits until the schema is there
)
STOP_TIMEOUT = 25.0  # below the 30 s stop_grace_period of the compose file


def supervise(
    commands: Sequence[Sequence[str]], poll: float = 0.2, stop_timeout: float = STOP_TIMEOUT
) -> int:
    procs = [subprocess.Popen(list(cmd)) for cmd in commands]
    stopping = False

    def stop(*_: object) -> None:
        nonlocal stopping
        stopping = True

    old = {sig: signal.signal(sig, stop) for sig in (signal.SIGTERM, signal.SIGINT)}
    try:
        code = 0
        while not stopping:
            ended = [p for p in procs if p.poll() is not None]
            if ended:
                code = ended[0].returncode or 1  # one ended on its own: that is an error
                break
            time.sleep(poll)
        for p in procs:
            if p.poll() is None:
                p.send_signal(signal.SIGTERM)
        deadline = time.monotonic() + stop_timeout
        for p in procs:
            try:
                p.wait(max(0.0, deadline - time.monotonic()))
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait()
        return code
    finally:
        for sig, handler in old.items():
            signal.signal(sig, handler)


def main() -> None:
    sys.exit(supervise(COMMANDS))
