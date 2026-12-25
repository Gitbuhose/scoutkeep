"""scoutkeep-both: two processes in one container."""

from __future__ import annotations

import os
import signal
import sys
import threading
import time

from scoutkeep.both import supervise

PY = sys.executable


def test_one_process_ending_stops_the_other_and_fails():
    start = time.monotonic()
    code = supervise([[PY, "-c", "import time; time.sleep(30)"], [PY, "-c", "raise SystemExit(3)"]])
    assert code == 3 and time.monotonic() - start < 10


def test_a_process_that_ends_cleanly_still_counts_as_failure():
    assert supervise([[PY, "-c", "import time; time.sleep(30)"], [PY, "-c", "pass"]]) == 1


def test_sigterm_reaches_both_and_waits_for_them(tmp_path):
    marks = [tmp_path / "a", tmp_path / "b"]
    child = (
        "import signal, sys, time, pathlib\n"
        "def bye(*_):\n"
        "    time.sleep(0.5)\n"  # like the worker ending a scan
        "    pathlib.Path(sys.argv[1]).write_text('stopped')\n"
        "    sys.exit(0)\n"
        "signal.signal(signal.SIGTERM, bye)\n"
        "time.sleep(30)\n"
    )
    threading.Timer(1.0, lambda: os.kill(os.getpid(), signal.SIGTERM)).start()
    code = supervise([[PY, "-c", child, str(m)] for m in marks])
    assert code == 0
    assert [m.read_text() for m in marks] == ["stopped", "stopped"]


def test_a_child_that_ignores_sigterm_is_killed():
    start = time.monotonic()
    threading.Timer(0.5, lambda: os.kill(os.getpid(), signal.SIGTERM)).start()
    stubborn = "import signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(30)"
    supervise([[PY, "-c", stubborn]], stop_timeout=1.0)
    assert time.monotonic() - start < 5
