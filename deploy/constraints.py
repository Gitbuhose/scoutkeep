#!/usr/bin/env python3
"""Prints the versions pinned in uv.lock as pip constraints.

The Docker image and install.sh install with pip. With these constraints they get the versions the
tests ran with, not whatever is newest on that day:

    python3 deploy/constraints.py > constraints.txt
    pip install --constraint constraints.txt .

Needs only the standard library (tomllib, Python 3.11). A constraint for a package that is not
installed (development tools, other platforms) has no effect.
"""

from __future__ import annotations

import sys
import tomllib
from collections import Counter
from pathlib import Path

LOCK = Path(__file__).resolve().parents[1] / "uv.lock"


def constraints(lock: Path = LOCK) -> list[str]:
    with open(lock, "rb") as fh:
        packages = [p for p in tomllib.load(fh)["package"] if "registry" in p.get("source", {})]
    twice = [name for name, n in Counter(p["name"] for p in packages).items() if n > 1]
    if twice:  # uv locks several versions only for different Python versions or platforms
        raise SystemExit(f"uv.lock holds more than one version of: {', '.join(twice)}")
    return [f"{p['name']}=={p['version']}" for p in packages]


if __name__ == "__main__":
    sys.stdout.write("\n".join(constraints()) + "\n")
