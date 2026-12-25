"""deploy/constraints.py: Docker and LXC install the versions of uv.lock."""

from __future__ import annotations

import re
import subprocess
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).parents[1]


def test_every_dependency_gets_the_locked_version():
    out = subprocess.run(
        [sys.executable, ROOT / "deploy" / "constraints.py"], capture_output=True, text=True, check=True
    ).stdout.splitlines()
    assert all(re.fullmatch(r"[a-z0-9.-]+==[0-9][^ ]*", line) for line in out)
    names = {line.split("==")[0] for line in out}
    project = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]
    wanted = project["dependencies"] + project["optional-dependencies"]["mysql"]
    assert {re.match(r"[A-Za-z0-9-]+", dep).group(0).lower() for dep in wanted} <= names
    assert "scoutkeep" not in names


def test_both_ways_of_installing_use_them():
    for file in ("deploy/docker/Dockerfile", "deploy/lxc/install.sh"):
        text = (ROOT / file).read_text()
        assert "constraints.py" in text and "--constraint " in text, file
