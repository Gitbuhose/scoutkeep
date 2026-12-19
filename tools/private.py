#!/usr/bin/env python3
"""Keeps private data out of the repository (as in AmberKeep and SilverKeep).

Real values (addresses, domain, host names, names ...) and their placeholders live in a local
file that is never committed (mode 600):

    ~/.config/scoutkeep/private.toml

    [replace]
    "<real address of the NAS>" = "192.0.2.24"
    "<own domain>"              = "example.com"

Usage:

    python3 tools/private.py install-hooks     # once per clone: pre-commit + commit-msg
    python3 tools/private.py check-staged      # called by the pre-commit hook
    python3 tools/private.py check-msg FILE    # called by the commit-msg hook
    some-command | python3 tools/private.py filter   # replace real values before pasting output

A commit is refused when its new lines or its message contain a real value from the table or a
private IPv4 address (10/8, 172.16/12, 192.168/16). Placeholders come from the documentation
ranges 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24 (RFC 5737) and example.com, see
docs/placeholders.md. Without the table the hooks only check addresses and say so.
"""

from __future__ import annotations

import os
import re
import stat
import subprocess
import sys
import tomllib

DEFAULT_PATH = os.path.expanduser("~/.config/scoutkeep/private.toml")

PRIVATE_IPV4 = re.compile(
    r"(?<![\d.])(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|"
    r"172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})(?![\d.])"
)
# Values only match as whole words, otherwise a short value would hit inside hashes.
_EDGE_L, _EDGE_R = r"(?<![0-9A-Za-z])", r"(?![0-9A-Za-z])"


class PrivateError(RuntimeError):
    pass


def load(path: str = DEFAULT_PATH) -> dict[str, str]:
    st = os.stat(path)  # FileNotFoundError goes to the caller
    if stat.S_IMODE(st.st_mode) & 0o077:
        raise PrivateError(f"{path} has mode {stat.S_IMODE(st.st_mode):o}, please: chmod 600 {path}")
    with open(path, "rb") as fh:
        table = {str(k): str(v) for k, v in (tomllib.load(fh).get("replace") or {}).items()}
    for real, placeholder in table.items():
        if len(real) < 4:
            raise PrivateError(
                f"value for {placeholder!r} is shorter than 4 characters, too many random hits"
            )
        if real.lower() == placeholder.lower():
            raise PrivateError(f"placeholder {placeholder!r} equals the real value")
    return table


class Redactor:
    def __init__(self, table: dict[str, str]) -> None:
        self.table = dict(table)
        # longer values first, so that "host.example" wins over "host"
        self._pairs = sorted(self.table.items(), key=lambda kv: -len(kv[0]))
        pattern = "|".join(_EDGE_L + re.escape(real) + _EDGE_R for real, _ in self._pairs)
        self._re = re.compile(pattern, re.IGNORECASE) if self._pairs else None
        self._lookup = {real.lower(): ph for real, ph in self._pairs}

    def apply(self, text: str) -> str:
        if self._re is None:
            return text
        return self._re.sub(lambda m: self._lookup[m.group(0).lower()], text)

    def findings(self, text: str) -> list[str]:
        """What must not go into the repository: real values (named by their placeholder) and private IPv4."""
        out: list[str] = []
        if self._re is not None:
            out += sorted(
                {f"real value for {self._lookup[m.group(0).lower()]}" for m in self._re.finditer(text)}
            )
        out += sorted({f"private address {m.group(0)}" for m in PRIVATE_IPV4.finditer(text)})
        return out


def _redactor(path: str | None = None) -> Redactor:
    path = path or DEFAULT_PATH
    try:
        return Redactor(load(path))
    except FileNotFoundError:
        print(
            f"Note: {path} is missing, only private addresses are checked (see docs/placeholders.md)",
            file=sys.stderr,
        )
        return Redactor({})


def _git(*args: str) -> str:
    # --text includes binary files; decode leniently so that plain text inside them is still checked.
    proc = subprocess.run(["git", *args], check=True, capture_output=True)
    return proc.stdout.decode("utf-8", errors="replace")


def added_lines() -> str:
    """New lines of all staged files (without the diff headers), plus the file names."""
    diff = _git(
        "-c",
        "core.quotePath=false",
        "diff",
        "--cached",
        "-U0",
        "--no-color",
        "--text",
        "--no-ext-diff",
        "--no-textconv",
        "--src-prefix=a/",
        "--dst-prefix=b/",
    )
    lines, prev = [], ""
    for ln in diff.splitlines():
        # "+++ b/name" right after "--- a/name" is a header; any other line starting with + is content
        if ln.startswith("+") and not (ln.startswith("+++ ") and prev.startswith("--- ")):
            lines.append(ln[1:])
        prev = ln
    names = _git("-c", "core.quotePath=false", "diff", "--cached", "--name-only")
    return "\n".join(lines) + "\n" + names


def _report(where: str, found: list[str]) -> int:
    if not found:
        return 0
    print(f"ScoutKeep: {where} contains private data, commit refused:", file=sys.stderr)
    for f in found:
        print(f"  - {f}", file=sys.stderr)
    print(
        "Placeholders: docs/placeholders.md · replace text: python3 tools/private.py filter", file=sys.stderr
    )
    return 1


def install_hooks() -> None:
    hooks = _git("rev-parse", "--git-path", "hooks").strip()
    os.makedirs(hooks, exist_ok=True)
    me = os.path.abspath(__file__)
    for name, cmd in (
        ("pre-commit", f'exec python3 "{me}" check-staged'),
        ("commit-msg", f'exec python3 "{me}" check-msg "$1"'),
    ):
        path = os.path.join(hooks, name)
        with open(path, "w") as fh:
            fh.write(f"#!/bin/sh\n{cmd}\n")
        os.chmod(path, 0o755)
        print(f"{path} written")


def main(argv: list[str]) -> int:
    if not argv or argv[0] not in ("check-staged", "check-msg", "install-hooks", "filter"):
        print(__doc__, file=sys.stderr)
        return 2
    try:
        if argv[0] == "install-hooks":
            install_hooks()
            return 0
        red = _redactor()
        if argv[0] == "filter":
            sys.stdout.write(red.apply(sys.stdin.read()))
            return 0
        if argv[0] == "check-staged":
            return _report("the change", red.findings(added_lines()))
        if len(argv) < 2:
            print("check-msg needs the message file", file=sys.stderr)
            return 2
        with open(argv[1], encoding="utf-8", errors="replace") as fh:
            msg = fh.read()
        # git commit -v: the diff below the scissors line is not part of the message.
        msg = re.split(r"^# -+ >8 -+$", msg, maxsplit=1, flags=re.M)[0]
        # Comment lines are checked too: with -m or -F git keeps them in the message.
        return _report("the commit message", red.findings(msg))
    except PrivateError as exc:
        print(f"ScoutKeep: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
