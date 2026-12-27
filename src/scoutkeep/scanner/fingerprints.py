"""Fingerprints of known services, one YAML file each.

The files shipped with ScoutKeep are in src/scoutkeep/fingerprints; own ones go to
<data_dir>/fingerprints and win over a shipped file with the same id. Format (see the README there):

    id: grafana                 # unique, lower case
    name: Grafana               # name for the tile
    icon: grafana               # slug in homarr-labs/dashboard-icons (optional)
    category: Monitoring        # suggested category (optional)
    ports: [3000]               # usual ports; their probes are tried first there (optional)
    match:                      # passive: any entry matches; all keys of one entry must match
      - title: "^Grafana$"      # regular expressions, case-insensitive, searched anywhere
      - server: "^MinIO"        # the Server header
      - header: {x-powered-by: Express}
      - body: "window\\.grafanaBootData"  # the first 256 KiB of the page (markup, not the name)
    probe:                      # active: only tried when no passive entry of any service matched
      - path: /api/health
        status: 200             # default 200
        body: '"database"'
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from pathlib import Path

import yaml

log = logging.getLogger(__name__)

SHIPPED = Path(__file__).parents[1] / "fingerprints"
ID = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
KEYS = {"title", "server", "header", "body"}


@dataclass
class Rule:
    title: re.Pattern | None = None
    server: re.Pattern | None = None
    header: dict[str, re.Pattern] = field(default_factory=dict)
    body: re.Pattern | None = None
    path: str | None = None  # probes only
    status: int = 200

    def reason(self) -> str:
        """Short code for the UI: what matched (translated there)."""
        if self.path:
            return f"path:{self.path}"
        for key in ("title", "server", "body"):
            if getattr(self, key) is not None:
                return key
        return "header:" + ",".join(self.header)

    def matches(
        self, title: str | None, headers: dict[str, str], body: str, status: int | None = None
    ) -> bool:
        if self.path and status != self.status:
            return False
        checks = [
            (self.title, title or ""),
            (self.server, headers.get("server", "")),
            (self.body, body),
            *((pat, headers.get(name, "")) for name, pat in self.header.items()),
        ]
        return all(pat.search(text) for pat, text in checks if pat is not None)


@dataclass
class Fingerprint:
    id: str
    name: str
    icon: str | None = None
    category: str | None = None
    ports: list[int] = field(default_factory=list)
    match: list[Rule] = field(default_factory=list)
    probe: list[Rule] = field(default_factory=list)
    source: str = ""


def _rx(value: object, where: str) -> re.Pattern:
    if not isinstance(value, str):
        raise ValueError(f"{where}: expected a string")
    return re.compile(value, re.IGNORECASE)


def _rule(d: object, where: str, probe: bool) -> Rule:
    if not isinstance(d, dict):
        raise ValueError(f"{where}: expected a mapping")
    allowed = KEYS | ({"path", "status"} if probe else set())
    unknown = set(d) - allowed
    if unknown:
        raise ValueError(f"{where}: unknown keys {sorted(unknown)}")
    r = Rule()
    for key in ("title", "server", "body"):
        if key in d:
            setattr(r, key, _rx(d[key], f"{where}.{key}"))
    if "header" in d:
        if not isinstance(d["header"], dict):
            raise ValueError(f"{where}.header: expected a mapping")
        r.header = {str(k).lower(): _rx(v, f"{where}.header.{k}") for k, v in d["header"].items()}
    if probe:
        path = d.get("path")
        if not isinstance(path, str) or not path.startswith("/") or path.startswith("//"):
            # "//name/..." would be another host: probes only go to the service that was found
            raise ValueError(f"{where}.path: expected a path starting with one /")
        if any(c.isspace() or not c.isprintable() for c in path):
            raise ValueError(f"{where}.path: spaces and control characters are not allowed")
        r.path, r.status = path, int(d.get("status", 200))
    elif not set(d) & KEYS:
        raise ValueError(f"{where}: empty rule")
    return r


def _ports(value: object) -> list[int]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise ValueError("ports: expected a list of port numbers")
    try:
        ports = [int(p) for p in value]
    except (TypeError, ValueError):
        raise ValueError("ports: expected a list of port numbers") from None
    if any(not 0 < p < 65536 for p in ports):
        raise ValueError("ports: a port is between 1 and 65535")
    return ports


def parse(data: object, source: str = "") -> Fingerprint:
    if not isinstance(data, dict):
        raise ValueError("expected a mapping")
    fid = str(data.get("id", ""))
    if not ID.match(fid):
        raise ValueError(f"id {fid!r}: lower case letters, digits and - only")
    if not data.get("name"):
        raise ValueError("name is missing")
    match = [_rule(d, f"match[{i}]", False) for i, d in enumerate(data.get("match") or [])]
    probe = [_rule(d, f"probe[{i}]", True) for i, d in enumerate(data.get("probe") or [])]
    if not match and not probe:
        raise ValueError("neither match nor probe")
    icon = data.get("icon")
    if icon is not None and not ID.match(str(icon)):
        raise ValueError(f"icon {icon!r}: lower case letters, digits and - only")
    return Fingerprint(
        id=fid,
        name=str(data["name"]),
        icon=str(icon) if icon else None,
        category=str(data["category"]) if data.get("category") else None,
        ports=_ports(data.get("ports")),
        match=match,
        probe=probe,
        source=source,
    )


def load(*dirs: Path) -> list[Fingerprint]:
    """All fingerprints from the directories; a later directory wins for the same id. Broken files
    are skipped with a warning, so one bad own file does not stop the scanner."""
    found: dict[str, Fingerprint] = {}
    for d in dirs:
        if not d.is_dir():
            continue
        for f in sorted(d.glob("*.y*ml")):
            try:
                fp = parse(yaml.safe_load(f.read_text(encoding="utf-8")), source=str(f))
            except Exception as e:
                log.warning("fingerprint %s skipped: %s", f, e)
                continue
            found[fp.id] = fp
    return sorted(found.values(), key=lambda fp: fp.id)


def by_id(fingerprints: list[Fingerprint]) -> dict[str, Fingerprint]:
    return {fp.id: fp for fp in fingerprints}


def _rank(rule: Rule) -> int:
    if rule.title is not None:
        return 0
    if rule.server is not None or rule.header:
        return 1
    return 2


def match_passive(
    fingerprints: list[Fingerprint], title: str | None, headers: dict[str, str], body: str
) -> tuple[Fingerprint, str] | None:
    """Title rules of all fingerprints first, then header rules, then body rules (see the README)."""
    for rank in range(3):
        for fp in fingerprints:
            for rule in fp.match:
                if _rank(rule) == rank and rule.matches(title, headers, body):
                    return fp, rule.reason()
    return None
