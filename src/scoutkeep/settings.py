"""Settings that are changed in the UI and stored in the database (table "setting", JSON values).

Settings that only the operator changes (paths, database, intervals) come from SCOUTKEEP_*
environment variables instead, see config.py.
"""

from __future__ import annotations

import json
import secrets
from dataclasses import asdict, dataclass, field

from sqlalchemy.orm import Session

from .models import Setting

# The usual ports of the shipped fingerprints (a test checks that). Every port costs about 2 s on a
# /24 where nothing answers, with the default speed below.
DEFAULT_PORTS = [
    80, 81, 443, 1880, 2283, 3000, 3001, 5000, 5001, 7575, 8000, 8006, 8007, 8080, 8096, 8123, 8443,
    9000, 9001, 9090, 9443, 32400,
]  # fmt: skip


@dataclass
class ScanRange:
    name: str
    spec: str  # CIDR (192.0.2.0/24), span (192.0.2.10-192.0.2.99) or one address


@dataclass
class Exclusion:
    address: str
    note: str = ""


@dataclass
class ScanSettings:
    ranges: list[ScanRange] = field(default_factory=list)
    exclusions: list[Exclusion] = field(default_factory=list)
    ports: list[int] = field(default_factory=lambda: list(DEFAULT_PORTS))
    concurrency: int = 128  # connections at the same time (a silent /24 x 22 ports: about 45 s)
    rate: int = 200  # new connections per second at most (IDS/IPS, CrowdSec)
    timeout: float = 1.0  # seconds per TCP connection

    @classmethod
    def from_dict(cls, d: dict) -> ScanSettings:
        base = cls()
        return cls(
            ranges=[ScanRange(**r) for r in d.get("ranges", [])],
            exclusions=[Exclusion(**e) for e in d.get("exclusions", [])],
            ports=[int(p) for p in d.get("ports", base.ports)],
            concurrency=int(d.get("concurrency", base.concurrency)),
            rate=int(d.get("rate", base.rate)),
            timeout=float(d.get("timeout", base.timeout)),
        )


def get_json(s: Session, key: str, default=None):
    row = s.get(Setting, key)
    return default if row is None else json.loads(row.value)


def set_json(s: Session, key: str, value) -> None:
    row = s.get(Setting, key)
    text = json.dumps(value, ensure_ascii=False)
    if row is None:
        s.add(Setting(key=key, value=text))
    else:
        row.value = text


def load_scan(s: Session) -> ScanSettings:
    return ScanSettings.from_dict(get_json(s, "scan", {}))


def save_scan(s: Session, scan: ScanSettings) -> None:
    set_json(s, "scan", asdict(scan))


def load_scanned(s: Session) -> ScanSettings | None:
    """Ranges and exclusions of the last finished scan. They differ from load_scan() after a change in
    the UI until the next scan. None: no scan has finished yet (or only with an older version)."""
    d = get_json(s, "scanned")
    return None if d is None else ScanSettings.from_dict(d)


def save_scanned(s: Session, scan: ScanSettings) -> None:
    set_json(s, "scanned", asdict(scan))


def secret_key(s: Session) -> str:
    """Key for signing the login cookie; made once and kept in the database."""
    key = get_json(s, "secret_key")
    if key is None:
        key = secrets.token_hex(32)
        set_json(s, "secret_key", key)
        s.flush()
    return key
