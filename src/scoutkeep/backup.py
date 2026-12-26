"""Backup of what the admin has set up, as one JSON file, and loading it into another installation.

The file does not depend on the database: a newer version reads an older file, and a backup from SQLite
loads into MySQL. In it: categories and tiles, found services with their state (also what was put under
Later or Hidden) and favicon, the scan settings and own fingerprints. Not in it: the admin password and
the key of the login cookies (a new installation sets its own), the scan history, the icon cache, and
what the operator sets in SCOUTKEEP_* variables.

A new column of tile or service that is worth keeping belongs here, too (a test names the ones left out).
FORMAT only goes up when an older version would misread the file; fields it does not know are skipped.
"""

from __future__ import annotations

import base64
import binascii
import ipaddress
import json
import logging
import re
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Literal
from urllib.parse import urlsplit

from pydantic import AfterValidator, BaseModel, Field, ValidationError
from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session, selectinload, undefer

from . import __version__, discovery
from .models import Category, Service, Setting, Tile, utcnow
from .scanner import targets
from .scanner.core import MAX_CONCURRENCY, sniff_image
from .settings import Exclusion, ScanRange, ScanSettings, load_scan, save_scan

log = logging.getLogger(__name__)

APP = "scoutkeep"
FORMAT = 1
MAX_BYTES = 64 * 1024 * 1024  # of a file to load; favicons are the bulk of it, at most 80 kB each
FINGERPRINT_FILE = re.compile(r"[^./\\\0][^/\\\0]{0,95}\.ya?ml")


class BackupError(ValueError):
    """text is an English message with {placeholders} (translated in the web UI), params their values."""

    def __init__(self, text: str, **params: object):
        super().__init__(text.format(**params))
        self.text, self.params = text, params


# --- what a file may hold: checked as strictly as the forms of the UI ---------------------------


def _utc(v: datetime) -> datetime:
    return v.astimezone(UTC).replace(tzinfo=None) if v.tzinfo else v


def _web_address(v: str) -> str:
    u = urlsplit(v)
    if u.scheme not in ("http", "https") or not u.netloc:
        raise ValueError("not an http(s) address")
    return v


def _spec(v: str) -> str:
    targets.parse(v)
    return v


Time = Annotated[datetime, AfterValidator(_utc)]
WebAddress = Annotated[str, Field(max_length=500), AfterValidator(_web_address)]
Spec = Annotated[str, Field(max_length=64), AfterValidator(_spec)]
Port = Annotated[int, Field(ge=1, le=65535)]


class RangeIn(BaseModel):
    name: str = Field(max_length=64)
    spec: Spec


class ExclusionIn(BaseModel):
    address: Spec
    note: str = Field("", max_length=64)


class ScanIn(BaseModel):
    ranges: list[RangeIn] = []
    exclusions: list[ExclusionIn] = []
    ports: list[Port] = Field(min_length=1, max_length=200)
    concurrency: int = Field(ge=1, le=MAX_CONCURRENCY)
    rate: int = Field(ge=1, le=10000)
    timeout: float = Field(ge=0.2, le=10, allow_inf_nan=False)


class ServiceIn(BaseModel):
    host: Annotated[str, AfterValidator(lambda v: str(ipaddress.ip_address(v)))]
    port: Port
    scheme: Literal["http", "https"] | None = None
    title: str | None = Field(None, max_length=255)
    server: str | None = Field(None, max_length=255)
    status_code: int | None = Field(None, ge=0, le=999)
    redirect: str | None = Field(None, max_length=500)
    fingerprint: str | None = Field(None, max_length=64)
    match_reason: str | None = Field(None, max_length=255)
    probed_at: Time | None = None
    favicon: str | None = None  # base64
    state: Literal["new", "later", "ignored", "accepted"]
    first_seen: Time
    last_seen: Time
    state_changed_at: Time


class TileIn(BaseModel):
    name: str = Field(min_length=1, max_length=100)
    url: WebAddress
    public_url: WebAddress | None = None
    icon_kind: Literal["lib", "favicon", "letter"] = "letter"
    icon_ref: str | None = Field(None, max_length=100, pattern=r"^[a-z0-9][a-z0-9-]*$")
    last_seen: Time | None = None
    created_at: Time
    service: str | None = None  # host:port of an entry in services


class CategoryIn(BaseModel):
    name: str = Field(min_length=1, max_length=64)
    tiles: list[TileIn]


class Head(BaseModel):
    app: Literal["scoutkeep"]
    format: int


class Backup(Head):
    scan: ScanIn
    categories: list[CategoryIn]
    services: list[ServiceIn]
    fingerprints: dict[str, str] = {}


# --- save ---------------------------------------------------------------------------------------

# Everything of a tile or service that a backup keeps under the same name.
TILE_FIELDS = ("name", "url", "public_url", "icon_kind", "icon_ref", "last_seen", "created_at")
SERVICE_FIELDS = (
    "host", "port", "scheme", "title", "server", "status_code", "redirect", "fingerprint", "match_reason",
    "probed_at", "state", "first_seen", "last_seen", "state_changed_at",
)  # fmt: skip


def _values(row: object, fields: tuple[str, ...]) -> dict:
    out = {}
    for name in fields:
        v = getattr(row, name)
        out[name] = v.isoformat() + "Z" if isinstance(v, datetime) else v
    return out


def dump(s: Session, fingerprints_dir: Path) -> bytes:
    services = list(s.scalars(select(Service).options(undefer(Service.favicon)).order_by(Service.id)))
    address = {svc.id: svc.address for svc in services}
    cats = s.scalars(
        select(Category).options(selectinload(Category.tiles)).order_by(Category.position, Category.id)
    )
    data = {
        "app": APP,
        "format": FORMAT,
        "version": __version__,
        "created_at": utcnow().isoformat(timespec="seconds") + "Z",
        "scan": asdict(load_scan(s)),
        "categories": [
            {
                "name": cat.name,
                "tiles": [
                    {**_values(tile, TILE_FIELDS), "service": address.get(tile.service_id)}
                    for tile in cat.tiles
                ],
            }
            for cat in cats
        ],
        "services": [
            {
                **_values(svc, SERVICE_FIELDS),
                "favicon": base64.b64encode(svc.favicon).decode() if svc.favicon else None,
            }
            for svc in services
        ],
        "fingerprints": _own_fingerprints(fingerprints_dir),
    }
    return json.dumps(data, ensure_ascii=False, indent=1).encode()


def _own_fingerprints(folder: Path) -> dict[str, str]:
    out = {}
    for f in sorted(folder.glob("*.y*ml")) if folder.is_dir() else []:
        if not FINGERPRINT_FILE.fullmatch(f.name):
            continue
        try:
            out[f.name] = f.read_text(encoding="utf-8")
        except (OSError, ValueError) as e:
            log.warning("fingerprint %s is not in the backup: %s", f, e)
    return out


# --- load ---------------------------------------------------------------------------------------


def read(data: bytes) -> Backup:
    """Check a file completely, before anything is changed. Raises BackupError."""
    if len(data) > MAX_BYTES:
        raise BackupError("The file is larger than {n} MB, that is not a backup.", n=MAX_BYTES // 1024**2)
    try:
        head = Head.model_validate_json(data)
    except ValidationError:
        raise BackupError("This file is not a ScoutKeep backup.") from None
    if head.format > FORMAT:
        raise BackupError("This backup comes from a newer version. Please update ScoutKeep first.")
    try:
        backup = Backup.model_validate_json(data)
    except ValidationError as e:
        where = ".".join(str(x) for x in e.errors()[0]["loc"])
        log.warning("backup refused: %s", e.errors(include_input=False, include_url=False)[:5])
        raise BackupError("The backup is damaged ({where}). Nothing was changed.", where=where) from None
    except OverflowError:  # a time that does not exist in UTC
        raise BackupError("The backup is damaged ({where}). Nothing was changed.", where="time") from None
    for name in backup.fingerprints:
        if not FINGERPRINT_FILE.fullmatch(name):
            raise BackupError("The backup is damaged ({where}). Nothing was changed.", where="fingerprints")
    return backup


def _favicon(text: str | None) -> dict:
    """The type is read from the image itself; what is not an image is left out."""
    try:
        data = base64.b64decode(text or "", validate=True)
    except (binascii.Error, ValueError):
        return {}
    kind = sniff_image(data) if data else None
    return {"favicon": data, "favicon_type": kind} if kind else {}


def restore(s: Session, backup: Backup, fingerprints_dir: Path) -> None:
    """Replace tiles, categories, services and scan settings by those of the backup. Runs in the
    transaction of the caller; own fingerprint files with other names stay."""
    discovery.cancel_scan(s)  # it runs with the old ranges, and its results belong to the old services
    # New ids: browsers keep favicons for an hour under the id of the service.
    first_id = (s.scalar(select(func.max(Service.id))) or 0) + 1
    for table in (Tile, Category, Service):
        s.execute(delete(table))
    # what the last scan tried says nothing about the loaded services (network map: "not scanned yet")
    s.execute(delete(Setting).where(Setting.key == "scanned"))

    services: dict[str, Service] = {}
    for i, entry in enumerate(backup.services):
        svc = Service(
            id=first_id + i,
            **{k: getattr(entry, k) for k in SERVICE_FIELDS},
            **_favicon(entry.favicon),
        )
        if svc.state == "accepted":
            svc.state = "later"  # until its tile turns up below
        services[svc.address] = svc
        s.add(svc)
    s.flush()
    for cpos, entry in enumerate(c for c in backup.categories if c.tiles):
        cat = Category(name=entry.name, position=cpos)
        s.add(cat)
        for tpos, t in enumerate(entry.tiles):
            tile = Tile(category=cat, position=tpos, **{k: getattr(t, k) for k in TILE_FIELDS})
            svc = services.pop(t.service, None) if t.service else None  # one tile per service
            if svc is not None:
                tile.service, svc.state = svc, "accepted"
            s.add(tile)
    scan = backup.scan
    save_scan(
        s,
        ScanSettings(
            ranges=[ScanRange(**r.model_dump()) for r in scan.ranges],
            exclusions=[Exclusion(**e.model_dump()) for e in scan.exclusions],
            ports=scan.ports,
            concurrency=scan.concurrency,
            rate=scan.rate,
            timeout=scan.timeout,
        ),
    )
    s.flush()
    # last, when the database has taken everything
    for name, text in backup.fingerprints.items():
        fingerprints_dir.mkdir(parents=True, exist_ok=True)
        tmp = fingerprints_dir / f".{name}.tmp"
        tmp.write_text(text, encoding="utf-8")
        tmp.replace(fingerprints_dir / name)
