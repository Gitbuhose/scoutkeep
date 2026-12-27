"""Backup of what the admin has set up, as one JSON file, and loading it into another installation.

The file does not depend on the database: a newer version reads an older file, and a backup from SQLite
loads into MySQL. In it: categories and tiles, found services with their state (also what was put under
Later or Hidden), the favicons of those with a tile, the scan settings and own fingerprints. Not in it:
the admin password and the key of the login cookies (a new installation sets its own), the scan history,
the icon cache, and what the operator sets in SCOUTKEEP_* variables.

A new column of tile or service that is worth keeping belongs here, too (a test names the ones left out).
FORMAT only goes up when an older version would misread the file; fields it does not know are skipped.
"""

from __future__ import annotations

import base64
import binascii
import contextlib
import errno
import ipaddress
import itertools
import json
import logging
import os
import re
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Literal
from urllib.parse import urlsplit

from pydantic import AfterValidator, BaseModel, Field, ValidationError
from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session, selectinload

from . import __version__, discovery
from .config import get_settings
from .models import Category, ScanRun, Service, Setting, Tile, utcnow
from .scanner import targets
from .scanner.core import MAX_CONCURRENCY, sniff_image
from .settings import Exclusion, ScanRange, ScanSettings, load_scan, save_scan

log = logging.getLogger(__name__)

APP = "scoutkeep"
FORMAT = 1
MAX_BYTES = 64 * 1024 * 1024  # of a file to load; favicons are the bulk of it, up to 80 kB as text each
KEEP_COPIES = 5  # of the state before a backup was loaded, in <data_dir>/backups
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


def _icon_ref(v: str | None) -> str | None:
    """Only a hint for the icon collection: one that cannot be a name there is no reason to refuse a file."""
    return v if v and re.fullmatch(r"[a-z0-9][a-z0-9-]{0,99}", v) else None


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
    icon_ref: Annotated[str | None, AfterValidator(_icon_ref)] = None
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
    services = list(s.scalars(select(Service).order_by(Service.id)))
    # only for tiles: the next scan fetches those of the suggestions again
    favicons = dict(
        s.execute(
            select(Service.id, Service.favicon).where(
                Service.state == "accepted", Service.favicon.is_not(None)
            )
        ).all()
    )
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
                "favicon": base64.b64encode(favicons[svc.id]).decode() if svc.id in favicons else None,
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


def keep_copy(s: Session, folder: Path, fingerprints_dir: Path) -> Path | None:
    """Before a backup is loaded: what is there now, as a backup file in the data directory, so that
    the wrong file is not the end of it. The newest KEEP_COPIES stay. None: nothing to keep yet (a new
    installation)."""
    used = s.scalar(select(func.count()).select_from(Service)) or s.scalar(
        select(func.count()).select_from(Tile)
    )
    if not used and load_scan(s) == ScanSettings() and not _own_fingerprints(fingerprints_dir):
        return None
    folder.mkdir(parents=True, exist_ok=True)
    # to the microsecond: the names sort by time, also two copies of the same second
    path = folder / f"before-restore-{utcnow():%Y%m%d-%H%M%S-%f}.json"
    tmp = folder / f".{path.name}.tmp"
    try:
        tmp.touch(mode=0o600)  # it holds the addresses of the network
        tmp.write_bytes(dump(s, fingerprints_dir))
        tmp.replace(path)
    finally:
        tmp.unlink(missing_ok=True)
    for old in sorted(folder.glob("before-restore-*.json"))[:-KEEP_COPIES]:
        with contextlib.suppress(OSError):
            old.unlink()
    log.info("the state before loading a backup is kept in %s", path)
    return path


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
    transaction of the caller. Own fingerprint files with the same name are replaced, others stay."""
    discovery.cancel_scan(s)  # it runs with the old ranges, and its results belong to the old services
    # New ids: a browser keeps favicons for an hour under the id of the service, and a page that is still
    # open must not delete or rename something else.
    service_ids, tile_ids, category_ids = (
        itertools.count((s.scalar(select(func.max(table.id))) or 0) + 1)
        for table in (Service, Tile, Category)
    )
    for table in (Service, Tile, Category):  # services first, like the worker: no deadlock on MySQL
        s.execute(delete(table))
    # what the last scan tried says nothing about the loaded services (network map: "not scanned yet")
    s.execute(delete(Setting).where(Setting.key == "scanned"))

    services: dict[str, Service] = {}
    for entry in backup.services:
        svc = Service(
            id=next(service_ids),
            **{k: getattr(entry, k) for k in SERVICE_FIELDS},
            **_favicon(entry.favicon),
        )
        if svc.state == "accepted":
            svc.state = "later"  # until its tile turns up below
        services[svc.address] = svc
        s.add(svc)
    s.flush()
    for entry in (c for c in backup.categories if c.tiles):
        # The database decides what the same name is: MySQL does not tell "Tools" from "tools".
        cat = s.scalars(select(Category).where(Category.name == entry.name)).first()
        if cat is None:
            cat = Category(id=next(category_ids), name=entry.name)
            cat.position = cat.id  # they count up
            s.add(cat)
        for t in entry.tiles:
            tile = Tile(id=next(tile_ids), category=cat, **{k: getattr(t, k) for k in TILE_FIELDS})
            tile.position = tile.id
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
    # The first scan of an installation waits for the admin, who may have addresses to skip; here they
    # are entered already. Without this one, the interval scan would never begin.
    if scan.ranges and get_settings().scan_interval > 0:
        # not request_scan(): the scan that was just cancelled may still be winding down
        s.add(ScanRun(kind="full", status="queued", trigger="manual", started_at=utcnow()))
    s.flush()
    _write_fingerprints(backup.fingerprints, fingerprints_dir)  # last, when the database has taken everything


def _write_fingerprints(files: dict[str, str], folder: Path) -> None:
    """All or nothing, as far as a file system can: the new files only take their place when all of them
    are written."""
    written: list[tuple[Path, Path]] = []
    try:
        for name, text in files.items():
            folder.mkdir(parents=True, exist_ok=True)
            if (folder / name).is_dir():
                raise IsADirectoryError(errno.EISDIR, os.strerror(errno.EISDIR), name)
            tmp = folder / f".{name}.tmp"
            written.append((tmp, folder / name))
            tmp.write_text(text, encoding="utf-8")
        for tmp, target in written:
            tmp.replace(target)
    finally:
        for tmp, _ in written:
            with contextlib.suppress(OSError):
                tmp.unlink(missing_ok=True)
