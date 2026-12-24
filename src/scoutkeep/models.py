"""Database tables. Every change here needs an Alembic migration in migrations/versions.

Times are stored as naive UTC (datetime.now(UTC) without tzinfo), the same in SQLite and MySQL.
"""

from __future__ import annotations

from datetime import UTC, datetime

from sqlalchemy import (
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    LargeBinary,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, deferred, mapped_column, relationship


def utcnow() -> datetime:
    return datetime.now(UTC).replace(tzinfo=None)


class Base(DeclarativeBase):
    pass


class WorkerHeartbeat(Base):
    """One row per worker process, so the web UI can show whether the scanner is alive."""

    __tablename__ = "worker_heartbeat"

    name: Mapped[str] = mapped_column(String(64), primary_key=True)
    version: Mapped[str] = mapped_column(String(32))
    started_at: Mapped[datetime] = mapped_column(DateTime)
    seen_at: Mapped[datetime] = mapped_column(DateTime)


class ScanRun(Base):
    """Scan history: when, how long, how many findings.

    The web UI asks for a scan by adding a row with status "queued"; the worker picks it up. To stop a
    running scan the web UI sets status "cancel"; the worker sees it at the next progress update.
    """

    __tablename__ = "scan_run"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    kind: Mapped[str] = mapped_column(String(16))  # "full" or "status"
    started_at: Mapped[datetime] = mapped_column(DateTime)  # queued_at until the worker starts it
    finished_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    found: Mapped[int] = mapped_column(Integer, default=0)
    error: Mapped[str | None] = mapped_column(String(1000), nullable=True)
    # queued, running, cancel, done, cancelled, failed
    status: Mapped[str] = mapped_column(String(16), default="done", index=True)
    trigger: Mapped[str] = mapped_column(String(16), default="schedule")  # schedule, manual, api
    new: Mapped[int] = mapped_column(Integer, default=0)
    total: Mapped[int] = mapped_column(Integer, default=0)  # connections to try
    done: Mapped[int] = mapped_column(Integer, default=0)  # connections tried so far
    slow: Mapped[int] = mapped_column(Integer, default=0)  # connections that ran into the timeout


class Setting(Base):
    """Settings changed in the UI (scan ranges, ports, ...), as JSON text. See scoutkeep.settings."""

    __tablename__ = "setting"

    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    value: Mapped[str] = mapped_column(Text)


class AdminUser(Base):
    __tablename__ = "admin_user"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(64), unique=True)
    password_hash: Mapped[str] = mapped_column(String(255))
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)


class Service(Base):
    """Something the scanner found: an open TCP port, with what it learned over HTTP(S).

    state: new (shown under Newly discovered), later, ignored (never suggested again), accepted (a
    tile exists).
    """

    __tablename__ = "service"
    __table_args__ = (UniqueConstraint("host", "port", name="uq_service_host_port"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    host: Mapped[str] = mapped_column(String(45))
    port: Mapped[int] = mapped_column(Integer)
    scheme: Mapped[str | None] = mapped_column(String(8), nullable=True)  # http, https, None = no web
    title: Mapped[str | None] = mapped_column(String(255), nullable=True)
    server: Mapped[str | None] = mapped_column(String(255), nullable=True)
    status_code: Mapped[int | None] = mapped_column(Integer, nullable=True)
    redirect: Mapped[str | None] = mapped_column(String(500), nullable=True)
    fingerprint: Mapped[str | None] = mapped_column(String(64), nullable=True)
    match_reason: Mapped[str | None] = mapped_column(String(255), nullable=True)
    # when the probes last ran to the end; with the same title and Server header they are not sent
    # again for a week (see discovery.probe_skips)
    probed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    # deferred: loaded only when used, lists of services stay small
    favicon: Mapped[bytes | None] = deferred(mapped_column(LargeBinary, nullable=True))
    favicon_type: Mapped[str | None] = mapped_column(String(64), nullable=True)
    state: Mapped[str] = mapped_column(String(16), default="new", index=True)
    first_seen: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(DateTime, default=utcnow)
    state_changed_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)

    tile: Mapped[Tile | None] = relationship(back_populates="service", uselist=False)

    @property
    def address(self) -> str:
        return f"{self.host}:{self.port}"

    @property
    def url(self) -> str:
        scheme = self.scheme or "http"
        default = {"http": 80, "https": 443}[scheme]
        return f"{scheme}://{self.host}" + ("" if self.port == default else f":{self.port}") + "/"


class Category(Base):
    __tablename__ = "category"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(64), unique=True)
    position: Mapped[int] = mapped_column(Integer, default=0)

    tiles: Mapped[list[Tile]] = relationship(back_populates="category", order_by="Tile.position")


class Tile(Base):
    """A tile on the dashboard, from an accepted service or made by hand.

    icon_kind: lib (icon_ref = slug in the dashboard-icons collection), favicon (the service's),
    letter (initials on the category colour).

    url is where the service was found (scanner and status check use it), public_url an optional
    second address, e.g. a subdomain on a reverse proxy; if set, the tile opens that one.
    """

    __tablename__ = "tile"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(100))
    url: Mapped[str] = mapped_column(String(500))
    public_url: Mapped[str | None] = mapped_column(String(500), nullable=True)
    category_id: Mapped[int] = mapped_column(ForeignKey("category.id"))
    position: Mapped[int] = mapped_column(Integer, default=0)
    icon_kind: Mapped[str] = mapped_column(String(16), default="letter")
    icon_ref: Mapped[str | None] = mapped_column(String(100), nullable=True)
    service_id: Mapped[int | None] = mapped_column(
        ForeignKey("service.id", ondelete="SET NULL"), nullable=True, unique=True
    )
    # Status check: True online, False offline, None not checked yet (or nothing to check).
    online: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    latency_ms: Mapped[float | None] = mapped_column(Float, nullable=True)
    checked_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    last_seen: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow)

    category: Mapped[Category] = relationship(back_populates="tiles")
    service: Mapped[Service | None] = relationship(back_populates="tile")

    @property
    def link(self) -> str:
        """What a click on the tile opens."""
        return self.public_url or self.url
