"""Local admin login: one admin account, password hashed with scrypt, signed session cookie.

The first admin is set in the web UI (/setup, only while no admin exists) or on the command line:

    scoutkeep-admin set-password            # asks for the password
"""

from __future__ import annotations

import argparse
import base64
import getpass
import hashlib
import hmac
import math
import secrets
import sys
import time
from collections.abc import Callable

from sqlalchemy import select
from sqlalchemy.orm import Session

from . import db
from .models import AdminUser
from .settings import secret_key

COOKIE = "scoutkeep_session"
SESSION_SECONDS = 30 * 86400
MIN_PASSWORD = 8
_N, _R, _P = 2**14, 8, 1


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(password.encode(), salt=salt, n=_N, r=_R, p=_P, dklen=32)
    b64 = base64.b64encode
    return f"scrypt${_N}${_R}${_P}${b64(salt).decode()}${b64(dk).decode()}"


def check_password(password: str, stored: str) -> bool:
    try:
        algo, n, r, p, salt, dk = stored.split("$")
        if algo != "scrypt":
            return False
        got = hashlib.scrypt(
            password.encode(), salt=base64.b64decode(salt), n=int(n), r=int(r), p=int(p), dklen=32
        )
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(got, base64.b64decode(dk))


def admin_exists(s: Session) -> bool:
    return s.scalars(select(AdminUser.id)).first() is not None


def set_password(s: Session, password: str, name: str = "admin") -> AdminUser:
    if len(password) < MIN_PASSWORD:
        raise ValueError(f"the password needs at least {MIN_PASSWORD} characters")
    user = s.scalars(select(AdminUser).where(AdminUser.name == name)).first()
    if user is None:
        user = AdminUser(name=name, password_hash=hash_password(password))
        s.add(user)
    else:
        user.password_hash = hash_password(password)
    s.flush()
    return user


def authenticate(s: Session, name: str, password: str) -> AdminUser | None:
    user = s.scalars(select(AdminUser).where(AdminUser.name == name)).first()
    if user is None:
        check_password(password, hash_password("x" * MIN_PASSWORD))  # same time with or without user
        return None
    return user if check_password(password, user.password_hash) else None


class Throttle:
    """Against guessing the password: after FREE wrong attempts in a row from one address, it has to wait
    longer after each further one (2, 4, 8 ... at most MAX_WAIT seconds). An attempt counts from its
    start, so many at the same time gain nothing. Kept in memory: a restart forgets it."""

    FREE = 5
    MAX_WAIT = 60.0
    FORGET = 15 * 60.0  # without an attempt for this long, the address starts afresh
    MAX_ADDRESSES = 1000  # kept in memory; then the one without an attempt for the longest goes

    def __init__(self, clock: Callable[[], float] = time.monotonic):
        self.clock = clock
        self.seen: dict[str, tuple[int, float, float]] = {}  # address -> attempts, last one, wait until

    def start(self, address: str) -> int:
        """Call before checking a password. 0: go ahead; otherwise the seconds to wait, and the
        password must not be checked (that attempt does not count)."""
        now = self.clock()
        count, last, until = self.seen.get(address, (0, now, now))
        if now < until:
            return math.ceil(until - now)
        if now - last > self.FORGET:
            count = 0
        count += 1
        wait = min(self.MAX_WAIT, 2.0 ** (count - self.FREE + 1)) if count >= self.FREE else 0.0
        self.seen.pop(address, None)  # so that the dict stays in the order of the last attempts
        if len(self.seen) >= self.MAX_ADDRESSES:
            del self.seen[next(iter(self.seen))]
        self.seen[address] = (count, now, now + wait)
        return 0

    def success(self, address: str) -> None:
        self.seen.pop(address, None)


def _sign(key: str, payload: str) -> str:
    return hmac.new(key.encode(), payload.encode(), hashlib.sha256).hexdigest()


def make_cookie(s: Session, user: AdminUser, now: float | None = None) -> str:
    """user id, expiry and a fingerprint of the password hash: a new password ends old sessions."""
    expires = int((now or time.time()) + SESSION_SECONDS)
    pw = hashlib.sha256(user.password_hash.encode()).hexdigest()[:16]
    payload = f"{user.id}.{expires}.{pw}"
    return f"{payload}.{_sign(secret_key(s), payload)}"


def read_cookie(s: Session, value: str | None, now: float | None = None) -> AdminUser | None:
    if not value:
        return None
    try:
        uid, expires, pw, sig = value.split(".")
        # as bytes: compare_digest refuses text with other characters than ASCII
        if not hmac.compare_digest(sig.encode(), _sign(secret_key(s), f"{uid}.{expires}.{pw}").encode()):
            return None
        if int(expires) < (now or time.time()):
            return None
        user = s.get(AdminUser, int(uid))
    except ValueError:
        return None
    if user is None or hashlib.sha256(user.password_hash.encode()).hexdigest()[:16] != pw:
        return None
    return user


def admin_main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="scoutkeep-admin", description="Manage the ScoutKeep admin login.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sp = sub.add_parser("set-password", help="set (or reset) the admin password")
    sp.add_argument("--name", default="admin")
    args = ap.parse_args(argv)
    if args.cmd == "set-password":
        db.migrate()
        pw = getpass.getpass("New password: ")
        if pw != getpass.getpass("Again: "):
            print("The passwords differ.", file=sys.stderr)
            return 1
        try:
            with db.session() as s, s.begin():
                set_password(s, pw, args.name)
        except ValueError as e:
            print(e, file=sys.stderr)
            return 1
        print(f"Password for {args.name} set.")
    return 0
