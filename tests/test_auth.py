from __future__ import annotations

import threading

import pytest
from sqlalchemy import select

from scoutkeep import auth, db
from scoutkeep.models import Setting


@pytest.fixture(autouse=True)
def schema():
    db.migrate()


def test_hash_and_check():
    h = auth.hash_password("correct horse")
    assert h.startswith("scrypt$") and "correct" not in h
    assert auth.check_password("correct horse", h)
    assert not auth.check_password("wrong horse", h)
    assert not auth.check_password("x", "garbage")


def test_short_password_refused():
    with db.session() as s, pytest.raises(ValueError):
        auth.set_password(s, "short")


def test_cookie_round_trip_tamper_expiry_and_new_password():
    with db.session() as s, s.begin():
        user = auth.set_password(s, "secret-password")
        cookie = auth.make_cookie(s, user, now=1000.0)
        assert auth.read_cookie(s, cookie, now=1001.0).id == user.id
        assert auth.read_cookie(s, cookie, now=1000.0 + auth.SESSION_SECONDS + 1) is None
        uid, exp, pw, sid, sig = cookie.split(".")
        assert auth.read_cookie(s, f"{uid}.{int(exp) + 999}.{pw}.{sid}.{sig}", now=1001.0) is None
        assert auth.read_cookie(s, f"{uid}.{exp}.{pw}.{sig}", now=1001.0) is None  # the form before 0.1.1
        assert auth.read_cookie(s, "nonsense", now=1001.0) is None
        assert auth.read_cookie(s, None) is None
        auth.set_password(s, "another-password")
        assert auth.read_cookie(s, cookie, now=1001.0) is None  # a new password ends old sessions


def test_logging_out_ends_this_session_only():
    with db.session() as s, s.begin():
        user = auth.set_password(s, "secret-password")
        here, there = (auth.make_cookie(s, user, now=1000.0) for _ in range(2))
        auth.end_session(s, here, now=1001.0)
        assert auth.read_cookie(s, here, now=1002.0) is None  # also a copy of the cookie
        assert auth.read_cookie(s, there, now=1002.0).id == user.id
        auth.end_session(s, "nonsense")
        auth.end_session(s, here, now=1003.0)  # twice does no harm


def revoked() -> int:
    with db.session() as s:
        return len(s.scalars(select(Setting).where(Setting.key.startswith(auth.REVOKED))).all())


def test_ended_sessions_are_forgotten_when_they_would_have_expired():
    with db.session() as s, s.begin():
        user = auth.set_password(s, "secret-password")
        old = auth.make_cookie(s, user, now=1000.0)
        auth.end_session(s, old, now=1001.0)
    assert revoked() == 1
    late = 1000.0 + auth.SESSION_SECONDS + 5
    with db.session() as s, s.begin():
        cookies = [auth.make_cookie(s, user, now=late) for _ in range(3)]
        for c in cookies:
            auth.end_session(s, c, now=late + 1)
        assert auth.read_cookie(s, cookies[-1], now=late + 2) is None
    assert revoked() == 4
    with db.session() as s, s.begin():
        auth.forget_ended_sessions(s, now=late + 2)
    assert revoked() == 3  # the expired one is gone
    with db.session() as s:
        assert auth.read_cookie(s, cookies[0], now=late + 2) is None


def test_logouts_at_the_same_time_all_count():
    """One list for all of them would keep only the logout that was written last."""
    with db.session() as s, s.begin():
        user = auth.set_password(s, "secret-password")
        cookies = [auth.make_cookie(s, user) for _ in range(12)]
    together = threading.Barrier(len(cookies))

    def log_out(cookie: str) -> None:
        with db.session() as s, s.begin():
            assert auth.read_cookie(s, cookie) is not None
            together.wait(10)
            auth.end_session(s, cookie)
        with db.session() as s, s.begin():
            auth.forget_ended_sessions(s)

    threads = [threading.Thread(target=log_out, args=(c,)) for c in cookies]
    for t in threads:
        t.start()
    for t in threads:
        t.join(60)
    with db.session() as s:
        assert [auth.read_cookie(s, c) for c in cookies] == [None] * len(cookies)


def test_authenticate():
    with db.session() as s, s.begin():
        auth.set_password(s, "secret-password")
        assert auth.authenticate(s, "admin", "secret-password")
        assert auth.authenticate(s, "admin", "wrong") is None
        assert auth.authenticate(s, "nobody", "secret-password") is None


@pytest.mark.parametrize("value", ["1.2.3.ü", "ü.2.3.4", "1.²." + "3.4", "...", "1.2.3.4.5"])
def test_odd_cookies_are_just_not_logged_in(value):
    with db.session() as s, s.begin():
        auth.set_password(s, "secret-password")
        assert auth.read_cookie(s, value) is None


def test_throttle():
    now = [1000.0]
    t = auth.Throttle(clock=lambda: now[0])
    # started at the same time, before any result is known: only the free ones get through
    assert [t.start("a") for _ in range(8)] == [0, 0, 0, 0, 0, 2, 2, 2]
    assert t.start("b") == 0  # another address is not affected
    waits = []
    for _ in range(7):
        now[0] += t.start("a")
        assert t.start("a") == 0
        waits.append(t.start("a"))
    assert waits == [4, 8, 16, 32, 60, 60, 60]
    now[0] += 60
    t.success("a")
    assert [t.start("a") for _ in range(5)] == [0] * 5
    now[0] += t.FORGET + 1
    assert [t.start("a") for _ in range(5)] == [0] * 5  # starts afresh


def test_throttle_keeps_a_limited_number_of_addresses(monkeypatch):
    monkeypatch.setattr(auth.Throttle, "MAX_ADDRESSES", 3)
    t = auth.Throttle(clock=lambda: 1000.0)
    for address in ("a", "b", "c", "a", "d"):
        t.start(address)
    assert list(t.seen) == ["c", "a", "d"]
