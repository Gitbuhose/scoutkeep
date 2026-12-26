from __future__ import annotations

import pytest

from scoutkeep import auth, db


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
        uid, exp, pw, sig = cookie.split(".")
        assert auth.read_cookie(s, f"{uid}.{int(exp) + 999}.{pw}.{sig}", now=1001.0) is None
        assert auth.read_cookie(s, "nonsense", now=1001.0) is None
        assert auth.read_cookie(s, None) is None
        auth.set_password(s, "another-password")
        assert auth.read_cookie(s, cookie, now=1001.0) is None  # a new password ends old sessions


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
