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
