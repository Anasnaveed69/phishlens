"""Issue #4: sliding idle timeout with an absolute cap."""
from __future__ import annotations

from datetime import datetime, timedelta, UTC

from fastapi.testclient import TestClient

from app.config import settings
from app.db import get_conn, read_conn
from app.main import app
from app.security.sessions import COOKIE_NAME, _hash

from .conftest import PASSWORDS


def _session(c: TestClient):
    r = c.post("/api/auth/login", json={"username": "viewer", "password": PASSWORDS["viewer"]})
    assert r.status_code == 200
    return _hash(c.cookies.get(COOKIE_NAME)), r


def _set(token_hash, **cols):
    with get_conn() as conn:
        for k, v in cols.items():
            conn.execute(f"UPDATE sessions SET {k} = ? WHERE token_hash = ?",  # noqa: S608 (test-only, fixed names)
                         (v.isoformat(timespec="seconds"), token_hash))


def _expires(token_hash) -> datetime:
    with read_conn() as conn:
        return datetime.fromisoformat(conn.execute("SELECT expires_at FROM sessions WHERE token_hash = ?",
                                                   (token_hash,)).fetchone()[0])


def test_cookie_lives_for_absolute_cap_and_login_reports_both_limits():
    with TestClient(app) as c:
        _, r = _session(c)
        assert f"Max-Age={settings.session_max_hours * 3600}" in r.headers["set-cookie"]
        body = r.json()
        assert body["session_ttl_minutes"] == settings.session_ttl_minutes
        assert body["session_max_hours"] == settings.session_max_hours


def test_activity_slides_the_idle_deadline():
    with TestClient(app) as c:
        th, _ = _session(c)
        now = datetime.now(UTC)
        _set(th, expires_at=now + timedelta(minutes=5))           # user went quiet 25 min ago
        assert c.get("/api/auth/me").status_code == 200           # ...then came back
        assert _expires(th) > now + timedelta(minutes=settings.session_ttl_minutes - 1)


def test_idle_session_expires():
    with TestClient(app) as c:
        th, _ = _session(c)
        _set(th, expires_at=datetime.now(UTC) - timedelta(seconds=1))
        assert c.get("/api/auth/me").status_code == 401


def test_absolute_cap_is_never_exceeded():
    with TestClient(app) as c:
        th, _ = _session(c)
        now = datetime.now(UTC)
        created = now - timedelta(hours=settings.session_max_hours, minutes=-10)  # signed in 7h50m ago
        _set(th, created_at=created, expires_at=now + timedelta(minutes=2))
        assert c.get("/api/auth/me").status_code == 200
        assert _expires(th) <= created + timedelta(hours=settings.session_max_hours)   # slid only to the cap
        _set(th, expires_at=created + timedelta(hours=settings.session_max_hours) - timedelta(minutes=11))
        assert c.get("/api/auth/me").status_code == 401                                 # past the cap: out


def test_refresh_is_throttled_to_once_a_minute():
    with TestClient(app) as c:
        th, _ = _session(c)
        first = _expires(th)
        for _ in range(5):
            c.get("/api/auth/me")
        assert _expires(th) == first   # fresh session: nothing to slide yet, no writes
