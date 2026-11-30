"""Issue #2: users whose password was chosen by someone else must replace it before doing anything else."""
from __future__ import annotations

from fastapi.testclient import TestClient

from app.main import app

from .conftest import login


def _new_user(client, name: str, role: str = "analyst") -> str:
    ha = login(client, "admin")
    r = client.post("/api/admin/users", headers=ha, json={"username": name, "password": "Admin-chosen-1", "role": role})
    assert r.status_code == 200
    return r.json()["id"]


def test_admin_created_user_must_change_password_first(client):
    _new_user(client, "fresh-analyst")
    with TestClient(app) as c:
        r = c.post("/api/auth/login", json={"username": "fresh-analyst", "password": "Admin-chosen-1"})
        assert r.status_code == 200 and r.json()["must_change_password"] is True
        h = {"X-CSRF-Token": r.json()["csrf_token"]}
        # everything except the auth endpoints is blocked
        for method, path in [("GET", "/api/dashboard"), ("GET", "/api/analyses"), ("GET", "/api/samples")]:
            blocked = c.request(method, path, headers=h)
            assert blocked.status_code == 403 and blocked.json()["error"]["code"] == "PASSWORD_CHANGE_REQUIRED"
        assert c.get("/api/auth/me").json()["must_change_password"] is True
        # changing the password lifts the restriction in the same session
        ok = c.post("/api/auth/password", headers=h, json={"current_password": "Admin-chosen-1",
                                                           "new_password": "My-own-choice-7"})
        assert ok.status_code == 200
        assert c.get("/api/auth/me").json()["must_change_password"] is False
        assert c.get("/api/dashboard").status_code == 200


def test_flag_survives_relogin_until_changed(client):
    _new_user(client, "lazy-viewer", "viewer")
    with TestClient(app) as c:
        c.post("/api/auth/login", json={"username": "lazy-viewer", "password": "Admin-chosen-1"})
        c.post("/api/auth/logout", headers={"X-CSRF-Token": c.get("/api/auth/me").json()["csrf_token"]})
        r = c.post("/api/auth/login", json={"username": "lazy-viewer", "password": "Admin-chosen-1"})
        assert r.json()["must_change_password"] is True
        assert c.get("/api/dashboard").json()["error"]["code"] == "PASSWORD_CHANGE_REQUIRED"


def test_existing_users_are_not_flagged(client):
    login(client, "analyst")  # seeded directly in conftest: chose their own password
    assert client.get("/api/auth/me").json()["must_change_password"] is False
    assert client.get("/api/dashboard").status_code == 200


def test_demo_users_are_flagged(tmp_path, monkeypatch):
    import sqlite3

    from app.config import settings
    monkeypatch.setattr(type(settings), "db_path", property(lambda self: tmp_path / "d.db"), raising=False)
    monkeypatch.setattr(type(settings), "sample_dir", property(lambda self: tmp_path / "s"), raising=False)
    from app.db import init_db
    from scripts.create_user import create
    init_db()
    create("demo-admin", "Demo-pass-1234", "admin", must_change=True)
    create("self-chosen", "Own-pass-1234", "admin")
    rows = dict(sqlite3.connect(tmp_path / "d.db").execute("SELECT username, must_change_password FROM users"))
    assert rows == {"demo-admin": 1, "self-chosen": 0}
