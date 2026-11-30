"""Issue #3: list endpoints report the full count so the UI can page through it."""
from __future__ import annotations

import uuid

from .conftest import login

PAGE = "<html><head><title>{}</title></head><body><a href='https://example.org'>x</a></body></html>"


def _upload(client, h, n: int) -> str:
    tag = uuid.uuid4().hex[:10]
    for i in range(n):
        r = client.post("/api/samples", headers=h, files={"file": (f"pg-{tag}-{i}.html", PAGE.format(f"{tag}-{i}").encode(), "text/html")},
                        data={"analyze": "true"})
        assert r.status_code == 200
    return tag


def test_analyses_total_and_paging(client):
    h = login(client, "analyst")
    tag = _upload(client, h, 5)
    first = client.get(f"/api/analyses?q={tag}&limit=2&offset=0").json()
    assert first["total"] == 5 and len(first["items"]) == 2 and first["offset"] == 0 and first["limit"] == 2
    last = client.get(f"/api/analyses?q={tag}&limit=2&offset=4").json()
    assert last["total"] == 5 and len(last["items"]) == 1
    ids = {a["id"] for off in (0, 2, 4) for a in client.get(f"/api/analyses?q={tag}&limit=2&offset={off}").json()["items"]}
    assert len(ids) == 5  # pages don't overlap or skip


def test_analyses_total_respects_filters(client):
    h = login(client, "analyst")
    _upload(client, h, 3)
    data = client.get("/api/analyses").json()
    assert data["total"] == sum(data["counts"].values())
    for decision, n in data["counts"].items():
        assert client.get(f"/api/analyses?decision={decision}").json()["total"] == n


def test_samples_total(client):
    h = login(client, "analyst")
    before = client.get("/api/samples").json()["total"]
    unl = client.get("/api/samples?label=unlabeled").json()["total"]
    _upload(client, h, 3)
    r = client.get("/api/samples?limit=1").json()
    assert r["total"] == before + 3 and len(r["items"]) == 1
    assert client.get("/api/samples?label=unlabeled").json()["total"] == unl + 3
