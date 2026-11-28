from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

import app.auth as auth_module
from app.auth import get_current_user
from app.routers import investigations
from main import app


class FakeQuery:
    def __init__(self, rows):
        self.rows = rows

    def select(self, *a, **k):
        return self

    def eq(self, *a, **k):
        return self

    def limit(self, *a, **k):
        return self

    def order(self, *a, **k):
        return self

    def execute(self):
        return SimpleNamespace(data=self.rows)


class FakeSupabase:
    def __init__(self, tables):
        self.tables = tables

    def table(self, name):
        return FakeQuery(self.tables.get(name, []))


@pytest.fixture
def client():
    return TestClient(app)


@pytest.fixture
def as_user():
    app.dependency_overrides[get_current_user] = lambda: SimpleNamespace(id="user-1")
    yield
    app.dependency_overrides.clear()


def test_health(client):
    r = client.get("/health")
    assert r.status_code == 200
    assert r.json() == {"status": "ok"}


def test_creating_requires_a_token(client):
    r = client.post("/investigations", json={"url": "https://example.com"})
    assert r.status_code == 401
    assert r.json()["detail"] == "Missing bearer token"


def test_reading_a_private_investigation_requires_a_token(client):
    assert client.get("/investigations/CQ-2026-ABC").status_code == 401


def test_garbage_token_is_rejected(client, monkeypatch):
    def bad_get_user(token):
        raise Exception("invalid jwt")

    monkeypatch.setattr(auth_module, "supabase", SimpleNamespace(auth=SimpleNamespace(get_user=bad_get_user)))
    r = client.post(
        "/investigations", json={"url": "https://example.com"}, headers={"Authorization": "Bearer garbage"}
    )
    assert r.status_code == 401
    assert r.json()["detail"] == "Invalid token"


def test_token_with_no_user_is_rejected(client, monkeypatch):
    monkeypatch.setattr(
        auth_module,
        "supabase",
        SimpleNamespace(auth=SimpleNamespace(get_user=lambda token: SimpleNamespace(user=None))),
    )
    r = client.post(
        "/investigations", json={"url": "https://example.com"}, headers={"Authorization": "Bearer x"}
    )
    assert r.status_code == 401


@pytest.mark.parametrize("bad_url", ["example.com", "ftp://example.com", "javascript:alert(1)", ""])
def test_invalid_urls_are_rejected(client, as_user, bad_url):
    assert client.post("/investigations", json={"url": bad_url}).status_code == 400


def test_overlong_url_is_rejected(client, as_user):
    r = client.post("/investigations", json={"url": "https://example.com/" + "a" * 2100})
    assert r.status_code == 400


def test_missing_body_is_rejected(client, as_user):
    assert client.post("/investigations", json={}).status_code == 422


def test_unknown_public_report_returns_404(client, monkeypatch):
    monkeypatch.setattr(investigations, "supabase", FakeSupabase({"investigations": []}))
    assert client.get("/reports/CQ-2026-DOESNOTEXIST").status_code == 404


def test_public_report_shape_and_privacy(client, monkeypatch):
    tables = {
        "investigations": [{
            "id": "internal-uuid",
            "investigation_code": "CQ-2026-ABC",
            "owner_id": "user-1",
            "target_url": "https://example.com",
            "status": "complete",
            "risk_level": "Low",
            "confidence": 100,
            "significant_indicators": 0,
            "conclusion": "ok",
            "created_at": "2026-11-25T10:00:00+00:00",
        }],
        "evidence_items": [
            {"severity": "High", "title": "H", "body": "hb", "why_it_matters": "hw"},
            {"severity": "Low", "title": "L", "body": "lb", "why_it_matters": "lw"},
        ],
        "timeline_events": [{"event_time": "10:00:00", "description": "D"}],
        "intelligence_data": [{"module": "dns", "key": "A records", "value": "1.2.3.4"}],
    }
    monkeypatch.setattr(investigations, "supabase", FakeSupabase(tables))
    r = client.get("/reports/CQ-2026-ABC")
    assert r.status_code == 200
    body = r.json()
    assert body["evidence"]["High"][0]["title"] == "H"
    assert body["evidence"]["Medium"] == []
    assert body["evidence"]["Low"][0]["why_it_matters"] == "lw"
    assert body["timeline"] == [{"time": "10:00:00", "description": "D"}]
    assert body["intelligence"]["dns"] == [{"key": "A records", "value": "1.2.3.4"}]
    assert "owner_id" not in body
    assert "id" not in body


def test_rate_limit_applies_to_creation(client, as_user, monkeypatch):
    from app.ratelimit import RateLimiter

    monkeypatch.setattr(investigations, "limiter", RateLimiter(0, 60))
    r = client.post("/investigations", json={"url": "https://example.com"})
    assert r.status_code == 429
