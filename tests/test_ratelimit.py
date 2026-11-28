from types import SimpleNamespace

import pytest
from fastapi import HTTPException

from app.ratelimit import RateLimiter


def test_blocks_after_the_limit():
    rl = RateLimiter(2, 60)
    rl.check("a")
    rl.check("a")
    with pytest.raises(HTTPException) as e:
        rl.check("a")
    assert e.value.status_code == 429


def test_users_are_independent():
    rl = RateLimiter(1, 60)
    rl.check("a")
    rl.check("b")


def test_window_expires(monkeypatch):
    now = {"t": 1000.0}
    monkeypatch.setattr("app.ratelimit.time", SimpleNamespace(monotonic=lambda: now["t"]))
    rl = RateLimiter(1, 10)
    rl.check("a")
    now["t"] += 11
    rl.check("a")
