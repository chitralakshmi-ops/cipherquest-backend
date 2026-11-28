import pytest


@pytest.fixture(autouse=True)
def tls_host_is_public(monkeypatch):
    # Tests must not do real DNS lookups, so the TLS safety check is stubbed to "public".
    from app.modules import tls_intel

    monkeypatch.setattr(tls_intel, "_host_is_public", lambda host: True)
