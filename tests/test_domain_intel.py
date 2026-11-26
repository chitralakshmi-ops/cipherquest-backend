from datetime import datetime, timedelta, timezone

import httpx
import pytest

from app.modules import domain_intel
from app.modules.domain_intel import _age_finding, analyze, registered_domain


class FakeResp:
    def __init__(self, status=200, payload=None):
        self.status_code = status
        self._payload = payload

    def json(self):
        return self._payload


def rdap(created, privacy):
    registrant = {"roles": ["registrant"], "vcardArray": ["vcard", [["fn", {}, "text", "Example Org"]]]}
    if privacy:
        registrant["remarks"] = [{"title": "REDACTED FOR PRIVACY"}]
    return {
        "events": [{"eventAction": "registration", "eventDate": created.isoformat()}],
        "entities": [
            {"roles": ["registrar"], "vcardArray": ["vcard", [["fn", {}, "text", "Test Registrar"]]]},
            registrant,
        ],
    }


def patch_get(monkeypatch, resp=None, error=None):
    def fake_get(url, **kwargs):
        if error:
            raise error
        return resp

    monkeypatch.setattr(domain_intel.httpx, "get", fake_get)


def test_registered_domain():
    assert registered_domain("secure-billing-verify.account-review-portal.co") == "account-review-portal.co"
    assert registered_domain("www.google.com") == "google.com"
    assert registered_domain("a.b.bbc.co.uk") == "bbc.co.uk"
    assert registered_domain("localhost") is None


@pytest.mark.parametrize("days,severity,title", [
    (0, "High", "Domain registered 0 days ago"),
    (1, "High", "Domain registered 1 day ago"),
    (29, "High", "Domain registered 29 days ago"),
    (30, "Medium", "Domain registered less than six months ago"),
    (179, "Medium", "Domain registered less than six months ago"),
])
def test_age_rules(days, severity, title):
    f = _age_finding(days)
    assert (f.severity, f.title) == (severity, title)


def test_old_domains_have_no_age_finding():
    assert _age_finding(180) is None
    assert _age_finding(4000) is None


def test_new_domain_with_hidden_owner(monkeypatch):
    created = datetime.now(timezone.utc) - timedelta(days=5)
    patch_get(monkeypatch, FakeResp(200, rdap(created, privacy=True)))
    r = analyze("https://shop.example.com/x")
    found = {f.title: f.severity for f in r.findings}
    assert found["Domain registered 5 days ago"] == "High"
    assert found["Registrant identity is not publicly disclosed"] == "Low"
    assert r.data["Registrar"] == "Test Registrar"
    assert r.data["Registrant details"] == "Redacted"


def test_old_disclosed_domain_is_clean(monkeypatch):
    created = datetime(1995, 8, 14, tzinfo=timezone.utc)
    patch_get(monkeypatch, FakeResp(200, rdap(created, privacy=False)))
    r = analyze("https://example.com")
    assert r.findings == []
    assert r.data["Created"] == "1995-08-14"
    assert r.data["Registrant details"] == "Disclosed"


def test_lookup_failures_are_reported_not_raised(monkeypatch):
    patch_get(monkeypatch, FakeResp(404))
    r = analyze("https://thisdomaindoesnotexist98765.com")
    assert r.available is False
    assert [f.title for f in r.findings] == ["Registration data unavailable"]

    patch_get(monkeypatch, error=httpx.ConnectError("boom"))
    r = analyze("https://thisdomaindoesnotexist98765.com")
    assert r.available is False
    assert [f.title for f in r.findings] == ["Registration data unavailable"]


def test_ip_and_single_label_hosts():
    r = analyze("http://192.168.1.5/")
    assert r.available is False and r.findings == [] and "Note" in r.data
    r = analyze("http://localhost/")
    assert [f.title for f in r.findings] == ["Registration data unavailable"]
