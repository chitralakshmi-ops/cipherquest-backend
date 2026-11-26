import httpx
import pytest

from app.modules import threat_intel

KEY = "test-key-123"


class FakeResp:
    def __init__(self, status=200, payload=None):
        self.status_code = status
        self._payload = {} if payload is None else payload

    def json(self):
        return self._payload


def match(ttype, url):
    return {"threatType": ttype, "platformType": "ANY_PLATFORM", "threatEntryType": "URL", "threat": {"url": url}}


@pytest.fixture
def api(monkeypatch):
    monkeypatch.setattr(threat_intel, "GOOGLE_SAFE_BROWSING_API_KEY", KEY)
    state = {"resp": FakeResp(), "error": None, "calls": []}

    def fake_post(url, **kwargs):
        state["calls"].append(kwargs)
        if state["error"]:
            raise state["error"]
        return state["resp"]

    monkeypatch.setattr(threat_intel.httpx, "post", fake_post)
    return state


def titles(r):
    return [f.title for f in r.findings]


def test_missing_key(monkeypatch):
    monkeypatch.setattr(threat_intel, "GOOGLE_SAFE_BROWSING_API_KEY", "")
    r = threat_intel.analyze("https://example.com")
    assert r.available is False
    assert titles(r) == ["Reputation data unavailable"]


def test_no_match(api):
    r = threat_intel.analyze("https://example.com")
    assert r.findings == []
    assert r.data["Result"].startswith("No match")


def test_phishing_match_on_submitted_address(api):
    api["resp"] = FakeResp(200, {"matches": [match("SOCIAL_ENGINEERING", "https://bad.example/")]})
    r = threat_intel.analyze("https://bad.example/")
    f = r.findings[0]
    assert (f.severity, f.title) == ("High", "Listed as a suspected phishing site")
    assert "The submitted address" in f.body
    assert "Advisory provided by Google." in f.body
    assert r.data["Attribution"] == "Advisory provided by Google."


def test_match_on_final_destination(api):
    api["resp"] = FakeResp(200, {"matches": [match("MALWARE", "https://bad.example/")]})
    r = threat_intel.analyze("https://a.example/", "https://bad.example/")
    assert "The final redirect destination" in r.findings[0].body


@pytest.mark.parametrize("ttype,severity", [
    ("SOCIAL_ENGINEERING", "High"),
    ("MALWARE", "High"),
    ("UNWANTED_SOFTWARE", "Medium"),
    ("POTENTIALLY_HARMFUL_APPLICATION", "Medium"),
])
def test_threat_severities(api, ttype, severity):
    api["resp"] = FakeResp(200, {"matches": [match(ttype, "https://bad.example/")]})
    assert threat_intel.analyze("https://bad.example/").findings[0].severity == severity


def test_duplicates_and_unknown_types(api):
    api["resp"] = FakeResp(200, {"matches": [
        match("MALWARE", "https://bad.example/"),
        match("MALWARE", "https://bad.example/"),
        match("SOMETHING_NEW", "https://bad.example/"),
    ]})
    assert len(threat_intel.analyze("https://bad.example/").findings) == 1


def test_request_shape(api):
    threat_intel.analyze("https://a.example/", "https://b.example/")
    call = api["calls"][0]
    assert call["params"] == {"key": KEY}
    entries = [e["url"] for e in call["json"]["threatInfo"]["threatEntries"]]
    assert entries == ["https://a.example/", "https://b.example/"]
    threat_intel.analyze("https://a.example/")
    assert len(api["calls"][1]["json"]["threatInfo"]["threatEntries"]) == 1


@pytest.mark.parametrize("status", [403, 429, 500])
def test_service_errors_never_leak_the_key(api, status):
    api["resp"] = FakeResp(status)
    r = threat_intel.analyze("https://example.com")
    assert r.available is False
    assert titles(r) == ["Reputation data unavailable"]
    assert KEY not in repr(r)


def test_network_error_never_leaks_the_key(api):
    api["error"] = httpx.ConnectError("boom")
    r = threat_intel.analyze("https://example.com")
    assert titles(r) == ["Reputation data unavailable"]
    assert KEY not in repr(r)
