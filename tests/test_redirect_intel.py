import httpx
import pytest

from app.modules import redirect_intel
from app.modules.redirect_intel import _host_is_public, analyze


class FakeResp:
    def __init__(self, status, location=None):
        self.status_code = status
        self.headers = {"location": location} if location else {}


class FakeStream:
    def __init__(self, resp):
        self.resp = resp

    def __enter__(self):
        return self.resp

    def __exit__(self, *args):
        return False


class FakeClient:
    routes = {}

    def __init__(self, *args, **kwargs):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def stream(self, method, url):
        item = self.routes[url]  # a KeyError here means the module requested a URL it should not have
        if isinstance(item, Exception):
            raise item
        return FakeStream(item)


@pytest.fixture
def web(monkeypatch):
    FakeClient.routes = {}
    monkeypatch.setattr(redirect_intel.httpx, "Client", FakeClient)
    monkeypatch.setattr(
        redirect_intel,
        "_host_is_public",
        lambda host: False if host in ("internal.local", "127.0.0.1") else True,
    )
    return FakeClient.routes


def titles(r):
    return [f.title for f in r.findings]


def chain(web, urls, final_status=200):
    for a, b in zip(urls, urls[1:]):
        web[a] = FakeResp(302, b)
    web[urls[-1]] = FakeResp(final_status)


@pytest.mark.parametrize("host,expected", [
    ("127.0.0.1", False),
    ("10.0.0.1", False),
    ("192.168.1.1", False),
    ("169.254.169.254", False),
    ("0.0.0.0", False),
    ("93.184.216.34", True),
    ("", None),
])
def test_host_is_public(host, expected):
    assert _host_is_public(host) is expected


def test_no_redirect(web):
    web["https://a.example.com/"] = FakeResp(200)
    r = analyze("https://a.example.com/")
    assert r.data["Redirect hops"] == "0"
    assert r.final_url == "https://a.example.com/"
    assert r.findings == []


def test_two_hops(web):
    chain(web, ["https://a.example.com/1", "https://a.example.com/2", "https://a.example.com/3"])
    assert titles(analyze("https://a.example.com/1")) == ["Two-hop redirect chain"]


def test_three_hops(web):
    chain(web, [f"https://a.example.com/{i}" for i in range(1, 5)])
    r = analyze("https://a.example.com/1")
    assert titles(r) == ["Long redirect chain (3 hops)"]
    assert r.final_url == "https://a.example.com/4"


def test_cross_domain_redirect(web):
    chain(web, ["https://a.example.com/", "https://b.example.org/"])
    r = analyze("https://a.example.com/")
    assert titles(r) == ["Redirect leads to a different domain"]
    assert r.final_url == "https://b.example.org/"


def test_https_to_http_downgrade(web):
    chain(web, ["https://a.example.com/", "http://a.example.com/"])
    assert titles(analyze("https://a.example.com/")) == ["Redirect downgrades from HTTPS to HTTP"]


def test_redirect_ending_on_raw_ip(web):
    chain(web, ["https://a.example.com/", "http://93.184.216.34/"])
    assert "Redirect ends on a raw IP address" in titles(analyze("https://a.example.com/"))


def test_redirect_loop(web):
    web["https://a.example.com/x"] = FakeResp(302, "https://a.example.com/y")
    web["https://a.example.com/y"] = FakeResp(302, "https://a.example.com/x")
    assert titles(analyze("https://a.example.com/x")) == ["Redirect loop detected"]


def test_too_many_redirects(web):
    chain(web, [f"https://a.example.com/{i}" for i in range(14)])
    t = titles(analyze("https://a.example.com/0"))
    assert "Redirect chain exceeds the safe limit" in t
    assert not any(x.startswith("Long redirect chain") for x in t)


def test_redirect_to_internal_address_is_refused(web):
    web["https://a.example.com/"] = FakeResp(302, "http://internal.local/")
    r = analyze("https://a.example.com/")
    assert "Redirect leads to a non-public address" in titles(r)


def test_direct_internal_url_is_never_requested(web):
    r = analyze("http://127.0.0.1:8000/health")
    assert r.available is False
    assert "Skipped" in r.data["Note"]


def test_unreachable_first_url(web):
    web["https://a.example.com/"] = httpx.ConnectError("boom")
    r = analyze("https://a.example.com/")
    assert r.available is False
    assert titles(r) == ["Redirect trace unavailable"]


def test_non_web_scheme_in_redirect(web):
    web["https://a.example.com/"] = FakeResp(302, "ftp://files.example.com/")
    assert "Redirect to a non-web destination" in titles(analyze("https://a.example.com/"))
