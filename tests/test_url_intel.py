import pytest

from app.modules.url_intel import analyze


def titles(url):
    return [f.title for f in analyze(url).findings]


def test_clean_url_has_no_findings():
    assert titles("https://example.com") == []


def test_ip_address_url():
    found = {f.title: f.severity for f in analyze("http://192.168.1.5:8080/login").findings}
    assert found["IP address used instead of a domain name"] == "High"
    assert found["Connection is not encrypted"] == "Medium"
    assert found["Non-standard port in use"] == "Medium"
    assert found["Sensitive keywords in the URL path"] == "Low"


def test_embedded_credentials():
    r = analyze("https://paypal.com@evil.example/login")
    found = {f.title: f.severity for f in r.findings}
    assert found["Embedded credentials before the host"] == "High"
    assert r.data["Host"] == "evil.example"


def test_phishing_style_hostname():
    r = analyze("https://secure-billing-verify.account-review-portal.co/login?ref=inv-8841")
    found = {f.title: f.severity for f in r.findings}
    assert found == {
        "Sensitive keywords in the hostname": "Medium",
        "Hostname contains many hyphens": "Low",
    }


@pytest.mark.parametrize("url,expected", [
    ("http://example.com/", "Connection is not encrypted"),
    ("https://bit.ly/abc", "Link uses a URL shortener"),
    ("https://xn--80ak6aa92e.com/", "Internationalized (punycode) domain name"),
    ("https://a.b.c.d.example.com/", "Unusually deep subdomain nesting"),
    ("https://example.com:8443/", "Non-standard port in use"),
    ("https://example.com/login", "Sensitive keywords in the URL path"),
    ("https://a-b-c-d.example.com/", "Hostname contains many hyphens"),
    ("https://example.com/" + "a" * 200, "Unusually long URL"),
    ("https://example.com/%41%42%43%44%45", "Heavy percent-encoding"),
])
def test_single_indicator(url, expected):
    assert titles(url) == [expected]


def test_parsed_data_fields():
    d = analyze("https://example.com/a/b?x=1&y=2#top").data
    assert d["Scheme"] == "https"
    assert d["Host"] == "example.com"
    assert d["Port"] == "Default"
    assert d["Path"] == "/a/b"
    assert d["Query parameters"] == "x, y"
    assert d["Fragment"] == "top"


def test_malformed_urls_are_reported_not_raised():
    for bad in ("http://", "https://[bad"):
        r = analyze(bad)
        assert r.available is False
        assert [f.title for f in r.findings] == ["URL could not be parsed"]
