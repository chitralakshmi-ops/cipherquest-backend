import pytest

from app.modules import dns_intel


class Name:
    def __init__(self, text):
        self.text = text

    def to_text(self):
        return self.text


class MX:
    def __init__(self, host, pref):
        self.exchange = Name(host)
        self.preference = pref


class NS:
    def __init__(self, host):
        self.target = Name(host)


def base():
    return {
        "A": (["93.184.216.34"], "ok"),
        "AAAA": ([], "none"),
        "MX": ([MX("mail.example.com.", 10)], "ok"),
        "NS": ([NS("ns1.example.com."), NS("ns2.example.com.")], "ok"),
    }


def run(monkeypatch, **overrides):
    table = base()
    table.update(overrides)
    monkeypatch.setattr(dns_intel, "_lookup", lambda name, rtype: table[rtype])
    return dns_intel.analyze("https://www.example.com/")


def titles(r):
    return [f.title for f in r.findings]


def test_healthy_domain_is_clean(monkeypatch):
    r = run(monkeypatch)
    assert r.findings == []
    assert r.data["A records"] == "93.184.216.34"
    assert r.data["MX records"] == "mail.example.com (priority 10)"
    assert r.data["Nameservers"] == "ns1.example.com, ns2.example.com"


def test_nonexistent_domain(monkeypatch):
    r = run(monkeypatch, A=([], "nxdomain"), AAAA=([], "nxdomain"))
    assert titles(r) == ["Hostname does not resolve"]
    assert r.findings[0].severity == "Medium"
    assert r.data["A records"].startswith("None")


def test_lookup_error_marks_dns_unavailable(monkeypatch):
    r = run(monkeypatch, A=([], "error"), AAAA=([], "error"))
    assert r.available is False
    assert titles(r) == ["DNS data unavailable"]


def test_host_with_no_addresses(monkeypatch):
    r = run(monkeypatch, A=([], "none"), AAAA=([], "none"))
    assert titles(r) == ["Hostname has no address records"]


def test_private_address(monkeypatch):
    r = run(monkeypatch, A=(["10.0.0.5"], "ok"))
    assert titles(r) == ["Hostname points to a non-public address"]
    assert r.findings[0].severity == "Medium"


def test_missing_mx(monkeypatch):
    r = run(monkeypatch, MX=([], "none"))
    assert titles(r) == ["No MX records configured"]
    assert r.findings[0].severity == "Low"


def test_null_mx(monkeypatch):
    r = run(monkeypatch, MX=([MX(".", 0)], "ok"))
    assert "Domain declares that it accepts no email" in titles(r)


def test_single_nameserver(monkeypatch):
    r = run(monkeypatch, NS=([NS("ns1.example.com.")], "ok"))
    assert titles(r) == ["Only one nameserver configured"]


def test_ip_host_is_skipped():
    r = dns_intel.analyze("http://192.168.1.5/")
    assert r.available is False and r.findings == [] and "Note" in r.data
