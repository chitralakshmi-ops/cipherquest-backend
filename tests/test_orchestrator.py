import pytest

from app import orchestrator
from app.modules import dns_intel, domain_intel, redirect_intel, threat_intel, tls_intel, url_intel
from app.schemas import ModuleResult

FIRST = {"url": url_intel, "domain": domain_intel, "dns": dns_intel, "tls": tls_intel, "redirect": redirect_intel}


def boom(url, *args, **kwargs):
    raise RuntimeError("simulated crash")


@pytest.fixture
def stub(monkeypatch):
    seen = {}
    for name, mod in FIRST.items():
        extra = {"final_url": "https://final.example/"} if name == "redirect" else {}
        monkeypatch.setattr(mod, "analyze", lambda url, n=name, e=extra: ModuleResult(module=n, **e))

    def fake_threat(url, final_url=None):
        seen["final_url"] = final_url
        return ModuleResult(module="threat")

    monkeypatch.setattr(threat_intel, "analyze", fake_threat)
    return seen


def run(url="https://example.com"):
    events = []
    out = orchestrator.run_investigation(url, lambda t, d: events.append(d))
    return out, events


def test_happy_path(stub):
    out, events = run()
    assert [r.module for r in out["results"]] == ["url", "domain", "dns", "tls", "redirect", "threat"]
    assert len(events) == 8
    assert events[0] == "URL submitted and normalized."
    assert events[-1] == "Evidence set closed and intelligence report compiled."
    assert out["assessment"]["risk_level"] == "Low"
    assert out["assessment"]["confidence"] == 100


def test_threat_checks_the_final_redirect_destination(stub):
    run()
    assert stub["final_url"] == "https://final.example/"


def test_one_crashing_module_does_not_break_the_investigation(stub, monkeypatch):
    monkeypatch.setattr(dns_intel, "analyze", boom)
    out, events = run()
    assert "DNS lookup could not be completed." in events
    assert len(events) == 8
    assert out["assessment"]["confidence"] == 85
    dns = next(r for r in out["results"] if r.module == "dns")
    assert [f.title for f in dns.findings] == ["DNS data unavailable"]


def test_crashing_threat_module(stub, monkeypatch):
    monkeypatch.setattr(threat_intel, "analyze", boom)
    out, events = run()
    assert "Reputation lookup could not be completed." in events
    assert out["assessment"]["confidence"] == 80


def test_every_module_crashing_still_returns_a_report(monkeypatch):
    for mod in list(FIRST.values()) + [threat_intel]:
        monkeypatch.setattr(mod, "analyze", boom)
    out, events = run()
    assert len(events) == 8
    assert out["assessment"]["confidence"] == 0
    assert out["assessment"]["risk_level"] == "Low"


def test_skipped_module_is_described_as_skipped(stub, monkeypatch):
    monkeypatch.setattr(
        redirect_intel, "analyze", lambda url: ModuleResult(module="redirect", available=False)
    )
    out, events = run()
    assert "Redirect trace skipped; the address is not publicly routable." in events
