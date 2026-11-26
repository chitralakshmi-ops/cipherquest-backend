import pytest

from app.modules.risk_engine import assess
from app.schemas import Finding, ModuleResult

SIX = ["url", "domain", "dns", "tls", "redirect", "threat"]

UNAVAILABLE = {
    "url": "URL analysis unavailable",
    "domain": "Registration data unavailable",
    "dns": "DNS data unavailable",
    "tls": "TLS certificate unavailable",
    "redirect": "Redirect trace unavailable",
    "threat": "Reputation data unavailable",
}


def f(module, severity, title="finding"):
    return Finding(module=module, severity=severity, title=title, body="b", why_it_matters="w")


def run(*findings):
    by = {}
    for item in findings:
        by.setdefault(item.module, []).append(item)
    return assess([ModuleResult(module=m, findings=fs) for m, fs in by.items()])


def test_clean_investigation():
    a = assess([ModuleResult(module=m) for m in SIX])
    assert (a["risk_level"], a["confidence"], a["significant_indicators"], a["score"]) == ("Low", 100, 0, 0)


def test_two_high_findings_reach_high():
    a = run(f("url", "High"), f("tls", "High"))
    assert (a["score"], a["risk_level"]) == (12, "High")


def test_score_just_below_high_is_medium():
    a = run(f("url", "High"), f("dns", "Medium"), f("domain", "Low"), f("redirect", "Low"))
    assert (a["score"], a["risk_level"]) == (11, "Medium")


def test_score_at_high_boundary():
    a = run(f("url", "High"), f("dns", "Medium"), f("domain", "Low"), f("redirect", "Low"), f("tls", "Low"))
    assert (a["score"], a["risk_level"]) == (12, "High")


def test_medium_boundaries():
    a = run(f("url", "Medium"), f("dns", "Low"), f("tls", "Low"))
    assert (a["score"], a["risk_level"]) == (5, "Medium")
    a = run(f("url", "Medium"), f("dns", "Low"))
    assert (a["score"], a["risk_level"]) == (4, "Low")


def test_reputation_listing_forces_high():
    a = run(f("threat", "High"))
    assert (a["score"], a["risk_level"]) == (6, "High")


def test_reputation_medium_does_not_force_high():
    assert run(f("threat", "Medium"))["risk_level"] == "Low"


def test_unavailable_findings_reduce_confidence_not_add_risk():
    a = run(f("domain", "Low", UNAVAILABLE["domain"]))
    assert (a["score"], a["risk_level"], a["confidence"], a["significant_indicators"]) == (0, "Low", 80, 0)


def test_url_module_failure_costs_fifteen_points():
    assert run(f("url", "Low", UNAVAILABLE["url"]))["confidence"] == 85


def test_everything_unavailable():
    a = run(*[f(m, "Low", UNAVAILABLE[m]) for m in SIX])
    assert (a["confidence"], a["risk_level"]) == (0, "Low")


def test_significant_indicators_count_high_and_medium_only():
    assert run(f("url", "High"), f("dns", "Medium"), f("tls", "Low"))["significant_indicators"] == 2


def test_conclusion_wording():
    high = run(f("threat", "High", "Listed as a suspected phishing site"))["conclusion"]
    assert "high risk" in high
    assert "Listed as a suspected phishing site" in high
    assert "do not enter credentials" in high
    low = run(f("domain", "Low", UNAVAILABLE["domain"]))["conclusion"]
    assert "low risk" in low
    assert "reduced because" in low
    assert "does not guarantee" in low
