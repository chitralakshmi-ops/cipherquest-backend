import logging
from datetime import datetime, timezone

from app.modules import (
    url_intel,
    domain_intel,
    dns_intel,
    tls_intel,
    redirect_intel,
    threat_intel,
    risk_engine,
)
from app.modules.risk_engine import UNAVAILABLE_TITLES
from app.schemas import Finding, ModuleResult

log = logging.getLogger("cipherquest")

# Redirect analysis runs before threat intelligence so threat can check the final destination.
FIRST_PASS = [
    ("url", url_intel),
    ("domain", domain_intel),
    ("dns", dns_intel),
    ("tls", tls_intel),
    ("redirect", redirect_intel),
]

FAILED_TITLE = {
    "url": "URL analysis unavailable",
    "domain": "Registration data unavailable",
    "dns": "DNS data unavailable",
    "tls": "TLS certificate unavailable",
    "redirect": "Redirect trace unavailable",
    "threat": "Reputation data unavailable",
}

# (completed, skipped as not applicable, could not be completed)
EVENT_TEXT = {
    "url": (
        "URL parsed into components and checked for structural indicators.",
        "URL parsed into components and checked for structural indicators.",
        "URL structure analysis could not be completed.",
    ),
    "domain": (
        "Domain registration record retrieved; creation date and registrar recorded.",
        "Domain registration lookup skipped; not applicable to this address.",
        "Domain registration lookup could not be completed.",
    ),
    "dns": (
        "DNS queried for address, mail and nameserver records.",
        "DNS lookup skipped; not applicable to this address.",
        "DNS lookup could not be completed.",
    ),
    "tls": (
        "TLS certificate retrieved and validated.",
        "TLS inspection skipped; no certificate applies to this address.",
        "TLS certificate could not be retrieved.",
    ),
    "redirect": (
        "Redirect chain traced to its final destination.",
        "Redirect trace skipped; the address is not publicly routable.",
        "Redirect chain could not be traced.",
    ),
    "threat": (
        "Reputation source queried for the submitted and final addresses.",
        "Reputation check skipped.",
        "Reputation lookup could not be completed.",
    ),
}


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%H:%M:%S")


def _state(result: ModuleResult) -> int:
    if any(f.title in UNAVAILABLE_TITLES for f in result.findings):
        return 2
    if not result.available:
        return 1
    return 0


def _failed_result(name: str) -> ModuleResult:
    return ModuleResult(
        module=name,
        available=False,
        findings=[
            Finding(
                module=name,
                severity="Low",
                title=FAILED_TITLE[name],
                body="This analysis step did not complete, so it contributed no evidence.",
                why_it_matters="Missing evidence lowers confidence in the report, but does not by itself indicate risk.",
            )
        ],
        data={"Status": "Unavailable"},
    )


def _run(name: str, fn) -> ModuleResult:
    try:
        return fn()
    except Exception as e:
        # Log only the error type: messages can contain URLs.
        log.warning("module %s failed: %s", name, type(e).__name__)
        return _failed_result(name)


def run_investigation(url: str, on_event=None) -> dict:
    def emit(text: str) -> None:
        if on_event:
            on_event(_now(), text)

    emit("URL submitted and normalized.")

    results = []
    for name, module in FIRST_PASS:
        result = _run(name, lambda m=module: m.analyze(url))
        results.append(result)
        emit(EVENT_TEXT[name][_state(result)])

    final_url = next(
        (r.final_url for r in results if r.module == "redirect" and r.final_url), url
    )
    threat = _run("threat", lambda: threat_intel.analyze(url, final_url))
    results.append(threat)
    emit(EVENT_TEXT["threat"][_state(threat)])

    assessment = risk_engine.assess(results)
    emit("Evidence set closed and intelligence report compiled.")
    return {"results": results, "assessment": assessment}
