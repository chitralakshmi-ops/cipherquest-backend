from app.modules import (
    url_intel,
    domain_intel,
    dns_intel,
    tls_intel,
    redirect_intel,
    threat_intel,
    risk_engine,
)

# Order matters: redirects run before threat intel so threat checks the final URL.
PIPELINE = [url_intel, domain_intel, dns_intel, tls_intel, redirect_intel, threat_intel]


def run_investigation(url: str) -> dict:
    results = [module.analyze(url) for module in PIPELINE]
    assessment = risk_engine.assess(results)
    return {"results": results, "assessment": assessment}
