from app.modules import (
    url_intel,
    domain_intel,
    dns_intel,
    tls_intel,
    redirect_intel,
    threat_intel,
    risk_engine,
)

# Redirect analysis runs first so threat intelligence can check the final destination.
FIRST_PASS = [url_intel, domain_intel, dns_intel, tls_intel, redirect_intel]


def run_investigation(url: str) -> dict:
    results = [module.analyze(url) for module in FIRST_PASS]
    final_url = next(
        (r.final_url for r in results if r.module == "redirect" and r.final_url), url
    )
    results.append(threat_intel.analyze(url, final_url))
    assessment = risk_engine.assess(results)
    return {"results": results, "assessment": assessment}
