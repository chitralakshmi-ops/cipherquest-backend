from app.schemas import ModuleResult


def assess(results: list[ModuleResult]) -> dict:
    # Placeholder: real scoring is added in Phase 13.
    all_findings = [f for r in results for f in r.findings]
    significant = len([f for f in all_findings if f.severity in ("High", "Medium")])
    return {
        "risk_level": None,
        "confidence": None,
        "significant_indicators": significant,
        "conclusion": None,
    }
