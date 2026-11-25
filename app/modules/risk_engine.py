from app.schemas import Finding, ModuleResult

SEVERITY_WEIGHT = {"High": 6, "Medium": 3, "Low": 1}
HIGH_RISK_SCORE = 12
MEDIUM_RISK_SCORE = 5

MODULE_COVERAGE = {"url": 15, "domain": 20, "dns": 15, "tls": 15, "redirect": 15, "threat": 20}

MODULE_LABEL = {
    "url": "URL structure",
    "domain": "domain registration",
    "dns": "DNS",
    "tls": "TLS certificate",
    "redirect": "redirect",
    "threat": "reputation",
}

# Findings that only say "we could not look this up". They reduce confidence, not add risk.
UNAVAILABLE_TITLES = {
    "Registration data unavailable",
    "DNS data unavailable",
    "TLS certificate unavailable",
    "Redirect trace unavailable",
    "Reputation data unavailable",
    "URL analysis unavailable",
}

ADVICE = {
    "High": "Treat any message or page that leads here with suspicion, and do not enter credentials or download files from it.",
    "Medium": "Proceed with caution, and verify the sender or source through another channel before entering any information.",
    "Low": "The evidence does not show strong warning signs, but this does not guarantee the address is safe.",
}


def _join(items: list[str]) -> str:
    if len(items) == 1:
        return items[0]
    return ", ".join(items[:-1]) + " and " + items[-1]


def _conclusion(level, significant, confidence, failed):
    parts = [f"CipherQuest rates this address as {level.lower()} risk."]

    if significant:
        n = len(significant)
        noun = "indicator was" if n == 1 else "indicators were"
        top = sorted(significant, key=lambda f: 0 if f.severity == "High" else 1)[:3]
        parts.append(f"{n} significant {noun} found. Strongest evidence: " + "; ".join(f.title for f in top) + ".")
    else:
        parts.append("No significant indicators were found.")

    confidence_text = f"Confidence is {confidence}%."
    if failed:
        names = _join([MODULE_LABEL[m] for m in failed])
        confidence_text += f" It is reduced because {names} data could not be retrieved."
    parts.append(confidence_text)

    parts.append(ADVICE[level])
    parts.append("Findings reflect the evidence available when the investigation ran.")
    return " ".join(parts)


def assess(results: list[ModuleResult]) -> dict:
    evidence: list[Finding] = []
    failed: list[str] = []

    for r in results:
        module_failed = False
        for f in r.findings:
            if f.title in UNAVAILABLE_TITLES:
                module_failed = True
            else:
                evidence.append(f)
        if module_failed:
            failed.append(r.module)

    score = sum(SEVERITY_WEIGHT[f.severity] for f in evidence)
    reputation_listed = any(f.module == "threat" and f.severity == "High" for f in evidence)

    if score >= HIGH_RISK_SCORE or reputation_listed:
        level = "High"
    elif score >= MEDIUM_RISK_SCORE:
        level = "Medium"
    else:
        level = "Low"

    confidence = max(100 - sum(MODULE_COVERAGE.get(m, 0) for m in failed), 0)
    significant = [f for f in evidence if f.severity in ("High", "Medium")]

    return {
        "risk_level": level,
        "confidence": confidence,
        "significant_indicators": len(significant),
        "conclusion": _conclusion(level, significant, confidence, failed),
        "score": score,
    }
