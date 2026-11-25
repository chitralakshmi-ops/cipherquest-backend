import httpx

from app.config import GOOGLE_SAFE_BROWSING_API_KEY
from app.schemas import Finding, ModuleResult

API_URL = "https://safebrowsing.googleapis.com/v4/threatMatches:find"
SOURCE = "Google Safe Browsing"
ATTRIBUTION = "Advisory provided by Google."

THREATS = {
    "SOCIAL_ENGINEERING": (
        "High",
        "Listed as a suspected phishing site",
        "may try to trick visitors into revealing personal information such as passwords or card details",
        "A listing means Google's systems flagged this address as a likely credential-theft page, which is a strong signal from a major reputation source.",
    ),
    "MALWARE": (
        "High",
        "Listed as a suspected malware source",
        "may distribute software that harms devices",
        "Addresses on malware lists have been observed hosting or spreading harmful software, so visiting them may put a device at risk.",
    ),
    "UNWANTED_SOFTWARE": (
        "Medium",
        "Listed as a source of suspected unwanted software",
        "may push programs that behave deceptively or change browser settings",
        "Such sites are not always outright malware, but they are flagged because the software they offer may harm the browsing experience.",
    ),
    "POTENTIALLY_HARMFUL_APPLICATION": (
        "Medium",
        "Listed for potentially harmful applications",
        "may host apps that could harm users or their devices",
        "A listing here means the address is associated with apps that warrant caution before anything is downloaded.",
    ),
}


def _finding(severity, title, body, why):
    return Finding(module="threat", severity=severity, title=title, body=body, why_it_matters=why)


def _unavailable(reason: str) -> ModuleResult:
    return ModuleResult(
        module="threat",
        available=False,
        findings=[
            _finding(
                "Low",
                "Reputation data unavailable",
                reason,
                "Without a reputation check, a known-bad listing cannot be ruled out, which lowers confidence in the report.",
            )
        ],
        data={"Source": SOURCE, "Result": "Unavailable"},
    )


def analyze(url: str, final_url: str | None = None) -> ModuleResult:
    final_url = final_url or url

    if not GOOGLE_SAFE_BROWSING_API_KEY:
        return _unavailable("The reputation service is not configured on this server.")

    urls = list(dict.fromkeys([url, final_url]))
    body = {
        "client": {"clientId": "cipherquest", "clientVersion": "1.0"},
        "threatInfo": {
            "threatTypes": list(THREATS.keys()),
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": u} for u in urls],
        },
    }

    # Never include exception text in output: it can contain the request URL, and the URL carries the key.
    try:
        resp = httpx.post(API_URL, params={"key": GOOGLE_SAFE_BROWSING_API_KEY}, json=body, timeout=8)
    except httpx.HTTPError:
        return _unavailable("The reputation service could not be reached.")

    if resp.status_code != 200:
        return _unavailable("The reputation service did not return a usable answer.")

    try:
        matches = resp.json().get("matches", [])
    except ValueError:
        return _unavailable("The reputation service returned an unreadable response.")

    labels = {final_url: "The final redirect destination"}
    labels[url] = "The submitted address"

    findings = []
    seen = set()
    listed = []
    for m in matches:
        ttype = m.get("threatType")
        if ttype not in THREATS:
            continue
        label = labels.get(m.get("threat", {}).get("url", url), "The address")
        if (ttype, label) in seen:
            continue
        seen.add((ttype, label))
        severity, title, what, why = THREATS[ttype]
        findings.append(_finding(
            severity,
            title,
            f"{label} is listed by Google Safe Browsing and {what}. {ATTRIBUTION}",
            why,
        ))
        listed.append(ttype.replace("_", " ").title())

    data = {
        "Source": SOURCE,
        "Addresses checked": ", ".join(urls),
        "Result": ("Match: " + ", ".join(sorted(set(listed)))) if listed else "No match on Google Safe Browsing lists",
    }
    if listed:
        data["Attribution"] = ATTRIBUTION

    return ModuleResult(module="threat", findings=findings, data=data)
