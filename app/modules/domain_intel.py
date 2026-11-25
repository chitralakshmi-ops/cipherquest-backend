import ipaddress
import json
from datetime import datetime, timezone
from urllib.parse import urlsplit

import httpx
import tldextract

from app.schemas import Finding, ModuleResult

# Bundled suffix list, so no network call is needed just to split a hostname.
_extract = tldextract.TLDExtract(suffix_list_urls=())
RDAP_URL = "https://rdap.org/domain/"


def _finding(severity, title, body, why):
    return Finding(module="domain", severity=severity, title=title, body=body, why_it_matters=why)


def registered_domain(host: str):
    ext = _extract(host)
    if ext.domain and ext.suffix:
        return f"{ext.domain}.{ext.suffix}"
    return None


def _parse_date(value):
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (ValueError, AttributeError):
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def _event_date(data: dict, action: str):
    for event in data.get("events", []):
        if event.get("eventAction") == action:
            return _parse_date(event.get("eventDate"))
    return None


def _registrar(data: dict):
    for entity in data.get("entities", []):
        if "registrar" in entity.get("roles", []):
            try:
                for item in entity["vcardArray"][1]:
                    if item[0] == "fn":
                        return item[3]
            except (KeyError, IndexError, TypeError):
                return None
    return None


def _privacy_state(data: dict):
    """True = redacted, False = disclosed, None = not published at all."""
    registrants = [e for e in data.get("entities", []) if "registrant" in e.get("roles", [])]
    if not registrants:
        return None
    text = json.dumps(registrants).lower()
    return any(word in text for word in ("redacted", "privacy", "proxy", "withheld"))


def _age_finding(age_days: int):
    if age_days < 30:
        unit = "day" if age_days == 1 else "days"
        return _finding(
            "High",
            f"Domain registered {age_days} {unit} ago",
            f"The registered domain was created {age_days} {unit} ago.",
            "Recently registered domains are frequently used in phishing campaigns, often within days of going live.",
        )
    if age_days < 180:
        return _finding(
            "Medium",
            "Domain registered less than six months ago",
            f"The registered domain is {age_days} days old.",
            "Newly created domains have little reputation history, and short-lived campaigns often rely on them.",
        )
    return None


def _unavailable(domain: str, reason: str) -> ModuleResult:
    return ModuleResult(
        module="domain",
        available=False,
        findings=[
            _finding(
                "Low",
                "Registration data unavailable",
                reason,
                "Without registration details, the age and ownership of this domain cannot be verified, which lowers confidence in the report.",
            )
        ],
        data={"Domain": domain, "Registration record": "Unavailable"},
    )


def analyze(url: str) -> ModuleResult:
    host = urlsplit(url).hostname or ""

    try:
        ipaddress.ip_address(host.strip("[]"))
        return ModuleResult(
            module="domain",
            available=False,
            data={"Host": host, "Note": "Host is an IP address, so no domain registration applies"},
        )
    except ValueError:
        pass

    domain = registered_domain(host)
    if not domain:
        return _unavailable(host, "No registrable domain could be determined from the host.")

    try:
        resp = httpx.get(
            RDAP_URL + domain,
            timeout=8,
            follow_redirects=True,
            headers={"Accept": "application/rdap+json"},
        )
    except httpx.HTTPError:
        return _unavailable(domain, "The registration lookup service could not be reached.")

    if resp.status_code != 200:
        return _unavailable(
            domain,
            "No registration record could be retrieved. The domain may not exist, or its registry does not publish RDAP data.",
        )

    try:
        data = resp.json()
    except ValueError:
        return _unavailable(domain, "The registration lookup returned an unreadable response.")

    created = _event_date(data, "registration")
    expires = _event_date(data, "expiration")
    registrar = _registrar(data)
    privacy = _privacy_state(data)

    findings = []
    age_days = None
    if created:
        age_days = max((datetime.now(timezone.utc) - created).days, 0)
        age_finding = _age_finding(age_days)
        if age_finding:
            findings.append(age_finding)

    if privacy is not False:
        findings.append(_finding(
            "Low",
            "Registrant identity is not publicly disclosed",
            "Owner details are redacted or withheld in the public registration record.",
            "Privacy protection is common and legitimate, but it removes accountability when paired with other risk signals.",
        ))

    return ModuleResult(
        module="domain",
        findings=findings,
        data={
            "Registered domain": domain,
            "Registrar": registrar or "Not listed",
            "Created": created.date().isoformat() if created else "Not listed",
            "Domain age": f"{age_days} days" if age_days is not None else "Unknown",
            "Expires": expires.date().isoformat() if expires else "Not listed",
            "Registrant details": {True: "Redacted", False: "Disclosed", None: "Not published"}[privacy],
        },
    )
