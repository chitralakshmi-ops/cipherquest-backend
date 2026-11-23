import ipaddress
from urllib.parse import parse_qsl, urlsplit

from app.schemas import Finding, ModuleResult

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd",
    "ow.ly", "buff.ly", "rebrand.ly", "cutt.ly", "shorturl.at",
}

KEYWORDS = [
    "login", "signin", "sign-in", "verify", "verification", "secure",
    "account", "update", "billing", "password", "wallet", "confirm",
    "support", "payment",
]


def _finding(severity, title, body, why):
    return Finding(
        module="url",
        severity=severity,
        title=title,
        body=body,
        why_it_matters=why,
    )


def analyze(url: str) -> ModuleResult:
    try:
        parts = urlsplit(url)
        host = parts.hostname or ""
        try:
            port = parts.port
        except ValueError:
            port = None
        params = [k for k, _ in parse_qsl(parts.query, keep_blank_values=True)]
    except ValueError:
        host = ""
        parts = None

    if parts is None or not host:
        return ModuleResult(
            module="url",
            available=False,
            findings=[
                _finding(
                    "Medium",
                    "URL could not be parsed",
                    "The submitted address is malformed and no host could be extracted.",
                    "Malformed links are sometimes crafted to confuse filters and human readers alike.",
                )
            ],
            data={"Full URL": url},
        )

    findings = []

    data = {
        "Full URL": url,
        "Scheme": parts.scheme,
        "Host": host,
        "Port": str(port) if port else "Default",
        "Path": parts.path or "/",
        "Query parameters": ", ".join(params) if params else "None",
        "Fragment": parts.fragment or "None",
        "URL length": str(len(url)),
    }

    # IP address used instead of a domain name
    is_ip = False
    try:
        ipaddress.ip_address(host.strip("[]"))
        is_ip = True
    except ValueError:
        pass

    if is_ip:
        findings.append(_finding(
            "High",
            "IP address used instead of a domain name",
            f"The link points directly to {host} rather than a registered domain.",
            "Legitimate services almost always use named domains; raw IP addresses are common in throwaway phishing and malware hosting.",
        ))

    # Credentials / userinfo in the authority part
    if parts.username is not None:
        findings.append(_finding(
            "High",
            "Embedded credentials before the host",
            f"The URL contains '{parts.username}@' ahead of the real host, which is {host}.",
            "Text placed before an @ sign is ignored by the browser when choosing the destination, but readers often mistake it for the site's identity.",
        ))

    # Not using HTTPS
    if parts.scheme != "https":
        findings.append(_finding(
            "Medium",
            "Connection is not encrypted",
            f"The link uses {parts.scheme or 'an unknown scheme'} rather than HTTPS.",
            "Unencrypted pages cannot protect any information a visitor submits, and most legitimate login pages use HTTPS.",
        ))

    # Punycode (possible look-alike characters)
    if any(label.startswith("xn--") for label in host.split(".")):
        findings.append(_finding(
            "Medium",
            "Internationalized (punycode) domain name",
            f"The host {host} contains punycode labels.",
            "Punycode lets attackers register domains that visually imitate well-known brands using look-alike characters.",
        ))

    # Many subdomain levels
    labels = host.split(".")
    if not is_ip and len(labels) >= 5:
        findings.append(_finding(
            "Medium",
            "Unusually deep subdomain nesting",
            f"The host has {len(labels)} levels: {host}.",
            "Long subdomain chains can push the real domain out of view on small screens and hide who actually owns the site.",
        ))

    # Non-standard port
    if port and port not in (80, 443):
        findings.append(_finding(
            "Medium",
            "Non-standard port in use",
            f"The link connects on port {port} instead of the standard web ports.",
            "Ordinary public websites rarely use unusual ports; they are more common on ad hoc or temporary servers.",
        ))

    # Known URL shorteners
    if host in SHORTENERS:
        findings.append(_finding(
            "Medium",
            "Link uses a URL shortener",
            f"{host} hides the final destination behind a short code.",
            "Shorteners make it impossible to judge a destination by eye and are frequently used to disguise malicious links.",
        ))

    # Sensitive keywords
    host_hits = [k for k in KEYWORDS if k in host]
    path_hits = [k for k in KEYWORDS if k in parts.path.lower()]
    if host_hits:
        findings.append(_finding(
            "Medium",
            "Sensitive keywords in the hostname",
            f"The hostname contains: {', '.join(host_hits)}.",
            "Words like secure, verify and billing are added to look trustworthy and are common in phishing domains.",
        ))
    elif path_hits:
        findings.append(_finding(
            "Low",
            "Sensitive keywords in the URL path",
            f"The path contains: {', '.join(path_hits)}.",
            "Sign-in style paths are normal on real sites, but they matter more when combined with other risk signals.",
        ))

    # Many hyphens in the host
    if host.count("-") >= 3:
        findings.append(_finding(
            "Low",
            "Hostname contains many hyphens",
            f"The hostname has {host.count('-')} hyphens.",
            "Hyphen-heavy domains are often used to stitch brand words together into convincing but unrelated addresses.",
        ))

    # Very long URL
    if len(url) > 150:
        findings.append(_finding(
            "Low",
            "Unusually long URL",
            f"The address is {len(url)} characters long.",
            "Long addresses can bury the meaningful part of a link or carry encoded tracking and redirect data.",
        ))

    # Heavy percent-encoding
    if url.count("%") >= 5:
        findings.append(_finding(
            "Low",
            "Heavy percent-encoding",
            f"The address contains {url.count('%')} encoded characters.",
            "Excess encoding can obscure the real destination or slip content past simple filters.",
        ))

    return ModuleResult(module="url", findings=findings, data=data)
