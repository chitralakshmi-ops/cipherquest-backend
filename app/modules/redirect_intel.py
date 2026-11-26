import ipaddress
import socket
from urllib.parse import urljoin, urlsplit

import httpx

from app.modules.domain_intel import registered_domain
from app.schemas import Finding, ModuleResult

MAX_HOPS = 10
REDIRECT_CODES = {301, 302, 303, 307, 308}
HEADERS = {"User-Agent": "CipherQuest/1.0 (URL investigation)"}


def _finding(severity, title, body, why):
    return Finding(module="redirect", severity=severity, title=title, body=body, why_it_matters=why)


def _hostname(u: str) -> str:
    try:
        return urlsplit(u).hostname or ""
    except ValueError:
        return ""


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def _site(host: str) -> str:
    return registered_domain(host) or host


def _host_is_public(host: str):
    """True = public, False = non-public, None = could not resolve."""
    if not host:
        return None
    try:
        infos = socket.getaddrinfo(host, None)
    except (socket.gaierror, UnicodeError):
        return None
    for info in infos:
        addr = ipaddress.ip_address(info[4][0].split("%")[0])
        if (
            addr.is_private
            or addr.is_loopback
            or addr.is_link_local
            or addr.is_reserved
            or addr.is_unspecified
            or addr.is_multicast
        ):
            return False
    return True


def analyze(url: str) -> ModuleResult:
    path = [url]
    statuses = {}
    blocked = error = bad_scheme = None
    loop = too_many = False
    i = 0

    # verify=False so a site with a broken certificate can still be traced;
    # certificate problems are reported separately by the TLS module.
    with httpx.Client(timeout=5, headers=HEADERS, verify=False) as client:
        while True:
            current = path[i]
            if _host_is_public(_hostname(current)) is False:
                blocked = current
                break
            try:
                with client.stream("GET", current) as resp:
                    statuses[i] = resp.status_code
                    location = resp.headers.get("location")
            except (httpx.HTTPError, httpx.InvalidURL):
                error = current
                break

            if statuses[i] in REDIRECT_CODES and location:
                nxt = urljoin(current, location)
                if urlsplit(nxt).scheme not in ("http", "https"):
                    bad_scheme = nxt
                    break
                path.append(nxt)
                if nxt in path[:-1]:
                    loop = True
                    break
                if len(path) - 1 > MAX_HOPS:
                    too_many = True
                    break
                i += 1
            else:
                break

    # Nothing could be requested at all
    if i == 0 and blocked:
        return ModuleResult(
            module="redirect",
            available=False,
            final_url=url,
            data={"Submitted URL": url, "Note": "Skipped: the address is not publicly routable"},
        )
    if i == 0 and error:
        return ModuleResult(
            module="redirect",
            available=False,
            final_url=url,
            findings=[
                _finding(
                    "Low",
                    "Redirect trace unavailable",
                    "The server did not respond, so no redirect chain could be recorded.",
                    "If a link cannot be reached, its final destination cannot be verified, which lowers confidence in the report.",
                )
            ],
            data={"Submitted URL": url, "Redirect hops": "Unknown"},
        )

    hops = len(path) - 1
    final = path[-1]
    final_host = _hostname(final)
    first_site = _site(_hostname(path[0]))
    final_site = _site(final_host)
    findings = []

    if blocked:
        findings.append(_finding(
            "Medium",
            "Redirect leads to a non-public address",
            "The chain points to an internal or private network address, so CipherQuest did not follow it.",
            "Public links that bounce to internal addresses are a known way of probing private systems.",
        ))
    if loop:
        findings.append(_finding(
            "Medium",
            "Redirect loop detected",
            "The chain sends the visitor back to a URL it already passed through.",
            "Loops can be a misconfiguration or a deliberate trap that stops scanners from reaching a final page.",
        ))
    if too_many:
        findings.append(_finding(
            "Medium",
            "Redirect chain exceeds the safe limit",
            f"More than {MAX_HOPS} redirects were found, and CipherQuest stopped following them.",
            "Very long chains are typical of traffic-routing and cloaking setups, and make the true destination hard to judge.",
        ))
    if bad_scheme:
        findings.append(_finding(
            "Medium",
            "Redirect to a non-web destination",
            "The chain tries to hand the visitor to a link type other than http or https.",
            "Legitimate sites rarely redirect to unusual link types, and scanners are unable to inspect them.",
        ))
    if error:
        findings.append(_finding(
            "Low",
            "Redirect chain ended with an error",
            "A later step in the chain did not respond, so the final page could not be reached.",
            "Chains that lead to a dead end often belong to campaigns that have already been taken down or rotated.",
        ))

    if hops >= 3 and not (too_many or loop):
        findings.append(_finding(
            "Medium",
            f"Long redirect chain ({hops} hops)",
            f"The link passes through {hops} redirects before reaching its destination.",
            "Redirect layering is commonly used to evade link scanners and obscure the true destination.",
        ))
    elif hops == 2 and not loop:
        findings.append(_finding(
            "Low",
            "Two-hop redirect chain",
            "The link passes through two redirects before landing.",
            "Two hops are common for ordinary sites (for example, adding https and www), but they also hide the destination from casual inspection.",
        ))

    if hops >= 1 and final_site != first_site and not (blocked or bad_scheme):
        findings.append(_finding(
            "Medium",
            "Redirect leads to a different domain",
            f"The submitted link is on {first_site}, but it ends on {final_site}.",
            "A link that lands somewhere other than where it started can hide the real destination behind a trusted-looking address.",
        ))

    if hops >= 1 and _is_ip(final_host) and not blocked:
        findings.append(_finding(
            "High",
            "Redirect ends on a raw IP address",
            f"The final destination is {final_host}, not a named domain.",
            "Legitimate services almost always use named domains, while raw IP addresses are common in throwaway phishing and malware hosting.",
        ))

    for a, b in zip(path, path[1:]):
        if urlsplit(a).scheme == "https" and urlsplit(b).scheme == "http":
            findings.append(_finding(
                "Medium",
                "Redirect downgrades from HTTPS to HTTP",
                "At least one step moves the visitor from an encrypted connection to an unencrypted one.",
                "Downgrades remove the protection of encryption part-way through the journey.",
            ))
            break

    data = {"Redirect hops": str(hops), "Final URL": final}
    for n, u in enumerate(path, start=1):
        status = statuses.get(n - 1)
        data[f"Step {n}"] = f"{u} [{status if status else 'not requested'}]"

    return ModuleResult(module="redirect", findings=findings, data=data, final_url=final)
