import ipaddress
from urllib.parse import urlsplit

import dns.exception
import dns.resolver

from app.modules.domain_intel import registered_domain
from app.schemas import Finding, ModuleResult

resolver = dns.resolver.Resolver()
resolver.timeout = 4
resolver.lifetime = 6


def _finding(severity, title, body, why):
    return Finding(module="dns", severity=severity, title=title, body=body, why_it_matters=why)


def _lookup(name: str, rtype: str):
    """Returns (records, status). status: ok | none | nxdomain | error."""
    try:
        answer = resolver.resolve(name, rtype)
        return list(answer), "ok"
    except dns.resolver.NXDOMAIN:
        return [], "nxdomain"
    except dns.resolver.NoAnswer:
        return [], "none"
    except (dns.exception.Timeout, dns.resolver.NoNameservers, dns.exception.DNSException):
        return [], "error"


def _is_non_public(ip: str) -> bool:
    addr = ipaddress.ip_address(ip)
    return (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_reserved
        or addr.is_unspecified
    )


def analyze(url: str) -> ModuleResult:
    host = urlsplit(url).hostname or ""

    try:
        ipaddress.ip_address(host.strip("[]"))
        return ModuleResult(
            module="dns",
            available=False,
            data={"Host": host, "Note": "Host is an IP address, so no DNS lookup applies"},
        )
    except ValueError:
        pass

    domain = registered_domain(host) or host
    findings = []

    a_records, a_status = _lookup(host, "A")
    aaaa_records, aaaa_status = _lookup(host, "AAAA")

    if a_status == "error" and aaaa_status == "error":
        return ModuleResult(
            module="dns",
            available=False,
            findings=[
                _finding(
                    "Low",
                    "DNS data unavailable",
                    "The DNS lookup timed out or could not be completed.",
                    "Without DNS records, hosting and mail configuration cannot be verified, which lowers confidence in the report.",
                )
            ],
            data={"Host": host, "DNS records": "Unavailable"},
        )

    a_list = sorted(str(r) for r in a_records)
    aaaa_list = sorted(str(r) for r in aaaa_records)

    if a_status == "nxdomain":
        findings.append(_finding(
            "Medium",
            "Hostname does not resolve",
            f"{host} has no DNS records. The domain may not exist, or it may have been taken down.",
            "Links to hosts that no longer resolve are often the remains of a short-lived campaign, or a mistyped address.",
        ))
        return ModuleResult(
            module="dns",
            findings=findings,
            data={"Host": host, "A records": "None (domain does not exist)"},
        )

    if not a_list and not aaaa_list:
        findings.append(_finding(
            "Medium",
            "Hostname has no address records",
            f"{host} exists in DNS but does not point to any server address.",
            "A site that cannot be reached at its own address cannot be inspected, and parked or abandoned hosts are common in disposable campaigns.",
        ))

    non_public = [ip for ip in a_list + aaaa_list if _is_non_public(ip)]
    if non_public:
        findings.append(_finding(
            "Medium",
            "Hostname points to a non-public address",
            f"{host} resolves to {', '.join(non_public)}, which is a private or reserved address.",
            "A public hostname that resolves to an internal address is misconfigured, and can be used to probe private networks.",
        ))

    mx_records, mx_status = _lookup(domain, "MX")
    mx_list = sorted(
        "None (null MX, accepts no email)" if r.exchange.to_text() == "."
        else f"{r.exchange.to_text().rstrip('.')} (priority {r.preference})"
        for r in mx_records
    )
    if mx_status in ("none", "nxdomain"):
        findings.append(_finding(
            "Low",
            "No MX records configured",
            f"{domain} has no mail servers, so it cannot receive email.",
            "A site that presents itself as a business or support service but cannot receive email suggests infrastructure built for a short campaign.",
        ))
    elif mx_status == "ok" and mx_list and all(r.exchange.to_text() == "." for r in mx_records):
        findings.append(_finding(
            "Low",
            "Domain declares that it accepts no email",
            f"{domain} publishes a null MX record.",
            "This is a deliberate setting used by sites that never send or receive mail, and is neutral on its own.",
        ))

    ns_records, ns_status = _lookup(domain, "NS")
    ns_list = sorted(r.target.to_text().rstrip(".") for r in ns_records)
    if ns_status == "ok" and len(ns_list) == 1:
        findings.append(_finding(
            "Low",
            "Only one nameserver configured",
            f"{domain} relies on a single nameserver: {ns_list[0]}.",
            "Established services normally run several nameservers for resilience, so a single one suggests a minimal setup.",
        ))

    return ModuleResult(
        module="dns",
        findings=findings,
        data={
            "Host": host,
            "Registered domain": domain,
            "A records": ", ".join(a_list) if a_list else "None",
            "AAAA records": ", ".join(aaaa_list) if aaaa_list else "None",
            "MX records": ", ".join(mx_list) if mx_list else "None",
            "Nameservers": ", ".join(ns_list) if ns_list else "None",
        },
    )
