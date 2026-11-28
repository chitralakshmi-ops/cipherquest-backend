import certifi
import ipaddress
import socket
import ssl
from datetime import datetime, timezone
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.x509.oid import NameOID

from app.schemas import Finding, ModuleResult
from app.modules.redirect_intel import _host_is_public

TIMEOUT = 8


def _finding(severity, title, body, why):
    return Finding(module="tls", severity=severity, title=title, body=body, why_it_matters=why)


def _fetch_once(host: str, port: int, verify: bool):
    ctx = ssl.create_default_context(cafile=certifi.where())
    if not verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, port), timeout=TIMEOUT) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as ssock:
            return ssock.getpeercert(binary_form=True), ssock.version()


def _name(name: x509.Name) -> str:
    org = name.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)
    cn = name.get_attributes_for_oid(NameOID.COMMON_NAME)
    o = org[0].value if org else None
    c = cn[0].value if cn else None
    if o and c:
        return f"{o} ({c})"
    return o or c or "Unknown"

def _fetch(host: str, port: int, verify: bool):
    last = None
    for _ in range(2):
        try:
            return _fetch_once(host, port, verify)
        except (TimeoutError, ConnectionResetError) as e:
            last = e
    raise last

def _unavailable(host: str, port: int) -> ModuleResult:
    return ModuleResult(
        module="tls",
        available=False,
        findings=[
            _finding(
                "Low",
                "TLS certificate unavailable",
                f"No certificate could be retrieved from {host} on port {port}. The server may be offline, blocking connections, or not offering HTTPS.",
                "Without a certificate, the identity and encryption of this site cannot be verified, which lowers confidence in the report.",
            )
        ],
        data={"Host": host, "Port": str(port), "Certificate": "Unavailable"},
    )


def _validation_finding(problem: str, self_signed: bool, host: str) -> Finding:
    m = problem.lower().replace("self signed", "self-signed")
    if "expired" in m:
        return _finding(
            "High",
            "Certificate has expired",
            f"The certificate presented by {host} is past its validity period.",
            "Legitimate services renew their certificates, so an expired one suggests an abandoned or unmaintained site.",
        )
    if "mismatch" in m or "not valid for" in m:
        return _finding(
            "High",
            "Certificate does not match the hostname",
            f"The certificate presented by {host} was issued for different names.",
            "A certificate for another name means the server cannot prove it is the site it claims to be.",
        )
    if self_signed or m == "self-signed certificate":
        return _finding(
            "High",
            "Self-signed certificate",
            "The certificate was signed by itself rather than by a trusted authority.",
            "Anyone can create a self-signed certificate, so it gives encryption but no proof of identity.",
        )
    return _finding(
        "Medium",
        "Certificate is not trusted",
        f"The certificate could not be validated: {problem}.",
        "A certificate that cannot be traced to a trusted authority gives visitors no assurance about who runs the site.",
    )


def analyze(url: str) -> ModuleResult:
    parts = urlsplit(url)
    host = parts.hostname or ""
    try:
        port = parts.port or 443
    except ValueError:
        port = 443

    if parts.scheme != "https":
        return ModuleResult(
            module="tls",
            available=False,
            findings=[
                _finding(
                    "Low",
                    "No TLS certificate to inspect",
                    f"The URL uses {parts.scheme or 'an unknown scheme'}, so no certificate is presented.",
                    "Without TLS, nothing sent to this site is encrypted or tied to a verified identity.",
                )
            ],
            data={"Host": host, "Certificate": "None (connection is not encrypted)"},
        )

    try:
        ipaddress.ip_address(host.strip("[]"))
        return ModuleResult(
            module="tls",
            available=False,
            data={"Host": host, "Note": "Host is an IP address, so certificate inspection is skipped"},
        )
    except ValueError:
        pass

    if _host_is_public(host) is False:
        return ModuleResult(
            module="tls",
            available=False,
            data={"Host": host, "Note": "Skipped: the host resolves to a non-public address"},
        )

    problem = None
    try:
        der, version = _fetch(host, port, verify=True)
    except ssl.SSLCertVerificationError as e:
        problem = e.verify_message or str(e)
        try:
            der, version = _fetch(host, port, verify=False)
        except (OSError, ssl.SSLError):
            return _unavailable(host, port)
    except (OSError, ssl.SSLError):
        return _unavailable(host, port)      

    try:
        cert = x509.load_der_x509_certificate(der)
    except ValueError:
        return _unavailable(host, port)

    now = datetime.now(timezone.utc)
    not_before = cert.not_valid_before_utc
    not_after = cert.not_valid_after_utc
    age_days = (now - not_before).days
    days_left = (not_after - now).days
    self_signed = cert.issuer == cert.subject

    try:
        ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        sans = ext.value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        sans = []

    findings = []

    if problem:
        findings.append(_validation_finding(problem, self_signed, host))

    if 0 <= age_days < 14:
        unit = "day" if age_days == 1 else "days"
        findings.append(_finding(
            "Low",
            "Certificate issued very recently",
            "The certificate was issued today." if age_days == 0 else f"The certificate was issued {age_days} {unit} ago.",
            "Certificates issued shortly before a site appears are common in quickly assembled campaigns, though automatic renewal also gives long-established sites fresh certificates.",
        ))

    if 0 <= days_left < 14:
        unit = "day" if days_left == 1 else "days"
        findings.append(_finding(
            "Low",
            "Certificate expires soon",
            f"The certificate expires in {days_left} {unit}.",
            "Certificates close to expiry can point to neglected maintenance, though automated renewals often replace them just in time.",
        ))

    if len(sans) > 10:
        san_text = ", ".join(sans[:10]) + f" (+{len(sans) - 10} more)"
    elif sans:
        san_text = ", ".join(sans)
    else:
        san_text = "None"

    return ModuleResult(
        module="tls",
        findings=findings,
        data={
            "Host": host,
            "Port": str(port),
            "TLS version": version or "Unknown",
            "Issuer": _name(cert.issuer),
            "Subject": _name(cert.subject),
            "Valid from": not_before.date().isoformat(),
            "Valid until": not_after.date().isoformat(),
            "Days until expiry": str(days_left),
            "Validation": "Trusted" if not problem else f"Failed: {problem}",
            "Subject alternative names": san_text,
        },
    )
