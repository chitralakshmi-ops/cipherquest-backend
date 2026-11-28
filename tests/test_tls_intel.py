import ssl
from datetime import datetime, timedelta, timezone

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from app.modules import tls_intel
from app.modules.tls_intel import _validation_finding, analyze


def make_cert(issued_days_ago, valid_days, host="example.com"):
    key = ec.generate_private_key(ec.SECP256R1())
    start = datetime.now(timezone.utc) - timedelta(days=issued_days_ago)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)])
    issuer = x509.Name([
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Test CA"),
        x509.NameAttribute(NameOID.COMMON_NAME, "Test CA R1"),
    ])
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(start)
        .not_valid_after(start + timedelta(days=valid_days))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), critical=False)
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.DER)


def titles(r):
    return [f.title for f in r.findings]


def test_healthy_certificate(monkeypatch):
    der = make_cert(40, 90)
    monkeypatch.setattr(tls_intel, "_fetch", lambda host, port, verify: (der, "TLSv1.3"))
    r = analyze("https://example.com")
    assert r.findings == []
    assert r.data["Validation"] == "Trusted"
    assert r.data["Issuer"] == "Test CA (Test CA R1)"
    assert r.data["Subject"] == "example.com"
    assert r.data["Subject alternative names"] == "example.com"
    assert int(r.data["Days until expiry"]) in (49, 50)


def test_recently_issued_certificate(monkeypatch):
    der = make_cert(2, 90)
    monkeypatch.setattr(tls_intel, "_fetch", lambda host, port, verify: (der, "TLSv1.3"))
    assert titles(analyze("https://example.com")) == ["Certificate issued very recently"]


def test_certificate_expiring_soon(monkeypatch):
    der = make_cert(85, 90)
    monkeypatch.setattr(tls_intel, "_fetch", lambda host, port, verify: (der, "TLSv1.3"))
    assert titles(analyze("https://example.com")) == ["Certificate expires soon"]


def test_validation_failure_is_reported(monkeypatch):
    der = make_cert(400, 90)
    err = ssl.SSLCertVerificationError(1, "certificate verify failed")
    err.verify_message = "certificate has expired"

    def fake_fetch(host, port, verify):
        if verify:
            raise err
        return der, "TLSv1.2"

    monkeypatch.setattr(tls_intel, "_fetch", fake_fetch)
    r = analyze("https://example.com")
    assert "Certificate has expired" in titles(r)
    assert r.data["Validation"].startswith("Failed:")


def test_unreachable_server_is_reported_not_raised(monkeypatch):
    def fake_fetch(host, port, verify):
        raise OSError("connection refused")

    monkeypatch.setattr(tls_intel, "_fetch", fake_fetch)
    r = analyze("https://example.com")
    assert r.available is False
    assert titles(r) == ["TLS certificate unavailable"]


def test_failed_validation_and_failed_fallback(monkeypatch):
    err = ssl.SSLCertVerificationError(1, "certificate verify failed")
    err.verify_message = "self-signed certificate"

    def fake_fetch(host, port, verify):
        if verify:
            raise err
        raise OSError("dropped")

    monkeypatch.setattr(tls_intel, "_fetch", fake_fetch)
    assert titles(analyze("https://example.com")) == ["TLS certificate unavailable"]


def test_plain_http_has_no_certificate():
    r = analyze("http://example.com")
    assert r.available is False
    assert titles(r) == ["No TLS certificate to inspect"]


def test_ip_host_is_skipped():
    r = analyze("https://93.184.216.34/")
    assert r.available is False and r.findings == []


@pytest.mark.parametrize("problem,self_signed,title,severity", [
    ("certificate has expired", False, "Certificate has expired", "High"),
    ("Hostname mismatch, certificate is not valid for 'x'.", False, "Certificate does not match the hostname", "High"),
    ("self-signed certificate", True, "Self-signed certificate", "High"),
    ("unable to get local issuer certificate", False, "Certificate is not trusted", "Medium"),
])
def test_validation_findings(problem, self_signed, title, severity):
    f = _validation_finding(problem, self_signed, "example.com")
    assert (f.title, f.severity) == (title, severity)


def test_host_resolving_to_non_public_address_is_never_contacted(monkeypatch):
    monkeypatch.setattr(tls_intel, "_host_is_public", lambda host: False)

    def fail(*args, **kwargs):
        raise AssertionError("must not connect")

    monkeypatch.setattr(tls_intel, "_fetch", fail)
    r = analyze("https://internal.example.com")
    assert r.available is False
    assert "non-public" in r.data["Note"]
