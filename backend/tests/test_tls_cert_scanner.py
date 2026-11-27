import datetime
import pytest
from app.scanners.tls_cert_scanner import TlsCertificateScannerPlugin

def test_tls_cert_scanner_expired_and_self_signed():
    plugin = TlsCertificateScannerPlugin()
    past_date = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=10)).isoformat()
    future_date = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=15)).isoformat()

    raw = [
        {
            "host": "expired.example.com",
            "port": 443,
            "tls_version": "TLSv1.2",
            "sig_hash": "sha256",
            "issuer": "CN=Example CA",
            "subject": "CN=expired.example.com",
            "not_after": past_date,
            "is_self_signed": False
        },
        {
            "host": "selfsigned.example.com",
            "port": 443,
            "tls_version": "TLSv1",
            "sig_hash": "sha1",
            "issuer": "CN=selfsigned.example.com",
            "subject": "CN=selfsigned.example.com",
            "not_after": future_date,
            "is_self_signed": True
        }
    ]

    findings = plugin.parse_results(raw)
    titles = [f.title for f in findings]
    assert "Expired SSL/TLS Certificate" in titles
    assert "Self-Signed SSL/TLS Certificate In Use" in titles
    assert "Weak Certificate Signature Hash Algorithm (SHA1)" in titles
    assert "Deprecated TLS Protocol Version Negotiated (TLSv1)" in titles
    assert "SSL/TLS Certificate Expiring Soon (< 30 Days)" in titles
