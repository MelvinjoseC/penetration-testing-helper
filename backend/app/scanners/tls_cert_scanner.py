import ssl
import socket
import datetime
from typing import Any, Dict, List
from urllib.parse import urlparse
from app.scanners.base import ScannerPlugin, NormalizedFinding

class TlsCertificateScannerPlugin(ScannerPlugin):
    name = "tls_cert_scanner"
    version = "1.0.0"
    risk_level = "safe"

    async def execute(self, target: str, config: Dict[str, Any]) -> List[Dict[str, Any]]:
        if "://" in target:
            parsed = urlparse(target)
            host = parsed.hostname or target
            port = parsed.port or 443
        else:
            host = target.split("/")[0].split(":")[0]
            port = 443

        results: List[Dict[str, Any]] = []
        try:
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE

            with socket.create_connection((host, port), timeout=5.0) as sock:
                with context.wrap_socket(sock, server_hostname=host) as ssock:
                    cert = ssock.getpeercert(binary_form=True)
                    tls_version = ssock.version()
                    cipher = ssock.cipher()

                    from cryptography import x509
                    from cryptography.hazmat.primitives import hashes
                    cert_obj = x509.load_der_x509_certificate(cert)

                    not_after = cert_obj.not_valid_after_utc
                    not_before = cert_obj.not_valid_before_utc
                    sig_hash = cert_obj.signature_hash_algorithm.name if cert_obj.signature_hash_algorithm else "unknown"
                    issuer = cert_obj.issuer.rfc4514_string()
                    subject = cert_obj.subject.rfc4514_string()

                    results.append({
                        "host": host,
                        "port": port,
                        "tls_version": tls_version,
                        "cipher": cipher,
                        "sig_hash": sig_hash,
                        "issuer": issuer,
                        "subject": subject,
                        "not_after": not_after.isoformat(),
                        "not_before": not_before.isoformat(),
                        "is_self_signed": issuer == subject
                    })
        except Exception as e:
            results.append({
                "host": host,
                "port": port,
                "error": str(e)
            })

        return results

    def parse_results(self, raw_results: List[Dict[str, Any]]) -> List[NormalizedFinding]:
        findings: List[NormalizedFinding] = []
        now = datetime.datetime.now(datetime.timezone.utc)

        for res in raw_results:
            if "error" in res or "not_after" not in res:
                continue

            host = res["host"]
            port = res["port"]
            tls_version = res.get("tls_version", "")
            sig_hash = res.get("sig_hash", "").lower()
            not_after = datetime.datetime.fromisoformat(res["not_after"])
            is_self_signed = res.get("is_self_signed", False)

            # Check expired
            if not_after < now:
                findings.append(NormalizedFinding(
                    title="Expired SSL/TLS Certificate",
                    severity="High",
                    confidence="Confirmed",
                    url=f"https://{host}:{port}",
                    description=f"The SSL/TLS certificate for '{host}' expired on {not_after.strftime('%Y-%m-%d')}.",
                    technical_details=f"Current UTC: {now.isoformat()}, Expiry: {not_after.isoformat()}",
                    cwe="CWE-295",
                    owasp_category="A02:2021-Cryptographic Failures",
                    cvss=7.5,
                    remediation="Renew and install an active SSL/TLS certificate from a recognized Certificate Authority."
                ))
            elif (not_after - now).days < 30:
                days_left = (not_after - now).days
                findings.append(NormalizedFinding(
                    title="SSL/TLS Certificate Expiring Soon (< 30 Days)",
                    severity="Low",
                    confidence="Confirmed",
                    url=f"https://{host}:{port}",
                    description=f"The SSL/TLS certificate for '{host}' expires in {days_left} days.",
                    technical_details=f"Expiry Date: {not_after.isoformat()}",
                    cwe="CWE-295",
                    owasp_category="A02:2021-Cryptographic Failures",
                    cvss=3.7,
                    remediation="Schedule certificate renewal before expiration."
                ))

            # Check self-signed
            if is_self_signed:
                findings.append(NormalizedFinding(
                    title="Self-Signed SSL/TLS Certificate In Use",
                    severity="Medium",
                    confidence="Confirmed",
                    url=f"https://{host}:{port}",
                    description=f"The certificate on '{host}' is self-signed and will trigger browser security warnings.",
                    technical_details=f"Subject: {res.get('subject')}, Issuer: {res.get('issuer')}",
                    cwe="CWE-295",
                    owasp_category="A02:2021-Cryptographic Failures",
                    cvss=6.5,
                    remediation="Replace self-signed certificates with certificates issued by a trusted Public CA (such as Let's Encrypt)."
                ))

            # Check weak signature hash
            if sig_hash in ["sha1", "md5"]:
                findings.append(NormalizedFinding(
                    title=f"Weak Certificate Signature Hash Algorithm ({sig_hash.upper()})",
                    severity="High",
                    confidence="Confirmed",
                    url=f"https://{host}:{port}",
                    description=f"The certificate employs legacy cryptographic hash algorithm '{sig_hash}'.",
                    technical_details=f"Signature Algorithm: {sig_hash}",
                    cwe="CWE-327",
                    owasp_category="A02:2021-Cryptographic Failures",
                    cvss=7.4,
                    remediation="Re-issue certificate using SHA-256 (or stronger) hash algorithm."
                ))

            # Check deprecated TLS version
            if tls_version in ["TLSv1", "TLSv1.1", "SSLv3", "SSLv2"]:
                findings.append(NormalizedFinding(
                    title=f"Deprecated TLS Protocol Version Negotiated ({tls_version})",
                    severity="High",
                    confidence="Confirmed",
                    url=f"https://{host}:{port}",
                    description=f"The server negotiated connection using obsolete protocol '{tls_version}'.",
                    technical_details=f"Negotiated protocol: {tls_version}",
                    cwe="CWE-326",
                    owasp_category="A02:2021-Cryptographic Failures",
                    cvss=7.5,
                    remediation="Disable SSLv3, TLS 1.0, and TLS 1.1; enforce TLS 1.2 or TLS 1.3 exclusively."
                ))

        return findings
