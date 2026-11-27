from typing import Any, Dict, List
from urllib.parse import urlparse
import httpx
from app.scanners.base import ScannerPlugin, NormalizedFinding

class SecurityHeadersScannerPlugin(ScannerPlugin):
    name = "security_headers_scanner"
    version = "1.0.0"
    risk_level = "passive"

    REQUIRED_HEADERS = {
        "content-security-policy": {
            "title": "Missing Content-Security-Policy (CSP)",
            "severity": "Medium",
            "cwe": "CWE-1021",
            "owasp": "A05:2021-Security Misconfiguration",
            "cvss": 5.4,
            "remediation": "Configure a restrictive Content-Security-Policy header restricting script-src, object-src, and default-src."
        },
        "x-frame-options": {
            "title": "Missing Anti-Clickjacking Header (X-Frame-Options)",
            "severity": "Medium",
            "cwe": "CWE-1021",
            "owasp": "A05:2021-Security Misconfiguration",
            "cvss": 4.3,
            "remediation": "Set 'X-Frame-Options: DENY' or 'SAMEORIGIN' to prevent framing clickjacking attacks."
        },
        "x-content-type-options": {
            "title": "Missing MIME-Sniffing Defense (X-Content-Type-Options)",
            "severity": "Low",
            "cwe": "CWE-693",
            "owasp": "A05:2021-Security Misconfiguration",
            "cvss": 3.7,
            "remediation": "Set 'X-Content-Type-Options: nosniff' across all HTTP responses."
        },
        "referrer-policy": {
            "title": "Missing Referrer-Policy Header",
            "severity": "Low",
            "cwe": "CWE-200",
            "owasp": "A01:2021-Broken Access Control",
            "cvss": 3.1,
            "remediation": "Set 'Referrer-Policy: strict-origin-when-cross-origin' or 'no-referrer'."
        },
        "permissions-policy": {
            "title": "Missing Permissions-Policy (Feature Policy)",
            "severity": "Low",
            "cwe": "CWE-693",
            "owasp": "A05:2021-Security Misconfiguration",
            "cvss": 2.5,
            "remediation": "Set 'Permissions-Policy' to restrict browser features like camera, microphone, and geolocation."
        }
    }

    LEAKY_HEADERS = [
        ("server", "Web Server Version Banner Disclosure", "Low", "CWE-200"),
        ("x-powered-by", "Technology Stack Disclosure via X-Powered-By", "Low", "CWE-200"),
        ("x-aspnet-version", "Framework Version Disclosure via X-AspNet-Version", "Medium", "CWE-200"),
    ]

    async def execute(self, target: str, config: Dict[str, Any]) -> List[Dict[str, Any]]:
        target_url = target if target.startswith(("http://", "https://")) else f"https://{target}"
        results = []
        try:
            async with httpx.AsyncClient(timeout=5.0, verify=False, follow_redirects=True) as client:
                res = await client.get(target_url)
                results.append({
                    "url": target_url,
                    "status_code": res.status_code,
                    "headers": {k.lower(): v for k, v in res.headers.items()}
                })
        except Exception as e:
            results.append({"url": target_url, "error": str(e)})
        return results

    def parse_results(self, raw_results: List[Dict[str, Any]]) -> List[NormalizedFinding]:
        findings: List[NormalizedFinding] = []
        for res in raw_results:
            if "error" in res or "headers" not in res:
                continue
            headers = res["headers"]
            url = res["url"]

            # 1. Audit missing security headers
            for header_name, meta in self.REQUIRED_HEADERS.items():
                if header_name not in headers:
                    findings.append(NormalizedFinding(
                        title=meta["title"],
                        severity=meta["severity"],
                        confidence="Confirmed",
                        url=url,
                        description=f"The endpoint '{url}' did not return the recommended '{header_name}' header.",
                        technical_details=f"Audited response headers: {list(headers.keys())}",
                        cwe=meta["cwe"],
                        owasp_category=meta["owasp"],
                        cvss=meta["cvss"],
                        remediation=meta["remediation"]
                    ))

            # 2. Audit information disclosure headers
            for leaky_hdr, title, severity, cwe in self.LEAKY_HEADERS:
                if leaky_hdr in headers:
                    val = headers[leaky_hdr]
                    findings.append(NormalizedFinding(
                        title=title,
                        severity=severity,
                        confidence="Confirmed",
                        url=url,
                        description=f"The server disclosed fingerprinting header '{leaky_hdr}: {val}'.",
                        technical_details=f"Header '{leaky_hdr}' value: '{val}'",
                        cwe=cwe,
                        owasp_category="A05:2021-Security Misconfiguration",
                        cvss=4.0,
                        remediation=f"Configure the web server or reverse proxy to strip or suppress the '{leaky_hdr}' response header."
                    ))
        return findings
