import re
from typing import Any, Dict, List, Set
from urllib.parse import urlparse
import httpx
from app.scanners.base import ScannerPlugin, NormalizedFinding

class SubdomainEnumerationScannerPlugin(ScannerPlugin):
    name = "subdomain_enumeration_scanner"
    version = "1.0.0"
    risk_level = "passive"

    async def execute(self, target: str, config: Dict[str, Any]) -> List[Dict[str, Any]]:
        # Normalize to root domain
        if "://" in target:
            domain = urlparse(target).hostname or target
        else:
            domain = target.split("/")[0].split(":")[0]
            
        # Strip subdomains if necessary or use domain directly
        parts = domain.split(".")
        if len(parts) > 2:
            base_domain = ".".join(parts[-2:])
        else:
            base_domain = domain

        subdomains: Set[str] = set()
        results: List[Dict[str, Any]] = []

        try:
            url = f"https://crt.sh/?q=%25.{base_domain}&output=json"
            async with httpx.AsyncClient(timeout=8.0) as client:
                resp = await client.get(url)
                if resp.status_code == 200:
                    data = resp.json()
                    for entry in data:
                        name_value = entry.get("name_value", "")
                        for sub in name_value.split("\n"):
                            sub = sub.strip().lower()
                            if sub and not sub.startswith("*.") and base_domain in sub:
                                subdomains.add(sub)
            results.append({
                "base_domain": base_domain,
                "discovered_count": len(subdomains),
                "subdomains": sorted(list(subdomains))
            })
        except Exception as e:
            results.append({
                "base_domain": base_domain,
                "error": str(e),
                "subdomains": []
            })

        return results

    def parse_results(self, raw_results: List[Dict[str, Any]]) -> List[NormalizedFinding]:
        findings: List[NormalizedFinding] = []
        for res in raw_results:
            base_domain = res.get("base_domain", "target")
            subdomains = res.get("subdomains", [])

            if subdomains:
                findings.append(NormalizedFinding(
                    title=f"Passive Subdomain Discovery via Certificate Transparency ({len(subdomains)} hosts)",
                    severity="Info",
                    confidence="Confirmed",
                    url=f"https://{base_domain}",
                    description=f"Identified {len(subdomains)} active or historical subdomains for domain '{base_domain}' via public Certificate Transparency logs.",
                    technical_details="\n".join(subdomains[:30]) + (f"\n... and {len(subdomains)-30} more" if len(subdomains) > 30 else ""),
                    cwe="CWE-200",
                    owasp_category="A01:2021-Broken Access Control",
                    cvss=0.0,
                    remediation="Audit public subdomains and decommission obsolete DNS records or certificates."
                ))

            # Flag potential dangling / dev / staging subdomains
            sensitive_keywords = ["dev", "staging", "test", "vpn", "admin", "internal", "corp", "jenkins", "gitlab"]
            exposed_sensitive = [s for s in subdomains if any(kw in s.split(".")[0] for kw in sensitive_keywords)]
            if exposed_sensitive:
                findings.append(NormalizedFinding(
                    title="Potentially Sensitive Environments Exposed via Public Certificates",
                    severity="Low",
                    confidence="Likely",
                    url=f"https://{base_domain}",
                    description=f"Discovered {len(exposed_sensitive)} subdomains indicating non-production, internal, or administrative environments.",
                    technical_details="Identified hosts:\n" + "\n".join(exposed_sensitive[:15]),
                    cwe="CWE-200",
                    owasp_category="A05:2021-Security Misconfiguration",
                    cvss=3.7,
                    remediation="Ensure development, staging, and administrative interfaces are protected behind VPN/Zero Trust and not exposed to the public internet."
                ))
        return findings
