import re
from typing import Any, Dict, List
from urllib.parse import urlparse
import httpx
from app.scanners.base import ScannerPlugin, NormalizedFinding

TECH_SIGNATURES = [
    {
        "name": "WordPress",
        "category": "CMS",
        "patterns": [r"/wp-content/", r"/wp-includes/", r"wp-json"],
        "headers": ["x-pingback"],
        "version_regex": r"WordPress\s+([0-9\.]+)",
        "cwe": "CWE-200"
    },
    {
        "name": "Drupal",
        "category": "CMS",
        "patterns": [r"Drupal\.settings", r"/sites/default/files"],
        "headers": ["x-generator: drupal"],
        "version_regex": r"Drupal\s+([0-9\.]+)",
        "cwe": "CWE-200"
    },
    {
        "name": "Next.js",
        "category": "Frontend Framework",
        "patterns": [r"/_next/static/", r"__NEXT_DATA__"],
        "headers": ["x-powered-by: next.js"],
        "cwe": "CWE-200"
    },
    {
        "name": "Laravel",
        "category": "Web Framework",
        "cookies": ["laravel_session", "XSRF-TOKEN"],
        "headers": [],
        "cwe": "CWE-200"
    },
    {
        "name": "Django",
        "category": "Web Framework",
        "cookies": ["csrftoken", "sessionid"],
        "patterns": [r"csrfmiddlewaretoken"],
        "cwe": "CWE-200"
    }
]

class TechDetectorScannerPlugin(ScannerPlugin):
    name = "tech_detector_scanner"
    version = "1.0.0"
    risk_level = "passive"

    async def execute(self, target: str, config: Dict[str, Any]) -> List[Dict[str, Any]]:
        target_url = target if target.startswith(("http://", "https://")) else f"https://{target}"
        results: List[Dict[str, Any]] = []

        try:
            async with httpx.AsyncClient(timeout=5.0, verify=False, follow_redirects=True) as client:
                res = await client.get(target_url)
                body = res.text[:50000]
                headers = {k.lower(): v.lower() for k, v in res.headers.items()}
                cookies = [c.name.lower() for c in res.cookies.jar]

                detected = []
                for tech in TECH_SIGNATURES:
                    is_detected = False
                    matched_pattern = ""

                    # Check body patterns
                    for pat in tech.get("patterns", []):
                        if re.search(pat, body, re.IGNORECASE):
                            is_detected = True
                            matched_pattern = f"Body matched '{pat}'"
                            break

                    # Check headers
                    if not is_detected:
                        for hdr in tech.get("headers", []):
                            if ":" in hdr:
                                h_name, h_val = hdr.split(":", 1)
                                if h_name.strip() in headers and h_val.strip() in headers[h_name.strip()]:
                                    is_detected = True
                                    matched_pattern = f"Header '{hdr}' matched"
                                    break
                            elif hdr in headers:
                                is_detected = True
                                matched_pattern = f"Header '{hdr}' present"
                                break

                    # Check cookies
                    if not is_detected:
                        for cookie_name in tech.get("cookies", []):
                            if cookie_name.lower() in cookies:
                                is_detected = True
                                matched_pattern = f"Cookie '{cookie_name}' present"
                                break

                    if is_detected:
                        detected.append({
                            "name": tech["name"],
                            "category": tech["category"],
                            "matched": matched_pattern
                        })

                results.append({
                    "url": target_url,
                    "status_code": res.status_code,
                    "detected_technologies": detected
                })
        except Exception as e:
            results.append({"url": target_url, "error": str(e)})

        return results

    def parse_results(self, raw_results: List[Dict[str, Any]]) -> List[NormalizedFinding]:
        findings: List[NormalizedFinding] = []
        for res in raw_results:
            if "error" in res or "detected_technologies" not in res:
                continue

            url = res["url"]
            detected = res["detected_technologies"]

            if detected:
                tech_list = ", ".join(f"{t['name']} ({t['category']})" for t in detected)
                details = "\n".join(f"- {t['name']}: {t['matched']}" for t in detected)

                findings.append(NormalizedFinding(
                    title=f"Passive Technology Stack Fingerprint ({len(detected)} detected)",
                    severity="Info",
                    confidence="Confirmed",
                    url=url,
                    description=f"Identified underlying application stack components: {tech_list}.",
                    technical_details=details,
                    cwe="CWE-200",
                    owasp_category="A05:2021-Security Misconfiguration",
                    cvss=0.0,
                    remediation="Minimize public disclosure of framework signatures and keep all dependencies updated to their latest security patches."
                ))
        return findings
