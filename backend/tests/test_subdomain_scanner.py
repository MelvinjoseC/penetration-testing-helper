import pytest
from app.scanners.subdomain_scanner import SubdomainEnumerationScannerPlugin

def test_subdomain_scanner_parse_results():
    plugin = SubdomainEnumerationScannerPlugin()
    raw = [{
        "base_domain": "example.com",
        "discovered_count": 4,
        "subdomains": [
            "api.example.com",
            "staging.example.com",
            "dev-admin.example.com",
            "vpn.example.com"
        ]
    }]
    findings = plugin.parse_results(raw)
    assert len(findings) == 2
    titles = [f.title for f in findings]
    assert any("Passive Subdomain Discovery" in t for t in titles)
    assert "Potentially Sensitive Environments Exposed via Public Certificates" in titles
