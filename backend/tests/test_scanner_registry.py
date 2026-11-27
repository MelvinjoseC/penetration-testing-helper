import pytest
from app.scanners.registry import ScannerRegistry

def test_scanner_registry_listing():
    plugins = ScannerRegistry.list_plugins()
    assert len(plugins) >= 7
    names = [p["name"] for p in plugins]
    assert "http_tls_scanner" in names
    assert "passive_dns_scanner" in names
    assert "security_headers_scanner" in names
    assert "subdomain_enumeration_scanner" in names
    assert "tls_cert_scanner" in names
    assert "tech_detector_scanner" in names
    assert "port_fingerprint_scanner" in names

def test_scanner_registry_profiles():
    passive = ScannerRegistry.get_plugins_for_profile("passive")
    assert all(p.risk_level == "passive" for p in passive)
    assert len(passive) >= 3

    safe = ScannerRegistry.get_plugins_for_profile("safe")
    assert all(p.risk_level in ["passive", "safe"] for p in safe)
    assert len(safe) >= len(passive)
