import pytest
from app.scanners.port_fingerprint_scanner import PortFingerprintScannerPlugin

def test_port_scanner_parse_results():
    plugin = PortFingerprintScannerPlugin()
    raw = [{
        "host": "test.example.com",
        "open_ports": [
            {"port": 6379, "open": True, "banner": "-ERR unknown command"},
            {"port": 5432, "open": True, "banner": ""},
            {"port": 443, "open": True, "banner": "HTTP/1.1 200 OK"}
        ]
    }]
    findings = plugin.parse_results(raw)
    assert len(findings) == 3
    severities = {f.endpoint: f.severity for f in findings}
    assert severities["6379"] == "Critical"
    assert severities["5432"] == "High"
    assert severities["443"] == "Info"
