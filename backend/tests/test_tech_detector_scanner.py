import pytest
from app.scanners.tech_detector_scanner import TechDetectorScannerPlugin

def test_tech_detector_parse_results():
    plugin = TechDetectorScannerPlugin()
    raw = [{
        "url": "https://blog.example.com",
        "status_code": 200,
        "detected_technologies": [
            {"name": "WordPress", "category": "CMS", "matched": "Body matched '/wp-content/'"},
            {"name": "Next.js", "category": "Frontend Framework", "matched": "Header 'x-powered-by: next.js' matched"}
        ]
    }]
    findings = plugin.parse_results(raw)
    assert len(findings) == 1
    f = findings[0]
    assert "Passive Technology Stack Fingerprint" in f.title
    assert "WordPress" in f.description
    assert "Next.js" in f.description
    assert f.severity == "Info"
