import pytest
from app.scanners.security_headers_scanner import SecurityHeadersScannerPlugin

def test_security_headers_parse_missing_headers():
    plugin = SecurityHeadersScannerPlugin()
    raw = [{
        "url": "https://example.com",
        "status_code": 200,
        "headers": {
            "content-type": "text/html",
            "server": "nginx/1.18.0",
            "x-powered-by": "PHP/7.4.3"
        }
    }]
    findings = plugin.parse_results(raw)
    assert len(findings) >= 5
    titles = [f.title for f in findings]
    assert "Missing Content-Security-Policy (CSP)" in titles
    assert "Missing Anti-Clickjacking Header (X-Frame-Options)" in titles
    assert "Web Server Version Banner Disclosure" in titles
    assert "Technology Stack Disclosure via X-Powered-By" in titles

def test_security_headers_clean_headers():
    plugin = SecurityHeadersScannerPlugin()
    raw = [{
        "url": "https://secure.example.com",
        "status_code": 200,
        "headers": {
            "content-security-policy": "default-src 'self'",
            "x-frame-options": "DENY",
            "x-content-type-options": "nosniff",
            "referrer-policy": "strict-origin-when-cross-origin",
            "permissions-policy": "geolocation=()"
        }
    }]
    findings = plugin.parse_results(raw)
    assert len(findings) == 0
