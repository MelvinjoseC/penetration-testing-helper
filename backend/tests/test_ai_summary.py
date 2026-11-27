import pytest
import uuid
from app.models.engagement import Engagement
from app.models.scan import Scan, Finding

def test_ai_executive_prompt_endpoint(client, db):
    # Register & Login
    client.post(
        "/api/v1/auth/register",
        json={"email": "aiuser@example.com", "password": "Password123!", "organization_name": "AI Corp"}
    )
    login_res = client.post(
        "/api/v1/auth/login",
        data={"username": "aiuser@example.com", "password": "Password123!"}
    )
    token = login_res.json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    me = client.get("/api/v1/auth/me", headers=headers).json()
    org_id = uuid.UUID(me["organization_id"])

    eng = Engagement(
        organization_id=org_id,
        name="AI Pentest Assessment",
        company="AI Corp",
        authorization_reference="REF-AI-999",
        created_by_id=uuid.UUID(me["id"])
    )
    db.add(eng)
    db.commit()

    scan = Scan(engagement_id=eng.id, target="https://ai.example.com", profile="safe", status="completed")
    db.add(scan)
    db.commit()

    f1 = Finding(
        engagement_id=eng.id, scan_id=scan.id, title="SQL Injection in Login",
        severity="Critical", description="Critical SQLi", scanner="core", fingerprint="sqli_fp",
        cwe="CWE-89", cvss=9.8
    )
    f2 = Finding(
        engagement_id=eng.id, scan_id=scan.id, title="Reflected XSS",
        severity="High", description="XSS vuln", scanner="core", fingerprint="xss_fp",
        cwe="CWE-79", cvss=7.5
    )
    db.add_all([f1, f2])
    db.commit()

    res = client.get(f"/api/v1/reports/engagements/{eng.id}/ai-prompt", headers=headers)
    assert res.status_code == 200
    data = res.json()
    assert data["company"] == "AI Corp"
    assert data["findings_count"] == 2
    assert data["severity_breakdown"]["Critical"] == 1
    assert data["severity_breakdown"]["High"] == 1
    assert "CWE-89" in data["generated_prompt"]
    assert "Executive Overview" in data["generated_prompt"]
