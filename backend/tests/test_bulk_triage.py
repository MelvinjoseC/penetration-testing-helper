import pytest
import uuid
from app.models.engagement import Engagement
from app.models.scan import Scan, Finding

def test_bulk_triage_findings(client, db):
    # Register & Login
    client.post(
        "/api/v1/auth/register",
        json={"email": "bulkadmin@example.com", "password": "Password123!", "organization_name": "Bulk Org"}
    )
    login_res = client.post(
        "/api/v1/auth/login",
        data={"username": "bulkadmin@example.com", "password": "Password123!"}
    )
    token = login_res.json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    # Fetch user org
    me = client.get("/api/v1/auth/me", headers=headers).json()
    org_id = uuid.UUID(me["organization_id"])

    # Create engagement, scan, findings
    eng = Engagement(
        organization_id=org_id,
        name="Bulk Triage Engagement",
        company="Bulk Org",
        authorization_reference="AUTH-BULK",
        created_by_id=uuid.UUID(me["id"])
    )
    db.add(eng)
    db.commit()

    scan = Scan(engagement_id=eng.id, target="https://example.com", profile="safe", status="completed")
    db.add(scan)
    db.commit()

    f1 = Finding(
        engagement_id=eng.id, scan_id=scan.id, title="Issue 1", severity="Low",
        description="Desc 1", scanner="test", fingerprint="fp1", status="New"
    )
    f2 = Finding(
        engagement_id=eng.id, scan_id=scan.id, title="Issue 2", severity="Medium",
        description="Desc 2", scanner="test", fingerprint="fp2", status="New"
    )
    db.add_all([f1, f2])
    db.commit()

    # Call bulk triage
    res = client.post(
        "/api/v1/findings/bulk-triage",
        headers=headers,
        json={
            "finding_ids": [str(f1.id), str(f2.id)],
            "status": "Resolved",
            "remediation": "Patched in release v2.0"
        }
    )
    assert res.status_code == 200
    data = res.json()
    assert data["updated_count"] == 2

    # Verify findings are resolved
    db.refresh(f1)
    db.refresh(f2)
    assert f1.status == "Resolved"
    assert f2.status == "Resolved"
    assert f1.remediation == "Patched in release v2.0"
