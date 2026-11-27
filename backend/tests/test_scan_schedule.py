import pytest
import datetime
from unittest.mock import patch
from app.models.engagement import Engagement, Scope

def test_schedule_scan_workflow(client, db):
    # Register & Login
    client.post(
        "/api/v1/auth/register",
        json={"email": "sched@example.com", "password": "Password123!", "organization_name": "Sched Org"}
    )
    login_res = client.post(
        "/api/v1/auth/login",
        data={"username": "sched@example.com", "password": "Password123!"}
    )
    token = login_res.json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    # Fetch me
    me = client.get("/api/v1/auth/me", headers=headers).json()
    org_id = me["organization_id"]

    # Create verified engagement with scope
    eng_res = client.post(
        "/api/v1/engagements",
        headers=headers,
        json={
            "name": "Scheduled Audit",
            "company": "Sched Org",
            "authorization_reference": "REF-SCHED"
        }
    )
    eng_id = eng_res.json()["id"]

    # Add scope
    client.post(
        f"/api/v1/engagements/{eng_id}/scope",
        headers=headers,
        json={"type": "domain", "pattern": "sched-test.com", "is_excluded": False}
    )

    # Mark verified in DB for test
    import uuid
    eng = db.query(Engagement).filter(Engagement.id == uuid.UUID(eng_id)).first()
    eng.is_verified = True
    db.commit()

    future_time = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=1)).isoformat()

    with patch("app.tasks.scan_task.run_scan.delay") as mock_delay:
        res = client.post(
            "/api/v1/scans",
            headers=headers,
            json={
                "engagement_id": str(eng_id),
                "target": "sched-test.com",
                "profile": "safe",
                "scheduled_at": future_time,
                "cron_expression": "0 2 * * *"
            }
        )
        assert res.status_code == 201
        data = res.json()
        assert data["status"] == "scheduled"
        assert data["cron_expression"] == "0 2 * * *"
        # Celery run_scan should NOT be dispatched immediately
        mock_delay.assert_not_called()

    # Query scheduled scans endpoint
    list_res = client.get("/api/v1/scans/scheduled", headers=headers)
    assert list_res.status_code == 200
    assert len(list_res.json()) == 1
    assert list_res.json()[0]["id"] == data["id"]
