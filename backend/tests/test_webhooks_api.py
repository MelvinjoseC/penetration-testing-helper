import pytest

def test_webhook_api_crud(client):
    # Register & Login as admin
    client.post(
        "/api/v1/auth/register",
        json={"email": "whadmin@example.com", "password": "Password123!", "organization_name": "WH Org"}
    )
    login_res = client.post(
        "/api/v1/auth/login",
        data={"username": "whadmin@example.com", "password": "Password123!"}
    )
    token = login_res.json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    # Create webhook
    create_res = client.post(
        "/api/v1/webhooks",
        headers=headers,
        json={
            "url": "https://api.mysecurity.com/hooks/pentest",
            "events": ["scan.completed", "finding.created"],
            "description": "Production Slack/PagerDuty webhook"
        }
    )
    assert create_res.status_code == 201
    wh_data = create_res.json()
    assert wh_data["url"] == "https://api.mysecurity.com/hooks/pentest"
    assert "whsec_" in wh_data["secret"]
    assert wh_data["is_active"] is True
    wh_id = wh_data["id"]

    # List webhooks
    list_res = client.get("/api/v1/webhooks", headers=headers)
    assert list_res.status_code == 200
    assert len(list_res.json()) == 1

    # Delete webhook
    del_res = client.delete(f"/api/v1/webhooks/{wh_id}", headers=headers)
    assert del_res.status_code == 204

    # Verify deleted
    list_res2 = client.get("/api/v1/webhooks", headers=headers)
    assert len(list_res2.json()) == 0
