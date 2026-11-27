import pytest

def test_audit_logs_csv_and_json_export(client):
    # Register & Login
    client.post(
        "/api/v1/auth/register",
        json={"email": "auditexport@example.com", "password": "Password123!", "organization_name": "Audit Export Org"}
    )
    login_res = client.post(
        "/api/v1/auth/login",
        data={"username": "auditexport@example.com", "password": "Password123!"}
    )
    token = login_res.json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    # 1. Export CSV
    res_csv = client.get("/api/v1/audit-logs/export?format=csv", headers=headers)
    assert res_csv.status_code == 200
    assert "text/csv" in res_csv.headers["content-type"]
    assert "attachment; filename=audit-trail.csv" in res_csv.headers["content-disposition"]
    assert "USER_LOGIN" in res_csv.text

    # 2. Export JSON
    res_json = client.get("/api/v1/audit-logs/export?format=json", headers=headers)
    assert res_json.status_code == 200
    assert "application/json" in res_json.headers["content-type"]
    data = res_json.json()
    assert isinstance(data, list)
    assert len(data) >= 1
    assert any(log["action"] == "USER_LOGIN" for log in data)
