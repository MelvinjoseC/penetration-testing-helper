import pytest

def test_engagement_tags_crud_and_filter(client):
    # Register & Login
    client.post(
        "/api/v1/auth/register",
        json={"email": "engadmin@example.com", "password": "Password123!", "organization_name": "Tag Org"}
    )
    login_res = client.post(
        "/api/v1/auth/login",
        data={"username": "engadmin@example.com", "password": "Password123!"}
    )
    token = login_res.json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    # Create engagement with tags
    res1 = client.post(
        "/api/v1/engagements",
        headers=headers,
        json={
            "name": "Cloud Security Audit",
            "company": "Tag Org",
            "authorization_reference": "REF-TAG-001",
            "tags": ["cloud", "aws", "q4-audit"]
        }
    )
    assert res1.status_code == 201
    assert "cloud" in res1.json()["tags"]

    # Create second engagement with different tags
    res2 = client.post(
        "/api/v1/engagements",
        headers=headers,
        json={
            "name": "Internal Network Audit",
            "company": "Tag Org",
            "authorization_reference": "REF-TAG-002",
            "tags": ["internal", "on-prem"]
        }
    )
    assert res2.status_code == 201

    # Filter by tag 'aws'
    list_aws = client.get("/api/v1/engagements?tag=aws", headers=headers)
    assert list_aws.status_code == 200
    assert len(list_aws.json()) == 1
    assert list_aws.json()[0]["name"] == "Cloud Security Audit"

    # Filter by tag 'internal'
    list_internal = client.get("/api/v1/engagements?tag=internal", headers=headers)
    assert list_internal.status_code == 200
    assert len(list_internal.json()) == 1
    assert list_internal.json()[0]["name"] == "Internal Network Audit"
