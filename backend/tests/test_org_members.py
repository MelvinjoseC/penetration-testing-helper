import pytest

def test_organization_member_lifecycle(client):
    # Register & Login as admin
    client.post(
        "/api/v1/auth/register",
        json={"email": "superadmin@example.com", "password": "Password123!", "organization_name": "Team Org"}
    )
    login_res = client.post(
        "/api/v1/auth/login",
        data={"username": "superadmin@example.com", "password": "Password123!"}
    )
    token = login_res.json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    # 1. Add new member
    add_res = client.post(
        "/api/v1/organizations/members",
        headers=headers,
        json={
            "email": "junior.analyst@example.com",
            "password": "Password123!",
            "role": "tester"
        }
    )
    assert add_res.status_code == 201
    member_data = add_res.json()
    assert member_data["email"] == "junior.analyst@example.com"
    assert member_data["role"] == "tester"
    member_id = member_data["id"]

    # 2. List members (should contain admin + new member)
    list_res = client.get("/api/v1/organizations/members", headers=headers)
    assert list_res.status_code == 200
    assert len(list_res.json()) == 2

    # 3. Update member role to viewer
    patch_res = client.patch(
        f"/api/v1/organizations/members/{member_id}",
        headers=headers,
        json={"role": "viewer"}
    )
    assert patch_res.status_code == 200
    assert patch_res.json()["role"] == "viewer"

    # 4. Remove member
    del_res = client.delete(f"/api/v1/organizations/members/{member_id}", headers=headers)
    assert del_res.status_code == 204

    # 5. List members should now have 1
    list_res2 = client.get("/api/v1/organizations/members", headers=headers)
    assert len(list_res2.json()) == 1
