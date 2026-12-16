def test_register_login_refresh_and_logout(client):
    # Register
    res = client.post("/api/auth/register", json={
        "username": "aya_user",
        "email": "aya@example.com",
        "password": "StrongPassword123!",
    })
    assert res.status_code == 201
    assert res.json()["role"] == "viewer"

    # Login
    res = client.post("/api/auth/login", json={
        "email": "aya@example.com",
        "password": "StrongPassword123!",
    })
    assert res.status_code == 200
    tokens = res.json()
    headers = {"Authorization": f"Bearer {tokens['access_token']}"}

    # /me
    me = client.get("/api/auth/me", headers=headers)
    assert me.status_code == 200
    assert me.json()["email"] == "aya@example.com"

    # Refresh rotation
    ref = client.post("/api/auth/refresh", json={"refresh_token": tokens["refresh_token"]})
    assert ref.status_code == 200
    new_tokens = ref.json()

    # Replay old refresh token -> 401
    replay = client.post("/api/auth/refresh", json={"refresh_token": tokens["refresh_token"]})
    assert replay.status_code == 401

    # Logout revokes new refresh token
    out = client.post("/api/auth/logout", json={"refresh_token": new_tokens["refresh_token"]})
    assert out.status_code == 200
    after_logout = client.post("/api/auth/refresh", json={"refresh_token": new_tokens["refresh_token"]})
    assert after_logout.status_code == 401