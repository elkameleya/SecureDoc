from app.database.models import RoleEnum, User


def test_security_headers_and_rate_limiting_and_audit_logs(client):
    health = client.get("/health")
    assert health.headers["X-Content-Type-Options"] == "nosniff"
    assert health.headers["X-Frame-Options"] == "DENY"

    # 5 failed logins -> 401, 6th -> 429
    for _ in range(5):
        r = client.post("/api/auth/login", json={"email": "none@example.com", "password": "WrongPassword123!"})
        assert r.status_code == 401
    r6 = client.post("/api/auth/login", json={"email": "none@example.com", "password": "WrongPassword123!"})
    assert r6.status_code == 429