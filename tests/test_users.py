from app.database.models import RoleEnum, User


def test_admin_role_management(client, db_session):
    client.post("/api/auth/register", json={"username": "admin1", "email": "admin1@example.com", "password": "StrongPassword123!"})
    client.post("/api/auth/register", json={"username": "user2", "email": "user2@example.com", "password": "StrongPassword123!"})

    admin = db_session.query(User).filter(User.email == "admin1@example.com").first()
    admin.role = RoleEnum.ADMIN
    db_session.commit()

    login_res = client.post("/api/auth/login", json={"email": "admin1@example.com", "password": "StrongPassword123!"})
    headers = {"Authorization": f"Bearer {login_res.json()['access_token']}"}

    patch_res = client.patch("/api/users/2/role", headers=headers, json={"role": "editor"})
    assert patch_res.status_code == 200
    assert patch_res.json()["role"] == "editor"