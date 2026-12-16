import io
from app.database.models import Document, RoleEnum, User


def _make_user(client, db_session, username: str, email: str, role: RoleEnum) -> tuple[int, dict]:
    client.post("/api/auth/register", json={"username": username, "email": email, "password": "StrongPassword123!"})
    user = db_session.query(User).filter(User.email == email).first()
    user.role = role
    db_session.commit()
    token = client.post("/api/auth/login", json={"email": email, "password": "StrongPassword123!"}).json()["access_token"]
    return user.id, {"Authorization": f"Bearer {token}"}


def test_full_rbac_and_idor_matrix(client, db_session):
    _, admin_h = _make_user(client, db_session, "adm", "adm@example.com", RoleEnum.ADMIN)
    _, ed1_h = _make_user(client, db_session, "ed1", "ed1@example.com", RoleEnum.EDITOR)
    _, ed2_h = _make_user(client, db_session, "ed2", "ed2@example.com", RoleEnum.EDITOR)
    viewer_id, viewer_h = _make_user(client, db_session, "vw1", "vw1@example.com", RoleEnum.VIEWER)

    assert client.post("/api/documents", headers=admin_h, data={"title": "A"}, files={"file": ("a.txt", io.BytesIO(b"a"), "text/plain")}).status_code == 201
    ed1_doc = client.post("/api/documents", headers=ed1_h, data={"title": "E1"}, files={"file": ("e1.txt", io.BytesIO(b"e1"), "text/plain")})
    assert ed1_doc.status_code == 201
    ed1_doc_id = ed1_doc.json()["id"]

    assert client.post("/api/documents", headers=viewer_h, data={"title": "V"}, files={"file": ("v.txt", io.BytesIO(b"v"), "text/plain")}).status_code == 403

    v_doc = Document(title="VDoc", filename="v.txt", stored_path="./storage/v.txt", content_type="text/plain", file_size=1, owner_id=viewer_id)
    db_session.add(v_doc)
    db_session.commit()
    db_session.refresh(v_doc)

    assert client.get(f"/api/documents/{v_doc.id}", headers=viewer_h).status_code == 200
    assert client.patch(f"/api/documents/{v_doc.id}", headers=viewer_h, json={"title": "New"}).status_code == 403
    assert client.get(f"/api/documents/{ed1_doc_id}", headers=ed2_h).status_code == 404
    assert client.get(f"/api/documents/{ed1_doc_id}", headers=admin_h).status_code == 200
    assert client.get("/api/documents").status_code == 401