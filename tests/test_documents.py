import io
from app.database.models import RoleEnum, User


def test_document_lifecycle_and_magic_bytes(client, db_session):
    client.post("/api/auth/register", json={"username": "ed1", "email": "ed1@example.com", "password": "StrongPassword123!"})
    user = db_session.query(User).filter(User.email == "ed1@example.com").first()
    user.role = RoleEnum.EDITOR
    db_session.commit()

    token = client.post("/api/auth/login", json={"email": "ed1@example.com", "password": "StrongPassword123!"}).json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    # Fake PDF (text content with .pdf extension) -> 400
    bad = client.post("/api/documents", headers=headers, data={"title": "Fake"}, files={"file": ("fake.pdf", io.BytesIO(b"not a pdf"), "application/pdf")})
    assert bad.status_code == 400

    # Valid TXT upload -> 201
    ok = client.post("/api/documents", headers=headers, data={"title": "Notes"}, files={"file": ("notes.txt", io.BytesIO(b"valid notes"), "text/plain")})
    assert ok.status_code == 201
    doc_id = ok.json()["id"]

    # Download -> 200
    dl = client.get(f"/api/documents/{doc_id}/download", headers=headers)
    assert dl.status_code == 200
    assert dl.content == b"valid notes"

    # Delete -> 204
    delete_res = client.delete(f"/api/documents/{doc_id}", headers=headers)
    assert delete_res.status_code == 204