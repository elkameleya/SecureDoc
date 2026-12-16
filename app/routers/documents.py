from pathlib import Path
from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile, status
from fastapi.responses import FileResponse
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.permissions import require_any_role, require_editor_or_admin, verify_document_access
from app.database.connection import get_db
from app.database.models import Document, RoleEnum, User
from app.middleware.rate_limit import limiter
from app.schemas.document import DocumentResponse, DocumentUpdate
from app.services.audit_service import log_audit_event
from app.services.document_service import save_uploaded_file

router = APIRouter(prefix="/api/documents", tags=["Documents - RBAC"])
STORAGE_DIR = Path(settings.STORAGE_DIR).resolve()
STORAGE_DIR.mkdir(parents=True, exist_ok=True)


def get_document_or_404(document_id: int, db: Session) -> Document:
    document = db.query(Document).filter(Document.id == document_id).first()
    if document is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Document not found")
    return document


def get_safe_storage_path(document: Document) -> Path:
    try:
        stored_path = Path(document.stored_path).resolve(strict=True)
        if not stored_path.is_relative_to(STORAGE_DIR) or not stored_path.is_file():
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Document file not found")
        return stored_path
    except (OSError, ValueError):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Document file not found")


@router.post("", response_model=DocumentResponse, status_code=status.HTTP_201_CREATED)
@limiter.limit("20/minute")
def upload_document(
    request: Request,
    title: str = Form(..., min_length=1, max_length=200),
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_editor_or_admin),
):
    title = title.strip()
    if not title:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Document title cannot be empty")

    original_filename, stored_path, file_size = save_uploaded_file(file)
    try:
        document = Document(
            title=title,
            filename=original_filename,
            stored_path=stored_path,
            content_type=file.content_type or "application/octet-stream",
            file_size=file_size,
            owner_id=current_user.id,
        )
        db.add(document)
        db.commit()
        db.refresh(document)
    except Exception:
        db.rollback()
        Path(stored_path).unlink(missing_ok=True)
        raise
    finally:
        file.file.close()

    log_audit_event(
        db,
        action="DOC_UPLOAD",
        status="SUCCESS",
        user=current_user,
        resource=f"document:{document.id}",
        details=f"Uploaded '{document.filename}' ({file_size} bytes)",
        request=request,
    )
    return document


@router.get("", response_model=list[DocumentResponse])
def list_documents(
    db: Session = Depends(get_db),
    current_user: User = Depends(require_any_role),
):
    query = db.query(Document)
    if current_user.role != RoleEnum.ADMIN:
        query = query.filter(Document.owner_id == current_user.id)
    return query.order_by(Document.created_at.desc()).all()


@router.get("/{document_id}", response_model=DocumentResponse)
def get_document(
    request: Request,
    document_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_any_role),
):
    document = get_document_or_404(document_id, db)
    verify_document_access(document, current_user, write=False)
    log_audit_event(db, action="DOC_READ", status="SUCCESS", user=current_user, resource=f"document:{document.id}", request=request)
    return document


@router.get("/{document_id}/download")
@limiter.limit("30/minute")
def download_document(
    request: Request,
    document_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_any_role),
):
    document = get_document_or_404(document_id, db)
    verify_document_access(document, current_user, write=False)
    stored_path = get_safe_storage_path(document)

    log_audit_event(db, action="DOC_DOWNLOAD", status="SUCCESS", user=current_user, resource=f"document:{document.id}", request=request)
    return FileResponse(
        path=str(stored_path),
        filename=document.filename,
        media_type="application/octet-stream",
        content_disposition_type="attachment",
    )


@router.patch("/{document_id}", response_model=DocumentResponse)
def update_document(
    request: Request,
    document_id: int,
    data: DocumentUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_editor_or_admin),
):
    document = get_document_or_404(document_id, db)
    verify_document_access(document, current_user, write=True)
    document.title = data.title
    db.commit()
    db.refresh(document)

    log_audit_event(db, action="DOC_UPDATE", status="SUCCESS", user=current_user, resource=f"document:{document.id}", request=request)
    return document


@router.delete("/{document_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_document(
    request: Request,
    document_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_editor_or_admin),
):
    document = get_document_or_404(document_id, db)
    verify_document_access(document, current_user, write=True)
    stored_path = get_safe_storage_path(document)

    db.delete(document)
    db.commit()
    stored_path.unlink(missing_ok=True)

    log_audit_event(db, action="DOC_DELETE", status="SUCCESS", user=current_user, resource=f"document:{document_id}", request=request)
    return None