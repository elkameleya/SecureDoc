import os
import uuid
from fastapi import HTTPException, UploadFile, status
from app.core.config import settings

ALLOWED_EXTENSIONS = {".pdf", ".txt", ".md", ".docx", ".png", ".jpg", ".jpeg"}

# Magic byte signatures for binary formats
MAGIC_SIGNATURES = {
    ".pdf": [b"%PDF-"],
    ".png": [b"\x89PNG\r\n\x1a\n"],
    ".jpg": [b"\xff\xd8\xff"],
    ".jpeg": [b"\xff\xd8\xff"],
    ".docx": [b"PK\x03\x04"],  # DOCX is a ZIP container
}


def validate_file_signature(ext: str, content: bytes) -> bool:
    if ext in {".txt", ".md"}:
        try:
            content.decode("utf-8")
            return True
        except UnicodeDecodeError:
            return False
    signatures = MAGIC_SIGNATURES.get(ext, [])
    return any(content.startswith(sig) for sig in signatures)


def save_uploaded_file(file: UploadFile) -> tuple[str, str, int]:
    original_name = os.path.basename(file.filename or "document.txt")
    _, ext = os.path.splitext(original_name)
    ext = ext.lower()

    if ext not in ALLOWED_EXTENSIONS:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Unsupported file extension '{ext}'. Allowed: {sorted(ALLOWED_EXTENSIONS)}",
        )

    content = file.file.read()
    file_size = len(content)
    max_bytes = settings.MAX_UPLOAD_SIZE_MB * 1024 * 1024

    if file_size == 0:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Empty file is not allowed",
        )
    if file_size > max_bytes:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"File exceeds maximum size of {settings.MAX_UPLOAD_SIZE_MB} MB",
        )
    if not validate_file_signature(ext, content):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="File content does not match its declared extension",
        )

    os.makedirs(settings.STORAGE_DIR, exist_ok=True)
    safe_filename = f"{uuid.uuid4().hex}{ext}"
    base_dir = os.path.realpath(settings.STORAGE_DIR)
    full_path = os.path.realpath(os.path.join(base_dir, safe_filename))

    # Prevent path traversal outside storage/
    if not full_path.startswith(base_dir + os.sep):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid storage path",
        )

    with open(full_path, "wb") as f:
        f.write(content)

    return original_name, full_path, file_size