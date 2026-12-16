from fastapi import Request
from sqlalchemy.orm import Session
from app.database.models import AuditLog, User


def get_client_ip(request: Request | None) -> str | None:
    if request is None or request.client is None:
        return None
    return request.client.host


def log_audit_event(
    db: Session,
    action: str,
    status: str,
    user: User | None = None,
    username: str | None = None,
    resource: str | None = None,
    details: str | None = None,
    request: Request | None = None,
) -> None:
    entry = AuditLog(
        user_id=user.id if user else None,
        username=user.username if user else username,
        action=action,
        resource=resource,
        status=status,
        ip_address=get_client_ip(request),
        details=details,
    )
    db.add(entry)
    db.commit()