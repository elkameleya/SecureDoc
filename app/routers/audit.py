from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.core.permissions import require_admin
from app.database.connection import get_db
from app.database.models import AuditLog, User
from app.schemas.audit import AuditLogResponse

router = APIRouter(
    prefix="/api/audit-logs",
    tags=["Audit Logs (Admin)"],
)


@router.get("", response_model=list[AuditLogResponse])
def list_audit_logs(
    action: str | None = Query(default=None, description="Filter by action, e.g. LOGIN_FAILED"),
    status: str | None = Query(default=None, description="Filter by SUCCESS or DENIED"),
    limit: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin),
):
    query = db.query(AuditLog)
    if action:
        query = query.filter(AuditLog.action == action)
    if status:
        query = query.filter(AuditLog.status == status)
    return query.order_by(AuditLog.timestamp.desc()).limit(limit).all()