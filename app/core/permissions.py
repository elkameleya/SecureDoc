
from fastapi import Depends, HTTPException, status

from app.core.dependencies import get_current_user
from app.database.models import User, Document, RoleEnum


# ==========================================
# 1. ROLE-BASED ACCESS CONTROL
# ==========================================

def require_roles(*allowed_roles: RoleEnum):

    def role_checker(
        current_user: User = Depends(get_current_user)
    ) -> User:

        if current_user.role not in allowed_roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Insufficient permissions for this operation",
            )

        return current_user

    return role_checker


require_admin = require_roles(RoleEnum.ADMIN)

require_editor_or_admin = require_roles(
    RoleEnum.ADMIN,
    RoleEnum.EDITOR
)

require_any_role = require_roles(
    RoleEnum.ADMIN,
    RoleEnum.EDITOR,
    RoleEnum.VIEWER
)


# ==========================================
# 2. DOCUMENT OWNERSHIP / IDOR PROTECTION
# ==========================================

def verify_document_access(
    document: Document,
    current_user: User,
    write: bool = False
) -> None:

    # Admin has full access
    if current_user.role == RoleEnum.ADMIN:
        return

    # Users cannot access documents belonging to others
    if document.owner_id != current_user.id:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Document not found",
        )

    # Viewer has read-only permissions
    if write and current_user.role == RoleEnum.VIEWER:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Viewers have read-only access",
        )
