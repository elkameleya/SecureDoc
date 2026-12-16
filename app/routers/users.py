
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.database.connection import get_db
from app.database.models import User, RoleEnum

from app.core.permissions import require_admin
from app.schemas.user import (
    RoleUpdateRequest,
    UserResponse
)


router = APIRouter(
    prefix="/api/users",
    tags=["Users - RBAC"]
)


# ----------------------------------------
# List all users (ADMIN ONLY)
# ----------------------------------------

@router.get(
    "",
    response_model=list[UserResponse]
)
def list_users(
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin)
):

    return db.query(User).all()


# ----------------------------------------
# Update user role (ADMIN ONLY)
# ----------------------------------------

@router.patch(
    "/{user_id}/role",
    response_model=UserResponse
)
def update_user_role(
    user_id: int,
    data: RoleUpdateRequest,
    db: Session = Depends(get_db),
    admin: User = Depends(require_admin)
):

    target_user = db.query(User).filter(
        User.id == user_id
    ).first()

    if not target_user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found"
        )

    # Prevent accidental self-demotion
    if (
        target_user.id == admin.id
        and data.role != RoleEnum.ADMIN
    ):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cannot demote your own admin account"
        )

    # Prevent removing the last administrator
    if (
        target_user.role == RoleEnum.ADMIN
        and data.role != RoleEnum.ADMIN
    ):
        admin_count = db.query(User).filter(
            User.role == RoleEnum.ADMIN,
            User.is_active == True
        ).count()

        if admin_count <= 1:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Cannot remove the last active administrator"
            )

    target_user.role = data.role

    db.commit()
    db.refresh(target_user)

    return target_user
