from datetime import datetime, timedelta, timezone
from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import or_
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.dependencies import get_current_user
from app.core.security import (
    create_access_token,
    generate_refresh_token,
    hash_password,
    hash_token,
    verify_password,
)
from app.database.connection import get_db
from app.database.models import RefreshToken, RoleEnum, User
from app.middleware.rate_limit import limiter
from app.schemas.auth import (
    LogoutRequest,
    MessageResponse,
    RefreshRequest,
    TokenResponse,
    UserLogin,
    UserRegister,
    UserResponse,
)
from app.services.audit_service import log_audit_event

router = APIRouter(prefix="/api/auth", tags=["Authentication"])


def create_token_pair(user: User, db: Session):
    access_token = create_access_token(subject=str(user.id), role=user.role.value)
    raw_refresh_token, refresh_hash = generate_refresh_token()
    expires_at = datetime.now(timezone.utc) + timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS)

    token_record = RefreshToken(
        user_id=user.id,
        token_hash=refresh_hash,
        expires_at=expires_at.replace(tzinfo=None),
        revoked=False,
    )
    db.add(token_record)

    return {
        "access_token": access_token,
        "refresh_token": raw_refresh_token,
        "token_type": "bearer",
        "expires_in": settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
    }


@router.post("/register", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
@limiter.limit("5/minute")
def register(request: Request, data: UserRegister, db: Session = Depends(get_db)):
    existing_user = db.query(User).filter(
        or_(User.username == data.username, User.email == data.email)
    ).first()

    if existing_user:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Username or email already registered",
        )

    user = User(
        username=data.username,
        email=data.email,
        hashed_password=hash_password(data.password),
        role=RoleEnum.VIEWER,
        is_active=True,
    )
    db.add(user)
    try:
        db.commit()
        db.refresh(user)
    except Exception:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Unable to create account",
        )

    log_audit_event(db, action="USER_REGISTER", status="SUCCESS", user=user, resource=f"user:{user.id}", request=request)
    return user


@router.post("/login", response_model=TokenResponse)
@limiter.limit("5/minute")
def login(request: Request, data: UserLogin, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.email == data.email).first()

    if not user or not verify_password(data.password, user.hashed_password):
        log_audit_event(
            db,
            action="LOGIN_FAILED",
            status="DENIED",
            username=data.email,
            details="Invalid email or password",
            request=request,
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect email or password",
        )

    if not user.is_active:
        log_audit_event(
            db,
            action="LOGIN_FAILED",
            status="DENIED",
            user=user,
            details="Account inactive",
            request=request,
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account is inactive",
        )

    token_data = create_token_pair(user, db)
    db.commit()
    log_audit_event(db, action="LOGIN_SUCCESS", status="SUCCESS", user=user, request=request)
    return token_data


@router.get("/me", response_model=UserResponse)
def get_me(current_user: User = Depends(get_current_user)):
    return current_user


@router.post("/refresh", response_model=TokenResponse)
def refresh_tokens(request: Request, data: RefreshRequest, db: Session = Depends(get_db)):
    token_hash = hash_token(data.refresh_token)
    token_record = db.query(RefreshToken).filter(RefreshToken.token_hash == token_hash).first()

    if not token_record:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid refresh token")

    now = datetime.now(timezone.utc).replace(tzinfo=None)
    if token_record.revoked or token_record.expires_at <= now:
        log_audit_event(
            db,
            action="TOKEN_REFRESH_FAILED",
            status="DENIED",
            details="Expired or revoked refresh token reused",
            request=request,
        )
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Expired or revoked refresh token")

    user = db.query(User).filter(User.id == token_record.user_id).first()
    if not user or not user.is_active:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="User not found or inactive")

    token_record.revoked = True
    new_tokens = create_token_pair(user, db)
    try:
        db.commit()
    except Exception:
        db.rollback()
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail="Unable to rotate refresh token")

    log_audit_event(db, action="TOKEN_REFRESH", status="SUCCESS", user=user, request=request)
    return new_tokens


@router.post("/logout", response_model=MessageResponse)
def logout(request: Request, data: LogoutRequest, db: Session = Depends(get_db)):
    token_hash = hash_token(data.refresh_token)
    token_record = db.query(RefreshToken).filter(RefreshToken.token_hash == token_hash).first()

    if token_record and not token_record.revoked:
        token_record.revoked = True
        db.commit()
        user = db.query(User).filter(User.id == token_record.user_id).first()
        log_audit_event(db, action="LOGOUT", status="SUCCESS", user=user, request=request)

    return {"message": "Logout processed"}