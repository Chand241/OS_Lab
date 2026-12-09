from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.config import settings
from app.database import get_db
from app.models import User
from app.security.auth import (
    CSRF_COOKIE_NAME,
    SESSION_COOKIE_NAME,
    create_session_token,
    generate_csrf_token,
    get_current_user,
    verify_password,
)
from app.services.audit_service import get_client_ip, log_audit

router = APIRouter(prefix="/api/auth", tags=["Authentication"])


class LoginRequest(BaseModel):
    username: str
    password: str


@router.post("/login")
def login(payload: LoginRequest, request: Request, response: Response, db: Session = Depends(get_db)):
    ip = get_client_ip(request)
    user = db.query(User).filter(User.username == payload.username.strip()).first()
    if not user or not verify_password(payload.password, user.password_hash):
        log_audit(
            db,
            username=payload.username.strip(),
            action="USER_LOGIN_FAILED",
            resource="auth",
            status="FAILED",
            details="Invalid credentials",
            client_ip=ip,
        )
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid username or password")

    if not user.is_active:
        log_audit(
            db,
            user_id=user.id,
            username=user.username,
            action="USER_LOGIN_FAILED",
            resource="auth",
            status="DENIED",
            details="Account is deactivated",
            client_ip=ip,
        )
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Account is disabled")

    user.last_login_at = datetime.now(timezone.utc)
    db.commit()

    token = create_session_token(user.id, user.username, user.role)
    csrf = generate_csrf_token()

    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=token,
        httponly=True,
        samesite="lax",
        secure=settings.COOKIE_SECURE,
        max_age=settings.SESSION_EXPIRE_MINUTES * 60,
    )
    response.set_cookie(
        key=CSRF_COOKIE_NAME,
        value=csrf,
        httponly=False,
        samesite="lax",
        secure=settings.COOKIE_SECURE,
        max_age=settings.SESSION_EXPIRE_MINUTES * 60,
    )

    log_audit(
        db,
        user_id=user.id,
        username=user.username,
        action="USER_LOGIN",
        resource="auth",
        status="SUCCESS",
        client_ip=ip,
    )
    return {
        "id": user.id,
        "username": user.username,
        "email": user.email,
        "role": user.role,
        "csrf_token": csrf,
    }


@router.post("/logout")
def logout(request: Request, response: Response, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    response.delete_cookie(SESSION_COOKIE_NAME)
    response.delete_cookie(CSRF_COOKIE_NAME)
    log_audit(
        db,
        user_id=user.id,
        username=user.username,
        action="USER_LOGOUT",
        resource="auth",
        status="SUCCESS",
        client_ip=get_client_ip(request),
    )
    return {"message": "Logged out"}


@router.get("/me")
def me(request: Request, user: User = Depends(get_current_user)):
    return {
        "id": user.id,
        "username": user.username,
        "email": user.email,
        "role": user.role,
        "is_active": user.is_active,
        "samba_enabled": user.samba_enabled,
        "csrf_token": request.cookies.get(CSRF_COOKIE_NAME),
    }
