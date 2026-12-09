from typing import Optional
from fastapi import Request
from sqlalchemy.orm import Session

from app.models import AuditLog


def get_client_ip(request: Optional[Request]) -> Optional[str]:
    if request is None:
        return None
    forwarded = request.headers.get("X-Forwarded-For")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.client.host if request.client else None


def log_audit(
    db: Session,
    username: str,
    action: str,
    resource: Optional[str] = None,
    status: str = "SUCCESS",
    details: Optional[str] = None,
    user_id: Optional[int] = None,
    client_ip: Optional[str] = None,
) -> AuditLog:
    entry = AuditLog(
        user_id=user_id,
        username=username,
        action=action,
        resource=resource,
        status=status,
        details=details,
        client_ip=client_ip,
    )
    db.add(entry)
    db.commit()
    db.refresh(entry)
    return entry
