from typing import Optional
from fastapi import APIRouter, Depends, Query, Request
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import AuditLog, SystemSetting, User
from app.security.auth import get_current_user, require_admin
from app.services.audit_service import get_client_ip, log_audit
from app.services.bash_controller import run_backup_script, run_health_script

router = APIRouter(tags=["Audit Logs & Admin"])


@router.get("/api/audit-logs")
@router.get("/api/logs")
def list_audit_logs(
    action: Optional[str] = Query(default=None),
    username: Optional[str] = Query(default=None),
    status_filter: Optional[str] = Query(default=None, alias="status"),
    limit: int = Query(default=100, le=500),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    q = db.query(AuditLog)
    if user.role != "admin":
        q = q.filter(AuditLog.user_id == user.id)
    elif username:
        q = q.filter(AuditLog.username.ilike(f"%{username.strip()}%"))

    if action:
        q = q.filter(AuditLog.action.ilike(f"%{action.strip()}%"))
    if status_filter:
        q = q.filter(AuditLog.status == status_filter.strip().upper())

    rows = q.order_by(AuditLog.created_at.desc()).limit(limit).all()
    return [
        {
            "id": r.id,
            "username": r.username,
            "action": r.action,
            "resource": r.resource,
            "client_ip": r.client_ip,
            "status": r.status,
            "details": r.details,
            "created_at": r.created_at.isoformat(),
        }
        for r in rows
    ]


@router.get("/api/settings")
def get_settings(admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    rows = db.query(SystemSetting).all()
    return {r.key: r.value for r in rows}


@router.post("/api/system/backup")
def trigger_backup(request: Request, admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    res = run_backup_script()
    log_audit(
        db,
        user_id=admin.id,
        username=admin.username,
        action="SYSTEM_BACKUP",
        resource="database+config",
        status="SUCCESS" if res.get("ok") else "FAILED",
        details=str(res),
        client_ip=get_client_ip(request),
    )
    return res


@router.get("/api/system/health-script")
def trigger_health_script(admin: User = Depends(require_admin)):
    return run_health_script()
