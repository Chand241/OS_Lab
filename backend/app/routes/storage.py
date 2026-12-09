import psutil
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.config import settings
from app.database import get_db
from app.models import FileMetadata, StorageQuota, User
from app.security.auth import get_current_user, require_admin
from app.services.audit_service import get_client_ip, log_audit
from app.services.bash_controller import set_linux_quota

router = APIRouter(prefix="/api/storage", tags=["Storage & Quotas"])


class UpdateQuotaRequest(BaseModel):
    quota_bytes: int = Field(gt=0)
    warning_threshold_pct: int = Field(default=80, ge=50, le=99)


@router.get("/overview")
def storage_overview(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    disk = psutil.disk_usage(str(settings.share_root_path))

    # Calculate actual shared directory usage from FileMetadata
    all_files = db.query(FileMetadata).filter(FileMetadata.is_directory == False).all()  # noqa: E712
    shared_used_bytes = sum(f.size_bytes for f in all_files)

    largest_files = sorted(all_files, key=lambda f: f.size_bytes, reverse=True)[:10]
    largest_list = [
        {
            "id": f.id,
            "filename": f.filename,
            "relative_path": f.relative_path,
            "size_bytes": f.size_bytes,
            "owner_id": f.owner_id,
            "updated_at": f.updated_at.isoformat(),
        }
        for f in largest_files
    ]

    # Cleanup recommendations (never auto-deletes)
    recommendations = [
        {
            "file_id": f.id,
            "filename": f.filename,
            "size_bytes": f.size_bytes,
            "reason": "Large file (> 50 MB) candidate for archival",
        }
        for f in largest_files
        if f.size_bytes > 50 * 1024 * 1024
    ]

    my_quota = db.query(StorageQuota).filter(StorageQuota.user_id == user.id).first()
    my_quota_info = _serialize_quota(my_quota, user.username) if my_quota else None

    warnings = []
    if user.role == "admin":
        quotas = db.query(StorageQuota).all()
        for q in quotas:
            pct = (q.used_bytes / q.quota_bytes * 100) if q.quota_bytes > 0 else 0
            if pct >= q.warning_threshold_pct:
                u = db.query(User).filter(User.id == q.user_id).first()
                warnings.append(
                    {
                        "user_id": q.user_id,
                        "username": u.username if u else str(q.user_id),
                        "usage_percent": round(pct, 1),
                        "threshold_percent": q.warning_threshold_pct,
                    }
                )

    return {
        "disk": {
            "total_bytes": disk.total,
            "used_bytes": disk.used,
            "free_bytes": disk.free,
            "percent": disk.percent,
        },
        "shared_folder_bytes": shared_used_bytes,
        "total_files_count": len(all_files),
        "my_quota": my_quota_info,
        "largest_files": largest_list if user.role == "admin" else [f for f in largest_list if f["owner_id"] == user.id],
        "quota_warnings": warnings,
        "cleanup_recommendations": recommendations if user.role == "admin" else [],
    }


@router.get("/quotas")
def list_quotas(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    if user.role != "admin":
        q = db.query(StorageQuota).filter(StorageQuota.user_id == user.id).first()
        return [_serialize_quota(q, user.username)] if q else []

    quotas = db.query(StorageQuota).all()
    result = []
    for q in quotas:
        u = db.query(User).filter(User.id == q.user_id).first()
        result.append(_serialize_quota(q, u.username if u else f"user-{q.user_id}"))
    return result


@router.put("/quotas/{user_id}")
def update_quota(
    user_id: int,
    payload: UpdateQuotaRequest,
    request: Request,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    target_user = db.query(User).filter(User.id == user_id).first()
    if not target_user:
        raise HTTPException(status_code=404, detail="User not found")

    quota = db.query(StorageQuota).filter(StorageQuota.user_id == user_id).first()
    if not quota:
        quota = StorageQuota(user_id=user_id, quota_bytes=payload.quota_bytes)
        db.add(quota)
    else:
        quota.quota_bytes = payload.quota_bytes
        quota.warning_threshold_pct = payload.warning_threshold_pct

    os_res = set_linux_quota(target_user.username, payload.quota_bytes)
    quota.filesystem_enforced = bool(os_res.get("executed") and "Kernel filesystem quota set" in os_res.get("stdout", ""))
    db.commit()
    db.refresh(quota)

    log_audit(
        db,
        user_id=admin.id,
        username=admin.username,
        action="QUOTA_UPDATE",
        resource=target_user.username,
        status="SUCCESS",
        details=f"quota_bytes={payload.quota_bytes}, fs_enforced={quota.filesystem_enforced}",
        client_ip=get_client_ip(request),
    )
    return {"quota": _serialize_quota(quota, target_user.username), "os_result": os_res}


def _serialize_quota(q: StorageQuota, username: str) -> dict:
    remaining = max(0, q.quota_bytes - q.used_bytes - q.reserved_bytes)
    pct = round((q.used_bytes / q.quota_bytes) * 100, 2) if q.quota_bytes > 0 else 0.0
    return {
        "user_id": q.user_id,
        "username": username,
        "quota_bytes": q.quota_bytes,
        "used_bytes": q.used_bytes,
        "reserved_bytes": q.reserved_bytes,
        "remaining_bytes": remaining,
        "usage_percent": pct,
        "warning_threshold_pct": q.warning_threshold_pct,
        "warning": pct >= q.warning_threshold_pct,
        "filesystem_enforced": q.filesystem_enforced,
    }
