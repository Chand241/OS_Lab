import os
from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import FileLock, FileMetadata, SharedFolder, User
from app.security.auth import get_current_user
from app.services.audit_service import get_client_ip, log_audit
from app.services.file_service import check_permission_or_403, compute_file_sha256, resolve_safe_path
from app.services.lock_service import acquire_file_lock, cleanup_expired_locks, release_file_lock

router = APIRouter(prefix="/api/locks", tags=["File Locks"])


class AcquireLockRequest(BaseModel):
    lock_type: str = "WRITE"
    timeout_seconds: int = 300


class AtomicWriteRequest(BaseModel):
    content: str


@router.get("")
def list_locks(active_only: bool = True, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    cleanup_expired_locks(db)
    q = db.query(FileLock)
    if active_only:
        q = q.filter(FileLock.is_active == True)  # noqa: E712
    locks = q.order_by(FileLock.acquired_at.desc()).limit(200).all()
    return [_serialize_lock(lk) for lk in locks]


@router.get("/{file_id}")
def get_file_locks(file_id: int, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    cleanup_expired_locks(db)
    locks = db.query(FileLock).filter(FileLock.file_id == file_id, FileLock.is_active == True).all()  # noqa: E712
    return [_serialize_lock(lk) for lk in locks]


@router.post("/{file_id}/acquire", status_code=status.HTTP_201_CREATED)
def acquire_lock(
    file_id: int,
    payload: AcquireLockRequest,
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    meta = db.query(FileMetadata).filter(FileMetadata.id == file_id).first()
    if not meta:
        raise HTTPException(status_code=404, detail="File not found")
    folder = db.query(SharedFolder).filter(SharedFolder.id == meta.folder_id).first()
    if folder:
        perm = "can_write" if payload.lock_type.upper() == "WRITE" else "can_read"
        check_permission_or_403(db, user, folder, perm)

    lk = acquire_file_lock(
        db,
        file_id=file_id,
        user=user,
        lock_type=payload.lock_type,
        timeout_seconds=payload.timeout_seconds,
        client_ip=get_client_ip(request),
    )
    return _serialize_lock(lk)


@router.post("/{lock_id}/release")
def release_lock(
    lock_id: int,
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    lk = release_file_lock(db, lock_id=lock_id, user=user, client_ip=get_client_ip(request))
    return _serialize_lock(lk)


@router.post("/{file_id}/write")
def atomic_locked_write(
    file_id: int,
    payload: AtomicWriteRequest,
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Demonstrates safe concurrent write: caller must hold an active WRITE lock."""
    cleanup_expired_locks(db)
    active_write = (
        db.query(FileLock)
        .filter(
            FileLock.file_id == file_id,
            FileLock.is_active == True,  # noqa: E712
            FileLock.lock_type == "WRITE",
            FileLock.owner_user_id == user.id,
        )
        .first()
    )
    if not active_write:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="You must hold an active WRITE lock on this file before modifying it",
        )

    meta = db.query(FileMetadata).filter(FileMetadata.id == file_id).first()
    folder = db.query(SharedFolder).filter(SharedFolder.id == meta.folder_id).first()
    file_path = resolve_safe_path(folder, meta.relative_path)
    tmp_path = file_path.parent / f".sv_tmp_{os.getpid()}_{meta.filename}"

    data = payload.content.encode("utf-8")
    with open(tmp_path, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp_path, file_path)

    meta.size_bytes = len(data)
    meta.sha256_hash = compute_file_sha256(file_path)
    meta.verification_status = "VERIFIED"
    meta.updated_at = datetime.now(timezone.utc)
    db.commit()

    log_audit(
        db,
        user_id=user.id,
        username=user.username,
        action="FILE_ATOMIC_WRITE",
        resource=f"{folder.name}/{meta.relative_path}",
        status="SUCCESS",
        details=f"lock_id={active_write.id}, bytes={len(data)}, sha256={meta.sha256_hash}",
        client_ip=get_client_ip(request),
    )
    return {"message": "File updated atomically", "sha256_hash": meta.sha256_hash, "size_bytes": meta.size_bytes}


def _serialize_lock(lk: FileLock) -> dict:
    return {
        "id": lk.id,
        "file_id": lk.file_id,
        "filename": lk.filename,
        "owner_user_id": lk.owner_user_id,
        "owner_username": lk.owner_username,
        "lock_type": lk.lock_type,
        "is_active": lk.is_active,
        "acquired_at": lk.acquired_at.isoformat(),
        "expires_at": lk.expires_at.isoformat(),
        "released_at": lk.released_at.isoformat() if lk.released_at else None,
        "release_reason": lk.release_reason,
    }
