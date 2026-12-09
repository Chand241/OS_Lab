import os
import platform
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Dict, Optional, Tuple
from fastapi import HTTPException, status
from sqlalchemy.orm import Session

from app.config import settings
from app.models import FileLock, FileMetadata, SharedFolder, User
from app.services.audit_service import log_audit
from app.services.file_service import resolve_safe_path

try:
    import fcntl  # type: ignore
    HAS_FCNTL = True
except ImportError:
    HAS_FCNTL = False

_os_lock_guard = threading.Lock()
_open_lock_fds: Dict[int, object] = {}


def _acquire_os_flock(file_id: int, lock_path: Path, lock_type: str) -> None:
    """Acquire kernel-level flock on Linux (or advisory file lock handle in dev)."""
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    with _os_lock_guard:
        if HAS_FCNTL:
            fd = open(lock_path, "a+")
            mode = fcntl.LOCK_EX | fcntl.LOCK_NB if lock_type == "WRITE" else fcntl.LOCK_SH | fcntl.LOCK_NB
            try:
                fcntl.flock(fd.fileno(), mode)
            except BlockingIOError:
                fd.close()
                raise HTTPException(status_code=409, detail="OS-level flock conflict: file is currently locked")
            _open_lock_fds[file_id] = fd


def _release_os_flock(file_id: int) -> None:
    with _os_lock_guard:
        fd = _open_lock_fds.pop(file_id, None)
        if fd is not None:
            try:
                if HAS_FCNTL:
                    fcntl.flock(fd.fileno(), fcntl.LOCK_UN)
            finally:
                fd.close()


def cleanup_expired_locks(db: Session) -> int:
    now = datetime.now(timezone.utc)
    expired = (
        db.query(FileLock)
        .filter(FileLock.is_active == True, FileLock.expires_at <= now)  # noqa: E712
        .all()
    )
    for lk in expired:
        lk.is_active = False
        lk.released_at = now
        lk.release_reason = "EXPIRED"
        _release_os_flock(lk.file_id)
    if expired:
        db.commit()
    return len(expired)


def ensure_not_write_locked_by_other(db: Session, file_id: int, user_id: int) -> None:
    """Block overwrite/rename/delete if another user holds an active WRITE lock."""
    cleanup_expired_locks(db)
    lk = (
        db.query(FileLock)
        .filter(
            FileLock.file_id == file_id,
            FileLock.is_active == True,  # noqa: E712
            FileLock.lock_type == "WRITE",
            FileLock.owner_user_id != user_id,
        )
        .first()
    )
    if lk:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Write blocked: '{lk.filename}' is currently WRITE-locked by '{lk.owner_username}' until {lk.expires_at.isoformat()}",
        )


def acquire_file_lock(
    db: Session,
    file_id: int,
    user: User,
    lock_type: str = "WRITE",
    timeout_seconds: Optional[int] = None,
    client_ip: Optional[str] = None,
) -> FileLock:
    lock_type = lock_type.upper()
    if lock_type not in {"READ", "WRITE"}:
        raise HTTPException(status_code=400, detail="lock_type must be READ or WRITE")

    cleanup_expired_locks(db)

    meta = db.query(FileMetadata).filter(FileMetadata.id == file_id, FileMetadata.is_directory == False).first()  # noqa: E712
    if not meta:
        raise HTTPException(status_code=404, detail="File not found")

    folder = db.query(SharedFolder).filter(SharedFolder.id == meta.folder_id).first()
    if not folder:
        raise HTTPException(status_code=404, detail="Shared folder not found")

    active_locks = db.query(FileLock).filter(FileLock.file_id == file_id, FileLock.is_active == True).all()  # noqa: E712

    for lk in active_locks:
        if lock_type == "WRITE":
            if lk.owner_user_id != user.id or lk.lock_type == "WRITE":
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail=f"Write conflict: '{meta.filename}' is currently locked ({lk.lock_type}) by '{lk.owner_username}' until {lk.expires_at.isoformat()}",
                )
        elif lock_type == "READ" and lk.lock_type == "WRITE" and lk.owner_user_id != user.id:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"Read blocked: '{meta.filename}' has an exclusive WRITE lock held by '{lk.owner_username}'",
            )

    file_path = resolve_safe_path(folder, meta.relative_path)
    _acquire_os_flock(file_id, file_path, lock_type)

    ttl = timeout_seconds or settings.LOCK_TIMEOUT_SECONDS
    now = datetime.now(timezone.utc)
    lock_row = FileLock(
        file_id=file_id,
        filename=meta.filename,
        owner_user_id=user.id,
        owner_username=user.username,
        lock_type=lock_type,
        is_active=True,
        acquired_at=now,
        expires_at=now + timedelta(seconds=ttl),
    )
    db.add(lock_row)
    db.commit()
    db.refresh(lock_row)

    log_audit(
        db,
        user_id=user.id,
        username=user.username,
        action="LOCK_ACQUIRE",
        resource=f"{folder.name}/{meta.relative_path}",
        status="SUCCESS",
        details=f"lock_id={lock_row.id}, type={lock_type}, ttl={ttl}s, os={platform.system()}",
        client_ip=client_ip,
    )
    return lock_row


def release_file_lock(
    db: Session,
    lock_id: int,
    user: User,
    reason: str = "USER_RELEASED",
    client_ip: Optional[str] = None,
) -> FileLock:
    lk = db.query(FileLock).filter(FileLock.id == lock_id).first()
    if not lk:
        raise HTTPException(status_code=404, detail="Lock not found")
    if lk.owner_user_id != user.id and user.role != "admin":
        raise HTTPException(status_code=403, detail="Only lock owner or admin can release this lock")
    if not lk.is_active:
        return lk

    lk.is_active = False
    lk.released_at = datetime.now(timezone.utc)
    lk.release_reason = reason if user.role != "admin" or lk.owner_user_id == user.id else "ADMIN_FORCE_RELEASE"
    _release_os_flock(lk.file_id)
    db.commit()
    db.refresh(lk)

    log_audit(
        db,
        user_id=user.id,
        username=user.username,
        action="LOCK_RELEASE",
        resource=lk.filename,
        status="SUCCESS",
        details=f"lock_id={lk.id}, reason={lk.release_reason}",
        client_ip=client_ip,
    )
    return lk
