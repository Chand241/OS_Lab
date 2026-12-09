import hashlib
import json
import mimetypes
import os
import re
from pathlib import Path
from typing import Dict, List, Optional
from fastapi import HTTPException, status
from sqlalchemy.orm import Session

from app.config import settings
from app.models import FileMetadata, FolderPermission, SharedFolder, StorageQuota, User, UserGroup

INVALID_NAME_RE = re.compile(r'[<>:"/\\|?*\x00-\x1f]')


def sanitize_filename(name: str) -> str:
    clean = name.strip()
    if not clean or clean in {".", ".."}:
        raise HTTPException(status_code=400, detail="Invalid file or folder name")
    if "/" in clean or "\\" in clean or ".." in clean or INVALID_NAME_RE.search(clean):
        raise HTTPException(status_code=400, detail="Dangerous or invalid characters in filename")
    return clean


def resolve_safe_path(folder: SharedFolder, sub_path: str = "") -> Path:
    folder_root = (settings.share_root_path / folder.relative_path).resolve()
    folder_root.mkdir(parents=True, exist_ok=True)
    if not sub_path:
        return folder_root
    # Normalize forward slashes and reject traversal
    parts = [p for p in sub_path.replace("\\", "/").split("/") if p]
    for p in parts:
        if p in {".", ".."} or INVALID_NAME_RE.search(p):
            raise HTTPException(status_code=400, detail="Invalid path component")
    target = (folder_root.joinpath(*parts)).resolve()
    try:
        target.relative_to(folder_root)
    except ValueError:
        raise HTTPException(status_code=403, detail="Directory traversal blocked")
    return target


def compute_file_sha256(file_path: Path) -> str:
    h = hashlib.sha256()
    with open(file_path, "rb") as f:
        while True:
            chunk = f.read(settings.CHUNK_SIZE_BYTES)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def get_effective_permissions(db: Session, user: User, folder: SharedFolder) -> Dict[str, bool]:
    if user.role == "admin" or folder.owner_id == user.id:
        return {
            "can_read": True,
            "can_write": True,
            "can_upload": True,
            "can_download": True,
            "can_create_folder": True,
            "can_rename": True,
            "can_delete": True,
            "can_share": True,
        }

    # Explicit user permission takes precedence
    user_perm = (
        db.query(FolderPermission)
        .filter(FolderPermission.folder_id == folder.id, FolderPermission.user_id == user.id)
        .first()
    )
    if user_perm:
        return {
            "can_read": user_perm.can_read,
            "can_write": user_perm.can_write,
            "can_upload": user_perm.can_upload,
            "can_download": user_perm.can_download,
            "can_create_folder": user_perm.can_create_folder,
            "can_rename": user_perm.can_rename,
            "can_delete": user_perm.can_delete,
            "can_share": user_perm.can_share,
        }

    # Check group permissions
    group_ids = [ug.group_id for ug in db.query(UserGroup).filter(UserGroup.user_id == user.id).all()]
    if group_ids:
        gperms = (
            db.query(FolderPermission)
            .filter(FolderPermission.folder_id == folder.id, FolderPermission.group_id.in_(group_ids))
            .all()
        )
        if gperms:
            keys = ["can_read", "can_write", "can_upload", "can_download", "can_create_folder", "can_rename", "can_delete", "can_share"]
            return {k: any(getattr(gp, k) for gp in gperms) for k in keys}

    # Private folder with no explicit grant -> deny all
    if folder.is_private:
        return {k: False for k in ["can_read", "can_write", "can_upload", "can_download", "can_create_folder", "can_rename", "can_delete", "can_share"]}

    # Public folder role defaults
    if user.role == "editor":
        return {
            "can_read": True,
            "can_write": True,
            "can_upload": True,
            "can_download": True,
            "can_create_folder": True,
            "can_rename": True,
            "can_delete": True,
            "can_share": True,
        }

    # Viewer default on public folder
    return {
        "can_read": True,
        "can_write": False,
        "can_upload": False,
        "can_download": True,
        "can_create_folder": False,
        "can_rename": False,
        "can_delete": False,
        "can_share": False,
    }


def check_permission_or_403(db: Session, user: User, folder: SharedFolder, perm_key: str) -> None:
    perms = get_effective_permissions(db, user, folder)
    if not perms.get(perm_key, False):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Permission '{perm_key}' denied on folder '{folder.name}'",
        )


def reserve_quota(db: Session, user_id: int, size_bytes: int) -> None:
    quota = db.query(StorageQuota).filter(StorageQuota.user_id == user_id).with_for_update().first()
    if not quota:
        return
    if quota.used_bytes + quota.reserved_bytes + size_bytes > quota.quota_bytes:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail="Upload exceeds your allocated storage quota",
        )
    quota.reserved_bytes += size_bytes
    db.commit()


def finalize_quota(db: Session, user_id: int, reserved_bytes: int, actual_delta: int) -> None:
    quota = db.query(StorageQuota).filter(StorageQuota.user_id == user_id).first()
    if not quota:
        return
    quota.reserved_bytes = max(0, quota.reserved_bytes - reserved_bytes)
    quota.used_bytes = max(0, quota.used_bytes + actual_delta)
    db.commit()


def recalculate_user_usage(db: Session, user_id: int) -> int:
    total = (
        db.query(FileMetadata)
        .filter(FileMetadata.owner_id == user_id, FileMetadata.is_directory == False)  # noqa: E712
        .all()
    )
    used = sum(f.size_bytes for f in total)
    quota = db.query(StorageQuota).filter(StorageQuota.user_id == user_id).first()
    if quota:
        quota.used_bytes = used
        db.commit()
    return used


def guess_mime(filename: str) -> str:
    mime, _ = mimetypes.guess_type(filename)
    return mime or "application/octet-stream"


def parse_shared_with(raw: Optional[str]) -> List[str]:
    if not raw:
        return []
    try:
        data = json.loads(raw)
        return data if isinstance(data, list) else []
    except Exception:
        return []
