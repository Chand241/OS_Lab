import hashlib
import json
import os
import shutil
from pathlib import Path
from typing import Optional
from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, Request, UploadFile, status
from fastapi.responses import StreamingResponse
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.config import settings
from app.database import get_db
from app.models import FileMetadata, SharedFolder, Transfer, User
from app.security.auth import get_current_user
from app.services.audit_service import get_client_ip, log_audit
from app.services.lock_service import ensure_not_write_locked_by_other
from app.services.file_service import (
    check_permission_or_403,
    compute_file_sha256,
    finalize_quota,
    get_effective_permissions,
    guess_mime,
    parse_shared_with,
    recalculate_user_usage,
    reserve_quota,
    resolve_safe_path,
    sanitize_filename,
)

router = APIRouter(prefix="/api/files", tags=["Files"])


class CreateSubfolderRequest(BaseModel):
    folder_id: int
    parent_path: str = ""
    name: str


class UpdateFileRequest(BaseModel):
    new_name: Optional[str] = None
    shared_with: Optional[list[str]] = None


@router.get("")
def list_files(
    folder_id: Optional[int] = Query(default=None),
    sub_path: str = Query(default=""),
    search: Optional[str] = Query(default=None),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    if search:
        term = f"%{search.strip()}%"
        rows = db.query(FileMetadata).filter(FileMetadata.filename.ilike(term)).order_by(FileMetadata.updated_at.desc()).limit(100).all()
        items = []
        for r in rows:
            folder = db.query(SharedFolder).filter(SharedFolder.id == r.folder_id).first()
            if not folder:
                continue
            perms = get_effective_permissions(db, user, folder)
            shared_users = parse_shared_with(r.shared_with)
            if perms["can_read"] or user.username in shared_users:
                items.append(_serialize_file(r, folder.name))
        return {"files": items, "permissions": {"can_read": True}}

    if folder_id is None:
        folder = db.query(SharedFolder).filter(SharedFolder.name == "Public").first()
        if not folder:
            return {"files": [], "permissions": {}}
    else:
        folder = db.query(SharedFolder).filter(SharedFolder.id == folder_id).first()
        if not folder:
            raise HTTPException(status_code=404, detail="Shared folder not found")

    check_permission_or_403(db, user, folder, "can_read")
    perms = get_effective_permissions(db, user, folder)

    target_dir = resolve_safe_path(folder, sub_path)
    if not target_dir.exists() or not target_dir.is_dir():
        raise HTTPException(status_code=404, detail="Directory not found")

    # Sync filesystem entries in target_dir with FileMetadata
    folder_root = resolve_safe_path(folder, "")
    items = []
    for entry in sorted(target_dir.iterdir(), key=lambda p: (not p.is_dir(), p.name.lower())):
        if entry.name.startswith(".sv_tmp_"):
            continue
        rel = entry.relative_to(folder_root).as_posix()
        meta = (
            db.query(FileMetadata)
            .filter(FileMetadata.folder_id == folder.id, FileMetadata.relative_path == rel)
            .first()
        )
        if not meta:
            stat = entry.stat()
            meta = FileMetadata(
                folder_id=folder.id,
                filename=entry.name,
                relative_path=rel,
                is_directory=entry.is_dir(),
                size_bytes=0 if entry.is_dir() else stat.st_size,
                mime_type="inode/directory" if entry.is_dir() else guess_mime(entry.name),
                sha256_hash=None if entry.is_dir() else compute_file_sha256(entry),
                verification_status="VERIFIED" if not entry.is_dir() else "PENDING",
                owner_id=folder.owner_id,
            )
            db.add(meta)
            db.commit()
            db.refresh(meta)
        items.append(_serialize_file(meta, folder.name))

    return {"folder": {"id": folder.id, "name": folder.name}, "sub_path": sub_path, "permissions": perms, "files": items}


@router.post("/upload", status_code=status.HTTP_201_CREATED)
async def upload_file(
    request: Request,
    file: UploadFile = File(...),
    folder_id: int = Form(...),
    sub_path: str = Form(default=""),
    expected_sha256: Optional[str] = Form(default=None),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    folder = db.query(SharedFolder).filter(SharedFolder.id == folder_id).first()
    if not folder:
        raise HTTPException(status_code=404, detail="Shared folder not found")

    check_permission_or_403(db, user, folder, "can_upload")
    clean_name = sanitize_filename(file.filename or "upload.bin")
    dest_dir = resolve_safe_path(folder, sub_path)
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest_path = (dest_dir / clean_name).resolve()
    folder_root = resolve_safe_path(folder, "")
    rel_path = dest_path.relative_to(folder_root).as_posix()

    existing_check = (
        db.query(FileMetadata)
        .filter(FileMetadata.folder_id == folder.id, FileMetadata.relative_path == rel_path)
        .first()
    )
    if existing_check:
        ensure_not_write_locked_by_other(db, existing_check.id, user.id)

    # Check content-length hint for early quota reservation
    content_length = int(request.headers.get("content-length") or 0)
    max_bytes = settings.MAX_UPLOAD_SIZE_MB * 1024 * 1024
    if content_length > max_bytes:
        raise HTTPException(status_code=413, detail=f"File exceeds max upload limit ({settings.MAX_UPLOAD_SIZE_MB} MB)")

    reserved = content_length if content_length > 0 else 0
    if reserved > 0:
        reserve_quota(db, user.id, reserved)

    tmp_path = dest_dir / f".sv_tmp_{os.getpid()}_{clean_name}"
    source_hasher = hashlib.sha256()
    total_written = 0

    try:
        with open(tmp_path, "wb") as out:
            while True:
                chunk = await file.read(settings.CHUNK_SIZE_BYTES)
                if not chunk:
                    break
                total_written += len(chunk)
                if total_written > max_bytes:
                    raise HTTPException(status_code=413, detail="Upload exceeded maximum allowed file size")
                source_hasher.update(chunk)
                out.write(chunk)
            out.flush()
            os.fsync(out.fileno())

        # Post-write quota check if content-length wasn't known upfront
        if reserved == 0 and total_written > 0:
            reserve_quota(db, user.id, total_written)
            reserved = total_written

        source_sha256 = expected_sha256.strip().lower() if expected_sha256 else source_hasher.hexdigest()
        os.replace(tmp_path, dest_path)
        dest_sha256 = compute_file_sha256(dest_path)
        verified = source_sha256 == dest_sha256
        verification_status = "VERIFIED" if verified else "FAILED"

        existing = (
            db.query(FileMetadata)
            .filter(FileMetadata.folder_id == folder.id, FileMetadata.relative_path == rel_path)
            .first()
        )
        old_size = existing.size_bytes if existing else 0
        if existing:
            existing.size_bytes = total_written
            existing.sha256_hash = dest_sha256
            existing.verification_status = verification_status
            existing.mime_type = guess_mime(clean_name)
            meta = existing
        else:
            meta = FileMetadata(
                folder_id=folder.id,
                filename=clean_name,
                relative_path=rel_path,
                is_directory=False,
                size_bytes=total_written,
                mime_type=guess_mime(clean_name),
                sha256_hash=dest_sha256,
                verification_status=verification_status,
                owner_id=user.id,
            )
            db.add(meta)
        db.flush()

        finalize_quota(db, user.id, reserved, total_written - old_size)

        transfer = Transfer(
            user_id=user.id,
            username=user.username,
            file_id=meta.id,
            filename=clean_name,
            direction="upload",
            destination_path=f"{folder.name}/{rel_path}",
            size_bytes=total_written,
            source_sha256=source_sha256,
            dest_sha256=dest_sha256,
            verification_status=verification_status,
            status="COMPLETED" if verified else "FAILED",
            client_ip=get_client_ip(request),
        )
        db.add(transfer)
        db.commit()
        db.refresh(meta)

        log_audit(
            db,
            user_id=user.id,
            username=user.username,
            action="FILE_UPLOAD",
            resource=f"{folder.name}/{rel_path}",
            status="SUCCESS" if verified else "FAILED",
            details=f"bytes={total_written}, sha256={dest_sha256}, integrity={verification_status}",
            client_ip=get_client_ip(request),
        )

        if not verified:
            raise HTTPException(
                status_code=422,
                detail=f"SHA-256 integrity verification FAILED (expected {source_sha256}, got {dest_sha256})",
            )

        return {"file": _serialize_file(meta, folder.name), "verification_status": verification_status}

    except HTTPException:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        if reserved > 0:
            finalize_quota(db, user.id, reserved, 0)
        raise
    except Exception as exc:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        if reserved > 0:
            finalize_quota(db, user.id, reserved, 0)
        raise HTTPException(status_code=500, detail=f"Upload failed: {exc}")


@router.get("/download/{file_id}")
def download_file(
    file_id: int,
    request: Request,
    inline: bool = Query(default=False),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    meta = db.query(FileMetadata).filter(FileMetadata.id == file_id).first()
    if not meta or meta.is_directory:
        raise HTTPException(status_code=404, detail="File not found")

    folder = db.query(SharedFolder).filter(SharedFolder.id == meta.folder_id).first()
    if not folder:
        raise HTTPException(status_code=404, detail="Shared folder not found")

    shared_users = parse_shared_with(meta.shared_with)
    if user.username not in shared_users:
        check_permission_or_403(db, user, folder, "can_download")

    file_path = resolve_safe_path(folder, meta.relative_path)
    if not file_path.exists() or not file_path.is_file():
        raise HTTPException(status_code=404, detail="File missing on disk")

    current_sha256 = compute_file_sha256(file_path)
    verified = (meta.sha256_hash is None) or (current_sha256 == meta.sha256_hash)
    verification_status = "VERIFIED" if verified else "FAILED"

    db.add(
        Transfer(
            user_id=user.id,
            username=user.username,
            file_id=meta.id,
            filename=meta.filename,
            direction="download",
            destination_path=f"{folder.name}/{meta.relative_path}",
            size_bytes=meta.size_bytes,
            source_sha256=meta.sha256_hash,
            dest_sha256=current_sha256,
            verification_status=verification_status,
            status="COMPLETED",
            client_ip=get_client_ip(request),
        )
    )
    db.commit()

    log_audit(
        db,
        user_id=user.id,
        username=user.username,
        action="FILE_DOWNLOAD",
        resource=f"{folder.name}/{meta.relative_path}",
        status="SUCCESS",
        details=f"sha256={current_sha256}, integrity={verification_status}",
        client_ip=get_client_ip(request),
    )

    def file_iterator():
        with open(file_path, "rb") as f:
            while True:
                chunk = f.read(settings.CHUNK_SIZE_BYTES)
                if not chunk:
                    break
                yield chunk

    disposition = "inline" if inline else "attachment"
    headers = {
        "Content-Disposition": f'{disposition}; filename="{meta.filename}"',
        "Content-Length": str(file_path.stat().st_size),
        "X-File-SHA256": current_sha256,
        "X-Verification-Status": verification_status,
    }
    return StreamingResponse(file_iterator(), media_type=meta.mime_type or "application/octet-stream", headers=headers)


@router.post("/folder", status_code=status.HTTP_201_CREATED)
def create_subfolder(
    payload: CreateSubfolderRequest,
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    folder = db.query(SharedFolder).filter(SharedFolder.id == payload.folder_id).first()
    if not folder:
        raise HTTPException(status_code=404, detail="Shared folder not found")

    check_permission_or_403(db, user, folder, "can_create_folder")
    clean_name = sanitize_filename(payload.name)
    parent_dir = resolve_safe_path(folder, payload.parent_path)
    new_dir = (parent_dir / clean_name).resolve()
    if new_dir.exists():
        raise HTTPException(status_code=409, detail="Folder already exists")
    new_dir.mkdir(parents=True, exist_ok=False)

    rel_path = new_dir.relative_to(resolve_safe_path(folder, "")).as_posix()
    meta = FileMetadata(
        folder_id=folder.id,
        filename=clean_name,
        relative_path=rel_path,
        is_directory=True,
        size_bytes=0,
        mime_type="inode/directory",
        verification_status="PENDING",
        owner_id=user.id,
    )
    db.add(meta)
    db.commit()
    db.refresh(meta)

    log_audit(
        db,
        user_id=user.id,
        username=user.username,
        action="SUBFOLDER_CREATE",
        resource=f"{folder.name}/{rel_path}",
        status="SUCCESS",
        client_ip=get_client_ip(request),
    )
    return _serialize_file(meta, folder.name)


@router.put("/{file_id}")
def update_file(
    file_id: int,
    payload: UpdateFileRequest,
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    meta = db.query(FileMetadata).filter(FileMetadata.id == file_id).first()
    if not meta:
        raise HTTPException(status_code=404, detail="File not found")

    folder = db.query(SharedFolder).filter(SharedFolder.id == meta.folder_id).first()
    if not folder:
        raise HTTPException(status_code=404, detail="Shared folder not found")

    if payload.new_name is not None:
        check_permission_or_403(db, user, folder, "can_rename")
        ensure_not_write_locked_by_other(db, meta.id, user.id)
        clean_new = sanitize_filename(payload.new_name)
        old_path = resolve_safe_path(folder, meta.relative_path)
        new_path = (old_path.parent / clean_new).resolve()
        if new_path.exists():
            raise HTTPException(status_code=409, detail="Target name already exists")
        os.rename(old_path, new_path)
        meta.filename = clean_new
        meta.relative_path = new_path.relative_to(resolve_safe_path(folder, "")).as_posix()
        log_audit(
            db,
            user_id=user.id,
            username=user.username,
            action="FILE_RENAME",
            resource=f"{folder.name}/{meta.relative_path}",
            status="SUCCESS",
            client_ip=get_client_ip(request),
        )

    if payload.shared_with is not None:
        check_permission_or_403(db, user, folder, "can_share")
        meta.shared_with = json.dumps(payload.shared_with)
        log_audit(
            db,
            user_id=user.id,
            username=user.username,
            action="FILE_SHARE",
            resource=f"{folder.name}/{meta.relative_path}",
            status="SUCCESS",
            details=f"shared_with={payload.shared_with}",
            client_ip=get_client_ip(request),
        )

    db.commit()
    db.refresh(meta)
    return _serialize_file(meta, folder.name)


@router.delete("/{file_id}")
def delete_file(file_id: int, request: Request, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    meta = db.query(FileMetadata).filter(FileMetadata.id == file_id).first()
    if not meta:
        raise HTTPException(status_code=404, detail="File not found")

    folder = db.query(SharedFolder).filter(SharedFolder.id == meta.folder_id).first()
    if not folder:
        raise HTTPException(status_code=404, detail="Shared folder not found")

    check_permission_or_403(db, user, folder, "can_delete")
    ensure_not_write_locked_by_other(db, meta.id, user.id)
    target_path = resolve_safe_path(folder, meta.relative_path)
    owner_id = meta.owner_id
    res_name = f"{folder.name}/{meta.relative_path}"

    if target_path.exists():
        if target_path.is_dir():
            shutil.rmtree(target_path)
        else:
            target_path.unlink()

    db.delete(meta)
    db.commit()
    if owner_id:
        recalculate_user_usage(db, owner_id)

    log_audit(
        db,
        user_id=user.id,
        username=user.username,
        action="FILE_DELETE",
        resource=res_name,
        status="SUCCESS",
        client_ip=get_client_ip(request),
    )
    return {"message": f"Deleted {res_name}"}


@router.get("/{file_id}/details")
def file_details(file_id: int, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    meta = db.query(FileMetadata).filter(FileMetadata.id == file_id).first()
    if not meta:
        raise HTTPException(status_code=404, detail="File not found")
    folder = db.query(SharedFolder).filter(SharedFolder.id == meta.folder_id).first()
    if not folder:
        raise HTTPException(status_code=404, detail="Shared folder not found")
    shared_users = parse_shared_with(meta.shared_with)
    if user.username not in shared_users:
        check_permission_or_403(db, user, folder, "can_read")
    return _serialize_file(meta, folder.name)


def _serialize_file(meta: FileMetadata, folder_name: str) -> dict:
    return {
        "id": meta.id,
        "folder_id": meta.folder_id,
        "folder_name": folder_name,
        "filename": meta.filename,
        "relative_path": meta.relative_path,
        "is_directory": meta.is_directory,
        "size_bytes": meta.size_bytes,
        "mime_type": meta.mime_type,
        "sha256_hash": meta.sha256_hash,
        "verification_status": meta.verification_status,
        "owner_id": meta.owner_id,
        "shared_with": parse_shared_with(meta.shared_with),
        "created_at": meta.created_at.isoformat(),
        "updated_at": meta.updated_at.isoformat(),
    }
