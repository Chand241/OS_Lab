from datetime import datetime, timezone
from pathlib import Path
from typing import Optional
from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile, status
from sqlalchemy.orm import Session

from app.config import settings
from app.database import get_db
from app.models import FileMetadata, SharedFolder, Transfer, TransferQueue, User
from app.security.auth import get_current_user
from app.services.audit_service import get_client_ip, log_audit
from app.services.file_service import check_permission_or_403, sanitize_filename

router = APIRouter(prefix="/api/transfers", tags=["Transfers & Queue"])


@router.get("")
def list_transfers(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    q_jobs = db.query(TransferQueue)
    q_hist = db.query(Transfer)
    if user.role != "admin":
        q_jobs = q_jobs.filter(TransferQueue.user_id == user.id)
        q_hist = q_hist.filter(Transfer.user_id == user.id)

    jobs = q_jobs.order_by(TransferQueue.priority.asc(), TransferQueue.created_at.desc()).limit(100).all()
    history = q_hist.order_by(Transfer.created_at.desc()).limit(100).all()

    return {
        "note": "Dashboard-managed transfer queue. Direct native SMB3 transfers via Windows/Linux file managers bypass this Python scheduler.",
        "queue": [_serialize_job(j) for j in jobs],
        "history": [
            {
                "id": t.id,
                "username": t.username,
                "filename": t.filename,
                "direction": t.direction,
                "destination_path": t.destination_path,
                "size_bytes": t.size_bytes,
                "sha256": t.dest_sha256,
                "verification_status": t.verification_status,
                "status": t.status,
                "client_ip": t.client_ip,
                "created_at": t.created_at.isoformat(),
            }
            for t in history
        ],
    }


@router.post("", status_code=status.HTTP_201_CREATED)
async def enqueue_transfer(
    request: Request,
    direction: str = Form(default="upload"),
    folder_id: int = Form(...),
    priority: int = Form(default=2),
    scheduled_at: Optional[str] = Form(default=None),
    file_id: Optional[int] = Form(default=None),
    file: Optional[UploadFile] = File(default=None),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    if direction not in {"upload", "download"}:
        raise HTTPException(status_code=400, detail="direction must be upload or download")
    if priority not in {1, 2, 3}:
        raise HTTPException(status_code=400, detail="priority must be 1 (High), 2 (Normal), or 3 (Low)")

    folder = db.query(SharedFolder).filter(SharedFolder.id == folder_id).first()
    if not folder:
        raise HTTPException(status_code=404, detail="Shared folder not found")

    sched_dt = datetime.now(timezone.utc)
    if scheduled_at:
        try:
            sched_dt = datetime.fromisoformat(scheduled_at.replace("Z", "+00:00"))
        except ValueError:
            raise HTTPException(status_code=400, detail="Invalid ISO timestamp for scheduled_at")

    staging_dir = settings.share_root_path / ".queue_staging"
    staging_dir.mkdir(parents=True, exist_ok=True)

    if direction == "upload":
        check_permission_or_403(db, user, folder, "can_upload")
        if not file:
            raise HTTPException(status_code=400, detail="File is required for queued upload")
        clean_name = sanitize_filename(file.filename or "queued_upload.bin")
        staged_path = staging_dir / f"{user.id}_{int(datetime.now(timezone.utc).timestamp())}_{clean_name}"
        total = 0
        with open(staged_path, "wb") as out:
            while True:
                chunk = await file.read(settings.CHUNK_SIZE_BYTES)
                if not chunk:
                    break
                total += len(chunk)
                out.write(chunk)
        job = TransferQueue(
            user_id=user.id,
            folder_id=folder.id,
            filename=clean_name,
            direction="upload",
            source_path=str(staged_path),
            target_path=clean_name,
            total_bytes=total,
            priority=priority,
            status="PENDING",
            max_retries=settings.MAX_TRANSFER_RETRIES,
            scheduled_at=sched_dt,
        )
    else:
        check_permission_or_403(db, user, folder, "can_download")
        if not file_id:
            raise HTTPException(status_code=400, detail="file_id is required for queued download")
        meta = db.query(FileMetadata).filter(FileMetadata.id == file_id, FileMetadata.folder_id == folder.id).first()
        if not meta or meta.is_directory:
            raise HTTPException(status_code=404, detail="File not found")
        job = TransferQueue(
            user_id=user.id,
            folder_id=folder.id,
            file_id=meta.id,
            filename=meta.filename,
            direction="download",
            total_bytes=meta.size_bytes,
            priority=priority,
            status="PENDING",
            max_retries=settings.MAX_TRANSFER_RETRIES,
            scheduled_at=sched_dt,
        )

    db.add(job)
    db.commit()
    db.refresh(job)

    log_audit(
        db,
        user_id=user.id,
        username=user.username,
        action="TRANSFER_ENQUEUED",
        resource=job.filename,
        status="SUCCESS",
        details=f"job_id={job.id}, direction={direction}, priority={priority}",
        client_ip=get_client_ip(request),
    )
    return _serialize_job(job)


@router.post("/{job_id}/pause")
def pause_job(job_id: int, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    job = _get_accessible_job(db, job_id, user)
    if job.status in {"COMPLETED", "CANCELLED"}:
        raise HTTPException(status_code=400, detail=f"Cannot pause job in status {job.status}")
    job.status = "PAUSED"
    db.commit()
    return _serialize_job(job)


@router.post("/{job_id}/resume")
def resume_job(job_id: int, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    job = _get_accessible_job(db, job_id, user)
    if job.status not in {"PAUSED", "FAILED"}:
        raise HTTPException(status_code=400, detail="Only PAUSED or FAILED jobs can be resumed/retried")
    job.status = "PENDING"
    db.commit()
    return _serialize_job(job)


@router.post("/{job_id}/cancel")
def cancel_job(job_id: int, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    job = _get_accessible_job(db, job_id, user)
    if job.status == "COMPLETED":
        raise HTTPException(status_code=400, detail="Cannot cancel completed job")
    job.status = "CANCELLED"
    db.commit()
    return _serialize_job(job)


def _get_accessible_job(db: Session, job_id: int, user: User) -> TransferQueue:
    job = db.query(TransferQueue).filter(TransferQueue.id == job_id).first()
    if not job:
        raise HTTPException(status_code=404, detail="Transfer job not found")
    if job.user_id != user.id and user.role != "admin":
        raise HTTPException(status_code=403, detail="Access denied")
    return job


def _serialize_job(j: TransferQueue) -> dict:
    pct = round((j.transferred_bytes / j.total_bytes) * 100, 1) if j.total_bytes > 0 else (100.0 if j.status == "COMPLETED" else 0.0)
    return {
        "id": j.id,
        "user_id": j.user_id,
        "folder_id": j.folder_id,
        "filename": j.filename,
        "direction": j.direction,
        "total_bytes": j.total_bytes,
        "transferred_bytes": j.transferred_bytes,
        "progress_percent": pct,
        "priority": j.priority,
        "status": j.status,
        "retry_count": j.retry_count,
        "error_message": j.error_message,
        "scheduled_at": j.scheduled_at.isoformat(),
        "created_at": j.created_at.isoformat(),
    }
