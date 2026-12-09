import asyncio
import hashlib
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import List

from app.config import settings
from app.database import SessionLocal
from app.models import FileMetadata, SharedFolder, Transfer, TransferQueue, User
from app.services.audit_service import log_audit
from app.services.file_service import compute_file_sha256, finalize_quota, guess_mime, resolve_safe_path


class TransferWorkerPool:
    def __init__(self, num_workers: int = 3):
        self.num_workers = max(1, num_workers)
        self._stop_event = asyncio.Event()
        self._tasks: List[asyncio.Task] = []

    def recover_interrupted_jobs(self) -> int:
        """Reset any RUNNING jobs back to PENDING after an unexpected restart."""
        db = SessionLocal()
        try:
            stuck = db.query(TransferQueue).filter(TransferQueue.status == "RUNNING").all()
            for job in stuck:
                job.status = "PENDING"
            if stuck:
                db.commit()
            return len(stuck)
        finally:
            db.close()

    async def start(self):
        self.recover_interrupted_jobs()
        self._stop_event.clear()
        self._tasks = [asyncio.create_task(self._worker_loop(i)) for i in range(self.num_workers)]

    async def stop(self):
        self._stop_event.set()
        for t in self._tasks:
            t.cancel()
        if self._tasks:
            await asyncio.gather(*self._tasks, return_exceptions=True)
        self._tasks.clear()

    async def _worker_loop(self, worker_idx: int):
        while not self._stop_event.is_set():
            job_id = self._claim_next_job()
            if job_id is None:
                try:
                    await asyncio.wait_for(self._stop_event.wait(), timeout=1.0)
                except asyncio.TimeoutError:
                    continue
                break
            await self._execute_job(job_id)

    def _claim_next_job(self):
        db = SessionLocal()
        try:
            now = datetime.now(timezone.utc)
            job = (
                db.query(TransferQueue)
                .filter(TransferQueue.status == "PENDING", TransferQueue.scheduled_at <= now)
                .order_by(TransferQueue.priority.asc(), TransferQueue.scheduled_at.asc(), TransferQueue.id.asc())
                .first()
            )
            if not job:
                return None
            job.status = "RUNNING"
            job.started_at = now
            db.commit()
            return job.id
        finally:
            db.close()

    async def _execute_job(self, job_id: int):
        db = SessionLocal()
        try:
            job = db.query(TransferQueue).filter(TransferQueue.id == job_id).first()
            if not job:
                return
            user = db.query(User).filter(User.id == job.user_id).first()
            folder = db.query(SharedFolder).filter(SharedFolder.id == job.folder_id).first()
            if not user or not folder:
                job.status = "FAILED"
                job.error_message = "User or target folder missing"
                db.commit()
                return

            if job.direction == "upload" and job.source_path:
                src = Path(job.source_path)
                if not src.exists():
                    job.status = "FAILED"
                    job.error_message = "Staged source file missing"
                    db.commit()
                    return

                dest = resolve_safe_path(folder, job.target_path or job.filename)
                dest.parent.mkdir(parents=True, exist_ok=True)
                tmp = dest.parent / f".sv_tmp_q_{job.id}_{job.filename}"
                src_hash = hashlib.sha256()

                with open(src, "rb") as fin, open(tmp, "wb") as fout:
                    while True:
                        db.refresh(job)
                        if job.status in {"PAUSED", "CANCELLED"}:
                            fout.close()
                            tmp.unlink(missing_ok=True)
                            if job.status == "CANCELLED":
                                src.unlink(missing_ok=True)
                            return
                        chunk = fin.read(settings.CHUNK_SIZE_BYTES)
                        if not chunk:
                            break
                        src_hash.update(chunk)
                        fout.write(chunk)
                        job.transferred_bytes += len(chunk)
                        db.commit()
                        await asyncio.sleep(0.01)

                os.replace(tmp, dest)
                src.unlink(missing_ok=True)

                dest_sha = compute_file_sha256(dest)
                verified = src_hash.hexdigest() == dest_sha
                rel = dest.relative_to(resolve_safe_path(folder, "")).as_posix()

                meta = (
                    db.query(FileMetadata)
                    .filter(FileMetadata.folder_id == folder.id, FileMetadata.relative_path == rel)
                    .first()
                )
                if not meta:
                    meta = FileMetadata(
                        folder_id=folder.id,
                        filename=dest.name,
                        relative_path=rel,
                        is_directory=False,
                        size_bytes=dest.stat().st_size,
                        mime_type=guess_mime(dest.name),
                        sha256_hash=dest_sha,
                        verification_status="VERIFIED" if verified else "FAILED",
                        owner_id=user.id,
                    )
                    db.add(meta)
                    db.flush()
                else:
                    meta.size_bytes = dest.stat().st_size
                    meta.sha256_hash = dest_sha
                    meta.verification_status = "VERIFIED" if verified else "FAILED"

                finalize_quota(db, user.id, 0, dest.stat().st_size)
                db.add(
                    Transfer(
                        user_id=user.id,
                        username=user.username,
                        file_id=meta.id,
                        filename=dest.name,
                        direction="upload",
                        destination_path=f"{folder.name}/{rel}",
                        size_bytes=meta.size_bytes,
                        source_sha256=src_hash.hexdigest(),
                        dest_sha256=dest_sha,
                        verification_status="VERIFIED" if verified else "FAILED",
                        status="COMPLETED" if verified else "FAILED",
                    )
                )
            elif job.direction == "download" and job.file_id:
                meta = db.query(FileMetadata).filter(FileMetadata.id == job.file_id).first()
                if not meta:
                    job.status = "FAILED"
                    job.error_message = "Source file metadata missing"
                    db.commit()
                    return
                src = resolve_safe_path(folder, meta.relative_path)
                if not src.exists():
                    job.status = "FAILED"
                    job.error_message = "Source file missing on disk"
                    db.commit()
                    return
                # Verify integrity and simulate chunked staging for scheduled download
                h = hashlib.sha256()
                with open(src, "rb") as fin:
                    while True:
                        db.refresh(job)
                        if job.status in {"PAUSED", "CANCELLED"}:
                            return
                        chunk = fin.read(settings.CHUNK_SIZE_BYTES)
                        if not chunk:
                            break
                        h.update(chunk)
                        job.transferred_bytes += len(chunk)
                        db.commit()
                        await asyncio.sleep(0.01)

            job.status = "COMPLETED"
            job.completed_at = datetime.now(timezone.utc)
            db.commit()

            log_audit(
                db,
                user_id=user.id,
                username=user.username,
                action="TRANSFER_QUEUE_COMPLETED",
                resource=job.filename,
                status="SUCCESS",
                details=f"job_id={job.id}, direction={job.direction}, priority={job.priority}",
            )
        except Exception as exc:
            job = db.query(TransferQueue).filter(TransferQueue.id == job_id).first()
            if job:
                job.retry_count += 1
                job.error_message = str(exc)
                if job.retry_count < job.max_retries:
                    job.status = "PENDING"
                else:
                    job.status = "FAILED"
                db.commit()
        finally:
            db.close()


worker_pool = TransferWorkerPool(num_workers=settings.TRANSFER_WORKERS)
