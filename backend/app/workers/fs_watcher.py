import asyncio
from pathlib import Path
from typing import Optional

from app.config import settings
from app.database import SessionLocal
from app.models import FileMetadata, SharedFolder
from app.services.audit_service import log_audit
from app.services.file_service import compute_file_sha256, guess_mime


class FilesystemWatcher:
    """Periodically syncs files added/removed externally (e.g., via Samba SMB3) into FileMetadata."""

    def __init__(self, interval_seconds: float = 3.0):
        self.interval = interval_seconds
        self._stop_event = asyncio.Event()
        self._task: Optional[asyncio.Task] = None

    async def start(self):
        self._stop_event.clear()
        self._task = asyncio.create_task(self._watch_loop())

    async def stop(self):
        self._stop_event.set()
        if self._task:
            self._task.cancel()
            try:
                await self._task
            except asyncio.CancelledError:
                pass
            self._task = None

    async def _watch_loop(self):
        while not self._stop_event.is_set():
            try:
                await asyncio.to_thread(self.scan_once)
            except Exception:
                pass
            try:
                await asyncio.wait_for(self._stop_event.wait(), timeout=self.interval)
            except asyncio.TimeoutError:
                continue
            break

    def scan_once(self) -> int:
        db = SessionLocal()
        changes = 0
        try:
            folders = db.query(SharedFolder).all()
            for folder in folders:
                folder_root = (settings.share_root_path / folder.relative_path).resolve()
                if not folder_root.exists():
                    continue
                for entry in folder_root.rglob("*"):
                    if entry.name.startswith(".sv_tmp_") or ".queue_staging" in entry.parts:
                        continue
                    rel = entry.relative_to(folder_root).as_posix()
                    exists = (
                        db.query(FileMetadata)
                        .filter(FileMetadata.folder_id == folder.id, FileMetadata.relative_path == rel)
                        .first()
                    )
                    if not exists:
                        is_dir = entry.is_dir()
                        size = 0 if is_dir else entry.stat().st_size
                        sha = None if is_dir else compute_file_sha256(entry)
                        meta = FileMetadata(
                            folder_id=folder.id,
                            filename=entry.name,
                            relative_path=rel,
                            is_directory=is_dir,
                            size_bytes=size,
                            mime_type="inode/directory" if is_dir else guess_mime(entry.name),
                            sha256_hash=sha,
                            verification_status="VERIFIED" if not is_dir else "PENDING",
                            owner_id=folder.owner_id,
                        )
                        db.add(meta)
                        db.commit()
                        log_audit(
                            db,
                            username="system-watcher",
                            action="SMB_FS_SYNC",
                            resource=f"{folder.name}/{rel}",
                            status="SUCCESS",
                            details=f"Detected external/SMB filesystem entry (size={size})",
                        )
                        changes += 1
        finally:
            db.close()
        return changes


fs_watcher = FilesystemWatcher(interval_seconds=3.0)
