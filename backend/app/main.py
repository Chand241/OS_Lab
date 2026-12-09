from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from app.config import BASE_DIR, settings
from app.database import Base, SessionLocal, engine
from app.models import Group, SharedFolder, StorageQuota, SystemSetting, User
from app.routes import auth, files, locks, logs, monitoring, storage, transfers, users
from app.security.auth import hash_password
from app.workers.fs_watcher import fs_watcher
from app.workers.transfer_worker import worker_pool


def init_database() -> None:
    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    try:
        for gname, desc in [
            ("sharevault-admins", "ShareVault Administrators"),
            ("sharevault-editors", "ShareVault Editors"),
            ("sharevault-viewers", "ShareVault Viewers"),
        ]:
            if not db.query(Group).filter(Group.name == gname).first():
                db.add(Group(name=gname, description=desc))

        if db.query(User).count() == 0:
            admin = User(
                username=settings.DEFAULT_ADMIN_USER,
                email=settings.DEFAULT_ADMIN_EMAIL,
                password_hash=hash_password(settings.DEFAULT_ADMIN_PASSWORD),
                role="admin",
                is_active=True,
                samba_enabled=True,
            )
            db.add(admin)
            db.flush()
            db.add(StorageQuota(user_id=admin.id, quota_bytes=10 * 1024 * 1024 * 1024))

        if not db.query(SharedFolder).filter(SharedFolder.name == "Public").first():
            pub_path = settings.share_root_path / "Public"
            pub_path.mkdir(parents=True, exist_ok=True)
            db.add(
                SharedFolder(
                    name="Public",
                    relative_path="Public",
                    description="Default LAN shared folder",
                    is_private=False,
                    samba_share_name="ShareVault",
                )
            )

        defaults = {
            "smb_protocol_min": "SMB3",
            "guest_access": "disabled",
            "lock_timeout_seconds": str(settings.LOCK_TIMEOUT_SECONDS),
            "transfer_workers": str(settings.TRANSFER_WORKERS),
        }
        for k, v in defaults.items():
            if not db.query(SystemSetting).filter(SystemSetting.key == k).first():
                db.add(SystemSetting(key=k, value=v))

        db.commit()
    finally:
        db.close()


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_database()
    await worker_pool.start()
    await fs_watcher.start()
    try:
        yield
    finally:
        await fs_watcher.stop()
        await worker_pool.stop()


app = FastAPI(
    title="ShareVault API",
    description="Secure Cross-Platform LAN File Sharing & OS Resource Management System",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(auth.router)
app.include_router(users.router)
app.include_router(files.router)
app.include_router(locks.router)
app.include_router(monitoring.router)
app.include_router(storage.router)
app.include_router(transfers.router)
app.include_router(logs.router)


@app.get("/api/health")
def health_check():
    return {
        "status": "ok",
        "app": settings.APP_NAME,
        "platform": "linux" if settings.is_linux else "non-linux-dev",
        "share_root": str(settings.share_root_path),
        "database": str(settings.db_path),
    }


FRONTEND_DIR = BASE_DIR / "frontend"
if FRONTEND_DIR.exists():
    app.mount("/css", StaticFiles(directory=str(FRONTEND_DIR / "css")), name="css")
    app.mount("/js", StaticFiles(directory=str(FRONTEND_DIR / "js")), name="js")


@app.get("/")
def serve_index():
    return FileResponse(str(FRONTEND_DIR / "index.html"))


@app.get("/{page_name}.html")
def serve_html_page(page_name: str):
    allowed = {"index", "dashboard", "files", "users", "transfers", "storage", "monitoring", "locks"}
    if page_name in allowed:
        page_path = FRONTEND_DIR / f"{page_name}.html"
        if page_path.exists():
            return FileResponse(str(page_path))
    return FileResponse(str(FRONTEND_DIR / "index.html"))
