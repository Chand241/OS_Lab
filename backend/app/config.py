import os
import platform
from pathlib import Path
from pydantic_settings import BaseSettings, SettingsConfigDict


BASE_DIR = Path(__file__).resolve().parent.parent.parent


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=str(BASE_DIR / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    APP_NAME: str = "ShareVault"
    APP_ENV: str = "development"
    HOST: str = "0.0.0.0"
    PORT: int = 8000

    SECRET_KEY: str = "dev-insecure-secret-key-change-in-production-64chars"
    SESSION_EXPIRE_MINUTES: int = 480
    COOKIE_SECURE: bool = False

    # On Linux production, SHAREVAULT_ROOT defaults to /srv/sharevault if it exists,
    # otherwise falls back to <project>/shared for safe local/dev execution.
    SHAREVAULT_ROOT: str = (
        "/srv/sharevault"
        if platform.system() == "Linux" and Path("/srv/sharevault").exists()
        else str(BASE_DIR / "shared")
    )
    DATABASE_PATH: str = str(BASE_DIR / "database" / "sharevault.db")
    LOG_DIR: str = str(BASE_DIR / "logs")
    BACKUP_DIR: str = str(BASE_DIR / "backups")
    SCRIPTS_DIR: str = str(BASE_DIR / "scripts")

    MAX_UPLOAD_SIZE_MB: int = 2048
    CHUNK_SIZE_BYTES: int = 1024 * 1024  # 1 MiB streaming chunks
    LOCK_TIMEOUT_SECONDS: int = 300
    TRANSFER_WORKERS: int = 3
    MAX_TRANSFER_RETRIES: int = 3

    DEFAULT_ADMIN_USER: str = "admin"
    DEFAULT_ADMIN_PASSWORD: str = "ChangeMe@123!"
    DEFAULT_ADMIN_EMAIL: str = "admin@sharevault.local"

    @property
    def share_root_path(self) -> Path:
        p = Path(self.SHAREVAULT_ROOT).resolve()
        p.mkdir(parents=True, exist_ok=True)
        return p

    @property
    def db_path(self) -> Path:
        p = Path(self.DATABASE_PATH)
        if not p.is_absolute():
            p = (BASE_DIR / p).resolve()
        p.parent.mkdir(parents=True, exist_ok=True)
        return p

    @property
    def log_dir_path(self) -> Path:
        p = Path(self.LOG_DIR)
        if not p.is_absolute():
            p = (BASE_DIR / p).resolve()
        p.mkdir(parents=True, exist_ok=True)
        return p

    @property
    def backup_dir_path(self) -> Path:
        p = Path(self.BACKUP_DIR)
        if not p.is_absolute():
            p = (BASE_DIR / p).resolve()
        p.parent.mkdir(parents=True, exist_ok=True)
        p.mkdir(parents=True, exist_ok=True)
        return p

    @property
    def scripts_dir_path(self) -> Path:
        p = Path(self.SCRIPTS_DIR)
        if not p.is_absolute():
            p = (BASE_DIR / p).resolve()
        return p

    @property
    def is_linux(self) -> bool:
        return platform.system() == "Linux"


settings = Settings()
