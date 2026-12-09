from datetime import datetime, timezone
from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    BigInteger,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import relationship

from app.database import Base


def utcnow():
    return datetime.now(timezone.utc)


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String(64), unique=True, nullable=False, index=True)
    email = Column(String(128), unique=True, nullable=True)
    password_hash = Column(String(256), nullable=False)
    role = Column(String(20), nullable=False, default="viewer")  # admin, editor, viewer
    is_active = Column(Boolean, nullable=False, default=True)
    linux_uid = Column(Integer, nullable=True)
    samba_enabled = Column(Boolean, nullable=False, default=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)
    last_login_at = Column(DateTime(timezone=True), nullable=True)

    groups = relationship("UserGroup", back_populates="user", cascade="all, delete-orphan")
    quota = relationship("StorageQuota", back_populates="user", uselist=False, cascade="all, delete-orphan")


class Group(Base):
    __tablename__ = "groups"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(64), unique=True, nullable=False, index=True)
    description = Column(String(255), nullable=True)
    linux_gid = Column(Integer, nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    members = relationship("UserGroup", back_populates="group", cascade="all, delete-orphan")


class UserGroup(Base):
    __tablename__ = "user_groups"
    __table_args__ = (UniqueConstraint("user_id", "group_id", name="uq_user_group"),)

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    group_id = Column(Integer, ForeignKey("groups.id", ondelete="CASCADE"), nullable=False, index=True)
    added_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    user = relationship("User", back_populates="groups")
    group = relationship("Group", back_populates="members")


class SharedFolder(Base):
    __tablename__ = "shared_folders"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(128), unique=True, nullable=False, index=True)
    relative_path = Column(String(512), unique=True, nullable=False)
    description = Column(String(255), nullable=True)
    owner_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    is_private = Column(Boolean, nullable=False, default=False)
    samba_share_name = Column(String(128), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)

    permissions = relationship("FolderPermission", back_populates="folder", cascade="all, delete-orphan")
    files = relationship("FileMetadata", back_populates="folder", cascade="all, delete-orphan")


class FolderPermission(Base):
    __tablename__ = "folder_permissions"
    __table_args__ = (
        UniqueConstraint("folder_id", "user_id", name="uq_folder_user_perm"),
        UniqueConstraint("folder_id", "group_id", name="uq_folder_group_perm"),
    )

    id = Column(Integer, primary_key=True, index=True)
    folder_id = Column(Integer, ForeignKey("shared_folders.id", ondelete="CASCADE"), nullable=False, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=True, index=True)
    group_id = Column(Integer, ForeignKey("groups.id", ondelete="CASCADE"), nullable=True, index=True)

    can_read = Column(Boolean, nullable=False, default=True)
    can_write = Column(Boolean, nullable=False, default=False)
    can_upload = Column(Boolean, nullable=False, default=False)
    can_download = Column(Boolean, nullable=False, default=True)
    can_create_folder = Column(Boolean, nullable=False, default=False)
    can_rename = Column(Boolean, nullable=False, default=False)
    can_delete = Column(Boolean, nullable=False, default=False)
    can_share = Column(Boolean, nullable=False, default=False)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)

    folder = relationship("SharedFolder", back_populates="permissions")


class FileMetadata(Base):
    __tablename__ = "file_metadata"
    __table_args__ = (
        UniqueConstraint("folder_id", "relative_path", name="uq_folder_filepath"),
        Index("ix_file_sha256", "sha256_hash"),
    )

    id = Column(Integer, primary_key=True, index=True)
    folder_id = Column(Integer, ForeignKey("shared_folders.id", ondelete="CASCADE"), nullable=False, index=True)
    filename = Column(String(255), nullable=False, index=True)
    relative_path = Column(String(1024), nullable=False)
    is_directory = Column(Boolean, nullable=False, default=False)
    size_bytes = Column(BigInteger, nullable=False, default=0)
    mime_type = Column(String(128), nullable=True)
    sha256_hash = Column(String(64), nullable=True)
    verification_status = Column(String(20), nullable=False, default="PENDING")  # VERIFIED, FAILED, PENDING
    owner_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    shared_with = Column(Text, nullable=True)  # JSON list of usernames with explicit share
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)

    folder = relationship("SharedFolder", back_populates="files")


class Transfer(Base):
    __tablename__ = "transfers"
    __table_args__ = (Index("ix_transfers_user_time", "user_id", "created_at"),)

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    username = Column(String(64), nullable=False)
    file_id = Column(Integer, ForeignKey("file_metadata.id", ondelete="SET NULL"), nullable=True)
    filename = Column(String(255), nullable=False)
    direction = Column(String(16), nullable=False)  # upload, download
    destination_path = Column(String(1024), nullable=False)
    size_bytes = Column(BigInteger, nullable=False, default=0)
    source_sha256 = Column(String(64), nullable=True)
    dest_sha256 = Column(String(64), nullable=True)
    verification_status = Column(String(20), nullable=False, default="PENDING")  # VERIFIED, FAILED, PENDING
    status = Column(String(20), nullable=False, default="COMPLETED")  # COMPLETED, FAILED
    client_ip = Column(String(64), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)


class TransferQueue(Base):
    __tablename__ = "transfer_queue"
    __table_args__ = (Index("ix_queue_status_priority", "status", "priority", "scheduled_at"),)

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    folder_id = Column(Integer, ForeignKey("shared_folders.id", ondelete="CASCADE"), nullable=False)
    file_id = Column(Integer, ForeignKey("file_metadata.id", ondelete="SET NULL"), nullable=True)
    filename = Column(String(255), nullable=False)
    direction = Column(String(16), nullable=False)  # upload, download
    source_path = Column(String(1024), nullable=True)
    target_path = Column(String(1024), nullable=True)
    total_bytes = Column(BigInteger, nullable=False, default=0)
    transferred_bytes = Column(BigInteger, nullable=False, default=0)
    priority = Column(Integer, nullable=False, default=2)  # 1=High, 2=Normal, 3=Low
    status = Column(String(20), nullable=False, default="PENDING")  # PENDING, RUNNING, PAUSED, COMPLETED, FAILED, CANCELLED
    retry_count = Column(Integer, nullable=False, default=0)
    max_retries = Column(Integer, nullable=False, default=3)
    error_message = Column(Text, nullable=True)
    scheduled_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    started_at = Column(DateTime(timezone=True), nullable=True)
    completed_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)


class FileLock(Base):
    __tablename__ = "file_locks"
    __table_args__ = (Index("ix_locks_file_active", "file_id", "is_active"),)

    id = Column(Integer, primary_key=True, index=True)
    file_id = Column(Integer, ForeignKey("file_metadata.id", ondelete="CASCADE"), nullable=False, index=True)
    filename = Column(String(255), nullable=False)
    owner_user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    owner_username = Column(String(64), nullable=False)
    lock_type = Column(String(16), nullable=False)  # READ, WRITE
    is_active = Column(Boolean, nullable=False, default=True)
    acquired_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)
    expires_at = Column(DateTime(timezone=True), nullable=False)
    released_at = Column(DateTime(timezone=True), nullable=True)
    release_reason = Column(String(64), nullable=True)


class StorageQuota(Base):
    __tablename__ = "storage_quotas"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), unique=True, nullable=False, index=True)
    quota_bytes = Column(BigInteger, nullable=False, default=2 * 1024 * 1024 * 1024)  # 2 GiB default
    used_bytes = Column(BigInteger, nullable=False, default=0)
    reserved_bytes = Column(BigInteger, nullable=False, default=0)  # in-flight concurrent uploads
    warning_threshold_pct = Column(Integer, nullable=False, default=80)
    filesystem_enforced = Column(Boolean, nullable=False, default=False)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)

    user = relationship("User", back_populates="quota")


class AuditLog(Base):
    __tablename__ = "audit_logs"
    __table_args__ = (Index("ix_audit_time_action", "created_at", "action"),)

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    username = Column(String(64), nullable=False, index=True)
    action = Column(String(64), nullable=False, index=True)
    resource = Column(String(512), nullable=True)
    client_ip = Column(String(64), nullable=True)
    status = Column(String(20), nullable=False, default="SUCCESS")  # SUCCESS, DENIED, FAILED
    details = Column(Text, nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow, nullable=False)


class SystemSetting(Base):
    __tablename__ = "system_settings"

    id = Column(Integer, primary_key=True, index=True)
    key = Column(String(128), unique=True, nullable=False, index=True)
    value = Column(Text, nullable=False)
    description = Column(String(255), nullable=True)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow, nullable=False)
