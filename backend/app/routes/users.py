import re
from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.config import settings
from app.database import get_db
from app.models import FolderPermission, Group, SharedFolder, StorageQuota, User, UserGroup
from app.security.auth import get_current_user, hash_password, require_admin
from app.services.audit_service import get_client_ip, log_audit
from app.services.bash_controller import manage_samba, provision_linux_and_samba_user

router = APIRouter(tags=["Users & Access Control"])

USERNAME_RE = re.compile(r"^[a-z_][a-z0-9_-]{1,31}$")
VALID_ROLES = {"admin", "editor", "viewer"}
ROLE_GROUP_MAP = {
    "admin": "sharevault-admins",
    "editor": "sharevault-editors",
    "viewer": "sharevault-viewers",
}


class CreateUserRequest(BaseModel):
    username: str
    password: str = Field(min_length=6)
    email: Optional[str] = None
    role: str = "viewer"
    quota_gb: float = 2.0
    samba_enabled: bool = True


class UpdateUserRequest(BaseModel):
    email: Optional[str] = None
    role: Optional[str] = None
    is_active: Optional[bool] = None
    samba_enabled: Optional[bool] = None
    password: Optional[str] = Field(default=None, min_length=6)


class CreateGroupRequest(BaseModel):
    name: str
    description: Optional[str] = None


class CreateFolderRequest(BaseModel):
    name: str
    description: Optional[str] = None
    is_private: bool = False


class PermissionUpdateRequest(BaseModel):
    user_id: Optional[int] = None
    group_id: Optional[int] = None
    can_read: bool = True
    can_write: bool = False
    can_upload: bool = False
    can_download: bool = True
    can_create_folder: bool = False
    can_rename: bool = False
    can_delete: bool = False
    can_share: bool = False


@router.get("/api/users")
def list_users(admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    users = db.query(User).order_by(User.id.asc()).all()
    result = []
    for u in users:
        quota = u.quota
        result.append(
            {
                "id": u.id,
                "username": u.username,
                "email": u.email,
                "role": u.role,
                "is_active": u.is_active,
                "samba_enabled": u.samba_enabled,
                "linux_uid": u.linux_uid,
                "quota_bytes": quota.quota_bytes if quota else 0,
                "used_bytes": quota.used_bytes if quota else 0,
                "last_login_at": u.last_login_at.isoformat() if u.last_login_at else None,
                "created_at": u.created_at.isoformat(),
            }
        )
    return result


@router.post("/api/users", status_code=status.HTTP_201_CREATED)
def create_user(
    payload: CreateUserRequest,
    request: Request,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    uname = payload.username.strip().lower()
    if not USERNAME_RE.match(uname):
        raise HTTPException(status_code=400, detail="Username must match Linux rules: lowercase, 2-32 chars [a-z0-9_-]")
    if payload.role not in VALID_ROLES:
        raise HTTPException(status_code=400, detail="Role must be admin, editor, or viewer")
    if db.query(User).filter(User.username == uname).first():
        raise HTTPException(status_code=409, detail="Username already exists")

    user = User(
        username=uname,
        email=payload.email,
        password_hash=hash_password(payload.password),
        role=payload.role,
        is_active=True,
        samba_enabled=payload.samba_enabled,
    )
    db.add(user)
    db.flush()

    quota_bytes = max(1, int(payload.quota_gb * 1024 * 1024 * 1024))
    db.add(StorageQuota(user_id=user.id, quota_bytes=quota_bytes))

    grp = db.query(Group).filter(Group.name == ROLE_GROUP_MAP[payload.role]).first()
    if grp:
        db.add(UserGroup(user_id=user.id, group_id=grp.id))

    # Create private folder in shared root
    private_rel = f"Users/{uname}"
    (settings.share_root_path / private_rel).mkdir(parents=True, exist_ok=True)
    if not db.query(SharedFolder).filter(SharedFolder.relative_path == private_rel).first():
        pf = SharedFolder(
            name=f"{uname}-private",
            relative_path=private_rel,
            description=f"Private folder for {uname}",
            owner_id=user.id,
            is_private=True,
        )
        db.add(pf)
        db.flush()
        db.add(
            FolderPermission(
                folder_id=pf.id,
                user_id=user.id,
                can_read=True,
                can_write=True,
                can_upload=True,
                can_download=True,
                can_create_folder=True,
                can_rename=True,
                can_delete=True,
                can_share=True,
            )
        )

    db.commit()

    # Provision Linux user & Samba account via validated Bash helper
    os_res = provision_linux_and_samba_user(uname, payload.role, payload.password if payload.samba_enabled else None)

    log_audit(
        db,
        user_id=admin.id,
        username=admin.username,
        action="USER_CREATE",
        resource=uname,
        status="SUCCESS",
        details=f"role={payload.role}, quota_gb={payload.quota_gb}",
        client_ip=get_client_ip(request),
    )
    return {"id": user.id, "username": user.username, "role": user.role, "os_provisioning": os_res}


@router.put("/api/users/{user_id}")
def update_user(
    user_id: int,
    payload: UpdateUserRequest,
    request: Request,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")

    if payload.email is not None:
        user.email = payload.email
    if payload.role is not None:
        if payload.role not in VALID_ROLES:
            raise HTTPException(status_code=400, detail="Invalid role")
        user.role = payload.role
    if payload.is_active is not None:
        if user.id == admin.id and not payload.is_active:
            raise HTTPException(status_code=400, detail="Cannot deactivate your own admin account")
        user.is_active = payload.is_active
        manage_samba("enable-user" if payload.is_active else "disable-user", user.username)
    if payload.samba_enabled is not None:
        user.samba_enabled = payload.samba_enabled
    if payload.password:
        user.password_hash = hash_password(payload.password)

    db.commit()
    log_audit(
        db,
        user_id=admin.id,
        username=admin.username,
        action="USER_UPDATE",
        resource=user.username,
        status="SUCCESS",
        client_ip=get_client_ip(request),
    )
    return {"id": user.id, "username": user.username, "role": user.role, "is_active": user.is_active}


@router.delete("/api/users/{user_id}")
def delete_user(
    user_id: int,
    request: Request,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    if user.id == admin.id:
        raise HTTPException(status_code=400, detail="Cannot delete yourself")
    uname = user.username
    db.delete(user)
    db.commit()
    manage_samba("disable-user", uname)
    log_audit(
        db,
        user_id=admin.id,
        username=admin.username,
        action="USER_DELETE",
        resource=uname,
        status="SUCCESS",
        client_ip=get_client_ip(request),
    )
    return {"message": f"User {uname} deleted"}


@router.get("/api/groups")
def list_groups(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    groups = db.query(Group).all()
    return [{"id": g.id, "name": g.name, "description": g.description} for g in groups]


@router.post("/api/groups", status_code=status.HTTP_201_CREATED)
def create_group(payload: CreateGroupRequest, admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    if db.query(Group).filter(Group.name == payload.name).first():
        raise HTTPException(status_code=409, detail="Group already exists")
    grp = Group(name=payload.name.strip(), description=payload.description)
    db.add(grp)
    db.commit()
    db.refresh(grp)
    return {"id": grp.id, "name": grp.name}


@router.get("/api/folders")
def list_folders(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    folders = db.query(SharedFolder).order_by(SharedFolder.id.asc()).all()
    visible = []
    for f in folders:
        if user.role == "admin" or not f.is_private or f.owner_id == user.id:
            visible.append(
                {
                    "id": f.id,
                    "name": f.name,
                    "relative_path": f.relative_path,
                    "description": f.description,
                    "is_private": f.is_private,
                    "owner_id": f.owner_id,
                    "samba_share_name": f.samba_share_name,
                }
            )
            continue
        perm = db.query(FolderPermission).filter(FolderPermission.folder_id == f.id, FolderPermission.user_id == user.id).first()
        if perm and perm.can_read:
            visible.append(
                {
                    "id": f.id,
                    "name": f.name,
                    "relative_path": f.relative_path,
                    "description": f.description,
                    "is_private": f.is_private,
                    "owner_id": f.owner_id,
                    "samba_share_name": f.samba_share_name,
                }
            )
    return visible


@router.post("/api/folders", status_code=status.HTTP_201_CREATED)
def create_shared_folder(
    payload: CreateFolderRequest,
    request: Request,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    safe_name = re.sub(r"[^a-zA-Z0-9_-]", "_", payload.name.strip())
    if not safe_name:
        raise HTTPException(status_code=400, detail="Invalid folder name")
    if db.query(SharedFolder).filter(SharedFolder.name == safe_name).first():
        raise HTTPException(status_code=409, detail="Shared folder already exists")

    (settings.share_root_path / safe_name).mkdir(parents=True, exist_ok=True)
    folder = SharedFolder(
        name=safe_name,
        relative_path=safe_name,
        description=payload.description,
        owner_id=admin.id,
        is_private=payload.is_private,
    )
    db.add(folder)
    db.commit()
    db.refresh(folder)
    log_audit(
        db,
        user_id=admin.id,
        username=admin.username,
        action="FOLDER_CREATE",
        resource=safe_name,
        status="SUCCESS",
        client_ip=get_client_ip(request),
    )
    return {"id": folder.id, "name": folder.name, "relative_path": folder.relative_path}


@router.get("/api/folders/{folder_id}/permissions")
def get_folder_permissions(folder_id: int, admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    perms = db.query(FolderPermission).filter(FolderPermission.folder_id == folder_id).all()
    return [
        {
            "id": p.id,
            "folder_id": p.folder_id,
            "user_id": p.user_id,
            "group_id": p.group_id,
            "can_read": p.can_read,
            "can_write": p.can_write,
            "can_upload": p.can_upload,
            "can_download": p.can_download,
            "can_create_folder": p.can_create_folder,
            "can_rename": p.can_rename,
            "can_delete": p.can_delete,
            "can_share": p.can_share,
        }
        for p in perms
    ]


@router.put("/api/folders/{folder_id}/permissions")
def set_folder_permission(
    folder_id: int,
    payload: PermissionUpdateRequest,
    request: Request,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    folder = db.query(SharedFolder).filter(SharedFolder.id == folder_id).first()
    if not folder:
        raise HTTPException(status_code=404, detail="Folder not found")
    if (payload.user_id is None) == (payload.group_id is None):
        raise HTTPException(status_code=400, detail="Provide exactly one of user_id or group_id")

    query = db.query(FolderPermission).filter(FolderPermission.folder_id == folder_id)
    if payload.user_id is not None:
        perm = query.filter(FolderPermission.user_id == payload.user_id).first()
    else:
        perm = query.filter(FolderPermission.group_id == payload.group_id).first()

    if not perm:
        perm = FolderPermission(folder_id=folder_id, user_id=payload.user_id, group_id=payload.group_id)
        db.add(perm)

    for field in [
        "can_read",
        "can_write",
        "can_upload",
        "can_download",
        "can_create_folder",
        "can_rename",
        "can_delete",
        "can_share",
    ]:
        setattr(perm, field, getattr(payload, field))

    db.commit()
    log_audit(
        db,
        user_id=admin.id,
        username=admin.username,
        action="PERMISSION_UPDATE",
        resource=f"folder:{folder.name}",
        status="SUCCESS",
        details=f"user_id={payload.user_id}, group_id={payload.group_id}",
        client_ip=get_client_ip(request),
    )
    return {"message": "Permissions updated"}
