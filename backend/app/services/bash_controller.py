import os
import re
import subprocess
from typing import List, Optional, Dict, Any

from app.config import settings


SAFE_USERNAME_RE = re.compile(r"^[a-z_][a-z0-9_-]{1,31}$")
SAFE_ROLE_RE = re.compile(r"^(admin|editor|viewer)$")
SAFE_MODE_RE = re.compile(r"^[0-7]{3,4}$")


def _run_script(script_name: str, args: List[str], stdin_data: Optional[str] = None, use_sudo: bool = True) -> Dict[str, Any]:
    """Execute an explicitly allowlisted Bash helper script without shell=True."""
    script_path = (settings.scripts_dir_path / script_name).resolve()
    if script_path.parent != settings.scripts_dir_path.resolve() or not script_path.exists():
        return {"ok": False, "executed": False, "error": f"Allowlisted script not found: {script_name}"}

    if not settings.is_linux:
        return {
            "ok": True,
            "executed": False,
            "simulated": True,
            "message": f"Non-Linux host: skipped OS execution of {script_name} {' '.join(args)}",
        }

    cmd = ["sudo", "-n", str(script_path), *args] if (use_sudo and os.geteuid() != 0) else [str(script_path), *args]
    try:
        proc = subprocess.run(
            cmd,
            input=stdin_data,
            text=True,
            capture_output=True,
            timeout=30,
            shell=False,
        )
        return {
            "ok": proc.returncode == 0,
            "executed": True,
            "returncode": proc.returncode,
            "stdout": proc.stdout.strip(),
            "stderr": proc.stderr.strip(),
        }
    except Exception as exc:
        return {"ok": False, "executed": False, "error": str(exc)}


def provision_linux_and_samba_user(username: str, role: str, samba_password: Optional[str] = None) -> Dict[str, Any]:
    if not SAFE_USERNAME_RE.match(username):
        return {"ok": False, "error": "Invalid username format for Linux"}
    if not SAFE_ROLE_RE.match(role):
        return {"ok": False, "error": "Invalid role"}
    stdin_payload = f"{samba_password}\n" if samba_password else None
    return _run_script("create_linux_user.sh", [username, role], stdin_data=stdin_payload, use_sudo=True)


def manage_samba(action: str, username: Optional[str] = None) -> Dict[str, Any]:
    allowed = {"status", "start", "stop", "restart", "connections", "enable-user", "disable-user"}
    if action not in allowed:
        return {"ok": False, "error": "Invalid Samba action"}
    args = [action]
    if action in {"enable-user", "disable-user"}:
        if not username or not SAFE_USERNAME_RE.match(username):
            return {"ok": False, "error": "Invalid username"}
        args.append(username)
    use_sudo = action != "status"
    return _run_script("manage_samba.sh", args, use_sudo=use_sudo)


def apply_linux_permissions(target_path: str, owner: str, group: str, mode: str = "0770") -> Dict[str, Any]:
    if not SAFE_USERNAME_RE.match(owner) or not SAFE_USERNAME_RE.match(group) or not SAFE_MODE_RE.match(mode):
        return {"ok": False, "error": "Invalid ownership or mode parameters"}
    return _run_script("manage_permissions.sh", [target_path, owner, group, mode], use_sudo=True)


def set_linux_quota(username: str, quota_bytes: int) -> Dict[str, Any]:
    if not SAFE_USERNAME_RE.match(username):
        return {"ok": False, "error": "Invalid username"}
    hard_kb = max(1024, quota_bytes // 1024)
    soft_kb = int(hard_kb * 0.9)
    return _run_script(
        "storage_monitor.sh",
        [str(settings.share_root_path), "set-quota", username, str(soft_kb), str(hard_kb)],
        use_sudo=True,
    )


def run_backup_script() -> Dict[str, Any]:
    return _run_script("backup.sh", [], use_sudo=True)


def run_health_script() -> Dict[str, Any]:
    return _run_script("health_check.sh", [], use_sudo=False)
