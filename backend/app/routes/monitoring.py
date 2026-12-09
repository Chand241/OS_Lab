import os
import time
from collections import deque
from typing import Deque, Dict
import psutil
from fastapi import APIRouter, Depends, HTTPException, Request, status

from app.config import settings
from app.database import get_db
from app.models import User
from app.security.auth import get_current_user, require_admin
from app.services.audit_service import get_client_ip, log_audit
from app.services.bash_controller import manage_samba
from sqlalchemy.orm import Session

router = APIRouter(prefix="/api/system", tags=["System Monitoring"])

_cpu_history: Deque[Dict[str, float]] = deque(maxlen=30)
PROTECTED_PROCESS_NAMES = {"systemd", "init", "sshd", "smbd", "nmbd", "kernel", "python", "uvicorn"}


@router.get("/metrics")
def get_system_metrics(user: User = Depends(get_current_user)):
    cpu_overall = psutil.cpu_percent(interval=0.1)
    cpu_cores = psutil.cpu_percent(interval=None, percpu=True)
    mem = psutil.virtual_memory()
    disk = psutil.disk_usage(str(settings.share_root_path))
    disk_io = psutil.disk_io_counters()
    net_io = psutil.net_io_counters()
    try:
        load_avg = list(os.getloadavg())
    except (AttributeError, OSError):
        load_avg = [0.0, 0.0, 0.0]

    _cpu_history.append({"ts": round(time.time(), 2), "cpu": cpu_overall, "ram": mem.percent})

    return {
        "cpu": {
            "overall_percent": cpu_overall,
            "cores_percent": cpu_cores,
            "core_count": psutil.cpu_count(logical=True),
            "load_average": [round(x, 2) for x in load_avg],
            "history": list(_cpu_history),
        },
        "memory": {
            "total_bytes": mem.total,
            "used_bytes": mem.used,
            "available_bytes": mem.available,
            "percent": mem.percent,
        },
        "disk": {
            "path": str(settings.share_root_path),
            "total_bytes": disk.total,
            "used_bytes": disk.used,
            "free_bytes": disk.free,
            "percent": disk.percent,
        },
        "disk_io": {
            "read_bytes": disk_io.read_bytes if disk_io else 0,
            "write_bytes": disk_io.write_bytes if disk_io else 0,
            "read_count": disk_io.read_count if disk_io else 0,
            "write_count": disk_io.write_count if disk_io else 0,
        },
        "network_io": {
            "bytes_sent": net_io.bytes_sent if net_io else 0,
            "bytes_recv": net_io.bytes_recv if net_io else 0,
            "packets_sent": net_io.packets_sent if net_io else 0,
            "packets_recv": net_io.packets_recv if net_io else 0,
        },
    }


@router.get("/processes")
def get_processes(limit: int = 25, admin: User = Depends(require_admin)):
    procs = []
    now = time.time()
    for p in psutil.process_iter(["pid", "name", "cpu_percent", "memory_percent", "status", "create_time", "username"]):
        try:
            info = p.info
            uptime_sec = max(0, int(now - (info.get("create_time") or now)))
            procs.append(
                {
                    "pid": info["pid"],
                    "name": info.get("name") or "unknown",
                    "username": info.get("username") or "",
                    "cpu_percent": round(info.get("cpu_percent") or 0.0, 2),
                    "memory_percent": round(info.get("memory_percent") or 0.0, 2),
                    "status": info.get("status") or "unknown",
                    "running_seconds": uptime_sec,
                }
            )
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue

    procs.sort(key=lambda x: (x["cpu_percent"], x["memory_percent"]), reverse=True)
    return {"processes": procs[:limit], "total_count": len(procs)}


@router.post("/processes/{pid}/terminate")
def terminate_process(
    pid: int,
    request: Request,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    if pid <= 1 or pid == os.getpid():
        raise HTTPException(status_code=400, detail="Cannot terminate critical PID 1 or ShareVault backend process")
    try:
        proc = psutil.Process(pid)
        pname = proc.name().lower()
        if any(prot in pname for prot in PROTECTED_PROCESS_NAMES):
            raise HTTPException(status_code=403, detail=f"Termination of protected system/service process '{pname}' is blocked")
        proc.terminate()
        log_audit(
            db,
            user_id=admin.id,
            username=admin.username,
            action="PROCESS_TERMINATE",
            resource=f"pid:{pid} ({pname})",
            status="SUCCESS",
            client_ip=get_client_ip(request),
        )
        return {"message": f"Sent SIGTERM to PID {pid} ({pname})"}
    except psutil.NoSuchProcess:
        raise HTTPException(status_code=404, detail=f"Process {pid} not found")
    except psutil.AccessDenied:
        raise HTTPException(status_code=403, detail=f"Insufficient OS privileges to terminate PID {pid}")


@router.get("/services")
def get_services(user: User = Depends(get_current_user)):
    smbd_procs = []
    for p in psutil.process_iter(["pid", "name", "status"]):
        try:
            if (p.info.get("name") or "").lower() in {"smbd", "nmbd"}:
                smbd_procs.append(p.info)
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            continue

    samba_status = manage_samba("status")
    connections = manage_samba("connections")
    return {
        "backend": {"status": "active", "pid": os.getpid()},
        "samba": {
            "status": "active" if (smbd_procs or samba_status.get("stdout") == "active") else ("unavailable_non_linux" if not settings.is_linux else "inactive"),
            "smbd_processes": smbd_procs,
            "connections_output": connections.get("stdout", connections.get("message", "")),
        },
    }


@router.post("/services/samba/{action}")
def control_samba(
    action: str,
    request: Request,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    if action not in {"start", "stop", "restart"}:
        raise HTTPException(status_code=400, detail="Action must be start, stop, or restart")
    res = manage_samba(action)
    log_audit(
        db,
        user_id=admin.id,
        username=admin.username,
        action="SAMBA_SERVICE_CONTROL",
        resource=f"smbd:{action}",
        status="SUCCESS" if res.get("ok") else "FAILED",
        details=str(res),
        client_ip=get_client_ip(request),
    )
    return res
