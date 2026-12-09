import hashlib
import io
import os
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "backend"))

from app.config import settings  # noqa: E402
from app.main import app  # noqa: E402


def _login(client: TestClient, username: str, password: str):
    res = client.post("/api/auth/login", json={"username": username, "password": password})
    assert res.status_code == 200, res.text
    csrf = res.json()["csrf_token"]
    return {"X-CSRF-Token": csrf}


def test_full_sharevault_workflow():
    with TestClient(app) as client:
        # 1. Admin login & failed login audit
        bad = client.post("/api/auth/login", json={"username": "admin", "password": "wrong"})
        assert bad.status_code == 401

        admin_hdrs = _login(client, settings.DEFAULT_ADMIN_USER, settings.DEFAULT_ADMIN_PASSWORD)
        me = client.get("/api/auth/me")
        assert me.status_code == 200
        assert me.json()["role"] == "admin"

        # 2. Create editor & viewer users (idempotent if re-run on same DB)
        for uname, role in [("alice_ed", "editor"), ("bob_vw", "viewer")]:
            r = client.post(
                "/api/users",
                headers=admin_hdrs,
                json={"username": uname, "password": "UserPass123!", "role": role, "quota_gb": 1.0},
            )
            assert r.status_code in (201, 409)

        # 3. Viewer RBAC enforcement
        vw_client = TestClient(app)
        vw_hdrs = _login(vw_client, "bob_vw", "UserPass123!")
        assert vw_client.get("/api/users").status_code == 403

        folders = vw_client.get("/api/folders").json()
        pub_id = next(f["id"] for f in folders if f["name"] == "Public")

        # Viewer cannot upload to Public
        deny_up = vw_client.post(
            "/api/files/upload",
            headers=vw_hdrs,
            data={"folder_id": str(pub_id), "sub_path": ""},
            files={"file": ("blocked.txt", io.BytesIO(b"nope"), "text/plain")},
        )
        assert deny_up.status_code == 403

        # 4. Editor upload + SHA-256 verification
        ed_client = TestClient(app)
        ed_hdrs = _login(ed_client, "alice_ed", "UserPass123!")

        payload = b"ShareVault OS Project Verified Content\n"
        good_hash = hashlib.sha256(payload).hexdigest()

        # Mismatched hash must fail with 422
        bad_hash_up = ed_client.post(
            "/api/files/upload",
            headers=ed_hdrs,
            data={"folder_id": str(pub_id), "sub_path": "", "expected_sha256": "0" * 64},
            files={"file": ("bad.txt", io.BytesIO(payload), "text/plain")},
        )
        assert bad_hash_up.status_code == 422

        # Valid upload
        good_up = ed_client.post(
            "/api/files/upload",
            headers=ed_hdrs,
            data={"folder_id": str(pub_id), "sub_path": "", "expected_sha256": good_hash},
            files={"file": ("report.txt", io.BytesIO(payload), "text/plain")},
        )
        assert good_up.status_code == 201, good_up.text
        file_id = good_up.json()["file"]["id"]
        assert good_up.json()["verification_status"] == "VERIFIED"

        # 5. Path traversal protection
        trav = ed_client.get(f"/api/files?folder_id={pub_id}&sub_path=../../etc")
        assert trav.status_code in (400, 403)

        # 6. Download, Inline View/Read & SHA-256 header
        dl = vw_client.get(f"/api/files/download/{file_id}")
        assert dl.status_code == 200
        assert dl.content == payload
        assert dl.headers["X-File-SHA256"] == good_hash
        assert dl.headers["X-Verification-Status"] == "VERIFIED"

        view = vw_client.get(f"/api/files/download/{file_id}?inline=true")
        assert view.status_code == 200
        assert view.headers["Content-Disposition"].startswith("inline;")

        # 7. Concurrent file lock & conflict prevention
        lk_ed = ed_client.post(
            f"/api/locks/{file_id}/acquire",
            headers=ed_hdrs,
            json={"lock_type": "WRITE", "timeout_seconds": 120},
        )
        assert lk_ed.status_code == 201
        lock_id = lk_ed.json()["id"]

        # Admin trying to acquire WRITE lock while alice_ed holds it -> 409 Conflict
        lk_conflict = client.post(
            f"/api/locks/{file_id}/acquire",
            headers=admin_hdrs,
            json={"lock_type": "WRITE", "timeout_seconds": 120},
        )
        assert lk_conflict.status_code == 409

        # While WRITE-locked by alice_ed, admin can still READ/view, but CANNOT overwrite, rename, or delete
        assert client.get(f"/api/files/download/{file_id}?inline=true").status_code == 200
        assert client.put(f"/api/files/{file_id}", headers=admin_hdrs, json={"new_name": "hijack.txt"}).status_code == 409
        assert client.delete(f"/api/files/{file_id}", headers=admin_hdrs).status_code == 409
        assert client.post(
            "/api/files/upload",
            headers=admin_hdrs,
            data={"folder_id": str(pub_id), "sub_path": ""},
            files={"file": ("report.txt", io.BytesIO(b"overwrite"), "text/plain")},
        ).status_code == 409

        # Atomic write by lock holder succeeds
        aw = ed_client.post(
            f"/api/locks/{file_id}/write",
            headers=ed_hdrs,
            json={"content": "Updated safely under exclusive lock"},
        )
        assert aw.status_code == 200

        # Release lock
        rel = ed_client.post(f"/api/locks/{lock_id}/release", headers=ed_hdrs)
        assert rel.status_code == 200
        assert rel.json()["is_active"] is False

        # 8. Storage quota enforcement
        users_list = client.get("/api/users").json()
        alice_id = next(u["id"] for u in users_list if u["username"] == "alice_ed")
        q_set = client.put(
            f"/api/storage/quotas/{alice_id}",
            headers=admin_hdrs,
            json={"quota_bytes": 50},
        )
        assert q_set.status_code == 200

        over_up = ed_client.post(
            "/api/files/upload",
            headers=ed_hdrs,
            data={"folder_id": str(pub_id), "sub_path": ""},
            files={"file": ("too_big.txt", io.BytesIO(b"A" * 200), "text/plain")},
        )
        assert over_up.status_code == 413

        # Restore quota
        client.put(f"/api/storage/quotas/{alice_id}", headers=admin_hdrs, json={"quota_bytes": 1024 * 1024 * 100})

        # 9. Transfer queue scheduling (enqueue, pause, resume, cancel)
        tq = ed_client.post(
            "/api/transfers",
            headers=ed_hdrs,
            data={"direction": "upload", "folder_id": str(pub_id), "priority": "1"},
            files={"file": ("queued.txt", io.BytesIO(b"queued content"), "text/plain")},
        )
        assert tq.status_code == 201
        job_id = tq.json()["id"]
        assert ed_client.post(f"/api/transfers/{job_id}/cancel", headers=ed_hdrs).status_code in (200, 400)

        # 10. System metrics, processes, protected PID block, audit logs
        metrics = client.get("/api/system/metrics").json()
        assert "cpu" in metrics and "memory" in metrics and "disk" in metrics
        procs = client.get("/api/system/processes?limit=5").json()
        assert len(procs["processes"]) > 0
        # Blocking termination of current backend PID
        assert client.post(f"/api/system/processes/{os.getpid()}/terminate", headers=admin_hdrs).status_code == 400

        logs = client.get("/api/audit-logs?limit=20").json()
        assert len(logs) > 0
