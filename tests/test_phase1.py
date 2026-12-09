import sys
from pathlib import Path

from fastapi.testclient import TestClient

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "backend"))

from app.main import app  # noqa: E402
from app.database import SessionLocal  # noqa: E402
from app.models import User, SharedFolder, Group  # noqa: E402


def test_health_and_db_bootstrap():
    with TestClient(app) as client:
        res = client.get("/api/health")
        assert res.status_code == 200
        data = res.json()
        assert data["status"] == "ok"
        assert data["app"] == "ShareVault"

        db = SessionLocal()
        try:
            assert db.query(User).filter(User.username == "admin").first() is not None
            assert db.query(SharedFolder).filter(SharedFolder.name == "Public").first() is not None
            assert db.query(Group).count() >= 3
        finally:
            db.close()
