# ShareVault — Secure Cross-Platform LAN File Sharing & OS Resource Management System

ShareVault is an Operating Systems academic engineering project that combines **Samba SMB3** native LAN file sharing with a **Python FastAPI + SQLite** management backend, **Bash** system administration scripts, and a responsive **HTML5/CSS3/JS + Chart.js** dashboard.

## Architecture
- **Web Dashboard & REST API**: FastAPI + Uvicorn running under an unprivileged `sharevault` service user (`systemd`).
- **Native LAN Sharing**: Samba (`smbd`) configured with `server min protocol = SMB3`, `guest ok = no`, `strict locking = yes`, and `full_audit`.
- **Bash System Controller (`scripts/*.sh`)**: Narrowly scoped helper scripts invoked via `sudoers` for user provisioning, Samba control, permissions, quotas, backups, and health checks.
- **Database**: SQLite (`database/sharevault.db`) with 12 normalized tables via SQLAlchemy (WAL mode + foreign keys).

## Quick Deployment on Ubuntu 22.04 / 24.04 LTS
```bash
sudo mkdir -p /opt/sharevault
sudo cp -r . /opt/sharevault
cd /opt/sharevault
sudo bash scripts/setup.sh 192.168.1.0/24
```
Check service health:
```bash
sudo bash scripts/health_check.sh
```

## Connecting Clients over LAN (SMB3)

### Windows Client
1. Open File Explorer and enter:
   ```text
   \\<SERVER_IP>\ShareVault
   ```
2. Authenticate with your ShareVault username and password.

### Linux Client (`cifs-utils`)
```bash
sudo mkdir -p /mnt/sharevault
sudo mount -t cifs //<SERVER_IP>/ShareVault /mnt/sharevault -o username=<USERNAME>,vers=3.0,uid=$(id -u),gid=$(id -g)
```

## Local Development / Testing (Windows or Linux)
```bash
python -m venv .venv
# Linux: source .venv/bin/activate | Windows: .\.venv\Scripts\activate
pip install -r requirements.txt
pytest tests/ -v
uvicorn app.main:app --app-dir backend --reload
```
Open `http://127.0.0.1:8000` (default bootstrap admin: `admin` / `ChangeMe@123!`, configurable via `.env`).
