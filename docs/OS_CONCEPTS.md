# ShareVault — Operating Systems Course Documentation

## 1. Introduction & Problem Statement
Cross-platform LAN environments (mixed Windows and Ubuntu Linux workstations) require a centralized, access-controlled file server that enforces storage limits, prevents concurrent write corruption, verifies file integrity, and exposes real-time OS resource telemetry. ShareVault solves this by pairing **Linux kernel primitives** (VFS permissions, POSIX ACLs, `flock`, `usrquota`, `systemd`, `ufw`) and **Samba SMB3** with a **FastAPI** orchestration layer.

> **Scope Note**: ShareVault does **not** modify the Linux kernel. It uses standard Linux kernel mechanisms via system calls (`fcntl.flock`, `os.fsync`, `os.replace`) and userspace tools (`smbd`, `setquota`, `repquota`, `setfacl`, `psutil`).

---

## 2. Operating System Concepts Demonstrated

### 2.1 Process Management
- **Meaning**: Creation, scheduling, monitoring, and termination of OS processes and background workers.
- **Where in ShareVault**: `backend/app/routes/monitoring.py` (`/api/system/processes`, `/api/system/processes/{pid}/terminate`), `backend/app/workers/transfer_worker.py`, `config/sharevault.service`.
- **Linux Mechanism**: `/proc` filesystem (queried via `psutil`), `SIGTERM` (`proc.terminate()`), `systemd` service supervision (`smbd`, `sharevault.service`), and `asyncio` worker tasks.
- **Demonstration**: Open **Process & Samba Monitor**, inspect live PIDs, CPU%, MEM%, and uptime; attempt to terminate a protected PID (blocked) vs. a test `sleep` process (succeeds).

### 2.2 File System Management
- **Meaning**: Organizing directories, files, metadata, mount points, and preventing unauthorized path traversal.
- **Where in ShareVault**: `backend/app/services/file_service.py` (`resolve_safe_path`, `sanitize_filename`), `scripts/create_shared_directories.sh`.
- **Linux Mechanism**: Linux VFS (`/srv/sharevault`), `realpath` canonicalization, `os.replace` atomic rename, `fsync` durability.
- **Demonstration**: Browse `Public` and private `Users/<name>` directories; test path traversal (`../../etc/passwd`) and observe `403`/`400` rejection.

### 2.3 Access Control and Permissions
- **Meaning**: Enforcing authentication and least-privilege authorization at both application and OS layers.
- **Where in ShareVault**: `backend/app/security/auth.py` (Argon2id + signed HTTP-only cookies + CSRF), `backend/app/routes/users.py`, `scripts/create_linux_user.sh`, `scripts/manage_permissions.sh`.
- **Linux Mechanism**: Linux UIDs/GIDs (`sharevault-admins`, `sharevault-editors`, `sharevault-viewers`), `chmod 2770` (setgid), POSIX ACLs (`setfacl`), Samba `valid users` / `write list`, and narrowly scoped `/etc/sudoers.d/sharevault`.
- **Demonstration**: Log in as `viewer` and verify upload/delete are denied (`403`), while `editor` can upload to `Public` and cannot access another user's private folder.

### 2.4 I/O Management
- **Meaning**: Efficiently reading and writing large files without exhausting system memory.
- **Where in ShareVault**: `backend/app/routes/files.py` (`upload_file`, `download_file`), `backend/app/workers/transfer_worker.py`.
- **Linux Mechanism**: Buffered chunked file I/O (`1 MiB` chunks), `os.fsync()` before atomic `os.replace()`, and `StreamingResponse`.
- **Demonstration**: Upload and download a large file while watching RAM usage remain flat in **Process Monitor**.

### 2.5 Memory and Buffer Management
- **Meaning**: Tracking physical/virtual memory and bounding application buffers during transfers.
- **Where in ShareVault**: `backend/app/routes/monitoring.py` (`psutil.virtual_memory()`), `CHUNK_SIZE_BYTES` streaming.
- **Linux Mechanism**: Linux `/proc/meminfo` page cache & virtual memory accounting, fixed-size user-space I/O buffers.
- **Demonstration**: View live RAM usage chart on the Dashboard during concurrent uploads.

### 2.6 Process Synchronization
- **Meaning**: Coordinating concurrent readers and writers to prevent race conditions and lost updates.
- **Where in ShareVault**: `backend/app/services/lock_service.py`, `backend/app/routes/locks.py`, `config/smb.conf.template` (`strict locking = yes`, `posix locking = yes`).
- **Linux Mechanism**: `fcntl.flock()` (`LOCK_EX | LOCK_NB` for exclusive write, `LOCK_SH | LOCK_NB` for shared read) paired with SQLite lease timeouts (`FileLock`) and atomic `os.replace()`.
- **Demonstration**: Acquire a `WRITE` lock as User A in **File Lock Manager**, attempt to acquire a `WRITE` lock on the same file as User B (`409 Conflict`), perform an atomic write as User A, release, then succeed as User B.

### 2.7 Resource Allocation (Storage Quotas & Transfer Scheduling)
- **Meaning**: Fairly partitioning disk capacity and CPU/network bandwidth among users.
- **Where in ShareVault**: `backend/app/routes/storage.py`, `scripts/storage_monitor.sh`, `backend/app/workers/transfer_worker.py`.
- **Linux Mechanism**: Linux `quota` (`setquota`, `repquota`) when `usrquota` is mounted, plus atomic SQLite `used_bytes + reserved_bytes` pre-reservation; priority-ordered (`1=High, 2=Normal, 3=Low`) background worker pool.
- **Demonstration**: Set a small quota for a user, attempt an oversized upload (`413`), and schedule High vs Low priority transfers in **Transfer Manager**.

### 2.8 Network Communication
- **Meaning**: Cross-platform LAN communication over TCP/IP using HTTP/REST and SMB3.
- **Where in ShareVault**: `config/smb.conf.template` (SMB3 on TCP 445), `scripts/configure_firewall.sh` (UFW LAN-only rules), FastAPI on TCP 8000.
- **Linux Mechanism**: Linux TCP/IP stack, `netfilter`/`ufw`, Samba `smbd` SMB3 encryption & signing, `cifs` kernel client.
- **Demonstration**: Connect Windows (`\\SERVER_IP\ShareVault`) and Linux (`mount -t cifs`) clients simultaneously and inspect active sessions via `smbstatus`.

---

## 3. Limitations & Future Improvements
- **Limitations**:
  - Kernel filesystem quotas (`setquota`) require the target partition to be mounted with `usrquota` in `/etc/fstab`; otherwise ShareVault automatically falls back to application-level quota enforcement and reports the limitation.
  - Native SMB3 transfers made directly through Windows File Explorer bypass the Python transfer scheduler queue.
- **Future Improvements**:
  - Integration with `inotify` / `watchdog` to automatically index files written directly via Samba into `FileMetadata` in real time.
  - HTTPS/TLS reverse proxy (Nginx/Caddy) with Let's Encrypt or internal LAN CA certificates.
