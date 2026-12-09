# ShareVault — Laboratory Demonstration Plan

## Prerequisites
- **Server**: Ubuntu 22.04/24.04 LTS VM on LAN (e.g., `192.168.1.50`) with ShareVault installed via `sudo bash scripts/setup.sh 192.168.1.0/24`.
- **Clients**: 1 Windows machine/VM + 1 Linux machine/VM on the same LAN.

## Step-by-Step 17-Point Verification

1. **Admin Login**: Open `http://<SERVER_IP>:8000`, sign in as `admin`. Verify Dashboard loads 8 overview cards and charts.
2. **User Creation**: Go to **Users & Permissions**, create `alice` (`editor`, 2 GB quota) and `bob` (`viewer`, 1 GB quota). Verify `id alice` and `pdbedit -L` on Ubuntu show Linux & Samba accounts.
3. **Role-Based Access**: Log in as `bob` (`viewer`). Confirm upload/delete buttons are disabled and `POST /api/files/upload` returns `403`.
4. **Windows SMB3 Connection**: On Windows, open `\\<SERVER_IP>\ShareVault`, log in as `alice`, copy a file into `ShareVault`.
5. **Linux SMB3 Connection**: On Linux client, run `sudo mount -t cifs //<SERVER_IP>/ShareVault /mnt/sharevault -o username=alice,vers=3.0` and verify the file is visible.
6. **Dashboard File Upload & SHA-256**: As `alice`, upload a file in **File Manager**. Confirm progress bar, SHA-256 prefix, and `VERIFIED` badge.
7. **File Download**: As `bob`, download the file and inspect `X-File-SHA256` and `X-Verification-Status: VERIFIED`.
8. **Unauthorized Access**: Attempt to access `/api/users` as `bob` (`403`) or browse `../../etc` (`400`/`403`).
9. **SHA-256 Mismatch Detection**: Run automated test `pytest tests/test_sharevault_full.py` to observe `422` rejection when `expected_sha256` mismatches.
10. **Concurrent Write Conflict**: In **File Lock Manager**, `alice` acquires `WRITE` lock on `report.txt`. `admin` attempts `WRITE` lock -> `409 Conflict`. `alice` performs Atomic Write, releases lock -> `admin` can now acquire lock.
11. **Storage Quota Enforcement**: Set `alice`'s quota to `50 B` in **Storage & Quotas**; upload a 200-byte file -> `413` blocked. Restore quota.
12. **Transfer Scheduling & Pause/Resume**: In **Transfer Manager**, enqueue a High-priority upload; test Pause, Resume, and Cancel.
13. **Samba Service Failure Detection**: On Ubuntu run `sudo systemctl stop smbd`, refresh **Process & Samba Monitor** -> indicator shows `inactive`; restart via UI button.
14. **Resource & Process Monitoring**: Observe live CPU/RAM/Disk charts and top processes; test protected PID termination block.
15. **Storage Monitoring**: Review **Storage & Quotas** largest files & manual cleanup recommendations.
16. **Audit Logging**: Open **Dashboard -> Security Audit Logs**, filter by `LOGIN` or `LOCK_ACQUIRE`.
17. **Backup & Restore**: Click **Run DB & Config Backup** (or `sudo bash scripts/backup.sh`), verify `.tar.gz` + `.sha256` in `backups/`, and test `sudo bash scripts/restore.sh <archive>`.
