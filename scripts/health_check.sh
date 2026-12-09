#!/usr/bin/env bash
set -euo pipefail

echo "=== ShareVault Health Check ==="
STATUS=0

if systemctl is-active --quiet smbd 2>/dev/null; then
  echo "[OK] smbd service is active"
else
  echo "[FAIL] smbd service is NOT active"
  STATUS=1
fi

if [[ -d /srv/sharevault && -r /srv/sharevault ]]; then
  echo "[OK] /srv/sharevault is accessible"
else
  echo "[WARN] /srv/sharevault is missing or unreadable"
fi

DISK_PCT="$(df -P /srv/sharevault 2>/dev/null | awk 'NR==2 {gsub("%",""); print $5}' || df -P / | awk 'NR==2 {gsub("%",""); print $5}')"
echo "[INFO] Disk utilization: ${DISK_PCT}%"
if [[ "${DISK_PCT:-0}" -ge 90 ]]; then
  echo "[WARN] Disk usage >= 90%"
fi

if command -v curl >/dev/null 2>&1; then
  if curl -fsS http://127.0.0.1:8000/api/health >/dev/null 2>&1; then
    echo "[OK] FastAPI backend /api/health responded"
  else
    echo "[FAIL] FastAPI backend /api/health unreachable"
    STATUS=1
  fi
fi

exit "$STATUS"
