#!/usr/bin/env bash
set -euo pipefail

# Usage: storage_monitor.sh [share_root] [set-quota <username> <soft_kb> <hard_kb>]
SHARE_ROOT="${1:-/srv/sharevault}"
[[ -d "$SHARE_ROOT" ]] || SHARE_ROOT="/"

echo "=== Disk Usage ($SHARE_ROOT) ==="
df -B1 "$SHARE_ROOT" | awk 'NR==2 {printf "total_bytes=%s used_bytes=%s free_bytes=%s mount=%s\n", $2, $3, $4, $6}'

if [[ "${2:-}" == "set-quota" ]]; then
  if [[ "${EUID}" -ne 0 ]]; then
    echo "ERROR: Must run as root to set filesystem quotas." >&2
    exit 1
  fi
  USERNAME="${3:-}"
  SOFT_KB="${4:-}"
  HARD_KB="${5:-}"
  if [[ ! "$USERNAME" =~ ^[a-z_][a-z0-9_-]{1,31}$ ]] || [[ ! "$SOFT_KB" =~ ^[0-9]+$ ]] || [[ ! "$HARD_KB" =~ ^[0-9]+$ ]]; then
    echo "ERROR: Invalid quota parameters." >&2
    exit 1
  fi
  MOUNT_POINT="$(df -P "$SHARE_ROOT" | awk 'NR==2 {print $6}')"
  FS_OPTS="$(findmnt -n -o OPTIONS --target "$MOUNT_POINT" 2>/dev/null || true)"
  if [[ "$FS_OPTS" != *"usrquota"* ]]; then
    echo "LIMITATION: Filesystem at $MOUNT_POINT does not have usrquota enabled. Application-level quota will still be enforced."
    exit 0
  fi
  if command -v setquota >/dev/null 2>&1; then
    setquota -u "$USERNAME" "$SOFT_KB" "$HARD_KB" 0 0 "$MOUNT_POINT"
    echo "Kernel filesystem quota set for $USERNAME on $MOUNT_POINT (${HARD_KB} KiB hard)."
  else
    echo "LIMITATION: setquota command not found."
  fi
else
  if command -v repquota >/dev/null 2>&1; then
    MOUNT_POINT="$(df -P "$SHARE_ROOT" | awk 'NR==2 {print $6}')"
    repquota -u "$MOUNT_POINT" 2>/dev/null || echo "Kernel quotas not active on $MOUNT_POINT"
  fi
fi
