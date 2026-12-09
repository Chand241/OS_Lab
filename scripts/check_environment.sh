#!/usr/bin/env bash
set -euo pipefail

echo "=== ShareVault Environment Check ==="

if [[ "$(uname -s)" != "Linux" ]]; then
  echo "ERROR: ShareVault must be deployed on Ubuntu Linux." >&2
  exit 1
fi

if [[ -f /etc/os-release ]]; then
  # shellcheck disable=SC1091
  source /etc/os-release
  echo "OS: ${PRETTY_NAME:-Unknown}"
  if [[ "${ID:-}" != "ubuntu" && "${ID_LIKE:-}" != *"ubuntu"* && "${ID_LIKE:-}" != *"debian"* ]]; then
    echo "WARNING: Non-Ubuntu/Debian distribution detected (${ID:-unknown})."
  fi
fi

for cmd in python3 systemctl df awk; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "ERROR: Required command '$cmd' not found." >&2
    exit 1
  fi
done

PY_VER="$(python3 -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")')"
echo "Python version: $PY_VER"

if command -v smbd >/dev/null 2>&1; then
  echo "Samba: installed ($(smbd --version))"
else
  echo "Samba: not installed (will be installed by install_dependencies.sh)"
fi

if command -v ufw >/dev/null 2>&1; then
  echo "UFW: installed"
else
  echo "UFW: not installed"
fi

# Check filesystem type and quota support on /srv or /
TARGET_FS="/srv"
[[ -d "$TARGET_FS" ]] || TARGET_FS="/"
FS_TYPE="$(df -T "$TARGET_FS" | awk 'NR==2 {print $2}')"
FS_OPTS="$(findmnt -n -o OPTIONS --target "$TARGET_FS" 2>/dev/null || true)"
echo "Target filesystem ($TARGET_FS): type=$FS_TYPE options=${FS_OPTS:-unknown}"
if [[ "$FS_OPTS" == *"usrquota"* || "$FS_OPTS" == *"prjquota"* ]]; then
  echo "Linux filesystem quota mount options: PRESENT"
else
  echo "Linux filesystem quota mount options: NOT ENABLED (add usrquota/grpquota in /etc/fstab to enforce kernel quotas)"
fi

echo "Environment check completed."
