#!/usr/bin/env bash
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "ERROR: Run setup_samba.sh as root (sudo)." >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(dirname "$SCRIPT_DIR")"
TEMPLATE="${PROJECT_ROOT}/config/smb.conf.template"
SMB_CONF="/etc/samba/smb.conf"

if [[ ! -f "$TEMPLATE" ]]; then
  echo "ERROR: Samba template not found at $TEMPLATE" >&2
  exit 1
fi

if [[ -f "$SMB_CONF" ]]; then
  BACKUP_FILE="${SMB_CONF}.bak.$(date +%Y%m%d%H%M%S)"
  cp -a "$SMB_CONF" "$BACKUP_FILE"
  echo "Backed up existing smb.conf to $BACKUP_FILE"
fi

cp "$TEMPLATE" "$SMB_CONF"
chmod 0644 "$SMB_CONF"

if ! testparm -s "$SMB_CONF" >/dev/null; then
  echo "ERROR: Samba configuration validation failed!" >&2
  exit 1
fi

systemctl enable smbd nmbd >/dev/null 2>&1 || systemctl enable smbd
systemctl restart smbd
systemctl restart nmbd >/dev/null 2>&1 || true

echo "Samba SMB3 configured, validated, and started."
