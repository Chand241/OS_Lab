#!/usr/bin/env bash
set -euo pipefail

# Usage: manage_samba.sh <status|start|stop|restart|connections|enable-user|disable-user> [username]
ACTION="${1:-status}"
USERNAME="${2:-}"

case "$ACTION" in
  status)
    systemctl is-active smbd || true
    ;;
  start|stop|restart)
    if [[ "${EUID}" -ne 0 ]]; then
      echo "ERROR: Must run as root for '$ACTION'." >&2
      exit 1
    fi
    systemctl "$ACTION" smbd
    systemctl is-active smbd
    ;;
  connections)
    if command -v smbstatus >/dev/null 2>&1; then
      smbstatus --shares --brief 2>/dev/null || smbstatus -b 2>/dev/null || true
    else
      echo "smbstatus not installed"
    fi
    ;;
  enable-user|disable-user)
    if [[ "${EUID}" -ne 0 ]]; then
      echo "ERROR: Must run as root." >&2
      exit 1
    fi
    if [[ ! "$USERNAME" =~ ^[a-z_][a-z0-9_-]{1,31}$ ]]; then
      echo "ERROR: Invalid username '$USERNAME'." >&2
      exit 1
    fi
    if [[ "$ACTION" == "enable-user" ]]; then
      smbpasswd -e "$USERNAME"
    else
      smbpasswd -d "$USERNAME"
    fi
    ;;
  *)
    echo "ERROR: Unsupported action '$ACTION'." >&2
    exit 1
    ;;
esac
