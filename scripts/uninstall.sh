#!/usr/bin/env bash
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "ERROR: Run uninstall.sh as root." >&2
  exit 1
fi

read -r -p "Uninstall ShareVault systemd service and sudoers policy? User files in /srv/sharevault will NOT be deleted [yes/NO]: " CONFIRM
if [[ "$CONFIRM" != "yes" ]]; then
  echo "Uninstall cancelled."
  exit 0
fi

systemctl disable --now sharevault.service >/dev/null 2>&1 || true
rm -f /etc/systemd/system/sharevault.service
rm -f /etc/sudoers.d/sharevault
systemctl daemon-reload

echo "ShareVault service and sudoers policy removed. User data in /srv/sharevault was preserved."
