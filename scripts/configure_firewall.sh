#!/usr/bin/env bash
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "ERROR: Run configure_firewall.sh as root (sudo)." >&2
  exit 1
fi

LAN_CIDR="${1:-192.168.0.0/16}"
if [[ ! "$LAN_CIDR" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/[0-9]+$ ]]; then
  echo "ERROR: Invalid LAN CIDR: $LAN_CIDR" >&2
  exit 1
fi

if ! command -v ufw >/dev/null 2>&1; then
  echo "ERROR: ufw is not installed." >&2
  exit 1
fi

ufw default deny incoming
ufw default allow outgoing
ufw allow ssh
ufw allow from "$LAN_CIDR" to any port 8000 proto tcp comment 'ShareVault Web Dashboard'
ufw allow from "$LAN_CIDR" to any port 445 proto tcp comment 'ShareVault SMB3'
ufw allow from "$LAN_CIDR" to any port 139 proto tcp comment 'ShareVault NetBIOS'
ufw --force enable
ufw status verbose
