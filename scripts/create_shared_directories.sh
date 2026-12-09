#!/usr/bin/env bash
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "ERROR: Run create_shared_directories.sh as root (sudo)." >&2
  exit 1
fi

SHARE_ROOT="${1:-/srv/sharevault}"
if [[ ! "$SHARE_ROOT" =~ ^/[a-zA-Z0-9/_-]+$ ]]; then
  echo "ERROR: Invalid share root path: $SHARE_ROOT" >&2
  exit 1
fi

# Ensure dedicated service user and ShareVault groups exist
id -u sharevault >/dev/null 2>&1 || useradd --system --shell /usr/sbin/nologin --home-dir /opt/sharevault sharevault

for grp in sharevault-admins sharevault-editors sharevault-viewers; do
  getent group "$grp" >/dev/null 2>&1 || groupadd "$grp"
done

usermod -aG sharevault-admins sharevault

mkdir -p "$SHARE_ROOT/Public" "$SHARE_ROOT/Users" "$SHARE_ROOT/Quarantine"
chown -R sharevault:sharevault-admins "$SHARE_ROOT"
chmod 2770 "$SHARE_ROOT/Public"
chown sharevault:sharevault-editors "$SHARE_ROOT/Public"
chmod 0750 "$SHARE_ROOT/Users"
chmod 0700 "$SHARE_ROOT/Quarantine"

# Set default ACLs so editors/admins retain group access on newly created files
if command -v setfacl >/dev/null 2>&1; then
  setfacl -m g:sharevault-viewers:rx "$SHARE_ROOT/Public"
  setfacl -d -m g:sharevault-viewers:rx "$SHARE_ROOT/Public"
  setfacl -d -m g:sharevault-editors:rwx "$SHARE_ROOT/Public"
  setfacl -d -m g:sharevault-admins:rwx "$SHARE_ROOT/Public"
fi

echo "Shared directories initialized at $SHARE_ROOT"
