#!/usr/bin/env bash
set -euo pipefail

# Usage: create_linux_user.sh <username> <role: admin|editor|viewer>
# Samba password is read from stdin if provided (line 1), never passed as CLI arg.

if [[ "${EUID}" -ne 0 ]]; then
  echo "ERROR: Must run as root." >&2
  exit 1
fi

USERNAME="${1:-}"
ROLE="${2:-viewer}"

if [[ ! "$USERNAME" =~ ^[a-z_][a-z0-9_-]{1,31}$ ]]; then
  echo "ERROR: Invalid Linux username '$USERNAME'." >&2
  exit 1
fi

case "$ROLE" in
  admin)  GROUP="sharevault-admins" ;;
  editor) GROUP="sharevault-editors" ;;
  viewer) GROUP="sharevault-viewers" ;;
  *)
    echo "ERROR: Invalid role '$ROLE'. Must be admin, editor, or viewer." >&2
    exit 1
    ;;
esac

if ! id -u "$USERNAME" >/dev/null 2>&1; then
  useradd --system --no-create-home --shell /usr/sbin/nologin --groups "$GROUP" "$USERNAME"
  echo "Created Linux user '$USERNAME' in group '$GROUP'."
else
  usermod -aG "$GROUP" "$USERNAME"
  echo "Updated group membership for existing Linux user '$USERNAME' -> '$GROUP'."
fi

USER_DIR="/srv/sharevault/Users/$USERNAME"
mkdir -p "$USER_DIR"
chown "$USERNAME:$GROUP" "$USER_DIR"
chmod 0750 "$USER_DIR"

# If stdin has a password for Samba account provisioning, configure smbpasswd safely
if [[ ! -t 0 ]]; then
  read -r SMB_PASS || true
  if [[ -n "${SMB_PASS:-}" ]]; then
    printf "%s\n%s\n" "$SMB_PASS" "$SMB_PASS" | smbpasswd -a -s "$USERNAME"
    smbpasswd -e "$USERNAME" >/dev/null
    echo "Provisioned Samba account for '$USERNAME'."
  fi
fi

id -u "$USERNAME"
