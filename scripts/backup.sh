#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(dirname "$SCRIPT_DIR")"
BACKUP_DIR="${PROJECT_ROOT}/backups"
TIMESTAMP="$(date +%Y%m%d_%H%M%S)"
ARCHIVE="${BACKUP_DIR}/sharevault_backup_${TIMESTAMP}.tar.gz"

mkdir -p "$BACKUP_DIR"

ITEMS=()
[[ -f "${PROJECT_ROOT}/database/sharevault.db" ]] && ITEMS+=("database/sharevault.db")
[[ -f "${PROJECT_ROOT}/.env" ]] && ITEMS+=(".env")
[[ -d "${PROJECT_ROOT}/config" ]] && ITEMS+=("config")

if [[ ${#ITEMS[@]} -eq 0 ]]; then
  echo "ERROR: Nothing found to back up." >&2
  exit 1
fi

# Back up database & configs only (never duplicate large user files in /srv/sharevault)
tar -czf "$ARCHIVE" -C "$PROJECT_ROOT" "${ITEMS[@]}"
if [[ -f /etc/samba/smb.conf ]]; then
  cp -a /etc/samba/smb.conf "${BACKUP_DIR}/smb.conf.${TIMESTAMP}.bak"
fi

sha256sum "$ARCHIVE" > "${ARCHIVE}.sha256"
echo "Backup created: $ARCHIVE"
