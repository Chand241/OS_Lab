#!/usr/bin/env bash
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "ERROR: Run restore.sh as root." >&2
  exit 1
fi

ARCHIVE="${1:-}"
if [[ -z "$ARCHIVE" || ! -f "$ARCHIVE" ]]; then
  echo "Usage: restore.sh <backup_archive.tar.gz>" >&2
  exit 1
fi

if [[ -f "${ARCHIVE}.sha256" ]]; then
  sha256sum -c "${ARCHIVE}.sha256"
else
  echo "WARNING: No .sha256 checksum file found for $ARCHIVE"
fi

read -r -p "Restore configuration and database from '$ARCHIVE'? This overwrites current DB/config [yes/NO]: " CONFIRM
if [[ "$CONFIRM" != "yes" ]]; then
  echo "Restore cancelled."
  exit 0
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(dirname "$SCRIPT_DIR")"

systemctl stop sharevault.service >/dev/null 2>&1 || true
tar -xzf "$ARCHIVE" -C "$PROJECT_ROOT"
chown -R sharevault:sharevault "$PROJECT_ROOT/database" 2>/dev/null || true
systemctl start sharevault.service >/dev/null 2>&1 || true

echo "Restore completed successfully."
