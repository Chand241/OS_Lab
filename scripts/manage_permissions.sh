#!/usr/bin/env bash
set -euo pipefail

# Usage: manage_permissions.sh <path_under_sharevault> <owner> <group> <mode>
if [[ "${EUID}" -ne 0 ]]; then
  echo "ERROR: Must run as root." >&2
  exit 1
fi

TARGET_PATH="${1:-}"
OWNER="${2:-sharevault}"
GROUP="${3:-sharevault-editors}"
MODE="${4:-0770}"

SHARE_ROOT="/srv/sharevault"
REAL_TARGET="$(realpath -m "$TARGET_PATH")"

if [[ "$REAL_TARGET" != "$SHARE_ROOT" && "$REAL_TARGET" != "$SHARE_ROOT/"* ]]; then
  echo "ERROR: Path '$REAL_TARGET' is outside $SHARE_ROOT." >&2
  exit 1
fi

if [[ ! -e "$REAL_TARGET" ]]; then
  echo "ERROR: Path '$REAL_TARGET' does not exist." >&2
  exit 1
fi

if [[ ! "$OWNER" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]]; then
  echo "ERROR: Invalid owner '$OWNER'." >&2
  exit 1
fi

if [[ ! "$GROUP" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]]; then
  echo "ERROR: Invalid group '$GROUP'." >&2
  exit 1
fi

if [[ ! "$MODE" =~ ^[0-7]{3,4}$ ]]; then
  echo "ERROR: Invalid chmod mode '$MODE'." >&2
  exit 1
fi

chown "$OWNER:$GROUP" "$REAL_TARGET"
chmod "$MODE" "$REAL_TARGET"
echo "Applied ownership $OWNER:$GROUP and mode $MODE to $REAL_TARGET"
