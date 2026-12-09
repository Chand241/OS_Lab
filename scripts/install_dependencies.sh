#!/usr/bin/env bash
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "ERROR: Run install_dependencies.sh as root (sudo)." >&2
  exit 1
fi

export DEBIAN_FRONTEND=noninteractive
apt-get update -y
apt-get install -y --no-install-recommends \
  python3 \
  python3-venv \
  python3-pip \
  samba \
  samba-common-bin \
  cifs-utils \
  ufw \
  quota \
  acl \
  sqlite3

echo "All system dependencies installed successfully."
