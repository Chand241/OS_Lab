#!/usr/bin/env bash
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "ERROR: Run setup.sh as root (sudo bash scripts/setup.sh)." >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(dirname "$SCRIPT_DIR")"
LAN_CIDR="${1:-192.168.0.0/16}"

bash "$SCRIPT_DIR/check_environment.sh"
bash "$SCRIPT_DIR/install_dependencies.sh"
bash "$SCRIPT_DIR/create_shared_directories.sh" "/srv/sharevault"
bash "$SCRIPT_DIR/setup_samba.sh"
bash "$SCRIPT_DIR/configure_firewall.sh" "$LAN_CIDR"

# Set up Python virtual environment
if [[ ! -d "$PROJECT_ROOT/.venv" ]]; then
  python3 -m venv "$PROJECT_ROOT/.venv"
fi
"$PROJECT_ROOT/.venv/bin/pip" install --upgrade pip
"$PROJECT_ROOT/.venv/bin/pip" install -r "$PROJECT_ROOT/requirements.txt"

# Initialize .env if absent
if [[ ! -f "$PROJECT_ROOT/.env" && -f "$PROJECT_ROOT/.env.example" ]]; then
  cp "$PROJECT_ROOT/.env.example" "$PROJECT_ROOT/.env"
  SECRET="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
  sed -i "s|change-this-to-a-strong-random-64-char-hex-secret|$SECRET|" "$PROJECT_ROOT/.env"
  chmod 0640 "$PROJECT_ROOT/.env"
fi

mkdir -p "$PROJECT_ROOT/database" "$PROJECT_ROOT/logs" "$PROJECT_ROOT/backups"
chown -R sharevault:sharevault "$PROJECT_ROOT/database" "$PROJECT_ROOT/logs" "$PROJECT_ROOT/backups"
chmod 0750 "$PROJECT_ROOT/database" "$PROJECT_ROOT/logs" "$PROJECT_ROOT/backups"

# Install systemd service & sudoers policy if deployed at /opt/sharevault
if [[ "$PROJECT_ROOT" == "/opt/sharevault" ]]; then
  cp "$PROJECT_ROOT/config/sharevault.service" /etc/systemd/system/sharevault.service
  cp "$PROJECT_ROOT/config/sharevault.sudoers" /etc/sudoers.d/sharevault
  chmod 0440 /etc/sudoers.d/sharevault
  visudo -cf /etc/sudoers.d/sharevault
  systemctl daemon-reload
  systemctl enable --now sharevault.service
fi

echo "=== ShareVault setup completed successfully ==="
