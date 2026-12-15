#!/usr/bin/env bash
set -euo pipefail

# SentinelPulse One-Liner Agent Installer (Ubuntu / Debian / Systemd Linux)
# Usage:
#   curl -fsSL https://panel.example.com/api/v1/agent/install.sh | sudo bash -s -- \
#     --api-url "https://panel.example.com" \
#     --api-key "sp_live_xxxxxxxxxxxxxxxx" \
#     --services "ssh,nginx,postgresql,docker"

API_URL=""
API_KEY=""
SERVICES="ssh,nginx,postgresql,docker,cloudflared"
WATCH_FILES="/etc/passwd,/etc/ssh/sshd_config"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --api-url)
      API_URL="$2"
      shift 2
      ;;
    --api-key)
      API_KEY="$2"
      shift 2
      ;;
    --services)
      SERVICES="$2"
      shift 2
      ;;
    --watch-files)
      WATCH_FILES="$2"
      shift 2
      ;;
    *)
      echo "[SentinelPulse] Unknown argument: $1" >&2
      exit 1
      ;;
  esac
done

if [[ $EUID -ne 0 ]]; then
  echo "[SentinelPulse] Please run this installer as root (sudo)." >&2
  exit 1
fi

if [[ -z "$API_URL" || -z "$API_KEY" ]]; then
  echo "[SentinelPulse] Both --api-url and --api-key are required." >&2
  exit 1
fi

if ! command -v python3 >/dev/null 2>&1; then
  echo "[SentinelPulse] Installing python3..."
  apt-get update -qq && apt-get install -y -qq python3
fi

INSTALL_DIR="/opt/sentinelpulse"
CONFIG_DIR="/etc/sentinelpulse"
STATE_DIR="/var/lib/sentinelpulse"

mkdir -p "$INSTALL_DIR" "$CONFIG_DIR" "$STATE_DIR"
chmod 700 "$CONFIG_DIR" "$STATE_DIR"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]:-.}")" 2>/dev/null && pwd || pwd)"
if [[ -f "$SCRIPT_DIR/sentinelpulse-agent.py" ]]; then
  cp "$SCRIPT_DIR/sentinelpulse-agent.py" "$INSTALL_DIR/sentinelpulse-agent.py"
else
  echo "[SentinelPulse] Downloading agent binary from ${API_URL%/}/api/v1/agent/script..."
  curl -fsSL "${API_URL%/}/api/v1/agent/script" -o "$INSTALL_DIR/sentinelpulse-agent.py"
fi
chmod 755 "$INSTALL_DIR/sentinelpulse-agent.py"

python3 - "$CONFIG_DIR/agent.json" "$API_URL" "$API_KEY" "$SERVICES" "$WATCH_FILES" "$STATE_DIR" <<'PY'
import json
import sys

config_path, api_url, api_key, services, watch_files, state_dir = sys.argv[1:7]
cfg = {
    "api_url": api_url.rstrip("/"),
    "api_key": api_key,
    "services": [s.strip() for s in services.split(",") if s.strip()],
    "watched_files": [f.strip() for f in watch_files.split(",") if f.strip()],
    "state_dir": state_dir,
    "verify_tls": True,
}
with open(config_path, "w", encoding="utf-8") as fh:
    json.dump(cfg, fh, indent=2)
PY
chmod 600 "$CONFIG_DIR/agent.json"

cat >/etc/systemd/system/sentinelpulse-agent.service <<'EOF'
[Unit]
Description=SentinelPulse Server Health & Security Telemetry Agent
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
User=root
Group=root
ExecStart=/usr/bin/python3 /opt/sentinelpulse/sentinelpulse-agent.py --config /etc/sentinelpulse/agent.json
Nice=10
IOSchedulingClass=best-effort
IOSchedulingPriority=7
MemoryMax=30M
CPUQuota=5%
ProtectHome=true

[Install]
WantedBy=multi-user.target
EOF

cat >/etc/systemd/system/sentinelpulse-agent.timer <<'EOF'
[Unit]
Description=Run SentinelPulse Agent every 60 seconds

[Timer]
OnBootSec=20s
OnUnitActiveSec=60s
AccuracySec=5s
Persistent=true

[Install]
WantedBy=timers.target
EOF

echo "[SentinelPulse] Initializing FIM SHA-256 baseline and sending first heartbeat..."
/usr/bin/python3 "$INSTALL_DIR/sentinelpulse-agent.py" --config "$CONFIG_DIR/agent.json" --init-baseline || true

systemctl daemon-reload
systemctl enable --now sentinelpulse-agent.timer

echo "[SentinelPulse] Agent installed and timer active (interval: 60s)."
