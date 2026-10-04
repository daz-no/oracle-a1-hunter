#!/usr/bin/env bash
# One-command installer for A1 Hunter on Ubuntu/Debian.
#   ./install.sh            set up and start the hunter as a background service
#   ./install.sh uninstall  stop and remove the background service
set -euo pipefail
cd "$(dirname "$0")"
DIR="$(pwd)"
SERVICE=oci-hunter
SUDO=""; [ "$(id -u)" -eq 0 ] || SUDO="sudo"

say() { printf '\n==> %s\n' "$*"; }
die() { printf '\nERROR: %s\n' "$*" >&2; exit 1; }

if [ "${1:-}" = "uninstall" ]; then
  $SUDO systemctl disable --now "$SERVICE" 2>/dev/null || true
  $SUDO rm -f "/etc/systemd/system/$SERVICE.service"
  $SUDO systemctl daemon-reload 2>/dev/null || true
  say "Service removed. Your settings in .local/ were left untouched."
  exit 0
fi

command -v python3 >/dev/null || die "python3 is required (sudo apt-get install -y python3)."

say "Installing Python dependencies"
if ! python3 -m venv .venv 2>/dev/null; then
  $SUDO apt-get update -y && $SUDO apt-get install -y python3-venv python3-pip
  rm -rf .venv
  python3 -m venv .venv || die "Could not create a Python virtual environment."
fi
.venv/bin/pip install --quiet --upgrade pip
.venv/bin/pip install --quiet -r requirements.txt || die "pip install failed (check the internet connection)."

if [ ! -f .local/settings.ini ]; then
  say "First-time setup"
  .venv/bin/python hunter.py setup || die "Setup did not finish. Run ./install.sh again to resume."
else
  say "Checking your existing settings"
  .venv/bin/python hunter.py check || die "The check failed. Fix what it says (or run: .venv/bin/python hunter.py setup)."
fi

command -v systemctl >/dev/null || {
  say "No systemd here, so run it yourself:  nohup .venv/bin/python hunter.py run &"
  exit 0
}

say "Installing the background service"
$SUDO tee "/etc/systemd/system/$SERVICE.service" >/dev/null <<EOF
[Unit]
Description=A1 Hunter (Oracle Always Free Arm server)
After=network-online.target
Wants=network-online.target

[Service]
User=$(id -un)
WorkingDirectory=$DIR
ExecStart=$DIR/.venv/bin/python hunter.py run
# Crashes are retried; exit code 2 means "needs your attention", so it stays stopped.
Restart=on-failure
RestartSec=30
RestartPreventExitStatus=2
Nice=10

[Install]
WantedBy=multi-user.target
EOF
$SUDO systemctl daemon-reload
$SUDO systemctl enable "$SERVICE" >/dev/null
$SUDO systemctl restart "$SERVICE"

cat <<EOF

All done. The hunter now runs in the background, survives reboots, and stops by itself
once your server exists.

  Progress:   .venv/bin/python hunter.py status
  Live log:   tail -f $DIR/.local/hunter.log
  Stop it:    sudo systemctl stop $SERVICE
EOF
