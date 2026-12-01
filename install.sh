#!/usr/bin/env bash
# Guided setup and systemd installation for Ubuntu and Debian.
set -euo pipefail
umask 077

usage() {
  cat <<'EOF'
Usage: ./install.sh [--check-only | uninstall]
  Install or update A1 Hunter and start its systemd service.
  --check-only   Install dependencies, configure the hunter, and check OCI.
  uninstall      Remove the systemd service and keep the local settings.
EOF
}

say() { printf '\n==> %s\n' "$*"; }
die() { printf '\nError: %s\n' "$*" >&2; exit 1; }

if (( $# > 1 )); then
  usage >&2
  exit 2
fi
mode="${1:-install}"
case "$mode" in
  -h|--help) usage; exit 0 ;;
  install|--check-only|uninstall) ;;
  *) usage >&2; exit 2 ;;
esac

cd -P -- "$(dirname -- "${BASH_SOURCE[0]}")"
checkout="$PWD"
[[ "$checkout" != *$'\n'* && "$checkout" != *$'\r'* ]] || die "Use a checkout path without line breaks."

service="oci-hunter.service"
unit="/etc/systemd/system/$service"
sudo_cmd=()
if (( EUID != 0 )); then
  sudo_cmd=(sudo)
elif [[ -n "${SUDO_USER:-}" ]]; then
  die "Run ./install.sh as your normal user. It uses sudo for system changes."
fi

has_systemd() {
  command -v systemctl >/dev/null && systemctl show --property=Version --value >/dev/null 2>&1
}

check_unit_owner() {
  if [[ -e "$unit" ]] &&
    ! grep -Fqx -- "# A1 Hunter checkout: $checkout" "$unit" &&
    ! grep -Fqx -- "WorkingDirectory=$checkout" "$unit"; then
    die "$unit belongs to another checkout. Run uninstall from that checkout before installing here."
  fi
}

if [[ "$mode" == uninstall ]]; then
  check_unit_owner
  if [[ ! -e "$unit" ]]; then
    say "There is no A1 Hunter service installed from this checkout."
    exit 0
  fi
  command -v systemctl >/dev/null || die "systemctl is required to remove a previously installed service."
  if has_systemd; then
    "${sudo_cmd[@]}" systemctl disable --now "$service"
  else
    "${sudo_cmd[@]}" systemctl disable "$service"
  fi
  "${sudo_cmd[@]}" rm -- "$unit"
  if has_systemd; then
    "${sudo_cmd[@]}" systemctl daemon-reload
  fi
  say "Service removed. Your settings and keys are in .local/."
  exit 0
fi

if [[ "$mode" == install ]]; then
  check_unit_owner
fi
command -v python3 >/dev/null || die "Install Python with sudo apt-get install python3 python3-venv, then rerun."
python3 -c 'import sys; sys.exit(sys.version_info < (3, 10))' || die "Python 3.10 or newer is required."

say "Installing Python dependencies"
[[ ! -d .venv/Scripts ]] || die "This checkout has a Windows virtual environment. Use a separate Linux checkout."
if [[ ! -x .venv/bin/python ]] || ! .venv/bin/python -m pip --version >/dev/null 2>&1; then
  if ! python3 -m venv .venv; then
    command -v apt-get >/dev/null || die "Install your distribution's Python venv package and rerun."
    say "Installing the Ubuntu/Debian venv package"
    "${sudo_cmd[@]}" apt-get update
    "${sudo_cmd[@]}" apt-get install -y python3-venv
    python3 -m venv .venv || die "Could not create the virtual environment in this checkout."
  fi
fi
python="$checkout/.venv/bin/python"
"$python" -m pip install --disable-pip-version-check --quiet -r requirements.txt ||
  die "Could not install Python dependencies. Check network access to your package index."

if [[ -f .local/settings.ini ]]; then
  say "Checking your existing settings"
  "$python" hunter.py check || die "Resolve the preflight error, then rerun. To change settings, run .venv/bin/python hunter.py setup."
else
  say "First-time setup"
  "$python" hunter.py setup || die "Setup did not finish. Resolve the reported issue and rerun to resume."
fi

if [[ "$mode" == --check-only ]]; then
  say "Preflight passed. Run ./install.sh when you are ready to start the service."
  exit 0
fi

if ! has_systemd; then
  say "Start the hunter in this checkout with .venv/bin/python hunter.py run"
  exit 0
fi

# systemd expands specifiers even inside quoted arguments.
unit_path() {
  local value="$1"
  value="${value//\\/\\\\}"
  value="${value//\"/\\\"}"
  printf '%s' "${value//%/%%}"
}

say "Installing the background service"
staging="$(mktemp -d)"
trap 'rm -f -- "$staging/$service"; rmdir -- "$staging"' EXIT
cat > "$staging/$service" <<EOF
# A1 Hunter checkout: $checkout
[Unit]
Description=A1 Hunter (Oracle Always Free Arm server)
After=network-online.target
Wants=network-online.target

[Service]
Type=exec
User=$(id -un)
ExecStart=:"$(unit_path "$python")" "$(unit_path "$checkout/hunter.py")" run
UMask=0077
Restart=on-failure
RestartSec=30
RestartPreventExitStatus=2

[Install]
WantedBy=multi-user.target
EOF

if command -v systemd-analyze >/dev/null; then
  systemd-analyze verify "$staging/$service"
fi
"${sudo_cmd[@]}" install -m 0644 -- "$staging/$service" "$unit.new"
"${sudo_cmd[@]}" mv -T -- "$unit.new" "$unit"
"${sudo_cmd[@]}" systemctl daemon-reload
"${sudo_cmd[@]}" systemctl enable "$service"
"${sudo_cmd[@]}" systemctl restart "$service"

cat <<'EOF'

The service has started. Use these commands in this checkout to see progress.

  .venv/bin/python hunter.py status
  sudo journalctl -u oci-hunter -f
  sudo systemctl stop oci-hunter
EOF
