#!/bin/bash
# SurfGuard Linux source installer.
# Prefer the one-file package when you have it:
#   ./build-linux-deb.sh
#   sudo apt install ./dist/surfguard_*_amd64.deb
# This script is the checkout installer. It copies the program to
# /opt/surfguard, creates a virtualenv, and adds a menu entry. Re-running
# updates the program without replacing an existing private key.
set -euo pipefail

SOURCE="${BASH_SOURCE[0]}"
while [ -h "$SOURCE" ]; do
  SCRIPT_DIR="$( cd -P "$( dirname "$SOURCE" )" >/dev/null 2>&1 && pwd )"
  SOURCE="$(readlink "$SOURCE")"
  [[ $SOURCE != /* ]] && SOURCE="$SCRIPT_DIR/$SOURCE"
done
SCRIPT_DIR="$( cd -P "$( dirname "$SOURCE" )" >/dev/null 2>&1 && pwd )"
if [[ -f "$SCRIPT_DIR/surfguard.py" ]]; then
  REPO_DIR="$SCRIPT_DIR"
else
  REPO_DIR="$( cd -P "$SCRIPT_DIR/.." >/dev/null 2>&1 && pwd )"
fi

if [[ ! -f "$REPO_DIR/surfguard.py" ]]; then
  echo "Could not find surfguard.py next to this installer."
  exit 1
fi

if [[ "$(id -u)" -ne 0 ]]; then
  exec sudo --preserve-env=DEBIAN_FRONTEND "$0" "$@"
fi

TARGET_USER="${SUDO_USER:-root}"
PREFIX="${SURFGUARD_PREFIX:-/opt/surfguard}"
BIN_PATH="${SURFGUARD_BIN:-/usr/local/bin/surfguard}"

echo "SurfGuard Linux install"
echo "  From: $REPO_DIR"
echo "  Data: $PREFIX"
echo "  User: $TARGET_USER"
echo

install_packages() {
  if command -v wg-quick >/dev/null 2>&1 && python3 -c "import tkinter" >/dev/null 2>&1; then
    return 0
  fi
  if command -v apt-get >/dev/null 2>&1; then
    apt-get update
    apt-get install -y wireguard wireguard-tools python3 python3-venv python3-tk python3-pip policykit-1 || \
      apt-get install -y wireguard wireguard-tools python3 python3-venv python3-tk python3-pip pkexec
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y wireguard-tools python3 python3-pip python3-tkinter polkit
  elif command -v pacman >/dev/null 2>&1; then
    pacman -S --needed --noconfirm wireguard-tools python python-pip tk polkit
  else
    echo "Install wireguard-tools, python3, python3-tk, and pkexec, then re-run."
    return 1
  fi
}

install_packages

if ! command -v wg-quick >/dev/null 2>&1; then
  echo "wg-quick is still not on PATH. Install wireguard-tools and re-run."
  exit 1
fi
if ! python3 -c "import tkinter" >/dev/null 2>&1; then
  echo "python3 cannot import tkinter. Install python3-tk (Debian/Ubuntu) or python3-tkinter (Fedora) and re-run."
  exit 1
fi

mkdir -p "$PREFIX/confs" "$PREFIX/data" "$PREFIX/generated"
cp "$REPO_DIR/surfguard.py" "$PREFIX/surfguard.py"
cp "$REPO_DIR/requirements.txt" "$PREFIX/requirements.txt"
shopt -s nullglob
for conf in "$REPO_DIR"/confs/*.conf; do
  cp "$conf" "$PREFIX/confs/"
done
shopt -u nullglob
if [[ ! -f "$PREFIX/confs/private_key.txt" && -f "$REPO_DIR/confs/private_key.txt" ]]; then
  cp "$REPO_DIR/confs/private_key.txt" "$PREFIX/confs/private_key.txt"
fi
if [[ -f "$PREFIX/confs/private_key.txt" ]]; then
  chmod 600 "$PREFIX/confs/private_key.txt" || true
fi
if [[ ! -f "$PREFIX/data/state.json" && -f "$REPO_DIR/data/state.json" ]]; then
  cp "$REPO_DIR/data/state.json" "$PREFIX/data/state.json"
fi

# --system-site-packages so the venv can see the distro's python3-tk.
if [[ ! -x "$PREFIX/.venv/bin/python3" ]]; then
  python3 -m venv --system-site-packages "$PREFIX/.venv"
fi
"$PREFIX/.venv/bin/python3" -m pip install --upgrade pip
"$PREFIX/.venv/bin/python3" -m pip install -r "$PREFIX/requirements.txt"

sed \
  -e "s|@PREFIX@|${PREFIX}|g" \
  -e "s|@BIN@|${BIN_PATH}|g" \
  "$REPO_DIR/packaging/linux/surfguard-launch.sh" > "$BIN_PATH"
chown root:root "$BIN_PATH"
chmod 755 "$BIN_PATH"

POLKIT_DIR="/usr/share/polkit-1/actions"
if [[ -d "$POLKIT_DIR" ]]; then
  cat > "$POLKIT_DIR/com.surfguard.policy" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE policyconfig PUBLIC
 "-//freedesktop//DTD PolicyKit Policy Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/PolicyKit/1.0/policyconfig.dtd">
<policyconfig>
  <action id="com.surfguard.pkexec">
    <description>Run SurfGuard</description>
    <message>SurfGuard needs administrator permission to manage the WireGuard tunnel.</message>
    <defaults>
      <allow_any>auth_admin</allow_any>
      <allow_inactive>auth_admin</allow_inactive>
      <allow_active>auth_admin</allow_active>
    </defaults>
    <annotate key="org.freedesktop.policykit.exec.path">$BIN_PATH</annotate>
    <annotate key="org.freedesktop.policykit.exec.allow_gui">true</annotate>
  </action>
</policyconfig>
EOF
  chmod 644 "$POLKIT_DIR/com.surfguard.policy"
fi

DESKTOP_CONTENT="[Desktop Entry]
Version=1.0
Type=Application
Name=SurfGuard
Comment=WireGuard manager with automatic reconnect
Exec=$BIN_PATH
Terminal=false
Categories=Network;Security;
StartupNotify=true
"

mkdir -p /usr/share/applications
printf '%s\n' "$DESKTOP_CONTENT" > /usr/share/applications/surfguard.desktop
chmod 644 /usr/share/applications/surfguard.desktop

if [[ "$TARGET_USER" != "root" ]]; then
  TARGET_HOME="$(getent passwd "$TARGET_USER" | cut -d: -f6 || true)"
  if [[ -n "$TARGET_HOME" && -d "$TARGET_HOME" ]]; then
    USER_APPS="$TARGET_HOME/.local/share/applications"
    mkdir -p "$USER_APPS"
    printf '%s\n' "$DESKTOP_CONTENT" > "$USER_APPS/surfguard.desktop"
    chown -R "$TARGET_USER":"$TARGET_USER" "$USER_APPS/surfguard.desktop" || true
  fi
fi

echo
echo "Installed."
echo "  Launch SurfGuard from the application menu, or run: $BIN_PATH"
echo "  You will be asked for your password so WireGuard can create the tunnel."
echo "  From a terminal, 'sudo $BIN_PATH' also works."
echo "  A location you leave connected is restored the next time the app opens."
