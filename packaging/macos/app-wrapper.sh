#!/bin/bash
# Finder launches this. It is not the Python program.
# The PyInstaller binary sits beside it as SurfGuard.bin.
set -euo pipefail

MACOS_DIR="$(cd "$(dirname "$0")" && pwd)"
export PATH="$MACOS_DIR/../Resources/wireguard:${PATH:-/usr/bin:/bin}"

if [[ "${SURFGUARD_SELFTEST:-}" != "1" && "$(id -u)" -ne 0 ]]; then
  /usr/bin/osascript - "$MACOS_DIR/SurfGuard" <<'APPLESCRIPT'
on run argv
  set launcher to item 1 of argv
  tell application "Terminal"
    activate
    do script "sudo --preserve-env=HOME,PATH " & quoted form of launcher
  end tell
end run
APPLESCRIPT
  exit 0
fi

if [[ "$(id -u)" -eq 0 ]]; then
  CONSOLE_USER="$(stat -f '%Su' /dev/console)"
  USER_HOME="$(dscl . -read "/Users/$CONSOLE_USER" NFSHomeDirectory | awk '{print $2}')"
  export HOME="$USER_HOME"
  if [[ -z "${SURFGUARD_HOME:-}" ]]; then
    export SURFGUARD_HOME="$USER_HOME/Library/Application Support/SurfGuard"
  fi
fi

exec "$MACOS_DIR/SurfGuard.bin"
