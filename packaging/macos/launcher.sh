#!/bin/bash
# Installed as SurfGuard.app/Contents/MacOS/surfguard.
# The installer substitutes the support directory and this script's path.
set -euo pipefail
export PATH="/opt/homebrew/bin:/opt/homebrew/sbin:/usr/local/bin:/usr/local/sbin:${PATH:-/usr/bin:/bin}"
PREFIX='@PREFIX@'
SELF='@SELF@'
if [[ "$(id -u)" -ne 0 ]]; then
  # Ask for the password in Terminal and start the GUI from that session.
  # A root process started with `do shell script ... with administrator
  # privileges` often cannot open a Tk window on current macOS.
  /usr/bin/osascript - "$SELF" <<'APPLESCRIPT'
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
CONSOLE_USER="$(stat -f '%Su' /dev/console)"
USER_HOME="$(dscl . -read "/Users/$CONSOLE_USER" NFSHomeDirectory | awk '{print $2}')"
export HOME="$USER_HOME"
cd "$PREFIX"
exec "$PREFIX/.venv/bin/python3" "$PREFIX/surfguard.py"
