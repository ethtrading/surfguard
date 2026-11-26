#!/bin/bash
set -euo pipefail

# Elevated and GUI launches often have a minimal PATH. Homebrew's wg-quick
# lives in /opt/homebrew/bin on Apple Silicon and /usr/local/bin on Intel.
export PATH="/opt/homebrew/bin:/opt/homebrew/sbin:/usr/local/bin:/usr/local/sbin:${PATH:-/usr/bin:/bin}"

# --- Improved Path Discovery ---
# This resolves the physical path even if the script is a symlink
SOURCE="${BASH_SOURCE[0]}"
while [ -h "$SOURCE" ]; do # resolve $SOURCE until the file is no longer a symlink
  SCRIPT_DIR="$( cd -P "$( dirname "$SOURCE" )" >/dev/null 2>&1 && pwd )"
  SOURCE="$(readlink "$SOURCE")"
  [[ $SOURCE != /* ]] && SOURCE="$SCRIPT_DIR/$SOURCE" 
done
SCRIPT_DIR="$( cd -P "$( dirname "$SOURCE" )" >/dev/null 2>&1 && pwd )"
# -------------------------------

SELF_SCRIPT="$SCRIPT_DIR/$(basename "$SOURCE")"
VENV_ACTIVATE="$SCRIPT_DIR/.venv/bin/activate"
APP="$SCRIPT_DIR/surfguard.py"
RESET_SCRIPT="$SCRIPT_DIR/reset_wireguard.sh"

# Validation
if [[ ! -f "$VENV_ACTIVATE" ]]; then
  echo "Error: venv activate script not found at $VENV_ACTIVATE"
  exit 1
fi

if [[ ! -f "$APP" ]]; then
  echo "Error: app not found at $APP"
  exit 1
fi

# Elevate privileges if not root
if [[ ${EUID:-$(id -u)} -ne 0 ]]; then
  # We use "$SELF_SCRIPT" to ensure sudo runs the actual file, not the link
  exec sudo --preserve-env=HOME,PATH "$SELF_SCRIPT" "$@"
fi

# shellcheck disable=SC1090
source "$VENV_ACTIVATE"

# Run reset script
if [[ -f "$RESET_SCRIPT" ]]; then
  bash "$RESET_SCRIPT"
else
  echo "Warning: Reset script not found at $RESET_SCRIPT, skipping..."
fi

# Run the app in the foreground so any startup error is visible on the
# terminal instead of being silently lost (the GUI keeps the terminal
# attached; press Ctrl+C to quit).
exec python3 "$APP" "$@"
