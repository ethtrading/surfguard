#!/usr/bin/env bash
set -euo pipefail

SCRIPT_PATH="$(readlink -f -- "${BASH_SOURCE[0]}")"
SCRIPT_DIR="$(cd -- "$(dirname -- "$SCRIPT_PATH")" && pwd)"
SELF_SCRIPT="$SCRIPT_DIR/$(basename -- "${BASH_SOURCE[0]}")"
VENV_ACTIVATE="$SCRIPT_DIR/.venv/bin/activate"
APP="$SCRIPT_DIR/surfguard.py"
RESET_SCRIPT="$SCRIPT_DIR/reset_wireguard.sh"

if [[ ! -f "$VENV_ACTIVATE" ]]; then
  echo "Error: venv activate script not found at $VENV_ACTIVATE"
  exit 1
fi

if [[ ! -f "$APP" ]]; then
  echo "Error: app not found at $APP"
  exit 1
fi

if [[ ! -f "$RESET_SCRIPT" ]]; then
  echo "Error: reset script not found at $RESET_SCRIPT"
  exit 1
fi

# If not root, re-run this script under sudo preserving workspace paths.
if [[ ${EUID:-$(id -u)} -ne 0 ]]; then
  exec sudo --preserve-env=HOME,PATH "$SELF_SCRIPT" "$@"
fi

# shellcheck disable=SC1090
source "$VENV_ACTIVATE"
"$RESET_SCRIPT"
exec python "$APP" "$@"
