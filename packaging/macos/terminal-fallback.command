#!/bin/bash
# Double-click fallback when the .app cannot show a window.
# @PREFIX@ is replaced by install-macos.command.
set -euo pipefail
export PATH="/opt/homebrew/bin:/opt/homebrew/sbin:/usr/local/bin:/usr/local/sbin:${PATH:-/usr/bin:/bin}"
PREFIX='@PREFIX@'
cd "$PREFIX"
if [[ "$(id -u)" -ne 0 ]]; then
  exec sudo --preserve-env=HOME,PATH "$0" "$@"
fi
exec "$PREFIX/.venv/bin/python3" "$PREFIX/surfguard.py" "$@"
