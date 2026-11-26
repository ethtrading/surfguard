#!/bin/bash
# Installed as /usr/local/bin/surfguard.
# The installer substitutes the install directory and this script's path.
set -euo pipefail
if [[ "$(id -u)" -ne 0 ]]; then
  exec pkexec env \
    DISPLAY="${DISPLAY:-}" \
    WAYLAND_DISPLAY="${WAYLAND_DISPLAY:-}" \
    XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-}" \
    XAUTHORITY="${XAUTHORITY:-}" \
    DBUS_SESSION_BUS_ADDRESS="${DBUS_SESSION_BUS_ADDRESS:-}" \
    "@BIN@"
fi
if [[ -n "${PKEXEC_UID:-}" ]]; then
  HOME_DIR="$(getent passwd "$PKEXEC_UID" | cut -d: -f6 || true)"
  if [[ -n "$HOME_DIR" ]]; then
    export HOME="$HOME_DIR"
  fi
fi
cd '@PREFIX@'
exec '@PREFIX@/.venv/bin/python3' '@PREFIX@/surfguard.py'
