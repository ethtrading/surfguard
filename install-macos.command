#!/bin/bash
# SurfGuard macOS installer.
# Double-click this file in Finder, or run it from Terminal.
# It installs a double-clickable SurfGuard.app and a Terminal fallback.
set -euo pipefail

export PATH="/opt/homebrew/bin:/opt/homebrew/sbin:/usr/local/bin:/usr/local/sbin:${PATH:-/usr/bin:/bin}"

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

CONSOLE_USER="$(stat -f '%Su' /dev/console 2>/dev/null || echo "$USER")"
USER_HOME="$HOME"
if [[ -z "${USER_HOME:-}" || ! -d "$USER_HOME" ]]; then
  USER_HOME="$(dscl . -read "/Users/$CONSOLE_USER" NFSHomeDirectory 2>/dev/null | awk '{print $2}')"
fi

PREFIX="${SURFGUARD_PREFIX:-$USER_HOME/Library/Application Support/SurfGuard}"
if [[ -n "${SURFGUARD_APP_DEST:-}" ]]; then
  APP_DEST="$SURFGUARD_APP_DEST"
elif [[ -w /Applications ]]; then
  APP_DEST="/Applications"
else
  APP_DEST="$USER_HOME/Applications"
fi
mkdir -p "$APP_DEST"

echo "SurfGuard macOS install"
echo "  From: $REPO_DIR"
echo "  Data: $PREFIX"
echo "  App:  $APP_DEST/SurfGuard.app"
echo

pick_python() {
  local candidate fallback=""
  # Prefer 3.10+ (what the app is written for). Fall back to any Python that
  # has tkinter, which the system Command Line Tools Python does.
  for candidate in \
    python3.13 python3.12 python3.11 python3.10 \
    /opt/homebrew/bin/python3.13 /opt/homebrew/bin/python3.12 /opt/homebrew/bin/python3.11 /opt/homebrew/bin/python3 \
    /usr/local/bin/python3 python3 /usr/bin/python3
  do
    if ! "$candidate" -c "import tkinter" >/dev/null 2>&1; then
      continue
    fi
    if "$candidate" -c "import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)"; then
      command -v "$candidate" 2>/dev/null || echo "$candidate"
      return 0
    fi
    if [[ -z "$fallback" ]]; then
      fallback="$candidate"
    fi
  done
  if [[ -n "$fallback" ]]; then
    command -v "$fallback" 2>/dev/null || echo "$fallback"
    return 0
  fi
  return 1
}

if ! PYTHON="$(pick_python)"; then
  echo "Python 3 with tkinter was not found."
  if command -v brew >/dev/null 2>&1; then
    echo "Install it with:  brew install python python-tk"
  else
    echo "Install Python 3 from https://www.python.org/downloads/ (the official installer includes tkinter)."
  fi
  exit 1
fi
echo "Using Python: $PYTHON"

if ! command -v wg-quick >/dev/null 2>&1; then
  if command -v brew >/dev/null 2>&1; then
    echo "Installing wireguard-tools..."
    brew install wireguard-tools
  else
    echo "wg-quick was not found, and Homebrew is not installed."
    echo "Install Homebrew from https://brew.sh and then run: brew install wireguard-tools"
    exit 1
  fi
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

if [[ ! -x "$PREFIX/.venv/bin/python3" ]]; then
  echo "Creating Python environment..."
  "$PYTHON" -m venv "$PREFIX/.venv"
fi
echo "Installing Python packages..."
"$PREFIX/.venv/bin/python3" -m pip install --upgrade pip
"$PREFIX/.venv/bin/python3" -m pip install -r "$PREFIX/requirements.txt"

APP="$APP_DEST/SurfGuard.app"
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
cp "$REPO_DIR/packaging/macos/Info.plist" "$APP/Contents/Info.plist"

# SELF in the app launcher is the launcher path. Placeholders are replaced
# after the copy so paths with spaces stay inside the quotes in the template.
LAUNCHER_PATH="$APP/Contents/MacOS/surfguard"
sed \
  -e "s|@PREFIX@|${PREFIX//|/\\|}|g" \
  -e "s|@SELF@|${LAUNCHER_PATH//|/\\|}|g" \
  "$REPO_DIR/packaging/macos/launcher.sh" > "$LAUNCHER_PATH"
chmod 755 "$LAUNCHER_PATH"

FALLBACK="$APP_DEST/SurfGuard Terminal.command"
sed \
  -e "s|@PREFIX@|${PREFIX//|/\\|}|g" \
  "$REPO_DIR/packaging/macos/terminal-fallback.command" > "$FALLBACK"
chmod 755 "$FALLBACK"

echo
echo "Installed."
echo "  Open:     $APP"
echo "  Fallback: $FALLBACK"
echo
echo "The first launch opens Terminal and asks for your password. SurfGuard needs it to create the WireGuard tunnel."
echo "A location you leave connected is restored the next time the app opens."
