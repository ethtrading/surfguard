#!/bin/bash
# Build a single SurfGuard.pkg for macOS.
# The package contains the app, Python, Tcl/Tk, and WireGuard's userspace
# tools. Installing it does not need this repo, Homebrew, or pip.
set -euo pipefail

export PATH="/opt/homebrew/bin:/usr/local/bin:${PATH:-/usr/bin:/bin}"

SOURCE="${BASH_SOURCE[0]}"
while [ -h "$SOURCE" ]; do
  SCRIPT_DIR="$( cd -P "$( dirname "$SOURCE" )" >/dev/null 2>&1 && pwd )"
  SOURCE="$(readlink "$SOURCE")"
  [[ $SOURCE != /* ]] && SOURCE="$SCRIPT_DIR/$SOURCE"
done
ROOT="$( cd -P "$( dirname "$SOURCE" )" >/dev/null 2>&1 && pwd )"
cd "$ROOT"

PYTHON="${PYTHON:-$ROOT/.venv/bin/python}"
PYINSTALLER="${PYINSTALLER:-$ROOT/.venv/bin/pyinstaller}"
if [[ ! -x "$PYINSTALLER" ]]; then
  echo "PyInstaller is not in $PYINSTALLER"
  echo "From the repo: python3 -m venv .venv && .venv/bin/pip install -r requirements.txt pyinstaller"
  exit 1
fi

WG="$(command -v wg || true)"
WG_QUICK="$(command -v wg-quick || true)"
WG_GO="$(command -v wireguard-go || true)"
for tool in "$WG" "$WG_QUICK" "$WG_GO"; do
  if [[ -z "$tool" || ! -e "$tool" ]]; then
    echo "wg, wg-quick, and wireguard-go must be on PATH to build the package."
    echo "On this Mac they come from: brew install wireguard-tools wireguard-go"
    exit 1
  fi
done

ICON="$ROOT/packaging/macos/SurfGuard.icns"
if [[ ! -f "$ICON" ]]; then
  echo "Missing app icon: $ICON"
  exit 1
fi

echo "Building SurfGuard.app..."
rm -rf build dist/SurfGuard.app dist/SurfGuard
# --specpath keeps PyInstaller from overwriting the tracked surfguard.spec.
# On a case-insensitive disk, --name SurfGuard would write that same file.
"$PYINSTALLER" --noconfirm --windowed --onedir --name SurfGuard \
  --osx-bundle-identifier com.surfguard.app \
  --icon "$ICON" \
  --specpath "$ROOT/build" \
  surfguard.py

APP="dist/SurfGuard.app"
MACOS="$APP/Contents/MacOS"
RES="$APP/Contents/Resources"

# The PyInstaller bootloader stays in this folder. A short shell wrapper is
# what Finder launches: it asks for an administrator password, then starts
# the real binary. wg-quick looks beside itself for wireguard-go.
mv "$MACOS/SurfGuard" "$MACOS/SurfGuard.bin"
cp "$ROOT/packaging/macos/app-wrapper.sh" "$MACOS/SurfGuard"
chmod 755 "$MACOS/SurfGuard" "$MACOS/SurfGuard.bin"

realpath_of() {
  python3 -c 'import os,sys; print(os.path.realpath(sys.argv[1]))' "$1"
}

mkdir -p "$RES/wireguard" "$RES/confs"
cp "$(realpath_of "$WG")" "$RES/wireguard/wg"
cp "$(realpath_of "$WG_QUICK")" "$RES/wireguard/wg-quick"
cp "$(realpath_of "$WG_GO")" "$RES/wireguard/wireguard-go"
chmod 755 "$RES/wireguard/wg" "$RES/wireguard/wg-quick" "$RES/wireguard/wireguard-go"

# Factory configs. An existing install keeps its own copies.
shopt -s nullglob
for conf in "$ROOT"/confs/*.conf; do
  cp "$conf" "$RES/confs/"
done
shopt -u nullglob
if [[ -f "$ROOT/confs/private_key.txt" ]]; then
  cp "$ROOT/confs/private_key.txt" "$RES/confs/private_key.txt"
  chmod 600 "$RES/confs/private_key.txt"
fi

# License notices for the bundled WireGuard tools (GPL-2.0 and MIT).
WG_CELLAR="$(dirname "$(dirname "$(realpath_of "$WG")")")"
GO_BIN="$(realpath_of "$WG_GO")"
GO_PREFIX="$(dirname "$(dirname "$GO_BIN")")"
mkdir -p "$RES/licenses"
[[ -f "$WG_CELLAR/COPYING" ]] && cp "$WG_CELLAR/COPYING" "$RES/licenses/wireguard-tools-COPYING"
[[ -f "$GO_PREFIX/LICENSE" ]] && cp "$GO_PREFIX/LICENSE" "$RES/licenses/wireguard-go-LICENSE"

echo "Checking the bundled app starts..."
SELFTEST_HOME="$(mktemp -d)"
SELFTEST_FILE="$SELFTEST_HOME/result.txt"
SURFGUARD_SELFTEST=1 SURFGUARD_HOME="$SELFTEST_HOME" SURFGUARD_SELFTEST_FILE="$SELFTEST_FILE" \
  "$MACOS/SurfGuard"
if [[ ! -f "$SELFTEST_FILE" ]] || ! grep -q '^ok ' "$SELFTEST_FILE"; then
  echo "Bundled app failed the startup check."
  [[ -f "$SELFTEST_FILE" ]] && cat "$SELFTEST_FILE"
  rm -rf "$SELFTEST_HOME"
  exit 1
fi
cat "$SELFTEST_FILE"
rm -rf "$SELFTEST_HOME"

PKG="dist/SurfGuard.pkg"
rm -f "$PKG"
STAGE="$(mktemp -d)"
# Drop AppleDouble files so the installed app is not full of "._" duplicates.
find "$APP" -name '._*' -delete
find "$APP" -name '.DS_Store' -delete
# Only the app goes into the installer.
COPYFILE_DISABLE=1 cp -R "$APP" "$STAGE/SurfGuard.app"
COPYFILE_DISABLE=1 pkgbuild \
  --root "$STAGE" \
  --install-location /Applications \
  --identifier com.surfguard.app \
  --version 2.0.0 \
  "$PKG"
rm -rf "$STAGE"

echo
echo "Built $ROOT/$PKG"
echo "Double-click that file to install. It does not need the repo, Homebrew, or pip."
echo "The package includes your confs and private key from this build. Do not share it."
