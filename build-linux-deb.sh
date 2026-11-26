#!/bin/bash
# Build a single surfguard .deb for Linux.
# The package contains the app, its location configs, and wg/wg-quick.
# Installing it with apt also installs WireGuard and the password prompt.
# It does not need this repo or pip on the machine you install it on.
set -euo pipefail

SOURCE="${BASH_SOURCE[0]}"
while [ -h "$SOURCE" ]; do
  SCRIPT_DIR="$( cd -P "$( dirname "$SOURCE" )" >/dev/null 2>&1 && pwd )"
  SOURCE="$(readlink "$SOURCE")"
  [[ $SOURCE != /* ]] && SOURCE="$SCRIPT_DIR/$SOURCE"
done
ROOT="$( cd -P "$( dirname "$SOURCE" )" >/dev/null 2>&1 && pwd )"
cd "$ROOT"

VERSION="${SURFGUARD_VERSION:-2.0.0}"
ARCH="${SURFGUARD_ARCH:-amd64}"
PKG_NAME="surfguard_${VERSION}_${ARCH}.deb"

pick_python() {
  local candidate
  for candidate in \
    /usr/bin/python3.14 /usr/bin/python3.13 /usr/bin/python3.12 \
    /usr/bin/python3.11 /usr/bin/python3.10 /usr/bin/python3 \
    ${PYTHON:-} python3
  do
    [[ -z "$candidate" ]] && continue
    if "$candidate" -c "import tkinter, sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)" >/dev/null 2>&1; then
      command -v "$candidate" 2>/dev/null || echo "$candidate"
      return 0
    fi
  done
  return 1
}

if ! PYTHON="$(pick_python)"; then
  echo "Python 3.10+ with tkinter was not found."
  echo "On Debian/Ubuntu: sudo apt install python3 python3-tk python3-venv python3-pip"
  exit 1
fi
echo "Using Python: $PYTHON"

WG="$(command -v wg || true)"
WG_QUICK="$(command -v wg-quick || true)"
if [[ -z "$WG" || -z "$WG_QUICK" ]]; then
  echo "wg and wg-quick must be on PATH to build the package."
  echo "On Debian/Ubuntu: sudo apt install wireguard"
  exit 1
fi
if ! command -v dpkg-deb >/dev/null 2>&1; then
  echo "dpkg-deb is required. Install it with: sudo apt install dpkg-dev"
  exit 1
fi

ICON_SRC="$ROOT/packaging/macos/SurfGuard-icon.png"
if [[ ! -f "$ICON_SRC" ]]; then
  echo "Missing app icon: $ICON_SRC"
  exit 1
fi

VENV="$ROOT/build/linux-venv"
if [[ ! -x "$VENV/bin/pip" ]]; then
  rm -rf "$VENV"
  echo "Creating the build environment..."
  # Debian splits ensurepip into python3.x-venv. Fall back to get-pip when
  # that package is not installed so the build still works.
  if ! "$PYTHON" -m venv --system-site-packages "$VENV" >/dev/null 2>&1; then
    rm -rf "$VENV"
    "$PYTHON" -m venv --without-pip --system-site-packages "$VENV"
    echo "Bootstrapping pip (python3-venv is not installed)..."
    curl -fsSL https://bootstrap.pypa.io/get-pip.py | "$VENV/bin/python"
  fi
fi
echo "Installing build tools..."
"$VENV/bin/python" -m pip install --upgrade pip
"$VENV/bin/python" -m pip install -r "$ROOT/requirements.txt" 'pyinstaller>=6.16'

echo "Building the SurfGuard application..."
rm -rf "$ROOT/build/pyinstaller" "$ROOT/dist/surfguard"
# --specpath keeps PyInstaller from overwriting the tracked surfguard.spec.
PYTHONNOUSERSITE=1 PYTHONDONTWRITEBYTECODE=1 \
  "$VENV/bin/pyinstaller" --noconfirm --onedir --name surfguard \
    --specpath "$ROOT/build/pyinstaller" \
    --distpath "$ROOT/dist" \
    --workpath "$ROOT/build/pyinstaller/work" \
    surfguard.py

APP_DIST="$ROOT/dist/surfguard"
if [[ ! -x "$APP_DIST/surfguard" ]]; then
  echo "PyInstaller did not produce $APP_DIST/surfguard"
  exit 1
fi

realpath_of() {
  "$PYTHON" -c 'import os,sys; print(os.path.realpath(sys.argv[1]))' "$1"
}

mkdir -p "$APP_DIST/wireguard" "$APP_DIST/confs" "$APP_DIST/licenses"
cp "$(realpath_of "$WG")" "$APP_DIST/wireguard/wg"
cp "$(realpath_of "$WG_QUICK")" "$APP_DIST/wireguard/wg-quick"
chmod 755 "$APP_DIST/wireguard/wg" "$APP_DIST/wireguard/wg-quick"
if [[ -f /usr/share/doc/wireguard-tools/copyright ]]; then
  cp /usr/share/doc/wireguard-tools/copyright "$APP_DIST/licenses/wireguard-tools-copyright"
fi

shopt -s nullglob
for conf in "$ROOT"/confs/*.conf; do
  cp "$conf" "$APP_DIST/confs/"
done
shopt -u nullglob
if [[ -f "$ROOT/confs/private_key.txt" ]]; then
  cp "$ROOT/confs/private_key.txt" "$APP_DIST/confs/private_key.txt"
  chmod 600 "$APP_DIST/confs/private_key.txt"
fi

selftest_app() {
  local bin="$1" label="$2"
  local home file
  echo "Checking ${label}..."
  home="$(mktemp -d)"
  file="$home/result.txt"
  if ! SURFGUARD_SELFTEST=1 SURFGUARD_HOME="$home" SURFGUARD_SELFTEST_FILE="$file" \
      "$bin" >"$home/stdout.txt" 2>"$home/stderr.txt"; then
    echo "${label} failed the startup check."
    cat "$home/stdout.txt" "$home/stderr.txt" 2>/dev/null || true
    rm -rf "$home"
    exit 1
  fi
  if [[ ! -f "$file" ]] || ! grep -q '^ok ' "$file" || ! grep -q '/wireguard/wg-quick' "$file"; then
    echo "${label} failed the startup check."
    cat "$file" "$home/stdout.txt" "$home/stderr.txt" 2>/dev/null || true
    rm -rf "$home"
    exit 1
  fi
  cat "$file"
  rm -rf "$home"
}

selftest_app "$APP_DIST/surfguard" "the bundled app"

STAGE="$(mktemp -d)"
ROOT_DIR="$STAGE/surfguard_${VERSION}_${ARCH}"
mkdir -p \
  "$ROOT_DIR/DEBIAN" \
  "$ROOT_DIR/usr/bin" \
  "$ROOT_DIR/usr/lib/surfguard" \
  "$ROOT_DIR/usr/share/applications" \
  "$ROOT_DIR/usr/share/polkit-1/actions" \
  "$ROOT_DIR/usr/share/doc/surfguard" \
  "$ROOT_DIR/usr/share/icons/hicolor/1024x1024/apps" \
  "$ROOT_DIR/usr/share/icons/hicolor/256x256/apps" \
  "$ROOT_DIR/usr/share/icons/hicolor/48x48/apps"

cp -a "$APP_DIST/." "$ROOT_DIR/usr/lib/surfguard/"
install -m 755 "$ROOT/packaging/linux/surfguard-deb-launch.sh" "$ROOT_DIR/usr/bin/surfguard"
install -m 644 "$ROOT/packaging/linux/surfguard.desktop" "$ROOT_DIR/usr/share/applications/surfguard.desktop"
install -m 644 "$ROOT/packaging/linux/com.surfguard.policy" "$ROOT_DIR/usr/share/polkit-1/actions/com.surfguard.policy"
install -m 644 "$ROOT/packaging/linux/copyright" "$ROOT_DIR/usr/share/doc/surfguard/copyright"
install -m 755 "$ROOT/packaging/linux/postinst" "$ROOT_DIR/DEBIAN/postinst"
install -m 755 "$ROOT/packaging/linux/postrm" "$ROOT_DIR/DEBIAN/postrm"

install_icons() {
  local src="$1" icon_python="" candidate
  install -m 644 "$src" "$ROOT_DIR/usr/share/icons/hicolor/1024x1024/apps/surfguard.png"
  for candidate in "$PYTHON" python3 /usr/bin/python3; do
    if "$candidate" -c 'from PIL import Image' >/dev/null 2>&1; then
      icon_python="$candidate"
      break
    fi
  done
  if [[ -n "$icon_python" ]]; then
    ICON_SRC="$src" ICON_ROOT="$ROOT_DIR" "$icon_python" - <<'PY'
import os
from PIL import Image
src = os.environ["ICON_SRC"]
root = os.environ["ICON_ROOT"]
image = Image.open(src)
for size in (256, 48):
    dest = os.path.join(root, f"usr/share/icons/hicolor/{size}x{size}/apps/surfguard.png")
    image.resize((size, size), Image.Resampling.LANCZOS).save(dest)
PY
  elif command -v convert >/dev/null 2>&1; then
    convert "$src" -resize 256x256 "$ROOT_DIR/usr/share/icons/hicolor/256x256/apps/surfguard.png"
    convert "$src" -resize 48x48 "$ROOT_DIR/usr/share/icons/hicolor/48x48/apps/surfguard.png"
  else
    # The directory name would be a lie, so drop the empty size slots.
    rm -rf "$ROOT_DIR/usr/share/icons/hicolor/256x256" "$ROOT_DIR/usr/share/icons/hicolor/48x48"
  fi
}
install_icons "$ICON_SRC"

INSTALLED_SIZE="$(du -sk "$ROOT_DIR/usr" | awk '{print $1}')"
cat > "$ROOT_DIR/DEBIAN/control" <<EOF
Package: surfguard
Version: ${VERSION}
Section: net
Priority: optional
Architecture: ${ARCH}
Installed-Size: ${INSTALLED_SIZE}
Depends: wireguard, iproute2, pkexec | policykit-1
Maintainer: Michael Liu <michael@Michaels-MacBook-Pro.local>
Description: WireGuard manager with automatic reconnect
 SurfGuard finds a working endpoint for each location, keeps the tunnel up,
 and reconnects when it drops. The package contains the application.
 WireGuard and the administrator password prompt are installed with it.
EOF

# Factory files are root-owned. Drop the group-write bit the checkout umask left
# behind. The private key stays mode 600.
find "$ROOT_DIR/usr" -type d -exec chmod 755 {} +
find "$ROOT_DIR/usr" -type f -exec chmod g-w {} +
chmod 755 "$ROOT_DIR/usr/bin/surfguard" "$ROOT_DIR/usr/lib/surfguard/surfguard" \
  "$ROOT_DIR/usr/lib/surfguard/wireguard/wg" "$ROOT_DIR/usr/lib/surfguard/wireguard/wg-quick"
if [[ -f "$ROOT_DIR/usr/lib/surfguard/confs/private_key.txt" ]]; then
  chmod 600 "$ROOT_DIR/usr/lib/surfguard/confs/private_key.txt"
fi

(
  cd "$ROOT_DIR"
  find usr -type f -print0 | sort -z | xargs -0 md5sum > DEBIAN/md5sums
)
chmod 644 "$ROOT_DIR/DEBIAN/control" "$ROOT_DIR/DEBIAN/md5sums"

PKG="$ROOT/dist/$PKG_NAME"
rm -f "$PKG"
dpkg-deb --root-owner-group -Zxz --build "$ROOT_DIR" "$PKG"
rm -rf "$STAGE"

EXTRACT="$(mktemp -d)"
dpkg-deb -x "$PKG" "$EXTRACT"
selftest_app "$EXTRACT/usr/lib/surfguard/surfguard" "the packaged app"
rm -rf "$EXTRACT"

bash -n "$ROOT/packaging/linux/surfguard-deb-launch.sh"

echo
echo "Built $PKG"
echo "Install it with:  sudo apt install ./dist/$PKG_NAME"
echo "That one file installs SurfGuard, WireGuard, and the password prompt."
echo "It does not need this folder or pip."
if [[ -f "$ROOT/confs/private_key.txt" ]]; then
  echo "The package includes your confs and private key from this build. Do not share it."
fi
