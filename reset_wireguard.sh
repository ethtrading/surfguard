#!/usr/bin/env bash
set -euo pipefail

# Portable symlink-safe path resolution (works on Linux and macOS).
# Avoid `readlink -f`, which is unavailable on older macOS releases.
SOURCE="${BASH_SOURCE[0]}"
while [ -h "$SOURCE" ]; do
  SCRIPT_DIR="$( cd -P "$( dirname "$SOURCE" )" >/dev/null 2>&1 && pwd )"
  SOURCE="$(readlink "$SOURCE")"
  [[ $SOURCE != /* ]] && SOURCE="$SCRIPT_DIR/$SOURCE"
done
SCRIPT_DIR="$( cd -P "$( dirname "$SOURCE" )" >/dev/null 2>&1 && pwd )"
SCRIPT_PATH="$SCRIPT_DIR/$(basename "$SOURCE")"
GEN_DIR="$SCRIPT_DIR/generated"

OS_NAME="$(uname -s)"

if [[ ${EUID:-$(id -u)} -ne 0 ]]; then
  exec sudo --preserve-env=HOME,PATH "$SCRIPT_PATH" "$@"
fi

# Bash 3.2 (stock macOS /bin/bash) has no `mapfile`, so populate the array
# with a plain word-split loop over `wg show interfaces` instead.
ifaces=()
for _iface in $(wg show interfaces 2>/dev/null || true); do
  if [ -n "$_iface" ]; then
    ifaces+=("$_iface")
  fi
done

if [[ ${#ifaces[@]} -eq 0 ]]; then
  echo "No WireGuard interfaces are active."
  exit 0
fi

for iface in "${ifaces[@]}"; do
  echo "Resetting $iface"
  conf="$GEN_DIR/$iface.conf"
  if [[ -f "$conf" ]]; then
    if wg-quick down "$conf"; then
      continue
    fi
  fi

  if wg-quick down "$iface"; then
    continue
  fi

  # `ip link delete` is Linux-only; macOS manages utunN devices automatically.
  if [[ "$OS_NAME" == "Linux" ]]; then
    ip link delete dev "$iface" || true
  fi
 done

echo "Remaining interfaces:"
wg show interfaces || true
