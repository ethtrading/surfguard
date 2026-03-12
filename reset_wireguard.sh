#!/usr/bin/env bash
set -euo pipefail

SCRIPT_PATH="$(readlink -f -- "${BASH_SOURCE[0]}")"
SCRIPT_DIR="$(cd -- "$(dirname -- "$SCRIPT_PATH")" && pwd)"
GEN_DIR="$SCRIPT_DIR/generated"

if [[ ${EUID:-$(id -u)} -ne 0 ]]; then
  exec sudo --preserve-env=HOME,PATH "$SCRIPT_PATH" "$@"
fi

mapfile -t ifaces < <(wg show interfaces 2>/dev/null | tr ' ' '\n' | sed '/^$/d')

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

  ip link delete dev "$iface" || true
 done

echo "Remaining interfaces:"
wg show interfaces || true
