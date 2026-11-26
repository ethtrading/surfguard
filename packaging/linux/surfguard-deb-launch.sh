#!/bin/bash
# Installed as /usr/bin/surfguard.
# The desktop entry and a normal terminal launch both come through here.
# WireGuard needs root, so this asks with polkit and then starts the app
# with the launching user's files, not root's.
set -euo pipefail

APP=/usr/lib/surfguard/surfguard

load_session_env() {
  local file="$1" key value
  [[ -f "$file" ]] || return 0
  while IFS='=' read -r key value; do
    case "$key" in
      DISPLAY|WAYLAND_DISPLAY|XDG_RUNTIME_DIR|XAUTHORITY|DBUS_SESSION_BUS_ADDRESS)
        printf -v "$key" '%s' "$value"
        export "$key"
        ;;
    esac
  done < "$file"
  rm -f "$file"
}

if [[ "${SURFGUARD_SELFTEST:-}" != "1" && "$(id -u)" -ne 0 ]]; then
  uid="$(id -u)"
  runtime_dir="${XDG_RUNTIME_DIR:-/run/user/$uid}"
  if [[ -d "$runtime_dir" && -w "$runtime_dir" ]]; then
    env_file="$runtime_dir/surfguard-session.env"
    umask 077
    cat > "$env_file" <<EOF
DISPLAY=${DISPLAY:-}
WAYLAND_DISPLAY=${WAYLAND_DISPLAY:-}
XDG_RUNTIME_DIR=${runtime_dir}
XAUTHORITY=${XAUTHORITY:-}
DBUS_SESSION_BUS_ADDRESS=${DBUS_SESSION_BUS_ADDRESS:-}
EOF
  fi
  if ! command -v pkexec >/dev/null 2>&1; then
    echo "SurfGuard needs pkexec to ask for an administrator password." >&2
    echo "Install it with: sudo apt install pkexec" >&2
    exit 1
  fi
  exec pkexec "$0" "$@"
fi

if [[ "$(id -u)" -eq 0 ]]; then
  target_uid="${PKEXEC_UID:-${SUDO_UID:-}}"
  if [[ -n "$target_uid" && "$target_uid" != "0" ]]; then
    user_home="$(getent passwd "$target_uid" | cut -d: -f6 || true)"
    if [[ -n "$user_home" ]]; then
      export HOME="$user_home"
      if [[ -z "${SURFGUARD_HOME:-}" ]]; then
        export SURFGUARD_HOME="$user_home/.local/share/surfguard"
      fi
    fi
    load_session_env "/run/user/${target_uid}/surfguard-session.env"
  fi
fi

export PATH="/usr/lib/surfguard/wireguard:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin${PATH:+:$PATH}"
exec "$APP" "$@"
