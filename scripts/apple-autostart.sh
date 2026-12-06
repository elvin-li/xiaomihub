#!/bin/sh
# Idempotent LaunchAgent entrypoint for xiaomihub (container + apple_hostd).
# Exits silently when both components are already healthy; otherwise ensures
# Apple `container` and a non-loopback LAN IP are up, then starts only what
# stopped via scripts/apple-up.sh.
set -eu

PATH="/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"
export PATH
export PYTHONDONTWRITEBYTECODE=1

_SCRIPT_DIR="$(dirname "$0")"
ROOT="${XIAOMIHUB_ROOT:-$(CDPATH='' cd -- "$_SCRIPT_DIR/.." && pwd)}"
PIDFILE="$ROOT/data/local/apple-hostd.pid"
LOCK_DIR="/tmp/local.xiaomihub.autostart.lock"
NAME="xiaomihub"

acquire_lock() {
  if mkdir "$LOCK_DIR" 2>/dev/null; then
    printf '%s\n' "$$" > "$LOCK_DIR/pid"
    return 0
  fi
  if [ -f "$LOCK_DIR/pid" ]; then
    old_pid=""
    IFS= read -r old_pid < "$LOCK_DIR/pid" 2>/dev/null || old_pid=""
    case "$old_pid" in
      '' | *[!0-9]*) old_pid="" ;;
    esac
    if [ -n "$old_pid" ] && kill -0 "$old_pid" 2>/dev/null; then
      exit 0
    fi
  fi
  rm -rf "$LOCK_DIR"
  mkdir "$LOCK_DIR" 2>/dev/null || exit 0
  printf '%s\n' "$$" > "$LOCK_DIR/pid"
}

release_lock() {
  rm -rf "$LOCK_DIR"
}

acquire_lock
trap release_lock EXIT HUP INT TERM

system_running() {
  container system status --format json 2>/dev/null | python3 -c '
import json, sys
try:
    data = json.load(sys.stdin)
    sys.exit(0 if data.get("status") == "running" else 1)
except Exception:
    sys.exit(1)
' >/dev/null 2>&1
}

container_running() {
  container inspect "$NAME" 2>/dev/null | python3 -c '
import json, sys
try:
    data = json.load(sys.stdin)
    item = data[0] if isinstance(data, list) else data
    st = item.get("status")
    state = st.get("state") if isinstance(st, dict) else st
    sys.exit(0 if state == "running" else 1)
except Exception:
    sys.exit(1)
' >/dev/null 2>&1
}

hostd_running() {
  [ ! -h "$PIDFILE" ] && [ -f "$PIDFILE" ] || return 1
  _pid=""
  IFS= read -r _pid < "$PIDFILE" 2>/dev/null || _pid=""
  case "$_pid" in
    '' | 0* | *[!0-9]*) return 1 ;;
  esac
  kill -0 "$_pid" 2>/dev/null || return 1
  _cmd="$(ps -p "$_pid" -o command= 2>/dev/null || true)"
  case "$_cmd" in
    *"apple_hostd"*) return 0 ;;
  esac
  return 1
}

wait_lan_ip() {
  _i=0
  while [ "$_i" -lt 30 ]; do
    if ifconfig 2>/dev/null | awk '/inet / && $2 != "127.0.0.1" && $2 !~ /^169\.254\./ { found = 1 } END { exit !found }'; then
      return 0
    fi
    _i=$((_i + 1))
    sleep 1
  done
  return 0
}

# Fast path: zero side effects when both components are already running.
if system_running && container_running && hostd_running; then
  exit 0
fi

# Ensure Apple `container` apiserver is ready (tolerate boot race with sibling plists).
if ! system_running; then
  container system start --disable-kernel-install >/dev/null 2>&1 || true
  _i=0
  while [ "$_i" -lt 60 ]; do
    if system_running; then
      break
    fi
    _i=$((_i + 1))
    sleep 1
  done
  if ! system_running; then
    echo "[xiaomihub-autostart] container system not running after 60s" >&2
    exit 1
  fi
fi

# Re-check after waiting for container system.
if container_running && hostd_running; then
  exit 0
fi

wait_lan_ip

if container_running && ! hostd_running; then
  echo "[xiaomihub-autostart] $(date '+%F %T') container running, starting apple-hostd"
  "$ROOT/scripts/apple-up.sh" hostd
  exit $?
fi

echo "[xiaomihub-autostart] $(date '+%F %T') starting xiaomihub (container + apple-hostd)"
"$ROOT/scripts/apple-up.sh" up
