#!/bin/sh
# Alias: identity UI is sidecar /identity on :18088 (no separate panel).
set -eu
ROOT="$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)"
# shellcheck source=lib.sh
. "$ROOT/scripts/lib.sh"
cd "$ROOT"

# Resolve the shim port without requiring python3: a missing interpreter or a
# broken hub.yaml falls back to the default instead of aborting under set -e.
if command -v python3 >/dev/null 2>&1; then
  PORT="$(xh_py local.luci_port 18088 2>/dev/null || echo 18088)"
else
  PORT=18088
fi
# The identity UI is loopback-only. A malformed port from hub.yaml could
# smuggle another host into the URL (userinfo trick, e.g. "1@evil.com"), so
# anything that is not a port falls back to the default. The URL is built here
# from 127.0.0.1 + the sanitized port — never read from hub.yaml
# (local.identity) — so a poisoned config cannot point the panel off loopback.
PORT="$(xh_port "$PORT" 18088 || true)"
URL="http://127.0.0.1:$PORT/identity"

usage() {
  echo "usage: $0 start|stop"
}

# Neither subcommand takes an argument, and only $1 was ever read, so a word
# after it was dropped and the subcommand ran anyway: `identity-panel.sh stop
# --help` issued `docker compose stop luci_shim`, printed "stopped" and exited
# 0 — the panel went down and the operator was answered as if they had asked
# for help. scripts/xh refuses a second word before it dispatches here, but
# that guard cannot see a direct call, and this is one of the operator-facing
# scripts the README documents by path.
#
# Same shape and same exit 2 as `argless` in scripts/lan.sh and
# scripts/luci-shim.sh, and still plain shell so help answers without
# python3 or docker.
#
# The count, not `${1:-}`, for the reason scripts/luci-shim.sh spells out: a
# blank word read as an absent argument had `scripts/identity-panel.sh start ""`
# start the shim, while `xh identity start ""` is a usage error one layer up.
argless() {  # $1 = subcommand name, rest = the args it was handed
  _sub="$1"
  shift
  if [ $# -eq 0 ]; then
    return 0
  fi
  case "$1" in
    -h|--help|help) usage; exit 0 ;;
  esac
  echo "$0: unexpected argument '$1' ($_sub takes none)" >&2
  usage >&2
  exit 2
}

# The count again, for the subcommand slot itself, for the reason
# scripts/luci-shim.sh spells out: `${1:-start}` reads a blank word as no word,
# so `scripts/identity-panel.sh ""` composed the panel up — the same work
# `start ""` is refused for one line below — and `xh identity ""` rewrote the
# blank word into `start` on the way here. An absent subcommand still means
# start.
if [ $# -eq 0 ]; then
  sub=start
else
  sub="$1"
  shift
fi

case "$sub" in
  # Help is plain shell: usage on stdout, exit 0, even without python3/docker.
  -h|--help|help) usage; exit 0 ;;
  start)
    argless start "$@"
    if ! command -v docker >/dev/null 2>&1; then
      echo "docker: not installed — cannot start the identity panel (luci shim)" >&2
      exit 127
    fi
    if ! docker compose up -d sidecar; then
      echo "docker compose failed (daemon not running?) — identity panel not started" >&2
      exit 1
    fi
    echo "identity  $URL"
    echo "填写身份 + 重置 Mesh（密钥不回显）"
    ;;
  stop)
    argless stop "$@"
    # Without docker there is nothing to stop; keep it a clean no-op instead of
    # tripping over "docker: command not found" under set -e.
    if ! command -v docker >/dev/null 2>&1; then
      echo "docker: not installed — nothing to stop (identity panel cannot be running)"
      exit 0
    fi
    # Tolerate an already-gone container or a down daemon: stop is idempotent.
    docker compose stop sidecar 2>/dev/null || true
    echo "stopped"
    ;;
  *)
    echo "unknown subcommand '$sub'" >&2
    usage >&2
    exit 2
    ;;
esac
