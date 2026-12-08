#!/bin/sh
# Alias: identity UI is sidecar /identity on :18088 (no separate panel).
set -eu
ROOT="$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)"
# shellcheck source=lib.sh
. "$ROOT/scripts/lib.sh"
cd "$ROOT"

PORT="$(xh_luci_port)"
URL="http://127.0.0.1:$PORT/identity"

usage() {
  echo "usage: $0 start|stop"
}

argless() {  # $1 = subcommand name, rest = args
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

if [ $# -eq 0 ]; then
  sub=start
else
  sub="$1"
  shift
fi

case "$sub" in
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
    if ! command -v docker >/dev/null 2>&1; then
      echo "docker: not installed — nothing to stop (identity panel cannot be running)"
      exit 0
    fi
    docker compose stop sidecar 2>/dev/null || true
    echo "stopped"
    ;;
  *)
    echo "unknown subcommand '$sub'" >&2
    usage >&2
    exit 2
    ;;
esac
