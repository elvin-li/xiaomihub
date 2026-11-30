#!/bin/sh
# Vendor miio_client + helper_client sidecar (compose profile cloud_ot).
# Not host-network. Does not bind :18883. Does not docker pull.
set -eu
ROOT="$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)"
# shellcheck source=lib.sh
. "$ROOT/scripts/lib.sh"
cd "$ROOT"

CLIENT="$ROOT/.tools/miio/miio_client"
LOADER="$ROOT/.tools/miio/musl/ld-musl-aarch64.so.1"
IMAGE_DEFAULT="ghcr.io/music-assistant/server:latest"
NAME=xiaomihub_cloud_ot

usage() {
  echo "usage: xh ot-cloud [start|stop|status]"
  echo "  start   vendor miio_client + helper (needs lan_plane.cloud_ot)"
  echo "  stop    stop the sidecar (idempotent)"
  echo "  status  running or not"
  echo
  echo "Bridge/NAT only — helper talks to in-container 127.0.0.1:54322."
  echo "Does not enable mosquitto_18883. Refuses production DID inside the helper."
  echo "exit codes: 0 ok; 2 gate closed / offline / usage; 3 vendor binary missing"
}

bad_usage() {
  echo "miio_cloud_ot.sh: $1" >&2
  usage >&2
  exit 2
}

argless() {
  _sub="$1"
  shift
  if [ $# -eq 0 ]; then
    return 0
  fi
  case "$1" in
    -h|--help|help) usage; exit 0 ;;
  esac
  bad_usage "unexpected argument '$1' ($_sub takes none)"
}

python_image() {
  _img="${XIAOMIHUB_PYTHON_IMAGE:-}"
  if [ -z "$_img" ] && command -v python3 >/dev/null 2>&1; then
    _img="$(xh_py local.python_image "$IMAGE_DEFAULT" 2>/dev/null || true)"
  fi
  [ -n "$_img" ] || _img="$IMAGE_DEFAULT"
  printf '%s\n' "$_img"
}

# In-container supervisor: miio_client (musl aarch64) + helper_client.
# PID 1 stays the shell so SIGTERM stops both. Never host-network.
inside() {
  mkdir -p /tmp/miio_ot
  _client="/.tools/miio/miio_client"
  _loader="/.tools/miio/musl/ld-musl-aarch64.so.1"
  _lib="/.tools/miio/musl"
  _start_miio=1
  if xh_offline; then
    echo "cloud_ot: XH_OFFLINE=1; not starting miio_client" >&2
    _start_miio=0
  elif ! xh_gate_open cloud_ot; then
    echo "cloud_ot: lan_plane.cloud_ot is closed; not starting miio_client" >&2
    _start_miio=0
  fi
  _miio_pid=""
  if [ "$_start_miio" = 1 ]; then
    if [ ! -f "$_client" ] || [ ! -f "$_loader" ]; then
      echo "cloud_ot: missing $_client (gitignored vendor binary)" >&2
      exit 3
    fi
    "$_loader" --library-path "$_lib" "$_client" -d /tmp/miio_ot/ -l 2 &
    _miio_pid=$!
  fi
  python3 -u /work/ot/helper_client.py &
  _helper_pid=$!
  term() {
    kill "$_helper_pid" ${_miio_pid:+"$_miio_pid"} 2>/dev/null || true
    wait "$_helper_pid" 2>/dev/null || true
    [ -n "$_miio_pid" ] && wait "$_miio_pid" 2>/dev/null || true
    exit 0
  }
  trap term TERM INT
  wait "$_helper_pid" || true
  term
}

if [ $# -eq 0 ]; then
  sub=status
else
  sub="$1"
  shift
fi

case "$sub" in
  -h|--help|help)
    usage
    exit 0
    ;;
  inside)
    inside
    ;;
  start)
    argless start "$@"
    if xh_offline; then
      echo "refusing: XH_OFFLINE=1 — cloud OT sidecar not started" >&2
      exit 2
    fi
    if ! command -v python3 >/dev/null 2>&1; then
      echo "miio_cloud_ot.sh: python3 not found (the cloud_ot gate needs it); nothing was started" >&2
      exit 2
    fi
    if ! xh_gate_open cloud_ot; then
      echo "refusing: lan_plane.cloud_ot is false in hub.yaml — sidecar not started" >&2
      echo "  to start: set lan_plane.enabled: true and lan_plane.cloud_ot: true, then xh ot-cloud start" >&2
      exit 2
    fi
    if [ ! -f "$CLIENT" ]; then
      echo "miio_cloud_ot.sh: missing $CLIENT (gitignored vendor binary)" >&2
      echo "  place miio_client + musl loader under $ROOT/.tools/miio/; nothing was started" >&2
      exit 3
    fi
    if [ ! -f "$LOADER" ]; then
      echo "miio_cloud_ot.sh: missing $LOADER" >&2
      exit 3
    fi
    if ! command -v docker >/dev/null 2>&1; then
      echo "docker: not installed — cannot start cloud OT sidecar" >&2
      exit 2
    fi
    IMAGE="$(python_image)"
    if ! docker image inspect "$IMAGE" >/dev/null 2>&1; then
      echo "miio_cloud_ot.sh: image $IMAGE is not local; refusing to pull" >&2
      exit 2
    fi
    docker rm -f "$NAME" >/dev/null 2>&1 || true
    # leftover docker-run name would collide with compose container_name.
    # --pull never + inspect: never docker pull. Bridge/NAT, not host.
    XIAOMIHUB_PYTHON_IMAGE="$IMAGE" \
      docker compose -f "$ROOT/docker-compose.yml" --project-directory "$ROOT" \
        --profile cloud_ot up -d --pull never cloud_ot
    echo "started $NAME (bridge; helper on in-container 127.0.0.1:54322)"
    echo "logs: docker logs -f $NAME"
    ;;
  stop)
    argless stop "$@"
    if ! command -v docker >/dev/null 2>&1; then
      echo "docker: not installed — nothing to stop (cloud OT cannot be running)"
      exit 0
    fi
    docker rm -f "$NAME" >/dev/null 2>&1 || true
    docker compose -f "$ROOT/docker-compose.yml" --project-directory "$ROOT" \
      --profile cloud_ot stop cloud_ot >/dev/null 2>&1 || true
    docker compose -f "$ROOT/docker-compose.yml" --project-directory "$ROOT" \
      --profile cloud_ot rm -f cloud_ot >/dev/null 2>&1 || true
    echo "stopped"
    ;;
  status)
    argless status "$@"
    if ! command -v docker >/dev/null 2>&1; then
      echo "cloud_ot: docker not installed"
      exit 0
    fi
    if docker inspect -f '{{.State.Status}}' "$NAME" >/dev/null 2>&1; then
      echo "cloud_ot: $(docker inspect -f '{{.State.Status}}' "$NAME")"
    else
      echo "cloud_ot: absent"
    fi
    ;;
  *)
    echo "xh ot-cloud: unknown subcommand '$sub'" >&2
    usage >&2
    exit 2
    ;;
esac
