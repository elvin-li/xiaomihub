#!/bin/sh
# Mac-side mesh RE supervisor. Daemonizes `python3 -m lan.mac_run all`
# (one parent for tbus + WHC MQTT, the 18883 splice, mDNS, miio relay,
# prod splice, and the production heartbeat). `xh mesh up` outlives the
# caller. Explicit re-join is `python3 -m mesh.meshctl join`.
# Not OrbStack host-network docker: that netns cannot TCP to 192.168.1.202.
set -eu
ROOT="$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)"
# shellcheck source=lib.sh
. "$ROOT/scripts/lib.sh"
cd "$ROOT"

PIDFILE="$ROOT/data/local/xh-mac.pid"
LOGFILE="$ROOT/data/log/xh-mac.log"
# Pre-supervisor pidfiles. stop reaps them so an upgrade does not leave a
# stray python holding :5353 / :54321 / :18883. ota-apply is not a mac_run
# child (out of scope) but stop still reaps it the way it used to.
MESH_UP_PIDFILE="$ROOT/data/local/mesh-up.pid"
PASS_PIDFILE="$ROOT/data/local/central-pass.pid"
MDNS_PIDFILE="$ROOT/data/local/mdns-advertise.pid"
OBSERVER_PIDFILE="$ROOT/data/local/mdns-observer.pid"
MIIO_PIDFILE="$ROOT/data/local/miio-pass.pid"
SPLICE_PIDFILE="$ROOT/data/local/prod-splice.pid"
OTA_PIDFILE="$ROOT/data/local/ota-apply.pid"

usage() {
  echo "usage: xh mesh up|stop|observe"
  echo "  up       daemonize lan.mac_run all (tbus + optional WHC MQTT --no-join,"
  echo "        plus the Mac-side workers whose lan_plane gates are open)."
  echo "        Does not open 206:18883 or publish _miot-central while"
  echo "        lan_plane.mosquitto_18883 / mdns_miot_central are false."
  echo "        Pidfile data/local/xh-mac.pid, log data/log/xh-mac.log."
  echo "        A second start is refused while that pidfile is live."
  echo "        stop still reaps leftover per-worker pidfiles."
  echo "  observe  Mac-side production heartbeat (202 mdnsd lives on the router host,"
  echo "        not in OrbStack host-net). Does not advertise this box."
  echo "        lan.mac_run observe. xh up starts this too: the sidecar observer is the VM netns."
  echo "  stop  SIGTERM the supervisor (pidfile data/local/xh-mac.pid), then reap leftover"
  echo "        per-worker pidfiles; idempotent"
}

bad_usage() {
  echo "xh mesh $1: $2" >&2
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
  bad_usage "$_sub" "unexpected argument '$1'"
}

# One line of digits from the pidfile, or empty. A symlink at the path is
# not a pid we wrote — drop it rather than follow it (same reading as
# S99local-overrides stop_watch).
read_pid() {  # $1 = pidfile
  _pf="${1:?}"
  if [ -h "$_pf" ]; then
    rm -f "$_pf"
    return 0
  fi
  [ -f "$_pf" ] || return 0
  _pid=""
  IFS= read -r _pid 2>/dev/null <"$_pf" || :
  case "$_pid" in
    '' | 0* | *[!$XH_DIGITS]*) _pid="" ;;
  esac
  if [ "${#_pid}" -gt 20 ]; then
    _pid=""
  fi
  printf '%s\n' "$_pid"
}

pid_live() {  # $1 = pid
  [ -n "${1:-}" ] || return 1
  kill -0 "$1" 2>/dev/null
}

stop_pidfile() {  # $1 = pidfile
  _pid="$(read_pid "$1")"
  if [ -n "$_pid" ] && pid_live "$_pid"; then
    kill -TERM "$_pid" 2>/dev/null || true
  fi
  rm -f "$1"
}

reap_legacy() {
  stop_pidfile "$MESH_UP_PIDFILE"
  stop_pidfile "$PASS_PIDFILE"
  stop_pidfile "$MIIO_PIDFILE"
  stop_pidfile "$MDNS_PIDFILE"
  stop_pidfile "$OBSERVER_PIDFILE"
  stop_pidfile "$OTA_PIDFILE"
  stop_pidfile "$SPLICE_PIDFILE"
}

start_supervisor() {  # $1 = all|observe
  _mode="$1"
  mkdir -p "$ROOT/data/local" "$ROOT/data/log"
  old="$(read_pid "$PIDFILE")"
  if [ -n "$old" ] && pid_live "$old"; then
    echo "xh-mac: already running (pid $old); stop first to switch modes" >&2
    echo "log: $LOGFILE" >&2
    return 1
  fi
  rm -f "$PIDFILE"
  export PYTHONPATH="$ROOT/lib:$ROOT${PYTHONPATH:+:$PYTHONPATH}"
  export XIAOMIHUB_ROOT="$ROOT"
  if command -v nohup >/dev/null 2>&1; then
    nohup python3 -m lan.mac_run "$_mode" >>"$LOGFILE" 2>&1 </dev/null &
  else
    python3 -m lan.mac_run "$_mode" >>"$LOGFILE" 2>&1 </dev/null &
  fi
  _child=$!
  printf '%s\n' "$_child" >"$PIDFILE"
  # Give the child one scheduling turn, then verify that exec/import did not
  # fail immediately before reporting a successful daemon start.
  sleep 0.5
  if ! kill -0 "$_child" 2>/dev/null; then
    rm -f "$PIDFILE"
    echo "xh-mac: failed to start; see $LOGFILE" >&2
    return 1
  fi
  echo "xh-mac: pid $_child  mode $_mode"
  echo "log: $LOGFILE"
}

if [ $# -eq 0 ]; then
  sub=up
else
  sub="$1"
  shift
fi

case "$sub" in
  -h|--help|help)
    usage
    exit 0
    ;;
  up)
    argless up "$@"
    if xh_offline XH_MESH_OFFLINE; then
      echo "up refused: offline mode is pinned (XH_OFFLINE / XH_MESH_OFFLINE)" >&2
      echo "Unset XH_OFFLINE / XH_MESH_OFFLINE to allow this process on the wire." >&2
      exit 2
    fi
    command -v python3 >/dev/null 2>&1 || {
      echo "mesh up: python3 not found on PATH" >&2
      echo "mesh up: tbus netapi was not started" >&2
      exit 1
    }
    if ! xh_gate_open cab_meshd_join; then
      echo "up refused: lan_plane.cab_meshd_join is false in hub.yaml" >&2
      echo "Enable: set lan_plane.cab_meshd_join: true in hub.yaml (does not flip the file from this command)." >&2
      exit 2
    fi
    start_supervisor all
    ;;
  observe)
    argless observe "$@"
    command -v python3 >/dev/null 2>&1 || {
      echo "mesh observe: python3 not found on PATH" >&2
      exit 1
    }
    start_supervisor observe
    ;;
  stop)
    argless stop "$@"
    stop_pidfile "$PIDFILE"
    reap_legacy
    echo "stopped"
    ;;
  *)
    echo "xh mesh: unknown subcommand '$sub'" >&2
    usage >&2
    exit 2
    ;;
esac
