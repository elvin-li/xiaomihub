#!/bin/sh
# LAN plane control. Nothing reaches the network until hub.yaml
# lan_plane.enabled plus the feature key are true.
#
# MiWiFi-{HW}-srv presence (git already has miwifi_discovery true):
#   1. Confirm lan_plane.enabled: true and lan_plane.miwifi_discovery: true
#   2. xh lan start
#   3. dns-sd -G v4 <name>.local  (`xh lan status` prints it; expect local.host)
set -eu
ROOT="$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)"
# shellcheck source=lib.sh
. "$ROOT/scripts/lib.sh"
cd "$ROOT"

# Plain shell only: help must work without python3/docker on PATH.
usage() {
  cat <<EOF
usage: xh lan [status|start|stop|probe [ip]|discover|devices|ip [up|down|status]]
  status    gates + sidecar + arm flag + local udp listeners (read-only; the default)
  start     arm LAN sockets inside sidecar (requires lan_plane.enabled: true)
  stop      disarm LAN sockets; sidecar stays up (idempotent)
  probe     miio hello to a target (default 127.0.0.1; LAN targets are gated)
  discover  miio broadcast scan (gated by lan_plane.enabled)
  devices   局域网 LAN 设备清单 (topo + inventory，无云)
  ip        local.host on the LAN NIC (up|down|status)

The default subcommand is status. Nothing here arms the LAN plane unless
lan_plane.enabled is true in hub.yaml and you explicitly run: xh lan start
EOF
}

usage_devices() {
  cat <<'EOF'
usage: xh devices [--scan] [--offline] [--timeout SECONDS] [--stok STOK] [--host HOST]
  局域网 LAN 设备清单: topo + inventory.json (+ optional CAP devicelist / miio). No cloud.
  --scan          also run a miio broadcast discovery (LAN traffic)
  --offline       inventory.json only; never open a socket
  --timeout SEC   HTTP timeout in seconds, up to 30 (XH_OFFLINE=1 / XH_DEVICE_LIST_OFFLINE=1 also skip HTTP)
  --stok STOK     CAP LuCI session token, alphanumeric (default: XQ_STOK, else identity/incoming/xq_stok)
  --host HOST     gateway to query: hostname, IP or host:port (default: production.host from hub.yaml)

Without --host this queries production.host from hub.yaml over HTTP.
Same as: python3 lib/device_list.py

A value one of the three flags above will not use is a usage error, not a
quieter run: nothing is queried and no stored stok is substituted. The same
holds for the production.host this command falls back to when --host is
absent: a value it will not query is refused by name, never answered as a
gateway with nothing on it.

exit codes:
  0  a device list was built (it may be empty when the LAN is unreachable)
  2  usage error, or a production.host in hub.yaml this command will not
     query — nothing is queried either way
EOF
}

bad_usage() {  # $1 = prefix, $2 = reason, $3 = usage fn
  echo "$1: $2" >&2
  "${3:-usage}" >&2
  exit 2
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
  bad_usage "xh lan $_sub" "unexpected argument '$1'"
}

gates() {
  gates_table || echo "gates unknown: lib/lanplane.py could not answer (incomplete checkout?)"
}

gates_table() {
  command -v python3 >/dev/null 2>&1 || return 1
  python3 - <<'PY'
import sys
sys.path.insert(0, "lib")
import lanplane
st = lanplane.state()
print(f"lan_plane.enabled            {'ON' if st.pop('enabled') else 'off'}")
for k, v in st.items():
    mark = "ON" if v else "off"
    note = f"  <- {lanplane.risk(k)}" if v else ""
    print(f"lan_plane.{k:<18} {mark}{note}")
PY
}

listeners() {
  echo "-- udp 54321 / 5353 on this Mac --"
  if ! command -v lsof >/dev/null 2>&1; then
    echo "udp 54321 / 5353 unknown (lsof is not on PATH; no port was read)"
    return 0
  fi
  lsof -nP -iUDP:54321 2>/dev/null | sed 1d || true
  lsof -nP -iUDP:5353 2>/dev/null | sed 1d | grep -i python || true
  echo "(empty above 5353 means only macOS mDNSResponder, not us)"
}

if [ $# -eq 0 ]; then
  sub=status
else
  sub="$1"
  shift
fi

case "$sub" in
  status)
    argless status "$@"
    gates
    echo
    echo "MiWiFi-{HW}-srv: set lan_plane.enabled + lan_plane.miwifi_discovery, then xh lan start;"
    if MIWIFI_NAME="$(xh_local_miwifi_hostname)"; then
      echo "  verify: dns-sd -G v4 ${MIWIFI_NAME}.local  (expect local.host)"
    else
      echo "  verify: name unknown: lan/mdns_advertise.py could not answer" \
           "(incomplete checkout?)"
    fi
    echo
    if command -v docker >/dev/null 2>&1; then
      # Anchored container name filters include sidecar and retired split LAN containers.
      docker ps -a \
        --filter 'name=^xiaomihub_sidecar$' \
        --filter 'name=^xiaomihub_lan$' \
        --filter 'name=^xiaomihub_miio_lan$' \
        --filter 'name=^xiaomihub_mdns$' 2>/dev/null \
        || echo "docker: unreachable (daemon not running?) — LAN plane container state unknown"
    else
      echo "docker: not installed — sidecar cannot be running"
    fi
    if [ -f "$(xh_lan_armed_path)" ]; then
      echo "LAN armed: yes ($(xh_lan_armed_path))"
    else
      echo "LAN armed: no (xh lan start to arm; UDP 54321 / mDNS / :80 stay down)"
    fi
    echo
    listeners
    ;;
  start)
    argless start "$@"
    _gate=0
    xh_lan_enabled || _gate=$?
    if [ "$_gate" != 0 ]; then
      echo "refusing: $(xh_lan_gate_reason "$_gate") — LAN plane stays off" >&2
      if [ "$_gate" = 1 ]; then
        echo "  to arm: set lan_plane.enabled: true (plus the feature key you need)" >&2
        echo "  then re-run: xh lan start" >&2
      else
        echo "  the gate was not read, so this is a refusal and not a report about hub.yaml" >&2
      fi
      gates
      exit 3
    fi
    if ! command -v docker >/dev/null 2>&1; then
      echo "docker: not installed — cannot arm the LAN plane" >&2
      exit 127
    fi
    # Sync hub.yaml into data/local before compose so the directory bind stays readable.
    xh_sync_hub_fallback
    if ! docker compose up -d sidecar; then
      echo "docker compose failed (daemon not running?) — LAN plane not armed" >&2
      exit 1
    fi
    if ! docker exec xiaomihub_sidecar test -r /work/hub.yaml >/dev/null 2>&1; then
      if ! docker compose up -d --force-recreate --no-deps sidecar; then
        echo "docker compose failed (daemon not running?) — LAN plane not armed" >&2
        exit 1
      fi
    fi
    mkdir -p "$ROOT/data/local"
    : >"$(xh_lan_armed_path)"
    docker kill -s USR1 xiaomihub_sidecar >/dev/null 2>&1 || true
    gates
    echo "logs: docker logs -f xiaomihub_sidecar"
    ;;
  stop)
    argless stop "$@"
    rm -f "$(xh_lan_armed_path)" >/dev/null 2>&1 || true
    if ! command -v docker >/dev/null 2>&1; then
      echo "docker: not installed — nothing to stop (LAN plane cannot be running)"
      exit 0
    fi
    xh_stop_lan
    echo "stopped"
    ;;
  probe)
    case "${1:-}" in -h|--help|help) usage; exit 0 ;; esac
    case "${1:-}" in
      -*) bad_usage "xh lan probe" "unknown option '$1' (expected an ip)" ;;
    esac
    [ $# -le 1 ] || bad_usage "xh lan probe" "unexpected argument '$2' (probe takes one ip)"
    if [ $# -eq 0 ]; then
      target=127.0.0.1
    else
      [ -n "$1" ] || bad_usage "xh lan probe" \
        "empty target (probe takes one ip; omit it for 127.0.0.1)"
      target="$1"
    fi
    case "$target" in
      127.0.0.1|::1|localhost) ;;
      *)
        if ! xh_probe_loopback "$target"; then
          _gate=0
          xh_lan_enabled || _gate=$?
          if [ "$_gate" != 0 ]; then
            echo "refusing miio probe of $target: $(xh_lan_gate_reason "$_gate")" >&2
            echo "  loopback probe is allowed: xh lan probe 127.0.0.1" >&2
            exit 3
          fi
        fi
        ;;
    esac
    xh_need_python3 "xh lan probe" "lan/miio_probe.py needs it; no hello was sent to $target"
    python3 "$ROOT/lan/miio_probe.py" "$target"
    ;;
  discover)
    case "${1:-}" in -h|--help|help) usage; exit 0 ;; esac
    _gate=0
    xh_lan_enabled || _gate=$?
    if [ "$_gate" != 0 ]; then
      echo "refusing: $(xh_lan_gate_reason "$_gate") — LAN discovery stays off" >&2
      if [ "$_gate" = 1 ]; then
        echo "  to scan: set lan_plane.enabled: true, then xh lan discover" >&2
      else
        echo "  the gate was not read, so nothing was scanned and nothing was concluded" >&2
      fi
      exit 3
    fi
    exec python3 "$ROOT/lan/miio_scan.py" "$@"
    ;;
  devices)
    case "${1:-}" in -h|--help|help) usage_devices; exit 0 ;; esac
    # Validate every flag/value before rotating args back into $@ for device_list.py.
    _n=$#
    _i=0
    while [ "$_i" -lt "$_n" ]; do
      _arg="$1"
      shift
      _i=$((_i + 1))
      case "$_arg" in
        --scan|--offline)
          set -- "$@" "$_arg"
          ;;
        --timeout=*|--stok=*|--host=*)
          [ -n "${_arg#*=}" ] || bad_usage "xh devices" \
            "${_arg%%=*} needs a value" usage_devices
          set -- "$@" "$_arg"
          ;;
        --timeout|--stok|--host)
          [ "$_i" -lt "$_n" ] || bad_usage "xh devices" \
            "$_arg needs a value" usage_devices
          _val="$1"
          shift
          _i=$((_i + 1))
          case "$_val" in
            "" | -*) bad_usage "xh devices" \
              "$_arg needs a value (got '$_val')" usage_devices ;;
          esac
          set -- "$@" "$_arg" "$_val"
          ;;
        *)
          bad_usage "xh devices" "unknown argument '$_arg'" usage_devices
          ;;
      esac
    done
    xh_need_python3 "xh devices" "lib/device_list.py needs it; nothing was queried"
    exec python3 "$ROOT/lib/device_list.py" "$@"
    ;;
  ip)
    exec "$ROOT/scripts/lan-ip.sh" "$@"
    ;;
  -h|--help|help)
    usage
    ;;
  *)
    echo "xh lan: unknown subcommand '$sub'" >&2
    usage >&2
    exit 2
    ;;
esac
