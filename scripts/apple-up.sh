#!/bin/sh
# Manage xiaomihub on macOS Apple `container` CLI (zero Docker / OrbStack).
# Keeps scripts/up.sh and docker-compose.yml untouched for Docker hosts & CI.
set -eu
PATH="/opt/homebrew/bin:/usr/local/bin:$PATH"
export PATH
ROOT="$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)"
if [ -z "${XIAOMIHUB_CONFIG:-}" ] && [ -f "$ROOT/hub.local.yaml" ]; then
  XIAOMIHUB_CONFIG="$ROOT/hub.local.yaml"
  export XIAOMIHUB_CONFIG
fi
# shellcheck source=lib.sh
. "$ROOT/scripts/lib.sh"
cd "$ROOT"

IMAGE="xiaomihub-apple:local"
NAME="xiaomihub"
HOSTD_PIDFILE="$ROOT/data/local/apple-hostd.pid"
HOSTD_LOGFILE="$ROOT/data/log/apple-hostd.log"
HOSTD_LOGSOCK="$ROOT/data/local/apple-hostd.log.sock"
# Lines that must not be echoed by status/logs/hostd-log.
LOG_SECRETS_RE='token|miot_key|bind_key|hmac_seed|partner_id|password|secret'

usage() {
  cat <<'EOF'
usage: scripts/apple-up.sh [up|down|status|logs|rebuild|shell|hostd|hostd-log]
  up       prepare state, build image if missing, start xiaomihub + hostd
  down     stop and delete the xiaomihub container + unified hostd
  status   show container state, negotiated primary, OT cloud, and version
  logs     print container logs, the important lines on disk, and the RAM logs
  rebuild  rebuild xiaomihub-apple:local image and restart container
  shell    open /bin/sh inside the running xiaomihub container
  hostd    restart only the unified hostd; the container keeps running
  hostd-log [-f]  print hostd's RAM log (all lines since it started, last 4000);
           -f keeps following it. data/log/apple-hostd.log holds only the
           important lines (roles, elections, lifecycle, errors).
EOF
}

need_container() {
  command -v container >/dev/null 2>&1 || {
    echo "apple-up: Apple 'container' CLI not found on PATH" >&2
    exit 1
  }
}

prepare_state() {
  command -v python3 >/dev/null 2>&1 || {
    echo "apple-up: python3 not found on PATH" >&2
    exit 1
  }
  command -v openssl >/dev/null 2>&1 || {
    echo "apple-up: openssl not found on PATH" >&2
    exit 1
  }
  mkdir -p data/local/miio_prop data/local/central_service data/local/hotdatasync \
    data/local/autoLocal data/local/autoWebConfig data/local/monitor \
    data/share/custom data/share/default data/log \
    external identity/current identity/incoming
  xh_sync_hub_fallback
  chmod 777 external
  [ -f inventory.json ] || touch inventory.json

  POLICY_TMP="data/local/.role-policy.tmp.$$"
  trap 'rm -f "$POLICY_TMP"' EXIT
  python3 - >"$POLICY_TMP" <<'PY'
import re, sys
sys.path.insert(0, "lib")
import hubconf, lanplane

def clean(v):
    return re.sub(r"[^A-Za-z0-9._:-]", "", str(v))

def is_did(v):
    return bool(v) and v.isascii() and v.isdigit()

def target(dotted, fallback, numeric=False):
    v = clean(hubconf.get(dotted, fallback))
    if numeric and not is_did(v):
        v = ""
    return v if v else clean(fallback)

print(f"PROD_DID={target('production.did', '100000001', numeric=True)}")
print(f"PROD_HOST={target('production.host', '192.168.1.202')}")
for gate, name in (
    ("allow_secondary", "ALLOW_SECONDARY"),
    ("allow_primary", "ALLOW_PRIMARY"),
    ("mosquitto_18883", "MQTT_LAN"),
    ("ble_mesh", "BLE_MESH"),
):
    print(f"{name}={1 if lanplane.open_gate(gate) else 0}")
PY
  mv "$POLICY_TMP" data/local/role-policy
  trap - EXIT

  [ -h data/local/central-sidecar ] && rm -f data/local/central-sidecar
  [ -f data/local/central-sidecar ] || : > data/local/central-sidecar

  XH_CENTRAL_CERT_DIR="$ROOT/data/local/central_service" \
    "$ROOT/scripts/ensure-central-certs.sh"

  if [ ! -e data/local/unihome-link.json ] && [ ! -h data/local/unihome-link.json ]; then
    (umask 077 && printf '{"enabled":true,"host":"0.0.0.0","key":"","require_auth_on_unix":false,"server_name":"xiaomihub","socket_path":"/tmp/xiaomihub/link.sock","tcp_port":18089}\n' > data/local/unihome-link.json)
  fi
}

build_image() {
  if [ ! -f "$ROOT/image/armv7_image.tar" ]; then
    echo "apple-up: $ROOT/image/armv7_image.tar missing" >&2
    exit 1
  fi
  STAGE="$(mktemp -d)"
  trap 'rm -rf "$STAGE"' EXIT
  mkdir -p "$STAGE/image" "$STAGE/scripts" "$STAGE/ot" "$STAGE/lib"
  cp "$ROOT/Containerfile.apple" "$STAGE/Containerfile"
  cp "$ROOT/image/armv7_image.tar" "$STAGE/image/armv7_image.tar"
  cp "$ROOT/scripts/apple-container-init.sh" "$STAGE/scripts/apple-container-init.sh"
  cp "$ROOT/ot/linux_ota_apply.py" "$STAGE/ot/linux_ota_apply.py"
  cp "$ROOT/ot/apple_ota_apply.py" "$STAGE/ot/apple_ota_apply.py"
  cp "$ROOT/ot/ota_apply.py" "$STAGE/ot/ota_apply.py"
  cp "$ROOT/lib/loglimit.py" "$STAGE/lib/loglimit.py"
  echo "apple-up: building $IMAGE (linux/arm64 + qemu-arm + miot_central rootfs)..."
  container build --arch arm64 -t "$IMAGE" -f "$STAGE/Containerfile" "$STAGE"
  rm -rf "$STAGE"
  trap - EXIT
}

stop_pidfile() {
  _pf="$1"
  if [ -h "$_pf" ]; then
    rm -f "$_pf"
    return 0
  fi
  if [ -f "$_pf" ]; then
    IFS= read -r _bp 2>/dev/null <"$_pf" || _bp=""
    case "$_bp" in
      '' | 0* | *[!$XH_DIGITS]*) _bp="" ;;
    esac
    if [ -n "$_bp" ] && [ "${#_bp}" -le 20 ] && kill -0 "$_bp" 2>/dev/null; then
      kill "$_bp" 2>/dev/null || true
      i=0
      while [ "$i" -lt 20 ] && kill -0 "$_bp" 2>/dev/null; do
        i=$((i + 1))
        sleep 0.1
      done
      kill -9 "$_bp" 2>/dev/null || true
    fi
    rm -f "$_pf"
  fi
}

stop_hostd() {
  # Keep hostd alive during an OTA-triggered rebuild (XH_OTA_APPLY=0) so the
  # parent watcher is not killed mid-rebuild and mDNS/UDP stay uninterrupted.
  [ "${XH_OTA_APPLY:-1}" = "0" ] && return 0
  stop_pidfile "$HOSTD_PIDFILE"
  # Reap legacy per-daemon pidfiles if migrating from older split daemons.
  for _legacy in apple-bridge.pid apple-mdns.pid apple-ota-apply.pid; do
    stop_pidfile "$ROOT/data/local/$_legacy"
  done
  pkill -f "dns-sd -P MiWiFi-RD08-0206 _miwifi._tcp" 2>/dev/null || true
  pkill -f "dns-sd -P xiaomi-gateway-hub1-0002 _miot-central._tcp" 2>/dev/null || true
}

start_hostd() {
  [ "${XH_OTA_APPLY:-1}" = "0" ] && return 0
  stop_hostd
  mkdir -p "$ROOT/data/local" "$ROOT/data/log"
  # hostd keeps its routine lines in RAM (see hostd-log) and writes its important
  # lines to $HOSTD_LOGFILE itself. Its stderr is that file until the RAM log is
  # up, so an import error or a crash before that still reaches disk; stdout is
  # nowhere.
  _pid="$(
    PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$ROOT/lib:$ROOT/lan:$ROOT/ot:$ROOT" XIAOMIHUB_ROOT="$ROOT" \
      python3 -c '
import subprocess, sys
with open(sys.argv[1], "ab") as logf:
    p = subprocess.Popen(
        sys.argv[2:],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=logf,
        start_new_session=True,
        close_fds=True,
    )
print(p.pid)
' "$HOSTD_LOGFILE" python3 -OO -u "$ROOT/lan/apple_hostd.py"
  )"
  printf '%s\n' "$_pid" >"$HOSTD_PIDFILE"
  echo "apple-hostd: started (pid $_pid, important lines in $HOSTD_LOGFILE, all lines: apple-up.sh hostd-log)"
}

do_down() {
  stop_hostd
  container stop "$NAME" >/dev/null 2>&1 || true
  container delete -f "$NAME" >/dev/null 2>&1 || true
}

do_up() {
  need_container
  prepare_state
  if ! container image inspect "$IMAGE" >/dev/null 2>&1; then
    build_image
  fi
  do_down

  LUCI_PORT_OUT="$(xh_port "$(xh_py local.luci_port 18088 2>/dev/null || echo 18088)" 18088 || echo 18088)"
  GEEK_PORT_OUT="$(xh_port "$(xh_py local.geek_ui_port 18086 2>/dev/null || echo 18086)" 18086 || echo 18086)"
  LAN_IP="$(xh_py local.host 192.168.1.206 2>/dev/null || echo 192.168.1.206)"
  PROD_HOST="$(xh_py production.host 192.168.1.202 2>/dev/null || echo 192.168.1.202)"

  VENDOR_OT="${XH_VENDOR_OT:-}"
  if [ -z "$VENDOR_OT" ]; then
    if xh_gate_open cloud_ot && [ -f "$ROOT/.tools/miio/miio_client" ]; then
      VENDOR_OT=1
    else
      VENDOR_OT=0
    fi
  fi

  # Start unified hostd first so mDNS auto-negotiation writes live-primary.json
  # and production-central.seen before miot_central boots.
  start_hostd
  i=0
  while [ "$i" -lt 15 ] && [ ! -f "$ROOT/data/local/live-primary.json" ]; do
    i=$((i + 1))
    sleep 0.2
  done

  LIVE_CENTRAL="${XH_CENTRAL_HOST:-}"
  if [ -z "$LIVE_CENTRAL" ] && [ -f "$ROOT/data/local/live-primary.ip" ]; then
    IFS= read -r LIVE_CENTRAL 2>/dev/null <"$ROOT/data/local/live-primary.ip" || LIVE_CENTRAL=""
  fi
  [ -n "$LIVE_CENTRAL" ] || LIVE_CENTRAL="$PROD_HOST"

  set -- \
    -d \
    --name "$NAME" \
    --cap-add ALL \
    --cpus 2 \
    --memory 384M \
    -p "127.0.0.1:${LUCI_PORT_OUT}:18088" \
    -p "127.0.0.1:18089:18089" \
    -p "127.0.0.1:${GEEK_PORT_OUT}:18086" \
    -p "127.0.0.1:28873:18873" \
    -p "127.0.0.1:18884:18883"

  if xh_gate_open miio_udp_54321; then
    set -- "$@" -p "127.0.0.1:15432:15432/udp"
  fi
  # Loopback-only bridges for standard BLE (default ON), Mesh 2.0 GATT (:15434), & Central Election Beacon (:15353/udp)
  set -- "$@" -p "127.0.0.1:15433:15433/udp" -p "127.0.0.1:15434:15434" -p "127.0.0.1:15353:53535/udp"

  container run "$@" \
    -e "XH_VENDOR_OT=${VENDOR_OT}" \
    -e "XH_MIIO_BINDLOCAL=0" \
    -e "XH_MIIO_SPEC_RESPONDER=1" \
    -e "XH_ENABLE_MQTT_SPLICE=0" \
    -e "XH_CENTRAL_HOST=${LIVE_CENTRAL}" \
    -e "SIDECAR_LAN_IP=${LAN_IP}" \
    -e "SIDECAR_LAN_GW=${PROD_HOST}" \
    -v "$ROOT:/work" \
    -v "$ROOT/.tools/miio:/.tools/miio:ro" \
    --entrypoint /work/scripts/apple-container-init.sh \
    "$IMAGE"

  echo "xiaomihub started on Apple container ($NAME, 2 CPU / 384 MiB)"
  echo "  geek UI:      http://${LAN_IP}:${GEEK_PORT_OUT} (local http://127.0.0.1:${GEEK_PORT_OUT})"
  echo "  luci shim:    http://${LAN_IP}:${LUCI_PORT_OUT}/cgi-bin/luci/api/xqsystem/init_info"
  echo "  identity:     http://${LAN_IP}:${LUCI_PORT_OUT}/identity"
  echo "  unihome link: tcp://127.0.0.1:18089 (loopback fast-link)"
  echo "  central TLS:  ${LAN_IP}:18883 -> ${LIVE_CENTRAL}:18883 (auto-negotiated)"
  echo "  miio UDP:     ${LAN_IP}:54321/udp (real miio_client)"
  echo "  backup hub:   auto-negotiated mTLS -> ${LIVE_CENTRAL}:18883 (secondary)"
  echo "  vendor OT:    XH_VENDOR_OT=${VENDOR_OT}"
}

# hostd_ram_log FOLLOW TAIL: hostd's RAM ring through its UNIX socket.
# FOLLOW=1 keeps streaming; TAIL>0 keeps only the last TAIL lines of a dump.
hostd_ram_log() {
  python3 -c '
import socket, sys
path, follow, tail = sys.argv[1], sys.argv[2] == "1", int(sys.argv[3])
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
try:
    s.connect(path)
    s.sendall(b"follow\n" if follow else b"dump\n")
except OSError as exc:
    sys.stderr.write("apple-hostd: no RAM log socket (%s); is hostd running?\n" % exc)
    sys.exit(1)
out = sys.stdout.buffer
if follow:
    try:
        while True:
            chunk = s.recv(65536)
            if not chunk:
                break
            out.write(chunk)
            out.flush()
    except KeyboardInterrupt:
        pass
else:
    data = b""
    while True:
        chunk = s.recv(65536)
        if not chunk:
            break
        data += chunk
    lines = data.splitlines(True)
    if tail > 0:
        lines = lines[-tail:]
    out.write(b"".join(lines))
' "$HOSTD_LOGSOCK" "${1:-0}" "${2:-0}" | grep --line-buffered -ivE "$LOG_SECRETS_RE" || true
}

# container_ram_log N: the tail of the supervisor's tmpfs log inside the container.
container_ram_log() {
  container exec "$NAME" /bin/sh -c '
    for f in /dev/shm/xiaomihub/apple-supervisor.log /run/xiaomihub-ram/apple-supervisor.log; do
      [ -f "$f" ] && tail -n '"$1"' "$f"
    done
  ' 2>&1 | grep -ivE "$LOG_SECRETS_RE" || true
}

do_hostd_log() {
  case "${1:-}" in
    "") hostd_ram_log 0 0 ;;
    -f) [ "$#" -eq 1 ] || { usage >&2; exit 2; }; hostd_ram_log 1 0 ;;
    *) echo "apple-up: hostd-log takes no argument but -f" >&2; usage >&2; exit 2 ;;
  esac
}

do_status() {
  need_container
  container list -a | awk 'NR==1 || $1=="xiaomihub"'
  echo "=== apple-hostd (mDNS negotiator + UDP bridge + OTA applier) ==="
  if [ -f "$HOSTD_PIDFILE" ] && kill -0 "$(cat "$HOSTD_PIDFILE" 2>/dev/null)" 2>/dev/null; then
    echo "apple-hostd: running (pid $(cat "$HOSTD_PIDFILE"))"
  else
    echo "apple-hostd: stopped"
  fi
  [ -f "$ROOT/data/local/live-primary.json" ] && echo "negotiated primary: $(cat "$ROOT/data/local/live-primary.json")"
  [ -f "$ROOT/data/local/production-central.seen" ] && echo "production-central.seen: $(cat "$ROOT/data/local/production-central.seen")"
  if [ -f "$HOSTD_LOGFILE" ]; then
    echo "--- apple-hostd.log, important lines on disk (tail 6) ---"
    tail -n 6 "$HOSTD_LOGFILE" | grep -ivE "$LOG_SECRETS_RE" || true
  fi
  echo "--- apple-hostd RAM log (tail 6) ---"
  hostd_ram_log 0 6
  echo "=== inside xiaomihub ==="
  container exec "$NAME" /bin/sh -c '
    free -m | awk "NR<=2"
    echo "--- central_pack version & gw_role ---"
    grep "^XIAOMI_VERSION=" /opt/miot_rootfs/etc/os-release 2>/dev/null || true
    cat /work/data/local/gw_role 2>/dev/null || true
    echo ""
    echo "--- apple-supervisor.log, important lines on disk (tail 10) ---"
    tail -n 10 /work/data/log/apple-supervisor.log 2>/dev/null || true
    echo "--- miio_client.log (tail 6) ---"
    tail -n 6 /tmp/miio_ot/miio_client.log 2>/dev/null || true
  ' 2>&1 || true
  echo "--- apple-supervisor RAM log (tail 10) ---"
  container_ram_log 10
}

do_logs() {
  need_container
  echo "=== container logs ==="
  container logs "$NAME" 2>&1 | tail -n 30 || true
  for f in apple-hostd.log apple-supervisor.log apple-centralctl.log apple-miot_central.log; do
    if [ -f "$ROOT/data/log/$f" ]; then
      echo "=== data/log/$f (tail 25) ==="
      tail -n 25 "$ROOT/data/log/$f" | grep -ivE "$LOG_SECRETS_RE" || true
    fi
  done
  echo "=== apple-hostd RAM log (tail 25) ==="
  hostd_ram_log 0 25
  echo "=== apple-supervisor RAM log (tail 25) ==="
  container_ram_log 25
}

if [ "$#" -eq 0 ]; then
  sub="up"
else
  sub="$1"
fi
case "$sub" in
  -h|--help|help) usage; exit 0 ;;
  up) do_up ;;
  down) need_container; do_down ;;
  status) do_status ;;
  logs) do_logs ;;
  rebuild) need_container; build_image; do_up ;;
  shell) need_container; exec container exec -it "$NAME" /bin/sh ;;
  hostd) start_hostd ;;
  hostd-log) shift; do_hostd_log "$@" ;;
  *) echo "apple-up: unknown subcommand '$sub'" >&2; usage >&2; exit 2 ;;
esac
