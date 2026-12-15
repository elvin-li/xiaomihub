#!/bin/sh
set -eu
ROOT="$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)"
# shellcheck source=lib.sh
. "$ROOT/scripts/lib.sh"

# Plain shell only: help must work without python3 or docker.
usage() {
  cat <<'EOF'
usage: xh status
Read-only overview of the local plane; takes no subcommands.
Sections: compose ps, Mac supervisor, lan_plane gates, advertise IP, local UI/broker ports,
OT in the miot_central netns, role, identity slot, production geek (probe
only), mesh detect, expected mDNS instance.

XH_OFFLINE=1 / XH_STATUS_OFFLINE=1 skip everything that leaves this box:
the production geek probe and the mesh detect. Loopback checks still run.
EOF
}

if [ $# -gt 0 ]; then
  case "$1" in
    -h|--help|help)
      usage
      exit 0
      ;;
  esac
  usage >&2
  exit 2
fi

xh_need_python3 "status.sh" \
  "every section here but the production probe reads hub.yaml or lib/ through it; nothing was probed" 127

if ! xh_py xh.hubconf_preflight ok >/dev/null 2>&1; then
  echo "status.sh: lib/hubconf.py could not answer a hub.yaml lookup" >&2
  echo "status.sh: every section here but the production probe reads hub.yaml through it (incomplete checkout?); nothing was probed" >&2
  exit 4
fi

# Raw reads for probe targets (validated below); xh_prod_mdns_instance for display.
PROD="$(xh_py production.host 192.168.1.202)"
GEEK="$(xh_py production.geek_ui_port 8086)"
MDNS="$(xh_prod_mdns_instance)"
LOCAL_GEEK="$(xh_py local.geek_ui_port 18086)"
LUCI="$(xh_py local.luci_port 18088)"
MIPS="$(xh_py local.mips_port 8884)"
MQTT="$(xh_py local.mqtt_lan_port 18883)"

LUCI_URL_PORT="$(xh_port "$LUCI" 18088 || true)"
GEEK_PROBE_PORT="$(xh_port "$GEEK" '' || true)"
PROD_PROBE_HOST="$(xh_host "$PROD" '' || true)"

echo "== compose (local plane) =="
DOCKER_STATE=ok
if ! command -v docker >/dev/null 2>&1; then
  DOCKER_STATE=absent
  echo "docker: not installed — no local plane containers can be running"
elif ! docker compose -f "$ROOT/docker-compose.yml" ps 2>/dev/null; then
  DOCKER_STATE=unreachable
  echo "docker: unreachable (daemon not running?) — local plane container state unknown"
fi
echo "== Mac supervisor =="
(
  cd "$ROOT" && PYTHONPATH="$ROOT/lib:$ROOT${PYTHONPATH:+:$PYTHONPATH}" \
    XIAOMIHUB_ROOT="$ROOT" python3 -m lan.mac_run status
) || echo "xh-mac unknown: lan/mac_run.py could not answer (incomplete checkout?)"
echo "== lan_plane gates =="
cd "$ROOT" && python3 -c 'import sys; sys.path.insert(0,"lib"); import lanplane; s=lanplane.state(); print("enabled", s.pop("enabled")); print(" ".join(f"{k}={int(v)}" for k,v in s.items()))' \
  || echo "gates unknown: lib/lanplane.py could not answer (incomplete checkout?)"
echo "== advertise IP =="
LOCAL_HOST_RAW="$(xh_py local.host)"
MAC_HOST_RAW="$(xh_py local.mac_host)"
LOCAL_HOST="$(xh_ipv4 "$LOCAL_HOST_RAW" '' || true)"
MAC_HOST="$(xh_ipv4 "$MAC_HOST_RAW" '' || true)"
NET_TOOL="$(xh_net_tool || true)"
ADV_IFACE=""
if [ -n "$LOCAL_HOST" ] && [ -n "$NET_TOOL" ]; then
  ADV_IFACE="$(xh_iface_holding "$LOCAL_HOST" "$NET_TOOL" || true)"
fi
if [ -z "$LOCAL_HOST" ] && [ -n "$LOCAL_HOST_RAW" ]; then
  echo "advertise skipped (local.host is not a canonical unicast IPv4 address)"
elif [ -n "$MAC_HOST_RAW" ] && [ -z "$MAC_HOST" ]; then
  echo "advertise ${LOCAL_HOST:-unset} unknown (local.mac_host is not a canonical unicast IPv4 address)"
elif [ -n "$LOCAL_HOST" ] && [ -z "$NET_TOOL" ]; then
  echo "advertise $LOCAL_HOST unknown (neither ifconfig nor ip is on PATH; the NIC was not read)"
elif [ -n "$ADV_IFACE" ]; then
  if [ -n "$MAC_HOST" ] && [ "$LOCAL_HOST" = "$MAC_HOST" ]; then
    echo "advertise $LOCAL_HOST (Mac primary, alias not required)"
  else
    echo "advertise $LOCAL_HOST up"
  fi
else
  echo "advertise ${LOCAL_HOST:-unset} not on this Mac (alias not required for .206 primary)"
fi
echo "== local UI / broker =="
echo "identity http://127.0.0.1:${LUCI_URL_PORT}/identity"
python3 - "$LOCAL_GEEK" "$LUCI" "$MIPS" "$MQTT" <<'PY' || echo "port probe failed; continuing"
import socket, sys


def shown(raw):
    return ascii(raw[:64]) + ("..." if len(raw) > 64 else "")


for raw in sys.argv[1:]:
    raw = raw.strip()
    if not (raw.isascii() and raw.isdigit()):
        print(f"127.0.0.1:{shown(raw)} skipped (not a port number)")
        continue
    if len(raw) > 5:
        print(f"127.0.0.1:{shown(raw)} skipped (port out of range)")
        continue
    p = int(raw)
    if not 1 <= p <= 65535:
        print(f"127.0.0.1:{p} skipped (port out of range)")
        continue
    s = socket.socket(); s.settimeout(0.4)
    try:
        s.connect(("127.0.0.1", p)); print(f"127.0.0.1:{p} open")
    except OSError as e:
        print(f"127.0.0.1:{p} closed ({e.errno})")
    finally:
        s.close()
PY
echo "== OT inside miot_central netns =="
if [ "$DOCKER_STATE" = ok ]; then
  # Check each local.ot_ports socket for LISTEN (st 0A) with zero remote address in /proc/net/tcp{,6}.
  OT_PROBE=""
  for _ot_p in $(xh_ot_ports 2>/dev/null || printf '%s' "$XH_DEFAULT_OT_PORTS"); do
    OT_PROBE="$OT_PROBE $_ot_p:$(printf '%04X' "$_ot_p")"
  done
  # shellcheck disable=SC2086  # OT_PROBE is a deliberate list of words
  docker exec miot_central sh -c '
for pair in "$@"; do
  port="${pair%%:*}"
  hex="${pair#*:}"
  if grep -q ":$hex 00000000:0000 0A" /proc/net/tcp 2>/dev/null ||
     grep -q ":$hex 00000000000000000000000000000000:0000 0A" /proc/net/tcp6 2>/dev/null
  then
    echo "127.0.0.1:$port open"
  else
    echo "127.0.0.1:$port closed"
  fi
done
' sh $OT_PROBE || echo "miot_central not running (xh up)"
  docker logs --tail 6 xiaomihub_ot_host 2>/dev/null || docker logs --tail 6 xiaomihub_host_sim 2>/dev/null || echo 'ot_host not running'
else
  echo "skipped: docker is $DOCKER_STATE — miot_central / sidecar / ot_host state unknown"
fi
echo "== role =="
ROLE_RC=0
ROLE_REPORT="$("$ROOT/scripts/role.sh")" || ROLE_RC=$?
if [ -n "$ROLE_REPORT" ]; then
  printf '%s\n' "$ROLE_REPORT" | sed -n '1,6p'
fi
if [ "$ROLE_RC" != 0 ]; then
  echo "role unknown: scripts/role.sh could not answer (exit $ROLE_RC); see stderr"
fi
echo "== identity =="
if [ -f "$ROOT/identity/current/dinfo.json" ]; then
  XH_DINFO_PATH="$ROOT/identity/current/dinfo.json" python3 - <<'PY' || echo "identity unreadable; continuing"
import json, os, stat, sys


def out(text):
    data = (text + "\n").encode("utf-8", "backslashreplace")
    try:
        sys.stdout.flush()
        sys.stdout.buffer.write(data)
        sys.stdout.buffer.flush()
    except (OSError, ValueError, AttributeError):
        pass


try:
    MAX_BYTES = 64 * 1024
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(os.environ["XH_DINFO_PATH"], flags)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError("not a regular file")
        chunks = []
        total = 0
        while total <= MAX_BYTES:
            chunk = os.read(fd, min(65536, MAX_BYTES + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
    finally:
        os.close(fd)
    raw = b"".join(chunks)
    if len(raw) > MAX_BYTES:
        raise ValueError("oversized dinfo.json")
    d = json.loads(raw.decode("utf-8", errors="replace"))
except (OSError, ValueError) as exc:
    out(f"unreadable ({type(exc).__name__}); re-ingest or fix the slot by hand")
    raise SystemExit(0)
if not isinstance(d, dict):
    out(f"unexpected shape ({type(d).__name__}, expected a JSON object)")
    raise SystemExit(0)
out(str({k: d.get(k) for k in ("source_host", "model", "bound", "has_key")}))
out(f"did_set {bool(d.get('did'))}")
PY
else
  echo "empty (waiting for a new router)"
fi
echo "== production geek (untouched) =="
if [ -z "$PROD_PROBE_HOST" ]; then
  GEEK_TARGET="production.host"
elif [ -n "$GEEK_PROBE_PORT" ]; then
  GEEK_TARGET="${PROD_PROBE_HOST}:${GEEK_PROBE_PORT}"
else
  GEEK_TARGET="$PROD_PROBE_HOST"
fi
if xh_offline XH_STATUS_OFFLINE; then
  echo "$GEEK_TARGET skipped (offline)"
elif ! command -v curl >/dev/null 2>&1; then
  echo "$GEEK_TARGET skipped (curl not installed)"
elif [ -z "$PROD_PROBE_HOST" ]; then
  echo "$GEEK_TARGET skipped (production.host is not a hostname or IP address)"
elif [ -z "$GEEK_PROBE_PORT" ]; then
  echo "$GEEK_TARGET skipped (production.geek_ui_port is not a port number)"
else
  curl -sS -m 2 --noproxy '*' -o /dev/null \
    -w "$GEEK_TARGET %{http_code}\n" "http://${GEEK_TARGET}/" || true
fi
echo "== mesh detect =="
if xh_offline XH_STATUS_OFFLINE; then
  cd "$ROOT" && XH_OFFLINE=1 python3 -m mesh.meshctl detect --backend xiaomi_cab || true
else
  cd "$ROOT" && python3 -m mesh.meshctl detect --backend xiaomi_cab || true
fi
echo "== mDNS instance expected =="
if xh_gate_open mdns_miot_central; then
  if LOCAL_MDNS="$(xh_local_mdns_instance)"; then
    if [ -n "$LOCAL_MDNS" ]; then
      echo "local $LOCAL_MDNS  production $MDNS"
    else
      echo "local none: every candidate folds onto production $MDNS, so no" \
           "_miot-central records are published"
    fi
  else
    echo "local unknown: lan/mdns_advertise.py could not answer (incomplete" \
         "checkout?)  production $MDNS"
  fi
else
  echo "$MDNS  (local sidecar must not add a second _miot-central._tcp)"
fi
