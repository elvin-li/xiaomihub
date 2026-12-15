#!/bin/sh
# Import the extracted rootfs and start the local (unbound) central pack.
# Never arms LAN sockets; that stays behind scripts/lan.sh (flag + sidecar).
set -eu
ROOT="$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)"
# shellcheck source=lib.sh
. "$ROOT/scripts/lib.sh"
cd "$ROOT"

# Plain echo so help works even on a minimal PATH holding only dirname.
usage() {
  echo "usage: xh up"
  echo "Start the local hub: miot_central + sidecar + ot_host + xh_lan_nat, plus the Mac-side production observer. Takes no arguments."
  echo "Backup election additionally starts vendor mdnsd only when allow_secondary is enabled."
  echo "Never arms local LAN advertisements; that stays behind: xh lan start"
}

if [ $# -gt 0 ]; then
  case "$1" in
    -h|--help|help) usage; exit 0 ;;
  esac
  echo "up: unexpected argument '$1' (up takes none)" >&2
  usage >&2
  exit 2
fi

command -v docker >/dev/null 2>&1 || {
  echo "up: docker not found on PATH" >&2
  exit 1
}

xh_need_python3 "up" \
  "data/local/role-policy is generated from hub.yaml through it; nothing was started" 1

# Vendor archive is needed only to import miot_central:local if absent.
if ! docker image inspect miot_central:local >/dev/null 2>&1; then
  if [ ! -f central_docker.tar ]; then
    if [ ! -f central_docker.zip ]; then
      echo "up: central_docker.tar / central_docker.zip missing (vendor rootfs is not in git; copy it into $ROOT first)" >&2
      exit 1
    fi
    command -v unzip >/dev/null 2>&1 || {
      echo "up: unzip not found on PATH" >&2
      echo "up: central_docker.tar has to be extracted from central_docker.zip first; nothing was started" >&2
      echo "up: install unzip, or extract the archive into $ROOT by hand" >&2
      exit 1
    }
    unzip -o central_docker.zip
    if [ ! -f central_docker.tar ]; then
      echo "up: central_docker.zip did not extract a central_docker.tar into $ROOT" >&2
      echo "up: nothing was imported and nothing was started; check the archive" >&2
      exit 1
    fi
  fi
  docker import --platform linux/arm/v7 central_docker.tar miot_central:local
fi

mkdir -p data/local/miio_prop data/local/central_service data/local/hotdatasync \
  data/local/autoLocal data/local/autoWebConfig data/local/monitor \
  data/share/custom data/share/default data/log \
  external identity/current identity/incoming
xh_sync_hub_fallback
# external holds cross-UID unix sockets between armv7 rootfs and unprivileged sidecars.
chmod 777 external

# Guard against docker creating a directory at ./inventory.json on missing single-file bind.
if [ -d inventory.json ]; then
  echo "up: inventory.json is a directory (left behind by an earlier docker run)." >&2
  echo "up: remove it (rmdir inventory.json) and rerun; an empty file is created automatically." >&2
  exit 1
fi
[ -f inventory.json ] || touch inventory.json

xh_write_role_policy "$ROOT/data/local/role-policy"
# Sidecar plane marker (regular file, not symlink) for scripts/gw_runlevel.local.
[ -h data/local/central-sidecar ] && rm -f data/local/central-sidecar
[ -f data/local/central-sidecar ] || : > data/local/central-sidecar

# Ensure local ECDSA P-256 CA + device cert exist for vendor mosquitto.
command -v openssl >/dev/null 2>&1 || {
  echo "up: openssl not found on PATH" >&2
  echo "up: vendor mosquitto needs an ECDSA P-256 bundle under data/local/central_service; nothing was started" >&2
  exit 1
}
XH_CENTRAL_CERT_DIR="$ROOT/data/local/central_service" \
  "$ROOT/scripts/ensure-central-certs.sh"

# Observer recreates production-central.seen from fresh multicast replies only.
rm -f data/local/production-central.seen

# Resolve central host on Mac for alpine xh_lan_nat (which has no python/lib).
if CENTRAL="$(python3 "$ROOT/lib/central_host.py" host)"; then
  XH_CENTRAL_HOST="$CENTRAL"
  export XH_CENTRAL_HOST
  echo "lan-nat central: $XH_CENTRAL_HOST"
else
  echo "up: central_host.py failed; xh_lan_nat will use its own default" >&2
  unset XH_CENTRAL_HOST || true
fi

# Reap retired/profiled containers with restart: unless-stopped; keep ot_host active.
docker rm -f xiaomihub_lan xiaomihub_identity_panel xiaomihub_miio_lan \
  xiaomihub_mdns xiaomihub_central_link xh_mdnsd xh_mdns_observer \
  xh_miio_bt xiaomihub_luci_shim xh_vendor >/dev/null 2>&1 || true
docker compose up -d --remove-orphans \
  miot_central sidecar ot_host xh_lan_nat
if xh_gate_open allow_secondary; then
  echo "backup bootstrap: observer enabled; vendor central plane stays off (sidecar owns mDNS/54321/18883)"
else
  echo "backup bootstrap: disabled (allow_secondary=false); observer is idle"
fi

# Start host-side background Python helpers (skipped when XH_OTA_APPLY=0).
start_bg_py() {  # $1=label $2=script $3=pidfile $4=logfile $5=set_pypath
  xh_read_pidfile "$3"
  if [ -n "$xh_pid" ] && kill -0 "$xh_pid" 2>/dev/null; then
    echo "$1: already running (pid $xh_pid)"
    echo "log: $4"
    return 0
  fi
  rm -f "$3"
  mkdir -p "$ROOT/data/local" "$ROOT/data/log"
  if [ "${5:-0}" = 1 ]; then
    export PYTHONPATH="$ROOT/lib:$ROOT${PYTHONPATH:+:$PYTHONPATH}"
    export XIAOMIHUB_ROOT="$ROOT"
  fi
  if command -v nohup >/dev/null 2>&1; then
    nohup python3 -u "$2" >>"$4" 2>&1 </dev/null &
  else
    python3 -u "$2" >>"$4" 2>&1 </dev/null &
  fi
  printf '%s\n' "$!" >"$3"
  echo "$1: pid $!  $4"
}

if [ "${XH_OTA_APPLY:-}" != 0 ]; then
  start_bg_py "ota apply" "$ROOT/ot/ota_apply.py" \
    "$ROOT/data/local/ota-apply.pid" "$ROOT/data/log/ota-apply.log" 0
  SPLICE_PY="$ROOT/lan/prod_splice.py"
  if [ ! -f "$SPLICE_PY" ]; then
    echo "prod splice: skipped ($SPLICE_PY missing)"
  else
    start_bg_py "prod splice" "$SPLICE_PY" \
      "$ROOT/data/local/prod-splice.pid" "$ROOT/data/log/prod-splice.log" 1
  fi
  "$ROOT/scripts/mesh-up.sh" observe || true
fi

_ports="$(python3 -c '
import sys; sys.path.insert(0, sys.argv[1])
import hubconf
print(hubconf.get("local.luci_port", "18088") or "18088")
print(hubconf.get("local.geek_ui_port", "18086") or "18086")
print(hubconf.get("production.geek_ui_port", "8086") or "8086")
' "$ROOT/lib" 2>/dev/null || printf '18088\n18086\n8086\n')"
_nl='
'
_p1="${_ports%%"$_nl"*}"; _rest="${_ports#*"$_nl"}"
_p2="${_rest%%"$_nl"*}"; _p3="${_rest#*"$_nl"}"
LUCI_PORT_OUT="$(xh_port "${_p1:-18088}" 18088 || true)"
GEEK_PORT_OUT="$(xh_port "${_p2:-18086}" 18086 || true)"
PROD_GEEK_OUT="$(xh_port "${_p3:-8086}" 8086 || true)"
OT_PORT_OUT="$(xh_ot_ports 2>/dev/null || printf '%s' "$XH_DEFAULT_OT_PORTS")"
OT_PORT_OUT="${OT_PORT_OUT%% *}"
echo "local geek UI:  http://127.0.0.1:$GEEK_PORT_OUT  (login will fail; bind lives on production :$PROD_GEEK_OUT)"
echo "luci shim:      http://127.0.0.1:$LUCI_PORT_OUT/cgi-bin/luci/api/xqsystem/init_info"
echo "identity:       http://127.0.0.1:$LUCI_PORT_OUT/identity  (填写身份 + 重置 Mesh)"
echo "sidecar:        unprivileged host-net (luci :$LUCI_PORT_OUT, gated LAN, production observer)"
echo "ot_host: 127.0.0.1:$OT_PORT_OUT inside miot_central netns (empty identity until a new router is ingested)"
