#!/bin/sh
# Start core units (miot_central, sidecar, ot_host, xh_lan_nat) and disarm LAN.
set -eu
ROOT="$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)"
# shellcheck source=lib.sh
. "$ROOT/scripts/lib.sh"
cd "$ROOT"

# Plain echo so help works on minimal PATH (dirname only).
usage() {
  echo "usage: xh clean"
  echo "Core units up (miot_central + sidecar + ot_host + xh_lan_nat), then disarm LAN sockets and rm leftover xiaomihub_lan. Takes no arguments."
}

if [ $# -gt 0 ]; then
  case "$1" in
    -h|--help|help) usage; exit 0 ;;
  esac
  echo "clean: unexpected argument '$1' (clean takes none)" >&2
  usage >&2
  exit 2
fi

# Reap host-side supervisor and per-worker pidfiles regardless of docker state.
reap_host_pids() {
  for _pf in \
    xh-mac.pid \
    ota-apply.pid \
    prod-splice.pid \
    mesh-up.pid \
    central-pass.pid \
    mdns-advertise.pid \
    mdns-observer.pid \
    miio-pass.pid
  do
    xh_stop_pidfile "$ROOT/data/local/$_pf"
  done
}
reap_host_pids

if ! command -v docker >/dev/null 2>&1; then
  echo "clean: docker not installed — nothing to clean (no containers can be running)"
  exit 0
fi
if ! docker info >/dev/null 2>&1; then
  echo "clean: docker unreachable (daemon not running?) — nothing to clean"
  exit 0
fi

# Always run teardown even if up.sh fails, preserving up.sh's non-zero exit code.
UP_RC=0
XH_OTA_APPLY=0 "$ROOT/scripts/up.sh" || UP_RC=$?
reap_host_pids
xh_stop_lan
docker rm -f xiaomihub_lan xiaomihub_identity_panel xiaomihub_miio_lan \
  xiaomihub_mdns xiaomihub_central_link xh_mdnsd xh_mdns_observer \
  xh_miio_bt xiaomihub_luci_shim xh_vendor >/dev/null 2>&1 || true
if [ "$UP_RC" != 0 ]; then
  echo "clean: leftover LAN containers removed, but up.sh failed (exit $UP_RC);" \
       "miot_central + sidecar + ot_host + xh_lan_nat may not be running" >&2
  exit "$UP_RC"
fi
echo "clean: miot_central + sidecar + ot_host + xh_lan_nat (LAN disarmed, leftover xiaomihub_lan removed)"
