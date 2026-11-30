#!/bin/sh
# Profile-gated vendor musl binaries in miot_central's pid+net namespaces.
# mdnsd is nsenter -t 1 -m -n -- /data/local/mdnsd-bin/run.sh: the aarch64
# musl binary cannot run inside the armv7 qemu rootfs, but /var/run/mdnsd
# must be that netns. miio_bt is /bin/sh /opt/miio_bt-run.sh with this
# unit's own mounts (./external at /tmp/miot_central). Each worker starts
# only when its own env flag is on; both default off so enabling the
# compose profile still publishes nothing until the operator opts in.
set -eu

_on() {
  case "${1:-}" in
    1|true|TRUE|yes|YES|on|ON) return 0 ;;
    *) return 1 ;;
  esac
}

MDNSD_PID=""
MIIO_PID=""

stop() {
  [ -n "$MDNSD_PID" ] && kill -TERM "$MDNSD_PID" 2>/dev/null || true
  [ -n "$MIIO_PID" ] && kill -TERM "$MIIO_PID" 2>/dev/null || true
  wait 2>/dev/null || true
  exit 0
}
trap stop TERM INT HUP

if _on "${XH_VENDOR_MDNSD:-}"; then
  nsenter -t 1 -m -n -- /data/local/mdnsd-bin/run.sh &
  MDNSD_PID=$!
fi
if _on "${XH_VENDOR_MIIO_BT:-}"; then
  /bin/sh /opt/miio_bt-run.sh &
  MIIO_PID=$!
fi

if [ -z "$MDNSD_PID" ] && [ -z "$MIIO_PID" ]; then
  echo "xh_vendor: XH_VENDOR_MDNSD and XH_VENDOR_MIIO_BT are off; idling" >&2
  exec sleep infinity
fi

# One worker exiting used to take only its own container down
# (restart: unless-stopped). Wait for both; docker restarts the pair.
wait
exit 0
