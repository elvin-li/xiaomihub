#!/bin/sh
# Idempotently ensure the legacy advertise alias 192.168.1.204 is present on the Mac LAN NIC.
# Exits 0 on transient/non-root conditions so LaunchDaemon ticks stay quiet; exits 1 only on root ifconfig failure.
set -u

IFACE="${XH_LAN_IFACE:-en7}"
ALIAS_IP="${XH_LAN_ALIAS:-192.168.1.204}"
# /32 prevents installing a connected subnet route that competes with DHCP primary 192.168.1.0/24.
NETMASK="255.255.255.255"

command -v ifconfig >/dev/null 2>&1 || exit 0
ifconfig "$IFACE" >/dev/null 2>&1 || exit 0

if ifconfig "$IFACE" 2>/dev/null | awk -v ip="$ALIAS_IP" '
  $1 == "inet" && $2 == ip { found = 1 }
  END { exit found ? 0 : 1 }
'; then
  exit 0
fi

if [ "$(id -u)" -ne 0 ]; then
  echo "ensure-lan-alias: not root; cannot add $ALIAS_IP on $IFACE" >&2
  exit 0
fi

if ! ifconfig "$IFACE" inet "$ALIAS_IP" netmask "$NETMASK" alias; then
  echo "ensure-lan-alias: ifconfig failed to add $ALIAS_IP on $IFACE" >&2
  exit 1
fi
echo "$(date '+%Y-%m-%d %H:%M:%S') ensure-lan-alias: re-added $ALIAS_IP on $IFACE"
