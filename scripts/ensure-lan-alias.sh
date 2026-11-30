#!/bin/sh
# Keep the legacy advertise address 192.168.1.204 alive on the Mac LAN NIC.
#
# Why this exists — the recurring "Mac unreachable from the LAN" mechanism:
# en7 is DHCP (the router reservation at .202 hands out .206), so .204 lives
# on the NIC only as a hand-added `ifconfig ... alias`. macOS configd rebuilds
# the interface address list from the service configuration whenever the
# service reconfigures — DHCP rebind/renewal edge cases, sleep/wake, USB NIC
# replug, link flap — and the manual alias is not in that configuration, so
# it is wiped. Nothing re-added it: from that moment LAN hosts ARP for .204,
# get no answer, and the Mac is unreachable at that address until someone
# re-runs the alias command by hand. That wipe-and-nobody-restores cycle is
# what kept breaking the LAN again after every fix.
#
# The VM side of the old failure (eth0 192.168.1.206/30 claiming .204-.207
# on-link) is a separate, already-fixed mechanism: scripts/S99local-overrides
# uses LANIP_PFX=31 and its do_start removes a leftover /30 on boot.
#
# This keeper is idempotent and additive: it adds the alias when missing and
# never removes anything. Every soft failure (no root, iface absent, link
# down) exits 0 so the LaunchDaemon's 30s tick does not turn transient states
# into an error log. Exits 1 only when it ran as root and the add itself
# failed — the one case an operator should see.
set -u

IFACE="${XH_LAN_IFACE:-en7}"
ALIAS_IP="${XH_LAN_ALIAS:-192.168.1.204}"
# /32: the alias must not install a connected subnet route that competes
# with the DHCP primary's 192.168.1.0/24 on the same interface.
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
