#!/bin/sh
# Optional IPv4 alias for hub.yaml local.host on the Mac LAN NIC.
# When local.host equals mac_host, advertise uses the Mac primary (no alias needed).
# Read paths (status / no-arg default) never modify the NIC.
# XH_OFFLINE=1 / XH_LAN_IP_OFFLINE=1 skip ping in status/up.
set -eu

usage() {
  echo "usage: $0 up|down|status" >&2
}

if [ $# -eq 0 ]; then
  CMD=status
else
  CMD="$1"
fi
case "$CMD" in
  up | down | status) ;;
  -h | --help | help)
    echo "usage: $0 up|down|status"
    exit 0
    ;;
  *)
    echo "$0: unknown subcommand '$CMD'" >&2
    usage
    exit 2
    ;;
esac

if [ $# -gt 1 ]; then
  case "$2" in
    -h | --help | help)
      echo "usage: $0 up|down|status"
      exit 0
      ;;
  esac
  echo "$0: unexpected argument '$2' ($CMD takes none)" >&2
  usage
  exit 2
fi

ROOT="$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)"
# shellcheck source=lib.sh
. "$ROOT/scripts/lib.sh"

MISSING=""
command -v python3 >/dev/null 2>&1 || MISSING="$MISSING python3"
NET_TOOL=""
if command -v ifconfig >/dev/null 2>&1; then
  NET_TOOL=ifconfig
elif command -v ip >/dev/null 2>&1; then
  NET_TOOL=ip
else
  MISSING="$MISSING ifconfig/ip"
fi
if [ -n "$MISSING" ]; then
  echo "lan-ip.sh: required tool(s) not found on PATH:$MISSING" >&2
  echo "lan-ip.sh: $CMD needs python3 plus BSD ifconfig or Linux iproute2 (ip); nothing was changed" >&2
  exit 127
fi

if ! xh_py xh.hubconf_preflight ok >/dev/null 2>&1; then
  echo "lan-ip.sh: lib/hubconf.py could not answer a hub.yaml lookup (incomplete checkout?)" >&2
  echo "lan-ip.sh: local.host, local.mac_host and production.host are all read through it; nothing was changed" >&2
  exit 4
fi

HUB_IP_RAW="$(xh_py local.host)"
MAC_HOST_RAW="$(xh_py local.mac_host)"
PROD="$(xh_py production.host 192.168.1.202)"
PROD_ROUTE_HOST="$(xh_host "$PROD" '' || true)"
NETMASK="255.255.255.0"
PREFIX=24

if [ -z "$HUB_IP_RAW" ]; then
  echo "local.host missing in hub.yaml" >&2
  exit 1
fi

HUB_IP="$(xh_ipv4 "$HUB_IP_RAW" '' || true)"
if [ -z "$HUB_IP" ]; then
  echo "lan-ip.sh: local.host is not a canonical unicast IPv4 address: $(printf '%.64s' "$HUB_IP_RAW")" >&2
  echo "lan-ip.sh: it would be assigned to a NIC and handed to ping/arp; nothing was changed" >&2
  exit 1
fi

MAC_HOST=""
if [ -n "$MAC_HOST_RAW" ]; then
  MAC_HOST="$(xh_ipv4 "$MAC_HOST_RAW" '' || true)"
  if [ -z "$MAC_HOST" ]; then
    echo "lan-ip.sh: local.mac_host is not a canonical unicast IPv4 address: $(printf '%.64s' "$MAC_HOST_RAW")" >&2
    echo "lan-ip.sh: cannot tell whether local.host is the Mac primary; nothing was changed" >&2
    exit 1
  fi
fi

iface_route() {
  host="$1"
  [ -n "$host" ] || return 1
  if [ "$NET_TOOL" = ifconfig ]; then
    route -n get "$host" 2>/dev/null | awk '/interface:/{ print $2; exit }'
  else
    ip route get "$host" 2>/dev/null | awk '
      { for (i = 1; i < NF; i++) if ($i == "dev") { print $(i + 1); exit } }
    '
  fi
}

detect_iface() {
  mac_iface="$(xh_iface_holding "$MAC_HOST" "$NET_TOOL" || true)"
  if [ -n "$mac_iface" ]; then
    echo "$mac_iface"
    return 0
  fi
  route_iface="$(iface_route "$PROD_ROUTE_HOST" || true)"
  if [ -n "$route_iface" ]; then
    echo "$route_iface"
    return 0
  fi
  # en7 is the Mac USB NIC on the BSD ifconfig path.
  if [ "$NET_TOOL" = ifconfig ] && ifconfig en7 >/dev/null 2>&1; then
    echo en7
    return 0
  fi
  return 1
}

ip_on_iface() {
  iface="$1"
  ip="$2"
  if [ "$NET_TOOL" = ifconfig ]; then
    ifconfig "$iface" 2>/dev/null | awk -v ip="$ip" '
      $1 == "inet" && $2 == ip { found = 1 }
      END { if (found) exit 0; exit 1 }
    '
  else
    ip -4 -o addr show dev "$iface" 2>/dev/null | awk -v ip="$ip" '
      {
        for (i = 1; i < NF; i++)
          if ($i == "inet") { split($(i + 1), a, "/"); if (a[1] == ip) found = 1 }
      }
      END { if (found) exit 0; exit 1 }
    '
  fi
}

iface_ether() {
  iface="$1"
  if [ "$NET_TOOL" = ifconfig ]; then
    ifconfig "$iface" 2>/dev/null | awk '/ether/{ print $2; exit }'
  else
    ip link show "$iface" 2>/dev/null | awk '/link\/ether/{ print $2; exit }'
  fi
}

run_privileged() {
  # Never prompt; print exact sudo command when cached credentials are absent.
  if ! sudo -n true >/dev/null 2>&1; then
    echo "sudo $*" >&2
    exit 2
  fi
  sudo -n "$@"
}

alias_add() {
  if [ "$NET_TOOL" = ifconfig ]; then
    run_privileged ifconfig "$IFACE" inet "$HUB_IP" netmask "$NETMASK" alias
  else
    run_privileged ip addr add "$HUB_IP/$PREFIX" dev "$IFACE"
  fi
}

alias_remove() {
  if [ "$NET_TOOL" = ifconfig ]; then
    run_privileged ifconfig "$IFACE" inet "$HUB_IP" -alias
  else
    run_privileged ip addr del "$HUB_IP/$PREFIX" dev "$IFACE"
  fi
}

IFACE="$(detect_iface || true)"
if [ -z "$IFACE" ]; then
  echo "cannot find parent iface (mac_host=${MAC_HOST:-unset} production.host=$PROD)" >&2
  [ -n "$PROD_ROUTE_HOST" ] || \
    echo "note: production.host is not a hostname or IP address; the route hint was skipped" >&2
  exit 1
fi

note_l2() {
  ether="$(iface_ether "$IFACE" || true)"
  if [ -n "$ether" ]; then
    echo "note: L2 MAC is still the Mac's $ether (CAP may merge rows by MAC)"
  else
    echo "note: L2 MAC is still the Mac's (CAP may merge rows by MAC)"
  fi
}

ping_state() {
  if xh_offline XH_LAN_IP_OFFLINE; then
    echo "skipped (offline)"
    return 0
  fi
  if ! command -v ping >/dev/null 2>&1; then
    echo "unavailable (ping not on PATH)"
    return 0
  fi
  # macOS ping -W is milliseconds; iputils is seconds.
  if [ "$NET_TOOL" = ip ]; then w=1; else w=1000; fi
  if ping -c1 -W "$w" "$HUB_IP" >/dev/null 2>&1; then
    echo ok
  else
    echo fail
  fi
}

# Numeric neighbour-table lookup (`arp -n` / `ip neigh show`) so no reverse DNS traffic runs.
arp_line() {
  _arp_out=""
  if command -v arp >/dev/null 2>&1; then
    _arp_out="$(arp -n "$HUB_IP" 2>/dev/null || true)"
  fi
  if [ -z "$_arp_out" ] && [ "$NET_TOOL" = ip ]; then
    _arp_out="$(ip neigh show to "$HUB_IP" 2>/dev/null || true)"
  fi
  if [ -z "$_arp_out" ]; then
    if command -v arp >/dev/null 2>&1 || [ "$NET_TOOL" = ip ]; then
      echo "none"
    else
      echo "none (arp unavailable)"
    fi
    return 0
  fi
  printf '%.200s\n' "$(printf '%s' "$_arp_out" | head -n 1)"
}

cmd_up() {
  if [ -n "$MAC_HOST" ] && [ "$HUB_IP" = "$MAC_HOST" ]; then
    if ip_on_iface "$IFACE" "$HUB_IP"; then
      echo "ok: $HUB_IP is the Mac primary on $IFACE (alias not required)"
      echo "iface=$IFACE ip=$HUB_IP"
      exit 0
    fi
    echo "error: local.host equals mac_host ($MAC_HOST) but it is not up on $IFACE" >&2
    echo "error: refusing to alias the Mac primary; fix the NIC/DHCP instead" >&2
    exit 1
  fi
  if ip_on_iface "$IFACE" "$HUB_IP"; then
    echo "ok: $HUB_IP already on $IFACE"
    echo "iface=$IFACE ip=$HUB_IP"
    note_l2
    exit 0
  fi
  alias_add
  if ! ip_on_iface "$IFACE" "$HUB_IP"; then
    echo "error: $HUB_IP not visible on $IFACE after $NET_TOOL" >&2
    exit 1
  fi
  echo "ok: $HUB_IP on $IFACE ping=$(ping_state)"
  echo "iface=$IFACE ip=$HUB_IP"
  note_l2
}

cmd_down() {
  if [ -n "$MAC_HOST" ] && [ "$HUB_IP" = "$MAC_HOST" ]; then
    echo "refusing to remove mac_host $MAC_HOST" >&2
    exit 1
  fi
  if ! ip_on_iface "$IFACE" "$HUB_IP"; then
    echo "ok: $HUB_IP not on $IFACE"
    exit 0
  fi
  alias_remove
  if ip_on_iface "$IFACE" "$HUB_IP"; then
    echo "error: $HUB_IP still on $IFACE after removal" >&2
    exit 1
  fi
  echo "ok: removed $HUB_IP from $IFACE"
  echo "note: left mac_host and other aliases (including .204) alone"
}

cmd_status() {
  echo "mac_host=${MAC_HOST:-unset}"
  echo "local.host=$HUB_IP"
  echo "iface=$IFACE"
  ether="$(iface_ether "$IFACE" || true)"
  if [ -n "$ether" ]; then
    echo "ether=$ether"
  fi
  if [ -n "$MAC_HOST" ] && [ "$HUB_IP" = "$MAC_HOST" ]; then
    echo "alias=not-required (advertise is Mac primary)"
    if ip_on_iface "$IFACE" "$HUB_IP"; then
      echo "primary=up"
    else
      echo "primary=down"
    fi
  elif ip_on_iface "$IFACE" "$HUB_IP"; then
    echo "alias=up"
  else
    echo "alias=down"
  fi
  echo "ping=$(ping_state)"
  echo "arp: $(arp_line)"
}

case "$CMD" in
  up) cmd_up ;;
  down) cmd_down ;;
  status) cmd_status ;;
esac
