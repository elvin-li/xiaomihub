#!/bin/sh
# Optional IPv4 alias for hub.yaml local.host on the Mac LAN NIC.
# When local.host equals mac_host (.206), advertise is the Mac primary
# and an alias is not required. Does not require en7. Never removes mac_host.
#
# Read paths (status, which is also the no-arg default) never touch the NIC;
# only an explicit `up` adds the alias and only an explicit `down` removes it.
# Works with BSD/macOS ifconfig or Linux iproute2 (ip); every subcommand
# exits 127 with a clear message when neither (or python3) is on PATH, and 4
# when lib/hubconf.py itself cannot answer a hub.yaml lookup. Nothing is
# changed on either path.
#
# XH_OFFLINE=1 / XH_LAN_IP_OFFLINE=1 skip the one thing here that puts a packet
# on the LAN: the `ping` of local.host in the status report (and in the `up`
# success line). The alias itself is still added or removed by an explicit
# up/down, and the neighbour-table read sends nothing either way.
set -eu

usage() {
  echo "usage: $0 up|down|status" >&2
}

# Parse first: help and usage errors are plain shell and must keep working
# (with their usual exit codes) even on a box without python3 or net tools.
# The count, not `${1:-status}`. The guard below was added because a word
# *after* the subcommand was dropped and the command that ran was not the
# command on the line; the subcommand slot itself still read a blank word as no
# word at all, so `xh ip ""` ran the status — which hands local.host to `ping`
# and `arp` — out of the one spelling of "the subcommand I meant to pass is
# missing". scripts/lan.sh exec's this script with "$@", so neither layer saw
# it. A *missing* subcommand still means the read-only status.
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
    # Named, like scripts/lan.sh and scripts/role.sh: bare usage says nothing at
    # all about a subcommand that is a blank word.
    echo "$0: unknown subcommand '$CMD'" >&2
    usage
    exit 2
    ;;
esac

# None of the three subcommands takes an argument, and only $CMD was ever read.
# Every word after it was dropped, so the command that ran was not the command
# on the line — and two of the three do their work as root:
#
#   * `xh ip down --dry-run` removed the alias. `sudo ifconfig en0 inet
#     192.168.1.204 -alias` was issued, the address came off the NIC, and the
#     exit status was 0, which is also what a real dry run would have printed;
#   * `xh ip up 192.168.1.250` aliased local.host (.204). The address the
#     operator typed appears nowhere in the output — the header of this file
#     says the address comes from hub.yaml, and there is no argument for it —
#     so "ok: 192.168.1.204 on en0" is the only sign the value was ignored.
#
# scripts/lan.sh already refuses this for its own no-argument subcommands
# (`argless`, added because `xh lan stop --help` tore the LAN plane down);
# `xh lan ip` exec's this script with "$@" and neither layer looked. Same shape
# and the same exit 2 as there, and still plain shell above the python3 /
# ifconfig preflight, so a bare box gets the usage error rather than a 127.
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

# Dependency preflight: every subcommand reads hub.yaml (python3) and the NIC
# state (ifconfig or ip). One clear 127 before anything else runs, so a bare
# box gets "tool missing" instead of a misleading "cannot find parent iface".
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

# lib/hubconf.py is what the interpreter checked above is asked to run, and the
# three reads below are plain assignments — so under `set -e` a module that
# cannot answer ended the command there with python's own status and its own
# traceback:
#
#   * no lib/hubconf.py at all (an incomplete checkout) exited 2, which in this
#     script means a usage error — an unknown subcommand, a trailing word — or
#     `sudo -n` having no cached credentials. So an operator was told they had
#     typed the command wrong;
#   * a syntax error inside it exited 1, which here means a refusal that named a
#     key ("local.host is not a canonical unicast IPv4 address", "refusing to
#     remove mac_host"), printed with no key named.
#
# Neither said the thing that matters on a mutating path, which the refusals
# above and the preflight below both take care to say: nothing was changed.
#
# Exit 4 and the same wording as scripts/status.sh, which answers this exact
# case with this exact code ("the interpreter is there, the tree it needs is
# not") through this exact key: hubconf.get() answers an absent key with the
# caller default, so asking for one that does not exist reaches every line of
# the module without depending on, or restating, any real value.
#
# A hub.yaml that is absent, malformed, binary or a directory is deliberately
# not this case, for the reason status.sh gives: hubconf falls back to the
# caller default and answers 0 for all of them, and `local.host missing in
# hub.yaml` below is this script's own answer for the value being unusable.
if ! xh_py xh.hubconf_preflight ok >/dev/null 2>&1; then
  echo "lan-ip.sh: lib/hubconf.py could not answer a hub.yaml lookup (incomplete checkout?)" >&2
  echo "lan-ip.sh: local.host, local.mac_host and production.host are all read through it; nothing was changed" >&2
  exit 4
fi

HUB_IP_RAW="$(xh_py local.host)"
MAC_HOST_RAW="$(xh_py local.mac_host)"
PROD="$(xh_py production.host 192.168.1.202)"
# detect_iface asks the routing table which interface would carry traffic to
# production.host, and `route -n get` / `ip route get` resolve a name before
# they answer. So a hub.yaml value that is not a host is a DNS lookup — egress
# — out of a command whose read paths are documented as never touching
# anything but the NIC, and a leading "-" is an option to route rather than a
# target. Same grammar scripts/peers.py and scripts/status.sh apply to this
# key; an unusable value simply drops the route hint, which detect_iface
# already treats as "no answer" and falls through.
PROD_ROUTE_HOST="$(xh_host "$PROD" '' || true)"
NETMASK="255.255.255.0"
PREFIX=24 # iproute2 spelling of NETMASK

if [ -z "$HUB_IP_RAW" ]; then
  echo "local.host missing in hub.yaml" >&2
  exit 1
fi

# local.host is the address this command assigns to a NIC and removes from one,
# and production.host was not the only unchecked value here. It reaches:
#
#   * `sudo ifconfig <iface> inet $HUB_IP netmask 255.255.255.0 alias` and
#     `sudo ip addr add $HUB_IP/24 dev <iface>` — as root, and printed verbatim
#     for the operator to run by hand when `sudo -n` has no cached credentials;
#   * `ping -c1 -W <n> $HUB_IP` and `arp -n $HUB_IP` in cmd_status, which is
#     the no-arg default and is documented as touching nothing but the NIC. A
#     name there is a DNS lookup — the same egress the route hint above is kept
#     away from — and a leading "-" is an option to ping and to arp rather than
#     a target.
#
# There is no safer default: aliasing 192.168.1.206 because hub.yaml named
# something else is not one, so an unusable value is a refusal that names the
# key, like the refused port and host in scripts/status.sh. Bounded, because a
# hand-edited hub.yaml can make this value arbitrarily long.
HUB_IP="$(xh_ipv4 "$HUB_IP_RAW" '' || true)"
if [ -z "$HUB_IP" ]; then
  echo "lan-ip.sh: local.host is not a canonical unicast IPv4 address: $(printf '%.64s' "$HUB_IP_RAW")" >&2
  echo "lan-ip.sh: it would be assigned to a NIC and handed to ping/arp; nothing was changed" >&2
  exit 1
fi

# mac_host is the guard that keeps up/down off the Mac's own primary address,
# and it was a string compare. Every alternate spelling of the same host —
# "192.168.001.206", "192.168.1.206.", "0xc0.0xa8.0x1.0xce", "3232235982" —
# compares unequal to a canonical local.host, so `down` walked past "refusing
# to remove mac_host" and issued `sudo ifconfig en0 inet 192.168.1.206 -alias`
# on the primary, and `up` aliased it. Both are the thing the header of this
# file says it never does. Folding both keys through one grammar is what makes
# the comparison a claim about the host rather than about the text.
#
# An *unset* mac_host stays what it always was: hub.yaml documents the key as
# optional, and "no Mac primary to protect" is a legitimate configuration. A
# value that is set but unusable is not — it means we cannot tell whether
# local.host is the primary, and the answer to that is not to touch the NIC.
MAC_HOST=""
if [ -n "$MAC_HOST_RAW" ]; then
  MAC_HOST="$(xh_ipv4 "$MAC_HOST_RAW" '' || true)"
  if [ -z "$MAC_HOST" ]; then
    echo "lan-ip.sh: local.mac_host is not a canonical unicast IPv4 address: $(printf '%.64s' "$MAC_HOST_RAW")" >&2
    echo "lan-ip.sh: cannot tell whether local.host is the Mac primary; nothing was changed" >&2
    exit 1
  fi
fi

# In scripts/lib.sh, because scripts/status.sh needs the same read and had a
# bare `ifconfig` instead — so on a box with iproute2 and no net-tools its
# advertise line reported the alias this script had just added as absent. The
# already-resolved $NET_TOOL is passed through so the preflight above stays the
# one place that decides which tool this run uses.
iface_holding() {
  xh_iface_holding "$1" "$NET_TOOL"
}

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
  mac_iface="$(iface_holding "$MAC_HOST" || true)"
  if [ -n "$mac_iface" ]; then
    echo "$mac_iface"
    return 0
  fi
  route_iface="$(iface_route "$PROD_ROUTE_HOST" || true)"
  if [ -n "$route_iface" ]; then
    echo "$route_iface"
    return 0
  fi
  # en7 is the Mac USB NIC; only meaningful on the ifconfig (macOS) path.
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
  # Never prompt. sudo -n true first; if that fails, print the exact command.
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
  # Say which of the two hints was unavailable rather than leaving the operator
  # to wonder why the routing table was not consulted.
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

# The one thing in this file that puts a packet on the LAN, and it had no
# offline switch. `ping -c1` of local.host runs from cmd_status — which is the
# no-argument default, and which the header of this file documents as a read
# path — so `XH_OFFLINE=1 xh ip` sent ICMP to a LAN address out of the command
# an operator reaches for when they want to know what is configured.
#
# That is the same hole scripts/status.sh's curl had: "peers.py, meshctl and the
# device list all honour XH_OFFLINE; this curl did not, so `XH_OFFLINE=1 xh
# status` still reached 192.168.1.202 — the one thing the switch exists to
# prevent". README calls the switch a floor, and a floor with a hole in it is
# worse than either answer, because the operator has already checked that `xh
# peers` and `xh devices` honour it.
#
# XH_LAN_IP_OFFLINE is this file's scoped name for the same intent, spelled the
# way every other reader in the repo spells its own (XH_STATUS_OFFLINE,
# XH_PEERS_OFFLINE, XH_MESH_OFFLINE, XH_DEVICE_LIST_OFFLINE).
#
# Deliberately the probe and not the NIC: `up` and `down` are explicit
# mutations the operator asked for by name, and the switch is about traffic this
# process originates, so they still add and remove the alias. What they stop
# claiming is a reachability answer nobody measured — the `ping=` field is part
# of cmd_up's success line too.
#
# `arp`/`ip neigh` are left alone on purpose: they read the local neighbour
# table and send nothing, and $HUB_IP has already been folded to a canonical
# IPv4 literal by xh_ipv4, so there is no name for either to resolve. That was
# true of the target and not of the answer -- see arp_line(), which had a
# fallback that resolved the address it was given back to a name.
ping_state() {
  if xh_offline XH_LAN_IP_OFFLINE; then
    echo "skipped (offline)"
    return 0
  fi
  if ! command -v ping >/dev/null 2>&1; then
    echo "unavailable (ping not on PATH)"
    return 0
  fi
  # macOS ping -W is milliseconds; iputils (the Linux/ip case) is seconds.
  if [ "$NET_TOOL" = ip ]; then w=1; else w=1000; fi
  if ping -c1 -W "$w" "$HUB_IP" >/dev/null 2>&1; then
    echo ok
  else
    echo fail
  fi
}

# The neighbour table, numerically. `-n` is not an option here, it is the whole
# reason this is a read that sends nothing.
#
# The fallback used to be a bare `arp "$HUB_IP"` for when `arp -n` exited
# non-zero, and without `-n` arp displays addresses *symbolically* — a reverse
# DNS lookup for a LAN address, from `xh ip` with no subcommand, which the header
# of this file documents as a read path and the comment above ping_state
# documents as sending nothing either way. It was not even reached rarely: BSD
# arp — the macOS one this script is written for, en0/en7 — exits 1 when the
# address has no entry, which is the ordinary state of local.host before `up`
# runs. So the common case of the default subcommand put a query on the wire,
# and XH_OFFLINE did not stop it because the switch is applied to the ping and
# this read was believed not to need it.
#
# It bought nothing either: BSD arp prints the same "-- no entry" line with and
# without `-n`, so the fallback's only effect was the resolution. `ip neigh
# show` is numeric unless asked otherwise, so it is the second try now, for a
# box with a stubbed or failing arp and iproute2 present.
#
# First line and bounded, like the hub.yaml values above: this goes into a
# single `arp: ...` line, a multi-line answer would break that shape, and the
# length of what a tool prints is not this script's to assume.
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
    # advertise is the Mac primary; never add (or re-add) it as an alias.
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
