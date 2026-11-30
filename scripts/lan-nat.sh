#!/bin/sh
# DNAT OrbStack VM outbound 中枢:{18883,873} onto the Mac splice.
# production.host is the WHC CAP *and* the last-resort 中枢; the live
# :18883 moves between that CAP and another router on the same LAN.
# XH_CENTRAL_HOST / XH_LAN_NAT_DST / 192.168.1.202. Never DNAT the geek
# UI port. Host-network + NET_ADMIN. Never publishes a listener. Idempotent.
#
# alpine:3.20 has no python and no lib/, so this script cannot import
# lib/central_host.py. `xh up` resolves on the Mac and passes
# XH_CENTRAL_HOST in. Re-check cannot probe a second hardcoded router
# (the last-resort literal is the only address we may write). The Mac
# observer already refreshes data/local/production-central.seen (same
# `<ts> <ip>` / 45s TTL as lib/central_host); re-read that file and
# move the DNAT only when the address actually changes. Add the new
# rule before deleting the old one so a swap never leaves a gap.
set -eu

DST="${XH_CENTRAL_HOST:-${XH_LAN_NAT_DST:-192.168.1.202}}"
TO="${MDNS_REFLECT_BIND:-${XH_LAN_NAT_TO:-192.168.139.3}}"
MQTT=18883
RSYNC=873
# Mac cannot bind privileged 873; splice listens 10873 and dials central:873.
RSYNC_TO=10873
# Same 45s TTL as lib/central_host.SEEN_TTL_S / gw_runlevel production_seen.
SEEN_TTL_S=45
SEEN="${XH_PRODUCTION_SEEN_FILE:-/xh-local/production-central.seen}"
CHECK_S="${XH_LAN_NAT_CHECK_S:-15}"
case "$CHECK_S" in
  [1-9]|[1-9][0-9]|[1-9][0-9][0-9]) ;;
  *) CHECK_S=15 ;;
esac

usage() {
  echo "usage: lan-nat.sh"
  echo "DNAT OUTPUT+PREROUTING <central>:{$MQTT,$RSYNC} -> $TO."
  echo "central is XH_CENTRAL_HOST, else XH_LAN_NAT_DST, else 192.168.1.202."
  echo "Re-checks $SEEN every ${CHECK_S}s and moves DNAT when the 中枢 moves."
  echo "Takes no arguments. Never DNATs the geek UI port. Never publishes a listener."
}

if [ $# -gt 0 ]; then
  case "$1" in
    -h|--help|help) usage; exit 0 ;;
  esac
  echo "lan-nat: unexpected argument '$1' (lan-nat takes none)" >&2
  usage >&2
  exit 2
fi

case "$TO" in
  0.0.0.0|192.168.1.204|192.168.1.206|192.168.139.2|"")
    echo "lan-nat: refusing DNAT target '$TO'" >&2
    exit 1
    ;;
esac

# Unicast IPv4 the OUTPUT/PREROUTING match can use, never this box.
# First-octet 1..223 matches lib/central_host.ipv4 (0.0.0.0/8, multicast out).
#
# Two refusal lists, and empty appears only in the first. It belongs with the
# addresses -- "no destination at all" is the same case as "this box" -- and
# repeating it in the shape list below is what ShellCheck reads as SC2221/SC2222:
# a pattern that can never match because the one above already did.
dst_ok() {
  case "$1" in
    0.0.0.0|127.*|192.168.1.204|192.168.1.206|"") return 1 ;;
    *[!0123456789.]*|.*|*.|*..*) return 1 ;;
  esac
  _n=0
  _rest="$1"
  _first=""
  while [ -n "$_rest" ]; do
    _n=$((_n + 1))
    [ "$_n" -le 4 ] || return 1
    case "$_rest" in
      *.*) _oct="${_rest%%.*}"; _rest="${_rest#*.}" ;;
      *) _oct="$_rest"; _rest="" ;;
    esac
    case "$_oct" in
      ''|0?*|*[!0123456789]*) return 1 ;;
    esac
    [ "${#_oct}" -ge 1 ] && [ "${#_oct}" -le 3 ] || return 1
    [ "$_oct" -le 255 ] 2>/dev/null || return 1
    if [ "$_n" -eq 1 ]; then
      _first="$_oct"
    fi
  done
  [ "$_n" -eq 4 ] || return 1
  [ "$_first" -ge 1 ] 2>/dev/null && [ "$_first" -le 223 ] 2>/dev/null || return 1
  return 0
}

if ! dst_ok "$DST"; then
  echo "lan-nat: refusing DNAT destination '$DST' (this box / not a central)" >&2
  exit 1
fi

to_port() {  # $1=dport on the 中枢
  case "$1" in
    "$MQTT") echo "$MQTT" ;;
    "$RSYNC") echo "$RSYNC_TO" ;;
    *) echo "$1" ;;
  esac
}

rule() {  # $1=chain $2=dport  -> iptables args after -t nat
  echo "-p" "tcp" "-d" "$DST" "--dport" "$2" "-j" "DNAT" "--to-destination" "$TO:$(to_port "$2")"
}

print_rules() {
  for chain in OUTPUT PREROUTING; do
    for port in "$MQTT" "$RSYNC"; do
      echo "iptables -t nat -A $chain $(rule "$chain" "$port")"
    done
  done
}

# Same shape lib/central_host.read_seen / gw_runlevel production_seen
# require: `<ts> <ip>` and nothing else. A symlink, extra field, or
# non-digit ts is not a heartbeat. Stale/missing: keep the current DST
# (do not flap back to the last-resort and do not drop the rule).
read_seen_host() {
  [ -f "$SEEN" ] || return 0
  [ -h "$SEEN" ] && return 0
  _line=""
  IFS= read -r _line <"$SEEN" || true
  [ -n "$_line" ] || return 0
  _ts="${_line%% *}"
  _ip="${_line#* }"
  [ "$_ts" != "$_line" ] || return 0
  case "$_ip" in
    *' '*) return 0 ;;
  esac
  case "$_ts" in
    ''|0?*|*[!0123456789]*) return 0 ;;
  esac
  [ "${#_ts}" -le 10 ] || return 0
  dst_ok "$_ip" || return 0
  _now="$(date +%s)"
  case "$_now" in
    ''|0?*|*[!0123456789]*) return 0 ;;
  esac
  _age=$((_now - _ts))
  [ "$_age" -ge 0 ] && [ "$_age" -le "$SEEN_TTL_S" ] || return 0
  printf '%s\n' "$_ip"
}

if [ "${XH_LAN_NAT_DRY_RUN:-}" = 1 ]; then
  print_rules
  echo "lan-nat: re-check $SEEN every ${CHECK_S}s"
  exit 0
fi

if ! command -v iptables >/dev/null 2>&1; then
  if command -v apk >/dev/null 2>&1; then
    apk add --no-cache iptables
  fi
fi
if ! command -v iptables >/dev/null 2>&1; then
  echo "lan-nat: iptables missing after apk add; fail closed" >&2
  exit 1
fi

apply() {
  chain="$1"
  port="$2"
  # shellcheck disable=SC2046
  while iptables -t nat -D "$chain" $(rule "$chain" "$port") 2>/dev/null; do
    :
  done
  # shellcheck disable=SC2046
  iptables -t nat -A "$chain" $(rule "$chain" "$port")
}

drop() {
  chain="$1"
  port="$2"
  # shellcheck disable=SC2046
  while iptables -t nat -D "$chain" $(rule "$chain" "$port") 2>/dev/null; do
    :
  done
}

apply_mqtt_rsync() {
  for chain in OUTPUT PREROUTING; do
    apply "$chain" "$MQTT"
    apply "$chain" "$RSYNC"
  done
}

drop_mqtt_rsync() {
  for chain in OUTPUT PREROUTING; do
    drop "$chain" "$MQTT"
    drop "$chain" "$RSYNC"
  done
}

# Add the new DST rules before deleting the old ones so a swap never
# leaves OUTPUT/PREROUTING with no 中枢 DNAT.
move_dst() {  # $1=new central
  new="$1"
  old="$DST"
  DST="$new"
  apply_mqtt_rsync
  DST="$old"
  drop_mqtt_rsync
  DST="$new"
}

apply_mqtt_rsync

# Observer unicasts 202's mDNS onto VM 139.2:15353 (MDNS_REFLECT_PORT).
# Remove any legacy DNAT that rewrote mDNS to 192.168.1.206:5353: unicast to
# the 5353 wildcard sockets is hash-split with luci_shim, so vendor mdnsd
# starves (and rejects loopback-delivered copies as interface mismatch).
while iptables -t nat -D PREROUTING -p udp -d 192.168.139.2 --dport 5353 \
    -j DNAT --to-destination 192.168.1.206:5353 2>/dev/null; do
  :
done
while iptables -t nat -D PREROUTING -p udp -d 192.168.139.2 --dport 15353 \
    -j DNAT --to-destination 192.168.1.206:5353 2>/dev/null; do
  :
done

# Mac-side miio relay (lan.miio_pass) unicasts LAN hellos onto VM
# 192.168.139.2:54321; nothing listens there. DNAT onto 192.168.1.206:54321
# where luci miio_lan answers. conntrack re-sources the reply to 139.2:54321
# so the relay maps it back to the real client. Idempotent.
while iptables -t nat -D PREROUTING -p udp -d 192.168.139.2 --dport 54321 \
    -j DNAT --to-destination 192.168.1.206:54321 2>/dev/null; do
  :
done
iptables -t nat -A PREROUTING -p udp -d 192.168.139.2 --dport 54321 \
    -j DNAT --to-destination 192.168.1.206:54321
echo "lan-nat: PREROUTING 192.168.139.2:54321 -> 192.168.1.206:54321 (miio)"

echo "lan-nat: OUTPUT+PREROUTING $DST:{$MQTT,$RSYNC} -> $TO"

# Mac observer cannot deliver UDP/5353 into the VM (0 PREROUTING hits).
# Inject on 15353, then re-send as link-local multicast 224.0.0.251:5353 out
# eth0. Multicast is replicated to every group member (luci AND vendor mdnsd),
# and the looped copy arrives on eth0, the interface mdnsd registered, so
# SocketDataReady accepts it (TTL must be 255 for mDNS).
# Empty pid: socat was never started (no binary, no apk). That skip is
# not a crash; only a pid we launched and then lost is. Backgrounded so
# the re-check loop can own the foreground; a dead reflector is the only
# path vendor mdnsd has to the 中枢, and sitting green with it gone is
# how the box stops being recognized (compose restarts us instead).
#
# UDP4-RECVFROM,fork (used here through the night of 2026-08-31) handles
# each arriving datagram in its own sub-process, synchronized with the
# parent over SIGUSR1/SIGCHLD so neither side re-reads the same packet
# still sitting in the kernel queue. That handshake is what was misfiring:
# the log filled with "waitpid(-1, {}, WNOHANG): no child has exited"
# until socat's own socketpair() ran out of descriptors and the container
# died — every ~30s, for hours, on the live LAN. UDP-RECV takes datagrams
# from multiple peers with no per-peer child and no such handshake to
# misfire; -u matches its read-only direction (this relay never replies).
SOCAT_PID=""
if command -v socat >/dev/null 2>&1 || command -v apk >/dev/null 2>&1; then
  command -v socat >/dev/null 2>&1 || apk add --no-cache socat
fi
if command -v socat >/dev/null 2>&1; then
  socat -u UDP4-RECV:15353,bind=192.168.139.2 \
      UDP4-SENDTO:224.0.0.251:5353,ip-multicast-ttl=255,ip-multicast-if=192.168.1.206 &
  SOCAT_PID=$!
  echo "lan-nat: UDP 192.168.139.2:15353 -> 224.0.0.251:5353 (mcast ttl=255)"
fi

echo "lan-nat: re-check $SEEN every ${CHECK_S}s"

# Stay running so compose / xh role retry see the container as up.
# Re-read the observer heartbeat; rewrite only when the address changes.
while :; do
  sleep "$CHECK_S"
  if [ -n "$SOCAT_PID" ]; then
    # jobs reaps a dead child so kill -0 does not treat a zombie as live.
    jobs >/dev/null 2>&1 || true
    if ! kill -0 "$SOCAT_PID" 2>/dev/null; then
      echo "lan-nat: socat died; 15353 -> multicast reflect stopped (vendor mdnsd cannot see the 中枢)" >&2
      exit 1
    fi
  fi
  new="$(read_seen_host || true)"
  if [ -z "$new" ] || [ "$new" = "$DST" ]; then
    continue
  fi
  old="$DST"
  move_dst "$new"
  echo "lan-nat: central $old -> $new"
  echo "lan-nat: OUTPUT+PREROUTING $DST:{$MQTT,$RSYNC} -> $TO"
done
