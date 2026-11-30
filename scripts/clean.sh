#!/bin/sh
# Core units up (miot_central, sidecar, ot_host, xh_lan_nat); then disarm LAN
# (flag + leftover xiaomihub_lan). sidecar stays up — xh_stop_lan never
# docker-stops it. Identity HTTP is the default plane.
set -eu
ROOT="$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)"
# shellcheck source=lib.sh
. "$ROOT/scripts/lib.sh"
cd "$ROOT"

# echo and not `cat <<EOF`: clean.sh is exercised on a PATH holding nothing but
# dirname (see scripts/test-init.sh), and help must keep working there.
usage() {
  echo "usage: xh clean"
  echo "Core units up (miot_central + sidecar + ot_host + xh_lan_nat), then disarm LAN sockets and rm leftover xiaomihub_lan. Takes no arguments."
}

# Same hole as scripts/up.sh, which this script then runs: no argv was read, so
# `xh clean --help` brought the core units up and took the LAN plane down. That
# is more than up.sh alone does — xh_stop_lan below stops and removes
# xiaomihub_lan — out of a word that means "do nothing yet". Plain shell and
# ahead of the docker checks, so help answers on a box with no docker.
#
# Counted rather than tested through `${1:-}`: that expansion reads a blank word
# as an absent argument, so `xh clean ""` still brought the core units up and
# took the LAN plane down.
if [ $# -gt 0 ]; then
  case "$1" in
    -h|--help|help) usage; exit 0 ;;
  esac
  echo "clean: unexpected argument '$1' (clean takes none)" >&2
  usage >&2
  exit 2
fi

# Mac-side supervisor (xh-mac) plus leftover ota-apply / per-worker pidfiles.
# Reap even when docker is missing: they are host python, not containers.
stop_host_pidfile() {
  _pf="$1"
  if [ -h "$_pf" ]; then
    rm -f "$_pf"
    return 0
  fi
  [ -f "$_pf" ] || return 0
  _pid=""
  IFS= read -r _pid 2>/dev/null <"$_pf" || :
  case "$_pid" in
    '' | 0* | *[!$XH_DIGITS]*) _pid="" ;;
  esac
  if [ "${#_pid}" -gt 20 ]; then
    _pid=""
  fi
  if [ -n "$_pid" ] && kill -0 "$_pid" 2>/dev/null; then
    kill -TERM "$_pid" 2>/dev/null || true
  fi
  rm -f "$_pf"
}
stop_ota_apply() {
  stop_host_pidfile "$ROOT/data/local/ota-apply.pid"
}
stop_prod_splice() {
  stop_host_pidfile "$ROOT/data/local/prod-splice.pid"
}
stop_xh_mac() {
  stop_host_pidfile "$ROOT/data/local/xh-mac.pid"
}
stop_legacy_mac() {
  stop_host_pidfile "$ROOT/data/local/mesh-up.pid"
  stop_host_pidfile "$ROOT/data/local/central-pass.pid"
  stop_host_pidfile "$ROOT/data/local/mdns-advertise.pid"
  stop_host_pidfile "$ROOT/data/local/mdns-observer.pid"
  stop_host_pidfile "$ROOT/data/local/miio-pass.pid"
}
# Supervisor first so it SIGTERMs children; then leftover pidfiles from the
# pre-supervisor daemons and from up.sh (ota-apply, prod-splice).
stop_xh_mac
stop_ota_apply
stop_prod_splice
stop_legacy_mac

# Without docker (or with the daemon down) no containers can be running, so
# there is nothing to clean. Say so and exit 0 instead of letting set -e trip
# over up.sh's hard failure or a "Cannot connect to the Docker daemon" error.
if ! command -v docker >/dev/null 2>&1; then
  echo "clean: docker not installed — nothing to clean (no containers can be running)"
  exit 0
fi
if ! docker info >/dev/null 2>&1; then
  echo "clean: docker unreachable (daemon not running?) — nothing to clean"
  exit 0
fi

# The teardown is not conditional on the bring-up. Under `set -eu` a failing
# up.sh aborted this script at the line above, so xh_stop_lan never ran — and
# stopping the LAN-profile leftovers is the half of `xh clean` that up.sh does
# not do at all. Every way up.sh exits non-zero is a way to reach it with the
# LAN plane still up: python3 missing, central_docker.tar/.zip absent,
# inventory.json left behind as a directory by an earlier docker run, a failed
# unzip / docker import, a `docker compose up` that could not start the core
# units. So `xh clean` on a checkout without the vendor rootfs printed one
# error and left xiaomihub_lan running, which is the one container this command
# exists to remove.
#
# Order is unchanged — up.sh still runs first, and it is still the only thing
# here that starts anything. xh_stop_lan cannot arm LAN: it only removes the
# arm flag, SIGUSR1s sidecar, and `docker rm`s leftover names. Nothing here
# reads or writes lan_plane.enabled. So the teardown moving from "on success"
# to "always" can only ever leave LAN more off than before, which is the
# direction the default sits in.
UP_RC=0
# Do not start a fresh apply watcher just to reap it below. Leftover
# pidfiles from a previous `xh up` were already SIGTERM'd above.
XH_OTA_APPLY=0 "$ROOT/scripts/up.sh" || UP_RC=$?
stop_xh_mac
stop_ota_apply
stop_prod_splice
stop_legacy_mac
xh_stop_lan
# Pre-rename leftovers: restart: unless-stopped, so they come back unless
# docker rm. up.sh also reaps these; listed here too because a failed up.sh
# used to skip that line (and used to skip xh_vendor entirely: it is still
# in the compose file, so --remove-orphans will not take it). ot_host is a
# current service, not a leftover.
docker rm -f xiaomihub_lan xiaomihub_identity_panel xiaomihub_miio_lan \
  xiaomihub_mdns xiaomihub_central_link xh_mdnsd xh_mdns_observer \
  xh_miio_bt xiaomihub_luci_shim xh_vendor >/dev/null 2>&1 || true
# The old success line was unreachable on a failed up.sh, so it never lied —
# but now that the teardown runs either way there are two outcomes to tell
# apart, and only one of them has the core units running. up.sh's own status is
# preserved rather than folded into the teardown's: a caller testing for it
# still sees why the bring-up failed.
if [ "$UP_RC" != 0 ]; then
  echo "clean: leftover LAN containers removed, but up.sh failed (exit $UP_RC);" \
       "miot_central + sidecar + ot_host + xh_lan_nat may not be running" >&2
  exit "$UP_RC"
fi
echo "clean: miot_central + sidecar + ot_host + xh_lan_nat (LAN disarmed, leftover xiaomihub_lan removed)"
