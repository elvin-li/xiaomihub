#!/bin/sh
# WHC auto-role via lib/mesh_role.py. `gw` prints the old secondary/gw_role text.
set -eu
ROOT="$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)"
# shellcheck source=lib.sh
. "$ROOT/scripts/lib.sh"

# Plain shell only (no python, no hub.yaml) so help works on a bare box.
usage() {
  cat <<'EOF'
usage: role.sh [show|status|sync|reset|join|gw|retry]

exit codes: 0 ok; 1 join ran but did not reach re; 2 usage error, unknown
subcommand, join refused, or retry preconditions missing; 3 the role state
could not be written; 4 hub.yaml missing; 127 python3 missing
EOF
}

cmd_gw() {
  # Each of these is a `$(...)` whose helper deliberately preserves the reader's
  # exit status, so under `set -e` a lib/hubconf.py that cannot answer — an
  # incomplete checkout, a syntax error in it — aborted cmd_gw before its first
  # echo and the whole report vanished. That is the same failure the DID read
  # below was fixed for, three lines earlier and for three more values; the
  # python3 and hub.yaml preflights at the bottom of this file cannot see it,
  # because the interpreter is there and the file is there and it is the reader
  # in between that is broken. scripts/status.sh answers that case with a
  # preflight of its own (exit 4, "lib/hubconf.py could not answer a hub.yaml
  # lookup") because every section it prints needs the answer; this report needs
  # it for two lines out of six, so it prints the rest and says so once.
  #
  # The values are still the ones to name: each helper falls back to the
  # built-in default when the read produced nothing, and that default is
  # exactly what identity_store and gw_runlevel fall back to as well — so the
  # report keeps agreeing with the gates, which is the whole reason these
  # helpers exist.
  HUB_READ=0
  PROD="$(xh_prod_host)" || HUB_READ=$?
  PROD_DID="$(xh_prod_did)" || HUB_READ=$?
  # 160.0.0 is hub.yaml local.priority, not a property of this script.
  # lan/mdns_advertise.py publishes whatever that key says as the `version=`
  # value in the _miot-central TXT record, so the line below used to assert
  # that this box loses an election its own advertisement would win — one
  # screen above the peers.py JSON, which now reports the configured number.
  # xh_hub_named because this is a value to name and not one to dial: absent
  # or blank is the documented default the advertiser falls back to.
  LOCAL_PRI="$(xh_hub_named local.priority 160.0.0)" || HUB_READ=$?
  DINFO="$ROOT/identity/current/dinfo.json"
  if [ "$HUB_READ" != 0 ]; then
    echo "hub.yaml: lib/hubconf.py could not answer a lookup (incomplete checkout?);" \
         "the production and priority values below are the built-in defaults"
  fi

  # `container_role: unknown` was one word for five different states, and
  # scripts/status.sh — the command that prints this report — already splits the
  # first two of them in its own compose section ("docker: not installed",
  # "docker: unreachable"). They are not the same news: a read that could not
  # happen for want of a docker binary, a daemon that is down, a container that
  # was never started, and a container that is up and has simply never recorded
  # a level all send an operator somewhere different, and "unknown" sent them to
  # look at the wrong one. This is the reporting half of the same disagreement
  # the DID and priority lines here were fixed for — a status command that says
  # less than the command wrapping it is worse than no status command.
  #
  # `docker inspect` and not a second `docker exec`: exec answers 1 both for
  # "no such container" and for a `cat` that found no file, so the two states
  # most worth telling apart are exactly the two its exit status cannot. The
  # format string asks one question and the answer is compared, never eval'd.
  # A container that exists but is stopped and one that was never created get
  # the same line, because they take the same fix.
  ROLE=""
  ROLE_STATE=""
  if ! command -v docker >/dev/null 2>&1; then
    ROLE_STATE="unknown (docker is not installed, so no container can be running)"
  elif ! docker info >/dev/null 2>&1; then
    ROLE_STATE="unknown (docker is unreachable — daemon not running?)"
  elif [ "$(docker inspect -f '{{.State.Running}}' miot_central 2>/dev/null || true)" != true ]; then
    ROLE_STATE="unknown (miot_central is not running — xh up)"
  elif ! ROLE="$(docker exec miot_central cat /data/local/gw_role 2>/dev/null)"; then
    ROLE_STATE="unknown (no readable /data/local/gw_role in miot_central)"
  fi
  # The value is named rather than echoed back when it is not one of the levels
  # gw_runlevel.local writes, for the reason the priority line below gives about
  # its own key: /data/local is a bind mount of the host's data/local, so a hand
  # edit can make this string arbitrarily long and can put a newline in it — and
  # this report is read through `sed -n '1,6p'` in scripts/status.sh, where an
  # extra line silently pushes a real one off the end. The five names come from
  # the header of scripts/gw_runlevel.local.
  if [ -z "$ROLE_STATE" ]; then
    case "$ROLE" in
      unbind|bind|primary|secondary|none|blocked-primary)
        ROLE_STATE="$ROLE"
        ;;
      "")
        ROLE_STATE="empty (gw_runlevel.local has not recorded a level yet)"
        ;;
      *)
        ROLE_STATE="unrecognised (not one of unbind, bind, primary, secondary, none, blocked-primary)"
        ;;
    esac
  fi
  # The status is checked, not just the output. `$(...)` keeps stdout and
  # throws the exit status away, so a read that failed after parsing looked
  # exactly like a dinfo.json with no DID in it — and this command reports no
  # DID as `state: unbind`, which is the report the gates on the box would
  # disagree with. scripts/miio_bind_local.sh and scripts/activate-identity.sh
  # check the same helper the same way, for the same reason; this reader did
  # not. Under `set -e` an unchecked failure was worse still: the substitution
  # aborted cmd_gw before its first echo, so the whole report vanished.
  DID_READ=0
  DID="$(xh_dinfo_did "$DINFO")" || DID_READ=$?
  # Derived from the two numbers it names, not written out. Reading
  # local.priority above closed half of this: the line printed the configured
  # number and then asserted "secondary" about it regardless, so
  # `local.priority: 200.0.0` had the first line of this report say this box
  # loses an election its own advertisement wins — one screen above the
  # peers.py JSON, whose `election` sentence says the opposite because it is
  # derived. The whole reason to read the key is that the claim stops being
  # true when the key changes.
  #
  # Report-only: nothing here advertises or dials either value, and the
  # production number has no hub.yaml key (see XH_PRIMARY_PRIORITY).
  #
  # A value that is not a priority is named as one this command will not rank
  # rather than printed back — a hand-edited hub.yaml can make it arbitrarily
  # long and can hold a control character, which is why scripts/peers.py clamps
  # and strips before it puts the same string in its JSON. The ranked branches
  # print a value the grammar has already bounded to four fields of five
  # digits.
  case "$(xh_priority_cmp "$LOCAL_PRI" "$XH_PRIMARY_PRIORITY")" in
    lower)
      echo "intended: secondary (priority $LOCAL_PRI < production $XH_PRIMARY_PRIORITY)" ;;
    equal)
      echo "intended: secondary, but priority $LOCAL_PRI ties production $XH_PRIMARY_PRIORITY;" \
           "the election has no lower priority to prefer" ;;
    higher)
      echo "intended: secondary, but priority $LOCAL_PRI outranks production $XH_PRIMARY_PRIORITY;" \
           "lan_plane.allow_primary is what keeps this box out of the election" ;;
    *)
      echo "intended: secondary (local.priority in hub.yaml is not a numeric priority," \
           "so this report will not rank it against production $XH_PRIMARY_PRIORITY)" ;;
  esac
  echo "container_role: $ROLE_STATE"
  if [ "$DID_READ" != 0 ]; then
    echo "identity_did: unreadable"
  else
    echo "identity_did: ${DID:-empty}"
  fi
  echo "production: ${PROD} did ${PROD_DID}"
  if [ "$DID_READ" != 0 ]; then
    echo "state: unknown — the DID in $DINFO could not be read; not reporting it as empty"
  elif [ -z "$DID" ]; then
    echo "state: unbind — fill identity later, then container auto-flips to secondary"
  # Through the helper, not `[ "$DID" = "$PROD_DID" ]`: gw_runlevel and
  # identity_store both fold the did before refusing it, so a string compare
  # here reported "identity present" for a dinfo.json spelled "0100000001"
  # while every gate on the box was refusing it. A status command that
  # disagrees with the gates is worse than no status command.
  elif ! xh_refuse_production "$DID" "" 0 2>/dev/null; then
    echo "state: blocked — production DID is refused"
  else
    echo "state: identity present — watch loop should apply secondary"
  fi
  # peers.py's exit status is a verdict about the live hub: 1 means "a check
  # failed", which on any box that is not sharing a segment with 192.168.1.202
  # is the ordinary answer. It used to be this function's last command, so it
  # became role.sh's exit status — and role.sh documents 1 as "join ran but
  # did not reach re". `gw` never joins anything: it printed its whole report
  # and then reported a join failure, and under `set -e` a peers.py that
  # refuses hub.yaml outright (a production.host it will not dial) did the
  # same. The reachability answer is in the JSON below, where a reader can
  # act on it; the exit status stays role.sh's own.
  PEERS_RC=0
  python3 "$ROOT/scripts/peers.py" || PEERS_RC=$?
  [ "$PEERS_RC" = 0 ] || \
    echo "peers: the reachability check above did not pass (peers.py exit $PEERS_RC)"
}

# Read one line of digits from a pidfile, or empty. A symlink is not a pid
# we wrote — drop it rather than follow it (same reading as mesh-up.sh).
retry_read_pid() {
  _pf="${1:?}"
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
  printf '%s\n' "$_pid"
}

retry_heartbeat_fresh() {  # $1 = seen file, $2 = production host
  _seen="$1"
  _host="$2"
  [ -f "$_seen" ] && [ ! -h "$_seen" ] || return 1
  _at=""
  _seen_host=""
  _rest=""
  IFS=' ' read -r _at _seen_host _rest 2>/dev/null <"$_seen" || :
  case "$_at" in
    '' | 0?* | *[!$XH_DIGITS]*) return 1 ;;
  esac
  [ "${#_at}" -le 10 ] && [ -z "${_rest:-}" ] || return 1
  [ -n "$_host" ] && [ "$_seen_host" = "$_host" ] || return 1
  _now="$(date +%s 2>/dev/null)" || return 1
  case "$_now" in
    '' | 0?* | *[!$XH_DIGITS]*) return 1 ;;
  esac
  _age=$((_now - _at))
  [ "$_age" -ge 0 ] && [ "$_age" -le 45 ]
}

cmd_retry() {
  # blocked-primary stays until this explicit retry. up.sh must not rm the
  # fuse: a 主 flicker POSTs /masterhub and splits the family.
  SPLICE_PF="$ROOT/data/local/prod-splice.pid"
  FUSE="$ROOT/data/local/primary-blocked"
  SEEN="$ROOT/data/local/production-central.seen"
  missing=""

  _sp="$(retry_read_pid "$SPLICE_PF")"
  if [ -z "$_sp" ] || ! kill -0 "$_sp" 2>/dev/null; then
    missing="${missing}splice "
  fi

  if ! command -v docker >/dev/null 2>&1; then
    missing="${missing}lan-nat "
  elif ! docker info >/dev/null 2>&1; then
    missing="${missing}lan-nat "
  elif [ "$(docker inspect -f '{{.State.Running}}' xh_lan_nat 2>/dev/null || true)" != true ]; then
    missing="${missing}lan-nat "
  fi

  # production.host is the production 中枢 (192.168.1.202). The observer only
  # writes a heartbeat for that host, and central_host.py host returns it (or an
  # XH_CENTRAL_HOST override), so compare against that and nothing else.
  CENTRAL="$(python3 "$ROOT/lib/central_host.py" host)" || CENTRAL=""
  if [ -z "$CENTRAL" ] || ! retry_heartbeat_fresh "$SEEN" "$CENTRAL"; then
    missing="${missing}heartbeat "
  fi

  if [ -n "$missing" ]; then
    echo "role retry refused: missing ${missing}(need live prod splice, running xh_lan_nat, production heartbeat ≤45s)" >&2
    echo "role retry: left $FUSE in place" >&2
    exit 2
  fi

  if [ -h "$FUSE" ] || [ -e "$FUSE" ]; then
    rm -f "$FUSE"
  fi
  echo "role retry: cleared $FUSE; applying gw_runlevel -s auto"
  docker exec miot_central gw_runlevel -s auto
}

# The count, not `${1:-show}`: a blank word is a word, and that expansion reads
# one as an absent argument. lib/mesh_role.py parse_argv() — the grammar this
# script forwards $sub to — has a branch of its own for it ("empty command
# (expected show, sync, reset or join)"), so `python3 lib/mesh_role.py ""` was
# exit 2 while `xh role ""` ran show.
if [ $# -eq 0 ]; then
  sub=show
else
  sub="$1"
  shift
fi
case "$sub" in
  -h|--help|help)
    usage
    exit 0
    ;;
  gw|show|status|sync|reset|join|retry)
    ;;
  *)
    echo "role.sh: unknown subcommand '$sub'" >&2
    usage >&2
    exit 2
    ;;
esac

# Every subcommand here takes exactly one word, and the dispatch below forwards
# only "$sub" — so a trailing word was dropped in silence and the subcommand ran
# anyway. lib/mesh_role.py refuses one ("`join --help` and `join anything` are
# refused here and never reach the join path") and `xh mesh join` in scripts/xh
# refuses one for the same reason, but neither guard could see a word this
# script had already stripped off argv. `xh role join --help` therefore reached
# the join path while `python3 lib/mesh_role.py join --help` was a usage error,
# `role.sh sync --dry-run` ran a real sync — a cab_meshd TLS probe of
# production.host, and a rewrite of the persisted role — and `role.sh reset
# extra` cleared the mesh cache. `gw` is the one that leaves the box outright:
# it ends in a peers.py probe of production.host, so `role.sh gw --help` was
# help that put traffic on the wire.
#
# Answered in plain shell and before the python3 / hub.yaml preflight below,
# like the subcommand check above and `argless` in scripts/lan.sh: reading help
# needs neither, and a typo must not be reported as a missing interpreter.
#
# Counted, not tested through `${1:-}`, for the reason the subcommand above is:
# that expansion reads a blank word as an absent argument, so every case in the
# comment above still ran for the one spelling of "the value I meant to pass is
# missing". `role.sh sync ""` ran a real sync — the cab_meshd TLS probe of
# production.host and a rewrite of the persisted role — `role.sh gw ""` put
# traffic on the wire, and `role.sh join ""` reached the join path, while
# lib/mesh_role.py refuses that exact argv by name ("unexpected argument ''
# after 'sync' (commands take none)"; for join, "join was not attempted").
# scripts/lan-ip.sh counts the same way for the same guard.
if [ $# -gt 0 ]; then
  case "$1" in
    -h|--help|help)
      usage
      exit 0
      ;;
  esac
  echo "role.sh: unexpected argument '$1' after '$sub' (subcommands take none)" >&2
  usage >&2
  exit 2
fi

# Every real subcommand runs python (mesh_role.py / peers.py / hubconf.py) and
# reads the lan_plane gates out of hub.yaml. Fail fast with distinct codes
# instead of a mid-run traceback or a silently-defaulted gate decision.
if ! command -v python3 >/dev/null 2>&1; then
  echo "role.sh: python3 not found on PATH ('$sub' needs it)" >&2
  exit 127
fi
if [ ! -f "$ROOT/hub.yaml" ]; then
  echo "role.sh: $ROOT/hub.yaml is missing; role gates cannot be read" >&2
  exit 4
fi

# hub.yaml wins over a leftover role-policy / gw_role: ALLOW_PRIMARY=1 and
# gw_role=primary with lan_plane.allow_primary false is what posted
# /masterhub. PROD_HOST is hub.yaml production.host so gw_runlevel's heartbeat
# compare only accepts the production box. gw_role is left for gw_runlevel auto
# to fuse.
export PYTHONPATH="$ROOT/lib:$ROOT${PYTHONPATH:+:$PYTHONPATH}"
if ! python3 "$ROOT/lib/central_host.py" sync-role; then
  echo "role.sh: could not apply hub.yaml role policy (PROD_HOST / allow_primary)" >&2
fi

case "$sub" in
  gw)
    cmd_gw
    ;;
  retry)
    cmd_retry
    ;;
  *)
    exec python3 "$ROOT/lib/mesh_role.py" "$sub"
    ;;
esac
