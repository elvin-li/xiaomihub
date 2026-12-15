#!/bin/sh
# WHC auto-role via lib/mesh_role.py (`gw` prints secondary/gw_role summary).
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
  HUB_READ=0
  PROD="$(xh_prod_host)" || HUB_READ=$?
  PROD_DID="$(xh_prod_did)" || HUB_READ=$?
  LOCAL_PRI="$(xh_hub_named local.priority 160.0.0)" || HUB_READ=$?
  DINFO="$ROOT/identity/current/dinfo.json"
  if [ "$HUB_READ" != 0 ]; then
    echo "hub.yaml: lib/hubconf.py could not answer a lookup (incomplete checkout?);" \
         "the production and priority values below are the built-in defaults"
  fi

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
  DID_READ=0
  DID="$(xh_dinfo_did "$DINFO")" || DID_READ=$?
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
  elif ! xh_refuse_production "$DID" "" 0 2>/dev/null; then
    echo "state: blocked — production DID is refused"
  else
    echo "state: identity present — watch loop should apply secondary"
  fi
  # peers.py exits 1 when CAP checks fail (normal off-LAN); keep gw's own exit contract.
  PEERS_RC=0
  python3 "$ROOT/scripts/peers.py" || PEERS_RC=$?
  [ "$PEERS_RC" = 0 ] || \
    echo "peers: the reachability check above did not pass (peers.py exit $PEERS_RC)"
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
  # blocked-primary persists until explicit retry; require splice + xh_lan_nat + fresh heartbeat.
  SPLICE_PF="$ROOT/data/local/prod-splice.pid"
  FUSE="$ROOT/data/local/primary-blocked"
  SEEN="$ROOT/data/local/production-central.seen"
  missing=""

  xh_read_pidfile "$SPLICE_PF"
  if [ -z "$xh_pid" ] || ! kill -0 "$xh_pid" 2>/dev/null; then
    missing="${missing}splice "
  fi

  if ! command -v docker >/dev/null 2>&1; then
    missing="${missing}lan-nat "
  elif ! docker info >/dev/null 2>&1; then
    missing="${missing}lan-nat "
  elif [ "$(docker inspect -f '{{.State.Running}}' xh_lan_nat 2>/dev/null || true)" != true ]; then
    missing="${missing}lan-nat "
  fi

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

if ! command -v python3 >/dev/null 2>&1; then
  echo "role.sh: python3 not found on PATH ('$sub' needs it)" >&2
  exit 127
fi
if [ ! -f "$ROOT/hub.yaml" ]; then
  echo "role.sh: $ROOT/hub.yaml is missing; role gates cannot be read" >&2
  exit 4
fi

# Sync hub.yaml policy (PROD_HOST / allow_primary) into role-policy before running subcommand.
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
