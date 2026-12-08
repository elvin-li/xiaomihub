#!/bin/sh
# Cloud bind_v2 via local miio_client (TCP 127.0.0.1:54322).
# Does not enable mosquitto_18883. Refuses production DID.
# Secrets travel via the environment, never interpolated into python source.
set -eu
ROOT="$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)"
# shellcheck source=lib.sh
. "$ROOT/scripts/lib.sh"
DINFO="$ROOT/identity/current/dinfo.json"
UID_IN=""
BKEY=""

usage() {
  echo "usage: $0 [--uid <id>] [--bind-key <key>] [--force]"
  echo
  echo "Cloud bind_v2 through local miio_client. Never enables mosquitto_18883."
  echo "Refuses production DID. uid/bind-key: flags, XH_BIND_UID/XH_BIND_KEY,"
  echo "identity secrets, or CAP SSH when XH_CAP_SSH=1 and /tmp/.xh_ssh_env exists."
  echo "--force / XH_BIND_FORCE=1 re-sends bind even when local bound=true"
  echo "(needed to rewrite a prior 中枢 bind as WHC RE under the CAP mesh_id)."
  echo
  echo "exit codes: 0 ok; 1 bind failed; 2 usage error; 3 empty or production"
  echo "identity; 127 python3 missing"
}

bad_usage() {  # <message>
  echo "miio_bind_cloud.sh: $1" >&2
  usage >&2
  exit 2
}

while [ $# -gt 0 ]; do
  case "$1" in
    --force)
      export XH_BIND_FORCE=1
      shift
      ;;
    --uid|--bind-key)
      [ $# -ge 2 ] || bad_usage "$1 needs a value"
      case "$2" in "" | -*) bad_usage "$1 needs a value" ;; esac
      case "$1" in
        --uid) UID_IN="$2" ;;
        --bind-key) BKEY="$2" ;;
      esac
      shift 2
      ;;
    --uid=*|--bind-key=*)
      [ -n "${1#*=}" ] || bad_usage "${1%%=*} needs a value"
      case "$1" in
        --uid=*) UID_IN="${1#*=}" ;;
        --bind-key=*) BKEY="${1#*=}" ;;
      esac
      shift
      ;;
    -h|--help|help) usage; exit 0 ;;
    *)
      bad_usage "unknown argument '$1'"
      ;;
  esac
done

[ -n "$UID_IN" ] || UID_IN="${XH_BIND_UID:-}"
[ -n "$BKEY" ] || BKEY="${XH_BIND_KEY:-}"

if ! command -v python3 >/dev/null 2>&1; then
  echo "miio_bind_cloud.sh: python3 not found on PATH (the production guard needs it)" >&2
  echo "install python3 and retry; nothing was bound" >&2
  exit 127
fi

if ! DID="$(xh_dinfo_did "$DINFO")"; then
  echo "miio_bind_cloud.sh: cannot read the DID from $DINFO; nothing was bound" >&2
  exit 3
fi
if [ -z "$DID" ]; then
  echo "empty identity; fill panel or ingest first" >&2
  exit 3
fi
xh_refuse_production "$DID" "" 0 || exit 3

_fetch_cap_field() {  # $1 = matool params path, $2 = data JSON key
  # shellcheck disable=SC2086
  sshpass -e ssh $SSH_OPTS "root@${_host}" \
    "export PATH=/data/docker:/usr/sbin:/usr/bin:/sbin:/bin; matool --method api_call --params $1 'data={}'" \
    >"$_json" 2>/dev/null || return 1
  XH_JSON_PATH="$_json" python3 - "$2" <<'PY'
import json, os, sys
try:
    with open(os.environ["XH_JSON_PATH"], encoding="utf-8") as fh:
        raw = fh.read(1024 * 1024 + 1)
    if len(raw) > 1024 * 1024:
        raise ValueError("oversized")
    doc = json.loads(raw)
except Exception:
    raise SystemExit(1)
key = sys.argv[1]
data = doc.get("data") if isinstance(doc, dict) else None
val = data.get(key) if isinstance(data, dict) else None
if key == "admin" and isinstance(val, int) and not isinstance(val, bool):
    text = str(val)
elif isinstance(val, str) and val.strip():
    text = val.strip()
else:
    raise SystemExit(1)
sys.stdout.buffer.write(text.encode("utf-8"))
PY
}

# Optional CAP SSH for uid + bindKey; parse JSON locally and never echo secrets.
_fetch_cap() {
  [ "${XH_CAP_SSH:-}" = 1 ] || return 1
  [ -f /tmp/.xh_ssh_env ] && [ ! -h /tmp/.xh_ssh_env ] || return 1
  [ ! -h /tmp/xiaomi202.known ] || return 1
  command -v sshpass >/dev/null 2>&1 || return 1
  command -v ssh >/dev/null 2>&1 || return 1
  # Raw password bytes (never source); assign before export to preserve read exit status.
  SSHPASS="$(head -c 4096 /tmp/.xh_ssh_env)" || return 1
  export SSHPASS
  [ -n "$SSHPASS" ] || return 1
  _host="$(xh_prod_host)" || return 1
  _host="$(xh_host "$_host" "")" || return 1
  SSH_OPTS="-o HostKeyAlgorithms=+ssh-rsa -o PubkeyAcceptedAlgorithms=+ssh-rsa -o UserKnownHostsFile=/tmp/xiaomi202.known -o StrictHostKeyChecking=yes -o PreferredAuthentications=password -o NumberOfPasswordPrompts=1 -o IdentitiesOnly=yes"
  _json=$(mktemp)
  chmod 600 "$_json"
  trap 'rm -f "$_json"; exit 129' HUP
  trap 'rm -f "$_json"; exit 130' INT
  trap 'rm -f "$_json"; exit 131' QUIT
  trap 'rm -f "$_json"; exit 143' TERM
  _key="$(_fetch_cap_field /device/miot/get_bind_key bindKey)" || { rm -f "$_json"; return 1; }
  _uid="$(_fetch_cap_field /device/minet_get_bindinfo admin)" || { rm -f "$_json"; return 1; }
  rm -f "$_json"
  BKEY="$_key"
  UID_IN="$_uid"
  return 0
}

if [ -z "$UID_IN" ] || [ -z "$BKEY" ]; then
  _fetch_cap || true
fi

export XIAOMIHUB_ROOT="$ROOT"
export IDENTITY_DIR="$ROOT/identity/current"
export PYTHONPATH="$ROOT/lib:$ROOT${PYTHONPATH:+:$PYTHONPATH}"
[ -n "$UID_IN" ] && export XH_BIND_UID="$UID_IN"
[ -n "$BKEY" ] && export XH_BIND_KEY="$BKEY"

_run_python() {
  python3 - <<'PY'
import os, sys
sys.path.insert(0, os.environ["XIAOMIHUB_ROOT"] + "/lib")
sys.path.insert(0, os.environ["XIAOMIHUB_ROOT"])
from ot.cloud_bind import BindRefused, BindUsageError, main
try:
    main()
except BindRefused:
    raise SystemExit(3)
except BindUsageError:
    raise SystemExit(2)
PY
}

_rc=0
_bind_exec() {  # $1 = container, $2 = script path inside it
  docker exec \
    -e IDENTITY_DIR=/work/identity/current \
    -e XIAOMIHUB_ROOT=/work \
    -e XIAOMIHUB_LIB=/work/lib \
    -e XH_BIND_UID \
    -e XH_BIND_KEY \
    -e XH_BIND_FORCE \
    -e XH_MESH_ID \
    -e XH_PARTNER_ID \
    -e MIIO_CLIENT_HOST=127.0.0.1 \
    -e MIIO_CLIENT_PORT=54322 \
    "$1" python3 -u "$2"
}
if command -v docker >/dev/null 2>&1 \
    && [ "$(docker inspect -f '{{.State.Running}}' xiaomihub_ot_host 2>/dev/null || true)" = true ] \
    && [ "${XH_VENDOR_OT:-}" != "0" ]; then
  _bind_exec xiaomihub_ot_host /app/cloud_bind.py || _rc=$?
elif command -v docker >/dev/null 2>&1 \
    && [ "$(docker inspect -f '{{.State.Running}}' xiaomihub_cloud_ot 2>/dev/null || true)" = true ]; then
  _bind_exec xiaomihub_cloud_ot /work/ot/cloud_bind.py || _rc=$?
else
  _run_python || _rc=$?
fi
unset XH_BIND_KEY XH_BIND_UID
exit "$_rc"
