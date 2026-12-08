#!/bin/sh
# Local stand-in for 202 /usr/bin/miio_bind.sh bind_v2 persist only.
# Does not call matool, ubus, or Xiaomi cloud. Refuses production DID.
set -eu
ROOT="$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)"
# shellcheck source=lib.sh
. "$ROOT/scripts/lib.sh"
DINFO="$ROOT/identity/current/dinfo.json"
ALLOW=0
UID_IN=""
BKEY=""

usage() {
  echo "usage: $0 --uid <id> --bind-key <key> [--allow-production]"
  echo
  echo "exit codes: 0 ok; 2 usage error; 3 empty or production identity;"
  echo "127 python3 missing"
}

bad_usage() {  # <message>
  echo "miio_bind_local.sh: $1" >&2
  usage >&2
  exit 2
}

while [ $# -gt 0 ]; do
  case "$1" in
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
    --allow-production) ALLOW=1; shift ;;
    -h|--help|help) usage; exit 0 ;;
    *)
      bad_usage "unknown argument '$1'"
      ;;
  esac
done

if [ -z "$UID_IN" ] || [ -z "$BKEY" ]; then
  echo "need --uid and --bind-key (from a device already bound in 米家, not 202)" >&2
  exit 2
fi

if ! command -v python3 >/dev/null 2>&1; then
  echo "miio_bind_local.sh: python3 not found on PATH (the production guard needs it)" >&2
  echo "install python3 and retry; nothing was bound" >&2
  exit 127
fi

if ! DID="$(xh_dinfo_did "$DINFO")"; then
  echo "miio_bind_local.sh: cannot read the DID from $DINFO; nothing was bound" >&2
  exit 3
fi
if [ -z "$DID" ]; then
  echo "empty identity; fill panel or ingest first" >&2
  exit 3
fi
xh_refuse_production "$DID" "" "$ALLOW" || exit 3

# Pass secrets via environment so they never appear in argv or Python source.
export XIAOMIHUB_ROOT="$ROOT"
export XH_BIND_KEY="$BKEY"
export XH_PARTNER_ID="$UID_IN"
_rc=0
python3 - <<'PY' || _rc=$?
from pathlib import Path
import os, sys
sys.path.insert(0, os.environ["XIAOMIHUB_ROOT"] + "/lib")
from identity_store import MAX_SECRET, IdentityStore

FLAGS = {"bind_key": "--bind-key", "partner_id": "--uid"}
HINTS = {
    "bind_key": "--bind-key is written into uci-miio_ot as a single-quoted"
                " value: 1-256 characters from A-Za-z0-9 and + / = : _ . -",
    "partner_id": f"--uid must be at most {MAX_SECRET} characters and hold no"
                  " control characters",
}
s = IdentityStore(Path(os.environ["XIAOMIHUB_ROOT"]) / "identity" / "current")
try:
    s.save_public({
        "bind_key": os.environ["XH_BIND_KEY"],
        "bound": True,
        "partner_id": os.environ["XH_PARTNER_ID"],
    })
except ValueError as exc:
    reason = str(exc)
    field = next((f for f in FLAGS if reason.startswith(f"invalid {f}:")), "")
    if field:
        reason = reason.replace(f"invalid {field}:", f"invalid {FLAGS[field]}:", 1)
    sys.stderr.write(f"miio_bind_local.sh: {reason}; nothing was bound\n")
    if field:
        sys.stderr.write(HINTS[field] + "\n")
    raise SystemExit(2)
print("local bind state written (no cloud)")
PY
unset XH_BIND_KEY XH_PARTNER_ID
exit "$_rc"
