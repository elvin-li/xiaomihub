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

# Arg parsing (including help) is plain shell so -h/--help works even on a
# box missing the python3 checked below.
#
# Each flag checks that its value is there before consuming it. `shift 2` on a
# trailing "--bind-key" is an error in every shell, so under `set -e` the
# script used to abort with exit 1 and no message at all — indistinguishable
# from a failed bind. The same shape as `xh devices`: a missing value is a
# usage error (exit 2) that says which flag is missing.
while [ $# -gt 0 ]; do
  case "$1" in
    --uid|--bind-key)
      [ $# -ge 2 ] || bad_usage "$1 needs a value"
      # A value that looks like the next flag is a forgotten argument, not a
      # uid. Binding with "--allow-production" as the bind_key would write
      # that string into secrets.json and report success.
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

# Every real run needs python3: the production DID guard below reads hub.yaml
# through lib/hubconf.py, and the persist step runs through identity_store.
# Without it, refusing to run at all is the only safe answer (mirrors
# ingest-identity.sh / activate-identity.sh). Fail fast with one clear message
# instead of a mid-run "not found" abort from set -e.
if ! command -v python3 >/dev/null 2>&1; then
  echo "miio_bind_local.sh: python3 not found on PATH (the production guard needs it)" >&2
  echo "install python3 and retry; nothing was bound" >&2
  exit 127
fi

# The status is checked, not just the output: `$(...)` discards it, so a read
# that failed after parsing is indistinguishable from an empty DID — and an
# empty DID is not production, which is an approval. Refuse instead.
if ! DID="$(xh_dinfo_did "$DINFO")"; then
  echo "miio_bind_local.sh: cannot read the DID from $DINFO; nothing was bound" >&2
  exit 3
fi
if [ -z "$DID" ]; then
  echo "empty identity; fill panel or ingest first" >&2
  exit 3
fi
xh_refuse_production "$DID" "" "$ALLOW" || exit 3

# Secrets go through the environment, never interpolated into the python source
# (a raw --bind-key/--uid value must never be able to execute code or leak via
# the process command line). The heredoc is single-quoted so nothing expands.
export XIAOMIHUB_ROOT="$ROOT"
export XH_BIND_KEY="$BKEY"
export XH_PARTNER_ID="$UID_IN"
# `|| _rc=$?` and not a bare call: under `set -e` a non-zero exit here would
# abort the script before the unset below, and the exit status this command
# reports has to be the one the usage block above documents.
_rc=0
python3 - <<'PY' || _rc=$?
from pathlib import Path
import os, sys
sys.path.insert(0, os.environ["XIAOMIHUB_ROOT"] + "/lib")
from identity_store import MAX_SECRET, IdentityStore

# identity_store is where the grammar lives, because it is what writes
# uci-miio_ot: token and bind_key end up single-quoted in that file, so a value
# holding a quote, whitespace or a control character is refused there
# (_UCI_SAFE_RE / _check_secret_value) rather than escaping the quoting. This
# caller never propagated the refusal. `--bind-key 'ab cd'`, a `--uid` with a
# tab in it, a key past the 1024-byte cap: each came back as a ValueError
# traceback and exit 1 — a status this script's own usage does not list, and
# the one it shares with "the write failed", so a typo in a flag read as a
# broken store. It is a usage error, which is exit 2 here.
#
# save_public validates the whole body before it takes the lock or touches a
# file, so there is nothing half-written to describe: "nothing was bound" is
# the literal truth. The message it raises names the field and never the value
# (these are a bind key and a uid), and the fields are renamed to the flags
# that carry them so the operator is told which argument to fix.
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
