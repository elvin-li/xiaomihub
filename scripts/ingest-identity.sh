#!/bin/sh
# Read-only pull of host-OT identity from a user-owned Xiaoqiang router.
# Stages into identity/.incoming.* and replaces identity/incoming only after validation.
#
# exit codes:
#   0    identity/incoming replaced; nothing was activated
#   1    the validated identity could not be moved into place (previous one
#        restored where possible)
#   2    usage error
#   3    refused: --host, or the DID/MAC the router reported, is production
#   4    SSHPASS is not set
#   5    SSH login failed or the device is not readable
#   6    the router returned an identity that failed validation
#   127  a required tool is not on PATH
set -eu
ROOT="$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)"
# shellcheck source=lib.sh
. "$ROOT/scripts/lib.sh"
HOST=""
SSH_USER="root"
ALLOW_PROD=0

usage() {
  echo "usage: $0 --host <ip> [--user root] [--allow-production-hub]"
}

bad_usage() {  # <message>
  echo "ingest-identity.sh: $1" >&2
  usage >&2
  exit 2
}

while [ $# -gt 0 ]; do
  case "$1" in
    --host|--user)
      [ $# -ge 2 ] || bad_usage "$1 needs a value"
      case "$2" in "" | -*) bad_usage "$1 needs a value" ;; esac
      case "$1" in
        --host) HOST="$2" ;;
        --user) SSH_USER="$2" ;;
      esac
      shift 2
      ;;
    --host=*|--user=*)
      [ -n "${1#*=}" ] || bad_usage "${1%%=*} needs a value"
      case "$1" in
        --host=*) HOST="${1#*=}" ;;
        --user=*) SSH_USER="${1#*=}" ;;
      esac
      shift
      ;;
    --allow-production-hub) ALLOW_PROD=1; shift ;;
    -h|--help|help) usage; exit 0 ;;
    *) bad_usage "unknown argument '$1'" ;;
  esac
done

[ -n "$HOST" ] || { echo "need --host" >&2; exit 2; }

case "$HOST" in
  "["*"]")
    _h6="${HOST#\[}"
    _h6="${_h6%\]}"
    case "$_h6" in
      "" | *[!$XH_HEXCOLON]*) bad_usage "--host is not a valid [IPv6] literal" ;;
    esac
    ;;
  -* | *[!$XH_HOSTCHARS]*)
    bad_usage "--host must be a bare hostname or IP address (got '$HOST')"
    ;;
esac
[ -n "$SSH_USER" ] || bad_usage "--user needs a value"
case "$SSH_USER" in
  -* | *[!$XH_HOSTCHARS]*) bad_usage "--user must be a plain login name" ;;
esac

MISSING=""
for tool in python3 ssh scp sshpass; do
  command -v "$tool" >/dev/null 2>&1 || MISSING="$MISSING $tool"
done
if [ -n "$MISSING" ]; then
  echo "ingest-identity.sh: required tool(s) not found on PATH:$MISSING" >&2
  echo "install them (python3, openssh-client, sshpass) and retry; nothing was ingested" >&2
  exit 127
fi

# Fail closed with exit 3 if hubconf cannot read production targets.
HUB_READ=0
PROD="$(xh_prod_host)" || HUB_READ=$?
PROD_DID="$(xh_prod_did)" || HUB_READ=$?
if [ "$HUB_READ" != 0 ]; then
  echo "ingest-identity.sh: lib/hubconf.py could not answer a hub.yaml lookup (incomplete checkout?)" >&2
  echo "  refusing rather than ingesting against a production host and DID we could not read;" \
       "nothing was read from the router" >&2
  exit 3
fi

xh_refuse_production "" "$HOST" "$ALLOW_PROD" || exit 3
if [ -z "${SSHPASS:-}" ]; then
  echo "set SSHPASS in the environment (never stored or printed)" >&2
  exit 4
fi

SSH_OPTS="-o HostKeyAlgorithms=+ssh-rsa -o PubkeyAcceptedAlgorithms=+ssh-rsa -o StrictHostKeyChecking=accept-new -o PreferredAuthentications=password -o NumberOfPasswordPrompts=1 -o IdentitiesOnly=yes"
RSSH() {
  # shellcheck disable=SC2086
  sshpass -e ssh $SSH_OPTS "${SSH_USER}@${HOST}" "export PATH=/data/docker:/usr/sbin:/usr/bin:/sbin:/bin; $*"
}
RSCP() {
  # shellcheck disable=SC2086
  sshpass -e scp $SSH_OPTS "${SSH_USER}@${HOST}:$1" "$2"
}

echo "preflight ${SSH_USER}@${HOST} (read-only)"
RSSH 'test -r /etc/openwrt_release && printf ready' | grep -qx ready || {
  echo "SSH login failed or device is not readable; incoming left untouched" >&2
  exit 5
}

PARENT="$ROOT/identity"
DEST="$PARENT/incoming"
STAGE="$(mktemp -d "$PARENT/.incoming.XXXXXX")"
# Clean staging directory and exit 128+sig on signal interruption.
trap 'rm -rf "$STAGE"; exit 129' HUP
trap 'rm -rf "$STAGE"; exit 130' INT
trap 'rm -rf "$STAGE"; exit 143' TERM
trap 'rm -rf "$STAGE"' EXIT
mkdir -p "$STAGE/miio_ot" "$STAGE/bin" "$STAGE/central"

echo "ingest read-only from ${SSH_USER}@${HOST}"
RSCP /etc/central_software_pack/platform.conf "$STAGE/platform.conf" 2>/dev/null || true
RSSH 'uci export miio_ot 2>/dev/null' >"$STAGE/uci-miio_ot" || true
chmod 600 "$STAGE/uci-miio_ot" 2>/dev/null || true
RSCP /data/miio_ot/config.db "$STAGE/miio_ot/config.db" 2>/dev/null || true
chmod 600 "$STAGE/miio_ot/config.db" 2>/dev/null || true

for b in miio_client miio_client_helper_nomqtt.sh miio_recv_line miio_send_line miio_proxy miotcentralctld; do
  RSCP "/usr/bin/$b" "$STAGE/bin/$b" 2>/dev/null || \
    RSCP "/usr/sbin/$b" "$STAGE/bin/$b" 2>/dev/null || true
done

# Public facts; secrets stay in variables/env and are never printed.
DID="$(RSSH 'get_miot_did.sh 2>/dev/null || true' | tr -d '\r\n')"
HARDWARE="$(RSSH 'uci -q get /usr/share/xiaoqiang/xiaoqiang_version.version.HARDWARE 2>/dev/null || true' | tr -d '\r\n' | tr 'A-Z' 'a-z')"
MAC="$(RSSH 'getmac wan 2>/dev/null || true' | tr -d '\r\n')"
BOUND="$(RSSH '[ "$(uci -q get miio_ot.ot.bound)" = 1 ] && printf true || printf false')"
MIOT_KEY="$(RSSH 'bdata get miot_key 2>/dev/null || true' | tr -d '\r\n')"
TOKEN="$(RSSH 'uci -q get miio_ot.ot.token 2>/dev/null || true' | tr -d '\r\n')"
BIND_KEY="$(RSSH 'uci -q get miio_ot.ot.bind_key 2>/dev/null || true' | tr -d '\r\n')"
COUNTRY="$(RSSH 'uci -q get miio_ot.ot.country 2>/dev/null || true' | tr -d '\r\n')"

export XH_DID="$DID" XH_HW="$HARDWARE" XH_MAC="$MAC" XH_BOUND="$BOUND"
export XH_HOST="$HOST" XH_MIOT_KEY="$MIOT_KEY" XH_TOKEN="$TOKEN"
export XH_BIND_KEY="$BIND_KEY" XH_COUNTRY="$COUNTRY" XH_STAGE="$STAGE"
export XH_PROD_DID="$PROD_DID" XH_PROD_HOST="$PROD" XH_ALLOW_PROD="$ALLOW_PROD"
export XH_ROOT="$ROOT"
python3 - <<'PY'
import json, os, re, sys
from pathlib import Path

os.umask(0o077)
sys.path.insert(0, os.path.join(os.environ["XH_ROOT"], "lib"))

E_PRODUCTION, E_INVALID = 3, 6
MAX_DID = 256


def refuse(msg: str, code: int) -> None:
    sys.stderr.write(f"ingest-identity.sh: {msg}\n")
    raise SystemExit(code)


def passed(name: str) -> str:
    """Decode raw shell bytes as UTF-8 regardless of locale filesystem encoding."""
    return os.fsencode(os.environ.get(name, "")).decode("utf-8", "replace")


stage = Path(os.environ["XH_STAGE"])
did = passed("XH_DID").strip()
hw = passed("XH_HW").strip()
mac = passed("XH_MAC").strip()
did_ok = did.isdigit() and len(did) <= MAX_DID
if did_ok:
    try:
        did_ok = int(did) > 0
    except ValueError:
        did_ok = False
if not did_ok:
    refuse("invalid/empty DID from router", E_INVALID)
if os.environ.get("XH_ALLOW_PROD", "0") != "1":
    try:
        import identity_store as store

        is_prod_did = store.is_production_did(did)
        is_prod_host = store.is_production_host(passed("XH_HOST"))
        is_prod_mac = store.is_production_mac(mac)
    except Exception as exc:
        refuse(
            f"cannot check the identity against production "
            f"({type(exc).__name__}: {exc}); refusing",
            E_PRODUCTION,
        )
    if is_prod_did:
        refuse(f"refusing production DID {os.environ['XH_PROD_DID'].strip()}",
               E_PRODUCTION)
    if is_prod_host:
        refuse(f"refusing production host {os.environ['XH_PROD_HOST'].strip()}",
               E_PRODUCTION)
    if is_prod_mac:
        refuse(f"refusing production MAC {store.production_mac()}",
               E_PRODUCTION)
if not hw:
    refuse("empty hardware model from router", E_INVALID)
if mac and not re.fullmatch(r"(?i)[0-9a-f]{2}(?::[0-9a-f]{2}){5}", mac):
    refuse("invalid WAN MAC from router", E_INVALID)
secrets = {}
for env, key in (("XH_MIOT_KEY", "miot_key"), ("XH_TOKEN", "token"),
                 ("XH_BIND_KEY", "bind_key"), ("XH_COUNTRY", "country")):
    value = passed(env).strip()
    if value:
        secrets[key] = value
if not secrets.get("miot_key"):
    refuse("router returned no miot_key; refusing incomplete identity", E_INVALID)
public = {
    "did": did,
    "model": "xiaomi.router." + hw,
    "vendor": "xiaomi",
    "mac": mac,
    "has_key": True,
    "bound": passed("XH_BOUND").strip() == "true",
    "source_host": passed("XH_HOST"),
}
(stage / "dinfo.json").write_text(
    json.dumps(public, indent=2) + "\n", encoding="utf-8"
)
(stage / "secrets.json").write_text(
    json.dumps(secrets, indent=2) + "\n", encoding="utf-8"
)
for name in ("dinfo.json", "secrets.json"):
    (stage / name).chmod(0o600)
PY
unset XH_DID XH_HW XH_MAC XH_BOUND XH_HOST XH_MIOT_KEY XH_TOKEN XH_BIND_KEY XH_COUNTRY XH_STAGE
unset XH_PROD_DID XH_PROD_HOST XH_ALLOW_PROD XH_ROOT

# Ignore HUP/INT/TERM during the two-rename promote so incoming cannot be orphaned mid-swap.
trap '' HUP INT TERM

chmod -R go-rwx "$STAGE"
OLD="$PARENT/.incoming.old.$$"
HAVE_OLD=0
if [ -e "$DEST" ]; then
  mv "$DEST" "$OLD"
  HAVE_OLD=1
fi
if ! mv "$STAGE" "$DEST"; then
  if [ "$HAVE_OLD" = 1 ]; then
    mv "$OLD" "$DEST" 2>/dev/null || \
      echo "ingest-identity.sh: could not restore the previous identity/incoming; it is at $OLD" >&2
  fi
  echo "ingest-identity.sh: could not replace $DEST; nothing was ingested" >&2
  exit 1
fi
[ "$HAVE_OLD" = 0 ] || rm -rf "$OLD"
trap - EXIT HUP INT TERM

# Best-effort summary after promote succeeds (never alters exit 0).
python3 - "$DEST" <<'PY' || echo "ingest done; the summary above could not be printed in full"
import json, sys
from pathlib import Path


def out(text):
    data = (text + "\n").encode("utf-8", "backslashreplace")
    try:
        sys.stdout.flush()
        sys.stdout.buffer.write(data)
        sys.stdout.buffer.flush()
    except (OSError, ValueError, AttributeError):
        pass


p = Path(sys.argv[1])
try:
    d = json.loads((p / "dinfo.json").read_text(encoding="utf-8", errors="replace"))
    s = json.loads((p / "secrets.json").read_text(encoding="utf-8", errors="replace"))
except (OSError, ValueError) as exc:
    out(f"incoming replaced, but the summary could not be read ({type(exc).__name__})")
    raise SystemExit(0)
if not isinstance(d, dict) or not isinstance(s, dict):
    out("incoming replaced, but the staged files are not JSON objects")
    raise SystemExit(0)
public = {k: d.get(k) for k in ("source_host", "did", "model", "mac", "bound")}
present = {k: bool(s.get(k)) for k in ("miot_key", "token", "bind_key", "country")}
out("incoming ready: " + str(public))
out("secret fields: " + str(present))
out("not activated; LAN and secondary remain controlled by hub.yaml gates")
PY
