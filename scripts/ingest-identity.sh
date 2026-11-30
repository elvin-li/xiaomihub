#!/bin/sh
# Read-only pull of host-OT identity from a user-owned Xiaoqiang router.
# Stages into identity/.incoming.* and atomically replaces identity/incoming only
# after all required fields validate. Does not activate or change the router.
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

# Arg parsing is plain shell so --help works even on a box missing the tools
# checked below.
#
# Each flag checks its value is present before consuming it: `shift 2` on a
# trailing "--host" fails, and under `set -e` that aborted with exit 1 and no
# message — the same status a mid-run failure gives. A value starting with "-"
# is a forgotten argument too, and `--host --allow-production-hub` silently
# dropped the flag it swallowed, which is not a mistake to make quietly on
# this particular script.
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

# --host is interpolated into "${SSH_USER}@${HOST}" and into an scp source, so
# it has to be a bare hostname or address and nothing else. Same grammar the
# python CLIs already enforce (peers.py, meshctl, device_list): no scheme, no
# userinfo, no path, no whitespace. Refusing here also means the production
# check below is comparing something that can only be a host.
#
# The sets come from lib.sh rather than being written as `[A-Za-z0-9._-]`,
# which is a collation range: under bash — /bin/sh on macOS — glibc sorts the
# fullwidth letters and digits inside it, so a name spelled in them reached
# ssh from a guard that says it only passes bare hostnames.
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
# The leading "-" is refused here for the same reason it is refused for --host
# one case above: SSH_USER is interpolated into "${SSH_USER}@${HOST}", which is
# ssh's *first non-option argument*, so a value starting with a dash is not a
# login name to ssh — it is an option. `--user=-lroot` reached ssh as
# `-lroot@192.168.1.55`, and the remote command string behind it then became
# ssh's destination. The space-separated spelling (`--user -lroot`) has always
# been caught by the "value looks like the next flag" check in the parser
# above; the `--user=` spelling only ever went through the charset guard, and a
# dash is inside XH_HOSTCHARS because it is legal *inside* a name.
case "$SSH_USER" in
  -* | *[!$XH_HOSTCHARS]*) bad_usage "--user must be a plain login name" ;;
esac

# Every real run needs python3 (hub.yaml production guard + field validation),
# ssh/scp (the read-only pull) and sshpass (password auth). Fail fast with one
# clear message instead of a mid-run "not found" abort from set -e. This runs
# before the production guard on purpose: without python3 that guard cannot
# read hub.yaml, so refusing to run at all is the only safe answer.
MISSING=""
for tool in python3 ssh scp sshpass; do
  command -v "$tool" >/dev/null 2>&1 || MISSING="$MISSING $tool"
done
if [ -n "$MISSING" ]; then
  echo "ingest-identity.sh: required tool(s) not found on PATH:$MISSING" >&2
  echo "install them (python3, openssh-client, sshpass) and retry; nothing was ingested" >&2
  exit 127
fi

# These two reads preserve the reader's exit status on purpose (see lib.sh), and
# they were plain assignments — so under `set -e` a lib/hubconf.py that cannot
# answer ended the run right here, with python's own status:
#
#   * no lib/hubconf.py at all (an incomplete checkout) exited 2, which the
#     header of this file documents as "usage error";
#   * a syntax error inside it exited 1, documented as "the validated identity
#     could not be moved into place (previous one restored where possible)" —
#     so an operator was told a promote had failed and been rolled back at a
#     point where nothing had been staged, nothing had been read off the router,
#     and the router had not even been contacted.
#
# Both are the lie the two blocks at the bottom of this file were fixed for, hit
# from the other end.
#
# Refusing rather than continuing on the built-in defaults, because these are
# not only values to print. hub.yaml is where a *different* production hub is
# named, and the check below asks identity_store — which falls back to
# 192.168.1.202 / 100000001 when it cannot read the key either. So a checkout
# that cannot answer would have let an ingest log in to the very host hub.yaml
# names as production, with the refusal comparing against an address nobody
# configured. That is the reasoning xh_refuse_production itself is written from
# ("a broken checkout silently disabled the guard"), and exit 3 is the code it
# uses: refused, and nothing was read from the router.
HUB_READ=0
PROD="$(xh_prod_host)" || HUB_READ=$?
PROD_DID="$(xh_prod_did)" || HUB_READ=$?
if [ "$HUB_READ" != 0 ]; then
  echo "ingest-identity.sh: lib/hubconf.py could not answer a hub.yaml lookup (incomplete checkout?)" >&2
  echo "  refusing rather than ingesting against a production host and DID we could not read;" \
       "nothing was read from the router" >&2
  exit 3
fi

# Through the helper, not `[ "$HOST" = "$PROD" ]`: this is the check that
# stops us *reaching* production at all, and a string compare let
# "192.168.001.202", "0xc0.0xa8.0x1.0xca" and "3232235978" through to the SSH
# below. The python guard further down would still refuse the identity, but
# only after logging in to the live hub.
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

# Preflight before touching any local identity directory.
echo "preflight ${SSH_USER}@${HOST} (read-only)"
RSSH 'test -r /etc/openwrt_release && printf ready' | grep -qx ready || {
  echo "SSH login failed or device is not readable; incoming left untouched" >&2
  exit 5
}

PARENT="$ROOT/identity"
DEST="$PARENT/incoming"
STAGE="$(mktemp -d "$PARENT/.incoming.XXXXXX")"
# One handler for EXIT and one that also *exits*, per signal. A trap on a
# signal does not end the script: the handler runs and execution resumes at the
# next command. So this one line — `trap 'rm -rf "$STAGE"' EXIT HUP INT TERM` —
# meant a ^C during the ssh below deleted the staging directory and then carried
# straight on using it. Every scp after it fails into its `|| true`, and the
# python validation block ends in FileNotFoundError writing dinfo.json: a
# traceback, and exit 1, which the header of this file documents as "the
# validated identity could not be moved into place (previous one restored where
# possible)". The operator interrupted a read-only pull and was told a promote
# had failed and been rolled back.
#
# It is the ordinary way to stop this command: the ssh preflight and six scp
# calls against a router take seconds each, and ^C is what an operator reaches
# for when they realise they typed the wrong --host.
#
# 128 + the signal number, which is the status a shell reports for a process the
# signal killed, so a caller that tests for it still sees an interrupt rather
# than a failed ingest. The EXIT trap stays for the ordinary paths (a refusal
# below, `set -e`, the end of the script) and runs again after these; `rm -rf`
# on a directory that is already gone is a no-op, and it is deliberately not
# cleared here so the ordering does not matter.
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

# Public facts. Secret values are captured separately and never printed.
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

# secrets.json is created by write_text() and chmod'd afterwards. The staging
# directory is 0700 so nothing else could open it in between, but a mode the
# file never held is better than a window nobody can currently reach.
os.umask(0o077)

sys.path.insert(0, os.path.join(os.environ["XH_ROOT"], "lib"))

# A production refusal is exit 3 here as well as in the shell guard above.
# `raise SystemExit("...")` prints the message but exits 1, so the same
# refusal used to come back with two different codes depending on which
# check caught it.
E_PRODUCTION, E_INVALID = 3, 6

# lib/identity_store.py MAX_PUBLIC: the longest a public field may be in the
# store, and the length past which is_production_did() stops canonicalizing.
MAX_DID = 256


def refuse(msg: str, code: int) -> None:
    sys.stderr.write(f"ingest-identity.sh: {msg}\n")
    raise SystemExit(code)


def passed(name: str) -> str:
    """One router-supplied value as the bytes the shell actually handed over.

    os.environ decodes the environment with the filesystem encoding, which
    under LC_ALL=C (a bare container, cron, BusyBox init) is ascii with
    surrogateescape — so a utf-8 value arrives here as a run of lone
    surrogates. os.fsencode reverses exactly that decoding.

    scripts/lib.sh does the same thing in xh_refuse_production, and for the
    same two reasons:

      * the value is checked. int() folds non-ascii decimal digits, so a DID
        written in Arabic-Indic digits *is* 100000001 by the time miio sees
        it, and identity_store.is_production_did() knows that — but only
        while it is still those digits. Mangled into surrogates it became an
        opaque string that failed isdigit() instead, so the refusal came back
        as exit 6 ("the identity is unusable") under one locale and exit 3
        ("it is production") under another. Same input, same danger, two
        different answers.
      * the value is stored. HARDWARE goes into dinfo.json verbatim as
        "xiaomi.router.<hw>", and that model is served to the App over miio
        and published in the mDNS TXT record. Under LC_ALL=C it was being
        written as surrogate mojibake, which is also not valid JSON for any
        parser stricter than the one that wrote it.
    """
    return os.fsencode(os.environ.get(name, "")).decode("utf-8", "replace")


stage = Path(os.environ["XH_STAGE"])
did = passed("XH_DID").strip()
hw = passed("XH_HW").strip()
mac = passed("XH_MAC").strip()
# isdigit() stays as the grammar — int()'s "+" and "_" spellings are not DIDs a
# router reports, and a non-ascii decimal one has to stay itself so the
# production check below can fold it. What was missing is that failing it is a
# refusal and never an exception. str.isdigit() is true for characters int()
# refuses outright ("\u00b2", "\u2460"), so `int(did)` raised ValueError and the
# router's answer came back as a traceback and exit 1 — the code the header of
# this file documents as "the validated identity could not be moved into place
# (previous one restored where possible)", when in fact nothing had been staged
# yet and the operator was told a rollback had happened.
#
# Length is bounded before int() for two reasons: int() also refuses a run of
# more than sys.get_int_max_str_digits() digits (4300 by default), which is the
# same traceback again; and past MAX_DID the store refuses the field on write
# and is_production_did() compares it literally instead of numerically, so a
# 300-digit spelling of the production DID would not be recognised as one.
#
# scripts/peers.py, scripts/status.sh, lib/miio_lan.py, lib/miio_info.py and
# ot/mock_ot.py all pair isdigit() with the int() it is standing in for. This
# was the entry that did not.
did_ok = did.isdigit() and len(did) <= MAX_DID
if did_ok:
    try:
        did_ok = int(did) > 0
    except ValueError:
        did_ok = False
if not did_ok:
    refuse("invalid/empty DID from router", E_INVALID)
# Refuse the production identity even if the CLI --host check was bypassed
# (e.g. the same DID/MAC reached over a different address). Mirrors the shell
# guard, and like it asks identity_store rather than comparing strings:
# "0100000001" is decimal digits, passes int() as 100000001, and used to
# walk straight past a `did == prod_did` compare into identity/incoming.
# "02-00-00-00-02-02" names production.lan_mac the same way.
if os.environ.get("XH_ALLOW_PROD", "0") != "1":
    try:
        import identity_store as store

        is_prod_did = store.is_production_did(did)
        is_prod_host = store.is_production_host(passed("XH_HOST"))
        # 202's br-lan MAC with a spare DID is still 202's identity on the
        # wire (WHC topo_info uplink). The shell --host guard cannot see it.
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
# encoding= on both: write_text() otherwise picks the locale's codec, and
# these are the files the whole identity chain reads back. json.dumps escapes
# non-ascii to \uXXXX by default so the bytes happen to be ascii either way,
# but that is a property of the serializer, not something to depend on here.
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

# Replace only after validation. Secrets and copied databases stay owner-only.
#
# The promote is two renames and cannot be one atomic step, so the signal
# handlers above — which delete the stage and exit — must not run inside it.
# There are two windows, and the handlers make both of them worse than the
# resume-and-carry-on they replaced:
#
#   * between the two renames, identity/incoming is at $OLD and $DEST does not
#     exist. Deleting the stage and exiting there leaves *no* incoming at all,
#     with the previous identity orphaned under a .incoming.old.$$ name nothing
#     prints on that path. The block below already recovers from a failed second
#     rename, so a handler that returned would have been put right;
#   * after the second rename succeeds but before `rm -rf "$OLD"`. The promote is
#     done — `rm -rf "$STAGE"` is a no-op by then, since that directory is now
#     $DEST — so exiting 130 reports an interrupt for an ingest that completed,
#     and leaves the previous identity behind as well.
#
# Ignored rather than handled: these are two rename(2)s and a chmod over a
# handful of local files, so the critical section is short enough to simply sit
# through, and finishing a validated promote beats throwing it away over the
# timing of a keystroke. A signal delivered while ignored is discarded rather
# than queued, so none of them fires later either.
#
# What the `trap -` below then does to these three is not the same in both
# shells, and it does not matter here. dash restores the default action; bash
# (5.2, and /bin/sh on the Mac this repo is driven from) leaves a signal set to
# '' ignored and `trap -` does not undo it, so under bash they stay ignored to
# the end of the script. All that is left by then is the best-effort summary —
# two small local files read back and printed, no network, no unbounded read —
# so an interrupt that does nothing there costs nothing, and the promote it
# would have interrupted has already happened.
#
# The EXIT trap stays armed throughout: the `exit 1` in the recovery branch below
# still has to remove the stage it could not move.
trap '' HUP INT TERM

chmod -R go-rwx "$STAGE"
OLD="$PARENT/.incoming.old.$$"
HAVE_OLD=0
if [ -e "$DEST" ]; then
  mv "$DEST" "$OLD"
  HAVE_OLD=1
fi
# Two renames cannot be one atomic step for a directory, so the second one
# failing (ENOSPC, a stale NFS handle, someone recreating identity/incoming in
# the gap) used to leave no incoming at all: the EXIT trap removed the stage
# and the previous identity sat orphaned under .incoming.old.$$. Put it back.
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

# Everything below is a report on work that is already done: identity/incoming
# was replaced by the mv above and the EXIT trap is cleared. So it must not be
# able to change the exit status. It could, twice over:
#
#   * `model` is "xiaomi.router." + the HARDWARE string the router handed us,
#     and print() encodes through sys.stdout with the locale's codec. Under
#     LC_ALL=C a non-ascii character in it raised UnicodeEncodeError;
#   * any other surprise reading back the two files we just wrote.
#
# Either one exited 1 under `set -e`, and exit 1 is documented at the top of
# this file as "the validated identity could not be moved into place (previous
# one restored where possible)". That is the opposite of what happened: the
# ingest succeeded and the operator was told it had failed and been rolled
# back. The bytes go out through the buffer (utf-8 whatever LANG says, the way
# lib/jsonout.py and scripts/lib.sh do it) and the whole block is best-effort.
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
# str(), not %-formatting: a dict on the right of % is read as a mapping, and
# this one holds router-supplied keys.
out("incoming ready: " + str(public))
out("secret fields: " + str(present))
out("not activated; LAN and secondary remain controlled by hub.yaml gates")
PY
