#!/bin/sh
# Promote identity/incoming -> identity/current and restart sidecar.
#
# exit codes:
#   0    promoted; sidecar recreated
#   1    the copy failed partway (identity/current may be half updated)
#   2    usage error, or identity/incoming is missing/incomplete
#   3    refused: the incoming DID, source_host, mac, or XiaoQiang name is production
#   4    the identity lock could not be taken (held by another process, or the
#        lock path is not a plain file); nothing was activated
#   5    identity/current *was* promoted, but sidecar could not be recreated
#        (docker missing or the daemon down); luci still holds the old identity
#   127  python3 is not on PATH (the production guard needs it)
set -eu
ROOT="$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)"
# shellcheck source=lib.sh
. "$ROOT/scripts/lib.sh"
SRC="$ROOT/identity/incoming"
DST="$ROOT/identity/current"
ALLOW_PROD=0

for arg in "$@"; do
  case "$arg" in
    --allow-production|--allow-production-hub) ALLOW_PROD=1 ;;
    -h|--help|help)
      echo "usage: $0 [--allow-production]"
      exit 0
      ;;
    *) echo "usage: $0 [--allow-production]" >&2; exit 2 ;;
  esac
done

# Every real run needs python3: the production DID/host guard below reads
# hub.yaml through lib/hubconf.py. Without it, refusing to run at all is the
# only safe answer (mirrors ingest-identity.sh). Fail fast with one clear
# message instead of a mid-run "not found" abort from set -e.
if ! command -v python3 >/dev/null 2>&1; then
  echo "activate-identity.sh: python3 not found on PATH (the production guard needs it)" >&2
  echo "install python3 and retry; nothing was activated" >&2
  exit 127
fi

if [ ! -d "$SRC" ]; then
  echo "activate-identity.sh: $SRC does not exist; run scripts/ingest-identity.sh first (nothing was activated)" >&2
  exit 2
fi
if [ ! -f "$SRC/dinfo.json" ]; then
  echo "activate-identity.sh: $SRC has no dinfo.json; run scripts/ingest-identity.sh first (nothing was activated)" >&2
  exit 2
fi

# Re-check the gate here too: a hand-edited identity/incoming must not be able
# to promote the production DID/host/MAC into identity/current behind ingest's back.
#
# The status of each read is checked, not just its output. `$(...)` keeps
# stdout and throws the exit status away, so a reader that failed after
# parsing looked exactly like a dinfo.json with no DID in it — and no DID is
# not production, so the promote went ahead. That is the whole guard on this
# path, so a value we could not read has to be a refusal, not a default.
if ! INCOMING_DID="$(xh_dinfo_did "$SRC/dinfo.json")"; then
  echo "activate-identity.sh: cannot read the incoming DID from $SRC/dinfo.json" >&2
  echo "  refusing rather than promoting an identity we could not check; nothing was activated" >&2
  exit 3
fi
if ! INCOMING_HOST="$(xh_dinfo_source_host "$SRC/dinfo.json")"; then
  echo "activate-identity.sh: cannot read the incoming source_host from $SRC/dinfo.json" >&2
  echo "  refusing rather than promoting an identity we could not check; nothing was activated" >&2
  exit 3
fi
if ! INCOMING_MAC="$(xh_dinfo_mac "$SRC/dinfo.json")"; then
  echo "activate-identity.sh: cannot read the incoming mac from $SRC/dinfo.json" >&2
  echo "  refusing rather than promoting an identity we could not check; nothing was activated" >&2
  exit 3
fi
if ! INCOMING_DISPLAY="$(xh_dinfo_field "$SRC/dinfo.json" displayName)"; then
  echo "activate-identity.sh: cannot read the incoming displayName from $SRC/dinfo.json" >&2
  echo "  refusing rather than promoting an identity we could not check; nothing was activated" >&2
  exit 3
fi
if ! INCOMING_ROUTERNAME="$(xh_dinfo_field "$SRC/dinfo.json" routername)"; then
  echo "activate-identity.sh: cannot read the incoming routername from $SRC/dinfo.json" >&2
  echo "  refusing rather than promoting an identity we could not check; nothing was activated" >&2
  exit 3
fi
xh_refuse_production "$INCOMING_DID" "$INCOMING_HOST" "$ALLOW_PROD" "$INCOMING_MAC" \
  "$INCOMING_DISPLAY" "$INCOMING_ROUTERNAME" || exit 3

# Promote under the same lock IdentityStore takes.
#
# This used to be `rm -rf "$DST"; mkdir -p "$DST"; cp -a "$SRC/." "$DST/"`,
# which broke the cross-process lock in two ways at once. identity.lock lives
# inside identity/current, so the rm deleted it: a shim or mock_ot holding the
# flock kept its (now unlinked) inode while the next process created a fresh
# file at the same path, and the two locked different inodes without either
# noticing. And the copy itself never took the lock, so a promote could
# interleave with a running write cycle mid-way through dinfo/secrets/uci.
#
# Between the rm and the cp there was also no identity at all, so a responder
# reading in that window answered a miio hello with an empty DID.
#
# So: hold the exclusive flock for the whole promote, mirror in place instead
# of recreating the directory, and never touch the lock file.
XH_SRC="$SRC" XH_DST="$DST" python3 - <<'PY' || exit $?
import errno, fcntl, json, os, shutil, stat, sys, tempfile, time
from pathlib import Path

src = Path(os.environ["XH_SRC"])
dst = Path(os.environ["XH_DST"])
LOCK_NAME = "identity.lock"   # lib/identity_store.py LOCK_FILE
LOCK_TIMEOUT = 10.0
E_LOCK, E_COPY = 4, 1

# O_NOFOLLOW | O_NONBLOCK and then S_ISREG: the open lib/identity_store.py
# _open_lock_file() does, because this is the same file, in the same writable
# directory, under the same lock protocol. Only one of the two halves had the
# guard, and the promote is the operation that must not interleave with a store
# write cycle, so they have to agree about whether the lock file is usable.
#
# A symlink at identity/current/identity.lock was followed twice over. O_CREAT
# through a dangling one created the target, so a link planted here put a fresh
# 0600 file anywhere this uid can write — mirror() below already refuses a
# symlink in `incoming` on exactly that ground. And flock() landed on whatever
# inode the link named rather than on the store's lock: it returns success and
# excludes nothing, which is worse than not locking at all.
#
# O_NONBLOCK stops a fifo left at the path from parking the opener; S_ISREG then
# refuses the fifo (and a device, and a socket), because flock on one of those
# is not the mutual exclusion this promote was promised.
try:
    dst.mkdir(parents=True, exist_ok=True)
    dst.chmod(0o700)
    lock_fd = os.open(
        dst / LOCK_NAME,
        os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK,
        0o600,
    )
except OSError as exc:
    if exc.errno == errno.ELOOP:
        # What O_NOFOLLOW reports, and "too many levels of symbolic links" for a
        # path with exactly one is a confusing way to hear it.
        sys.stderr.write(
            f"activate-identity.sh: {dst / LOCK_NAME} is a symlink; refusing to "
            "lock through it (nothing was activated)\n"
        )
    else:
        sys.stderr.write(f"activate-identity.sh: cannot open the identity lock: {exc}\n")
    raise SystemExit(E_LOCK) from None

try:
    regular = stat.S_ISREG(os.fstat(lock_fd).st_mode)
except OSError as exc:
    os.close(lock_fd)
    sys.stderr.write(f"activate-identity.sh: cannot stat the identity lock: {exc}\n")
    raise SystemExit(E_LOCK) from None
if not regular:
    os.close(lock_fd)
    sys.stderr.write(
        f"activate-identity.sh: {dst / LOCK_NAME} is not a regular file; refusing "
        "to lock on it (nothing was activated)\n"
    )
    raise SystemExit(E_LOCK)

deadline = time.monotonic() + LOCK_TIMEOUT
while True:
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        break
    except (BlockingIOError, InterruptedError, PermissionError):
        if time.monotonic() >= deadline:
            sys.stderr.write(
                f"activate-identity.sh: identity lock still held after "
                f"{LOCK_TIMEOUT:.0f}s ({dst / LOCK_NAME}); nothing was activated.\n"
                "  another process (luci_shim, mock_ot, lan) is mid-write; retry.\n"
            )
            raise SystemExit(E_LOCK) from None
        time.sleep(0.05)


def copy_file(source: Path, target: Path) -> None:
    """Replace `target` atomically, owner-only from creation.

    A partly written secrets.json must never be visible to a reader that
    takes the lock after us, and the 0600 has to be there before the bytes
    are, not chmod'd on afterwards. The owner execute bit is carried over so
    the router binaries under bin/ stay runnable, the way `cp -a` left them.
    """
    executable = os.access(source, os.X_OK)
    fd, tmp = tempfile.mkstemp(prefix=".activate.", dir=target.parent)
    try:
        os.fchmod(fd, 0o700 if executable else 0o600)
        with os.fdopen(fd, "wb") as out, source.open("rb") as inp:
            shutil.copyfileobj(inp, out)
            out.flush()
            os.fsync(out.fileno())
        os.replace(tmp, target)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def mirror(source: Path, target: Path) -> None:
    keep = set()
    for entry in sorted(source.iterdir()):
        keep.add(entry.name)
        child = target / entry.name
        if entry.is_symlink():
            # incoming is built by ingest-identity.sh from scp output; a
            # symlink in there would make us write through it.
            sys.stderr.write(f"activate-identity.sh: skipping symlink {entry}\n")
            keep.discard(entry.name)
            continue
        if entry.is_dir():
            if child.exists() and not child.is_dir():
                child.unlink()
            child.mkdir(mode=0o700, exist_ok=True)
            child.chmod(0o700)
            mirror(entry, child)
        elif entry.is_file():
            if child.is_dir():
                shutil.rmtree(child)
            copy_file(entry, child)
    for entry in list(target.iterdir()):
        # The lock file is ours, not part of the identity; deleting it is
        # exactly the bug this rewrite exists to fix.
        if entry.name in keep or (target == dst and entry.name == LOCK_NAME):
            continue
        if entry.name.startswith(".activate."):
            continue
        if entry.is_dir() and not entry.is_symlink():
            shutil.rmtree(entry, ignore_errors=True)
        else:
            try:
                entry.unlink()
            except OSError:
                pass


try:
    mirror(src, dst)
except OSError as exc:
    sys.stderr.write(f"activate-identity.sh: promote failed: {exc}\n")
    sys.stderr.write("  identity/current may be partly updated; re-run to finish.\n")
    raise SystemExit(E_COPY) from None
finally:
    fcntl.flock(lock_fd, fcntl.LOCK_UN)
    os.close(lock_fd)

did = ""
try:
    did = str(json.loads((dst / "dinfo.json").read_text(encoding="utf-8")).get("did", ""))
except (OSError, ValueError, AttributeError):
    pass
print(f"identity/current updated in place (did {did or 'unknown'}); lock preserved")
PY

# Everything below happens after the promote: identity/current already holds
# the new identity and the lock has been released. So it must not be able to
# report the promote as something that did not happen — and it could, twice
# over, because `docker` was called bare under `set -e`:
#
#   * docker absent from PATH aborted with 127, which the header of this file
#     documents as "python3 is not on PATH (the production guard needs it)" —
#     a code the operator reads as "nothing was activated";
#   * a stopped daemon aborted with 1, documented as "the copy failed partway
#     (identity/current may be half updated)", which is the opposite of what
#     happened: the copy finished.
#
# Neither printed the line that says the identity is live, so on both paths
# the operator was told to re-run a promote that had already completed.
#
# It is not a success either — sidecar keeps serving the previous identity
# until it restarts — so it gets its own code and names the one command left
# to run. scripts/up.sh and scripts/clean.sh already separate "docker is not
# installed" from "the daemon is unreachable" the same way.
E_RECREATE=5
RECREATE_CMD="docker compose up -d --force-recreate sidecar"
cd "$ROOT"
if ! command -v docker >/dev/null 2>&1; then
  echo "identity activated; sidecar NOT recreated (docker not installed)" >&2
  echo "  identity/current already holds the new identity; run: $RECREATE_CMD" >&2
  exit "$E_RECREATE"
fi
if ! docker compose up -d --force-recreate sidecar; then
  echo "identity activated; sidecar NOT recreated (docker unreachable — daemon not running?)" >&2
  echo "  identity/current already holds the new identity; retry: $RECREATE_CMD" >&2
  exit "$E_RECREATE"
fi
echo "identity activated; sidecar recreated"
