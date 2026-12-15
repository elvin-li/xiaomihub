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

read_incoming_field() {  # $1=json_key $2=label -> result in _rif_val
  if ! _rif_val="$(xh_dinfo_field "$SRC/dinfo.json" "$1")"; then
    echo "activate-identity.sh: cannot read the incoming $2 from $SRC/dinfo.json" >&2
    echo "  refusing rather than promoting an identity we could not check; nothing was activated" >&2
    exit 3
  fi
}

read_incoming_field did DID; INCOMING_DID="$_rif_val"
read_incoming_field source_host source_host; INCOMING_HOST="$_rif_val"
read_incoming_field mac mac; INCOMING_MAC="$_rif_val"
read_incoming_field displayName displayName; INCOMING_DISPLAY="$_rif_val"
read_incoming_field routername routername; INCOMING_ROUTERNAME="$_rif_val"
xh_refuse_production "$INCOMING_DID" "$INCOMING_HOST" "$ALLOW_PROD" "$INCOMING_MAC" \
  "$INCOMING_DISPLAY" "$INCOMING_ROUTERNAME" || exit 3

# Promote atomically in place under IdentityStore's flock while preserving identity.lock.
XH_SRC="$SRC" XH_DST="$DST" python3 - <<'PY' || exit $?
import errno, fcntl, json, os, shutil, stat, sys, tempfile, time
from pathlib import Path

src = Path(os.environ["XH_SRC"])
dst = Path(os.environ["XH_DST"])
LOCK_NAME = "identity.lock"
LOCK_TIMEOUT = 10.0
E_LOCK, E_COPY = 4, 1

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
    """Replace `target` atomically with owner-only mode from creation."""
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
