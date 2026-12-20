#!/bin/sh
# Xiaoqiang LuCI shim for app / central-hub handshake (loopback by default).
set -eu
ROOT="$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)"
# shellcheck source=lib.sh
. "$ROOT/scripts/lib.sh"
cd "$ROOT"

PORT="$(xh_luci_port)"
BASE="http://127.0.0.1:$PORT/cgi-bin/luci"

usage() {
  echo "usage: $0 start|stop|info|login"
}

argless() {  # $1 = subcommand name, rest = args
  _sub="$1"
  shift
  if [ $# -eq 0 ]; then
    return 0
  fi
  case "$1" in
    -h|--help|help) usage; exit 0 ;;
  esac
  echo "$0: unexpected argument '$1' ($_sub takes none)" >&2
  usage >&2
  exit 2
}

if [ $# -eq 0 ]; then
  sub=start
else
  sub="$1"
  shift
fi

case "$sub" in
  -h|--help|help) usage; exit 0 ;;
  start)
    argless start "$@"
    if ! command -v docker >/dev/null 2>&1; then
      echo "docker: not installed — cannot start the luci shim" >&2
      exit 127
    fi
    if ! docker compose up -d sidecar; then
      echo "docker compose failed (daemon not running?) — luci shim not started" >&2
      exit 1
    fi
    echo "luci shim  $BASE/api/xqsystem/init_info"
    echo "identity   http://127.0.0.1:$PORT/identity"
    echo "password   identity/current/luci_password (user admin; auto-generated 0600 on first boot or LUCI_PASSWORD)"
    ;;
  stop)
    argless stop "$@"
    if ! command -v docker >/dev/null 2>&1; then
      echo "docker: not installed — nothing to stop (luci shim cannot be running)"
      exit 0
    fi
    docker compose stop sidecar 2>/dev/null || true
    echo "stopped"
    ;;
  info)
    argless info "$@"
    if ! command -v curl >/dev/null 2>&1; then
      echo "curl not found — info needs it to reach the shim on 127.0.0.1:$PORT" >&2
      echo "install curl and retry; start/stop do not need it" >&2
      exit 127
    fi
    if ! BODY="$(curl -sS -m 4 --noproxy '*' "$BASE/api/xqsystem/init_info")"; then
      echo "luci shim not reachable at $BASE — start it with: $0 start" >&2
      exit 1
    fi
    if command -v python3 >/dev/null 2>&1; then
      printf '%s\n' "$BODY" | python3 -m json.tool 2>/dev/null || printf '%s\n' "$BODY"
    else
      printf '%s\n' "$BODY"
    fi
    ;;
  login)
    argless login "$@"
    if ! command -v python3 >/dev/null 2>&1; then
      echo "python3 not found — login needs it to hash the password" >&2
      exit 127
    fi
    # Pass raw password/path via environment so it never leaks in /proc/<pid>/cmdline.
    XH_LUCI_BASE="$BASE" XH_LUCI_PW="${LUCI_PASSWORD-}" \
      XH_LUCI_PW_FILE="$ROOT/identity/current/luci_password" python3 - <<'PY'
import hashlib, json, os, re, sys, time, urllib.error, urllib.parse, urllib.request
from http.client import HTTPException

base = os.environ["XH_LUCI_BASE"]
MAX_PASSWORD_BYTES = 4096


def password():
    """Return stripped password from env or first capped line of password file."""
    pw = os.environ.get("XH_LUCI_PW", "").strip()
    if pw:
        return pw
    path = os.environ.get("XH_LUCI_PW_FILE") or ""
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return fh.readline(MAX_PASSWORD_BYTES).strip()
    except OSError:
        return ""


pw = password()
if not pw:
    sys.stderr.write("no password yet: start the shim once\n")
    raise SystemExit(2)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ARG002
        return None


opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect)
MAX_BODY = 1 << 20


def fetch(url, data=None):
    with opener.open(url, data, timeout=5) as r:
        raw = r.read(MAX_BODY + 1)
    if len(raw) > MAX_BODY:
        raise SystemExit(f"luci-shim: reply from {url} is larger than {MAX_BODY} bytes")
    try:
        return json.loads(raw.decode("utf-8", "replace"))
    except ValueError:
        raise SystemExit(
            f"luci-shim: reply from {url} is not JSON; is the shim really on this port?"
        ) from None


_STOK_RE = re.compile(r"^[A-Za-z0-9]{1,128}$")


def clean_stok(value):
    text = "" if value is None else str(value).strip()
    return text if _STOK_RE.fullmatch(text) else ""


def shown(value, limit=64):
    text = "" if value is None else str(value)
    return ascii(text[:limit]) + ("..." if len(text) > limit else "")


def login_ok(reply):
    code = reply.get("code") if isinstance(reply, dict) else None
    if code is None:
        return True
    try:
        return int(str(code).strip()) == 0
    except (TypeError, ValueError):
        return False


def emit(payload, indent=None):
    try:
        text = json.dumps(payload, ensure_ascii=False, indent=indent) + "\n"
        data = text.encode("utf-8")
    except UnicodeEncodeError:
        data = (json.dumps(payload, ensure_ascii=True, indent=indent) + "\n").encode("utf-8")
    try:
        sys.stdout.flush()
        sys.stdout.buffer.write(data)
        sys.stdout.buffer.flush()
    except (BrokenPipeError, OSError, ValueError):
        raise SystemExit(1) from None


key = "a2ffa5c9be07488bbb04a3a47d3c5f6a"
nonce = f"0_00:00:00:00:00:00_{int(time.time())}_0000"
h = hashlib.sha256((nonce + hashlib.sha256((pw + key).encode()).hexdigest()).encode()).hexdigest()
body = urllib.parse.urlencode(
    {"username": "admin", "password": h, "logtype": "2", "nonce": nonce}
)
try:
    out = fetch(base + "/api/xqsystem/login", body.encode())
except urllib.error.HTTPError as exc:
    raise SystemExit(f"luci-shim: login refused with HTTP {exc.code}") from None
except (urllib.error.URLError, TimeoutError, OSError, HTTPException) as exc:
    raise SystemExit(f"luci-shim: cannot reach the shim at {base} ({exc})") from None
emit(out)
if not login_ok(out):
    reason = out.get("msg") if isinstance(out, dict) else None
    code = out.get("code") if isinstance(out, dict) else None
    raise SystemExit(
        f"luci-shim: {base} refused the login (code {shown(code, 16)}"
        f"{'' if reason is None else ', ' + shown(reason)}); the password "
        "came from LUCI_PASSWORD or identity/current/luci_password"
    )
raw_tok = out.get("token") if isinstance(out, dict) else None
tok = clean_stok(raw_tok)
if raw_tok and not tok:
    raise SystemExit(
        f"luci-shim: the listener on {base} returned a token that is not a "
        f"session token: {shown(raw_tok)}; not requesting miio_ot with it"
    )
if tok:
    try:
        emit(fetch(f"{base}/;stok={tok}/api/xqsystem/miio_ot"), indent=2)
    except urllib.error.HTTPError as exc:
        raise SystemExit(f"luci-shim: miio_ot refused with HTTP {exc.code}") from None
    except (urllib.error.URLError, TimeoutError, OSError, HTTPException) as exc:
        raise SystemExit(f"luci-shim: miio_ot unreachable ({exc})") from None
PY
    ;;
  *)
    echo "unknown subcommand '$sub'" >&2
    usage >&2
    exit 2
    ;;
esac
