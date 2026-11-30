#!/bin/sh
# Xiaoqiang LuCI shim for app / central-hub handshake (loopback by default).
set -eu
ROOT="$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)"
# shellcheck source=lib.sh
. "$ROOT/scripts/lib.sh"
cd "$ROOT"

# Resolve the shim port without requiring python3: a missing interpreter or a
# broken hub.yaml falls back to the default instead of aborting under set -e.
if command -v python3 >/dev/null 2>&1; then
  PORT="$(xh_py local.luci_port 18088 2>/dev/null || echo 18088)"
else
  PORT=18088
fi
# The shim is loopback-only. A malformed port from hub.yaml could smuggle
# another host into the URL (userinfo trick, e.g. "1@evil.com"), so anything
# that is not a port falls back to the default and BASE stays 127.0.0.1.
# `|| true` inside the substitution: the fallback is the value, not an error to
# abort on under `set -e`.
PORT="$(xh_port "$PORT" 18088 || true)"
BASE="http://127.0.0.1:$PORT/cgi-bin/luci"

usage() {
  echo "usage: $0 start|stop|info|login"
}

# None of the four subcommands takes an argument, and only $1 was ever read, so
# every word after it was dropped and the subcommand ran anyway:
#
#   * `luci-shim.sh stop --help` issued `docker compose stop sidecar` and
#     printed "stopped" with exit 0 — the shim went down and the operator was
#     answered as if they had asked for help;
#   * `luci-shim.sh start typo` composed the shim up, and `login typo` went to
#     the network with the admin password hash.
#
# scripts/xh refuses a second word before it dispatches here, but that guard
# cannot see a direct call, and this script is one of the operator-facing
# entrypoints the README documents by path. Same reason lan/miio_probe.py
# re-checks the gate scripts/lan.sh has already checked: running the script
# directly has to behave the same way.
#
# Same shape and same exit 2 as `argless` in scripts/lan.sh (added because
# `xh lan stop --help` tore the LAN plane down), and still plain shell so help
# answers on a box with no python3 or docker.
#
# The count, not `${1:-}`. That expansion reads a blank word as an absent
# argument, so `scripts/luci-shim.sh start ""` still ran `docker compose up -d
# sidecar` — and `xh luci start ""` is a usage error one layer up, so the two
# readers of the same command line disagreed for exactly this spelling.
argless() {  # $1 = subcommand name, rest = the args it was handed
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

# The count again, for the subcommand slot itself. `${1:-start}` reads a blank
# word as no word at all, so `scripts/luci-shim.sh ""` ran `docker compose up
# -d sidecar` — the same work `start ""` is refused for one line below, out of
# the same argv, in the same script. `xh luci ""` did it too: the dispatcher
# spelled the forward `"${1:-start}"`, so the blank word was rewritten into
# `start` before this script could see it at all.
#
# An absent subcommand keeps meaning start, which is what the usage and the
# README document. scripts/role.sh reads its slot this way for the same reason.
if [ $# -eq 0 ]; then
  sub=start
else
  sub="$1"
  shift
fi

case "$sub" in
  # Help is plain shell: usage on stdout, exit 0, even without python3/docker.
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
    echo "password   identity/current/luci_password (user admin; default hub.yaml identity.default_admin_password)"
    ;;
  stop)
    argless stop "$@"
    # Without docker there is nothing to stop; keep it a clean no-op instead of
    # tripping over "docker: command not found" under set -e.
    if ! command -v docker >/dev/null 2>&1; then
      echo "docker: not installed — nothing to stop (luci shim cannot be running)"
      exit 0
    fi
    # Tolerate an already-gone container or a down daemon: stop is idempotent.
    docker compose stop sidecar 2>/dev/null || true
    echo "stopped"
    ;;
  info)
    argless info "$@"
    # curl is what this subcommand *is*, and it was the one tool on this path
    # with no preflight. Without it the substitution below failed with the
    # shell's own "curl: not found" and the guard reported "luci shim not
    # reachable at $BASE — start it with: $0 start" — a diagnosis of the wrong
    # machine, and advice that cannot work: starting the shim does not install
    # curl, so an operator who follows it watches `start` succeed and `info`
    # keep failing.
    #
    # Exit 127 and the same shape as the two preflights beside it — `start`
    # answers a missing docker with 127 and `login` a missing python3 with 127 —
    # rather than the 1 this shared with a shim that really is down.
    # scripts/status.sh splits the same two states for its own curl ("skipped
    # (curl not installed)"), and up.sh, clean.sh and activate-identity.sh all
    # separate "the tool is not installed" from "the thing is not running".
    if ! command -v curl >/dev/null 2>&1; then
      echo "curl not found — info needs it to reach the shim on 127.0.0.1:$PORT" >&2
      echo "install curl and retry; start/stop do not need it" >&2
      exit 127
    fi
    # --noproxy '*' because curl routes 127.0.0.1 through an inherited
    # http_proxy just as urllib does, so without it this loopback-only call
    # went wherever that proxy points. Belt and braces on the URL too: no
    # redirect is followed (-L is absent), so a 3xx cannot relocate it either.
    if ! BODY="$(curl -sS -m 4 --noproxy '*' "$BASE/api/xqsystem/init_info")"; then
      echo "luci shim not reachable at $BASE — start it with: $0 start" >&2
      exit 1
    fi
    # Pretty-print when python3 is available; otherwise (or when the body is
    # not JSON) print the raw response instead of dying in json.tool.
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
    # Prints a stok using the same hash the app uses. BASE above is pinned to
    # 127.0.0.1; the opener below is what makes that pin mean something.
    #
    # The password goes through the environment, not argv. /proc/<pid>/cmdline
    # is mode 0444 — every local user could read the admin password out of the
    # process listing for as long as this ran — while /proc/<pid>/environ is
    # 0400 and readable only by the owner. Same reason scripts/lib.sh passes
    # paths and identity values by environment rather than interpolating them.
    #
    # Resolving it is the *server's* job to define, so the raw value and the
    # path go through, and password() below reads them the way
    # luci/luci_shim.py password() does. This script used to read both itself
    # and read them differently, so the same correct password was hashed to
    # two different digests and the shim answered "Invalid login":
    #
    #   * `LUCI_PASSWORD=$'secret '` — the shim strips, `$PW` did not;
    #   * `LUCI_PASSWORD='   '` — `:-` only falls back when the value is
    #     empty, so the spaces were the password here while the shim, which
    #     strips first and finds nothing, used the file;
    #   * a `luci_password` file whose line carries a trailing space, or that
    #     has a second line at all — the shim reads one stripped line,
    #     `$(cat ...)` read every line.
    #
    # `cat` was also the one unbounded read left on this path: the shim caps
    # the same file at MAX_PASSWORD_BYTES, and this pulled all of it into a
    # shell variable.
    XH_LUCI_BASE="$BASE" XH_LUCI_PW="${LUCI_PASSWORD-}" \
      XH_LUCI_PW_FILE="$ROOT/identity/current/luci_password" python3 - <<'PY'
import hashlib, json, os, re, sys, time, urllib.error, urllib.parse, urllib.request
from http.client import HTTPException

base = os.environ["XH_LUCI_BASE"]

# luci_shim.MAX_PASSWORD_BYTES, and the same readline: a hand-edited or
# corrupt file is not read into memory whole on either side.
MAX_PASSWORD_BYTES = 4096


def password():
    """The admin password, read the way luci_shim.password() reads it.

    Environment first, stripped, and a value that is only whitespace is not
    a password — it falls through to the file, exactly as the shim does.
    Then the file's first line, stripped and capped. The shim's further
    branch (hub.yaml identity.default_admin_password, then a factory
    default, written to the file when missing) is deliberately absent:
    this is the client, and a password it invented is one the shim has
    never heard of. Start the shim once so the file exists.
    """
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
    # Before the network, and the same exit code as the shell guard that
    # used to stand here.
    sys.stderr.write("no password yet: start the shim once\n")
    raise SystemExit(2)

# ProxyHandler({}) for the same reason lib/device_list.py, lib/miio_discover.py
# and scripts/peers.py all carry it: urllib does *not* bypass a proxy for
# 127.0.0.1 (urllib.request.proxy_bypass("127.0.0.1") is False unless no_proxy
# says so), so an inherited http_proxy sent the admin password hash, the nonce
# and then the stok to whatever that proxy is. "Pinned to 127.0.0.1" has to
# survive the environment to be worth writing down.
#
# The redirect refusal is the other half: the shim answering 302 would
# otherwise move the *authenticated* second request, stok and all, to the
# host it names.


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ARG002
        return None


opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect)

# The shim's own replies are small JSON documents. read() with no bound is
# still a way for a wedged or hostile listener on this port to hold the
# terminal open forever, and the shim is not always what is listening on it.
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


# lib/device_list.py _STOK_RE, character for character: an alnum session
# token, at most 128 of them. luci_shim.new_stok() mints secrets.token_hex(16),
# so every token the shim itself issues is 32 hex characters and passes.
_STOK_RE = re.compile(r"^[A-Za-z0-9]{1,128}$")


def clean_stok(value):
    """The reply's token as a URL path segment, or "".

    `token` is whatever answered on this port, and it goes into the path of
    the *authenticated* second request. MAX_BODY and the HTTPException clause
    around each fetch() already say out loud that the shim is not always what
    is listening here; a reply that happens to be JSON is not a reason to stop
    checking the one field out of it that is about to become a URL:

      * a "?" in the token ends the path, so the rest of it —
        "/api/xqsystem/miio_ot" — becomes a query string, and "/../" in it
        moves the path. Either way the request is not the route this code
        builds, and whatever the listener answers there is printed as
        miio_ot;
      * a non-ascii token is a UnicodeEncodeError out of http.client, and
        that is a ValueError, not an OSError or an HTTPException, so it
        walked straight past the handler on the fetch below — a traceback
        out of the one command whose stated job there is to print a message
        instead.

    lib/device_list.py builds the same ";stok={stok}/api/..." URL against a
    gateway and refuses this value through _clean_stok(); this is the caller
    it was never propagated to. Same _str() treatment as there, so a token
    that arrives padded or as a JSON number is read the same way by both.
    """
    text = "" if value is None else str(value).strip()
    return text if _STOK_RE.fullmatch(text) else ""


def shown(value, limit=64):
    """A refused token, bounded and printable, for one message.

    ascii() because the refusal has to reach a terminal whose codec may be
    ascii, and a token this command cannot encode is one of the reasons it
    is being refused. Bounded because MAX_BODY lets the value be a megabyte.
    """
    text = "" if value is None else str(value)
    return ascii(text[:limit]) + ("..." if len(text) > limit else "")


def login_ok(reply):
    """False when the reply says the login failed.

    The shim answers a wrong password with HTTP 200 and {"code": 401} in the
    body, so the HTTPError clause below never sees it: this command printed
    "Invalid login", skipped miio_ot and exited 0, and anything chaining on
    that exit code carried on as though it held a stok.

    A reply with no "code" at all is not read as a refusal — nothing claimed
    failure there, and the token check further down already covers it.
    """
    code = reply.get("code") if isinstance(reply, dict) else None
    if code is None:
        return True
    try:
        return int(str(code).strip()) == 0
    except (TypeError, ValueError):
        return False


def emit(payload, indent=None):
    """utf-8 on stdout, not the locale's codec. See lib/jsonout.py.

    ensure_ascii=False keeps Chinese device/router names readable, which is
    exactly what made print() raise UnicodeEncodeError under LC_ALL=C.

    It also reintroduced one, because this payload is the *shim's* reply and
    not ours. utf-8 cannot encode a lone surrogate and JSON can carry one:
    json.loads reads `"\\ud800"` back as U+D800, so one such escape anywhere
    in the body — a device name, a model out of a hand-edited dinfo.json —
    made .encode() raise UnicodeEncodeError. It was raised outside the try
    below, so it was a traceback out of `xh luci login` rather than the exit
    status the write errors there already become. ensure_ascii=True is the
    retry for the reason lib/identity_store.py _dump_json() gives: it escapes
    the surrogate back to ASCII and a parser reading this stdout gets the
    character that came in, while an ordinary reply keeps its Chinese.
    """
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
# HTTPException (BadStatusLine, LineTooLong, IncompleteRead, …) is neither an
# OSError nor a ValueError. MAX_BODY above already allows that "the shim is
# not always what is listening on this port"; without this the same case —
# an ssh banner, a TLS listener, a captive portal, anything holding the port
# while the shim is down — came back as a traceback rather than as the
# message right here that says which address failed.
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
    # Named, like scripts/identity-panel.sh and scripts/role.sh: bare usage says
    # nothing at all about a subcommand that is a blank word.
    echo "unknown subcommand '$sub'" >&2
    usage >&2
    exit 2
    ;;
esac
