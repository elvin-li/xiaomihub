#!/usr/bin/env python3
"""Minimal Xiaoqiang LuCI shim: just enough for app / central-hub handshake.

Mirrors 192.168.1.202's /cgi-bin/luci surface (see luci/xqluci-surface.yaml):
  GET  api/xqsystem/init_info      no auth, the endpoint discovery reads
  GET  api/xqsystem/fac_info       no auth
  GET  api/misystem/topo_graph     no auth; CapMode local root, ReMode self (show=0)
  POST api/xqsystem/login          SHA256(nonce + SHA256(pwd + key)) -> stok
  GET  ;stok=<t>/api/xqsystem/get_miot_did
  GET  ;stok=<t>/api/misystem/status
  GET  ;stok=<t>/api/misystem/devicelist
  GET  ;stok=<t>/api/xqnetwork/wifi_connect_devices
  GET  ;stok=<t>/api/xqnetwork/scan_mesh_node
  GET  ;stok=<t>/api/xqnetwork/mesh_node_list
  GET  ;stok=<t>/api/xqnetwork/get_mesh_info
  POST ;stok=<t>/api/xqnetwork/add_mesh_node   403 mesh join disabled
  GET  ;stok=<t>/api/xqsystem/miio_ot      local extension: handshake state
  POST ;stok=<t>/api/xqsystem/miio_ot      local extension: write identity
  GET  /identity                           填写身份 + 重置 Mesh + 蓝牙/Mesh 2.0 配置
  POST /identity                           write identity (loopback or stok)
  GET  /api/state                          identity + mesh public state
  POST /api/save                           write identity (loopback or stok)
  POST /api/mesh-reset                     reset Mesh role, keep DID
  GET  /api/ble-gateway                    BLE + Mesh 2.0 gateway config & sanitized status
  POST /api/ble-gateway                    save BLE + Mesh 2.0 gateway config (loopback or stok)

Values come from identity/current (lib/identity_store.py), never from 202.
Mesh GETs (scan_mesh_node / get_mesh_info) stay router-only via mesh_view.
devicelist / wifi_connect_devices are the LAN 设备清单 via device_list.
No Xiaomi cloud calls. Loopback by default; LUCI_BIND=0.0.0.0 is opt-in, and
every other spelling of LUCI_BIND goes through _bind_host() first — a blank
one is the wildcard to socket.bind(), not the default.

Hardening: request paths are normalized before route matching (no dot
segments / control chars), POST bodies are capped at MAX_BODY_BYTES and
malformed JSON is rejected, stok values are redacted from logs, identity
writes from loopback require an absent Origin/Referer or one naming this
server's own loopback address and port (never one taken from Host, which
the peer writes and DNS rebinding turns into a same-origin claim),
the identity panel escapes every dynamic value it echoes, and failed logins
from non-loopback peers (only possible with a non-loopback LUCI_BIND) are
globally rate-limited (LoginThrottle); loopback keeps the fixed 0.5s sleep.
Concurrent connections are capped (BoundedHTTPServer) with a reserve that
only 127.0.0.1 may spend, so a flood cannot take the panel away from the
operator by exhausting the thread pool, and the live device-list refresh
runs one at a time behind a cooldown (RefreshGate) instead of once per
devicelist GET. Reading a request is bounded by one deadline for the whole
of it (REQUEST_READ_BUDGET / _RequestReader) rather than by Handler.timeout
per recv, so a connection cannot be held open by trickling bytes; writing
the reply is bounded the same way (REPLY_WRITE_BUDGET / _ReplyWriter), so a
peer that stops reading cannot hold one either; and
SIGTERM closes the listener and then gives requests already in flight a
bounded grace (BoundedHTTPServer.drain) instead of dropping them wherever
the daemon threads happened to be.

Repeated work on the request path is cached against the files it comes from
rather than a clock: hub.yaml (lib/hubconf.py), platform.conf,
luci_profile.json, inventory.json, luci_password, mesh_role.json
(current_mesh_role) and the identity store (store_dinfo). All seven sit on
routes that need no stok, so without this an anonymous peer decides how
often this process reads a file — and for the identity store, how often it
takes a lock the LAN responder and `xh mesh sync` also wait on.

Nothing on the request path may end in a traceback: the handler has sent
nothing at that point, so the peer gets a dropped connection with no reply
and stderr gets a stack trace that does not go through the bounded access
log. identity/current is mounted read-only in some units and its store
takes a cross-process flock, so a read raises TimeoutError and a write
raises OSError at any moment. Reads degrade to the last identity that was
readable (store_dinfo) or to a profile that is not on disk (profile,
password); writes answer 503 with a reason. Encoding the reply is the same
rule one step later: the values a payload carries come from the store, from
inventory.json, from a gateway body and from POST bodies, and JSON can hold
several that utf-8 or a conforming parser cannot, so reply_bytes() retries
and then answers 500 instead of raising. What still gets out — a peer
that hangs up mid-body, or a defect here — lands in BoundedHTTPServer's
handle_error and becomes one bounded line instead of socketserver's stack.

Offline: XH_OFFLINE=1 (or the shim-scoped XH_LUCI_OFFLINE=1, or any switch
device_list / mesh_view read) stops every live fetch on the request path —
no CAP topo/devicelist HTTP, no miio hello — and the mesh and devicelist
GETs are served from the store plus inventory.json. See offline_mode().
"""
from __future__ import annotations

import gzip
import hashlib
import hmac
import io
import ipaddress
import json
import os
import posixpath
import re
import secrets
import signal
import socket
import stat
import sys
import threading
import time
import uuid
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlparse

def _env_dir(name: str) -> str:
    """One path-valued environment variable, or "" when it names nothing.

    `os.environ.get(name, default)` does not fall back for a set-but-blank
    value, and Path("") is Path("."): `XIAOMIHUB_ROOT=` — an env file written
    without a value, a compose interpolation of an unset variable, a `${VAR-}`
    where `${VAR:-}` was meant — put the cwd here. ROOT/lib was then a
    relative "lib", so this entrypoint died on ModuleNotFoundError from any
    directory but the checkout, which under compose is a container
    crash-looping on a traceback. Where the import did survive it was worse:
    CURRENT and PLATFORM silently moved to the cwd, so the panel wrote an
    identity nothing else reads.

    Same "empty is not unset" reading as the blank LUCI_BIND that bound every
    interface and the blank XIAOMIHUB_LIB that put the cwd on sys.path.
    Whitespace goes too, for the reason xh_offline in scripts/lib.sh strips
    it — a value pasted with a trailing space, or read out of a file — and so
    a padded but usable path still names the directory it meant to.
    lib/mesh_role.py repo_root() already reads XIAOMIHUB_ROOT this way.
    """
    return (os.environ.get(name) or "").strip()


def _startup_warn(msg: str) -> None:
    """One line about the configuration, before log() exists further down.

    log() is defined below because it depends on the redaction regexes, and it
    is for the request path: nothing here carries request data. Values reach
    this through ascii(), so the line is printable under LC_ALL=C — which is
    the locale a bad value is most likely to have come in under.

    Absorbed for log()'s reason, and this is the worse place to have missed it.
    Every call to this runs at *import*: `CURRENT = _identity_root(...)` below
    is module-level, so a stderr whose reader has gone away — compose's log
    driver, a supervisor that merges both streams and stops reading, `2>&1 |
    head -1` — turned reporting a bad IDENTITY_DIR or LUCI_PORT into a
    BrokenPipeError out of the module body. That is the container failing to
    import, in a restart loop, at exactly the moment the log is being read to
    find out which value was wrong.

    Its own guard rather than loglimit.emit(), which is what log() uses,
    because loglimit is imported thirty lines below this and by a sys.path
    that this function is what reports a bad value in. Nothing that reaches
    here is on a daemon thread yet, so the serialisation emit() adds has
    nothing to serialise against; the stream is left for whichever of emit()
    or close_logging() next touches it to silence.
    """
    stream = sys.stderr
    if not hasattr(stream, "write"):
        # None, which is what sys.stderr is when fd 2 was closed before the
        # interpreter started; `2>&-` from an init script or a supervisor that
        # discards the stream. emit() answers that case the same way.
        return
    try:
        stream.write(f"[luci-shim] {msg}\n")
        stream.flush()
    except (OSError, ValueError):
        pass


ROOT = Path(_env_dir("XIAOMIHUB_ROOT") or Path(__file__).resolve().parents[1])
# XIAOMIHUB_LIB wins when set, with ROOT/lib behind it, so a stale value in the
# environment is not a bare ImportError. Same chain, and the same reason, as
# lan/miio_lan.py: this is a compose entrypoint, and an ImportError at import
# time is a container crash-looping on a traceback rather than a shim that
# came up.
for _lib in (ROOT / "lib", _env_dir("XIAOMIHUB_LIB")):
    if _lib and str(_lib) not in sys.path:
        sys.path.insert(0, str(_lib))
from hubconf import get  # noqa: E402
from net import wake_loop  # noqa: E402
from identity_store import (  # noqa: E402
    PUBLIC as _PUBLIC_KEYS,
    SECRET_KEYS as _SECRET_KEYS,
    IdentityStore,
    is_production_host,
    production_did,
    production_host,
    read_json,
    usable_root,
    write_json,
    write_private,
)
from loglimit import (  # noqa: E402
    RateLimitedLog,
    close_logging,
    emit,
    flush_all,
    write_line,
)
from miio_info import advertise_ip  # noqa: E402
from device_list import (  # noqa: E402
    OFFLINE_ENV_VARS as _DEVICE_LIST_OFFLINE_ENV,
    as_luci_devicelist,
    build as build_device_list,
    load as load_device_list,
    refresh as refresh_device_list,
    save as save_device_list,
)
from mesh_view import (  # noqa: E402
    OFFLINE_ENV_VARS as _MESH_VIEW_OFFLINE_ENV,
    as_mesh_info,
    as_scan_mesh_node,
    live_devices,
    snapshot,
)
import ble_config  # noqa: E402
import ha_mqtt  # noqa: E402
import mesh_role  # noqa: E402
import offline  # noqa: E402
import unihome_link  # noqa: E402

def _identity_root(default: Path) -> Path:
    """$IDENTITY_DIR, or `default` when the store refuses to open it.

    IdentityStore pins its root at construction and *raises* for one it will
    not take. This module builds the store in its body, so a refused value was
    a ValueError traceback out of the import — a crash-looping container with
    no line naming the value — rather than a refusal an operator can read. The
    reachable spelling is a ".." component:
    `IDENTITY_DIR=/work/identity/../current` out of a hand-edited compose file,
    or a relative `../identity/current` from a wrapper that cd'd first.

    Falling back is what a blank value already does, to the same in-repo
    directory, and it is _port()'s and _bind_host()'s policy for the other two
    values this module reads at import: refuse towards the documented default
    and say so. See identity_store.usable_root().
    """
    raw = _env_dir("IDENTITY_DIR")
    if not raw:
        return default
    root = usable_root(raw)
    if root is not None:
        return root
    # Bounded, for the reason _port() gives: the value is hand-edited and this
    # line goes to the container log.
    shown = ascii(raw[:64]) + ("..." if len(raw) > 64 else "")
    _startup_warn(
        f"IDENTITY_DIR is not a usable identity store root: {shown}; "
        f"using {default}"
    )
    return default


CURRENT = _identity_root(ROOT / "identity" / "current")
STORE = IdentityStore(CURRENT)
PROFILE_PATH = CURRENT / "luci_profile.json"
PASSWORD_PATH = CURRENT / "luci_password"
# Factory LuCI admin password (米家「路由器管理密码」). Same string as
# hub.yaml identity.default_admin_password. Used when that key is blank
# and identity/current/luci_password is not on disk. Not 202's password.
# Never logged or returned.
FACTORY_ADMIN_PASSWORD = "XiaomiHub"

DEFAULT_BIND = "127.0.0.1"
# The line terminators platform.conf actually has. Same regex and same reason
# as lib/hubconf.py _LINE_RE; see platform_props().
_LINE_RE = re.compile(r"\r\n|\r|\n")
# The one address in 0.0.0.0/8 bind() can use: every interface. Named because
# it is the exception _bind_host() makes, and the rest of that block is not.
_WILDCARD_BIND = "0.0.0.0"
DEFAULT_PORT = 18088
# 65535 is five characters. See _port() for why the count, and not just the
# alphabet, has to be checked before int().
MAX_PORT_DIGITS = 5
# IPv4 loopback aliases resolved directly so AF_INET binding never fails in
# getaddrinfo on IPv6 spellings such as "::1".
_BIND_LOOPBACK_NAMES = frozenset({"localhost", "::1", "[::1]", "::ffff:127.0.0.1"})
# The ROM version reported on init_info / fac_info / misystem/status. Grammar
# and default are lib/miio_info.py's _FW_VER_RE and DEFAULT_FW_VER, character
# for character: it is the same fact about this box, read from the environment
# on the other protocol, and it is echoed to the App either way.
DEFAULT_ROMVERSION = "1.1.96"
# Matched with fullmatch() for the reason spelled out at _FW_VER_RE, which is
# this pattern: `$` also matches just before a trailing newline, so `.match()`
# reported a ROM version of "1.1.96\n" into init_info, fac_info and
# misystem/status, two of which need no stok.
_ROMVERSION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+\-]{0,31}$")
# The OT ports reported on miio_ot / misystem/status. Same two ports, same
# spelling and the same last resort as ot/mock_ot.py DEFAULT_PORTS: this is
# what that sidecar binds when hub.yaml names nothing usable, so it is what
# this shim has to report then. docker-compose.yml no longer spells them —
# MOCK_OT_PORTS is blank there so hub.yaml local.ot_ports is what ot_host
# binds, which is the key this route reports.
DEFAULT_OT_PORTS = "54322,54323"


def _port(raw: object, source: str) -> int:
    """A TCP port for the listener, or DEFAULT_PORT plus a line saying why.

    `int(os.environ.get("LUCI_PORT") or get("local.luci_port", "18088"))` was
    three failures in one expression, all of them at import time:

      * LUCI_PORT=abc, or a typo in hub.yaml's local.luci_port, raised
        ValueError before the server object existed. Under compose that is a
        container crash-looping on a traceback, with no line naming the value
        that caused it;
      * a port outside 0-65535 reached socket.bind(), which raises
        OverflowError — not an OSError, so the bind handler below was never
        going to catch it either;
      * int() also accepts a leading "+", PEP 515 underscores and non-ascii
        decimal digits, so "+18088", "1_8088" and "１８０８８" each bound
        18088 silently. That is a port nobody wrote in hub.yaml, and the same
        fold scripts/status.sh and scripts/peers.py refuse by name.

    Falling back rather than exiting matches the three shell entrypoints that
    surface this port: scripts/luci-shim.sh, scripts/identity-panel.sh and
    scripts/status.sh all reduce a malformed local.luci_port to 18088. They are
    what prints the URL an operator then opens, so the listener has to be where
    they say it is — a crash-looping shim was the one outcome that guaranteed
    it was not.

    0 stays legal here: it means "let the kernel pick", which is how the shim
    is started under test, and server_address reports the port it actually
    got. It is legal for LUCI_PORT only — see _hub_yaml_port(), which is the
    reader hub.yaml goes through.

    Same grammar as scripts/peers.py _port(), scripts/status.sh,
    ot/mock_ot.py _parse_ports(), lan/miio_lan.py _port() and
    mesh/meshctl.py _numeric_port(): ascii decimal digits, at most five of
    them, in range.

    The length bound is the third failure again, not tidiness. isdigit()
    bounds the alphabet and says nothing about how many characters there are,
    and python refuses to convert a digit string longer than
    sys.int_info.str_digits_check_threshold: `LUCI_PORT=$(printf '9%.0s'
    $(seq 5000))` raised ValueError on the int() below — at import time,
    inside the guard written to keep exactly that off this line. A port is
    five digits, so the run is refused before int() ever sees it.
    """
    text = str(raw if raw is not None else "").strip()
    if not (text.isascii() and text.isdigit()) or len(text) > MAX_PORT_DIGITS:
        # Bounded before it is printed: the values this branch exists for are
        # the long ones, and 5000 characters of hub.yaml must not become 5000
        # characters of container log.
        shown = ascii(text[:64]) + ("..." if len(text) > 64 else "")
        _startup_warn(f"{source} is not a port number: {shown}; using {DEFAULT_PORT}")
        return DEFAULT_PORT
    value = int(text)
    if not 0 <= value <= 65535:
        _startup_warn(
            f"{source} is out of range 0-65535: {value}; using {DEFAULT_PORT}"
        )
        return DEFAULT_PORT
    return value


def _hub_yaml_port(raw: object) -> int:
    """local.luci_port, where 0 is not "let the kernel pick".

    LUCI_PORT and local.luci_port name the same socket, but they are not the
    same kind of value. LUCI_PORT is this process's own argument — the test
    harness and lib/test_luci_shim.py set it to 0 precisely so nothing races
    for a fixed port — and whoever set it reads server_address afterwards.
    local.luci_port is the checked-in file four other readers resolve
    *without* this process: miio_discover._luci_ports() probes it,
    scripts/luci-shim.sh and scripts/identity-panel.sh print a URL on it and
    scripts/status.sh both prints and probes it. None of them can be told
    which port the kernel picked.

    So `luci_port: 0` was the one value where the sentence _port() is written
    around — "the listener has to be where they say it is" — came out false.
    xh_port refuses 0 (its range is 1-65535, and scripts/lib.sh states in as
    many words that it and this reader "accept and reject the same strings"),
    so all four of those readers fell back to 18088 and said so, while this
    module bound an ephemeral port and served /identity there. The operator
    was told to open a port nothing held, and the discovery probe knocked on
    it too.

    ot/mock_ot.py _parse_ports() and lan/miio_lan.py _port() already refuse 0
    out of hub.yaml for the same reason: a port in that file is a port some
    other reader has to be able to name. This is the last binder that did not.
    """
    value = _port(raw, "hub.yaml local.luci_port")
    if value == 0:
        _startup_warn(
            "hub.yaml local.luci_port is 0, which is an ephemeral port no "
            f"other reader of that key can name; using {DEFAULT_PORT}"
        )
        return DEFAULT_PORT
    return value


def _bind_host(raw: object, source: str) -> str:
    """The address to listen on, or DEFAULT_BIND plus a line saying why.

    `os.environ.get("LUCI_BIND", "127.0.0.1")` was the port's three failures
    over again on the other half of the same socket, and this half is the one
    that decides who can reach the identity panel:

      * an empty value is not the default, it is the wildcard.
        socket.bind(("", 18088)) is INADDR_ANY, so `LUCI_BIND= xh luci start`,
        or the far more ordinary `LUCI_BIND="$SOME_UNSET_VAR"`, put /identity
        — which writes identity/current — and the login route on every
        interface of this box, with the whole of hub.yaml lan_plane.* still
        false and nothing said about it beyond a startup line that reads
        "bound to :18088". docker-compose.yml spells the same variable
        `${LUCI_BIND:-127.0.0.1}`, and `:-` falls back for an empty value as
        well as an unset one, so compose and this module disagreed about what
        a blank LUCI_BIND means — in the direction that opens the LAN;
      * "0", "127.1" and "0x7f.1" are addresses to inet_aton() and to nothing
        else. The first is 0.0.0.0, i.e. the wildcard again out of a value
        that does not look like one; the other two are the loopback the
        operator meant, arriving through a spelling bind_is_loopback() (and
        so the LAN warning at startup) does not recognise. One spelling per
        address is the rule xh_ipv4, miio_lan._bindable and mock_ot's
        _dotted_quad already keep for exactly this reason;
      * "127.0.0.1 " — a trailing space out of an env file, a CI variable or
        a `read` — is a gaierror, which is an OSError, which main() reports
        as a failed bind: under compose, a container crash-looping over one
        character. The same stray space in LUCI_PASSWORD and in XH_OFFLINE
        was worth stripping here too.

    Falling back rather than exiting is _port()'s policy, and for the same
    reason: scripts/luci-shim.sh, scripts/identity-panel.sh and
    scripts/status.sh all print a loopback URL for this shim, so a shim that
    comes up on loopback is the outcome that agrees with them. It is also the
    fail-closed direction — every value refused here is refused *towards*
    127.0.0.1, never away from it.

    0.0.0.0 stays legal: docker-compose.yml documents it as the opt-in for
    the LAN App, and it is the one wildcard somebody typed on purpose. A
    name other than the loopback ones does not: an address that names which
    NIC serves the identity panel must be an address, not a DNS lookup — the
    same line scripts/lib.sh xh_ipv4 draws for local.host.
    """
    text = str(raw if raw is not None else "").strip()
    if not text:
        _startup_warn(
            f"{source} is set but blank; using {DEFAULT_BIND} — an empty bind "
            f"address is every interface, not the default"
        )
        return DEFAULT_BIND
    if text.lower() in _BIND_LOOPBACK_NAMES:
        return DEFAULT_BIND
    # Bounded before it is printed, for the reason _port() gives: the value is
    # hand-edited and this line goes to the container log.
    shown = ascii(text[:64]) + ("..." if len(text) > 64 else "")
    try:
        addr = ipaddress.IPv4Address(text)
    except ValueError:  # AddressValueError is a subclass
        _startup_warn(
            f"{source} is not a canonical IPv4 address: {shown}; "
            f"using {DEFAULT_BIND}"
        )
        return DEFAULT_BIND
    if addr.packed[0] >= 224 or (addr.packed[0] == 0 and str(addr) != _WILDCARD_BIND):
        # Multicast, reserved and 255.255.255.255: not an address this box
        # holds, so bind() would fail and the shim would not come up at all.
        #
        # And the rest of 0.0.0.0/8 with them, which this check read as unicast.
        # 0.0.0.0 is the wildcard the docstring above keeps legal; 0.0.0.1 is
        # "this network", which no interface holds, so bind() answers it with
        # EADDRNOTAVAIL just like 224.0.0.1 — the failure this branch exists to
        # prevent, out of a value one keystroke from the documented opt-in.
        # Under compose that is a container crash-looping on one character,
        # which is what _bind_host() was written to stop happening for a
        # trailing space.
        _startup_warn(
            f"{source} {addr} is not a unicast address on this box; "
            f"using {DEFAULT_BIND}"
        )
        return DEFAULT_BIND
    text_addr = str(addr)
    if is_production_host(text_addr):
        # 192.168.1.202 is the live CAP. Binding the identity panel there
        # would contest 主 (and is EADDRNOTAVAIL on this box).
        _startup_warn(
            f"{source} {addr} is the production CAP; using {DEFAULT_BIND}"
        )
        return DEFAULT_BIND
    return text_addr


def _romversion(raw: object, source: str) -> str:
    """The ROM version to report, or DEFAULT_ROMVERSION plus a line saying why.

    `os.environ.get("LUCI_ROMVERSION", "1.1.96")` had neither of the two
    checks its twin next door has. lib/miio_info.firmware_ver() reads
    MIIO_FW_VER — the same fact about this box, on the miio side — through
    _FW_VER_RE and falls back to the same 1.1.96; this reader took whatever
    was in the environment and echoed it into init_info, fac_info and
    misystem/status, two of which need no stok.

    So `LUCI_ROMVERSION=` reported this router's ROM version as the empty
    string: the third of the three values this module reads at import where a
    set-but-blank value was read as the default rather than as itself, after
    the blank LUCI_BIND that bound every interface and the blank
    XIAOMIHUB_LIB that put the cwd on sys.path. Same shape, same fallback and
    the same bounded startup line as _port() and _bind_host(): refuse towards
    the documented default and say which value was refused.
    """
    text = str(raw if raw is not None else "").strip()
    if _ROMVERSION_RE.fullmatch(text):
        return text
    shown = ascii(text[:64]) + ("..." if len(text) > 64 else "")
    _startup_warn(
        f"{source} is not a version string: {shown}; using {DEFAULT_ROMVERSION}"
    )
    return DEFAULT_ROMVERSION


_env_bind = os.environ.get("LUCI_BIND")
BIND = DEFAULT_BIND if _env_bind is None else _bind_host(_env_bind, "LUCI_BIND")
_env_port = os.environ.get("LUCI_PORT")
if str(_env_port or "").strip():
    PORT = _port(_env_port, "LUCI_PORT")
else:
    PORT = _hub_yaml_port(get("local.luci_port", str(DEFAULT_PORT)))
PLATFORM = Path(_env_dir("PLATFORM_CONF") or ROOT / "platform.conf")

# Public constant, identical on every Xiaomi router. Not a credential.
XQ_KEY = "a2ffa5c9be07488bbb04a3a47d3c5f6a"
_env_rom = os.environ.get("LUCI_ROMVERSION")
ROMVERSION = (
    DEFAULT_ROMVERSION if _env_rom is None
    else _romversion(_env_rom, "LUCI_ROMVERSION")
)
STOK_TTL = 7200
# Bound the session store: repeated logins must not grow memory forever.
MAX_STOKS = 128
# Identity payloads are tiny; anything bigger is abuse, not a request.
MAX_BODY_BYTES = 64 * 1024
# 64 KiB is five digits. Twelve leaves room for a client that pads, and
# keeps the value well clear of the digit-run length int() refuses to
# convert — see _content_length().
MAX_LENGTH_DIGITS = 12
# The identity form posts nine fields. parse_qs builds one list per field
# name, so without a ceiling a body of MAX_BODY_BYTES ampersands is 64k
# empty lists built on an unauthenticated route.
MAX_FORM_FIELDS = 128
# One access-log line. The arguments are the peer's request line, and
# BaseHTTPRequestHandler accepts 64 KiB of that: the rate limiter caps how
# many lines a peer can buy, this caps how large one of them is.
MAX_LOG_LINE = 512
# Ceiling on concurrent connections. Handler.timeout lets each idle socket
# wait up to 30s, so capping accepts prevents connection floods from allocating
# unbounded threads. LOOPBACK_RESERVED slots stay reserved for 127.0.0.1 so a
# LAN flood (when LUCI_BIND is non-loopback) cannot lock out local access.
MAX_CONNECTIONS = 64
LOOPBACK_RESERVED = 8
# Wall clock one connection may spend being read — request line, headers and
# body together. Handler.timeout is the per-operation ceiling socketserver
# arms on the socket, and that is all it is: every recv a request costs gets
# the full 30s again, so a peer sending a byte at a time held a thread for 30s
# per byte. See _RequestReader, which spends this once for the whole request.
REQUEST_READ_BUDGET = 30.0
# Wall clock one reply may spend being written — the header block and the body
# together. The same per-operation reading of Handler.timeout on the other half
# of the socket: sendall() takes the timeout per call, and a reply is two of
# them, so a peer that stops reading collected 30s for the headers and 30s more
# for the body on top of whatever the read budget had already spent. See
# _ReplyWriter, which spends this once per reply.
REPLY_WRITE_BUDGET = 30.0
# Longest server_close() waits for requests already in flight before the
# process lets go of them. See BoundedHTTPServer.drain(). Well inside the stop
# grace this service gets: docker-compose.yml names no stop_grace_period for
# luci_shim, so it is docker's default 10s between SIGTERM and SIGKILL, and a
# shutdown that overran it would be the abrupt one this is here to avoid.
DRAIN_GRACE = 3.0
# Ceiling on any grace, whatever a caller asks drain() for. Past the
# supervisor's own stop grace — the 10s above — waiting buys nothing: SIGKILL
# arrives on that schedule whether or not the drain is still hoping. See
# _grace_seconds().
MAX_DRAIN_GRACE = 10.0

# The production identity this shim names, read through identity_store rather
# than out of hub.yaml directly. These two values are not configuration this
# module acts on — they are reported, on api/xqsystem/miio_ot and /api/state,
# and the identity panel prints the DID as the one this box refuses by
# default. So they have to be the same two strings the refusal is made of.
#
# `get(dotted, default)` is not, because hubconf.get() returns the caller
# default only when the *key is absent*. `production.did:` or
# `production.host:` written with no value came back as the empty string, and
# empty is not "the documented default": it is "there is no production
# identity". Every reader that acts on these keys closes that gap already —
# identity_store._hub_get ("an unset value here would disable
# refuse_if_production"), scripts/up.sh refuse_target() for the role-policy
# the router init reads, and load_policy() in scripts/gw_runlevel.local ("a
# key present but empty is a policy that forgot to name the production DID,
# not a policy that permits it") — so one blank line in hub.yaml had this
# shim tell the App and the panel that there is no production DID or host
# while IdentityStore went on refusing 100000001 and 192.168.1.202, and
# _has_cap_ip_row() below went on looking for the CAP at the address it had
# just reported as empty.
PROD_DID = production_did()
PROD_HOST = production_host()

_TRUE = frozenset({"1", "true", "yes", "on"})

# Offline switches the request path honours: the repo-wide XH_OFFLINE, a
# shim-scoped one, and every switch the two helpers that can reach the LAN
# read. A device_list / mesh_view pinned offline has no live data to give,
# so asking it for some is only a way to spend the timeout.
OFFLINE_ENV_VARS = tuple(
    dict.fromkeys(
        ("XH_OFFLINE", "XH_LUCI_OFFLINE")
        + tuple(_DEVICE_LIST_OFFLINE_ENV)
        + tuple(_MESH_VIEW_OFFLINE_ENV)
    )
)


def _env_flag(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in _TRUE


def offline_mode(explicit: bool | None = None) -> bool:
    """True when this shim must not fetch anything live off the LAN.

    Read per request, not at import, so a supervisor can restart the
    sidecar into offline mode without the module cache lying about it.
    XH_LUCI_OFFLINE=1 pins the shim alone; the others are shared with
    device_list / mesh_view and are checked here as well so their floor
    holds one call earlier — we skip the fetch instead of making a helper
    refuse it. Like those modules they are a floor: `explicit=False`
    cannot re-enable a fetch while one of them is set.
    """
    if any(_env_flag(name) for name in OFFLINE_ENV_VARS):
        return True
    return bool(explicit)


# Session tokens; guarded by _stok_lock (handlers run on ThreadingHTTPServer).
# The stamp is time.monotonic(), like every other window in this file, and not
# the wall clock -- see new_stok().
_stok: dict[str, float] = {}
_stok_lock = threading.Lock()

# First-request initialization (profile/password files) must not race.
_init_lock = threading.Lock()

# platform.conf / luci_profile.json, cached against their stat(). Both are
# read on the *unauthenticated* init_info route, so without a cache a peer
# that can reach the shim decides how often it opens, reads and parses two
# files — and profile() does it while holding _init_lock, which serializes
# every other request behind the slowest disk read. hub.yaml already had
# this treatment in lib/hubconf.py; these were the two that did not.
# st_ino is part of the key because both files are replaced by rename, so a
# new inode is the reliable signal even inside one mtime tick.
_platform_lock = threading.Lock()
_platform_key: tuple | None = None
_platform_val: dict[str, str] = {}
_profile_key: tuple | None = None
_profile_val: dict = {}
# A profile minted while identity/current could not be written. Kept so this
# box answers with one routerId/SN for the life of the process instead of a
# fresh pair per request; see profile(). Same shape and the same reason as
# _password_unsaved below.
_profile_unsaved: dict = {}
# inventory.json gets the same treatment for the same reason: it is read and
# parsed on the devicelist route, which the app polls, and it was read whole
# with no size limit at all. mesh_view already refuses one over 1 MiB; the
# shim read the same file in the same request and did not.
_inventory_lock = threading.Lock()
_inventory_key: tuple | None = None
_inventory_val: dict | None = None
# platform.conf is a few dozen `key=value` lines.
MAX_PLATFORM_BYTES = 256 * 1024
# Matches mesh_view._INVENTORY_MAX_BYTES: the same file, the same request.
MAX_INVENTORY_BYTES = 1 << 20
# luci_password holds one line: LUCI_PASSWORD, else the file, else
# hub.yaml identity.default_admin_password / FACTORY_ADMIN_PASSWORD.
# Cached against its stat() for the reason the four above are: it is
# read on api/xqsystem/login, which needs no stok, and it was read while
# holding _init_lock — the lock profile() takes — so every failed guess
# opened a file and serialized every other request in flight behind that
# read. The value never leaves this module and never reaches a log line.
MAX_PASSWORD_BYTES = 4096
_password_lock = threading.Lock()
_password_key: tuple | None = None
_password_val: str = ""
# A password resolved while identity/current could not be written. Kept so
# the shim answers with one stable credential for the life of the process
# instead of a different one per login attempt; see password().
_password_unsaved: str = ""


def _stat_key(path: Path) -> tuple | None:
    try:
        st = path.stat()
    except OSError:
        return None
    return (st.st_mtime_ns, st.st_size, st.st_ino)


def _read_capped(path: Path, cap: int) -> bytes | None:
    """At most `cap` bytes of a regular file, or None. Never raises.

    The bound goes on the read, not on the number stat() handed back before it.
    platform_props() and _inventory_payload() both checked
    `_stat_key(path)[1] <= cap` and then called read_text(), which reads
    whatever is there when it runs -- so what bounded the bytes entering this
    process was a size taken earlier. For a regular file that size is usually
    right, and in two cases it is not: a procfs entry is S_ISREG, reports
    st_size 0 and yields content, and a file rewritten in place can be statted
    short and read long. Neither of these two files is written by this repo --
    docker-compose mounts them off the host -- so whether they are replaced
    atomically is not this module's choice, and both are read on routes that
    need no stok: platform.conf on init_info, fac_info and misystem/status,
    inventory.json on devicelist, which the App polls.

    O_NONBLOCK and the S_ISREG check are the other half of it. _stat_key() does
    not ask what kind of file it stat()ed, so a FIFO left at either name
    stat()s fine, reports st_size 0, passes the cap, and parked the handler
    thread in read_text() until something wrote to it -- one of
    MAX_CONNECTIONS threads gone, with no read deadline anywhere on that path.
    O_NONBLOCK is a no-op on a regular file and stops the open itself from
    waiting for a writer; the fstat is on the descriptor that came back rather
    than on the name, because between a stat and an open the name can come to
    hold something else.

    lib/mesh_view.py _read_inventory() and lib/identity_store.py
    _load_store_json() read their files exactly this way, and
    lib/device_list.py _read_json_file() reads this same inventory.json this
    way. These two were the readers still expressing the bound as the other
    kind.
    """
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
    except (OSError, TypeError, ValueError, UnicodeError):
        return None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None
        chunks: list[bytes] = []
        total = 0
        limit = cap + 1
        while total < limit:
            chunk = os.read(fd, min(65536, limit - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
    except OSError:
        return None
    finally:
        os.close(fd)
    return None if total > cap else b"".join(chunks)


# identity/current, cached against both store files' stat(). Same shape and
# the same reason as lan/miio_lan.py's identity(): STORE.dinfo() takes the
# cross-process flock and parses dinfo.json and secrets.json, and it sits on
# init_info, fac_info, api/state and topo_graph — none of which need a stok.
# So an anonymous peer decided how often this process took a lock that
# `xh mesh sync`, mock_ot and the LAN responder also wait on, and one
# devicelist GET could pay for it several times over.
_ident_lock = threading.Lock()
_ident_key: tuple | None = None
_ident_val: dict = {}

# data/local/mesh_role.json, cached against its stat() for the same reason:
# /api/state and api/misystem/topo_graph both read the mesh role and neither
# needs a stok. See current_mesh_role().
_mesh_role_lock = threading.Lock()
_mesh_role_key: tuple | None = None
_mesh_role_val: dict = {}


def _store_key() -> tuple | None:
    """stat() fingerprint of both store files, or None when unknowable.

    None means "do not cache": STORE is a stand-in without paths (tests), so
    the caller reads through exactly as this module did before.
    """
    try:
        paths = (STORE.dinfo_path, STORE.secrets_path)
    except AttributeError:
        return None
    key = []
    for path in paths:
        try:
            st = os.stat(path)
        except OSError:
            key.append(None)  # absent is a state too, and a stable one
        else:
            key.append((st.st_mtime_ns, st.st_size, st.st_ino))
    return tuple(key)


def invalidate_identity() -> None:
    """Drop the cached identity. For writers in this process, and tests."""
    global _ident_key
    with _ident_lock:
        _ident_key = None


def invalidate_password() -> None:
    """Drop the cached admin password. For writers in this process, and tests."""
    global _password_key, _password_val, _password_unsaved
    with _password_lock:
        _password_key = None
        _password_val = ""
        _password_unsaved = ""


def store_dinfo() -> dict:
    """STORE.dinfo(), read at most once per change to the store files.

    Writers go through write_private, which lands by os.replace, so the new
    inode is what tells the next reader to look again. A copy is returned:
    every caller here builds a response dict out of it.

    A store error is not fatal, for the reason lan/miio_lan.py _read_dinfo()
    and lan/mdns_advertise.py _dinfo() already give and this module never
    got: dinfo() takes a cross-process flock, so it raises TimeoutError
    while `xh mesh sync`, mock_ot or the LAN responder holds it, and OSError
    when the lock file itself cannot be opened — identity/current is mounted
    read-only in more than one unit. Every route here reads through this
    call and init_info, fac_info, api/state and topo_graph need no stok, so
    one slow write elsewhere answered an anonymous request with a dropped
    connection and a traceback that does not go through the bounded access
    log. _local_mesh_row() already caught it for the mesh GETs; these were
    the routes that did not.

    The last identity that was read wins over {}: an empty dict is not "the
    store is busy for a moment", it is "this box has no identity", which is
    what init_info would then report as inited: 0 and the panel as an unset
    DID. The store's own errors name only the lock file, never a stored
    value, so the line cannot leak one.
    """
    global _ident_key, _ident_val
    key = _store_key()
    if key is not None:
        with _ident_lock:
            if key == _ident_key:
                return dict(_ident_val)
    try:
        info = STORE.dinfo()
    except Exception as exc:  # noqa: BLE001 - see the docstring
        with _ident_lock:
            last = dict(_ident_val)
        access_log(f"identity read failed ({exc}); "
                   f"answering from the last identity that was readable")
        return last
    if not isinstance(info, dict):
        return {}
    # Re-stat: if the files moved while we were reading, the fingerprint we
    # started with does not describe what we read, so cache nothing.
    if key is not None and _store_key() == key:
        with _ident_lock:
            _ident_key, _ident_val = key, dict(info)
    return info

# stok values appear in request lines (";stok=<t>" or "%3Bstok=<t>"): never
# let them reach the log. Control chars are stripped against log injection.
#
# \x00-\x1f\x7f was not the whole set. Python — and most log readers after
# it — ends a line at \x85, \u2028 and \u2029 as well, and the request line
# reaches log_message() as latin-1, so a raw 0x85 byte in it arrived here as
# U+0085 and came out the other side as a second line indistinguishable from
# one of ours. No stok, no valid request, no percent-encoding needed. The C1
# block goes with it: nothing legitimate on this path is in \x80-\x9f, and
# leaving the rest of it in would only invite the next reader that treats
# one of them as a break.
_LOG_STOK_RE = re.compile(
    r"(?i)(?:;|%3b)(?:s|%73)(?:t|%74)(?:o|%6f)(?:k|%6b)(?:=|%3d)[^\s/&\"]+"
)
_LOG_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")


def redact_log(msg: str) -> str:
    msg = _LOG_STOK_RE.sub(";stok=<redacted>", msg)
    return _LOG_CTRL_RE.sub("?", msg)


def log(msg: str) -> None:
    # Through loglimit.emit(), for both of the things this write can do to a
    # process whose stream it does not own: every handler thread this server
    # runs is a daemon, and one of them inside this write when the interpreter
    # finalises is a SIGABRT rather than an exit status -- while a sink whose
    # reader has gone away is a BrokenPipeError out of a log line, which used
    # to end this shim at exit 120, from startup or from a handler, with the
    # App handshake it serves going with it. sys.stderr is passed so a failed
    # write can take it out of the interpreter's final flush.
    # See loglimit.emit().
    def _write() -> None:
        sys.stderr.write(f"[luci-shim] {redact_log(msg)}\n")
        sys.stderr.flush()

    emit(_write, sys.stderr)


# The access log: one line per request, and the requests are somebody
# else's to make. Bounded so a peer cannot decide how big this container's
# log gets, while the first lines of each window — what an operator
# actually reads — still go through, and what was dropped is counted.
# Startup, shutdown and gate messages keep the plain log(): they are ours,
# and losing one to a flood would be worse.
access_log = RateLimitedLog(log)

# Anything that reached socketserver's error handler. Its own budget rather
# than access_log's, in both directions: a peer hanging up mid-request is
# routine and must not crowd out the line that reports a real defect, and a
# real defect on a hot route must not be lost behind a flood of hangups.
# Small, because each line already carries where it happened.
crash_log = RateLimitedLog(log, burst=5)

# Failed logins. api/xqsystem/login needs no stok, so this line is one an
# anonymous peer schedules, and it was the last one on that route still
# going to the unbounded log(): LoginThrottle caps a single attempt's sleep
# at MAX_DELAY, and MAX_CONNECTIONS of them in parallel is a steady several
# lines a second for as long as the peer keeps guessing.
#
# Its own budget rather than access_log's, the way lan/miio_lan.py gives the
# production-identity refusal one: a brute force is what an operator most
# needs to see, and sharing a window with the request log means the flood
# doing the guessing is also what hides it. Small, and the limiter's own
# "N further log lines suppressed" is the more useful number anyway — it is
# the size of the attack rather than one line per guess.
login_log = RateLimitedLog(log, burst=5)


def platform_props() -> dict:
    """`ro.*` properties from platform.conf, reparsed only when it changes.

    Lines are split on real terminators only, the same as lib/hubconf.py
    _parse() and for the same reason: `str.splitlines()` also splits on \\v,
    \\f, \\x1c-\\x1e, \\x85, \\u2028 and \\u2029, none of which ends a line in
    this file. One of them in a value truncated that value and injected the
    remainder as a second property. Flat `key=value` with no sections, so there
    was no header for a value to synthesize the way there is in hub.yaml, but
    it is the same misreading of the same class of file.
    """
    global _platform_key, _platform_val
    key = _stat_key(PLATFORM)
    with _platform_lock:
        if key is not None and key == _platform_key:
            return dict(_platform_val)
        props: dict[str, str] = {}
        if key is not None and key[1] <= MAX_PLATFORM_BYTES:
            # The stat above only skips opening a file already known to be too
            # big; _read_capped() is what bounds the bytes. See it.
            blob = _read_capped(PLATFORM, MAX_PLATFORM_BYTES)
            text = "" if blob is None else blob.decode("utf-8", "replace")
            for entry in _LINE_RE.split(text):
                line = entry.split("#", 1)[0].strip()
                if "=" in line:
                    name, _, val = line.partition("=")
                    props[name.strip()] = val.strip()
        _platform_key, _platform_val = key, props
        return dict(props)


def profile() -> dict:
    """Stable fake SN / routerId / UUID for this sidecar. Never 202's.

    Locked so two concurrent first requests do not each mint (and hand out)
    a different routerId/SN before one write wins. Cached against the file's
    stat() so the steady state — every request after the first — is a stat()
    rather than a read, a JSON parse and a turn through _init_lock.

    "Stable" had one gap, and it is the state the OSError branch below exists
    for: identity/current is mounted read-only in more than one unit, so the
    write of a freshly minted profile is refused, and the refusal returned
    early without caching anything. The next request read the same empty file,
    minted a *second* uuid4 and a second `50422/LOCAL...`, and was refused
    again. init_info needs no stok and the App polls it, so this box reported
    a different routerId and a different SN on every request — from the two
    fields the App uses to tell one router from another — while
    misystem/status reported the same SN churning underneath it. Each of those
    requests also spent a mkstemp/fsync cycle on a directory that had already
    said no, which is the work password() refuses to repeat for exactly this
    reason.

    So a refused write pins what it could not store: _profile_unsaved is this
    process's answer from then on, the way _password_unsaved is for the
    credential minted beside it. A restart is what tries the write again — and
    a profile that appears on disk in the meantime (another process, a
    remounted store) still wins, because the file is read first.

    Only a write that *raised* pins. A write that returned and then left
    nothing to stat() keeps the older policy of minting again next time (see
    the end of this function): there the store said yes, so what went wrong is
    unknown and may not still be true, while an OSError is the store saying no
    to this process about this directory.
    """
    global _profile_key, _profile_val, _profile_unsaved
    key = _stat_key(PROFILE_PATH)
    if key is not None and key == _profile_key and _profile_val:
        return dict(_profile_val)
    if key is None and _profile_unsaved:
        # The store refused the write once and the file is still not there:
        # no read, no lock and no second write attempt.
        return dict(_profile_unsaved)
    with _init_lock:
        # Re-read the key inside the lock: another thread may have minted
        # (and so replaced) the file between the stat above and here.
        key = _stat_key(PROFILE_PATH)
        if key is not None and key == _profile_key and _profile_val:
            return dict(_profile_val)
        data = read_json(PROFILE_PATH)
        if _profile_unsaved and not all(
                data.get(field) for field in ("routerId", "id", "routername")):
            # A file that is there but does not carry a whole profile — empty,
            # truncated, hand-edited — is the same case as no file at all: it
            # would have us mint again over a write that has already been
            # refused.
            return dict(_profile_unsaved)
        changed = False
        if not data.get("routerId"):
            data["routerId"] = str(uuid.uuid4())
            changed = True
        if not data.get("id"):
            data["id"] = f"50422/LOCAL{secrets.token_hex(3).upper()}"
            changed = True
        if not data.get("routername"):
            data["routername"] = "XiaomiHub_Local"
            changed = True
        if changed:
            try:
                write_json(PROFILE_PATH, data)
            except OSError as exc:
                # Non-writable identity/current falls back to pinning the
                # in-memory profile for the lifetime of this process (matching
                # _local_mesh_row()) rather than dropping the response or
                # logging a traceback.
                _profile_unsaved = dict(data)
                access_log(f"cannot write {PROFILE_PATH.name} ({exc}); "
                           f"serving a profile that exists only in memory — "
                           f"one routerId/SN for the life of this process")
                return dict(data)
            key = _stat_key(PROFILE_PATH)
        # No key means the write returned and left nothing to stat(); mint
        # again next time rather than serve a profile that is not on disk.
        # Distinct from the refusal above, which is the store saying no.
        _profile_key, _profile_val = key, (dict(data) if key is not None else {})
        return dict(data)


def _default_admin_password() -> str:
    """hub.yaml identity.default_admin_password, or FACTORY_ADMIN_PASSWORD.

    Used only when LUCI_PASSWORD is unset and luci_password is missing.
    The value is never logged.
    """
    raw = get("identity.default_admin_password", "")
    pw = str(raw or "").strip()
    if len(pw) > MAX_PASSWORD_BYTES:
        pw = pw[:MAX_PASSWORD_BYTES]
    return pw or FACTORY_ADMIN_PASSWORD


def _has_luci_password() -> bool:
    """True when identity/current/luci_password is a file. Not the value."""
    try:
        return PASSWORD_PATH.is_file()
    except OSError:
        return False


def _incoming_luci_password(body: dict) -> str:
    """Non-empty luci_password from a write body, or "" to keep the file.

    Empty / omitted is not a wipe. Refusals name only the field — never the
    value — because this is the admin password.
    """
    if not isinstance(body, dict) or "luci_password" not in body:
        return ""
    value = body.get("luci_password")
    if value is None:
        return ""
    if not isinstance(value, str):
        raise ValueError("invalid luci_password: expected a string")
    text = value.strip()
    if not text:
        return ""
    if _LOG_CTRL_RE.search(text):
        raise ValueError("invalid luci_password: control characters not allowed")
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        raise ValueError("invalid luci_password: not encodable as utf-8") from None
    if len(text) > MAX_PASSWORD_BYTES:
        raise ValueError("invalid luci_password: too long")
    return text


def password() -> str:
    """The admin password, read at most once per change to the file.

    api/xqsystem/login needs no stok, so the read on it is one an anonymous
    peer schedules. It opened identity/current/luci_password on every
    attempt — and did it while holding _init_lock, which profile() also
    takes, so a login flood serialized init_info, topo_graph and
    misystem/status behind a disk read as well. Same stat() fingerprint,
    same reason, as hub.yaml, platform.conf, luci_profile.json,
    inventory.json and the identity store; this was the last file on an
    unauthenticated route without it. An operator who rotates the file gets
    a new inode, so the next attempt reads it.

    Resolution: env LUCI_PASSWORD (strip) wins; else the file's first
    non-empty line (capped); else hub.yaml identity.default_admin_password
    (strip, same cap); else FACTORY_ADMIN_PASSWORD. A missing file is
    filled with the resolved default so the operator can find it on disk.
    Nothing here logs the value, and it is never returned into a response:
    _login() compares against it with hmac.compare_digest and reports only
    the throttle delay.
    """
    global _password_key, _password_val, _password_unsaved
    pw = os.environ.get("LUCI_PASSWORD", "").strip()
    if pw:
        return pw
    key = _stat_key(PASSWORD_PATH)
    with _password_lock:
        if key is not None and key == _password_key and _password_val:
            return _password_val
        if key is None and _password_unsaved:
            # The store refused the write once and the file is still not
            # there. Retrying per login attempt would let an anonymous peer
            # schedule a mkstemp/fsync cycle against a directory that has
            # already said no; a restart is what tries again.
            return _password_unsaved
    with _init_lock:
        key = _stat_key(PASSWORD_PATH)
        stored = ""
        file_missing = False
        unreadable = False
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        try:
            fd = os.open(PASSWORD_PATH, flags)
        except FileNotFoundError:
            file_missing = True
            fd = -1
        except OSError:
            unreadable = True
            fd = -1
        if fd >= 0:
            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode):
                    unreadable = True
                else:
                    chunks: list[bytes] = []
                    total = 0
                    while total < MAX_PASSWORD_BYTES:
                        chunk = os.read(fd, MAX_PASSWORD_BYTES - total)
                        if not chunk:
                            break
                        chunks.append(chunk)
                        total += len(chunk)
                    text = b"".join(chunks).decode("utf-8", "replace")
                    for line in text.splitlines():
                        s = line.strip()
                        if s:
                            stored = s[:MAX_PASSWORD_BYTES]
                            break
            except OSError:
                unreadable = True
                stored = ""
            finally:
                try:
                    os.close(fd)
                except OSError:
                    pass
        if stored:
            # Re-stat: a file that moved while we read it is not the one the
            # fingerprint describes, so cache nothing rather than pin a
            # password that was never on disk.
            if key is not None and _stat_key(PASSWORD_PATH) == key:
                with _password_lock:
                    _password_key, _password_val = key, stored
            return stored
        with _password_lock:
            # The same value on every retry, so a store that becomes
            # writable later persists the password this process has been
            # accepting.
            pw = _password_unsaved or _default_admin_password()
        if unreadable and not file_missing:
            with _password_lock:
                _password_unsaved = pw
            return pw
        try:
            write_private(PASSWORD_PATH, pw + "\n")
        except OSError as exc:
            # Non-writable identity/current keeps a single ephemeral password in
            # memory for this process rather than dropping login or rolling per
            # request (value stays redacted from logs).
            with _password_lock:
                _password_unsaved = pw
            access_log(f"cannot write {PASSWORD_PATH.name} ({exc}); "
                       f"the default admin password exists only in memory — "
                       f"set LUCI_PASSWORD to pin one")
            return pw
        log("wrote default admin password (identity/current/luci_password)")
        key = _stat_key(PASSWORD_PATH)
        if key is not None:
            with _password_lock:
                _password_key, _password_val = key, pw
        return pw


def _utf8(text: str) -> bytes:
    """`text` as bytes, for any str the request body or the environment holds.

    str.encode() is not total. json.loads() returns a lone surrogate for
    "\\ud800" — legal JSON — and encoding one raises UnicodeEncodeError; so
    does a LUCI_PASSWORD carrying bytes that are not UTF-8, which
    os.environ hands back through surrogateescape. Both landed on
    api/xqsystem/login, which needs no stok, and the handler had sent
    nothing yet: the peer got a dropped connection with no reply and stderr
    got a traceback that does not go through the bounded access log.

    Uses `errors="replace"` because encoding is total here: valid UTF-8 values
    produce identical bytes, while lone surrogates (from JSON `\\ud800` or
    surrogateescape env vars) fail password matching cleanly instead of dropping
    unauthenticated login connections with UnicodeEncodeError.
    """
    return text.encode("utf-8", "replace")


def hash_password(nonce: str, pwd: str, mode: int = 1) -> str:
    algo = hashlib.sha256 if mode == 1 else hashlib.sha1
    inner = algo(_utf8(pwd + XQ_KEY)).hexdigest()
    return algo(_utf8(nonce + inner)).hexdigest()


def new_stok() -> str:
    """A fresh session token, stamped on the monotonic clock.

    STOK_TTL is a duration, so it is measured against time.monotonic() and not
    time.time(). Every other bounded window in this file already does that --
    LoginThrottle, _RequestReader's read budget, _ReplyWriter's, the refusal-log
    cooldown, drain()'s grace -- and this one was the exception. A wall clock
    steps, and all three things the stamp is used for went wrong when it did:

      * The expiry failed open. `now - born` is 5000 smaller after the clock
        walks back 5000s, so the token outlived its TTL by exactly the size of
        the step: measured, a token with a 7200s TTL stayed valid for 12240s of
        real time. That is the direction that matters, because the stok is what
        stands between an unauthenticated peer and every route that needs one.
      * The expiry also failed shut. This is a sidecar to a router; a box with
        no RTC boots near the epoch and the first NTP sync steps the clock
        forward by decades. Every live session died at that instant, with no
        real time elapsed.
      * The eviction picked the wrong victim. `min(_stok, key=...)` is only the
        oldest token if the stamps rise with age, and after a backward step the
        newest token holds the smallest one: with the table full, a token issued
        a second ago was evicted while 127 older ones were kept.

    None of that needs a hostile peer -- ntpd steps rather than slews an offset
    over 128ms, systemd-timesyncd steps on first sync, and a suspended VM's
    clock is corrected on resume. monotonic() cannot step, so the stamp measures
    the elapsed seconds the TTL is written in and the ordering the eviction
    assumes. Nothing persists these stamps or compares them to a wall-clock
    value, so the change is confined to this pair of functions.
    """
    now = time.monotonic()
    tok = secrets.token_hex(16)
    with _stok_lock:
        while _stok:
            old, born = next(iter(_stok.items()))
            if now - born > STOK_TTL:
                _stok.pop(old, None)
            else:
                break
        while len(_stok) >= MAX_STOKS:
            _stok.pop(next(iter(_stok)), None)
        _stok[tok] = now
    return tok


def stok_valid(tok: str) -> bool:
    with _stok_lock:
        born = _stok.get(tok)
        if born is None:
            return False
        if time.monotonic() - born > STOK_TTL:
            _stok.pop(tok, None)
            return False
    return True


_LOOPBACK_HOSTS = ("127.0.0.1", "localhost", "::1", "::ffff:127.0.0.1")


def bind_is_loopback(bind: str | None = None) -> bool:
    return (BIND if bind is None else bind) in _LOOPBACK_HOSTS


class LoginThrottle:
    """Global brake on failed logins, for non-loopback binds.

    The per-request sleep alone does not limit aggregate guess throughput:
    ThreadingHTTPServer sleeps each connection on its own thread, so a
    parallel brute force over the LAN pays 0.5s once per *connection*, not
    per guess overall. Fix: every failure lands in one sliding window
    shared across all sources, plus a per-source counter. Once the free
    budget is spent, non-loopback peers get an exponentially growing sleep
    capped at MAX_DELAY. Loopback peers always get the historical fixed
    BASE_DELAY, so curl / headless clients on this box behave as before.

    A successful login resets only its own source; the shared window ages
    out on its own, so a distributed attack cannot launder the global
    budget through one valid login. All state is bounded (MAX_TRACKED) and
    time/sleep are injectable for offline tests. Sleeps happen outside the
    lock. Nothing here logs passwords, hashes or tokens.
    """

    WINDOW = 60.0        # seconds of failure history that count
    GLOBAL_FREE = 5      # window-wide failures before everyone slows down
    SOURCE_FREE = 3      # per-source failures before that source slows down
    BASE_DELAY = 0.5     # historical fixed sleep; loopback never exceeds it
    MAX_DELAY = 8.0
    MAX_TRACKED = 256    # bound for the window deque and the source map
    _MAX_SHIFT = 16      # keep 2**over in sane float range before min()

    def __init__(self, time_fn=time.monotonic, sleep_fn=time.sleep):
        self._time = time_fn
        self._sleep = sleep_fn
        self._lock = threading.Lock()
        self._window: deque[float] = deque(maxlen=self.MAX_TRACKED)
        # source -> (failure count, last failure timestamp)
        self._per_source: dict[str, tuple[float, float]] = {}

    def _prune(self, now: float) -> None:
        while self._window and now - self._window[0] > self.WINDOW:
            self._window.popleft()

    def fail(self, source: str, loopback_peer: bool = False) -> float:
        """Record a failed login, sleep, and return the delay applied."""
        now = self._time()
        with self._lock:
            self._prune(now)
            self._window.append(now)
            if source not in self._per_source and len(self._per_source) >= self.MAX_TRACKED:
                self._per_source.pop(next(iter(self._per_source)))
            count, last = self._per_source.get(source, (0, now))
            if now - last > self.WINDOW:
                count = 0
            count += 1
            self._per_source[source] = (count, now)
            if loopback_peer:
                delay = self.BASE_DELAY
            else:
                over = max(len(self._window) - self.GLOBAL_FREE,
                           count - self.SOURCE_FREE, 0)
                delay = min(self.MAX_DELAY,
                            self.BASE_DELAY * (2.0 ** min(over, self._MAX_SHIFT)))
        self._sleep(delay)
        return delay

    def ok(self, source: str) -> None:
        """Successful login clears that source's failure count."""
        with self._lock:
            self._per_source.pop(source, None)


LOGIN_THROTTLE = LoginThrottle()


FEATURES = {
    "netmode": {"elink": "0", "net2.5G": "1"},
    "hardware": {"disk": "0", "usb": "0", "usb_deploy": "0"},
    # Live RP03 ReMode answers wifi24/50=1 even on a wired satellite. wifi_ap=0
    # plus these zeros made the App treat 206 as a non-router.
    "wifi": {"wifi24": "1", "wifi50": "1", "wifimerge": "1", "wifiguest": "1",
             "mlo": "1", "iot_dev": "1", "wifi_access_ctl": "1", "aimesh": "1"},
    "apps": {"upnp": "0", "qos": "0", "firewall": "0", "download": "0",
             "timemachine": "0", "local_gw_security": "1"},
    "apmode": {"lanapmode": "0", "wifiapmode": "0"},
    "system": {"i18n": "0", "iptv": "0", "shutdown": "0", "new_update": "0",
               "rtc": "1", "multiwan": "0"},
}

# Official product names (RP03 / RD08) are well under this; longer is not a name.
_DISPLAY_NAME_MAX = 64


def _short_printable_name(value: object) -> str:
    """Identity displayName / routername when it is a short printable string."""
    if not isinstance(value, str):
        return ""
    text = value.strip()
    if not text or len(text) > _DISPLAY_NAME_MAX:
        return ""
    if _LOG_CTRL_RE.search(text):
        return ""
    return text


def _init_display_name(info: dict, prof: dict, props: dict, role: str) -> str:
    """ReMode: identity displayName, else routername, else platform.conf."""
    fallback = props.get("ro.sys.name") or "XiaomiHub local"
    if role != "re":
        return fallback
    return (
        _short_printable_name(info.get("displayName"))
        or _short_printable_name(info.get("routername"))
        or _short_printable_name(prof.get("routername"))
        or fallback
    )


def init_info() -> dict:
    info = store_dinfo()
    prof = profile()
    props = platform_props()
    model = info.get("model") or props.get("ro.sys.model") or "xiaomi.router.rd08"
    hardware = model.rsplit(".", 1)[-1].upper()
    did = info.get("did") or ""
    # Mesh RE is a WHC fact. 米家 中枢 uses this bound bit: forcing 0
    # because mesh_role.json is "re" made a bound DID look unbound (盲).
    role = ""
    try:
        state = current_mesh_role()
        if isinstance(state, dict):
            role = state.get("role") or ""
    except Exception:  # noqa: BLE001 - init_info must still answer
        role = ""
    bound = 1 if info.get("bound") else 0
    # Live RP03 ReMode init_info has no top-level netmode (not whc_re).
    # features.netmode is a capability map; do not invent a role spelling.
    # wifi_ap is 1 on that same RP03, including as a wired satellite. 0 here
    # made the App skip 206 as a mesh router.
    payload = {
        "code": 0,
        "inited": 1 if did else 0,
        "bound": bound,
        "connect": 1 if bound else 0,
        "miioVer": "2",
        "miioDid": did,
        "model": model,
        "hardware": hardware,
        "romversion": ROMVERSION,
        "id": prof["id"],
        "routerId": prof["routerId"],
        "routername": prof["routername"],
        "displayName": _init_display_name(info, prof, props, role),
        "newEncryptMode": 0,
        "isSupportMesh": 1,
        "isRedmi": 0,
        "secAcc": 1,
        "showPrivacy": 0,
        "wifi_ap": 1,
        "child_router": "0",
        "mesh_nodes": [],
        "support160M": 0,
        "maccel": "0",
        "ipv6": 0,
        "vpn_init": 0,
        "imei": "",
        "moduleVersion": "",
        "modules": {"replacement_assistant": "1"},
        "countrycode": "CN",
        "bdregion": "CN",
        "language": "zh_cn",
        "features": FEATURES,
    }
    if role == "re":
        # Live RP03 omits this key; [] reads as a CAP with no satellites.
        payload.pop("mesh_nodes", None)
    return payload


def fac_info() -> dict:
    return {
        "code": 0,
        "init": 1 if store_dinfo().get("did") else 0,
        "facmode": False,
        "telnet": False,
        "ssh": False,
        "uart": False,
        "secboot": False,
        "4kblock": False,
        "rtc": time.strftime("%a %b %d %H:%M:%S %Y") + "  0.000000 seconds",
        "version": ROMVERSION,
        "wl0_ssid": "",
        "wl1_ssid": "",
    }


def newstatus() -> dict:
    """api/misystem/newstatus. App polls this after login for mesh RE counts.

    Live 202 includes 2g/5g `passwd`. This box has no radio and must not
    echo CAP wifi secrets, so those objects have ssid only.
    """
    info = store_dinfo()
    prof = profile()
    role = ""
    try:
        state = current_mesh_role()
        if isinstance(state, dict):
            role = str(state.get("role") or "")
    except Exception:
        role = ""
    radio = {"online_sta_count": 0, "ssidHtmlEncode": 1, "ssid": "Wireless"}
    return {
        "code": 0,
        "cap_count": 0,
        "re_count": 0,
        "count": 0,
        "bsd": "1",
        "hardware": {
            "mac": info.get("mac") or "",
            "platform": (str(info.get("model") or "xiaomi.router.rd08")
                         .rsplit(".", 1)[-1].upper()),
            "version": ROMVERSION,
            "channel": "release",
            "displayName": _init_display_name(info, prof, platform_props(), role),
            "sn": prof["id"],
            "imei": "",
            "hw_version": "",
        },
        "2g": dict(radio),
        "5g": dict(radio),
    }


def wifi_detail_all() -> dict:
    """api/xqnetwork/wifi_detail_all. No radios, no passwords."""
    return {"code": 0, "bsd": 0, "info": []}


def ot_ports() -> str:
    """hub.yaml local.ot_ports as ot_host reads it, or the documented default.

    This string is App-visible: it goes out on miio_ot and inside
    misystem/status as the OT ports this box has, and `xh luci login` prints
    it. It was `get("local.ot_ports", "54322,54323")` — the raw line out of
    hub.yaml, with no grammar at all — while ot/mock_ot.py, the process that
    actually binds those ports, reads the same key through `_parse_ports()`
    and refuses what it cannot use. So the two disagreed about one line:

      * `local.ot_ports: "54322, 70000, ８０, abc"` had ot_host log three
        refusals and listen on 54322 alone, while this route told the App the
        box had four ports, two of which are not ports (`abc`, and the
        fullwidth `８０` that int() folds onto 80);
      * `local.ot_ports:` written with no value reported this router's OT
        ports as the empty string, while ot_host fell back to 54322,54323 and
        bound them. The blank-is-not-the-default reading is the one _port(),
        _bind_host() and _romversion() above each had to be given.

    Same grammar as ot/mock_ot.py `_parse_ports()` — ascii decimal digits, at
    most five, in range, duplicates dropped, order kept — and a deliberate
    local copy of it for the reason that module gives for its own copy of
    `_dotted_quad`: the two run in separate containers and neither imports
    the other. MOCK_OT_PORTS is not consulted here: it is an environment
    value on the ot_host service, and this shim is a different container that
    is handed hub.yaml and not that variable.

    Falling back rather than reporting nothing is _port()'s policy: ot_host
    is up on 54322,54323 in that case, and a field that says otherwise is the
    one answer guaranteed to be wrong. Through access_log because this is a
    request path, so a peer must not decide how big the container's log gets.
    """
    raw = str(get("local.ot_ports", DEFAULT_OT_PORTS) or "")
    ports: list[str] = []
    for token in raw.split(","):
        token = token.strip()
        if not token or not token.isascii() or not token.isdigit():
            continue
        if len(token) > MAX_PORT_DIGITS or not 1 <= int(token) <= 65535:
            continue
        text = str(int(token))
        if text not in ports:
            ports.append(text)
    if ports:
        return ",".join(ports)
    # Bounded before it is printed, for the reason _port() gives: the value is
    # hand-edited and this line goes to the container log.
    shown = ascii(raw.strip()[:64]) + ("..." if len(raw.strip()) > 64 else "")
    access_log(
        f"hub.yaml local.ot_ports names no usable port: {shown}; "
        f"reporting {DEFAULT_OT_PORTS}"
    )
    return DEFAULT_OT_PORTS


def miio_ot_state() -> dict:
    info = store_dinfo()
    return {
        "code": 0,
        "did": info.get("did") or "",
        "mac": info.get("mac") or "",
        "model": info.get("model") or "",
        "vendor": info.get("vendor") or "xiaomi",
        "source_host": info.get("source_host") or "",
        "bound": bool(info.get("bound")),
        "has_key": bool(info.get("has_key")),
        "has_token": bool(info.get("has_token")),
        "ot_ports": ot_ports(),
        "production_did": PROD_DID,
        "production_host": PROD_HOST,
        "note": "local sidecar identity; production identity is refused",
    }


def save_identity(body: dict, *, allow_production: bool = False) -> dict:
    """STORE.save_public plus the cache drop every reader here depends on.

    save_public lands by os.replace, so the stat fingerprint changes on its
    own; this covers the case where it raised part-way — a refused body can
    still have quarantined a corrupt dinfo.json, and the snapshot in memory
    describes neither the old file nor the new one.

    A store that cannot be written raises OSError — a read-only or full
    identity/current, or (as TimeoutError, which is an OSError) another
    process holding the flock. That is not a ValueError, so none of the
    three callers that turn a refused body into a 403 caught it: the
    handler had sent nothing yet, so a write into a busy store answered
    with a dropped connection and a traceback instead of a reason, and the
    identity panel showed a fetch error with nothing in it. Each caller now
    answers it; see _store_error(). The store's own messages name only the
    lock file, never a stored value, so none of them can carry a secret
    into a response.

    allow_production is for tests of the store helper. HTTP handlers must
    not pass True from the request: hub.yaml lan_plane.allow_production_identity
    is the only switch that may write 202's DID.
    """
    # luci_password is not a store key (PUBLIC / SECRET_KEYS stay as they
    # are). Validate before the identity write so a refused password does
    # not leave a half-updated dinfo; write the file only after the store
    # accepts the rest. Empty / omitted keeps identity/current/luci_password.
    pw = _incoming_luci_password(body)
    try:
        out = STORE.save_public(body, allow_production=allow_production)
        if pw:
            write_private(PASSWORD_PATH, pw + "\n")
            invalidate_password()
        return out
    finally:
        invalidate_identity()


def advertise_lan_ip() -> str:
    """Same source as miio advertise_ip(): env, then hub.yaml local.host."""
    return advertise_ip()


def _unset_mesh_role() -> dict:
    return {"role": "alone", "reason": "unset", "cap_detected": False,
            "cap_address": ""}


def invalidate_mesh_role() -> None:
    """Drop the cached mesh role. For writers in this process, and tests."""
    global _mesh_role_key
    with _mesh_role_lock:
        _mesh_role_key = None


def current_mesh_role() -> dict:
    """mesh_role.load(), read at most once per change to the state file.

    The seventh file on this request path to be cached against its own
    stat() rather than a clock, and the reason is the one the module
    docstring gives for the other six: /api/state and topo_graph need no
    stok, so without it an anonymous peer decides how often this process
    opens, reads and parses data/local/mesh_role.json. This was the last
    file on an unauthenticated route here without it.

    The path is part of the key because MESH_ROLE_PATH decides it, and the
    fingerprint of a file that is not there is a state too — an absent
    mesh_role.json is the checked-in default, so it has to be the case that
    caches rather than the one that never does. Writers land the file by
    os.replace (mesh_role.save(), which `xh mesh sync` and mesh_reset() both
    go through), so a new inode is what tells the next reader to look again.
    """
    global _mesh_role_key, _mesh_role_val
    try:
        path = mesh_role.state_path()
        key = (str(path), _stat_key(path))
    except Exception:  # noqa: BLE001 - a reader must answer, see the docstring
        path, key = None, None
    if key is not None:
        with _mesh_role_lock:
            if key == _mesh_role_key:
                return dict(_mesh_role_val)
    try:
        state = mesh_role.load()
    except Exception:  # noqa: BLE001 - see the docstring
        return _unset_mesh_role()
    if not isinstance(state, dict):
        return _unset_mesh_role()
    # Re-stat: a file that moved while we were reading it is not the one the
    # fingerprint describes, so cache nothing rather than pin a role that
    # was never on disk. Same check as store_dinfo() and password().
    if key is not None and (str(path), _stat_key(path)) == key:
        with _mesh_role_lock:
            _mesh_role_key, _mesh_role_val = key, dict(state)
    return state


def mesh_public(st: dict | None = None) -> dict:
    # current_mesh_role() and not mesh_role.load(): this is the reader on
    # /api/state, which needs no stok, and it had neither that call's guard
    # nor its cache while topo_graph — the other unauthenticated route
    # reading the same fact — had both.
    data = st if isinstance(st, dict) else current_mesh_role()
    return {
        "mesh_role": data.get("role") or "alone",
        "mesh_reason": data.get("reason") or "",
        "cap_detected": bool(data.get("cap_detected")),
        "join_gate": bool(mesh_role.join_gate_open()),
    }


def public_state(mesh: dict | None = None) -> dict:
    info = store_dinfo()
    out = {
        "did": info.get("did") or "",
        "model": info.get("model") or "xiaomi.router.rd08",
        "vendor": info.get("vendor") or "xiaomi",
        "mac": info.get("mac") or "",
        "source_host": info.get("source_host") or "",
        "bound": bool(info.get("bound")),
        "has_key": bool(info.get("has_key")),
        "has_token": bool(info.get("has_token")),
        "has_luci_password": _has_luci_password(),
        "production_host": PROD_HOST,
        "production_did": PROD_DID,
    }
    out.update(mesh_public(mesh))
    return out


def mesh_reset() -> dict:
    """Mesh/role only. Does not wipe identity/DID."""
    try:
        st = mesh_role.reset()
    finally:
        # reset() lands by os.replace, so the fingerprint changes on its own;
        # this covers the case where it raised part-way, leaving the snapshot
        # in memory describing neither the old file nor the new one. Same
        # reason save_identity() drops the identity cache in a finally.
        invalidate_mesh_role()
    # Hand the state we just wrote straight through: public_state() would
    # otherwise read mesh_role.json back off disk only to overwrite it.
    return public_state(st)


def _portable_switch_model(model: object) -> bool:
    """True for 可移动 wireless remotes. Wall mesh 通断器 stay out.

    Explicit models, not a `switch` substring: lemesh.switch.* and
    linju.switch.* are fixed wall 通断器 and must not ride this extra
    topo path. linp.sensor_ht.ks1bp is KS1Pro (model_name 领普无线开关KS1Pro);
    other linp.sensor_ht.* rows are not remotes.
    """
    text = str(model or "").strip()
    return (
        text.startswith(("lumi.remote.", "yeelink.remote."))
        or text == "linp.sensor_ht.ks1bp"
    )


def _topo_leaf(row: dict) -> dict:
    """Neighbor as a topo leaf. Not a claimed WHC satellite."""
    ip = str(row.get("ip") or row.get("onip") or "").strip()
    name = str(row.get("name") or row.get("hostname") or "").strip()
    model = str(row.get("model") or "").strip()
    hardware = model.rsplit(".", 1)[-1].upper() if model else str(row.get("hardware") or "")
    return {
        "ip": ip,
        "name": name,
        "hardware": hardware,
        "mode": 0,
        "locale": str(row.get("locale") or ""),
        "did": str(row.get("did") or "").strip(),
        "leafs": [],
    }


def topo_graph() -> dict:
    """api/misystem/topo_graph (no stok).

    CapMode (alone/cap/joining): local sidecar is the root (advertise IP +
    local DID/name). Leafs are mesh_snapshot routers plus inventory 可移动
    remotes — not 202's WHC tree, not wall mesh 通断器.
    ReMode: this box as a satellite (show=0, mode=3), not a CAP root.
    Live RP03/RN01 self-view: graph is this node, no leafs, no did.
    """
    st = current_mesh_role()
    role = str(st.get("role") or "alone")
    if role == "re":
        info = store_dinfo()
        prof = profile()
        model = str(info.get("model") or "xiaomi.router.rd08")
        return {
            "show": 0,
            "graph": {
                "locale": (os.environ.get("XH_MESH_LOCALE") or "default").strip()
                or "default",
                "ssid": "Wireless",
                "name": str(prof.get("routername") or ""),
                "channel": "release",
                "hardware": model.rsplit(".", 1)[-1].upper(),
                "mode": 3,
                "color": 100,
                "ip": advertise_lan_ip(),
            },
            "code": 0,
        }
    info = store_dinfo()
    prof = profile()
    ip = advertise_lan_ip()
    model = str(info.get("model") or "xiaomi.router.rd08")
    hardware = model.rsplit(".", 1)[-1].upper()
    name = str(prof.get("routername") or "")
    did = str(info.get("did") or "")
    leafs: list[dict] = []
    try:
        snap = mesh_snapshot()
        for row in snap.get("rows") or []:
            if isinstance(row, dict):
                leafs.append(_topo_leaf(row))
    except Exception:
        leafs = []
    seen = {str(leaf.get("did") or "").strip() for leaf in leafs}
    seen.discard("")
    try:
        for row in _devices_of(_inventory_payload()):
            if not isinstance(row, dict):
                continue
            remote_model = str(row.get("model") or "").strip()
            if not _portable_switch_model(remote_model):
                continue
            remote_did = str(row.get("did") or row.get("id") or "").strip()
            if not remote_did or remote_did == did or remote_did in seen:
                continue
            leafs.append(_topo_leaf({
                "did": remote_did,
                "name": row.get("name"),
                "model": remote_model,
                "ip": row.get("ip") or row.get("onip") or "",
            }))
            seen.add(remote_did)
    except Exception:
        # Same floor as the mesh_snapshot walk: this route needs no stok,
        # so a corrupt inventory.json must not drop the connection.
        access_log("topo portable remotes failed; serving mesh leafs only")
    return {
        "show": 1,
        "code": 0,
        "graph": {
            "ssid": "",
            "color": 100,
            "ip": ip,
            "locale": "",
            "name": name,
            "channel": "release",
            "hardware": hardware,
            "mode": 0,
            "did": did,
            "leafs": leafs,
        },
    }


def _local_mesh_row() -> dict:
    """This box as a mesh row, whatever state the identity dir is in.

    dinfo / profile / advertise read files (and profile writes one on its
    first call); a read-only or half-written identity dir must not turn a
    mesh GET into a 500.
    """
    try:
        info = store_dinfo()
    except Exception:
        info = {}
    try:
        prof = profile()
    except Exception:
        prof = {}
    try:
        ip = advertise_lan_ip()
    except Exception:
        ip = ""
    return {
        "ip": str(ip or ""),
        "did": str(info.get("did") or ""),
        "mac": str(info.get("mac") or ""),
        "name": str(prof.get("routername") or ""),
        "model": str(info.get("model") or "xiaomi.router.rd08"),
    }


def _dict_rows(value: object) -> list[dict]:
    """The dict rows of a list, dropping everything else.

    mesh_view walks rows with .get(), so a discover result that is a bare
    string (or a list with junk in it) would raise halfway through a
    request. Nothing downstream needs the junk.
    """
    if not isinstance(value, list):
        return []
    return [row for row in value if isinstance(row, dict)]


def mesh_snapshot() -> dict:
    """Local row + neighbour rows. Never raises; offline, never scans.

    live_devices() is the only call here that can put a miio hello on the
    LAN. mesh_view refuses it while its own switches are set, but while
    offline_mode() holds the shim does not ask at all — that is what makes
    the shim-scoped XH_LUCI_OFFLINE=1 mean something, and it keeps the
    request off the 0.6s discover timeout. The view is then inventory-only.
    """
    local = _local_mesh_row()
    inv = ROOT / "inventory.json"
    devices: list[dict] = []
    if not offline_mode():
        try:
            devices = _dict_rows(live_devices(timeout=0.6))
        except Exception:
            devices = []
    try:
        return snapshot(
            devices,
            local_did=local["did"],
            local_ip=local["ip"],
            local_mac=local["mac"],
            local_name=local["name"],
            local_model=local["model"],
            inventory_path=str(inv),
        )
    except Exception:
        # A corrupt inventory.json must degrade to "just this box", not
        # take down every mesh GET with a stack trace and a dead socket.
        # Through the bounded logger: topo_graph reaches here and needs no
        # stok, and the condition holds until the file is fixed, so one
        # line per request was a log an anonymous peer sized.
        access_log("mesh snapshot failed; serving the local row only")
        return {"local": local, "rows": []}


def _devices_of(payload: object) -> list:
    if not isinstance(payload, dict):
        return []
    devices = payload.get("devices")
    return devices if isinstance(devices, list) else []


def _has_cap_ip_row(devices: list) -> bool:
    # No inline `or "192.168.1.202"`: PROD_HOST is already the fallback, so
    # this compare and the reported production_host name one host. The `or`
    # here was the only place in this module that read a blank
    # `production.host:` as the documented default.
    cap = PROD_HOST.strip()
    for row in devices or []:
        if not isinstance(row, dict):
            continue
        ip = str(row.get("ip") or row.get("onip") or "").strip()
        if ip == cap:
            return True
    return False


def _inventory_payload() -> dict | None:
    """inventory.json, parsed once per change and refused when oversized.

    On the devicelist route, which the app polls. It was read whole with no
    size limit and re-parsed per request, while mesh_view — reading the same
    file in the same request — has refused anything over 1 MiB all along.
    """
    global _inventory_key, _inventory_val
    path = ROOT / "inventory.json"
    key = _stat_key(path)
    with _inventory_lock:
        if key == _inventory_key:
            return dict(_inventory_val) if _inventory_val is not None else None
        data: dict | None = None
        if key is not None and key[1] <= MAX_INVENTORY_BYTES:
            # As in platform_props(): the stat only skips an open, the read is
            # what carries the bound. _read_capped() swallows the OSError.
            blob = _read_capped(path, MAX_INVENTORY_BYTES)
            try:
                parsed = None if blob is None else json.loads(
                    blob.decode("utf-8"))
            except (ValueError, UnicodeError, RecursionError):
                parsed = None
            if isinstance(parsed, dict):
                data = parsed
        _inventory_key, _inventory_val = key, data
        return dict(data) if data is not None else None


def _mesh_rows_as_miio(snap: dict) -> list[dict]:
    out: list[dict] = []
    if not isinstance(snap, dict):
        return out
    items = list(snap.get("rows") or [])
    local = snap.get("local")
    if isinstance(local, dict):
        items.append(local)
    for item in items:
        if not isinstance(item, dict):
            continue
        out.append(
            {
                "ip": str(item.get("ip") or item.get("onip") or "").strip(),
                "did": str(item.get("did") or "").strip(),
                "name": str(item.get("name") or "").strip(),
                "model": str(item.get("model") or "").strip(),
                "mac": str(item.get("mac") or "").strip(),
            }
        )
    return out


class RefreshGate:
    """One live device-list refresh at a time, and not on every request.

    The refresh is two HTTP attempts against PROD_HOST, each up to
    device_list's timeout. It runs whenever the stored list has no CAP row
    — which is the steady state on a box with no CAP on the LAN, i.e. the
    checked-in default — and the app polls devicelist. Gating prevents each poll
    from spawning concurrent upstream fetches racing to write the same file.

    Skipping is not a degradation: the caller already has the stored list
    and the inventory-plus-mesh fallback below, both of which answer the
    request. Only the live re-fetch waits for the next window.

    The offline path is not gated: it opens no socket, so there is nothing
    to be thrifty with, and `xh devices refresh` does not come through
    here at all.
    """

    COOLDOWN = 30.0

    def __init__(self, time_fn=time.monotonic):
        self._time = time_fn
        self._lock = threading.Lock()
        # None, not 0.0: `if self._last` was doing two jobs, and 0.0 is a legal
        # reading of the clock this gate is given. time.monotonic() is uptime on
        # Linux, so its zero is the boot, and a refresh that completed there was
        # recorded and then read back as "none has ever run" -- the cooldown
        # skipped for the whole first window, which is the per-request pair of
        # connection attempts to PROD_HOST this class exists to stop. Not
        # reachable with the default clock, where the interpreter cannot start
        # and answer a request inside one tick of zero; reachable at once
        # through the `time_fn` this constructor takes, which is how the
        # cooldown is tested and would be how a caller injected a clock of its
        # own. lib/loglimit.py carries this note on _window_start for the same
        # reason and in the same words.
        self._last: float | None = None
        self._busy = False

    def run(self, fn):
        """(True, fn()) when it ran, (False, None) when this call skipped it."""
        with self._lock:
            if self._busy:
                return False, None
            if (self._last is not None
                    and self._time() - self._last < self.COOLDOWN):
                return False, None
            self._busy = True
        try:
            return True, fn()
        finally:
            with self._lock:
                # Measured from completion, so a refresh that spends the
                # full timeout does not immediately become due again.
                self._last = self._time()
                self._busy = False

    def reset(self) -> None:
        with self._lock:
            self._last = None
            self._busy = False

    def allow(self) -> bool:
        """Cooldown check without running under ``_busy``."""
        with self._lock:
            now = self._time()
            if self._busy or (self._last is not None and now - self._last < self.COOLDOWN):
                return False
            self._last = now
            return True


REFRESH_GATE = RefreshGate()
_BG_DEVICELIST_LOCK = threading.Lock()
_BG_DEVICELIST_RUNNING = False


def _schedule_bg_devicelist_refresh(prev_payload: dict) -> None:
    """Refresh missing CAP IP rows asynchronously when cached device rows already exist."""
    global _BG_DEVICELIST_RUNNING
    with _BG_DEVICELIST_LOCK:
        if _BG_DEVICELIST_RUNNING:
            return
        with REFRESH_GATE._lock:
            now = REFRESH_GATE._time()
            if REFRESH_GATE._busy or (
                REFRESH_GATE._last is not None and (now - REFRESH_GATE._last) < REFRESH_GATE.COOLDOWN
            ):
                return
        _BG_DEVICELIST_RUNNING = True

    refresh_fn = refresh_device_list
    snap_fn = mesh_snapshot
    inv_fn = _inventory_payload
    save_fn = save_device_list
    build_fn = build_device_list

    def _worker() -> None:
        global _BG_DEVICELIST_RUNNING
        try:
            if offline_mode():
                return
            cur = dict(prev_payload)
            try:
                ran, fresh = REFRESH_GATE.run(lambda: refresh_fn(scan=False))
                if ran and isinstance(fresh, dict):
                    cur = fresh
            except Exception:
                pass
            if not _has_cap_ip_row(_devices_of(cur)):
                try:
                    snap = snap_fn()
                    built = build_fn(
                        topo=None,
                        inventory=inv_fn(),
                        miio=_mesh_rows_as_miio(snap),
                    )
                    if not cur or built.get("devices") != cur.get("devices"):
                        save_fn(built)
                except Exception:
                    pass
        finally:
            with _BG_DEVICELIST_LOCK:
                _BG_DEVICELIST_RUNNING = False

    threading.Thread(target=_worker, daemon=True, name="luci-devlist-bg").start()


def lan_devicelist_payload() -> dict:
    """LAN 设备清单 for misystem/devicelist (all merged devices, not only mesh APs).

    Answers with whatever is on disk, one refresh, then the mesh view —
    and never raises, because a corrupt store must not cost the app its
    device list. While offline_mode() holds the refresh is asked for
    offline explicitly (device_list cannot see the shim-scoped switch) and
    the mesh fallback does not scan, so the whole path stays inventory-only
    and socket-free.

    When cached device rows already exist on disk in online mode, returns
    the cached rows immediately and refreshes CAP/mesh enrichment in the
    background behind REFRESH_GATE.
    """
    offline = offline_mode()
    try:
        payload = load_device_list()
    except Exception:
        payload = {}
    devices = _devices_of(payload)
    if devices and not offline and not _has_cap_ip_row(devices):
        _schedule_bg_devicelist_refresh(payload if isinstance(payload, dict) else {})
        try:
            return as_luci_devicelist(devices)
        except Exception:
            access_log("device list could not be rendered; serving an empty list")
            return {"code": 0, "list": []}
    if not devices or not _has_cap_ip_row(devices):
        try:
            if offline:
                if not payload.get("offline") or REFRESH_GATE.allow():
                    fresh = refresh_device_list(scan=False, offline=True)
                else:
                    fresh = None
            else:
                ran, fresh = REFRESH_GATE.run(lambda: refresh_device_list(scan=False))
                if not ran:
                    fresh = None
            if fresh is not None:
                payload = fresh
        except Exception:
            payload = payload if isinstance(payload, dict) else {"devices": []}
        devices = _devices_of(payload)
    if not _has_cap_ip_row(devices):
        # refresh already tried once (topo <=2s). Snapshot uses cached
        # live_devices (timeout 0.6s) + inventory; do not hang the request.
        prev_payload = payload if isinstance(payload, dict) else {}
        try:
            snap = mesh_snapshot()
            payload = build_device_list(
                topo=None,
                inventory=_inventory_payload(),
                miio=_mesh_rows_as_miio(snap),
            )
            if offline and isinstance(payload, dict):
                payload["offline"] = True
            if not prev_payload or payload.get("devices") != prev_payload.get("devices"):
                try:
                    save_device_list(payload)
                except Exception:
                    pass
            devices = _devices_of(payload)
        except Exception:
            pass
    try:
        return as_luci_devicelist(devices)
    except Exception:
        access_log("device list could not be rendered; serving an empty list")
        return {"code": 0, "list": []}


_MESH_DEVICELIST = {
    "api/misystem/devicelist",
    "api/xqnetwork/wifi_connect_devices",
}
_MESH_SCAN = {
    "api/xqnetwork/scan_mesh_node",
    "api/xqnetwork/mesh_node_list",
}


HOME_HTML = (
    "<!DOCTYPE html><html lang=\"zh-cn\"><head>"
    "<meta charset=\"utf-8\"><title>小米路由器</title></head>"
    "<body></body></html>"
)

# GET / and luci web shells (no stok). Tiny page, not 202's UI.
_UI_API = {"", "web", "web/home"}

# [0-9] and not \d: \d is the whole Nd category, so the fullwidth and
# Arabic-Indic spellings passed, and those are exactly the ones int() folds
# onto a number. /api/state and init_info echo the stored string while
# response_dinfo() and lan/miio_lan._did_bytes() int() it, so "１２３" was one
# box with two identities depending on which protocol you asked.
#
# Both matched with fullmatch(), never match(): Python's `$` also matches just
# before a newline that ends the string, so `.match()` accepted "123\n" as a
# did and passed it to identity_store, whose _uci_safe() is the one place in
# the tree where exactly that admitted a newline into a single-quoted uci
# value. validate_identity() strips first, so the two guards were never the
# only thing standing there — but a did is digits and a mac is hex and colons,
# and a charset that names neither \n must not be checked in a way that takes
# one.
_DID_RE = re.compile(r"^[0-9]{1,20}$")
_MAC_RE = re.compile(r"^[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}$")


def _flag(body: dict, key: str) -> bool:
    val = body.get(key)
    if isinstance(val, bool):
        return val
    return str(val or "").strip().lower() in _TRUE


def _shown(value: object) -> str:
    """A refused value, bounded and printable, for one message.

    The request-path twin of the bound _port(), _bind_host(), _romversion()
    and ot_ports() put on a refused hub.yaml or environment value, and here
    it is load-bearing rather than tidiness: this value came out of a POST
    body, so its length is MAX_BODY_BYTES and its alphabet is anything JSON
    or a form can spell.

    ascii() and not repr() for the reason the startup ones use it: the value
    is echoed, and a refusal an operator has to read must be printable and
    free of anything a log or a terminal would act on. A did refused for
    being written in fullwidth digits also reads as what it is that way.
    """
    text = str(value)
    return ascii(text[:64]) + ("..." if len(text) > 64 else "")


def validate_identity(body: dict) -> None:
    """Boundary checks for identity writes. Empty values pass through;
    only non-empty malformed did/mac are rejected.

    The refused value is quoted back bounded. Both messages are a reply —
    the JSON `error`/`msg` on /api/save and miio_ot, and the line the
    identity panel echoes into its page — so quoting the value whole let a
    peer choose the size of the answer to its own request, and on the panel
    route that answer is an HTML document. identity_store's own refusals
    have never named a stored value for the neighbouring reason; a did is
    twenty digits and a mac is seventeen characters, so nothing legitimate
    is lost by showing at most 64.
    """
    did = str(body.get("did") or "").strip()
    if did and not _DID_RE.fullmatch(did):
        raise ValueError(f"invalid did {_shown(did)}: expected decimal digits")
    mac = str(body.get("mac") or "").strip()
    if mac and not _MAC_RE.fullmatch(mac):
        raise ValueError(f"invalid mac {_shown(mac)}: expected aa:bb:cc:dd:ee:ff")


def ble_gateway_state() -> dict:
    """Public BLE + experimental Mesh 2.0 gateway config and sanitized status."""
    try:
        return ble_config.public_payload()
    except Exception:  # noqa: BLE001
        cfg = ble_config.default_config()
        cfg["status"] = {}
        return cfg


def save_ble_gateway(body: dict) -> dict:
    """Validate and persist BLE + Mesh 2.0 runtime config (never touches hub.yaml)."""
    ble_config.save_config(body)
    return ble_config.public_payload()


def ha_bridge_state() -> dict:
    """Public Home Assistant MQTT Discovery bridge config & sanitized status."""
    try:
        return ha_mqtt.public_payload()
    except Exception:  # noqa: BLE001
        cfg = ha_mqtt.default_config()
        cfg.pop("password", None)
        cfg["has_password"] = False
        cfg["status"] = {}
        return cfg


def save_ha_bridge(body: dict) -> dict:
    """Validate and persist Home Assistant MQTT bridge config (0600, never echoes password)."""
    return ha_mqtt.save_config(body)


def unihome_link_state() -> dict:
    """Public UniHome fast-link (link-tcp / Unix socket) config & sanitized status."""
    try:
        return unihome_link.public_payload()
    except Exception:  # noqa: BLE001
        cfg = unihome_link.default_config()
        cfg.pop("key", None)
        cfg["has_key"] = False
        cfg["status"] = {}
        return cfg


def _geek_cached_count() -> int:
    try:
        lan_dir = str(ROOT / "lan")
        if lan_dir not in sys.path:
            sys.path.insert(0, lan_dir)
        import geek_ui as _gu  # noqa: E402

        return _gu.geek_cached_count()
    except Exception:  # noqa: BLE001
        return 0


def _reload_offline_listeners() -> None:
    for mod_name, fn_name in (("ble_gateway", "reload_offline_keys"),):
        try:
            ot_dir = str(ROOT / "ot")
            if ot_dir not in sys.path:
                sys.path.insert(0, ot_dir)
            mod = __import__(mod_name)
            fn = getattr(mod, fn_name, None)
            if callable(fn):
                fn()
        except Exception:  # noqa: BLE001
            pass
    for bridge_fn in (
        lambda: ha_mqtt.bridge().reload_config(),
        lambda: unihome_link.server().reload_config(),
    ):
        try:
            bridge_fn()
        except Exception:  # noqa: BLE001
            pass


def offline_keys_state() -> dict:
    """Public sanitized summary of offline mode, key bundle counts, and Geek cache."""
    try:
        return offline.public_offline_summary(geek_cached_count=_geek_cached_count())
    except Exception:  # noqa: BLE001
        return {
            "code": 0,
            "offline_mode": False,
            "offline_standalone_primary": False,
            "geek_auto_login": False,
            "has_mesh_keys": False,
            "mesh_keys_source": "",
            "ble_key_count": 0,
            "mesh_dev_count": 0,
            "mesh_rule_count": 0,
            "catalog_count": 0,
            "db_present": False,
            "geek_cached_count": 0,
        }


def save_offline_keys(body: dict) -> dict:
    """Save offline flags and optionally import or clear local BLE/Mesh keys."""
    if not isinstance(body, dict):
        raise ValueError("invalid payload: expected JSON object")
    cfg_patch: dict[str, object] = {}
    for k in ("offline_mode", "offline_standalone_primary", "geek_auto_login"):
        if k in body:
            cfg_patch[k] = body[k]
    if cfg_patch:
        ble_config.save_config(cfg_patch)
    if _flag(body, "clear_keys"):
        offline.clear_offline_bundle()
    elif any(
        str(body.get(k) or "").strip()
        for k in ("net_key", "app_key", "iv_index", "import_json")
    ) or (
        isinstance(body.get("uni_address"), (int, str))
        and str(body.get("uni_address") or "").strip() not in ("", "1")
    ):
        offline.import_key_payload(body)
    _reload_offline_listeners()
    return offline_keys_state()


def save_unihome_link(body: dict) -> dict:
    """Validate and persist UniHome fast-link config (0600, never echoes key)."""
    return unihome_link.save_config(body)


IDENTITY_HTML = """<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Xiaomi Hub 管理 · 身份与蓝牙配置</title>
<style>
  :root { color-scheme: light dark; --bg:#f3f5f9; --card:#fff; --text:#18202c; --muted:#556070; --line:#c9d1dc; --edge:#7a8595; --accent:#1457c8; --ink:#fff; --ok:#16692f; --ok-bg:#e7f6ec; --err:#b3261e; --err-bg:#fdecea; --warn:#6f3a00; --warn-bg:#fff3dc; --soft:#eef1f6; --track:#6f7a8b; --focus:#b54708; }
  @media (prefers-color-scheme: dark) {
    :root { --bg:#0e1319; --card:#161c25; --text:#e8edf4; --muted:#9ba8ba; --line:#364152; --edge:#66758a; --accent:#7db0ff; --ink:#0a1626; --ok:#6fd696; --ok-bg:#12281b; --err:#ff9a8f; --err-bg:#321816; --warn:#f5cd84; --warn-bg:#2a2110; --soft:#1d2530; --track:#7d8a9d; --focus:#ffb454; }
  }
  * { box-sizing: border-box; }
  body { font: 15px/1.5 -apple-system, BlinkMacSystemFont, "PingFang SC", "Microsoft YaHei", sans-serif; margin: 0; background: var(--bg); color: var(--text); -webkit-text-size-adjust: 100%; }
  .wrap { max-width: 50rem; margin: 0 auto; padding: 0 16px 48px; }
  .top { display: flex; align-items: center; gap: 12px; flex-wrap: wrap; padding: 22px 0 6px; }
  .brand { display: flex; align-items: center; gap: 10px; font-size: 1.15rem; font-weight: 700; margin: 0; }
  .brand small { display: block; font-size: 13px; font-weight: 400; color: var(--muted); }
  .top nav { display: flex; gap: 6px; flex-wrap: wrap; margin-left: auto; }
  .top nav a { color: var(--accent); font-size: 13px; text-decoration: none; padding: 5px 10px; border-radius: 999px; border: 1px solid var(--line); background: var(--card); }
  .top nav a:hover { border-color: var(--accent); }
  svg { width: 20px; height: 20px; flex: none; fill: none; stroke: currentColor; stroke-width: 1.8; stroke-linecap: round; stroke-linejoin: round; }
  .brand svg { width: 34px; height: 34px; padding: 6px; border-radius: 10px; background: var(--accent); color: var(--ink); }
  h1, h2 { font-size: 1.15rem; font-weight: 650; margin: 0 0 4px; display: flex; align-items: center; gap: 8px; }
  h1 svg, h2 svg { color: var(--accent); }
  p, label, legend { color: var(--text); }
  code { font-size: .92em; padding: 1px 5px; border-radius: 4px; background: var(--soft); overflow-wrap: anywhere; }
  .hint { color: var(--muted); font-size: 13px; margin: 0 0 14px; }
  .card { margin-top: 18px; padding: 20px; border-radius: 14px; border: 1px solid var(--line); background: var(--card); box-shadow: 0 1px 2px rgba(0,0,0,.04); }
  .auth-bar { margin-top: 18px; padding: 16px 20px; border-radius: 14px; border: 2px solid var(--accent); background: var(--card); }
  .auth-bar[hidden] { display: none; }
  .warn { font-size: 13px; margin: 4px 0 12px; padding: 10px 12px; border-radius: 8px; color: var(--warn); border: 1px solid var(--warn); background: var(--warn-bg); }
  form { display: grid; gap: 14px; }
  fieldset { display: grid; gap: 12px; margin: 0; padding: 14px; min-width: 0; border-radius: 10px; border: 1px solid var(--line); background: var(--soft); }
  legend { font-size: 13px; font-weight: 650; padding: 0 6px; }
  .field { display: grid; gap: 4px; align-content: start; min-width: 0; font-size: 13px; }
  .field-hint { color: var(--muted); font-size: 12px; }
  label { font-size: 13px; font-weight: 500; }
  input[type=text], input[type=password], input[type=number], select, textarea { font: inherit; font-size: max(1rem, 1em); width: 100%; min-height: 42px; padding: 8px 10px; border: 1px solid var(--edge); border-radius: 8px; background: var(--card); color: var(--text); }
  textarea { resize: vertical; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 13px; }
  input::placeholder, textarea::placeholder { color: var(--muted); opacity: 1; }
  input:hover, select:hover, textarea:hover { border-color: var(--text); }
  :is(input, select, textarea, button, a):focus-visible { outline: 3px solid var(--focus); outline-offset: 2px; }
  input:user-invalid { border-color: var(--err); }
  input[type=checkbox] { width: 18px; height: 18px; margin: 0; accent-color: var(--accent); cursor: pointer; flex: none; }
  input[switch] { appearance: none; -webkit-appearance: none; width: 42px; height: 24px; border-radius: 12px; background: var(--track); position: relative; transition: background .15s; }
  input[switch]::before { content: ""; position: absolute; top: 3px; left: 3px; width: 18px; height: 18px; border-radius: 50%; background: #fff; transition: transform .15s; }
  input[switch]:checked { background: var(--accent); }
  input[switch]:checked::before { transform: translateX(18px); background: var(--ink); }
  .switch-row { display: flex; gap: 12px; align-items: center; }
  .switch-row label, .check { font-size: 14px; font-weight: 500; cursor: pointer; display: flex; gap: 10px; align-items: center; }
  .grid-2 { display: grid; gap: 14px; grid-template-columns: repeat(auto-fit, minmax(15rem, 1fr)); }
  .g3 { grid-template-columns: repeat(auto-fit, minmax(11rem, 1fr)); }
  .row { display: flex; gap: 10px; flex-wrap: wrap; align-items: center; }
  .full { grid-column: 1 / -1; }
  .grow { flex: 1 1 14rem; }
  .end { align-self: end; }
  button { font: inherit; font-size: max(1rem, 1em); font-weight: 500; padding: 8px 16px; min-height: 42px; border-radius: 8px; border: 1px solid var(--edge); background: var(--card); color: var(--text); cursor: pointer; }
  button:hover { border-color: var(--text); }
  button.primary { background: var(--accent); color: var(--ink); border-color: var(--accent); }
  button.primary:hover { filter: brightness(1.08); }
  button.danger { color: var(--err); border-color: var(--err); }
  button:disabled { opacity: .55; cursor: wait; }
  .status { margin: 0; padding: 8px 12px; border-radius: 8px; border-left: 4px solid var(--accent); background: var(--soft); color: var(--text); font-size: 13px; overflow-wrap: anywhere; }
  .status:empty { padding: 0; border: 0; }
  /* the script replaces className with "ok" or "err" (or ""), so never rely on a second class */
  .msg, p.ok, p.err { margin: 0; padding: 8px 12px; border-radius: 8px; font-size: 14px; overflow-wrap: anywhere; }
  .msg:empty, p.ok:empty, p.err:empty { padding: 0; }
  p.ok { color: var(--ok); background: var(--ok-bg); }
  p.err { color: var(--err); background: var(--err-bg); }
  p.ok::before { content: "\\2713\\00a0"; }
  p.err::before { content: "\\26A0\\00a0"; }
  @media (max-width: 520px) {
    .wrap { padding: 0 12px 40px; }
    .card, .auth-bar { padding: 16px 14px; }
    .top nav { margin-left: 0; }
    .row > button { flex: 1 1 auto; }
  }
  @media (pointer: coarse) { button, input[type=text], input[type=password], input[type=number] { min-height: 46px; } }
  @media (prefers-reduced-motion: reduce) { input[switch], input[switch]::before { transition: none; } }
</style>
</head>
<body>
<div class="wrap">
<header class="top">
  <p class="brand"><svg viewBox="0 0 24 24" aria-hidden="true" focusable="false"><circle cx="12" cy="12" r="2.5"/><path d="M12 3v6.5M12 14.5V21M3.5 8l6.3 3.6M14.2 12.4l6.3 3.6M20.5 8l-6.3 3.6M9.8 12.4L3.5 16"/></svg><span>Xiaomi Hub 管理<small>身份 · Mesh · 蓝牙网关 · Home Assistant</small></span></p>
  <nav aria-label="页面分区">
    <a href="#sec-identity">身份</a>
    <a href="#sec-mesh">Mesh</a>
    <a href="#sec-ble">蓝牙网关</a>
    <a href="#sec-mesh2">Mesh 2.0</a>
    <a href="#sec-link">UniHome Link</a>
    <a href="#sec-offline">离线模式</a>
    <a href="#sec-ha">HA MQTT</a>
  </nav>
</header>

<section class="auth-bar" id="auth-box" hidden aria-labelledby="auth-heading">
  <h2 id="auth-heading"><svg viewBox="0 0 24 24" aria-hidden="true" focusable="false"><rect x="5" y="11" width="14" height="9" rx="2"/><path d="M8 11V8a4 4 0 0 1 8 0v3"/></svg>管理密码解锁</h2>
  <p class="hint">通过局域网或容器端口映射保存配置时，需先用管理密码解锁当前标签页（默认见 hub.yaml <code>identity.default_admin_password</code>）。</p>
  <form id="auth-form" method="POST" aria-labelledby="auth-heading">
    <div class="row">
      <div class="field grow">
        <label for="auth-pwd">管理密码</label>
        <input id="auth-pwd" name="admin_password" type="password" autocomplete="current-password" required>
      </div>
      <button class="primary end" type="submit" id="auth-btn">解锁</button>
    </div>
    <p id="auth-msg" class="msg" role="status" aria-live="polite"></p>
  </form>
</section>

<section class="card" id="sec-identity" aria-labelledby="identity-heading">
  <h1 id="identity-heading"><svg viewBox="0 0 24 24" aria-hidden="true" focusable="false"><rect x="3" y="5" width="18" height="14" rx="2"/><circle cx="9" cy="11" r="2"/><path d="M14 10h4M14 14h4M6.5 16c.6-1.3 4.4-1.3 5 0"/></svg>填写身份</h1>
  <p class="hint">本机 miio_client 的身份，只写入本机 sidecar 的身份槽，供 ot_service 的 <code>request_dinfo</code> 读取。密钥不会在页面中回显。</p>
  <p class="warn">请填写独立备用路由器的身份，切勿填写正在服役的主路由 DID / 密钥。</p>
  <form id="f" action="/api/save" method="POST" aria-labelledby="identity-heading">
    <div class="grid-2">
      <div class="field"><label for="id-did">DID</label><input id="id-did" name="did" type="text" autocomplete="off" autocorrect="off" autocapitalize="none" spellcheck="false" placeholder="备用路由的 DID（勿填生产主路由 DID）"></div>
      <div class="field"><label for="id-mac">WAN MAC</label><input id="id-mac" name="mac" type="text" autocorrect="off" autocapitalize="none" spellcheck="false" placeholder="aa:bb:cc:dd:ee:ff"></div>
      <div class="field"><label for="id-model">型号</label><input id="id-model" name="model" type="text" value="xiaomi.router.rd08" autocorrect="off" autocapitalize="none" spellcheck="false"></div>
      <div class="field"><label for="id-vendor">厂商</label><input id="id-vendor" name="vendor" type="text" value="xiaomi" autocorrect="off" autocapitalize="none" spellcheck="false"></div>
      <div class="field full"><label for="id-source-host">来源主机</label><input id="id-source-host" name="source_host" type="text" autocorrect="off" autocapitalize="none" spellcheck="false" placeholder="备用路由 IP（勿填生产主路由 IP）"></div>
    </div>
    <fieldset>
      <legend>密钥与口令</legend>
      <div class="grid-2">
        <div class="field"><label for="id-miot-key">miot_key（出厂密钥）</label><input id="id-miot-key" name="miot_key" type="password" autocomplete="new-password" aria-describedby="id-miot-key-hint"><span id="id-miot-key-hint" class="field-hint">留空则保持原值。</span></div>
        <div class="field"><label for="id-token">token</label><input id="id-token" name="token" type="password" autocomplete="new-password" aria-describedby="id-token-hint"><span id="id-token-hint" class="field-hint">留空则保持原值。</span></div>
        <div class="field full"><label for="id-luci-pwd">管理密码</label><input id="id-luci-pwd" name="luci_password" type="password" autocomplete="new-password" aria-describedby="id-luci-pwd-hint"><span id="id-luci-pwd-hint" class="field-hint">米家绑定时填写此项；留空则保持原值；默认值见 hub.yaml 的 <code>identity.default_admin_password</code>。</span></div>
      </div>
    </fieldset>
    <div class="row"><label class="check" for="id-bound"><input id="id-bound" name="bound" type="checkbox"> 已绑定米家</label></div>
    <p class="status" id="flags"></p>
    <fieldset id="sec-mesh">
      <legend>Mesh 角色</legend>
      <p class="status" id="mesh-flags"></p>
      <div class="row"><button type="button" id="mesh-reset" class="danger">重置 Mesh</button></div>
    </fieldset>
    <div class="row">
      <button class="primary" type="submit" id="id-save">写入 identity/current</button>
      <button type="button" id="reload">重新载入</button>
      <button type="button" id="show-auth">管理解锁</button>
    </div>
    <p id="msg" class="msg" role="status" aria-live="polite"></p>
  </form>
</section>

<section class="card" id="sec-ble" aria-labelledby="ble-heading">
  <h2 id="ble-heading"><svg viewBox="0 0 24 24" aria-hidden="true" focusable="false"><path d="M7 7l10 10-5 4V3l5 4L7 17"/></svg>蓝牙网关与 BLE Mesh 1.0 / 2.0</h2>
  <p class="hint">保存后实时生效，无需重启容器；只写入 <code>data/local/ble-gateway.json</code>，不改写 <code>hub.yaml</code>。普通蓝牙广播补盲默认开启，BLE Mesh 代理与代配网默认关闭。</p>
  <form id="ble-form" action="/api/ble-gateway" method="POST" aria-labelledby="ble-heading">
    <div class="switch-row">
      <input id="ble-enabled" name="enabled" type="checkbox" switch checked>
      <label for="ble-enabled">启用普通蓝牙广播网关（MiBeacon 传感器补盲，默认开启）</label>
    </div>
    <fieldset>
      <legend>运行角色与分布式蓝牙源（本机蓝牙 + ESP32 代理池）</legend>
      <div class="field">
        <label for="ble-gw-mode">运行模式（中枢从网关 / 平行直连）</label>
        <select id="ble-gw-mode" name="gateway_mode" aria-describedby="ble-gw-mode-hint">
          <option value="auto">自动协同（检测到小米中枢即作从网关，离线自动切平行直连）</option>
          <option value="central_slave">强制中枢从网关（由主中枢统一调度 Mesh 与上报米家）</option>
          <option value="parallel">强制平行直连（独立运行，直接服务 HA / UniHome）</option>
        </select>
        <span id="ble-gw-mode-hint" class="field-hint">自动模式下连上主中枢 :18883 时会将所有本机与 ESP32 探头收到的事件同步至主中枢；主中枢离线自动交由本地 HA/UniHome 直控。</span>
      </div>
      <div class="switch-row">
        <input id="ble-local-en" name="local_ble_enabled" type="checkbox" switch checked>
        <label for="ble-local-en">使用本机 / 盒子自带蓝牙</label>
      </div>
      <div class="switch-row">
        <input id="esp-enabled" name="esphome_enabled" type="checkbox" switch checked>
        <label for="esp-enabled">接入 ESPHome ESP32 蓝牙代理池（扩展全屋从网关触角）</label>
      </div>
      <div class="field">
        <label for="esp-proxies">ESP32 蓝牙代理列表（每行一个：host[:port][,noise_psk[,名称]]）</label>
        <textarea id="esp-proxies" name="esphome_proxies_text" rows="3" maxlength="4096" autocomplete="off" autocorrect="off" autocapitalize="none" spellcheck="false" aria-describedby="esp-proxies-hint" placeholder="10.0.0.51:6053,base64psk==,客厅探头"></textarea>
        <span id="esp-proxies-hint" class="field-hint">支持多个 ESP32 bluetooth_proxy 节点；无密或留空 PSK 则明文连接，已保存 PSK 显示为 ***（留 *** 保持不变）。</span>
      </div>
    </fieldset>
    <fieldset>
      <legend>普通蓝牙（MiBeacon）参数</legend>
      <div class="grid-2 g3">
        <div class="field">
          <label for="ble-rssi">最小信号阈值 RSSI (dBm)</label>
          <input id="ble-rssi" name="rssi_min" type="number" inputmode="numeric" min="-120" max="-30" step="1" value="-95" aria-describedby="ble-rssi-hint" required>
          <span id="ble-rssi-hint" class="field-hint">范围 -120 ~ -30，默认 -95</span>
        </div>
        <div class="field">
          <label for="ble-ka">心跳间隔 (秒)</label>
          <input id="ble-ka" name="keepalive_s" type="number" inputmode="numeric" min="30" max="600" step="1" value="60" aria-describedby="ble-ka-hint" required>
          <span id="ble-ka-hint" class="field-hint">范围 30 ~ 600，默认 60</span>
        </div>
        <div class="field">
          <label for="ble-off">离线超时 (秒)</label>
          <input id="ble-off" name="offline_s" type="number" inputmode="numeric" min="300" max="7200" step="1" value="7200" aria-describedby="ble-off-hint" required>
          <span id="ble-off-hint" class="field-hint">范围 300 ~ 7200，默认 7200</span>
        </div>
      </div>
    </fieldset>

    <div id="sec-mesh2" class="switch-row">
      <input id="mesh-enabled" name="mesh_enabled" type="checkbox" switch>
      <label for="mesh-enabled">启用 BLE Mesh 1.0 / 2.0 代理通道（实验性 GATT Proxy 0x1828，默认关闭）</label>
    </div>
    <p class="warn">默认关闭。开启后将向云端拉取本家 Mesh NetKey/AppKey（仅驻内存、绝不落盘），按 <code>k3(NetKey)</code> 校验本家网络后经 GATT Proxy 长连一台常供电节点，并自动映射子设备与 MIoT/SIG 控制指令。注意：多数 Mesh 设备仅支持单 GATT 连接槽，家里已有硬件小米中枢路由时建议保持关闭。</p>
    <fieldset>
      <legend>BLE Mesh 1.0 / 2.0 代理参数</legend>
      <div class="grid-2">
        <div class="field">
          <label for="mesh-rssi">代理节点最小信号阈值 RSSI (dBm)</label>
          <input id="mesh-rssi" name="mesh_proxy_rssi_min" type="number" inputmode="numeric" min="-110" max="-30" step="1" value="-85" aria-describedby="mesh-rssi-hint" required>
          <span id="mesh-rssi-hint" class="field-hint">范围 -110 ~ -30，默认 -85</span>
        </div>
        <div class="field">
          <label for="mesh-reconn">代理重连间隔 (秒)</label>
          <input id="mesh-reconn" name="mesh_reconnect_s" type="number" inputmode="numeric" min="10" max="300" step="1" value="30" aria-describedby="mesh-reconn-hint" required>
          <span id="mesh-reconn-hint" class="field-hint">范围 10 ~ 300，默认 30</span>
        </div>
      </div>
      <div class="field">
        <label for="mesh-filter">指定代理节点过滤（可选）</label>
        <input id="mesh-filter" name="mesh_proxy_filter" type="text" maxlength="64" autocomplete="off" autocorrect="off" autocapitalize="none" spellcheck="false" aria-describedby="mesh-filter-hint" placeholder="留空自动选择信号最强的本家 0x1828 代理节点">
        <span id="mesh-filter-hint" class="field-hint">可填代理设备名称或本地标识子串（最多 64 字符），留空自动选择。</span>
      </div>
      <div class="switch-row">
        <input id="mesh-prov-enabled" name="mesh_prov_enabled" type="checkbox" switch>
        <label for="mesh-prov-enabled">允许网关代理新 Mesh 设备入网（实验性 0xFE95 GATT 安全配网，默认关闭）</label>
      </div>
      <p class="field-hint">需同时开启 BLE Mesh 代理通道。支持标准 GATT 安全认证（pb_type=2）的 Mesh 1.0/2.0 灯具与开关；macOS 不支持纯广播 PSK 配网（pb_type=1）。家里已有硬件中枢时建议保持关闭。</p>
    </fieldset>

    <p class="status" id="ble-status" role="status" aria-live="polite"></p>
    <p class="status" id="mesh-status" role="status" aria-live="polite"></p>
    <div class="row">
      <button class="primary" type="submit" id="ble-save">保存蓝牙配置</button>
      <button type="button" id="ble-reload">刷新蓝牙状态</button>
    </div>
    <p id="ble-msg" class="msg" role="status" aria-live="polite"></p>
  </form>
</section>

<section class="card" id="sec-link" aria-labelledby="link-heading">
  <h2 id="link-heading"><svg viewBox="0 0 24 24" aria-hidden="true" focusable="false"><path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"/><path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"/></svg>UniHome Link 本地直连（link-tcp / Unix Socket）</h2>
  <p class="hint">原生二进制长连接通道（v1），供 UniHome / Home Assistant 无需安装额外中间件、不经过 MQTT Broker 亚毫秒级直连同步 BLE / BLE Mesh 2.0 设备与反向控制。</p>
  <form id="link-form" action="/api/unihome-link" method="POST" aria-labelledby="link-heading">
    <div class="switch-row">
      <input id="link-enabled" name="enabled" type="checkbox" switch>
      <label for="link-enabled">启用 UniHome Link 服务（TCP 18089 / Unix Socket）</label>
    </div>
    <fieldset>
      <legend>监听与传输参数</legend>
      <div class="grid-2">
        <div class="field">
          <label for="link-host">TCP 监听地址</label>
          <input id="link-host" name="host" type="text" maxlength="253" autocomplete="off" autocorrect="off" autocapitalize="none" spellcheck="false" aria-describedby="link-host-hint" placeholder="0.0.0.0 或 127.0.0.1">
          <span id="link-host-hint" class="field-hint">容器端口映射推荐 <code>0.0.0.0</code>；宿主机直跑可用 <code>127.0.0.1</code>。</span>
        </div>
        <div class="field">
          <label for="link-port">TCP 端口</label>
          <input id="link-port" name="tcp_port" type="number" inputmode="numeric" min="0" max="65535" step="1" value="18089" aria-describedby="link-port-hint" required>
          <span id="link-port-hint" class="field-hint">默认 <code>18089</code>，填 <code>0</code> 关闭 TCP 监听。</span>
        </div>
        <div class="field">
          <label for="link-sock">Unix Socket 路径（可选）</label>
          <input id="link-sock" name="socket_path" type="text" maxlength="103" autocomplete="off" autocorrect="off" autocapitalize="none" spellcheck="false" aria-describedby="link-sock-hint" placeholder="/tmp/xiaomihub/link.sock">
          <span id="link-sock-hint" class="field-hint">同机零开销通道；留空则关闭 Unix Socket。</span>
        </div>
        <div class="field">
          <label for="link-key">共享密钥（可选，留空保持原值）</label>
          <input id="link-key" name="key" type="password" maxlength="256" autocomplete="new-password" aria-describedby="link-key-hint">
          <span id="link-key-hint" class="field-hint">HMAC-SHA256 双向认证密钥，以 0600 权限本地保存。</span>
        </div>
      </div>
      <div class="switch-row">
        <input id="link-unix-auth" name="require_auth_on_unix" type="checkbox" switch>
        <label for="link-unix-auth">Unix Socket 同样要求共享密钥认证</label>
      </div>
      <div class="switch-row">
        <input id="link-clear-key" name="clear_key" type="checkbox">
        <label for="link-clear-key">保存时清除已保存的共享密钥（恢复无密钥模式）</label>
      </div>
    </fieldset>
    <p class="status" id="link-status" role="status" aria-live="polite"></p>
    <div class="row">
      <button class="primary" type="submit" id="link-save">保存 Link 配置</button>
      <button type="button" id="link-reload">刷新 Link 状态</button>
    </div>
    <p id="link-msg" class="msg" role="status" aria-live="polite"></p>
  </form>
</section>

<section class="card" id="sec-ha" aria-labelledby="ha-heading">
  <h2 id="ha-heading"><svg viewBox="0 0 24 24" aria-hidden="true" focusable="false"><path d="M4 11l8-7 8 7v8a1 1 0 0 1-1 1H5a1 1 0 0 1-1-1z"/></svg>Home Assistant 本地直连（MQTT 自动发现）</h2>
  <p class="hint">可选开启。将本机解密后的米家蓝牙传感器/无线开关事件在局域网内 &lt;5ms 直接推送到 Home Assistant（支持 MQTT Auto-Discovery 自动建实体与 BLE Mesh 2.0 本地反向控制），断外网同样可用。默认关闭（零线程、零连接）。</p>
  <form id="ha-form" action="/api/ha-bridge" method="POST" aria-labelledby="ha-heading">
    <div class="switch-row">
      <input id="ha-enabled" name="enabled" type="checkbox" switch>
      <label for="ha-enabled">启用 Home Assistant MQTT 自动发现与本地直控桥接（默认关闭）</label>
    </div>
    <fieldset>
      <legend>MQTT Broker 连接参数</legend>
      <div class="grid-2">
        <div class="field">
          <label for="ha-host">Broker 地址</label>
          <input id="ha-host" name="host" type="text" maxlength="253" autocomplete="off" autocorrect="off" autocapitalize="none" spellcheck="false" aria-describedby="ha-host-hint" placeholder="例如 192.168.1.10 或 core-mosquitto">
          <span id="ha-host-hint" class="field-hint">Home Assistant 中 Mosquitto 的 IP 或主机名。</span>
        </div>
        <div class="field">
          <label for="ha-port">端口</label>
          <input id="ha-port" name="port" type="number" inputmode="numeric" min="1" max="65535" step="1" value="1883" aria-describedby="ha-port-hint" required>
          <span id="ha-port-hint" class="field-hint">默认 1883（TLS 常为 8883）。</span>
        </div>
        <div class="field">
          <label for="ha-user">用户名（可选）</label>
          <input id="ha-user" name="username" type="text" maxlength="128" autocomplete="username" autocorrect="off" autocapitalize="none" spellcheck="false">
        </div>
        <div class="field">
          <label for="ha-pass">密码（留空保持原值）</label>
          <input id="ha-pass" name="password" type="password" maxlength="256" autocomplete="new-password" aria-describedby="ha-pass-hint">
          <span id="ha-pass-hint" class="field-hint">以 0600 权限本地保存，绝不回显到网页。</span>
        </div>
      </div>
      <div class="switch-row">
        <input id="ha-tls" name="tls" type="checkbox" switch>
        <label for="ha-tls">启用 TLS 加密连接</label>
      </div>
    </fieldset>
    <fieldset>
      <legend>自动发现与控制主题前缀</legend>
      <div class="grid-2">
        <div class="field">
          <label for="ha-disc">HA Discovery 前缀</label>
          <input id="ha-disc" name="discovery_prefix" type="text" maxlength="64" value="homeassistant" pattern="[A-Za-z0-9_-]{1,64}" autocomplete="off" autocorrect="off" autocapitalize="none" spellcheck="false" required>
        </div>
        <div class="field">
          <label for="ha-topic">状态与 Mesh 控制前缀</label>
          <input id="ha-topic" name="topic_prefix" type="text" maxlength="64" value="xiaomihub" pattern="[A-Za-z0-9_-]{1,64}" autocomplete="off" autocorrect="off" autocapitalize="none" spellcheck="false" required>
        </div>
      </div>
    </fieldset>
    <p class="status" id="ha-status" role="status" aria-live="polite"></p>
    <div class="row">
      <button class="primary" type="submit" id="ha-save">保存 HA 桥接配置</button>
      <button type="button" id="ha-reload">刷新 HA 状态</button>
    </div>
    <p id="ha-msg" class="msg" role="status" aria-live="polite"></p>
  </form>
</section>

<section class="card" id="sec-offline" aria-labelledby="off-heading">
  <h2 id="off-heading"><svg viewBox="0 0 24 24" aria-hidden="true" focusable="false"><path d="M12 2v4M12 18v4M4.93 4.93l2.83 2.83M16.24 16.24l2.83 2.83M2 12h4M18 12h4M4.93 19.07l2.83-2.83M16.24 7.76l2.83-2.83"/></svg>离线模式与本地密钥</h2>
  <p class="hint">脱离小米云纯本地运行：支持扫码一次性拉取蓝牙 <code>beaconkey</code> 与 Mesh 密钥，或离线导入 JSON / ESPHome YAML，支持极客版免输 6 位连接码自动登录。</p>
  <form id="off-form" action="/api/offline-keys" method="POST" aria-labelledby="off-heading">
    <div class="switch-row">
      <input id="off-mode" name="offline_mode" type="checkbox" switch>
      <label for="off-mode">纯本地离线模式（停止 miio_client 与云端上报，仅本地解密与 HA/UniHome 局域网控制）</label>
    </div>
    <div class="switch-row">
      <input id="off-promote" name="offline_standalone_primary" type="checkbox" switch>
      <label for="off-promote">离线独立升主（无外部主中枢时本地自签证书并拉起自动化与极客版服务）</label>
    </div>
    <div class="switch-row">
      <input id="off-geek-auto" name="geek_auto_login" type="checkbox" switch>
      <label for="off-geek-auto">极客版免输 6 位连接码自动登录（从本地 MIPS 实时获取连接码并自动完成 EC-JPAKE 握手）</label>
    </div>
    <fieldset>
      <legend>扫码拉取账号密钥（用后即焚，不保存云端 Token）</legend>
      <div class="row">
        <div class="field">
          <label for="off-region">区域（cn / de / us / sg）</label>
          <input id="off-region" name="region" type="text" maxlength="8" value="cn" autocomplete="off" autocorrect="off" autocapitalize="none" spellcheck="false">
        </div>
        <button type="button" id="off-qr-btn" class="end">扫码获取蓝牙/Mesh密钥</button>
        <button type="button" id="off-passcode-btn" class="end">获取极客版本地连接码</button>
        <button type="button" id="off-ota-btn" class="end">应用本地固件包更新</button>
      </div>
      <div id="off-qr-box" hidden>
        <canvas id="off-qr-canvas" width="196" height="196"></canvas>
      </div>
    </fieldset>
    <fieldset>
      <legend>手动 / 离线粘贴密钥包（支持原生 JSON、token-extractor 或 ESPHome bindkey）</legend>
      <div class="grid-2">
        <div class="field">
          <label for="off-netkey">Mesh NetKey（32 位 hex，留空不变）</label>
          <input id="off-netkey" name="net_key" type="password" maxlength="32" autocomplete="new-password">
        </div>
        <div class="field">
          <label for="off-appkey">Mesh AppKey（32 位 hex，留空不变）</label>
          <input id="off-appkey" name="app_key" type="password" maxlength="32" autocomplete="new-password">
        </div>
        <div class="field">
          <label for="off-iv">IV Index（默认 00000000）</label>
          <input id="off-iv" name="iv_index" type="text" maxlength="10" autocomplete="off" autocorrect="off" autocapitalize="none" spellcheck="false">
        </div>
        <div class="field">
          <label for="off-uni">本地控制单播地址（1–32767）</label>
          <input id="off-uni" name="uni_address" type="number" inputmode="numeric" min="1" max="32767" step="1" value="1">
        </div>
        <div class="field full">
          <label for="off-json">批量导入 JSON / ESPHome bindkey 文本（0600 保存，绝不回显）</label>
          <input id="off-json" name="import_json" type="text" maxlength="524288" autocomplete="off" autocorrect="off" autocapitalize="none" spellcheck="false">
        </div>
      </div>
      <label class="check" for="off-clear">
        <input id="off-clear" name="clear_keys" type="checkbox">
        保存时清空已导入的本地离线密钥包
      </label>
    </fieldset>
    <p class="status" id="off-status" role="status" aria-live="polite"></p>
    <div class="row">
      <button class="primary" type="submit" id="off-save">保存离线设置并应用密钥</button>
      <button type="button" id="off-reload">刷新离线状态</button>
    </div>
    <p id="off-msg" class="msg" role="status" aria-live="polite"></p>
  </form>
</section>
</div>

<script>
const $ = (n) => document.querySelector(n);
const XQ_KEY = 'a2ffa5c9be07488bbb04a3a47d3c5f6a';
const _reloadTimers = {};
let stok = '';
try { stok = sessionStorage.getItem('xh_stok') || ''; } catch (_) {}

function apiUrl(path) {
  return stok ? '/;stok=' + encodeURIComponent(stok) + path : path;
}

function scheduleReload(key, fn, delayMs) {
  clearTimeout(_reloadTimers[key]);
  _reloadTimers[key] = setTimeout(() => fn().catch(() => {}), delayMs);
}

// Pure-JS SHA-256 (FIPS 180-4) so login works on plain HTTP LAN origins where crypto.subtle is absent.
function sha256Hex(str) {
  const bytes = new TextEncoder().encode(str);
  const K = [
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
  ];
  const H = [0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
  const bitLen = bytes.length * 8;
  const padLen = ((bytes.length + 9 + 63) >> 6) << 6;
  const buf = new Uint8Array(padLen);
  buf.set(bytes);
  buf[bytes.length] = 0x80;
  const dv = new DataView(buf.buffer);
  dv.setUint32(padLen - 8, Math.floor(bitLen / 0x100000000), false);
  dv.setUint32(padLen - 4, bitLen >>> 0, false);
  const W = new Uint32Array(64);
  for (let off = 0; off < padLen; off += 64) {
    for (let i = 0; i < 16; i++) W[i] = dv.getUint32(off + i * 4, false);
    for (let i = 16; i < 64; i++) {
      const s0 = ((W[i-15]>>>7)|(W[i-15]<<25)) ^ ((W[i-15]>>>18)|(W[i-15]<<14)) ^ (W[i-15]>>>3);
      const s1 = ((W[i-2]>>>17)|(W[i-2]<<15)) ^ ((W[i-2]>>>19)|(W[i-2]<<13)) ^ (W[i-2]>>>10);
      W[i] = (W[i-16] + s0 + W[i-7] + s1) >>> 0;
    }
    let [a,b,c,d,e,f,g,h] = H;
    for (let i = 0; i < 64; i++) {
      const S1 = ((e>>>6)|(e<<26)) ^ ((e>>>11)|(e<<21)) ^ ((e>>>25)|(e<<7));
      const ch = (e & f) ^ (~e & g);
      const t1 = (h + S1 + ch + K[i] + W[i]) >>> 0;
      const S0 = ((a>>>2)|(a<<30)) ^ ((a>>>13)|(a<<19)) ^ ((a>>>22)|(a<<10));
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) >>> 0;
      h = g; g = f; f = e; e = (d + t1) >>> 0;
      d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }
    H[0]=(H[0]+a)>>>0; H[1]=(H[1]+b)>>>0; H[2]=(H[2]+c)>>>0; H[3]=(H[3]+d)>>>0;
    H[4]=(H[4]+e)>>>0; H[5]=(H[5]+f)>>>0; H[6]=(H[6]+g)>>>0; H[7]=(H[7]+h)>>>0;
  }
  return H.map((v) => v.toString(16).padStart(8, '0')).join('');
}

function promptAuth(reason) {
  stok = '';
  try { sessionStorage.removeItem('xh_stok'); } catch (_) {}
  $('#auth-box').hidden = false;
  $('#auth-msg').className = 'err';
  $('#auth-msg').textContent = reason || '请先输入管理密码解锁。';
  $('#auth-pwd').focus();
}

function meshLine(s) {
  return 'Mesh 角色 ' + (s.mesh_role || '') + ' · ' + (s.mesh_reason || '') +
    ' · CAP ' + (s.cap_detected ? 'detected' : 'no') +
    ' · join_gate ' + (s.join_gate ? 'on' : 'off');
}

function renderBleStatus(b) {
  const st = b.status || {};
  const modeLabel = st.gateway_mode_effective === 'central_slave'
    ? ('中枢从网关' + (st.central_bt_connected ? '（已连主中枢）' : '（等待主中枢）'))
    : '平行直连（HA/本地优先）';
  const espPart = (st.esphome_configured || 0) > 0
    ? (' · ESP32 探头 ' + (st.esphome_connected || 0) + '/' + st.esphome_configured + ' 在线' +
       ((st.esphome_conflict || 0) > 0 ? (' [冲突 ' + st.esphome_conflict + ']') : '') +
       ((st.esphome_adv_tx || 0) > 0 ? (' [ADV TX ' + st.esphome_adv_tx + ']') : ''))
    : '';
  const bleText = b.enabled
    ? ('普通蓝牙: ' + (st.running ? (st.connected ? '运行中（已连 miio_client）' : (st.offline_mode ? '运行中（纯本地离线模式）' : '运行中（等待 miio_client）')) : '启动中') +
       ' · 模式: ' + modeLabel +
       ' · 已授权 ' + (st.authed_count || 0) + ' 个子设备 · 事件 ' + (st.events_sent || 0) +
       ' · 心跳 ' + (st.keepalives_sent || 0) +
       ' · 扫描器 ' + (st.scanner_active ? ('在线 (转发 ' + (st.scanner_frames_tx || 0) + ' 帧)') :
         (st.bleak_available === false ? '待机/未安装 bleak' : '待机')) + espPart)
    : '普通蓝牙: 已关闭';
  $('#ble-status').textContent = bleText + (st.scanner_error ? (' · 扫描提示: ' + st.scanner_error) : '');

  let meshText = 'BLE Mesh 1.0/2.0: 已关闭（默认）';
  if ((st.mesh_unprov_count || 0) > 0 && !b.mesh_enabled) {
    meshText += ' · 附近待入网 ' + st.mesh_unprov_count + ' 台';
  }
  if (b.mesh_enabled) {
    const keyPart = st.mesh_keys_ready ? '密钥已就绪' : (st.offline_mode ? '等待导入本地密钥' : '等待云端密钥');
    const proxyPart = st.mesh_proxy_connected
      ? ('GATT 代理已连接 (' + (st.mesh_proxy_rssi || 0) + ' dBm)')
      : ('未连接代理 (发现 ' + (st.mesh_proxy_count || 0) + ' 个本家候选)');
    const provPart = b.mesh_prov_enabled
      ? (' · 代配网已开启 (完成 ' + (st.mesh_prov_count || 0) + ' 台, 状态 ' + (st.mesh_prov_stage || 'idle') + ')')
      : ' · 代配网关闭';
    meshText = 'BLE Mesh 1.0/2.0: 已开启 · ' + keyPart + ' · ' + proxyPart +
      ' · 已映射 ' + (st.mesh_dev_count || 0) + ' 个子设备 · 附近待入网 ' + (st.mesh_unprov_count || 0) +
      ' 台 · 控制 ' + (st.mesh_cmds_sent || 0) + ' 次 · 上报 ' + (st.mesh_events_sent || 0) +
      ' 次 · 收 ' + (st.mesh_rx_pdus || 0) + ' / 发 ' + (st.mesh_tx_pdus || 0) + ' 包' + provPart;
    if (st.mesh_error) meshText += ' · ' + st.mesh_error;
    if (st.mesh_prov_error) meshText += ' · 配网提示: ' + st.mesh_prov_error;
  }
  $('#mesh-status').textContent = meshText;
}

async function load() {
  const s = await (await fetch('/api/state')).json();
  for (const k of ['did','model','vendor','mac','source_host']) $('[name='+k+']').value = s[k] || '';
  $('[name=bound]').checked = !!s.bound;
  $('[name=miot_key]').value = '';
  $('[name=token]').value = '';
  $('[name=luci_password]').value = '';
  $('#flags').textContent = '密钥: ' + (s.has_key ? '已存' : '无') + ' · token: ' + (s.has_token ? '已存' : '无') + ' · 管理密码: ' + (s.has_luci_password ? '已存' : '无') + ' · 生产主路由 DID 默认拒绝';
  $('#mesh-flags').textContent = meshLine(s);
}

async function loadBle() {
  const b = await (await fetch('/api/ble-gateway')).json();
  $('#ble-enabled').checked = !!b.enabled;
  $('#ble-gw-mode').value = b.gateway_mode || 'auto';
  $('#ble-local-en').checked = b.local_ble_enabled !== false;
  $('#esp-enabled').checked = b.esphome_enabled !== false;
  $('#esp-proxies').value = b.esphome_proxies_text || '';
  $('#ble-rssi').value = b.rssi_min ?? -95;
  $('#ble-ka').value = b.keepalive_s ?? 60;
  $('#ble-off').value = b.offline_s ?? 7200;
  $('#mesh-enabled').checked = !!b.mesh_enabled;
  $('#mesh-prov-enabled').checked = !!b.mesh_prov_enabled;
  $('#mesh-rssi').value = b.mesh_proxy_rssi_min ?? -85;
  $('#mesh-reconn').value = b.mesh_reconnect_s ?? 30;
  $('#mesh-filter').value = b.mesh_proxy_filter || '';
  syncSwitchAria();
  renderBleStatus(b);
}

$('#show-auth').addEventListener('click', () => {
  $('#auth-box').hidden = !$('#auth-box').hidden;
  if (!$('#auth-box').hidden) $('#auth-pwd').focus();
});

$('#auth-form').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const btn = $('#auth-btn');
  const pwd = $('#auth-pwd').value;
  if (!pwd) return;
  btn.disabled = true;
  $('#auth-msg').className = '';
  $('#auth-msg').textContent = '验证中…';
  try {
    const nonce = '0_' + Math.floor(Date.now() / 1000) + '_' + Math.floor(Math.random() * 1000000);
    const hash = sha256Hex(nonce + sha256Hex(pwd + XQ_KEY));
    const r = await fetch('/cgi-bin/luci/api/xqsystem/login', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({ username: 'admin', nonce, password: hash }),
    });
    const j = await r.json();
    if (r.ok && j.code === 0 && j.token) {
      stok = j.token;
      try { sessionStorage.setItem('xh_stok', stok); } catch (_) {}
      $('#auth-pwd').value = '';
      $('#auth-msg').className = 'ok';
      $('#auth-msg').textContent = '已解锁（当前标签页有效）。现在可以直接保存配置。';
      $('#auth-box').hidden = true;
    } else {
      $('#auth-msg').className = 'err';
      $('#auth-msg').textContent = j.msg || '密码错误，解锁失败';
    }
  } catch (e) {
    $('#auth-msg').className = 'err';
    $('#auth-msg').textContent = String(e);
  } finally {
    btn.disabled = false;
  }
});

$('#reload').addEventListener('click', () => load().catch((e) => { $('#msg').className = 'err'; $('#msg').textContent = e; }));
$('#ble-reload').addEventListener('click', () => loadBle().catch((e) => { $('#ble-msg').className = 'err'; $('#ble-msg').textContent = e; }));

$('#mesh-reset').addEventListener('click', async () => {
  const btn = $('#mesh-reset');
  btn.disabled = true;
  $('#msg').className = '';
  $('#msg').textContent = '重置 Mesh…';
  try {
    const r = await fetch(apiUrl('/api/mesh-reset'), { method: 'POST' });
    const j = await r.json();
    if (j.code === 401) {
      $('#msg').className = 'err';
      $('#msg').textContent = '需要管理密码解锁后才能重置 Mesh。';
      promptAuth('请先输入管理密码解锁，再点击重置 Mesh。');
      return;
    }
    const ok = r.ok && !j.error && j.code !== 403 && j.code !== 503;
    $('#msg').className = ok ? 'ok' : 'err';
    $('#msg').textContent = ok ? '已重置 Mesh 角色（DID 保留）。' : (j.error || j.msg || '失败');
    if (ok) load().catch(() => {});
  } catch (e) {
    $('#msg').className = 'err';
    $('#msg').textContent = e;
  } finally {
    btn.disabled = false;
  }
});

$('#f').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const btn = $('#id-save');
  const fd = new FormData(ev.target);
  const body = Object.fromEntries(fd.entries());
  body.bound = fd.has('bound');
  btn.disabled = true;
  $('#msg').className = '';
  $('#msg').textContent = '保存中…';
  try {
    const r = await fetch(apiUrl('/api/save'), {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify(body),
    });
    const j = await r.json();
    if (j.code === 401) {
      $('#msg').className = 'err';
      $('#msg').textContent = '需要管理密码解锁后才能写入身份。';
      promptAuth('请先输入管理密码解锁，再重新提交。');
      return;
    }
    const ok = r.ok && !j.error;
    $('#msg').className = ok ? 'ok' : 'err';
    $('#msg').textContent = ok ? '已写入。ot_host 下次 request_dinfo 会读到（不含密钥明文）。' : (j.error || j.msg || '失败');
    if (ok) load().catch(() => {});
  } catch (e) {
    $('#msg').className = 'err';
    $('#msg').textContent = String(e);
  } finally {
    btn.disabled = false;
  }
});

$('#ble-form').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const form = ev.target;
  if (!form.reportValidity()) return;
  const btn = $('#ble-save');
  const payload = {
    enabled: $('#ble-enabled').checked,
    gateway_mode: $('#ble-gw-mode').value,
    local_ble_enabled: $('#ble-local-en').checked,
    esphome_enabled: $('#esp-enabled').checked,
    esphome_proxies_text: $('#esp-proxies').value,
    rssi_min: Number($('#ble-rssi').value),
    keepalive_s: Number($('#ble-ka').value),
    offline_s: Number($('#ble-off').value),
    mesh_enabled: $('#mesh-enabled').checked,
    mesh_prov_enabled: $('#mesh-prov-enabled').checked,
    mesh_proxy_rssi_min: Number($('#mesh-rssi').value),
    mesh_reconnect_s: Number($('#mesh-reconn').value),
    mesh_proxy_filter: $('#mesh-filter').value.trim(),
  };
  btn.disabled = true;
  $('#ble-msg').className = '';
  $('#ble-msg').textContent = '保存蓝牙配置中…';
  try {
    const r = await fetch(apiUrl('/api/ble-gateway'), {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify(payload),
    });
    const j = await r.json();
    if (j.code === 401) {
      $('#ble-msg').className = 'err';
      $('#ble-msg').textContent = '需要管理密码解锁后才能保存蓝牙配置。';
      promptAuth('请先输入管理密码解锁，再点击「保存蓝牙配置」。');
      return;
    }
    const ok = r.ok && !j.error;
    $('#ble-msg').className = ok ? 'ok' : 'err';
    $('#ble-msg').textContent = ok
      ? '已保存，约 2 秒内热生效（无需重启容器）。'
      : (j.error || j.msg || '保存失败');
    if (ok) {
      renderBleStatus(j);
      scheduleReload('ble', loadBle, 2500);
    }
  } catch (e) {
    $('#ble-msg').className = 'err';
    $('#ble-msg').textContent = String(e);
  } finally {
    btn.disabled = false;
  }
});

function renderHaStatus(h) {
  const st = h.status || {};
  if (!h.enabled) {
    $('#ha-status').textContent = 'HA 本地桥接: 已关闭（默认） · 密码: ' + (h.has_password ? '已存' : '无');
    return;
  }
  const connText = st.connected
    ? ('已连接 ' + (h.host || '') + ':' + (h.port || 1883))
    : ('连接中 / 待重连 (' + (h.host || '') + ':' + (h.port || 1883) + ')');
  let line = 'HA 本地桥接: ' + connText +
    ' · 已自动注册 ' + (st.entities_discovered || 0) + ' 个实体' +
    ' · 推送 ' + (st.published || 0) + ' 条' +
    ' · 接收控制 ' + (st.commands_rx || 0) + ' 次' +
    ' · 密码: ' + (h.has_password ? '已存' : '无');
  if (st.error) line += ' · 提示: ' + st.error;
  $('#ha-status').textContent = line;
}

async function loadHa() {
  const h = await (await fetch('/api/ha-bridge')).json();
  $('#ha-enabled').checked = !!h.enabled;
  $('#ha-host').value = h.host || '';
  $('#ha-port').value = h.port ?? 1883;
  $('#ha-user').value = h.username || '';
  $('#ha-pass').value = '';
  $('#ha-tls').checked = !!h.tls;
  $('#ha-disc').value = h.discovery_prefix || 'homeassistant';
  $('#ha-topic').value = h.topic_prefix || 'xiaomihub';
  syncSwitchAria();
  renderHaStatus(h);
}

const _switchPolyfill = !('switch' in HTMLInputElement.prototype);
function syncSwitchAria() {
  if (!_switchPolyfill) return;
  document.querySelectorAll('input[type="checkbox"][switch]').forEach((el) => {
    el.setAttribute('aria-checked', el.checked ? 'true' : 'false');
  });
}
if (_switchPolyfill) {
  document.querySelectorAll('input[type="checkbox"][switch]').forEach((el) => {
    el.setAttribute('role', 'switch');
    el.addEventListener('change', () => {
      el.setAttribute('aria-checked', el.checked ? 'true' : 'false');
    });
  });
  syncSwitchAria();
}

$('#ha-enabled').addEventListener('change', () => $('#ha-host').setCustomValidity(''));
$('#ha-host').addEventListener('input', () => $('#ha-host').setCustomValidity(''));
$('#ha-reload').addEventListener('click', () => loadHa().catch(() => {}));

$('#ha-form').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const hostInput = $('#ha-host');
  hostInput.setCustomValidity('');
  if ($('#ha-enabled').checked && !hostInput.value.trim()) {
    hostInput.setCustomValidity('启用前请填写 Home Assistant MQTT Broker 地址。');
  }
  const form = ev.target;
  if (!form.reportValidity()) return;
  const btn = $('#ha-save');
  const payload = {
    enabled: $('#ha-enabled').checked,
    host: hostInput.value.trim(),
    port: Number($('#ha-port').value),
    username: $('#ha-user').value.trim(),
    password: $('#ha-pass').value,
    tls: $('#ha-tls').checked,
    discovery_prefix: $('#ha-disc').value.trim(),
    topic_prefix: $('#ha-topic').value.trim(),
  };
  btn.disabled = true;
  $('#ha-msg').className = '';
  $('#ha-msg').textContent = '保存 HA 桥接配置中…';
  try {
    const r = await fetch(apiUrl('/api/ha-bridge'), {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify(payload),
    });
    const j = await r.json();
    if (j.code === 401) {
      $('#ha-msg').className = 'err';
      $('#ha-msg').textContent = '需要管理密码解锁后才能保存 HA 桥接配置。';
      promptAuth('请先输入管理密码解锁，再点击「保存 HA 桥接配置」。');
      return;
    }
    const ok = r.ok && !j.error;
    $('#ha-msg').className = ok ? 'ok' : 'err';
    $('#ha-msg').textContent = ok
      ? '已保存并即时生效（无需重启容器）。'
      : (j.error || j.msg || '保存失败');
    if (ok) {
      $('#ha-pass').value = '';
      renderHaStatus(j);
      scheduleReload('ha', loadHa, 2000);
    }
  } catch (e) {
    $('#ha-msg').className = 'err';
    $('#ha-msg').textContent = String(e);
  } finally {
    btn.disabled = false;
  }
});

function renderLinkStatus(l) {
  const st = l.status || {};
  let line = '状态: ' + (l.enabled ? (st.running ? '运行中' : '已启用（待启动）') : '已关闭') +
    ' · 已连客户端: ' + (st.clients ?? 0) +
    ' · 已注册设备: ' + (st.devices ?? 0) +
    ' · 接收控制: ' + (st.commands_rx ?? 0) +
    ' · 发送帧: ' + (st.frames_tx ?? 0) +
    ' · 密钥: ' + (l.has_key ? '已存' : '无');
  if (st.error) line += ' · 提示: ' + st.error;
  $('#link-status').textContent = line;
}

async function loadLink() {
  const l = await (await fetch('/api/unihome-link')).json();
  $('#link-enabled').checked = !!l.enabled;
  $('#link-host').value = l.host || '';
  $('#link-port').value = l.tcp_port ?? 18089;
  $('#link-sock').value = l.socket_path || '';
  $('#link-key').value = '';
  $('#link-clear-key').checked = false;
  $('#link-unix-auth').checked = !!l.require_auth_on_unix;
  syncSwitchAria();
  renderLinkStatus(l);
}

$('#link-enabled').addEventListener('change', () => $('#link-host').setCustomValidity(''));
$('#link-host').addEventListener('input', () => $('#link-host').setCustomValidity(''));
$('#link-port').addEventListener('input', () => $('#link-host').setCustomValidity(''));
$('#link-sock').addEventListener('input', () => $('#link-host').setCustomValidity(''));
$('#link-key').addEventListener('input', () => {
  if ($('#link-key').value) $('#link-clear-key').checked = false;
});
$('#link-clear-key').addEventListener('change', () => {
  if ($('#link-clear-key').checked) $('#link-key').value = '';
});
$('#link-reload').addEventListener('click', () => loadLink().catch(() => {}));

$('#link-form').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const hostInput = $('#link-host');
  hostInput.setCustomValidity('');
  const rawPort = $('#link-port').value.trim();
  const tcpPort = rawPort === '' ? 0 : Number(rawPort);
  if ($('#link-enabled').checked && !((hostInput.value.trim() && tcpPort > 0) || $('#link-sock').value.trim())) {
    hostInput.setCustomValidity('启用前请配置有效的 TCP 地址+端口，或 Unix Socket 路径。');
  }
  const form = ev.target;
  if (!form.reportValidity()) return;
  const btn = $('#link-save');
  const payload = {
    enabled: $('#link-enabled').checked,
    host: hostInput.value.trim(),
    tcp_port: tcpPort,
    socket_path: $('#link-sock').value.trim(),
    key: $('#link-key').value,
    clear_key: $('#link-clear-key').checked,
    require_auth_on_unix: $('#link-unix-auth').checked,
  };
  btn.disabled = true;
  $('#link-msg').className = '';
  $('#link-msg').textContent = '保存 Link 配置中…';
  try {
    const r = await fetch(apiUrl('/api/unihome-link'), {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify(payload),
    });
    const j = await r.json();
    if (j.code === 401) {
      $('#link-msg').className = 'err';
      $('#link-msg').textContent = '需要管理密码解锁后才能保存 Link 配置。';
      promptAuth('请先输入管理密码解锁，再点击「保存 Link 配置」。');
      return;
    }
    const ok = r.ok && !j.error;
    $('#link-msg').className = ok ? 'ok' : 'err';
    $('#link-msg').textContent = ok
      ? '已保存并即时生效（无需重启容器）。'
      : (j.error || j.msg || '保存失败');
    if (ok) {
      $('#link-key').value = '';
      $('#link-clear-key').checked = false;
      renderLinkStatus(j);
      scheduleReload('link', loadLink, 1500);
    }
  } catch (e) {
    $('#link-msg').className = 'err';
    $('#link-msg').textContent = String(e);
  } finally {
    btn.disabled = false;
  }
});

let _qrTimer = null;
function renderOff(j) {
  $('#off-mode').checked = !!j.offline_mode;
  $('#off-promote').checked = !!j.offline_standalone_primary;
  $('#off-geek-auto').checked = !!j.geek_auto_login;
  syncSwitchAria();
  $('#off-status').textContent = '离线模式: ' + (j.offline_mode ? '已开启' : '未开启') +
    ' · 独立升主: ' + (j.offline_standalone_primary ? '开' : '关') +
    ' · 极客免码: ' + (j.geek_auto_login ? '开' : '关') +
    ' · Mesh密钥: ' + (j.has_mesh_keys ? ('就绪 (' + (j.mesh_keys_source || 'local') + ')') : '无') +
    ' · BLE密钥 ' + (j.ble_key_count || 0) + ' 条 · Mesh节点 ' + (j.mesh_dev_count || 0) +
    ' · 规则 ' + (j.mesh_rule_count || 0) + ' · 目录 ' + (j.catalog_count || 0) +
    ' · bt_db: ' + (j.db_present ? '有' : '无') + ' · 极客缓存: ' + (j.geek_cached_count || 0) +
    ' · 固件: ' + (j.pack_version || '未安装') + (j.ota_staged ? ' (待更新包已就绪)' : '');
}

async function loadOff() {
  const j = await (await fetch('/api/offline-keys')).json();
  renderOff(j);
}

function drawQrRows(rows) {
  const cv = $('#off-qr-canvas');
  const ctx = cv.getContext('2d');
  const n = rows.length;
  const pad = 4;
  const total = n + pad * 2;
  const scale = Math.max(1, Math.floor(cv.width / total));
  const size = total * scale;
  cv.width = size;
  cv.height = size;
  ctx.fillStyle = '#fff';
  ctx.fillRect(0, 0, size, size);
  ctx.fillStyle = '#000';
  for (let y = 0; y < n; y++) {
    const row = rows[y];
    for (let x = 0; x < row.length; x++) {
      if (row[x] === '1') ctx.fillRect((x + pad) * scale, (y + pad) * scale, scale, scale);
    }
  }
  $('#off-qr-box').hidden = false;
}

async function pollQr(sid, left) {
  if (left <= 0) {
    $('#off-msg').className = 'err';
    $('#off-msg').textContent = '扫码超时，请重新生成二维码。';
    $('#off-qr-box').hidden = true;
    return;
  }
  try {
    const r = await fetch(apiUrl('/api/offline-qr'), {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({action: 'poll', session_id: sid}),
    });
    const j = await r.json();
    if (!r.ok || j.status === 'expired' || j.status === 'error') {
      $('#off-msg').className = 'err';
      $('#off-msg').textContent = j.error || j.msg || '扫码拉取失败';
      $('#off-qr-box').hidden = true;
      return;
    }
    if (j.status === 'synced') {
      $('#off-qr-box').hidden = true;
      $('#off-msg').className = 'ok';
      $('#off-msg').textContent = '已一次性提取 BLE 密钥 ' + (j.ble_key_count || 0) + ' 条，Mesh 设备 ' + (j.mesh_dev_count || 0) + ' 个，云端凭据已销毁。';
      loadOff().catch(() => {});
      loadBle().catch(() => {});
      return;
    }
    _qrTimer = setTimeout(() => pollQr(sid, left - 1), 2200);
  } catch (e) {
    $('#off-msg').className = 'err';
    $('#off-msg').textContent = String(e);
  }
}

$('#off-reload').addEventListener('click', () => loadOff().catch(() => {}));

$('#off-qr-btn').addEventListener('click', async () => {
  clearTimeout(_qrTimer);
  const btn = $('#off-qr-btn');
  btn.disabled = true;
  $('#off-msg').className = '';
  $('#off-msg').textContent = '获取小米扫码登录二维码中…';
  try {
    const r = await fetch(apiUrl('/api/offline-qr'), {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({action: 'start', region: ($('#off-region').value || 'cn').trim()}),
    });
    const j = await r.json();
    if (j.code === 401) {
      $('#off-msg').className = 'err';
      $('#off-msg').textContent = '需要管理密码解锁后才能发起扫码拉取。';
      promptAuth('请先输入管理密码解锁。');
      return;
    }
    if (r.ok && j.code === 0 && j.qr_rows && j.session_id) {
      drawQrRows(j.qr_rows);
      $('#off-msg').className = 'ok';
      $('#off-msg').textContent = '请用米家/小米账号扫码确认（完成后仅保存本地密钥）。';
      _qrTimer = setTimeout(() => pollQr(j.session_id, 60), 2000);
    } else {
      $('#off-msg').className = 'err';
      $('#off-msg').textContent = j.error || j.msg || '获取二维码失败';
    }
  } catch (e) {
    $('#off-msg').className = 'err';
    $('#off-msg').textContent = String(e);
  } finally {
    btn.disabled = false;
  }
});

$('#off-passcode-btn').addEventListener('click', async () => {
  const btn = $('#off-passcode-btn');
  btn.disabled = true;
  $('#off-msg').className = '';
  $('#off-msg').textContent = '读取本地极客版连接码…';
  try {
    const r = await fetch(apiUrl('/api/geek-passcode'), { method: 'POST' });
    const j = await r.json();
    if (j.code === 401) {
      $('#off-msg').className = 'err';
      $('#off-msg').textContent = '需要管理密码解锁后才能查看连接码。';
      promptAuth('请先输入管理密码解锁。');
      return;
    }
    if (r.ok && j.code === 0 && j.passcode) {
      $('#off-msg').className = 'ok';
      $('#off-msg').textContent = '极客版 6 位连接码: ' + j.passcode + (j.url ? (' · 地址 ' + j.url) : '');
    } else {
      $('#off-msg').className = 'err';
      $('#off-msg').textContent = j.error || j.msg || '未获取到连接码';
    }
  } catch (e) {
    $('#off-msg').className = 'err';
    $('#off-msg').textContent = String(e);
  } finally {
    btn.disabled = false;
  }
});

$('#off-ota-btn').addEventListener('click', async () => {
  const btn = $('#off-ota-btn');
  btn.disabled = true;
  $('#off-msg').className = '';
  $('#off-msg').textContent = '提交本地固件包更新请求…';
  try {
    const r = await fetch(apiUrl('/api/offline-ota'), { method: 'POST' });
    const j = await r.json();
    if (j.code === 401) {
      $('#off-msg').className = 'err';
      $('#off-msg').textContent = '需要管理密码解锁后才能应用固件更新。';
      promptAuth('请先输入管理密码解锁。');
      return;
    }
    const ok = r.ok && j.code === 0;
    $('#off-msg').className = ok ? 'ok' : 'err';
    $('#off-msg').textContent = ok
      ? ('已安排本地 OTA 更新（当前版本 ' + (j.pack_version || '未安装') + '），容器将自动验签替换并重启生效。')
      : (j.error || j.msg || '未找到可应用的本地固件包');
  } catch (e) {
    $('#off-msg').className = 'err';
    $('#off-msg').textContent = String(e);
  } finally {
    btn.disabled = false;
  }
});

$('#off-form').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const btn = $('#off-save');
  const payload = {
    offline_mode: $('#off-mode').checked,
    offline_standalone_primary: $('#off-promote').checked,
    geek_auto_login: $('#off-geek-auto').checked,
    net_key: $('#off-netkey').value.trim(),
    app_key: $('#off-appkey').value.trim(),
    iv_index: $('#off-iv').value.trim(),
    uni_address: Number($('#off-uni').value || 1),
    import_json: $('#off-json').value.trim(),
    clear_keys: $('#off-clear').checked,
  };
  btn.disabled = true;
  $('#off-msg').className = '';
  $('#off-msg').textContent = '保存离线配置中…';
  try {
    const r = await fetch(apiUrl('/api/offline-keys'), {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify(payload),
    });
    const j = await r.json();
    if (j.code === 401) {
      $('#off-msg').className = 'err';
      $('#off-msg').textContent = '需要管理密码解锁后才能保存离线配置。';
      promptAuth('请先输入管理密码解锁。');
      return;
    }
    const ok = r.ok && !j.error;
    $('#off-msg').className = ok ? 'ok' : 'err';
    $('#off-msg').textContent = ok ? '已保存并即时热重载离线密钥。' : (j.error || j.msg || '保存失败');
    if (ok) {
      $('#off-netkey').value = '';
      $('#off-appkey').value = '';
      $('#off-json').value = '';
      $('#off-clear').checked = false;
      renderOff(j);
      scheduleReload('ble', loadBle, 1500);
    }
  } catch (e) {
    $('#off-msg').className = 'err';
    $('#off-msg').textContent = String(e);
  } finally {
    btn.disabled = false;
  }
});

load().catch(() => {});
loadBle().catch(() => {});
loadLink().catch(() => {});
loadHa().catch(() => {});
loadOff().catch(() => {});
</script>
</body>
</html>
"""


def script_string(val: str) -> str:
    """JS string literal safe inside a <script> block.

    json.dumps alone is not enough: a value containing "</script>" would
    close the tag and inject markup (XSS via e.g. a crafted did in an error
    message). ensure_ascii already escapes U+2028/U+2029; escape <, >, & too.
    """
    return (
        json.dumps(str(val))
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
    )


def identity_page(msg: str = "", ok: bool | None = None) -> str | bytes:
    """填写身份 + 重置 Mesh. Secrets are never echoed."""
    if not msg:
        return _IDENTITY_HTML_BYTES
    cls = "ok" if ok else ("err" if ok is False else "")
    snippet = (
        "<script>document.addEventListener('DOMContentLoaded',function(){"
        "var m=document.getElementById('msg');if(!m)return;"
        f"m.className={script_string(cls)};m.textContent={script_string(msg)};"
        "});</script></body>"
    )
    return IDENTITY_HTML.replace("</body>", snippet, 1)


_HOME_HTML_BYTES = HOME_HTML.encode("utf-8")
_IDENTITY_HTML_BYTES = IDENTITY_HTML.encode("utf-8")
_IDENTITY_RAW_LEN = len(_IDENTITY_HTML_BYTES)
_IDENTITY_HTML_GZIP = gzip.compress(_IDENTITY_HTML_BYTES, compresslevel=6)


# Fixed, pure-ASCII body for a payload that cannot be encoded at all. Same
# {"code", "msg"} shape as every other error reply here, so a client that
# parses one still reads a failure rather than nothing.
UNENCODABLE_REPLY = b'{"code": 500, "msg": "reply could not be encoded"}'


def reply_bytes(payload: dict) -> bytes | None:
    """`payload` as utf-8 JSON bytes, or None when it cannot become them.

    Never raises. `_json` was `json.dumps(payload, ensure_ascii=False)
    .encode()`, and both halves of that can fail on a value the payload
    legitimately carries.

    utf-8 has no encoding for a lone surrogate and JSON has: json.loads reads
    the escape `"\\ud800"` back as a one-character str holding U+D800, so any
    `\\udXXX` escape in a hand-edited dinfo.json, in inventory.json, in a CAP
    topo/devicelist body or in a POST body reaches here intact — and
    ensure_ascii=False puts it straight into the text, where .encode() raised
    UnicodeEncodeError. That is the one thing the request path may not do (see
    the module docstring): the handler has sent nothing at that point, so the
    peer got a dropped connection with no reply at all. It was reachable
    without a stok — a `model` with one escape in it made
    api/xqsystem/init_info, the endpoint-discovery read the App does first,
    answer nothing, so the shim read as dead.

    ensure_ascii=True is the retry rather than a replace-errors handler for
    the reason lib/identity_store.py _dump_json() gives: it escapes the
    surrogate back to `\\ud800`, which is ASCII, and the client's parser reads
    exactly the character that came in. No field is lost, and an ordinary
    reply keeps its readable Chinese values because only the retry escapes
    non-ASCII.

    allow_nan=False because this is a protocol reply. json.loads accepts
    `Infinity`, `-Infinity` and `NaN` as extensions (RFC 8259 §6 defines no
    such literals) and json.dumps writes the same tokens back out, so a float
    that reached a reply field would have produced a 200 whose body no
    conforming parser can read. ot/mock_ot.py and lib/jsonout.py encode their
    documents with the same setting for the same reason. TypeError and
    RecursionError join it: `default=` is deliberately not set here, and a
    deeply nested body that json.loads accepted can still exceed the
    recursion limit on the way back out.
    """
    for ascii_only in (False, True):
        try:
            text = json.dumps(payload, ensure_ascii=ascii_only, allow_nan=False, separators=(",", ":"))
        except (TypeError, ValueError, RecursionError):
            return None
        try:
            return text.encode("utf-8")
        except UnicodeEncodeError:
            continue
    return None


class BadRequest(Exception):
    """Malformed request body/framing. http/code/msg drive the error reply."""

    def __init__(self, http: int, msg: str, code: int | None = None):
        super().__init__(msg)
        self.http = http
        self.code = code if code is not None else http
        self.msg = msg


class _RequestReader(io.RawIOBase):
    """The read side of one connection under a single deadline.

    socketserver arms Handler.timeout on the socket once, with settimeout(),
    and that is a per-operation budget: every recv the request costs gets the
    whole 30s over again. Reading a request is many recvs — the request line,
    up to 100 header lines of up to 64 KiB each, then the body — so a peer
    that sends one byte per pass and then waits paid 30s per byte for a
    handler thread, on a route that needs no stok. MAX_CONNECTIONS bounds how
    many such threads exist at once; nothing bounded how long one lasts.

    So the timeout is armed here instead, before each recv, with what is left
    of one monotonic deadline for the whole request — the same shape
    lan/miio_probe.py read_reply() gives the probe's 2s. A peer trickling
    bytes now only spends the budget faster: past the deadline this raises
    TimeoutError, which BaseHTTPRequestHandler.handle_one_request already
    answers with one bounded "Request timed out" line, and _body() turns into
    a 408 for the peer.

    One deadline per connection is one per request: every reply this module
    sends carries Connection: close.

    The write side shares the socket, so the timeout goes back to
    `idle_timeout` after each read: a reply must get its own budget however
    little of the read budget is left when we start writing it. What bounds
    that one is _ReplyWriter, which arms the same socket for itself.
    """

    def __init__(self, sock, budget: float, idle_timeout: float | None,
                 now=time.monotonic):
        super().__init__()
        self._sock = sock
        self._now = now
        self._idle = idle_timeout
        self.deadline = now() + float(budget)

    def readable(self) -> bool:
        return True

    def readinto(self, buf):
        left = self.deadline - self._now()
        if left <= 0:
            raise TimeoutError("request read budget spent")
        # Still no more than one idle_timeout in a single recv, so a
        # connection that goes quiet is dropped as early as it always was.
        self._sock.settimeout(left if self._idle is None else min(left, self._idle))
        try:
            return self._sock.recv_into(buf)
        finally:
            try:
                self._sock.settimeout(self._idle)
            except OSError:  # pragma: no cover - the socket is already gone
                pass


class _ReplyWriter(io.RawIOBase):
    """The write side of one connection under a single deadline per reply.

    _RequestReader bounded the read half and left this one as it was, which
    means Handler.timeout — armed once by socketserver — was still all that
    stood behind it, and on this half that is a per-*sendall* ceiling.
    CPython builds one deadline inside a sendall() call, so a single write is
    bounded; a reply is not one write. It is the header block and then the
    body, so a peer that completes a request and then stops reading collected
    30s for the first and 30s more for the second, after the read budget had
    already been spent in full. Two of the routes that reach this need no
    stok, MAX_CONNECTIONS of those threads can exist at once, and the reply a
    slow reader is holding is also a slot the drain waits on at shutdown.

    So the reply gets one deadline of its own: armed when the reply starts and
    recomputed before every send, the shape _RequestReader gives the read
    half. Past it this raises TimeoutError, which _send() already answers by
    closing the connection and which handle_error() reports as a peer that
    hung up — the same ending a reset in the middle of a reply has always had.

    "When the reply starts" is send_response_only(), not the first write:
    every reply on this handler goes through it — ours, send_error()'s, and
    the 100-continue that BaseHTTPRequestHandler answers an `Expect` header
    with before it reads the body. That last one is a reply on its own, so a
    client that waits for it (curl does, for any body over 1 KiB) and then
    spends the read budget trickling must not have charged that time to the
    budget for its actual answer. Arming on the first write instead does
    exactly that.

    The socket timeout is left where the last send put it. Nothing reads
    through it afterwards: _RequestReader arms every recv itself, and every
    reply here carries Connection: close.
    """

    def __init__(self, sock, budget: float, now=time.monotonic):
        super().__init__()
        self._sock = sock
        self._now = now
        self._budget = float(budget)
        self.deadline: float | None = None

    def writable(self) -> bool:
        return True

    def start_reply(self) -> None:
        """Give the reply that is starting now the whole budget."""
        self.deadline = self._now() + self._budget

    def write(self, data):
        # A write with no reply before it still gets a budget rather than the
        # per-send one: this class is the bound, not the bookkeeping around it.
        if self.deadline is None:
            self.start_reply()
        left = self.deadline - self._now()
        if left <= 0:
            raise TimeoutError("reply write budget spent")
        self._sock.settimeout(left)
        self._sock.sendall(data)
        with memoryview(data) as view:
            return view.nbytes


# Error reply contract:
#   * endpoints mirrored from 202 (api/xqsystem, api/xqnetwork, api/misystem
#     and unknown paths) answer HTTP 200 with {"code": N, "msg": ...} exactly
#     like the real router (401-in-200 is not an existence oracle there);
#   * local-only routes (/api/save, /api/mesh-reset, malformed requests)
#     answer the real HTTP status with {"code": N, "error": ..., "msg": ...}.
class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "nginx"
    sys_version = ""
    # Drop clients that stall mid-request instead of pinning a thread forever.
    # Per recv, which is why REQUEST_READ_BUDGET exists as well.
    timeout = 30

    def setup(self) -> None:
        """Set connection timeout and bounded _RequestReader / _ReplyWriter without double makefile()."""
        self.connection = self.request
        if self.timeout is not None:
            self.connection.settimeout(self.timeout)
        try:
            self.connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass
        rbuf = self.rbufsize if self.rbufsize and self.rbufsize > 0 else io.DEFAULT_BUFFER_SIZE
        self.rfile = io.BufferedReader(
            _RequestReader(self.connection, REQUEST_READ_BUDGET, self.timeout),
            rbuf,
        )
        self.wfile = _ReplyWriter(self.connection, REPLY_WRITE_BUDGET)

    def send_response_only(self, code, message=None) -> None:
        """Where every reply on this handler begins, so where its budget does.

        Ours go through _send(), but send_error()'s and the 100-continue that
        answers an `Expect` header do not, and all three land here first. See
        _ReplyWriter for why the budget cannot start at the first write.
        """
        self.wfile.start_reply()
        super().send_response_only(code, message)

    def log_message(self, fmt: str, *args) -> None:
        # log() redacts stok values and strips control chars; the length is
        # this line's own problem, because the request line it formats is
        # the peer's and BaseHTTPRequestHandler will hand us 64 KiB of it.
        line = fmt % args
        if len(line) > MAX_LOG_LINE:
            line = line[:MAX_LOG_LINE] + "..."
        access_log(line)

    def _send(self, raw: bytes, content_type: str, code: int = 200, *, precompressed: bool = False) -> None:
        send_gzip = precompressed
        if (
            not precompressed
            and code == 200
            and len(raw) > 1024
            and content_type.startswith(("text/", "application/json"))
            and "gzip" in (self.headers.get("Accept-Encoding") or "").lower()
        ):
            gz = gzip.compress(raw, compresslevel=6)
            if len(gz) < len(raw):
                raw = gz
                send_gzip = True
        try:
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(raw)))
            if send_gzip:
                self.send_header("Content-Encoding", "gzip")
                self.send_header("Vary", "Accept-Encoding")
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Connection", "close")
            self.close_connection = True
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(raw)
        except (BrokenPipeError, ConnectionResetError, TimeoutError, socket.timeout):
            self.close_connection = True

    def _json(self, payload: dict, code: int = 200,
              content_type: str = "application/json; charset=utf-8") -> None:
        raw = reply_bytes(payload)
        if raw is None:
            log(f"reply for {self.command} could not be encoded; answering 500")
            raw, code = UNENCODABLE_REPLY, 500
        self._send(raw, content_type, code)

    def _html(self, body: str | bytes = _HOME_HTML_BYTES, code: int = 200) -> None:
        raw = body if isinstance(body, bytes) else body.encode("utf-8")
        self._send(raw, "text/html; charset=utf-8", code)

    def _is_loopback(self) -> bool:
        peer = (self.client_address[0] if self.client_address else "") or ""
        return peer in ("127.0.0.1", "::1", "::ffff:127.0.0.1")

    def _wants_json(self) -> bool:
        ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
        accept = (self.headers.get("Accept") or "").lower()
        return ctype == "application/json" or "application/json" in accept

    def _csrf_ok(self) -> bool:
        """Origin/Referer must match us when present.

        Loopback peers are trusted, but a browser on this host can still be
        made to POST here from a hostile page — its Origin gives that away.
        Requests without Origin/Referer (curl, the app, tests) pass.

        "Us" is a host *and* a port, and both halves are decided here rather
        than taken from the request. Only a peer that already reached
        127.0.0.1 gets this far (see _deny_identity_write), so the origin
        that can legitimately be talking to us is a loopback one on the port
        we are actually listening on — nothing else.

        Loopback-only origin check (see _deny_identity_write) requires the actual
        listening loopback host and port, rather than trusting Origin == Host, so
        neither DNS-rebinding pages nor unrelated local services/dev servers can
        write identity.
        shortcut skipped that check entirely whenever Host agreed, which any
        non-browser client can arrange.

        So: no shortcut. An origin is a scheme-host-port triple, and both
        the host and the port are compared against what this server is,
        never against what the request says it is.
        """
        src = (self.headers.get("Origin") or "").strip()
        if not src:
            src = (self.headers.get("Referer") or "").strip()
        if not src:
            return True
        if src.lower() == "null":  # opaque origin: sandboxed iframe, data: URL
            return False
        try:
            parsed = urlparse(src)
        except ValueError:
            return False
        if parsed.scheme not in ("http", "https"):
            return False
        hostname = (parsed.hostname or "").lower()
        if hostname not in ("127.0.0.1", "localhost", "::1"):
            return False
        try:
            # .port is parsed lazily and raises on "http://127.0.0.1:notaport".
            port = parsed.port
        except ValueError:
            return False
        if port is None:
            # No explicit port means the scheme's default, which is what a
            # browser omits when the panel is served on :80.
            port = 443 if parsed.scheme == "https" else 80
        return port == self._served_port()

    def _served_port(self) -> int:
        """The port this request actually arrived on.

        Not the module-level PORT: that is the *configured* port, and the
        socket may be bound elsewhere (port 0 in the tests, a caller
        constructing BoundedHTTPServer directly). Comparing an Origin against
        a port we are not listening on would reject the real panel and accept
        nothing useful.
        """
        try:
            return int(self.server.server_address[1])
        except (AttributeError, IndexError, TypeError, ValueError):
            return PORT

    def _deny_identity_write(self, tok: str) -> bool:
        """Auth for state-changing local routes. True = denied (reply sent).

        A valid stok is its own CSRF defense (unguessable, in the path).
        The loopback shortcut additionally requires a same-origin (or
        absent) Origin/Referer.
        """
        if stok_valid(tok):
            return False
        if not self._is_loopback():
            self._unauthorized()
            return True
        if not self._csrf_ok():
            msg = "cross-origin request rejected"
            self._json({"code": 403, "error": msg, "msg": msg}, code=403)
            return True
        return False

    _IDENTITY_ALLOWED = frozenset(_PUBLIC_KEYS) | frozenset(_SECRET_KEYS) | frozenset({"bound", "luci_password"})

    def _identity_payload(self, body: dict) -> dict:
        """Only identity fields reach the store. Extra flags are dropped.

        Only declared identity keys reach the store; extra flags (allow_production,
        allow_primary, role, mesh_role, has_key, has_token) are stripped here so
        every HTTP writer shares one allowlist. luci_password stays local.
        """
        payload = {key: body[key] for key in body if key in self._IDENTITY_ALLOWED}
        if "bound" in payload:
            payload["bound"] = _flag(payload, "bound")
        return payload

    @staticmethod
    def _store_error(exc: OSError) -> str:
        """One line for a write the store could not take.

        A read-only or full identity/current, or another process holding
        the flock (TimeoutError is an OSError). Distinct from the 403 a
        refused *body* gets: nothing is wrong with the request, and
        repeating it once the store is free is the right thing to do.
        """
        access_log(f"identity write failed ({exc})")
        return f"identity store is not writable: {exc}"

    def _identity_write(self, tok: str, body: dict) -> None:
        if self._deny_identity_write(tok):
            return
        payload = self._identity_payload(body)
        try:
            validate_identity(payload)
            # hub.yaml lan_plane.allow_production_identity is the sole switch;
            # request-body flags are never ORed with it.
            save_identity(payload)
        except ValueError as exc:
            if self._wants_json():
                self._json({"code": 403, "error": str(exc), "msg": str(exc)})
            else:
                self._html(identity_page(str(exc), ok=False))
            return
        except OSError as exc:
            msg = self._store_error(exc)
            if self._wants_json():
                self._json({"code": 503, "error": msg, "msg": msg}, code=503)
            else:
                self._html(identity_page(msg, ok=False), code=503)
            return
        log("identity slot written via luci shim")
        if self._wants_json():
            self._json(miio_ot_state())
            return
        self._html(identity_page("已写入 identity/current。", ok=True))

    def _identity_api_save(self, tok: str, body: dict) -> None:
        if self._deny_identity_write(tok):
            return
        payload = self._identity_payload(body)
        try:
            validate_identity(payload)
            # hub.yaml lan_plane.allow_production_identity is the sole switch;
            # request-body flags are never ORed with it.
            save_identity(payload)
        except ValueError as exc:
            self._json({"code": 403, "error": str(exc), "msg": str(exc)}, code=403)
            return
        except OSError as exc:
            msg = self._store_error(exc)
            self._json({"code": 503, "error": msg, "msg": msg}, code=503)
            return
        log("identity slot written via luci shim")
        self._json(public_state())

    def _mesh_reset(self, tok: str) -> None:
        if self._deny_identity_write(tok):
            return
        try:
            state = mesh_reset()
        except OSError as exc:
            # mesh_role.reset() writes mesh_role.json through tmp +
            # os.replace, so the data directory being read-only or full
            # raises here — the same ending the identity writes above had.
            msg = f"mesh role could not be reset: {exc}"
            access_log(msg)
            self._json({"code": 503, "error": msg, "msg": msg}, code=503)
            return
        self._json(state)

    def _ble_gateway_save(self, tok: str, body: dict) -> None:
        if self._deny_identity_write(tok):
            return
        try:
            state = save_ble_gateway(body)
        except ValueError as exc:
            msg = str(exc)
            self._json({"code": 400, "error": msg, "msg": msg}, code=400)
            return
        except OSError as exc:
            msg = f"ble gateway config could not be saved: {exc}"
            access_log(msg)
            self._json({"code": 503, "error": msg, "msg": msg}, code=503)
            return
        log("BLE gateway config written via luci shim")
        self._json(state)

    def _ha_bridge_save(self, tok: str, body: dict) -> None:
        if self._deny_identity_write(tok):
            return
        try:
            state = save_ha_bridge(body)
        except ValueError as exc:
            msg = str(exc)
            self._json({"code": 400, "error": msg, "msg": msg}, code=400)
            return
        except OSError as exc:
            msg = f"ha bridge config could not be saved: {exc}"
            access_log(msg)
            self._json({"code": 503, "error": msg, "msg": msg}, code=503)
            return
        log("HA MQTT bridge config written via luci shim")
        self._json(state)

    def _unihome_link_save(self, tok: str, body: dict) -> None:
        if self._deny_identity_write(tok):
            return
        try:
            state = save_unihome_link(body)
        except ValueError as exc:
            msg = str(exc)
            self._json({"code": 400, "error": msg, "msg": msg}, code=400)
            return
        except OSError as exc:
            msg = f"unihome link config could not be saved: {exc}"
            access_log(msg)
            self._json({"code": 503, "error": msg, "msg": msg}, code=503)
            return
        log("UniHome link config written via luci shim")
        self._json(state)

    def _ha_mesh_cmd(self, tok: str, body: dict) -> None:
        if self._deny_identity_write(tok):
            return
        try:
            ok, reason = ha_mqtt.bridge().dispatch_mesh_command(body)
        except Exception as exc:
            msg = f"mesh command failed: {type(exc).__name__}"
            access_log(msg)
            self._json({"code": 500, "error": msg, "msg": msg}, code=500)
            return
        code = 200 if ok else 400
        self._json({"code": 0 if ok else 400, "ok": ok, "msg": reason}, code=code)

    def _offline_keys_save(self, tok: str, body: dict) -> None:
        if self._deny_identity_write(tok):
            return
        try:
            state = save_offline_keys(body)
        except ValueError as exc:
            msg = str(exc)
            self._json({"code": 400, "error": msg, "msg": msg}, code=400)
            return
        except OSError as exc:
            msg = f"offline keys could not be saved: {exc}"
            access_log(msg)
            self._json({"code": 503, "error": msg, "msg": msg}, code=503)
            return
        log("offline mode/keys updated via luci shim")
        self._json(state)

    def _offline_qr(self, tok: str, body: dict) -> None:
        if self._deny_identity_write(tok):
            return
        action = str(body.get("action") or "").strip().lower()
        if action == "start":
            try:
                res = offline.start_qr_login(str(body.get("region") or "cn"))
            except ValueError as exc:
                msg = str(exc)
                self._json({"code": 400, "error": msg, "msg": msg}, code=400)
                return
            except Exception as exc:  # noqa: BLE001
                msg = f"qr login start failed: {type(exc).__name__}: {exc}"
                self._json({"code": 502, "error": msg, "msg": msg}, code=502)
                return
            self._json(res)
            return
        if action == "poll":
            res = offline.poll_qr_and_sync(str(body.get("session_id") or ""))
            if res.get("status") == "synced":
                _reload_offline_listeners()
                log("offline keys synced via one-shot QR login")
            status = 200 if res.get("code", 0) == 0 else (404 if res.get("code") == 404 else 502)
            self._json(res, code=status)
            return
        self._json({"code": 400, "error": "invalid action: expected start or poll"}, code=400)

    def _geek_passcode(self, tok: str) -> None:
        if self._deny_identity_write(tok):
            return
        res = offline.request_geek_passcode()
        self._json(res, code=200 if res.get("code") == 0 else 503)

    def _offline_ota(self, tok: str) -> None:
        if self._deny_identity_write(tok):
            return
        try:
            res = offline.trigger_local_ota()
        except ValueError as exc:
            msg = str(exc)
            self._json({"code": 400, "error": msg, "msg": msg}, code=400)
            return
        except OSError as exc:
            msg = f"offline OTA trigger failed: {exc}"
            access_log(msg)
            self._json({"code": 503, "error": msg, "msg": msg}, code=503)
            return
        log("scheduled offline/local firmware OTA via luci shim")
        self._json(res)

    # 202 answers HTTP 200 + code 401 for anything without a stok,
    # including paths that do not exist. Mirror that exactly.
    def _unauthorized(self) -> None:
        self._json({"code": 401, "msg": "Invalid token"})

    def _split(self) -> tuple[str, str | None, bool]:
        """Return (stok, api_path, via_luci) from the request path.

        api_path is None for malformed paths (control chars / NUL, or dot
        segments left after normalization). Routes are matched only against
        the normalized form, so `//`, `/./` and `%2e%2e` tricks cannot reach
        a different handler than the literal path would. Nothing here ever
        touches the filesystem.

        via_luci is True after stripping /cgi-bin/luci or /cgi-bin/luci.ubus.
        Sidecar-only routes (/api/save, /api/state, /api/mesh-reset) require
        no LuCI prefix and reject prefix spoofing; /identity stays aliased
        under the prefix for bookmarks.
        """
        # Unquote first so `%3Bstok=` matches the same as literal `;stok=`.
        try:
            path = unquote(urlparse(self.path).path)
        except ValueError:
            return "", None, False
        if _LOG_CTRL_RE.search(path):
            return "", None, False
        path = posixpath.normpath("/" + path.lstrip("/"))
        if ".." in path.split("/"):
            return "", None, False
        via_luci = False
        for prefix in ("/cgi-bin/luci.ubus", "/cgi-bin/luci"):
            if path == prefix or path.startswith(prefix + "/"):
                path = path[len(prefix):]
                via_luci = True
                break
        tok = ""
        if path.startswith("/;stok="):
            tok, _, rest = path[len("/;stok="):].partition("/")
            path = "/" + rest
        return tok, path.strip("/"), via_luci

    def _content_length(self) -> int:
        """The declared body size, in ascii decimal digits.

        `int(...)` is not the grammar, for the reason _port() gives about
        every other number this module reads: it accepts a leading sign,
        surrounding whitespace, PEP 515 underscores and non-ascii decimal
        digits, so `Content-Length: +5`, `1_0` and the fullwidth `５` each
        declared a length nobody wrote. It is also unbounded, and python
        refuses to convert a digit run longer than
        sys.int_info.str_digits_check_threshold — a ValueError raised inside
        the guard, from the one expression written to keep it out.

        Two Content-Length headers that disagree is a framing ambiguity, and
        the answer to one is to refuse rather than pick. Nothing was
        exploitable here — every reply carries Connection: close and the
        handler never reuses the connection — but a body whose length the
        request cannot agree on is not a body to read.
        """
        values = self.headers.get_all("Content-Length") or []
        if not values:
            return 0
        text = str(values[0]).strip()
        if any(str(other).strip() != text for other in values[1:]):
            raise BadRequest(400, "conflicting Content-Length")
        if not text:
            return 0
        if not (text.isascii() and text.isdigit()) or len(text) > MAX_LENGTH_DIGITS:
            raise BadRequest(400, "invalid Content-Length")
        return int(text)

    def _transfer_encoding_refused(self) -> None:
        """Refuse any Transfer-Encoding at all. This server frames on length.

        `self.headers.get("Transfer-Encoding")` was two things that are not
        the same: the *first* value of the header, and a truthiness test on
        it. Both halves let a chunked request through.

        get() returns values[0] and drops the rest, so
        `Transfer-Encoding: \\r\\nTransfer-Encoding: chunked` handed the guard
        an empty string, which is falsy — and the request walked on to
        _content_length(), which found no Content-Length, returned 0, and left
        _body() parsing `b""` as `{}`. So a POST that declared a chunked body
        was answered 200 on a body the peer never sent: `/api/save` ran and
        logged an identity write for a request whose fields were still sitting
        unread in the socket. Nothing here was smuggleable — every reply sets
        Connection: close and close_connection, and there is no proxy in front
        of this listener — but "pick the first of two framings" is the shape
        _content_length() one method down already refuses outright, and it is
        one header away.

        Presence and not value, because the value has no bearing on the
        answer: this handler reads a body only through Content-Length, so
        `identity`, `chunked`, a blank and anything else are all equally
        unservable. That also means there is no spelling left to get past —
        the guard no longer parses the field it refuses.

        A conforming client does not send this header to a server that never
        advertised it (http.client does not unless asked), so nothing
        legitimate loses a request here.
        """
        if self.headers.get_all("Transfer-Encoding"):
            raise BadRequest(411, "Content-Length required")

    def _body(self) -> dict:
        """Parse a JSON or form POST body. Raises BadRequest on abuse."""
        self._transfer_encoding_refused()
        n = self._content_length()
        if n > MAX_BODY_BYTES:
            raise BadRequest(413, "request body too large")
        try:
            raw = self.rfile.read(n) if n else b""
        # The read budget for the whole request, spent here rather than in the
        # headers (see _RequestReader). A peer that declares a body and then
        # trickles it gets an answer and a closed connection instead of a
        # thread for as long as it keeps sending.
        except (TimeoutError, socket.timeout):
            raise BadRequest(408, "request body timed out") from None
        if len(raw) < n:
            raise BadRequest(400, "truncated request body")
        ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
        if ctype == "application/json":
            try:
                data = json.loads(raw or b"{}")
            # RecursionError, not only the parse errors: a few thousand
            # nested brackets fit easily inside MAX_BODY_BYTES and overflow
            # the interpreter stack instead of failing to parse. This runs
            # before any auth check — every POST route reads its body here
            # first — so without it an unauthenticated peer got the handler
            # to raise, which dropped the connection with no response and
            # printed a full traceback. That traceback does not go through
            # the bounded access log, so it was also a way to choose how
            # much this container logs. ot/mock_ot.py guards its own
            # decoder for the same reason.
            except (json.JSONDecodeError, UnicodeDecodeError, RecursionError):
                raise BadRequest(400, "invalid JSON body") from None
            if not isinstance(data, dict):
                raise BadRequest(400, "JSON body must be an object")
            return data
        try:
            # keep_blank_values, because the two encodings of a body have to
            # mean the same thing. IdentityStore.save_public() writes a public
            # field when the key is *in* the body — `{"mac": ""}` clears the
            # stored mac, `{}` keeps it — and validate_identity() is written
            # around that distinction ("Empty values pass through"). parse_qs
            # drops a blank value by default, so `mac=` arrived here as no key
            # at all: the same request that clears the field as JSON was a
            # write of nothing as a form, answered with the panel's 已写入 and
            # the old value still stored. An HTML form submits every one of
            # its boxes, empty ones included, which is what the form branch of
            # _identity_write() is here to serve.
            #
            # The secrets keep their documented "留空保持原值": save_public()
            # stores a secret only when it is truthy, so a blank miot_key or
            # token is still no write rather than an erasure. luci_password
            # is the same: empty keeps identity/current/luci_password.
            fields = parse_qs(raw.decode("utf-8", "replace"),
                              keep_blank_values=True,
                              max_num_fields=MAX_FORM_FIELDS)
        except ValueError:
            raise BadRequest(400, "too many form fields") from None
        return {k: v[0] for k, v in fields.items()}

    def _bad_request(self, exc: BadRequest) -> None:
        self._json({"code": exc.code, "error": exc.msg, "msg": exc.msg},
                   code=exc.http)

    def do_HEAD(self) -> None:
        self.do_GET()

    def do_GET(self) -> None:
        tok, api, via_luci = self._split()
        if api is None:
            self._bad_request(BadRequest(400, "malformed path"))
            return
        if api in ("api/xqsystem/init_info", "api/xqsystem/fac_info"):
            # 202 serves these as text/html even though the body is JSON.
            self._json(init_info() if api.endswith("init_info") else fac_info(),
                       content_type="text/html; charset=utf-8")
            return
        if api == "api/misystem/topo_graph":
            self._json(topo_graph())
            return
        if api in _UI_API:
            self._html()
            return
        if api == "identity":
            if (
                "gzip" in (self.headers.get("Accept-Encoding") or "").lower()
                and len(_IDENTITY_HTML_GZIP) < _IDENTITY_RAW_LEN
            ):
                self._send(_IDENTITY_HTML_GZIP, "text/html; charset=utf-8", 200, precompressed=True)
            else:
                self._html(identity_page())
            return
        if api == "api/state" and not via_luci:
            self._json(public_state())
            return
        if api == "api/ble-gateway" and not via_luci:
            self._json(ble_gateway_state())
            return
        if api == "api/ha-bridge" and not via_luci:
            self._json(ha_bridge_state())
            return
        if api == "api/unihome-link" and not via_luci:
            self._json(unihome_link_state())
            return
        if api == "api/offline-keys" and not via_luci:
            self._json(offline_keys_state())
            return
        if not stok_valid(tok):
            self._unauthorized()
            return
        if api == "api/xqsystem/get_miot_did":
            state = miio_ot_state()
            self._json({"code": 0, "did": state["did"], "mac": state["mac"],
                        "model": state["model"], "bound": state["bound"]})
            return
        if api == "api/xqsystem/miio_ot":
            self._json(miio_ot_state())
            return
        if api == "api/misystem/status":
            # One store read, not two: each one takes the identity flock and
            # parses dinfo.json plus secrets.json.
            miot = miio_ot_state()
            self._json({"code": 0, "upTime": f"{time.monotonic():.2f}",
                        "hardware": {"mac": miot["mac"],
                                     "platform": platform_props().get("ro.sys.model", ""),
                                     "version": ROMVERSION,
                                     "sn": profile()["id"]},
                        "miot": miot})
            return
        if api == "api/misystem/newstatus":
            self._json(newstatus())
            return
        if api == "api/xqnetwork/wifi_detail_all":
            self._json(wifi_detail_all())
            return
        if api in _MESH_DEVICELIST:
            self._json(lan_devicelist_payload())
            return
        if api in _MESH_SCAN:
            snap = mesh_snapshot()
            self._json(as_scan_mesh_node(_dict_rows(snap.get("rows"))))
            return
        if api == "api/xqnetwork/get_mesh_info":
            snap = mesh_snapshot()
            local = snap.get("local")
            self._json(as_mesh_info(_dict_rows(snap.get("rows")),
                                    local if isinstance(local, dict) else {}))
            return
        # Bounded: it is a second line about a request the access log has
        # already written one for, and the path in it is the peer's.
        access_log(f"unhandled GET {api[:200]}")
        self._json({"code": 404, "msg": "not implemented in shim"})

    def do_POST(self) -> None:
        tok, api, via_luci = self._split()
        if api is None:
            self._bad_request(BadRequest(400, "malformed path"))
            return
        try:
            body = self._body()
        except BadRequest as exc:
            self._bad_request(exc)
            return
        if api == "api/xqsystem/login":
            self._login(body)
            return
        if api == "identity":
            self._identity_write(tok, body)
            return
        if api == "api/save" and not via_luci:
            self._identity_api_save(tok, body)
            return
        if api == "api/mesh-reset" and not via_luci:
            self._mesh_reset(tok)
            return
        if api == "api/ble-gateway" and not via_luci:
            self._ble_gateway_save(tok, body)
            return
        if api == "api/ha-bridge" and not via_luci:
            self._ha_bridge_save(tok, body)
            return
        if api == "api/unihome-link" and not via_luci:
            self._unihome_link_save(tok, body)
            return
        if api == "api/ha-mesh-cmd" and not via_luci:
            self._ha_mesh_cmd(tok, body)
            return
        if api == "api/offline-keys" and not via_luci:
            self._offline_keys_save(tok, body)
            return
        if api == "api/offline-qr" and not via_luci:
            self._offline_qr(tok, body)
            return
        if api == "api/geek-passcode" and not via_luci:
            self._geek_passcode(tok)
            return
        if api == "api/offline-ota" and not via_luci:
            self._offline_ota(tok)
            return
        if not stok_valid(tok):
            self._unauthorized()
            return
        if api == "api/xqsystem/miio_ot":
            try:
                # _identity_payload normalizes `bound` via _flag() so string
                # falsy values like "false" store as unbound rather than truthy.
                payload = self._identity_payload(body)
                validate_identity(payload)
                save_identity(payload)
            except ValueError as exc:
                self._json({"code": 403, "msg": str(exc)})
                return
            except OSError as exc:
                # Mirrored endpoint: HTTP 200 with the code in the body, the
                # way 202 answers. See the error reply contract above.
                self._json({"code": 503, "msg": self._store_error(exc)})
                return
            log("identity slot written via luci shim")
            self._json(miio_ot_state())
            return
        if api == "api/xqnetwork/add_mesh_node":
            self._json({"code": 403, "msg": "mesh join disabled"})
            return
        self._json({"code": 404, "msg": "not implemented in shim"})

    def _login(self, body: dict) -> None:
        source = (self.client_address[0] if self.client_address else "") or "?"
        loopback = self._is_loopback()
        if loopback and not self._csrf_ok():
            msg = "cross-origin request rejected"
            self._json({"code": 403, "error": msg, "msg": msg}, code=403)
            return
        nonce = str(body.get("nonce") or "")
        given = str(body.get("password") or "")
        user = str(body.get("username") or "admin")
        if not nonce or not given or user != "admin":
            LOGIN_THROTTLE.fail(source, loopback_peer=loopback)
            self._json({"code": 401, "msg": "Invalid login"})
            return
        # One read: this route needs no stok, so a peer guessing in a loop
        # was opening identity/current/luci_password twice per attempt.
        pwd = password()
        expect = hash_password(nonce, pwd, 1)
        legacy = hash_password(nonce, pwd, 0)
        # Bytes, not str: compare_digest raises TypeError on a str holding a
        # non-ASCII character, and `given` is whatever the JSON body said.
        # Both digests are hex, so the encoding costs nothing on the side
        # that decides.
        sent = _utf8(given)
        if not (hmac.compare_digest(sent, _utf8(expect))
                or hmac.compare_digest(sent, _utf8(legacy))):
            delay = LOGIN_THROTTLE.fail(source, loopback_peer=loopback)
            # No credential material in this line: delay only.
            login_log(f"login refused (bad password hash); throttled {delay:.1f}s")
            self._json({"code": 401, "msg": "Invalid login"})
            return
        LOGIN_THROTTLE.ok(source)
        tok = new_stok()
        self._json({"code": 0, "token": tok,
                    "url": f"/cgi-bin/luci/;stok={tok}/web/home"})


def _grace_seconds(value) -> float:
    """`value` as a wait in [0, MAX_DRAIN_GRACE] seconds. Never raises.

    `float(grace)` in drain() was neither a floor nor a bound, and the grace is
    the one number in this module that comes from a caller:

      * NaN compares false against everything, so `left <= 0` was never true
        and the loop slept 0.02s at a time for as long as any connection was
        live. That is the unbounded wait drain() exists to replace, on the
        SIGTERM path, where this process is on a supervisor's clock and not on
        a peer's — the same shape lib/miio_discover.py _seconds() refuses next
        to its settimeout();
      * inf is that same loop, spelled as a wait nobody can be asked to make;
      * a value float() will not read — a str, None, an int too large for a
        double — raised TypeError, ValueError or OverflowError out of
        server_close(), i.e. a traceback where an orderly shutdown was the
        whole point.

    An unusable grace is 0.0 rather than DRAIN_GRACE: a caller that cannot say
    how long to wait has not asked to wait, and the handler threads are
    daemons that die with the process either way. drain() still reports what
    was in flight, so the operator gets the line.
    """
    try:
        seconds = float(value)
    except (TypeError, ValueError, OverflowError):
        return 0.0
    if seconds != seconds:  # NaN
        return 0.0
    return min(max(seconds, 0.0), MAX_DRAIN_GRACE)


class BoundedHTTPServer(wake_loop.WakeableHTTPServerMixin, ThreadingHTTPServer):
    """ThreadingHTTPServer that refuses connections past a ceiling.

    The mixin spawns a thread per accept and counts none of them. Handler
    sets a 30s timeout, so a peer that connects and sends nothing is at
    least not permanent — but it still holds a thread and its stack for
    30s, and nothing said no to the next one. Slow-loris the login route
    (which sleeps up to LoginThrottle.MAX_DELAY per failure, on the
    handler thread) and that ceiling is what stands between a LAN peer and
    the process's thread limit.

    The last `loopback_reserved` slots are for 127.0.0.1 only, so filling
    the pool from the LAN — which needs a non-loopback LUCI_BIND in the
    first place — cannot lock the operator out of the identity panel.

    Refusals are counted and logged at most once per _REFUSE_LOG_EVERY
    seconds: one line per refused connection would be the same
    amplification with the log file as the target.
    """

    daemon_threads = True
    request_queue_size = max(128, MAX_CONNECTIONS)
    max_connections = MAX_CONNECTIONS
    loopback_reserved = LOOPBACK_RESERVED
    drain_grace = DRAIN_GRACE
    _REFUSE_LOG_EVERY = 10.0

    def __init__(self, *args, **kwargs):
        self._live_lock = threading.Lock()
        self._live = 0
        self.refused = 0
        self._refused_logged = 0
        self._refused_logged_at = 0.0
        self._init_wake()
        try:
            super().__init__(*args, **kwargs)
        except BaseException:
            self._close_wake()
            raise

    @property
    def live_connections(self) -> int:
        with self._live_lock:
            return self._live

    def _limit_for(self, client_address) -> int:
        peer = (client_address[0] if client_address else "") or ""
        if peer in _LOOPBACK_HOSTS:
            return self.max_connections
        return max(1, self.max_connections - self.loopback_reserved)

    def _release(self) -> None:
        with self._live_lock:
            self._live = max(0, self._live - 1)

    def process_request(self, request, client_address):
        limit = self._limit_for(client_address)
        with self._live_lock:
            over = self._live >= limit
            if over:
                self.refused += 1
                now = time.monotonic()
                due = now - self._refused_logged_at >= self._REFUSE_LOG_EVERY
                if due:
                    since = self.refused - self._refused_logged
                    self._refused_logged = self.refused
                    self._refused_logged_at = now
                else:
                    since = 0
            else:
                self._live += 1
                since = 0
        if over:
            if since:
                log(f"{limit} connections already open; refused {since} "
                    f"more in the last {self._REFUSE_LOG_EVERY:.0f}s")
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            # The thread was never started (RuntimeError: can't start new
            # thread), so nothing else will give the slot back.
            self._release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._release()

    def drain(self, grace: float | None = None, now=time.monotonic) -> int:
        """Wait for requests already in flight; return how many still are.

        daemon_threads is what keeps a stuck handler from holding the process
        open, and it cuts both ways: on SIGTERM main() returns and the
        interpreter takes every handler thread with it, wherever it had got
        to. An identity write is the request that makes that visible — the
        peer gets a dropped connection with no reply and no way to tell
        whether the write happened, and this is the one route the operator's
        panel POSTs to.

        So the slots this server already counts are what shutdown waits on.
        Bounded, because the alternative — socketserver's own block_on_close,
        which joins every handler thread — waits out the whole read budget of
        a peer that is trickling bytes, and a container that has been sent
        SIGTERM is on a supervisor's clock, not a peer's. Past the grace the
        remaining threads are still daemons and still die with the process;
        the count comes back so the caller can say so.

        A slot is a connection, not a request, so one that has sent nothing
        yet is waited on too — the shutdown can spend the grace with no work
        in flight at all. That is the conservative half of the same trade:
        the cost is bounded by drain_grace either way, and a handler cannot
        be asked whether the bytes it is blocked on are a request.

        The grace itself goes through _grace_seconds(), so no spelling of it
        turns "bounded" into a loop that never leaves.
        """
        deadline = now() + _grace_seconds(
            self.drain_grace if grace is None else grace
        )
        while True:
            live = self.live_connections
            left = deadline - now()
            if not live or left <= 0:
                return live
            time.sleep(min(0.02, left))

    def server_close(self) -> None:
        """Release the listening socket, then let in-flight requests finish.

        This order and not the other: the listener has to be closed first, or
        the drain is waiting on a queue that a peer can keep refilling.
        """
        super().server_close()
        left = self.drain()
        if left:
            log(f"{left} request(s) still in flight after "
                f"{_grace_seconds(self.drain_grace):g}s; exiting without them")

    def handle_error(self, request, client_address):  # noqa: ARG002 - server API
        """One bounded line for anything that got out of a handler.

        socketserver's own version prints a full traceback between two rules
        — around two dozen lines — straight to stderr, past the rate limiting
        and the stok redaction that everything else on the request path goes
        through. Reaching it needs no stok and no valid request: declare a
        Content-Length, send less than that, and reset. rfile.read() then
        raises ConnectionResetError out of _body(), which is the first thing
        every POST route does. In a loop that is the log-flood this module
        bounds everywhere else, with the container's disk as the target.

        A peer that hangs up is not an error worth a stack, so it gets a
        count of one line. Anything else is a defect here and keeps enough to
        find it — the exception, and the innermost frames — on a single line
        because that is what stays bounded.
        """
        exc = sys.exc_info()[1]
        peer = (client_address[0] if client_address else "") or "?"
        if isinstance(exc, (BrokenPipeError, ConnectionResetError,
                            ConnectionAbortedError, TimeoutError, socket.timeout)):
            access_log(f"{peer} hung up mid-request ({type(exc).__name__})")
            return
        if exc is None:  # pragma: no cover - handle_error is only called on one
            crash_log(f"error serving {peer} with no exception set")
            return
        import traceback

        where = " <- ".join(
            f"{os.path.basename(frame.filename)}:{frame.lineno} {frame.name}"
            for frame in reversed(traceback.extract_tb(exc.__traceback__)[-3:])
        )
        # The message is bounded on its own, before the frames are appended:
        # an exception is free to quote whatever it choked on, which on this
        # path can be a whole request body, and the part that locates the
        # defect must not be what gets cut.
        why = f"{type(exc).__name__}: {exc}"
        if len(why) > MAX_LOG_LINE:
            why = why[:MAX_LOG_LINE] + "..."
        crash_log(f"error serving {peer}: {why} at {where}")


# Shutdown plumbing for luci/run.py: close() flips _CLOSED and shuts down the
# live server registered by main(). _CLOSED also covers the window before
# the bind, so a stop that arrives while this worker is still starting is
# not lost. HTTPServer.shutdown() waits for serve_forever() to leave, so it
# deadlocks if that loop has not started; the helper thread is a daemon and
# serve_forever still honours a shutdown_request set beforehand.
_CLOSED = threading.Event()
_ACTIVE_LOCK = threading.Lock()
_ACTIVE_HTTP: ThreadingHTTPServer | None = None


def _register(httpd: ThreadingHTTPServer | None) -> bool:
    global _ACTIVE_HTTP
    with _ACTIVE_LOCK:
        if httpd is not None and _CLOSED.is_set():
            return False
        _ACTIVE_HTTP = httpd
        return True


def _take() -> ThreadingHTTPServer | None:
    """Hand out the registered server exactly once (close() is idempotent)."""
    global _ACTIVE_HTTP
    with _ACTIVE_LOCK:
        httpd, _ACTIVE_HTTP = _ACTIVE_HTTP, None
    return httpd


def close() -> None:
    """Shut down the identity HTTP listener from another thread (luci/run.py).

    Does not rewrite routes. serve_forever() then returns and main()'s finally
    block runs server_close(). A second call is a no-op.
    """
    global _ACTIVE_HTTP
    with _ACTIVE_LOCK:
        _CLOSED.set()
        httpd, _ACTIVE_HTTP = _ACTIVE_HTTP, None
    if httpd is None:
        return
    threading.Thread(
        target=httpd.shutdown, name="luci-shim-stop", daemon=True
    ).start()


def install_sigterm_handler(httpd: ThreadingHTTPServer):
    """Clean SIGTERM: stop serve_forever(), let the caller server_close().

    The signal handler runs on the same main thread that is blocked inside
    serve_forever()'s poll loop, and httpd.shutdown() blocks until that loop
    exits — calling it inline from the handler would deadlock. So the handler
    hands shutdown() to a short-lived helper thread; serve_forever() then
    returns and main()'s finally block runs server_close(), releasing the
    listening socket. Returns the previous SIGTERM handler, or None when the
    handler could not be installed at all.

    Once, however many signals arrive. A supervisor that repeats SIGTERM
    while the stop is in progress — which is what a supervisor does when a
    container has not gone away yet — otherwise bought a thread per signal,
    each blocked in the same shutdown() and each one more thing to start on
    a process that is already trying to exit.

    signal.signal() only works on the main thread of the main interpreter, and
    off it the failure is a *ValueError* rather than anything main() was
    prepared for: `luci_shim.main()` on a helper thread got as far as binding
    tcp/18088, then raised out of this call with the listening socket still
    open and nothing left to close it — the shim's port held by a process that
    is no longer serving on it, which is worse than either outcome on its own.
    Reachable from any in-process supervisor of this entrypoint and from a
    test that runs main() as a thread target; lan/run.py
    _install_signal_handlers() and ot/mock_ot.py main() both already treat "not
    the main thread" as a case rather than an error, and this was the one
    entrypoint that did not.

    A shim with no handler installed still stops — the container's SIGKILL
    after the grace period, or a KeyboardInterrupt — so this is logged and
    carried on with rather than refused. main() closes the listener either
    way, which is the part that was missing.
    """
    if threading.current_thread() is not threading.main_thread():
        return None
    stopping = threading.Event()

    def handler(signum, frame):  # noqa: ARG001 - signal API signature
        if stopping.is_set():
            return
        stopping.set()
        log("SIGTERM: shutting down")
        threading.Thread(
            target=httpd.shutdown, name="luci-shim-sigterm", daemon=True
        ).start()

    try:
        return signal.signal(signal.SIGTERM, handler)
    except (ValueError, OSError) as exc:
        log(f"no SIGTERM handler on this thread ({type(exc).__name__}); "
            "a stop will not be graceful")
        return None


_HELP_WORDS = ("-h", "--help", "help")

USAGE = """usage: luci_shim.py   (takes no arguments; configured by environment)
  Minimal Xiaoqiang LuCI surface for the app / central-hub handshake, served
  from identity/current only -- never from the production gateway.
  LUCI_PORT      listen port (default hub.yaml local.luci_port, else 18088)
  LUCI_BIND      listen address; loopback unless set to a unicast IPv4
  IDENTITY_DIR   identity store root (default hub.yaml local.identity_dir)
  XH_OFFLINE=1   no CAP fetch and no miio hello on the request path
  Normally started by compose (scripts/luci-shim.sh, `xh luci start`)."""


def argless(argv, prog: str, usage: str):
    """None to go on running, or the exit status for an argv we will not run.

    This module read no argv at all, so every word on the command line was
    dropped and main() ran anyway -- and here that means binding tcp/18088 and
    serving until killed, after generating an admin password into
    identity/current on the way. So `luci_shim.py --help` started the shim and
    answered nothing, which is what scripts/xh's help comment refuses outright
    ("Help must never dispatch or leave the host").

    A typo is the worse half. Everything this process is configured by is an
    environment variable, so `--port 9999` is the obvious wrong guess, and it
    was accepted in silence: the flag was ignored and 18088 was bound anyway.
    Naming the variables in the usage above is the other half of that fix.

    argv is None for a caller that passes nothing; only the `__main__` block
    hands over sys.argv, so a test importing this module and calling main()
    cannot be handed the test runner's own flags. Same guard, for the same
    reason, in lan/run.py and both LAN workers.
    """
    if argv is None:
        return None
    try:
        args = [str(word) for word in argv]
    except TypeError:
        args = []
    if not args:
        return None
    # write_line(), not a bare write: these are the last thing this process
    # does before returning a status it documents, and a sink that has gone
    # replaced that status with a traceback and a 1. See loglimit.write_line().
    if len(args) == 1 and args[0] in _HELP_WORDS:
        write_line(sys.stdout, usage + "\n")
        return 0
    log(f"unexpected argument {args[0]!r} (this takes none)")
    write_line(sys.stderr, usage + "\n")
    return 2


def main(argv: list[str] | None = None) -> int:
    status = argless(argv, "luci_shim.py", USAGE)
    if status is not None:
        return status
    if _CLOSED.is_set():
        return 0
    profile()
    password()
    pinned = [name for name in OFFLINE_ENV_VARS if _env_flag(name)]
    if pinned:
        log(f"offline ({', '.join(pinned)}): no CAP fetch, no miio hello; "
            "devicelist and mesh views come from the store + inventory.json")
    if not bind_is_loopback():
        log(f"bound to {BIND}:{PORT}; host :80 is opt-in on this box, not on "
            f"{PROD_HOST} — no auth on init_info, same as the real thing. "
            f"Failed logins from non-loopback peers are globally throttled.")
    try:
        # BIND is _bind_host()'s answer, so it is loopback unless LUCI_BIND
        # named a unicast IPv4 address on purpose.
        httpd = BoundedHTTPServer((BIND, PORT), Handler)
    except OSError as exc:
        log(f"bind {BIND}:{PORT} failed: {exc}")
        raise SystemExit(1) from exc
    # Cover _register(), signal setup, and log lines inside this try/finally
    # so the bound listening socket is always released on any exit path.
    try:
        if not _register(httpd):
            return 0
        install_sigterm_handler(httpd)
        # The port that was bound, not the one that was asked for: LUCI_PORT=0
        # is a request for an ephemeral one, and these two lines are the only
        # place the answer appears. They said :0, which is not a URL anything
        # can open.
        bound = httpd.server_address[1] if httpd.server_address else PORT
        log(f"luci shim http://{BIND}:{bound}/cgi-bin/luci/api/xqsystem/init_info")
        log(f"identity  http://{BIND}:{bound}/identity  (填写身份 + 重置 Mesh)")
        httpd.serve_forever()
    except KeyboardInterrupt:
        log("interrupted; shutting down")
    finally:
        _take()
        httpd.server_close()
        # Between the close and the last line, so the counts land above
        # "server closed" and no request thread can still be adding to them.
        # access_log, crash_log and login_log all hold windows an unauthorized
        # peer decides the size of; a login flood that ends with the process
        # being stopped is the one whose count is worth the most.
        flush_all()
        log("server closed")
    return 0


if __name__ == "__main__":
    # Here and not at the end of main(), which the suites call in-process:
    # the latch is process-wide and one-way, so a main() that took it would
    # silence every later case in the same interpreter.
    #
    # Last, and after "server closed": handler threads are daemons and
    # drain() is bounded, so one can still be in flight, and a daemon thread
    # inside the stderr write when the interpreter finalises is a SIGABRT
    # instead of an exit status. See loglimit.emit().
    try:
        _status = main(sys.argv[1:])
    finally:
        close_logging()
    raise SystemExit(_status)
