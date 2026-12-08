"""Xiaomi cable-mesh (cab_meshd) backend.

CAP on the live RD08: `cab_meshd -S -i br-lan` TLS on tcp/19553.
A real RE runs `cab_meshd -C -i <wan>` then mesh_connect.sh re_init.

This Mac has no `cab_meshd -C`. Join is a Python TLS client using the
production-observed 8-byte header, 36-byte common area, and mutual
AUTH_REQ/AUTH_REPLY then SYNC_REQ/SYNC_REPLY state machine. AUTH_REQ is
generated per join from the profile HMAC seed, a fresh id, and this RE's
MAC — captured `auth_request_b64` is not replayed. The seed lives in an
owner-only, git-ignored handshake profile and is never compiled into this
module or logged. Join remains gated by lan_plane.cab_meshd_join and does
not send third-party netmode-unlock blobs. After SYNC_REPLY the owned TLS
socket is held briefly so CAP `cap_init` can finish; a return is still
not proof this box is on CAP topo.

The same codec can invert: this box listens as CAP (`handle_re` / `serve`)
so an RE can join *us*. That session is gated by lan_plane.cab_meshd_cap,
defaults to 127.0.0.1:19553, and does not apply SYNC_REQ to radio/uci or
speak tbus/MQTT as CAP. Dual-role on one host is outbound RE join plus
inbound CAP listen. Wireless backhaul is out of scope.

`detect` and `join` reach the cab_meshd port on `production.host` by
default. `serve` binds a CAP listen (loopback default). `XH_OFFLINE=1` /
`XH_MESH_OFFLINE=1` turn them off — see `offline_mode`. That is the same
floor lib/device_list.py, lib/miio_discover.py, lib/mesh_view.py and
scripts/peers.py already honour; without it `xh detect` and `xh mesh
sync` were the last commands that still dialled the live hub with the
repo-wide switch set.

`self.host` is what reaches `socket.create_connection` and TLS SNI, so
`safe_host` lives here rather than in one caller: mesh/meshctl.py applied
that grammar to argv and to hub.yaml and refused a bad value as a usage
error, while lib/mesh_role.py — the same key, read for the same probe —
handed it to this module untouched. A grammar that only one of two callers
knows about is not a guard on the value, so the check is now where the
socket is opened and both callers inherit it.

`self.port` is the other half of that address and `safe_port` is here for
the same reason. getaddrinfo takes a *service*, not a port number, so the
unchecked field was not "an int that might be wrong": `port="http"`
resolved to 80 and `port=70000` came back as 4464 (it is truncated to
sixteen bits), both dialled on `self.host` without appearing anywhere a
reader could see them. Both callers already refuse those spellings for the
hub.yaml key — mesh/meshctl.py `config_port`, lib/mesh_role.py `_cab_port`
— and neither could speak for a third caller constructing this dataclass.

TLS here is `CERT_NONE` with `@SECLEVEL=0` (see `tls_context`): the
transport is encrypted but the peer is *not* authenticated, so a detect
result only says "something answered TLS on that port".

Because the peer is unauthenticated, nothing it does may be trusted to
terminate. `self.timeout` is a socket timeout, which bounds one recv() and
not the exchange, so `join` carries a wall-clock deadline for the whole reply
frame on top of it — see `_recv_frame`.

The name lookup is the wait that is nobody's peer at all, and it had no bound
here: `socket.create_connection((host, port), timeout)` resolves the name
itself and getaddrinfo takes no timeout, so a `production.host` (or a
`--host`) written as a name — which `safe_host` accepts — sat on the
resolver's schedule before the budget above even started. `_dial` charges it
instead; see it for what that cost on `xh role sync`.

The TLS handshake is the other wait, and it is bounded already, by the socket
timeout itself: CPython's `_ssl` builds one deadline for a whole
`do_handshake()` call and recomputes what is left of it before every select,
so `timeout` is a ceiling on the handshake and not an idle timer per record
fragment. Measured against a loopback peer that answers a ClientHello with a
record header claiming 16 KiB and then one body byte every 20ms,
`wrap_socket` gives up after 0.201s at `timeout=0.2` and 0.501s at
`timeout=0.5`; a peer sending an endless stream of tiny complete records —
one that keeps OpenSSL making progress — is cut off at the same numbers. See
`_handshake`, which is where that dependency is written down and where the
socket gets the timeout the ceiling is made of.
"""
from __future__ import annotations

import base64
import binascii
import errno
import hashlib
import hmac
import ipaddress
import json
import math
import os
import re
import secrets
import socket
import ssl
import stat
import struct
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path

from mesh.backends.base import MeshNode

_LIB = Path(__file__).resolve().parents[2] / "lib"
if str(_LIB) not in sys.path:
    sys.path.insert(0, str(_LIB))
import lanplane  # noqa: E402
from identity_store import is_production_host  # noqa: E402
from net import tcp_splice  # noqa: E402

# Env switches that pin this backend offline. Shared spelling with the rest
# of the repo (XH_OFFLINE) plus a mesh-scoped one for callers that only want
# the cab_meshd probes to stop.
OFFLINE_ENV_VARS = ("XH_OFFLINE", "XH_MESH_OFFLINE")
_TRUE_FLAGS = frozenset({"1", "true", "yes", "on"})

# Production-observed cab_meshd framing, recovered from an RD08/RP02 cable
# join. The eight-byte network-order header is followed by a 36-byte common
# area (zero in every observed message), then exactly `length` payload bytes.
FRAME_VER = 0x10
FRAME_REV = 0x01
HDR_LEN = 8
COMMON_LEN = 36
COMMON_ZERO = b"\x00" * COMMON_LEN

MSG_AUTH_REQ = 0x0004
MSG_AUTH_REPLY = 0x0005
MSG_SYNC_REQ = 0x0006
MSG_SYNC_REPLY = 0x0007

# AUTH_REQ body: 16-byte id slot + 128-byte standard-base64 HMAC slot +
# 19-byte MAC slot. Measured on RD08 cab_meshd (2026-08-27).
AUTH_BODY_LEN = 163
AUTH_ID_SLOT = 16
AUTH_PASS_SLOT = 128
AUTH_MAC_SLOT = 19
AUTH_REPLY_LEN = 32
SYNC_REPLY_LEN = 32

# cab_meshd overwrites seed[0] at runtime: RE (TLS client) uses "q",
# CAP uses "x". HMAC is SHA-256 over the 14-char ascii id.
RE_HMAC_PREFIX = b"q"
CAP_HMAC_PREFIX = b"x"

AUTH_REPLY_OK = b"\x01" + b"\x00" * 31
SYNC_REPLY_BODY = b"\x01recv config sync correctly.\n".ljust(SYNC_REPLY_LEN, b"\x00")

_HOLD_ENV = "XH_CAB_HOLD_S"
DEFAULT_HOLD_S = 15.0
MAX_HOLD_S = 120.0
_MAC_ENV = "XH_CAB_MAC"
_MAX_DINFO_BYTES = 64 * 1024

MSG_CAP_ACK = MSG_AUTH_REPLY

DEFAULT_PORT = 19553
JOIN_GATE = "cab_meshd_join"
CAP_GATE = "cab_meshd_cap"
_HANDSHAKE_ENV = "XH_CAB_HANDSHAKE_FILE"
_CAP_BIND_ENV = "XH_CAB_CAP_BIND"
_CAP_PORT_ENV = "XH_CAB_CAP_PORT"
_CAP_CERT_ENV = "XH_CAB_CAP_CERT"
_CAP_KEY_ENV = "XH_CAB_CAP_KEY"
CAP_DEFAULT_BIND = "127.0.0.1"
WIRED_SYNC_PREFIX = b"xiaomihub.wired.v1"
WIRED_SYNC_LEN = 512
WIRED_SYNC_PLACEHOLDER = WIRED_SYNC_PREFIX.ljust(WIRED_SYNC_LEN, b"\x00")
_DEFAULT_HANDSHAKE = (
    Path(__file__).resolve().parents[2]
    / ".xgg-private"
    / "cab_meshd"
    / "handshake.json"
)
_MAX_PROFILE_BYTES = 16 * 1024

# `timeout` is a dataclass field, so it is whatever a caller constructed the
# backend with. The ceiling is not a policy about slow LANs: cab_meshd is one
# hop away on br-lan, and the value is multiplied by _SESSION_TIMEOUT_FACTOR
# into a deadline below, so anything of this order already means "no bound".
DEFAULT_TIMEOUT = 4.0
MAX_TIMEOUT = 300.0


def _env_flag(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in _TRUE_FLAGS


def offline_mode(explicit: bool | None = None) -> bool:
    """True when this backend must not open a socket to a controller.

    `XH_OFFLINE=1` (the repo-wide switch) or `XH_MESH_OFFLINE=1` set it.
    Like every other offline switch here they are a floor, not a default:
    `explicit=False` cannot re-enable a probe while one of them is set, so a
    caller deep in mesh_role.sync() cannot undo the operator's decision. With
    neither set, the caller decides and the historical behaviour (always
    probe) is unchanged.
    """
    if any(_env_flag(name) for name in OFFLINE_ENV_VARS):
        return True
    return bool(explicit)


def offline_reason() -> str:
    """Which switch pinned this process offline, or ""."""
    pinned = [name for name in OFFLINE_ENV_VARS if _env_flag(name)]
    if not pinned:
        return ""
    return f"offline mode is pinned ({' / '.join(pinned)})"


# One dot-separated label of a bare hostname or IPv4 literal: alphanumeric at
# both ends, so "..." or "-" cannot reach getaddrinfo as a name to look up.
# IPv6 goes through the ipaddress module in safe_host instead, which is the
# only way to tell "fd00::1" (a host) from "127.0.0.1:8086" (a host with a port
# glued on).
_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9_\-]{0,61}[A-Za-z0-9])?$")


def safe_host(value: object) -> str:
    """The value as a bare hostname/IP ready for connect(), or '' if not one.

    The host reaches socket.create_connection((host, port)) and TLS SNI
    untouched, so anything URL-shaped has to be refused before then: without
    this, `--host 1@evil.com` resolved that name (a DNS query for someone
    else's domain) from what the help calls a read-only probe.

    IPv6 literals are accepted both bare and bracketed and are returned bare,
    because create_connection wants `fd00::1`, not `[fd00::1]` — the bracketed
    form the rest of the repo (and every URL) spells. Scope ids (`fd00::1%en0`)
    are refused: python only started parsing them in 3.9, and cab_meshd sits on
    br-lan, not on a link-local interface.

    Caveat, deliberately not closed here: an IPv4 address is returned exactly
    as it was written, and inet_aton accepts more spellings than a dotted quad
    — "192.168.001.202", "0xc0.0xa8.0x1.0xca" and "3232235978" all resolve to
    192.168.1.202. So `--host 3232235978` probes the production gateway and
    the detect payload reports `3232235978:19553`, which is the address that
    was dialled only if you happen to read it that way. That is a reporting
    caveat and not a hole in a refusal: this backend is *allowed* to dial
    production (that is what hub.yaml names), and the identity path that must
    refuse it folds every alias already — lib/identity_store.py `_norm_host`
    / `is_production_host`, and scripts/lib.sh `xh_refuse_production` on top
    of them. Canonicalizing here would mean a second copy of that inet_aton
    parser, which is the duplication the rest of this module exists to
    avoid.
    """
    text = "" if value is None else str(value).strip()
    if len(text) > 2 and text.startswith("[") and text.endswith("]"):
        text = text[1:-1].strip()
    if not text or len(text) > 253 or "%" in text:
        return ""
    if ":" in text:
        try:
            return str(ipaddress.IPv6Address(text))
        except ValueError:
            return ""
    if all(_LABEL_RE.fullmatch(label) for label in text.split(".")):
        return text
    return ""


def _bounded(value: object) -> str:
    """A refused value, bounded, for one message.

    hub.yaml is hand-edited and these values can be arbitrarily long; the
    same treatment scripts/status.sh and scripts/peers.py give a value they
    have decided not to dial.
    """
    text = "" if value is None else str(value).strip()
    return repr(text[:64] + "..." if len(text) > 64 else text)


def shown_host(value: object) -> str:
    """A refused host, bounded, for one message."""
    return _bounded(value)


def shown_port(value: object) -> str:
    """A refused port, bounded, for one message."""
    return _bounded(value)


def address_text(host: str, port: int) -> str:
    """`host:port` for a report, with an IPv6 literal bracketed.

    `safe_host` returns IPv6 bare because create_connection wants
    `fd00::1`, not `[fd00::1]`. Pasting that into an f-string with the port
    produced `fd00::1:19553`, which names no address: the colon before the
    port is indistinguishable from the ones inside the host, so neither a
    reader nor a future parser can tell where one ends. It went into
    MeshNode.address, into the detect payload `xh detect` prints, and into
    `cap_address` in the role state file, which the LuCI panel shows.

    Brackets are what the rest of the repo (and RFC 3986) spell, and what
    `safe_host` accepts on the way in, so the value round-trips.
    """
    return f"[{host}]:{port}" if ":" in str(host) else f"{host}:{port}"


def port_digits(value: object) -> int | None:
    """The value as ascii decimal digits, or None. Range is the caller's.

    int() is not the grammar. It accepts a leading "+", PEP 515 underscores
    and non-ascii decimal digits, so "+19553", "1_9553" and fullwidth
    "１９５５３" all fold onto 19553 — and "８０" onto 80, which is a port
    nobody typed being dialled on production.host. That is the same fold
    luci/luci_shim.py _port(), scripts/peers.py _port(), scripts/status.sh
    and ot/mock_ot.py _parse_ports() all refuse by name.

    The length bound is not cosmetic: python refuses to convert a digit
    string longer than sys.int_info.str_digits_check_threshold and raises the
    very ValueError the digit check is here to rule out. A port is five
    digits.

    Range is left to the caller because the two callers want different
    answers for an out-of-range number: mesh/meshctl.py `--port 70000` is a
    usage error that says "out of range", while `safe_port` below only has to
    decide whether the value can be dialled.
    """
    text = str("" if value is None else value).strip()
    if not (text.isascii() and text.isdigit()) or len(text) > 5:
        return None
    return int(text)


def safe_port(value: object) -> int:
    """The value as a TCP port ready for connect(), or 0 if it is not one.

    `self.port` reaches socket.create_connection((host, port)) untouched, and
    that tuple is a getaddrinfo *service*, not a port number:

      * a string is looked up in /etc/services, so `port="http"` dialled 80;
      * an int outside 1-65535 is truncated to sixteen bits rather than
        refused, so `port=70000` dialled 4464.

    Neither is a connection failure a caller could notice — both open a real
    socket to a real port on `self.host`, which by default is the production
    gateway. There is no safer default (dialling 19553 because the caller
    said something else is not one), so an unusable value is a refusal, the
    same answer `safe_host` gives for the other half of the address.
    """
    port = port_digits(value)
    if port is None or not 1 <= port <= 65535:
        return 0
    return port


def encode_frame(
    msg_type: int,
    body: bytes = b"",
    *,
    sequence: int = 0,
    common: bytes = COMMON_ZERO,
) -> bytes:
    """Encode the production-observed cab_meshd frame container."""
    if not 0 <= msg_type <= 0xFFFF:
        raise ValueError("msg_type out of range")
    if not 0 <= sequence <= 0xFFFF:
        raise ValueError("sequence out of range")
    body = bytes(body)
    common = bytes(common)
    if len(body) > 0xFFFF:
        raise ValueError("body too large")
    if len(common) != COMMON_LEN:
        raise ValueError(f"common area must be {COMMON_LEN} bytes")
    return (
        struct.pack("!BBHHH", FRAME_VER, FRAME_REV, len(body), msg_type, sequence)
        + common
        + body
    )


def decode_frame(data: bytes) -> tuple[int, bytes]:
    """Decode exactly one production cab frame and return type/payload.

    The 36-byte common area is reserved rather than silently treated as part
    of the message payload. The captured protocol uses all-zero common bytes;
    refusing non-zero values prevents an unimplemented extension from being
    mistaken for a known authentication or synchronization message.
    """
    minimum = HDR_LEN + COMMON_LEN
    if len(data) < minimum:
        raise ValueError("short frame")
    ver, rev, length, msg_type, sequence = struct.unpack("!BBHHH", data[:HDR_LEN])
    if ver != FRAME_VER or rev != FRAME_REV:
        raise ValueError(f"version mismatch {ver:#x}.{rev:#x}")
    if sequence != 0:
        raise ValueError(f"unsupported sequence {sequence}")
    common = bytes(data[HDR_LEN:minimum])
    if common != COMMON_ZERO:
        raise ValueError("unsupported non-zero common area")
    body = bytes(data[minimum:])
    if len(body) < length:
        raise ValueError(f"truncated body ({len(body)}/{length} bytes)")
    if len(body) > length:
        raise ValueError(f"{len(body) - length} trailing bytes after the frame")
    return msg_type, body


def _decode_profile_payload(raw: object, field: str, expected: int) -> bytes:
    if not isinstance(raw, str):
        raise RuntimeError(f"xiaomi_cab profile: {field} must be base64 text")
    try:
        value = base64.b64decode(raw, validate=True)
    except (ValueError, binascii.Error) as exc:
        raise RuntimeError(f"xiaomi_cab profile: invalid {field}") from exc
    if len(value) != expected:
        raise RuntimeError(
            f"xiaomi_cab profile: {field} has {len(value)} bytes, expected {expected}"
        )
    return value


def _optional_profile_payload(document: dict, field: str, expected: int) -> bytes:
    if field not in document or document.get(field) is None:
        return b""
    return _decode_profile_payload(document.get(field), field, expected)


_HMAC_SEED_RE = re.compile(r"[0-9a-f]{32}")
_MAC_COLON_RE = re.compile(r"([0-9a-f]{2}:){5}[0-9a-f]{2}")
_MAC_SEP_RE = re.compile(r"[:.\-]")
_MAC_HEX12_RE = re.compile(r"[0-9a-f]{12}")
_AUTH_ID_RE = re.compile(r"[0-9a-f]{14}")
_SHA256_HEX_RE = re.compile(r"[0-9a-f]{64}")


def require_hmac_seed(value: object) -> str:
    """32 lowercase ascii hex chars, or a refusal that does not echo the value."""
    if not isinstance(value, str) or not _HMAC_SEED_RE.fullmatch(value):
        raise RuntimeError(
            "xiaomi_cab: hmac_seed must be 32 lowercase hex characters"
        )
    return value


def hmac_key(seed: str, *, cap: bool = False) -> bytes:
    """Runtime cab_meshd key: prefix + seed[1:]. RE uses q, CAP uses x."""
    text = require_hmac_seed(seed)
    prefix = CAP_HMAC_PREFIX if cap else RE_HMAC_PREFIX
    return prefix + text.encode("ascii")[1:]


def canonicalize_mac(value: object) -> str:
    """Lowercase `xx:xx:xx:xx:xx:xx`, or "" if `value` is not a 6-octet MAC."""
    text = "" if value is None else str(value).strip().lower()
    if not text or not text.isascii():
        return ""
    if _MAC_COLON_RE.fullmatch(text):
        return text
    compact = _MAC_SEP_RE.sub("", text)
    if _MAC_HEX12_RE.fullmatch(compact):
        return ":".join(compact[i : i + 2] for i in range(0, 12, 2))
    return ""


def make_auth_req(
    ident: str | bytes,
    mac: str,
    seed: str,
    *,
    cap: bool = False,
) -> bytes:
    """163-byte AUTH_REQ: id slot, standard base64 HMAC-SHA256, MAC slot."""
    seed = require_hmac_seed(seed)
    if isinstance(ident, bytes):
        try:
            ident_text = ident.decode("ascii")
        except UnicodeDecodeError as exc:
            raise RuntimeError(
                "xiaomi_cab: AUTH_REQ id must be 14 lowercase hex characters"
            ) from exc
    else:
        ident_text = str(ident)
    if not _AUTH_ID_RE.fullmatch(ident_text):
        raise RuntimeError(
            "xiaomi_cab: AUTH_REQ id must be 14 lowercase hex characters"
        )
    mac_text = canonicalize_mac(mac)
    if not mac_text:
        raise RuntimeError("xiaomi_cab join: a MAC is required")
    ident_bytes = ident_text.encode("ascii")
    digest = hmac.new(hmac_key(seed, cap=cap), ident_bytes, hashlib.sha256).digest()
    proof = base64.b64encode(digest)
    body = (
        ident_bytes.ljust(AUTH_ID_SLOT, b"\x00")
        + proof.ljust(AUTH_PASS_SLOT, b"\x00")
        + mac_text.encode("ascii").ljust(AUTH_MAC_SLOT, b"\x00")
    )
    if len(body) != AUTH_BODY_LEN:
        raise RuntimeError("xiaomi_cab: AUTH_REQ body is not 163 bytes")
    return body


def verify_auth_hmac(body: bytes, seed: str, *, cap: bool = False) -> bool:
    """True when `body` is a 163-byte AUTH_REQ whose proof matches seed/role."""
    if len(body) != AUTH_BODY_LEN:
        return False
    ident = body[:AUTH_ID_SLOT].rstrip(b"\x00")
    proof = body[AUTH_ID_SLOT : AUTH_ID_SLOT + AUTH_PASS_SLOT].rstrip(b"\x00")
    try:
        digest = base64.b64decode(proof, validate=True)
    except (ValueError, binascii.Error):
        return False
    expected = hmac.new(hmac_key(seed, cap=cap), ident, hashlib.sha256).digest()
    return hmac.compare_digest(digest, expected)


def hold_seconds(*, owned_socket: bool) -> float:
    """Seconds to keep the TLS session after SYNC_REPLY.

    Default 15s only when we opened the socket (`owned_socket`). Injected
    transports default to 0 so tests do not sleep. `XH_CAB_HOLD_S` overrides
    both, including 0; values above 120 are clamped.
    """
    raw = os.environ.get(_HOLD_ENV)
    if raw is None or str(raw).strip() == "":
        return DEFAULT_HOLD_S if owned_socket else 0.0
    try:
        value = float(raw)
    except (TypeError, ValueError, OverflowError):
        return DEFAULT_HOLD_S if owned_socket else 0.0
    if not math.isfinite(value) or value < 0.0:
        return DEFAULT_HOLD_S if owned_socket else 0.0
    if value == 0.0:
        return 0.0
    return min(value, MAX_HOLD_S)


def _identity_dinfo_paths() -> list[Path]:
    ident = os.environ.get("IDENTITY_DIR")
    if ident is not None and str(ident).strip():
        return [Path(str(ident).strip()) / "dinfo.json"]
    root = os.environ.get("XIAOMIHUB_ROOT")
    if root is not None and str(root).strip():
        return [Path(str(root).strip()) / "identity" / "current" / "dinfo.json"]
    return [
        Path(__file__).resolve().parents[2] / "identity" / "current" / "dinfo.json"
    ]


def _mac_from_identity() -> str:
    """mac / mac_lan from dinfo.json if either looks like a MAC. Never logs."""
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    for path in _identity_dinfo_paths():
        try:
            fd = os.open(path, flags)
        except OSError:
            continue
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                continue
            chunks: list[bytes] = []
            total = 0
            limit = _MAX_DINFO_BYTES + 1
            while total < limit:
                chunk = os.read(fd, min(65536, limit - total))
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
        except OSError:
            continue
        finally:
            try:
                os.close(fd)
            except OSError:
                pass
        raw = b"".join(chunks)
        if len(raw) > _MAX_DINFO_BYTES:
            continue
        try:
            document = json.loads(raw.decode("utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError, ValueError):
            continue
        if not isinstance(document, dict):
            continue
        for key in ("mac", "mac_lan"):
            mac = canonicalize_mac(document.get(key))
            if mac:
                return mac
    return ""


def resolve_re_mac(explicit: object = None, profile_mac: object = None) -> str:
    """First 6-octet MAC from backend / env / profile / identity, or raise."""
    mac = canonicalize_mac(explicit)
    if mac:
        return mac
    mac = canonicalize_mac(os.environ.get(_MAC_ENV))
    if mac:
        return mac
    mac = canonicalize_mac(profile_mac)
    if mac:
        return mac
    mac = canonicalize_mac(_mac_from_identity())
    if mac:
        return mac
    raise RuntimeError(
        "xiaomi_cab join: a MAC is required "
        "(set XiaomiCabBackend.mac, XH_CAB_MAC, profile re_mac, "
        "or identity mac / mac_lan)"
    )


def _optional_profile_text(document: dict, field: str) -> str:
    """Optional UTF-8 profile string. Wrong types are ignored so join still loads.

    Never logs `field` values. MQTT creds (`mqtt_username` / `mqtt_secret`) live
    in this same owner-only file as `hmac_seed` and are optional.
    """
    raw = document.get(field)
    if not isinstance(raw, str):
        return ""
    return raw.strip()


def _optional_profile_mac(document: dict, field: str) -> str:
    """Optional MAC field. Absent is ""; present-but-invalid raises."""
    raw = document.get(field)
    if raw is None or raw == "":
        return ""
    if not isinstance(raw, str):
        raise RuntimeError(f"xiaomi_cab profile: {field} must be a string")
    mac = canonicalize_mac(raw)
    if not mac:
        raise RuntimeError(f"xiaomi_cab profile: {field} is not a MAC")
    return mac


def _optional_sync_request(document: dict) -> bytes:
    """Optional CAP SYNC_REQ override. Wrong type/size is ignored (placeholder).

    Never logs the body. A short or invalid value must not crash RE join,
    which loads the same profile.
    """
    raw = document.get("sync_request_b64")
    if not isinstance(raw, str) or not raw.strip():
        return b""
    try:
        value = base64.b64decode(raw, validate=True)
    except (ValueError, binascii.Error):
        return b""
    if len(value) < WIRED_SYNC_LEN:
        return b""
    return value


def wired_sync_request(profile: CabHandshakeProfile | None = None) -> bytes:
    """512-byte wired placeholder, or a profile override of length >= 512."""
    body = b"" if profile is None else bytes(profile.sync_request)
    if len(body) >= WIRED_SYNC_LEN:
        return body
    return WIRED_SYNC_PLACEHOLDER


def auth_mac_from_body(body: bytes) -> str:
    """Canonical MAC from a 163-byte AUTH_REQ, or ""."""
    if len(body) != AUTH_BODY_LEN:
        return ""
    slot = body[AUTH_ID_SLOT + AUTH_PASS_SLOT : AUTH_BODY_LEN].rstrip(b"\x00")
    try:
        return canonicalize_mac(slot.decode("ascii"))
    except UnicodeDecodeError:
        return ""


def is_loopback_bind(host: str) -> bool:
    try:
        return bool(ipaddress.ip_address(host).is_loopback)
    except ValueError:
        return False


@dataclass(frozen=True)
class CabHandshakeProfile:
    hmac_seed: str
    auth_request: bytes = b""
    auth_reply: bytes = b""
    sync_reply: bytes = b""
    expected_cap_id_sha256: str = ""
    re_mac: str = ""
    cap_mac: str = ""
    sync_request: bytes = b""
    mqtt_username: str = ""
    mqtt_secret: str = ""

    @classmethod
    def load(cls, path: Path) -> "CabHandshakeProfile":
        """Owner-only regular file, never a symlink or fifo.

        path.stat()/read_text() followed a symlink dropped over handshake.json
        onto any 0600 file (identity/current/secrets.json is that mode) and
        opened a fifo until a writer appeared. Same O_NOFOLLOW | O_NONBLOCK
        floor as identity_store._load_store_json and mock_ot cert reads.
        """
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.ENXIO):
                raise RuntimeError(
                    f"xiaomi_cab profile is not a regular file: {path}"
                ) from exc
            raise RuntimeError(f"xiaomi_cab profile unavailable: {path}") from exc
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                raise RuntimeError(
                    f"xiaomi_cab profile is not a regular file: {path}"
                )
            if info.st_mode & 0o077:
                raise RuntimeError(
                    f"xiaomi_cab profile permissions are too open: {path} "
                    "(expected owner-only)"
                )
            chunks: list[bytes] = []
            total = 0
            limit = _MAX_PROFILE_BYTES + 1
            while total < limit:
                chunk = os.read(fd, min(65536, limit - total))
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
        except RuntimeError:
            raise
        except OSError as exc:
            raise RuntimeError(
                "xiaomi_cab profile is unreadable or invalid JSON"
            ) from exc
        finally:
            os.close(fd)
        raw = b"".join(chunks)
        if len(raw) > _MAX_PROFILE_BYTES:
            raise RuntimeError("xiaomi_cab profile is unexpectedly large")
        try:
            document = json.loads(raw.decode("utf-8"))
        except (UnicodeError, json.JSONDecodeError, RecursionError) as exc:
            raise RuntimeError("xiaomi_cab profile is unreadable or invalid JSON") from exc
        if not isinstance(document, dict) or document.get("version") != 1:
            raise RuntimeError("xiaomi_cab profile version is not supported")
        fingerprint = document.get("expected_cap_id_sha256")
        if not isinstance(fingerprint, str) or not _SHA256_HEX_RE.fullmatch(fingerprint):
            raise RuntimeError("xiaomi_cab profile has an invalid CAP ID fingerprint")
        seed = require_hmac_seed(document.get("hmac_seed"))
        return cls(
            hmac_seed=seed,
            auth_request=_optional_profile_payload(
                document, "auth_request_b64", AUTH_BODY_LEN
            ),
            auth_reply=_optional_profile_payload(
                document, "auth_reply_b64", AUTH_REPLY_LEN
            ),
            sync_reply=_optional_profile_payload(
                document, "sync_reply_b64", SYNC_REPLY_LEN
            ),
            expected_cap_id_sha256=fingerprint,
            re_mac=_optional_profile_mac(document, "re_mac"),
            cap_mac=_optional_profile_mac(document, "cap_mac"),
            sync_request=_optional_sync_request(document),
            mqtt_username=_optional_profile_text(document, "mqtt_username"),
            mqtt_secret=_optional_profile_text(document, "mqtt_secret"),
        )


@dataclass(frozen=True)
class CapJoinOutcome:
    """Local CAP progress after one RE session. Not tbus/MQTT/topo.

    `stage` is `sync_reply_received` when the inverted handshake finished.
    `re_mac` is the MAC slot from the RE AUTH_REQ, if it parsed. This is
    not proof the satellite is on any CAP topology.
    """

    re_mac: str
    stage: str = "sync_reply_received"


@dataclass(frozen=True)
class JoinOutcome:
    """Local join progress. Writing SYNC_REPLY is not CAP registration.

    `stage` names the last local step that completed. `join()` always
    returns `stage="sync_reply_sent"` and `topology_verified=False`: it
    writes the three frames and stops. It does not fetch CAP topo, and a
    successful return is not proof that this box is a satellite on the
    live CAP. Callers that have a topo_graph body (or a fixture) can ask
    `topo_contains_ip` separately.
    """

    stage: str
    topology_verified: bool = False


def topo_contains_ip(body: object, ip: object) -> bool:
    """True when `ip` is a node in a CAP topo_graph JSON body.

    Pure: walks `body` with `device_list.flatten_topo`. No HTTP. `join()`
    never calls this and never calls `fetch_topo`.
    """
    from device_list import flatten_topo

    want = "" if ip is None else str(ip).strip()
    if not want or not isinstance(body, dict):
        return False
    for row in flatten_topo(body):
        if str(row.get("ip") or "") == want:
            return True
    return False


_DEBUG_ENV = "XH_CAB_DEBUG"


def _debug_enabled() -> bool:
    return os.environ.get(_DEBUG_ENV, "").strip().lower() in _TRUE_FLAGS


def _log_cap_auth_debug(payload: bytes, expected_id_sha256: str) -> None:
    """Print structural facts about a rejected CAP AUTH_REQ. No secrets.

    Only lengths, zero/non-zero shape and hashes are ever printed — never the
    identity bytes, the HMAC/proof bytes, or anything decoded from them. This
    exists to tell "the CAP's identity slot changed" from "the structure we
    assumed is wrong" without ever needing to paste captured bytes into chat.
    """
    if len(payload) != 163:
        print(f"xiaomi_cab debug: CAP auth length {len(payload)} != 163", file=sys.stderr)
        return
    identity = payload[:16]
    proof_slot = payload[16:144]
    mac_slot = payload[144:]
    identity_text = identity.rstrip(b"\x00")
    proof = proof_slot.rstrip(b"\x00")
    proof_padding_zero = proof_slot[len(proof):] == bytes(len(proof_slot) - len(proof))
    mac_slot_zero = mac_slot == bytes(len(mac_slot))
    print(
        "xiaomi_cab debug: "
        f"identity_len={len(identity_text)} "
        f"identity_sha256={hashlib.sha256(identity).hexdigest()} "
        f"identity_sha256_matches_profile={hmac.compare_digest(hashlib.sha256(identity).hexdigest(), expected_id_sha256)} "
        f"proof_len={len(proof)} "
        f"proof_padding_zero={proof_padding_zero} "
        f"proof_base64_valid={_is_base64(proof)} "
        f"mac_slot_zero={mac_slot_zero} "
        f"mac_slot_sha256={hashlib.sha256(mac_slot).hexdigest()}",
        file=sys.stderr,
    )


def _is_base64(value: bytes) -> bool:
    try:
        base64.b64decode(value, validate=True)
    except (ValueError, binascii.Error):
        return False
    return True


def _validate_cap_auth(payload: bytes) -> bool:
    """Length check on the CAP AUTH_REQ. HMAC is verified separately.

    AUTH_REQ from the CAP is exactly 163 bytes. HMAC-SHA256 of the id with
    the CAP (x) key is checked in `join`; a mismatch does not abort — join
    still replies — but a wrong length does.
    """
    return len(payload) == AUTH_BODY_LEN


def handshake_profile_path(explicit: object = None) -> Path:
    raw = explicit if explicit is not None else os.environ.get(_HANDSHAKE_ENV)
    if raw is None or str(raw).strip() == "":
        return _DEFAULT_HANDSHAKE
    return Path(str(raw)).expanduser()


def safe_timeout(value: object) -> float:
    """`value` as a socket timeout in (0, MAX_TIMEOUT], else DEFAULT_TIMEOUT.

    The session deadline in `_recv_frame` is built out of this number, and
    `float("nan")` made that deadline stop being one: every comparison
    against NaN is false, so `time.monotonic() >= deadline` never held and
    the read loop went back to the unbounded behaviour the deadline exists to
    stop — with nothing raised anywhere to say so. `float("inf")` is the same
    hole reached from the other side, so neither is capped to MAX_TIMEOUT the
    way a finite 1e9 is: those are not numbers a caller chose, and the
    documented default is a better answer than the ceiling.

    The socket half of it is louder but no better: settimeout() raises
    ValueError for NaN and for a negative number and OverflowError for
    infinity, none of them an OSError, so a caller that had already decided
    on a timeout got a traceback out of `detect` and past the
    `except (RuntimeError, OSError)` in mesh/meshctl.py cmd_join.

    `t <= 0.0` is refused rather than passed through, and that is not only
    about a wait of zero being pointless: 0 and None are how the socket API
    spells "non-blocking" and "block forever", and CPython builds no handshake
    deadline for either — so a timeout of 0 or None here would remove the only
    ceiling the TLS handshake has. See `_handshake`.

    lib/mesh_view.py `_clamp_timeout` is the same clamp for the same reason
    (float() raises OverflowError, not ValueError, for a large int, and "nan"
    is a string that parses); this is the cab_meshd side of it.
    """
    try:
        t = float(value)
    except (TypeError, ValueError, OverflowError):
        return DEFAULT_TIMEOUT
    if not math.isfinite(t) or t <= 0.0:  # NaN / +-inf, or nothing to wait for
        return DEFAULT_TIMEOUT
    return min(t, MAX_TIMEOUT)


def _owner_only_file(path: Path, what: str) -> Path:
    """Regular owner-only file, or a refusal that does not dump contents."""
    try:
        info = os.lstat(path)
    except OSError as exc:
        raise RuntimeError(f"xiaomi_cab cap: {what} unavailable") from exc
    if not stat.S_ISREG(info.st_mode):
        raise RuntimeError(f"xiaomi_cab cap: {what} is not a regular file")
    if info.st_mode & 0o077:
        raise RuntimeError(
            f"xiaomi_cab cap: {what} permissions are too open (expected owner-only)"
        )
    return path


def cap_cert_paths(
    cert: object = None, key: object = None
) -> tuple[Path, Path]:
    """XH_CAB_CAP_CERT / XH_CAB_CAP_KEY as paths, or refuse without binding."""
    raw_cert = cert if cert is not None else os.environ.get(_CAP_CERT_ENV)
    raw_key = key if key is not None else os.environ.get(_CAP_KEY_ENV)
    cert_text = "" if raw_cert is None else str(raw_cert).strip()
    key_text = "" if raw_key is None else str(raw_key).strip()
    if not cert_text or not key_text:
        raise RuntimeError(
            "xiaomi_cab cap: XH_CAB_CAP_CERT and XH_CAB_CAP_KEY are required "
            "to listen (owner-only files)"
        )
    return Path(cert_text).expanduser(), Path(key_text).expanduser()


def tls_server_context(
    certfile: str | Path, keyfile: str | Path
) -> ssl.SSLContext:
    """TLS server context for CAP listen. Cert/key must be owner-only files."""
    cert = _owner_only_file(Path(certfile), "CAP TLS cert")
    key = _owner_only_file(Path(keyfile), "CAP TLS key")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    # Same OpenWrt 18 / OpenSSL 1.1 floor as the client context.
    ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
    try:
        ctx.load_cert_chain(str(cert), str(key))
    except ssl.SSLError as exc:
        raise RuntimeError("xiaomi_cab cap: TLS cert/key could not be loaded") from exc
    return ctx


def cap_listen_target(bind: object = None, port: object = None) -> tuple[str, int]:
    """`(host, port)` this CAP may bind, or raise without opening a socket.

    Default 127.0.0.1:19553 from XH_CAB_CAP_BIND / XH_CAB_CAP_PORT. A
    non-loopback bind is refused unless lan_plane.cab_meshd_cap is open and
    the offline floor is off (same policy as tbus_netapi.listen_target).
    The live production CAP is never a bind target: doing so would contest its
    cab_meshd listener even when this sidecar's CAP gate is intentionally open.
    Integer port 0 is allowed only on loopback (ephemeral, for tests).
    Env `XH_CAB_CAP_PORT=0` still goes through safe_port and is refused.
    """
    if bind is None:
        raw_bind = os.environ.get(_CAP_BIND_ENV, CAP_DEFAULT_BIND)
        if raw_bind is None or str(raw_bind).strip() == "":
            raw_bind = CAP_DEFAULT_BIND
    else:
        raw_bind = bind
    host = safe_host(raw_bind)
    if not host:
        raise RuntimeError(
            f"xiaomi_cab cap: {shown_host(raw_bind)} is not a bind address"
        )
    if is_production_host(host):
        raise RuntimeError(
            f"xiaomi_cab cap: {shown_host(host)} is the production CAP; "
            "refusing bind"
        )

    if port is None:
        raw_port = os.environ.get(_CAP_PORT_ENV, str(DEFAULT_PORT))
        if raw_port is None or str(raw_port).strip() == "":
            raw_port = str(DEFAULT_PORT)
        parsed = safe_port(raw_port)
        if not parsed:
            raise RuntimeError(
                f"xiaomi_cab cap: {shown_port(raw_port)} is not a TCP port in 1-65535"
            )
    elif isinstance(port, int) and port == 0:
        if not is_loopback_bind(host):
            raise RuntimeError("xiaomi_cab cap: ephemeral port is loopback-only")
        parsed = 0
    else:
        parsed = safe_port(port)
        if not parsed:
            raise RuntimeError(
                f"xiaomi_cab cap: {shown_port(port)} is not a TCP port in 1-65535"
            )

    if not is_loopback_bind(host):
        if offline_mode():
            why = offline_reason() or "offline mode is pinned"
            raise RuntimeError(
                f"xiaomi_cab cap: {why}; refusing non-loopback bind"
            )
        if not lanplane.open_gate(CAP_GATE):
            why = lanplane.why_closed(CAP_GATE) or (
                f"lan_plane.{CAP_GATE} is false in hub.yaml"
            )
            raise RuntimeError(
                f"xiaomi_cab cap: {why}; refusing non-loopback bind"
            )
    return host, parsed


_CLIENT_TLS_LOCK = threading.Lock()
_CLIENT_TLS_CTX: ssl.SSLContext | None = None


def tls_context() -> ssl.SSLContext:
    """TLS client context for cab_meshd. Encrypted, NOT authenticated.

    Known and accepted risk, not an oversight to be "fixed" by turning
    verification on: cab_meshd presents a self-signed certificate this repo
    has no trust anchor for, and it runs on OpenWrt 18 / OpenSSL 1.1, whose
    handshake needs `@SECLEVEL=0` to be reachable from a modern OpenSSL at
    all. So `check_hostname=False` + `CERT_NONE` means anything on that
    address:port can complete the handshake and be reported as a CAP — a
    detect result is "something answered TLS here", never "the CAP answered".
    Detect writes no frame. Join does send credential-bearing auth material,
    but only after the explicit gate and offline-floor checks and only from an
    owner-only profile. Real peer authentication would need a pinned
    cab_meshd certificate; until then, do not treat this channel as trusted.
    """
    global _CLIENT_TLS_CTX
    ctx = _CLIENT_TLS_CTX
    if ctx is not None:
        return ctx
    with _CLIENT_TLS_LOCK:
        if _CLIENT_TLS_CTX is None:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            # OpenWrt 18 / OpenSSL 1.1 on Xiaoqiang.
            ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
            _CLIENT_TLS_CTX = ctx
        return _CLIENT_TLS_CTX


def _needs_lookup(host: str) -> bool:
    """True when `host` is a name a resolver has to answer for.

    `safe_host` returns an IPv4 literal exactly as it was written, so this is
    asked of the value that reaches the socket rather than of the key it came
    from. An alternate inet_aton spelling ("192.168.001.202", "3232235978" —
    the reporting caveat `safe_host` documents) is not an `ipaddress` literal
    and therefore counts as a lookup here: getaddrinfo answers those without
    leaving the box, so charging them costs nothing, and guessing that it
    would is how the budget goes missing again.
    """
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return True
    return False


def _dial(host: str, port: int, timeout: float, shown: str,
          *, now=time.monotonic):
    """One connected TCP socket to (host, port), lookup included in `timeout`.

    `socket.create_connection((host, port), timeout)` was the whole dial, and
    it does two things with a name that no number in this module bounded:

      * it resolves the name itself, and getaddrinfo takes no timeout at all.
        glibc's default is 5s per nameserver, tried twice, per entry in
        /etc/resolv.conf — so a `production.host` written as a name (the key
        accepts one, `safe_host` accepts one, and `--host` accepts one)
        pointed at a resolver that drops queries sat for half a minute before
        the 4s `DEFAULT_TIMEOUT` even started. `xh role sync` runs `detect` on
        a timer, so that was half a minute per sync of a thread doing nothing,
        and `xh detect` reported it as an ordinary connect failure;
      * it then tries *every* address the name returned, giving each one the
        full `timeout`. A name with four A records was therefore four times the
        budget the caller asked for, before the handshake got its own.

    So the lookup is not interrupted — it is *charged*, which is the same
    reading lib/miio_discover.py resolve(), lan/miio_probe.py resolve() and
    lib/device_list.py _connect_bounded() already apply on their own sockets.
    What is left of the budget after it is what the connect gets, and the
    connect is handed one resolved address rather than a name, so it cannot
    look anything up a second time or multiply the budget by an address count.
    infos[0] is the address, the way both resolve()s above pick it: cab_meshd
    is one hop away on br-lan, so a second A record is not a fallback path.

    An IP literal is not a question and so does not become one: that call is
    the one this module has always made, argument for argument, which keeps
    the default target (192.168.1.202) off the clock entirely.

    TimeoutError, which is an OSError, so mesh/meshctl.py cmd_join and
    lib/mesh_role.py _detect_cap keep handling it exactly as they handle a
    refused connect. The message names the address and the budget for the
    reason `_handshake` gives: this is what ends up in `xh detect`'s errors[].
    """
    if not _needs_lookup(host):
        s = socket.create_connection((host, port), timeout)
        tcp_splice.tune_socket(s, keepalive=False, nodelay=True)
        return s
    started = now()
    infos = socket.getaddrinfo(host, port, 0, socket.SOCK_STREAM)
    if not infos:  # pragma: no cover - getaddrinfo raises instead
        raise OSError(f"no address for {host}")
    left = timeout - (now() - started)
    if left <= 0:
        raise TimeoutError(
            f"xiaomi_cab: the name lookup for {shown} spent the whole "
            f"{timeout:g}s budget"
        )
    sockaddr = infos[0][4]
    s = socket.create_connection((sockaddr[0], sockaddr[1]), left)
    tcp_splice.tune_socket(s, keepalive=False, nodelay=True)
    return s


def _handshake(raw, host: str, shown: str, timeout: float):
    """TLS on `raw`, bounded, or a timeout that says which address stalled.

    The socket timeout is set here rather than trusted from the connect,
    because it is not only the idle timer it looks like: it is the *whole*
    ceiling on the handshake the wrap_socket below performs. `_ssl` builds one
    deadline per `do_handshake()` call from the socket's timeout and recomputes
    the remainder before each select, so a peer that fragments its handshake
    records — or dribbles complete ones forever, keeping OpenSSL making
    progress — gets `timeout` in total, not `timeout` per fragment. Both call
    sites had already set it before wrapping and neither said why; the one
    thing that would silently remove the ceiling is a socket arriving here
    with no timeout at all (CPython builds no deadline for that case), which
    is what `safe_timeout` refusing 0 and None is protecting.

    The message is the part that was missing. `_ssl.c:983: The handshake
    operation timed out` names neither the address nor the budget, and it is
    what `xh detect` puts in its errors[] and what `xh role sync` throws away
    entirely — so a stalled probe of the host hub.yaml names was
    indistinguishable from a stalled probe of anything else. Re-raised as
    TimeoutError, which is an OSError, so mesh/meshctl.py cmd_join and
    lib/mesh_role.py _detect_cap keep handling it exactly as before.

    Nothing here authenticates anything: the context is still `CERT_NONE` with
    `check_hostname=False` (see `tls_context`), and this decides only how long
    we are willing to wait for a peer we cannot identify.
    """
    raw.settimeout(timeout)
    try:
        return tls_context().wrap_socket(raw, server_hostname=host)
    except (socket.timeout, TimeoutError) as exc:
        # Both spellings: `socket.timeout` only became an alias of
        # TimeoutError in 3.10, and before that it is an OSError that is not
        # one — the same version floor `safe_host` notes for IPv6 scope ids.
        raise TimeoutError(
            f"xiaomi_cab: TLS handshake with {shown} did not finish within "
            f"{timeout:g}s ({exc})"
        ) from exc


# How much longer than one idle timeout the whole frame may take. A frame is
# at most HDR_LEN + 65535 bytes and cab_meshd is one hop away on br-lan, so
# this is milliseconds of work with several orders of magnitude of headroom;
# it exists only to put a ceiling on the pathological case below.
_SESSION_TIMEOUT_FACTOR = 4.0


def _recv_frame(
    reader, deadline: float | None = None, *, side: str = "join"
) -> tuple[int, bytes]:
    """Read one frame from a recv-like callable. Accepts one-shot injects.

    `deadline` is an absolute time.monotonic() value for the whole frame, not
    per read. Without one this loop had no ceiling at all: socket.settimeout
    bounds a single recv(), so a peer returning one byte just inside the idle
    timeout kept it going for 65541 reads — about 73 hours at the 4s default —
    with `xh mesh join` apparently hung and the TLS socket held open the whole
    time. ot/mock_ot.py already spells out that settimeout() is an *idle*
    timeout and not a session one; this is the same point on the client side.

    None keeps the old unbounded behaviour, which is what the injected-reader
    tests want: they hand over a list of chunks with no clock involved.

    `side` is `"join"` or `"cap"` and only names the role in error text.
    """
    def _expired() -> bool:
        return deadline is not None and time.monotonic() >= deadline

    buf = bytearray()
    prefix_len = HDR_LEN + COMMON_LEN
    while len(buf) < prefix_len:
        if _expired():
            raise RuntimeError(
                f"xiaomi_cab {side}: timed out waiting for the frame header/common prefix"
            )
        chunk = reader(prefix_len - len(buf))
        if not chunk:
            where = "header" if len(buf) < HDR_LEN else "common area"
            raise RuntimeError(
                f"xiaomi_cab {side}: protocol incomplete (closed before {where})"
            )
        buf.extend(chunk)
    length = struct.unpack_from("!BBHHH", buf, 0)[2]
    total_need = prefix_len + length
    while len(buf) < total_need:
        if _expired():
            raise RuntimeError(
                f"xiaomi_cab {side}: timed out {len(buf) - prefix_len}/{length} bytes into the frame body"
            )
        chunk = reader(total_need - len(buf))
        if not chunk:
            raise RuntimeError(
                f"xiaomi_cab {side}: protocol incomplete (truncated frame)"
            )
        buf.extend(chunk)
    return decode_frame(bytes(buf[:total_need]))


@dataclass
class XiaomiCabBackend:
    name: str = "xiaomi_cab"
    # Single source of truth for `meshctl backends`; see cmd_backends().
    description: str = (
        "Xiaomi WHC cable (cab_meshd). Detects CAP. "
        "Join gated by lan_plane.cab_meshd_join."
    )
    host: str = "192.168.1.202"
    port: int = DEFAULT_PORT
    timeout: float = DEFAULT_TIMEOUT
    handshake_file: str | Path | None = None
    mac: str | None = None

    def _dial_host(self) -> str:
        """`self.host` as connect() may have it, or refuse it by name.

        Checked here, immediately before the socket, and not only in the
        caller: mesh/meshctl.py refuses argv and hub.yaml through safe_host,
        but lib/mesh_role.py read the same production.host for the same probe
        and passed it straight in, so `xh role sync` resolved and dialled a
        value `xh detect` had already refused as a usage error. There is no
        safer default — dialling 192.168.1.202 because hub.yaml named
        something else is not one — so an unusable value is a refusal.
        """
        host = safe_host(self.host)
        if not host:
            raise RuntimeError(
                f"xiaomi_cab: {shown_host(self.host)} is not a bare hostname, "
                f"IPv4 or IPv6 literal; refusing to look it up"
            )
        return host

    def _dial_port(self) -> int:
        """`self.port` as connect() may have it, or refuse it by name.

        The other half of the address `_dial_host` answers for, checked in the
        same place and for the same reason — see `safe_port`, which explains
        why an unchecked value here is a socket to a port nobody named rather
        than an error.
        """
        port = safe_port(self.port)
        if not port:
            raise RuntimeError(
                f"xiaomi_cab: {shown_port(self.port)} is not a TCP port in "
                f"1-65535; refusing to dial it"
            )
        return port

    def _dial_target(self) -> tuple[str, int]:
        """(host, port) for one connect(), or refuse the pair by name."""
        return self._dial_host(), self._dial_port()

    def _dial_timeout(self) -> float:
        """`self.timeout` as a number settimeout() and the deadline can use."""
        return safe_timeout(self.timeout)

    def detect(self, *, offline: bool | None = None) -> list[MeshNode]:
        # Read-only TLS probe. Never writes a frame; joining is a separate,
        # explicit step gated by lan_plane.cab_meshd_join in hub.yaml.
        #
        # Offline is checked before create_connection so a pinned process
        # never even resolves the host: "no controller found" is the honest
        # answer when we were not allowed to look. Callers that need to tell
        # the two apart ask offline_mode() themselves (meshctl does).
        if offline_mode(offline):
            return []
        host, port = self._dial_target()
        timeout = self._dial_timeout()
        shown = address_text(host, port)
        raw = _dial(host, port, timeout, shown)
        ss = None
        try:
            ss = _handshake(raw, host, shown, timeout)
            cipher = ss.cipher()
            version = ss.version()
            # CAP waits for the client; do not write an auth/config frame.
        finally:
            # Close both unconditionally: wrap_socket may fail after taking
            # raw, and a plain TLS error must not leak the TCP socket.
            for s in (ss, raw):
                if s is None:
                    continue
                try:
                    s.close()
                except OSError:
                    pass
        return [
            MeshNode(
                role="whc_cap",
                address=address_text(host, port),
                backend=self.name,
                detail={
                    "tls": version,
                    "cipher": cipher[0] if cipher else "",
                    "transport": "cab_meshd -S",
                    "join": "gated",
                },
            )
        ]

    def join(self, sock=None, reader=None, writer=None) -> JoinOutcome:
        """Write the cab_meshd join frames behind lan_plane.cab_meshd_join.

        Inject sock and/or reader/writer for unit tests (no live TLS).
        Incomplete protocol raises RuntimeError after closing a socket we own.

        A return is `JoinOutcome(stage="sync_reply_sent",
        topology_verified=False)`: the three frames were written. It is
        not CAP registration and it does not fetch topo. Gate / offline /
        protocol failures still raise. AUTH_REQ is generated from hmac_seed
        (RE q-key) and is not a replay of profile `auth_request_b64`. After
        SYNC_REPLY an owned TLS socket is held `hold_seconds` so CAP
        `cap_init` can finish, then closed.
        """
        # Gate check comes first, before any socket is opened: while
        # lan_plane.cab_meshd_join is false in hub.yaml this method refuses
        # without touching the network, so the checked-in default never
        # mutates the live WHC or any gateway configuration.
        if not lanplane.open_gate(JOIN_GATE):
            why = lanplane.why_closed(JOIN_GATE) or (
                f"lan_plane.{JOIN_GATE} is false in hub.yaml"
            )
            raise RuntimeError(f"join refused: cab_meshd_join gate closed ({why})")
        # Then the offline floor, and deliberately regardless of whether a
        # transport was injected: XH_OFFLINE says this process does not join
        # the mesh, not merely that it does not open its own socket. An
        # injected reader/writer is still somebody's live connection.
        why_offline = offline_reason()
        if why_offline:
            raise RuntimeError(f"join refused: {why_offline}")
        injected = reader is not None or writer is not None
        if injected and (reader is None or writer is None):
            raise RuntimeError("xiaomi_cab join: reader and writer must both be provided")
        profile = CabHandshakeProfile.load(handshake_profile_path(self.handshake_file))
        mac = resolve_re_mac(self.mac, profile.re_mac)
        auth_req = make_auth_req(secrets.token_hex(7), mac, profile.hmac_seed)
        own_raw = None
        own_ss = None
        ss = sock
        try:
            if reader is None or writer is None:
                if ss is None:
                    # Only on the branch that opens its own socket: an
                    # injected transport is already connected to somebody,
                    # and self.host is not what it is connected to.
                    host, port = self._dial_target()
                    timeout = self._dial_timeout()
                    shown = address_text(host, port)
                    own_raw = _dial(host, port, timeout, shown)
                    own_ss = _handshake(own_raw, host, shown, timeout)
                    ss = own_ss
                writer = ss.sendall
                reader = ss.recv
            deadline = None
            if own_ss is not None or sock is not None:
                deadline = time.monotonic() + (
                    self._dial_timeout() * _SESSION_TIMEOUT_FACTOR
                )

            def read_stage(stage: str) -> tuple[int, bytes]:
                try:
                    return _recv_frame(reader, deadline)
                except (OSError, ValueError, ssl.SSLError, TimeoutError) as exc:
                    raise RuntimeError(
                        f"xiaomi_cab join: {stage} incomplete "
                        f"({type(exc).__name__}: {exc})"
                    ) from exc

            def write_stage(frame: bytes) -> None:
                try:
                    writer(frame)
                except (OSError, ValueError, ssl.SSLError, TimeoutError) as exc:
                    raise RuntimeError(
                        f"xiaomi_cab join: protocol incomplete "
                        f"({type(exc).__name__}: {exc})"
                    ) from exc

            # Production-observed mutual authentication and synchronization:
            # RE AUTH_REQ -> CAP AUTH_REPLY -> CAP AUTH_REQ -> RE AUTH_REPLY
            # -> CAP SYNC_REQ -> RE SYNC_REPLY.
            write_stage(encode_frame(MSG_AUTH_REQ, auth_req))

            msg_type, auth_reply = read_stage("CAP auth reply")
            if msg_type != MSG_AUTH_REPLY:
                raise RuntimeError(
                    f"xiaomi_cab join: unexpected msg_type {msg_type} "
                    f"while waiting for AUTH_REPLY={MSG_AUTH_REPLY}"
                )
            if len(auth_reply) != AUTH_REPLY_LEN:
                raise RuntimeError("xiaomi_cab join: AUTH_REPLY body is not 32 bytes")
            if auth_reply[0] != 1:
                raise RuntimeError("xiaomi_cab join: CAP rejected auth")

            msg_type, cap_auth = read_stage("CAP auth request")
            if msg_type != MSG_AUTH_REQ:
                raise RuntimeError(
                    f"xiaomi_cab join: unexpected msg_type {msg_type} "
                    f"while waiting for AUTH_REQ={MSG_AUTH_REQ}"
                )
            if not _validate_cap_auth(cap_auth):
                if _debug_enabled():
                    _log_cap_auth_debug(cap_auth, profile.expected_cap_id_sha256)
                raise RuntimeError("xiaomi_cab join: CAP auth frame is not 163 bytes")
            # HMAC with the CAP (x) key. A mismatch is not fatal: still reply.
            verify_auth_hmac(cap_auth, profile.hmac_seed, cap=True)
            write_stage(encode_frame(MSG_AUTH_REPLY, AUTH_REPLY_OK))

            msg_type, sync_request = read_stage("CAP sync request")
            if msg_type != MSG_SYNC_REQ:
                raise RuntimeError(
                    f"xiaomi_cab join: unexpected msg_type {msg_type} "
                    f"while waiting for SYNC_REQ={MSG_SYNC_REQ}"
                )
            # A captured RD08 sync request is 1598 bytes and carries Wi-Fi,
            # backhaul and management configuration. Do not log or persist it.
            if len(sync_request) < 512:
                raise RuntimeError("xiaomi_cab join: implausibly short sync request")
            write_stage(encode_frame(MSG_SYNC_REPLY, SYNC_REPLY_BODY))
            hold = hold_seconds(owned_socket=own_ss is not None)
            if hold > 0.0:
                time.sleep(hold)
        finally:
            # Close sockets we opened on every path (success, protocol error,
            # or a wrap_socket failure that left only the raw TCP socket).
            for s in (own_ss, own_raw):
                if s is None:
                    continue
                try:
                    s.close()
                except OSError:
                    pass
        # Frames written. Not a claim that this box is on the CAP.
        return JoinOutcome(stage="sync_reply_sent", topology_verified=False)

    def handle_re(
        self, reader, writer, *, owned_socket: bool = False
    ) -> CapJoinOutcome:
        """Inverted cab_meshd session: this box is CAP, the peer is RE.

        Gate and offline floor apply even to injected transports, same as
        join. A q-key HMAC mismatch does not send AUTH_REPLY success.
        After SYNC_REPLY an owned accepted socket is held `hold_seconds`.
        """
        if not lanplane.open_gate(CAP_GATE):
            why = lanplane.why_closed(CAP_GATE) or (
                f"lan_plane.{CAP_GATE} is false in hub.yaml"
            )
            raise RuntimeError(f"cap refused: cab_meshd_cap gate closed ({why})")
        why_offline = offline_reason()
        if why_offline:
            raise RuntimeError(f"cap refused: {why_offline}")
        if reader is None or writer is None:
            raise RuntimeError(
                "xiaomi_cab cap: reader and writer must both be provided"
            )
        profile = CabHandshakeProfile.load(handshake_profile_path(self.handshake_file))
        # cap_mac, not re_mac: XH_CAB_MAC / identity still apply (dual-role).
        mac = resolve_re_mac(self.mac, profile.cap_mac)
        auth_req = make_auth_req(
            secrets.token_hex(7), mac, profile.hmac_seed, cap=True
        )
        sync_body = wired_sync_request(profile)
        deadline = None
        if owned_socket:
            deadline = time.monotonic() + (
                self._dial_timeout() * _SESSION_TIMEOUT_FACTOR
            )

        def read_stage(stage: str) -> tuple[int, bytes]:
            try:
                return _recv_frame(reader, deadline, side="cap")
            except (OSError, ValueError, ssl.SSLError, TimeoutError) as exc:
                raise RuntimeError(
                    f"xiaomi_cab cap: {stage} incomplete "
                    f"({type(exc).__name__}: {exc})"
                ) from exc

        def write_stage(frame: bytes) -> None:
            try:
                writer(frame)
            except (OSError, ValueError, ssl.SSLError, TimeoutError) as exc:
                raise RuntimeError(
                    f"xiaomi_cab cap: protocol incomplete "
                    f"({type(exc).__name__}: {exc})"
                ) from exc

        msg_type, re_auth = read_stage("RE auth request")
        if msg_type != MSG_AUTH_REQ:
            raise RuntimeError(
                f"xiaomi_cab cap: unexpected msg_type {msg_type} "
                f"while waiting for AUTH_REQ={MSG_AUTH_REQ}"
            )
        if len(re_auth) != AUTH_BODY_LEN:
            raise RuntimeError("xiaomi_cab cap: RE AUTH_REQ is not 163 bytes")
        if not verify_auth_hmac(re_auth, profile.hmac_seed, cap=False):
            raise RuntimeError("xiaomi_cab cap: RE AUTH_REQ HMAC mismatch")
        re_mac = auth_mac_from_body(re_auth)

        write_stage(encode_frame(MSG_AUTH_REPLY, AUTH_REPLY_OK))
        write_stage(encode_frame(MSG_AUTH_REQ, auth_req))

        msg_type, re_reply = read_stage("RE auth reply")
        if msg_type != MSG_AUTH_REPLY:
            raise RuntimeError(
                f"xiaomi_cab cap: unexpected msg_type {msg_type} "
                f"while waiting for AUTH_REPLY={MSG_AUTH_REPLY}"
            )
        if len(re_reply) != AUTH_REPLY_LEN:
            raise RuntimeError("xiaomi_cab cap: AUTH_REPLY body is not 32 bytes")
        if re_reply[0] != 1:
            raise RuntimeError("xiaomi_cab cap: RE rejected auth")

        write_stage(encode_frame(MSG_SYNC_REQ, sync_body))

        msg_type, sync_reply = read_stage("RE sync reply")
        if msg_type != MSG_SYNC_REPLY:
            raise RuntimeError(
                f"xiaomi_cab cap: unexpected msg_type {msg_type} "
                f"while waiting for SYNC_REPLY={MSG_SYNC_REPLY}"
            )
        if len(sync_reply) != SYNC_REPLY_LEN:
            raise RuntimeError("xiaomi_cab cap: SYNC_REPLY body is not 32 bytes")

        hold = hold_seconds(owned_socket=owned_socket)
        if hold > 0.0:
            time.sleep(hold)
        return CapJoinOutcome(re_mac=re_mac, stage="sync_reply_received")

    def serve(
        self,
        sock=None,
        reader=None,
        writer=None,
        listen=None,
        *,
        bind: object = None,
        port: object = None,
    ) -> CapJoinOutcome:
        """One CAP session. Injected transports skip bind; real bind is gated.

        `reader`/`writer` or `sock` (already-accepted) never open a listen
        socket. `listen` is an already-bound socket; one connection is
        accepted. Otherwise bind `XH_CAB_CAP_BIND`:`XH_CAB_CAP_PORT` (default
        127.0.0.1:19553) with `XH_CAB_CAP_CERT` / `XH_CAB_CAP_KEY`. Missing
        certs refuse before bind. `self.host` is the upstream CAP for join
        and is not this listen address.
        """
        if not lanplane.open_gate(CAP_GATE):
            why = lanplane.why_closed(CAP_GATE) or (
                f"lan_plane.{CAP_GATE} is false in hub.yaml"
            )
            raise RuntimeError(f"cap refused: cab_meshd_cap gate closed ({why})")
        why_offline = offline_reason()
        if why_offline:
            raise RuntimeError(f"cap refused: {why_offline}")

        injected = reader is not None or writer is not None
        if injected:
            if reader is None or writer is None:
                raise RuntimeError(
                    "xiaomi_cab cap: reader and writer must both be provided"
                )
            return self.handle_re(reader, writer, owned_socket=False)

        if sock is not None:
            return self.handle_re(sock.recv, sock.sendall, owned_socket=False)

        if listen is not None:
            conn, _addr = listen.accept()
            try:
                return self.handle_re(
                    conn.recv, conn.sendall, owned_socket=True
                )
            finally:
                try:
                    conn.close()
                except OSError:
                    pass

        ctx = tls_server_context(*cap_cert_paths())
        host, parsed = cap_listen_target(bind, port)
        family = socket.AF_INET6 if ":" in host else socket.AF_INET
        raw = socket.socket(family, socket.SOCK_STREAM)
        ss = None
        conn = None
        try:
            raw.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            raw.bind((host, parsed))
            raw.listen(1)
            timeout = self._dial_timeout()
            raw.settimeout(timeout)
            conn, _addr = raw.accept()
            conn.settimeout(timeout)
            ss = ctx.wrap_socket(conn, server_side=True)
            return self.handle_re(ss.recv, ss.sendall, owned_socket=True)
        finally:
            for s in (ss, conn, raw):
                if s is None:
                    continue
                try:
                    s.close()
                except OSError:
                    pass
