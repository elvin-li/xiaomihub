"""Xiaomi cable-mesh (cab_meshd) backend.

Implements the production-observed 8-byte header, 36-byte common area, and
mutual AUTH_REQ/AUTH_REPLY + SYNC_REQ/SYNC_REPLY TLS exchange for both RE join
(`join`) and inverted CAP listen (`handle_re` / `serve`), plus read-only TLS
detection (`detect`).

TLS uses `CERT_NONE` with `@SECLEVEL=0` (see `tls_context`): the channel is
encrypted but the peer is not authenticated, so `detect` only reports that
something answered TLS on `host:port`. Name resolution in `_dial`, the TLS
handshake via `do_handshake()` (`_handshake`), and frame reads (`_recv_frame`)
are all bounded so an unauthenticated peer cannot stall callers.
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

_ROOT = Path(__file__).resolve().parents[2]
_LIB = _ROOT / "lib"
if str(_LIB) not in sys.path:
    sys.path.insert(0, str(_LIB))
import lanplane
import safeio
from identity_store import is_production_host
from net import tcp_splice

OFFLINE_ENV_VARS = ("XH_OFFLINE", "XH_MESH_OFFLINE")
_TRUE_FLAGS = frozenset({"1", "true", "yes", "on"})

FRAME_VER = 0x10
FRAME_REV = 0x01
HDR_LEN = 8
COMMON_LEN = 36
COMMON_ZERO = b"\x00" * COMMON_LEN

MSG_AUTH_REQ = 0x0004
MSG_AUTH_REPLY = 0x0005
MSG_SYNC_REQ = 0x0006
MSG_SYNC_REPLY = 0x0007

AUTH_BODY_LEN = 163
AUTH_ID_SLOT = 16
AUTH_PASS_SLOT = 128
AUTH_MAC_SLOT = 19
AUTH_REPLY_LEN = 32
SYNC_REPLY_LEN = 32

RE_HMAC_PREFIX = b"q"
CAP_HMAC_PREFIX = b"x"

AUTH_REPLY_OK = b"\x01" + b"\x00" * 31
SYNC_REPLY_BODY = b"\x01recv config sync correctly.\n".ljust(SYNC_REPLY_LEN, b"\x00")
_FRAME_HDR = struct.Struct("!BBHHH")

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
_DEFAULT_HANDSHAKE = _ROOT / ".xgg-private" / "cab_meshd" / "handshake.json"
_MAX_PROFILE_BYTES = 16 * 1024

DEFAULT_TIMEOUT = 4.0
MAX_TIMEOUT = 300.0
_SESSION_TIMEOUT_FACTOR = 4.0

_DEBUG_ENV = "XH_CAB_DEBUG"

_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9_\-]{0,61}[A-Za-z0-9])?$")
_HMAC_SEED_RE = re.compile(r"[0-9a-f]{32}")
_MAC_COLON_RE = re.compile(r"([0-9a-f]{2}:){5}[0-9a-f]{2}")
_MAC_SEP_RE = re.compile(r"[:.\-]")
_MAC_HEX12_RE = re.compile(r"[0-9a-f]{12}")
_AUTH_ID_RE = re.compile(r"[0-9a-f]{14}")
_SHA256_HEX_RE = re.compile(r"[0-9a-f]{64}")

_CLIENT_TLS_LOCK = threading.Lock()
_CLIENT_TLS_CTX: ssl.SSLContext | None = None


def _env_flag(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in _TRUE_FLAGS


def offline_mode(explicit: bool | None = None) -> bool:
    """True when this backend must not open a socket to a controller.

    `XH_OFFLINE` / `XH_MESH_OFFLINE` act as a floor (`explicit=False` cannot
    re-enable network probes while either is set).
    """
    if any(_env_flag(name) for name in OFFLINE_ENV_VARS):
        return True
    return bool(explicit)


def offline_reason() -> str:
    """Return the active offline switch description, or ''."""
    pinned = [name for name in OFFLINE_ENV_VARS if _env_flag(name)]
    if not pinned:
        return ""
    return f"offline mode is pinned ({' / '.join(pinned)})"


def safe_host(value: object) -> str:
    """Return `value` as a bare hostname or IP for connect(), or '' if invalid.

    Accepts bare or bracketed IPv6 literals (returning them bare without scope
    IDs) and dot-separated alphanumeric hostname/IPv4 labels. Non-dotted
    `inet_aton` IPv4 spellings are returned verbatim; identity guards fold them
    via `is_production_host`.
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
    text = "" if value is None else str(value).strip()
    return repr(text[:64] + "..." if len(text) > 64 else text)


def shown_host(value: object) -> str:
    """Return a bounded repr of a refused host for error messages."""
    return _bounded(value)


def shown_port(value: object) -> str:
    """Return a bounded repr of a refused port for error messages."""
    return _bounded(value)


def address_text(host: str, port: int) -> str:
    """Format `host:port`, bracketing IPv6 literals."""
    return f"[{host}]:{port}" if ":" in str(host) else f"{host}:{port}"


def port_digits(value: object) -> int | None:
    """Parse ASCII decimal port digits (at most 5), or return None."""
    text = str("" if value is None else value).strip()
    if not (text.isascii() and text.isdigit()) or len(text) > 5:
        return None
    return int(text)


def safe_port(value: object) -> int:
    """Return `value` as a TCP port in 1..65535, or 0 if invalid."""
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
    """Encode one cab_meshd frame container."""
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
        _FRAME_HDR.pack(FRAME_VER, FRAME_REV, len(body), msg_type, sequence)
        + common
        + body
    )


_AUTH_REPLY_OK_FRAME = encode_frame(MSG_AUTH_REPLY, AUTH_REPLY_OK)
_SYNC_REPLY_FRAME = encode_frame(MSG_SYNC_REPLY, SYNC_REPLY_BODY)
_PROFILE_CACHE_LOCK = threading.Lock()
_PROFILE_CACHE: tuple[str, bytes, "CabHandshakeProfile"] | None = None


def decode_frame(data: bytes | bytearray | memoryview) -> tuple[int, bytes]:
    """Decode one cab_meshd frame and return `(msg_type, body)`."""
    minimum = HDR_LEN + COMMON_LEN
    if len(data) < minimum:
        raise ValueError("short frame")
    ver, rev, length, msg_type, sequence = _FRAME_HDR.unpack_from(data, 0)
    if ver != FRAME_VER or rev != FRAME_REV:
        raise ValueError(f"version mismatch {ver:#x}.{rev:#x}")
    if sequence != 0:
        raise ValueError(f"unsupported sequence {sequence}")
    if memoryview(data)[HDR_LEN:minimum] != COMMON_ZERO:
        raise ValueError("unsupported non-zero common area")
    body_len = len(data) - minimum
    if body_len < length:
        raise ValueError(f"truncated body ({body_len}/{length} bytes)")
    if body_len > length:
        raise ValueError(f"{body_len - length} trailing bytes after the frame")
    return msg_type, bytes(data[minimum:])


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
    raw = document.get(field)
    if raw is None:
        return b""
    return _decode_profile_payload(raw, field, expected)


def require_hmac_seed(value: object) -> str:
    """Validate a 32-char lowercase hex HMAC seed without echoing it."""
    if not isinstance(value, str) or not _HMAC_SEED_RE.fullmatch(value):
        raise RuntimeError(
            "xiaomi_cab: hmac_seed must be 32 lowercase hex characters"
        )
    return value


def hmac_key(seed: str, *, cap: bool = False) -> bytes:
    """Build runtime cab_meshd HMAC key (`q` + seed[1:] for RE, `x` + seed[1:] for CAP)."""
    text = require_hmac_seed(seed)
    prefix = CAP_HMAC_PREFIX if cap else RE_HMAC_PREFIX
    return prefix + text.encode("ascii")[1:]


def canonicalize_mac(value: object) -> str:
    """Normalize a 6-octet MAC to lowercase `xx:xx:xx:xx:xx:xx`, or return ''."""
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
    """Build a 163-byte AUTH_REQ payload (16B id, 128B b64 HMAC-SHA256, 19B MAC)."""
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
    digest = hmac.digest(hmac_key(seed, cap=cap), ident_bytes, "sha256")
    proof = base64.b64encode(digest)
    body = (
        ident_bytes.ljust(AUTH_ID_SLOT, b"\x00")
        + proof.ljust(AUTH_PASS_SLOT, b"\x00")
        + mac_text.encode("ascii").ljust(AUTH_MAC_SLOT, b"\x00")
    )
    if len(body) != AUTH_BODY_LEN:
        raise RuntimeError("xiaomi_cab: AUTH_REQ body is not 163 bytes")
    return body


_DNS_SEM = threading.BoundedSemaphore(8)


def verify_auth_hmac(
    body: bytes, seed: str, *, cap: bool = False, expected_mac: str = ""
) -> bool:
    """Return True when `body` is a valid 163-byte AUTH_REQ matching seed/role/MAC.

    Per Xiaomi's `cab_meshd` wire protocol, the HMAC-SHA256 covers the 14-byte
    identity string (`q`/`x` + seed[1:]). This validator also strictly enforces
    zero-padded identity/proof/MAC slots and rejects empty or tampered MACs
    (and mismatches against `expected_mac` when provided).
    """
    if len(body) != AUTH_BODY_LEN:
        return False
    ident_slot = body[:AUTH_ID_SLOT]
    proof_slot = body[AUTH_ID_SLOT : AUTH_ID_SLOT + AUTH_PASS_SLOT]
    mac_slot = body[AUTH_ID_SLOT + AUTH_PASS_SLOT : AUTH_BODY_LEN]

    ident = ident_slot.rstrip(b"\x00")
    if ident_slot[len(ident) :].strip(b"\x00"):
        return False
    try:
        ident_text = ident.decode("ascii")
    except UnicodeDecodeError:
        return False
    if not _AUTH_ID_RE.fullmatch(ident_text):
        return False

    proof = proof_slot.rstrip(b"\x00")
    if proof_slot[len(proof) :].strip(b"\x00"):
        return False
    try:
        digest = base64.b64decode(proof, validate=True)
    except (ValueError, binascii.Error):
        return False

    mac_raw = mac_slot.rstrip(b"\x00")
    if not mac_raw or mac_slot[len(mac_raw) :].strip(b"\x00"):
        return False
    try:
        mac_text = mac_raw.decode("ascii")
    except UnicodeDecodeError:
        return False
    canon_mac = canonicalize_mac(mac_text)
    if not canon_mac or mac_text != canon_mac:
        return False
    if expected_mac:
        want_mac = canonicalize_mac(expected_mac)
        if not want_mac or not hmac.compare_digest(canon_mac, want_mac):
            return False

    expected = hmac.digest(hmac_key(seed, cap=cap), ident, "sha256")
    return hmac.compare_digest(digest, expected)


def hold_seconds(*, owned_socket: bool) -> float:
    """Return seconds to hold an owned TLS session after SYNC_REPLY (0..120)."""
    default = DEFAULT_HOLD_S if owned_socket else 0.0
    raw = os.environ.get(_HOLD_ENV)
    if raw is None or str(raw).strip() == "":
        return default
    try:
        value = float(raw)
    except (TypeError, ValueError, OverflowError):
        return default
    if not math.isfinite(value) or value < 0.0:
        return default
    return 0.0 if value == 0.0 else min(value, MAX_HOLD_S)


def _identity_dinfo_paths() -> list[Path]:
    ident = os.environ.get("IDENTITY_DIR")
    if ident is not None and str(ident).strip():
        return [Path(str(ident).strip()) / "dinfo.json"]
    return [safeio.repo_root(_ROOT) / "identity" / "current" / "dinfo.json"]


def _mac_from_identity() -> str:
    """Read `mac` or `mac_lan` from dinfo.json via bounded non-blocking read."""
    for path in _identity_dinfo_paths():
        document = safeio.read_json_capped(path, _MAX_DINFO_BYTES)
        if not isinstance(document, dict):
            continue
        for key in ("mac", "mac_lan"):
            mac = canonicalize_mac(document.get(key))
            if mac:
                return mac
    return ""


def resolve_re_mac(explicit: object = None, profile_mac: object = None) -> str:
    """Return first valid 6-octet MAC from explicit, env, profile, or identity."""
    for candidate in (explicit, os.environ.get(_MAC_ENV), profile_mac):
        mac = canonicalize_mac(candidate)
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
    raw = document.get(field)
    return raw.strip() if isinstance(raw, str) else ""


def _optional_profile_mac(document: dict, field: str) -> str:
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
    raw = document.get("sync_request_b64")
    if not isinstance(raw, str) or not raw.strip():
        return b""
    try:
        value = base64.b64decode(raw, validate=True)
    except (ValueError, binascii.Error):
        return b""
    return value if len(value) >= WIRED_SYNC_LEN else b""


def wired_sync_request(profile: CabHandshakeProfile | None = None) -> bytes:
    """Return a profile SYNC_REQ override (>= 512B) or the 512B placeholder."""
    body = b"" if profile is None else bytes(profile.sync_request)
    return body if len(body) >= WIRED_SYNC_LEN else WIRED_SYNC_PLACEHOLDER


def auth_mac_from_body(body: bytes) -> str:
    """Extract canonical MAC from a 163-byte AUTH_REQ, or return ''."""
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
    def load(cls, path: Path) -> CabHandshakeProfile:
        """Load an owner-only regular handshake JSON file without following symlinks."""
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
        global _PROFILE_CACHE
        pkey = str(path)
        digest = hashlib.blake2b(raw, digest_size=16).digest()
        with _PROFILE_CACHE_LOCK:
            cached = _PROFILE_CACHE
            if cached is not None and cached[0] == pkey and cached[1] == digest:
                return cached[2]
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
        prof = cls(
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
        with _PROFILE_CACHE_LOCK:
            _PROFILE_CACHE = (pkey, digest, prof)
        return prof


@dataclass(frozen=True)
class CapJoinOutcome:
    """Local CAP progress after one RE session (not CAP topo registration)."""

    re_mac: str
    stage: str = "sync_reply_received"


@dataclass(frozen=True)
class JoinOutcome:
    """Local join progress after writing cab_meshd frames (not CAP registration)."""

    stage: str
    topology_verified: bool = False


def topo_contains_ip(body: object, ip: object) -> bool:
    """Return True when `ip` appears in a CAP topo_graph JSON body."""
    from device_list import flatten_topo

    want = "" if ip is None else str(ip).strip()
    if not want or not isinstance(body, dict):
        return False
    return any(str(row.get("ip") or "") == want for row in flatten_topo(body))


def _debug_enabled() -> bool:
    return _env_flag(_DEBUG_ENV)


def _is_base64(value: bytes) -> bool:
    try:
        base64.b64decode(value, validate=True)
    except (ValueError, binascii.Error):
        return False
    return True


def _log_cap_auth_debug(payload: bytes, expected_id_sha256: str) -> None:
    """Print structural facts and hashes for a rejected CAP AUTH_REQ (no secrets)."""
    if len(payload) != AUTH_BODY_LEN:
        print(
            f"xiaomi_cab debug: CAP auth length {len(payload)} != {AUTH_BODY_LEN}",
            file=sys.stderr,
        )
        return
    identity = payload[:AUTH_ID_SLOT]
    proof_slot = payload[AUTH_ID_SLOT : AUTH_ID_SLOT + AUTH_PASS_SLOT]
    mac_slot = payload[AUTH_ID_SLOT + AUTH_PASS_SLOT :]
    identity_text = identity.rstrip(b"\x00")
    proof = proof_slot.rstrip(b"\x00")
    ident_sha = hashlib.sha256(identity).hexdigest()
    proof_padding_zero = not proof_slot[len(proof) :].strip(b"\x00")
    mac_slot_zero = not mac_slot.strip(b"\x00")
    print(
        "xiaomi_cab debug: "
        f"identity_len={len(identity_text)} "
        f"identity_sha256={ident_sha} "
        f"identity_sha256_matches_profile={hmac.compare_digest(ident_sha, expected_id_sha256)} "
        f"proof_len={len(proof)} "
        f"proof_padding_zero={proof_padding_zero} "
        f"proof_base64_valid={_is_base64(proof)} "
        f"mac_slot_zero={mac_slot_zero} "
        f"mac_slot_sha256={hashlib.sha256(mac_slot).hexdigest()}",
        file=sys.stderr,
    )


def _verify_cap_id_fingerprint(payload: bytes, expected_id_sha256: str) -> bool:
    if len(payload) != AUTH_BODY_LEN or not expected_id_sha256:
        return False
    ident_sha = hashlib.sha256(payload[:AUTH_ID_SLOT]).hexdigest()
    return hmac.compare_digest(ident_sha, expected_id_sha256)


def _validate_cap_auth(payload: bytes) -> bool:
    return len(payload) == AUTH_BODY_LEN


def handshake_profile_path(explicit: object = None) -> Path:
    raw = explicit if explicit is not None else os.environ.get(_HANDSHAKE_ENV)
    if raw is None or str(raw).strip() == "":
        return _DEFAULT_HANDSHAKE
    return Path(str(raw)).expanduser()


def safe_timeout(value: object) -> float:
    """Return `value` clamped to (0, MAX_TIMEOUT], or DEFAULT_TIMEOUT."""
    try:
        t = float(value)
    except (TypeError, ValueError, OverflowError):
        return DEFAULT_TIMEOUT
    if not math.isfinite(t) or t <= 0.0:
        return DEFAULT_TIMEOUT
    return min(t, MAX_TIMEOUT)


def _owner_only_file(path: Path, what: str) -> Path:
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
    """Resolve `XH_CAB_CAP_CERT` and `XH_CAB_CAP_KEY` paths, or raise."""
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
    """Build TLS server context for CAP listen using owner-only cert and key."""
    cert = _owner_only_file(Path(certfile), "CAP TLS cert")
    key = _owner_only_file(Path(keyfile), "CAP TLS key")
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
    try:
        ctx.load_cert_chain(str(cert), str(key))
    except ssl.SSLError as exc:
        raise RuntimeError("xiaomi_cab cap: TLS cert/key could not be loaded") from exc
    return ctx


def _require_gate(gate: str, action: str) -> None:
    if not lanplane.open_gate(gate):
        why = lanplane.why_closed(gate) or f"lan_plane.{gate} is false in hub.yaml"
        raise RuntimeError(f"{action} refused: {gate} gate closed ({why})")


def _require_online(action: str) -> None:
    why = offline_reason()
    if why:
        raise RuntimeError(f"{action} refused: {why}")


def cap_listen_target(bind: object = None, port: object = None) -> tuple[str, int]:
    """Return validated `(host, port)` for CAP listen, enforcing gates for non-loopback."""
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

    host = resolve_and_check_bind_host(host, parsed, label="xiaomi_cab cap")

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


def tls_context() -> ssl.SSLContext:
    """Return shared client TLS context (`CERT_NONE`, `@SECLEVEL=0`, not authenticated).

    cab_meshd uses a self-signed certificate on OpenWrt 18 / OpenSSL 1.1, so the
    channel is encrypted without peer verification; `detect` only confirms TLS
    responded at `host:port`.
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
            ctx.set_ciphers("DEFAULT:@SECLEVEL=0")
            _CLIENT_TLS_CTX = ctx
        return _CLIENT_TLS_CTX


def _needs_lookup(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return True
    return False


def resolve_host_bounded(
    host: str,
    port: int,
    timeout: float,
    *,
    now=time.monotonic,
    stop: threading.Event | None = None,
    prefix: str = "xiaomi_cab",
    shown: str = "",
) -> tuple[list[tuple], float]:
    """Resolve `(host, port)` inside `timeout` using a bounded daemon worker.

    Returns `(infos, remaining_timeout)` or raises `TimeoutError`/`OSError`
    without opening any socket when the deadline expires or `stop` is set.
    """
    label = shown or address_text(host, port)
    budget = safe_timeout(timeout)
    started = now()
    deadline = started + budget
    if stop is not None and stop.is_set():
        raise TimeoutError(f"{prefix}: cancelled before name lookup for {label}")
    if not _DNS_SEM.acquire(timeout=min(budget, 0.25)):
        raise TimeoutError(
            f"{prefix}: DNS worker pool saturated while looking up {label}"
        )
    done = threading.Event()
    result: dict = {}

    def _lookup() -> None:
        try:
            result["infos"] = socket.getaddrinfo(host, port, 0, socket.SOCK_STREAM)
        except BaseException as exc:
            result["err"] = exc
        finally:
            done.set()
            _DNS_SEM.release()

    t = threading.Thread(target=_lookup, daemon=True, name="xh-dns-lookup")
    try:
        t.start()
    except BaseException:
        _DNS_SEM.release()
        raise

    while not done.is_set():
        if stop is not None and stop.is_set():
            raise TimeoutError(f"{prefix}: cancelled during name lookup for {label}")
        left = deadline - now()
        if left <= 0:
            raise TimeoutError(
                f"{prefix}: the name lookup for {label} spent the whole "
                f"{budget:g}s budget"
            )
        done.wait(min(0.05, left))

    if stop is not None and stop.is_set():
        raise TimeoutError(f"{prefix}: cancelled during name lookup for {label}")
    if "err" in result:
        err = result["err"]
        raise err
    infos = result.get("infos") or []
    if not infos:  # pragma: no cover - getaddrinfo raises instead
        raise OSError(f"no address for {host}")
    left = budget - (now() - started)
    if left <= 0:
        raise TimeoutError(
            f"{prefix}: the name lookup for {label} spent the whole "
            f"{budget:g}s budget"
        )
    return infos, left


def resolve_and_check_bind_host(
    host: str,
    port: int,
    *,
    timeout: float = DEFAULT_TIMEOUT,
    label: str = "xiaomi_cab cap",
) -> str:
    """Resolve hostname bind targets, refuse production CAP IPs, and pin validated IP."""
    if is_production_host(host):
        raise RuntimeError(
            f"{label}: {shown_host(host)} is the production CAP; refusing bind"
        )
    if not _needs_lookup(host):
        return host
    infos, _left = resolve_host_bounded(host, port, timeout, prefix=label)
    for info in infos:
        sockaddr = info[4] if len(info) >= 5 else None
        if sockaddr and is_production_host(sockaddr[0]):
            raise RuntimeError(
                f"{label}: {shown_host(host)} resolves to the production CAP; refusing bind"
            )
    return str(infos[0][4][0])


def _enforce_socket_timeout(sock, timeout: float, *, side: str = "join") -> float:
    """Ensure caller-provided socket has a finite positive timeout <= `timeout`."""
    budget = safe_timeout(timeout)
    settimeout = getattr(sock, "settimeout", None)
    if not callable(settimeout):
        raise RuntimeError(
            f"xiaomi_cab {side}: caller socket must support settimeout()"
        )
    eff = budget
    gettimeout = getattr(sock, "gettimeout", None)
    if callable(gettimeout):
        try:
            cur = gettimeout()
        except OSError as exc:
            raise RuntimeError(
                f"xiaomi_cab {side}: caller socket timeout unavailable"
            ) from exc
        if isinstance(cur, (int, float)) and math.isfinite(cur) and 0.0 < cur < eff:
            eff = float(cur)
    try:
        settimeout(eff)
    except (OSError, TypeError, ValueError) as exc:
        raise RuntimeError(
            f"xiaomi_cab {side}: could not enforce socket timeout"
        ) from exc
    return eff


def _dial(
    host: str, port: int, timeout: float, shown: str, *, now=time.monotonic
):
    """Connect TCP socket to `(host, port)`, charging DNS lookup against `timeout`."""
    if not _needs_lookup(host):
        s = socket.create_connection((host, port), timeout)
        try:
            tcp_splice.tune_socket(s, keepalive=False, nodelay=True)
        except BaseException:
            _close_sockets(s)
            raise
        return s
    infos, left = resolve_host_bounded(
        host, port, timeout, now=now, prefix="xiaomi_cab", shown=shown
    )
    sockaddr = infos[0][4]
    s = socket.create_connection((sockaddr[0], sockaddr[1]), left)
    try:
        tcp_splice.tune_socket(s, keepalive=False, nodelay=True)
    except BaseException:
        _close_sockets(s)
        raise
    return s


def _handshake(raw, host: str, shown: str, timeout: float):
    """Run TLS `do_handshake()` via `wrap_socket` with `timeout` ceiling (`CERT_NONE`).

    Sets `raw.settimeout(timeout)` so CPython enforces an overall handshake
    deadline; re-raises timeout failures as `TimeoutError` naming `shown` and
    `timeout`.
    """
    raw.settimeout(timeout)
    try:
        return tls_context().wrap_socket(raw, server_hostname=host)
    except (socket.timeout, TimeoutError) as exc:
        raise TimeoutError(
            f"xiaomi_cab: TLS handshake with {shown} did not finish within "
            f"{timeout:g}s ({exc})"
        ) from exc


def _recv_frame(
    reader,
    deadline: float | None = None,
    *,
    side: str = "join",
    sock=None,
) -> tuple[int, bytes]:
    """Read and decode one cab_meshd frame from `reader` within `deadline`."""
    def _expired() -> bool:
        return deadline is not None and time.monotonic() >= deadline

    def _cap_timeout() -> None:
        if deadline is None or sock is None:
            return
        rem = deadline - time.monotonic()
        if rem <= 0:
            raise RuntimeError(
                f"xiaomi_cab {side}: timed out waiting for frame data"
            )
        gettimeout = getattr(sock, "gettimeout", None)
        settimeout = getattr(sock, "settimeout", None)
        if not callable(settimeout):
            return
        target = rem
        if callable(gettimeout):
            try:
                cur = gettimeout()
                if isinstance(cur, (int, float)) and math.isfinite(cur) and 0.0 < cur < target:
                    target = float(cur)
            except OSError:
                pass
        try:
            settimeout(target)
        except OSError:
            pass

    buf = bytearray()
    prefix_len = HDR_LEN + COMMON_LEN
    while len(buf) < prefix_len:
        if _expired():
            raise RuntimeError(
                f"xiaomi_cab {side}: timed out waiting for the frame header/common prefix"
            )
        _cap_timeout()
        chunk = reader(prefix_len - len(buf))
        if not chunk:
            where = "header" if len(buf) < HDR_LEN else "common area"
            raise RuntimeError(
                f"xiaomi_cab {side}: protocol incomplete (closed before {where})"
            )
        buf.extend(chunk)
    length = _FRAME_HDR.unpack_from(buf, 0)[2]
    total_need = prefix_len + length
    while len(buf) < total_need:
        if _expired():
            raise RuntimeError(
                f"xiaomi_cab {side}: timed out {len(buf) - prefix_len}/{length} bytes into the frame body"
            )
        _cap_timeout()
        chunk = reader(total_need - len(buf))
        if not chunk:
            raise RuntimeError(
                f"xiaomi_cab {side}: protocol incomplete (truncated frame)"
            )
        buf.extend(chunk)
    return decode_frame(memoryview(buf)[:total_need])


def _close_sockets(*sockets) -> None:
    for s in sockets:
        if s is None:
            continue
        try:
            s.close()
        except OSError:
            pass


def _read_stage(
    reader,
    deadline: float | None,
    stage: str,
    *,
    side: str = "join",
    sock=None,
) -> tuple[int, bytes]:
    try:
        if side == "join":
            return _recv_frame(reader, deadline, sock=sock)
        return _recv_frame(reader, deadline, side=side, sock=sock)
    except (OSError, ValueError, ssl.SSLError, TimeoutError) as exc:
        raise RuntimeError(
            f"xiaomi_cab {side}: {stage} incomplete ({type(exc).__name__}: {exc})"
        ) from exc


def _expect_frame(
    reader,
    deadline: float | None,
    stage: str,
    expected_type: int,
    label: str,
    *,
    side: str = "join",
    sock=None,
) -> bytes:
    msg_type, body = _read_stage(reader, deadline, stage, side=side, sock=sock)
    if msg_type != expected_type:
        raise RuntimeError(
            f"xiaomi_cab {side}: unexpected msg_type {msg_type} "
            f"while waiting for {label}={expected_type}"
        )
    return body


def _write_stage(writer, frame: bytes, *, side: str = "join") -> None:
    try:
        writer(frame)
    except (OSError, ValueError, ssl.SSLError, TimeoutError) as exc:
        raise RuntimeError(
            f"xiaomi_cab {side}: protocol incomplete ({type(exc).__name__}: {exc})"
        ) from exc


@dataclass
class XiaomiCabBackend:
    name: str = "xiaomi_cab"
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
        host = safe_host(self.host)
        if not host:
            raise RuntimeError(
                f"xiaomi_cab: {shown_host(self.host)} is not a bare hostname, "
                "IPv4 or IPv6 literal; refusing to look it up"
            )
        return host

    def _dial_port(self) -> int:
        port = safe_port(self.port)
        if not port:
            raise RuntimeError(
                f"xiaomi_cab: {shown_port(self.port)} is not a TCP port in "
                "1-65535; refusing to dial it"
            )
        return port

    def _dial_target(self) -> tuple[str, int]:
        return self._dial_host(), self._dial_port()

    def _dial_timeout(self) -> float:
        return safe_timeout(self.timeout)

    def detect(self, *, offline: bool | None = None) -> list[MeshNode]:
        """Read-only TLS probe; writes no cab_meshd frames."""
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
        finally:
            _close_sockets(ss, raw)
        return [
            MeshNode(
                role="whc_cap",
                address=shown,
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
        """Run the cab_meshd RE join handshake behind `lan_plane.cab_meshd_join`."""
        _require_gate(JOIN_GATE, "join")
        _require_online("join")
        injected = reader is not None or writer is not None
        if injected and (reader is None or writer is None):
            raise RuntimeError("xiaomi_cab join: reader and writer must both be provided")
        profile = CabHandshakeProfile.load(handshake_profile_path(self.handshake_file))
        mac = resolve_re_mac(self.mac, profile.re_mac)
        auth_req = make_auth_req(secrets.token_hex(7), mac, profile.hmac_seed)
        own_raw = None
        own_ss = None
        ss = sock
        active_sock = None
        try:
            deadline = None
            if reader is None or writer is None:
                if ss is None:
                    host, port = self._dial_target()
                    timeout = self._dial_timeout()
                    shown = address_text(host, port)
                    own_raw = _dial(host, port, timeout, shown)
                    own_ss = _handshake(own_raw, host, shown, timeout)
                    ss = own_ss
                    deadline = time.monotonic() + (timeout * _SESSION_TIMEOUT_FACTOR)
                else:
                    eff = _enforce_socket_timeout(ss, self._dial_timeout(), side="join")
                    deadline = time.monotonic() + (eff * _SESSION_TIMEOUT_FACTOR)
                active_sock = ss
                writer = ss.sendall
                reader = ss.recv

            _write_stage(writer, encode_frame(MSG_AUTH_REQ, auth_req))

            auth_reply = _expect_frame(
                reader,
                deadline,
                "CAP auth reply",
                MSG_AUTH_REPLY,
                "AUTH_REPLY",
                sock=active_sock,
            )
            if len(auth_reply) != AUTH_REPLY_LEN:
                raise RuntimeError("xiaomi_cab join: AUTH_REPLY body is not 32 bytes")
            if auth_reply[0] != 1:
                raise RuntimeError("xiaomi_cab join: CAP rejected auth")

            cap_auth = _expect_frame(
                reader,
                deadline,
                "CAP auth request",
                MSG_AUTH_REQ,
                "AUTH_REQ",
                sock=active_sock,
            )
            if not _validate_cap_auth(cap_auth):
                if _debug_enabled():
                    _log_cap_auth_debug(cap_auth, profile.expected_cap_id_sha256)
                raise RuntimeError("xiaomi_cab join: CAP auth frame is not 163 bytes")
            if not _verify_cap_id_fingerprint(cap_auth, profile.expected_cap_id_sha256):
                if _debug_enabled():
                    _log_cap_auth_debug(cap_auth, profile.expected_cap_id_sha256)
                raise RuntimeError("xiaomi_cab join: CAP identity fingerprint mismatch")
            if not verify_auth_hmac(
                cap_auth,
                profile.hmac_seed,
                cap=True,
                expected_mac=profile.cap_mac,
            ):
                if _debug_enabled():
                    _log_cap_auth_debug(cap_auth, profile.expected_cap_id_sha256)
                raise RuntimeError("xiaomi_cab join: CAP auth HMAC mismatch")
            _write_stage(writer, _AUTH_REPLY_OK_FRAME)

            sync_request = _expect_frame(
                reader,
                deadline,
                "CAP sync request",
                MSG_SYNC_REQ,
                "SYNC_REQ",
                sock=active_sock,
            )
            if len(sync_request) < WIRED_SYNC_LEN:
                raise RuntimeError("xiaomi_cab join: implausibly short sync request")
            _write_stage(writer, _SYNC_REPLY_FRAME)
            hold = hold_seconds(owned_socket=own_ss is not None)
            if hold > 0.0:
                time.sleep(hold)
        finally:
            _close_sockets(own_ss, own_raw)
        return JoinOutcome(stage="sync_reply_sent", topology_verified=False)

    def handle_re(
        self,
        reader,
        writer,
        *,
        owned_socket: bool = False,
        deadline: float | None = None,
        sock=None,
    ) -> CapJoinOutcome:
        """Run one inverted cab_meshd CAP session against a connecting RE."""
        _require_gate(CAP_GATE, "cap")
        _require_online("cap")
        if reader is None or writer is None:
            raise RuntimeError(
                "xiaomi_cab cap: reader and writer must both be provided"
            )
        profile = CabHandshakeProfile.load(handshake_profile_path(self.handshake_file))
        mac = resolve_re_mac(self.mac, profile.cap_mac)
        auth_req = make_auth_req(
            secrets.token_hex(7), mac, profile.hmac_seed, cap=True
        )
        sync_body = wired_sync_request(profile)
        if deadline is None and (owned_socket or sock is not None):
            deadline = time.monotonic() + (
                self._dial_timeout() * _SESSION_TIMEOUT_FACTOR
            )

        re_auth = _expect_frame(
            reader,
            deadline,
            "RE auth request",
            MSG_AUTH_REQ,
            "AUTH_REQ",
            side="cap",
            sock=sock,
        )
        if len(re_auth) != AUTH_BODY_LEN:
            raise RuntimeError("xiaomi_cab cap: RE AUTH_REQ is not 163 bytes")
        if not verify_auth_hmac(
            re_auth,
            profile.hmac_seed,
            cap=False,
            expected_mac=profile.re_mac,
        ):
            raise RuntimeError("xiaomi_cab cap: RE AUTH_REQ HMAC or MAC mismatch")
        re_mac = auth_mac_from_body(re_auth)
        if not re_mac:
            raise RuntimeError("xiaomi_cab cap: RE AUTH_REQ missing or invalid MAC")

        _write_stage(writer, _AUTH_REPLY_OK_FRAME, side="cap")
        _write_stage(writer, encode_frame(MSG_AUTH_REQ, auth_req), side="cap")

        re_reply = _expect_frame(
            reader,
            deadline,
            "RE auth reply",
            MSG_AUTH_REPLY,
            "AUTH_REPLY",
            side="cap",
            sock=sock,
        )
        if len(re_reply) != AUTH_REPLY_LEN:
            raise RuntimeError("xiaomi_cab cap: AUTH_REPLY body is not 32 bytes")
        if re_reply[0] != 1:
            raise RuntimeError("xiaomi_cab cap: RE rejected auth")

        _write_stage(writer, encode_frame(MSG_SYNC_REQ, sync_body), side="cap")

        sync_reply = _expect_frame(
            reader,
            deadline,
            "RE sync reply",
            MSG_SYNC_REPLY,
            "SYNC_REPLY",
            side="cap",
            sock=sock,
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
        """Accept and handle one cab_meshd CAP session (injected or TLS-bound)."""
        _require_gate(CAP_GATE, "cap")
        _require_online("cap")

        injected = reader is not None or writer is not None
        if injected:
            if reader is None or writer is None:
                raise RuntimeError(
                    "xiaomi_cab cap: reader and writer must both be provided"
                )
            return self.handle_re(reader, writer, owned_socket=False)

        if sock is not None:
            eff = _enforce_socket_timeout(sock, self._dial_timeout(), side="cap")
            deadline = time.monotonic() + (eff * _SESSION_TIMEOUT_FACTOR)
            return self.handle_re(
                sock.recv,
                sock.sendall,
                owned_socket=False,
                deadline=deadline,
                sock=sock,
            )

        if listen is not None:
            conn, _addr = listen.accept()
            try:
                eff = _enforce_socket_timeout(conn, self._dial_timeout(), side="cap")
                deadline = time.monotonic() + (eff * _SESSION_TIMEOUT_FACTOR)
                tcp_splice.tune_socket(conn, keepalive=False, nodelay=True)
                return self.handle_re(
                    conn.recv,
                    conn.sendall,
                    owned_socket=True,
                    deadline=deadline,
                    sock=conn,
                )
            finally:
                _close_sockets(conn)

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
            tcp_splice.tune_socket(conn, keepalive=False, nodelay=True)
            ss = ctx.wrap_socket(conn, server_side=True)
            deadline = time.monotonic() + (timeout * _SESSION_TIMEOUT_FACTOR)
            return self.handle_re(
                ss.recv,
                ss.sendall,
                owned_socket=True,
                deadline=deadline,
                sock=ss,
            )
        finally:
            _close_sockets(ss, conn, raw)
