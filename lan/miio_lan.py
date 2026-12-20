#!/usr/bin/env python3
"""miio LAN responder (UDP 54321) — discovery + App local handshake.

Gated by hub.yaml lan_plane.{enabled,miio_udp_54321} and XH_OFFLINE /
XH_MIIO_LAN_OFFLINE: while any gate is closed or offline is set, bind_target()
pins the socket to 127.0.0.1. Unreadable identity stores degrade to empty
did/token rather than stopping the responder.

Frame (python-miio wire format):
  magic 0x2131 | len u16 | unknown u32 | did u32 | stamp u32 | checksum 16B
  hello  = 21 31 00 20 + ff * 28
  reply  = 21 31 00 20 + 00000000 + did + stamp + token(16B)
Encrypted payloads use AES-128-CBC with key=md5(token), iv=md5(key+token).
"""
from __future__ import annotations

import contextlib
import hashlib
import hmac
import importlib.util
import ipaddress
import json
import os
import re
import socket
import struct
import sys
import threading
import time
from pathlib import Path


def _env_dir(name: str) -> str:
    return (os.environ.get(name) or "").strip()


def emit(write, stream=None):
    """Pre-import fallback for loglimit.emit(), rebound once loglimit loads."""
    if stream is not None and not hasattr(stream, "write"):
        return False
    try:
        write()
    except (OSError, ValueError):
        return False
    return True


def log(msg: str) -> None:
    def _write() -> None:
        sys.stderr.write(f"[miio-lan] {msg}\n")
        sys.stderr.flush()

    emit(_write, sys.stderr)


ROOT = Path(_env_dir("XIAOMIHUB_ROOT") or Path(__file__).resolve().parents[1])
# Keep ROOT/lib behind XIAOMIHUB_LIB as a fallback for stale env overrides.
for _lib in (ROOT / "lib", _env_dir("XIAOMIHUB_LIB")):
    if _lib and str(_lib) not in sys.path:
        sys.path.insert(0, str(_lib))

import lanplane
from identity_store import (
    IdentityStore,
    is_production_did,
    is_production_host,
    usable_root,
)
from loglimit import RateLimitedLog, emit, flush_all, write_line  # noqa: F811
from miio_frame import FF16, HEADER, MAGIC, is_hello
from miio_info import (
    advertise_ip,
    firmware_ver,
    info_config,
    info_result,
    message_id,
    production_gateway,
)
import safeio

_ORIG_INFO_FNS = (firmware_ver, advertise_ip, production_gateway)

GATE = "miio_udp_54321"
LOOPBACK = "127.0.0.1"
WILDCARD = "0.0.0.0"
DEFAULT_PORT = 54321
BIND_STATE_UNBOUND = "54321 not bound"
BIND_STATE_BOUND = "bound"
BIND_STATE_LOOPBACK = "loopback"
BIND_RETRY_S = 2.0
BIND_STATE_ENV = "XH_MIIO_LAN_BIND_STATE"


def _identity_root(default: Path) -> Path:
    """Return usable $IDENTITY_DIR or fall back to `default`."""
    raw = _env_dir("IDENTITY_DIR")
    if not raw:
        return default
    root = usable_root(raw)
    if root is not None:
        return root
    shown = ascii(raw[:64]) + ("..." if len(raw) > 64 else "")
    log(f"IDENTITY_DIR is not a usable identity store root: {shown}; using {default}")
    return default


CURRENT = _identity_root(ROOT / "identity" / "current")
STORE = IdentityStore(CURRENT)

OFFLINE_ENV_VARS = ("XH_OFFLINE", "XH_MIIO_LAN_OFFLINE")
_TRUE_FLAGS = frozenset({"1", "true", "yes", "on"})

START = time.monotonic()

# Probe cryptography lazily so unencrypted/offline runs skip ~10 MB RSS.
HAVE_AES = importlib.util.find_spec("cryptography") is not None
_AES_BACKEND = None


def _load_aes_backend():
    global _AES_BACKEND, HAVE_AES
    if _AES_BACKEND is None:
        try:
            from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

            _AES_BACKEND = (Cipher, algorithms, modes)
            HAVE_AES = True
        except ImportError:
            HAVE_AES = False
            raise
    return _AES_BACKEND


_MAX_LOG_FIELD = 64
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")
_U32_STRUCT = struct.Struct(">I")
_HDR_STRUCT = struct.Struct(">2sHI4sI")


def _safe(value, limit: int = _MAX_LOG_FIELD) -> str:
    """Return bounded single-line representation of untrusted request data."""
    if isinstance(value, str):
        text = value
    elif isinstance(value, int) and not isinstance(value, bool):
        text = str(value)
    else:
        return type(value).__name__
    text = _CTRL_RE.sub(".", text)
    if len(text) > limit:
        text = text[:limit] + "..."
    return text or "?"


packet_log = RateLimitedLog(log)
_production_log = RateLimitedLog(log, burst=3)


def _env_flag(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in _TRUE_FLAGS


def offline_mode() -> bool:
    """Return True when an offline env override pins this responder to loopback."""
    return any(_env_flag(name) for name in OFFLINE_ENV_VARS)


def env_port(value=None, default: int = DEFAULT_PORT) -> int:
    """Return validated UDP port in 1..65535 from MIIO_LAN_PORT, or `default`."""
    raw = os.environ.get("MIIO_LAN_PORT") if value is None else value
    text = raw.strip() if isinstance(raw, str) else ""
    if not text:
        return default
    numeric = text.isascii() and text.isdigit() and 1 <= len(text) <= 5
    if not numeric or not 1 <= int(text) <= 65535:
        log(f"MIIO_LAN_PORT {text!r} is not a port in 1..65535; using {default}")
        return default
    return int(text)


PORT = env_port()

_CLOSED = threading.Event()
_ACTIVE_LOCK = threading.Lock()
_ACTIVE_SOCK: socket.socket | None = None
_BIND_STATE = ""
_BIND_STATE_LOCK = threading.Lock()
_bind_fail_log = RateLimitedLog(log, burst=1, window=30.0)


def _register(sock: socket.socket | None) -> None:
    global _ACTIVE_SOCK
    with _ACTIVE_LOCK:
        _ACTIVE_SOCK = sock


def _take() -> socket.socket | None:
    """Return and clear the registered socket once (idempotent close)."""
    global _ACTIVE_SOCK
    with _ACTIVE_LOCK:
        sock, _ACTIVE_SOCK = _ACTIVE_SOCK, None
    return sock


def _poke(host: str, port: int) -> None:
    """Send an empty datagram to unblock recvfrom() on shutdown."""
    with contextlib.suppress(OSError), socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.sendto(b"", (host, port))


def bind_state() -> str:
    """Return current bind state string for status reporting."""
    with _BIND_STATE_LOCK:
        return _BIND_STATE


def _bind_state_path() -> Path:
    raw = _env_dir(BIND_STATE_ENV)
    return Path(raw) if raw else ROOT / "data" / "local" / "miio-lan.bind"


_BIND_STATE_WRITTEN: tuple[Path, str] | None = None


def _set_bind_state(value: str) -> None:
    global _BIND_STATE, _BIND_STATE_WRITTEN
    path = _bind_state_path()
    with _BIND_STATE_LOCK:
        _BIND_STATE = value
        if _BIND_STATE_WRITTEN == (path, value) and path.exists():
            return
    try:
        safeio.atomic_write_text(path, value + "\n", sync=False)
        with _BIND_STATE_LOCK:
            _BIND_STATE_WRITTEN = (path, value)
    except OSError:
        pass


def close() -> None:
    """Stop the responder and close any active socket."""
    _CLOSED.set()
    sock = _take()
    if sock is None:
        return
    try:
        host, port = sock.getsockname()[:2]
    except OSError:
        host, port = "", 0
    with contextlib.suppress(OSError):
        sock.close()
    if port:
        _poke(LOOPBACK if host in ("", WILDCARD) else host, port)


def _bindable(value) -> str:
    """Return canonical bindable IPv4 (allowing 0.0.0.0 wildcard, excluding 0.0.0.0/8, >=224, and CAP), or ""."""
    if not isinstance(value, str):
        return ""
    try:
        addr = ipaddress.IPv4Address(value.strip())
    except ValueError:
        return ""
    if addr.packed[0] >= 224:
        return ""
    if addr.packed[0] == 0 and str(addr) != WILDCARD:
        return ""
    text = str(addr)
    if is_production_host(text):
        return ""
    return text


def bind_target() -> tuple[str, str]:
    """Return (bind_addr, loopback_reason); loopback_reason is "" on the LAN."""
    if not lanplane.open_gate(GATE):
        return LOOPBACK, lanplane.why_closed(GATE) or "lan_plane gate closed"
    if offline_mode():
        pinned = "/".join(name for name in OFFLINE_ENV_VARS if _env_flag(name))
        return LOOPBACK, f"{pinned} is set"
    want = lanplane.bind_addr(GATE)
    addr = _bindable(want)
    if not addr:
        return LOOPBACK, f"lan_plane.miio_bind {want!r} is not a bindable IPv4 address"
    return addr, ""


def _read_dinfo() -> dict:
    """Read identity/current dinfo, degrading to {} on store errors."""
    try:
        info = STORE.dinfo()
    except Exception as exc:
        packet_log(f"identity read failed ({exc}); answering without did/model")
        return {}
    return info if isinstance(info, dict) else {}


def _read_secrets() -> dict:
    """Read identity/current secrets, degrading to {} on store errors."""
    try:
        sec = STORE.secrets()
    except Exception as exc:
        packet_log(f"identity secrets read failed ({exc}); no token available")
        return {}
    return sec if isinstance(sec, dict) else {}


_ID_LOCK = threading.Lock()
_ID_KEY: tuple | None = None
_ID_VALUE: tuple[dict, dict] = ({}, {})


def _stat_token(path) -> tuple[int, int, int] | None:
    try:
        st = os.stat(path)
    except OSError:
        return None
    return (st.st_mtime_ns, st.st_size, st.st_ino)


def _store_key() -> tuple | None:
    """Return stat fingerprint of both store files, or None to bypass cache."""
    try:
        dinfo_path, secrets_path = STORE.dinfo_path, STORE.secrets_path
    except AttributeError:
        return None
    return (_stat_token(dinfo_path), _stat_token(secrets_path))


def invalidate_identity() -> None:
    """Clear the cached identity snapshot."""
    global _ID_KEY
    with _ID_LOCK:
        _ID_KEY = None


_ID_READ_ATTEMPTS = 3


def identity() -> tuple[dict, dict]:
    """Return coherent (dinfo, secrets) copies, cached by store stat fingerprint."""
    global _ID_KEY, _ID_VALUE
    key = _store_key()
    if key is not None:
        with _ID_LOCK:
            if key == _ID_KEY:
                info, sec = _ID_VALUE
                return _withhold_production(dict(info), dict(sec))
    if key is None:
        return _withhold_production(_read_dinfo(), _read_secrets())
    info: dict = {}
    for attempt in range(_ID_READ_ATTEMPTS):
        info = _read_dinfo()
        sec = _read_secrets()
        after = _store_key()
        if after == key:
            with _ID_LOCK:
                _ID_KEY, _ID_VALUE = key, (dict(info), dict(sec))
            return _withhold_production(info, sec)
        key = after
        if attempt == _ID_READ_ATTEMPTS - 1:
            packet_log(
                "identity changed under every read; answering with the did and "
                "no token rather than a did and a token from two instants"
            )
    return _withhold_production(info, {})


def _withhold_production(info: dict, sec: dict) -> tuple[dict, dict]:
    """Strip production DID/token when lan_plane.allow_production_identity is closed."""
    did = info.get("did")
    if not did or not is_production_did(did):
        return info, sec
    if lanplane.open_gate("allow_production_identity"):
        return info, sec
    _production_log(
        "identity/current holds the production did; answering as unbound "
        "(lan_plane.allow_production_identity is closed)"
    )
    info = dict(info)
    info["did"] = ""
    sec = {k: v for k, v in sec.items() if k not in ("token", "bind_key")}
    return info, sec


def _dinfo() -> dict:
    return identity()[0]


def _secrets() -> dict:
    return identity()[1]


def _did_bytes(info: dict) -> bytes:
    raw = str(info.get("did") or "").strip()
    try:
        return _U32_STRUCT.pack(int(raw) & 0xFFFFFFFF)
    except (TypeError, ValueError):
        return b"\xff\xff\xff\xff"


def _token_bytes(sec: dict) -> bytes:
    """Decode 32 hex chars or 16 ASCII bytes into a 16-byte miio token."""
    tok = str(sec.get("token") or "").strip()
    if len(tok) == 32:
        try:
            return bytes.fromhex(tok)
        except ValueError:
            return b""
    if len(tok) == 16:
        try:
            return tok.encode("ascii")
        except UnicodeEncodeError:
            return b""
    return b""


def did_bytes() -> bytes:
    return _did_bytes(_dinfo())


def token_bytes() -> bytes:
    return _token_bytes(_secrets())


def hello_checksum(snapshot: tuple[dict, dict] | None = None) -> bytes:
    """Return token for unbound devices or FF*16 for bound/tokenless devices."""
    info, sec = identity() if snapshot is None else snapshot
    tok = _token_bytes(sec)
    if tok and not info.get("bound"):
        return tok
    return FF16


def stamp() -> int:
    return int(time.monotonic() - START) & 0xFFFFFFFF


def build(
    unknown: int,
    payload: bytes = b"",
    checksum: bytes | None = None,
    snapshot: tuple[dict, dict] | None = None,
) -> bytes:
    """Build one miio frame using a coherent `(dinfo, secrets)` snapshot."""
    info, sec = identity() if snapshot is None else snapshot
    head = _HDR_STRUCT.pack(MAGIC, HEADER + len(payload), unknown, _did_bytes(info), stamp())
    if checksum is None:
        tok = _token_bytes(sec)
        checksum = hashlib.md5(head + tok + payload).digest() if tok else FF16
    return head + checksum + payload


_CIPHER_LOCK = threading.Lock()
_CIPHER_CACHE: dict[bytes, object] = {}


def crypto(tok: bytes):
    tok_b = bytes(tok)
    with _CIPHER_LOCK:
        cached = _CIPHER_CACHE.get(tok_b)
        if cached is not None:
            return cached
    key = hashlib.md5(tok_b).digest()
    iv = hashlib.md5(key + tok_b).digest()
    Cipher, algorithms, modes = _load_aes_backend()
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    with _CIPHER_LOCK:
        if len(_CIPHER_CACHE) >= 8:
            _CIPHER_CACHE.clear()
        _CIPHER_CACHE[tok_b] = cipher
    return cipher


_PAD_BYTES = tuple(bytes([i]) * i for i in range(17))


def decrypt(tok: bytes, blob: bytes) -> bytes:
    if not blob or len(blob) % 16:
        raise ValueError("ciphertext is not a whole number of AES blocks")
    dec = crypto(tok).decryptor()
    raw = dec.update(blob) + dec.finalize()
    pad = raw[-1]
    if not 1 <= pad <= 16 or raw[-pad:] != _PAD_BYTES[pad]:
        raise ValueError("bad PKCS#7 padding")
    return raw[:-pad]


def encrypt(tok: bytes, raw: bytes) -> bytes:
    pad = 16 - (len(raw) % 16)
    enc = crypto(tok).encryptor()
    return enc.update(raw + _PAD_BYTES[pad]) + enc.finalize()


def _persist_config_router(req: dict) -> None:
    """Persist bind_key and uid (as partner_id) to identity store; ignore store errors."""
    params = req.get("params") if isinstance(req, dict) else None
    if not isinstance(params, dict):
        return
    bind_key = params.get("bind_key")
    if not isinstance(bind_key, str) or not bind_key.strip():
        return
    body: dict = {"bind_key": bind_key}
    uid = params.get("uid")
    if isinstance(uid, str) or (isinstance(uid, int) and not isinstance(uid, bool)):
        body["partner_id"] = uid
    try:
        STORE.save_public(body)
    except Exception:
        log("config_router persist failed")
        return
    invalidate_identity()


def handle_command(req: dict, snapshot: tuple[dict, dict] | None = None) -> dict:
    """Handle miIO handshake RPCs (miIO.info, miIO.config_router, ota, properties)."""
    method = str(req.get("method") or "")
    mid = message_id(req.get("id", 1))
    info = _dinfo() if snapshot is None else snapshot[0]
    if method == "miIO.info":
        if (firmware_ver, advertise_ip, production_gateway) == _ORIG_INFO_FNS:
            fw, adv_ip, gw = info_config()
        else:
            fw, adv_ip, gw = firmware_ver(), advertise_ip(), production_gateway()
        reply = info_result(info, fw, adv_ip, gw, mid)
        reply["result"]["life"] = stamp()
        return reply
    if method == "miIO.config_router":
        _persist_config_router(req)
        return {"id": mid, "result": ["ok"]}
    if method in ("miIO.ota", "set_properties"):
        return {"id": mid, "result": ["ok"]}
    if method == "get_properties":
        return {"id": mid, "result": []}
    packet_log(f"unhandled method {_safe(method)}")
    return {"id": mid, "result": ["ok"]}


def _strip_trailing_commas(raw: str) -> str:
    """Remove trailing commas before '}' or ']' outside JSON string literals."""
    out: list[str] = []
    in_str = False
    escaped = False
    n = len(raw)
    i = 0
    while i < n:
        ch = raw[i]
        if in_str:
            out.append(ch)
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_str = False
        elif ch == '"':
            in_str = True
            out.append(ch)
        elif ch == ",":
            j = i + 1
            while j < n and raw[j] in " \t\r\n":
                j += 1
            if j < n and raw[j] in "}]":
                i += 1
                continue
            out.append(ch)
        else:
            out.append(ch)
        i += 1
    return "".join(out)


def _send(sock: socket.socket, data: bytes, peer) -> None:
    """Best-effort UDP send; logs OSError without stopping the loop."""
    try:
        sock.sendto(data, peer)
    except OSError as exc:
        packet_log(f"send to {_safe(peer[0]) if peer else '?'} failed: {exc}")


_REAL_SOCKET_TYPE = socket.socket


def serve(sock: socket.socket, *, expected_bind: str | None = None, check_interval: float = 1.0) -> str:
    errors = 0
    rx_buf = bytearray(4096)
    rx_view = memoryview(rx_buf)
    use_recv_into = isinstance(sock, _REAL_SOCKET_TYPE)
    if expected_bind is not None and check_interval > 0:
        with contextlib.suppress(OSError):
            sock.settimeout(check_interval)
    while not _CLOSED.is_set():
        try:
            if use_recv_into:
                nbytes, peer = sock.recvfrom_into(rx_buf)
                errors = 0
                if nbytes < HEADER or rx_view[:2] != MAGIC:
                    continue
                data = bytes(rx_view[:nbytes])
            else:
                data, peer = sock.recvfrom(4096)
                errors = 0
                if len(data) < HEADER or not data.startswith(MAGIC):
                    continue
        except TimeoutError:
            if expected_bind is not None:
                cur_bind, _why = bind_target()
                if cur_bind != expected_bind:
                    return "rebind"
            continue
        except OSError as exc:
            if sock.fileno() < 0 or _CLOSED.is_set():
                log("socket closed; exiting")
                return "closed"
            errors += 1
            log(f"recv failed: {exc}")
            if errors >= 5:
                log("too many consecutive recv errors; exiting")
                raise SystemExit(1) from exc
            if _CLOSED.wait(0.2):
                return "closed"
            continue
        if len(data) == HEADER:
            if not is_hello(data):
                continue
            snapshot = identity()
            _send(sock, build(0, checksum=hello_checksum(snapshot), snapshot=snapshot), peer)
            packet_log(f"hello from {_safe(peer[0])}")
            continue
        snapshot = identity()
        payload = data[HEADER:]
        if not payload:
            continue
        pkt_len = struct.unpack_from(">H", data, 2)[0]
        if pkt_len != len(data):
            packet_log(f"frame length mismatch ({pkt_len} != {len(data)})")
            continue
        tok = _token_bytes(snapshot[1])
        if not (tok and HAVE_AES):
            packet_log(
                "encrypted frame dropped (%s)" % ("no token" if not tok else "no AES lib")
            )
            continue
        expected_md5 = hashlib.md5(data[:16] + tok + payload).digest()
        if not hmac.compare_digest(data[16:32], expected_md5):
            packet_log("encrypted frame dropped (bad checksum)")
            continue
        try:
            raw_text = decrypt(tok, payload).rstrip(b"\x00").decode("utf-8") or "{}"
            try:
                req = json.loads(raw_text)
            except json.JSONDecodeError:
                req = json.loads(_strip_trailing_commas(raw_text))
        except (ValueError, UnicodeDecodeError, RecursionError) as exc:
            packet_log(f"decrypt/parse failed: {_safe(str(exc), 120)}")
            continue
        if not isinstance(req, dict):
            continue
        reply = json.dumps(handle_command(req, snapshot), separators=(",", ":")).encode()
        _send(sock, build(0, encrypt(tok, reply), snapshot=snapshot), peer)


_HELP_WORDS = ("-h", "--help", "help")

USAGE = """usage: miio_lan.py   (takes no arguments)
  miio LAN responder on udp/54321: hello/discovery plus the App's local
  handshake, answered from identity/current only.
  Gated by lan_plane.enabled + lan_plane.miio_udp_54321 in hub.yaml, and
  never edits that file. With a gate closed it binds 127.0.0.1 instead of
  the LAN address; see lan_plane.miio_bind.
  Normally started by lan/run.py under compose profile `lan`."""


def argless(argv, prog: str, usage: str):
    """Return None to run, 0 for help, or 2 for unexpected arguments."""
    if argv is None:
        return None
    try:
        args = [str(word) for word in argv]
    except TypeError:
        args = []
    if not args:
        return None
    if len(args) == 1 and args[0] in _HELP_WORDS:
        write_line(sys.stdout, usage + "\n")
        return 0
    write_line(
        sys.stderr,
        f"{prog}: unexpected argument {args[0]!r} (this takes none)\n{usage}\n"
    )
    return 2


def main(argv: list[str] | None = None) -> int:
    status = argless(argv, "miio_lan.py", USAGE)
    if status is not None:
        return status
    if _CLOSED.is_set():
        log("stop requested before bind; no socket opened")
        return 0
    try:
        retry_s = BIND_RETRY_S
        last_target: tuple[str, str] | None = None
        while not _CLOSED.is_set():
            bind, why = bind_target()
            if (bind, why) != last_target:
                last_target = (bind, why)
                if why:
                    log(f"loopback only: {why}")
                else:
                    log(f"LAN mode on {bind}:{PORT} — {lanplane.risk(GATE)}")
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            _register(sock)
            bound = False
            reason = "closed"
            try:
                if _CLOSED.is_set():
                    log("stop requested during bind; releasing the socket")
                    return 0
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                if bind != LOOPBACK:
                    sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
                try:
                    sock.bind((bind, PORT))
                except (OSError, OverflowError) as exc:
                    _set_bind_state(BIND_STATE_UNBOUND)
                    _bind_fail_log(f"bind {bind}:{PORT} failed: {exc}; retrying")
                else:
                    bound = True
                    retry_s = BIND_RETRY_S
                    _set_bind_state(
                        BIND_STATE_LOOPBACK if bind == LOOPBACK else BIND_STATE_BOUND
                    )
                    log(f"udp {bind}:{PORT} ready (aes={'yes' if HAVE_AES else 'no'})")
                    reason = serve(sock, expected_bind=bind)
                    if reason == "rebind":
                        log("lan_plane gate changed; rebinding miio_lan socket")
                        _set_bind_state(BIND_STATE_UNBOUND)
                        continue
                    return 0
            finally:
                _register(None)
                sock.close()
            if not bound:
                if _CLOSED.wait(retry_s):
                    return 0
                retry_s = min(30.0, retry_s * 2.0) if retry_s >= 0.5 else BIND_RETRY_S
    except KeyboardInterrupt:
        log("interrupted; shutting down")
    finally:
        flush_all()
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
