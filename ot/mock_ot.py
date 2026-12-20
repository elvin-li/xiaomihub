#!/usr/bin/env python3
"""Local stand-in for router-host miio_client on 127.0.0.1:54322/54323.

Mirrors 202's miio_client_helper_nomqtt.sh token path:
  request_ot_config → persist ntoken if empty → res_ot_config
  update_dtoken     → overwrite token → token_updated
  request_dinfo     → did / key / mac / model / sc_type

The ports come from MOCK_OT_PORTS, then hub.yaml local.ot_ports, then the
built-in 54322,54323 — the chain luci/luci_shim.py reads local.luci_port
through, so the key an operator edits is the port this process binds. A blank
MOCK_OT_PORTS is "unset", not "no ports"; see _ports_spec().

Loopback only. MOCK_OT_HOST may spell it 127.0.0.0/8, `localhost`, `::1` or
`[::1]` — anything else needs lan_plane.enabled in hub.yaml — and the
listener's address family follows the address it was handed; see
_bind_family().

Bounded on loopback too: each listener caps its live connections
(_MAX_CONNECTIONS) and drops a peer that connects without sending a whole
request line (_HANDSHAKE_TIMEOUT). One thread per accept with neither of those
is a peer opening sockets in a loop until the process runs out of threads.

Does not talk to Xiaomi cloud. Tokens are never logged: every
line goes through _redact(), which replaces any live store secret with a
placeholder, and request data is rendered with _safe() so a hostile method
name cannot inject newlines into the log.

Depends only on the standard library plus lib/identity_store and lib/loglimit;
in particular it never needs `cryptography`, so it still starts in a bare
sidecar image.
"""
from __future__ import annotations

import errno
import json
import os
import re
import selectors
import signal
import socket
import socketserver
import stat
import sys
import threading
from pathlib import Path

LOOPBACK = "127.0.0.1"
_LOOPBACK_NAMES = ("localhost", "::1", "[::1]")
# Non-secret `country` is intentionally excluded to avoid false redactions.
_SECRET_KEYS = ("token", "miot_key", "bind_key", "partner_id")
_REDACTED = "<redacted>"
_MIN_SECRET_LEN = 6
# Strip C0/C1 controls plus U+2028/U+2029 so peer-supplied strings cannot forge log lines.
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")
_MAX_LINE = 64 * 1024
_MAX_CERT_BYTES = 64 * 1024
_MAX_OBJECTS_PER_BATCH = 128
_MAX_PARAMS = 64
_SECRET_READ_METHODS = frozenset({
    "_sync.get_access_token",
    "_sync.device_get_cert",
    "_internal.request_dinfo",
    "_internal.response_dinfo",
})
_STATE_MUTATION_METHODS = frozenset({
    "_internal.request_ot_config",
    "_internal.update_dtoken",
    "local.bind",
})
# Idle timeout before the peer sends a complete JSON object; cleared once spoken.
_HANDSHAKE_TIMEOUT = 30.0
_MAX_CONNECTIONS = 32
MAX_PORT_DIGITS = 5
DEFAULT_PORTS = "54322,54323"
HUB_PORTS_SOURCE = "hub.yaml local.ot_ports"

_secret_lock = threading.Lock()
_secret_raw: bytes | None = None
_secret_values: tuple[str, ...] = ()


def _secret_file_bytes(path: Path) -> bytes | None:
    """Read ``secrets.json`` bounded with ``O_NOFOLLOW | O_NONBLOCK``, or ``None`` on error."""
    return safeio.read_bytes_capped(path, MAX_STORE_BYTES, follow_symlinks=False, nonblock=True)


def _store_secrets() -> tuple[str, ...]:
    """Return live secret values longest-first, re-reading unlocked to catch same-length rotations."""
    global _secret_raw, _secret_values
    store = globals().get("STORE")
    if store is None:
        return ()
    raw = _secret_file_bytes(store.secrets_path)
    if raw is None:
        with _secret_lock:
            _secret_raw, _secret_values = None, ()
        return ()
    with _secret_lock:
        if raw == _secret_raw:
            return _secret_values
    try:
        sec = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeError, RecursionError):
        sec = {}
    if not isinstance(sec, dict):
        sec = {}
    found = set()
    for name in _SECRET_KEYS:
        val = sec.get(name)
        if isinstance(val, str) and len(val.strip()) >= _MIN_SECRET_LEN:
            found.add(val.strip())
    values = tuple(sorted(found, key=len, reverse=True))
    with _secret_lock:
        _secret_raw, _secret_values = raw, values
    return values


def _redact(text: str) -> str:
    """Mask live store secrets; fails closed so an error never leaks a secret."""
    try:
        for val in _store_secrets():
            if val in text:
                text = text.replace(val, _REDACTED)
        return text
    except Exception:
        return _REDACTED


def _safe(value, limit: int = 64) -> str:
    """Bounded single-line rendering of untrusted request data."""
    if isinstance(value, str):
        text = value
    elif isinstance(value, int) and not isinstance(value, bool):
        text = str(value)
    else:
        text = type(value).__name__
    text = _CTRL_RE.sub(".", text)
    if len(text) > limit:
        text = text[:limit] + "..."
    return text or "?"


def log(msg: str) -> None:
    """Write a redacted log line to stdout (status.sh reads container stdout)."""
    line = f"[ot_host] {_redact(str(msg))}\n"
    stream = sys.stdout

    def _write() -> None:
        buffer = getattr(stream, "buffer", None)
        if buffer is None:
            stream.write(line)
            stream.flush()
        else:
            stream.flush()
            buffer.write(line.encode("utf-8", "backslashreplace"))
            buffer.flush()

    emit(_write, stream)


def _parse_ports(spec: str, source: str = "MOCK_OT_PORTS") -> list[int]:
    """Parse a comma-separated port spec into unique valid TCP ports."""
    ports: list[int] = []
    for token in str(spec or "").split(","):
        token = token.strip()
        if not token:
            continue
        if not (token.isascii() and token.isdigit()) or len(token) > MAX_PORT_DIGITS:
            log(f"{source}: ignoring non-numeric entry {_safe(token)!r}")
            continue
        port = int(token)
        if not 1 <= port <= 65535:
            log(f"{source}: ignoring out-of-range port {port}")
            continue
        if port in ports:
            continue
        ports.append(port)
    return ports


def _dotted_quad(value) -> str:
    """Return canonical IPv4 dotted quad for ``value``, or ''."""
    if not isinstance(value, str):
        return ""
    parts = value.strip().split(".")
    if len(parts) != 4:
        return ""
    octets: list[int] = []
    for part in parts:
        if not (1 <= len(part) <= 3) or not part.isascii() or not part.isdigit():
            return ""
        num = int(part)
        if num > 255:
            return ""
        octets.append(num)
    return ".".join(str(num) for num in octets)


def _is_loopback(host: str) -> bool:
    if (host or "").strip().lower() in _LOOPBACK_NAMES:
        return True
    ip = _dotted_quad(host)
    return bool(ip) and ip.startswith("127.")


def _unbracket(host: str) -> str:
    """Strip IPv6 URL brackets such as ``[::1]`` -> ``::1``."""
    if len(host) >= 2 and host.startswith("[") and host.endswith("]"):
        return host[1:-1].strip()
    return host


def _bind_family(host: str) -> int:
    """Select AF_INET6 for IPv6 literals and AF_INET otherwise."""
    return socket.AF_INET6 if ":" in host else socket.AF_INET


def _listen_host(raw: str | None = None) -> str:
    """Resolve bind address: loopback unless lan_plane.enabled allows LAN (never production CAP)."""
    host = (os.environ.get("MOCK_OT_HOST", LOOPBACK) if raw is None else str(raw)).strip()
    host = _unbracket(host)
    if not host:
        return LOOPBACK
    if _is_loopback(host):
        return _dotted_quad(host) or host
    try:
        import lanplane

        gate_open = lanplane.enabled()
    except Exception:
        gate_open = False
    if gate_open:
        try:
            from identity_store import is_production_host
        except Exception:
            is_production_host = None
        if is_production_host is not None:
            try:
                cap = bool(is_production_host(host))
            except Exception:
                cap = False
            if cap:
                log(
                    f"MOCK_OT_HOST {_safe(host)} is the production CAP; "
                    f"binding {LOOPBACK}"
                )
                return LOOPBACK
        return host
    log(
        f"MOCK_OT_HOST {_safe(host)} needs lan_plane.enabled in hub.yaml;"
        f" binding {LOOPBACK}"
    )
    return LOOPBACK


def _env_dir(name: str) -> str:
    """Return stripped env var value or '' when unset/blank."""
    return (os.environ.get(name) or "").strip()


EXTERNAL = Path(_env_dir("EXTERNAL_DIR") or "/work/external")
STUB_SOCKS = ("central_proxy.sock", "bridge_service.sock")
_STUB_ACCEPT_POLL = 0.5
_STUB_PROBE_TIMEOUT = 0.5
_UNIX_STALE_ERRNOS = frozenset({errno.ECONNREFUSED, errno.ENOENT})

_LIB_CANDIDATES = (
    _env_dir("XIAOMIHUB_LIB"),
    "/work/lib",
    str(Path(__file__).resolve().parents[1] / "lib"),
)
for _cand in _LIB_CANDIDATES:
    if _cand and (Path(_cand) / "identity_store.py").is_file():
        sys.path.insert(0, _cand)
        break
else:
    sys.path.insert(0, _LIB_CANDIDATES[-1])

from identity_store import (
    IdentityStore,
    MAX_STORE_BYTES,
    usable_root,
)
from loglimit import (
    RateLimitedLog,
    close_logging,
    emit,
    flush_all,
    write_line,
)
from miio_info import _advertisable, advertise_ip
import safeio


def _identity_root(default: Path) -> Path:
    """Return usable ``$IDENTITY_DIR`` or fall back to ``default``."""
    raw = _env_dir("IDENTITY_DIR")
    if not raw:
        return default
    root = usable_root(raw)
    if root is not None:
        return root
    shown = ascii(raw[:64]) + ("..." if len(raw) > 64 else "")
    log(f"IDENTITY_DIR is not a usable identity store root: {shown}; using {default}")
    return default


IDENTITY = _identity_root(Path("/work/identity/current"))
STORE = IdentityStore(IDENTITY)

peer_log = RateLimitedLog(log)


def _hub_ports() -> str:
    """Return ``hub.yaml local.ot_ports`` or '' when absent/unreadable."""
    try:
        from hubconf import get

        return str(get("local.ot_ports", "") or "").strip()
    except Exception:
        return ""


def _ports_spec() -> tuple[str, str]:
    """Return ``(port_spec, source_label)`` from env, hub.yaml, or built-in default."""
    raw = (os.environ.get("MOCK_OT_PORTS") or "").strip()
    if raw:
        return raw, "MOCK_OT_PORTS"
    hub = _hub_ports()
    if hub:
        return hub, HUB_PORTS_SOURCE
    return DEFAULT_PORTS, "the built-in default"


def _resolve_ports() -> list[int]:
    """Resolve TCP listen ports; invalid ``hub.yaml`` falls back to ``DEFAULT_PORTS``."""
    spec, source = _ports_spec()
    ports = _parse_ports(spec, source)
    if not ports and source == HUB_PORTS_SOURCE:
        log(f"{source} names no usable port: {_safe(spec)!r}; using {DEFAULT_PORTS}")
        ports = _parse_ports(DEFAULT_PORTS, "the built-in default")
    return ports


LISTEN_HOST = _listen_host()
PORTS = _resolve_ports()

_SHUTDOWN = threading.Event()


def _request_shutdown(signum: int, _frame=None) -> None:
    log(f"signal {signum}; shutting down")
    _SHUTDOWN.set()


def close() -> None:
    """Signal listeners to stop (ot/run.py stop path)."""
    _SHUTDOWN.set()


def _params(req: dict) -> dict:
    raw = req.get("params")
    return raw if isinstance(raw, dict) else {}


def _method(req: dict) -> str:
    """Return the request method, or '' if missing or non-string."""
    raw = req.get("method")
    return raw if isinstance(raw, str) else ""


def _str_param(req: dict, name: str) -> str:
    """Return a string request parameter, or ''."""
    raw = _params(req).get(name)
    return raw if isinstance(raw, str) else ""


def _central_service_dir() -> Path:
    """Return ``data/local/central_service`` sibling of the identity tree."""
    return IDENTITY.parent.parent / "data" / "local" / "central_service"


def _read_cert_file(path: Path) -> str | None:
    """Read PEM cert text bounded with ``O_NOFOLLOW | O_NONBLOCK``, or ``None``."""
    raw = safeio.read_bytes_capped(path, _MAX_CERT_BYTES, follow_symlinks=False, nonblock=True)
    if not raw:
        return None
    try:
        text = raw.decode("utf-8")
    except UnicodeError:
        return None
    text = text.replace("\r\n", "\n").strip()
    return text or None


def _device_certs() -> tuple[str, str] | None:
    """Return ``(device.crt, ca.crt)`` PEMs, or ``None`` if either is missing/unreadable."""
    cert_dir = _central_service_dir()
    cert = _read_cert_file(cert_dir / "device.crt")
    ca = _read_cert_file(cert_dir / "ca.crt")
    if cert is None or ca is None:
        return None
    return cert, ca


_JSON_DECODER = json.JSONDecoder()


def _decode_json_at(buf: bytes, start: int) -> tuple[object, bytes]:
    """Decode one JSON value starting at ``start`` and return ``(obj, rest)``."""
    text = buf[start:].decode("utf-8", "surrogateescape")
    obj, end = _JSON_DECODER.raw_decode(text)
    consumed = start + (
        end if text.isascii() else len(text[:end].encode("utf-8", "surrogateescape"))
    )
    return obj, buf[consumed:]


def _is_loopback_peer(host: str) -> bool:
    """Return True when peer address is loopback (handles IPv4, IPv6, and v4-mapped v6)."""
    addr = _unbracket((host or "").strip().lower())
    if addr.startswith("::ffff:"):
        addr = addr[7:]
    return _is_loopback(addr)


def _take_request(buf: bytes) -> tuple[object | None, bytes, bytes | None]:
    """Pull one JSON value from a mixed helper-line / binary-MQTT buffer.

    Returns ``(obj, rest, None)`` on success, ``(None, rest, skipped)`` on a
    newline-terminated invalid line, or ``(None, buf, None)`` when incomplete.
    Raises ``ValueError`` BEFORE parsing when ``len(buf) > _MAX_LINE``.
    """
    if len(buf) > _MAX_LINE:
        raise ValueError(f"request buffer exceeds {_MAX_LINE} bytes")
    stripped_ws = buf.lstrip(b" \t\r\n")
    if stripped_ws.startswith(b"["):
        arr_idx = len(buf) - len(stripped_ws)
        try:
            obj, rest = _decode_json_at(buf, arr_idx)
        except (ValueError, RecursionError):
            nl = buf.find(b"\n")
            if nl >= 0:
                raw = buf[:nl].strip()
                return None, buf[nl + 1 :], raw
            return None, buf, None
        return obj, rest, None

    first_brace = buf.find(b"{")
    if first_brace >= 0:
        nl0 = buf.find(b"\n")
        # Plain-text line ahead of '{' (e.g. "junk\n[{...}]\n" or "42\n{...}\n"):
        # process the line first rather than skipping across it into a nested '{'.
        if 0 <= nl0 < first_brace and not any(
            b < 0x20 and b not in (9, 13) for b in buf[:nl0]
        ):
            raw, rest = buf.split(b"\n", 1)
            raw = raw.strip()
            if not raw:
                return None, rest, b""
            try:
                obj = json.loads(raw.decode("utf-8", "replace"))
            except (ValueError, RecursionError):
                return None, rest, raw
            return obj, rest, None

        pos = first_brace
        while pos >= 0:
            try:
                obj, rest = _decode_json_at(buf, pos)
                return obj, rest, None
            except (ValueError, RecursionError):
                next_brace = buf.find(b"{", pos + 1)
                nl = buf.find(b"\n", pos)
                if next_brace >= 0 and (nl < 0 or next_brace < nl):
                    pos = next_brace
                    continue
                if nl >= 0:
                    return None, buf[nl + 1 :], buf[pos:nl].strip()
                return None, buf, None
    if b"\n" not in buf:
        return None, buf, None
    raw, rest = buf.split(b"\n", 1)
    raw = raw.strip()
    if not raw:
        return None, rest, b""
    try:
        obj = json.loads(raw.decode("utf-8", "replace"))
    except (ValueError, RecursionError):
        return None, rest, raw
    return obj, rest, None


def _discard_unread(sock: socket.socket) -> None:
    """Drain queued input before close so peers see FIN rather than RST."""
    try:
        sock.settimeout(0.05)
    except OSError:
        return
    dropped = 0
    try:
        while dropped <= _MAX_LINE * 2:
            chunk = sock.recv(65536)
            if not chunk:
                break
            dropped += len(chunk)
    except OSError:
        pass


def reply_for(
    req: dict,
    *,
    remote_peer: bool = False,
    authenticated: bool = False,
) -> dict | None:
    if not isinstance(req, dict):
        return None
    method = _method(req)
    req_id = req.get("id")
    params_raw = req.get("params")
    if isinstance(params_raw, (list, dict)) and len(params_raw) > _MAX_PARAMS:
        err_body: dict = {
            "method": method or "unknown",
            "error": {"code": -400, "message": f"params exceeds {_MAX_PARAMS} entries"},
        }
        if req_id is not None:
            err_body["id"] = req_id
        return err_body
    if remote_peer and not authenticated:
        if method in _SECRET_READ_METHODS or method in _STATE_MUTATION_METHODS:
            log(f"refused {_safe(method)} over unauthenticated non-loopback socket")
            denied: dict = {
                "method": method,
                "error": {"code": -401, "message": "forbidden over unauthenticated non-loopback socket"},
            }
            if req_id is not None:
                denied["id"] = req_id
            return denied
    body: dict

    # Lazy: STORE.dinfo() takes the cross-process flock and reads both store
    # files, so hello, local.info, and the catch-all skip it completely.
    cached_info: dict | None = None

    def info_now() -> dict:
        nonlocal cached_info
        if cached_info is None:
            cached_info = STORE.dinfo()
        return cached_info

    if method in ("_internal.hello", "local.info"):
        body = {"method": method, "result": "ok"}
    elif method in ("local.status", "local.query_status"):
        status = "cloud_connected" if info_now().get("bound") else "cloud_retry"
        body = (
            {"id": req_id, "method": "local.status", "params": status}
            if req_id is not None
            else {"method": "local.status", "params": status}
        )
    elif method == "local.query_did":
        raw = info_now().get("did")
        did = 0
        if isinstance(raw, str):
            try:
                n = int(raw)
            except ValueError:
                n = -1
            if n >= 0:
                did = n
        body = (
            {"id": req_id, "method": "local.did", "params": did}
            if req_id is not None
            else {"method": "local.did", "params": did}
        )
    elif method == "local.query_country":
        raw = STORE.secrets().get("country")
        cc = "cn"
        if (
            isinstance(raw, str)
            and 1 <= len(raw) <= 8
            and raw.isascii()
            and raw.isalpha()
        ):
            cc = raw
        body = (
            {"id": req_id, "method": "local.country", "params": cc}
            if req_id is not None
            else {"method": "local.country", "params": cc}
        )
    elif method == "_sync.device_get_cert":
        certs = _device_certs()
        result = {"code": -1} if certs is None else {"code": 0, "cert": certs[0], "ca": certs[1]}
        body = {"id": req_id, "result": result} if req_id is not None else {"result": result}
    elif method == "_sync.get_homeroom_info":
        body = {"id": req_id, "result": {}} if req_id is not None else {"result": {}}
    elif method == "_sync.get_access_token":
        raw = STORE.secrets().get("token")
        result = {"accessToken": raw} if isinstance(raw, str) and raw else {}
        body = {"id": req_id, "result": result} if req_id is not None else {"result": result}
    elif method in ("_internal.request_dinfo", "_internal.response_dinfo"):
        body = STORE.response_dinfo()
    elif method == "_internal.request_ot_config":
        ntoken = _str_param(req, "ntoken")
        # Read before the write: res_ot_config() persists the ntoken when the
        # store has none, so asking afterwards would always say "kept".
        had_token = info_now().get("has_token")
        body = STORE.res_ot_config(ntoken)
        log("ot_config token " + ("written" if ntoken and not had_token else "kept"))
    elif method == "_internal.update_dtoken":
        ntoken = _str_param(req, "ntoken")
        body = STORE.token_updated(ntoken)
        log("token updated")
    elif method == "_internal.req_wifi_conf_status":
        body = {"method": "_internal.res_wifi_conf_status", "params": 1}
    elif method == "_internal.info":
        sec = STORE.secrets() if (not remote_peer or authenticated) else {}
        partner = sec.get("partner_id")
        bind_key = sec.get("bind_key")
        params = {
            "hw_ver": "Linux",
            "fw_ver": "local-sidecar",
            "auto_ota": False,
            "partner_id": partner if isinstance(partner, str) else "",
            "ap": {"ssid": "", "bssid": "", "rssi": "0", "freq": 0},
            "netif": {
                # SIDECAR_LAN_IP when it is App-dialable; otherwise advertise_ip()
                # (hub.yaml local.host). OrbStack 192.168.139.2 is skipped.
                "localIp": _advertisable(os.environ.get("SIDECAR_LAN_IP"))
                or advertise_ip(),
                "mask": "255.255.255.0",
                "gw": "",
            },
        }
        if (not remote_peer or authenticated) and isinstance(bind_key, str) and bind_key:
            params["bind_key"] = bind_key
        body = {"method": "_internal.info", "params": params}
    elif method == "_internal.config_tz":
        log("config_tz")
        body = {"method": "_internal.config_tz", "result": "ok"}
    elif method == "_internal.wifi_start":
        log("wifi start")
        body = {"method": "_internal.wifi_start", "result": "ok"}
    elif method in ("_internal.wifi_reconnect", "_internal.wifi_reload"):
        log(method.split(".")[-1].replace("_", " "))
        body = {"method": method, "result": "ok"}
    elif method == "local.bind":
        params = _params(req)
        token = params.get("token")
        if isinstance(token, str) and token.strip():
            STORE.accept_ntoken(token, overwrite=False)
        if info_now().get("did") and (
                info_now().get("has_key") or STORE.secrets().get("miot_key")):
            STORE.set_bound(True)
            body = {"method": "local.bind", "result": "ok"}
        else:
            body = {"method": "local.bind", "result": "failed"}
    elif method == "_internal.helper_ready":
        body = {"method": "_internal.hello"}
    elif method.startswith(("_internal.", "local.")):
        body = {"method": method, "result": "ok"}
    else:
        log(f"unhandled method {_safe(method)}")
        body = {"method": method or "unknown", "result": "ok"}
    if req_id is not None:
        body["id"] = req_id
    return body


class LineHandler(socketserver.StreamRequestHandler):
    # Idle timeout before the first complete JSON request; cleared once spoken.
    timeout = _HANDSHAKE_TIMEOUT

    def handle(self) -> None:
        peer = self.client_address
        peer_host = peer[0] if isinstance(peer, tuple) and peer else ""
        remote_peer = not _is_loopback_peer(str(peer_host))
        peer_log(f"accept {self.server.server_address[1]} from {peer}")
        buf = b""
        spoke = False
        while True:
            try:
                chunk = self.request.recv(16384)
            except socket.timeout:
                peer_log(f"no request within {_HANDSHAKE_TIMEOUT:.0f}s from {peer}; closing")
                break
            except OSError:
                break
            if not chunk:
                break
            buf = chunk if not buf else buf + chunk
            # Enforce the 64 KiB unread buffer cap BEFORE parsing JSON.
            if len(buf) > _MAX_LINE:
                peer_log(f"line over {_MAX_LINE} bytes from {peer}; closing")
                _discard_unread(self.request)
                break
            if b"}" in chunk or b"\n" in chunk:
                batch_count = 0
                close_conn = False
                while True:
                    try:
                        req, buf, skipped = _take_request(buf)
                    except ValueError:
                        peer_log(f"oversized request from {peer}; closing")
                        _discard_unread(self.request)
                        close_conn = True
                        break
                    if skipped is not None:
                        if skipped:
                            peer_log(
                                f"bad json {_safe(skipped[:80].decode('utf-8', 'replace'))!r}"
                            )
                        continue
                    if req is None:
                        break
                    batch_count += 1
                    if batch_count > _MAX_OBJECTS_PER_BATCH:
                        peer_log(f"batch over {_MAX_OBJECTS_PER_BATCH} objects from {peer}; closing")
                        _discard_unread(self.request)
                        close_conn = True
                        break
                    # Echo trailing \n only when the peer sent newline-delimited JSON.
                    line_terminated = buf.startswith(b"\n")
                    if line_terminated:
                        buf = buf[1:]
                    if not isinstance(req, dict):
                        peer_log(f"not an object {_safe(type(req).__name__)}")
                        continue
                    if not spoke:
                        spoke = True
                        try:
                            self.request.settimeout(None)
                        except OSError:
                            pass
                    peer_log(f"rx {_safe(req.get('method'))}")
                    try:
                        resp = (
                            reply_for(req, remote_peer=True, authenticated=False)
                            if remote_peer
                            else reply_for(req)
                        )
                    except Exception as exc:
                        peer_log(
                            f"reply error for {_safe(req.get('method'))!r}:"
                            f" {type(exc).__name__}: {_safe(str(exc), 200)}"
                        )
                        resp = {"method": _method(req) or "unknown", "result": "error"}
                        if req.get("id") is not None:
                            resp["id"] = req["id"]
                    if resp is None:
                        continue
                    # allow_nan=False prevents Infinity/NaN extensions from echoing to the peer.
                    try:
                        payload = json.dumps(resp, separators=(",", ":"), allow_nan=False)
                    except (TypeError, ValueError, RecursionError) as exc:
                        peer_log(
                            f"cannot encode reply for {_safe(req.get('method'))!r}:"
                            f" {type(exc).__name__}"
                        )
                        payload = json.dumps(
                            {"method": _method(req) or "unknown", "result": "error"},
                            allow_nan=False,
                        )
                    if line_terminated:
                        payload += "\n"
                    try:
                        self.wfile.write(payload.encode("utf-8"))
                        self.wfile.flush()
                    except OSError:
                        return
                if close_conn:
                    break
        peer_log(f"close {self.server.server_address[1]} {peer}")


class ThreadedTCP(socketserver.ThreadingTCPServer):
    """ThreadingTCPServer enforcing a per-listener live connection cap."""

    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = max(128, _MAX_CONNECTIONS)
    max_connections = _MAX_CONNECTIONS

    def __init__(self, server_address, *args, **kwargs):
        # Before TCPServer.__init__, which is where the socket is created from
        # whatever self.address_family says at that moment.
        self.address_family = _bind_family(str(server_address[0]))
        self._live_lock = threading.Lock()
        self._live = 0
        self.refused = 0
        super().__init__(server_address, *args, **kwargs)

    @property
    def live_connections(self) -> int:
        with self._live_lock:
            return self._live

    def _release(self) -> None:
        with self._live_lock:
            self._live = max(0, self._live - 1)

    def process_request(self, request, client_address):
        with self._live_lock:
            over = self._live >= self.max_connections
            if over:
                self.refused += 1
            else:
                self._live += 1
        if over:
            peer_log(
                f"{self.server_address[1]}: {self.max_connections} connections"
                f" already open; refusing {client_address}"
            )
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


def serve_tcp(port: int) -> ThreadedTCP:
    try:
        srv = ThreadedTCP((LISTEN_HOST, port), LineHandler)
    except OSError as exc:
        log(f"bind {LISTEN_HOST}:{port} failed: {exc}")
        raise SystemExit(1) from exc
    bound = srv.server_address[1]
    if not _is_loopback_peer(LISTEN_HOST):
        log(f"WARNING: non-loopback listener {LISTEN_HOST}:{bound}; secret/mutation RPCs refused for remote peers")
    threading.Thread(target=srv.serve_forever, name=f"ot-{bound}", daemon=True).start()
    log(f"listen {LISTEN_HOST}:{bound}")
    return srv


def _unix_socket_alive(path: Path) -> bool:
    """Return False only on ECONNREFUSED/ENOENT; fail closed on any other error."""
    try:
        probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    except OSError as exc:
        log(f"cannot probe {path} ({exc}); treating it as live")
        return True
    probe.settimeout(_STUB_PROBE_TIMEOUT)
    try:
        probe.connect(str(path))
    except OSError as exc:
        if exc.errno in _UNIX_STALE_ERRNOS:
            return False
        log(f"{path} did not answer the probe ({exc}); treating it as live")
        return True
    finally:
        probe.close()
    return True


_WAKE_LOCK = threading.Lock()
_UNIX_WAKE_FDS: dict[int, int] = {}


def serve_unix(path: Path) -> tuple[socket.socket, Path] | None:
    try:
        mode = path.lstat().st_mode
    except OSError:
        mode = 0
    if mode:
        if not stat.S_ISSOCK(mode):
            log(f"keep existing non-socket {path}")
            return None
        if _unix_socket_alive(path):
            log(f"keep existing live {path}")
            return None
        log(f"removing stale {path}")
        try:
            path.unlink()
        except FileNotFoundError:
            pass
        except OSError as exc:
            log(f"cannot remove stale {path}: {exc}")
            return None
    path.parent.mkdir(parents=True, exist_ok=True)
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        sock.bind(str(path))
        sock.listen(8)
        os.chmod(path, 0o777)
        sock.setblocking(False)
    except OSError as exc:
        log(f"stub socket {path} failed: {exc}")
        sock.close()
        return None

    try:
        wake_r, wake_w = os.pipe()
        os.set_blocking(wake_r, False)
        os.set_blocking(wake_w, False)
        sel = selectors.DefaultSelector()
        sel.register(sock, selectors.EVENT_READ)
        sel.register(wake_r, selectors.EVENT_READ)
    except OSError as exc:
        log(f"stub socket {path} selector failed: {exc}")
        sock.close()
        try:
            path.unlink()
        except OSError:
            pass
        return None

    sock_id = id(sock)
    with _WAKE_LOCK:
        _UNIX_WAKE_FDS[sock_id] = wake_w

    def _accept() -> None:
        try:
            while not _SHUTDOWN.is_set():
                try:
                    events = sel.select()
                except OSError:
                    break
                woke = False
                for key, _mask in events:
                    if key.fd == wake_r:
                        woke = True
                        continue
                    while True:
                        try:
                            conn, _ = sock.accept()
                        except BlockingIOError:
                            break
                        except OSError:
                            return
                        conn.close()
                if woke:
                    break
        finally:
            with _WAKE_LOCK:
                leftover_w = _UNIX_WAKE_FDS.pop(sock_id, None)
            if leftover_w is not None:
                try:
                    os.close(leftover_w)
                except OSError:
                    pass
            try:
                sel.close()
            except Exception:
                pass
            try:
                os.close(wake_r)
            except OSError:
                pass

    threading.Thread(target=_accept, name=path.name, daemon=True).start()
    log(f"stub socket {path}")
    return sock, path


def close_unix(sock: socket.socket, path: Path | None = None) -> None:
    """Wake the accept thread via pipe + shutdown(SHUT_RDWR), close the socket, and unlink `path`."""
    with _WAKE_LOCK:
        wake_w = _UNIX_WAKE_FDS.pop(id(sock), None)
    if wake_w is not None:
        try:
            os.write(wake_w, b"\x00")
        except OSError:
            pass
        try:
            os.close(wake_w)
        except OSError:
            pass
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass
    sock.close()
    if path is not None:
        try:
            path.unlink()
        except OSError:
            pass


_HELP_WORDS = ("-h", "--help", "help")

USAGE = """usage: mock_ot.py   (takes no arguments; configured by environment)
  Local ot_host stand-in: answers the miio OT handshake on the TCP ports
  hub.yaml local.ot_ports names, out of identity/current only.
  MOCK_OT_PORTS  listen ports (default hub.yaml local.ot_ports)
  IDENTITY_DIR   identity store root
  EXTERNAL_DIR   directory the unix stub sockets are created in
  Normally started by compose (`xh up`)."""


def argless(argv, prog: str, usage: str):
    """Return None to continue running, or an exit code for --help / unexpected args.

    `argv` is None for in-process callers; only `__main__` passes `sys.argv`.
    """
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
    # Usage errors go to stderr (log() uses stdout for container log readers).
    write_line(
        sys.stderr,
        f"{prog}: unexpected argument {args[0]!r} (this takes none)\n{usage}\n"
    )
    return 2


def _identity_line() -> str:
    """Format the startup identity-store summary without failing if locked or unreadable."""
    try:
        info = STORE.dinfo()
    except Exception as exc:
        return (f"identity unreadable ({type(exc).__name__}:"
                f" {_safe(str(exc), 200)}); serving the ports anyway")
    if not isinstance(info, dict):
        return f"identity unreadable (dinfo is a {type(info).__name__});" \
               " serving the ports anyway"
    return (f"identity bound={bool(info.get('bound'))} "
            f"has_did={bool(info.get('did'))} "
            f"has_token={bool(info.get('has_token'))} "
            f"model={_safe(info.get('model'))}")


def main(argv: list[str] | None = None) -> int:
    status = argless(argv, "mock_ot.py", USAGE)
    if status is not None:
        return status
    if not PORTS:
        log("MOCK_OT_PORTS has no valid ports; refusing to start")
        raise SystemExit(1)
    cur_dir: Path | None = None
    try:
        for cur_dir in (IDENTITY, EXTERNAL):
            cur_dir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        log(f"cannot create {cur_dir}: {exc}")
        raise SystemExit(1) from exc
    log(_identity_line())
    if threading.current_thread() is threading.main_thread():
        signal.signal(signal.SIGTERM, _request_shutdown)
        signal.signal(signal.SIGINT, _request_shutdown)
    servers: list[ThreadedTCP] = []
    stubs: list[tuple[socket.socket, Path] | None] = []
    try:
        if _SHUTDOWN.is_set():
            log("stop signal arrived before startup; not binding")
            return 0
        servers.extend(serve_tcp(port) for port in PORTS)
        # Extend incrementally so a failure on a later stub still closes earlier ones.
        stubs.extend(serve_unix(EXTERNAL / name) for name in STUB_SOCKS)
        _SHUTDOWN.wait()
        log("shutdown requested")
    except KeyboardInterrupt:
        log("interrupted; shutting down")
    finally:
        for srv in servers:
            srv.shutdown()
            srv.server_close()
        for stub in stubs:
            if stub is None:
                continue
            sock, path = stub
            close_unix(sock, path)
        _SHUTDOWN.clear()
        flush_all()
    return 0


if __name__ == "__main__":
    # Latch loglimit only on process exit so in-process main() calls in tests keep logging.
    try:
        _status = main(sys.argv[1:])
    finally:
        close_logging()
    raise SystemExit(_status)
