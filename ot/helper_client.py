#!/usr/bin/env python3
"""TCP helper client for vendor miio_client on 127.0.0.1:54322.

Real miio_client is the server; this process is the client (the inverse of
ot/mock_ot.py). Sends `_internal.helper_ready` once, then the official
recv_line loop: connect, `_internal.hello`, block until one JSON request.
Replies go on a new send_line connection. Do not time out the hello wait
and recycle hello — App down RPC is delivered on that pending socket.

After `local.status` cloud_connected, if unbound with uid+bind_key, send
`_sync.device_bind` once via send_line (JSON line, no `_internal.hello`).
A bind RPC on the hello socket is treated as another hello
(`handle_internal_hello`) and times out.

miio_client may also notify via `local.bind` after `do_bind_key`; that still
marks identity bound. `_internal.info` sends bind_key always; partner_id only
once identity is bound (ascii digits as `miwifi.<digits>`, else unchanged).

Production DID: log a refusal and idle — answer helper RPCs, never cloud bind.
Never logs token, bind_key, miot_key, uid, partner_id, or bind payloads.
Never enables mosquitto_18883. Never binds host :18883.
"""
from __future__ import annotations

import errno
import json
import math
import os
import re
import selectors
import signal
import socket
import sys
import threading
import time
from pathlib import Path

LOOPBACK = "127.0.0.1"
DEFAULT_PORT = 54322
_HANDSHAKE_TIMEOUT = 30.0
_STOP_CHECK = 1.0
_MAX_CONNECTIONS = 32
_MAX_LINE = 64 * 1024
_RECONNECT_SLEEP = 1.0
_BIND_RETRY_DEFAULT = 15.0
_BIND_RETRY_MIN = 5.0
_BIND_RETRY_MAX = 60.0
_IDLE_BACKOFF_MIN = 1.0
_IDLE_BACKOFF_MAX = 5.0
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")
_REDACTED = "<redacted>"
_MIN_SECRET_LEN = 6
_SECRET_KEYS = ("token", "miot_key", "bind_key", "partner_id")
_LOOPBACK_NAMES = ("localhost", "::1", "[::1]")


def _env_dir(name: str) -> str:
    return (os.environ.get(name) or "").strip()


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

_OT_DIR = str(Path(__file__).resolve().parent)
if _OT_DIR not in sys.path:
    sys.path.insert(0, _OT_DIR)

from identity_store import (  # noqa: E402
    IdentityStore,
    is_production_did,
    is_production_host,
    production_did,
    read_json,
    usable_root,
)
from loglimit import RateLimitedLog, emit, flush_all, write_line  # noqa: E402
from miio_info import (  # noqa: E402
    _advertisable,
    advertise_ip,
    firmware_ver,
    production_gateway,
)
from net import tcp_splice, wake_loop  # noqa: E402

_WAKE_TLS = threading.local()


def __getattr__(name: str):
    if name == "cloud_bind":
        try:
            from ot import cloud_bind  # noqa: E402
        except ImportError:
            import cloud_bind  # noqa: E402
        globals()["cloud_bind"] = cloud_bind
        return cloud_bind
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def _dotted_quad(value) -> str:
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
    if len(host) >= 2 and host.startswith("[") and host.endswith("]"):
        return host[1:-1].strip()
    return host


def _client_host() -> str:
    """miio_client address: loopback unless the cloud_ot gate is open.

    Helper talks to in-container 127.0.0.1:54322. A non-loopback override
    still needs the gate so a stray MIIO_CLIENT_HOST cannot reach the LAN.
    The live CAP 192.168.1.202 is refused even with the gate open:
    dialing 202's miio_client would contest 主.
    """
    host = _unbracket((_env_dir("MIIO_CLIENT_HOST") or LOOPBACK))
    if not host:
        return LOOPBACK
    if _is_loopback(host):
        return _dotted_quad(host) or host
    if is_production_host(host):
        log(
            f"MIIO_CLIENT_HOST {_safe(host)} is the production CAP; "
            f"using {LOOPBACK}"
        )
        return LOOPBACK
    if _gate_open():
        return host
    log(
        f"MIIO_CLIENT_HOST {_safe(host)} needs lan_plane.cloud_ot;"
        f" using {LOOPBACK}"
    )
    return LOOPBACK


def _client_port() -> int:
    text = _env_dir("MIIO_CLIENT_PORT")
    if not text or not (text.isascii() and text.isdigit()) or len(text) > 5:
        return DEFAULT_PORT
    port = int(text)
    return port if 1 <= port <= 65535 else DEFAULT_PORT


def _handshake_timeout() -> float:
    text = _env_dir("MIIO_HELPER_TIMEOUT")
    if text:
        try:
            value = float(text)
        except (TypeError, ValueError, OverflowError):
            value = _HANDSHAKE_TIMEOUT
        if math.isfinite(value) and value > 0:
            return value
    return _HANDSHAKE_TIMEOUT


def _bind_retry_s() -> float:
    """Seconds between bind attempts. Env XH_BIND_RETRY_S, clamped 5–60."""
    text = _env_dir("XH_BIND_RETRY_S")
    value = _BIND_RETRY_DEFAULT
    if text:
        try:
            value = float(text)
        except (TypeError, ValueError, OverflowError):
            value = _BIND_RETRY_DEFAULT
    if not math.isfinite(value):
        value = _BIND_RETRY_DEFAULT
    if value < _BIND_RETRY_MIN:
        return _BIND_RETRY_MIN
    if value > _BIND_RETRY_MAX:
        return _BIND_RETRY_MAX
    return value


def _idle_backoff_s(round_n: int = 0) -> float:
    """Sleep after connect failures / no JSON on a new hello during bring-up."""
    try:
        n = int(round_n)
    except (TypeError, ValueError, OverflowError):
        n = 0
    if n < 0:
        n = 0
    return min(_IDLE_BACKOFF_MAX, _IDLE_BACKOFF_MIN + float(n))


def _safe(value, limit: int = 64) -> str:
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


_SECRET_CACHE_LOCK = threading.Lock()
_SECRET_CACHE: dict[Path, tuple[tuple[int, int, int, int] | None, tuple[str, ...]]] = {}


def _extract_secrets(sec: object) -> tuple[str, ...]:
    if not isinstance(sec, dict):
        return ()
    found = set()
    for name in _SECRET_KEYS:
        val = sec.get(name)
        if isinstance(val, str) and len(val.strip()) >= _MIN_SECRET_LEN:
            found.add(val.strip())
    return tuple(sorted(found, key=len, reverse=True))


def _secret_values(store: IdentityStore | None) -> tuple[str, ...]:
    if store is None:
        return ()
    secrets_path = getattr(store, "secrets_path", None)
    if isinstance(secrets_path, Path):
        try:
            st = secrets_path.lstat()
            key: tuple[int, int, int, int] | None = (
                st.st_dev,
                st.st_ino,
                st.st_mtime_ns,
                st.st_size,
            )
        except OSError:
            key = None
        with _SECRET_CACHE_LOCK:
            cached = _SECRET_CACHE.get(secrets_path)
            if cached is not None and cached[0] == key:
                return cached[1]
        if key is None:
            values: tuple[str, ...] = ()
        else:
            try:
                values = _extract_secrets(read_json(secrets_path))
            except Exception:
                values = ()
        with _SECRET_CACHE_LOCK:
            if len(_SECRET_CACHE) > 16:
                _SECRET_CACHE.clear()
            _SECRET_CACHE[secrets_path] = (key, values)
        return values
    try:
        return _extract_secrets(store.secrets())
    except Exception:
        return ()


def _redact(text: str, store: IdentityStore | None = None) -> str:
    try:
        for val in _secret_values(store):
            if val in text:
                text = text.replace(val, _REDACTED)
        return text
    except Exception:
        return _REDACTED


def log(msg: str, store: IdentityStore | None = None) -> None:
    line = f"[cloud_ot] {_redact(str(msg), store)}\n"
    stream = sys.stdout
    buffer = getattr(stream, "buffer", None)

    def _write() -> None:
        if buffer is None:
            stream.write(line)
            stream.flush()
        else:
            stream.flush()
            buffer.write(line.encode("utf-8", "backslashreplace"))
            buffer.flush()

    emit(_write, stream)


peer_log = RateLimitedLog(log)


def _gate_open() -> bool:
    try:
        import lanplane

        return bool(lanplane.open_gate("cloud_ot"))
    except Exception:
        return False


def _identity_root(default: Path) -> Path:
    raw = _env_dir("IDENTITY_DIR")
    if not raw:
        return default
    root = usable_root(raw)
    if root is not None:
        return root
    shown = ascii(raw[:64]) + ("..." if len(raw) > 64 else "")
    log(f"IDENTITY_DIR is not a usable identity store root: {shown}; using {default}")
    return default


def _params(req: dict) -> dict:
    raw = req.get("params")
    return raw if isinstance(raw, dict) else {}


def _method(req: dict) -> str:
    raw = req.get("method")
    return raw if isinstance(raw, str) else ""


def _str_param(req: dict, name: str) -> str:
    raw = _params(req).get(name)
    return raw if isinstance(raw, str) else ""


def _bound_partner_id(partner) -> str:
    """`_internal.info` partner_id once bound. Live CAP: miwifi.$partner_id."""
    if not isinstance(partner, str):
        return ""
    text = partner.strip()
    if text.isascii() and text.isdigit():
        return "miwifi." + text
    return partner


def _status_text(req: dict) -> str:
    raw = req.get("params")
    if isinstance(raw, str):
        return raw.strip()
    if isinstance(raw, dict):
        for key in ("status", "state", "params"):
            val = raw.get(key)
            if isinstance(val, str) and val.strip():
                return val.strip()
    return ""


def _valid_req_id(val: object) -> bool:
    if isinstance(val, int) or isinstance(val, str):
        return True
    if isinstance(val, float):
        return math.isfinite(val)
    return False


def _encode(body: dict) -> bytes:
    return (json.dumps(body, separators=(",", ":"), allow_nan=False) + "\n").encode(
        "utf-8"
    )


class HelperSession:
    """One helper connection: answers RPCs. Bind uses send_line, not hello."""

    def __init__(self, store: IdentityStore, bind=None):
        self.store = store
        self._bind = bind
        self._bind_attempted = False
        self._cloud_connected = False
        self._prod_logged = False
        self._last_sec_sig: tuple | None = None
        self._bind_lock = threading.Lock()

    def _maybe_bind(self) -> None:
        if self._bind_attempted:
            return
        if not self._bind_lock.acquire(blocking=False):
            return
        try:
            self._maybe_bind_locked()
        finally:
            self._bind_lock.release()

    def _maybe_bind_locked(self) -> None:
        if self._bind_attempted:
            return
        info = self.store.dinfo()
        did = info.get("did") if isinstance(info.get("did"), str) else ""
        if is_production_did(did or ""):
            self._bind_attempted = True
            if not self._prod_logged:
                log(
                    f"refusing production DID {production_did()}; idle (no cloud bind)",
                    self.store,
                )
                self._prod_logged = True
            return
        if info.get("bound"):
            self._bind_attempted = True
            return
        if not self._cloud_connected:
            return
        if not _gate_open():
            return
        sec_path = getattr(self.store, "secrets_path", None)
        sec_sig: tuple | None = None
        if sec_path is not None:
            try:
                st = os.lstat(sec_path)
                sec_sig = (st.st_dev, st.st_ino, int(st.st_mtime_ns), st.st_size)
            except OSError:
                sec_sig = None
        if sec_sig is not None and sec_sig == self._last_sec_sig:
            return
        try:
            sec = self.store.secrets()
        except Exception:
            return
        if not isinstance(sec, dict):
            self._last_sec_sig = sec_sig
            return
        partner = sec.get("partner_id")
        key = sec.get("bind_key")
        uid_ok = (
            isinstance(partner, str)
            and bool(partner.strip())
            and partner.strip().isascii()
            and partner.strip().isdigit()
        )
        key_ok = isinstance(key, str) and bool(key.strip())
        if uid_ok and key_ok:
            self._bind_attempted = True
            bind_fn = self._bind if self._bind is not None else __getattr__("cloud_bind").try_bind
            try:
                bind_fn(self.store)
            except Exception as exc:
                log(
                    f"bind failed: {type(exc).__name__}: {_safe(str(exc), 200)}",
                    self.store,
                )
        else:
            self._last_sec_sig = sec_sig

    def reply_for(self, req: dict) -> dict | None:
        if not isinstance(req, dict):
            return None
        method = _method(req)
        req_id = req.get("id")
        cached_info: dict | None = None

        def info_now() -> dict:
            nonlocal cached_info
            if cached_info is None:
                cached_info = self.store.dinfo()
            return cached_info

        if method in ("_internal.hello", "local.info"):
            body: dict = {"method": method, "result": "ok"}
        elif method == "local.status":
            status_val = _status_text(req)
            if status_val:
                _record_cloud_status(status_val)
            if status_val == "cloud_connected":
                self._cloud_connected = True
                self._maybe_bind()
            body = {"method": "local.status", "result": "ok"}
        elif method in ("_internal.request_dinfo", "_internal.response_dinfo"):
            body = self.store.response_dinfo()
        elif method == "_internal.request_ot_config":
            ntoken = _str_param(req, "ntoken")
            had_token = info_now().get("has_token")
            body = self.store.res_ot_config(ntoken)
            log(
                "ot_config token " + ("written" if ntoken and not had_token else "kept"),
                self.store,
            )
        elif method == "_internal.update_dtoken":
            ntoken = _str_param(req, "ntoken")
            body = self.store.token_updated(ntoken)
            log("token updated", self.store)
        elif method == "_internal.req_wifi_conf_status":
            body = {"method": "_internal.res_wifi_conf_status", "params": 1}
        elif method == "_internal.info":
            sec = self.store.secrets()
            partner = sec.get("partner_id")
            bind_key = sec.get("bind_key")
            params = {
                "hw_ver": "Linux",
                "fw_ver": firmware_ver(),
                "auto_ota": False,
                "ap": {"ssid": "", "bssid": "", "rssi": "0", "freq": 0},
                "netif": {
                    "localIp": _advertisable(os.environ.get("SIDECAR_LAN_IP"))
                    or advertise_ip(),
                    "mask": "255.255.255.0",
                    "gw": _dotted_quad(os.environ.get("SIDECAR_LAN_GW"))
                    or production_gateway(),
                },
            }
            # Unbound pairing: uid goes only via res_ot_config so miio_client
            # can run do_bind_key. partner_id belongs on info once bound.
            # Live CAP helper: partner_id="miwifi.$partner_id" for digit uid.
            if info_now().get("bound"):
                params["partner_id"] = _bound_partner_id(partner)
            if isinstance(bind_key, str) and bind_key:
                params["bind_key"] = bind_key
            body = {"method": "_internal.info", "params": params}
        elif method == "_internal.config_tz":
            log("config_tz", self.store)
            body = {"method": "_internal.config_tz", "result": "ok"}
        elif method == "_internal.wifi_start":
            log("wifi start", self.store)
            body = {"method": "_internal.wifi_start", "result": "ok"}
        elif method in ("_internal.wifi_reconnect", "_internal.wifi_reload"):
            log(method.split(".")[-1].replace("_", " "), self.store)
            body = {"method": method, "result": "ok"}
        elif method == "local.query_country":
            # Same envelope as mock_ot / official PDF §十六. Catch-all
            # result:ok left http_service in on_get_local_country_timeout
            # and central_service stuck in service_base_init.
            raw = self.store.secrets().get("country")
            cc = "cn"
            if (
                isinstance(raw, str)
                and 1 <= len(raw) <= 8
                and raw.isascii()
                and raw.isalpha()
            ):
                cc = raw
            body = {"method": "local.country", "params": cc}
        elif method == "local.bind":
            # miio_client → helper after do_bind_key. Same shape as mock_ot.
            token = _params(req).get("token")
            if isinstance(token, str) and token.strip():
                self.store.accept_ntoken(token, overwrite=False)
            info = info_now()
            if info.get("did") and (
                info.get("has_key") or self.store.secrets().get("miot_key")
            ):
                self.store.set_bound(True)
                body = {"method": "local.bind", "result": "ok"}
            else:
                body = {"method": "local.bind", "result": "failed"}
        elif method == "_internal.helper_ready":
            body = {"method": "_internal.hello"}
        elif method.startswith(("_internal.", "local.")):
            body = {"method": method, "result": "ok"}
        else:
            log(f"unhandled method {_safe(method)}", self.store)
            body = {"method": method or "unknown", "result": "ok"}
        if _valid_req_id(req_id):
            body["id"] = req_id
        return body


def _usable_fileno(sock: object) -> bool:
    return tcp_splice.usable_fileno(sock)


def _read_json_line(
    sock: socket.socket,
    timeout: float,
    shutdown: threading.Event | None = None,
    *,
    wake: wake_loop.WakePipe | None = None,
) -> dict | None:
    """One JSON object. Newline-terminated, or a complete object on EOF.

    With `shutdown`, the wait is official miio_recv_line: block until a
    request, EOF, or stop. `timeout` is not a wait budget; without `wake`, the
    socket uses a <=1s stop-check only. Empty stop-checks are not a failed handshake.
    """
    eff_wake = wake if wake is not None else getattr(_WAKE_TLS, "wake", None)
    wr = eff_wake.r if eff_wake is not None else None
    use_sel = shutdown is not None and wr is not None and _usable_fileno(sock)
    sel = None
    if use_sel:
        sock.settimeout(timeout)
        sel = selectors.DefaultSelector()
        sel.register(sock, selectors.EVENT_READ)
        sel.register(wr, selectors.EVENT_READ)
    else:
        check = _STOP_CHECK if shutdown is not None else timeout
        sock.settimeout(check)
    buf = b""
    try:
        while True:
            if shutdown is not None and shutdown.is_set():
                return None
            if sel is not None:
                events = sel.select(timeout=None)
                sock_ready = False
                for key, _mask in events:
                    if key.fileobj is wr:
                        eff_wake.drain()
                    else:
                        sock_ready = True
                if shutdown is not None and shutdown.is_set():
                    return None
                if not sock_ready:
                    continue
            try:
                chunk = sock.recv(4096)
            except TimeoutError:
                if shutdown is None:
                    if buf.strip():
                        break
                    return None
                continue
            except OSError as exc:
                if exc.errno == errno.EINTR:
                    continue
                if buf.strip():
                    break
                return None
            if not chunk:
                break
            buf += chunk
            if len(buf) > _MAX_LINE and b"\n" not in buf:
                peer_log(f"line over {_MAX_LINE} bytes; closing")
                return None
            if b"\n" in buf:
                break
            # Vendor client sometimes writes one JSON object and holds the
            # socket without a trailing newline.
            raw = buf.strip()
            if raw.startswith(b"{") and raw.endswith(b"}"):
                try:
                    msg = json.loads(raw.decode("utf-8", "replace"))
                except (ValueError, RecursionError):
                    continue
                if isinstance(msg, dict):
                    return msg
    finally:
        if sel is not None:
            try:
                sel.close()
            except Exception:
                pass
    raw = buf.split(b"\n", 1)[0].strip()
    if not raw:
        return None
    try:
        msg = json.loads(raw.decode("utf-8", "replace"))
    except (ValueError, RecursionError):
        peer_log(f"bad json {_safe(raw[:80].decode('utf-8', 'replace'))!r}")
        return None
    return msg if isinstance(msg, dict) else None


def recv_request(
    host: str,
    port: int,
    timeout: float,
    shutdown: threading.Event | None = None,
) -> dict | None:
    """recv_line dialect: connect, `_internal.hello`, block until one RPC, close.

    Official miio_recv_line sends hello then recv; it does not retry hello
    every 30s. `timeout` is the connect/send budget. After hello, reads use a
    selector + WakePipe (or <=1s stop-check) on the same socket so SIGTERM can
    land. Vendor miio_client 4.5.8 treats hello as 'helper is here' and pushes
    the next method on that socket. Replies go on a *new* connection (send_line).
    A long-lived helper_ready socket is ignored (`No helper script?`).
    """
    sock = socket.create_connection((host, port), timeout=timeout)
    try:
        tcp_splice.tune_socket(sock, keepalive=False, nodelay=True)
        sock.sendall(_encode({"method": "_internal.hello"}))
        return _read_json_line(sock, timeout, shutdown=shutdown)
    except OSError:
        return None
    finally:
        try:
            sock.close()
        except OSError:
            pass


def send_reply(host: str, port: int, body: dict, timeout: float) -> None:
    """send_line dialect: connect, write one JSON line, close."""
    sock = socket.create_connection((host, port), timeout=timeout)
    try:
        tcp_splice.tune_socket(sock, keepalive=False, nodelay=True)
        sock.settimeout(timeout)
        sock.sendall(_encode(body))
    finally:
        try:
            sock.close()
        except OSError:
            pass


def _reply_bytes(session: HelperSession, req: dict) -> dict | None:
    peer_log(f"rx {_safe(req.get('method'))}")
    try:
        return session.reply_for(req)
    except Exception as exc:
        peer_log(
            f"reply error for {_safe(req.get('method'))!r}:"
            f" {type(exc).__name__}: {_safe(str(exc), 200)}"
        )
        resp = {"method": _method(req) or "unknown", "result": "error"}
        if _valid_req_id(req.get("id")):
            resp["id"] = req["id"]
        return resp


def handle_connection(
    sock: socket.socket,
    session: HelperSession,
    timeout: float = _HANDSHAKE_TIMEOUT,
    shutdown: threading.Event | None = None,
) -> None:
    """One recv_line cycle on an already-open socket (tests / one-shot).

    Sends hello, reads one request, writes the reply on the *same* socket so
    a unit-test server that does not implement send_line still works. Live
    miio_client uses recv_request + send_reply instead (two connections).
    """
    del shutdown  # one-shot; serve_forever owns the loop
    try:
        sock.settimeout(timeout)
        sock.sendall(_encode({"method": "_internal.hello"}))
        req = _read_json_line(sock, timeout)
        if not req:
            return
        resp = _reply_bytes(session, req)
        if resp is None:
            return
        sock.sendall(_encode(resp))
    except (OSError, ValueError):
        return


_SHUTDOWN = threading.Event()
_WAKE_LOCK = threading.Lock()
_ACTIVE_WAKE: wake_loop.WakePipe | None = None
_CLOUD_STATUS_LOCK = threading.Lock()
_LAST_CLOUD_STATUS: str = ""
_LAST_CLOUD_MONO: float = 0.0


def _record_cloud_status(status: str) -> None:
    global _LAST_CLOUD_STATUS, _LAST_CLOUD_MONO
    with _CLOUD_STATUS_LOCK:
        _LAST_CLOUD_STATUS = status
        _LAST_CLOUD_MONO = time.monotonic()


def recent_cloud_status(max_age_s: float = 15.0) -> str | None:
    """Return last ``local.status`` string seen within ``max_age_s``, else None."""
    with _CLOUD_STATUS_LOCK:
        st, ts = _LAST_CLOUD_STATUS, _LAST_CLOUD_MONO
    if st and ts > 0.0 and (time.monotonic() - ts) <= max_age_s:
        return st
    return None


def close() -> None:
    """Stop the helper loop from another thread (ot/run.py stop path).

    mock_ot.close is the same flip. Without this the vendor OT unit had
    nothing to put on ot/run.py's closer list, so SIGTERM stopped mock_ot
    and central_link and left helper_client connecting until process death.
    """
    _SHUTDOWN.set()
    with _WAKE_LOCK:
        wake = _ACTIVE_WAKE
    if wake is not None:
        wake.poke()


def _request_shutdown(signum: int, _frame=None) -> None:
    log(f"signal {signum}; shutting down")
    _SHUTDOWN.set()


def _bind_timer(session: HelperSession, stop: threading.Event) -> None:
    """Retry _maybe_bind until send_line bind is attempted once."""
    while not stop.wait(_bind_retry_s()):
        try:
            session._maybe_bind()
        except Exception as exc:
            log(
                f"bind failed: {type(exc).__name__}: {_safe(str(exc), 200)}",
                session.store,
            )
        if session._bind_attempted:
            return


def serve_forever(
    store: IdentityStore,
    host: str | None = None,
    port: int | None = None,
    timeout: float | None = None,
    shutdown: threading.Event | None = None,
    bind=None,
) -> None:
    """recv_line / send_line loop against vendor miio_client.

    helper_ready once, then connect + hello + block until JSON or shutdown.
    The 32-attempt idle is only for connect failures / no JSON on a new
    hello socket during initial bring-up. After `connected` is logged, keep
    one helper hello pending; do not abandon the wait.
    """
    host = host or _client_host()
    port = _client_port() if port is None else int(port)
    timeout = _handshake_timeout() if timeout is None else float(timeout)
    stop = shutdown if shutdown is not None else _SHUTDOWN
    session = HelperSession(store, bind=bind)
    already_bound = False
    if bind is None:
        try:
            already_bound = bool(store.dinfo().get("bound"))
        except Exception:
            already_bound = False
    if not already_bound:
        threading.Thread(
            target=_bind_timer, args=(session, stop), name="cloud-bind-timer", daemon=True
        ).start()
    else:
        session._bind_attempted = True
    attempts = 0
    idle_rounds = 0
    reconn_s = _RECONNECT_SLEEP
    logged = False
    need_ready = False
    global _ACTIVE_WAKE
    wake = wake_loop.WakePipe()
    with _WAKE_LOCK:
        _ACTIVE_WAKE = wake

    unbind_stop = lambda: None  # noqa: E731
    if stop is not _SHUTDOWN or threading.current_thread() is threading.main_thread():
        unbind_stop = wake_loop.bind_stop_wake(stop, wake.poke, name="helper-stop-wake")
    _WAKE_TLS.wake = wake
    try:
        try:
            send_reply(host, port, {"method": "_internal.helper_ready"}, timeout)
            log("helper_ready sent", store)
        except (OSError, socket.timeout) as exc:
            log(f"helper_ready not sent: {type(exc).__name__}", store)
        while not stop.is_set():
            if not logged and attempts >= _MAX_CONNECTIONS:
                peer_log(
                    f"{_MAX_CONNECTIONS} connect attempts without a session; idle"
                )
                stop.wait(_idle_backoff_s(idle_rounds))
                idle_rounds += 1
                attempts = 0
                continue
            if need_ready:
                try:
                    send_reply(host, port, {"method": "_internal.helper_ready"}, timeout)
                    log("helper_ready sent", store)
                    need_ready = False
                except (OSError, socket.timeout):
                    stop.wait(reconn_s)
                    if reconn_s >= 0.5:
                        reconn_s = min(30.0, reconn_s * 2.0)
                    continue
            try:
                req = recv_request(host, port, timeout, shutdown=stop)
            except (OSError, socket.timeout):
                if logged:
                    need_ready = True
                else:
                    attempts += 1
                stop.wait(reconn_s)
                if reconn_s >= 0.5:
                    reconn_s = min(30.0, reconn_s * 2.0)
                continue
            if req is None:
                if stop.is_set():
                    break
                if logged:
                    need_ready = True
                else:
                    attempts += 1
                stop.wait(reconn_s)
                if reconn_s >= 0.5:
                    reconn_s = min(30.0, reconn_s * 2.0)
                continue
            attempts = 0
            idle_rounds = 0
            reconn_s = _RECONNECT_SLEEP
            if not logged:
                log(f"connected {host}:{port}", store)
                logged = True
            resp = _reply_bytes(session, req)
            if resp is None:
                continue
            try:
                send_reply(host, port, resp, timeout)
            except (OSError, socket.timeout, ValueError) as exc:
                log(f"send_line failed: {type(exc).__name__}", store)
                stop.wait(reconn_s)
                if reconn_s >= 0.5:
                    reconn_s = min(30.0, reconn_s * 2.0)
    finally:
        unbind_stop()
        with _WAKE_LOCK:
            if _ACTIVE_WAKE is wake:
                _ACTIVE_WAKE = None
        _WAKE_TLS.wake = None
        wake.close()


_HELP_WORDS = ("-h", "--help", "help")

USAGE = """usage: helper_client.py   (takes no arguments)
  TCP helper client for the vendor miio_client on 127.0.0.1:54322
  (MIIO_CLIENT_HOST / MIIO_CLIENT_PORT). Sends _internal.helper_ready once,
  then the official recv_line loop; replies go out on a new send_line
  connection, and the hello wait is never timed out and recycled.
  Answers helper RPCs for a production DID but never cloud-binds one, and
  never logs a token, bind_key, miot_key, uid or partner_id.
  Normally started by ot/run.py as a worker inside ot_host, or by
  scripts/miio_cloud_ot.sh under compose profile cloud_ot."""


def argless(argv, prog: str, usage: str):
    """None to go on running, or the exit status for an argv we will not run.

    This worker took no arguments and read none either, so every word on the
    command line was dropped and main() ran anyway -- and what "ran anyway"
    means here is a socket: `python3 ot/helper_client.py --help` created the
    identity directory, sent _internal.helper_ready to 127.0.0.1:54322 and then
    sat in the recv loop until it was killed. On a box with the vendor
    miio_client running that is a helper session nobody asked for.

    argv is None for the callers that legitimately pass nothing -- the thread
    target in ot/run.py, and the tests. Only the `__main__` block hands over
    sys.argv, so a test runner's own flags are never read as ours.

    Repeated here rather than shared with the lan/ workers, for the reason
    lan/miio_lan.py's own argless() gives: these are entrypoints in different
    packages that a supervisor imports independently, and coupling one's
    argument check to the other's importability would make a broken env var
    read by one module's body into a usage error from the other.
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
    write_line(
        sys.stderr,
        f"{prog}: unexpected argument {args[0]!r} (this takes none)\n{usage}\n"
    )
    return 2


def main(argv: list[str] | None = None) -> int:
    status = argless(argv, "helper_client.py", USAGE)
    if status is not None:
        return status
    default = Path("/work/identity/current")
    checkout = Path(__file__).resolve().parents[1] / "identity" / "current"
    identity = _identity_root(default if default.parent.is_dir() else checkout)
    try:
        identity.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        log(f"cannot create {identity}: {exc}")
        raise SystemExit(1) from exc
    store = IdentityStore(identity)
    info = store.dinfo()
    log(
        f"identity bound={bool(info.get('bound'))} has_did={bool(info.get('did'))} "
        f"has_token={bool(info.get('has_token'))} model={_safe(info.get('model'))}",
        store,
    )
    if is_production_did(info.get("did") or ""):
        log(f"refusing production DID {production_did()}; idle (no cloud bind)", store)
    # Do not _SHUTDOWN.clear(): close() may already have run (supervisor stop
    # before the helper connected). A leftover set from a previous main() in
    # this process is the same stop and must not be forgotten. mock_ot.main
    # spells the same rule next to its own wait.
    if threading.current_thread() is threading.main_thread():
        signal.signal(signal.SIGTERM, _request_shutdown)
        signal.signal(signal.SIGINT, _request_shutdown)
    if _SHUTDOWN.is_set():
        log("stop signal arrived before startup; not connecting")
        return 0
    try:
        serve_forever(store)
    except KeyboardInterrupt:
        log("interrupted; shutting down")
        _SHUTDOWN.set()
    finally:
        # After the loop is out of its connect and recv, so the count is final:
        # peer_log is what says how many connect attempts went by without a
        # session, which is the whole answer to "did the vendor miio_client ever
        # come up", and the last window's suppressed count is the part of it a
        # reader of the log would otherwise never see. ot/run.py stops this as a
        # thread, so the path that most needs the number is the one that did not
        # finish tidily -- hence the finally and not a line after the try.
        flush_all()
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
