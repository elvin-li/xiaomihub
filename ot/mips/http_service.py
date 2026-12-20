#!/usr/bin/env python3
"""Native 64-bit Python replacement for Xiaomi `central_software_pack` `http_service` (v0.0.8).

Implements `libmipssdk.so.1` MQTT v3.1.1 + MIPS binary TLV RPC & broadcast
semantics on `/opt/miot_rootfs/tmp/mosquitto.sock` (or `127.0.0.1:8884`),
handling `local/http/{get,post,get2,post2,request}`, country URL resolution,
and access-token caching/refresh.
"""
from __future__ import annotations

import concurrent.futures
import http.client
import ipaddress
import json
import os
import select
import selectors
import signal
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.parse
import zlib
from pathlib import Path
from typing import Callable

ROOT = Path((os.environ.get("XIAOMIHUB_ROOT") or "").strip() or Path(__file__).resolve().parents[2])
for _p in (ROOT / "lib", ROOT / "ot", ROOT):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from loglimit import KeyedRateLimiter, write_line
from net import tcp_splice
import runtime
import safeio
from wire.mips import (
    MipsMessage,
    format_mips_error,
    pack_mips_message as pack_mips_message,
    unpack_mips_message,
)
from wire import mqtt as mqtt_wire

from ot.mips.bus import MipsBusClient

USAGE = """usage: mips_http_service.py   (takes no arguments)
Native MIPS http_service (v0.0.8) over /opt/miot_rootfs/tmp/mosquitto.sock."""
_CTRL_RE = runtime.CTRL_RE

SERVICE_NAME = "http"
SERVICE_VERSION = "v0.0.8"
HTTP_URL_PREFIX = "/smarthome/product/gateway/hub/api/v1"

ERR_RESOURCE = -10003
ERR_ARG = -10004

_PACKET_LIMIT_BYTES = 2 * 1024 * 1024
_BODY_LIMIT_BYTES = 2 * 1024 * 1024
_CACHE_READ_LIMIT = 16 * 1024
_MQTT_KEEPALIVE_S = 120
_MQTT_PING_S = 60.0
_TOKEN_CHECK_S = 30.0
_DEFAULT_CONNECT_TIMEOUT_S = 20.0
_DEFAULT_TOTAL_TIMEOUT_S = 60.0
_MAX_HTTP_JOBS = 32  # queued + running `local/http/*` jobs; more get an immediate error reply
_DNS_SEM = threading.BoundedSemaphore(8)

_COUNTRY_BASE_URLS = {
    "p1": "https://pv-product.smarthome.iot.mi.com",
    "pv": "https://pv-product.smarthome.iot.mi.com",
    "st": "https://st-product.smarthome.iot.mi.com",
    "at": "https://at-product.smarthome.iot.mi.com",
    "prc": "https://product.smarthome.iot.mi.com",
    "cn": "https://product.smarthome.iot.mi.com",
}
DEFAULT_BASE_URL = "https://product.smarthome.iot.mi.com"


def log(msg: str) -> None:
    clean = _CTRL_RE.sub(".", msg)
    write_line(sys.stderr, f"[mips-http] {clean}\n")


_LOG_RL_S = 30.0
_LOG_RL_MAX_KEYS = 64
_log_rl = KeyedRateLimiter(lambda msg: log(msg), max_keys=_LOG_RL_MAX_KEYS)
_log_rl_last = _log_rl._last
log_rate_limited = _log_rl


def _epoch_sec() -> int:
    return time.time_ns() // 1_000_000_000


def _epoch_ms() -> int:
    return time.time_ns() // 1_000_000


def resolve_http_base_url(country: str | None) -> str:
    key = (country or "").strip().lower()
    return _COUNTRY_BASE_URLS.get(key, DEFAULT_BASE_URL)


def _same_cloud_origin(full_url: str, base_url: str) -> bool:
    """True when `full_url` really points at the host of `base_url` (https, no userinfo,
    default port), judged with the same `urlsplit` parser the requester dials with."""
    try:
        want = urllib.parse.urlsplit(base_url)
        got = urllib.parse.urlsplit(full_url)
        if got.scheme.lower() != "https" or want.scheme.lower() != "https":
            return False
        if got.username is not None or got.password is not None or "@" in got.netloc:
            return False
        if got.port not in (None, 443):
            return False
        host = got.hostname
        return bool(host) and host == want.hostname
    except ValueError:
        return False


# --- Minimal stdlib MQTT v3.1.1 framing ---


def _mqtt_encode_len(length: int) -> bytes:
    return mqtt_wire.encode_remaining_length(length, max_len=None)


def _mqtt_decode_len(buf: bytes | bytearray, start: int = 1) -> tuple[int, int] | None:
    return mqtt_wire.decode_remaining_length(buf, start)


def _mqtt_connect_pkt(client_id: str, keepalive: int = _MQTT_KEEPALIVE_S) -> bytes:
    return mqtt_wire.build_connect(client_id, keepalive=keepalive)


def _mqtt_subscribe_pkt(pkt_id: int, topics: list[str]) -> bytes:
    return mqtt_wire.build_subscribe(pkt_id, topics, qos=0)


def _mqtt_publish_pkt(topic: str, payload: bytes) -> bytes:
    return mqtt_wire.build_publish(topic, payload, retain=False)


_SSL_CTX_LOCK = threading.Lock()
_DEFAULT_SSL_CTX: ssl.SSLContext | None = None


def _build_ssl_context(ca_path: Path | None = None) -> ssl.SSLContext:
    global _DEFAULT_SSL_CTX
    if ca_path is None:
        with _SSL_CTX_LOCK:
            if _DEFAULT_SSL_CTX is not None:
                return _DEFAULT_SSL_CTX
    candidates: list[Path] = []
    if ca_path is not None:
        candidates.append(ca_path)
    candidates.extend(
        [
            Path("/etc/ssl/certs/ca-certificates.crt"),
            Path("/opt/miot_rootfs/etc/ssl/certs/ca-certificates.crt"),
        ]
    )
    ctx: ssl.SSLContext | None = None
    for cand in candidates:
        if cand.is_file():
            try:
                ctx = ssl.create_default_context(cafile=str(cand))
                break
            except ssl.SSLError:
                pass
    if ctx is None:
        ctx = ssl.create_default_context()
    if ca_path is None:
        with _SSL_CTX_LOCK:
            if _DEFAULT_SSL_CTX is None:
                _DEFAULT_SSL_CTX = ctx
            return _DEFAULT_SSL_CTX
    return ctx


def _is_global_ip_addr(addr_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(addr_str.split("%", 1)[0])
    except ValueError:
        return False
    return bool(
        ip.is_global
        and not ip.is_private
        and not ip.is_loopback
        and not ip.is_link_local
        and not ip.is_multicast
        and not ip.is_reserved
        and not ip.is_unspecified
    )


def _reject_ssrf_url(url: str) -> str | None:
    try:
        parsed = urllib.parse.urlsplit(url)
    except ValueError:
        return "invalid url"
    host = (parsed.hostname or "").strip().lower()
    if parsed.scheme.lower() != "https" or not host:
        return "url must be 'https://'"
    try:
        port = parsed.port or 443
    except ValueError:
        return "invalid url port"
    if port != 443:
        return "only https port 443 is allowed"
    if host == "localhost" or host.endswith((".local", ".internal")):
        return "local host refused"
    try:
        ipaddress.ip_address(host.split("%", 1)[0])
    except ValueError:
        return None
    if not _is_global_ip_addr(host):
        return "non-global IP refused"
    return None


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """`HTTPSConnection` dialing a pre-validated peer IP while preserving TLS SNI."""

    def __init__(self, host: str, *, peer_ip: str, **kwargs) -> None:
        super().__init__(host, **kwargs)
        self._peer_ip = peer_ip

    def connect(self) -> None:
        raw = socket.create_connection((self._peer_ip, self.port), self.timeout)
        tcp_splice.tune_socket(raw, keepalive=False, nodelay=True)
        try:
            self.sock = self._context.wrap_socket(raw, server_hostname=self.host)
        except Exception:
            tcp_splice.close_sock(raw)
            raise


def _close_http_conn(conn: http.client.HTTPSConnection | None) -> None:
    if conn is None:
        return
    sock = getattr(conn, "sock", None)
    if sock is not None:
        tcp_splice.close_sock(sock)
    try:
        conn.close()
    except Exception:
        pass


def default_https_requester(
    ssl_ctx: ssl.SSLContext,
) -> Callable[[str, bool, list[str], bytes | None, float, float], tuple[int, bytes]]:
    """Return `(status_code, body_bytes)` for an `https://` request using stdlib `http.client`."""
    _pool_max = 4
    _pool_ttl_s = 30.0
    _pool_lock = threading.Lock()
    _pool: dict[tuple[str, int], list[tuple[http.client.HTTPSConnection, float]]] = {}

    def _evict_expired_locked(now: float) -> list[http.client.HTTPSConnection]:
        to_close: list[http.client.HTTPSConnection] = []
        for key in list(_pool):
            fresh: list[tuple[http.client.HTTPSConnection, float]] = []
            for conn, ts in _pool[key]:
                if now - ts < _pool_ttl_s and conn.sock is not None:
                    fresh.append((conn, ts))
                else:
                    to_close.append(conn)
            if fresh:
                _pool[key] = fresh
            else:
                _pool.pop(key, None)
        return to_close

    def _is_conn_alive(conn: http.client.HTTPSConnection) -> bool:
        sock = getattr(conn, "sock", None)
        if sock is None:
            return False
        if not tcp_splice.usable_fileno(sock):
            return True
        pending_fn = getattr(sock, "pending", None)
        if callable(pending_fn):
            try:
                if pending_fn() > 0:
                    return True
            except OSError:
                return False
        try:
            rdy, _, _ = select.select([sock], [], [], 0.0)
            return not rdy
        except (OSError, ValueError):
            return False

    def _checkout(host: str, port: int) -> http.client.HTTPSConnection | None:
        now = time.monotonic()
        with _pool_lock:
            to_close = _evict_expired_locked(now)
            bucket = _pool.get((host, port))
            conn: http.client.HTTPSConnection | None = None
            while bucket:
                cand, _ = bucket.pop()
                if not bucket:
                    _pool.pop((host, port), None)
                if _is_conn_alive(cand):
                    conn = cand
                    break
                to_close.append(cand)
        for stale in to_close:
            _close_http_conn(stale)
        return conn

    def _checkin(host: str, port: int, conn: http.client.HTTPSConnection) -> None:
        now = time.monotonic()
        evicted: http.client.HTTPSConnection | None = None
        with _pool_lock:
            total = sum(len(v) for v in _pool.values())
            if total >= _pool_max:
                oldest_key: tuple[str, int] | None = None
                oldest_idx = -1
                oldest_ts = float("inf")
                for k, v in _pool.items():
                    for idx, (_c, ts) in enumerate(v):
                        if ts < oldest_ts:
                            oldest_ts = ts
                            oldest_key = k
                            oldest_idx = idx
                if oldest_key is not None and oldest_idx >= 0:
                    evicted, _ = _pool[oldest_key].pop(oldest_idx)
                    if not _pool[oldest_key]:
                        _pool.pop(oldest_key, None)
            _pool.setdefault((host, port), []).append((conn, now))
        if evicted is not None:
            _close_http_conn(evicted)

    def _sweep_pool() -> None:
        now = time.monotonic()
        with _pool_lock:
            to_close = _evict_expired_locked(now)
        for stale in to_close:
            _close_http_conn(stale)

    def _close_pool() -> None:
        to_close: list[http.client.HTTPSConnection] = []
        with _pool_lock:
            for bucket in _pool.values():
                for conn, _ in bucket:
                    to_close.append(conn)
            _pool.clear()
        for conn in to_close:
            _close_http_conn(conn)

    def _do_req(
        url: str,
        is_post: bool,
        headers: list[str],
        body: bytes | None,
        connect_timeout: float,
        total_timeout: float,
    ) -> tuple[int, bytes]:
        parsed = urllib.parse.urlsplit(url)
        if parsed.scheme.lower() != "https" or not parsed.hostname:
            raise ValueError("invalid https url")
        port = parsed.port or 443
        host = parsed.hostname

        def _resolve_peer_ips(deadline: float) -> list[str]:
            try:
                ipaddress.ip_address(host.split("%", 1)[0])
            except ValueError:
                pass
            else:
                if not _is_global_ip_addr(host):
                    raise ValueError("non-global target address refused")
                return [host]

            rem = deadline - time.monotonic()
            if rem <= 0:
                raise TimeoutError("http total timeout")
            if not _DNS_SEM.acquire(blocking=False):
                raise TimeoutError("dns resolver busy")

            done = threading.Event()
            box: list[object] = [None, None]  # [infos, exc]

            def _lookup() -> None:
                try:
                    box[0] = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
                except OSError as exc:
                    box[1] = exc
                finally:
                    _DNS_SEM.release()
                    done.set()

            threading.Thread(target=_lookup, name="xh-http-dns", daemon=True).start()
            if not done.wait(timeout=rem):
                raise TimeoutError("dns resolution timeout")
            if deadline - time.monotonic() <= 0:
                raise TimeoutError("http total timeout")
            if box[1] is not None:
                raise ValueError(f"dns resolution failed: {box[1]}") from box[1]  # type: ignore[misc]
            infos = box[0]
            if not isinstance(infos, list) or not infos or any(not _is_global_ip_addr(info[4][0]) for info in infos):
                raise ValueError("non-global target address refused")
            return list(dict.fromkeys(info[4][0] for info in infos))

        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"
        hdr_map: dict[str, str] = {}
        has_conn_hdr = False
        has_ae_hdr = False
        has_range_hdr = False
        for h in headers:
            if ":" in h:
                k, v = h.split(":", 1)
                ks = k.strip()
                if ks:
                    hdr_map[ks] = v.strip()
                    kl = ks.lower()
                    if kl == "connection":
                        has_conn_hdr = True
                    elif kl == "accept-encoding":
                        has_ae_hdr = True
                    elif kl == "range":
                        has_range_hdr = True
        if not has_conn_hdr:
            hdr_map["Connection"] = "keep-alive"
        want_gzip = not has_ae_hdr and not has_range_hdr
        if want_gzip:
            hdr_map["Accept-Encoding"] = "gzip, identity"

        deadline = time.monotonic() + total_timeout
        method = "POST" if is_post else "GET"

        def _exec(conn: http.client.HTTPSConnection) -> tuple[int, bytes, bool]:
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise TimeoutError("http total timeout")
            conn.timeout = rem
            if conn.sock is not None:
                conn.sock.settimeout(rem)
            conn.request(method, path, body=body if is_post else None, headers=hdr_map)
            resp = conn.getresponse()
            chunks: list[bytes] = []
            total = 0
            while True:
                rem_read = deadline - time.monotonic()
                if rem_read <= 0:
                    raise TimeoutError("http total timeout")
                if conn.sock is not None:
                    conn.sock.settimeout(rem_read)
                chunk = resp.read(32768)
                if not chunk:
                    break
                total += len(chunk)
                if total > _BODY_LIMIT_BYTES:
                    raise OverflowError("http response too large")
                chunks.append(chunk)
            raw_body = b"".join(chunks)
            cenc = (resp.getheader("Content-Encoding") or "").strip().lower()
            if cenc == "gzip" and raw_body:
                parts: list[bytes] = []
                dec_total = 0
                rem_gz = raw_body
                while rem_gz:
                    dec = zlib.decompressobj(16 + zlib.MAX_WBITS)
                    piece = dec.decompress(rem_gz, _BODY_LIMIT_BYTES - dec_total + 1)
                    dec_total += len(piece)
                    if dec_total > _BODY_LIMIT_BYTES:
                        raise OverflowError("http response too large")
                    if piece:
                        parts.append(piece)
                    tail = dec.flush(_BODY_LIMIT_BYTES - dec_total + 1)
                    dec_total += len(tail)
                    if dec_total > _BODY_LIMIT_BYTES:
                        raise OverflowError("http response too large")
                    if tail:
                        parts.append(tail)
                    rem_gz = dec.unused_data if dec.eof else b""
                raw_body = b"".join(parts)
            reusable = (not resp.will_close) and (conn.sock is not None)
            return int(resp.status), raw_body, reusable

        def _dial_and_exec(peer_ips: list[str]) -> tuple[http.client.HTTPSConnection, int, bytes, bool]:
            last_exc: OSError | None = None
            for peer_ip in peer_ips:
                rem = deadline - time.monotonic()
                if rem <= 0:
                    raise TimeoutError("http total timeout")
                cand = _PinnedHTTPSConnection(
                    host,
                    port=port,
                    timeout=min(connect_timeout, rem),
                    context=ssl_ctx,
                    peer_ip=peer_ip,
                )
                try:
                    if getattr(cand, "sock", None) is None and callable(getattr(cand, "connect", None)):
                        cand.connect()
                except OSError as exc:
                    _close_http_conn(cand)
                    last_exc = exc
                    continue
                try:
                    status, data, reusable = _exec(cand)
                    return cand, status, data, reusable
                except Exception:
                    _close_http_conn(cand)
                    raise
            if last_exc is not None:
                raise last_exc
            raise TimeoutError("http total timeout")

        conn = _checkout(host, port)
        if conn is not None:
            try:
                status, data, reusable = _exec(conn)
            except (
                http.client.RemoteDisconnected,
                http.client.BadStatusLine,
                BrokenPipeError,
                ConnectionResetError,
                OSError,
            ):
                _close_http_conn(conn)
                if is_post:
                    raise
                conn, status, data, reusable = _dial_and_exec(_resolve_peer_ips(deadline))
            except Exception:
                _close_http_conn(conn)
                raise
        else:
            conn, status, data, reusable = _dial_and_exec(_resolve_peer_ips(deadline))
        if reusable:
            _checkin(host, port, conn)
        else:
            _close_http_conn(conn)
        return status, data

    _do_req.sweep = _sweep_pool  # type: ignore[attr-defined]
    _do_req.close = _close_pool  # type: ignore[attr-defined]
    return _do_req


class MipsHttpService:
    """Native event-driven MIPS `http_service` (`v0.0.8`) client/server."""

    def __init__(
        self,
        *,
        unix_sock: Path | None = None,
        tcp_endpoint: tuple[str, int] | None = ("127.0.0.1", 8884),
        rootfs: Path | None = None,
        data_dir: Path | None = None,
        ca_path: Path | None = None,
        https_requester: Callable[
            [str, bool, list[str], bytes | None, float, float], tuple[int, bytes]
        ]
        | None = None,
        prop_svc: object | None = None,
    ) -> None:
        self.rootfs = rootfs if rootfs is not None else Path(
            (os.environ.get("XH_MIOT_ROOTFS") or "").strip() or "/opt/miot_rootfs"
        )
        self.data_dir = data_dir if data_dir is not None else safeio.data_dir(ROOT)
        self.unix_sock = unix_sock if unix_sock is not None else (self.rootfs / "tmp" / "mosquitto.sock")
        self.tcp_endpoint = tcp_endpoint
        if https_requester is not None:
            self._ssl_ctx = None
            self._requester = https_requester
        else:
            self._ssl_ctx = _build_ssl_context(ca_path)
            self._requester = default_https_requester(self._ssl_ctx)

        self._lock = threading.Lock()
        self._bus: MipsBusClient | None = None
        self._init_thread: threading.Thread | None = None
        self._next_id = int.from_bytes(os.urandom(4), "little") & 0x7FFFFFFF
        self._rpc_id = int.from_bytes(os.urandom(4), "little") & 0x7FFFFFFF
        self._pending_calls: dict[int, tuple[threading.Event, list[bytes | None]]] = {}

        self._country = ""
        self._http_base_url = DEFAULT_BASE_URL
        self._http_url = DEFAULT_BASE_URL + HTTP_URL_PREFIX
        self._access_token = ""
        self._expire_time = 0
        self._refresh_at = 0
        self._resource_synced = False
        self._service_ready_announced = False
        self._token_refresh_lock = threading.Lock()
        self._token_ready_evt = threading.Event()
        self._refresh_evt: threading.Event | None = None
        self._http_jobs = 0
        self._executor = concurrent.futures.ThreadPoolExecutor(
            max_workers=4, thread_name_prefix="xh-mips-http"
        )

        self._prop_svc = prop_svc
        self._load_cached_token()

    @property
    def _token_cache_path(self) -> Path:
        return self.data_dir / "local" / "miio_prop" / ".xh_http_token.json"

    def _alloc_msg_id(self) -> int:
        with self._lock:
            self._next_id = (self._next_id + 1) & 0xFFFFFFFF
            if self._next_id == 0:
                self._next_id = 1
            return self._next_id

    def _alloc_rpc_id(self) -> int:
        with self._lock:
            self._rpc_id = (self._rpc_id + 1) & 0x7FFFFFFF
            if self._rpc_id == 0:
                self._rpc_id = 1
            return self._rpc_id

    def _set_country(self, country: str) -> None:
        base = resolve_http_base_url(country)
        with self._lock:
            self._country = country
            self._http_base_url = base
            self._http_url = base + HTTP_URL_PREFIX

    def _load_cached_token(self) -> None:
        now = _epoch_sec()
        raw = safeio.read_bytes_capped(self._token_cache_path, _CACHE_READ_LIMIT) or b""
        if raw:
            try:
                obj = json.loads(raw.decode("utf-8"))
                if isinstance(obj, dict):
                    tok = obj.get("accessToken")
                    exp = int(obj.get("expireTime") or 0)
                    ref = int(obj.get("tokenRefresh") or 0)
                    ctry = obj.get("country")
                    if isinstance(ctry, str) and ctry.strip():
                        self._set_country(ctry.strip())
                    if isinstance(tok, str) and tok and exp > now + 30:
                        self._access_token = tok
                        self._expire_time = exp
                        self._refresh_at = ref if ref > now else (now + max(60, ((exp - now) * 3) // 4))
                        self._resource_synced = True
                        self._token_ready_evt.set()
                        return
            except Exception:
                pass

        # Fallback: read persisted persist.http.* from property service if present
        if self._prop_svc is not None:
            get_fn = getattr(self._prop_svc, "get_prop", None)
            if callable(get_fn):
                tok = str(get_fn("persist.http.access_token") or "").strip()
                exp_s = str(get_fn("persist.http.expire_time") or "").strip()
                exp = int(exp_s) if exp_s.isdigit() else 0
                if tok and exp > now + 30:
                    self._save_token(tok, exp)
                return
        mget = self.rootfs / "usr" / "bin" / "mgetprop"
        if mget.is_file() and os.geteuid() == 0:
            try:
                r_tok = subprocess.run(
                    ["chroot", str(self.rootfs), "/usr/bin/mgetprop", "persist.http.access_token"],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                    timeout=2.0,
                    check=False,
                )
                r_exp = subprocess.run(
                    ["chroot", str(self.rootfs), "/usr/bin/mgetprop", "persist.http.expire_time"],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                    timeout=2.0,
                    check=False,
                )
                tok = r_tok.stdout.decode("utf-8", "replace").strip()
                exp_s = r_exp.stdout.decode("utf-8", "replace").strip()
                exp = int(exp_s) if exp_s.isdigit() else 0
                if tok and exp > now + 30:
                    self._save_token(tok, exp)
            except Exception:
                pass

    def _save_token(self, token: str, expire_time: int) -> None:
        now = _epoch_sec()
        refresh_at = now + max(60, ((expire_time - now) * 3) // 4)
        with self._lock:
            self._access_token = token
            self._expire_time = expire_time
            self._refresh_at = refresh_at
            was_synced = self._resource_synced
            self._resource_synced = True
            country = self._country
        self._token_ready_evt.set()
        try:
            payload = json.dumps(
                {
                    "accessToken": token,
                    "expireTime": expire_time,
                    "tokenRefresh": refresh_at,
                    "country": country,
                },
                separators=(",", ":"),
            ).encode("utf-8")
            safeio.atomic_write_bytes(self._token_cache_path, payload, mode=0o600, sync=False)
        except OSError:
            pass
        if not was_synced:
            self._publish_status_change(True)
        self._announce_ready_if_needed()

    def _clear_token(self) -> None:
        with self._lock:
            self._access_token = ""
            self._expire_time = 0
            self._refresh_at = 0
            was_synced = self._resource_synced
            self._resource_synced = False
        self._token_ready_evt.clear()
        try:
            self._token_cache_path.unlink(missing_ok=True)
        except OSError:
            pass
        if was_synced:
            self._publish_status_change(False)

    @property
    def _sock(self) -> socket.socket | None:
        bus = self._bus
        return bus._sock if bus is not None else None

    @property
    def _wake_w(self) -> socket.socket | None:
        bus = self._bus
        wake = bus._wake if bus is not None else None
        return wake.w if wake is not None else None

    def _publish_mips(
        self,
        topic: str,
        payload: bytes | str,
        *,
        msg_id: int | None = None,
        reply_topic: str | None = None,
    ) -> bool:
        bus = self._bus
        if bus is None:
            return False
        mid = self._alloc_msg_id() if msg_id is None else msg_id
        return bus.publish_mips(topic, payload, msg_id=mid, reply_topic=reply_topic, version="local")

    def _publish_status_change(self, synced: bool) -> None:
        body = f'{{"resourceSynced":{"true" if synced else "false"}}}'
        self._publish_mips(f"local/{SERVICE_NAME}/serviceStatusChange", body)

    def _announce_ready_if_needed(self) -> None:
        bus = self._bus
        if bus is None or not bus.is_connected():
            return
        with self._lock:
            if self._service_ready_announced:
                return
            self._service_ready_announced = True
            synced = self._resource_synced
        self._publish_mips(f"local/{SERVICE_NAME}/serviceReady", "{}")
        self._publish_status_change(synced)
        log(f"http service ready ({SERVICE_VERSION})")

    def call_mips_api(self, topic: str, payload: str | bytes, timeout_s: float = 5.0) -> dict | None:
        mid = self._alloc_msg_id()
        done = threading.Event()
        box: list[bytes | None] = [None]
        with self._lock:
            self._pending_calls[mid] = (done, box)
        try:
            ok = self._publish_mips(
                topic,
                payload,
                msg_id=mid,
                reply_topic=f"local/{SERVICE_NAME}/rpcReply",
            )
            if not ok or not done.wait(timeout_s):
                return None
            raw = box[0]
            if not raw:
                return None
            obj = json.loads(raw.decode("utf-8", "replace"))
            if isinstance(obj, dict) and "error" not in obj:
                return obj
            return None
        except Exception:
            return None
        finally:
            with self._lock:
                self._pending_calls.pop(mid, None)

    def refresh_access_token(self, force: bool = False) -> bool:
        if not self._token_refresh_lock.acquire(blocking=False):
            # Another thread is already refreshing; wait for that in-flight refresh
            with self._lock:
                wait_evt = self._refresh_evt
            if wait_evt is not None:
                wait_evt.wait(4.5)
            with self._lock:
                return bool(self._access_token and self._expire_time > _epoch_sec())
        my_evt = threading.Event()
        with self._lock:
            self._refresh_evt = my_evt
        try:
            now = _epoch_sec()
            with self._lock:
                if not force and self._access_token and self._expire_time > now + 60 and now < self._refresh_at:
                    return True
            if safeio.is_offline_env():
                return False
            req_body = json.dumps(
                {"id": self._alloc_rpc_id(), "method": "_sync.get_access_token", "params": {}},
                separators=(",", ":"),
            )
            resp = self.call_mips_api("local/ot/rpcReq", req_body, timeout_s=5.0)
            if not isinstance(resp, dict):
                return False
            res = resp.get("result")
            if not isinstance(res, dict):
                return False
            tok = res.get("accessToken")
            exp_val = res.get("expireTime")
            exp = int(exp_val) if isinstance(exp_val, (int, float)) else 0
            if not isinstance(tok, str) or not tok or exp <= now:
                return False
            self._save_token(tok, exp)
            log(f"updated access token (expires in {exp - now}s)")
            return True
        finally:
            my_evt.set()
            with self._lock:
                if self._refresh_evt is my_evt:
                    self._refresh_evt = None
            self._token_refresh_lock.release()

    def query_country_async(self) -> None:
        if safeio.is_offline_env():
            return
        body = json.dumps(
            {"id": self._alloc_rpc_id(), "method": "local.query_country", "params": {}},
            separators=(",", ":"),
        )
        self._publish_mips("local/ot/rpcReq", body)

    def _reply(self, req_msg: MipsMessage, payload: bytes | str) -> None:
        if not req_msg.reply_topic:
            return
        self._publish_mips(req_msg.reply_topic, payload, msg_id=req_msg.msg_id)

    def _reply_error(self, req_msg: MipsMessage, code: int, message: str) -> None:
        self._reply(req_msg, format_mips_error(code, message))

    @staticmethod
    def _extract_timeouts(req_obj: dict) -> tuple[float, float]:
        total_t = _DEFAULT_TOTAL_TIMEOUT_S
        conn_t = _DEFAULT_CONNECT_TIMEOUT_S
        raw_t = req_obj.get("timeout")
        if isinstance(raw_t, (int, float)) and not isinstance(raw_t, bool):
            iv = int(raw_t)
            if 2 <= iv < 120:
                total_t = float(iv)
        raw_ct = req_obj.get("connect_timeout")
        if isinstance(raw_ct, (int, float)) and not isinstance(raw_ct, bool):
            ic = int(raw_ct)
            if 2 <= ic < 60:
                conn_t = float(ic)
        return conn_t, total_t

    def _handle_http_rpc(
        self,
        req_msg: MipsMessage,
        *,
        is_generic: bool,
        is_post: bool,
        api_ver: int,
    ) -> None:
        if safeio.is_offline_env():
            self._reply_error(req_msg, ERR_RESOURCE, "offline mode enabled")
            return
        try:
            req_obj = json.loads(req_msg.payload.decode("utf-8")) if req_msg.payload else None
        except Exception:
            req_obj = None
        if not isinstance(req_obj, dict):
            self._reply_error(req_msg, ERR_ARG, "error arg: invalid json")
            return

        rel_url = req_obj.get("url")
        if not isinstance(rel_url, str) or not rel_url:
            self._reply_error(req_msg, ERR_ARG, "error arg: missing url")
            return

        conn_t, total_t = self._extract_timeouts(req_obj)

        if is_generic:
            ssrf_err = _reject_ssrf_url(rel_url)
            if ssrf_err:
                self._reply_error(req_msg, ERR_ARG, ssrf_err)
                return
            full_url = rel_url
            headers: list[str] = []
            raw_hdrs = req_obj.get("headers")
            if raw_hdrs is not None:
                if not isinstance(raw_hdrs, list) or not all(isinstance(x, str) for x in raw_hdrs):
                    self._reply_error(req_msg, ERR_ARG, "error arg: invalid headers")
                    return
                headers = list(raw_hdrs)
            post_flag = req_obj.get("is_post")
            generic_post = bool(post_flag) if isinstance(post_flag, bool) else False
            body_bytes: bytes | None = None
            if generic_post:
                raw_body = req_obj.get("body")
                if not isinstance(raw_body, str):
                    self._reply_error(req_msg, ERR_ARG, "error arg: body must be string")
                    return
                body_bytes = raw_body.encode("utf-8")
            try:
                status, resp_body = self._requester(
                    full_url, generic_post, headers, body_bytes, conn_t, total_t
                )
            except Exception as exc:
                self._reply_error(req_msg, ERR_RESOURCE, f"curl result code error: {type(exc).__name__}")
                return
            out = json.dumps(
                {"code": status, "body": resp_body.decode("utf-8", "replace")},
                separators=(",", ":"),
                ensure_ascii=False,
            ).encode("utf-8")
            if len(out) > _PACKET_LIMIT_BYTES:
                self._reply_error(req_msg, ERR_RESOURCE, "http response too large")
                return
            self._reply(req_msg, out)
            return

        # Authenticated Xiaomi SmartHome Hub API v1 / v2 (`get`, `post`, `get2`, `post2`)
        now = _epoch_sec()
        with self._lock:
            token = self._access_token if self._expire_time > now else ""
            base_url = self._http_base_url if api_ver == 2 else self._http_url
        if not token:
            self.refresh_access_token(force=True)
            now = _epoch_sec()
            with self._lock:
                token = self._access_token if self._expire_time > now else ""
                base_url = self._http_base_url if api_ver == 2 else self._http_url
        if not token:
            self._reply_error(req_msg, ERR_RESOURCE, "token invalid")
            return

        body_bytes = None
        if is_post:
            body_obj = req_obj.get("body")
            if not isinstance(body_obj, dict):
                self._reply_error(req_msg, ERR_ARG, "error arg: body must be object")
                return
            body_bytes = json.dumps(body_obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")

        full_url = f"{base_url}{rel_url}"
        if not _same_cloud_origin(full_url, base_url):
            # `url` must not move the request (and its accessToken) to another host.
            log_rate_limited("url-host", "refusing authenticated request: url leaves the cloud host")
            self._reply_error(req_msg, ERR_RESOURCE, "curl result code error: ValueError")
            return
        headers = [
            "Content-Type: application/json",
            f"accessToken: {token}",
            f"timestamp: {_epoch_ms()}",
        ]
        try:
            status, resp_body = self._requester(
                full_url, is_post, headers, body_bytes, conn_t, total_t
            )
        except Exception as exc:
            self._reply_error(req_msg, ERR_RESOURCE, f"curl result code error: {type(exc).__name__}")
            return

        if status != 200:
            self._reply_error(req_msg, ERR_RESOURCE, f"http response code error: {status}")
            return
        if not resp_body:
            self._reply_error(req_msg, ERR_RESOURCE, "empty http response")
            return

        text = resp_body.decode("utf-8", "replace")
        if len(text) <= 128 and "code" in text and "20002" in text:
            log("cloud response 20002 (token invalid); scheduling token refresh")
            self._executor.submit(self.refresh_access_token, True)
        self._reply(req_msg, resp_body)

    _HTTP_ROUTES: dict[str, tuple[bool, bool, int]] = {
        "local/http/get": (False, False, 1),
        "local/http/post": (False, True, 1),
        "local/http/get2": (False, False, 2),
        "local/http/post2": (False, True, 2),
        "local/http/request": (True, False, 1),
    }

    def _dispatch_publish(self, topic: str, raw_payload: bytes) -> None:
        msg = unpack_mips_message(raw_payload)
        if msg is not None:
            self._handle_mips_msg(topic, msg)

    def _handle_mips_msg(self, topic: str, msg: MipsMessage) -> None:
        route = self._HTTP_ROUTES.get(topic)
        if route is not None:
            is_generic, is_post, api_ver = route
            self._submit_http(msg, is_generic=is_generic, is_post=is_post, api_ver=api_ver)
            return

        if topic == f"local/{SERVICE_NAME}/rpcReply":
            with self._lock:
                waiter = self._pending_calls.get(msg.msg_id)
            if waiter is not None:
                waiter[1][0] = msg.payload
                waiter[0].set()
            return

        if topic == f"local/{SERVICE_NAME}/getServiceStatus":
            with self._lock:
                synced = self._resource_synced
            body = f'{{"version":"{SERVICE_VERSION}","resourceSynced":{"true" if synced else "false"}}}'
            self._reply(msg, body)
            return

        if topic == f"local/{SERVICE_NAME}/getServiceReady":
            self._reply(msg, '{"result":true}')
            return

        if topic == "local/ot/rpcDown/local.country":
            try:
                obj = json.loads(msg.payload.decode("utf-8", "replace"))
                params = obj.get("params") if isinstance(obj, dict) else None
                if isinstance(params, str) and params.strip():
                    self._set_country(params.strip())
                    log(f"updated country -> {params.strip()} ({self._http_base_url})")
            except Exception:
                pass
            return

        if topic == "local/baseGw/restore":
            self._clear_token()

    def _submit_http(self, msg: MipsMessage, **kw: bool | int) -> None:
        """Queue one `local/http/*` job; past `_MAX_HTTP_JOBS` answer at once like a timeout."""
        with self._lock:
            busy = self._http_jobs >= _MAX_HTTP_JOBS
            if not busy:
                self._http_jobs += 1
        if busy:
            log_rate_limited("http-busy", f"http job queue full ({_MAX_HTTP_JOBS}); replying with an error")
            self._reply_error(msg, ERR_RESOURCE, "curl result code error: TimeoutError")
            return

        def _done(_fut: concurrent.futures.Future) -> None:
            with self._lock:
                self._http_jobs -= 1

        try:
            fut = self._executor.submit(self._handle_http_rpc, msg, **kw)
        except RuntimeError:  # executor already shut down
            with self._lock:
                self._http_jobs -= 1
            return
        fut.add_done_callback(_done)

    def _bootstrap_after_connect(
        self,
        stop: threading.Event,
        conn_stop: threading.Event | None = None,
    ) -> None:
        self.query_country_async()
        now = _epoch_sec()
        with self._lock:
            has_tok = bool(self._access_token and self._expire_time > now + 30)
        if not has_tok:
            # Try immediate token fetch from ot_service (if bound & online)
            wait_evt = conn_stop if conn_stop is not None else stop
            for _ in range(6):
                if stop.is_set() or (conn_stop is not None and conn_stop.is_set()):
                    return
                if self.refresh_access_token(force=True):
                    break
                if wait_evt.wait(0.5) or stop.is_set():
                    return
        # Always mark http service ready so `local/http/request` (e.g. CDN acl.json)
        # works immediately and `local/http/get` lazily refreshes token on demand.
        self._announce_ready_if_needed()

    def close(self) -> None:
        bus = self._bus
        if bus is not None:
            bus.close()
        close_fn = getattr(self._requester, "close", None)
        if callable(close_fn):
            close_fn()

    def attach(self, bus: MipsBusClient, stop: threading.Event) -> None:
        """Attach HTTP RPC handlers, bootstrapper, and periodic token checks onto `bus`."""
        self._bus = bus
        topics = [
            f"local/{SERVICE_NAME}/rpcReply",
            f"local/{SERVICE_NAME}/getServiceStatus",
            f"local/{SERVICE_NAME}/getServiceReady",
            *self._HTTP_ROUTES,
            "local/ot/rpcDown/local.country",
            "local/baseGw/restore",
        ]
        for top in topics:
            bus.register_topic(top, self._handle_mips_msg)

        def _on_connect(conn_stop: threading.Event) -> None:
            with self._lock:
                self._service_ready_announced = False
            t_init = threading.Thread(
                target=self._bootstrap_after_connect,
                args=(stop, conn_stop),
                name="xh-mips-http-init",
                daemon=True,
            )
            t_init.start()
            self._init_thread = t_init

        def _on_disconnect() -> None:
            with self._lock:
                for wait_evt, _box in self._pending_calls.values():
                    wait_evt.set()
            t_init = self._init_thread
            if t_init is not None:
                t_init.join(timeout=2.0)
                self._init_thread = None

        def _on_ping() -> None:
            sweep_fn = getattr(self._requester, "sweep", None)
            if callable(sweep_fn):
                sweep_fn()

        def _token_wait_s() -> float:
            now_ep = _epoch_sec()
            with self._lock:
                if not self._access_token or now_ep >= self._refresh_at or now_ep >= self._expire_time - 120:
                    return _TOKEN_CHECK_S
                next_ref_ep = min(self._refresh_at, self._expire_time - 120)
                return max(_TOKEN_CHECK_S, min(600.0, float(next_ref_ep - now_ep)))

        def _check_token(_now: float) -> None:
            now_ep = _epoch_sec()
            with self._lock:
                token_stale = bool(
                    not self._access_token
                    or now_ep >= self._refresh_at
                    or now_ep >= self._expire_time - 120
                )
            if token_stale:
                try:
                    self._executor.submit(self.refresh_access_token, False)
                except RuntimeError:
                    pass

        bus.register_on_connect(_on_connect)
        bus.register_on_disconnect(_on_disconnect)
        bus.register_on_ping(_on_ping)
        bus.register_periodic(_token_wait_s, _check_token)

    def _serve_close_woken(self, stop: threading.Event | None = None) -> int:
        return self.serve_forever(stop, wake_via_close=True)

    def serve_forever(self, stop: threading.Event | None = None, *, wake_via_close: bool = False) -> int:
        evt = stop if stop is not None else threading.Event()
        bus = MipsBusClient(
            client_id=SERVICE_NAME,
            unix_sock=self.unix_sock,
            tcp_endpoint=self.tcp_endpoint,
            keepalive_s=_MQTT_KEEPALIVE_S,
            ping_interval_fn=lambda: _MQTT_PING_S,
            decode_len_fn=lambda b, s=1: _mqtt_decode_len(b, s),
            selector_factory=lambda: selectors.DefaultSelector(),
            packet_limit=_PACKET_LIMIT_BYTES,
            log_fn=log,
        )
        self.attach(bus, evt)
        try:
            return bus.serve_forever(evt, wake_via_close=wake_via_close)
        finally:
            evt.set()
            close_fn = getattr(self._requester, "close", None)
            if callable(close_fn):
                close_fn()
            self._executor.shutdown(wait=False, cancel_futures=True)


def main(argv: list[str] | None = None) -> int:
    rc = runtime.argless(argv, "mips_http_service.py", USAGE)
    if rc is not None:
        return rc
    svc = MipsHttpService()
    stop_evt = threading.Event()

    def _on_signal(_signum: int, _frame) -> None:
        stop_evt.set()
        svc.close()

    if threading.current_thread() is threading.main_thread():
        signal.signal(signal.SIGTERM, _on_signal)
        signal.signal(signal.SIGINT, _on_signal)
    try:
        return svc.serve_forever(stop_evt)
    finally:
        stop_evt.set()
        svc.close()


if __name__ == "__main__":
    raise SystemExit(main())
