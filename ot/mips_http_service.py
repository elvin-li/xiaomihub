#!/usr/bin/env python3
"""Native 64-bit Python replacement for Xiaomi `central_software_pack` `http_service` (v0.0.8).

Implements 100% wire-compatible `libmipssdk.so.1` MQTT v3.1.1 + MIPS binary TLV
RPC & broadcast semantics on `/opt/miot_rootfs/tmp/mosquitto.sock` (or TCP
`127.0.0.1:8884`), eliminating ~18.8 MiB of idle `qemu-arm` + 32-bit `libcurl`
JIT memory while keeping zero-process overhead inside the unified supervisor:

  - `service_server("http", "v0.0.8")`:
      * `local/http/getServiceStatus` -> `{"version":"v0.0.8","resourceSynced":true}`
      * `local/http/getServiceReady`  -> `{"result":true}`
      * broadcasts `local/http/serviceReady` (`{}`) & `local/http/serviceStatusChange`
  - Country & Cloud URL resolution:
      * queries `local/ot/rpcReq` (`local.query_country`) and listens on
        `local/ot/rpcDown/local.country` (`prc`/`cn` -> `product.smarthome.iot.mi.com`,
        `p1`/`pv` -> `pv-product...`, `st` -> `st-product...`, `at` -> `at-product...`).
  - Access Token lifecycle:
      * caches token (`0600`) in `<data>/local/miio_prop/.xh_http_token.json`,
        refreshes via `local/ot/rpcReq` (`_sync.get_access_token`) at 75% TTL or
        immediately when Xiaomi Cloud responds with code `20002`, and clears on
        `local/baseGw/restore`.
  - All 5 official HTTP RPC endpoints:
      * `local/http/get`, `local/http/post` (`/smarthome/product/gateway/hub/api/v1` + url)
      * `local/http/get2`, `local/http/post2` (base_url + url)
      * `local/http/request` (generic `https://` GET/POST returning `{"code":...,"body":...}`)
"""
from __future__ import annotations

import concurrent.futures
import http.client
import ipaddress
import json
import os
import re
import selectors
import socket
import ssl
import subprocess
import sys
import threading
import time
import zlib
import urllib.parse
from pathlib import Path
from typing import Callable

ROOT = Path((os.environ.get("XIAOMIHUB_ROOT") or "").strip() or Path(__file__).resolve().parents[1])
for _p in (ROOT / "lib", ROOT / "ot", ROOT):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from loglimit import KeyedRateLimiter, write_line  # noqa: E402
from net import tcp_splice, wake_loop  # noqa: E402
import safeio  # noqa: E402
from wire.mips import (  # noqa: E402
    MipsMessage,
    format_mips_error,
    pack_mips_message,
    unpack_mips_message,
)
from wire import mqtt as mqtt_wire  # noqa: E402

USAGE = """usage: mips_http_service.py   (takes no arguments)
Native MIPS http_service (v0.0.8) over /opt/miot_rootfs/tmp/mosquitto.sock."""
_HELP_WORDS = ("-h", "--help", "help")
_TRUE_FLAGS = frozenset({"1", "true", "yes", "on"})
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")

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


def _read_bytes_nofollow(path: Path, limit: int = _CACHE_READ_LIMIT) -> bytes:
    return safeio.read_bytes_capped(path, limit) or b""


def _atomic_write_bytes(path: Path, data: bytes, mode: int = 0o600) -> None:
    safeio.atomic_write_bytes(path, data, mode=mode, sync=False)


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

    def _checkout(host: str, port: int) -> http.client.HTTPSConnection | None:
        now = time.monotonic()
        with _pool_lock:
            to_close = _evict_expired_locked(now)
            bucket = _pool.get((host, port))
            conn: http.client.HTTPSConnection | None = None
            if bucket:
                conn, _ = bucket.pop()
                if not bucket:
                    _pool.pop((host, port), None)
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

        def _resolve_peer_ip() -> str:
            try:
                infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
            except OSError as exc:
                raise ValueError(f"dns resolution failed: {exc}") from exc
            if not infos or any(not _is_global_ip_addr(info[4][0]) for info in infos):
                raise ValueError("non-global target address refused")
            return infos[0][4][0]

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
            rem = max(0.5, deadline - time.monotonic())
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
                    conn.sock.settimeout(max(0.1, rem_read))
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
                dec = zlib.decompressobj(16 + zlib.MAX_WBITS)
                out = dec.decompress(raw_body, _BODY_LIMIT_BYTES + 1)
                if len(out) > _BODY_LIMIT_BYTES:
                    raise OverflowError("http response too large")
                tail = dec.flush(_BODY_LIMIT_BYTES - len(out) + 1)
                if len(out) + len(tail) > _BODY_LIMIT_BYTES:
                    raise OverflowError("http response too large")
                raw_body = out + tail
            reusable = (not resp.will_close) and (conn.sock is not None)
            return int(resp.status), raw_body, reusable

        conn = _checkout(host, port)
        reused = conn is not None
        peer_ip: str | None = None
        if conn is None:
            peer_ip = _resolve_peer_ip()
            conn = _PinnedHTTPSConnection(
                host,
                port=port,
                timeout=min(connect_timeout, total_timeout),
                context=ssl_ctx,
                peer_ip=peer_ip,
            )

        retried = False
        while True:
            try:
                status, data, reusable = _exec(conn)
                if reusable:
                    _checkin(host, port, conn)
                else:
                    _close_http_conn(conn)
                return status, data
            except (
                http.client.RemoteDisconnected,
                http.client.BadStatusLine,
                BrokenPipeError,
                ConnectionResetError,
                OSError,
            ):
                _close_http_conn(conn)
                if reused and not is_post and not retried:
                    retried = True
                    reused = False
                    rem = max(0.5, deadline - time.monotonic())
                    if peer_ip is None:
                        peer_ip = _resolve_peer_ip()
                    conn = _PinnedHTTPSConnection(
                        host,
                        port=port,
                        timeout=min(connect_timeout, rem),
                        context=ssl_ctx,
                        peer_ip=peer_ip,
                    )
                    continue
                raise
            except Exception:
                _close_http_conn(conn)
                raise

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
    ) -> None:
        self.rootfs = rootfs if rootfs is not None else Path(
            (os.environ.get("XH_MIOT_ROOTFS") or "").strip() or "/opt/miot_rootfs"
        )
        self.data_dir = data_dir if data_dir is not None else Path(
            (os.environ.get("XH_DATA_DIR") or "").strip() or str(ROOT / "data")
        )
        self.unix_sock = unix_sock if unix_sock is not None else (self.rootfs / "tmp" / "mosquitto.sock")
        self.tcp_endpoint = tcp_endpoint
        if https_requester is not None:
            self._ssl_ctx = None
            self._requester = https_requester
        else:
            self._ssl_ctx = _build_ssl_context(ca_path)
            self._requester = default_https_requester(self._ssl_ctx)

        self._lock = threading.Lock()
        self._send_lock = threading.Lock()
        self._sock: socket.socket | None = None
        self._wake_w: socket.socket | None = None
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
        raw = _read_bytes_nofollow(self._token_cache_path, _CACHE_READ_LIMIT)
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

        # One-time fallback: read pre-existing persist.http.* from property_service if present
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
            _atomic_write_bytes(self._token_cache_path, payload, 0o600)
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

    def _send_raw(self, pkt: bytes) -> bool:
        with self._send_lock:
            sock = self._sock
            if sock is None:
                return False
            try:
                tcp_splice.send_all_nb(sock, pkt, stall_s=5.0)
                return True
            except (OSError, TimeoutError, ValueError):
                if self._sock is sock:
                    self._sock = None
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                wake_w = self._wake_w
                if wake_w is not None:
                    try:
                        wake_w.send(b"x")
                    except OSError:
                        pass
                return False

    def _publish_mips(
        self,
        topic: str,
        payload: bytes | str,
        *,
        msg_id: int | None = None,
        reply_topic: str | None = None,
    ) -> bool:
        mid = self._alloc_msg_id() if msg_id is None else msg_id
        packed = pack_mips_message(mid, payload, reply_topic=reply_topic, version="local")
        return self._send_raw(_mqtt_publish_pkt(topic, packed))

    def _publish_status_change(self, synced: bool) -> None:
        body = f'{{"resourceSynced":{"true" if synced else "false"}}}'
        self._publish_mips(f"local/{SERVICE_NAME}/serviceStatusChange", body)

    def _announce_ready_if_needed(self) -> None:
        with self._send_lock:
            if self._sock is None:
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
            if (os.environ.get("XH_OFFLINE") or "").strip().lower() in _TRUE_FLAGS:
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
        if (os.environ.get("XH_OFFLINE") or "").strip().lower() in _TRUE_FLAGS:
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
        if (os.environ.get("XH_OFFLINE") or "").strip().lower() in _TRUE_FLAGS:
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

    def _dispatch_publish(self, topic: str, raw_payload: bytes) -> None:
        msg = unpack_mips_message(raw_payload)
        if msg is None:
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
            return

        if topic == "local/http/get":
            self._submit_http(msg, is_generic=False, is_post=False, api_ver=1)
        elif topic == "local/http/post":
            self._submit_http(msg, is_generic=False, is_post=True, api_ver=1)
        elif topic == "local/http/get2":
            self._submit_http(msg, is_generic=False, is_post=False, api_ver=2)
        elif topic == "local/http/post2":
            self._submit_http(msg, is_generic=False, is_post=True, api_ver=2)
        elif topic == "local/http/request":
            self._submit_http(msg, is_generic=True, is_post=False, api_ver=1)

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

    def _open_broker_socket(self) -> socket.socket | None:
        if self.unix_sock.exists():
            try:
                s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                s.settimeout(3.0)
                s.connect(str(self.unix_sock))
                return s
            except OSError:
                try:
                    s.close()
                except OSError:
                    pass
        if self.tcp_endpoint is not None:
            try:
                s = socket.create_connection(self.tcp_endpoint, timeout=3.0)
                tcp_splice.tune_socket(s, keepalive=False, nodelay=True)
                return s
            except OSError:
                pass
        return None

    def _bootstrap_after_connect(self, stop: threading.Event) -> None:
        self.query_country_async()
        now = _epoch_sec()
        with self._lock:
            has_tok = bool(self._access_token and self._expire_time > now + 30)
        if not has_tok:
            # Try immediate token fetch from ot_service (if bound & online)
            for _ in range(6):
                if stop.is_set():
                    return
                if self.refresh_access_token(force=True):
                    break
                if stop.wait(0.5):
                    return
        # Always mark http service ready so `local/http/request` (e.g. CDN acl.json)
        # works immediately and `local/http/get` lazily refreshes token on demand.
        self._announce_ready_if_needed()

    def close(self) -> None:
        wake_w = self._wake_w
        if wake_w is not None:
            try:
                wake_w.send(b"x")
            except OSError:
                pass
        close_fn = getattr(self._requester, "close", None)
        if callable(close_fn):
            close_fn()

    def _serve_close_woken(self, stop: threading.Event | None = None) -> int:
        return self.serve_forever(stop, wake_via_close=True)

    def serve_forever(self, stop: threading.Event | None = None, *, wake_via_close: bool = False) -> int:
        evt = stop if stop is not None else threading.Event()
        subscribe_topics = [
            f"local/{SERVICE_NAME}/rpcReply",
            f"local/{SERVICE_NAME}/getServiceStatus",
            f"local/{SERVICE_NAME}/getServiceReady",
            "local/http/get",
            "local/http/post",
            "local/http/get2",
            "local/http/post2",
            "local/http/request",
            "local/ot/rpcDown/local.country",
            "local/baseGw/restore",
        ]
        # A stop request wakes the selector through this pair, so the loop can sleep until the
        # next ping / token check instead of polling the stop event once a second.
        wake_r, wake_w = socket.socketpair()
        wake_r.setblocking(False)
        unbind_stop = lambda: None  # noqa: E731
        if not wake_via_close:
            def _poke_http_stop() -> None:
                try:
                    wake_w.send(b"x")
                except OSError:
                    pass

            unbind_stop = wake_loop.bind_stop_wake(evt, _poke_http_stop, name="xh-mips-http-stop")
        self._wake_w = wake_w
        try:
            retry_s = 0.5
            while not evt.is_set():
                sock = self._open_broker_socket()
                if sock is None:
                    if evt.wait(retry_s):
                        break
                    retry_s = min(15.0, retry_s * 2.0)
                    continue
                with self._send_lock:
                    self._sock = sock
                with self._lock:
                    self._service_ready_announced = False

                sel = selectors.DefaultSelector()
                try:
                    sock.sendall(_mqtt_connect_pkt(SERVICE_NAME, _MQTT_KEEPALIVE_S))
                    # Read CONNACK (4 bytes: 0x20 0x02 flags rc) in a loop for short reads.
                    connack = bytearray()
                    while len(connack) < 4:
                        chunk = sock.recv(4 - len(connack))
                        if not chunk:
                            break
                        connack.extend(chunk)
                    if len(connack) < 4 or (connack[0] & 0xF0) != 0x20 or connack[3] != 0:
                        if evt.wait(min(15.0, max(1.0, retry_s))):
                            break
                        retry_s = min(15.0, retry_s * 2.0)
                        continue
                    retry_s = 0.5
                    sock.sendall(_mqtt_subscribe_pkt(1, subscribe_topics))
                    sock.setblocking(False)
                    sel.register(sock, selectors.EVENT_READ)
                    sel.register(wake_r, selectors.EVENT_READ)

                    threading.Thread(
                        target=self._bootstrap_after_connect,
                        args=(evt,),
                        name="xh-mips-http-init",
                        daemon=True,
                    ).start()

                    buf = bytearray()
                    skip = 0  # bytes of an oversize packet still to be discarded
                    last_ping = time.monotonic()
                    last_rx = last_ping
                    last_token_check = time.monotonic()
                    while not evt.is_set():
                        now_sel = time.monotonic()
                        now_ep_sel = _epoch_sec()
                        with self._lock:
                            if not self._access_token or now_ep_sel >= self._refresh_at or now_ep_sel >= self._expire_time - 120:
                                token_wait = max(0.0, (last_token_check + _TOKEN_CHECK_S) - now_sel)
                            else:
                                next_ref_ep = min(self._refresh_at, self._expire_time - 120)
                                token_wait = max(_TOKEN_CHECK_S, min(600.0, next_ref_ep - now_ep_sel))
                        next_due = min(last_ping + _MQTT_PING_S, now_sel + token_wait)
                        events = sel.select(timeout=max(0.01, next_due - now_sel))
                        now_mono = time.monotonic()
                        if any(key.fileobj is wake_r for key, _mask in events):
                            try:
                                wake_r.recv(64)
                            except OSError:
                                pass
                        if any(key.fileobj is sock for key, _mask in events):
                            try:
                                chunk = sock.recv(65536)
                            except BlockingIOError:
                                chunk = None
                            except OSError:
                                break
                            if chunk == b"":
                                break
                            if chunk:
                                last_rx = now_mono
                            if chunk and skip:
                                dropped = min(skip, len(chunk))
                                skip -= dropped
                                chunk = chunk[dropped:]
                            if chunk:
                                buf.extend(chunk)
                                if len(buf) > _PACKET_LIMIT_BYTES * 2:
                                    break
                                pos = 0
                                end = len(buf)
                                while end - pos >= 2:
                                    decoded = _mqtt_decode_len(buf, pos + 1)
                                    if decoded is None:
                                        break
                                    rem_len, hdr_end = decoded
                                    pkt_end = hdr_end + rem_len
                                    pkt_len = pkt_end - pos
                                    if pkt_len > _PACKET_LIMIT_BYTES + 16:
                                        # Discard exactly this packet; what follows is a new frame.
                                        step_drop = min(pkt_end, end)
                                        skip = pkt_end - step_drop
                                        pos = step_drop
                                        log_rate_limited("pkt-oversize", f"dropped oversize MQTT packet ({pkt_len} bytes)")
                                        continue
                                    if end < pkt_end:
                                        break
                                    first_byte = buf[pos]
                                    body = bytes(buf[hdr_end:pkt_end])
                                    pos = pkt_end
                                    if (first_byte & 0xF0) == 0x30:
                                        parsed = mqtt_wire.parse_publish_body(first_byte, body)
                                        if parsed is not None:
                                            self._dispatch_publish(parsed[0], parsed[2])
                                if pos:
                                    del buf[:pos]

                        if self._sock is not sock:
                            break

                        if now_mono - last_rx > (_MQTT_PING_S * 3.5):
                            log("broker keepalive idle timeout; reconnecting")
                            break

                        if now_mono - last_ping >= _MQTT_PING_S:
                            if not self._send_raw(b"\xc0\x00"):
                                break
                            last_ping = now_mono
                            sweep_fn = getattr(self._requester, "sweep", None)
                            if callable(sweep_fn):
                                sweep_fn()

                        now_ep = _epoch_sec()
                        with self._lock:
                            token_stale = bool(
                                not self._access_token
                                or now_ep >= self._refresh_at
                                or now_ep >= self._expire_time - 120
                            )
                        if token_stale and (now_mono - last_token_check) >= _TOKEN_CHECK_S:
                            last_token_check = now_mono
                            try:
                                self._executor.submit(self.refresh_access_token, False)
                            except RuntimeError:
                                pass
                except Exception as exc:
                    log(f"broker loop error: {type(exc).__name__}")
                finally:
                    try:
                        sel.close()
                    except Exception:
                        pass
                    with self._send_lock:
                        self._sock = None
                    try:
                        sock.close()
                    except OSError:
                        pass
                if not evt.is_set():
                    evt.wait(retry_s)
                    retry_s = min(15.0, retry_s * 2.0)
        finally:
            unbind_stop()
            evt.set()
            self._wake_w = None
            close_fn = getattr(self._requester, "close", None)
            if callable(close_fn):
                close_fn()
            self._executor.shutdown(wait=False, cancel_futures=True)
            for _s in (wake_r, wake_w):
                try:
                    _s.close()
                except OSError:
                    pass
        return 0


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else list(argv)
    if args:
        if len(args) == 1 and args[0] in _HELP_WORDS:
            write_line(sys.stdout, USAGE + "\n")
            return 0
        write_line(sys.stderr, f"mips_http_service.py: unexpected argument '{args[0]}'\n")
        write_line(sys.stderr, USAGE + "\n")
        return 2
    return MipsHttpService().serve_forever()


if __name__ == "__main__":
    raise SystemExit(main())
