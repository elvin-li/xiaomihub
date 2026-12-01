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
import dataclasses
import datetime
import http.client
import json
import os
import re
import selectors
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
from pathlib import Path
from typing import Callable

ROOT = Path((os.environ.get("XIAOMIHUB_ROOT") or "").strip() or Path(__file__).resolve().parents[1])
for _p in (ROOT / "lib", ROOT / "ot", ROOT):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from loglimit import write_line  # noqa: E402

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
_MQTT_KEEPALIVE_S = 30
_MQTT_PING_S = 15.0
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
_log_rl_last: dict[str, float] = {}


def log_rate_limited(key: str, msg: str, interval: float = _LOG_RL_S) -> None:
    """`log` at most once per `interval` seconds per `key` (a peer can trigger these at will)."""
    now = time.monotonic()
    last = _log_rl_last.get(key)
    if last is not None and now - last < interval:
        return
    _log_rl_last[key] = now
    log(msg)


def _epoch_sec() -> int:
    return int(datetime.datetime.now(datetime.timezone.utc).timestamp())


def _epoch_ms() -> int:
    return int(datetime.datetime.now(datetime.timezone.utc).timestamp() * 1000)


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
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError:
        return b""
    try:
        return os.read(fd, limit)
    except OSError:
        return b""
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


def _atomic_write_bytes(path: Path, data: bytes, mode: int = 0o600) -> None:
    if path.is_symlink():
        raise OSError(f"refusing symlink target: {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", dir=str(path.parent))
    try:
        os.chmod(fd, mode)
        view = memoryview(data)
        while view:
            n = os.write(fd, view)
            if n <= 0:
                raise OSError("short write")
            view = view[n:]
        os.close(fd)
        fd = -1
        os.replace(tmp, path)
    except BaseException:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


@dataclasses.dataclass(frozen=True)
class MipsMessage:
    msg_id: int
    version: str = "local"
    reply_topic: str | None = None
    payload: bytes = b""


def pack_mips_message(
    msg_id: int,
    payload: bytes | str = b"",
    reply_topic: str | None = None,
    version: str = "local",
) -> bytes:
    """Pack a `libmipssdk.so.1` binary TLV payload (`mips_message_pack`)."""
    body = payload.encode("utf-8") if isinstance(payload, str) else bytes(payload)
    parts = [struct.pack("<IBI", 4, 0, msg_id & 0xFFFFFFFF)]
    if version:
        vb = version.encode("utf-8") + b"\x00"
        parts.append(struct.pack("<IB", len(vb), 3) + vb)
    if reply_topic:
        rb = reply_topic.encode("utf-8") + b"\x00"
        parts.append(struct.pack("<IB", len(rb), 1) + rb)
    if body:
        parts.append(struct.pack("<IB", len(body), 2) + body)
    return b"".join(parts)


def unpack_mips_message(buf: bytes) -> MipsMessage | None:
    """Unpack a `libmipssdk.so.1` binary TLV payload (`mips_message_unpack`)."""
    if not buf or len(buf) > _PACKET_LIMIT_BYTES:
        return None
    pos = 0
    end = len(buf)
    msg_id = 0
    has_id = False
    version = ""
    reply_topic: str | None = None
    payload = b""
    while pos < end:
        if pos + 5 > end:
            return None
        val_len, tag = struct.unpack_from("<IB", buf, pos)
        pos += 5
        if pos + val_len > end:
            return None
        raw = buf[pos : pos + val_len]
        pos += val_len
        if tag == 0:
            if val_len != 4:
                return None
            msg_id = struct.unpack_from("<I", raw, 0)[0]
            has_id = True
        elif tag == 1:
            reply_topic = raw.rstrip(b"\x00").decode("utf-8", "replace")
        elif tag == 2:
            payload = bytes(raw)
        elif tag == 3:
            version = raw.rstrip(b"\x00").decode("utf-8", "replace")
    if not has_id:
        return None
    return MipsMessage(msg_id=msg_id, version=version, reply_topic=reply_topic, payload=payload)


def format_mips_error(code: int, message: str) -> bytes:
    clean_msg = _CTRL_RE.sub(" ", message or "Unknown server error")
    return json.dumps(
        {"error": {"code": int(code), "message": clean_msg}},
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


# --- Minimal stdlib MQTT v3.1.1 framing ---


def _mqtt_encode_len(length: int) -> bytes:
    out = bytearray()
    val = length
    while True:
        digit = val & 0x7F
        val >>= 7
        if val:
            digit |= 0x80
        out.append(digit)
        if not val:
            break
    return bytes(out)


def _mqtt_decode_len(buf: bytes | bytearray, start: int = 1) -> tuple[int, int] | None:
    mult = 1
    val = 0
    idx = start
    while True:
        if idx >= len(buf):
            return None
        b = buf[idx]
        idx += 1
        val += (b & 0x7F) * mult
        if (b & 0x80) == 0:
            return val, idx
        mult *= 128
        if mult > 128 * 128 * 128:
            raise ValueError("malformed MQTT remaining length")


def _mqtt_str(text: str) -> bytes:
    raw = text.encode("utf-8")
    return struct.pack("!H", len(raw)) + raw


def _mqtt_connect_pkt(client_id: str, keepalive: int = _MQTT_KEEPALIVE_S) -> bytes:
    vhdr = b"\x00\x04MQTT\x04\x02" + struct.pack("!H", keepalive)
    body = vhdr + _mqtt_str(client_id)
    return b"\x10" + _mqtt_encode_len(len(body)) + body


def _mqtt_subscribe_pkt(pkt_id: int, topics: list[str]) -> bytes:
    body = bytearray(struct.pack("!H", pkt_id & 0xFFFF))
    for t in topics:
        body.extend(_mqtt_str(t))
        body.append(0)  # QoS 0
    return b"\x82" + _mqtt_encode_len(len(body)) + bytes(body)


def _mqtt_publish_pkt(topic: str, payload: bytes) -> bytes:
    body = _mqtt_str(topic) + payload
    return b"\x30" + _mqtt_encode_len(len(body)) + body


def _build_ssl_context(ca_path: Path | None = None) -> ssl.SSLContext:
    candidates: list[Path] = []
    if ca_path is not None:
        candidates.append(ca_path)
    candidates.extend(
        [
            Path("/etc/ssl/certs/ca-certificates.crt"),
            Path("/opt/miot_rootfs/etc/ssl/certs/ca-certificates.crt"),
        ]
    )
    for cand in candidates:
        if cand.is_file():
            try:
                return ssl.create_default_context(cafile=str(cand))
            except ssl.SSLError:
                pass
    return ssl.create_default_context()


def default_https_requester(
    ssl_ctx: ssl.SSLContext,
) -> Callable[[str, bool, list[str], bytes | None, float, float], tuple[int, bytes]]:
    """Return `(status_code, body_bytes)` for an `https://` request using stdlib `http.client`."""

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
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"
        hdr_map: dict[str, str] = {}
        for h in headers:
            if ":" in h:
                k, v = h.split(":", 1)
                ks = k.strip()
                if ks:
                    hdr_map[ks] = v.strip()
        if "Connection" not in hdr_map:
            hdr_map["Connection"] = "close"

        deadline = time.monotonic() + total_timeout
        conn = http.client.HTTPSConnection(
            parsed.hostname,
            port=port,
            timeout=min(connect_timeout, total_timeout),
            context=ssl_ctx,
        )
        try:
            conn.connect()
            rem = max(0.5, deadline - time.monotonic())
            if conn.sock is not None:
                conn.sock.settimeout(rem)
            method = "POST" if is_post else "GET"
            conn.request(method, path, body=body if is_post else None, headers=hdr_map)
            resp = conn.getresponse()
            chunks: list[bytes] = []
            total = 0
            while True:
                if time.monotonic() > deadline:
                    raise TimeoutError("http total timeout")
                chunk = resp.read(32768)
                if not chunk:
                    break
                total += len(chunk)
                if total > _BODY_LIMIT_BYTES:
                    raise OverflowError("http response too large")
                chunks.append(chunk)
            return int(resp.status), b"".join(chunks)
        finally:
            try:
                conn.close()
            except Exception:
                pass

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
        self._ssl_ctx = _build_ssl_context(ca_path)
        self._requester = https_requester if https_requester is not None else default_https_requester(self._ssl_ctx)

        self._lock = threading.Lock()
        self._send_lock = threading.Lock()
        self._sock: socket.socket | None = None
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
                sock.sendall(pkt)
                return True
            except OSError:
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
            # Another thread is already refreshing; wait briefly for it
            return self._token_ready_evt.wait(4.5)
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
            if not rel_url.startswith("https://"):
                self._reply_error(req_msg, ERR_ARG, "url must be 'https://'")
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

    def serve_forever(self, stop: threading.Event | None = None) -> int:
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

        def _wake_on_stop() -> None:
            evt.wait()
            try:
                wake_w.send(b"x")
            except OSError:
                pass

        threading.Thread(target=_wake_on_stop, name="xh-mips-http-stop", daemon=True).start()
        try:
            while not evt.is_set():
                sock = self._open_broker_socket()
                if sock is None:
                    evt.wait(0.5)
                    continue
                with self._send_lock:
                    self._sock = sock
                with self._lock:
                    self._service_ready_announced = False

                sel = selectors.DefaultSelector()
                try:
                    sock.sendall(_mqtt_connect_pkt(SERVICE_NAME, _MQTT_KEEPALIVE_S))
                    # Read CONNACK (4 bytes: 0x20 0x02 flags rc)
                    connack = sock.recv(4)
                    if len(connack) < 4 or (connack[0] & 0xF0) != 0x20 or connack[3] != 0:
                        evt.wait(1.0)
                        continue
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
                    last_token_check = time.monotonic()
                    while not evt.is_set():
                        next_due = min(last_ping + _MQTT_PING_S, last_token_check + _TOKEN_CHECK_S)
                        events = sel.select(timeout=max(0.01, next_due - time.monotonic()))
                        now_mono = time.monotonic()
                        if any(key.fileobj is sock for key, _mask in events):
                            try:
                                chunk = sock.recv(65536)
                            except BlockingIOError:
                                chunk = None
                            except OSError:
                                break
                            if chunk == b"":
                                break
                            if chunk and skip:
                                dropped = min(skip, len(chunk))
                                skip -= dropped
                                chunk = chunk[dropped:]
                            if chunk:
                                buf.extend(chunk)
                                if len(buf) > _PACKET_LIMIT_BYTES * 2:
                                    break
                                while len(buf) >= 2:
                                    decoded = _mqtt_decode_len(buf, 1)
                                    if decoded is None:
                                        break
                                    rem_len, hdr_end = decoded
                                    pkt_end = hdr_end + rem_len
                                    if pkt_end > _PACKET_LIMIT_BYTES + 16:
                                        # Discard exactly this packet; what follows is a new frame.
                                        dropped = min(pkt_end, len(buf))
                                        del buf[:dropped]
                                        skip = pkt_end - dropped
                                        log_rate_limited("pkt-oversize", f"dropped oversize MQTT packet ({pkt_end} bytes)")
                                        continue
                                    if len(buf) < pkt_end:
                                        break
                                    first_byte = buf[0]
                                    body = bytes(buf[hdr_end:pkt_end])
                                    del buf[:pkt_end]
                                    pkt_type = first_byte & 0xF0
                                    if pkt_type == 0x30 and len(body) >= 2:
                                        tlen = struct.unpack_from("!H", body, 0)[0]
                                        pos = 2 + tlen
                                        if (first_byte & 0x06) != 0:
                                            pos += 2  # QoS > 0 packet identifier
                                        if pos <= len(body):
                                            topic = body[2 : 2 + tlen].decode("utf-8", "replace")
                                            self._dispatch_publish(topic, body[pos:])

                        if now_mono - last_ping >= _MQTT_PING_S:
                            if not self._send_raw(b"\xc0\x00"):
                                break
                            last_ping = now_mono

                        if now_mono - last_token_check >= _TOKEN_CHECK_S:
                            last_token_check = now_mono
                            now_ep = _epoch_sec()
                            with self._lock:
                                need_refresh = bool(
                                    not self._access_token
                                    or now_ep >= self._refresh_at
                                    or now_ep >= self._expire_time - 120
                                )
                            if need_refresh:
                                self._executor.submit(self.refresh_access_token, False)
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
                    evt.wait(0.5)
        finally:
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
