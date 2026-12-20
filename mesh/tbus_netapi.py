"""ubus-over-TCP `netapi` server for CAP `tbus call netapi init`.

CAP lists an RE on topo_graph after cab_meshd join by querying this object
over tcp/784. LOOKUP `netapi` and INVOKE `init` with
`data={"method":"whc_quire",...}` must return a blobmsg table (wanmac/ip/
devid/initted/return/backhauls/locale) then STATUS 0.

Non-loopback bind requires lan_plane.cab_meshd_join and is refused while
XH_OFFLINE / XH_MESH_OFFLINE is set. Default bind is 127.0.0.1:784.

stdlib only. Never logs SYNC_REQ, webpasswd, tokens, or hmac seeds.
"""
from __future__ import annotations

import argparse
import collections
import errno
import functools
import ipaddress
import json
import os
import secrets
import select
import selectors
import signal
import socket
import sys
import threading
import time
import urllib.parse
import uuid
from dataclasses import dataclass
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]
_DEFAULT_ROOT = _ROOT
for _p in (str(_ROOT), str(_ROOT / "lib")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import safeio
from loglimit import write_line
from net import tcp_splice, wake_loop

from mesh.backends.tbus_ubus import (
    BLOBMSG_TYPE_STRING,
    MAX_BLOB,
    MSG_DATA,
    MSG_INVOKE,
    MSG_LOOKUP,
    MSG_STATUS,
    NETAPI_METHOD_INIT,
    NETAPI_PATH,
    UBUS_ATTR_DATA,
    UBUS_STATUS_INVALID_ARGUMENT,
    UBUS_STATUS_METHOD_NOT_FOUND,
    UBUS_STATUS_NOT_FOUND,
    UBUS_STATUS_OK,
    UbusMessage,
    encode_blobmsg_strings,
    encode_hello,
    encode_invoke_data_blob,
    encode_lookup_reply_blob,
    encode_msg_with_blob,
    encode_status_blob,
    read_message,
)
from mesh.backends.xiaomi_cab import (
    JOIN_GATE,
    CabHandshakeProfile,
    canonicalize_mac,
    handshake_profile_path,
    offline_mode,
    offline_reason,
    resolve_and_check_bind_host,
    resolve_re_mac,
    safe_host,
    safe_port,
    safe_timeout,
    shown_host,
    shown_port,
)
import lanplane
from identity_store import is_production_did, is_production_host
from miio_info import advertise_ip

DEFAULT_BIND = "127.0.0.1"
DEFAULT_PORT = 784
DEFAULT_TIMEOUT = 30.0
DEFAULT_IDLE_TIMEOUT = 5.0
DEFAULT_READ_TIMEOUT = 5.0
MAX_WORKERS = 8
MAX_CONNS = 64
MAX_PENDING_CONNS = 32
MAX_INVOKE_DATA_LEN = 16 * 1024
# accept() timeout on a readable listener.
ACCEPT_POLL_S = 0.5

# Locally-administered fallbacks for tests and identity-free loopback listeners.
FALLBACK_MAC = "02:00:00:00:00:0a"
DEFAULT_IP = "192.168.1.206"
TEST_IP = "192.0.2.10"
TEST_DEVID = "00000000-0000-0000-0000-000000000010"
DEFAULT_LOCALE = "default"

_BIND_ENV = "XH_TBUS_BIND"
_PORT_ENV = "XH_TBUS_PORT"
_TIMEOUT_ENV = "XH_TBUS_TIMEOUT"
_LOCALE_ENV = "XH_MESH_LOCALE"
_SERVE_ENV = "XH_MESH_SERVE"
_LOOKUP_METHODS = {NETAPI_METHOD_INIT: {"data": BLOBMSG_TYPE_STRING}}

QUIRE_FIELDS = (
    "wanmac",
    "backhauls",
    "backhauls_qa",
    "locale",
    "devid",
    "initted",
    "return",
    "ip",
)


def log(msg: str) -> None:
    write_line(sys.stderr, f"[tbus-netapi] {msg}\n")


def serve_after_join() -> bool:
    """True when meshctl join keeps this listener in-process."""
    return safeio.env_flag(_SERVE_ENV)


def _close_quietly(sock) -> None:
    if sock is not None:
        try:
            sock.close()
        except OSError:
            pass


def _shutdown_close(sock) -> None:
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass
    _close_quietly(sock)


def is_loopback_bind(host: str) -> bool:
    try:
        return bool(ipaddress.ip_address(host).is_loopback)
    except ValueError:
        return False


def listen_target(bind: object = None, port: object = None) -> tuple[str, int]:
    """`(host, port)` this process may bind, or raise without opening a socket.

    Default 127.0.0.1:784. A non-loopback bind is refused unless the
    cab_meshd_join gate is open and the offline floor is off. Integer port 0
    is allowed only on loopback (ephemeral, for tests). Env `XH_TBUS_PORT=0`
    still goes through safe_port and is refused. 192.168.1.202 is the live
    CAP: binding :784 there contests 主, even with the join gate open.
    """
    if bind is None:
        raw_bind = os.environ.get(_BIND_ENV, DEFAULT_BIND)
        if raw_bind is None or str(raw_bind).strip() == "":
            raw_bind = DEFAULT_BIND
    else:
        raw_bind = bind
    host = safe_host(raw_bind)
    if not host:
        raise RuntimeError(
            f"tbus netapi: {shown_host(raw_bind)} is not a bind address"
        )
    if is_production_host(host):
        raise RuntimeError(
            f"tbus netapi: {shown_host(host)} is the production CAP; refusing bind"
        )

    if port is None:
        raw_port = os.environ.get(_PORT_ENV, str(DEFAULT_PORT))
        if raw_port is None or str(raw_port).strip() == "":
            raw_port = str(DEFAULT_PORT)
        parsed = safe_port(raw_port)
        if not parsed:
            raise RuntimeError(
                f"tbus netapi: {shown_port(raw_port)} is not a TCP port in 1-65535"
            )
    elif isinstance(port, int) and port == 0:
        if not is_loopback_bind(host):
            raise RuntimeError("tbus netapi: ephemeral port is loopback-only")
        parsed = 0
    else:
        parsed = safe_port(port)
        if not parsed:
            raise RuntimeError(
                f"tbus netapi: {shown_port(port)} is not a TCP port in 1-65535"
            )

    host = resolve_and_check_bind_host(host, parsed, label="tbus netapi")

    if not is_loopback_bind(host):
        if offline_mode():
            why = offline_reason() or "offline mode is pinned"
            raise RuntimeError(
                f"tbus netapi: {why}; refusing non-loopback bind"
            )
        if not lanplane.open_gate(JOIN_GATE):
            why = lanplane.why_closed(JOIN_GATE) or (
                f"lan_plane.{JOIN_GATE} is false in hub.yaml"
            )
            raise RuntimeError(
                f"tbus netapi: {why}; refusing non-loopback bind"
            )
    return host, parsed


def _profile_mac() -> str:
    try:
        return CabHandshakeProfile.load(handshake_profile_path()).re_mac
    except Exception:
        return ""


def _local_ip() -> str:
    """LAN IP published to CAP (netapi / tbus apinfo). Never OrbStack VM."""
    return advertise_ip() or DEFAULT_IP


def devid_from_mac(mac: str) -> str:
    """Stable UUID from the RE MAC. Never the production DID."""
    key = canonicalize_mac(mac) or FALLBACK_MAC
    return str(uuid.uuid5(uuid.NAMESPACE_DNS, f"xiaomihub.re.{key}"))


_ROOM_CACHE_LOCK = threading.Lock()
_ROOM_CACHE: tuple[str, tuple | None, tuple | None, str, str] | None = None


def _path_sig(path: Path) -> tuple | None:
    try:
        st = os.lstat(path)
    except OSError:
        return None
    return (int(st.st_dev), int(st.st_ino), int(st.st_mtime_ns), int(st.st_size))


def _synced_room_locale() -> str:
    """Room name for the local spare DID from synced devInfo.db, or ""."""
    global _ROOM_CACHE
    eff_root = safeio.repo_root(_ROOT) if _ROOT == _DEFAULT_ROOT else _ROOT
    if _ROOT == _DEFAULT_ROOT:
        id_env = (os.environ.get("IDENTITY_DIR") or "").strip()
        dinfo_path = (Path(id_env) / "dinfo.json") if id_env else (eff_root / "identity" / "current" / "dinfo.json")
    else:
        dinfo_path = _ROOT / "identity" / "current" / "dinfo.json"
    dinfo = safeio.read_json_capped(dinfo_path)
    if not isinstance(dinfo, dict):
        return ""
    raw_did = dinfo.get("did")
    did_str = str(raw_did).strip() if isinstance(raw_did, (int, str)) and not isinstance(raw_did, bool) else ""
    if not did_str or not did_str.isascii() or not did_str.isdigit() or is_production_did(did_str):
        return ""
    data_raw = (os.environ.get("XH_DATA_DIR") or "").strip()
    data_dir = Path(data_raw) if data_raw else (eff_root / "data")
    db_path = data_dir / "share" / "custom" / "devInfo" / "devInfo.db"
    if not db_path.is_file() or db_path.is_symlink():
        return ""
    db_sig = _path_sig(db_path)
    wal_sig = _path_sig(Path(f"{db_path}-wal"))
    db_key = str(db_path)
    with _ROOM_CACHE_LOCK:
        cached = _ROOM_CACHE
        if cached is not None and cached[0] == db_key and cached[1] == db_sig and cached[2] == wal_sig and cached[3] == did_str:
            return cached[4]
    uri = f"file:{urllib.parse.quote(db_key)}?mode=ro"
    import sqlite3  # only this path needs it; ~0.4 MiB stays out of PID 1

    try:
        conn = sqlite3.connect(uri, uri=True, timeout=0.5)
        try:
            row = conn.execute(
                "SELECT room_name FROM device_v4 WHERE did IN (?, ?) LIMIT 1",
                (did_str, json.dumps(did_str)),
            ).fetchone()
        finally:
            conn.close()
    except sqlite3.Error:
        return ""
    if not row or not isinstance(row[0], str):
        room = ""
    else:
        room = row[0].strip()
        if len(room) >= 2 and room[0] == '"' and room[-1] == '"':
            try:
                parsed = json.loads(room)
                if isinstance(parsed, str):
                    room = parsed.strip()
            except ValueError:
                pass
        if not room or len(room) > 64 or any(ord(c) < 32 for c in room):
            room = ""
    with _ROOM_CACHE_LOCK:
        _ROOM_CACHE = (db_key, db_sig, wal_sig, did_str, room)
    return room


def _locale() -> str:
    if _LOCALE_ENV in os.environ:
        text = str(os.environ.get(_LOCALE_ENV) or "").strip()
        return text or DEFAULT_LOCALE
    room = _synced_room_locale()
    return room or DEFAULT_LOCALE


@dataclass(frozen=True)
class NetapiIdentity:
    wanmac: str = FALLBACK_MAC
    ip: str = TEST_IP
    devid: str = TEST_DEVID
    initted: str = "1"
    result: str = "success"
    backhauls: str = "8"
    backhauls_qa: str = "8"
    locale: str = "test"

    def quire_table(self) -> dict[str, str]:
        return dict(_identity_quire_items(self))


@functools.lru_cache(maxsize=16)
def _identity_quire_items(ident: NetapiIdentity) -> tuple[tuple[str, str], ...]:
    """Cache immutable quire fields per loaded `NetapiIdentity`."""
    return (
        ("wanmac", ident.wanmac),
        ("backhauls", ident.backhauls),
        ("backhauls_qa", ident.backhauls_qa),
        ("locale", ident.locale),
        ("devid", ident.devid),
        ("initted", ident.initted),
        ("return", ident.result),
        ("ip", ident.ip),
    )


@functools.lru_cache(maxsize=16)
def _identity_quire_blobmsg(ident: NetapiIdentity) -> bytes:
    """Cache encoded blobmsg payload for an immutable `NetapiIdentity`."""
    return encode_blobmsg_strings(_identity_quire_items(ident))


def random_fallback_mac() -> str:
    """Unique random locally-administered unicast MAC for MAC-less instances."""
    tail = secrets.token_bytes(5)
    return "02:" + ":".join(f"{b:02x}" for b in tail)


def load_identity() -> NetapiIdentity:
    """wanmac / ip / devid for a live listener. Tests inject instead."""
    mac = canonicalize_mac(os.environ.get("XH_CAB_MAC"))
    if not mac:
        try:
            mac = resolve_re_mac(None, _profile_mac())
        except RuntimeError:
            mac = random_fallback_mac()
            log("no wanmac from env/profile/identity; using random local-admin MAC")
    ip = _local_ip()
    locale = _locale()
    devid = devid_from_mac(mac)
    return NetapiIdentity(
        wanmac=mac,
        ip=ip,
        devid=devid,
        locale=locale,
    )


def is_whc_quire(data: str) -> bool:
    """True when INVOKE `data` is valid JSON naming method `whc_quire`. Never logs `data`."""
    if not isinstance(data, str):
        return False
    text = data.strip()
    if not text or len(text) > MAX_INVOKE_DATA_LEN:
        return False
    try:
        obj = json.loads(text)
    except (TypeError, ValueError, RecursionError):
        return False
    if not isinstance(obj, dict):
        return False
    if obj.get("method") != "whc_quire":
        return False
    if "payload" in obj and not isinstance(obj["payload"], (dict, str, type(None))):
        return False
    return True


def _default_obj_id() -> int:
    # Stable across the process, not a production DID.
    return 0x6E657461  # "neta"


class NetapiServer:
    """One listening socket. LOOKUP `netapi`, INVOKE `init` / whc_quire."""

    def __init__(
        self,
        *,
        sock=None,
        bind: object = None,
        port: object = None,
        identity: NetapiIdentity | None = None,
        timeout: object = None,
        obj_id: int | None = None,
        hello_peer: int | None = None,
    ):
        self.identity = identity if identity is not None else load_identity()
        self.timeout = safe_timeout(
            DEFAULT_TIMEOUT if timeout is None else timeout
        )
        self.idle_timeout = min(self.timeout, DEFAULT_IDLE_TIMEOUT)
        self.read_timeout = min(self.timeout, DEFAULT_READ_TIMEOUT)
        self.obj_id = int(obj_id) & 0xFFFFFFFF if obj_id is not None else _default_obj_id()
        if self.obj_id == 0:
            self.obj_id = _default_obj_id()
        self.hello_peer = (
            int(hello_peer) & 0xFFFFFFFF
            if hello_peer is not None
            else (self.obj_id ^ 0xA5A5A5A5) or 1
        )
        self._stop = threading.Event()
        self._wake_lock = threading.Lock()
        self._wake: wake_loop.WakePipe | None = None
        self._serving = False
        self._conns: set[socket.socket] = set()
        self._resume_conns: dict[socket.socket, float] = {}
        self._newly_parked: list[tuple[socket.socket, float]] = []
        self._pending: collections.deque[tuple[socket.socket, float, bool]] = collections.deque()
        self._owned = False
        if sock is not None:
            self._sock = sock
        else:
            host, parsed = listen_target(bind, port)
            family = socket.AF_INET6 if ":" in host else socket.AF_INET
            self._sock = socket.socket(family, socket.SOCK_STREAM)
            self._owned = True
            try:
                self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                self._sock.bind((host, parsed))
                self._sock.listen(MAX_WORKERS)
            except OSError:
                _close_quietly(self._sock)
                self._owned = False
                raise
        self._hello_frame = encode_hello(self.hello_peer)
        self._status_ok_blob = encode_status_blob(UBUS_STATUS_OK)
        self._status_invalid_arg_blob = encode_status_blob(UBUS_STATUS_INVALID_ARGUMENT)
        self._status_method_not_found_blob = encode_status_blob(UBUS_STATUS_METHOD_NOT_FOUND)
        self._status_not_found_blob = encode_status_blob(UBUS_STATUS_NOT_FOUND)
        self._lookup_reply_blob = encode_lookup_reply_blob(
            NETAPI_PATH, self.obj_id, _LOOKUP_METHODS
        )
        self._invoke_empty_blob = encode_invoke_data_blob(self.obj_id)
        self._invoke_quire_blob = encode_invoke_data_blob(
            self.obj_id, _identity_quire_blobmsg(self.identity)
        )
        self._invoke_status_blob = encode_status_blob(
            UBUS_STATUS_OK, obj_id=self.obj_id
        )
        self.bind_host, self.port = self._sock.getsockname()[:2]

    def _poke(self) -> None:
        """Wake serve_forever()'s select (no-op when not running)."""
        with self._wake_lock:
            wake = self._wake
        if wake is not None:
            wake.poke()

    def _park_conn(self, conn, deadline: float) -> bool:
        """Return an idle socket to serve_forever()'s selector loop."""
        with self._wake_lock:
            if not self._serving or self._stop.is_set() or conn not in self._conns:
                return False
            self._newly_parked.append((conn, deadline))
            wake = self._wake
        if wake is not None:
            wake.poke()
        return True

    def _discard_conn(self, conn) -> None:
        with self._wake_lock:
            self._conns.discard(conn)
            self._resume_conns.pop(conn, None)
        _close_quietly(conn)

    def _spawn_worker(self, workers: list[threading.Thread], conn, *, send_hello: bool, deadline: float) -> bool:
        with self._wake_lock:
            if not self._serving or self._stop.is_set():
                self._conns.discard(conn)
                self._resume_conns.pop(conn, None)
                _close_quietly(conn)
                return False
            if send_hello:
                self._resume_conns.pop(conn, None)
            else:
                self._resume_conns[conn] = deadline
        t = threading.Thread(
            target=self._handle_safe,
            args=(conn,),
            daemon=True,
        )
        workers.append(t)
        try:
            t.start()
        except RuntimeError:
            workers.pop()
            self._discard_conn(conn)
            return False
        return True

    def close(self) -> None:
        self._stop.set()
        with self._wake_lock:
            serving = self._serving
            sock = self._sock
            conns = list(self._conns)
            self._newly_parked.clear()
            self._pending.clear()
            self._resume_conns.clear()
        self._poke()
        for c in conns:
            _shutdown_close(c)
        if serving:
            if sock is not None:
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
        else:
            _close_quietly(self._sock)
            self._sock = None

    def serve_forever(self, stop: threading.Event | None = None) -> None:
        own = self._stop
        if stop is None:
            stop = own
        sock = self._sock
        if sock is None or stop.is_set() or own.is_set():
            return
        self._ext_stop = stop
        wake = wake_loop.WakePipe()
        unbind_stop = lambda: None
        workers: list[threading.Thread] = []
        idle_map: dict[socket.socket, float] = {}
        try:
            with self._wake_lock:
                if stop.is_set() or own.is_set():
                    return
                self._wake = wake
                self._serving = True
            # close() from another thread may close the listener; settimeout() raises EBADF.
            sock.settimeout(ACCEPT_POLL_S)
            if stop is not own:
                unbind_stop = wake_loop.bind_stop_wake(stop, self._poke, name="tbus-netapi-stop")
            with selectors.DefaultSelector() as sel:
                sel.register(sock, selectors.EVENT_READ)
                if wake.r is not None:
                    sel.register(wake.r, selectors.EVENT_READ)
                while not (stop.is_set() or own.is_set()):
                    # Compute earliest idle deadline so completely idle servers block indefinitely.
                    sel_timeout: float | None = None
                    if idle_map:
                        earliest = min(idle_map.values())
                        sel_timeout = max(0.01, earliest - time.monotonic())
                    try:
                        ready = sel.select(timeout=sel_timeout)
                    except (OSError, ValueError):
                        break
                    if stop.is_set() or own.is_set():
                        break
                    now_m = time.monotonic()
                    sock_ready = False
                    for key, _ev in ready:
                        obj = key.fileobj
                        if obj is sock:
                            sock_ready = True
                        elif wake.r is not None and obj is wake.r:
                            wake.drain(64)
                        elif obj in idle_map:
                            deadline = idle_map.pop(obj)
                            try:
                                sel.unregister(obj)
                            except (OSError, ValueError, KeyError):
                                pass
                            if deadline <= now_m:
                                self._discard_conn(obj)
                            else:
                                with self._wake_lock:
                                    if len(self._pending) >= MAX_PENDING_CONNS:
                                        drop = True
                                    else:
                                        self._pending.append((obj, deadline, False))
                                        drop = False
                                if drop:
                                    self._discard_conn(obj)

                    # Absorb sockets parked by workers since last tick.
                    with self._wake_lock:
                        parked = list(self._newly_parked)
                        self._newly_parked.clear()
                    for pconn, pdeadline in parked:
                        if pdeadline <= now_m or stop.is_set() or own.is_set():
                            self._discard_conn(pconn)
                            continue
                        if not tcp_splice.usable_fileno(pconn):
                            self._discard_conn(pconn)
                            continue
                        try:
                            sel.register(pconn, selectors.EVENT_READ)
                            idle_map[pconn] = pdeadline
                        except (OSError, ValueError):
                            self._discard_conn(pconn)

                    # Expire timed-out idle connections.
                    if idle_map:
                        expired = [c for c, dl in idle_map.items() if dl <= now_m]
                        for c in expired:
                            idle_map.pop(c, None)
                            try:
                                sel.unregister(c)
                            except (OSError, ValueError, KeyError):
                                pass
                            self._discard_conn(c)

                    # Reap finished workers and promote bounded pending queue.
                    workers = [t for t in workers if t.is_alive()]
                    while len(workers) < MAX_WORKERS:
                        with self._wake_lock:
                            if not self._pending:
                                break
                            pconn, pdeadline, needs_hello = self._pending.popleft()
                        if pdeadline <= now_m:
                            self._discard_conn(pconn)
                            continue
                        self._spawn_worker(
                            workers,
                            pconn,
                            send_hello=needs_hello,
                            deadline=pdeadline,
                        )

                    if not sock_ready:
                        continue
                    try:
                        conn, _addr = sock.accept()
                    except TimeoutError:
                        continue
                    except OSError as exc:
                        if stop.is_set() or own.is_set():
                            break
                        if exc.errno in (errno.EMFILE, errno.ENFILE):
                            try:
                                sel.unregister(sock)
                            except (OSError, ValueError, KeyError):
                                pass
                            try:
                                sel.select(timeout=0.25)
                            except (OSError, ValueError):
                                break
                            wake.drain(64)
                            if stop.is_set() or own.is_set():
                                break
                            try:
                                sel.register(sock, selectors.EVENT_READ)
                            except (OSError, ValueError):
                                break
                            continue
                        if exc.errno in (errno.EBADF, errno.EINVAL, errno.ENOTSOCK):
                            break
                        continue
                    # Reap finished workers after accept() so idle sleep does not pin slots.
                    workers = [t for t in workers if t.is_alive()]
                    deadline = time.monotonic() + self.idle_timeout
                    with self._wake_lock:
                        if not self._serving or own.is_set() or stop.is_set():
                            _close_quietly(conn)
                            break
                        if len(self._conns) >= MAX_CONNS:
                            _close_quietly(conn)
                            continue
                        self._conns.add(conn)
                    if len(workers) < MAX_WORKERS:
                        self._spawn_worker(workers, conn, send_hello=True, deadline=deadline)
                    else:
                        with self._wake_lock:
                            if len(self._pending) >= MAX_PENDING_CONNS:
                                drop = True
                            else:
                                self._pending.append((conn, deadline, True))
                                drop = False
                        if drop:
                            self._discard_conn(conn)
        except (OSError, ValueError):
            pass  # listener closed under us
        finally:
            unbind_stop()
            with self._wake_lock:
                self._serving = False
                self._wake = None
                conns = list(self._conns)
                self._conns.clear()
                self._newly_parked.clear()
                self._pending.clear()
                self._resume_conns.clear()
            for c in conns:
                _close_quietly(c)
            _close_quietly(self._sock)
            self._sock = None
            wake.close()
        for t in workers:
            t.join(0.1)

    def _handle_safe(self, conn, stop: threading.Event | None = None) -> None:
        eff_stop = stop if stop is not None else getattr(self, "_ext_stop", None)
        with self._wake_lock:
            if not self._serving or self._stop.is_set() or (eff_stop is not None and eff_stop.is_set()):
                self._conns.discard(conn)
                self._resume_conns.pop(conn, None)
                _close_quietly(conn)
                return
            self._conns.add(conn)
            resume_dl = self._resume_conns.pop(conn, None)
            wake = self._wake
        parked = False
        try:
            parked = bool(
                self.handle(
                    conn,
                    eff_stop,
                    _send_hello=(resume_dl is None),
                    _idle_deadline=resume_dl,
                    _allow_park=True,
                )
            )
        except Exception:
            pass
        finally:
            if not parked:
                with self._wake_lock:
                    self._conns.discard(conn)
                _close_quietly(conn)
            if wake is not None:
                wake.poke()

    def _is_readable_now(self, conn) -> bool:
        try:
            r, _, _ = select.select([conn], [], [], 0.0)
            return bool(r)
        except (OSError, ValueError):
            return True

    def handle(
        self,
        conn,
        stop: threading.Event | None = None,
        *,
        _send_hello: bool = True,
        _idle_deadline: float | None = None,
        _allow_park: bool = False,
    ) -> bool:
        """One accepted client. HELLO first, then LOOKUP/INVOKE until drop.

        Returns True when the idle socket was parked back into the selector loop.
        """
        if self._stop.is_set() or (stop is not None and stop.is_set()):
            return False
        idle_deadline = (
            _idle_deadline
            if _idle_deadline is not None
            else (time.monotonic() + self.idle_timeout)
        )
        try:
            if _send_hello:
                tcp_splice.tune_socket(conn, keepalive=False, nodelay=True)
                conn.settimeout(min(self.read_timeout, max(0.01, idle_deadline - time.monotonic())))
                if self._stop.is_set() or (stop is not None and stop.is_set()):
                    return False
                conn.sendall(self._hello_frame)
            while not self._stop.is_set() and (stop is None or not stop.is_set()):
                if _allow_park and not self._is_readable_now(conn):
                    rem = idle_deadline - time.monotonic()
                    if rem <= 0:
                        return False
                    if self._park_conn(conn, idle_deadline):
                        return True
                rem = idle_deadline - time.monotonic()
                if rem <= 0:
                    return False
                msg = read_message(
                    conn, max_blob=MAX_BLOB, timeout=min(self.read_timeout, rem)
                )
                if msg is None:
                    return False
                idle_deadline = time.monotonic() + self.idle_timeout
                if msg.type == MSG_LOOKUP:
                    self._on_lookup(conn, msg)
                elif msg.type == MSG_INVOKE:
                    self._on_invoke(conn, msg)
        except (OSError, ValueError, TimeoutError):
            return False
        return False

    def _on_lookup(self, conn, msg: UbusMessage) -> None:
        path = msg.path()
        if path and path != NETAPI_PATH:
            conn.sendall(encode_msg_with_blob(MSG_STATUS, msg.seq, 0, self._status_not_found_blob))
            return
        conn.sendall(
            encode_msg_with_blob(MSG_DATA, msg.seq, 0, self._lookup_reply_blob)
            + encode_msg_with_blob(MSG_STATUS, msg.seq, 0, self._status_ok_blob)
        )

    def _on_invoke(self, conn, msg: UbusMessage) -> None:
        obj_id = msg.obj_id()
        peer = msg.peer or obj_id or self.obj_id
        if obj_id != self.obj_id:
            conn.sendall(
                encode_msg_with_blob(MSG_STATUS, msg.seq, peer, self._status_not_found_blob)
            )
            return
        if msg.method() != NETAPI_METHOD_INIT:
            conn.sendall(
                encode_msg_with_blob(
                    MSG_STATUS, msg.seq, peer, self._status_method_not_found_blob
                )
            )
            return
        raw_data_attr = msg.attr(UBUS_ATTR_DATA)
        if raw_data_attr is not None and len(raw_data_attr) > MAX_INVOKE_DATA_LEN + 64:
            conn.sendall(
                encode_msg_with_blob(
                    MSG_STATUS, msg.seq, peer, self._status_invalid_arg_blob
                )
            )
            return
        data = msg.invoke_data()
        if len(data) > MAX_INVOKE_DATA_LEN:
            conn.sendall(
                encode_msg_with_blob(
                    MSG_STATUS, msg.seq, peer, self._status_invalid_arg_blob
                )
            )
            return
        body_blob = self._invoke_quire_blob if is_whc_quire(data) else self._invoke_empty_blob
        conn.sendall(
            encode_msg_with_blob(MSG_DATA, msg.seq, peer, body_blob)
            + encode_msg_with_blob(MSG_STATUS, msg.seq, peer, self._invoke_status_blob)
        )


def _escalate(signum: int) -> None:
    try:
        signal.signal(signum, signal.SIG_DFL)
    except (ValueError, OSError):
        pass
    os.kill(os.getpid(), signum)


def _set_signal(sig: signal.Signals, handler) -> None:
    try:
        signal.signal(sig, handler)
    except (ValueError, OSError):
        pass


def _install_signal_handlers(stop: threading.Event) -> None:
    def _handler(signum, _frame):
        if stop.is_set():
            _escalate(signum)
            return
        stop.set()

    for sig in (signal.SIGTERM, signal.SIGINT):
        _set_signal(sig, _handler)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="tbus_netapi",
        description=(
            "WHC tbus ubus-over-TCP netapi listener (XH_TBUS_BIND / XH_TBUS_PORT, "
            "default 127.0.0.1:784; non-loopback gated by lan_plane.cab_meshd_join)."
        ),
    )
    try:
        parser.parse_args(argv)
    except SystemExit as exc:
        code = exc.code
        if code is None:
            return 0
        return int(code) if isinstance(code, int) else 1
    stop = wake_loop.WakeableEvent()
    _install_signal_handlers(stop)
    server = None
    try:
        timeout = safe_timeout(os.environ.get(_TIMEOUT_ENV, DEFAULT_TIMEOUT))
        identity = load_identity()
        server = NetapiServer(identity=identity, timeout=timeout)
    except RuntimeError as exc:
        log(str(exc))
        return 2
    except OSError as exc:
        log(f"bind failed: {type(exc).__name__}: {exc}")
        return 2
    log(f"listening on {server.bind_host}:{server.port} object {NETAPI_PATH}")
    try:
        server.serve_forever(stop)
    except KeyboardInterrupt:
        stop.set()
    finally:
        if server is not None:
            server.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
