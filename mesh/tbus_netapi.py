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
import ipaddress
import json
import os
import selectors
import signal
import socket
import stat
import sys
import threading
import urllib.parse
import uuid
from dataclasses import dataclass
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]
_DEFAULT_ROOT = _ROOT
for _p in (str(_ROOT), str(_ROOT / "lib")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from net import tcp_splice, wake_loop  # noqa: E402

from mesh.backends.tbus_ubus import (  # noqa: E402
    BLOBMSG_TYPE_STRING,
    MAX_BLOB,
    MSG_INVOKE,
    MSG_LOOKUP,
    NETAPI_METHOD_INIT,
    NETAPI_PATH,
    UBUS_STATUS_NOT_FOUND,
    UBUS_STATUS_OK,
    UbusMessage,
    encode_hello,
    encode_invoke_data,
    encode_lookup_reply,
    encode_status,
    read_message,
)
from mesh.backends.xiaomi_cab import (  # noqa: E402
    JOIN_GATE,
    CabHandshakeProfile,
    canonicalize_mac,
    handshake_profile_path,
    offline_mode,
    offline_reason,
    resolve_re_mac,
    safe_host,
    safe_port,
    safe_timeout,
    shown_host,
    shown_port,
)
import lanplane  # noqa: E402
from identity_store import is_production_did, is_production_host  # noqa: E402
from miio_info import advertise_ip  # noqa: E402

DEFAULT_BIND = "127.0.0.1"
DEFAULT_PORT = 784
DEFAULT_TIMEOUT = 30.0
MAX_WORKERS = 8
# Upper bound for one accept() on a listener select() has reported readable.
ACCEPT_POLL_S = 0.5
# Housekeeping recheck of the stop watcher thread; it only matters when
# serve_forever() returns for another reason than the stop event.
_WATCH_RECHECK_S = 30.0

# Documented fallbacks for tests and a loopback listener with no identity.
# Locally-administered; not a production MAC/DID.
FALLBACK_MAC = "02:00:00:00:00:0a"
DEFAULT_IP = "192.168.1.206"
TEST_IP = "192.0.2.10"
TEST_DEVID = "00000000-0000-0000-0000-000000000010"
DEFAULT_LOCALE = "default"

_TRUE_FLAGS = frozenset({"1", "true", "yes", "on"})
_BIND_ENV = "XH_TBUS_BIND"
_PORT_ENV = "XH_TBUS_PORT"
_TIMEOUT_ENV = "XH_TBUS_TIMEOUT"
_LOCALE_ENV = "XH_MESH_LOCALE"
_SERVE_ENV = "XH_MESH_SERVE"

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
    sys.stderr.write(f"[tbus-netapi] {msg}\n")
    sys.stderr.flush()


def _env_flag(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in _TRUE_FLAGS


def serve_after_join() -> bool:
    """True when meshctl join should keep this listener in-process."""
    return _env_flag(_SERVE_ENV)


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


def _synced_room_locale() -> str:
    """Room name for the local spare DID from synced devInfo.db, or ""."""
    if _ROOT == _DEFAULT_ROOT:
        id_env = (os.environ.get("IDENTITY_DIR") or "").strip()
        dinfo_path = (Path(id_env) / "dinfo.json") if id_env else (_ROOT / "identity" / "current" / "dinfo.json")
    else:
        dinfo_path = _ROOT / "identity" / "current" / "dinfo.json"
    try:
        fd = os.open(dinfo_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return ""
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return ""
        raw = os.read(fd, 65536)
    except OSError:
        return ""
    finally:
        os.close(fd)
    try:
        dinfo = json.loads(raw.decode("utf-8"))
    except (UnicodeError, ValueError, RecursionError):
        return ""
    if not isinstance(dinfo, dict):
        return ""
    raw_did = dinfo.get("did")
    did_str = str(raw_did).strip() if isinstance(raw_did, (int, str)) and not isinstance(raw_did, bool) else ""
    if not did_str or not did_str.isascii() or not did_str.isdigit() or is_production_did(did_str):
        return ""
    data_raw = (os.environ.get("XH_DATA_DIR") or "").strip()
    data_dir = Path(data_raw) if data_raw else (_ROOT / "data")
    db_path = data_dir / "share" / "custom" / "devInfo" / "devInfo.db"
    if not db_path.is_file() or db_path.is_symlink():
        return ""
    uri = f"file:{urllib.parse.quote(str(db_path))}?mode=ro"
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
        return ""
    room = row[0].strip()
    if len(room) >= 2 and room[0] == '"' and room[-1] == '"':
        try:
            parsed = json.loads(room)
            if isinstance(parsed, str):
                room = parsed.strip()
        except ValueError:
            pass
    if not room or len(room) > 64 or any(ord(c) < 32 for c in room):
        return ""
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
        table = {
            "wanmac": self.wanmac,
            "backhauls": self.backhauls,
            "backhauls_qa": self.backhauls_qa,
            "locale": self.locale,
            "devid": self.devid,
            "initted": self.initted,
            "return": self.result,
            "ip": self.ip,
        }
        return {name: table[name] for name in QUIRE_FIELDS}


def load_identity() -> NetapiIdentity:
    """wanmac / ip / devid for a live listener. Tests inject instead."""
    try:
        mac = resolve_re_mac(None, _profile_mac())
    except RuntimeError:
        mac = FALLBACK_MAC
        log("no wanmac from env/profile/identity; using local-admin fallback")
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
    """True when INVOKE `data` names method whc_quire. Never logs `data`."""
    text = "" if data is None else str(data).strip()
    if not text:
        return False
    try:
        obj = json.loads(text)
    except (TypeError, ValueError, json.JSONDecodeError):
        obj = None
    if isinstance(obj, dict) and obj.get("method") == "whc_quire":
        return True
    compact = "".join(text.split())
    return '"method":"whc_quire"' in compact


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
        self._wake_w = None
        self._serving = False
        self._conns: set[socket.socket] = set()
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
                try:
                    self._sock.close()
                except OSError:
                    pass
                self._owned = False
                raise
        self.bind_host, self.port = self._sock.getsockname()[:2]

    def _poke(self) -> None:
        """Wake serve_forever()'s select (no-op when it is not running)."""
        with self._wake_lock:
            wake = self._wake
        if wake is not None:
            wake.poke()

    def close(self) -> None:
        self._stop.set()
        with self._wake_lock:
            serving = self._serving
            conns = list(self._conns)
        self._poke()
        for c in conns:
            try:
                c.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                c.close()
            except OSError:
                pass
        if not serving:
            sock = self._sock
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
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
        done = threading.Event()
        workers: list[threading.Thread] = []
        try:
            with self._wake_lock:
                self._wake = wake
                self._wake_w = wake.w
                self._serving = True
            # close() from another thread may already have closed the
            # listener; settimeout() then raises EBADF, which is a stop.
            sock.settimeout(ACCEPT_POLL_S)
            if stop is not own:
                # An event set by someone else cannot poke the socketpair, so
                # one parked thread does it. It costs no wake-ups while idle.
                def _watch() -> None:
                    while not done.is_set():
                        if stop.wait(_WATCH_RECHECK_S):
                            self._poke()
                            return

                threading.Thread(
                    target=_watch, name="tbus-netapi-stop", daemon=True
                ).start()
            with selectors.DefaultSelector() as sel:
                sel.register(sock, selectors.EVENT_READ)
                if wake.r is not None:
                    sel.register(wake.r, selectors.EVENT_READ)
                while not (stop.is_set() or own.is_set()):
                    try:
                        ready = sel.select()
                    except OSError:
                        break
                    if not any(key.fileobj is sock for key, _ev in ready):
                        wake.drain(64)
                        continue
                    try:
                        conn, _addr = sock.accept()
                    except socket.timeout:
                        continue
                    except OSError:
                        if stop.is_set() or own.is_set():
                            break
                        continue
                    # Counted after accept, not before select(): select() can
                    # sleep for hours, and workers that ended meanwhile must
                    # not count against MAX_WORKERS.
                    workers = [t for t in workers if t.is_alive()]
                    if len(workers) >= MAX_WORKERS:
                        try:
                            conn.close()
                        except OSError:
                            pass
                        continue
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
                        try:
                            conn.close()
                        except OSError:
                            pass
        except (OSError, ValueError):
            pass  # the listener was closed under us: that is a stop
        finally:
            done.set()
            with self._wake_lock:
                self._serving = False
                self._wake = None
                self._wake_w = None
                conns = list(self._conns)
                self._conns.clear()
            for c in conns:
                try:
                    c.close()
                except OSError:
                    pass
            cur_sock = self._sock
            if cur_sock is not None:
                try:
                    cur_sock.close()
                except OSError:
                    pass
                self._sock = None
            wake.close()
        for t in workers:
            t.join(0.1)

    def _handle_safe(self, conn, stop: threading.Event | None = None) -> None:
        eff_stop = stop if stop is not None else getattr(self, "_ext_stop", None)
        with self._wake_lock:
            self._conns.add(conn)
        try:
            self.handle(conn, eff_stop)
        except Exception:
            pass
        finally:
            with self._wake_lock:
                self._conns.discard(conn)
            try:
                conn.close()
            except OSError:
                pass

    def handle(self, conn, stop: threading.Event | None = None) -> None:
        """One accepted client. HELLO first, then LOOKUP/INVOKE until drop."""
        tcp_splice.tune_socket(conn, keepalive=False, nodelay=True)
        conn.settimeout(self.timeout)
        conn.sendall(encode_hello(self.hello_peer))
        while not self._stop.is_set() and (stop is None or not stop.is_set()):
            try:
                msg = read_message(conn, max_blob=MAX_BLOB)
            except (OSError, ValueError, TimeoutError):
                return
            if msg is None:
                return
            if msg.type == MSG_LOOKUP:
                self._on_lookup(conn, msg)
            elif msg.type == MSG_INVOKE:
                self._on_invoke(conn, msg)

    def _on_lookup(self, conn, msg: UbusMessage) -> None:
        path = msg.path()
        if path and path != NETAPI_PATH:
            conn.sendall(encode_status(msg.seq, UBUS_STATUS_NOT_FOUND))
            return
        conn.sendall(
            encode_lookup_reply(
                msg.seq,
                NETAPI_PATH,
                self.obj_id,
                {NETAPI_METHOD_INIT: {"data": BLOBMSG_TYPE_STRING}},
            )
            + encode_status(msg.seq, UBUS_STATUS_OK)
        )

    def _on_invoke(self, conn, msg: UbusMessage) -> None:
        data = msg.invoke_data()
        fields = self.identity.quire_table() if is_whc_quire(data) else None
        peer = msg.peer or self.obj_id
        conn.sendall(
            encode_invoke_data(msg.seq, self.obj_id, fields, peer=peer)
            + encode_status(msg.seq, UBUS_STATUS_OK, obj_id=self.obj_id, peer=peer)
        )


def _escalate(signum: int) -> None:
    try:
        signal.signal(signum, signal.SIG_DFL)
    except (ValueError, OSError):
        pass
    os.kill(os.getpid(), signum)


def _install_signal_handlers(stop: threading.Event) -> None:
    def _handler(signum, _frame):
        if stop.is_set():
            _escalate(signum)
            return
        stop.set()

    for sig in (signal.SIGTERM, signal.SIGINT):
        try:
            signal.signal(sig, _handler)
        except (ValueError, OSError):
            pass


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
    stop = threading.Event()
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
