#!/usr/bin/env python3
"""MIoT-Spec local RPC responder for vendor miio_client on 127.0.0.1:54322.

Mirrors the official BE6500Pro `miio_proxy` + `/usr/bin/miio_spec.sh` role:
opens a persistent non-helper TCP connection to miio_client:54322 (without
sending `_internal.hello`), handles cloud/LAN downlink `get_properties`,
`set_properties`, and `miIO.info` RPCs for the local spare DID, and leaves
siid 7 (central hub) ignored for `miot_central`/`ot_service` — exactly like
`/etc/config/miio_spec` (`config ot '7'; option ignore '1'`).

Never handles requests for the production DID (100000001). Never logs tokens,
keys, bind_key, partner_id, or session secrets.
"""
from __future__ import annotations

import errno
import hashlib
import json
import math
import os
import re
import selectors
import socket
import stat
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

LOOPBACK = "127.0.0.1"
DEFAULT_PORT = 54322
_STOP_CHECK = 1.0
_RECONNECT_SLEEP = 2.0
_MAX_LINE = 64 * 1024
_MAX_OS_RELEASE = 4096
_TRUE_FLAGS = frozenset({"1", "true", "yes", "on"})
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")
_PROGRESS_RE = re.compile(r"download progress:\s*(\d+)/")
_OTA_LOCK = threading.Lock()


def _env_dir(name: str) -> str:
    return (os.environ.get(name) or "").strip()


_LIB_CANDIDATES = (
    _env_dir("XIAOMIHUB_LIB"),
    "/work/lib",
    str(Path(__file__).resolve().parents[1] / "lib"),
)
for _cand in _LIB_CANDIDATES:
    if _cand and (Path(_cand) / "identity_store.py").is_file():
        if _cand not in sys.path:
            sys.path.insert(0, _cand)
        break

from identity_store import (  # noqa: E402
    IdentityStore,
    is_production_did,
    usable_root,
)
from loglimit import RateLimitedLog, flush_all, write_line  # noqa: E402
from miio_info import _advertisable, advertise_ip, firmware_ver, production_gateway  # noqa: E402
import safeio  # noqa: E402
from net import tcp_splice, wake_loop  # noqa: E402

_SHUTDOWN = threading.Event()
_ACTIVE_WAKE_LOCK = threading.Lock()
_ACTIVE_WAKE: wake_loop.WakePipe | None = None
_SESSION_TOKEN_LOCK = threading.Lock()
_SESSION_TOKEN_CACHE: tuple[str, int, str] | None = None


def _safe(value: object, limit: int = 64) -> str:
    text = value if isinstance(value, str) else str(value)
    text = _CTRL_RE.sub(".", text)
    if len(text) > limit:
        return text[:limit] + "..."
    return text or "?"


def log(msg: str) -> None:
    write_line(sys.stderr, f"[miio-spec] {msg}\n")


_rpc_log = RateLimitedLog(log, burst=20, window=60.0)


def close() -> None:
    _SHUTDOWN.set()
    with _ACTIVE_WAKE_LOCK:
        wake = _ACTIVE_WAKE
    if wake is not None:
        wake.poke()


def _identity_root(default: Path) -> Path:
    raw = _env_dir("IDENTITY_DIR")
    if not raw:
        return default
    root = usable_root(raw)
    return root if root is not None else default


def _local_session_token(did: str) -> str:
    """Deterministic 32-hex local token for siid=8/piid=1 (never logged)."""
    global _SESSION_TOKEN_CACHE
    pid = os.getpid()
    cached = _SESSION_TOKEN_CACHE
    if cached is not None and cached[0] == did and cached[1] == pid:
        return cached[2]
    seed = f"xiaomihub-spec-8-1:{did}:{pid}".encode("utf-8")
    tok = hashlib.sha256(seed).hexdigest()[:32]
    with _SESSION_TOKEN_LOCK:
        _SESSION_TOKEN_CACHE = (did, pid, tok)
    return tok


class SpecSession:
    """Answers MIoT-Spec get_properties / set_properties / miIO.info."""

    def __init__(self, store: IdentityStore):
        self.store = store
        self._led_on = True
        self._rate_cfg = ""
        self._did_sig: tuple | None = None
        self._did_cached = ""
        self._dinfo_cached: dict = {}

    @staticmethod
    def _file_sig(p: Path | None) -> tuple | None:
        if p is None:
            return None
        try:
            st = os.lstat(p)
        except OSError:
            return None
        if not stat.S_ISREG(st.st_mode):
            return None
        return (st.st_dev, st.st_ino, int(st.st_mtime_ns), st.st_size)

    def _cached_dinfo(self) -> dict:
        sig = (
            self._file_sig(getattr(self.store, "dinfo_path", None)),
            self._file_sig(getattr(self.store, "secrets_path", None)),
        )
        if sig[0] is not None and sig == self._did_sig:
            return self._dinfo_cached
        info = self.store.dinfo()
        info_dict = info if isinstance(info, dict) else {}
        did = info_dict.get("did")
        if isinstance(did, int) and not isinstance(did, bool):
            did = str(did)
        if not isinstance(did, str):
            res = ""
        else:
            did = did.strip()
            res = "" if (not did or is_production_did(did)) else did
        self._did_cached = res
        if sig[0] is not None:
            self._did_sig = sig
            self._dinfo_cached = info_dict
        return info_dict

    def _local_did(self) -> str:
        try:
            self._cached_dinfo()
        except Exception:
            return ""
        return self._did_cached

    def _get_prop(self, did: str, siid: int, piid: int) -> dict:
        base: dict = {"did": did, "siid": siid, "piid": piid}
        if siid == 2:
            if piid in (1, 2):
                return {**base, "value": 0, "code": 0}
            if piid == 3:
                return {**base, "value": 1, "code": 0}
            if piid == 20:
                return {**base, "value": "[]", "code": 0}
            if piid == 24:
                return {**base, "value": self._rate_cfg, "code": 0}
        elif siid == 5:
            if piid == 1:
                return {**base, "value": bool(self._led_on), "code": 0}
        elif siid == 8:
            if piid == 1:
                return {**base, "value": _local_session_token(did), "code": 0}
        return {**base, "code": -4001}

    def _set_prop(self, did: str, siid: int, piid: int, value: object) -> dict:
        base: dict = {"did": did, "siid": siid, "piid": piid}
        if siid == 5 and piid == 1 and isinstance(value, bool):
            self._led_on = value
            return {**base, "code": 0}
        if siid == 2 and piid == 24 and isinstance(value, str):
            self._rate_cfg = value[:256]
            return {**base, "code": 0}
        return {**base, "code": -4001}

    def reply_for(self, req: dict) -> dict | None:
        if not isinstance(req, dict):
            return None
        req_id = req.get("id")
        method = req.get("method")
        if not isinstance(method, str) or req_id is None:
            return None
        if method.startswith(("_internal.", "local.")):
            return None
        local_did = self._local_did()
        if not local_did:
            return None

        if method == "get_properties":
            params = req.get("params")
            if not isinstance(params, list) or not params:
                return None
            out = []
            tags = []
            for item in params:
                if not isinstance(item, dict):
                    continue
                did = str(item.get("did") or "").strip()
                siid = item.get("siid")
                piid = item.get("piid")
                if did != local_did or not isinstance(siid, int) or not isinstance(piid, int):
                    return None
                if siid == 7:
                    # siid 7 belongs to miot_central (etc/config/miio_spec ignore=1)
                    return None
                tags.append(f"{siid}.{piid}")
                out.append(self._get_prop(did, siid, piid))
            if not out:
                return None
            _rpc_log(f"rx get_properties id={_safe(req_id)} props={','.join(tags[:8])}")
            return {"id": req_id, "result": out}

        if method == "set_properties":
            params = req.get("params")
            if not isinstance(params, list) or not params:
                return None
            out = []
            tags = []
            for item in params:
                if not isinstance(item, dict):
                    continue
                did = str(item.get("did") or "").strip()
                siid = item.get("siid")
                piid = item.get("piid")
                if did != local_did or not isinstance(siid, int) or not isinstance(piid, int):
                    return None
                if siid == 7:
                    return None
                tags.append(f"{siid}.{piid}")
                out.append(self._set_prop(did, siid, piid, item.get("value")))
            if not out:
                return None
            _rpc_log(f"rx set_properties id={_safe(req_id)} props={','.join(tags[:8])}")
            return {"id": req_id, "result": out}

        if method == "miIO.info":
            info = self._cached_dinfo()
            _rpc_log(f"rx miIO.info id={_safe(req_id)}")
            return {
                "id": req_id,
                "result": {
                    "life": 1000,
                    "model": str(info.get("model") or "xiaomi.router.rd08"),
                    "mac": str(info.get("mac") or ""),
                    "fw_ver": firmware_ver(),
                    "hw_ver": "Linux",
                    "netif": {
                        "localIp": _advertisable(os.environ.get("SIDECAR_LAN_IP"))
                        or advertise_ip(),
                        "mask": "255.255.255.0",
                        "gw": production_gateway(),
                    },
                },
            }

        _rpc_log(f"rx passthrough method={_safe(method)} id={_safe(req_id)}")
        return None


def _valid_req_id(val: object) -> bool:
    if isinstance(val, int):
        return True
    if isinstance(val, str):
        return True
    if isinstance(val, float):
        return math.isfinite(val)
    return False


def _encode(body: dict) -> bytes:
    return (json.dumps(body, separators=(",", ":"), allow_nan=False) + "\n").encode("utf-8")


def _decode_utf8_prefix(buf: bytes) -> tuple[str, bytes]:
    # Trim up to 3 trailing incomplete UTF-8 bytes rather than corrupting split runes.
    for trim in range(min(4, len(buf) + 1)):
        head = buf[: len(buf) - trim] if trim else buf
        try:
            return head.decode("utf-8", errors="strict"), (buf[len(buf) - trim :] if trim else b"")
        except UnicodeDecodeError:
            continue
    return buf.decode("utf-8", errors="replace"), b""


_JSON_DECODER = json.JSONDecoder()


def _extract_objects(buf: bytes) -> tuple[list[dict], bytes]:
    """Extract complete newline-delimited or concatenated JSON objects."""
    objs: list[dict] = []
    dec = _JSON_DECODER
    text, utf8_tail = _decode_utf8_prefix(buf)
    pos = 0
    n = len(text)
    while pos < n:
        while pos < n and text[pos] in " \t\r\n":
            pos += 1
        if pos >= n:
            return objs, utf8_tail
        try:
            obj, end = dec.raw_decode(text, pos)
        except json.JSONDecodeError:
            nl = text.find("\n", pos)
            if nl >= 0:
                pos = nl + 1
                continue
            # Wait for more bytes unless buffer is garbage over limit.
            break
        except (ValueError, RecursionError):
            nl = text.find("\n", pos)
            if nl < 0:
                return objs, b""
            pos = nl + 1
            continue
        if isinstance(obj, dict):
            objs.append(obj)
        pos = end
    return objs, text[pos:].encode("utf-8") + utf8_tail


def _native_ota_enabled() -> bool:
    return _env_dir("XH_NATIVE_OTA_HANDLER").lower() in _TRUE_FLAGS


def _miot_rootfs() -> Path:
    raw = _env_dir("XH_MIOT_ROOTFS")
    return Path(raw) if raw else Path("/opt/miot_rootfs")


def _default_os_release_paths() -> tuple[Path, Path]:
    rootfs = _miot_rootfs()
    return (rootfs / "usr" / "lib" / "os-release", rootfs / "etc" / "os-release")


def read_central_pack_version(os_release: Path | tuple[Path, ...] | None = None) -> str:
    """Read XIAOMI_VERSION (stripped of leading 'v') with bounded O_NOFOLLOW read."""
    if os_release is None:
        paths: tuple[Path, ...] = _default_os_release_paths()
    else:
        paths = (os_release,) if isinstance(os_release, Path) else os_release
    raw = b""
    for path in paths:
        data = safeio.read_bytes_capped(
            path,
            _MAX_OS_RELEASE,
            follow_symlinks=False,
            nonblock=True,
            truncate=True,
        )
        if data:
            raw = data
            break
    for line in raw.decode("utf-8", "replace").splitlines():
        if line.startswith("XIAOMI_VERSION="):
            ver = line.split("=", 1)[1].strip().strip('"').lstrip("v")
            if ver and all(c.isalnum() or c in "._-" for c in ver):
                return ver[:32]
    return ""


def _send_ot_rpc(host: str, port: int, body: dict) -> None:
    try:
        s = socket.create_connection((host, port), timeout=3.0)
    except OSError:
        return
    try:
        s.sendall(_encode(body))
    except OSError:
        pass
    finally:
        try:
            s.close()
        except OSError:
            pass


def _unix_sock_alive(path: Path) -> bool:
    if not path.exists():
        return False
    probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        probe.settimeout(0.5)
        probe.connect(str(path))
        return True
    except OSError:
        return False
    finally:
        try:
            probe.close()
        except OSError:
            pass


def _run_on_demand_ota(req: dict, host: str, port: int) -> None:
    """Run official miio_ota reusing live MIPS mosquitto or an ephemeral one."""
    if not _OTA_LOCK.acquire(blocking=False):
        log("ota already in progress; ignoring duplicate request")
        return
    mosq_proc = None
    proc = None
    rootfs = _miot_rootfs()
    sock_file = rootfs / "tmp" / "mosquitto.sock"
    mosq_conf: Path | None = None
    reused_mosq = False
    try:
        req_id = req.get("id", 1)
        log(f"on-demand OTA starting id={_safe(req_id)}")
        _send_ot_rpc(host, port, {"id": 92001, "method": "props", "params": {"ota_state": "downloading", "ota_progress": 0}})

        sock_file.parent.mkdir(parents=True, exist_ok=True)
        reused_mosq = _unix_sock_alive(sock_file)
        if not reused_mosq:
            try:
                sock_file.unlink()
            except OSError:
                pass
            cfd, cname = tempfile.mkstemp(prefix="xh_ota_mosq_", suffix=".conf", dir="/tmp")
            mosq_conf = Path(cname)
            try:
                os.fchmod(cfd, 0o600)
                with os.fdopen(cfd, "w", encoding="utf-8") as cfp:
                    cfd = -1
                    cfp.write(f"listener 0 {sock_file}\nallow_anonymous true\nlog_dest none\n")
            except BaseException:
                if cfd >= 0:
                    try:
                        os.close(cfd)
                    except OSError:
                        pass
                raise
            mosq_proc = subprocess.Popen(
                ["/usr/sbin/mosquitto", "-c", str(mosq_conf)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            deadline = time.monotonic() + 5.0
            while not sock_file.exists() and time.monotonic() < deadline:
                time.sleep(0.05)

        raw_msg = json.dumps(req, separators=(",", ":"), ensure_ascii=False)
        ota_env = dict(os.environ)
        ota_env.setdefault("MALLOC_ARENA_MAX", "1")
        ota_env.setdefault("QEMU_STACK_SIZE", "524288")
        proc = subprocess.Popen(
            [
                "chroot",
                str(rootfs),
                "/usr/bin/miio_ota.sh",
                raw_msg,
                str(req_id),
                "local/ot/rpcResponse",
            ],
            env=ota_env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
        )
        last_pct = -1
        rpc_seq = 92002
        ota_deadline = time.monotonic() + 300.0
        if proc.stdout is not None:
            sel = selectors.DefaultSelector()
            try:
                sel.register(proc.stdout, selectors.EVENT_READ)
                while True:
                    rem = ota_deadline - time.monotonic()
                    if rem <= 0:
                        raise TimeoutError("miio_ota.sh timeout")
                    if not sel.select(timeout=min(5.0, rem)):
                        if proc.poll() is not None:
                            break
                        continue
                    line_b = proc.stdout.readline(1024)
                    if not line_b:
                        break
                    line = line_b.decode("utf-8", "replace")
                    m = _PROGRESS_RE.search(line)
                    if m:
                        pct = min(98, int(m.group(1)))
                        if pct >= last_pct + 10 or pct == 98:
                            last_pct = pct
                            _send_ot_rpc(
                                host,
                                port,
                                {"id": rpc_seq, "method": "props", "params": {"ota_state": "downloading", "ota_progress": pct}},
                            )
                            rpc_seq += 1
            finally:
                sel.close()
        rc = proc.wait(timeout=max(1.0, ota_deadline - time.monotonic()))
        if rc == 0:
            _send_ot_rpc(host, port, {"id": rpc_seq, "method": "props", "params": {"ota_state": "installing"}})
            import centralctl_peer  # noqa: E402

            dest = centralctl_peer.write_request("/data/ota_package.tar.xz")
            log(f"on-demand OTA verified; wrote {dest.name}")
        else:
            log(f"on-demand OTA failed rc={rc}")
            _send_ot_rpc(host, port, {"id": rpc_seq, "method": "props", "params": {"ota_state": "failed"}})
    except Exception as exc:  # noqa: BLE001
        log(f"on-demand OTA error: {type(exc).__name__}: {exc}")
        _send_ot_rpc(host, port, {"id": 92099, "method": "props", "params": {"ota_state": "failed"}})
    finally:
        if proc is not None:
            if proc.poll() is None:
                try:
                    proc.terminate()
                    proc.wait(timeout=2.0)
                except Exception:
                    try:
                        proc.kill()
                        proc.wait(timeout=1.0)
                    except Exception:
                        pass
            if proc.stdout is not None:
                try:
                    proc.stdout.close()
                except OSError:
                    pass
        if mosq_proc is not None and mosq_proc.poll() is None:
            try:
                mosq_proc.terminate()
                mosq_proc.wait(timeout=2.0)
            except Exception:
                try:
                    mosq_proc.kill()
                    mosq_proc.wait(timeout=1.0)
                except Exception:
                    pass
        if not reused_mosq:
            try:
                sock_file.unlink()
            except OSError:
                pass
        if mosq_conf is not None:
            try:
                mosq_conf.unlink()
            except OSError:
                pass
        _OTA_LOCK.release()


def _announce_online_delayed(
    host: str,
    port: int,
    stop: threading.Event,
    os_release: Path | tuple[Path, ...] | None = None,
    delay_s: float = 5.0,
) -> None:
    """Wait briefly for miio_client cloud online, then report idle + version."""
    if stop.wait(delay_s):
        return
    ver = read_central_pack_version(os_release)
    _send_ot_rpc(host, port, {"id": 91001, "method": "props", "params": {"ota_state": "idle"}})
    if ver:
        _send_ot_rpc(
            host,
            port,
            {
                "id": 91002,
                "method": "_sync.set_extra_data",
                "params": {"data": {"app_version.central_software_pack": ver}},
            },
        )
        log(f"announced central_software_pack={ver} ota_state=idle")


def _usable_fileno(sock: object) -> bool:
    return tcp_splice.usable_fileno(sock)


def serve_forever(
    store: IdentityStore,
    host: str = LOOPBACK,
    port: int = DEFAULT_PORT,
    shutdown: threading.Event | None = None,
) -> None:
    global _ACTIVE_WAKE
    stop = shutdown if shutdown is not None else _SHUTDOWN
    session = SpecSession(store)
    native_ota = _native_ota_enabled()
    announced = False
    wake = wake_loop.WakePipe()
    with _ACTIVE_WAKE_LOCK:
        _ACTIVE_WAKE = wake

    unbind_stop = lambda: None  # noqa: E731
    if stop is not _SHUTDOWN or threading.current_thread() is threading.main_thread():
        unbind_stop = wake_loop.bind_stop_wake(stop, wake.poke, name="miio-spec-stop")
    try:
        reconn_s = _RECONNECT_SLEEP
        while not stop.is_set():
            sock = None
            sel = None
            handled = False
            wr = wake.r
            try:
                sock = socket.create_connection((host, port), timeout=5.0)
                has_fd = _usable_fileno(sock) and wr is not None
                if has_fd:
                    tcp_splice.tune_socket(sock, keepalive=True, nodelay=True)
                    sock.settimeout(5.0)
                    sel = selectors.DefaultSelector()
                    sel.register(sock, selectors.EVENT_READ)
                    assert wr is not None
                    sel.register(wr, selectors.EVENT_READ)
                else:
                    sock.settimeout(_STOP_CHECK)
                log(f"connected {host}:{port}")
                if native_ota and not announced and session._local_did():
                    announced = True
                    threading.Thread(
                        target=_announce_online_delayed,
                        args=(host, port, stop),
                        name="miio-spec-announce",
                        daemon=True,
                    ).start()
                buf = b""
                while not stop.is_set():
                    if sel is not None:
                        events = sel.select(timeout=None)
                        sock_ready = False
                        for key, _mask in events:
                            if key.fileobj is wr:
                                wake.drain()
                            else:
                                sock_ready = True
                        if stop.is_set():
                            break
                        if not sock_ready:
                            continue
                    try:
                        chunk = sock.recv(16384)
                    except TimeoutError:
                        continue
                    except OSError as exc:
                        if exc.errno == errno.EINTR:
                            continue
                        break
                    if not chunk:
                        break
                    buf += chunk
                    if len(buf) > _MAX_LINE:
                        buf = b""
                        continue
                    msgs, buf = _extract_objects(buf)
                    for req in msgs:
                        if not _valid_req_id(req.get("id")):
                            continue
                        handled = True
                        reconn_s = _RECONNECT_SLEEP
                        if native_ota and req.get("method") == "miIO.ota_central" and session._local_did():
                            sock.sendall(_encode({"id": req["id"], "result": ["ok"]}))
                            threading.Thread(
                                target=_run_on_demand_ota,
                                args=(req, host, port),
                                name="on-demand-ota",
                                daemon=True,
                            ).start()
                            continue
                        resp = session.reply_for(req)
                        if resp is not None:
                            sock.sendall(_encode(resp))
            except (OSError, ValueError, RecursionError):
                pass
            finally:
                if sel is not None:
                    try:
                        sel.close()
                    except Exception:
                        pass
                if sock is not None:
                    try:
                        sock.close()
                    except OSError:
                        pass
            if stop.wait(reconn_s):
                break
            if not handled and reconn_s >= 0.5:
                reconn_s = min(30.0, reconn_s * 2.0)
            else:
                reconn_s = _RECONNECT_SLEEP
    finally:
        unbind_stop()
        with _ACTIVE_WAKE_LOCK:
            if _ACTIVE_WAKE is wake:
                _ACTIVE_WAKE = None
        wake.close()
        flush_all()


USAGE = """usage: miio_spec_responder.py   (takes no arguments)
MIoT-Spec local RPC responder and on-demand OTA handler for miio_client:54322."""
_HELP_WORDS = ("-h", "--help", "help")


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else list(argv)
    if args:
        if len(args) == 1 and args[0] in _HELP_WORDS:
            write_line(sys.stdout, USAGE + "\n")
            return 0
        write_line(sys.stderr, f"miio_spec_responder.py: unexpected argument '{args[0]}'\n")
        write_line(sys.stderr, USAGE + "\n")
        return 2
    root = _identity_root(Path(__file__).resolve().parents[1] / "identity" / "current")
    store = IdentityStore(root)
    port_raw = _env_dir("MIIO_CLIENT_PORT")
    port = int(port_raw) if port_raw.isascii() and port_raw.isdigit() else DEFAULT_PORT
    serve_forever(store, LOOPBACK, port, _SHUTDOWN)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
