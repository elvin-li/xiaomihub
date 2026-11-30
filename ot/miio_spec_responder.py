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
import os
import re
import socket
import subprocess
import sys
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
_DEFAULT_OS_RELEASE = (
    Path("/opt/miot_rootfs/usr/lib/os-release"),
    Path("/opt/miot_rootfs/etc/os-release"),
)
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

_SHUTDOWN = threading.Event()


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


def _identity_root(default: Path) -> Path:
    raw = _env_dir("IDENTITY_DIR")
    if not raw:
        return default
    root = usable_root(raw)
    return root if root is not None else default


def _local_session_token(did: str) -> str:
    """Deterministic 32-hex local token for siid=8/piid=1 (never logged)."""
    seed = f"xiaomihub-spec-8-1:{did}:{os.getpid()}".encode("utf-8")
    return hashlib.sha256(seed).hexdigest()[:32]


class SpecSession:
    """Answers MIoT-Spec get_properties / set_properties / miIO.info."""

    def __init__(self, store: IdentityStore):
        self.store = store
        self._led_on = True
        self._rate_cfg = ""

    def _local_did(self) -> str:
        try:
            info = self.store.dinfo()
        except Exception:
            return ""
        did = info.get("did")
        if isinstance(did, int) and not isinstance(did, bool):
            did = str(did)
        if not isinstance(did, str):
            return ""
        did = did.strip()
        if not did or is_production_did(did):
            return ""
        return did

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
        if method.startswith("_internal.") or method.startswith("local."):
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
            info = self.store.dinfo()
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


def _encode(body: dict) -> bytes:
    return (json.dumps(body, separators=(",", ":"), allow_nan=False) + "\n").encode("utf-8")


def _extract_objects(buf: bytes) -> tuple[list[dict], bytes]:
    """Extract complete newline-delimited or concatenated JSON objects."""
    objs: list[dict] = []
    dec = json.JSONDecoder()
    text = buf.decode("utf-8", errors="replace")
    pos = 0
    n = len(text)
    while pos < n:
        while pos < n and text[pos] in " \t\r\n":
            pos += 1
        if pos >= n:
            return objs, b""
        try:
            obj, end = dec.raw_decode(text, pos)
        except json.JSONDecodeError:
            # Wait for more bytes unless buffer is garbage over limit.
            break
        if isinstance(obj, dict):
            objs.append(obj)
        pos = end
    return objs, text[pos:].encode("utf-8")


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
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    raw = b""
    for path in paths:
        try:
            fd = os.open(path, flags)
        except OSError:
            continue
        try:
            raw = os.read(fd, _MAX_OS_RELEASE)
        except OSError:
            raw = b""
        finally:
            try:
                os.close(fd)
            except OSError:
                pass
        if raw:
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


def _run_on_demand_ota(req: dict, host: str, port: int) -> None:
    """Run official miio_ota with an ephemeral native mosquitto, then stop it."""
    if not _OTA_LOCK.acquire(blocking=False):
        log("ota already in progress; ignoring duplicate request")
        return
    mosq_proc = None
    rootfs = _miot_rootfs()
    sock_file = rootfs / "tmp" / "mosquitto.sock"
    mosq_conf = Path("/tmp/xh_ota_mosq.conf")
    try:
        req_id = req.get("id", 1)
        log(f"on-demand OTA starting id={_safe(req_id)}")
        _send_ot_rpc(host, port, {"id": 92001, "method": "props", "params": {"ota_state": "downloading", "ota_progress": 0}})

        sock_file.parent.mkdir(parents=True, exist_ok=True)
        try:
            sock_file.unlink()
        except OSError:
            pass
        mosq_conf.write_text(
            f"listener 0 {sock_file}\nallow_anonymous true\nlog_dest none\n",
            encoding="utf-8",
        )
        mosq_proc = subprocess.Popen(
            ["/usr/sbin/mosquitto", "-c", str(mosq_conf)],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        deadline = time.monotonic() + 5.0
        while not sock_file.exists() and time.monotonic() < deadline:
            time.sleep(0.05)

        raw_msg = json.dumps(req, separators=(",", ":"), ensure_ascii=False)
        proc = subprocess.Popen(
            [
                "chroot",
                str(rootfs),
                "/usr/bin/miio_ota.sh",
                raw_msg,
                str(req_id),
                "local/ot/rpcResponse",
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        last_pct = -1
        rpc_seq = 92002
        if proc.stdout is not None:
            while True:
                line = proc.stdout.readline(1024)
                if not line:
                    break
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
        rc = proc.wait(timeout=300)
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
        if mosq_proc is not None and mosq_proc.poll() is None:
            try:
                mosq_proc.terminate()
                mosq_proc.wait(timeout=2.0)
            except Exception:
                try:
                    mosq_proc.kill()
                except Exception:
                    pass
        try:
            sock_file.unlink()
        except OSError:
            pass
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


def serve_forever(
    store: IdentityStore,
    host: str = LOOPBACK,
    port: int = DEFAULT_PORT,
    shutdown: threading.Event | None = None,
) -> None:
    stop = shutdown if shutdown is not None else _SHUTDOWN
    session = SpecSession(store)
    native_ota = _native_ota_enabled()
    announced = False
    try:
        while not stop.is_set():
            sock = None
            try:
                sock = socket.create_connection((host, port), timeout=5.0)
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
                    try:
                        chunk = sock.recv(4096)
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
                        if native_ota and req.get("method") == "miIO.ota_central" and req.get("id") is not None and session._local_did():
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
            except OSError:
                pass
            finally:
                if sock is not None:
                    try:
                        sock.close()
                    except OSError:
                        pass
            stop.wait(_RECONNECT_SLEEP)
    finally:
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
