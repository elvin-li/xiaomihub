#!/usr/bin/env python3
"""In-container Apple `mDNSResponder` (`/var/run/mdnsd`) UDS bridge for `central_service`.

Implements the `libdns_sd.so.1` IPC wire protocol (`VERSION = 1`, 28-byte
`ipc_msg_hdr` + `SCM_RIGHTS` error sockets) so chroot `central_service` sees
LAN `_miot-central._tcp` peers from `<data_dir>/local/live-peers.json` and
persists `DNSServiceRegister` state to `<data_dir>/local/central-register.json`.
"""
from __future__ import annotations

import base64
import contextlib
import ipaddress
import json
import os
import re
import selectors
import signal
import socket
import stat
import struct
import sys
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path((os.environ.get("XIAOMIHUB_ROOT") or "").strip() or Path(__file__).resolve().parents[1])
for _p in (ROOT / "lib", ROOT / "ot", ROOT):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import hubconf
from loglimit import KeyedRateLimiter, write_line
from net import wake_loop
import safeio

USAGE = """usage: dnssd_bridge.py   (takes no arguments)
In-container /var/run/mdnsd IPC bridge for Xiaomi central_service."""
_HELP_WORDS = ("-h", "--help", "help")
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")
_SAFE_INST_RE = re.compile(r"^[A-Za-z0-9_-]{1,63}$")

IPC_VERSION = 1
HDR_FMT = ">IIII8sI"
HDR_LEN = 28
IPC_FLAGS_NOREPLY = 1

OP_CONNECTION = 1
OP_REG_SERVICE = 5
OP_BROWSE = 6
OP_RESOLVE = 7
OP_GET_HOST = 15
OP_CANCEL = 63

REPLY_REG_SERVICE = 65
REPLY_BROWSE = 66
REPLY_RESOLVE = 67
REPLY_GET_HOST = 72

FLAGS_MORE_COMING = 0x1
FLAGS_ADD = 0x2

_MAX_PAYLOAD = 16 * 1024
_MAX_CLIENTS = 16
_PEER_POLL_S = 2.0
_MAX_CLIENT_BROWSERS = 64
_MAX_OUT = 256 * 1024  # queued reply bytes per client before it is dropped as a non-reader
_STALL_S = 2.0  # how long a client may leave a reply unread, or hold back the last byte of a request


def log(msg: str) -> None:
    clean = _CTRL_RE.sub(".", msg)
    write_line(sys.stderr, f"[dnssd-bridge] {clean}\n")


_LOG_RL_S = 30.0
_LOG_RL_MAX_KEYS = 64
_log_rl = KeyedRateLimiter(lambda msg: log(msg), max_keys=_LOG_RL_MAX_KEYS)
_log_rl_last = _log_rl._last
log_rate_limited = _log_rl


def _default_uds_path() -> Path:
    env_p = (os.environ.get("XH_DNSSD_UDS_PATH") or "").strip()
    if env_p:
        return Path(env_p)
    rootfs = (os.environ.get("XH_MIOT_ROOTFS") or "").strip()
    base = Path(rootfs) if rootfs else Path("/opt/miot_rootfs")
    # /var/run inside central_software_pack symlinks to ../run
    return base / "run" / "mdnsd"


def _eth0_ifindex() -> int:
    try:
        idx = socket.if_nametoindex("eth0")
        if idx > 0:
            return idx
    except OSError:
        pass
    return 2


def _close_fd(fd: int) -> None:
    if fd >= 0:
        with contextlib.suppress(OSError):
            os.close(fd)


_PEERS_CAP = 32768


def _is_nonempty_regular_file(path: Path) -> bool:
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISREG(st.st_mode) and st.st_size > 0


def _valid_port(port: object) -> bool:
    return isinstance(port, int) and not isinstance(port, bool) and 1 <= port <= 65535


def _peer_entry(item: dict, inst: str, ip: str, port: int) -> dict:
    return {
        "instance": inst,
        "host": str(item.get("host") or f"{inst}.local.").replace("\x00", "").strip(),
        "ip": ip,
        "port": port,
        "profile": str(item.get("profile") or "").strip(),
        "did": item.get("did", 0),
        "mid": str(item.get("mid") or "").strip(),
        "priority": str(item.get("priority") or "192.0.0").strip(),
        "role_byte": item.get("role_byte", 0x14),
    }


def load_live_peers(data_dir: Path) -> dict[str, dict]:
    """Load `live-peers.json` (with fallback to `live-primary.json`)."""
    return load_live_peers_checked(data_dir)[0]


def load_live_peers_checked(data_dir: Path) -> tuple[dict[str, dict], str | None]:
    """Load peers plus any rejection reason (None when valid)."""
    bad: str | None = None
    peers: dict[str, dict] = {}
    peers_path = data_dir / "local" / "live-peers.json"
    raw = safeio.read_bytes_capped(peers_path, _PEERS_CAP + 1, truncate=True) or b""
    if len(raw) > _PEERS_CAP:
        # Reject oversize files so a truncated document does not read as "no peers"
        raw = b""
        bad = f"live-peers.json is larger than {_PEERS_CAP} bytes"
    elif not raw and _is_nonempty_regular_file(peers_path):
        bad = "live-peers.json exists but could not be read"
    if raw:
        try:
            doc = json.loads(raw.decode("utf-8"))
        except Exception:
            doc = None
            bad = "live-peers.json is not valid JSON"
        if isinstance(doc, dict) and isinstance(doc.get("peers"), list):
            for item in doc["peers"]:
                if not isinstance(item, dict):
                    continue
                inst = str(item.get("instance") or "").replace("\x00", "").strip()
                ip = str(item.get("ip") or "").strip()
                port = item.get("port", 18883)
                if not inst or not ip:
                    continue
                try:
                    ipaddress.IPv4Address(ip)
                except ValueError:
                    continue
                peers[inst] = _peer_entry(item, inst, ip, port if _valid_port(port) else 18883)
            return peers, bad
        if doc is not None and bad is None:
            bad = "live-peers.json has invalid structure"

    # Fallback if only live-primary.json exists before first live-peers flush
    raw_pri = safeio.read_bytes_capped(data_dir / "local" / "live-primary.json", 4096, truncate=True) or b""
    if raw_pri:
        try:
            item = json.loads(raw_pri.decode("utf-8"))
        except Exception:
            item = None
            if bad is None:
                bad = "live-primary.json is not valid JSON"
        if isinstance(item, dict):
            inst = str(item.get("instance") or "").replace("\x00", "").strip()
            ip = str(item.get("ip") or "").strip()
            port = item.get("port", 18883)
            ip_ok = False
            if ip:
                try:
                    ipaddress.IPv4Address(ip)
                    ip_ok = True
                except ValueError:
                    ip_ok = False
            if inst and ip and not ip_ok:
                if bad is None:
                    bad = "live-primary.json has an invalid ip"
            elif inst and ip and not _valid_port(port):
                bad = "live-primary.json has an invalid port"
            elif inst and ip:
                peers[inst] = _peer_entry(item, inst, ip, port)
        elif item is not None and bad is None:
            bad = "live-primary.json has invalid structure"
    return peers, bad


def synthesize_profile_b64(peer: dict) -> str:
    """Reconstruct 23-byte Xiaomi `profile=` base64 if missing in legacy JSON."""
    prof = str(peer.get("profile") or "").strip()
    if prof:
        return prof
    try:
        role_b = int(peer.get("role_byte", 0x14)) & 0xFF
        did = int(peer.get("did", 0)) & 0xFFFFFFFF
        mid_hex = str(peer.get("mid") or "")
        mid = bytes.fromhex(mid_hex) if len(mid_hex) == 16 else b"\x00" * 8
        p_parts = [int(x) & 0xFF for x in str(peer.get("priority") or "192.0.0").split(".")[:3]]
        while len(p_parts) < 3:
            p_parts.append(0)
        blob = bytes([role_b, 0, 0, 0, 0]) + struct.pack(">I", did) + mid + bytes(p_parts) + b"\x10\x00\x02"
        return base64.b64encode(blob).decode("ascii")
    except Exception:
        return ""


def _get_cstr(buf: bytes, pos: int) -> tuple[str, int]:
    end = buf.find(b"\x00", pos)
    if end < 0:
        return buf[pos:].decode("utf-8", "replace"), len(buf)
    return buf[pos:end].decode("utf-8", "replace"), end + 1


def _put_cstr(text: str) -> bytes:
    return text.encode("utf-8") + b"\x00"


_BROWSE_SUFFIX = _put_cstr("_miot-central._tcp.") + _put_cstr("local.")


def _extract_txt_profile(txt: bytes) -> str:
    pos = 0
    n = len(txt)
    while pos < n:
        ln = txt[pos]
        pos += 1
        if pos + ln > n:
            break
        kv = txt[pos : pos + ln].decode("utf-8", "replace")
        pos += ln
        if kv.startswith("profile="):
            return kv.split("=", 1)[1].strip()
    return ""


def _build_reply(op: int, ctx: bytes, cb_flags: int, cb_ifi: int, cb_err: int, body: bytes) -> bytes:
    payload = struct.pack(">IIi", cb_flags & 0xFFFFFFFF, cb_ifi & 0xFFFFFFFF, cb_err) + body
    hdr = struct.pack(HDR_FMT, IPC_VERSION, len(payload), 0, op, ctx, 0)
    return hdr + payload


def _peer_sig(peer: dict) -> tuple[str, int, str]:
    return (
        str(peer.get("ip") or ""),
        int(peer.get("port", 18883)),
        synthesize_profile_b64(peer),
    )


_DC_SLOTS = {"slots": True} if sys.version_info >= (3, 10) else {}


@dataclass(**_DC_SLOTS)
class _BrowseSub:
    ctx: bytes
    regtype: str
    domain: str
    known: dict[str, tuple[str, int, str]] = field(default_factory=dict)


@dataclass(**_DC_SLOTS)
class _ClientConn:
    sock: socket.socket
    conn_id: int
    shared: bool = False
    buf: bytearray = field(default_factory=bytearray)
    browsers: dict[bytes, _BrowseSub] = field(default_factory=dict)
    out: bytearray = field(default_factory=bytearray)  # reply bytes the socket did not take yet
    out_since: float = 0.0  # monotonic time of the last progress on `out`
    writing: bool = False  # registered for EVENT_WRITE
    scm_since: float | None = None  # waiting for the SCM_RIGHTS byte of a request


class DnssdBridgeServer:
    """Event-driven `/var/run/mdnsd` UDS server for `central_service`."""

    def __init__(self, uds_path: Path | None = None, data_dir: Path | None = None) -> None:
        self.uds_path = uds_path if uds_path is not None else _default_uds_path()
        self.data_dir = data_dir if data_dir is not None else safeio.data_dir(ROOT)
        self.ifindex = _eth0_ifindex()
        self._srv: socket.socket | None = None
        self._wake_lock = threading.Lock()
        self._wake_r: socket.socket | None = None
        self._wake_w: socket.socket | None = None
        self._closed = False
        self._clients: dict[int, _ClientConn] = {}
        self._next_id = 1
        self._reg_owner: tuple[int, bytes] | None = None
        self._peers: dict[str, dict] = {}
        self._peers_good = False  # True once a peers input was read without complaint
        self._peers_sig: tuple[int, int, int] | None = None
        self._pri_ip_sig: tuple[int, int, int] | None = None
        self._pri_ip_cached = ""
        self._sel: selectors.BaseSelector | None = None

    @property
    def reg_file(self) -> Path:
        return self.data_dir / "local" / "central-register.json"

    def close(self) -> None:
        with self._wake_lock:
            self._closed = True
            wake_w = self._wake_w
        if wake_w is not None:
            try:
                wake_w.send(b"\x01")
            except OSError:
                pass

    def _send_quiet(self, client: _ClientConn, data: bytes) -> bool:
        """Send without ever blocking the event loop; what the socket does not take is queued."""
        if not data:
            return True
        if not client.out:
            try:
                sent = client.sock.send(data)
            except (BlockingIOError, InterruptedError):
                sent = 0
            except OSError:
                return False
            data = data[sent:]
            if not data:
                return True
        if self._sel is None or len(client.out) + len(data) > _MAX_OUT:
            return False
        if not client.out:
            client.out_since = time.monotonic()
        client.out.extend(data)
        if not client.writing:
            try:
                self._sel.modify(client.sock, selectors.EVENT_READ | selectors.EVENT_WRITE, data=client)
            except (KeyError, ValueError, OSError):
                return False
            client.writing = True
        return True

    def _flush_client(self, client: _ClientConn) -> bool:
        """Push queued reply bytes; False when the client is gone."""
        while client.out:
            try:
                sent = client.sock.send(client.out)
            except (BlockingIOError, InterruptedError):
                return True
            except OSError:
                return False
            if sent <= 0:
                return False
            del client.out[:sent]
            client.out_since = time.monotonic()
        if client.writing and self._sel is not None:
            try:
                self._sel.modify(client.sock, selectors.EVENT_READ, data=client)
            except (KeyError, ValueError, OSError):
                return False
            client.writing = False
        return True

    def _stalled_clients(self, now: float) -> list[_ClientConn]:
        """Clients that left a reply unread, or the last byte of a request unsent, for `_STALL_S`."""
        return [
            c
            for c in self._clients.values()
            if (c.out and now - c.out_since > _STALL_S) or (c.scm_since is not None and now - c.scm_since > _STALL_S)
        ]

    def _ack_request(self, client: _ClientConn, ipc_flags: int, err_fd: int = -1, err_code: int = 0) -> bool:
        ack = struct.pack(">i", err_code)
        if not client.shared:
            return self._send_quiet(client, ack)
        if ipc_flags & IPC_FLAGS_NOREPLY:
            _close_fd(err_fd)
            return True
        if err_fd < 0:
            return False
        try:
            os.write(err_fd, ack)
        except OSError:
            pass
        finally:
            _close_fd(err_fd)
        return True

    def _clear_reg_if_owned(self, conn_id: int, ctx: bytes | None = None) -> None:
        if self._reg_owner is None:
            return
        owner_cid, owner_ctx = self._reg_owner
        if owner_cid == conn_id and (ctx is None or owner_ctx == ctx):
            self._reg_owner = None
            try:
                self.reg_file.unlink(missing_ok=True)
            except OSError:
                pass
            log("unregistered local _miot-central._tcp")

    def _drop_client(self, sel: selectors.BaseSelector, client: _ClientConn) -> None:
        self._clients.pop(client.conn_id, None)
        self._clear_reg_if_owned(client.conn_id, None)
        try:
            sel.unregister(client.sock)
        except Exception:
            pass
        try:
            client.sock.close()
        except OSError:
            pass

    def _refresh_peers(self, *, force: bool = False) -> bool:
        pfile = self.data_dir / "local" / "live-peers.json"
        try:
            st = pfile.stat()
            sig: tuple[int, int, int] | None = (st.st_ino, st.st_mtime_ns, st.st_size)
        except OSError:
            sig = None
        if not force and sig == self._peers_sig:
            return False
        try:
            peers, bad = load_live_peers_checked(self.data_dir)
        except Exception as exc:  # never let a peers file end the bridge
            peers, bad = {}, f"peers input failed to load ({type(exc).__name__})"
        if bad is not None and self._peers_good:
            log_rate_limited("peers-bad", f"{bad}; keeping the last good peers")
            self._peers_sig = sig  # same bytes next poll: do not re-read and re-log
            return False
        if bad is not None:
            log_rate_limited("peers-bad", bad)
        else:
            self._peers_good = True
        self._peers_sig = sig
        self._peers = peers
        return True

    def _push_browse_deltas(self, client: _ClientConn, sub: _BrowseSub) -> bool:
        if "_miot-central._tcp" not in sub.regtype:
            return True
        cur_sigs = {inst: _peer_sig(peer) for inst, peer in self._peers.items()}
        known = sub.known
        rmv_list = sorted(inst for inst, sig in known.items() if cur_sigs.get(inst) != sig)
        add_list = sorted(inst for inst, sig in cur_sigs.items() if known.get(inst) != sig)
        total = len(rmv_list) + len(add_list)
        if not total:
            return True
        # Emit Rmv then Add for changed peers so central_service re-resolves updated TXT/IP
        frames = bytearray()
        idx = 0
        for inst in rmv_list:
            idx += 1
            flags = FLAGS_MORE_COMING if idx < total else 0
            frames.extend(_build_reply(REPLY_BROWSE, sub.ctx, flags, self.ifindex, 0, _put_cstr(inst) + _BROWSE_SUFFIX))
            known.pop(inst, None)
        for inst in add_list:
            idx += 1
            flags = FLAGS_ADD | (FLAGS_MORE_COMING if idx < total else 0)
            frames.extend(_build_reply(REPLY_BROWSE, sub.ctx, flags, self.ifindex, 0, _put_cstr(inst) + _BROWSE_SUFFIX))
            known[inst] = cur_sigs[inst]
        return self._send_quiet(client, bytes(frames))

    def _primary_ip_hint(self) -> str:
        pri_path = self.data_dir / "local" / "live-primary.json"
        try:
            st = pri_path.stat()
            sig: tuple[int, int, int] | None = (st.st_ino, st.st_mtime_ns, st.st_size)
        except OSError:
            sig = None
        if sig == self._pri_ip_sig:
            return self._pri_ip_cached
        raw_pri = (safeio.read_bytes_capped(pri_path, 4096, truncate=True) or b"") if sig is not None else b""
        pri_ip = ""
        if raw_pri:
            try:
                pri_ip = str(json.loads(raw_pri.decode("utf-8")).get("ip") or "").strip()
            except Exception:
                pri_ip = ""
        self._pri_ip_sig = sig
        self._pri_ip_cached = pri_ip
        return pri_ip

    def _handle_message(
        self,
        client: _ClientConn,
        op: int,
        ipc_flags: int,
        ctx: bytes,
        payload: bytes,
        err_fd: int = -1,
    ) -> bool:
        if op == OP_CONNECTION:
            _close_fd(err_fd)
            client.shared = True
            return self._send_quiet(client, b"\x00\x00\x00\x00")

        if op == OP_CANCEL:
            client.browsers.pop(ctx, None)
            self._clear_reg_if_owned(client.conn_id, ctx)
            return True

        body = payload
        if client.shared:
            nul = payload.find(b"\x00")
            if nul < 0:
                _close_fd(err_fd)
                return False
            body = payload[nul + 1 :]

        if not self._ack_request(client, ipc_flags, err_fd, 0):
            return False

        if op == OP_BROWSE:
            if len(body) < 8:
                return True
            pos = 8
            regtype, pos = _get_cstr(body, pos)
            domain, pos = _get_cstr(body, pos)
            self._refresh_peers(force=True)
            if ctx not in client.browsers and len(client.browsers) >= _MAX_CLIENT_BROWSERS:
                client.browsers.pop(next(iter(client.browsers)), None)
            sub = _BrowseSub(ctx=ctx, regtype=regtype, domain=domain or "local.")
            client.browsers[ctx] = sub
            return self._push_browse_deltas(client, sub)

        if op == OP_RESOLVE:
            if len(body) < 8:
                return True
            pos = 8
            name, pos = _get_cstr(body, pos)
            regtype, pos = _get_cstr(body, pos)
            domain, pos = _get_cstr(body, pos)
            self._refresh_peers()
            peer = self._peers.get(name)
            if peer is None:
                return True
            prof = synthesize_profile_b64(peer)
            if prof:
                kv = f"profile={prof}".encode("ascii", "ignore")[:255]
                txt_rdata = bytes([len(kv)]) + kv
            else:
                txt_rdata = b"\x00"
            fullname = f"{name}._miot-central._tcp.local."
            # Use unique `<instance>.local.` hosttarget so GetAddrInfo is 100% unambiguous
            # even when multiple Xiaomi routers share `XiaoQiang.local.`.
            hosttarget = f"{name}.local."
            port = int(peer.get("port", 18883))
            rep_body = (
                _put_cstr(fullname)
                + _put_cstr(hosttarget)
                + struct.pack(">HH", port, len(txt_rdata))
                + txt_rdata
            )
            return self._send_quiet(
                client,
                _build_reply(REPLY_RESOLVE, ctx, 0, self.ifindex, 0, rep_body),
            )

        if op == OP_GET_HOST:
            if len(body) < 12:
                return True
            hostname, _ = _get_cstr(body, 12)
            h_clean = hostname.rstrip(".").lower()
            self._refresh_peers()
            ip = ""
            # 1. Exact `<instance>.local` match
            if h_clean.endswith(".local"):
                stem = h_clean[: -len(".local")]
                for inst, peer in self._peers.items():
                    if inst.lower() == stem:
                        ip = str(peer.get("ip") or "")
                        break
            # 2. Fallback to peer.host match — prefer negotiated live-primary.json IP
            # when multiple Xiaomi routers share `XiaoQiang.local.`.
            if not ip:
                matching = [
                    peer
                    for peer in self._peers.values()
                    if str(peer.get("host") or "").rstrip(".").lower() == h_clean
                ]
                if len(matching) > 1:
                    pri_ip = self._primary_ip_hint()
                    if pri_ip and any(str(p.get("ip") or "") == pri_ip for p in matching):
                        ip = pri_ip
                if not ip and matching:
                    ip = str(matching[0].get("ip") or "")
            # 3. Fallback to self LAN IP for local hostname
            if not ip:
                self_ip = str(os.environ.get("SIDECAR_LAN_IP") or hubconf.get("local.host", "") or "").strip()
                if self_ip:
                    ip = self_ip
            if not ip:
                return True
            try:
                ip_bytes = socket.inet_aton(ip)
            except OSError:
                return True
            fqdn = hostname if hostname.endswith(".") else f"{hostname}."
            rep_body = (
                _put_cstr(fqdn)
                + struct.pack(">HHH", 1, 1, 4)
                + ip_bytes
                + struct.pack(">I", 120)
            )
            return self._send_quiet(
                client,
                _build_reply(REPLY_GET_HOST, ctx, FLAGS_ADD, self.ifindex, 0, rep_body),
            )

        if op == OP_REG_SERVICE:
            if len(body) < 8:
                return True
            pos = 8
            name, pos = _get_cstr(body, pos)
            regtype, pos = _get_cstr(body, pos)
            domain, pos = _get_cstr(body, pos)
            _host, pos = _get_cstr(body, pos)
            if pos + 4 > len(body):
                return True
            port, txtlen = struct.unpack_from(">HH", body, pos)
            pos += 4
            txt = body[pos : pos + txtlen]
            prof = _extract_txt_profile(txt)
            prod_inst = str(hubconf.get("production.mdns_instance", "xiaomi-gateway-hub1-0001") or "").strip()
            if (
                "_miot-central._tcp" in regtype
                and _SAFE_INST_RE.fullmatch(name)
                and name != prod_inst
                and 1 <= port <= 65535
            ):
                safeio.atomic_write_json(
                    self.reg_file,
                    {
                        "instance": name,
                        "regtype": "_miot-central._tcp",
                        "port": port,
                        "profile": prof,
                    },
                    mode=0o600,
                    sync=False,
                    refuse_symlink=True,
                )
                self._reg_owner = (client.conn_id, ctx)
                log(f"registered local _miot-central._tcp inst={name} port={port}")
            rep_body = _put_cstr(name) + _put_cstr(regtype or "_miot-central._tcp.") + _put_cstr(domain or "local.")
            return self._send_quiet(
                client,
                _build_reply(REPLY_REG_SERVICE, ctx, FLAGS_ADD, self.ifindex, 0, rep_body),
            )

        return True

    def _recv_until(self, sel: selectors.BaseSelector, client: _ClientConn, needed: int) -> bool:
        """Read until ``client.buf`` holds ``needed`` bytes; drop on EOF, return False if short."""
        if len(client.buf) >= needed:
            return True
        chunk = client.sock.recv(needed - len(client.buf))
        if not chunk:
            self._drop_client(sel, client)
            return False
        client.buf.extend(chunk)
        return len(client.buf) >= needed

    def _on_client_readable(self, sel: selectors.BaseSelector, client: _ClientConn) -> None:
        # Read 28-byte header first; shared requests send 28+datalen-1 bytes via write()
        # and the final 1 byte with SCM_RIGHTS via sendmsg().
        err_fd = -1
        try:
            if not self._recv_until(sel, client, HDR_LEN):
                return
            ver, datalen, ipc_flags, op, ctx, _reg_idx = struct.unpack_from(HDR_FMT, client.buf, 0)
            if ver != IPC_VERSION or datalen > _MAX_PAYLOAD:
                self._drop_client(sel, client)
                return
            uses_scm_fd = (
                client.shared
                and op != OP_CANCEL
                and not (ipc_flags & IPC_FLAGS_NOREPLY)
                and datalen >= 1
            )
            if uses_scm_fd:
                pre_len = HDR_LEN + datalen - 1
                if not self._recv_until(sel, client, pre_len):
                    return
                try:
                    last_byte, fds, _mflags, _maddr = socket.recv_fds(client.sock, 1, 1)
                except BlockingIOError:
                    if client.scm_since is None:
                        client.scm_since = time.monotonic()
                    return
                client.scm_since = None
                if not last_byte:
                    for xfd in fds:
                        _close_fd(xfd)
                    self._drop_client(sel, client)
                    return
                if fds:
                    err_fd = fds[0]
                    try:
                        os.set_blocking(err_fd, False)
                    except OSError:
                        pass
                    for extra in fds[1:]:
                        _close_fd(extra)
                payload = bytes(client.buf[HDR_LEN:pre_len]) + last_byte
                del client.buf[:pre_len]
            else:
                needed = HDR_LEN + datalen
                if not self._recv_until(sel, client, needed):
                    return
                payload = bytes(client.buf[HDR_LEN:needed])
                del client.buf[:needed]
        except BlockingIOError:
            return
        except OSError:
            self._drop_client(sel, client)
            return

        try:
            keep = self._handle_message(client, op, ipc_flags, ctx, payload, err_fd)
        except Exception as exc:  # one bad request must not end the bridge for every client
            log_rate_limited("handle-msg", f"dropping client after {type(exc).__name__} in op {op}")
            keep = False
        if not keep:
            self._drop_client(sel, client)

    def serve(self, stop: threading.Event | None = None) -> int:
        if not hasattr(socket, "AF_UNIX"):
            return 0
        wake_r, wake_w = socket.socketpair()
        wake_r.setblocking(False)
        wake_w.setblocking(False)
        with self._wake_lock:
            if self._closed or (stop is not None and stop.is_set()):
                with contextlib.suppress(OSError):
                    wake_r.close()
                with contextlib.suppress(OSError):
                    wake_w.close()
                return 0
            self._wake_r = wake_r
            self._wake_w = wake_w
        unbind_stop = (
            wake_loop.bind_stop_wake(stop, self.close, name="xh-dnssd-stop")
            if stop is not None
            else None
        )
        srv: socket.socket | None = None
        sel: selectors.BaseSelector | None = None
        try:
            # A new bridge owns no registration yet. A file left by a bridge that
            # was killed (container SIGKILL, crash, VM pause) describes a
            # central_service that is gone; hostd would publish it on the LAN.
            try:
                if self.reg_file.is_symlink() or self.reg_file.exists():
                    self.reg_file.unlink()
                    log("removed central-register.json left by a previous bridge")
            except OSError:
                pass
            self.uds_path.parent.mkdir(parents=True, exist_ok=True)
            if self.uds_path.is_symlink() or self.uds_path.exists():
                try:
                    self.uds_path.unlink()
                except OSError:
                    pass
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            sel = selectors.DefaultSelector()
            srv.bind(str(self.uds_path))
            try:
                os.chmod(self.uds_path, 0o666)
            except OSError:
                pass
            srv.listen(16)
            srv.setblocking(False)
            self._srv = srv
            log(f"listening unix:{self.uds_path} (ifindex={self.ifindex})")

            sel.register(srv, selectors.EVENT_READ, data="accept")
            sel.register(wake_r, selectors.EVENT_READ, data="wake")
            self._sel = sel
            last_poll = time.monotonic()
            while stop is None or not stop.is_set():
                has_browsers = False
                has_pending_io = False
                for c in self._clients.values():
                    if c.browsers:
                        has_browsers = True
                    if c.out or c.scm_since is not None:
                        has_pending_io = True
                    if has_browsers and has_pending_io:
                        break
                wait_s = min(_PEER_POLL_S, _STALL_S) if (has_browsers or has_pending_io) else None
                try:
                    events = sel.select(timeout=wait_s)
                except (OSError, ValueError):
                    break
                for key, mask in events:
                    if key.data == "wake":
                        return 0
                    if key.data == "accept":
                        try:
                            conn, _ = srv.accept()
                        except OSError:
                            continue
                        if len(self._clients) >= _MAX_CLIENTS:
                            try:
                                conn.close()
                            except OSError:
                                pass
                            continue
                        conn.setblocking(False)
                        cid = self._next_id
                        self._next_id += 1
                        cobj = _ClientConn(sock=conn, conn_id=cid)
                        self._clients[cid] = cobj
                        sel.register(conn, selectors.EVENT_READ, data=cobj)
                    elif isinstance(key.data, _ClientConn):
                        cobj = key.data
                        if cobj.conn_id not in self._clients:
                            continue  # dropped earlier in this batch
                        if mask & selectors.EVENT_WRITE and not self._flush_client(cobj):
                            self._drop_client(sel, cobj)
                            continue
                        if mask & selectors.EVENT_READ:
                            self._on_client_readable(sel, cobj)

                now = time.monotonic()
                for stalled in self._stalled_clients(now):
                    log_rate_limited("stalled", "dropping a client that stopped reading or sending")
                    self._drop_client(sel, stalled)
                if has_browsers and (now - last_poll) >= _PEER_POLL_S:
                    last_poll = now
                    if self._refresh_peers():
                        for c in list(self._clients.values()):
                            for sub in list(c.browsers.values()):
                                try:
                                    pushed = self._push_browse_deltas(c, sub)
                                except Exception as exc:
                                    log_rate_limited("push-deltas", f"browse push failed ({type(exc).__name__})")
                                    pushed = False
                                if not pushed:
                                    self._drop_client(sel, c)
                                    break
        finally:
            if unbind_stop is not None:
                unbind_stop()
            self._sel = None
            if sel is not None:
                for c in list(self._clients.values()):
                    self._drop_client(sel, c)
                with contextlib.suppress(Exception):
                    sel.close()
            if srv is not None:
                with contextlib.suppress(OSError):
                    srv.close()
            with contextlib.suppress(OSError):
                self.uds_path.unlink(missing_ok=True)
            with self._wake_lock:
                self._wake_r = None
                self._wake_w = None
            with contextlib.suppress(OSError):
                wake_r.close()
            with contextlib.suppress(OSError):
                wake_w.close()
        return 0


_ACTIVE: DnssdBridgeServer | None = None
_LOCK = threading.Lock()


def close() -> None:
    with _LOCK:
        srv = _ACTIVE
    if srv is not None:
        srv.close()


def serve_forever(stop: threading.Event | None = None) -> int:
    global _ACTIVE
    srv = DnssdBridgeServer()
    with _LOCK:
        _ACTIVE = srv
    try:
        return srv.serve(stop)
    finally:
        with _LOCK:
            if _ACTIVE is srv:
                _ACTIVE = None


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else list(argv)
    if args:
        if len(args) == 1 and args[0] in _HELP_WORDS:
            write_line(sys.stdout, USAGE + "\n")
            return 0
        write_line(sys.stderr, f"dnssd_bridge.py: unexpected argument '{args[0]}'\n")
        write_line(sys.stderr, USAGE + "\n")
        return 2
    stop = threading.Event()

    def _on_signal(_signum: int, _frame) -> None:
        stop.set()
        close()

    if threading.current_thread() is threading.main_thread():
        signal.signal(signal.SIGTERM, _on_signal)
        signal.signal(signal.SIGINT, _on_signal)
    return serve_forever(stop)


if __name__ == "__main__":
    raise SystemExit(main())
