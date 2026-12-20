#!/usr/bin/env python3
"""Native 64-bit Python HyperConnect (MIPS) BLE/Mesh Gateway bridge.

Bridges `ot/ble_gateway.py` onto the local `central_software_pack` MIPS MQTT
bus (`/opt/miot_rootfs/tmp/mosquitto.sock`) inside the existing `select()` loop:
  - Secondary (`role == 2`): registers via `master/bt/rpcReq`, forwards
    BLE/Mesh keepalives/events/offline reports, and handles `local/btGw/rpcReq`.
  - Primary (`role == 1`): serves `local/bt/{getServiceReady,getServiceStatus,
    getDevList}`, emits `local/bt/{serviceReady,devOnline,devOffline,devMsg}`,
    and tracks Secondary reports on `local/bt/rpcReq`.
  - Pure-native sidecar: idles with backoff when the MIPS socket is absent.
"""
from __future__ import annotations

import errno
import json
import math
import os
import socket
import sys
import time
from pathlib import Path
from typing import TYPE_CHECKING

ROOT = Path((os.environ.get("XIAOMIHUB_ROOT") or "").strip() or Path(__file__).resolve().parents[2])
for _p in (ROOT / "lib", ROOT / "ot", ROOT):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from loglimit import RateLimitedLog, flush_all, write_line
from net import tcp_splice
import runtime
import unihome_link
from wire.mips import (
    MipsMessage,
    format_mips_error,
    pack_mips_message,
    unpack_mips_message,
)
from wire import mqtt as mqtt_wire

_mqtt_connect_pkt = mqtt_wire.build_connect
_mqtt_decode_len = mqtt_wire.decode_remaining_length
_mqtt_publish_pkt = mqtt_wire.build_publish
_mqtt_subscribe_pkt = mqtt_wire.build_subscribe

if TYPE_CHECKING:
    from ble_gateway import BleGatewayState

_CTRL_RE = runtime.CTRL_RE

_BT_SVC_VERSION = "3.1.4"
_BT_SVC_BUILD = "2026-01-19-14"
_DEFAULT_MODEL = "xiaomi.router.rd08"
_DEFAULT_PDID = 78860
_DEFAULT_BT_GW_VERSION = "4.0.11_0016"

_MAX_RX_BYTES = 256 * 1024
_MAX_TX_BYTES = 512 * 1024
_MAX_INFLIGHT = 128
_MAX_REMOTE_GWS = 32
_MAX_REMOTE_DEVS = 512
_MAX_SRC_GW_LEN = 64
# A Secondary refreshes its list at the keep-alive interval we hand back (1200 s);
# a map nobody has refreshed for six of those belongs to a gateway that is gone.
_REMOTE_DEV_TTL_S = 7200
_REMOTE_SWEEP_S = 60

_MQTT_KEEPALIVE_S = 120
_MQTT_PING_S = 60.0
_MQTT_IDLE_TIMEOUT_S = 150.0
_HANDSHAKE_TIMEOUT_S = 6.0
_RECONNECT_BACKOFF_S = 8.0
_ROLE_RETRY_S = 10.0
_ROLE_REFRESH_S = 120.0
_REPORT_REFRESH_S = 300.0
_ROLE_CLOUD_RETRY_S = 15.0

_TOPIC_INIT_ACK = "local/bt/initAck"
_TOPIC_MASTER_REQ = "master/bt/rpcReq"
_TOPIC_MASTER_ACK = "local/bt/rpcAckGw"
_TOPIC_GW_REQ = "local/btGw/rpcReq"

_SUB_TOPICS = [
    _TOPIC_GW_REQ,
    _TOPIC_MASTER_ACK,
    "local/bt/genericAck",
    _TOPIC_INIT_ACK,
    "local/central/selfRoleChange",
    "local/central/gwRoleChange",
    "local/bt/getServiceReady",
    "local/bt/getServiceStatus",
    "local/bt/getDevList",
    "local/bt/rpcReq",
]

_FORWARD_TO_MASTER_METHODS = frozenset(
    {
        "_sync.ble_keep_alive",
        "_sync.ble_dev_offline",
        "_async.ble_event",
        "_sync.ble_mesh_keep_alive",
        "_sync.ble_mesh_offline",
        "properties_changed",
        "event_occured",
    }
)

_DELEGATE_GW_METHODS = frozenset(
    {
        "local.bt_ble_demote",
        "local.ble_dev_info_changed",
        "miIO.get_subdev_list",
        "miIO.check_subdev_list",
        "bt_gateway_status",
        "miIO.bt_gateway_version",
        "miIO.ble_gateway_state",
        "miIO.ble_gateway_enable",
        "bt_gateway_enable",
        "bt_gateway_disable",
        "miIO.ble_bind_notified",
        "miIO.ble_unbind_notified",
        "miIO.ble_mesh_dev_changed",
        "miIO.ble_mesh_delete_dev",
        "miIO.miot_scan_device",
        "miIO.miot_bind_device",
        "miIO.ble_mesh_raw_data",
        "set_properties",
        "get_properties",
        "action",
    }
)


# A peer that takes nothing for this long is treated as gone (the caller's
# OSError path closes the connection) instead of being fed half a message.
SEND_STALL_S = 2.0
send_all_nb = tcp_splice.send_all_nb


def _extract_msg_did(method: str, params: object) -> str:
    if method == "_async.ble_event":
        dev = params.get("dev") if isinstance(params, dict) else None
        return str(dev.get("did") or "").strip() if isinstance(dev, dict) else ""
    if isinstance(params, dict):
        return str(params.get("did") or "").strip()
    if isinstance(params, list) and params and isinstance(params[0], dict):
        return str(params[0].get("did") or "").strip()
    return ""


def _infer_link_protocol(did: str, protocol: str = "") -> str:
    if protocol:
        return protocol
    if did.startswith("blt."):
        return "ble"
    return "mesh"


def _forward_mips_to_unihome_link(
    did: str,
    method: str,
    params: object,
    *,
    protocol: str = "",
) -> None:
    """Forward remote MIPS notifications onto `unihome_link` with true source protocol."""
    if not did or method not in ("_async.ble_event", "properties_changed", "event_occured"):
        return
    try:
        srv = unihome_link.server()
        if method == "_async.ble_event":
            if not isinstance(params, dict):
                return
            dev_info = params.get("dev")
            if not isinstance(dev_info, dict):
                return
            item_did = str(dev_info.get("did") or did).strip()
            if not item_did:
                return
            raw_pdid = dev_info.get("pdid", 0)
            pdid = raw_pdid if isinstance(raw_pdid, int) and not isinstance(raw_pdid, bool) and raw_pdid > 0 else 0
            raw_rssi = params.get("rssi", dev_info.get("rssi", -128))
            rssi = (
                max(-127, min(0, raw_rssi))
                if isinstance(raw_rssi, int) and not isinstance(raw_rssi, bool)
                else -128
            )
            raw_evts = params.get("evt")
            if not isinstance(raw_evts, list) or not raw_evts:
                return
            objs: list[tuple[int, bytes]] = []
            for ev in raw_evts[:32]:
                if not isinstance(ev, dict):
                    continue
                eid = ev.get("eid")
                edata_hex = ev.get("edata")
                if not (
                    isinstance(eid, int)
                    and not isinstance(eid, bool)
                    and isinstance(edata_hex, str)
                    and 0 < len(edata_hex) <= 512
                ):
                    continue
                try:
                    edata = bytes.fromhex(edata_hex)
                except ValueError:
                    continue
                objs.append((eid, edata))
            if objs:
                srv.publish_mibeacon(did=item_did, pdid=pdid, rssi=rssi, objs=objs)
            return

        items = params if isinstance(params, list) else ([params] if isinstance(params, dict) else [])
        if not items:
            return
        if method == "properties_changed":
            by_did: dict[str, list[dict]] = {}
            for item in items:
                if not isinstance(item, dict):
                    continue
                siid, piid = item.get("siid"), item.get("piid")
                if not (
                    isinstance(siid, int)
                    and not isinstance(siid, bool)
                    and isinstance(piid, int)
                    and not isinstance(piid, bool)
                ):
                    continue
                item_did = str(item.get("did") or did).strip()
                if item_did:
                    by_did.setdefault(item_did, []).append(
                        {"siid": siid, "piid": piid, "value": item.get("value")}
                    )
            for item_did, props in by_did.items():
                srv.publish_mips_props(
                    did=item_did,
                    props=props,
                    protocol=_infer_link_protocol(item_did, protocol),
                )
            return
        by_did_ev: dict[str, list[dict]] = {}
        for item in items:
            if not isinstance(item, dict):
                continue
            siid, eiid = item.get("siid"), item.get("eiid")
            if not (
                isinstance(siid, int)
                and not isinstance(siid, bool)
                and isinstance(eiid, int)
                and not isinstance(eiid, bool)
            ):
                continue
            item_did = str(item.get("did") or did).strip()
            if item_did:
                args = item.get("arguments")
                by_did_ev.setdefault(item_did, []).append(
                    {"siid": siid, "eiid": eiid, "arguments": list(args) if isinstance(args, list) else []}
                )
        for item_did, evs in by_did_ev.items():
            srv.publish_mips_props(
                did=item_did,
                props=[],
                events=evs,
                protocol=_infer_link_protocol(item_did, protocol),
            )
    except Exception as exc:
        _drop_log(f"unihome_link forward failed method={method} err={type(exc).__name__}")


def _notify_link_offline(did: str) -> None:
    if not did:
        return
    try:
        unihome_link.server().set_device_online(did, False)
    except Exception as exc:
        _drop_log(f"unihome_link offline notify failed err={type(exc).__name__}")


def log(msg: str) -> None:
    clean = msg if msg.isprintable() else _CTRL_RE.sub(".", msg)
    write_line(sys.stderr, f"[mips-bt] {clean}\n")


# One malformed message must cost that message, not the worker: whatever a
# handler raises on input it cannot digest is dropped and counted here. Burst 3
# per minute because every drop of the same kind reads the same.
_drop_log = RateLimitedLog(log, burst=3, window=60.0)


def _reject_constant(name: str):
    raise ValueError(f"non-finite JSON constant {name}")


def _finite_float(text: str) -> float:
    value = float(text)
    if not math.isfinite(value):
        raise ValueError("non-finite JSON number")
    return value


# json.loads accepts NaN / Infinity / -Infinity and turns 1e999 into inf, none of
# which json.dumps(allow_nan=False) can send back out. Refusing them where the
# text enters means no later relay or reply has to find them the hard way.
FINITE_DECODER = json.JSONDecoder(parse_float=_finite_float, parse_constant=_reject_constant)
# What FINITE_DECODER.decode() raises on text it refuses: a syntax error, a
# non-finite number, an int over the interpreter's digit limit (all ValueError,
# UnicodeDecodeError included) or nesting past the recursion limit.
JSON_ERRORS = (ValueError, RecursionError)


def _json_bytes(obj: object) -> bytes:
    return json.dumps(obj, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")


def _default_unix_sock() -> Path:
    override = (os.environ.get("XH_MIPS_SOCK") or "").strip()
    if override:
        return Path(override)
    rootfs = (os.environ.get("XH_MIOT_ROOTFS") or "").strip() or "/opt/miot_rootfs"
    return Path(rootfs) / "tmp" / "mosquitto.sock"


class MipsBtBridge:
    """Non-blocking MIPS MQTT bridge integrated into `ble_gateway.serve_forever()`."""

    __slots__ = (
        "state",
        "unix_sock",
        "tcp_endpoint",
        "bt_gw_version",
        "model",
        "pdid",
        "local_did",
        "role",
        "enabled",
        "master_registered",
        "_magic_num",
        "_started_at",
        "_sock",
        "_mqtt_ready",
        "_subscribed",
        "_rx_buf",
        "_tx_buf",
        "_tx_blocked_since",
        "_async_tx",
        "_connect_started_at",
        "_last_attempt_at",
        "_reconnect_backoff_s",
        "_central_secondary_mod",
        "_last_rx_at",
        "_last_ping_at",
        "_last_role_req_at",
        "_last_info_report_at",
        "_last_role_cloud_sent",
        "_last_snapshot_sent",
        "_info_ack_logged",
        "_ctl_ack_logged",
        "_ka_ack_logged",
        "_msg_id",
        "_pkt_id",
        "_init_inflight",
        "_master_inflight",
        "_unsupported_master_methods",
        "_announced_local_dids",
        "_remote_gws",
        "_remote_devs",
        "_last_remote_sweep",
    )

    def __init__(
        self,
        state: BleGatewayState,
        *,
        unix_sock: Path | None = None,
        tcp_endpoint: tuple[str, int] | None = None,
        bt_gw_version: str = _DEFAULT_BT_GW_VERSION,
        model: str = _DEFAULT_MODEL,
        pdid: int = _DEFAULT_PDID,
        started_at: float = 0.0,
    ) -> None:
        self.state = state
        self.unix_sock = unix_sock if unix_sock is not None else _default_unix_sock()
        self.tcp_endpoint = tcp_endpoint
        self.bt_gw_version = bt_gw_version
        self.model = model
        self.pdid = pdid
        self.local_did = state.local_did
        self.role: int = 0  # 0=unknown, 1=primary, 2=secondary
        self.enabled: bool = True
        self.master_registered: bool = False
        self._magic_num: int = (int.from_bytes(os.urandom(4), "little") & 0x7FFFFFFF) or 1
        self._started_at: float = started_at

        self._sock: socket.socket | None = None
        self._mqtt_ready: bool = False
        self._subscribed: bool = False
        self._rx_buf = bytearray()
        self._tx_buf = bytearray()
        self._tx_blocked_since: float | None = None
        self._async_tx: bool = False
        self._connect_started_at: float = 0.0
        self._last_attempt_at: float = -999.0
        self._reconnect_backoff_s: float = _RECONNECT_BACKOFF_S
        self._central_secondary_mod = None
        self._last_rx_at: float = 0.0
        self._last_ping_at: float = 0.0
        self._last_role_req_at: float = -999.0
        self._last_info_report_at: float = -999.0
        self._last_role_cloud_sent: float = -999.0
        self._last_snapshot_sent: float = -999.0
        self._info_ack_logged: bool = False
        self._ctl_ack_logged: bool = False
        self._ka_ack_logged: bool = False

        self._msg_id: int = (int.from_bytes(os.urandom(4), "little") & 0x0FFFFFFF) or 1
        self._pkt_id: int = 1
        self._init_inflight: dict[int, str] = {}
        self._master_inflight: dict[int, tuple[str, int]] = {}
        self._unsupported_master_methods: set[str] = set()

        # Primary-mode tracking: local announced DIDs + Secondary hubs & their sub-devices
        self._announced_local_dids: set[str] = set()
        self._remote_gws: dict[str, dict] = {}  # gw_did -> gateway_info
        self._remote_devs: dict[str, dict[str, tuple[int, int, int]]] = {}  # gw_did -> {did: (ctype, rssi, monotonic s of last keep-alive)}
        self._last_remote_sweep: int = 0

    @property
    def connected(self) -> bool:
        return self._sock is not None and self._mqtt_ready

    def fileno_sock(self) -> socket.socket | None:
        return self._sock

    def enable_async_tx(self, enabled: bool = True) -> None:
        """Use non-blocking bounded `_tx_buf` + `on_writable()` driven by caller's `select()`."""
        self._async_tx = bool(enabled)

    def want_write(self) -> bool:
        return bool(self._sock is not None and self._tx_buf)

    def tx_stall_remaining(self, now: float) -> float | None:
        if self._sock is None or not self._tx_buf or self._tx_blocked_since is None:
            return None
        return max(0.01, SEND_STALL_S - (now - self._tx_blocked_since))

    def _next_msg_id(self) -> int:
        self._msg_id = (self._msg_id + 1) & 0xFFFFFFFF
        if self._msg_id == 0:
            self._msg_id = 1
        return self._msg_id

    def _next_pkt_id(self) -> int:
        self._pkt_id = (self._pkt_id + 1) & 0xFFFF
        if self._pkt_id == 0:
            self._pkt_id = 1
        return self._pkt_id

    def close(self) -> None:
        tcp_splice.close_sock(self._sock)
        self._sock = None
        self._mqtt_ready = False
        self._subscribed = False
        self._rx_buf.clear()
        self._tx_buf.clear()
        self._tx_blocked_since = None
        self._init_inflight.clear()
        self._master_inflight.clear()
        self.master_registered = False
        self.role = 0

    def set_enabled(self, enabled: bool, now: float, wall_ts: int) -> None:
        """Enable or cleanly detach secondary MIPS BT slave link (used by parallel mode)."""
        del wall_ts
        want = bool(enabled)
        if want == self.enabled:
            return
        self.enabled = want
        if not want:
            if self._mqtt_ready and self.role == 2:
                # Best-effort offline report so Primary immediately clears active flag
                params = self._gateway_info_params(now)
                params["gateway_flag"] = 0
                self._publish_mips(
                    _TOPIC_MASTER_REQ,
                    {"id": self.state.next_id(), "method": "local.gateway_info_report", "params": params},
                    reply_topic=_TOPIC_MASTER_ACK,
                )
            while self._tx_buf and self._sock is not None:
                prev_len = len(self._tx_buf)
                self.on_writable(now)
                if len(self._tx_buf) >= prev_len:
                    break
            self.close()

    def shutdown(self) -> None:
        """close() for the end of the worker: also report what _drop_log suppressed."""
        try:
            self.close()
        finally:
            flush_all()
            flush_all("mips_bt_bridge")

    def _send_raw(self, data: bytes) -> bool:
        if self._sock is None:
            return False
        if not data:
            return True
        if not self._async_tx:
            try:
                send_all_nb(self._sock, data)
                return True
            except OSError:
                self.close()
                return False
        now = time.monotonic()
        if not self._tx_buf:
            try:
                sent = self._sock.send(data)
            except OSError as exc:
                if exc.errno not in (errno.EAGAIN, errno.EWOULDBLOCK, errno.EINTR):
                    self.close()
                    return False
                sent = 0
            if sent >= len(data):
                self._tx_blocked_since = None
                return True
            data = data[sent:]
        if (
            len(self._tx_buf) + len(data) > _MAX_TX_BYTES
            or (self._tx_blocked_since is not None and (now - self._tx_blocked_since) >= SEND_STALL_S)
        ):
            self.close()
            return False
        if self._tx_blocked_since is None:
            self._tx_blocked_since = now
        self._tx_buf.extend(data)
        return True

    def on_writable(self, now: float = 0.0) -> None:
        if self._sock is None or not self._tx_buf:
            self._tx_blocked_since = None
            return
        cur = now if now > 0.0 else time.monotonic()
        try:
            sent = self._sock.send(self._tx_buf)
        except OSError as exc:
            if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK, errno.EINTR):
                if self._tx_blocked_since is not None and (cur - self._tx_blocked_since) >= SEND_STALL_S:
                    self.close()
                return
            self.close()
            return
        if sent > 0:
            del self._tx_buf[:sent]
            self._tx_blocked_since = None if not self._tx_buf else cur
        elif self._tx_blocked_since is not None and (cur - self._tx_blocked_since) >= SEND_STALL_S:
            self.close()

    def _publish_mips(
        self,
        topic: str,
        payload: bytes | str | dict,
        *,
        msg_id: int | None = None,
        reply_topic: str | None = None,
        version: str = "local",
    ) -> int:
        if not self._mqtt_ready:
            return 0
        mid = self._next_msg_id() if msg_id is None else msg_id
        try:
            body = _json_bytes(payload) if isinstance(payload, dict) else payload
        except (ValueError, TypeError, OverflowError, RecursionError) as exc:
            _drop_log(f"dropped unencodable {topic} message ({type(exc).__name__})")
            return 0
        wire = pack_mips_message(mid, body, reply_topic=reply_topic, version=version)
        if self._send_raw(_mqtt_publish_pkt(topic, wire)):
            return mid
        return 0

    def _try_connect(self, now: float) -> bool:
        if not self.enabled:
            return False
        if self._sock is not None:
            return True
        if (now - self._last_attempt_at) < self._reconnect_backoff_s:
            return False
        self._last_attempt_at = now
        sock: socket.socket | None = None
        try:
            if self.unix_sock.exists():
                sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                sock.settimeout(2.0)
                sock.connect(str(self.unix_sock))
            elif self.tcp_endpoint is not None:
                sock = socket.create_connection(self.tcp_endpoint, timeout=2.0)
                tcp_splice.tune_socket(sock, keepalive=False, nodelay=True)
            else:
                cs_mod = self._central_secondary_mod
                if cs_mod is None:
                    cs_mod = sys.modules.get("central_secondary") or sys.modules.get("lan.central_secondary")
                if cs_mod is None:
                    try:
                        import central_secondary as cs_mod
                    except ImportError:
                        try:
                            from lan import central_secondary as cs_mod
                        except ImportError:
                            return False
                self._central_secondary_mod = cs_mod
                sock = cs_mod.open_mips_relay_sock()
                if sock is None:
                    self._reconnect_backoff_s = min(60.0, self._reconnect_backoff_s * 2.0)
                    return False
            cid = f"bt-gw-{os.getpid() & 0xFFFF}-{os.urandom(3).hex()}"
            sock.setblocking(False)
            conn_pkt = _mqtt_connect_pkt(cid, keepalive=_MQTT_KEEPALIVE_S)
            if self._async_tx:
                try:
                    sent = sock.send(conn_pkt)
                except OSError as exc:
                    if exc.errno not in (errno.EAGAIN, errno.EWOULDBLOCK, errno.EINTR):
                        raise
                    sent = 0
                self._tx_buf.clear()
                if sent < len(conn_pkt):
                    self._tx_buf.extend(conn_pkt[sent:])
                    self._tx_blocked_since = now
                else:
                    self._tx_blocked_since = None
            else:
                send_all_nb(sock, conn_pkt)
        except OSError:
            tcp_splice.close_sock(sock)
            self._reconnect_backoff_s = min(60.0, self._reconnect_backoff_s * 2.0)
            return False

        self._reconnect_backoff_s = _RECONNECT_BACKOFF_S
        self._sock = sock
        self._mqtt_ready = False
        self._subscribed = False
        self._rx_buf.clear()
        self._connect_started_at = now
        self._last_rx_at = now
        self._last_ping_at = now
        if self._started_at <= 0.0:
            self._started_at = now
        return True

    def _gateway_info_params(self, now: float) -> dict:
        gw_on = bool(self.state.enabled or self.state.mesh_enabled)
        life = max(1, int(now - self._started_at)) if self._started_at > 0.0 else 1
        return {
            "magic_num": self._magic_num,
            "life": life,
            "pdid": self.pdid,
            "gateway_flag": 1 if gw_on else 0,
            "role": self.role if self.role in (1, 2) else 2,
            "model": self.model,
            "version": self.bt_gw_version,
            "feature": {"ota": 1, "cs": 1},
        }

    @staticmethod
    def _bounded_put(store: dict, mid: int, val: object) -> None:
        if len(store) >= _MAX_INFLIGHT and mid not in store:
            store.pop(next(iter(store)), None)
        store[mid] = val

    def _record_init_inflight(self, mid: int, kind: str) -> None:
        self._bounded_put(self._init_inflight, mid, kind)

    def _query_gw_info(self) -> None:
        mid = self._publish_mips("local/baseGw/getGwInfo", {}, reply_topic=_TOPIC_INIT_ACK)
        if mid:
            self._record_init_inflight(mid, "gw_info")

    def _query_role(self, now: float) -> None:
        did = self.local_did or self.state.local_did
        if not did:
            self._query_gw_info()
            return
        self._last_role_req_at = now
        mid = self._publish_mips("local/central/getRole", {"did": did}, reply_topic=_TOPIC_INIT_ACK)
        if mid:
            self._record_init_inflight(mid, "get_role")

    def _send_gateway_info_report(self, now: float) -> None:
        if not self._mqtt_ready or self.role != 2:
            return
        rpc = {
            "id": self.state.next_id(),
            "method": "local.gateway_info_report",
            "params": self._gateway_info_params(now),
        }
        mid = self._publish_mips(_TOPIC_MASTER_REQ, rpc, reply_topic=_TOPIC_MASTER_ACK)
        if mid:
            self._last_info_report_at = now
            self._record_master_inflight(mid, "local.gateway_info_report", 1)

    def _send_ctl_info_to_master(self, now: float) -> None:
        if not self._mqtt_ready or self.role != 2:
            return
        if not (self.state.enabled or self.state.mesh_enabled):
            return
        did = self.local_did or self.state.local_did
        if not did:
            return
        params = self.state.build_mesh_ctl_info_params(now)
        params["did"] = did
        rpc = {
            "id": self.state.next_id(),
            "method": "_sync.ble_mesh_ctl_info",
            "params": params,
        }
        mid = self._publish_mips(_TOPIC_MASTER_REQ, rpc, reply_topic=_TOPIC_MASTER_ACK)
        if mid:
            self._record_master_inflight(mid, "_sync.ble_mesh_ctl_info", 1)

    def _send_snapshot_to_master(self, wall_ts: int, now: float = 0.0) -> int:
        if not self._mqtt_ready or self.role != 2 or wall_ts <= 0:
            return 0
        rpcs = self.state.build_snapshot_keepalive_rpcs(wall_ts)
        sent = 0
        for rpc in rpcs:
            mid = self._publish_mips(_TOPIC_MASTER_REQ, rpc, reply_topic=_TOPIC_MASTER_ACK)
            if mid:
                params = rpc.get("params")
                cnt = len(params) if isinstance(params, list) else 1
                self._record_master_inflight(mid, str(rpc.get("method") or ""), cnt)
                sent += cnt
        if sent and now > 0.0:
            self._last_snapshot_sent = now
        return sent

    def _build_bt_gateway_changed_rpc(self, now: float) -> dict:
        """Build official `bt_service` `_sync.bt_gateway_changed` cloud report."""
        life = max(1, int(now - self._started_at)) if self._started_at > 0.0 else 1
        rid = self.state.next_id()
        self.state._inflight[rid] = ("bt_gateway_changed", self.role)
        self._last_role_cloud_sent = now
        return {
            "id": rid,
            "method": "_sync.bt_gateway_changed",
            "params": {
                "life": life,
                "version": _BT_SVC_VERSION,
                "build": _BT_SVC_BUILD,
                "type": "gateway_role_changed",
                "arguments": {"role": self.role},
            },
        }

    def _record_master_inflight(self, mid: int, method: str, count: int) -> None:
        self._bounded_put(self._master_inflight, mid, (method, count))

    def _apply_role(
        self,
        new_role: int,
        now: float,
        wall_ts: int,
        *,
        force_sync: bool = False,
        cloud_out: list[dict] | None = None,
    ) -> None:
        if new_role not in (0, 1, 2):
            return
        changed = new_role != self.role
        self.role = new_role
        if changed:
            rname = {0: "unknown", 1: "primary", 2: "secondary"}[new_role]
            log(f"HyperConnect role={rname} ({new_role})")
            self.master_registered = False
            self._info_ack_logged = False
            self._ctl_ack_logged = False
            self._ka_ack_logged = False
            if new_role in (1, 2):
                self.state.props_acked = False
        if new_role in (1, 2) and cloud_out is not None:
            if changed or (self.state.bt_role_acked != new_role and (now - self._last_role_cloud_sent) >= 5.0):
                cloud_out.append(self._build_bt_gateway_changed_rpc(now))
        if new_role == 2 and (changed or (force_sync and (now - self._last_info_report_at) >= 5.0)):
            self._send_gateway_info_report(now)
            self._send_ctl_info_to_master(now)
            snap_n = self._send_snapshot_to_master(wall_ts, now)
            if snap_n:
                log(f"synced {snap_n} active BLE/Mesh sub-device(s) to Primary")
        elif new_role == 1 and (changed or force_sync):
            self._publish_mips("local/bt/serviceReady", {})
            self._announce_local_devices_primary()

    def _announce_local_devices_primary(self) -> None:
        if not self._mqtt_ready or self.role != 1:
            return
        cur_dids: set[str] = {d.did for d in self.state.authed.values()}
        if self.state.mesh_enabled:
            cur_dids.update(self.state.mesh.devices_by_did.keys())
        for did in sorted(cur_dids - self._announced_local_dids):
            self._publish_mips("local/bt/devOnline", {"did": did})
        for did in sorted(self._announced_local_dids - cur_dids):
            self._publish_mips("local/bt/devOffline", {"did": did})
        self._announced_local_dids = cur_dids

    def notify_gateway_state_change(self, now: float, wall_ts: int) -> None:
        """Notify Primary / local bus when BLE/Mesh enable state changes."""
        if not self._mqtt_ready:
            return
        if self.role == 2:
            self._send_gateway_info_report(now)
            if self.state.enabled or self.state.mesh_enabled:
                self._send_snapshot_to_master(wall_ts, now)
        elif self.role == 1:
            self._announce_local_devices_primary()

    def forward_outbound_rpcs(self, rpcs: list[dict], now: float, wall_ts: int) -> None:
        """Mirror BLE/Mesh keepalive/offline/event RPCs onto the MIPS HyperConnect bus."""
        if not self._mqtt_ready or not rpcs:
            return
        if self.role == 2:
            for rpc in rpcs:
                method = rpc.get("method")
                if method not in _FORWARD_TO_MASTER_METHODS or method in self._unsupported_master_methods:
                    continue
                mid = self._publish_mips(_TOPIC_MASTER_REQ, rpc, reply_topic=_TOPIC_MASTER_ACK)
                if mid:
                    params = rpc.get("params")
                    if isinstance(params, list):
                        cnt = len(params)
                    elif isinstance(params, dict) and isinstance(params.get("list"), list):
                        cnt = len(params["list"])
                    else:
                        cnt = 1
                    self._record_master_inflight(mid, str(method), cnt)
        elif self.role == 1:
            for rpc in rpcs:
                method = rpc.get("method")
                if method in ("_sync.ble_keep_alive", "_sync.ble_mesh_keep_alive"):
                    params = rpc.get("params")
                    if isinstance(params, list):
                        for item in params:
                            did = str(item.get("did") or "").strip() if isinstance(item, dict) else ""
                            if did and did not in self._announced_local_dids:
                                self._announced_local_dids.add(did)
                                self._publish_mips("local/bt/devOnline", {"did": did})
                elif method in ("_sync.ble_dev_offline", "_sync.ble_mesh_offline"):
                    params = rpc.get("params")
                    items = params.get("list") if isinstance(params, dict) else None
                    if isinstance(items, list):
                        for item in items:
                            did = str(item.get("did") or "").strip() if isinstance(item, dict) else ""
                            if did:
                                self._announced_local_dids.discard(did)
                                if not self._is_did_on_any_remote(did):
                                    self._publish_mips("local/bt/devOffline", {"did": did})
                elif method in ("_async.ble_event", "properties_changed", "event_occured"):
                    params = rpc.get("params")
                    did = _extract_msg_did(method, params)
                    if did:
                        # Local events are published directly to UniHome Link by ble_gateway.py
                        # (single owner); only mirror onto local MIPS bus here to avoid duplicates.
                        self._publish_mips(
                            "local/bt/devMsg",
                            {"did": did, "method": method, "params": params},
                        )

    def flush_pending_replies(self) -> None:
        """Publish any deferred MIPS replies queued by BleGatewayState onto their reply_topic."""
        pending = self.state.pending_mips_replies
        if not pending:
            return
        items = pending[:]
        pending.clear()
        if not self._mqtt_ready:
            return
        for reply_topic, msg_id, payload in items:
            if reply_topic:
                self._publish_mips(reply_topic, payload, msg_id=msg_id)

    def _remote_map(self, src_gw: str) -> dict[str, tuple[int, int, int]] | None:
        """The device map of a remote gateway, created within the same cap as _remote_gws.

        `src_gw` is the `version` string of whatever published on the bus, so an
        unbounded set of names; gateway_info_report already holds that set to
        _MAX_REMOTE_GWS and the keep-alive path has to as well. At the cap an
        unregistered gateway's map is evicted first (oldest first); when every
        slot is a registered gateway the newcomer is simply not tracked.
        """
        rmap = self._remote_devs.get(src_gw)
        if rmap is not None:
            return rmap
        if len(src_gw) > _MAX_SRC_GW_LEN:
            return None
        if len(self._remote_devs) >= _MAX_REMOTE_GWS:
            victim = next((k for k in self._remote_devs if k not in self._remote_gws), None)
            if victim is None:
                return None
            del self._remote_devs[victim]
        rmap = self._remote_devs[src_gw] = {}
        return rmap

    def _sweep_remote_devs(self, now_s: int) -> None:
        """Forget remote sub-devices (and empty maps) not refreshed within _REMOTE_DEV_TTL_S."""
        if (now_s - self._last_remote_sweep) < _REMOTE_SWEEP_S:
            return
        self._last_remote_sweep = now_s
        cutoff = now_s - _REMOTE_DEV_TTL_S
        gone: list[str] = []
        for gw in list(self._remote_devs):
            rmap = self._remote_devs[gw]
            for did in [d for d, (_c, _r, ts) in rmap.items() if ts < cutoff]:
                del rmap[did]
                gone.append(did)
            if not rmap:
                del self._remote_devs[gw]
        if self.role == 1:
            for did in dict.fromkeys(gone):
                if did not in self._announced_local_dids and not self._is_did_on_any_remote(did):
                    self._publish_mips("local/bt/devOffline", {"did": did})
                    _notify_link_offline(did)

    def _is_did_on_any_remote(self, did: str) -> bool:
        return any(did in devs for devs in self._remote_devs.values())

    def next_deadline(self, now: float) -> float | None:
        """Earliest upcoming timer deadline for event-loop timeout calculation."""
        del now
        if not self.enabled:
            return None
        if self._sock is None:
            return self._last_attempt_at + self._reconnect_backoff_s
        deadlines: list[float] = []
        if self._tx_buf and self._tx_blocked_since is not None:
            deadlines.append(self._tx_blocked_since + SEND_STALL_S)
        if not self._mqtt_ready:
            deadlines.append(self._connect_started_at + _HANDSHAKE_TIMEOUT_S)
            return min(deadlines)
        deadlines.append(self._last_rx_at + _MQTT_IDLE_TIMEOUT_S)
        deadlines.append(self._last_ping_at + _MQTT_PING_S)
        if self.role == 0:
            deadlines.append(self._last_role_req_at + _ROLE_RETRY_S)
        else:
            deadlines.append(self._last_role_req_at + _ROLE_REFRESH_S)
            if self.role == 2:
                deadlines.append(self._last_info_report_at + _REPORT_REFRESH_S)
            if self.role in (1, 2) and self.state.bt_role_acked != self.role:
                deadlines.append(self._last_role_cloud_sent + _ROLE_CLOUD_RETRY_S)
        return min(deadlines)

    def tick(self, now: float, wall_ts: int) -> list[dict]:
        """Maintain MIPS broker connection, keepalive PINGREQ, role discovery, and periodic re-report."""
        self._sweep_remote_devs(int(now))
        if not self.enabled:
            return []
        if self._sock is None:
            self._try_connect(now)
            return []

        if self._tx_buf and self._tx_blocked_since is not None and (now - self._tx_blocked_since) >= SEND_STALL_S:
            self.close()
            return []

        if not self._mqtt_ready:
            if (now - self._connect_started_at) >= _HANDSHAKE_TIMEOUT_S:
                self.close()
            return []

        if (now - self._last_rx_at) >= _MQTT_IDLE_TIMEOUT_S:
            log("MIPS broker keepalive timeout; reconnecting")
            self.close()
            return []

        if (now - self._last_ping_at) >= _MQTT_PING_S:
            self._last_ping_at = now
            if not self._send_raw(b"\xc0\x00"):
                return []

        self.flush_pending_replies()
        cloud_out: list[dict] = []
        if self.role == 0:
            if (now - self._last_role_req_at) >= _ROLE_RETRY_S:
                self._query_role(now)
        else:
            if (now - self._last_role_req_at) >= _ROLE_REFRESH_S:
                self._query_role(now)
            if self.role == 2 and (now - self._last_info_report_at) >= _REPORT_REFRESH_S:
                self._send_gateway_info_report(now)
            if (
                self.role in (1, 2)
                and self.state.bt_role_acked != self.role
                and (now - self._last_role_cloud_sent) >= _ROLE_CLOUD_RETRY_S
            ):
                cloud_out.append(self._build_bt_gateway_changed_rpc(now))

        return cloud_out

    def on_readable(self, now: float, wall_ts: int) -> list[dict]:
        """Drain readable bytes from the MIPS socket and return any cloud-bound RPCs."""
        if self._sock is None:
            return []
        try:
            chunk = self._sock.recv(16384)
        except OSError as exc:
            if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK, errno.EINTR):
                return []
            self.close()
            return []
        if not chunk:
            self.close()
            return []

        self._last_rx_at = now
        self._rx_buf.extend(chunk)
        if len(self._rx_buf) > _MAX_RX_BYTES:
            log("MIPS rx buffer exceeded cap; reconnecting")
            self.close()
            return []

        cloud_out: list[dict] = []
        pos = 0
        buf = self._rx_buf
        while len(buf) - pos >= 2:
            pkt_type = buf[pos] >> 4
            flags = buf[pos] & 0x0F
            try:
                dec = _mqtt_decode_len(buf, pos + 1)
            except ValueError:
                self.close()
                return cloud_out
            if dec is None:
                break
            rem_len, hdr_end = dec
            total_len = hdr_end + rem_len
            if len(buf) < total_len:
                break
            body = bytes(buf[hdr_end:total_len])
            pos = total_len

            if pkt_type == 2:  # CONNACK
                if len(body) >= 2 and body[1] == 0:
                    self._mqtt_ready = True
                    sub_pkt = _mqtt_subscribe_pkt(self._next_pkt_id(), _SUB_TOPICS)
                    if not self._send_raw(sub_pkt):
                        if pos:
                            del buf[:pos]
                        return cloud_out
                else:
                    self.close()
                    return cloud_out
            elif pkt_type == 9:  # SUBACK
                if not self._subscribed:
                    self._subscribed = True
                    log(f"connected MIPS bus ({self.unix_sock.name})")
                    self._query_gw_info()
                    if self.local_did or self.state.local_did:
                        self._query_role(now)
            elif pkt_type == 3:  # PUBLISH
                self._handle_publish(flags, body, now, wall_ts, cloud_out)
            elif pkt_type == 13:  # PINGRESP
                pass
            elif pkt_type == 14:  # DISCONNECT
                if pos:
                    del buf[:pos]
                self.close()
                return cloud_out
        if pos:
            del buf[:pos]
        return cloud_out

    def _handle_publish(
        self,
        flags: int,
        body: bytes,
        now: float,
        wall_ts: int,
        cloud_out: list[dict],
    ) -> None:
        parsed = mqtt_wire.parse_publish_body((3 << 4) | flags, body)
        if parsed is None:
            return
        topic, _pkt_id, payload = parsed
        try:
            msg = unpack_mips_message(payload)
            if msg is None:
                return
            self._dispatch_mips(topic, msg, now, wall_ts, cloud_out)
        except OSError:
            raise
        except Exception as exc:
            _drop_log(f"dropped malformed MIPS message on {_CTRL_RE.sub('.', topic)[:64]} ({type(exc).__name__})")

    def _reply_json(self, msg: MipsMessage, payload: dict) -> None:
        if msg.reply_topic:
            self._publish_mips(msg.reply_topic, payload, msg_id=msg.msg_id)

    def _reply_rpc(self, msg: MipsMessage, rid: object, result: object) -> None:
        if msg.reply_topic:
            self._publish_mips(msg.reply_topic, {"id": rid, "result": result}, msg_id=msg.msg_id)

    def _dispatch_mips(
        self,
        topic: str,
        msg: MipsMessage,
        now: float,
        wall_ts: int,
        cloud_out: list[dict],
    ) -> None:
        if topic == _TOPIC_INIT_ACK:
            self._handle_init_ack(msg, now, wall_ts, cloud_out)
        elif topic == _TOPIC_MASTER_ACK:
            self._handle_master_ack(msg, now)
        elif topic == "local/central/selfRoleChange":
            self._handle_role_change_broadcast(msg, now, wall_ts, cloud_out)
        elif topic == "local/central/gwRoleChange":
            self._query_role(now)
        elif topic == _TOPIC_GW_REQ:
            self._handle_gw_rpc_req(msg, now, wall_ts, cloud_out)
        elif topic == "local/bt/getServiceReady":
            self._reply_json(msg, {"result": True})
        elif topic == "local/bt/getServiceStatus":
            self._reply_json(msg, {"version": _BT_SVC_VERSION, "resourceSynced": True})
        elif topic == "local/bt/getDevList":
            self._reply_json(msg, self._build_bt_dev_list(msg.msg_id))
        elif topic == "local/bt/rpcReq":
            self._handle_primary_bt_rpc(msg, now, wall_ts, cloud_out)

    def _parse_json(self, payload: bytes) -> dict | None:
        if not payload:
            return {}
        try:
            obj = FINITE_DECODER.decode(payload.decode("utf-8"))
        except JSON_ERRORS:
            return None
        return obj if isinstance(obj, dict) else None

    def _handle_init_ack(
        self,
        msg: MipsMessage,
        now: float,
        wall_ts: int,
        cloud_out: list[dict],
    ) -> None:
        kind = self._init_inflight.pop(msg.msg_id, None)
        if kind is None:
            return
        obj = self._parse_json(msg.payload)
        if obj is None:
            return
        if kind == "gw_info":
            res = obj.get("result")
            if isinstance(res, dict):
                did = res.get("did")
                if isinstance(did, int) and not isinstance(did, bool):
                    did = str(did)
                if isinstance(did, str) and did.strip():
                    self.local_did = did.strip()
                    if not self.state.local_did:
                        self.state.local_did = self.local_did
                mdl = res.get("model")
                if isinstance(mdl, str) and mdl.strip():
                    self.model = _CTRL_RE.sub("", mdl.strip())[:64]
                pd = res.get("pdid") or res.get("product_id")
                if isinstance(pd, int) and not isinstance(pd, bool) and pd > 0:
                    self.pdid = pd
            if (self.local_did or self.state.local_did) and self.role == 0 and "get_role" not in self._init_inflight.values():
                self._query_role(now)
        elif kind == "get_role":
            res = obj.get("result")
            if isinstance(res, int) and not isinstance(res, bool) and res in (0, 1, 2):
                force = res == 2 and not self.master_registered and (now - self._last_info_report_at) >= 5.0
                self._apply_role(res, now, wall_ts, force_sync=force, cloud_out=cloud_out)

    def _handle_role_change_broadcast(
        self,
        msg: MipsMessage,
        now: float,
        wall_ts: int,
        cloud_out: list[dict],
    ) -> None:
        obj = self._parse_json(msg.payload)
        if obj is None:
            return
        params = obj.get("params")
        new_role = params.get("newRole") if isinstance(params, dict) else obj.get("newRole")
        if isinstance(new_role, int) and not isinstance(new_role, bool) and new_role in (0, 1, 2):
            self._apply_role(new_role, now, wall_ts, force_sync=True, cloud_out=cloud_out)
        else:
            self._query_role(now)

    def _handle_master_ack(self, msg: MipsMessage, now: float) -> None:
        meta = self._master_inflight.pop(msg.msg_id, None)
        obj = self._parse_json(msg.payload)
        if obj is None:
            return
        err = obj.get("error")
        if isinstance(err, dict):
            code = err.get("code")
            emsg = _CTRL_RE.sub(" ", str(err.get("message") or ""))[:120]
            method = meta[0] if meta else "unknown"
            if code == -1 and meta and "not support" in emsg.lower():
                self._unsupported_master_methods.add(method)
                log(f"master rpc {method} unsupported on primary (code={code}); skipping")
                return
            log(f"master rpc {method} error code={code} msg={emsg}")
            return
        method = meta[0] if meta else ""
        res = obj.get("result")
        if method == "local.gateway_info_report":
            self.master_registered = True
            if not self._info_ack_logged:
                self._info_ack_logged = True
                gw_flag = 1 if (self.state.enabled or self.state.mesh_enabled) else 0
                log(f"registered with Primary bt_service (role={self.role} gateway_flag={gw_flag})")
        elif method == "_sync.ble_mesh_ctl_info" and isinstance(res, dict):
            uni_addr = res.get("uni_address")
            if isinstance(uni_addr, int) and not isinstance(uni_addr, bool) and uni_addr > 0:
                self.state.ctl_uni_address = uni_addr
            if not self._ctl_ack_logged:
                self._ctl_ack_logged = True
                log(f"Primary bt_service synced _sync.ble_mesh_ctl_info (uni_address={self.state.ctl_uni_address})")
        elif method == "_sync.ble_keep_alive" and isinstance(res, dict):
            intvl = res.get("intvl")
            if isinstance(intvl, (int, float)) and not isinstance(intvl, bool) and 60 <= intvl <= 86400:
                self.state._cloud_keepalive_s = float(intvl)
            flt = res.get("filter")
            flt_n = self.state.apply_ble_filter(flt, now) if isinstance(flt, list) else 0
            if not self._ka_ack_logged:
                self._ka_ack_logged = True
                cnt = meta[1] if meta else 0
                log(f"Primary bt_service accepted BLE keepalive (count={cnt} demoted={flt_n})")

    def _handle_gw_rpc_req(
        self,
        msg: MipsMessage,
        now: float,
        wall_ts: int,
        cloud_out: list[dict],
    ) -> None:
        obj = self._parse_json(msg.payload)
        if obj is None:
            if msg.reply_topic:
                self._publish_mips(msg.reply_topic, format_mips_error(-10002, "Invalid JSON"), msg_id=msg.msg_id)
            return
        method = obj.get("method")
        rid = obj.get("id")
        if not isinstance(method, str) or rid is None:
            return

        if method == "local.bt_gateway_status":
            params = obj.get("params")
            if isinstance(params, dict) and params.get("did"):
                self._reply_rpc(msg, rid, self._gateway_info_params(now))
            else:
                self._reply_rpc(msg, rid, ["ok"])
                self._send_gateway_info_report(now)
                self._send_snapshot_to_master(wall_ts, now)
            return

        if method == "local.ble_mesh_ascribe":
            self._reply_rpc(msg, rid, ["ok"])
            if self.role == 2 and (now - self._last_snapshot_sent) >= 5.0:
                self._send_snapshot_to_master(wall_ts, now)
            return

        if method == "local.gateway_role_change":
            self._reply_rpc(msg, rid, ["ok"])
            params = obj.get("params")
            r = params.get("role") if isinstance(params, dict) else None
            if isinstance(r, int) and not isinstance(r, bool) and r in (1, 2):
                self._apply_role(r, now, wall_ts, force_sync=True, cloud_out=cloud_out)
            else:
                self._query_role(now)
            return

        if method in _DELEGATE_GW_METHODS:
            mips_reply = (
                (msg.reply_topic or "", msg.msg_id)
                if method in ("set_properties", "get_properties", "action")
                else None
            )
            replies = self.state.handle_downlink(obj, now, wall_ts=wall_ts, mips_reply=mips_reply)
            replied = False
            for rep in replies:
                if "method" not in rep and rep.get("id") == rid:
                    self._reply_json(msg, rep)
                    replied = True
                else:
                    cloud_out.append(rep)
            if not replied and method in ("local.bt_ble_demote", "local.ble_dev_info_changed"):
                self._reply_rpc(msg, rid, ["ok"])
            return

    def _build_bt_dev_list(self, req_id: int) -> dict:
        devs: dict[str, dict] = {}
        for d in self.state.authed.values():
            devs[d.did] = {"online": True}
        if self.state.mesh_enabled:
            for md in self.state.mesh.devices_by_did.values():
                devs[md.did] = {"online": True}
        for rmap in self._remote_devs.values():
            for did in rmap:
                devs.setdefault(did, {"online": True})
        return {"id": req_id, "devices": devs}

    def _handle_primary_bt_rpc(
        self,
        msg: MipsMessage,
        now: float,
        wall_ts: int,
        cloud_out: list[dict],
    ) -> None:
        obj = self._parse_json(msg.payload)
        if obj is None:
            return
        method = obj.get("method")
        rid = obj.get("id")
        if not isinstance(method, str) or rid is None:
            return
        src_gw = (msg.version or "").strip()
        is_remote = bool(src_gw and src_gw != "local" and src_gw != self.local_did)

        if method == "local.gateway_info_report" and is_remote:
            params = obj.get("params")
            if isinstance(params, dict):
                if len(self._remote_gws) >= _MAX_REMOTE_GWS and src_gw not in self._remote_gws:
                    oldest_gw = next(iter(self._remote_gws))
                    self._remote_gws.pop(oldest_gw, None)
                    self._remote_devs.pop(oldest_gw, None)
                self._remote_gws[src_gw] = {
                    "did": src_gw,
                    "model": str(params.get("model") or "")[:64],
                    "version": str(params.get("version") or "")[:32],
                    "gateway_flag": int(params.get("gateway_flag", 1)) if isinstance(params.get("gateway_flag"), int) else 1,
                    "role": int(params.get("role", 2)) if isinstance(params.get("role"), int) else 2,
                }
            self._reply_rpc(msg, rid, ["ok"])
            return

        if method in ("_sync.ble_keep_alive", "_sync.ble_mesh_keep_alive") and is_remote:
            ctype = 6 if method == "_sync.ble_keep_alive" else 16
            params = obj.get("params")
            rmap = self._remote_map(src_gw)
            if rmap is not None and isinstance(params, list):
                for item in params[:32]:
                    if not isinstance(item, dict):
                        continue
                    did = str(item.get("did") or "").strip()
                    rssi = item.get("rssi", -75)
                    if not did or not isinstance(rssi, int) or isinstance(rssi, bool):
                        continue
                    was_known = did in self._announced_local_dids or self._is_did_on_any_remote(did)
                    if len(rmap) < _MAX_REMOTE_DEVS or did in rmap:
                        rmap[did] = (ctype, max(-127, min(0, rssi)), int(now))
                    if self.role == 1 and not was_known:
                        self._publish_mips("local/bt/devOnline", {"did": did})
            self._reply_rpc(msg, rid, {"intvl": 1200})
            return

        if method in ("_sync.ble_dev_offline", "_sync.ble_mesh_offline") and is_remote:
            params = obj.get("params")
            items = params.get("list") if isinstance(params, dict) else None
            rmap = self._remote_devs.get(src_gw)
            if rmap is not None and isinstance(items, list):
                for item in items[:32]:
                    did = str(item.get("did") or "").strip() if isinstance(item, dict) else ""
                    if did and did in rmap:
                        rmap.pop(did, None)
                        if self.role == 1 and did not in self._announced_local_dids and not self._is_did_on_any_remote(did):
                            self._publish_mips("local/bt/devOffline", {"did": did})
                            _notify_link_offline(did)
            self._reply_rpc(msg, rid, ["ok"])
            return

        if method in ("_async.ble_event", "properties_changed", "event_occured") and is_remote:
            params = obj.get("params")
            did = _extract_msg_did(method, params)
            if self.role == 1 and did:
                proto = ""
                rmap = self._remote_devs.get(src_gw)
                if rmap is not None and did in rmap:
                    proto = "ble" if rmap[did][0] == 6 else "mesh"
                elif did in self.state.mesh.devices_by_did:
                    proto = "mesh"
                elif method == "_async.ble_event":
                    proto = "ble"
                self._publish_mips("local/bt/devMsg", {"did": did, "method": method, "params": params})
                _forward_mips_to_unihome_link(did, method, params, protocol=proto)
            self._reply_rpc(msg, rid, ["ok"])
            return

        if method == "miIO.bt_gateways_list" and self.role == 1:
            gws: list[dict] = []
            if self.local_did:
                gws.append(
                    {
                        "did": self.local_did,
                        "model": self.model,
                        "version": self.bt_gw_version,
                        "gateway_flag": 1 if (self.state.enabled or self.state.mesh_enabled) else 0,
                        "role": 1,
                    }
                )
            gws.extend(dict(gw_info) for gw_info in self._remote_gws.values())
            self._reply_rpc(msg, rid, {"gateways": gws})
            return

        if method == "miIO.bt_gateway_sub_dev" and self.role == 1:
            params = obj.get("params")
            target_gw = str(params.get("did") or "").strip() if isinstance(params, dict) else ""
            sub_devs: list[dict] = []
            if not target_gw or target_gw == self.local_did:
                sub_devs.extend(
                    {"did": d.did, "rssi": d.last_rssi, "connect_type": 6}
                    for d in self.state.authed.values()
                )
                if self.state.mesh_enabled:
                    sub_devs.extend(
                        {"did": md.did, "rssi": md.last_rssi, "connect_type": 16}
                        for md in self.state.mesh.devices_by_did.values()
                    )
            if target_gw and target_gw in self._remote_devs:
                sub_devs.extend(
                    {"did": did, "rssi": rssi, "connect_type": ctype}
                    for did, (ctype, rssi, _ts) in self._remote_devs[target_gw].items()
                )
            self._reply_rpc(msg, rid, {"devices": sub_devs})
            return

        if method in _DELEGATE_GW_METHODS and not is_remote:
            self._handle_gw_rpc_req(msg, now, wall_ts, cloud_out)
