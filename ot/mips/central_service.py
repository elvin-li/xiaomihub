#!/usr/bin/env python3
"""Native Python replacement for vendor `central_service` (`v1.1.1`).

Implements Xiaomi's central hub election, UDP 53535 OT beacon, `live-peers.json`
/ `central-register.json` mDNS coordination, Secondary mTLS MQTT bridge (`:18883`),
and Primary loopback/ACL/topology orchestration inside PID 1 without `qemu-arm`.

Before enabling native mode at startup (or after an OTA update swaps
`/usr/bin/central_service`), `probe_central_service_compat()` validates ELF markers,
extracts embedded CA certificates, and caches the result by SHA-256; any
protocol incompatibility automatically falls back to chroot `central_service`.
"""
from __future__ import annotations

import base64
import binascii
import concurrent.futures
import contextlib
from dataclasses import dataclass
import ipaddress
import json
import os
from pathlib import Path
import re
import selectors
import socket
import sys
import threading
import time
from typing import Any

ROOT = Path((os.environ.get("XIAOMIHUB_ROOT") or "").strip() or Path(__file__).resolve().parents[2])
for _p in (ROOT / "lib", ROOT / "ot", ROOT):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from central_certs import (
    CERT_MAX_BYTES as _CERT_MAX_BYTES,
    DEFAULT_CA_PEM as _DEFAULT_CA_PEM,
    generate_ec_key_and_csr,
    validate_cert_pair,
)
import hubconf
from loglimit import KeyedRateLimiter, flush_all, write_line
from net import tcp_splice, wake_loop
from net.mqtt_client import MqttConn as _MqttConn
import runtime
import safeio
from wire import mips as mips_wire
from wire import mqtt as mqtt_wire
from wire.central_profile import (
    ROLE_PRIMARY,
    ROLE_SECONDARY,
    ROLE_UNKNOWN,
    BeaconReplayGuard,
    CentralProfile,
    compare_profiles,
    compute_cert_cn,
    compute_mid,
    derive_beacon_key,
    pack_ot_beacon,
    parse_ot_beacon as parse_ot_beacon,
    parse_ot_beacon_ex,
    parse_priority_str,
)

from ot.mips.compat import invalidate_cache_file, probe_cached_elf
from ot.pack import dnssd_bridge

SERVICE_NAME = "central"
DEFAULT_VERSION = "v1.1.1"
DEFAULT_MQTT_PORT = 18883
DEFAULT_MIPS_PORT = 8884
DEFAULT_OT_BEACON_PORT = 53535

_PROBE_VERSION = 1
_ELF_MAX_BYTES = 4 * 1024 * 1024
_CACHE_MAX_BYTES = 16 * 1024
_CACHE_NAME = ".xh_central_compat.json"
_ACL_MAX_BYTES = 512 * 1024
_MAX_PACKET_BYTES = 2 * 1024 * 1024

_ERR_INVALID_PARAMS = -10002
_ERR_UNKNOWN = -10001

_ELECTION_TIMEOUT_S = 10.0
_OFFLINE_ELECTION_TIMEOUT_S = 1.5
_BEACON_VOTE_INTERVAL_S = 1.0
_BEACON_PRIMARY_INTERVAL_S = 60.0
_SECONDARY_WATCHDOG_S = 60.0
_CHALLENGE_DELAY_S = 50.0
_LOCAL_PING_S = 25.0
_REMOTE_KEEPALIVE_S = 15
_REMOTE_PING_S = 10.0
_REMOTE_RX_TIMEOUT_S = 35.0
_PEERS_POLL_S = 2.0
_ACL_REFRESH_S = 86400.0
_CLOUD_RETRY_BASE_S = 5.0
_CLOUD_RETRY_CAP_S = 300.0

_DC_SLOTS = runtime.DC_SLOTS
_PEM_RE = re.compile(rb"-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----\n?")
_VERSION_RE = re.compile(rb"v\d+\.\d+\.\d+")

_ACL_CDN_URL = "https://cdn.cnbj1.fds.api.mi-img.com/smarthome-hub/acl.json"

_REQUIRED_ELF_MARKERS: tuple[bytes, ...] = (
    b"local/central/getRole",
    b"local/central/getMasterInfo",
    b"local/central/selfRoleChange",
    b"local/central/gwRoleChange",
    b"local/central/auth",
    b"local/central/getGwList",
    b"local/central/challenge",
    b"local/central/subMaster",
    b"local/central/unsubMaster",
    b"local/central/reqChallenge",
    b"master/central/challenge",
    b"_miot-central._tcp",
    b"acl.json",
    b"central_service",
    b"/masterhub",
    b"/hub/topology",
)

_ROLE_TOPICS_PRIMARY: tuple[str, ...] = (
    "local/central/auth",
    "local/central/getGwList",
    "local/central/challenge",
    "local/mqttServer/clientJoin",
    "local/mqttServer/clientLeave",
    "local/devInfo/devDel/#",
)
_ROLE_TOPICS_SECONDARY: tuple[str, ...] = (
    "local/central/subMaster",
    "local/central/unsubMaster",
    "local/central/reqChallenge",
)


def log(msg: str) -> None:
    write_line(sys.stderr, f"[mips-central] {msg}\n")


_log_limited = KeyedRateLimiter(log, max_keys=64)


@dataclass(frozen=True, **_DC_SLOTS)
class CentralServiceCompat:
    """Extracted protocol parameters from vendor `central_service`."""

    version: str = DEFAULT_VERSION
    ca_pem: str = _DEFAULT_CA_PEM
    source: str = "default"


def invalidate_compat_cache(data_dir: Path) -> None:
    """Remove cached ``central_service`` compatibility result if present."""
    invalidate_cache_file(data_dir, _CACHE_NAME)


def inspect_central_service_elf(elf_bytes: bytes) -> tuple[bool, CentralServiceCompat, str]:
    """Validate `central_service` ELF protocol markers and extract CA bundle."""
    if len(elf_bytes) < 64 or elf_bytes[:4] != b"\x7fELF":
        return False, CentralServiceCompat(), "not an ELF binary"

    missing = [m.decode("ascii", "replace") for m in _REQUIRED_ELF_MARKERS if m not in elf_bytes]
    if missing:
        return False, CentralServiceCompat(), f"missing protocol markers: {', '.join(missing[:3])}"

    version = DEFAULT_VERSION
    anchor = elf_bytes.find(b"central_service")
    if anchor >= 0:
        win = elf_bytes[max(0, anchor - 128) : min(len(elf_bytes), anchor + 256)]
        m = _VERSION_RE.search(win)
        if m is not None:
            version = m.group(0).decode("ascii", "replace")
    if version == DEFAULT_VERSION:
        for m in _VERSION_RE.finditer(elf_bytes):
            cand = m.group(0).decode("ascii", "replace")
            if cand.startswith("v1."):
                version = cand
                break

    pems = _PEM_RE.findall(elf_bytes)
    ca_pem = "\n".join(p.decode("ascii", "ignore").strip() for p in pems) + "\n" if pems else _DEFAULT_CA_PEM
    return True, CentralServiceCompat(version=version, ca_pem=ca_pem, source="elf"), "elf ok"


def probe_central_service_compat(rootfs: Path, data_dir: Path) -> tuple[bool, CentralServiceCompat, str]:
    """Check whether native ``MipsCentralService`` matches vendor ``central_service``."""
    return probe_cached_elf(
        rootfs / "usr" / "bin" / "central_service",
        data_dir,
        cache_name=_CACHE_NAME,
        probe_version=_PROBE_VERSION,
        max_bytes=_ELF_MAX_BYTES,
        cache_max_bytes=_CACHE_MAX_BYTES,
        env_var="XH_NATIVE_CENTRAL_SERVICE",
        default_spec=CentralServiceCompat(source="env"),
        inspect_fn=inspect_central_service_elf,
        decode_cache_fn=lambda cached: CentralServiceCompat(
            version=str(cached.get("version") or DEFAULT_VERSION),
            ca_pem=str(cached.get("ca_pem") or _DEFAULT_CA_PEM),
            source="cache",
        ),
        encode_cache_fn=lambda spec: {"version": spec.version, "ca_pem": spec.ca_pem},
        label="central_service",
    )


class CentralAclStore:
    """Manages `/data/local/central_service/acl.json` rules and updates."""

    def __init__(self, rootfs: Path, data_dir: Path) -> None:
        self._data_path = data_dir / "local" / "central_service" / "acl.json"
        self._rootfs_path = rootfs / "etc" / "central_service" / "acl.json"
        self._lock = threading.Lock()
        self._doc: dict = {}
        self.reload()

    def _load_file(self, path: Path) -> dict | None:
        raw = safeio.read_bytes_capped(path, _ACL_MAX_BYTES, follow_symlinks=False)
        if not raw:
            return None
        try:
            obj = json.loads(raw.decode("utf-8", "replace"))
        except Exception:
            return None
        if isinstance(obj, dict) and isinstance(obj.get("model"), dict) and isinstance(obj.get("template"), dict):
            return obj
        return None

    def reload(self) -> None:
        doc = self._load_file(self._data_path) or self._load_file(self._rootfs_path) or {
            "version": 0,
            "model": {},
            "template": {},
        }
        with self._lock:
            self._doc = doc

    @property
    def version(self) -> int:
        with self._lock:
            val = self._doc.get("version", 0)
            return int(val) if isinstance(val, (int, float)) else 0

    def try_update_from_json(self, raw: bytes) -> bool:
        try:
            obj = json.loads(raw.decode("utf-8", "replace"))
        except Exception:
            return False
        if not isinstance(obj, dict) or not isinstance(obj.get("model"), dict) or not isinstance(obj.get("template"), dict):
            return False
        new_ver = obj.get("version")
        if not isinstance(new_ver, (int, float)) or isinstance(new_ver, bool):
            return False
        with self._lock:
            cur_ver = self._doc.get("version", 0)
            if isinstance(cur_ver, (int, float)) and int(new_ver) <= int(cur_ver):
                return False
            encoded = json.dumps(obj, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
            try:
                self._data_path.parent.mkdir(parents=True, exist_ok=True)
                safeio.atomic_write_bytes(
                    self._data_path,
                    encoded,
                    mode=0o644,
                    sync=True,
                    fsync_parent=True,
                    refuse_symlink=True,
                )
            except OSError as exc:
                _log_limited("acl-write", f"failed to persist acl.json v{int(new_ver)}: {exc}")
                return False
            self._doc = obj
        return True

    def build_auth_response(self, model: str) -> dict | None:
        """Build `{"acl":{"pub":[...],"sub":[...]},"data":{"role":N}}` for `model`."""
        with self._lock:
            models = self._doc.get("model")
            templates = self._doc.get("template")
        if not isinstance(models, dict) or not isinstance(templates, dict):
            return None
        entry = models.get(model)
        if not isinstance(entry, dict):
            return None
        role = entry.get("role")
        if not isinstance(role, (int, float)) or isinstance(role, bool):
            return None
        acl_ids = entry.get("acl")
        pub: list = []
        sub: list = []
        if isinstance(acl_ids, list):
            for tid in acl_ids:
                if not isinstance(tid, (int, float)) or isinstance(tid, bool):
                    continue
                tmpl = templates.get(str(int(tid)))
                if not isinstance(tmpl, dict):
                    continue
                sub_t = tmpl.get("sub_topic")
                if isinstance(sub_t, list):
                    sub.extend(x for x in sub_t if isinstance(x, str))
                elif isinstance(sub_t, str):
                    sub.append(sub_t)
                pub_t = tmpl.get("pub_topic")
                if isinstance(pub_t, list):
                    pub.extend(x for x in pub_t if isinstance(x, str))
                elif isinstance(pub_t, str):
                    pub.append(pub_t)
        return {"acl": {"pub": pub, "sub": sub}, "data": {"role": int(role)}}


def _cert_dir(data_dir: Path) -> Path:
    return data_dir / "local" / "central_service"


def _extract_iface_names(raw: str) -> list[str]:
    if not raw:
        return []
    with contextlib.suppress(Exception):
        arr = json.loads(raw)
        if isinstance(arr, list):
            out = []
            for item in arr:
                if isinstance(item, dict) and isinstance(item.get("name"), str) and item["name"].strip():
                    out.append(item["name"].strip())
            return out
    return []


class MipsCentralService:
    """Native `central` (`v1.1.1`) state machine running in one selector thread."""

    def __init__(
        self,
        *,
        rootfs: Path | str = "/opt/miot_rootfs",
        data_dir: Path | str = "/data",
        mqtt_port: int = DEFAULT_MQTT_PORT,
        lan_ip: str = "",
        did: str = "",
        compat: CentralServiceCompat | None = None,
        unix_sock: Path | str | None = None,
        tcp_endpoint: tuple[str, int] | None = ("127.0.0.1", DEFAULT_MIPS_PORT),
        udp_port: int = DEFAULT_OT_BEACON_PORT,
        bind_udp: bool = True,
        prop_svc: object | None = None,
        beacon_key: bytes | str | None = None,
    ) -> None:
        self.rootfs = Path(rootfs)
        self.data_dir = Path(data_dir)
        self.mqtt_port = int(mqtt_port)
        self.compat = compat or CentralServiceCompat()
        self.unix_sock = Path(unix_sock) if unix_sock is not None else (self.rootfs / "tmp" / "mosquitto.sock")
        self.tcp_endpoint = tcp_endpoint
        self.udp_port = int(udp_port)
        self._bind_udp = bool(bind_udp)
        self._prop_svc = prop_svc

        self._lock = threading.Lock()
        self._enabled = False
        self._offline_primary = False
        self._wake: wake_loop.WakePipe | None = None
        self._stop = threading.Event()
        self._executor = concurrent.futures.ThreadPoolExecutor(max_workers=2, thread_name_prefix="xh-central-io")

        self._next_msg_id = (int.from_bytes(os.urandom(4), "little") & 0x7FFFFFFF) or 1
        self._acl = CentralAclStore(self.rootfs, self.data_dir)

        self._did = str(did or "").strip()
        self._uid = ""
        self._homeid = ""
        self._model = ""
        self._priority: tuple[int, int, int] = parse_priority_str(
            str(hubconf.get("central.priority", "160.0.0") or "160.0.0")
        )
        self._online = False
        self._link_type = 0
        self._lan_ip = str(lan_ip or "").strip()
        self._ifaces: list[str] = ["eth0"]
        self._refresh_props()

        self._role = ROLE_UNKNOWN
        self._master_did = ""
        self._master_ip = ""
        self._master_port = self.mqtt_port
        self._pending_secondary: tuple[str, str, int] | None = None
        self._pending_primary_challenge = False
        self._active_sel: selectors.BaseSelector | None = None
        self._certs_ready = False
        self._cert_req_inflight = False
        if beacon_key is None:
            raw_bkey = (os.environ.get("XH_CENTRAL_BEACON_KEY") or "").strip() or str(
                hubconf.get("central.beacon_key", "") or ""
            ).strip()
            self._beacon_secret: bytes | str = raw_bkey
        else:
            self._beacon_secret = beacon_key
        self._beacon_counter = max(1, time.time_ns() & 0xFFFFFFFFFFFFFFFF)
        self._replay_guard = BeaconReplayGuard()

        self._election_deadline = 0.0
        self._last_vote_tx = 0.0
        self._last_primary_tx = 0.0
        self._secondary_unhealthy_since = 0.0
        self._challenge_due_at = 0.0
        self._role_reset_requested = False
        self._last_peers_poll = 0.0
        self._peers_sig: tuple[int, int, int] | None = None
        self._last_acl_check = 0.0
        self._next_cloud_sync_at = 0.0
        self._cloud_retry_s = _CLOUD_RETRY_BASE_S

        # Secondary state: topic -> set of caller version strings
        self._master_subs: dict[str, set[str]] = {}
        # Primary state: did -> {"ip": str, "role": int}
        self._auth_roles: dict[str, int] = {}
        self._clients: dict[str, dict] = {}
        self._client_identities: dict[str, dict[str, Any]] = {}
        self._pending_replies: dict[int, tuple[threading.Event, list[bytes | None]]] = {}

        self._udp_sock: socket.socket | None = None
        self._udp_tx_socks: list[socket.socket] = []

        self._local_svc = _MqttConn(
            "central-svc",
            client_id=SERVICE_NAME,
            keepalive_s=60,
            ping_interval_s=_LOCAL_PING_S,
            rx_timeout_s=90.0,
            on_ready=self._on_svc_ready,
            on_publish=self._on_svc_publish,
            on_close=self._on_svc_close,
            on_wake=self._poke,
            on_log_error=_log_limited,
        )
        self._local_router = _MqttConn(
            "central-router",
            client_id="router",
            keepalive_s=60,
            ping_interval_s=_LOCAL_PING_S,
            rx_timeout_s=90.0,
            on_ready=self._on_router_ready,
            on_publish=self._on_router_publish,
            on_close=self._on_aux_close,
            on_wake=self._poke,
            on_log_error=_log_limited,
        )
        self._remote_mtls = _MqttConn(
            "central-remote",
            client_id=self._did or "central",
            keepalive_s=_REMOTE_KEEPALIVE_S,
            ping_interval_s=_REMOTE_PING_S,
            rx_timeout_s=_REMOTE_RX_TIMEOUT_S,
            on_ready=self._on_remote_ready,
            on_publish=self._on_remote_publish,
            on_close=self._on_remote_close,
            on_wake=self._poke,
            on_log_error=_log_limited,
        )
        self._local_loopback = _MqttConn(
            "central-loopback",
            client_id="loopback",
            keepalive_s=60,
            ping_interval_s=_LOCAL_PING_S,
            rx_timeout_s=90.0,
            on_ready=self._on_loopback_ready,
            on_publish=self._on_loopback_publish,
            on_close=self._on_aux_close,
            on_wake=self._poke,
            on_log_error=_log_limited,
        )

    def _alloc_msg_id(self) -> int:
        with self._lock:
            mid = (self._next_msg_id + 1) & 0xFFFFFFFF
            self._next_msg_id = mid or 1
            return self._next_msg_id

    def _poke(self) -> None:
        wake = self._wake
        if wake is not None:
            wake.poke()

    def _read_prop(self, key: str) -> str:
        ps = self._prop_svc
        if ps is not None:
            getter = getattr(ps, "get_prop", None)
            if callable(getter):
                with contextlib.suppress(Exception):
                    val = str(getter(key) or "").strip()
                    if val:
                        return val
        return ""

    def _refresh_props(self) -> None:
        for attr, keys in (
            ("_did", ("persist.ot.did", "ro.sys.did")),
            ("_uid", ("persist.ot.miio_uid",)),
            ("_homeid", ("persist.ot.homeid",)),
            ("_model", ("ro.sys.model",)),
        ):
            if getattr(self, attr):
                continue
            for k in keys:
                val = self._read_prop(k)
                if val:
                    setattr(self, attr, val)
                    break
        if not self._lan_ip:
            ip = self._read_prop("ro.sys.lanip")
            if ip:
                self._lan_ip = ip
        prio = self._read_prop("persist.central.priority") or self._read_prop("ro.sys.priority")
        if prio:
            self._priority = parse_priority_str(prio, self._priority)
        phy = self._read_prop("ro.sys.phylist")
        ifaces = _extract_iface_names(phy)
        if ifaces:
            self._ifaces = ifaces

    @property
    def self_mid(self) -> bytes:
        return compute_mid(self._uid, self._homeid)

    def _beacon_auth_key(self) -> bytes | None:
        secret = self._beacon_secret
        if not secret:
            return None
        key = derive_beacon_key(secret, self.self_mid)
        return key or None

    def _next_beacon_counter(self) -> int:
        now_ns = time.time_ns() & 0xFFFFFFFFFFFFFFFF
        with self._lock:
            nxt = max(now_ns, self._beacon_counter + 1) & 0xFFFFFFFFFFFFFFFF
            if nxt == 0:
                nxt = 1
            self._beacon_counter = nxt
            return nxt

    def _pack_beacon(self, role: int) -> bytes:
        key = self._beacon_auth_key()
        ctr = self._next_beacon_counter() if key is not None else None
        return pack_ot_beacon(self.build_self_profile(role), self.mqtt_port, auth_key=key, counter=ctr)

    def build_self_profile(self, role_override: int | None = None) -> CentralProfile:
        role = self._role if role_override is None else role_override
        did_int = int(self._did) if self._did.isdigit() else 0
        online = 1 if (self._online or self._offline_primary) else 0
        return CentralProfile(
            ver=1,
            online=online,
            bit0=0,
            did=did_int,
            mid=self.self_mid,
            priority=self._priority,
            role=role,
            link_type=self._link_type,
            signed_b21=0,
            flags_b22=2,
        )

    def set_enabled(self, enabled: bool, *, offline_primary: bool = False) -> None:
        with self._lock:
            self._enabled = bool(enabled)
            self._offline_primary = bool(offline_primary)
        self._poke()

    def close(self) -> None:
        self._stop.set()
        with self._lock:
            self._enabled = False
        self._poke()
        flush_all()

    # ------------------------------------------------------------------
    # Local MIPS service bus helpers
    # ------------------------------------------------------------------

    def _publish_svc(
        self,
        topic: str,
        payload: bytes | str,
        *,
        msg_id: int | None = None,
        reply_topic: str | None = None,
        version: str = "local",
    ) -> bool:
        mid = self._alloc_msg_id() if msg_id is None else msg_id
        return self._local_svc.publish_mips(topic, payload, msg_id=mid, reply_topic=reply_topic, version=version)

    def _reply_svc(self, req: mips_wire.MipsMessage, payload: bytes | str) -> bool:
        if not req.reply_topic:
            return False
        return self._publish_svc(req.reply_topic, payload, msg_id=req.msg_id, version="local")

    def _reply_err_svc(self, req: mips_wire.MipsMessage, code: int, msg_text: str) -> bool:
        return self._reply_svc(req, mips_wire.format_mips_error(code, msg_text))

    def _call_local_rpc(self, topic: str, payload: str | bytes, *, timeout_s: float = 4.0) -> dict | None:
        mid = self._alloc_msg_id()
        done = threading.Event()
        box: list[bytes | None] = [None]
        with self._lock:
            self._pending_replies[mid] = (done, box)
        try:
            if not self._publish_svc(topic, payload, msg_id=mid, reply_topic="local/central/rpcReply"):
                return None
            if not done.wait(timeout_s):
                return None
            raw = box[0]
            if not raw:
                return None
            obj = json.loads(raw.decode("utf-8", "replace"))
            return obj if isinstance(obj, dict) else None
        except Exception:
            return None
        finally:
            with self._lock:
                self._pending_replies.pop(mid, None)

    def _on_svc_ready(self, conn: _MqttConn) -> None:
        subs = [
            "local/central/getServiceReady",
            "local/central/getServiceStatus",
            "local/central/getRole",
            "local/central/getMasterInfo",
            "local/central/rpcReply",
            "local/baseGw/statusChange",
        ]
        if self._role == ROLE_PRIMARY:
            subs.extend(_ROLE_TOPICS_PRIMARY)
        elif self._role == ROLE_SECONDARY:
            subs.extend(_ROLE_TOPICS_SECONDARY)
        conn.subscribe(subs)
        self._publish_svc("local/central/serviceReady", "{}")
        self._publish_svc("local/central/serviceStatusChange", '{"resourceSynced":true}')
        if self._role != ROLE_UNKNOWN:
            self._publish_svc(
                "local/central/selfRoleChange",
                json.dumps(
                    {"did": self._did, "ip": self._lan_ip, "params": {"oldRole": 0, "newRole": self._role}},
                    separators=(",", ":"),
                ),
            )
        self._executor.submit(self._sync_basegw_and_certs)

    def _on_svc_close(self, _conn: _MqttConn, reason: str) -> None:
        with self._lock:
            for ev, _box in self._pending_replies.values():
                ev.set()
        _log_limited("svc-close", f"central local bus closed: {reason}")

    def _on_aux_close(self, conn: _MqttConn, reason: str) -> None:
        _log_limited(f"aux-close:{conn.name}", f"{conn.name} closed: {reason}")

    def _on_router_ready(self, conn: _MqttConn) -> None:
        conn.subscribe(("master/#",))

    def _on_remote_ready(self, conn: _MqttConn) -> None:
        pending = self._pending_secondary
        was_challenge = self._pending_primary_challenge
        if pending is not None:
            peer_did, peer_ip, peer_port = pending
            self._pending_secondary = None
            self._pending_primary_challenge = False
            if was_challenge and self._role == ROLE_PRIMARY:
                log(f"mTLS-verified stronger primary did={peer_did}; demoting for re-election")
                self._change_role_to(ROLE_UNKNOWN, sel=self._active_sel)
                return
            if self._role == ROLE_UNKNOWN:
                self._change_role_to(
                    ROLE_SECONDARY,
                    master_did=peer_did,
                    master_ip=peer_ip,
                    master_port=peer_port,
                    sel=self._active_sel,
                    keep_remote=True,
                )
        subs: list[str] = []
        if self._did:
            subs.append(f"{self._did}/#")
        with self._lock:
            for t in self._master_subs:
                subs.append(f"master/{t}")
        if subs:
            conn.subscribe(subs)
        self._secondary_unhealthy_since = 0.0
        log(f"secondary connected to primary {self._master_did or '?'} ({self._master_ip}:{self._master_port})")

    def _on_remote_close(self, _conn: _MqttConn, reason: str) -> None:
        if self._pending_secondary is not None:
            peer_did, peer_ip, _peer_port = self._pending_secondary
            self._pending_secondary = None
            self._pending_primary_challenge = False
            _log_limited("probe-fail", f"mTLS verification failed for peer did={peer_did}@{peer_ip}: {reason}")
        if self._role == ROLE_SECONDARY and self._secondary_unhealthy_since <= 0.0:
            self._secondary_unhealthy_since = time.monotonic()
        _log_limited("remote-close", f"secondary mTLS link closed: {reason}")

    def _on_loopback_ready(self, conn: _MqttConn) -> None:
        subs = ["master/#"]
        if self._did:
            subs.append(f"{self._did}/#")
        conn.subscribe(subs)
        log("primary loopback router connected")

    # ------------------------------------------------------------------
    # Message forwarding (exact match with central_service ASM)
    # ------------------------------------------------------------------

    def _on_router_publish(self, topic: str, raw_payload: bytes) -> None:
        """Secondary local `master/#` -> remote mTLS verbatim (`fn_b970`)."""
        if self._role != ROLE_SECONDARY or not self._remote_mtls.is_ready:
            return
        self._remote_mtls.queue_send(mqtt_wire.build_publish(topic, raw_payload))

    def _on_remote_publish(self, topic: str, raw_payload: bytes) -> None:
        """Secondary remote `<prefix>/<rest>` -> local `local/<rest>` (`fn_a6c8`)."""
        if self._role != ROLE_SECONDARY or not self._local_router.is_ready:
            return
        slash = topic.find("/")
        if slash < 0:
            return
        local_topic = f"local{topic[slash:]}"
        msg = mips_wire.unpack_mips_message(raw_payload)
        if msg is None:
            return
        new_rt: str | None = None
        if msg.reply_topic:
            rt_slash = msg.reply_topic.find("/")
            if rt_slash < 0:
                return
            new_rt = f"master{msg.reply_topic[rt_slash:]}"
        self._local_router.publish_mips(
            local_topic,
            msg.payload,
            msg_id=msg.msg_id,
            reply_topic=new_rt,
            version="master",
        )

    def _on_loopback_publish(self, topic: str, raw_payload: bytes) -> None:
        """Primary `<prefix>/<rest>` -> local `local/<rest>` (`fn_a5a0`)."""
        if self._role != ROLE_PRIMARY or not self._local_loopback.is_ready:
            return
        slash = topic.find("/")
        if slash < 0:
            return
        local_topic = f"local{topic[slash:]}"
        msg = mips_wire.unpack_mips_message(raw_payload)
        if msg is None:
            return
        ver = self._did if topic.startswith("master/") else "master"
        self._local_loopback.publish_mips(
            local_topic,
            msg.payload,
            msg_id=msg.msg_id,
            reply_topic=msg.reply_topic,
            version=ver,
        )

    # ------------------------------------------------------------------
    # BaseGw sync + Cert provisioning (worker thread)
    # ------------------------------------------------------------------

    def _sync_basegw_and_certs(self) -> None:
        info = self._call_local_rpc("local/baseGw/getGwInfo", "{}", timeout_s=3.0)
        res = info.get("result") if isinstance(info, dict) else None
        if isinstance(res, dict):
            did = str(res.get("did") or "").strip()
            uid = str(res.get("uid") or "").strip()
            model = str(res.get("model") or "").strip()
            prio = str(res.get("priority") or "").strip()
            if did:
                self._did = did
                self._remote_mtls.client_id = did
            if uid:
                self._uid = uid
            if model:
                self._model = model
            if prio:
                self._priority = parse_priority_str(prio, self._priority)
            raw_if = res.get("interfaces")
            if isinstance(raw_if, list) and raw_if:
                self._ifaces = [str(x).strip() for x in raw_if if str(x).strip()]

        st = self._call_local_rpc("local/baseGw/getGwStatus", "{}", timeout_s=3.0)
        sres = st.get("result") if isinstance(st, dict) else None
        if isinstance(sres, dict):
            self._apply_basegw_status(sres)
        self._ensure_certs_worker()
        self._last_peers_poll = 0.0
        self._poke()

    def _request_role_reset(self) -> None:
        with self._lock:
            self._role_reset_requested = True
        self._poke()

    def _apply_basegw_status(self, st: dict) -> None:
        hid = str(st.get("homeid") or "").strip()
        if hid and hid != self._homeid:
            self._homeid = hid
            if self._role in (ROLE_PRIMARY, ROLE_SECONDARY):
                log("homeid changed; resetting role for re-election")
                self._request_role_reset()
        if "online" in st:
            self._online = bool(st.get("online"))
        if isinstance(st.get("linkType"), int) and not isinstance(st.get("linkType"), bool):
            self._link_type = int(st["linkType"])
        ip = str(st.get("ip") or "").strip()
        if ip and ip != "0.0.0.0":
            self._lan_ip = ip

    def _ensure_certs_worker(self) -> None:
        cdir = _cert_dir(self.data_dir)
        cdir.mkdir(parents=True, exist_ok=True)
        ca_p = cdir / "ca.crt"
        crt_p = cdir / "device.crt"
        key_p = cdir / "device.key"
        if not (safeio.read_bytes_capped(ca_p, _CERT_MAX_BYTES, follow_symlinks=False) or b"").strip():
            with contextlib.suppress(OSError):
                safeio.atomic_write_bytes(ca_p, self.compat.ca_pem.encode("ascii"), mode=0o644, refuse_symlink=True)

        exp_cn = compute_cert_cn(self._uid, self._did, 14) if (self._uid and self._did) else ""
        if validate_cert_pair(ca_p, crt_p, key_p, expected_cn=exp_cn):
            self._certs_ready = True
            self._poke()
            return
        # Allow offline pre-provisioned self-signed chain when uid is empty.
        if not self._uid and validate_cert_pair(ca_p, crt_p, key_p, expected_cn=""):
            self._certs_ready = True
            self._poke()
            return

        if not (self._uid and self._did and self._online):
            return
        with self._lock:
            if self._cert_req_inflight:
                return
            self._cert_req_inflight = True
        try:
            gen = generate_ec_key_and_csr(exp_cn)
            if gen is None:
                _log_limited("cert-csr", "cannot generate CSR: cryptography and openssl unavailable")
                return
            key_pem, csr_b64 = gen
            req_body = json.dumps(
                {"id": self._alloc_msg_id(), "method": "_sync.device_get_cert", "params": {"csr": csr_b64, "device_type": 14}},
                separators=(",", ":"),
            )
            resp = self._call_local_rpc("local/ot/rpcReq", req_body, timeout_s=8.0)
            res = resp.get("result") if isinstance(resp, dict) else None
            cert_raw = res.get("cert") if isinstance(res, dict) else (res if isinstance(res, str) else None)
            if not isinstance(cert_raw, str) or not cert_raw.strip():
                _log_limited("cert-rpc", "device_get_cert failed or returned empty cert")
                return
            if "BEGIN CERTIFICATE" in cert_raw:
                cert_bytes = cert_raw.encode("ascii", "ignore")
            else:
                cert_bytes = base64.b64decode(cert_raw)
            if b"BEGIN CERTIFICATE" not in cert_bytes:
                return
            safeio.atomic_write_bytes(key_p, key_pem, mode=0o600, refuse_symlink=True)
            safeio.atomic_write_bytes(crt_p, cert_bytes, mode=0o644, refuse_symlink=True)
            self._certs_ready = validate_cert_pair(ca_p, crt_p, key_p, expected_cn=exp_cn)
            log("provisioned central device certificate")
        except Exception as exc:
            _log_limited("cert-err", f"cert provisioning error: {exc}")
        finally:
            with self._lock:
                self._cert_req_inflight = False
            self._poke()

    # ------------------------------------------------------------------
    # Cloud /http reporting & Primary auth helpers (worker thread)
    # ------------------------------------------------------------------

    def _call_http_post(self, url: str, body: dict) -> bool:
        req = json.dumps({"url": url, "body": body}, separators=(",", ":"), ensure_ascii=False)
        resp = self._call_local_rpc("local/http/post", req, timeout_s=8.0)
        if not isinstance(resp, dict) or "error" in resp:
            return False
        code = resp.get("code")
        if isinstance(code, int) and code != 0 and code != 200:
            return False
        res = resp.get("result")
        if isinstance(res, dict) and isinstance(res.get("code"), int) and res["code"] != 0:
            return False
        return True

    def _sync_primary_cloud_worker(self) -> None:
        if self._role != ROLE_PRIMARY or not self._online or self._offline_primary or not self._lan_ip:
            return
        with self._lock:
            devs = [{"did": d, "role": int(info.get("role", 0))} for d, info in self._clients.items()]
        ok1 = self._call_http_post("/masterhub", {"ip": self._lan_ip})
        ok2 = self._call_http_post("/hub/topology", {"masterIp": self._lan_ip, "hubDevices": devs})
        if ok1 and ok2:
            self._cloud_retry_s = _CLOUD_RETRY_BASE_S
            self._next_cloud_sync_at = 0.0
        else:
            self._next_cloud_sync_at = time.monotonic() + self._cloud_retry_s
            self._cloud_retry_s = min(_CLOUD_RETRY_CAP_S, self._cloud_retry_s * 2.0)
            self._poke()

    def _refresh_acl_worker(self) -> None:
        req = json.dumps({"method": "GET", "url": _ACL_CDN_URL}, separators=(",", ":"))
        resp = self._call_local_rpc("local/http/request", req, timeout_s=10.0)
        if not isinstance(resp, dict) or "error" in resp:
            return
        body = resp.get("body")
        if body is None and isinstance(resp.get("result"), dict):
            body = resp["result"].get("body") or resp["result"]
        if isinstance(body, dict):
            raw = json.dumps(body, separators=(",", ":")).encode("utf-8")
        elif isinstance(body, str):
            raw = body.encode("utf-8")
        else:
            return
        if self._acl.try_update_from_json(raw):
            log(f"updated acl.json to version {self._acl.version}")

    def _handle_auth_worker(self, req: mips_wire.MipsMessage, did: str, client_type: int) -> None:
        if client_type == 1:
            model = "xiaomi.phone.controller"
        elif client_type == 2:
            model = "xiaomi.proxy.controller"
        else:
            q = json.dumps({"filter": {"did": [did]}, "info": ["did", "model"]}, separators=(",", ":"))
            resp = self._call_local_rpc("local/devInfo/getInfo", q, timeout_s=4.0)
            model = ""
            res = resp.get("result") if isinstance(resp, dict) else None
            if isinstance(res, dict):
                lst = res.get("list")
                if isinstance(lst, list) and lst and isinstance(lst[0], dict):
                    model = str(lst[0].get("model") or "").strip()
                elif isinstance(res.get("model"), str):
                    model = res["model"].strip()
            if not model:
                self._reply_err_svc(req, _ERR_UNKNOWN, "Can not get model")
                return

        auth_obj = self._acl.build_auth_response(model)
        if auth_obj is None:
            self._reply_err_svc(req, _ERR_UNKNOWN, "Invalid acl")
            return
        role = int(auth_obj["data"]["role"])
        with self._lock:
            self._auth_roles[did] = role
        self._reply_svc(req, json.dumps(auth_obj, separators=(",", ":"), ensure_ascii=False))

    def _run_challenge_primary_worker(self) -> None:
        prof_b64 = base64.b64encode(self.build_self_profile().pack()).decode("ascii")
        resp = self._call_local_rpc("master/central/challenge", json.dumps({"profile": prof_b64}, separators=(",", ":")), timeout_s=8.0)
        res = resp.get("result") if isinstance(resp, dict) else None
        if res is True:
            log("Challenge success; demoting for re-election")
            self._request_role_reset()
        elif isinstance(resp, dict):
            _log_limited("challenge-rej", "Challenge is rejected by primary")

    def _handle_incoming_challenge_worker(self, req: mips_wire.MipsMessage, peer_did: str) -> None:
        self._call_local_rpc("local/fileSync/forceSync", "{}", timeout_s=5.0)
        self._call_local_rpc("local/hotDataSync/forceSync", "{}", timeout_s=5.0)
        self._reply_svc(req, '{"result":true}')
        log(f"Start abdication in favor of peer did={peer_did}")
        self._request_role_reset()

    # ------------------------------------------------------------------
    # Incoming MIPS RPC/Broadcast handler (`local_svc`)
    # ------------------------------------------------------------------

    def _on_svc_publish(self, topic: str, raw_payload: bytes) -> None:
        msg = mips_wire.unpack_mips_message(raw_payload)
        if msg is None:
            return

        if topic == "local/central/rpcReply":
            with self._lock:
                waiter = self._pending_replies.get(msg.msg_id)
            if waiter is not None:
                waiter[1][0] = msg.payload
                waiter[0].set()
            return

        if topic == "local/central/getServiceReady":
            self._reply_svc(msg, '{"result":true}')
            return

        if topic == "local/central/getServiceStatus":
            self._reply_svc(msg, f'{{"version":"{self.compat.version}","resourceSynced":true}}')
            return

        if topic == "local/central/getMasterInfo":
            mdid = self._did if self._role == ROLE_PRIMARY else (self._master_did if self._role == ROLE_SECONDARY else "")
            self._reply_svc(msg, json.dumps({"did": mdid}, separators=(",", ":")))
            return

        try:
            obj = json.loads(msg.payload.decode("utf-8", "replace")) if msg.payload else {}
        except Exception:
            obj = None

        if topic == "local/central/getRole":
            if not isinstance(obj, dict):
                self._reply_err_svc(msg, _ERR_INVALID_PARAMS, "Invalid params")
                return
            if obj.get("self") is True:
                self._reply_svc(msg, f'{{"result":{self._role}}}')
                return
            qdid = obj.get("did")
            if isinstance(qdid, str) and qdid:
                if qdid == self._did:
                    self._reply_svc(msg, f'{{"result":{self._role}}}')
                elif self._role == ROLE_PRIMARY:
                    with self._lock:
                        cinfo = self._clients.get(qdid)
                    self._reply_svc(msg, f'{{"result":{int(cinfo["role"]) if cinfo else 0}}}')
                else:
                    self._reply_svc(msg, '{"result":0}')
                return
            self._reply_err_svc(msg, _ERR_INVALID_PARAMS, "Invalid params")
            return

        if topic == "local/baseGw/statusChange":
            if isinstance(obj, dict):
                self._apply_basegw_status(obj)
                if not self._certs_ready:
                    self._executor.submit(self._ensure_certs_worker)
            return

        # Secondary-only APIs/broadcasts
        if self._role == ROLE_SECONDARY:
            if topic == "local/central/reqChallenge":
                if not isinstance(obj, dict) or (msg.version and msg.version not in ("local", "master")):
                    return
                self._challenge_due_at = time.monotonic() + _CHALLENGE_DELAY_S
                return
            if topic in ("local/central/subMaster", "local/central/unsubMaster"):
                if not isinstance(obj, dict) or not isinstance(obj.get("topic"), str) or not obj["topic"]:
                    self._reply_err_svc(msg, _ERR_INVALID_PARAMS, "Invalid params")
                    return
                sub_t = obj["topic"]
                caller = msg.version or "local"
                if topic == "local/central/subMaster":
                    with self._lock:
                        callers = self._master_subs.setdefault(sub_t, set())
                        first = len(callers) == 0
                        callers.add(caller)
                    if first and self._remote_mtls.is_ready:
                        self._remote_mtls.subscribe((f"master/{sub_t}",))
                else:
                    with self._lock:
                        callers = self._master_subs.get(sub_t)
                        last = False
                        if callers is not None:
                            callers.discard(caller)
                            if not callers:
                                self._master_subs.pop(sub_t, None)
                                last = True
                    if last and self._remote_mtls.is_ready:
                        self._remote_mtls.unsubscribe((f"master/{sub_t}",))
                self._reply_svc(msg, '{"result":true}')
                return

        # Primary-only APIs/broadcasts
        if self._role == ROLE_PRIMARY:
            if topic == "local/central/getGwList":
                with self._lock:
                    lst = [
                        {"did": d, "ip": str(info.get("ip") or ""), "role": int(info.get("role", 0))}
                        for d, info in self._clients.items()
                    ]
                self._reply_svc(msg, json.dumps({"result": {"list": lst}}, separators=(",", ":")))
                return

            if topic == "local/central/auth":
                if not isinstance(obj, dict) or not isinstance(obj.get("did"), str) or not obj["did"]:
                    self._reply_err_svc(msg, _ERR_INVALID_PARAMS, "Invalid params")
                    return
                ctype = obj.get("type")
                if not isinstance(ctype, int) or isinstance(ctype, bool):
                    self._reply_err_svc(msg, _ERR_INVALID_PARAMS, "Invalid params")
                    return
                self._executor.submit(self._handle_auth_worker, msg, obj["did"], ctype)
                return

            if topic == "local/central/challenge":
                if not isinstance(obj, dict) or not isinstance(obj.get("profile"), str):
                    self._reply_err_svc(msg, _ERR_INVALID_PARAMS, "Invalid params")
                    return
                try:
                    peer_prof = CentralProfile.unpack(base64.b64decode(obj["profile"]))
                except (binascii.Error, ValueError):
                    peer_prof = None
                if peer_prof is None:
                    self._reply_svc(msg, '{"result":false}')
                    return
                peer_did = str(peer_prof.did)
                with self._lock:
                    known = peer_did in self._clients
                if known and compare_profiles(peer_prof, self.build_self_profile()) > 0:
                    self._executor.submit(self._handle_incoming_challenge_worker, msg, peer_did)
                else:
                    self._reply_svc(msg, '{"result":false}')
                return

            if topic == "local/mqttServer/clientJoin" and isinstance(obj, dict):
                cdid = str(obj.get("did") or "").strip()
                raw_ip = str(obj.get("ip") or "").strip()
                if cdid:
                    with self._lock:
                        prev = self._clients.get(cdid)
                        remembered = self._client_identities.get(cdid)
                        old_r = int(prev["role"]) if prev else 0
                        new_r = int(self._auth_roles.pop(cdid, prev["role"] if prev else ROLE_SECONDARY))
                        eff_ip = raw_ip or str((prev or {}).get("ip") or (remembered or {}).get("ip") or "")
                        merged_ident = dict(remembered) if remembered else {}
                        if prev:
                            merged_ident.update(prev)
                        for extra_k, extra_v in obj.items():
                            if extra_k not in ("did", "ip", "role") and extra_v not in (None, ""):
                                merged_ident[extra_k] = extra_v
                        merged_ident["ip"] = eff_ip
                        merged_ident["role"] = new_r
                        self._client_identities[cdid] = dict(merged_ident)
                        self._clients[cdid] = merged_ident
                    self._publish_svc(
                        "local/central/gwRoleChange",
                        json.dumps(
                            {"did": cdid, "ip": eff_ip, "params": {"oldRole": old_r, "newRole": new_r}},
                            separators=(",", ":"),
                        ),
                    )
                    self._executor.submit(self._sync_primary_cloud_worker)
                return

            if topic == "local/mqttServer/clientLeave" and isinstance(obj, dict):
                cdid = str(obj.get("did") or "").strip()
                if cdid:
                    with self._lock:
                        prev = self._clients.pop(cdid, None)
                        if prev is not None and prev.get("ip"):
                            ident = self._client_identities.setdefault(cdid, {})
                            ident["ip"] = str(prev.get("ip") or "")
                    if prev is not None:
                        self._publish_svc(
                            "local/central/gwRoleChange",
                            json.dumps(
                                {
                                    "did": cdid,
                                    "ip": str(prev.get("ip") or ""),
                                    "params": {"oldRole": int(prev.get("role", 0)), "newRole": 0},
                                },
                                separators=(",", ":"),
                            ),
                        )
                        self._executor.submit(self._sync_primary_cloud_worker)
                return

            if topic.startswith("local/devInfo/devDel"):
                ddid = ""
                if isinstance(obj, dict):
                    ddid = str(obj.get("did") or "").strip()
                if not ddid and topic.count("/") >= 3:
                    ddid = topic.rsplit("/", 1)[-1].strip()
                if ddid:
                    with self._lock:
                        self._clients.pop(ddid, None)
                        self._client_identities.pop(ddid, None)
                        self._auth_roles.pop(ddid, None)
                    self._publish_svc("local/central/deauth", json.dumps({"did": ddid}, separators=(",", ":")))
                return

    # ------------------------------------------------------------------
    # Role transitions, mDNS register file, UDP 53535 beacon
    # ------------------------------------------------------------------

    def _reg_file_path(self) -> Path:
        return self.data_dir / "local" / "central-register.json"

    def _remove_reg_file(self) -> None:
        with contextlib.suppress(OSError):
            p = self._reg_file_path()
            if not p.is_symlink():
                p.unlink(missing_ok=True)

    def _write_reg_file(self) -> None:
        inst = str(hubconf.get("local.mdns_instance", "") or "").strip()
        if not inst and self._did:
            inst = f"xiaomi-gateway-hub1-{self._did[-4:]}"
        prod_inst = str(hubconf.get("production.mdns_instance", "xiaomi-gateway-hub1-0001") or "").strip()
        if not inst or inst == prod_inst:
            return
        prof_b64 = base64.b64encode(self.build_self_profile(ROLE_PRIMARY).pack()).decode("ascii")
        with contextlib.suppress(OSError):
            safeio.atomic_write_json(
                self._reg_file_path(),
                {
                    "instance": inst,
                    "regtype": "_miot-central._tcp",
                    "port": self.mqtt_port,
                    "profile": prof_b64,
                },
                mode=0o600,
                sync=False,
                refuse_symlink=True,
            )

    def _change_role_to(
        self,
        new_role: int,
        *,
        master_did: str = "",
        master_ip: str = "",
        master_port: int = DEFAULT_MQTT_PORT,
        sel: selectors.BaseSelector | None = None,
        keep_remote: bool = False,
    ) -> None:
        old_role = self._role
        if old_role == new_role and (
            new_role != ROLE_SECONDARY or (master_did == self._master_did and master_ip == self._master_ip)
        ):
            return

        if not keep_remote:
            self._pending_secondary = None
            self._pending_primary_challenge = False

        # Tear down prior role
        if old_role == ROLE_PRIMARY:
            if self._local_svc.is_ready:
                self._local_svc.unsubscribe(_ROLE_TOPICS_PRIMARY)
            self._local_loopback.close(sel, reason="leave primary", silent=True)
            self._remove_reg_file()
            with self._lock:
                self._clients.clear()
                self._auth_roles.clear()
            self._next_cloud_sync_at = 0.0
            if not keep_remote and new_role == ROLE_UNKNOWN and self._remote_mtls.sock is not None:
                self._remote_mtls.close(sel, reason="leave primary", silent=True)
        elif old_role == ROLE_SECONDARY:
            if self._local_svc.is_ready:
                self._local_svc.unsubscribe(_ROLE_TOPICS_SECONDARY)
            if not keep_remote:
                self._remote_mtls.close(sel, reason="leave secondary", silent=True)
            self._local_router.close(sel, reason="leave secondary", silent=True)
            with self._lock:
                self._master_subs.clear()
            self._challenge_due_at = 0.0
            self._secondary_unhealthy_since = 0.0

        self._role = new_role
        now = time.monotonic()

        if new_role == ROLE_PRIMARY:
            self._master_did = self._did
            self._master_ip = self._lan_ip
            self._master_port = self.mqtt_port
            self._write_reg_file()
            self._last_primary_tx = 0.0
            if self._local_svc.is_ready:
                self._local_svc.subscribe(_ROLE_TOPICS_PRIMARY)
            self._local_loopback.open_unix_or_tcp(self.unix_sock, self.tcp_endpoint)
            if self._online and not self._offline_primary:
                self._executor.submit(self._sync_primary_cloud_worker)
                if now - self._last_acl_check >= _ACL_REFRESH_S or self._last_acl_check == 0.0:
                    self._last_acl_check = now
                    self._executor.submit(self._refresh_acl_worker)
            log(f"Current role: primary (did={self._did}, ip={self._lan_ip})")

        elif new_role == ROLE_SECONDARY:
            self._master_did = master_did
            self._master_ip = master_ip
            self._master_port = master_port
            self._secondary_unhealthy_since = now
            if self._local_svc.is_ready:
                self._local_svc.subscribe(_ROLE_TOPICS_SECONDARY)
            self._local_router.open_unix_or_tcp(self.unix_sock, self.tcp_endpoint)
            if not keep_remote:
                cdir = _cert_dir(self.data_dir)
                exp_cn = compute_cert_cn(self._uid, master_did, 14) if (self._uid and master_did) else ""
                self._remote_mtls.client_id = self._did or "central"
                self._remote_mtls.open_mtls(
                    master_ip,
                    master_port,
                    cdir / "ca.crt",
                    cdir / "device.crt",
                    cdir / "device.key",
                    expected_cn=exp_cn,
                )
            log(f"Current role: secondary (master={master_did}@{master_ip}:{master_port})")

        else:
            self._master_did = ""
            self._master_ip = ""
            self._last_peers_poll = 0.0
            dur = _OFFLINE_ELECTION_TIMEOUT_S if self._offline_primary else _ELECTION_TIMEOUT_S
            self._election_deadline = now + dur
            self._last_vote_tx = 0.0
            log("Current role: unknown (starting election)")

        if old_role != new_role and self._local_svc.is_ready:
            self._publish_svc(
                "local/central/selfRoleChange",
                json.dumps(
                    {"did": self._did, "ip": self._lan_ip, "params": {"oldRole": old_role, "newRole": new_role}},
                    separators=(",", ":"),
                ),
            )

    def _valid_peer_for_home(self, prof: CentralProfile, peer_ip: str) -> bool:
        if not peer_ip:
            return False
        if peer_ip == self._lan_ip:
            return False
        try:
            addr = ipaddress.IPv4Address(peer_ip)
        except ValueError:
            return False
        if addr.is_loopback or addr.is_unspecified:
            return False
        if self._did and str(prof.did) == self._did:
            return False
        if self.self_mid != b"\x00" * 8 and prof.mid != self.self_mid:
            return False
        return True

    def _start_mtls_peer_probe(
        self,
        peer_did: str,
        peer_ip: str,
        peer_port: int,
        *,
        for_primary_challenge: bool = False,
    ) -> None:
        if not self._certs_ready:
            _log_limited("probe-nocert", f"ignoring unsigned peer beacon did={peer_did}: certs not ready for mTLS verification")
            return
        target = (peer_did, peer_ip, int(peer_port))
        if self._pending_secondary == target and self._remote_mtls.sock is not None:
            return
        cdir = _cert_dir(self.data_dir)
        exp_cn = compute_cert_cn(self._uid, peer_did, 14) if (self._uid and peer_did) else ""
        self._pending_secondary = target
        self._pending_primary_challenge = for_primary_challenge
        self._remote_mtls.client_id = self._did or "central"
        if not self._remote_mtls.open_mtls(
            peer_ip,
            int(peer_port),
            cdir / "ca.crt",
            cdir / "device.crt",
            cdir / "device.key",
            expected_cn=exp_cn,
        ):
            self._pending_secondary = None
            self._pending_primary_challenge = False

    def _on_peer_signal(
        self,
        prof: CentralProfile,
        peer_ip: str,
        peer_port: int,
        *,
        reply_addr: tuple[str, int] | None = None,
        sel: selectors.BaseSelector | None = None,
        authenticated: bool = False,
        counter: int | None = None,
    ) -> None:
        if not self._valid_peer_for_home(prof, peer_ip):
            return
        if authenticated and not self._replay_guard.check_and_record(prof.did, counter):
            _log_limited("beacon-replay", f"dropped replayed authenticated beacon from did={prof.did}")
            return
        peer_did = str(prof.did)
        self_prof = self.build_self_profile()

        if self._role == ROLE_UNKNOWN:
            if prof.role == ROLE_PRIMARY or (prof.role == ROLE_UNKNOWN and compare_profiles(prof, self_prof) > 0):
                if authenticated:
                    self._change_role_to(
                        ROLE_SECONDARY,
                        master_did=peer_did,
                        master_ip=peer_ip,
                        master_port=peer_port,
                        sel=sel,
                    )
                else:
                    self._start_mtls_peer_probe(peer_did, peer_ip, peer_port, for_primary_challenge=False)
        elif self._role == ROLE_PRIMARY:
            if prof.role == ROLE_UNKNOWN and reply_addr is not None and self._udp_sock is not None:
                with contextlib.suppress(OSError):
                    self._udp_sock.sendto(self._pack_beacon(ROLE_PRIMARY), reply_addr)
            elif prof.role == ROLE_PRIMARY and compare_profiles(prof, self_prof) > 0:
                if authenticated:
                    log(f"detected authenticated stronger primary did={peer_did}; demoting for re-election")
                    self._change_role_to(ROLE_UNKNOWN, sel=sel)
                else:
                    log(f"ignoring unauthenticated primary demotion from did={peer_did}; verifying via mTLS")
                    self._start_mtls_peer_probe(peer_did, peer_ip, peer_port, for_primary_challenge=True)

    def _poll_live_peers(self, sel: selectors.BaseSelector | None = None) -> None:
        peers_file = self.data_dir / "local" / "live-peers.json"
        try:
            st = peers_file.stat()
            sig: tuple[int, int, int] | None = (st.st_ino, st.st_mtime_ns, st.st_size)
        except OSError:
            sig = None
        if sig is not None and sig == self._peers_sig and self._role != ROLE_UNKNOWN:
            return
        self._peers_sig = sig
        peers = dnssd_bridge.load_live_peers(self.data_dir)
        for peer in peers.values():
            prof_b64 = str(peer.get("profile") or "").strip()
            prof: CentralProfile | None = None
            if prof_b64:
                with contextlib.suppress(Exception):
                    prof = CentralProfile.unpack(base64.b64decode(prof_b64))
            if prof is None:
                try:
                    pdid = int(peer.get("did") or 0)
                    mid_hex = str(peer.get("mid") or "")
                    pmid = bytes.fromhex(mid_hex) if len(mid_hex) == 16 else b"\x00" * 8
                    role_str = str(peer.get("role") or "")
                    prole = ROLE_PRIMARY if role_str == "primary" else (ROLE_SECONDARY if role_str == "secondary" else ROLE_UNKNOWN)
                    prof = CentralProfile(
                        online=1,
                        did=pdid,
                        mid=pmid,
                        priority=parse_priority_str(str(peer.get("priority") or "160.0.0")),
                        role=prole,
                    )
                except Exception:
                    continue
            self._on_peer_signal(prof, str(peer.get("ip") or ""), int(peer.get("port") or DEFAULT_MQTT_PORT), sel=sel)

    def _setup_udp_beacon(self, sel: selectors.BaseSelector) -> None:
        if not self._bind_udp or self._udp_sock is not None:
            return
        rx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            rx.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            rx.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            rx.bind(("0.0.0.0", self.udp_port))
            rx.setblocking(False)
            self._udp_sock = rx
            sel.register(rx, selectors.EVENT_READ, data="udp")
        except OSError as exc:
            tcp_splice.close_sock(rx)
            _log_limited("udp-bind", f"UDP beacon bind :{self.udp_port} skipped ({exc}); using live-peers.json")
            return

        so_bind = getattr(socket, "SO_BINDTODEVICE", 25)
        for iface in self._ifaces:
            tx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                tx.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
                with contextlib.suppress(OSError):
                    tx.setsockopt(socket.SOL_SOCKET, so_bind, iface.encode("utf-8") + b"\x00")
                tx.setblocking(False)
                self._udp_tx_socks.append(tx)
            except OSError:
                tcp_splice.close_sock(tx)

    def _teardown_udp_beacon(self, sel: selectors.BaseSelector | None) -> None:
        if self._udp_sock is not None:
            if sel is not None:
                with contextlib.suppress(Exception):
                    sel.unregister(self._udp_sock)
            tcp_splice.close_sock(self._udp_sock)
            self._udp_sock = None
        for tx in self._udp_tx_socks:
            tcp_splice.close_sock(tx)
        self._udp_tx_socks.clear()

    def _send_beacon(self, role: int) -> None:
        if not self._bind_udp:
            return
        pkt = self._pack_beacon(role)
        socks = self._udp_tx_socks or ([self._udp_sock] if self._udp_sock is not None else [])
        for s in socks:
            with contextlib.suppress(OSError):
                s.sendto(pkt, ("255.255.255.255", self.udp_port))

    # ------------------------------------------------------------------
    # Main selector loop
    # ------------------------------------------------------------------

    def serve_forever(self, stop: threading.Event | None = None) -> int:
        evt = stop if stop is not None else self._stop
        self._stop = evt
        wake = wake_loop.WakePipe()
        self._wake = wake
        unbind_stop = wake_loop.bind_stop_wake(evt, wake.poke, name="xh-central-stop")
        sel = selectors.DefaultSelector()
        self._active_sel = sel
        sel.register(wake.r, selectors.EVENT_READ, data="wake")

        last_local_try = 0.0
        last_aux_try = 0.0
        last_remote_try = 0.0
        try:
            while not evt.is_set():
                now = time.monotonic()
                with self._lock:
                    enabled = self._enabled
                    reset_role = self._role_reset_requested
                    self._role_reset_requested = False

                if not enabled:
                    if self._role != ROLE_UNKNOWN:
                        self._change_role_to(ROLE_UNKNOWN, sel=sel)
                    if self._local_svc.sock is not None:
                        self._local_svc.close(sel, silent=True)
                    self._teardown_udp_beacon(sel)
                    for key, _ in sel.select(timeout=5.0):
                        if key.data == "wake":
                            wake.drain()
                    continue

                if reset_role and self._role != ROLE_UNKNOWN:
                    self._change_role_to(ROLE_UNKNOWN, sel=sel)

                if self._local_svc.sock is None and now - last_local_try >= 1.0:
                    last_local_try = now
                    self._local_svc.open_unix_or_tcp(self.unix_sock, self.tcp_endpoint)

                self._setup_udp_beacon(sel)

                svc_ready = self._local_svc.is_ready
                if svc_ready and now - self._last_peers_poll >= _PEERS_POLL_S:
                    self._last_peers_poll = now
                    self._poll_live_peers(sel)

                can_elect = (
                    svc_ready and bool(self._did) and (self._certs_ready or self._offline_primary)
                )
                if self._role == ROLE_UNKNOWN and can_elect:
                    if self._election_deadline <= 0.0:
                        dur = _OFFLINE_ELECTION_TIMEOUT_S if self._offline_primary else _ELECTION_TIMEOUT_S
                        self._election_deadline = now + dur
                    if now - self._last_vote_tx >= _BEACON_VOTE_INTERVAL_S:
                        self._last_vote_tx = now
                        self._send_beacon(ROLE_UNKNOWN)
                    if now >= self._election_deadline:
                        self._change_role_to(ROLE_PRIMARY, sel=sel)

                elif self._role == ROLE_PRIMARY:
                    if now - self._last_primary_tx >= _BEACON_PRIMARY_INTERVAL_S:
                        self._last_primary_tx = now
                        self._send_beacon(ROLE_PRIMARY)
                    if self._local_loopback.sock is None and now - last_aux_try >= 2.0:
                        last_aux_try = now
                        self._local_loopback.open_unix_or_tcp(self.unix_sock, self.tcp_endpoint)
                    if self._next_cloud_sync_at > 0.0 and now >= self._next_cloud_sync_at:
                        self._next_cloud_sync_at = 0.0
                        self._executor.submit(self._sync_primary_cloud_worker)

                elif self._role == ROLE_SECONDARY:
                    if self._local_router.sock is None and now - last_aux_try >= 2.0:
                        last_aux_try = now
                        self._local_router.open_unix_or_tcp(self.unix_sock, self.tcp_endpoint)
                    if self._remote_mtls.sock is None:
                        if self._secondary_unhealthy_since <= 0.0:
                            self._secondary_unhealthy_since = now
                        elif now - self._secondary_unhealthy_since >= _SECONDARY_WATCHDOG_S:
                            log("secondary connection timeout; re-entering election")
                            self._change_role_to(ROLE_UNKNOWN, sel=sel)
                        elif now - last_remote_try >= 5.0 and self._master_ip:
                            last_remote_try = now
                            cdir = _cert_dir(self.data_dir)
                            exp_cn = compute_cert_cn(self._uid, self._master_did, 14) if (self._uid and self._master_did) else ""
                            self._remote_mtls.open_mtls(
                                self._master_ip,
                                self._master_port,
                                cdir / "ca.crt",
                                cdir / "device.crt",
                                cdir / "device.key",
                                expected_cn=exp_cn,
                            )
                    if self._challenge_due_at > 0.0 and now >= self._challenge_due_at:
                        self._challenge_due_at = 0.0
                        self._executor.submit(self._run_challenge_primary_worker)

                conns = (self._local_svc, self._local_router, self._remote_mtls, self._local_loopback)
                for c in conns:
                    c.sync_selector(sel)

                events = sel.select(timeout=1.0)
                now = time.monotonic()
                for key, mask in events:
                    tag = key.data
                    if tag == "wake":
                        wake.drain()
                    elif tag == "udp" and self._udp_sock is not None:
                        for _ in range(16):
                            try:
                                pkt, addr = self._udp_sock.recvfrom(1024)
                            except BlockingIOError:
                                break
                            except OSError:
                                break
                            parsed = parse_ot_beacon_ex(pkt, auth_key=self._beacon_auth_key())
                            if parsed is not None:
                                prof, mport, authed, ctr = parsed
                                self._on_peer_signal(
                                    prof,
                                    addr[0],
                                    mport,
                                    reply_addr=addr,
                                    sel=sel,
                                    authenticated=authed,
                                    counter=ctr,
                                )
                    elif isinstance(tag, _MqttConn):
                        tag.handle_events(sel, mask, now)

                for c in conns:
                    c.tick(sel, now)
        finally:
            unbind_stop()
            for c in (self._local_loopback, self._remote_mtls, self._local_router, self._local_svc):
                c.close(sel, silent=True)
            self._teardown_udp_beacon(sel)
            self._remove_reg_file()
            self._active_sel = None
            with contextlib.suppress(Exception):
                sel.close()
            self._wake = None
            wake.close()
            self._executor.shutdown(wait=False)
            flush_all()
        return 0
