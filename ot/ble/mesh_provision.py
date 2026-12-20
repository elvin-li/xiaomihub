"""Experimental Xiaomi BLE Mesh 1.0/2.0 GATT `0xFE95` Provisioning (`prov_mesh_secure`).

Implements Xiaomi Secure Auth GATT provisioning (`pb_type = 2`):
  1. Connect to `0xFE95` Mi Service (`0x0010` control, `0x0016` RDT auth).
  2. Write `START_REG` (`0x00000040`), receive `dev_cert` (`0x01`) + `dev_mesh_pub` (`0x03`).
  3. Call `_sync.ble_mesh_device_auth`, relay `server_cert` (`0x07`), `pub` (`0x03`), `sign` (`0x08`).
  4. Receive `dev_sign` (`0x08`), call `_sync.ble_mesh_device_bind`.
  5. Write `START_BIND` (`0x00000043`), send AES-128-CCM encrypted 4-TLV payload via RDT `0x09`.
  6. Wait for `PROV_SUCCESS` (`0x00000041`) and emit `_sync.ble_mesh_provision_done`.

Security invariants:
  - Disabled by default (`mesh_prov_enabled: false`); `pb_type = 1` (PSK ADV) is declined.
  - All keys, certs, and signatures stay strictly in RAM and are wiped on completion/failure.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import json
import os
import re
import secrets
import struct
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

_DC_SLOTS = {"slots": True} if sys.version_info >= (3, 10) else {}

# Control Point (0x0010) 4-byte little-endian opcodes (verified from miio_bt)
CTRL_START_REG = 0x00000040
CTRL_PROV_SUCCESS = 0x00000041
CTRL_PROV_FAILED = 0x00000042
CTRL_START_BIND = 0x00000043

# Xiaomi Reliable Data Transfer (RDT) control types (sn == 0x0000)
RDT_CMD = 0x00
RDT_ACK = 0x01

RDT_ACK_SUCCESS = 0x00
RDT_ACK_READY = 0x01
RDT_ACK_BUSY = 0x02
RDT_ACK_TIMEOUT = 0x03
RDT_ACK_CANCEL = 0x04
RDT_ACK_LOST = 0x05

# RDT payload data types for Mesh Secure Auth (verified from miio_bt 0x449660..0x44ae64)
RDT_TYPE_DEV_CERT = 0x01
RDT_TYPE_PUBKEY = 0x03
RDT_TYPE_DEV_SIGN = 0x04
RDT_TYPE_CLOUD_CERT = 0x07
RDT_TYPE_SERVER_SIGN = 0x08
RDT_TYPE_SIGN = RDT_TYPE_SERVER_SIGN
RDT_TYPE_PROV_DATA = 0x09

# Provisioning TLV tags (verified from mesh_secure_composer_provision_data 0x44abe4..0x44ad68)
TLV_DEVICE_KEY = 0x01
TLV_NET_INFO = 0x02
TLV_APP_KEY = 0x03
TLV_MODEL_BIND = 0x04

_MAX_RDT_PAYLOAD = 2048
_MAX_RDT_FRAMES = 128
_MAX_PROV_QUEUE = 16
_PROV_STEP_TIMEOUT_S = 20.0
_PROV_TOTAL_TIMEOUT_S = 45.0
_MAC_RE = re.compile(r"^[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}$")

_ST_U16 = struct.Struct("<H")
_ST_U32 = struct.Struct("<I")
_ST_RDT_CMD = struct.Struct("<HBBH")
_ST_RDT_ACK = struct.Struct("<HBB")
_ST_BB = struct.Struct("<BB")
_ST_HBIH = struct.Struct("<HBIH")
_ST_BBHH = struct.Struct("<BBHH")
_ST_HHHH = struct.Struct("<HHHH")


_AESCCM_CLS = None
_CRYPTO_CHECKED = False


def _get_aesccm():
    global _AESCCM_CLS, _CRYPTO_CHECKED
    if not _CRYPTO_CHECKED:
        _CRYPTO_CHECKED = True
        try:
            from cryptography.hazmat.primitives.ciphers.aead import AESCCM  # type: ignore[import-not-found]

            _AESCCM_CLS = AESCCM
        except Exception:
            _AESCCM_CLS = None
    return _AESCCM_CLS


def _has_crypto() -> bool:
    return _get_aesccm() is not None


def rdt_encode_cmd(data_type: int, total_frames: int) -> bytes:
    """Encode an RDT transfer-start CMD packet (`sn=0, cmd=0, type, total_frames`)."""
    return _ST_RDT_CMD.pack(0, RDT_CMD, data_type & 0xFF, total_frames & 0xFFFF)


def rdt_encode_ack(ack_code: int, missing_sns: tuple[int, ...] | list[int] = ()) -> bytes:
    """Encode an RDT ACK packet (`sn=0, cmd=1, ack_code[, missing_sns...]`)."""
    hdr = _ST_RDT_ACK.pack(0, RDT_ACK, ack_code & 0xFF)
    if ack_code == RDT_ACK_LOST and missing_sns:
        return hdr + b"".join(_ST_U16.pack(int(s) & 0xFFFF) for s in missing_sns[:32])
    return hdr


def rdt_encode_seg(sn: int, chunk: bytes) -> bytes:
    """Encode one 1-based RDT data segment (`sn:u16le + payload`)."""
    return _ST_U16.pack(sn & 0xFFFF) + chunk


def b64url_encode(raw: bytes) -> str:
    """Encode bytes using URL-safe Base64 (``-``/``_``) retaining ``=`` padding."""
    return base64.urlsafe_b64encode(raw).decode("ascii")


def b64url_decode(text: str) -> bytes:
    """Decode URL-safe or standard Base64, restoring omitted ``=`` padding."""
    cleaned = "".join(str(text or "").split())
    if not cleaned:
        raise ValueError("empty base64 string")
    norm = cleaned.replace("-", "+").replace("_", "/")
    pad = (-len(norm)) % 4
    if pad == 3:
        raise ValueError("invalid base64 length")
    norm += "=" * pad
    try:
        return base64.b64decode(norm, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError(f"invalid base64 payload: {exc}") from exc


def split_dev_mesh_pub(raw_pub_blob: bytes) -> tuple[str, str, str]:
    """Split device RDT ``0x03`` blob into ``(dev_info, manu_cert_id, dev_mesh_pub)``."""
    if len(raw_pub_blob) <= 20:
        raise ValueError(f"dev_mesh_pub blob too short ({len(raw_pub_blob)}B <= 20B)")
    dev_info = raw_pub_blob[0:12].hex()
    manu_cert_id = raw_pub_blob[12:20][::-1].hex()
    dev_mesh_pub = b64url_encode(raw_pub_blob[20:])
    return dev_info, manu_cert_id, dev_mesh_pub


def compute_provision_auth(static_oob: bytes) -> str:
    """Compute ``_sync.ble_mesh_provision_done`` ``auth`` hex string from 16-byte ``static_oob``."""
    if not isinstance(static_oob, (bytes, bytearray)) or len(static_oob) != 16:
        raise ValueError("static_oob must be 16 bytes")
    return hashlib.sha256(bytes(static_oob)).digest()[:16].hex()


def derive_device_key(static_oob: bytes, *, seed: bytes | None = None) -> bytes:
    """Derive 16-byte Mesh ``device_key`` using ``miio_bt`` XOR-folded ``SHA-256(seed || static_oob)``."""
    if not isinstance(static_oob, (bytes, bytearray)) or len(static_oob) != 16:
        raise ValueError("static_oob must be 16 bytes")
    if seed is None:
        r = secrets.token_bytes(16)
    elif isinstance(seed, (bytes, bytearray)) and len(seed) == 16:
        r = bytes(seed)
    else:
        raise ValueError("seed must be 16 bytes")
    digest = hashlib.sha256(r + bytes(static_oob)).digest()
    return bytes(digest[i] ^ digest[31 - i] for i in range(16))


def pack_model_bind_list(elements: object, *, app_key_index: int = 0) -> bytes:
    """Serialize `_sync.ble_mesh_device_bind` `elements` list for TLV `0x04` (8-byte `<HHHH>` entries)."""
    if not isinstance(elements, list):
        return b""
    ak_idx = int(app_key_index) & 0x0FFF
    out = bytearray()
    for idx, elem in enumerate(elements[:16]):
        if not isinstance(elem, dict):
            continue
        models = elem.get("model_id")
        if not isinstance(models, list):
            continue
        seq = elem.get("num", idx)
        ele_num = int(seq) & 0xFFFF if isinstance(seq, int) and not isinstance(seq, bool) else (idx & 0xFFFF)
        for mid in models[:32]:
            if isinstance(mid, str):
                try:
                    mval = int(mid.strip(), 16)
                except ValueError:
                    continue
            elif isinstance(mid, int) and not isinstance(mid, bool):
                mval = mid
            else:
                continue
            entry = _ST_HHHH.pack(ele_num, (mval >> 16) & 0xFFFF, mval & 0xFFFF, ak_idx)
            if len(out) + len(entry) > 250:
                return bytes(out)
            out.extend(entry)
    return bytes(out)


def compose_provision_tlv(
    *,
    device_key: bytes,
    net_key: bytes,
    net_key_index: int,
    flags: int,
    iv_index: int,
    pri_address: int,
    app_key: bytes = b"",
    app_key_index: int = 0,
    model_bind_bytes: bytes = b"",
    legacy_net_only: bool = False,
) -> bytes:
    """Compose plaintext Mesh provisioning TLV payload."""
    if len(device_key) != 16 or len(net_key) != 16:
        raise ValueError("device_key and net_key must be 16 bytes")
    if not (1 <= pri_address <= 0x7FFF):
        raise ValueError("pri_address must be a valid unicast address")
    buf = bytearray()
    buf.extend(_ST_BB.pack(TLV_DEVICE_KEY, 16))
    buf.extend(device_key)
    buf.extend(_ST_BB.pack(TLV_NET_INFO, 25))
    buf.extend(net_key)
    buf.extend(_ST_HBIH.pack(net_key_index & 0x0FFF, flags & 0xFF, iv_index & 0xFFFFFFFF, pri_address & 0x7FFF))
    if not legacy_net_only and len(app_key) == 16:
        buf.extend(_ST_BBHH.pack(TLV_APP_KEY, 20, net_key_index & 0x0FFF, app_key_index & 0x0FFF))
        buf.extend(app_key)
        if model_bind_bytes:
            trimmed = model_bind_bytes[: (250 // 8) * 8] if len(model_bind_bytes) > 250 else model_bind_bytes
            buf.extend(_ST_BB.pack(TLV_MODEL_BIND, len(trimmed)))
            buf.extend(trimmed)
    return bytes(buf)


def parse_provision_tlv(plaintext: bytes) -> dict[int, bytes]:
    """Parse provisioning TLV stream into `{tag: value_bytes}`."""
    out: dict[int, bytes] = {}
    pos = 0
    n = len(plaintext)
    while pos + 2 <= n:
        tag = plaintext[pos]
        length = plaintext[pos + 1]
        pos += 2
        if pos + length > n:
            break
        out[tag] = plaintext[pos : pos + length]
        pos += length
    return out


def encrypt_provision_data(static_oob: bytes, plaintext: bytes) -> bytes:
    """Encrypt provisioning TLV with AES-128-CCM (`key=static_oob`, `nonce=static_oob[:8]`, `tag=4`)."""
    if len(static_oob) != 16:
        raise ValueError("static_oob must be 16 bytes")
    aesccm = _get_aesccm()
    if aesccm is None:
        raise RuntimeError("cryptography unavailable")
    return aesccm(static_oob, tag_length=4).encrypt(static_oob[:8], plaintext, b"")


def decrypt_provision_data(static_oob: bytes, ciphertext: bytes) -> bytes | None:
    """Decrypt provisioning TLV ciphertext (primarily for verification & simulated device tests)."""
    if len(static_oob) != 16 or len(ciphertext) < 4:
        return None
    aesccm = _get_aesccm()
    if aesccm is None:
        return None
    try:
        return aesccm(static_oob, tag_length=4).decrypt(static_oob[:8], ciphertext, b"")
    except Exception:
        return None


class MibleRdtChannel:
    """Xiaomi Mijia Reliable Data Transfer (RDT) framing over GATT `0x0016`."""

    __slots__ = (
        "dmtu",
        "_tx_type",
        "_tx_segs",
        "_tx_active",
        "_rx_type",
        "_rx_total",
        "_rx_parts",
        "_rx_bytes",
        "_rx_active",
    )

    def __init__(self, att_mtu: int = 23) -> None:
        self.dmtu: int = max(18, min(240, int(att_mtu) - 5))
        # TX state
        self._tx_type: int = 0
        self._tx_segs: list[bytes] = []
        self._tx_active: bool = False
        # RX state
        self._rx_type: int = 0
        self._rx_total: int = 0
        self._rx_parts: dict[int, bytes] = {}
        self._rx_bytes: int = 0
        self._rx_active: bool = False

    def set_mtu(self, att_mtu: int) -> None:
        self.dmtu = max(18, min(240, int(att_mtu) - 5))

    def _reset_rx(self) -> None:
        self._rx_type = 0
        self._rx_total = 0
        self._rx_parts.clear()
        self._rx_bytes = 0
        self._rx_active = False

    def reset(self) -> None:
        self._tx_type = 0
        self._tx_segs.clear()
        self._tx_active = False
        self._reset_rx()

    def start_send(self, data_type: int, payload: bytes) -> list[bytes]:
        """Begin an outbound RDT transfer; returns the initial CMD packet."""
        if not payload or len(payload) > _MAX_RDT_PAYLOAD:
            return []
        dmtu = self.dmtu
        segs = [payload[i : i + dmtu] for i in range(0, len(payload), dmtu)]
        if len(segs) > _MAX_RDT_FRAMES:
            return []
        self._tx_type = data_type & 0xFF
        self._tx_segs = segs
        self._tx_active = True
        return [rdt_encode_cmd(self._tx_type, len(segs))]

    def feed(self, pkt: bytes) -> tuple[list[bytes], tuple[int, bytes] | None, bool, str]:
        """Process one incoming `0x0016` notification.

        Returns `(tx_packets, completed_rx_or_None, tx_completed, error_msg)`.
        """
        if len(pkt) < 3:
            return [], None, False, ""
        sn = _ST_U16.unpack_from(pkt, 0)[0]
        if sn == 0:
            if len(pkt) < 4:
                return [], None, False, ""
            cmd = pkt[2]
            sub = pkt[3]
            if cmd == RDT_CMD and len(pkt) >= 6:
                total = _ST_U16.unpack_from(pkt, 4)[0]
                if not (1 <= total <= _MAX_RDT_FRAMES):
                    return [rdt_encode_ack(RDT_ACK_CANCEL)], None, False, f"invalid rdt frame count {total}"
                self._rx_type = sub
                self._rx_total = total
                self._rx_parts.clear()
                self._rx_bytes = 0
                self._rx_active = True
                return [rdt_encode_ack(RDT_ACK_READY)], None, False, ""
            if cmd == RDT_ACK and self._tx_active:
                if sub == RDT_ACK_READY:
                    return [rdt_encode_seg(i + 1, seg) for i, seg in enumerate(self._tx_segs)], None, False, ""
                if sub == RDT_ACK_SUCCESS:
                    self._tx_active = False
                    self._tx_segs.clear()
                    return [], None, True, ""
                if sub == RDT_ACK_LOST:
                    retrans = [
                        rdt_encode_seg(miss, self._tx_segs[miss - 1])
                        for off in range(4, len(pkt) - 1, 2)
                        if 1 <= (miss := _ST_U16.unpack_from(pkt, off)[0]) <= len(self._tx_segs)
                    ]
                    return retrans, None, False, ""
                self._tx_active = False
                self._tx_segs.clear()
                return [], None, False, f"rdt tx rejected ack={sub}"
            return [], None, False, ""

        # Data segment (1-based SN)
        if not self._rx_active or not (1 <= sn <= self._rx_total):
            return [], None, False, ""
        part = pkt[2:]
        prev = self._rx_parts.get(sn)
        next_bytes = self._rx_bytes + len(part) - (len(prev) if prev is not None else 0)
        if next_bytes > _MAX_RDT_PAYLOAD:
            self._reset_rx()
            return [rdt_encode_ack(RDT_ACK_CANCEL)], None, False, "rdt rx payload exceeds limit"
        self._rx_parts[sn] = part
        self._rx_bytes = next_bytes
        if len(self._rx_parts) < self._rx_total:
            return [], None, False, ""
        full = b"".join(self._rx_parts[i] for i in range(1, self._rx_total + 1))
        rtype = self._rx_type
        self._reset_rx()
        return [rdt_encode_ack(RDT_ACK_SUCCESS)], (rtype, full), False, ""


@dataclass(**_DC_SLOTS)
class ProvTarget:
    mac: str
    pdid: int
    did_hint: str = ""
    pb_type: int = 2


@dataclass(**_DC_SLOTS)
class _ActiveProvSession:
    target: ProvTarget
    started_at: float
    step_at: float
    stage: str = "connecting"
    fw_ver: str = ""
    did: str = ""
    dev_cert: bytes = b""
    dev_pub: bytes = b""
    server_cert: bytes = b""
    cloud_pub: bytes = b""
    cloud_sign: bytes = b""
    dev_sign: bytes = b""
    static_oob: bytes = b""
    device_key: bytes = b""
    pri_address: int = 0
    ele_num: int = 1
    mesh_type: int = 0
    app_key: bytes = b""
    app_key_index: int = 0
    net_key_index: int = 0
    inflight_rid: int = 0
    model_bind_bytes: bytes = b""
    rdt: MibleRdtChannel = field(default_factory=MibleRdtChannel)

    def wipe_secrets(self) -> None:
        self.dev_cert = b""
        self.dev_pub = b""
        self.server_cert = b""
        self.cloud_pub = b""
        self.cloud_sign = b""
        self.dev_sign = b""
        self.static_oob = b""
        self.device_key = b""
        self.app_key = b""
        self.model_bind_bytes = b""
        self.rdt.reset()


def _prov_write_ops(pkts: list[bytes]) -> list[dict]:
    return [{"op": "prov_write", "char": "secure_auth", "data": p.hex()} for p in pkts]


class MeshProvisionManager:
    """State machine for Xiaomi `prov_mesh_secure` (`pb_type=2`, GATT `0xFE95`)."""

    def __init__(self, *, pending_done_path: str | Path | None = None) -> None:
        self._queue: list[ProvTarget] = []
        self._active: _ActiveProvSession | None = None
        self.provisioned_count: int = 0
        self.failed_count: int = 0
        self.last_error: str = ""
        self.completed_devices: list[dict] = []
        self._pending_done_path: Path | None = Path(pending_done_path) if pending_done_path is not None else None
        self._inflight_done: dict[int, dict] = {}
        self.pending_cloud_done: dict[str, dict] = {}
        if self._pending_done_path is not None:
            self._load_pending_done()

    def _load_pending_done(self) -> None:
        path = self._pending_done_path
        if path is None or not path.is_file():
            return
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            return
        if not isinstance(raw, dict):
            return
        for did, rec in list(raw.items())[:64]:
            if isinstance(did, str) and did and isinstance(rec, dict) and rec.get("did") and rec.get("mac"):
                self.pending_cloud_done[did] = dict(rec)

    def _persist_pending_done(self) -> None:
        path = self._pending_done_path
        if path is None:
            return
        try:
            if not self.pending_cloud_done:
                if path.exists():
                    path.unlink()
                return
            path.parent.mkdir(parents=True, exist_ok=True)
            fd, tmp_name = tempfile.mkstemp(prefix=".prov_done_", suffix=".tmp", dir=str(path.parent))
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    json.dump(self.pending_cloud_done, fh)
                os.chmod(tmp_name, 0o600)
                os.replace(tmp_name, path)
            except Exception:
                if os.path.exists(tmp_name):
                    os.unlink(tmp_name)
                raise
        except Exception as exc:
            self.last_error = f"persist pending_cloud_done failed: {exc}"[:160]

    def _record_pending_done(self, rec: dict) -> None:
        did = str(rec.get("did") or "").strip()
        if not did:
            return
        if did not in self.pending_cloud_done and len(self.pending_cloud_done) >= 64:
            self.pending_cloud_done.pop(next(iter(self.pending_cloud_done)), None)
        self.pending_cloud_done[did] = dict(rec)
        self._persist_pending_done()

    def confirm_cloud_done(self, did: str = "", *, req_id: int | None = None) -> bool:
        """Mark a device-confirmed `provision_done` RPC as acknowledged by Xiaomi Cloud."""
        target_did = did.strip()
        if req_id is not None:
            rec = self._inflight_done.pop(req_id, None)
            if rec is not None and not target_did:
                target_did = str(rec.get("did") or "").strip()
        if not target_did:
            return False
        removed = self.pending_cloud_done.pop(target_did, None)
        if removed is not None:
            self._persist_pending_done()
            return True
        return False

    def mark_cloud_done_failed(
        self,
        did: str = "",
        *,
        req_id: int | None = None,
        error: str = "",
        now: float = 0.0,
    ) -> dict | None:
        """Persist a retryable completion record when cloud `provision_done` fails after device confirm."""
        rec: dict | None = None
        if req_id is not None:
            rec = self._inflight_done.pop(req_id, None)
        target_did = did.strip() or (str(rec.get("did") or "").strip() if rec is not None else "")
        if not target_did:
            return None
        existing = self.pending_cloud_done.get(target_did) or rec
        if existing is None:
            return None
        updated = dict(existing)
        updated["did"] = target_did
        updated["attempts"] = int(updated.get("attempts", 0)) + 1
        updated["last_attempt_at"] = float(now)
        updated["last_error"] = str(error or "cloud provision_done failed")[:160]
        self._record_pending_done(updated)
        self.last_error = f"provision_done_pending: {updated['last_error']}"[:160]
        return updated

    def pending_cloud_done_rpcs(
        self,
        *,
        now: float,
        next_id_fn,
        min_retry_interval_s: float = 15.0,
        max_attempts: int = 10,
        register_inflight_fn=None,
    ) -> list[dict]:
        """Build retry `_sync.ble_mesh_provision_done` RPCs for device-confirmed pending records."""
        rpcs: list[dict] = []
        for did, rec in list(self.pending_cloud_done.items()):
            attempts = int(rec.get("attempts", 0))
            if attempts >= max_attempts:
                continue
            last_at = float(rec.get("last_attempt_at", 0.0))
            if last_at > 0.0 and (now - last_at) < min_retry_interval_s:
                continue
            rid = next_id_fn()
            rec["last_attempt_at"] = float(now)
            self._inflight_done[rid] = dict(rec)
            if register_inflight_fn is not None:
                register_inflight_fn(rid, "prov_done", str(rec.get("mac") or ""))
            rpcs.append(
                {
                    "id": rid,
                    "method": "_sync.ble_mesh_provision_done",
                    "params": {
                        "did": did,
                        "result": 0,
                        "device_key": str(rec.get("device_key") or ""),
                        "from": 1,
                        "auth": str(rec.get("auth") or ""),
                    },
                }
            )
        return rpcs

    @property
    def busy(self) -> bool:
        return self._active is not None

    @property
    def active_stage(self) -> str:
        return self._active.stage if self._active is not None else "idle"

    def clear(self) -> None:
        """Immediately wipe all active/queued provisioning state & keys from RAM."""
        if self._active is not None:
            self._active.wipe_secrets()
            self._active = None
        self._queue.clear()
        self.completed_devices.clear()
        self._inflight_done.clear()
        self.pending_cloud_done.clear()
        self.last_error = ""

    def enqueue(self, mac: str, pdid: int, *, did_hint: str = "", pb_type: int = 2) -> tuple[bool, str]:
        """Queue one unprovisioned device for GATT `0xFE95` provisioning."""
        if not _has_crypto():
            return False, "cryptography unavailable"
        norm = mac.strip().upper()
        if not _MAC_RE.fullmatch(norm) or isinstance(pdid, bool) or not isinstance(pdid, int):
            return False, "invalid mac or pdid"
        if pb_type == 1:
            return False, "pb_type=1 (PSK ADV) unsupported on macOS CoreBluetooth"
        if any(str(rec.get("mac") or "").upper() == norm for rec in self.pending_cloud_done.values()):
            return False, "device already confirmed; cloud provision_done pending"
        if self._active is not None and self._active.target.mac == norm:
            return True, "already active"
        if any(t.mac == norm for t in self._queue):
            return True, "already queued"
        if len(self._queue) >= _MAX_PROV_QUEUE:
            return False, "provision queue full"
        self._queue.append(ProvTarget(mac=norm, pdid=pdid, did_hint=did_hint, pb_type=pb_type))
        return True, "queued"

    def _finish_active(
        self,
        *,
        ok: bool,
        reason: str,
        next_id_fn,
        register_inflight_fn=None,
    ) -> tuple[list[dict], list[dict]]:
        sess = self._active
        self._active = None
        scanner_ops: list[dict] = [{"op": "prov_disconnect"}]
        cloud_rpcs: list[dict] = []
        if sess is None:
            return scanner_ops, cloud_rpcs
        if ok:
            self.provisioned_count += 1
            self.last_error = ""
            if sess.did:
                dev_key_hex = sess.device_key.hex()
                auth_oob = sess.static_oob if len(sess.static_oob) == 16 else bytes(16)
                auth_hex = compute_provision_auth(auth_oob)
                done_rid = next_id_fn()
                done_rec = {
                    "did": sess.did,
                    "mac": sess.target.mac,
                    "pdid": sess.target.pdid,
                    "device_key": dev_key_hex,
                    "auth": auth_hex,
                    "fw_ver": sess.fw_ver,
                    "pri_address": sess.pri_address,
                    "ele_num": sess.ele_num,
                    "mesh_type": sess.mesh_type,
                    "attempts": 0,
                    "last_attempt_at": 0.0,
                    "last_error": "",
                }
                self._inflight_done[done_rid] = done_rec
                if register_inflight_fn is not None:
                    register_inflight_fn(done_rid, "prov_done", sess.target.mac)
                cloud_rpcs.append(
                    {
                        "id": done_rid,
                        "method": "_sync.ble_mesh_provision_done",
                        "params": {
                            "did": sess.did,
                            "result": 0,
                            "device_key": dev_key_hex,
                            "from": 1,
                            "auth": auth_hex,
                        },
                    }
                )
                if sess.fw_ver:
                    cloud_rpcs.append(
                        {
                            "id": next_id_fn(),
                            "method": "_sync.ble_mesh_dev_info",
                            "params": {"did": sess.did, "fw_ver": sess.fw_ver},
                        }
                    )
                if len(self.completed_devices) >= 64:
                    del self.completed_devices[:-32]
                self.completed_devices.append(
                    {
                        "did": sess.did,
                        "mac": sess.target.mac,
                        "pdid": sess.target.pdid,
                        "pri_address": sess.pri_address,
                        "ele_num": sess.ele_num,
                        "mesh_type": sess.mesh_type,
                    }
                )
        else:
            self.failed_count += 1
            self.last_error = reason[:160]
            if sess.did:
                fail_dev_key = sess.device_key if len(sess.device_key) == 16 else bytes(16)
                fail_oob = sess.static_oob if len(sess.static_oob) == 16 else bytes(16)
                cloud_rpcs.append(
                    {
                        "id": next_id_fn(),
                        "method": "_sync.ble_mesh_provision_done",
                        "params": {
                            "did": sess.did,
                            "result": 1,
                            "device_key": fail_dev_key.hex(),
                            "from": 1,
                            "auth": compute_provision_auth(fail_oob),
                        },
                    }
                )
        sess.wipe_secrets()
        return scanner_ops, cloud_rpcs

    def tick(self, now: float, *, next_id_fn) -> tuple[list[dict], list[dict]]:
        """Advance queue startup and enforce per-step / total session timeouts."""
        scanner_ops: list[dict] = []
        cloud_rpcs: list[dict] = []
        if self._active is not None:
            if (now - self._active.started_at) >= _PROV_TOTAL_TIMEOUT_S or (
                now - self._active.step_at
            ) >= _PROV_STEP_TIMEOUT_S:
                stage = self._active.stage
                s_ops, c_rpcs = self._finish_active(
                    ok=False,
                    reason=f"provision timeout at stage={stage}",
                    next_id_fn=next_id_fn,
                )
                scanner_ops.extend(s_ops)
                cloud_rpcs.extend(c_rpcs)
        if self._active is None and self._queue:
            target = self._queue.pop(0)
            self._active = _ActiveProvSession(target=target, started_at=now, step_at=now, stage="connecting")
            scanner_ops.append({"op": "prov_connect", "mac": target.mac, "pdid": target.pdid})
        return scanner_ops, cloud_rpcs

    def on_scanner_event(
        self,
        msg: dict,
        *,
        now: float,
        next_id_fn,
        register_inflight_fn,
    ) -> tuple[list[dict], list[dict]]:
        """Handle `prov_connected`, `prov_notify`, or `prov_disconnected` from `lan/ble_scanner.py`."""
        op = str(msg.get("op") or "")
        sess = self._active
        if sess is None:
            return [], []

        if op == "prov_connected":
            if not bool(msg.get("ok", False)):
                err = str(msg.get("error") or "gatt connect failed")
                return self._finish_active(ok=False, reason=err, next_id_fn=next_id_fn)
            mtu = msg.get("mtu", 23)
            eff_mtu = int(mtu) if isinstance(mtu, int) and 23 <= mtu <= 517 else 23
            sess.rdt.set_mtu(eff_mtu)
            ver = str(msg.get("version") or "").strip()[:32]
            if ver:
                sess.fw_ver = ver
            sess.stage = "wait_dev_cert"
            sess.step_at = now
            return [
                {
                    "op": "prov_write",
                    "char": "control",
                    "data": _ST_U32.pack(CTRL_START_REG).hex(),
                }
            ], []

        if op == "prov_disconnected":
            # Disconnect after sending provision data can happen if device immediately reboots into Mesh mode
            if sess.stage == "done":
                return [], []
            reason = str(msg.get("reason") or "gatt disconnected during provisioning")
            return self._finish_active(ok=False, reason=reason, next_id_fn=next_id_fn)

        if op != "prov_notify":
            return [], []

        char_name = str(msg.get("char") or "")
        data_hex = str(msg.get("data") or "").strip()
        if not data_hex or len(data_hex) > 1024:
            return [], []
        try:
            raw = bytes.fromhex(data_hex)
        except ValueError:
            return [], []

        if char_name == "control":
            if len(raw) >= 4:
                code = _ST_U32.unpack_from(raw, 0)[0]
                if code == CTRL_PROV_SUCCESS and sess.stage in ("send_prov_data", "wait_prov_result"):
                    sess.stage = "done"
                    return self._finish_active(
                        ok=True,
                        reason="",
                        next_id_fn=next_id_fn,
                        register_inflight_fn=register_inflight_fn,
                    )
                if code == CTRL_PROV_FAILED:
                    return self._finish_active(ok=False, reason="device reported provision failed", next_id_fn=next_id_fn)
            return [], []

        if char_name != "secure_auth":
            return [], []

        tx_pkts, rx_done, tx_done, rdt_err = sess.rdt.feed(raw)
        scanner_ops = _prov_write_ops(tx_pkts)
        cloud_rpcs: list[dict] = []
        if rdt_err:
            s_ops, c_rpcs = self._finish_active(ok=False, reason=rdt_err, next_id_fn=next_id_fn)
            return scanner_ops + s_ops, c_rpcs

        if rx_done is not None:
            rtype, payload = rx_done
            sess.step_at = now
            if rtype == RDT_TYPE_DEV_CERT and sess.stage == "wait_dev_cert":
                sess.dev_cert = payload
                sess.stage = "wait_dev_pub"
            elif rtype == RDT_TYPE_PUBKEY and sess.stage == "wait_dev_pub":
                sess.dev_pub = payload
                try:
                    dev_info, manu_cert_id, dev_mesh_pub = split_dev_mesh_pub(payload)
                except ValueError as exc:
                    s_ops, c_rpcs = self._finish_active(ok=False, reason=str(exc), next_id_fn=next_id_fn)
                    return scanner_ops + s_ops, c_rpcs
                sess.stage = "wait_cloud_auth"
                rid = next_id_fn()
                sess.inflight_rid = rid
                register_inflight_fn(rid, "prov_dev_auth", sess.target.mac)
                cloud_rpcs.append(
                    {
                        "id": rid,
                        "method": "_sync.ble_mesh_device_auth",
                        "params": {
                            "pdid": sess.target.pdid,
                            "dev_mesh_pub": dev_mesh_pub,
                            "dev_cert": b64url_encode(sess.dev_cert),
                            "manu_cert_id": manu_cert_id,
                            "dev_info": dev_info,
                            "oob": 0,
                            "code": "",
                        },
                    }
                )
            elif rtype in (RDT_TYPE_DEV_SIGN, RDT_TYPE_SERVER_SIGN) and sess.stage == "wait_dev_sign":
                sess.dev_sign = payload
                sess.stage = "wait_cloud_bind"
                rid = next_id_fn()
                sess.inflight_rid = rid
                register_inflight_fn(rid, "prov_dev_bind", sess.target.mac)
                cloud_rpcs.append(
                    {
                        "id": rid,
                        "method": "_sync.ble_mesh_device_bind",
                        "params": {
                            "did": sess.did,
                            "mac": sess.target.mac,
                            "pdid": sess.target.pdid,
                            "sign": b64url_encode(sess.dev_sign),
                            "auth_only": False,
                            "token": "",
                        },
                    }
                )

        if tx_done:
            sess.step_at = now
            if sess.stage == "send_cloud_cert":
                sess.stage = "send_cloud_pub"
                pkts = sess.rdt.start_send(RDT_TYPE_PUBKEY, sess.cloud_pub)
                if not pkts:
                    ops_end, rpcs_end = self._finish_active(ok=False, reason="cloud_pub too large for RDT", next_id_fn=next_id_fn)
                    return scanner_ops + ops_end, cloud_rpcs + rpcs_end
                scanner_ops.extend(_prov_write_ops(pkts))
            elif sess.stage == "send_cloud_pub":
                sess.stage = "send_cloud_sign"
                pkts = sess.rdt.start_send(RDT_TYPE_SIGN, sess.cloud_sign)
                if not pkts:
                    ops_end, rpcs_end = self._finish_active(ok=False, reason="cloud_sign too large for RDT", next_id_fn=next_id_fn)
                    return scanner_ops + ops_end, cloud_rpcs + rpcs_end
                scanner_ops.extend(_prov_write_ops(pkts))
            elif sess.stage == "send_cloud_sign":
                sess.stage = "wait_dev_sign"
            elif sess.stage == "send_prov_data":
                sess.stage = "wait_prov_result"

        return scanner_ops, cloud_rpcs

    def on_cloud_auth_result(
        self,
        result: dict | None,
        *,
        expected_mac: str = "",
        req_id: int | None = None,
        now: float,
        next_id_fn,
    ) -> tuple[list[dict], list[dict]]:
        """Handle Xiaomi Cloud `_sync.ble_mesh_device_auth` reply."""
        sess = self._active
        if sess is None or sess.stage != "wait_cloud_auth":
            return [], []
        if req_id is not None and sess.inflight_rid and req_id != sess.inflight_rid:
            return [], []
        if expected_mac and expected_mac.strip().upper() != sess.target.mac:
            return [], []
        if not isinstance(result, dict):
            return self._finish_active(ok=False, reason="cloud device_auth rejected", next_id_fn=next_id_fn)
        did = str(result.get("did") or "").strip()
        cert_b64 = str(result.get("server_cert") or "").strip()
        pub_b64 = str(result.get("pub") or "").strip()
        sign_b64 = str(result.get("sign") or "").strip()
        try:
            scert = b64url_decode(cert_b64)
            cpub = b64url_decode(pub_b64)
            csign = b64url_decode(sign_b64)
        except ValueError:
            return self._finish_active(ok=False, reason="malformed cloud auth base64", next_id_fn=next_id_fn)
        if not (did and scert and cpub and csign):
            return self._finish_active(ok=False, reason="incomplete cloud device_auth", next_id_fn=next_id_fn)

        sess.did = did
        sess.server_cert = scert
        sess.cloud_pub = cpub
        sess.cloud_sign = csign
        sess.stage = "send_cloud_cert"
        sess.step_at = now
        pkts = sess.rdt.start_send(RDT_TYPE_CLOUD_CERT, scert)
        if not pkts:
            return self._finish_active(ok=False, reason="server_cert too large for RDT", next_id_fn=next_id_fn)
        return _prov_write_ops(pkts), []

    def on_cloud_bind_result(
        self,
        result: dict | None,
        *,
        expected_mac: str = "",
        req_id: int | None = None,
        net_key: bytes,
        default_net_key_index: int,
        iv_index: int,
        default_app_key: bytes,
        default_app_key_index: int,
        now: float,
        next_id_fn,
    ) -> tuple[list[dict], list[dict]]:
        """Handle Xiaomi Cloud `_sync.ble_mesh_device_bind` reply and transmit encrypted TLV."""
        sess = self._active
        if sess is None or sess.stage != "wait_cloud_bind":
            return [], []
        if req_id is not None and sess.inflight_rid and req_id != sess.inflight_rid:
            return [], []
        if expected_mac and expected_mac.strip().upper() != sess.target.mac:
            return [], []
        if not isinstance(result, dict):
            return self._finish_active(ok=False, reason="cloud device_bind rejected", next_id_fn=next_id_fn)

        oob_hex = str(result.get("static_oob") or "").strip()
        addr = result.get("address")
        if addr is None:
            addr = result.get("pri_address")
        try:
            oob = bytes.fromhex(oob_hex)
        except ValueError:
            oob = b""
        if len(oob) != 16 or isinstance(addr, bool) or not isinstance(addr, int) or not (1 <= addr <= 0x7FFF):
            return self._finish_active(ok=False, reason="invalid static_oob or address", next_id_fn=next_id_fn)

        ak = default_app_key
        ak_idx = default_app_key_index
        nk_idx = default_net_key_index
        ak_obj = result.get("appkey")
        if isinstance(ak_obj, dict):
            ak_hex = str(ak_obj.get("key") or "").strip()
            if ak_hex:
                try:
                    parsed_ak = bytes.fromhex(ak_hex)
                    if len(parsed_ak) == 16:
                        ak = parsed_ak
                except ValueError:
                    pass
            try:
                if "id" in ak_obj:
                    ak_idx = int(ak_obj["id"]) & 0x0FFF
                if "bind_id" in ak_obj:
                    nk_idx = int(ak_obj["bind_id"]) & 0x0FFF
            except (TypeError, ValueError):
                pass

        elements = result.get("elements")
        ele_num = len(elements) if isinstance(elements, list) and 1 <= len(elements) <= 16 else 1
        model_bytes = pack_model_bind_list(elements, app_key_index=ak_idx)
        dev_key = b""
        dk_hex = str(result.get("device_key") or "").strip()
        if len(dk_hex) == 32:
            try:
                dev_key = bytes.fromhex(dk_hex)
            except ValueError:
                dev_key = b""
        if len(dev_key) != 16:
            dev_key = derive_device_key(oob)

        try:
            tlv = compose_provision_tlv(
                device_key=dev_key,
                net_key=net_key,
                net_key_index=nk_idx,
                flags=0,
                iv_index=iv_index,
                pri_address=addr,
                app_key=ak,
                app_key_index=ak_idx,
                model_bind_bytes=model_bytes,
            )
            cipher = encrypt_provision_data(oob, tlv)
        except Exception as exc:
            return self._finish_active(ok=False, reason=f"encrypt provision data failed: {exc}", next_id_fn=next_id_fn)

        sess.static_oob = oob
        sess.device_key = dev_key
        sess.pri_address = addr
        sess.ele_num = ele_num
        mtype = result.get("mesh_type")
        if isinstance(mtype, int) and not isinstance(mtype, bool):
            sess.mesh_type = mtype
        sess.app_key = ak
        sess.app_key_index = ak_idx
        sess.net_key_index = nk_idx
        sess.model_bind_bytes = model_bytes
        sess.stage = "send_prov_data"
        sess.step_at = now

        prov_pkts = sess.rdt.start_send(RDT_TYPE_PROV_DATA, cipher)
        if not prov_pkts:
            return self._finish_active(ok=False, reason="provision_data too large for RDT", next_id_fn=next_id_fn)
        ops: list[dict] = [
            {"op": "prov_write", "char": "control", "data": _ST_U32.pack(CTRL_START_BIND).hex()}
        ]
        ops.extend(_prov_write_ops(prov_pkts))
        return ops, []
