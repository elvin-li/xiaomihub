"""Shared Xiaomi central hub profile, mDNS TXT/beacon codec, and identity derivation.

Single source of truth for the 23-byte ``CentralProfile`` wire layout, UDP 53535
OT election beacons, RFC 6763 ``profile=`` TXT parsing/synthesis, and SHA-1
``mid`` / mTLS ``CN`` computation.
"""
from __future__ import annotations

import base64
from dataclasses import dataclass
import hashlib
import hmac
import struct
import time

from runtime import DC_SLOTS

ROLE_UNKNOWN = 0
ROLE_PRIMARY = 1
ROLE_SECONDARY = 2

DEFAULT_MQTT_PORT = 18883
DEFAULT_OT_BEACON_PORT = 53535

BEACON_TAG_PROFILE = 0x10
BEACON_TAG_MQTT_PORT = 0x11
BEACON_TAG_COUNTER = 0x12
BEACON_TAG_HMAC = 0x13
_BEACON_HMAC_LEN = 32
_BEACON_REPLAY_MAX_PEERS = 128


def derive_beacon_key(secret: str | bytes, mid: bytes = b"") -> bytes:
    """Derive a 32-byte home-scoped HMAC key for UDP 53535 election beacons."""
    raw = secret.encode("utf-8") if isinstance(secret, str) else bytes(secret)
    if not raw:
        return b""
    return hmac.new(raw, b"xh-central-beacon-v1:" + bytes(mid), hashlib.sha256).digest()


class BeaconReplayGuard:
    """Tracks per-DID highest accepted beacon counter to reject replayed packets."""

    def __init__(self, max_peers: int = _BEACON_REPLAY_MAX_PEERS) -> None:
        self._max_peers = max(1, int(max_peers))
        self._last_counter: dict[int, int] = {}

    def check_and_record(self, did: int, counter: int | None) -> bool:
        if counter is None or counter <= 0:
            return False
        key = int(did)
        prev = self._last_counter.get(key)
        if prev is not None and counter <= prev:
            return False
        if key not in self._last_counter and len(self._last_counter) >= self._max_peers:
            oldest = next(iter(self._last_counter))
            self._last_counter.pop(oldest, None)
        self._last_counter[key] = int(counter)
        return True


def compute_mid(uid: str, homeid: str) -> bytes:
    """Compute the 8-byte little-endian ``mid`` used in central hub profiles."""
    if not uid or not homeid:
        return b"\x00" * 8
    digest = hashlib.sha1(f"{uid}central_service{homeid}".encode("utf-8")).digest()
    return digest[:8][::-1]


def compute_cert_cn(uid: str, did: str | int, device_type: int = 14) -> str:
    """Compute Xiaomi central mTLS certificate Common Name."""
    did_hash = hashlib.sha1(str(did).encode("utf-8")).hexdigest()
    return f"mips.{uid}.{did_hash}.{int(device_type)}"


def parse_priority_str(raw: str, default: tuple[int, int, int] = (160, 0, 0)) -> tuple[int, int, int]:
    """Parse dotted 3-octet hub priority (``'192.0.0' -> (192, 0, 0)``)."""
    parts = [p.strip() for p in (raw or "").split(".") if p.strip()]
    if len(parts) != 3:
        return default
    try:
        vals = tuple(int(p) for p in parts)
    except ValueError:
        return default
    if any(v < 0 or v > 255 for v in vals):
        return default
    return (vals[0], vals[1], vals[2])


@dataclass(frozen=True, **DC_SLOTS)
class CentralProfile:
    """23-byte Xiaomi central hub election & mDNS profile."""

    ver: int = 1
    online: int = 0
    bit0: int = 0
    did: int = 0
    mid: bytes = b"\x00" * 8
    priority: tuple[int, int, int] = (160, 0, 0)
    role: int = ROLE_UNKNOWN
    link_type: int = 0
    signed_b21: int = 0
    flags_b22: int = 2

    def pack(self) -> bytes:
        mid_b = (self.mid + b"\x00" * 8)[:8]
        p0, p1, p2 = (int(x) & 0xFF for x in self.priority[:3])
        b0 = (self.bit0 & 0x01) | ((self.online & 0x01) << 2) | ((self.ver & 0x0F) << 4)
        b20 = (self.link_type & 0x0F) | ((self.role & 0x0F) << 4)
        return (
            bytes((b0,))
            + struct.pack(">Q", int(self.did) & 0xFFFFFFFFFFFFFFFF)
            + mid_b
            + bytes((p0, p1, p2, b20, self.signed_b21 & 0xFF, self.flags_b22 & 0x03))
        )

    def to_b64(self) -> str:
        return base64.b64encode(self.pack()).decode("ascii")

    @classmethod
    def unpack(cls, blob: bytes) -> CentralProfile | None:
        if len(blob) < 23:
            return None
        b0 = blob[0]
        did = struct.unpack_from(">Q", blob, 1)[0]
        mid = bytes(blob[9:17])
        prio = (blob[17], blob[18], blob[19])
        b20 = blob[20]
        b21 = struct.unpack_from("b", blob, 21)[0]
        return cls(
            ver=(b0 >> 4) & 0x0F,
            online=(b0 >> 2) & 0x01,
            bit0=b0 & 0x01,
            did=did,
            mid=mid,
            priority=prio,
            role=(b20 >> 4) & 0x0F,
            link_type=b20 & 0x0F,
            signed_b21=b21,
            flags_b22=blob[22] & 0x03,
        )

    @classmethod
    def from_b64(cls, profile_b64: str) -> CentralProfile | None:
        text = (profile_b64 or "").strip()
        if not text or len(text) > 128:
            return None
        try:
            raw = base64.b64decode(text, validate=True)
        except Exception:
            return None
        return cls.unpack(raw)


def compare_profiles(a: CentralProfile, b: CentralProfile) -> int:
    """Compare two hub profiles; returns > 0 when ``a`` outranks ``b``."""
    for x, y in zip(a.priority, b.priority):
        if x != y:
            return int(x) - int(y)
    if a.online != b.online:
        return int(a.online) - int(b.online)
    if a.link_type != b.link_type:
        return int(b.link_type) - int(a.link_type)
    if a.did != b.did:
        return 1 if a.did > b.did else -1
    return 0


def pack_ot_beacon(
    profile: CentralProfile,
    mqtt_port: int = DEFAULT_MQTT_PORT,
    *,
    auth_key: bytes | None = None,
    counter: int | None = None,
) -> bytes:
    """Encode UDP 53535 central OT election beacon (optionally HMAC-SHA256 authenticated).

    Without ``auth_key``, produces the legacy 32-byte beacon for wire compatibility.
    With ``auth_key``, appends TLV ``0x12`` (8-byte counter) and TLV ``0x13`` (32-byte HMAC-SHA256).
    """
    prof = profile.pack()
    body = (
        bytes((BEACON_TAG_PROFILE, 0x17))
        + prof
        + bytes((BEACON_TAG_MQTT_PORT, 0x02))
        + struct.pack(">H", int(mqtt_port) & 0xFFFF)
    )
    if auth_key:
        ctr = (int(counter) if counter is not None else time.time_ns()) & 0xFFFFFFFFFFFFFFFF
        if ctr == 0:
            ctr = 1
        signed_body = body + bytes((BEACON_TAG_COUNTER, 0x08)) + struct.pack(">Q", ctr)
        mac_input = struct.pack(">BH", 1, len(signed_body)) + signed_body
        tag = hmac.new(bytes(auth_key), mac_input, hashlib.sha256).digest()
        full_body = signed_body + bytes((BEACON_TAG_HMAC, _BEACON_HMAC_LEN)) + tag
        return struct.pack(">BH", 1, len(full_body)) + full_body
    return struct.pack(">BH", 1, len(body)) + body


def parse_ot_beacon_ex(
    pkt: bytes,
    *,
    auth_key: bytes | None = None,
) -> tuple[CentralProfile, int, bool, int | None] | None:
    """Decode UDP 53535 beacon into ``(profile, mqtt_port, authenticated, counter)``."""
    if len(pkt) < 5 or pkt[0] != 1:
        return None
    body_len = struct.unpack_from(">H", pkt, 1)[0]
    end = 3 + body_len
    if end > len(pkt):
        return None
    pos = 3
    prof: CentralProfile | None = None
    mqtt_port = DEFAULT_MQTT_PORT
    counter: int | None = None
    mac_tag: bytes | None = None
    signed_body: bytes | None = None
    while pos + 2 <= end:
        tag = pkt[pos]
        tlen = pkt[pos + 1]
        val_start = pos + 2
        val_end = val_start + tlen
        if val_end > end:
            return None
        val = pkt[val_start:val_end]
        if mac_tag is not None:
            # No unauthenticated TLVs are allowed after the HMAC trailer.
            return None
        if tag == BEACON_TAG_PROFILE and tlen >= 23:
            prof = CentralProfile.unpack(val)
        elif tag == BEACON_TAG_MQTT_PORT and tlen == 2:
            mqtt_port = struct.unpack_from(">H", val, 0)[0]
        elif tag == BEACON_TAG_COUNTER and tlen == 8:
            counter = struct.unpack_from(">Q", val, 0)[0]
        elif tag == BEACON_TAG_HMAC:
            if tlen != _BEACON_HMAC_LEN:
                return None
            signed_body = pkt[3:pos]
            mac_tag = val
        pos = val_end
    if prof is None:
        return None
    authenticated = False
    if auth_key and mac_tag is not None and signed_body is not None and counter is not None and counter > 0:
        mac_input = struct.pack(">BH", 1, len(signed_body)) + signed_body
        expected = hmac.new(bytes(auth_key), mac_input, hashlib.sha256).digest()
        authenticated = hmac.compare_digest(mac_tag, expected)
    return prof, mqtt_port, authenticated, counter


def parse_ot_beacon(pkt: bytes) -> tuple[CentralProfile, int] | None:
    """Decode UDP 53535 central OT election beacon into ``(profile, mqtt_port)``."""
    parsed = parse_ot_beacon_ex(pkt)
    if parsed is None:
        return None
    return parsed[0], parsed[1]


def parse_txt_profile(rdata: bytes) -> str:
    """Extract ``profile=<b64>`` from RFC 6763 length-prefixed TXT rdata."""
    pos = 0
    n = len(rdata)
    while pos < n:
        ln = rdata[pos]
        pos += 1
        if pos + ln > n:
            break
        item = rdata[pos : pos + ln].decode("utf-8", "replace")
        pos += ln
        if item.startswith("profile="):
            return item.split("=", 1)[1].strip()
    return ""


def parse_profile_blob(profile_b64: str) -> tuple[int, int, bytes, tuple[int, int, int]] | None:
    """Decode 20+ byte Xiaomi ``_miot-central._tcp`` profile TXT blob."""
    text = (profile_b64 or "").strip()
    if not text or len(text) > 128:
        return None
    try:
        raw = base64.b64decode(text, validate=True)
    except Exception:
        return None
    if len(raw) < 20:
        return None
    role_byte = raw[0]
    did = struct.unpack(">I", raw[5:9])[0]
    mid = raw[9:17]
    priority = (raw[17], raw[18], raw[19])
    return role_byte, did, mid, priority


def synthesize_profile_b64(peer: dict) -> str:
    """Reconstruct 23-byte Xiaomi ``profile=`` base64 from peer metadata when absent."""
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
