"""Experimental SIG BLE Mesh 1.0 / Xiaomi Mesh 2.0 GATT Proxy (0x1828) engine.

Implements standard Bluetooth SIG Mesh Profile v1.0.1 cryptography and GATT
Proxy framing (Section 3.5, 3.8, 6.3, 6.5) plus Xiaomi MIOT-Spec-over-Mesh
vendor model (`0x038F`) and SIG Generic OnOff decoding/encoding:

  - Key derivation: `s1`, `k1`, `k2`, `k3` (Network ID), `k4` (AID).
  - Proxy advertisement verification: verifies `0x1828` service data Network ID
    against `k3(NetKey)` so the scanner NEVER connects to a neighbor's node.
  - GATT Proxy SAR framing & reassembly (`0x2ADD` Data In / `0x2ADE` Data Out).
  - Network PDU & Proxy Configuration AES-CCM + Privacy obfuscation.
  - Unsegmented & segmented Lower Transport Access PDU encryption/decryption.
  - Xiaomi `0x038F` MIOT Spec (`0xC1`..`0xC8`) and SIG Generic OnOff (`0x8201`..`0x8204`).

Security & privacy invariants:
  - Disabled by default (`mesh_enabled: false`); keys are ONLY fetched from
    `_sync.ble_mesh_ctl_info` when explicitly enabled via `:18088/identity`.
  - `NetKey`, `AppKey`, `EncryptionKey`, `PrivacyKey` live in RAM ONLY, are
    never persisted to disk, never sent to the scanner process (only the public
    8-byte `k3(NetKey)` Network ID is shared), and are cleared immediately when
    disabled.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass, field

GATT_PROXY_SERVICE_UUID = "00001828-0000-1000-8000-00805f9b34fb"
GATT_PROXY_DATA_IN_UUID = "00002add-0000-1000-8000-00805f9b34fb"
GATT_PROXY_DATA_OUT_UUID = "00002ade-0000-1000-8000-00805f9b34fb"

PROXY_MSG_NETWORK = 0x00
PROXY_MSG_BEACON = 0x01
PROXY_MSG_CONFIG = 0x02
PROXY_MSG_PROV = 0x03

PROXY_CFG_SET_FILTER_TYPE = 0x00
PROXY_CFG_FILTER_STATUS = 0x03
PROXY_FILTER_WHITELIST = 0x00
PROXY_FILTER_BLACKLIST = 0x01

# Xiaomi Vendor Model (Company ID 0x038F -> LE bytes 0x8F 0x03)
XIAOMI_COMPANY_LE = b"\x8f\x03"
OP_MIOT_GET = b"\xc1\x8f\x03"
OP_MIOT_SET = b"\xc3\x8f\x03"
OP_MIOT_SET_UNACK = b"\xc4\x8f\x03"
OP_MIOT_STATUS = b"\xc5\x8f\x03"
OP_MIOT_ACTION = b"\xc6\x8f\x03"
OP_MIOT_ACTION_ACK = b"\xc7\x8f\x03"
OP_MIOT_EVENT = b"\xc8\x8f\x03"

# Standard SIG Generic OnOff opcodes (2-byte big-endian)
OP_GEN_ONOFF_GET = b"\x82\x01"
OP_GEN_ONOFF_SET = b"\x82\x02"
OP_GEN_ONOFF_SET_UNACK = b"\x82\x03"
OP_GEN_ONOFF_STATUS = b"\x82\x04"

_MAX_SAR_BYTES = 1024
_MAX_SEG_SESSIONS = 32


def has_crypto() -> bool:
    try:
        from cryptography.hazmat.primitives import cmac  # noqa: F401
        from cryptography.hazmat.primitives.ciphers import Cipher  # noqa: F401
        from cryptography.hazmat.primitives.ciphers.aead import AESCCM  # noqa: F401

        return True
    except Exception:  # noqa: BLE001
        return False


def aes_cmac(key: bytes, msg: bytes) -> bytes:
    from cryptography.hazmat.primitives import cmac  # type: ignore[import-not-found]
    from cryptography.hazmat.primitives.ciphers import algorithms  # type: ignore[import-not-found]

    c = cmac.CMAC(algorithms.AES(key))
    c.update(msg)
    return c.finalize()


def aes_ecb(key: bytes, block16: bytes) -> bytes:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes  # type: ignore[import-not-found]

    enc = Cipher(algorithms.AES(key), modes.ECB()).encryptor()
    return enc.update(block16) + enc.finalize()


def s1(m: bytes) -> bytes:
    return aes_cmac(b"\x00" * 16, m)


def k1(n: bytes, salt: bytes, p: bytes) -> bytes:
    t = aes_cmac(salt, n)
    return aes_cmac(t, p)


def k2(n: bytes, p: bytes = b"\x00") -> tuple[int, bytes, bytes]:
    """Derive `(NID, EncryptionKey, PrivacyKey)` from 16-byte `NetKey`."""
    salt = s1(b"smk2")
    t = aes_cmac(salt, n)
    t1 = aes_cmac(t, p + b"\x01")
    t2 = aes_cmac(t, t1 + p + b"\x02")
    t3 = aes_cmac(t, t2 + p + b"\x03")
    return t1[15] & 0x7F, t2, t3


def k3(n: bytes) -> bytes:
    """Derive 8-byte `NetworkID` from 16-byte `NetKey`."""
    salt = s1(b"smk3")
    t = aes_cmac(salt, n)
    return aes_cmac(t, b"id64\x01")[-8:]


def k4(n: bytes) -> int:
    """Derive 6-bit `AID` from 16-byte `AppKey`."""
    salt = s1(b"smk4")
    t = aes_cmac(salt, n)
    return aes_cmac(t, b"id6\x01")[15] & 0x3F


def match_proxy_service_data(service_data: bytes, network_id: bytes) -> bool:
    """Return True if `0x1828` GATT Proxy advertisement carries matching `NetworkID`."""
    if not service_data or len(network_id) != 8:
        return False
    # Type 0x00: Identification with Network ID -> [0x00][NetworkID:8]
    if service_data[0] == 0x00 and len(service_data) >= 9:
        return service_data[1:9] == network_id
    return False


def sar_encode(msg_type: int, payload: bytes, mtu: int = 23) -> list[bytes]:
    """Encode a Proxy PDU into one or more GATT Proxy SAR chunks (Section 6.3.1)."""
    max_chunk = max(4, mtu - 3)
    body_max = max_chunk - 1
    mtype = msg_type & 0x3F
    if len(payload) <= body_max:
        return [bytes([(0b00 << 6) | mtype]) + payload]
    chunks: list[bytes] = []
    pos = 0
    total = len(payload)
    while pos < total:
        end = min(total, pos + body_max)
        if pos == 0:
            sar = 0b01  # first segment
        elif end >= total:
            sar = 0b11  # last segment
        else:
            sar = 0b10  # continuation
        chunks.append(bytes([(sar << 6) | mtype]) + payload[pos:end])
        pos = end
    return chunks


class ProxySarAssembler:
    """Reassemble incoming `0x2ADE` GATT Proxy SAR notifications."""

    def __init__(self) -> None:
        self._msg_type: int | None = None
        self._buf = bytearray()

    def reset(self) -> None:
        self._msg_type = None
        self._buf.clear()

    def feed(self, chunk: bytes) -> tuple[int, bytes] | None:
        if not chunk:
            return None
        sar = (chunk[0] >> 6) & 0x03
        mtype = chunk[0] & 0x3F
        body = chunk[1:]
        if sar == 0b00:
            self.reset()
            return mtype, body
        if sar == 0b01:
            self._msg_type = mtype
            self._buf = bytearray(body)
            return None
        if self._msg_type != mtype:
            self.reset()
            return None
        if len(self._buf) + len(body) > _MAX_SAR_BYTES:
            self.reset()
            return None
        self._buf.extend(body)
        if sar == 0b11:
            out = (mtype, bytes(self._buf))
            self.reset()
            return out
        return None


def _pack_u24(val: int) -> bytes:
    return bytes([(val >> 16) & 0xFF, (val >> 8) & 0xFF, val & 0xFF])


def _unpack_u24(raw: bytes) -> int:
    return (raw[0] << 16) | (raw[1] << 8) | raw[2]


def encrypt_network_pdu(
    *,
    nid: int,
    enc_key: bytes,
    priv_key: bytes,
    iv_index: int,
    ctl: bool,
    ttl: int,
    seq: int,
    src: int,
    dst: int,
    transport_pdu: bytes,
    is_proxy_config: bool = False,
) -> bytes:
    """Encrypt & obfuscate a SIG Mesh Network PDU or Proxy Configuration PDU."""
    from cryptography.hazmat.primitives.ciphers.aead import AESCCM  # type: ignore[import-not-found]

    ctl_ttl = ((1 if ctl else 0) << 7) | (ttl & 0x7F)
    seq_b = _pack_u24(seq & 0xFFFFFF)
    src_b = struct.pack(">H", src & 0xFFFF)
    dst_b = struct.pack(">H", dst & 0xFFFF)
    iv_b = struct.pack(">I", iv_index & 0xFFFFFFFF)

    if is_proxy_config:
        # Mesh Profile 3.8.5.4 Proxy Nonce
        nonce = b"\x03\x00" + seq_b + src_b + b"\x00\x00" + iv_b
        tag_len = 8
    else:
        # Mesh Profile 3.8.5.1 Network Nonce
        nonce = bytes([0x00, ctl_ttl]) + seq_b + src_b + b"\x00\x00" + iv_b
        tag_len = 8 if ctl else 4

    enc_payload = AESCCM(enc_key, tag_length=tag_len).encrypt(nonce, dst_b + transport_pdu, b"")
    priv_rand = enc_payload[:7].ljust(7, b"\x00")
    pec = aes_ecb(priv_key, b"\x00\x00\x00\x00\x00" + iv_b + priv_rand)
    hdr6 = bytes([ctl_ttl]) + seq_b + src_b
    obf6 = bytes(a ^ b for a, b in zip(hdr6, pec[:6]))
    ivi_nid = ((iv_index & 1) << 7) | (nid & 0x7F)
    return bytes([ivi_nid]) + obf6 + enc_payload


@dataclass(frozen=True)
class DecryptedNetworkPdu:
    iv_index: int
    nid: int
    ctl: bool
    ttl: int
    seq: int
    src: int
    dst: int
    transport_pdu: bytes


def decrypt_network_pdu(
    pdu: bytes,
    *,
    nid: int,
    enc_key: bytes,
    priv_key: bytes,
    iv_index: int,
    is_proxy_config: bool = False,
) -> DecryptedNetworkPdu | None:
    """De-obfuscate & decrypt a SIG Mesh Network or Proxy Configuration PDU."""
    from cryptography.hazmat.primitives.ciphers.aead import AESCCM  # type: ignore[import-not-found]

    if len(pdu) < 14:
        return None
    ivi = (pdu[0] >> 7) & 0x01
    pdu_nid = pdu[0] & 0x7F
    if pdu_nid != (nid & 0x7F):
        return None

    # Handle IV index parity (current or current - 1 during IV update)
    eff_iv = iv_index if (iv_index & 1) == ivi else max(0, iv_index - 1)
    iv_b = struct.pack(">I", eff_iv & 0xFFFFFFFF)
    obf6 = pdu[1:7]
    enc_payload = pdu[7:]
    if len(enc_payload) < 7:
        return None
    pec = aes_ecb(priv_key, b"\x00\x00\x00\x00\x00" + iv_b + enc_payload[:7])
    hdr6 = bytes(a ^ b for a, b in zip(obf6, pec[:6]))
    ctl_ttl = hdr6[0]
    ctl = bool(ctl_ttl & 0x80)
    ttl = ctl_ttl & 0x7F
    seq_b = hdr6[1:4]
    src_b = hdr6[4:6]
    seq = _unpack_u24(seq_b)
    src = struct.unpack(">H", src_b)[0]

    if is_proxy_config:
        nonce = b"\x03\x00" + seq_b + src_b + b"\x00\x00" + iv_b
        tag_len = 8
    else:
        nonce = bytes([0x00, ctl_ttl]) + seq_b + src_b + b"\x00\x00" + iv_b
        tag_len = 8 if ctl else 4
    if len(enc_payload) < 2 + tag_len:
        return None
    try:
        plain = AESCCM(enc_key, tag_length=tag_len).decrypt(nonce, enc_payload, b"")
    except Exception:  # noqa: BLE001
        return None
    dst = struct.unpack(">H", plain[:2])[0]
    return DecryptedNetworkPdu(
        iv_index=eff_iv,
        nid=pdu_nid,
        ctl=ctl,
        ttl=ttl,
        seq=seq,
        src=src,
        dst=dst,
        transport_pdu=plain[2:],
    )


def encrypt_access_payload(
    *,
    app_key: bytes,
    iv_index: int,
    seq: int,
    src: int,
    dst: int,
    access_payload: bytes,
    aszmic: int = 0,
) -> bytes:
    """Encrypt Upper Transport Access payload with `AppKey` (Section 3.8.5.2)."""
    from cryptography.hazmat.primitives.ciphers.aead import AESCCM  # type: ignore[import-not-found]

    nonce = (
        bytes([0x01, (aszmic & 1) << 7])
        + _pack_u24(seq & 0xFFFFFF)
        + struct.pack(">HHI", src & 0xFFFF, dst & 0xFFFF, iv_index & 0xFFFFFFFF)
    )
    return AESCCM(app_key, tag_length=8 if aszmic else 4).encrypt(nonce, access_payload, b"")


def decrypt_access_payload(
    *,
    app_key: bytes,
    iv_index: int,
    seq: int,
    src: int,
    dst: int,
    enc_access: bytes,
    aszmic: int = 0,
) -> bytes | None:
    """Decrypt Upper Transport Access payload with `AppKey`."""
    from cryptography.hazmat.primitives.ciphers.aead import AESCCM  # type: ignore[import-not-found]

    tag_len = 8 if aszmic else 4
    if len(enc_access) < tag_len + 1:
        return None
    nonce = (
        bytes([0x01, (aszmic & 1) << 7])
        + _pack_u24(seq & 0xFFFFFF)
        + struct.pack(">HHI", src & 0xFFFF, dst & 0xFFFF, iv_index & 0xFFFFFFFF)
    )
    try:
        return AESCCM(app_key, tag_length=tag_len).decrypt(nonce, enc_access, b"")
    except Exception:  # noqa: BLE001
        return None


def encode_miot_get_property(siid: int, piid: int) -> bytes:
    return OP_MIOT_GET + bytes([siid & 0xFF, piid & 0xFF])


def encode_miot_set_property(siid: int, piid: int, value: bytes, *, ack: bool = True) -> bytes:
    op = OP_MIOT_SET if ack else OP_MIOT_SET_UNACK
    return op + bytes([siid & 0xFF, piid & 0xFF]) + value


def decode_access_message(src: int, dst: int, access: bytes) -> dict | None:
    """Decode Xiaomi `0x038F` MIOT Spec or SIG Generic OnOff Access messages."""
    if not access:
        return None
    b0 = access[0]
    # 3-byte vendor opcode: bits 7..6 == 0b11
    if (b0 & 0xC0) == 0xC0 and len(access) >= 3:
        op3 = access[:3]
        params = access[3:]
        if op3[1:3] == XIAOMI_COMPANY_LE:
            if op3 == OP_MIOT_STATUS and len(params) >= 2:
                return {
                    "kind": "miot_status",
                    "src": src,
                    "dst": dst,
                    "siid": params[0],
                    "piid": params[1],
                    "data_hex": params[2:].hex(),
                }
            if op3 == OP_MIOT_EVENT and len(params) >= 2:
                return {
                    "kind": "miot_event",
                    "src": src,
                    "dst": dst,
                    "siid": params[0],
                    "eiid": params[1],
                    "data_hex": params[2:].hex(),
                }
            return {
                "kind": "miot_vendor",
                "src": src,
                "dst": dst,
                "opcode": op3.hex(),
                "data_hex": params.hex(),
            }
    # 2-byte SIG opcode: bits 7..6 == 0b10
    if (b0 & 0xC0) == 0x80 and len(access) >= 2:
        op2 = access[:2]
        params = access[2:]
        if op2 == OP_GEN_ONOFF_STATUS and len(params) >= 1:
            return {
                "kind": "gen_onoff_status",
                "src": src,
                "dst": dst,
                "present_onoff": int(params[0] != 0),
            }
        return {
            "kind": "sig_2b",
            "src": src,
            "dst": dst,
            "opcode": op2.hex(),
            "data_hex": params.hex(),
        }
    return {
        "kind": "sig_1b",
        "src": src,
        "dst": dst,
        "opcode": f"{b0:02x}",
        "data_hex": access[1:].hex(),
    }


@dataclass
class _SegBuffer:
    src: int
    dst: int
    iv_index: int
    seq_auth: int
    aid: int
    szmic: int
    seg_n: int
    parts: dict[int, bytes] = field(default_factory=dict)


class BleMeshProxyState:
    """In-memory SIG BLE Mesh 2.0 GATT Proxy session state (keys in RAM only)."""

    def __init__(self) -> None:
        self.clear()

    def clear(self) -> None:
        """Purge all Mesh keys and session state from memory."""
        self.keys_ready: bool = False
        self.net_key: bytes = b""
        self.app_key: bytes = b""
        self.nid: int = 0
        self.enc_key: bytes = b""
        self.priv_key: bytes = b""
        self.network_id: bytes = b""
        self.aid: int = 0
        self.iv_index: int = 0
        self.uni_address: int = 0
        self.ctl_group_address: int = 0
        self.seq: int = 1
        self.proxy_connected: bool = False
        self.proxy_count: int = 0
        self.proxy_rssi: int = 0
        self.rx_pdus: int = 0
        self.tx_pdus: int = 0
        self.events_sent: int = 0
        self.last_error: str = ""
        self._sar = ProxySarAssembler()
        self._segs: dict[tuple[int, int], _SegBuffer] = {}

    def _next_seq(self) -> int:
        val = self.seq & 0xFFFFFF
        self.seq = (val + 1) & 0xFFFFFF
        if self.seq == 0:
            self.seq = 1
        return val

    def load_ctl_info(self, result: dict, *, seq_seed: int = 1) -> bool:
        """Load NetKey, AppKey, IV Index, and unicast address from `_sync.ble_mesh_ctl_info`."""
        if not isinstance(result, dict) or not has_crypto():
            self.last_error = "cryptography package unavailable" if not has_crypto() else "invalid ctl_info"
            return False
        nk_obj = result.get("primary_netkey")
        ak_obj = result.get("ctl_appkey")
        nk_hex = str(nk_obj.get("key") or "").strip() if isinstance(nk_obj, dict) else ""
        ak_hex = str(ak_obj.get("key") or "").strip() if isinstance(ak_obj, dict) else ""
        iv_raw = result.get("iv_index")
        uni = result.get("uni_address")
        grp = result.get("ctl_group_address", 0)
        try:
            nk = bytes.fromhex(nk_hex)
            ak = bytes.fromhex(ak_hex)
            if isinstance(iv_raw, str):
                iv = int(iv_raw.strip(), 16)
            elif isinstance(iv_raw, int) and not isinstance(iv_raw, bool):
                iv = iv_raw
            else:
                return False
        except ValueError:
            self.last_error = "malformed mesh key hex"
            return False
        if len(nk) != 16 or len(ak) != 16 or not isinstance(uni, int) or not (1 <= uni <= 0x7FFF):
            self.last_error = "invalid mesh key or unicast address"
            return False

        nid, enc_k, priv_k = k2(nk, b"\x00")
        net_id = k3(nk)
        aid = k4(ak)

        self.net_key = nk
        self.app_key = ak
        self.nid = nid
        self.enc_key = enc_k
        self.priv_key = priv_k
        self.network_id = net_id
        self.aid = aid
        self.iv_index = iv & 0xFFFFFFFF
        self.uni_address = uni & 0x7FFF
        self.ctl_group_address = int(grp) & 0xFFFF if isinstance(grp, int) else 0
        # Seed SEQ into upper half using wall timestamp so restarts don't collide with RPL
        seeded = max(1, int(seq_seed) & 0x7FFFFF)
        if seeded > self.seq:
            self.seq = seeded
        self.keys_ready = True
        self.last_error = ""
        return True

    def build_proxy_set_filter_blacklist(self, mtu: int = 23) -> list[bytes]:
        """Build GATT Proxy Config PDU setting filter type to Blacklist (receive all)."""
        if not self.keys_ready:
            return []
        cfg_pdu = bytes([PROXY_CFG_SET_FILTER_TYPE, PROXY_FILTER_BLACKLIST])
        net_pdu = encrypt_network_pdu(
            nid=self.nid,
            enc_key=self.enc_key,
            priv_key=self.priv_key,
            iv_index=self.iv_index,
            ctl=True,
            ttl=0,
            seq=self._next_seq(),
            src=self.uni_address,
            dst=0x0000,
            transport_pdu=cfg_pdu,
            is_proxy_config=True,
        )
        self.tx_pdus += 1
        return sar_encode(PROXY_MSG_CONFIG, net_pdu, mtu=mtu)

    def build_mesh_access_tx(
        self,
        dst: int,
        access_payload: bytes,
        *,
        ttl: int = 7,
        mtu: int = 23,
    ) -> list[bytes]:
        """Encrypt an Access message and split into GATT Proxy `0x2ADD` SAR chunks."""
        if not self.keys_ready or not access_payload or not (1 <= dst <= 0xFFFF):
            return []
        seq0 = self._next_seq()
        enc_access = encrypt_access_payload(
            app_key=self.app_key,
            iv_index=self.iv_index,
            seq=seq0,
            src=self.uni_address,
            dst=dst,
            access_payload=access_payload,
            aszmic=0,
        )
        chunks: list[bytes] = []
        if len(enc_access) <= 15:
            lt_pdu = bytes([0x40 | (self.aid & 0x3F)]) + enc_access
            net_pdu = encrypt_network_pdu(
                nid=self.nid,
                enc_key=self.enc_key,
                priv_key=self.priv_key,
                iv_index=self.iv_index,
                ctl=False,
                ttl=ttl,
                seq=seq0,
                src=self.uni_address,
                dst=dst,
                transport_pdu=lt_pdu,
            )
            self.tx_pdus += 1
            chunks.extend(sar_encode(PROXY_MSG_NETWORK, net_pdu, mtu=mtu))
            return chunks

        # Segmented Lower Transport (12 bytes per segment)
        segs = [enc_access[i : i + 12] for i in range(0, len(enc_access), 12)]
        if len(segs) > 32:
            return []
        seg_n = len(segs) - 1
        seq_zero = seq0 & 0x1FFF
        for seg_o, seg_body in enumerate(segs):
            seg_seq = seq0 if seg_o == 0 else self._next_seq()
            hdr24 = (0 << 23) | (seq_zero << 10) | ((seg_o & 0x1F) << 5) | (seg_n & 0x1F)
            lt_pdu = bytes([0xC0 | (self.aid & 0x3F)]) + _pack_u24(hdr24) + seg_body
            net_pdu = encrypt_network_pdu(
                nid=self.nid,
                enc_key=self.enc_key,
                priv_key=self.priv_key,
                iv_index=self.iv_index,
                ctl=False,
                ttl=ttl,
                seq=seg_seq,
                src=self.uni_address,
                dst=dst,
                transport_pdu=lt_pdu,
            )
            self.tx_pdus += 1
            chunks.extend(sar_encode(PROXY_MSG_NETWORK, net_pdu, mtu=mtu))
        return chunks

    def ingest_proxy_chunk(self, chunk: bytes) -> list[dict]:
        """Process one incoming `0x2ADE` GATT Proxy notification chunk."""
        if not self.keys_ready:
            return []
        assembled = self._sar.feed(chunk)
        if assembled is None:
            return []
        mtype, payload = assembled
        self.rx_pdus += 1

        # 1. Secure Network Beacon (MessageType = 0x01) -> verify NetworkID & track IV Index
        if mtype == PROXY_MSG_BEACON:
            if len(payload) >= 14 and payload[0] == 0x01 and payload[2:10] == self.network_id:
                beacon_iv = struct.unpack(">I", payload[10:14])[0]
                if beacon_iv >= self.iv_index:
                    self.iv_index = beacon_iv
                return [{"kind": "mesh_beacon", "iv_index": self.iv_index}]
            return []

        # 2. Proxy Configuration Status (MessageType = 0x02)
        if mtype == PROXY_MSG_CONFIG:
            dec = decrypt_network_pdu(
                payload,
                nid=self.nid,
                enc_key=self.enc_key,
                priv_key=self.priv_key,
                iv_index=self.iv_index,
                is_proxy_config=True,
            )
            if dec is not None and len(dec.transport_pdu) >= 4 and dec.transport_pdu[0] == PROXY_CFG_FILTER_STATUS:
                ftype = dec.transport_pdu[1]
                list_size = struct.unpack(">H", dec.transport_pdu[2:4])[0]
                return [{"kind": "proxy_filter_status", "filter_type": ftype, "list_size": list_size}]
            return []

        # 3. Mesh Network PDU (MessageType = 0x00)
        if mtype != PROXY_MSG_NETWORK:
            return []
        dec = decrypt_network_pdu(
            payload,
            nid=self.nid,
            enc_key=self.enc_key,
            priv_key=self.priv_key,
            iv_index=self.iv_index,
        )
        if dec is None or dec.ctl or not dec.transport_pdu:
            return []

        lt0 = dec.transport_pdu[0]
        seg = bool(lt0 & 0x80)
        akf = bool(lt0 & 0x40)
        aid = lt0 & 0x3F
        if not akf or aid != self.aid:
            return []

        if not seg:
            access = decrypt_access_payload(
                app_key=self.app_key,
                iv_index=dec.iv_index,
                seq=dec.seq,
                src=dec.src,
                dst=dec.dst,
                enc_access=dec.transport_pdu[1:],
                aszmic=0,
            )
            if access is None:
                return []
            decoded = decode_access_message(dec.src, dec.dst, access)
            return [decoded] if decoded is not None else []

        # Segmented Lower Transport reassembly
        if len(dec.transport_pdu) < 5:
            return []
        hdr24 = _unpack_u24(dec.transport_pdu[1:4])
        szmic = (hdr24 >> 23) & 1
        seq_zero = (hdr24 >> 10) & 0x1FFF
        seg_o = (hdr24 >> 5) & 0x1F
        seg_n = hdr24 & 0x1F
        if seg_o > seg_n:
            return []
        key = (dec.src, seq_zero)
        buf = self._segs.get(key)
        if buf is None:
            if len(self._segs) >= _MAX_SEG_SESSIONS:
                self._segs.clear()
            seq_auth = (dec.seq & ~0x1FFF) | seq_zero
            if seq_auth > dec.seq:
                seq_auth = max(0, seq_auth - 0x2000)
            buf = _SegBuffer(
                src=dec.src,
                dst=dec.dst,
                iv_index=dec.iv_index,
                seq_auth=seq_auth,
                aid=aid,
                szmic=szmic,
                seg_n=seg_n,
            )
            self._segs[key] = buf
        buf.parts[seg_o] = dec.transport_pdu[4:]
        if len(buf.parts) < buf.seg_n + 1:
            return []
        self._segs.pop(key, None)
        full_enc = b"".join(buf.parts[i] for i in range(buf.seg_n + 1))
        access = decrypt_access_payload(
            app_key=self.app_key,
            iv_index=buf.iv_index,
            seq=buf.seq_auth,
            src=buf.src,
            dst=buf.dst,
            enc_access=full_enc,
            aszmic=buf.szmic,
        )
        if access is None:
            return []
        decoded = decode_access_message(buf.src, buf.dst, access)
        return [decoded] if decoded is not None else []
