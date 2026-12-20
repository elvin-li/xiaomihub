"""Offline loopback tests for lan/esphome (`api.py` & `pool.py`)."""
from __future__ import annotations

import asyncio
import base64
import os
import struct
import sys
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
for _p in (ROOT / "lib", ROOT / "lan", ROOT):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from esphome import (  # noqa: E402
    BLE_HCI_ERR_CONN_FAIL_TO_ESTABLISH,
    FEATURE_STATE_AND_MODE,
    ConnectionBackoff,
    EspHomeApiError,
    EspHomeGattTarget,
    EspHomeProxyClient,
    EspHomeProxyEntry,
    EspHomeScannerPool,
    ProxyCircuitBreaker,
    ProxyHealth,
)
from esphome.api import (  # noqa: E402
    BLE_PROXY_FEATURE_ACTIVE_CONNECTIONS,
    BLE_PROXY_FEATURE_RAW_ADVERTISEMENTS,
    BLE_REQ_CONNECT_V3_WITH_CACHE,
    BLE_REQ_CONNECT_V3_WITHOUT_CACHE,
    BLE_REQ_DISCONNECT,
    MSG_BLE_DEVICE_CONN_RESP,
    MSG_BLE_DEVICE_REQ,
    MSG_BLE_GATT_ERROR_RESP,
    MSG_BLE_GATT_NOTIFY_DATA_RESP,
    MSG_BLE_GATT_NOTIFY_REQ,
    MSG_BLE_GATT_NOTIFY_RESP,
    MSG_BLE_GATT_SERVICES_DONE,
    MSG_BLE_GATT_SERVICES_REQ,
    MSG_BLE_GATT_SERVICES_RESP,
    MSG_BLE_GATT_WRITE_DESC_REQ,
    MSG_BLE_GATT_WRITE_REQ,
    MSG_BLE_GATT_WRITE_RESP,
    MSG_BLE_RAW_ADV_RESP,
    MSG_BLE_SCANNER_STATE_RESP,
    MSG_BLE_SUB_ADV_REQ,
    MSG_DEVICE_INFO_REQ,
    MSG_DEVICE_INFO_RESP,
    MSG_DISCONNECT_REQ,
    MSG_DISCONNECT_RESP,
    MSG_EXECUTE_SERVICE_REQ,
    MSG_HELLO_REQ,
    MSG_HELLO_RESP,
    MSG_LIST_ENTITIES_DONE,
    MSG_LIST_ENTITIES_REQ,
    MSG_LIST_ENTITIES_SERVICE_RESP,
    MSG_PING_REQ,
    MSG_PING_RESP,
    SERVICE_ARG_TYPE_INT,
    SERVICE_ARG_TYPE_STRING,
    NoiseCipherState,
    NoiseHandshake,
    _pb_iter_views,
    pb_decode_varint,
    pb_encode_varint,
    pb_field_bytes,
    pb_field_fixed32,
    pb_field_str,
    pb_field_varint,
)

PROXY_IN_UUID = 0x2ADD
PROXY_OUT_UUID = 0x2ADE


def _pb_zigzag_encode(val: int) -> int:
    return (val << 1) ^ (val >> 31)


def _pb_field_sint32(fnum: int, val: int) -> bytes:
    if not val:
        return b""
    return bytes([(fnum << 3) | 0]) + pb_encode_varint(_pb_zigzag_encode(val) & 0xFFFFFFFF)


class FakeEspHomeServer:
    """In-process loopback ESPHome server supporting plaintext & Noise NNpsk0."""

    def __init__(
        self,
        *,
        noise_psk: bytes | None = None,
        name: str = "esp-test",
        flags: int = BLE_PROXY_FEATURE_ACTIVE_CONNECTIONS | BLE_PROXY_FEATURE_RAW_ADVERTISEMENTS | FEATURE_STATE_AND_MODE,
        api_major: int = 1,
        api_minor: int = 10,
        service_key: int = 0x12345678,
        service_args: tuple[tuple[str, int], ...] = (("pdu_hex", SERVICE_ARG_TYPE_STRING),),
        expose_service: bool = True,
    ) -> None:
        self.noise_psk = noise_psk
        self.name = name
        self.flags = flags
        self.api_major = api_major
        self.api_minor = api_minor
        self.service_key = service_key
        self.service_args = service_args
        self.expose_service = expose_service
        self._srv: asyncio.AbstractServer | None = None
        self.port = 0
        self.writers: list[tuple[asyncio.StreamWriter, NoiseCipherState | None]] = []
        self.sub_count = 0
        self.sub_flags: list[int] = []
        self.fail_first_hci_0x3e = False
        self.fail_connect_no_error = False
        self.fail_desc_write_error: int | None = None
        self.gatt_error_on_services: int | None = None
        self.fragment_size = 0
        self.written_chunks: list[bytes] = []
        self.written_descriptors: list[tuple[int, int, bytes]] = []
        self.notify_reqs: list[tuple[int, int, int]] = []
        self.ble_reqs: list[tuple[int, int]] = []
        self.ble_connect_details: list[dict[str, int | bool]] = []
        self.rejected_connects: list[dict[str, int | bool]] = []
        self.executed_services: list[tuple[int, list[bytes]]] = []
        self.disconnect_on_services = False
        self.got_disconnect_resp = asyncio.Event()

    async def start(self) -> int:
        self._srv = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        self.port = self._srv.sockets[0].getsockname()[1]
        return self.port

    async def close(self) -> None:
        for w, _ in list(self.writers):
            w.close()
        for w, _ in list(self.writers):
            try:
                await asyncio.wait_for(w.wait_closed(), timeout=0.5)
            except (TimeoutError, asyncio.TimeoutError, Exception):
                pass
        if self._srv is not None:
            self._srv.close()
            try:
                await asyncio.wait_for(self._srv.wait_closed(), timeout=2.0)
            except (TimeoutError, asyncio.TimeoutError):
                pass

    def _encode(self, msg_type: int, payload: bytes, enc_cs: NoiseCipherState | None) -> bytes:
        if enc_cs is not None:
            pt = struct.pack(">HH", msg_type, len(payload)) + payload
            ct = enc_cs.encrypt_with_ad(b"", pt)
            return bytes((0x01, (len(ct) >> 8) & 0xFF, len(ct) & 0xFF)) + ct
        return b"\x00" + pb_encode_varint(len(payload)) + pb_encode_varint(msg_type) + payload

    async def _write_raw(self, writer: asyncio.StreamWriter, data: bytes) -> None:
        step = self.fragment_size
        if step > 0 and len(data) > step:
            for i in range(0, len(data), step):
                writer.write(data[i : i + step])
                await writer.drain()
                await asyncio.sleep(0)
        else:
            writer.write(data)
            await writer.drain()

    async def send_all(self, msg_type: int, payload: bytes) -> None:
        for w, enc_cs in list(self.writers):
            await self._write_raw(w, self._encode(msg_type, payload, enc_cs))

    async def send_sticky(self, frames: list[tuple[int, bytes]]) -> None:
        for w, enc_cs in list(self.writers):
            blob = b"".join(self._encode(t, p, enc_cs) for t, p in frames)
            await self._write_raw(w, blob)

    def _build_service_def_pb(self) -> bytes:
        pb = pb_field_str(1, "send_mesh_pdu") + pb_field_fixed32(2, self.service_key, force=True)
        for arg_name, arg_type in self.service_args:
            arg_pb = pb_field_str(1, arg_name) + pb_field_varint(2, arg_type, force=True)
            pb += pb_field_bytes(3, arg_pb)
        return pb

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        enc_cs: NoiseCipherState | None = None
        dec_cs: NoiseCipherState | None = None
        try:
            if self.noise_psk is not None:
                hello = await reader.readexactly(3)
                if hello[0] != 0x01:
                    return
                hdr = await reader.readexactly(3)
                ln = (hdr[1] << 8) | hdr[2]
                hs_pkt = await reader.readexactly(ln)
                if hs_pkt[0] != 0x00:
                    return
                hs = NoiseHandshake(self.noise_psk, initiator=False)
                hs.read_message_1(hs_pkt[1:])
                srv_hello = b"\x01esp-fake\x00"
                writer.write(bytes((0x01, 0, len(srv_hello))) + srv_hello)
                msg2, enc_cs, dec_cs = hs.write_message_2(b"")
                body = b"\x00" + msg2
                writer.write(bytes((0x01, (len(body) >> 8) & 0xFF, len(body) & 0xFF)) + body)
                await writer.drain()

            self.writers.append((writer, enc_cs))
            while True:
                if dec_cs is not None:
                    hdr = await reader.readexactly(3)
                    ct = await reader.readexactly((hdr[1] << 8) | hdr[2])
                    pt = dec_cs.decrypt_with_ad(b"", ct)
                    msg_type, mlen = struct.unpack_from(">HH", pt, 0)
                    payload = pt[4 : 4 + mlen]
                else:
                    ind = (await reader.readexactly(1))[0]
                    if ind != 0x00:
                        return
                    mlen = 0
                    shift = 0
                    while True:
                        b = (await reader.readexactly(1))[0]
                        mlen |= (b & 0x7F) << shift
                        if (b & 0x80) == 0:
                            break
                        shift += 7
                    msg_type = 0
                    shift = 0
                    while True:
                        b = (await reader.readexactly(1))[0]
                        msg_type |= (b & 0x7F) << shift
                        if (b & 0x80) == 0:
                            break
                        shift += 7
                    payload = await reader.readexactly(mlen) if mlen else b""

                out_frames: list[tuple[int, bytes]] = []
                if msg_type == MSG_HELLO_REQ:
                    resp = (
                        pb_field_varint(1, self.api_major)
                        + pb_field_varint(2, self.api_minor)
                        + pb_field_str(4, self.name)
                        + pb_field_varint(5, 30)
                    )
                    out_frames.append((MSG_HELLO_RESP, resp))
                elif msg_type == MSG_PING_REQ:
                    out_frames.append((MSG_PING_RESP, b""))
                elif msg_type == MSG_DEVICE_INFO_REQ:
                    resp = pb_field_str(2, self.name) + pb_field_varint(15, self.flags)
                    out_frames.append((MSG_DEVICE_INFO_RESP, resp))
                elif msg_type == MSG_LIST_ENTITIES_REQ:
                    if self.expose_service:
                        out_frames.append((MSG_LIST_ENTITIES_SERVICE_RESP, self._build_service_def_pb()))
                    out_frames.append((MSG_LIST_ENTITIES_DONE, b""))
                elif msg_type == MSG_EXECUTE_SERVICE_REQ:
                    skey = 0
                    sargs: list[bytes] = []
                    for fn, wt, val in _pb_iter_views(payload):
                        if fn == 1 and wt == 5:
                            skey = struct.unpack_from("<I", val, 0)[0]  # type: ignore[arg-type]
                        elif fn == 2 and wt == 2:
                            sargs.append(bytes(val))  # type: ignore[arg-type]
                    self.executed_services.append((skey, sargs))
                elif msg_type == MSG_BLE_SUB_ADV_REQ:
                    self.sub_count += 1
                    sub_flag = 0
                    for fn, wt, val in _pb_iter_views(payload):
                        if fn == 1 and wt == 0:
                            sub_flag = int(val)  # type: ignore[arg-type]
                    self.sub_flags.append(sub_flag)
                elif msg_type == MSG_BLE_DEVICE_REQ:
                    addr = req_type = 0
                    has_addr_type = False
                    addr_type_val = 0
                    addr_type_present = False
                    for fn, wt, val in _pb_iter_views(payload):
                        if fn == 1 and wt == 0:
                            addr = int(val)  # type: ignore[arg-type]
                        elif fn == 2 and wt == 0:
                            req_type = int(val)  # type: ignore[arg-type]
                        elif fn == 3 and wt == 0:
                            has_addr_type = bool(val)
                        elif fn == 4 and wt == 0:
                            addr_type_val = int(val)  # type: ignore[arg-type]
                            addr_type_present = True
                    self.ble_reqs.append((addr, req_type))
                    detail = {
                        "address": addr,
                        "request_type": req_type,
                        "has_address_type": has_addr_type,
                        "address_type_present": addr_type_present,
                        "address_type": addr_type_val,
                    }
                    self.ble_connect_details.append(detail)
                    if req_type == BLE_REQ_DISCONNECT:
                        resp = pb_field_varint(1, addr) + pb_field_varint(2, 0)
                        out_frames.append((MSG_BLE_DEVICE_CONN_RESP, resp))
                    elif req_type in (BLE_REQ_CONNECT_V3_WITH_CACHE, BLE_REQ_CONNECT_V3_WITHOUT_CACHE) and (
                        not has_addr_type or not addr_type_present
                    ):
                        # Mirror ESPHome 2026.11 BluetoothProxy rejecting V3 connect without has_address_type
                        self.rejected_connects.append(detail)
                        resp = pb_field_varint(1, addr) + pb_field_varint(2, 0, force=True) + pb_field_varint(4, 0x01)
                        out_frames.append((MSG_BLE_DEVICE_CONN_RESP, resp))
                    elif self.fail_connect_no_error:
                        resp = pb_field_varint(1, addr) + pb_field_varint(2, 0, force=True) + pb_field_varint(4, 0, force=True)
                        out_frames.append((MSG_BLE_DEVICE_CONN_RESP, resp))
                    elif self.fail_first_hci_0x3e:
                        self.fail_first_hci_0x3e = False
                        resp = pb_field_varint(1, addr) + pb_field_varint(4, BLE_HCI_ERR_CONN_FAIL_TO_ESTABLISH)
                        out_frames.append((MSG_BLE_DEVICE_CONN_RESP, resp))
                    else:
                        resp = pb_field_varint(1, addr) + pb_field_varint(2, 1) + pb_field_varint(3, 69)
                        out_frames.append((MSG_BLE_DEVICE_CONN_RESP, resp))
                elif msg_type == MSG_DISCONNECT_RESP:
                    self.got_disconnect_resp.set()
                elif msg_type == MSG_BLE_GATT_SERVICES_REQ:
                    addr, _ = pb_decode_varint(payload, 1)
                    if self.gatt_error_on_services is not None:
                        err_code = self.gatt_error_on_services
                        resp = (
                            pb_field_varint(1, addr)
                            + pb_field_varint(2, 0, force=True)
                            + pb_field_varint(3, err_code, force=True)
                        )
                        out_frames.append((MSG_BLE_GATT_ERROR_RESP, resp))
                    elif self.disconnect_on_services:
                        resp = pb_field_varint(1, addr) + pb_field_varint(2, 0) + pb_field_varint(4, 0x08)
                        out_frames.append((MSG_BLE_DEVICE_CONN_RESP, resp))
                    else:
                        cccd = pb_field_varint(2, 0x0013) + pb_field_varint(3, 0x2902)
                        ch_in = pb_field_varint(2, 0x0011) + pb_field_varint(5, PROXY_IN_UUID)
                        ch_out = pb_field_varint(2, 0x0012) + pb_field_bytes(4, cccd) + pb_field_varint(5, PROXY_OUT_UUID)
                        svc = pb_field_varint(2, 0x0010) + pb_field_bytes(3, ch_in) + pb_field_bytes(3, ch_out) + pb_field_varint(4, 0x1828)
                        out_frames.append((MSG_BLE_GATT_SERVICES_RESP, pb_field_varint(1, addr) + pb_field_bytes(2, svc)))
                        out_frames.append((MSG_BLE_GATT_SERVICES_DONE, pb_field_varint(1, addr)))
                elif msg_type == MSG_BLE_GATT_NOTIFY_REQ:
                    addr = handle = enable = 0
                    for fn, wt, val in _pb_iter_views(payload):
                        if fn == 1 and wt == 0:
                            addr = int(val)  # type: ignore[arg-type]
                        elif fn == 2 and wt == 0:
                            handle = int(val)  # type: ignore[arg-type]
                        elif fn == 3 and wt == 0:
                            enable = int(val)  # type: ignore[arg-type]
                    self.notify_reqs.append((addr, handle, enable))
                    out_frames.append((MSG_BLE_GATT_NOTIFY_RESP, pb_field_varint(1, addr) + pb_field_varint(2, handle)))
                elif msg_type == MSG_BLE_GATT_WRITE_DESC_REQ:
                    addr = handle = 0
                    data = b""
                    for fn, wt, val in _pb_iter_views(payload):
                        if fn == 1 and wt == 0:
                            addr = int(val)  # type: ignore[arg-type]
                        elif fn == 2 and wt == 0:
                            handle = int(val)  # type: ignore[arg-type]
                        elif fn == 3 and wt == 2:
                            data = bytes(val)  # type: ignore[arg-type]
                    self.written_descriptors.append((addr, handle, data))
                    if self.fail_desc_write_error is not None:
                        err_pb = (
                            pb_field_varint(1, addr)
                            + pb_field_varint(2, handle)
                            + pb_field_varint(3, self.fail_desc_write_error, force=True)
                        )
                        out_frames.append((MSG_BLE_GATT_ERROR_RESP, err_pb))
                    else:
                        out_frames.append((MSG_BLE_GATT_WRITE_RESP, pb_field_varint(1, addr) + pb_field_varint(2, handle)))
                elif msg_type == MSG_BLE_GATT_WRITE_REQ:
                    data = b""
                    for fn, wt, val in _pb_iter_views(payload):
                        if fn == 4 and wt == 2:
                            data = bytes(val)  # type: ignore[arg-type]
                    self.written_chunks.append(data)
                if out_frames:
                    blob = b"".join(self._encode(t, p, enc_cs) for t, p in out_frames)
                    await self._write_raw(writer, blob)
        except Exception:
            pass
        finally:
            self.writers = [(w, c) for w, c in self.writers if w is not writer]
            writer.close()


class EspHomePoolTests(unittest.IsolatedAsyncioTestCase):
    async def test_offline_env_refuses_socket(self) -> None:
        cli = EspHomeProxyClient("127.0.0.1", 6053)
        with mock.patch.dict(os.environ, {"XH_OFFLINE": "1"}, clear=False):
            with self.assertRaises(EspHomeApiError):
                await cli.connect(timeout=1.0)

    async def test_noise_plaintext_adv_conflict_and_gatt_session(self) -> None:
        psk = os.urandom(32)
        psk_b64 = base64.b64encode(psk).decode("ascii")
        srv = FakeEspHomeServer(noise_psk=psk, name="esp-noise")
        srv.fail_first_hci_0x3e = True
        port = await srv.start()
        advs = []
        pool = EspHomeScannerPool(on_adv=lambda k, adv: advs.append((k, adv)))
        try:
            pool.set_proxies([EspHomeProxyEntry(host="127.0.0.1", port=port, noise_psk=psk_b64, name="esp-noise")])
            stop_flag = False
            task = asyncio.create_task(pool.run(lambda: stop_flag))
            for _ in range(40):
                if pool.stats()[1] == 1:
                    break
                await asyncio.sleep(0.05)
            self.assertEqual(pool.stats()[:2], (1, 1))

            # Inject 0xFE95 MiBeacon raw adv over encrypted Noise link
            ad_fe95 = bytes([1 + 2 + 11, 0x16, 0x95, 0xFE]) + bytes.fromhex("5058950601010203040506000102")
            raw_adv_pb = pb_field_varint(1, 0xAABBCCDDEE01) + _pb_field_sint32(2, -55) + pb_field_bytes(4, ad_fe95)
            await srv.send_all(MSG_BLE_RAW_ADV_RESP, pb_field_bytes(1, raw_adv_pb))
            for _ in range(20):
                if advs:
                    break
                await asyncio.sleep(0.05)
            self.assertEqual(len(advs), 1)
            self.assertEqual(advs[0][1].mac, "AA:BB:CC:DD:EE:01")
            self.assertIsNotNone(advs[0][1].mibeacon_raw)

            # GATT Proxy session recovers from first HCI 0x3E error & exchanges chunks
            notified: list[bytes] = []
            connected_mtu: list[int] = []
            tx_q: asyncio.Queue[list[bytes] | None] = asyncio.Queue()
            tx_q.put_nowait([b"\x01\x02", b"\x03\x04"])
            tx_stop = False

            async def _get_tx():
                nonlocal tx_stop
                item = await tx_q.get()
                if item is None:
                    tx_stop = True
                return item

            async def _runner():
                return await pool.run_gatt_proxy_session(
                    EspHomeGattTarget(f"127.0.0.1:{port}", "AA:BB:CC:DD:EE:02", 0),
                    on_connected=connected_mtu.append,
                    on_notify=notified.append,
                    get_tx_chunks=_get_tx,
                    should_stop=lambda: tx_stop,
                )

            g_task = asyncio.create_task(_runner())
            for _ in range(40):
                if len(srv.written_chunks) >= 2 and connected_mtu:
                    break
                await asyncio.sleep(0.05)
            self.assertEqual(connected_mtu, [69])
            self.assertEqual(srv.written_chunks[:2], [b"\x01\x02", b"\x03\x04"])
            await srv.send_all(
                MSG_BLE_GATT_NOTIFY_DATA_RESP,
                pb_field_varint(1, 0xAABBCCDDEE02) + pb_field_varint(2, 0x0012) + pb_field_bytes(3, b"\xaa\xbb"),
            )
            for _ in range(20):
                if notified:
                    break
                await asyncio.sleep(0.05)
            self.assertEqual(notified, [b"\xaa\xbb"])
            # ESP-01 & ESP-05 assertions on real fake-server exchange
            self.assertEqual(srv.rejected_connects, [])
            self.assertTrue(any(d["has_address_type"] and d["address_type_present"] for d in srv.ble_connect_details if d["request_type"] == BLE_REQ_CONNECT_V3_WITHOUT_CACHE))
            self.assertIn((0xAABBCCDDEE02, 0x0013, b"\x01\x00"), srv.written_descriptors)
            await tx_q.put(None)
            await g_task
            stop_flag = True
            await pool.close()
            await task
        finally:
            await srv.close()

    async def test_watchdog_conflict_and_breaker_backoff(self) -> None:
        srv = FakeEspHomeServer(noise_psk=None, name="esp-plain")
        port = await srv.start()
        try:
            cli = EspHomeProxyClient("127.0.0.1", port)
            cli._sub_retry_delays = (0.05,)
            await cli.connect(timeout=2.0)
            await cli.subscribe_ble_advertisements(raw=True)
            await asyncio.sleep(0.12)
            self.assertTrue(cli.subscription_conflict)
            self.assertGreaterEqual(srv.sub_count, 2)
            # ScannerStateResponse clears conflict
            await srv.send_all(MSG_BLE_SCANNER_STATE_RESP, pb_field_varint(1, 1) + pb_field_varint(2, 1))
            await asyncio.sleep(0.05)
            self.assertFalse(cli.subscription_conflict)
            await cli.close()
        finally:
            await srv.close()

        cb = ProxyCircuitBreaker(failure_threshold=2, recovery_s=10.0)
        self.assertTrue(cb.allow(now=1.0))
        cb.record_failure(now=1.0)
        self.assertTrue(cb.record_failure(now=2.0))
        self.assertFalse(cb.allow(now=5.0))
        self.assertTrue(cb.allow(now=13.0))
        cb.record_success()
        bo = ConnectionBackoff(initial=1.0, jitter=0.0)
        self.assertGreaterEqual(bo.schedule_failure(now=10.0), 1.0)
        self.assertFalse(bo.ready(now=10.5))
        bo.reset()
        self.assertTrue(bo.ready(now=10.0))

    def test_v011_protocol_hardening_and_disconnect_wakeups(self) -> None:
        from esphome.api import (
            _NOISE_MAX_PAYLOAD,
            _parse_single_raw_adv,
            _shrink_drained_bytearray,
            pb_field_bytes,
            pb_field_varint,
        )

        # 1. Buffer shrink when drained > 64 KiB
        big = bytearray(b"x" * 70000)
        del big[:]
        _shrink_drained_bytearray(big)
        self.assertLess(sys.getsizeof(big), 4096)

        # 2. Noise max payload bound & malformed inner frame bounds
        c = EspHomeProxyClient(
            "127.0.0.1",
            6053,
            noise_psk=base64.b64encode(b"A" * 32).decode("ascii"),
            name="p1",
        )
        c._enc_cs = object()
        with self.assertRaises(EspHomeApiError):
            c._encode_frame_bytes(1, b"x" * (_NOISE_MAX_PAYLOAD + 1))

        class _FakeNoiseDec:
            def __init__(self, pt: bytes) -> None:
                self._pt = pt

            def decrypt_with_ad(self, _ad: bytes, _ct: bytes) -> bytes:
                return self._pt

        async def _test_bad_inner() -> None:
            c._reader = asyncio.StreamReader()
            c._dec_cs = _FakeNoiseDec(b"\x00\x01\x00\x20" + b"ab")  # msg_len=32 > rem
            with mock.patch.object(c, "_read_noise_raw_frame", return_value=b"cipher"):
                with self.assertRaises(EspHomeApiError):
                    await c._read_frame()

        asyncio.run(_test_bad_inner())

        # 3. Fast raw adv filter skips non-target service UUIDs & decodes 0xFE95
        def _zigzag(n: int) -> int:
            return (n << 1) ^ (n >> 31)

        raw_skip = (
            pb_field_varint(1, 0x112233445566)
            + pb_field_varint(2, _zigzag(-65))
            + pb_field_bytes(4, bytes([3, 0x16, 0xAA, 0xFE]))
        )
        ok_skip, parsed = _parse_single_raw_adv(raw_skip)
        self.assertTrue(ok_skip)
        self.assertIsNone(parsed)

        raw_fe95 = (
            pb_field_varint(1, 0x112233445566)
            + pb_field_varint(2, _zigzag(-52))
            + pb_field_bytes(4, bytes([6, 0x16, 0x95, 0xFE, 0x10, 0x00, 0x01]))
        )
        ok_fe95, parsed2 = _parse_single_raw_adv(raw_fe95)
        self.assertTrue(ok_fe95)
        self.assertIsNotNone(parsed2)
        self.assertEqual(parsed2.rssi, -52)

        # 4. Unsolicited MSG_BLE_DEVICE_CONN_RESP(connected=0) invokes disconnect cb & wakes pool session
        disc_calls: list[tuple[str, int, int]] = []
        c2 = EspHomeProxyClient(
            "127.0.0.1",
            6053,
            name="p1",
            on_ble_disconnect=lambda n, a, e: disc_calls.append((n, a, e)),
        )
        c2._dispatch_message(
            MSG_BLE_DEVICE_CONN_RESP,
            pb_field_varint(1, 0xAABBCCDDEEFF) + pb_field_varint(2, 0) + pb_field_varint(4, 0x08),
        )
        self.assertEqual(disc_calls, [("p1", 0xAABBCCDDEEFF, 0x08)])

        # 5. gatt_connect timeout triggers gatt_disconnect cleanup
        async def _test_connect_timeout() -> None:
            sent_reqs: list[int] = []

            async def fake_send_msg(msg_type: int, payload: bytes = b"") -> None:
                sent_reqs.append(msg_type)
                await asyncio.sleep(0)

            disc_addrs: list[int] = []

            async def fake_disc(addr: int, timeout: float = 5.0) -> None:
                disc_addrs.append(addr)

            c3 = EspHomeProxyClient("127.0.0.1", 6053, name="p1")
            c3._connected = True
            with mock.patch.object(c3, "_send_msg", fake_send_msg), mock.patch.object(
                c3, "gatt_disconnect", fake_disc
            ):
                with self.assertRaises((TimeoutError, asyncio.TimeoutError)):
                    await c3.gatt_connect(0x112233445566, 0, timeout=0.05)
                await asyncio.sleep(0.05)
            self.assertEqual(sent_reqs, [MSG_BLE_DEVICE_REQ])
            self.assertEqual(disc_addrs, [0x112233445566])

        asyncio.run(_test_connect_timeout())

        # 6. Subscription watchdog stops after _sub_retry_delays (3 retries) and pool checks connections_free
        from esphome.pool import _ProxySlot

        c4 = EspHomeProxyClient("127.0.0.1", 6053, name="p1")
        self.assertEqual(len(c4._sub_retry_delays), 3)

        pool = EspHomeScannerPool(on_adv=lambda *a: None)
        busy_c = mock.Mock(
            connected=True,
            supports_active_ble=True,
            connections_reported=True,
            connections_free=0,
            rtt_ms=5.0,
        )
        free_c = mock.Mock(
            connected=True,
            supports_active_ble=True,
            connections_reported=True,
            connections_free=2,
            rtt_ms=10.0,
        )
        pool._slots = {
            "busy": _ProxySlot(entry=EspHomeProxyEntry("10.0.0.1", 6053, name="busy"), client=busy_c),
            "free": _ProxySlot(entry=EspHomeProxyEntry("10.0.0.2", 6053, name="free"), client=free_c),
        }
        picked = pool._pick_client("busy")
        self.assertIsNotNone(picked)
        self.assertEqual(picked[0], "free")
        pool.record_mismatched_network_id("deadbeef", "ble:00:11")
        self.assertEqual(pool.mismatched_network_ids["deadbeef"], "ble:00:11")

    async def test_varint_fast_path_and_flags_skip_parsing(self) -> None:
        from esphome.api import _has_relevant_ble_ad, _parse_single_raw_adv

        for val in (0, 1, 127, 128, 300, 16383, 16384, 1 << 28):
            enc = pb_encode_varint(val)
            dec, pos = pb_decode_varint(enc, 0)
            self.assertEqual(dec, val)
            self.assertEqual(pos, len(enc))

        # Leading 0x02 0x01 0x06 flags record is skipped directly in zero-slice AD parsing
        ad_with_flags = bytes([2, 0x01, 0x06, 6, 0x16, 0x95, 0xFE, 0x10, 0x00, 0x01])
        self.assertTrue(_has_relevant_ble_ad(memoryview(ad_with_flags), 0, len(ad_with_flags)))
        raw_pb = (
            pb_field_varint(1, 0x112233445566)
            + _pb_field_sint32(2, -48)
            + pb_field_bytes(4, ad_with_flags)
        )
        ok, adv = _parse_single_raw_adv(memoryview(raw_pb), 0, len(raw_pb))
        self.assertTrue(ok)
        self.assertIsNotNone(adv)
        assert adv is not None
        self.assertEqual(adv.mac, "11:22:33:44:55:66")
        self.assertEqual(adv.rssi, -48)

    async def test_stale_client_isolation_and_proxy_removal_cleanup(self) -> None:
        advs: list[tuple[str, object]] = []
        notifies: list[bytes] = []
        pool = EspHomeScannerPool(on_adv=lambda k, a: advs.append((k, a)))
        key = "127.0.0.1:6053"
        pool.set_proxies([EspHomeProxyEntry("127.0.0.1", 6053, name="v1")])
        old_cli = pool._slots[key].client
        disc_ev = asyncio.Event()
        pool._ble_disc_events[(key, 0x112233445566)] = disc_ev
        pool._notify_handlers[(key, 0x112233445566, 0x0012)] = notifies.append

        # Replace proxy entry in-place
        pool.set_proxies([EspHomeProxyEntry("127.0.0.1", 6053, name="v2")])
        self.assertTrue(disc_ev.is_set())
        self.assertEqual(pool._notify_handlers, {})
        self.assertEqual(pool._ble_disc_events, {})
        new_cli = pool._slots[key].client
        self.assertIsNot(old_cli, new_cli)

        # Re-register notify/disconnect state for new_cli, then fire callbacks on old_cli
        disc_ev_new = asyncio.Event()
        pool._ble_disc_events[(key, 0x112233445566)] = disc_ev_new
        pool._notify_handlers[(key, 0x112233445566, 0x0012)] = notifies.append
        raw_fe95 = (
            pb_field_varint(1, 0x112233445566)
            + _pb_field_sint32(2, -55)
            + pb_field_bytes(4, bytes([6, 0x16, 0x95, 0xFE, 0x10, 0x00, 0x01]))
        )
        old_cli._dispatch_message(MSG_BLE_RAW_ADV_RESP, pb_field_bytes(1, raw_fe95))
        old_cli._dispatch_message(
            MSG_BLE_GATT_NOTIFY_DATA_RESP,
            pb_field_varint(1, 0x112233445566) + pb_field_varint(2, 0x0012) + pb_field_bytes(3, b"\xde\xad"),
        )
        old_cli._dispatch_message(
            MSG_BLE_DEVICE_CONN_RESP,
            pb_field_varint(1, 0x112233445566) + pb_field_varint(2, 0) + pb_field_varint(4, 8),
        )
        self.assertEqual(advs, [])
        self.assertEqual(notifies, [])
        self.assertFalse(disc_ev_new.is_set())

        # New client callbacks work normally
        new_cli._dispatch_message(MSG_BLE_RAW_ADV_RESP, pb_field_bytes(1, raw_fe95))
        new_cli._dispatch_message(
            MSG_BLE_GATT_NOTIFY_DATA_RESP,
            pb_field_varint(1, 0x112233445566) + pb_field_varint(2, 0x0012) + pb_field_bytes(3, b"\xbe\xef"),
        )
        new_cli._dispatch_message(
            MSG_BLE_DEVICE_CONN_RESP,
            pb_field_varint(1, 0x112233445566) + pb_field_varint(2, 0) + pb_field_varint(4, 8),
        )
        self.assertEqual(len(advs), 1)
        self.assertEqual(notifies, [b"\xbe\xef"])
        self.assertTrue(disc_ev_new.is_set())

        # Removing proxy cleans state
        pool.set_proxies([])
        self.assertEqual(pool._slots, {})
        self.assertEqual(pool._notify_handlers, {})
        self.assertEqual(pool._ble_disc_events, {})

    async def test_non_ble_node_skipped_without_subscribing(self) -> None:
        srv = FakeEspHomeServer(noise_psk=None, name="esp-8266", flags=0, expose_service=False)
        port = await srv.start()
        pool = EspHomeScannerPool(on_adv=lambda *_: None)
        try:
            key = f"127.0.0.1:{port}"
            pool.set_proxies([EspHomeProxyEntry("127.0.0.1", port, name="esp-8266")])
            stop_flag = False
            task = asyncio.create_task(pool.run(lambda: stop_flag))
            slot = pool._slots[key]
            for _ in range(40):
                if slot.last_error == "no bluetooth_proxy":
                    break
                await asyncio.sleep(0.05)
            self.assertEqual(slot.last_error, "no bluetooth_proxy")
            self.assertEqual(srv.sub_count, 0)
            self.assertFalse(slot.client.connected)
            stop_flag = True
            await pool.close()
            await task
        finally:
            await srv.close()

    async def test_ble_connected_addrs_cleanup_and_mid_setup_disconnect(self) -> None:
        srv = FakeEspHomeServer(noise_psk=None, name="esp-disc")
        srv.disconnect_on_services = True
        port = await srv.start()
        pool = EspHomeScannerPool(on_adv=lambda *_: None)
        stop_flag = False
        task: asyncio.Task | None = None
        try:
            key = f"127.0.0.1:{port}"
            pool.set_proxies([EspHomeProxyEntry("127.0.0.1", port, name="esp-disc")])
            task = asyncio.create_task(pool.run(lambda: stop_flag))
            for _ in range(40):
                if pool.stats()[1] == 1:
                    break
                await asyncio.sleep(0.05)
            self.assertEqual(pool.stats()[1], 1)

            connected_mtus: list[int] = []
            reason = await pool.run_gatt_proxy_session(
                EspHomeGattTarget(key, "AA:BB:CC:DD:EE:10", 0),
                on_connected=connected_mtus.append,
                on_notify=lambda _b: None,
                get_tx_chunks=lambda: asyncio.sleep(0),
                should_stop=lambda: False,
            )
            self.assertEqual(reason, "BLE device disconnected")
            self.assertEqual(connected_mtus, [])
            self.assertNotIn(0xAABBCCDDEE10, pool._slots[key].client.ble_connected_addrs)

            # Cancelled session must send BLE_REQ_DISCONNECT so ESPHome slot does not leak
            srv.disconnect_on_services = False
            srv.ble_reqs.clear()
            got_conn = asyncio.Event()

            async def _hang_tx():
                await asyncio.sleep(10.0)
                return None

            g_task = asyncio.create_task(
                pool.run_gatt_proxy_session(
                    EspHomeGattTarget(key, "AA:BB:CC:DD:EE:11", 0),
                    on_connected=lambda _m: got_conn.set(),
                    on_notify=lambda _b: None,
                    get_tx_chunks=_hang_tx,
                    should_stop=lambda: False,
                )
            )
            await asyncio.wait_for(got_conn.wait(), timeout=2.0)
            self.assertIn(0xAABBCCDDEE11, pool._slots[key].client.ble_connected_addrs)
            g_task.cancel()
            res = await g_task
            self.assertEqual(res, "cancelled")
            self.assertIn((0xAABBCCDDEE11, BLE_REQ_DISCONNECT), srv.ble_reqs)

            # gatt_start_notify re-raises descriptor write error if BLE link dropped
            cli = pool._slots[key].client
            with mock.patch.object(cli, "gatt_write_descriptor", side_effect=EspHomeApiError("desc fail")):
                # When address is not connected, error must raise
                with self.assertRaises(EspHomeApiError):
                    await cli.gatt_start_notify(0xAABBCCDDEE12, 0x0012, cccd_handle=0x0013, timeout=2.0)
        finally:
            stop_flag = True
            await pool.close()
            if task is not None:
                await task
            await srv.close()

    async def test_msg_disconnect_req_clean_close(self) -> None:
        srv = FakeEspHomeServer(noise_psk=None, name="esp-req-disc")
        port = await srv.start()
        try:
            disc_reasons: list[str] = []
            cli = EspHomeProxyClient(
                "127.0.0.1",
                port,
                on_disconnect=lambda _n, r: disc_reasons.append(r),
            )
            await cli.connect(timeout=2.0)
            await srv.send_all(MSG_DISCONNECT_REQ, b"")
            await asyncio.wait_for(srv.got_disconnect_resp.wait(), timeout=2.0)
            for _ in range(20):
                if not cli.connected and disc_reasons:
                    break
                await asyncio.sleep(0.02)
            self.assertFalse(cli.connected)
            self.assertEqual(disc_reasons, ["peer requested disconnect"])
            self.assertEqual(cli.last_error, "")
        finally:
            await srv.close()

    async def test_staggered_adv_cotx_and_cancellation_hygiene(self) -> None:
        pool = EspHomeScannerPool(on_adv=lambda *_: None)
        pool.set_proxies([
            EspHomeProxyEntry("10.0.0.1", 6053, name="p1"),
            EspHomeProxyEntry("10.0.0.2", 6053, name="p2"),
            EspHomeProxyEntry("10.0.0.3", 6053, name="p3"),
        ])
        s1 = pool._slots["10.0.0.1:6053"]
        s2 = pool._slots["10.0.0.2:6053"]
        s3 = pool._slots["10.0.0.3:6053"]
        for s, rtt in ((s1, 5.0), (s2, 15.0), (s3, 80.0)):
            s.client._connected = True
            s.client.services["send_mesh_pdu"] = mock.Mock()
            s.client.rtt_ms = rtt

        tx_times: list[tuple[str, float]] = []
        loop = asyncio.get_running_loop()
        hang_cancelled = False

        async def fast_tx(pdus: list[bytes]) -> int:
            tx_times.append(("p1", loop.time()))
            return len(pdus)

        async def slow_tx(pdus: list[bytes]) -> int:
            nonlocal hang_cancelled
            tx_times.append(("p2", loop.time()))
            try:
                await asyncio.sleep(2.0)
            except asyncio.CancelledError:
                hang_cancelled = True
                raise
            return len(pdus)

        async def never_tx(pdus: list[bytes]) -> int:
            tx_times.append(("p3", loop.time()))
            return len(pdus)

        s1.client.send_mesh_adv_pdus = fast_tx  # type: ignore[method-assign]
        s2.client.send_mesh_adv_pdus = slow_tx  # type: ignore[method-assign]
        s3.client.send_mesh_adv_pdus = never_tx  # type: ignore[method-assign]

        ok = await pool.send_adv_pdus([b"\x01" * 14])
        self.assertTrue(ok)
        self.assertTrue(hang_cancelled)
        self.assertEqual([t[0] for t in tx_times], ["p1", "p2"])
        self.assertGreaterEqual(tx_times[1][1] - tx_times[0][1], 0.015)
        self.assertEqual(s1.health.adv_tx_ok, 1)

        # Outer cancellation cleans up pending tasks
        both_cancelled = []

        async def block_tx(_pdus: list[bytes]) -> int:
            try:
                await asyncio.sleep(5.0)
                return 1
            except asyncio.CancelledError:
                both_cancelled.append(True)
                raise

        s1.client.send_mesh_adv_pdus = block_tx  # type: ignore[method-assign]
        s2.client.send_mesh_adv_pdus = block_tx  # type: ignore[method-assign]
        t = asyncio.create_task(pool.send_adv_pdus([b"\x02" * 14]))
        await asyncio.sleep(0.04)
        t.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await t
        self.assertEqual(len(both_cancelled), 2)

    def test_proxy_health_and_cluster_roles_hysteresis(self) -> None:
        h = ProxyHealth()
        h.record_connect(True, 10.0)
        h.record_gatt(True)
        snap = h.snapshot()
        self.assertEqual(snap["connect_ok"], 1)
        self.assertEqual(snap["gatt_tx_ok"], 1)
        self.assertEqual(snap["ema_rtt_ms"], 10.0)

        pool = EspHomeScannerPool(on_adv=lambda *_: None)
        pool.set_proxies([
            EspHomeProxyEntry("10.0.0.1", 6053, name="a"),
            EspHomeProxyEntry("10.0.0.2", 6053, name="b"),
        ])
        sa = pool._slots["10.0.0.1:6053"]
        sb = pool._slots["10.0.0.2:6053"]
        for s, rtt in ((sa, 10.0), (sb, 40.0)):
            s.client._connected = True
            s.client.device_info = mock.Mock(bluetooth_proxy_feature_flags=BLE_PROXY_FEATURE_ACTIVE_CONNECTIONS)
            s.client.rtt_ms = rtt
            s.client.connections_reported = True
            s.client.connections_free = 3

        self.assertEqual(pool.cluster_roles(now=100.0), ("10.0.0.1:6053", "10.0.0.2:6053"))

        # Make B better than A by > 12 points, but within 60s min-hold: A remains primary
        sa.client.rtt_ms = 200.0
        sb.client.rtt_ms = 5.0
        self.assertEqual(pool.cluster_roles(now=130.0), ("10.0.0.1:6053", "10.0.0.2:6053"))

        # After 60s min-hold, B takes over primary
        self.assertEqual(pool.cluster_roles(now=165.0), ("10.0.0.2:6053", "10.0.0.1:6053"))

        # Small difference (< 12.0 hysteresis) after another 60s does NOT flip back
        sa.client.rtt_ms = 2.0
        sb.client.rtt_ms = 20.0
        self.assertEqual(pool.cluster_roles(now=230.0), ("10.0.0.2:6053", "10.0.0.1:6053"))

        health_snap = pool.proxy_health_snapshot()
        self.assertIn("10.0.0.1:6053", health_snap)
        self.assertIn("score", health_snap["10.0.0.1:6053"])

    async def test_run_prov_session_respects_write_without_response_property(self) -> None:
        from esphome.api import GattCharacteristic, GattService
        from esphome.pool import PROV_CONTROL_UUID, PROV_SECURE_AUTH_UUID

        pool = EspHomeScannerPool(on_adv=lambda *_: None)
        pool.set_proxies([EspHomeProxyEntry("10.0.0.1", 6053, name="prov-p")])
        slot = pool._slots["10.0.0.1:6053"]
        cli = slot.client
        cli._connected = True
        cli.device_info = mock.Mock(bluetooth_proxy_feature_flags=BLE_PROXY_FEATURE_ACTIVE_CONNECTIONS)
        write_calls: list[tuple[int, bytes, bool]] = []
        cmds: asyncio.Queue[dict] = asyncio.Queue()
        cmds.put_nowait({"op": "prov_write", "char": "control", "data": "10000000"})
        cmds.put_nowait({"op": "prov_disconnect"})

        async def _fake_connect(addr: int, _atype: int, **_kw) -> int:
            cli._ble_connected_addrs.add(addr)
            return 23

        async def _fake_services(_addr: int, **_kw) -> list[GattService]:
            return [
                GattService(
                    uuid="0000fe95-0000-1000-8000-00805f9b34fb",
                    handle=1,
                    characteristics=[
                        # Write Without Response only (0x04), without Write-With-Response (0x08)
                        GattCharacteristic(uuid=PROV_CONTROL_UUID, handle=0x0010, properties=0x04),
                        GattCharacteristic(uuid=PROV_SECURE_AUTH_UUID, handle=0x0012, properties=0x14),
                    ],
                )
            ]

        async def _fake_start_notify(*_a, **_kw) -> None:
            return None

        async def _fake_stop_notify(*_a, **_kw) -> None:
            return None

        async def _fake_disc(_addr: int) -> None:
            return None

        async def _fake_write(_addr: int, handle: int, data: bytes, *, response: bool = False, **_kw) -> None:
            write_calls.append((handle, data, response))

        with mock.patch.multiple(
            cli,
            gatt_connect=_fake_connect,
            gatt_get_services=_fake_services,
            gatt_start_notify=_fake_start_notify,
            gatt_stop_notify=_fake_stop_notify,
            gatt_disconnect=_fake_disc,
            gatt_write_characteristic=_fake_write,
        ):
            res = await pool.run_prov_session(
                EspHomeGattTarget("10.0.0.1:6053", "AA:BB:CC:DD:EE:99", 0),
                on_connected=lambda _m, _v: None,
                on_notify=lambda _c, _r: None,
                next_cmd=cmds.get,
                should_stop=lambda: False,
            )
        self.assertEqual(res, "closed")
        self.assertEqual(write_calls, [(0x0010, b"\x10\x00\x00\x00", False)])

    async def test_cccd_short_uuid_and_pending_future_identity_guard(self) -> None:
        from esphome.api import GattCharacteristic, GattDescriptor

        c_short = GattCharacteristic(uuid="2ade", handle=5, descriptors=[GattDescriptor(uuid="2902", handle=6)])
        c_hex = GattCharacteristic(uuid="2ade", handle=5, descriptors=[GattDescriptor(uuid="0x2902", handle=7)])
        self.assertEqual(c_short.cccd_handle, 6)
        self.assertEqual(c_hex.cccd_handle, 7)

        cli = EspHomeProxyClient("127.0.0.1", 6053)
        loop = asyncio.get_running_loop()
        sent_cnt = 0

        async def _fake_send(_t: int, _pb: bytes = b"") -> None:
            nonlocal sent_cnt
            sent_cnt += 1
            if sent_cnt == 1:
                await asyncio.sleep(0.05)

        cli._send_msg = _fake_send  # type: ignore[method-assign]
        t1 = asyncio.create_task(cli.gatt_read_characteristic(0x112233445566, 0x10, timeout=0.01))
        await asyncio.sleep(0.02)
        fut2 = loop.create_future()
        cli._pending_read[(0x112233445566, 0x10)] = fut2
        with self.assertRaises((TimeoutError, asyncio.TimeoutError)):
            await t1
        self.assertIs(cli._pending_read.get((0x112233445566, 0x10)), fut2)

    async def test_esp01_02_03_service_fixed32_schema_and_v3_address_type(self) -> None:
        # ESP-01: has_cache=False still encodes has_address_type=1 and address_type=0
        # ESP-02: fixed32 service key 0x12345678 and args schema parsed properly
        # ESP-03: send_mesh_adv_pdus sends ONLY declared args with canonical wire types
        srv = FakeEspHomeServer(
            name="esp-svc",
            service_key=0x12345678,
            service_args=(("pdu_hex", SERVICE_ARG_TYPE_STRING),),
        )
        port = await srv.start()
        try:
            cli = EspHomeProxyClient("127.0.0.1", port)
            await cli.connect(timeout=2.0)
            self.assertIn("send_mesh_pdu", cli.services)
            svc = cli.services["send_mesh_pdu"]
            self.assertEqual(svc.key, 0x12345678)
            self.assertEqual([(a.name, a.arg_type) for a in svc.args], [("pdu_hex", SERVICE_ARG_TYPE_STRING)])

            mtu = await cli.gatt_connect(0xAABBCCDDEE20, 0, has_cache=False, timeout=2.0)
            self.assertEqual(mtu, 69)
            self.assertEqual(srv.rejected_connects, [])
            detail = srv.ble_connect_details[-1]
            self.assertEqual(detail["request_type"], BLE_REQ_CONNECT_V3_WITHOUT_CACHE)
            self.assertTrue(detail["has_address_type"])
            self.assertTrue(detail["address_type_present"])
            self.assertEqual(detail["address_type"], 0)

            sent = await cli.send_mesh_adv_pdus([b"\xde\xad\xbe\xef"], repeat=5, duration_ms=250)
            self.assertEqual(sent, 1)
            for _ in range(20):
                if srv.executed_services:
                    break
                await asyncio.sleep(0.02)
            self.assertEqual(len(srv.executed_services), 1)
            exec_key, exec_args = srv.executed_services[0]
            self.assertEqual(exec_key, 0x12345678)
            self.assertEqual(len(exec_args), 1)
            fields = [(fn, wt, bytes(v).decode("utf-8") if wt == 2 else v) for fn, wt, v in _pb_iter_views(exec_args[0])]
            self.assertEqual(fields, [(4, 2, "deadbeef")])
            await cli.close()
        finally:
            await srv.close()

        # When repeat and duration_ms ARE declared, send them in declared order with sint32 (field 5) for API >= 1.3
        srv2 = FakeEspHomeServer(
            name="esp-svc-3",
            service_key=0x90ABCDEF,
            service_args=(
                ("pdu_hex", SERVICE_ARG_TYPE_STRING),
                ("repeat", SERVICE_ARG_TYPE_INT),
                ("duration_ms", SERVICE_ARG_TYPE_INT),
            ),
        )
        port2 = await srv2.start()
        try:
            cli2 = EspHomeProxyClient("127.0.0.1", port2)
            await cli2.connect(timeout=2.0)
            self.assertEqual(await cli2.send_mesh_adv_pdus([b"\x01\x02"], repeat=4, duration_ms=150), 1)
            for _ in range(20):
                if srv2.executed_services:
                    break
                await asyncio.sleep(0.02)
            k2, a2 = srv2.executed_services[0]
            self.assertEqual(k2, 0x90ABCDEF)
            self.assertEqual(len(a2), 3)
            self.assertEqual([(fn, wt, bytes(v).decode()) for fn, wt, v in _pb_iter_views(a2[0])], [(4, 2, "0102")])
            # zigzag(4) == 8, zigzag(150) == 300 in field 5 (sint32)
            self.assertEqual(list(_pb_iter_views(a2[1])), [(5, 0, 8)])
            self.assertEqual(list(_pb_iter_views(a2[2])), [(5, 0, 300)])
            await cli2.close()
        finally:
            await srv2.close()

        # Empty/missing schema refuses to encode undeclared args
        cli3 = EspHomeProxyClient("127.0.0.1", 6053)
        cli3._connected = True
        from esphome.api import EspHomeServiceDef

        cli3.services["send_mesh_pdu"] = EspHomeServiceDef(name="send_mesh_pdu", key=0x12345678, args=())
        self.assertEqual(await cli3.send_mesh_adv_pdus([b"\xaa"]), 0)

    async def test_esp04_05_06_13_connect_false_cccd_rollback_and_gatt_errors(self) -> None:
        srv = FakeEspHomeServer(name="esp-errs")
        port = await srv.start()
        try:
            cli = EspHomeProxyClient("127.0.0.1", port)
            await cli.connect(timeout=2.0)

            # ESP-04: connected=False, error=0 fails immediately (well under 15s timeout)
            srv.fail_connect_no_error = True
            t0 = asyncio.get_running_loop().time()
            with self.assertRaises(EspHomeApiError) as ctx:
                await cli.gatt_connect(0xAABBCCDDEE30, 0, timeout=5.0)
            self.assertLess(asyncio.get_running_loop().time() - t0, 1.0)
            self.assertEqual(ctx.exception.error_code, 0)
            srv.fail_connect_no_error = False

            # ESP-06 & ESP-13: negative signed int32 GATT error wakes _pending_services immediately
            srv.gatt_error_on_services = -128
            await cli.gatt_connect(0xAABBCCDDEE31, 0, timeout=2.0)
            t1 = asyncio.get_running_loop().time()
            with self.assertRaises(EspHomeApiError) as gctx:
                await cli.gatt_get_services(0xAABBCCDDEE31, timeout=5.0)
            self.assertLess(asyncio.get_running_loop().time() - t1, 1.0)
            self.assertEqual(gctx.exception.error_code, -128)
            srv.gatt_error_on_services = None

            # ESP-05: descriptor write failure rolls back notify (enable=0) even while BLE stays connected
            srv.fail_desc_write_error = -1
            srv.notify_reqs.clear()
            with self.assertRaises(EspHomeApiError) as nctx:
                await cli.gatt_start_notify(0xAABBCCDDEE31, 0x0012, cccd_handle=0x0013, timeout=2.0)
            self.assertEqual(nctx.exception.error_code, -1)
            for _ in range(20):
                if len(srv.notify_reqs) >= 2:
                    break
                await asyncio.sleep(0.02)
            self.assertEqual(srv.notify_reqs, [(0xAABBCCDDEE31, 0x0012, 1), (0xAABBCCDDEE31, 0x0012, 0)])
            await cli.close()
        finally:
            await srv.close()

    async def test_esp07_08_11_14_pool_capacity_stable_window_breaker_owner_and_supervision(self) -> None:
        from esphome.pool import _ProxySlot

        # ESP-07: returns None when all proxies are full (connections_free == 0)
        pool = EspHomeScannerPool(on_adv=lambda *_: None)
        full_a = mock.Mock(connected=True, supports_active_ble=True, connections_reported=True, connections_free=0, rtt_ms=5.0)
        full_b = mock.Mock(connected=True, supports_active_ble=True, connections_reported=True, connections_free=0, rtt_ms=10.0)
        pool._slots = {
            "a": _ProxySlot(entry=EspHomeProxyEntry("10.0.0.1", 6053, name="a"), client=full_a),
            "b": _ProxySlot(entry=EspHomeProxyEntry("10.0.0.2", 6053, name="b"), client=full_b),
        }
        self.assertIsNone(pool._pick_client("a"))

        # ESP-11: half-open owner token prevents stale release from clobbering new owner
        cb = ProxyCircuitBreaker(failure_threshold=1, recovery_s=5.0)
        cb.record_failure(now=1.0)
        allowed1, owner1 = cb.acquire(now=10.0)
        self.assertTrue(allowed1)
        self.assertIsNotNone(owner1)
        self.assertFalse(cb.acquire(now=10.1)[0])
        self.assertTrue(cb.release_half_open(owner1))
        allowed2, owner2 = cb.acquire(now=10.2)
        self.assertTrue(allowed2)
        self.assertNotEqual(owner1, owner2)
        self.assertFalse(cb.release_half_open(owner1))  # stale owner cannot release owner2
        self.assertFalse(cb.acquire(now=10.3)[0])
        cb.record_success(owner=owner1)  # stale owner cannot close breaker
        self.assertFalse(cb.acquire(now=10.4)[0])
        cb.record_success(owner=owner2)
        self.assertTrue(cb.acquire(now=10.5)[0])

        # ESP-14: huge backoff exponent/multiplier does not overflow
        bo = ConnectionBackoff(initial=2.0, multiplier=1e50, maximum=45.0, jitter=0.1)
        for _ in range(100):
            d = bo.schedule_failure(now=10.0)
            self.assertLessEqual(d, 49.6)
            self.assertGreaterEqual(d, 0.2)

        # ESP-08: early disconnect does NOT reset backoff; stable connection DOES reset
        srv = FakeEspHomeServer(name="esp-flap")
        port = await srv.start()
        pool2 = EspHomeScannerPool(on_adv=lambda *_: None)
        pool2._stable_conn_s = 0.2
        stop_flag = False
        task = None
        try:
            key = f"127.0.0.1:{port}"
            pool2.set_proxies([EspHomeProxyEntry("127.0.0.1", port, name="esp-flap")])
            slot = pool2._slots[key]
            slot.backoff.schedule_failure(now=time.monotonic() - 10.0)
            self.assertEqual(slot.backoff._attempts, 1)
            task = asyncio.create_task(pool2.run(lambda: stop_flag))
            for _ in range(40):
                if pool2.stats()[1] == 1:
                    break
                await asyncio.sleep(0.02)
            self.assertEqual(pool2.stats()[1], 1)
            # Immediately after handshake, backoff is NOT yet reset
            self.assertEqual(slot.backoff._attempts, 1)
            # After stable window elapses, backoff IS reset
            await asyncio.sleep(0.32)
            self.assertEqual(slot.backoff._attempts, 0)
            stop_flag = True
            await pool2.close()
            await task
        finally:
            await srv.close()

        # ESP-14: crashed slot task is logged and restarted cleanly
        pool3 = EspHomeScannerPool(on_adv=lambda *_: None)
        pool3.set_proxies([EspHomeProxyEntry("127.0.0.1", 65500, name="crash-p")])
        calls = {"n": 0}
        stop3 = False

        async def _flaky_slot(_k: str, _s: _ProxySlot, _sf) -> None:
            calls["n"] += 1
            if calls["n"] == 1:
                raise RuntimeError("boom")
            await asyncio.sleep(0.2)

        logs: list[str] = []
        with mock.patch.object(EspHomeScannerPool, "_run_slot", side_effect=_flaky_slot), mock.patch(
            "esphome.pool._log", side_effect=logs.append
        ):
            t3 = asyncio.create_task(pool3.run(lambda: stop3))
            for _ in range(40):
                if calls["n"] >= 2:
                    break
                await asyncio.sleep(0.02)
            stop3 = True
            await pool3.close()
            await t3
        self.assertGreaterEqual(calls["n"], 2)
        self.assertTrue(any("RuntimeError" in m for m in logs))

    async def test_esp10_connect_cancellation_cleans_up(self) -> None:
        cli = EspHomeProxyClient("127.0.0.1", 6053, name="cancel-p")
        closed_called = {"n": 0}

        async def _hang_open(_host: str, _port: int):
            await asyncio.sleep(10.0)

        orig_close = cli.close

        async def _spy_close() -> None:
            closed_called["n"] += 1
            await orig_close()

        with mock.patch("asyncio.open_connection", side_effect=_hang_open), mock.patch.object(
            cli, "close", side_effect=_spy_close
        ):
            t = asyncio.create_task(cli.connect(timeout=5.0))
            await asyncio.sleep(0.03)
            t.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await t
        self.assertGreaterEqual(closed_called["n"], 1)
        self.assertFalse(cli.connected)
        self.assertIsNone(cli._rx_task)

    async def test_esp12_15_malformed_addr_and_raw_adv_capability_bit(self) -> None:
        # ESP-12: out-of-range BLE address (> 48 bits) drops frame, increments counter, keeps RX loop alive
        srv = FakeEspHomeServer(name="esp-bad-addr")
        port = await srv.start()
        advs = []
        try:
            cli = EspHomeProxyClient(
                "127.0.0.1",
                port,
                on_raw_adv=lambda _n, a: advs.append(a),
                on_gatt_notify=lambda *_a: None,
            )
            await cli.connect(timeout=2.0)
            bad_adv = pb_field_varint(1, 1 << 50) + pb_field_bytes(4, bytes([6, 0x16, 0x95, 0xFE, 0x10, 0x00, 0x01]))
            good_adv = pb_field_varint(1, 0xAABBCCDDEE42) + pb_field_bytes(4, bytes([6, 0x16, 0x95, 0xFE, 0x10, 0x00, 0x01]))
            await srv.send_all(MSG_BLE_RAW_ADV_RESP, pb_field_bytes(1, bad_adv) + pb_field_bytes(1, good_adv))
            await srv.send_all(MSG_BLE_GATT_NOTIFY_DATA_RESP, pb_field_varint(1, 1 << 52) + pb_field_varint(2, 1))
            for _ in range(20):
                if advs and cli.malformed_frames >= 2:
                    break
                await asyncio.sleep(0.02)
            self.assertTrue(cli.connected)
            self.assertGreaterEqual(cli.malformed_frames, 2)
            self.assertEqual(len(advs), 1)
            self.assertEqual(advs[0].mac, "AA:BB:CC:DD:EE:42")
            await cli.close()
        finally:
            await srv.close()

        # ESP-15: node without BLE_PROXY_FEATURE_RAW_ADVERTISEMENTS receives flags=0
        srv_noraw = FakeEspHomeServer(name="esp-noraw", flags=BLE_PROXY_FEATURE_ACTIVE_CONNECTIONS)
        port_nr = await srv_noraw.start()
        try:
            cli_nr = EspHomeProxyClient("127.0.0.1", port_nr)
            await cli_nr.connect(timeout=2.0)
            self.assertFalse(cli_nr.supports_raw_advertisements)
            await cli_nr.subscribe_ble_advertisements(raw=True)
            for _ in range(20):
                if srv_noraw.sub_flags:
                    break
                await asyncio.sleep(0.02)
            self.assertEqual(srv_noraw.sub_flags, [0])
            await cli_nr.close()
        finally:
            await srv_noraw.close()

    async def test_esp16_tcp_fragmentation_and_sticky_frames(self) -> None:
        # Both plaintext and Noise modes handle 1-byte TCP fragments and sticky batched frames
        for psk in (None, os.urandom(32)):
            srv = FakeEspHomeServer(noise_psk=psk, name="esp-frag")
            srv.fragment_size = 1
            port = await srv.start()
            advs = []
            try:
                psk_b64 = base64.b64encode(psk).decode("ascii") if psk is not None else ""
                cli = EspHomeProxyClient("127.0.0.1", port, noise_psk=psk_b64, on_raw_adv=lambda _n, a: advs.append(a))
                await cli.connect(timeout=3.0)
                self.assertIn("send_mesh_pdu", cli.services)
                self.assertEqual(cli.services["send_mesh_pdu"].key, 0x12345678)
                ad_fe95 = bytes([6, 0x16, 0x95, 0xFE, 0x10, 0x00, 0x01])
                f1 = pb_field_bytes(1, pb_field_varint(1, 0xAABBCCDDEE51) + pb_field_bytes(4, ad_fe95))
                f2 = pb_field_bytes(1, pb_field_varint(1, 0xAABBCCDDEE52) + pb_field_bytes(4, ad_fe95))
                srv.fragment_size = 0
                await srv.send_sticky([(MSG_BLE_RAW_ADV_RESP, f1), (MSG_BLE_RAW_ADV_RESP, f2)])
                for _ in range(30):
                    if len(advs) >= 2:
                        break
                    await asyncio.sleep(0.02)
                self.assertEqual([a.mac for a in advs[:2]], ["AA:BB:CC:DD:EE:51", "AA:BB:CC:DD:EE:52"])
                await cli.close()
            finally:
                await srv.close()


if __name__ == "__main__":
    unittest.main()
