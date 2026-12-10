"""Offline loopback tests for lan/esphome (`api.py` & `pool.py`)."""
from __future__ import annotations

import asyncio
import base64
import os
import struct
import sys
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
)
from esphome.api import (  # noqa: E402
    BLE_PROXY_FEATURE_ACTIVE_CONNECTIONS,
    MSG_BLE_DEVICE_CONN_RESP,
    MSG_BLE_DEVICE_REQ,
    MSG_BLE_GATT_NOTIFY_DATA_RESP,
    MSG_BLE_GATT_NOTIFY_REQ,
    MSG_BLE_GATT_NOTIFY_RESP,
    MSG_BLE_GATT_SERVICES_DONE,
    MSG_BLE_GATT_SERVICES_REQ,
    MSG_BLE_GATT_SERVICES_RESP,
    MSG_BLE_GATT_WRITE_REQ,
    MSG_BLE_RAW_ADV_RESP,
    MSG_BLE_SCANNER_STATE_RESP,
    MSG_BLE_SUB_ADV_REQ,
    MSG_DEVICE_INFO_REQ,
    MSG_DEVICE_INFO_RESP,
    MSG_HELLO_REQ,
    MSG_HELLO_RESP,
    MSG_LIST_ENTITIES_DONE,
    MSG_LIST_ENTITIES_REQ,
    MSG_PING_REQ,
    MSG_PING_RESP,
    NoiseCipherState,
    NoiseHandshake,
    pb_decode_varint,
    pb_encode_varint,
    pb_field_bytes,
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

    def __init__(self, *, noise_psk: bytes | None = None, name: str = "esp-test", flags: int = BLE_PROXY_FEATURE_ACTIVE_CONNECTIONS | FEATURE_STATE_AND_MODE) -> None:
        self.noise_psk = noise_psk
        self.name = name
        self.flags = flags
        self._srv: asyncio.AbstractServer | None = None
        self.port = 0
        self.writers: list[tuple[asyncio.StreamWriter, NoiseCipherState | None]] = []
        self.sub_count = 0
        self.fail_first_hci_0x3e = False
        self.written_chunks: list[bytes] = []

    async def start(self) -> int:
        self._srv = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        self.port = self._srv.sockets[0].getsockname()[1]
        return self.port

    async def close(self) -> None:
        if self._srv is not None:
            self._srv.close()
            await self._srv.wait_closed()
        for w, _ in list(self.writers):
            w.close()

    def _encode(self, msg_type: int, payload: bytes, enc_cs: NoiseCipherState | None) -> bytes:
        if enc_cs is not None:
            pt = struct.pack(">HH", msg_type, len(payload)) + payload
            ct = enc_cs.encrypt_with_ad(b"", pt)
            return bytes((0x01, (len(ct) >> 8) & 0xFF, len(ct) & 0xFF)) + ct
        return b"\x00" + pb_encode_varint(len(payload)) + pb_encode_varint(msg_type) + payload

    async def send_all(self, msg_type: int, payload: bytes) -> None:
        for w, enc_cs in list(self.writers):
            w.write(self._encode(msg_type, payload, enc_cs))
            await w.drain()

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

                if msg_type == MSG_HELLO_REQ:
                    resp = pb_field_varint(1, 1) + pb_field_varint(2, 10) + pb_field_str(4, self.name) + pb_field_varint(5, 30)
                    writer.write(self._encode(MSG_HELLO_RESP, resp, enc_cs))
                elif msg_type == MSG_PING_REQ:
                    writer.write(self._encode(MSG_PING_RESP, b"", enc_cs))
                elif msg_type == MSG_DEVICE_INFO_REQ:
                    resp = pb_field_str(2, self.name) + pb_field_varint(15, self.flags)
                    writer.write(self._encode(MSG_DEVICE_INFO_RESP, resp, enc_cs))
                elif msg_type == MSG_LIST_ENTITIES_REQ:
                    writer.write(self._encode(MSG_LIST_ENTITIES_DONE, b"", enc_cs))
                elif msg_type == MSG_BLE_SUB_ADV_REQ:
                    self.sub_count += 1
                elif msg_type == MSG_BLE_DEVICE_REQ:
                    # field 1=address
                    addr, _ = pb_decode_varint(payload, 1) if payload else (0, 0)
                    if self.fail_first_hci_0x3e:
                        self.fail_first_hci_0x3e = False
                        resp = pb_field_varint(1, addr) + pb_field_varint(4, BLE_HCI_ERR_CONN_FAIL_TO_ESTABLISH)
                    else:
                        resp = pb_field_varint(1, addr) + pb_field_varint(2, 1) + pb_field_varint(3, 69)
                    writer.write(self._encode(MSG_BLE_DEVICE_CONN_RESP, resp, enc_cs))
                elif msg_type == MSG_BLE_GATT_SERVICES_REQ:
                    addr, _ = pb_decode_varint(payload, 1)
                    ch_in = pb_field_varint(2, 0x0011) + pb_field_varint(5, PROXY_IN_UUID)
                    ch_out = pb_field_varint(2, 0x0012) + pb_field_varint(5, PROXY_OUT_UUID)
                    svc = pb_field_varint(2, 0x0010) + pb_field_bytes(3, ch_in) + pb_field_bytes(3, ch_out) + pb_field_varint(4, 0x1828)
                    writer.write(self._encode(MSG_BLE_GATT_SERVICES_RESP, pb_field_varint(1, addr) + pb_field_bytes(2, svc), enc_cs))
                    writer.write(self._encode(MSG_BLE_GATT_SERVICES_DONE, pb_field_varint(1, addr), enc_cs))
                elif msg_type == MSG_BLE_GATT_NOTIFY_REQ:
                    addr, pos = pb_decode_varint(payload, 1)
                    handle, _ = pb_decode_varint(payload, pos + 1)
                    writer.write(self._encode(MSG_BLE_GATT_NOTIFY_RESP, pb_field_varint(1, addr) + pb_field_varint(2, handle), enc_cs))
                elif msg_type == MSG_BLE_GATT_WRITE_REQ:
                    pos = 0
                    data = b""
                    while pos < len(payload):
                        t, pos = pb_decode_varint(payload, pos)
                        fn, wt = t >> 3, t & 7
                        if wt == 0:
                            _, pos = pb_decode_varint(payload, pos)
                        elif wt == 2:
                            ln, pos = pb_decode_varint(payload, pos)
                            if fn == 4:
                                data = bytes(payload[pos : pos + ln])
                            pos += ln
                    self.written_chunks.append(data)
                await writer.drain()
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


if __name__ == "__main__":
    unittest.main()
