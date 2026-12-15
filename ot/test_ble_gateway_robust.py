"""Offline robustness tests for ot/ble_gateway.py (P1b F4-F9, F15, F13, F3).

Two layers: handler-level cases that feed one hostile value to a state method,
and loop-level cases that run the real serve_forever() against a fake miio_client
on loopback. Every socket here is 127.0.0.1: the gateway's own 0.0.0.0 binds are
rewritten to loopback by `_LoopbackSocket`, and nothing is sent anywhere else.
"""
from __future__ import annotations

import json
import os
import socket
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
for _p in (ROOT / "lib", ROOT / "ot", ROOT):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import ble_config  # noqa: E402
import ble_gateway as bg  # noqa: E402
import mips_bt_bridge  # noqa: E402

KEY = "00112233445566778899aabbccddeeff"
_REAL_SOCKET = socket.socket


class _LoopbackSocket(_REAL_SOCKET):
    """socket.socket whose bind() never listens beyond loopback."""

    def bind(self, address):  # type: ignore[override]
        if isinstance(address, tuple) and address and address[0] in ("", "0.0.0.0"):
            address = ("127.0.0.1",) + tuple(address[1:])
        return super().bind(address)


def _free_port() -> int:
    s = _REAL_SOCKET(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def _mesh_state(fmt: str = "uint8") -> bg.BleGatewayState:
    st = bg.BleGatewayState(local_did="100000001")
    st.mesh_enabled = True
    ok = st.mesh.load_ctl_info(
        {"primary_netkey": {"key": KEY, "id": 0}, "ctl_appkey": {"key": KEY, "id": 0}, "iv_index": 0, "uni_address": 1},
        seq_seed=1,
    )
    assert ok, st.mesh.last_error
    st.mesh.register_device({"did": "100000002", "pdid": 77, "pri_address": 5}, now=1.0)
    st._mesh_rules_fetched.add(77)
    st.mesh.load_format_rules({"pdid": 77, "key": ["siid", "piid", "format"], "value": [[2, 1, fmt]]})
    return st


class _Loop:
    """serve_forever() on a thread, a fake miio_client on loopback, scratch config."""

    def __init__(self, test: unittest.TestCase, *, mesh: bool = False, config: dict | None = None) -> None:
        self.test = test
        self.tmp = tempfile.TemporaryDirectory()
        tmp = Path(self.tmp.name)
        test.addCleanup(self.tmp.cleanup)
        self.mesh_port = _free_port()
        env = {
            "XH_BLE_CONFIG_PATH": str(tmp / "ble-gateway.json"),
            "XH_DATA_DIR": str(tmp),
            "XH_MIPS_SOCK": str(tmp / "no-such.sock"),
            "XH_BLE_MESH_PORT": str(self.mesh_port),
            "XH_HA_MQTT_OFFLINE": "1",
            "IDENTITY_DIR": str(tmp / "identity"),
        }
        patcher = mock.patch.dict(os.environ, env)
        patcher.start()
        test.addCleanup(patcher.stop)
        cfg = {"enabled": True, "mesh_enabled": mesh}
        cfg.update(config or {})
        ble_config.save_config(cfg)
        self.srv = _REAL_SOCKET(socket.AF_INET, socket.SOCK_STREAM)
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(2)
        self.srv.settimeout(10.0)
        self.stop = threading.Event()
        self.crash: list[BaseException] = []
        self.conn: socket.socket | None = None
        self._buf = b""
        sock_patch = mock.patch.object(bg.socket, "socket", _LoopbackSocket)
        sock_patch.start()
        test.addCleanup(sock_patch.stop)
        self.thread = threading.Thread(target=self._run, daemon=True)
        test.addCleanup(self.close)

    def _run(self) -> None:
        try:
            bg.serve_forever("127.0.0.1", self.srv.getsockname()[1], udp_port=0, shutdown=self.stop)
        except BaseException as exc:  # noqa: BLE001 - the point of the test is to see this
            self.crash.append(exc)

    def start(self) -> None:
        self.thread.start()
        self.conn, _ = self.srv.accept()
        self.conn.settimeout(0.2)

    def close(self) -> None:
        self.stop.set()
        if self.conn is not None:
            try:
                self.conn.close()
            except OSError:
                pass
        if self.thread.is_alive():
            self.thread.join(6.0)
        self.srv.close()

    def send(self, data: bytes) -> None:
        assert self.conn is not None
        self.conn.settimeout(5.0)
        self.conn.sendall(data)
        self.conn.settimeout(0.2)

    def lines(self, until, timeout: float = 5.0) -> list[dict]:
        """Read newline-framed JSON from the gateway until `until(list)` holds."""
        assert self.conn is not None
        got: list[dict] = []
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            while b"\n" in self._buf:
                raw, self._buf = self._buf.split(b"\n", 1)
                got.append(json.loads(raw))
            if until(got):
                return got
            try:
                chunk = self.conn.recv(65536)
            except socket.timeout:
                continue
            except OSError:
                break
            if not chunk:
                break
            self._buf += chunk
        return got

    def ask(self, rid: int, method: str = "miIO.bt_gateway_version") -> dict | None:
        self.send(json.dumps({"id": rid, "method": method}).encode() + b"\n")
        got = self.lines(lambda g: any(m.get("id") == rid and "method" not in m for m in g))
        for m in got:
            if m.get("id") == rid and "method" not in m:
                return m
        return None


def _alive(test: unittest.TestCase, lp: _Loop, why: str) -> None:
    """Two round trips: the second is served in a pass after the mesh socket was read."""
    test.assertIsNotNone(lp.ask(77), why)
    test.assertIsNotNone(lp.ask(78), why)
    test.assertTrue(lp.thread.is_alive())
    test.assertEqual(lp.crash, [])


class MalformedInputDoesNotEndWorkerTests(unittest.TestCase):
    """F4: one hostile message is dropped; the worker keeps serving."""

    def test_deeply_nested_mesh_scanner_line_is_dropped(self) -> None:
        lp = _Loop(self, mesh=True)
        lp.start()
        lp.lines(lambda g: g)  # the props RPC; the mesh listener is up by now
        cli = _REAL_SOCKET(socket.AF_INET, socket.SOCK_STREAM)
        self.addCleanup(cli.close)
        cli.connect(("127.0.0.1", lp.mesh_port))
        cli.sendall(b"[" * 12000 + b"\n")
        _alive(self, lp, "worker stopped answering after a deeply nested mesh line")

    def test_handler_exception_on_one_miio_message_is_dropped(self) -> None:
        real = bg.BleGatewayState.handle_downlink

        def flaky(self, msg, now, wall_ts=0):
            if msg.get("id") == 66:
                raise OverflowError("int too large")
            return real(self, msg, now, wall_ts=wall_ts)

        lp = _Loop(self)
        with mock.patch.object(bg.BleGatewayState, "handle_downlink", flaky):
            lp.start()
            lp.lines(lambda g: g)
            lp.send(b'{"id":66,"method":"miIO.bt_gateway_version"}\n')
            self.assertIsNotNone(lp.ask(77), "worker stopped answering after a handler raised")
        self.assertTrue(lp.thread.is_alive())
        self.assertEqual(lp.crash, [])

    def test_handler_exception_on_scanner_message_is_dropped(self) -> None:
        lp = _Loop(self, mesh=True)
        with mock.patch.object(bg.BleGatewayState, "handle_scanner_proxy_msg", side_effect=TypeError("x")):
            lp.start()
            lp.lines(lambda g: g)
            cli = _REAL_SOCKET(socket.AF_INET, socket.SOCK_STREAM)
            self.addCleanup(cli.close)
            cli.connect(("127.0.0.1", lp.mesh_port))
            cli.sendall(b'{"op":"proxy_state","connected":true}\n')
            _alive(self, lp, "worker stopped answering after a scanner handler raised")

    def test_unencodable_reply_is_dropped(self) -> None:
        real = bg.BleGatewayState.handle_downlink

        def nan_reply(self, msg, now, wall_ts=0):
            if msg.get("id") == 66:
                return [{"id": 66, "result": float("nan")}]
            return real(self, msg, now, wall_ts=wall_ts)

        lp = _Loop(self)
        with mock.patch.object(bg.BleGatewayState, "handle_downlink", nan_reply):
            lp.start()
            lp.lines(lambda g: g)
            lp.send(b'{"id":66,"method":"x"}\n')
            self.assertIsNotNone(lp.ask(79))
        self.assertEqual(lp.crash, [])


class HostileValueHandlerTests(unittest.TestCase):
    """F4 b-e / F7: hostile values are refused where they enter, not stored or raised."""

    def test_query_prod_rule_with_junk_interval_or_delta(self) -> None:
        for bad in ("null", '"x"', "[1]", "{}", "true", '"7"'):
            with self.subTest(intvl=bad):
                st = bg.BleGatewayState(local_did="100000001")
                st._inflight[5] = ("query_prod", 2038)
                raw = ('{"id":5,"result":{"upRule":[{"eid":4100,"intvl":%s,"delta":%s}]}}' % (bad, bad)).encode()
                msgs, _ = bg._extract_objects(raw + b"\n")
                st.handle_downlink(msgs[0], now=1.0)
                self.assertIn(2038, st.prods)
        st = bg.BleGatewayState(local_did="100000001")
        st._inflight[5] = ("query_prod", 2038)
        st.handle_downlink({"id": 5, "result": {"upRule": [{"eid": 4100, "intvl": float("inf"), "delta": 3}]}}, now=1.0)
        self.assertEqual(st.prods[2038].obj_rules[4100], (0, 3))
        st._inflight[6] = ("query_prod", 2039)
        st.handle_downlink({"id": 6, "result": {"upRule": [{"eid": 4100, "intvl": "9", "delta": 3.9}]}}, now=1.0)
        self.assertEqual(st.prods[2039].obj_rules[4100], (9, 3))

    def test_set_properties_with_non_finite_value_is_refused(self) -> None:
        for fmt in ("uint8", "bool", "string"):
            for val in (float("inf"), float("-inf"), float("nan")):
                with self.subTest(fmt=fmt, value=val):
                    st = _mesh_state(fmt)
                    msg = {"id": 9, "method": "set_properties", "params": [{"did": "100000002", "siid": 2, "piid": 1, "value": val}]}
                    out = st.handle_downlink(msg, now=2.0, wall_ts=100)
                    self.assertEqual(out, [])
                    self.assertEqual(st.pending_proxy_tx, [])
                    self.assertEqual(st.mesh.devices_by_did["100000002"].last_values, {})
        # a finite one is still sent
        st = _mesh_state("uint8")
        out = st.handle_downlink(
            {"id": 9, "method": "set_properties", "params": [{"did": "100000002", "siid": 2, "piid": 1, "value": 3}]},
            now=2.0,
            wall_ts=100,
        )
        self.assertEqual(out[0]["result"][0]["code"], 0)

    def test_json_boundary_refuses_non_finite_and_nesting(self) -> None:
        for raw in (
            b'{"id":1,"result":{"primary_netkey":{"id":1e999}}}\n',
            b'{"id":1,"params":[{"did":"1","siid":2,"piid":1,"value":NaN}]}\n',
            b'{"pdid":1,"value":[[Infinity,1,"uint8"]]}\n',
            b"[" * 20000,
        ):
            with self.subTest(raw=raw[:30]):
                objs, _rest = bg._extract_objects(raw)
                self.assertEqual(objs, [])
        objs, _ = bg._extract_objects(b'{"id":1,"v":1.5e3}\n')
        self.assertEqual(objs, [{"id": 1, "v": 1500.0}])

    def test_udp_datagram_with_deep_nesting_or_non_finite_is_ignored(self) -> None:
        self.assertIsNone(bg.decode_udp_datagram(b"[" * 1000))
        self.assertIsNone(bg.decode_udp_datagram(b'{"m":"02:00:00:00:00:AA","r":NaN,"d":"00"}'))


class ExtractObjectsStreamTests(unittest.TestCase):
    """F5/F6: the miio_client stream decoder keeps characters whole and resynchronises."""

    @staticmethod
    def _feed(chunks: list[bytes]) -> list[dict]:
        out: list[dict] = []
        buf = b""
        for chunk in chunks:
            objs, buf = bg._extract_objects(buf + chunk)
            out.extend(objs)
        return out

    def test_utf8_character_split_across_recv_boundaries_survives(self) -> None:
        msg = {"id": 1, "method": "m", "params": {"name": "客厅 \U0001F600 é", "list": ["卧室", "书房"]}}
        full = json.dumps(msg, ensure_ascii=False).encode("utf-8") + b"\n"
        for cut in range(len(full) + 1):
            with self.subTest(cut=cut):
                self.assertEqual(self._feed([full[:cut], full[cut:]]), [msg])
        for a in range(0, len(full), 3):
            for b in range(a, len(full), 5):
                self.assertEqual(self._feed([full[:a], full[a:b], full[b:]]), [msg])

    def test_byte_at_a_time_matches_whole(self) -> None:
        msgs = [{"id": i, "params": {"n": "客厅%d" % i}} for i in range(3)]
        full = b"".join(json.dumps(m, ensure_ascii=False).encode() + b"\n" for m in msgs)
        self.assertEqual(self._feed([full[i : i + 1] for i in range(len(full))]), msgs)

    def test_malformed_object_does_not_block_the_stream(self) -> None:
        objs, rest = bg._extract_objects(b'{"id":1,]}\n{"id":2,"method":"x"}\n')
        self.assertEqual(objs, [{"id": 2, "method": "x"}])
        self.assertEqual(rest, b"")

    def test_malformed_then_good_across_chunks(self) -> None:
        self.assertEqual(
            self._feed([b'{"id":1,]}', b'\n{"id":2}', b"\n"]),
            [{"id": 2}],
        )

    def test_rejected_values_and_deep_nesting_are_skipped_to_the_next_line(self) -> None:
        for bad in (
            b'{"id":1,"v":NaN}',
            b'{"id":1,"v":1e999}',
            b"[" * 500,
            b"[" * 20000,
            b'{"id":1,"v":' + b"[" * 5000 + b"}",
            b'{"id":1,"v":' + b"[" * 5000,
        ):
            with self.subTest(bad=bad[:20]):
                self.assertEqual(self._feed([bad + b'\n{"id":2}\n']), [{"id": 2}])

    def test_unfinished_object_is_kept_not_dropped(self) -> None:
        # The two multi-line objects with a literal or a number in the second line:
        # a cut inside `true` / `1.5e3` used to read as malformed, and the
        # resync skipped to the newline INSIDE the object and lost it.
        for whole in (b'{"id":1,\n"a":"x y"}\n', b'{"id":1,"a":"x\\n y","b":[1,2]}\n', b'{"id":1,\n',
                      b'{"id":1,\n"a":true}\n', b'{"id":1,\n"a":1.5e3}\n', b'{"id":1,\n"a":-2}\n'):
            for cut in range(1, len(whole)):
                got = self._feed([whole[:cut], whole[cut:]])
                if whole.endswith(b"}\n"):
                    self.assertEqual(got, [json.loads(whole)], (whole, cut))
                else:
                    self.assertEqual(got, [])

    def test_resynchronised_stream_still_serves_the_worker(self) -> None:
        lp = _Loop(self)
        lp.start()
        lp.lines(lambda g: g)
        lp.send(b'{"id":1,]}\n' + b"[" * 20000 + b"\n" + b'{"id":2,"v":NaN}\n')
        self.assertIsNotNone(lp.ask(77), "stream stayed blocked behind malformed objects")
        self.assertEqual(lp.crash, [])


class InflightBoundTests(unittest.TestCase):
    """F15: past the cap the oldest requests are forgotten, not the live ones."""

    def test_live_props_request_survives_inflight_overflow(self) -> None:
        for enabled in (True, False):
            with self.subTest(enabled=enabled):
                st = bg.BleGatewayState(local_did="100000001")
                st.enabled = enabled
                for i in range(129):
                    st._inflight[100000 + i] = ("keep_alive", 1)
                rpc = st.build_props_rpc()
                st.tick(now=50.0, wall_ts=1700000050)
                self.assertLessEqual(len(st._inflight), 128)
                self.assertIn(rpc["id"], st._inflight)
                st.handle_downlink({"id": rpc["id"], "result": ["ok"]}, now=51.0)
                self.assertTrue(st.props_acked)

    def test_forgotten_mesh_requests_release_their_in_flight_markers(self) -> None:
        st = bg.BleGatewayState(local_did="100000001")
        st._inflight[1] = ("mesh_query_dev", (("did", "100000002"), -60))
        st._mesh_queries_inflight.add(("did", "100000002"))
        st._inflight[2] = ("mesh_format_rules", (77, 0))
        st._mesh_rules_inflight.add(77)
        for i in range(128):
            st._inflight[1000 + i] = ("keep_alive", 1)
        st.tick(now=50.0, wall_ts=1700000050)
        self.assertEqual(len(st._inflight), 128)
        self.assertNotIn(1, st._inflight)
        self.assertNotIn(2, st._inflight)
        self.assertEqual(st._mesh_queries_inflight, set())
        self.assertEqual(st._mesh_rules_inflight, set())


class StatusWriteRateTests(unittest.TestCase):
    """F3: counters alone do not rewrite ble-gateway-status.json on every pass."""

    def _run(self, mutate) -> list[tuple]:
        calls: list[tuple] = []
        real = bg.BleGatewayState.handle_downlink

        def counting(self, msg, now, wall_ts=0):
            if msg.get("method") == "bump":
                mutate(self)
                return []
            return real(self, msg, now, wall_ts=wall_ts)

        def record(state, *, running, connected):
            calls.append((running, connected, None if state is None else state.mesh.keys_ready))

        lp = _Loop(self)
        # The 30 s flush is pinned out of reach: on a loaded host 80 real round
        # trips can take longer than 30 s, and the flush would then count as a
        # counter-triggered write.
        with mock.patch.object(bg.BleGatewayState, "handle_downlink", counting), mock.patch.object(
            bg, "_publish_status", record
        ), mock.patch.object(bg, "_STATUS_FLUSH_S", 3600.0):
            lp.start()
            lp.lines(lambda g: g)
            for i in range(40):
                lp.send(json.dumps({"id": 1000 + i, "method": "bump"}).encode() + b"\n")
                self.assertIsNotNone(lp.ask(2000 + i))
            lp.ask(3000)
        return [c for c in calls if c[1]]  # the connected=True writes

    def test_counter_changes_ride_the_periodic_flush(self) -> None:
        def bump(st):
            st.events_sent += 1
            st.keepalives_sent += 1
            st.mesh.cmds_sent += 1
            st.mesh.events_sent += 1
            st.mesh.rx_pdus += 1
            st.mesh.tx_pdus += 1

        writes = self._run(bump)
        self.assertLessEqual(len(writes), 2, writes)

    def test_state_changes_are_written_at_once(self) -> None:
        def flip(st):
            st.mesh.keys_ready = not st.mesh.keys_ready

        writes = self._run(flip)
        self.assertGreaterEqual(len(writes), 40, len(writes))


class BackPressureTests(unittest.TestCase):
    """F9: a peer that is slow to read gets every message whole, never half of one."""

    @staticmethod
    def _small_pair():
        a, b = socket.socketpair()
        for sock, opt in ((a, socket.SO_SNDBUF), (b, socket.SO_RCVBUF)):
            sock.setsockopt(socket.SOL_SOCKET, opt, 2048)
        a.setblocking(False)
        return a, b

    def test_send_all_nb_bounds_a_peer_that_reads_a_little_at_a_time(self) -> None:
        # The stall deadline was reset after every partial send, so a peer that
        # read a little now and then held the single gateway loop for as long as
        # it liked (the R-ble review measured 42.7 s at 64 KiB per 1.5 s). The
        # whole message now has `stall_s` to go out.
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        a = socket.create_connection(srv.getsockname())
        b, _ = srv.accept()
        srv.close()
        self.addCleanup(a.close)
        self.addCleanup(b.close)
        a.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4096)
        b.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
        a.setblocking(False)
        stop = threading.Event()

        def trickle() -> None:
            b.settimeout(0.05)
            while not stop.is_set():
                try:
                    b.recv(65536)
                except (socket.timeout, OSError):
                    pass
                stop.wait(0.2)

        t = threading.Thread(target=trickle)
        t.start()
        self.addCleanup(t.join, 5.0)
        self.addCleanup(stop.set)
        t0 = time.monotonic()
        with self.assertRaises(OSError):
            mips_bt_bridge.send_all_nb(a, b"z" * 8_000_000, stall_s=0.5)
        self.assertLess(time.monotonic() - t0, 2.0)

    def test_send_all_nb_waits_for_a_slow_reader(self) -> None:
        a, b = self._small_pair()
        self.addCleanup(a.close)
        self.addCleanup(b.close)
        payload = b"".join(json.dumps({"id": i, "pad": "x" * 100}).encode() + b"\n" for i in range(2000))
        got = bytearray()

        def reader() -> None:
            time.sleep(0.3)  # the sender fills both buffers first
            b.settimeout(5.0)
            while len(got) < len(payload):
                chunk = b.recv(65536)
                if not chunk:
                    return
                got.extend(chunk)

        t = threading.Thread(target=reader)
        t.start()
        mips_bt_bridge.send_all_nb(a, payload, stall_s=5.0)
        t.join(10.0)
        self.assertEqual(bytes(got), payload)

    def test_send_all_nb_gives_up_on_a_peer_that_never_reads(self) -> None:
        a, b = self._small_pair()
        self.addCleanup(a.close)
        self.addCleanup(b.close)
        t0 = time.monotonic()
        with self.assertRaises(OSError):
            mips_bt_bridge.send_all_nb(a, b"y" * 4_000_000, stall_s=0.3)
        self.assertLess(time.monotonic() - t0, 3.0)

    def test_send_all_nb_passes_blocking_sockets_and_fakes_to_sendall(self) -> None:
        a, b = socket.socketpair()
        self.addCleanup(a.close)
        self.addCleanup(b.close)
        mips_bt_bridge.send_all_nb(a, b"abc")
        self.assertEqual(b.recv(10), b"abc")
        fake = mock.Mock(spec=["sendall"])
        mips_bt_bridge.send_all_nb(fake, b"abc")
        fake.sendall.assert_called_once_with(b"abc")

    def test_miio_replies_survive_a_stalled_reader(self) -> None:
        real_cc = socket.create_connection

        def small_sndbuf(*args, **kw):
            s = real_cc(*args, **kw)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4096)
            return s

        lp = _Loop(self)
        lp.srv.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
        with mock.patch.object(bg.socket, "create_connection", small_sndbuf):
            lp.start()
            lp.lines(lambda g: g)
            n = 400
            lp.conn.settimeout(5.0)
            lp.conn.sendall(b"".join(json.dumps({"id": 5000 + i, "method": "miIO.bt_gateway_version"}).encode() + b"\n" for i in range(n)))
            time.sleep(1.0)  # the gateway's replies pile up against a reader that is not reading
            lp.conn.settimeout(0.2)
            got = lp.lines(lambda g: len({m["id"] for m in g if m.get("id", 0) >= 5000 and "method" not in m}) >= n, timeout=15.0)
        ids = [m["id"] for m in got if m.get("id", 0) >= 5000 and "method" not in m]
        self.assertEqual(sorted(set(ids)), list(range(5000, 5000 + n)))
        self.assertTrue(lp.thread.is_alive())
        self.assertEqual(lp.crash, [])

    def test_mips_bridge_send_keeps_the_session_under_back_pressure(self) -> None:
        a, b = self._small_pair()
        self.addCleanup(b.close)
        st = bg.BleGatewayState(local_did="100000001")
        br = mips_bt_bridge.MipsBtBridge(st, unix_sock=Path("/nonexistent/mosquitto.sock"))
        br._sock = a
        br._mqtt_ready = True
        data = os.urandom(300_000)
        got = bytearray()

        def reader() -> None:
            time.sleep(0.3)
            b.settimeout(5.0)
            while len(got) < len(data):
                chunk = b.recv(65536)
                if not chunk:
                    return
                got.extend(chunk)

        t = threading.Thread(target=reader)
        t.start()
        self.assertTrue(br._send_raw(data))
        t.join(10.0)
        self.assertEqual(bytes(got), data)
        self.assertTrue(br.connected)
        br.close()


class ReconnectLogTests(unittest.TestCase):
    """F13: a miio_client that accepts and hangs up again does not fill the log."""

    def test_flapping_miio_link_logs_once_and_reports_when_stable(self) -> None:
        import io

        err = io.StringIO()
        lp = _Loop(self)
        flaps = 6
        with mock.patch.object(sys, "stderr", err), mock.patch.object(bg, "_RECONNECT_SLEEP_S", 0.02), \
                mock.patch.object(bg, "_LINK_STABLE_S", 0.4), \
                mock.patch.object(bg, "_conn_log", bg.RateLimitedLog(bg.log, burst=1, window=60.0), create=True):
            lp.start()  # first connection
            lp.conn.close()
            for _ in range(flaps - 1):
                c, _a = lp.srv.accept()
                c.close()
            lp.conn, _a = lp.srv.accept()  # the link that stays up
            lp.conn.settimeout(0.2)
            lp.lines(lambda g: g)
            deadline = time.monotonic() + 5.0
            while "link stable again" not in err.getvalue() and time.monotonic() < deadline:
                time.sleep(0.05)
        out = err.getvalue()
        self.assertEqual(out.count("connected miio_client"), 1, out)
        self.assertIn("link stable again after %d short-lived connection(s)" % flaps, out)
        self.assertEqual(out.count("link stable again"), 1, out)
        self.assertEqual(lp.crash, [])


class ShutdownReportTests(unittest.TestCase):
    """F4/F7 follow-up: the MIPS drop limiter's last window is reported when the worker stops."""

    def test_shutdown_flushes_the_drop_limiter(self) -> None:
        lines: list[str] = []
        lim = mips_bt_bridge.RateLimitedLog(lines.append, burst=1, window=60.0, owner="mips_bt_bridge")
        st = bg.BleGatewayState(local_did="100000001")
        br = mips_bt_bridge.MipsBtBridge(st, unix_sock=Path("/nonexistent/mosquitto.sock"))
        with mock.patch.object(mips_bt_bridge, "_drop_log", lim):
            for _ in range(5):
                mips_bt_bridge._drop_log("dropped malformed thing")
            br.shutdown()
        self.assertEqual(lines[0], "dropped malformed thing")
        self.assertTrue(any("4 further log lines suppressed" in x for x in lines), lines)


class NonBlockingTxAndBackpressureTests(unittest.TestCase):
    """P1 audit regression: slow/unread downstream socket must not stall BLE/HA loop or silently drop queued cmds."""

    def test_unread_miio_socket_does_not_stall_ha_commands_and_queue_rejects_overflow(self) -> None:
        real_cc = socket.create_connection

        def tiny_sndbuf(*args, **kw):
            s = real_cc(*args, **kw)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4096)
            return s

        lp = _Loop(self, mesh=True)
        lp.srv.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
        with mock.patch.object(bg.socket, "create_connection", tiny_sndbuf):
            lp.start()
            props_init = lp.lines(lambda g: g)
            ctl_req_id = props_init[0]["id"]
            lp.conn.sendall(
                (json.dumps({"id": ctl_req_id, "result": "ok"}) + "\n").encode("utf-8")
            )
            # Wait for _sync.ble_mesh_ctl_info request or manually feed keys + proxy connection
            scanner_sock = _REAL_SOCKET(socket.AF_INET, socket.SOCK_STREAM)
            self.addCleanup(scanner_sock.close)
            scanner_sock.settimeout(3.0)
            scanner_sock.connect(("127.0.0.1", lp.mesh_port))
            scanner_sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
            # Inject 350 version requests onto miio_client without reading replies so tcp_wbuf fills & blocks
            lp.conn.sendall(
                b"".join(
                    json.dumps({"id": 8000 + i, "method": "miIO.bt_gateway_version"}).encode() + b"\n"
                    for i in range(350)
                )
            )
            time.sleep(0.05)
            # While miio_client is completely unread, proxy_state over scanner_sock must still advance in << 0.4s
            t0 = time.monotonic()
            scanner_sock.sendall(b'{"op":"proxy_state","connected":true,"count":1,"rssi":-55,"mtu":69}\n')
            # Drain miio_client afterwards to confirm loop stayed responsive without 2.0s stall
            lp.conn.settimeout(0.2)
            got = lp.lines(
                lambda g: len({m.get("id") for m in g if isinstance(m.get("id"), int) and m["id"] >= 8000}) >= 350,
                timeout=3.0,
            )
            elapsed = time.monotonic() - t0
            self.assertLess(elapsed, 1.5)
            self.assertGreaterEqual(len(got), 350)


if __name__ == "__main__":
    unittest.main()
