"""Unit tests for lan/apple_hostd.py."""
from __future__ import annotations

import errno
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
for p in (ROOT / "lib", ROOT / "lan", ROOT / "ot", ROOT):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import apple_hostd as hd  # noqa: E402


class AppleHostdTests(unittest.TestCase):
    def test_help_and_bad_args(self):
        self.assertEqual(hd.main(["--help"]), 0)
        self.assertEqual(hd.main(["bogus"]), 2)

    def test_offline_env_refuses(self):
        with mock.patch.dict(os.environ, {"XH_OFFLINE": "1"}, clear=False):
            self.assertEqual(hd.main([]), 0)

    def test_parse_profile_blob_live_samples(self):
        # Sample primary hub (192.168.1.51): role 0x14, did 200000003, priority 209.0.0
        parsed = hd.parse_profile_blob("FAAAAAAL68IDAQIDBAUGBwjRAAAQAAI=")
        self.assertIsNotNone(parsed)
        role_byte, did, mid, prio = parsed
        self.assertEqual(role_byte, 0x14)
        self.assertEqual(did, 200000003)
        self.assertEqual(mid.hex(), "0102030405060708")
        self.assertEqual(prio, (209, 0, 0))

        # Spare RD08 backup (192.168.1.206): role 0x04, did 200000002, priority 160.0.0
        parsed2 = hd.parse_profile_blob("BAAAAAAL68ICAQIDBAUGBwigAAAQAAI=")
        self.assertIsNotNone(parsed2)
        self.assertEqual(parsed2[0], 0x04)
        self.assertEqual(parsed2[1], 200000002)
        self.assertEqual(parsed2[3], (160, 0, 0))

        self.assertIsNone(hd.parse_profile_blob("not-valid-base64!!!"))
        self.assertIsNone(hd.parse_profile_blob("AAAA"))

    def test_select_primary_auto_negotiation_ranking(self):
        mid_home = bytes.fromhex("0102030405060708")
        mid_other = bytes.fromhex("0011223344556677")

        p_self = hd.PeerHub("xiaomi-gateway-hub1-0002", "MiWiFi-RD08-0206.local.", "192.168.1.206", 18883, 0x14, 200000002, mid_home, (255, 0, 0))
        p_foreign = hd.PeerHub("xiaomi-gateway-hub1-9999", "Other.local.", "192.168.1.99", 18883, 0x14, 999999999, mid_other, (250, 0, 0))
        p_cap_bak = hd.PeerHub("xiaomi-gateway-hub1-0001", "XiaoQiang.local.", "192.168.1.202", 18883, 0x04, 100000001, mid_home, (192, 0, 0))
        p_cap_pri = hd.PeerHub("xiaomi-gateway-hub1-0001", "XiaoQiang.local.", "192.168.1.202", 18883, 0x14, 100000001, mid_home, (192, 0, 0))
        p_rp02_pri = hd.PeerHub("xiaomi-gateway-hub1-0003", "XiaoQiang.local.", "192.168.1.51", 18883, 0x14, 200000003, mid_home, (209, 0, 0))

        # 1. RP02 (same family, 0x14, 209.0.0) beats CAP (192.0.0), foreign (250.0.0), and self
        peers = {
            p_self.instance: p_self,
            p_foreign.instance: p_foreign,
            p_cap_pri.instance: p_cap_pri,
            p_rp02_pri.instance: p_rp02_pri,
        }
        winner = hd.select_primary(peers, mid_home, "xiaomi-gateway-hub1-0002", "192.168.1.206")
        self.assertEqual(winner, p_rp02_pri)

        # 2. If RP02 leaves (reboot/OTA), auto-fails over to CAP 202
        del peers[p_rp02_pri.instance]
        winner2 = hd.select_primary(peers, mid_home, "xiaomi-gateway-hub1-0002", "192.168.1.206")
        self.assertEqual(winner2, p_cap_pri)

        # 3. A backup (0x04) or another family's primary is never the
        #    negotiated primary: the vendor follows only same-family 0x14.
        peers[p_cap_bak.instance] = p_cap_bak
        winner3 = hd.select_primary(peers, mid_home, "xiaomi-gateway-hub1-0002", "192.168.1.206")
        self.assertIsNone(winner3)

    def test_pick_peer_ip_prefers_reachable_primary_and_disambiguates_xiaoqiang(self):
        # Dead RP02 (.51) + live CAP (.202) sharing XiaoQiang.local.: primary probe picks only reachable IP
        live_only = lambda ip, port: ip == "192.168.1.202" and port == 18883
        self.assertEqual(
            hd._pick_peer_ip(
                ["192.168.1.51", "192.168.1.202"],
                18883,
                role_byte=0x14,
                did=100000001,
                prod_did=100000001,
                prod_host="192.168.1.202",
                probe_fn=live_only,
            ),
            "192.168.1.202",
        )
        # A primary whose only IP does not answer this process is kept: mDNS
        # presence decides whether it left (reconfirm -> Rmv), not one connect.
        probed: list = []
        self.assertEqual(
            hd._pick_peer_ip(
                ["192.168.1.51"],
                18883,
                role_byte=0x14,
                did=200000003,
                probe_fn=lambda ip, port: probed.append(ip) or False,
            ),
            "192.168.1.51",
        )
        self.assertEqual(probed, [], "one address: nothing to choose, no probe")
        # Several addresses, none reachable from here: chosen like a backup's
        self.assertEqual(
            hd._pick_peer_ip(
                ["192.168.1.51", "192.168.1.202"],
                18883,
                role_byte=0x14,
                did=100000001,
                prod_did=100000001,
                prod_host="192.168.1.202",
                probe_fn=lambda _ip, _p: False,
            ),
            "192.168.1.202",
        )
        # Backup hub (role 0x04) does not open :18883 -> still accepted and prefers unclaimed IP
        self.assertEqual(
            hd._pick_peer_ip(
                ["192.168.1.51", "192.168.1.202"],
                18883,
                role_byte=0x04,
                did=100000001,
                claimed_ips={"192.168.1.51"},
                probe_fn=lambda _ip, _p: False,
            ),
            "192.168.1.202",
        )

    def test_beacon_encode_and_bridge_election_relay(self):
        import json
        import socket
        import tempfile
        import threading

        pkt = hd.encode_ot_beacon("FAAAAAAL68IDAQIDBAUGBwjRAAAQAAI=", 18883)
        self.assertIsNotNone(pkt)
        assert pkt is not None
        self.assertEqual(len(pkt), 32)
        self.assertEqual(pkt[:5], hd.BEACON_MAGIC)
        self.assertEqual(pkt[-4:], b"\x11\x02\x49\xc3")
        self.assertIsNone(hd.encode_ot_beacon("invalid", 18883))

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            local_dir = root / "data" / "local"
            local_dir.mkdir(parents=True)
            (local_dir / "gw_role").write_text("unbind\n", encoding="utf-8")
            (local_dir / "live-peers.json").write_text(
                json.dumps(
                    {
                        "peers": [
                            {
                                "did": 200000003,
                                "instance": "xiaomi-gateway-hub1-0003",
                                "ip": "192.168.1.51",
                                "port": 18883,
                                "priority": "209.0.0",
                                "profile": "FAAAAAAL68IDAQIDBAUGBwjRAAAQAAI=",
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )

            vm_rx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            vm_rx.bind(("127.0.0.1", 0))
            vm_rx.settimeout(3.0)
            vm_port = vm_rx.getsockname()[1]

            stop = threading.Event()
            bb = hd.BeaconBridge(root, "127.0.0.1", lan_port=0, vm_port=vm_port, lan_bind="127.0.0.1")
            th = threading.Thread(target=bb.serve, args=(stop,), daemon=True)
            th.start()
            try:
                got, _ = vm_rx.recvfrom(128)
                self.assertEqual(got, pkt)
            finally:
                stop.set()
                bb.close()
                th.join(timeout=2.0)
                vm_rx.close()

            # Regression: secondary gw_role must idle cleanly without AttributeError on _peers
            (local_dir / "gw_role").write_text("secondary\n", encoding="utf-8")
            stop2 = threading.Event()
            bb2 = hd.BeaconBridge(root, "127.0.0.1", lan_port=0, vm_port=0, lan_bind="127.0.0.1")
            errs: list[BaseException] = []

            def _run_sec() -> None:
                try:
                    bb2.serve(stop2)
                except BaseException as exc:  # noqa: BLE001
                    errs.append(exc)

            th2 = threading.Thread(target=_run_sec, daemon=True)
            th2.start()
            hd.time.sleep(0.08)
            stop2.set()
            bb2.close()
            th2.join(timeout=2.0)
            self.assertEqual(errs, [])

    def test_failover_grace_holds_brief_handover_and_flushes_after_expiry(self):
        grace = hd._FailoverGrace(grace_s=12.0)
        # Cold boot with no previous winner flushes empty immediately
        self.assertTrue(grace.should_flush_empty(100.0, had_winner=False))
        # After having a live winner, transient emptiness is held for grace_s
        self.assertFalse(grace.should_flush_empty(200.0, had_winner=True))
        self.assertEqual(grace.empty_since, 200.0)
        self.assertFalse(grace.should_flush_empty(211.9, had_winner=True))
        # Once grace_s elapses, flush proceeds and clears timer
        self.assertTrue(grace.should_flush_empty(212.0, had_winner=True))
        self.assertIsNone(grace.empty_since)
        # Reset cancels pending grace window when a peer returns
        self.assertFalse(grace.should_flush_empty(300.0, had_winner=True))
        grace.reset()
        self.assertIsNone(grace.empty_since)

    def test_write_negotiated_only_writes_production_seen_for_prod_host(self):
        import tempfile

        mid_home = bytes.fromhex("0102030405060708")
        other = hd.PeerHub("xiaomi-gateway-hub1-0003", "XiaoQiang.local.", "192.168.1.51", 18883, 0x14, 200000003, mid_home, (209, 0, 0))
        prod = hd.PeerHub("xiaomi-gateway-hub1-0001", "XiaoQiang.local.", "192.168.1.202", 18883, 0x14, 100000001, mid_home, (192, 0, 0))
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "data" / "local").mkdir(parents=True)
            with mock.patch.object(hd.mdns_advertise, "_write_production_seen") as mock_seen:
                hd._write_negotiated(root, other, "192.168.1.202")
                mock_seen.assert_not_called()
                hd._write_negotiated(root, prod, "192.168.1.202")
                mock_seen.assert_called_once_with("192.168.1.202")

    def test_beacon_bridge_primary_takeover_requires_explicit_primary_role(self):
        import json
        import socket
        import tempfile

        self.assertFalse(hd.BeaconBridge._is_primary_takeover(""))
        self.assertFalse(hd.BeaconBridge._is_primary_takeover("secondary"))
        self.assertFalse(hd.BeaconBridge._is_primary_takeover("unbind"))
        self.assertTrue(hd.BeaconBridge._is_primary_takeover("primary"))

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "data" / "local").mkdir(parents=True, exist_ok=True)
            (root / "data" / "local" / "gw_role").write_text("")
            (root / "data" / "local" / "live-peers.json").write_text(
                json.dumps(
                    {
                        "peers": [
                            {
                                "did": 200000003,
                                "instance": "xiaomi-gateway-hub1-0003",
                                "ip": "192.168.1.51",
                                "port": 18883,
                                "priority": "209.0.0",
                                "profile": "FAAAAAAL68IDAQIDBAUGBwjRAAAQAAI=",
                            }
                        ]
                    }
                )
            )
            rx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            rx.bind(("127.0.0.1", 0))
            rx.settimeout(0.1)
            bb = hd.BeaconBridge(
                root,
                "127.0.0.1",
                lan_port=0,
                vm_port=rx.getsockname()[1],
                lan_bind="127.0.0.1",
            )
            try:
                bb._sync_peer_beacons(100.0, role="")
                with self.assertRaises((TimeoutError, BlockingIOError, OSError)):
                    rx.recvfrom(128)
            finally:
                bb.close()
                rx.close()

    def test_run_dnssd_brief_terminates_fast_on_wake(self):
        import subprocess
        import threading
        import time

        wake = hd.wake_loop.WakePipe()
        stop = threading.Event()
        try:
            proc = subprocess.Popen(
                [sys.executable, "-c", "import time; time.sleep(30)"],
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
            )
            timer = threading.Timer(0.08, lambda: (stop.set(), wake.poke()))
            timer.start()
            t0 = time.monotonic()
            try:
                with mock.patch.object(hd.subprocess, "Popen", return_value=proc):
                    out = hd._run_dnssd_brief(
                        ["-B", "_miot-central._tcp", "local."],
                        timeout=5.0,
                        stop=stop,
                        wake=wake,
                    )
            finally:
                timer.cancel()
                if proc.poll() is None:
                    proc.kill()
                    proc.wait(timeout=2)
            elapsed = time.monotonic() - t0
            self.assertEqual(out, "")
            self.assertLess(elapsed, 1.5)
            self.assertEqual(len(hd._ACTIVE_DNSSD_PROCS), 0)
        finally:
            wake.close()

    def test_main_early_bind_error_cleans_up_without_unbound_local(self):
        class _FakeUdp:
            port = 54321
            closed = False

            def serve(self, _stop):
                pass

            def close(self):
                self.closed = True

        fake_udp = _FakeUdp()
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "data" / "local").mkdir(parents=True)
            try:
                hd._STOP.clear()
                with (
                    mock.patch.dict(os.environ, {"XH_BLE_GATEWAY_OFFLINE": "1", "XH_OTA_APPLY": "0"}, clear=False),
                    mock.patch.object(hd, "_offline_env", return_value=""),
                    mock.patch.object(hd.safeio, "repo_root", return_value=root),
                    mock.patch.object(hd.apple_bridge, "resolve_bind_ip", return_value="127.0.0.1"),
                    mock.patch.object(hd.lanplane, "open_gate", side_effect=lambda name: name == "miio_udp_54321"),
                    mock.patch.object(hd.lanplane, "flag", return_value=True),
                    mock.patch.object(hd.apple_bridge, "UdpBridge", return_value=fake_udp),
                    mock.patch.object(
                        hd.apple_bridge,
                        "TcpBridge",
                        side_effect=OSError(errno.EADDRINUSE, "in use"),
                    ),
                ):
                    with self.assertRaises(OSError):
                        hd.main([])
                self.assertTrue(fake_udp.closed)
            finally:
                hd._STOP.clear()

    def test_main_degrades_gracefully_when_udp_54321_busy(self):
        class _FakeBridge:
            def __init__(self, _ip, port, _target=0):
                self.port = port

            def serve(self, stop):
                stop.wait(2.0)

            def close(self):
                pass

        logs: list[str] = []
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "data" / "local").mkdir(parents=True)
            try:
                hd._STOP.clear()
                with (
                    mock.patch.dict(os.environ, {"XH_BLE_GATEWAY_OFFLINE": "1", "XH_OTA_APPLY": "0"}, clear=False),
                    mock.patch.object(hd, "_offline_env", return_value=""),
                    mock.patch.object(hd, "log", side_effect=logs.append),
                    mock.patch.object(hd.safeio, "repo_root", return_value=root),
                    mock.patch.object(hd.apple_bridge, "resolve_bind_ip", return_value="127.0.0.1"),
                    mock.patch.object(hd.lanplane, "open_gate", side_effect=lambda name: name == "miio_udp_54321"),
                    mock.patch.object(hd.lanplane, "flag", return_value=True),
                    mock.patch.object(
                        hd.apple_bridge,
                        "UdpBridge",
                        side_effect=OSError(errno.EADDRINUSE, "Address already in use"),
                    ),
                    mock.patch.object(hd.apple_bridge, "TcpBridge", side_effect=_FakeBridge),
                    mock.patch.object(hd, "_mdns_negotiator_loop", side_effect=lambda *_a: hd._STOP.set()),
                ):
                    rc = hd.main([])
                self.assertEqual(rc, 0)
                self.assertTrue(
                    any("continuing without miio UDP forward" in msg for msg in logs),
                    logs,
                )
            finally:
                hd._STOP.clear()


if __name__ == "__main__":
    unittest.main()
