#!/usr/bin/env python3
"""Unit tests for offline store group-commit/locking, geek passcode CIDs, and Xiaomi Cloud v0.9.4/v0.9.6 upgrades."""
from __future__ import annotations

import base64
import errno
import http.client
import io
import json
import os
import struct
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.parse
import urllib.request
import zlib
from pathlib import Path
from unittest import mock

LIB_DIR = Path(__file__).resolve().parent
if str(LIB_DIR) not in sys.path:
    sys.path.insert(0, str(LIB_DIR))

from offline import geek_passcode, store, xiaomi_cloud  # noqa: E402


def _make_png(rows: list[str]) -> bytes:
    height = len(rows)
    width = len(rows[0]) if rows else 0
    raw = bytearray()
    for r in rows:
        raw.append(0)
        for ch in r:
            raw.append(0 if ch == "1" else 255)

    def chunk(ctype: bytes, payload: bytes) -> bytes:
        crc = zlib.crc32(ctype + payload) & 0xFFFFFFFF
        return struct.pack(">I", len(payload)) + ctype + payload + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 0, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(bytes(raw))) + chunk(b"IEND", b"")


class OfflineStoreRegressionTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="xh_off_store_")
        self.addCleanup(self._tmp.cleanup)
        self._data_dir = Path(self._tmp.name)
        (self._data_dir / "local").mkdir(parents=True, exist_ok=True)
        self._env = mock.patch.dict(os.environ, {"XH_DATA_DIR": str(self._data_dir), "XH_OFFLINE": ""})
        self._env.start()
        self.addCleanup(self._env.stop)

    def test_flock_bundle_propagates_open_oserror_without_yielding(self) -> None:
        bpath = self._data_dir / "local" / "offline-keys.json"
        entered = False
        with mock.patch.object(store.os, "open", side_effect=OSError(errno.EMFILE, "too many open files")):
            with self.assertRaises(OSError):
                with store._flock_bundle(bpath):
                    entered = True
        self.assertFalse(entered)

    def test_persist_learned_batch_empty_and_leader_error_no_deadlock(self) -> None:
        self.assertFalse(store.persist_learned_batch())

        bpath = store.bundle_path()
        leader_entered = threading.Event()
        follower_queued = threading.Event()
        key = str(bpath)

        def _slow_failing_ref(path=None):
            leader_entered.set()
            follower_queued.wait(timeout=2.0)
            raise OSError(errno.EIO, "disk failure")

        results: list[object] = []

        def _worker(idx: int) -> None:
            try:
                res = store.persist_learned_batch(
                    ble_devs=[{"mac": f"AA:BB:CC:00:00:0{idx}", "pdid": 152, "beaconkey": "11" * 16}]
                )
                results.append(res)
            except BaseException as exc:
                results.append(exc)

        with mock.patch.object(store, "_load_offline_bundle_ref", side_effect=_slow_failing_ref):
            t1 = threading.Thread(target=_worker, args=(1,), daemon=True)
            t2 = threading.Thread(target=_worker, args=(2,), daemon=True)
            t1.start()
            self.assertTrue(leader_entered.wait(timeout=2.0))
            t2.start()
            deadline = time.monotonic() + 2.0
            while time.monotonic() < deadline:
                with store._BATCH_COND:
                    if store._PENDING_DELTAS.get(key):
                        break
                time.sleep(0.005)
            follower_queued.set()
            t1.join(timeout=3.0)
            t2.join(timeout=3.0)
        self.assertFalse(t1.is_alive())
        self.assertFalse(t2.is_alive())
        self.assertEqual(len(results), 2)
        self.assertTrue(all(isinstance(r, OSError) for r in results))

        # Subsequent batch after failure still works cleanly
        self.assertTrue(
            store.persist_learned_batch(
                ble_devs=[{"mac": "AA:BB:CC:00:00:09", "pdid": 152, "beaconkey": "22" * 16}]
            )
        )
        b = store.load_offline_bundle()
        self.assertEqual(b["ble_devices"][0]["mac"], "AA:BB:CC:00:00:09")

    def test_loaded_bundle_and_merged_state_return_deep_copies(self) -> None:
        store.import_key_payload(
            {
                "mesh_ctl": {"primary_netkey": {"key": "aa" * 16}, "ctl_appkey": {"key": "bb" * 16}},
                "devices": [
                    {"did": "blt.3.copy", "mac": "AA:BB:CC:11:22:33", "pdid": 152, "name": "Temp", "beaconkey": "cc" * 16},
                    {"did": "20001", "mac": "DD:EE:FF:00:11:22", "pdid": 6657, "pri_address": 16, "ele_num": 1, "name": "Switch"},
                ],
                "mesh_rules": [{"pdid": 6657, "total": 1, "key": ["2_1"], "value": [{"key": "2_1", "siid": 2, "piid": 1}]}],
            },
            merge=False,
        )
        b1 = store.load_offline_bundle()
        b1["ble_devices"][0]["name"] = "POISONED"
        b1["ble_devices"].clear()
        b1["mesh_ctl"]["uni_address"] = 9999
        b1["catalog"]["blt.3.copy"]["name"] = "POISONED_CAT"

        b2 = store.load_offline_bundle()
        self.assertEqual(b2["ble_devices"][0]["name"], "Temp")
        self.assertEqual(b2["mesh_ctl"]["uni_address"], 1)
        self.assertEqual(b2["catalog"]["blt.3.copy"]["name"], "Temp")

        m1 = store.load_merged_offline_state()
        m1["mesh_rules"][0]["pdid"] = 999
        m1["mesh_devices"].clear()
        m2 = store.load_merged_offline_state()
        self.assertEqual(m2["mesh_rules"][0]["pdid"], 6657)
        self.assertEqual(len(m2["mesh_devices"]), 1)

        cat = store.load_offline_catalog()
        cat["blt.3.copy"]["name"] = "POISONED"
        self.assertEqual(store.load_offline_catalog()["blt.3.copy"]["name"], "Temp")


class GeekPasscodeTests(unittest.TestCase):
    def test_request_geek_passcode_uses_unique_client_id_per_call(self) -> None:
        cids: list[str] = []

        class _FakeSock:
            def __init__(self, *_args, **_kwargs):
                self._buf = bytearray()

            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return False

            def settimeout(self, _t):
                return None

            def close(self):
                return None

            def connect(self, _addr):
                return None

            def sendall(self, data: bytes):
                # Extract CONNECT client_id (packet type 1)
                if data and (data[0] & 0xF0) == 0x10:
                    from wire import mqtt as mqtt_wire

                    rem, hlen = mqtt_wire.decode_remaining_length(data, 1)
                    body = data[hlen : hlen + rem]
                    plen = int.from_bytes(body[:2], "big")
                    idx = 2 + plen + 4
                    cid_len = int.from_bytes(body[idx : idx + 2], "big")
                    cids.append(body[idx + 2 : idx + 2 + cid_len].decode("utf-8"))
                return None

            def recv(self, _n: int):
                return b""

        with mock.patch.object(geek_passcode, "_connect_broker", side_effect=lambda *_a, **_k: _FakeSock()):
            for _ in range(3):
                geek_passcode.request_geek_passcode(tcp_endpoint=("127.0.0.1", 18884))
        self.assertEqual(len(cids), 3)
        self.assertEqual(len(set(cids)), 3)
        for cid in cids:
            self.assertRegex(cid, rf"^xh_geek_{os.getpid()}_[0-9a-f]{{6}}$")


class XiaomiCloudUpgradeTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="xh_cloud_test_")
        self.addCleanup(self._tmp.cleanup)
        self._bpath = Path(self._tmp.name) / "offline-keys.json"
        self._env = mock.patch.dict(os.environ, {"XH_OFFLINE": ""})
        self._env.start()
        self.addCleanup(self._env.stop)

    def test_cloud_opener_uses_proxy_handler_and_4mib_cap(self) -> None:
        with mock.patch.dict(os.environ, {"HTTPS_PROXY": "http://127.0.0.1:9999", "https_proxy": "http://127.0.0.1:9999"}):
            op = xiaomi_cloud._CloudOpener()
        self.assertFalse(any(isinstance(h, urllib.request.ProxyHandler) for h in op._opener.handlers))

        class _TooLargeResp(io.BytesIO):
            status = 200
            headers = {}

            def __enter__(self):
                return self

            def __exit__(self, *_a):
                return False

        big = _TooLargeResp(b"x" * (4 * 1024 * 1024 + 10))
        with mock.patch.object(op._opener, "open", return_value=big):
            with self.assertRaisesRegex(ValueError, "4 MiB"):
                op.fetch("https://api.io.mi.com/app/home/device_list")

    def test_decode_png_uses_flush_and_handles_valid_qr(self) -> None:
        png = _make_png(["10", "01"])
        self.assertEqual(xiaomi_cloud.decode_png_to_qr_rows(png), ["10", "01"])

    def test_sync_reconciles_secondary_keys_k3_shared_warnings_and_placeholder_beaconkey(self) -> None:
        nk_primary = "01" * 16
        ak_primary = "02" * 16
        nk_sec = "0a" * 16
        ak_sec = "0b" * 16
        real_bkey = "deadbeef" * 4

        responses = {
            "/v2/homeroom/gethome": {
                "result": {
                    "homelist": [
                        {"id": 100, "uid": 1001, "name": "OwnHome", "roomlist": [{"name": "客厅", "dids": ["mesh.own1", "blt.lock1"]}]},
                        {"id": 200, "uid": 9999, "name": "ShareHome", "roomlist": []},
                    ]
                }
            },
            "/v2/home/home_device_list": lambda p: (
                {
                    "result": {
                        "list": [
                            {
                                "did": "mesh.own1",
                                "mac": "AA:11:22:33:44:55",
                                "pdid": 6657,
                                "pid": 16,
                                "model": "xiaomi.switch.mesh",
                                "name": "OwnSwitch",
                                "uid": "1001",
                            },
                            {
                                "did": "blt.lock1",
                                "mac": "BB:11:22:33:44:55",
                                "pdid": 2700,
                                "pid": 6,
                                "model": "xiaomi.lock.pro",
                                "name": "DoorLock",
                                "beaconkey": "ff" * 16,
                            },
                            {
                                "did": "blt.retry1",
                                "mac": "CC:11:22:33:44:55",
                                "pdid": 4567,
                                "pid": 6,
                                "model": "miaomiaoce.sensor_ht.t2",
                                "name": "SensorRetry",
                            },
                        ]
                    }
                }
                if p.get("home_id") == 100
                else {
                    "result": {
                        "list": [
                            {
                                "did": "mesh.share1",
                                "mac": "DD:11:22:33:44:55",
                                "pdid": 6658,
                                "pid": 16,
                                "model": "xiaomi.light.mesh",
                                "name": "SharedLight",
                                "uid": "9999",
                            }
                        ]
                    }
                }
            ),
            "/home/device_list": {"result": {"list": []}},
            "/v2/blemesh/ctl_info": {
                "result": {
                    "primary_netkey": {"id": "0", "key": nk_primary},
                    "ctl_appkey": {"id": "0", "key": ak_primary},
                    "iv_index": "00000001",
                    "uni_address": 1,
                }
            },
            "/v2/device/blt_get_beaconkey": lambda p: (
                {"result": {"beaconkey": "00" * 16}}
                if p["did"] == "blt.lock1"
                else (
                    {"result": {"beaconkey": real_bkey}}
                    if (p["did"] == "blt.retry1" and p["pdid"] == 4567)
                    else {"result": {"beaconkey": ""}}
                )
            ),
            "/v2/blemesh/query_dev": lambda p: (
                {
                    "result": {
                        "pri_address": 16,
                        "ele_num": 1,
                        "appkey_id_list": [{"net_id": "2", "app_id": "3"}],
                    }
                }
                if p["did"] == "mesh.own1"
                else {"result": {"pri_address": 32, "ele_num": 1, "appkey_id_list": [{"net_id": "0", "app_id": "0"}]}}
            ),
            "/v2/blemesh/query_model": {"result": {"elements": [{}]}},
            "/v2/blemesh/format_rules": {"result": {"total": 0, "key": [], "value": []}},
            "/v2/blemesh/ctl_netkey_get": {"result": {"netkey_list": [{"id": "2", "key": nk_sec}]}},
            "/v2/blemesh/ctl_appkey_get": {"result": {"appkey_list": [{"id": "3", "bind_id": "2", "key": ak_sec}]}},
        }

        def _fake_post(_cli, *, region, uri, payload_obj, **_kw):
            handler = responses[uri]
            return handler(payload_obj) if callable(handler) else handler

        with mock.patch.object(xiaomi_cloud, "_rc4_signed_post", side_effect=_fake_post):
            res = xiaomi_cloud.sync_account_keys(
                "1001",
                "AAAA",
                "tok",
                "cn",
                bundle_path=self._bpath,
            )

        self.assertEqual(res["code"], 0)
        self.assertEqual(res["network_id"], xiaomi_cloud._mesh_k3(bytes.fromhex(nk_sec)).hex())
        self.assertEqual(res["own_mesh_devices"], 1)
        self.assertEqual(res["shared_mesh_devices"], 1)
        self.assertIn("DoorLock (xiaomi.lock.pro)", res["placeholder_beaconkey_devices"])
        self.assertIn("共享家庭", res["warning"])
        self.assertIn("占位符 BeaconKey", res["warning"])

        bundle = store.load_offline_bundle(self._bpath)
        self.assertEqual(bundle["mesh_ctl"]["primary_netkey"]["key"], nk_sec)
        self.assertEqual(bundle["mesh_ctl"]["ctl_appkey"]["key"], ak_sec)
        by_did = {d["did"]: d for d in bundle["ble_devices"]}
        self.assertEqual(by_did["blt.retry1"]["beaconkey"], real_bkey)
        self.assertNotIn("blt.lock1", by_did)
        self.assertEqual(bundle["catalog"]["blt.lock1"]["name"], "DoorLock")

    def test_poll_qr_in_flight_guard_and_secret_cleanup(self) -> None:
        png = _make_png(["10", "01"])

        class _FakeOpener:
            def __init__(self):
                self.cleared = 0
                self._jar_cleared = 0

                class _Jar:
                    def clear(jar_self):
                        self._jar_cleared += 1

                self._jar = _Jar()

            def clear(self):
                self.cleared += 1

            def fetch(self, url: str, **_kw):
                if "loginUrl" in url:
                    return 200, {}, json.dumps({"qr": "https://account.xiaomi.com/qr.png", "lp": "https://lp.account.xiaomi.com/lp"}).encode(), {}
                if "qr.png" in url:
                    return 200, {}, png, {}
                if "lp.account.xiaomi.com" in url:
                    return 200, {}, json.dumps({"code": 70016, "desc": "expired"}).encode(), {}
                raise AssertionError(url)

        op = _FakeOpener()
        started = xiaomi_cloud.start_qr_login("cn", opener=op)
        sid = started["session_id"]

        # Simulate concurrent poll while already in_flight
        with xiaomi_cloud._SESSION_LOCK:
            xiaomi_cloud._QR_SESSIONS[sid]["in_flight"] = True
            xiaomi_cloud._QR_SESSIONS[sid]["qr_data_uri"] = "data:image/png;base64,abc"
        res_busy = xiaomi_cloud.poll_qr_and_sync(sid, opener=op, bundle_path=self._bpath)
        self.assertEqual(res_busy, {"code": 0, "status": "waiting"})

        with xiaomi_cloud._SESSION_LOCK:
            xiaomi_cloud._QR_SESSIONS[sid]["in_flight"] = False
            sess_ref = xiaomi_cloud._QR_SESSIONS[sid]
        res_exp = xiaomi_cloud.poll_qr_and_sync(sid, opener=op, bundle_path=self._bpath)
        self.assertEqual(res_exp["status"], "expired")
        self.assertEqual(sess_ref["qr_data_uri"], "")
        self.assertGreaterEqual(op.cleared, 1)
        self.assertGreaterEqual(op._jar_cleared, 1)

    def test_sts_multihop_expired_cookie_cuserid_skipurl_and_pid21_mesh(self) -> None:
        png = _make_png(["10", "01"])
        ssecurity = base64.b64encode(b"0123456789abcdef").decode("ascii")
        rc4_cookies: list[str] = []

        class _MultiHeaders:
            def __init__(self, pairs: list[tuple[str, str]]) -> None:
                self._pairs = list(pairs)

            def get_all(self, key: str) -> list[str]:
                k_low = key.lower()
                return [v for k, v in self._pairs if k.lower() == k_low]

            def get(self, key: str, default=None):
                vals = self.get_all(key)
                return vals[-1] if vals else default

        class _StsOpener:
            def _enc(self, form_bytes: bytes, obj: dict) -> bytes:
                qs = urllib.parse.parse_qs(form_bytes.decode("utf-8"))
                sn = xiaomi_cloud._signed_nonce(ssecurity, qs["_nonce"][0])
                ct = xiaomi_cloud._rc4_stream(sn).crypt(json.dumps(obj, ensure_ascii=False).encode("utf-8"))
                return base64.b64encode(ct)

            def clear(self) -> None:
                return None

            def fetch_raw_hop(self, url: str, **_kw):
                if "sts?ticket=1" in url and "d=2" not in url:
                    hdrs = _MultiHeaders(
                        [
                            ("Location", "https://sts.api.io.mi.com/sts?d=2"),
                            ("Set-Cookie", "serviceToken=EXPIRED; Domain=account.xiaomi.com; Path=/"),
                            ("Set-Cookie", "yetAnotherServiceToken=acc_tok_1111; Domain=account.xiaomi.com; Path=/"),
                        ]
                    )
                    return 302, hdrs, b""
                if "sts.api.io.mi.com/sts?d=2" in url:
                    hdrs = _MultiHeaders(
                        [
                            ("Set-Cookie", "yetAnotherServiceToken=api_yast_9999; Domain=.api.io.mi.com; Path=/"),
                            ("Set-Cookie", "serviceToken=api_st_real_8888; Domain=.api.io.mi.com; Path=/"),
                            ("Set-Cookie", "cUserId=c_uid_cookie_42; Domain=.api.io.mi.com; Path=/"),
                        ]
                    )
                    return 200, hdrs, b"ok"
                raise AssertionError(f"unexpected hop: {url}")

            def fetch(self, url: str, *, data=None, headers=None, **_kw):
                if "loginUrl" in url:
                    return 200, {}, json.dumps({"qr": "https://account.xiaomi.com/qr.png", "lp": "https://c3.lp.account.xiaomi.com/lp/1"}).encode(), {}
                if "qr.png" in url:
                    return 200, {}, png, {}
                if "c3.lp.account.xiaomi.com" in url:
                    return (
                        200,
                        {},
                        b"&&&START&&&"
                        + json.dumps(
                            {
                                "code": 0,
                                "ssecurity": ssecurity,
                                "location": "https://account.xiaomi.com/sts?ticket=1",
                            }
                        ).encode("utf-8"),
                        {},
                    )
                if headers and "Cookie" in headers:
                    rc4_cookies.append(str(headers["Cookie"]))
                if "/home/device_list" in url:
                    return (
                        200,
                        {},
                        self._enc(
                            data,
                            {
                                "code": 0,
                                "result": {
                                    "list": [
                                        {
                                            "did": "mesh.pid21",
                                            "mac": "AA:BB:CC:DD:EE:21",
                                            "pid": 21,
                                            "pdid": 999,
                                            "name": "MeshSwitch21",
                                            "model": "xiaomi.switch.test",
                                        }
                                    ]
                                },
                            },
                        ),
                        {},
                    )
                if "/v2/blemesh/query_dev" in url:
                    return (
                        200,
                        {},
                        self._enc(data, {"result": {"pri_address": 256, "ele_num": 1, "pdid": 999}}),
                        {},
                    )
                if "/v2/blemesh/ctl_info" in url:
                    return (
                        200,
                        {},
                        self._enc(
                            data,
                            {
                                "result": {
                                    "primary_netkey": {"id": "0", "key": "aa" * 16},
                                    "ctl_appkey": {"id": "0", "key": "bb" * 16, "bind_id": "0"},
                                    "iv_index": "00000001",
                                }
                            },
                        ),
                        {},
                    )
                return 200, {}, self._enc(data, {"result": {}}), {}

        op = _StsOpener()
        started = xiaomi_cloud.start_qr_login("cn", opener=op)
        res = xiaomi_cloud.poll_qr_and_sync(started["session_id"], opener=op, bundle_path=self._bpath)
        self.assertEqual(res["status"], "synced", res)
        self.assertEqual(res["mesh_dev_count"], 1)
        self.assertTrue(rc4_cookies)
        for ck in rc4_cookies:
            self.assertIn("serviceToken=api_st_real_8888", ck)
            self.assertIn("cUserId=c_uid_cookie_42", ck)
            self.assertNotIn("userId=", ck)

        # Verify skipUrl fallback & disallowed redirect guard via _exchange_sts_tokens
        class _SkipOpener:
            def fetch_raw_hop(self, url: str, **_kw):
                if "skip=go" in url:
                    return 200, {"Set-Cookie": "serviceToken=skip_tok_7777; Domain=.api.io.mi.com"}, b"ok"
                return 200, {"Set-Cookie": "serviceToken=EXPIRED; Domain=account.xiaomi.com"}, b"next"

        tok, _, _ = xiaomi_cloud._exchange_sts_tokens(
            _SkipOpener(),
            "https://account.xiaomi.com/sts?skipUrl=https%3A%2F%2Fsts.api.io.mi.com%2Fsts%3Fskip%3Dgo",
            region="cn",
            headers={},
        )
        self.assertEqual(tok, "skip_tok_7777")

        class _EvilOpener:
            def fetch_raw_hop(self, url: str, **_kw):
                return 302, {"Location": "https://evil.example/sts"}, b""

        with self.assertRaisesRegex(ValueError, "blocked untrusted cloud host"):
            xiaomi_cloud._exchange_sts_tokens(
                _EvilOpener(),
                "https://account.xiaomi.com/sts",
                region="cn",
                headers={},
            )

    def test_lp_transient_retry_terminal_codes_and_2fa_url(self) -> None:
        png = _make_png(["10", "01"])

        class _SeqOpener:
            def __init__(self, lp_actions):
                self.lp_actions = list(lp_actions)

            def clear(self) -> None:
                return None

            def fetch(self, url: str, **_kw):
                if "loginUrl" in url:
                    return 200, {}, json.dumps({"qr": "https://account.xiaomi.com/qr.png", "lp": "https://c3.lp.account.xiaomi.com/lp/1"}).encode(), {}
                if "qr.png" in url:
                    return 200, {}, png, {}
                if "c3.lp.account.xiaomi.com" in url:
                    act = self.lp_actions.pop(0)
                    if isinstance(act, BaseException):
                        raise act
                    return 200, {}, act, {}
                raise AssertionError(url)

        op = _SeqOpener(
            [
                urllib.error.HTTPError("https://c3.lp.account.xiaomi.com/lp/1", 503, "unavailable", {}, None),
                http.client.RemoteDisconnected("reset"),
                b'&&&START&&&{"code":0,"notificationUrl":"/fe/am/verify?id=1"}',
            ]
        )
        sid = xiaomi_cloud.start_qr_login("cn", opener=op)["session_id"]
        self.assertEqual(xiaomi_cloud.poll_qr_and_sync(sid, opener=op, bundle_path=self._bpath), {"code": 0, "status": "waiting"})
        self.assertEqual(xiaomi_cloud.poll_qr_and_sync(sid, opener=op, bundle_path=self._bpath), {"code": 0, "status": "waiting"})
        r_2fa = xiaomi_cloud.poll_qr_and_sync(sid, opener=op, bundle_path=self._bpath)
        self.assertEqual(r_2fa["code"], 403)
        self.assertIn("https://account.xiaomi.com/fe/am/verify?id=1", r_2fa["error"])

        op_http410 = _SeqOpener([urllib.error.HTTPError("https://c3.lp.account.xiaomi.com/lp/1", 410, "gone", {}, None)])
        sid_410 = xiaomi_cloud.start_qr_login("cn", opener=op_http410)["session_id"]
        self.assertEqual(xiaomi_cloud.poll_qr_and_sync(sid_410, opener=op_http410, bundle_path=self._bpath)["status"], "expired")

        op_20003 = _SeqOpener([b'&&&START&&&{"code":20003,"desc":"ticket used"}'])
        sid_20003 = xiaomi_cloud.start_qr_login("cn", opener=op_20003)["session_id"]
        self.assertEqual(xiaomi_cloud.poll_qr_and_sync(sid_20003, opener=op_20003, bundle_path=self._bpath)["status"], "expired")

        op_bad = _SeqOpener([b'&&&START&&&{"code":87005,"desc":"rejected"}'])
        sid_bad = xiaomi_cloud.start_qr_login("cn", opener=op_bad)["session_id"]
        r_bad = xiaomi_cloud.poll_qr_and_sync(sid_bad, opener=op_bad, bundle_path=self._bpath)
        self.assertEqual(r_bad["code"], 400)
        self.assertEqual(r_bad["status"], "error")


if __name__ == "__main__":
    unittest.main()
