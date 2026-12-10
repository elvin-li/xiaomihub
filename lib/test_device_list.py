import ast
import builtins
import contextlib
import inspect
import io
import itertools
import json
import os
import random
import re
import shlex
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import tracemalloc
import unittest
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest.mock import patch

import device_list
import hubconf
import jsonout
from device_list import (
    MAX_TOPO_DEPTH,
    MAX_TOPO_NODES,
    as_luci_devicelist,
    build,
    coalesce_ap_pairs,
    fetch_cap_devicelist,
    fetch_topo,
    flatten_topo,
    from_cap_devicelist,
    from_inventory,
    from_miio,
    load,
    merge,
    offline_mode,
    resolve_stok,
    save,
)

class _BrokenSink:
    """A stderr whose every write fails, counting the attempts.

    `xh devices 2>&1 | head -2` leaves stderr on a pipe nobody is reading, and
    the row loop writes one line per device. See ClosedSinkTests.
    """

    def __init__(self, exc=None):
        self.exc = exc or BrokenPipeError(32, "Broken pipe")
        self.writes = 0

    def write(self, _text):
        self.writes += 1
        raise self.exc

    def flush(self):
        raise self.exc

    def fileno(self):
        raise OSError("no fd here")


CAP_IP = "192.168.1.202"
CAP_DID = "100000001"
RP03_IP = "192.168.1.30"
RP03_DID = "200000004"
RN01_IP = "192.168.1.40"
RN01_DID = "200000005"
LAMP_DID = "200000102"
MIIO_DID = "200000008"
MIIO_IP = "192.168.1.53"

# Field names copied from live CAP topo_graph (no stok).
TOPO = {
    "show": 1,
    "code": 0,
    "graph": {
        "ssid": "Wireless",
        "color": 100,
        "ip": CAP_IP,
        "locale": "客厅",
        "renumber": 2,
        "name": "Xiaomi_0001",
        "channel": "release",
        "hardware": "RD08",
        "mode": 0,
        "onlines": "13",
        "leafs": [
            {
                "ssid": "V2lyZWxlc3M=",
                "scanForCap": 1,
                "color": 101,
                "onlines": 7,
                "internet": 0,
                "ip": RP03_IP,
                "locale": "default",
                "link_type": "wired",
                "name": "rp03_minet_0004",
                "channel": "release",
                "hardware": "RP03",
                "mode": 1,
                "version": "",
                "signal": 2,
                "leafs": [],
            },
            {
                "ssid": "V2lyZWxlc3M=",
                "scanForCap": 1,
                "color": 102,
                "onlines": 3,
                "internet": 0,
                "ip": RN01_IP,
                "locale": "default",
                "link_type": "wireless",
                "name": "rn01_minet_0005",
                "channel": "release",
                "hardware": "RN01",
                "mode": 1,
                "version": "",
                "signal": 2,
                "leafs": [],
            },
        ],
    },
}

INVENTORY = {
    "devices": [
        {
            "id": LAMP_DID,
            "name": "测试灯带",
            "model": "lemesh.light.wy0c15",
            "online": True,
        }
    ]
}

ROUTER_INVENTORY = {
    "devices": [
        {
            "id": RP03_DID,
            "name": "rp03_minet_0004",
            "model": "xiaomi.router.rp03",
            "online": True,
        },
        {
            "id": RN01_DID,
            "name": "rn01_minet_0005",
            "model": "xiaomi.router.rn01",
            "online": True,
        },
        {
            "id": CAP_DID,
            "name": "客厅路由器",
            "model": "xiaomi.router.rd08",
            "online": True,
        },
        {
            "id": LAMP_DID,
            "name": "测试灯带",
            "model": "lemesh.light.wy0c15",
            "online": True,
        },
    ]
}

MIIO = [
    {
        "ip": MIIO_IP,
        "did": MIIO_DID,
        "token_present": True,
    }
]

CAP_BODY = {
    "code": 0,
    "list": [
        {
            "mac": "02:00:00:00:02:01",
            "onip": "192.168.1.80",
            "name": "phone",
            "online": 1,
        }
    ],
}


def _boom_urlopen(*_a, **_k):
    raise AssertionError("tests must not hit the live LAN")


def _boom(*_a, **_k):
    raise AssertionError("offline: this must never run")


# Both switches spelled out on every test. Without this the suite would assert
# different things depending on the caller's environment: `XH_OFFLINE=1 sh
# scripts/test.sh` would silently turn the mocked-fetch cases into no-ops.
ENV_ONLINE = {name: "" for name in device_list.OFFLINE_ENV_VARS}
ENV_OFFLINE = dict(ENV_ONLINE, XH_OFFLINE="1")
ENV_OFFLINE_SCOPED = dict(ENV_ONLINE, XH_DEVICE_LIST_OFFLINE="1")


#: The checkout's own snapshot, found the way the module finds it and not
#: through STORE_PATH, which tests below rebind. Nothing here may write it.
CHECKOUT_STORE = Path(device_list.REPO) / "data" / "local" / "device_list.json"


class StoreGuard(unittest.TestCase):
    """Base: writing the checkout's data/local/device_list.json fails the test.

    `refresh()` calls `save(payload)` with no path on every run, so a case that
    exercises it without rebinding STORE_PATH writes the real file. Two here
    did, and one in lib/test_luci_shim.py wrote it 22 times. Nothing showed it:
    data/ is gitignored, so `git status` stays clean, and the content is a
    plausible snapshot rather than an error.

    On a hub that file is the live cache — luci_shim's devicelist route and
    scripts/status.sh both read it through `load()` — so `sh scripts/test.sh`
    replaced the LAN's device list with fixture rows, or with
    `{"ok": true, "count": 0, "devices": []}`, which reads as a LAN with
    nothing on it rather than as a cache that was clobbered.

    Asserted rather than only prevented, and asserted on the bytes rather than
    on a mock, because the escape this was found through cannot be prevented
    from in here: STORE_PATH is an import-time constant, and the CLI cases run
    a child process that reads its own. This notices that too.
    """

    def setUp(self):
        super().setUp()
        self.addCleanup(self._assert_checkout_store_untouched, self._store_state())

    @staticmethod
    def _store_state():
        """Enough of the file to notice a rewrite that changed nothing.

        The inode, and not just the bytes: `save()` lands by os.replace, so a
        write always brings a new one, while the content can easily be the same
        text as last time. The first version of this guard compared bytes only
        and the CLI child walked straight past it -- every run of that case
        wrote the identical `{"ok": true, "count": 0, "devices": []}`, so the
        second run onwards looked untouched.
        """
        try:
            st = CHECKOUT_STORE.stat()
        except OSError:
            return None
        return (st.st_ino, st.st_mtime_ns, st.st_size)

    def _assert_checkout_store_untouched(self, before):
        after = self._store_state()
        if after == before:
            return
        verb = "created" if before is None else "rewrote"
        raise AssertionError(
            f"this test {verb} {CHECKOUT_STORE} -- give it a STORE_PATH inside "
            f"a temporary directory (and XIAOMIHUB_ROOT for a child process)"
        )


class EnvBase(StoreGuard):
    """Pins the offline env and makes any unmocked urlopen a loud failure.

    STORE_PATH goes to a temporary directory for every case, so a `refresh()`
    that does not rebind it lands there instead of in the checkout. Cases that
    rebind it themselves still win; StoreGuard is what catches the ones no
    rebinding can reach.
    """

    OFFLINE_ENV = ENV_ONLINE

    def setUp(self):
        super().setUp()
        env = patch.dict("os.environ", self.OFFLINE_ENV, clear=False)
        env.start()
        self.addCleanup(env.stop)
        real = urllib.request.urlopen
        urllib.request.urlopen = _boom_urlopen
        self.addCleanup(setattr, urllib.request, "urlopen", real)
        store = tempfile.TemporaryDirectory()
        self.addCleanup(store.cleanup)
        snapshot = patch.object(
            device_list, "STORE_PATH",
            Path(store.name) / "data" / "local" / "device_list.json",
        )
        snapshot.start()
        self.addCleanup(snapshot.stop)

    def _inventory_dir(self, text=None):
        td = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, td, True)
        path = td / "inventory.json"
        path.write_text(json.dumps(INVENTORY) if text is None else text, encoding="utf-8")
        return td, path


class DeviceListTests(EnvBase):
    def test_flatten_topo_cap_and_rp03_leaf(self):
        rows = flatten_topo(TOPO)
        ips = [r["ip"] for r in rows]
        self.assertIn(CAP_IP, ips)
        self.assertIn(RP03_IP, ips)
        self.assertIn(RN01_IP, ips)
        cap = next(r for r in rows if r["ip"] == CAP_IP)
        self.assertEqual(cap["name"], "Xiaomi_0001")
        self.assertEqual(cap["locale"], "客厅")
        self.assertEqual(cap["hardware"], "RD08")
        self.assertEqual(cap["onlines"], 13)
        self.assertEqual(cap["isap"], 1)
        self.assertEqual(cap["source"], "topo")
        self.assertEqual(cap["parent"], "")
        rp = next(r for r in rows if r["ip"] == RP03_IP)
        self.assertEqual(rp["link_type"], "wired")
        self.assertEqual(rp["parent"], CAP_IP)

    def test_from_cap_devicelist_handmade(self):
        rows = from_cap_devicelist(CAP_BODY)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["mac"], "02:00:00:00:02:01")
        self.assertEqual(rows[0]["ip"], "192.168.1.80")
        self.assertEqual(rows[0]["name"], "phone")
        self.assertEqual(rows[0]["online"], 1)
        self.assertEqual(rows[0]["source"], "cap")

    def test_from_cap_deeply_nested_ip_no_recursion_error(self):
        deep = "192.168.1.44"
        for _ in range(5000):
            deep = [deep]
        rows = from_cap_devicelist(
            {"code": 0, "list": [{"mac": "aa:bb:cc:dd:ee:44", "onip": deep}]}
        )
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["mac"], "aa:bb:cc:dd:ee:44")
        # Truncated rather than found is fine; blowing the stack is not.
        self.assertIn(rows[0]["ip"], ("", "192.168.1.44"))

    def test_first_ip_order_and_shapes(self):
        first_ip = device_list._first_ip
        self.assertEqual(first_ip("  10.0.0.1 "), "10.0.0.1")
        self.assertEqual(first_ip({"onip": "10.0.0.2"}), "10.0.0.2")
        self.assertEqual(first_ip({"ipv4": "10.0.0.3"}), "10.0.0.3")
        self.assertEqual(first_ip(["", {}, [" "], "10.0.0.4", "10.0.0.5"]), "10.0.0.4")
        self.assertEqual(first_ip([[{"ip": "10.0.0.6"}], "10.0.0.7"]), "10.0.0.6")
        for junk in (None, 7, True, [], {}, "", [None, {}, []]):
            self.assertEqual(first_ip(junk), "", repr(junk))

    def test_from_cap_ip_list(self):
        body = {
            "code": 0,
            "list": [
                {
                    "mac": "aa:bb:cc:dd:ee:ff",
                    "ip": [{"ip": "192.168.1.9", "online": 1, "downspeed": 0, "upspeed": 0}],
                    "name": "sta",
                    "online": 1,
                }
            ],
        }
        rows = from_cap_devicelist(body)
        self.assertEqual(rows[0]["ip"], "192.168.1.9")

    def test_merge_topo_inventory_miio(self):
        payload = build(topo=TOPO, inventory=INVENTORY, miio=MIIO)
        self.assertTrue(payload["ok"])
        self.assertGreaterEqual(payload["count"], 3)
        devices = payload["devices"]
        ips = [d.get("ip") for d in devices]
        dids = [d.get("did") for d in devices]
        self.assertIn(CAP_IP, ips)
        self.assertIn(LAMP_DID, dids)
        self.assertIn(MIIO_DID, dids)

    def test_merge_topo_and_inventory_router_by_name(self):
        inv = {
            "devices": [{
                "id": "200000004",
                "name": "rp03_minet_0004",
                "model": "xiaomi.router.rp03",
                "online": True,
            }],
        }
        payload = build(topo=TOPO, inventory=inv)
        rp = [d for d in payload["devices"] if d.get("name") == "rp03_minet_0004"]
        self.assertEqual(len(rp), 1)
        self.assertEqual(rp[0]["ip"], RP03_IP)
        self.assertEqual(rp[0]["did"], "200000004")
        self.assertEqual(rp[0]["model"], "xiaomi.router.rp03")
        self.assertIn("topo", str(rp[0].get("source")))
        blob = json.dumps(payload)
        self.assertNotIn("luci_password", blob)
        self.assertNotIn("token_present", blob)

    def test_merge_later_source_fills_empty(self):
        first = [{"ip": "192.168.1.53", "name": "", "mac": "", "source": "topo"}]
        second = [
            {
                "ip": "192.168.1.53",
                "name": "lamp",
                "mac": "aa:bb:cc:dd:ee:ff",
                "model": "yeelink.light",
                "source": "miio",
            }
        ]
        rows = merge([first, second])
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["name"], "lamp")
        self.assertEqual(rows[0]["mac"], "aa:bb:cc:dd:ee:ff")
        self.assertEqual(rows[0]["model"], "yeelink.light")

    def test_merge_drops_empty(self):
        rows = merge([[{"name": "ghost", "source": "x"}]])
        self.assertEqual(rows, [])

    def test_from_inventory_and_miio(self):
        inv = from_inventory(INVENTORY)
        self.assertEqual(inv[0]["did"], LAMP_DID)
        self.assertEqual(inv[0]["source"], "inventory")
        self.assertEqual(inv[0]["online"], 1)
        self.assertEqual(int(inv[0].get("isap") or 0), 0)
        miio = from_miio(MIIO)
        self.assertEqual(miio[0]["ip"], MIIO_IP)
        self.assertEqual(miio[0]["did"], MIIO_DID)
        self.assertEqual(miio[0]["source"], "miio")
        self.assertNotIn("token_present", miio[0])

    def test_from_inventory_router_isap(self):
        rows = from_inventory(ROUTER_INVENTORY)
        rd08 = next(r for r in rows if r["did"] == CAP_DID)
        self.assertEqual(rd08["isap"], 1)
        self.assertEqual(rd08["model"], "xiaomi.router.rd08")
        lamp = next(r for r in rows if r["did"] == LAMP_DID)
        self.assertEqual(int(lamp.get("isap") or 0), 0)

    def test_coalesce_cap_202_one_row(self):
        payload = build(topo=TOPO, inventory=ROUTER_INVENTORY, miio=MIIO)
        hits = [x for x in payload["devices"] if x.get("ip") == CAP_IP]
        self.assertEqual(len(hits), 1)
        h = hits[0]
        self.assertEqual(h.get("did"), CAP_DID)
        self.assertEqual(int(h.get("isap") or 0), 1)
        self.assertEqual(h.get("model"), "xiaomi.router.rd08")
        self.assertEqual(h.get("name"), "客厅路由器")
        self.assertIn("topo", str(h.get("source")))
        self.assertIn("inventory", str(h.get("source")))
        same_did = [x for x in payload["devices"] if x.get("did") == CAP_DID]
        self.assertEqual(len(same_did), 1)
        rp = next(x for x in payload["devices"] if x.get("ip") == RP03_IP)
        self.assertEqual(rp.get("did"), RP03_DID)
        self.assertEqual(int(rp.get("isap") or 0), 1)
        rn = next(x for x in payload["devices"] if x.get("ip") == RN01_IP)
        self.assertEqual(rn.get("did"), RN01_DID)

    def test_coalesce_leftover_cap_202(self):
        rows = coalesce_ap_pairs(
            [
                {
                    "ip": CAP_IP,
                    "name": "Xiaomi_0001",
                    "did": "",
                    "isap": 1,
                    "source": "topo",
                    "model": "",
                    "hardware": "",
                },
                {
                    "did": CAP_DID,
                    "name": "客厅路由器",
                    "model": "xiaomi.router.rd08",
                    "ip": "",
                    "source": "inventory",
                    "isap": 1,
                },
            ]
        )
        hits = [x for x in rows if x.get("ip") == CAP_IP]
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].get("did"), CAP_DID)
        self.assertEqual(hits[0].get("name"), "客厅路由器")
        self.assertEqual(hits[0].get("model"), "xiaomi.router.rd08")
        self.assertEqual(int(hits[0].get("isap") or 0), 1)

    def test_as_luci_devicelist_keeps_isap_8(self):
        for ip in ("192.168.1.206", "192.168.139.2"):
            with self.subTest(ip=ip):
                luci = as_luci_devicelist([{"ip": ip, "isap": 8}])
                self.assertEqual(luci["code"], 0)
                self.assertEqual(len(luci["list"]), 1)
                self.assertEqual(luci["list"][0]["isap"], 8)
                self.assertNotEqual(luci["list"][0]["isap"], 1)
                self.assertEqual(luci["list"][0]["onip"], ip)

    def test_merge_keeps_206_isap_8(self):
        rows = merge(
            [
                [{
                    "ip": "192.168.1.206",
                    "mac": "02:00:00:00:00:0a",
                    "name": "re",
                    "isap": 1,
                    "source": "inventory",
                }],
                [{
                    "ip": "192.168.1.206",
                    "mac": "02:00:00:00:00:0a",
                    "name": "re",
                    "isap": 8,
                    "source": "topo",
                }],
            ]
        )
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["ip"], "192.168.1.206")
        self.assertEqual(int(rows[0]["isap"]), 8)
        luci = as_luci_devicelist(rows)
        self.assertEqual(luci["list"][0]["isap"], 8)
        self.assertEqual(luci["list"][0]["onip"], "192.168.1.206")
        self.assertNotEqual(luci["list"][0]["isap"], 1)

    def test_coalesce_does_not_downgrade_206_isap_8(self):
        rows = coalesce_ap_pairs(
            [
                {
                    "ip": "192.168.1.206",
                    "did": "",
                    "isap": 8,
                    "hardware": "rd08",
                    "source": "topo",
                },
                {
                    "ip": "",
                    "did": "200000002",
                    "isap": 1,
                    "model": "xiaomi.router.rd08",
                    "source": "inventory",
                },
            ]
        )
        hits = [x for x in rows if x.get("ip") == "192.168.1.206"]
        self.assertEqual(len(hits), 1)
        self.assertEqual(int(hits[0].get("isap") or 0), 8)
        luci = as_luci_devicelist(hits)
        self.assertEqual(luci["list"][0]["isap"], 8)
        self.assertEqual(luci["list"][0]["onip"], "192.168.1.206")

    def test_as_luci_devicelist(self):
        payload = build(topo=TOPO, inventory=INVENTORY, miio=MIIO)
        luci = as_luci_devicelist(payload["devices"])
        self.assertEqual(luci["code"], 0)
        self.assertIn("list", luci)
        self.assertGreaterEqual(len(luci["list"]), 3)
        onips = [row.get("onip") for row in luci["list"]]
        dids = [row.get("did") for row in luci["list"]]
        self.assertIn(CAP_IP, onips)
        self.assertIn(LAMP_DID, dids)
        models = [row.get("model") for row in luci["list"]]
        self.assertTrue(any("light" in str(m) or m == "lemesh.light.wy0c15" for m in models))

    def test_as_luci_devicelist_sort_isap_onip_string(self):
        payload = build(topo=TOPO, inventory=ROUTER_INVENTORY, miio=MIIO)
        luci = as_luci_devicelist(payload["devices"])
        lst = luci["list"]
        seen_sta = False
        for row in lst:
            self.assertIsInstance(row.get("onip"), str)
            isap = int(row.get("isap") or 0)
            if seen_sta:
                self.assertEqual(isap, 0)
            if isap == 0:
                seen_sta = True
        hits = [x for x in lst if x.get("onip") == CAP_IP]
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].get("did"), CAP_DID)
        self.assertEqual(int(hits[0].get("isap") or 0), 1)
        self.assertEqual(hits[0].get("model"), "xiaomi.router.rd08")

    def test_save_load_roundtrip_no_secrets(self):
        payload = build(topo=TOPO, inventory=INVENTORY, miio=MIIO)
        payload["luci_password"] = "nope"
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "device_list.json"
            save(payload, path)
            text = path.read_text(encoding="utf-8")
            self.assertNotIn("luci_password", text)
            loaded = load(path)
            self.assertGreaterEqual(loaded["count"], 3)
            self.assertIn(CAP_IP, [d.get("ip") for d in loaded["devices"]])

    def test_load_missing(self):
        with tempfile.TemporaryDirectory() as td:
            self.assertEqual(load(Path(td) / "missing.json"), {})

    def test_load_bad_json_returns_empty(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "device_list.json"
            path.write_text('{"count": 3, "devices": [tru', encoding="utf-8")
            self.assertEqual(load(path), {})

    def test_load_non_dict_json_returns_empty(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "device_list.json"
            path.write_text('[1, 2, 3]', encoding="utf-8")
            self.assertEqual(load(path), {})

    def test_save_odd_values_and_no_tmp_leftovers(self):
        payload = build(topo=TOPO, inventory=INVENTORY, miio=MIIO)
        payload["generated_from"] = Path("/tmp/x")
        payload["tags"] = {"a"}
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "device_list.json"
            save(payload, path)
            loaded = load(path)
            self.assertGreaterEqual(loaded["count"], 3)
            names = sorted(p.name for p in Path(td).iterdir())
            self.assertEqual(names, ["device_list.json"])

    def test_flatten_topo_deep_chain_no_recursion_error(self):
        node = {"ip": "10.0.0.1", "leafs": []}
        root = {"code": 0, "graph": node}
        for i in range(3000):
            child = {"ip": f"10.{(i >> 16) & 255}.{(i >> 8) & 255}.{i & 255}", "leafs": []}
            node["leafs"] = [child]
            node = child
        rows = flatten_topo(root)
        self.assertGreaterEqual(len(rows), 1)
        self.assertLessEqual(len(rows), MAX_TOPO_DEPTH + 1)
        self.assertEqual(rows[0]["ip"], "10.0.0.1")

    def test_flatten_topo_wide_graph_node_cap(self):
        leafs = [
            {"ip": f"10.{(i >> 16) & 255}.{(i >> 8) & 255}.{i & 255}"} for i in range(6000)
        ]
        rows = flatten_topo({"code": 0, "graph": {"ip": "10.0.0.1", "leafs": leafs}})
        self.assertLessEqual(len(rows), MAX_TOPO_NODES)
        self.assertGreater(len(rows), 1000)

    def test_build_garbage_inputs_no_crash(self):
        payload = build(topo=[1, 2], cap_list="junk", inventory=7, miio="nope")
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["count"], 0)
        payload = build(
            topo={"graph": {"leafs": "junk", "ip": 5}},
            cap_list={"list": [None, 3, {"mac": None}]},
            inventory={"devices": [None, {"id": None}]},
            miio=[None, 42],
        )
        self.assertTrue(payload["ok"])

    def test_resolve_stok_rejects_malformed(self):
        missing = Path(tempfile.gettempdir()) / "no-such-xq-stok"
        with patch.object(device_list, "STOK_FILE", missing):
            with patch.dict("os.environ", {"XQ_STOK": "bad/../stok"}, clear=False):
                self.assertEqual(resolve_stok(), "")
            with patch.dict("os.environ", {"XQ_STOK": "DEADbeef1234"}, clear=False):
                self.assertEqual(resolve_stok(), "DEADbeef1234")
            with patch.dict("os.environ", {"XQ_STOK": ""}, clear=False):
                self.assertEqual(resolve_stok("with space"), "")
        with tempfile.TemporaryDirectory() as td:
            stok_file = Path(td) / "xq_stok"
            stok_file.write_text("abc123\n", encoding="utf-8")
            with patch.object(device_list, "STOK_FILE", stok_file):
                with patch.dict("os.environ", {"XQ_STOK": ""}, clear=False):
                    self.assertEqual(resolve_stok(), "abc123")
            stok_file.write_text(";stok=x/../../evil\n", encoding="utf-8")
            with patch.object(device_list, "STOK_FILE", stok_file):
                with patch.dict("os.environ", {"XQ_STOK": ""}, clear=False):
                    self.assertEqual(resolve_stok(), "")


class FetchMockTests(EnvBase):
    def test_fetch_cap_401_prints_and_skips(self):
        def fake_urlopen(req, timeout=0):
            raise urllib.error.HTTPError(
                getattr(req, "full_url", "http://x"),
                401,
                "Unauthorized",
                hdrs=None,
                fp=io.BytesIO(b""),
            )

        buf = io.StringIO()
        with patch("device_list.urllib.request.urlopen", fake_urlopen):
            with patch("sys.stderr", buf):
                body = fetch_cap_devicelist("192.168.1.202", "deadbeef")
        self.assertIsNone(body)
        self.assertIn("cap_devicelist=401", buf.getvalue())

    def test_fetch_topo_no_stok_in_url(self):
        seen = []

        class _Resp:
            status = 200

            def read(self, n=-1):
                body = json.dumps(TOPO).encode()
                return body if n < 0 else body[:n]

            def __enter__(self):
                return self

            def __exit__(self, *_a):
                return False

        def fake_urlopen(req, timeout=0):
            seen.append(req.full_url)
            return _Resp()

        with patch("device_list.urllib.request.urlopen", fake_urlopen):
            body = fetch_topo("192.168.1.202")
        self.assertEqual(body["code"], 0)
        self.assertTrue(seen)
        self.assertNotIn("stok", seen[0])
        self.assertIn("topo_graph", seen[0])

    def _record_urlopen(self, body: bytes):
        calls = []

        class _Resp:
            status = 200

            def read(self, n=-1):
                return body if n < 0 else body[:n]

            def __enter__(self):
                return self

            def __exit__(self, *_a):
                return False

        def fake_urlopen(req, timeout=0):
            calls.append(req.full_url)
            return _Resp()

        return calls, fake_urlopen

    def test_fetch_topo_bad_json_body_returns_none(self):
        for body in (b"<html>backend error</html>", b"[1, 2, 3]", b"", b'{"code": 0,'):
            calls, fake = self._record_urlopen(body)
            with patch("device_list.urllib.request.urlopen", fake):
                self.assertIsNone(fetch_topo("192.168.1.202"))
            self.assertEqual(len(calls), 1)

    def test_fetch_topo_oversize_body_returns_none(self):
        pad = "a" * (device_list.MAX_BODY_BYTES + 16)
        body = json.dumps({"code": 0, "pad": pad}).encode()
        calls, fake = self._record_urlopen(body)
        with patch("device_list.urllib.request.urlopen", fake):
            self.assertIsNone(fetch_topo("192.168.1.202"))
        self.assertEqual(len(calls), 1)

    def test_fetch_topo_rejects_malformed_host_without_network(self):
        calls, fake = self._record_urlopen(json.dumps(TOPO).encode())
        with patch("device_list.urllib.request.urlopen", fake):
            for host in ("", "192.168.1.1/evil", "trusted@evil.example", "h ost", "a#b"):
                self.assertIsNone(fetch_topo(host))
        self.assertEqual(calls, [])

    def test_fetch_cap_rejects_malformed_stok_without_network(self):
        calls, fake = self._record_urlopen(json.dumps(CAP_BODY).encode())
        with patch("device_list.urllib.request.urlopen", fake):
            for stok in ("", "abc/def", "..%2fetc", "a b", "stok\n2"):
                self.assertIsNone(fetch_cap_devicelist("192.168.1.202", stok))
        self.assertEqual(calls, [])

    def test_fetch_urls_only_hit_given_lan_host(self):
        calls, fake = self._record_urlopen(json.dumps(TOPO).encode())
        with patch("device_list.urllib.request.urlopen", fake):
            fetch_topo("192.168.1.202")
            fetch_cap_devicelist("192.168.1.202", "deadbeef")
        for url in calls:
            self.assertTrue(url.startswith("http://192.168.1.202/"), url)


class HostPortGrammarTests(EnvBase):
    """The ":port" half of --host / production.host.

    _safe_host is the one host reader in this repo whose value is a whole HTTP
    authority, so it accepts "host:port" where lib.sh xh_host, peers.safe_host,
    xiaomi_cab.safe_host and miio_discover.safe_target all refuse a glued port
    outright. The port itself had no grammar: `(?::\\d{1,5})?` bounded the digit
    count and nothing else.
    """

    ACCEPTED = {
        "bare host": ("192.168.1.202", "192.168.1.202"),
        "host and port": ("127.0.0.1:8080", "127.0.0.1:8080"),
        "top of the range": ("127.0.0.1:65535", "127.0.0.1:65535"),
        # int() and getaddrinfo() both read "00080" as 80, so this is one
        # address in two spellings; canonicalize rather than refuse.
        "leading zeros": ("127.0.0.1:00080", "127.0.0.1:80"),
        "bracketed v6": ("[fd00::1]", "[fd00::1]"),
        "bracketed v6 with port": ("[fd00::1]:80", "[fd00::1]:80"),
    }

    REFUSED = {
        # getaddrinfo() takes the port modulo 65536, so this used to open the
        # GET on 34463 and report it as this host's device list.
        "port above 65535": "192.168.1.202:99999",
        "port just above the range": "127.0.0.1:65536",
        "port 0": "127.0.0.1:0",
        "empty port": "127.0.0.1:",
        # \d is the whole Nd category in a python str pattern, and int() folds
        # every spelling in it onto a real number.
        "fullwidth digits": "127.0.0.1:\uff18\uff10",
        "arabic-indic digits": "127.0.0.1:\u0668\u0660",
        "int()'s leading plus": "127.0.0.1:+80",
        "PEP 515 underscore": "127.0.0.1:8_0",
        "bracketed v6, port above 65535": "[fd00::1]:99999",
        "junk after the bracket": "[fd00::1]x",
        "userinfo smuggle": "trusted@evil.example",
        "port on the userinfo smuggle": "192.168.1.202:80@evil.example",
    }

    def test_safe_host_accepts(self):
        for name, (raw, want) in self.ACCEPTED.items():
            with self.subTest(host=name):
                self.assertEqual(device_list._safe_host(raw), want)

    def test_safe_host_refuses(self):
        for name, raw in self.REFUSED.items():
            with self.subTest(host=name):
                self.assertEqual(device_list._safe_host(raw), "")

    def test_refused_host_opens_no_socket(self):
        calls = []

        def boom(req, timeout=0):
            calls.append(getattr(req, "full_url", req))
            raise AssertionError("a refused host must not be dialled")

        with patch("device_list.urllib.request.urlopen", boom):
            for name, raw in self.REFUSED.items():
                with self.subTest(host=name):
                    self.assertIsNone(fetch_topo(raw))
                    self.assertIsNone(fetch_cap_devicelist(raw, "deadbeef"))
        self.assertEqual(calls, [])

    def test_out_of_range_port_does_not_fold_onto_a_listener(self):
        """99999 % 65536 == 34463, and that used to be where the GET went.

        A real socket, because the fold happens inside getaddrinfo(): a mocked
        urlopen would only show the URL we built, which named 99999 all along.
        """
        # Not port 0: the spelling that folds onto p is 65536 + p, and the old
        # pattern allowed at most five digits, so p has to be <= 34463 for
        # there to be a refusable spelling at all. The usual ephemeral range
        # sits above that, so pick the port and retry the collisions.
        srv = None
        for _ in range(64):
            candidate = random.randrange(20000, 34464)
            probe = socket.socket()
            probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                probe.bind(("127.0.0.1", candidate))
            except OSError:
                probe.close()
                continue
            probe.listen(4)
            srv = probe
            break
        if srv is None:  # pragma: no cover - 64 collisions in a row
            self.skipTest("no free 127.0.0.1 port below 34464")
        self.addCleanup(srv.close)
        folded = srv.getsockname()[1]
        asked = 65536 + folded
        self.assertLessEqual(len(str(asked)), 5)
        srv.settimeout(0.05)
        hits = []
        stop = threading.Event()

        def loop():
            while not stop.is_set():
                try:
                    conn, _ = srv.accept()
                except (TimeoutError, OSError):
                    continue
                try:
                    hits.append(conn.recv(4096))
                except OSError:
                    pass
                finally:
                    conn.close()

        thread = threading.Thread(target=loop, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(stop.set)
        urllib.request.urlopen = device_list._STOCK_URLOPEN
        self.assertIsNone(fetch_topo(f"127.0.0.1:{asked}", 2.0))
        self.assertEqual(hits, [])


class RefreshDeadLanTests(EnvBase):
    """refresh() must survive a dead LAN and never scan unless asked.

    This is the default (online) path: refresh tries the CAP, the request
    fails, and the cached inventory carries the answer. The XH_OFFLINE
    switch, which stops it from trying at all, is covered separately.
    """

    def _refresh(self, td: Path, *, inventory_text: str, **kwargs) -> dict:
        inv_path = td / "inventory.json"
        inv_path.write_text(inventory_text, encoding="utf-8")

        def dead_urlopen(*_a, **_k):
            raise urllib.error.URLError("network unreachable")

        def no_scan(*_a, **_k):
            raise AssertionError("miio scan must be opt-in")

        with patch("device_list.urllib.request.urlopen", dead_urlopen), patch.object(
            device_list, "STORE_PATH", td / "store" / "device_list.json"
        ), patch.object(device_list, "STOK_FILE", td / "no-such-stok"), patch.object(
            device_list, "_discover_miio", no_scan
        ), patch.dict("os.environ", {"XQ_STOK": ""}, clear=False):
            return device_list.refresh(
                host="192.168.1.202", inventory_path=inv_path, **kwargs
            )

    def test_refresh_offline_falls_back_to_inventory_no_scan(self):
        with tempfile.TemporaryDirectory() as td:
            payload = self._refresh(Path(td), inventory_text=json.dumps(INVENTORY))
            self.assertTrue(payload["ok"])
            self.assertEqual(payload["sources"], ["inventory"])
            self.assertIn(LAMP_DID, [d.get("did") for d in payload["devices"]])
            stored = load(Path(td) / "store" / "device_list.json")
            self.assertEqual(stored["count"], payload["count"])

    def test_refresh_bad_inventory_json_no_crash(self):
        with tempfile.TemporaryDirectory() as td:
            payload = self._refresh(Path(td), inventory_text='{"devices": [')
            self.assertTrue(payload["ok"])
            self.assertEqual(payload["count"], 0)
            self.assertEqual(payload["sources"], [])

    def test_refresh_save_failure_still_returns_payload(self):
        with tempfile.TemporaryDirectory() as td:

            def broken_save(*_a, **_k):
                raise OSError("read-only file system")

            with patch.object(device_list, "save", broken_save):
                payload = self._refresh(Path(td), inventory_text=json.dumps(INVENTORY))
            self.assertTrue(payload["ok"])
            self.assertGreaterEqual(payload["count"], 1)


class CliArgTests(EnvBase):
    """_cli must not query a host to answer help, nor after a bad argument.

    Without --host the CLI targets production.host from hub.yaml, so an
    argument it does not understand has to fail before any HTTP.
    """

    def _run_cli(self, argv: list[str]) -> tuple[int, str, str, list[str]]:
        """Return (exit code, stdout, stderr, attempted URLs)."""
        urls: list[str] = []

        def recording_urlopen(req, timeout=0):
            urls.append(getattr(req, "full_url", str(req)))
            raise urllib.error.URLError("network unreachable")

        out, err = io.StringIO(), io.StringIO()
        with tempfile.TemporaryDirectory() as td:
            with patch("device_list.urllib.request.urlopen", recording_urlopen), patch.object(
                device_list, "STORE_PATH", Path(td) / "store" / "device_list.json"
            ), patch.object(device_list, "STOK_FILE", Path(td) / "no-such-stok"), patch.object(
                device_list, "DEFAULT_INVENTORY", Path(td) / "no-such-inventory.json"
            ), patch.object(
                device_list, "_discover_miio", lambda: []
            ), patch.dict(
                "os.environ", {"XQ_STOK": ""}, clear=False
            ), contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                code = device_list._cli(argv)
        return code, out.getvalue(), err.getvalue(), urls

    def test_unknown_argument_is_a_usage_error_without_http(self):
        for argv in (
            ["--bogus"],
            ["-x"],
            ["totally-bogus"],
            ["--scan", "--bogus"],
            ["--host", "192.168.1.202", "--bogus"],
        ):
            with self.subTest(argv=argv):
                code, out, err, urls = self._run_cli(argv)
                self.assertEqual(code, 2)
                self.assertEqual(urls, [])
                self.assertEqual(out, "")
                self.assertIn("usage: xh devices", err)
                self.assertIn("xh devices --help", err)
                self.assertNotIn("Traceback", err)

    def test_flag_without_a_value_is_a_usage_error_without_http(self):
        for argv in (["--host"], ["--stok"], ["--timeout"], ["--scan", "--host"]):
            with self.subTest(argv=argv):
                code, out, err, urls = self._run_cli(argv)
                self.assertEqual(code, 2)
                self.assertEqual(urls, [])
                self.assertEqual(out, "")
                self.assertIn("expected one argument", err)

    def test_abbreviated_flag_is_a_usage_error_without_http(self):
        # Only the documented spellings: a truncated flag is as likely a typo,
        # and a typo must never reach the default host.
        for argv in (["--hos", "192.168.1.202"], ["--sca"], ["--st", "abc123"]):
            with self.subTest(argv=argv):
                code, _out, _err, urls = self._run_cli(argv)
                self.assertEqual(code, 2)
                self.assertEqual(urls, [])

    def test_help_prints_usage_on_stdout_without_http(self):
        for argv in (["-h"], ["--help"], ["help"]):
            with self.subTest(argv=argv):
                code, out, err, urls = self._run_cli(argv)
                self.assertEqual(code, 0)
                self.assertEqual(urls, [])
                self.assertIn("usage: xh devices", out)
                self.assertIn("--scan", out)
                self.assertIn("--offline", out)
                self.assertIn("XH_OFFLINE", out)
                self.assertIn("exit codes", out)
                self.assertEqual(err, "")
                # The tell that help fell through to a real run: a device list.
                self.assertNotIn('"devices"', out)

    def test_help_word_only_counts_first_so_host_help_is_a_host(self):
        code, out, _err, urls = self._run_cli(["--host", "help"])
        self.assertEqual(code, 0)
        self.assertIn('"devices"', out)
        # "help" is a well-formed hostname, so it is queried like any other.
        self.assertEqual([u.split("/")[2] for u in urls], ["help"])

    def test_valid_run_still_queries_the_given_host(self):
        # The guard is unknown-argument-only: a documented invocation still
        # reaches the gateway and prints its (here empty) list.
        code, out, err, urls = self._run_cli(["--host", "192.168.1.202"])
        self.assertEqual(code, 0)
        self.assertIn('"devices"', out)
        self.assertEqual(len(urls), 1)
        self.assertTrue(urls[0].startswith("http://192.168.1.202/"), urls[0])
        self.assertNotIn("Traceback", err)


class CliRefusedValueTests(CliArgTests):
    """A value this command will not use is a usage error, not a quieter run.

    All three of these flags land in the request — two halves of the authority
    and a path segment — and all three used to be refused by *returning a
    default*, so the command ran on something other than what was typed:

      * `--host http://192.168.1.202/` (or a userinfo smuggle, or a space) made
        _safe_host return "", so fetch_topo skipped the GET and _cli printed an
        empty list and exited 0. This file's own epilog reads `0` as "a device
        list was built (it may be empty when the LAN is unreachable)", so a
        host that was never dialled reported as a gateway with nothing on it.
        scripts/peers.py and mesh/meshctl.py answer exit 2 for the same
        spelling from the same flag, and scripts/lan.sh already spends twenty
        lines making `--host` with no value one;
      * `--stok a/b` was dropped and resolve_stok walked on to XQ_STOK and
        identity/incoming/xq_stok, so the request went out under a *different*
        token than the one on the command line — out of the one flag whose
        only purpose is to override the stored one;
      * `--timeout abc` / `nan` / `0` / `1e400` fell back to 2.0s.
        lan/miio_scan.py _timeout() already states the rule this broke: the
        value was typed, so a silent substitution runs for a length nobody
        asked for.

    Inherits the harness above, whose recording urlopen is what proves no
    request is made.
    """

    REFUSED_HOSTS = (
        "http://192.168.1.202/",
        "192.168.1.202@evil.example",
        "192.168.1.202/api",
        "192.168.1.202?q=1",
        "a b",
        "",
        "192.168.1.202:70000",
        "x" * 300,
    )
    REFUSED_STOKS = ("a/b", "", "..", "de adbeef", "tok;en", "x" * 129, "стоk")
    REFUSED_TIMEOUTS = ("abc", "", "nan", "inf", "-inf", "1e400", "0", "-1", "31")

    def _refused(self, flag: str, value: str) -> tuple[str, list[str]]:
        code, out, err, urls = self._run_cli([flag, value])
        self.assertEqual(code, 2, f"{flag} {value!r} did not exit 2: {out}")
        self.assertEqual(urls, [], f"{flag} {value!r} opened a request")
        self.assertEqual(out, "", f"{flag} {value!r} printed a payload")
        self.assertNotIn("Traceback", err)
        return err, urls

    def test_a_refused_host_is_a_usage_error_and_no_request(self):
        for value in self.REFUSED_HOSTS:
            with self.subTest(host=value):
                err, _ = self._refused("--host", value)
                self.assertIn("--host", err)
                self.assertIn("usage: xh devices", err)

    def test_a_refused_stok_is_a_usage_error_and_no_request(self):
        for value in self.REFUSED_STOKS:
            with self.subTest(stok=value):
                err, _ = self._refused("--stok", value)
                self.assertIn("--stok", err)

    def test_a_refused_stok_is_not_echoed_back(self):
        """A stok is a LuCI session credential; a near miss is a live one.

        --host and --timeout print the refused value because neither is a
        secret. This flag's near misses carry a live one: a token pasted with
        the `stok=` prefix still attached, a shell-mangled quote, a `;` or a
        trailing path fragment. Surrounding whitespace is stripped before the
        check, so those cases are accepted rather than echoed; what is left is
        a value that holds the credential and one extra character.
        """
        secret = "LiveSess10nT0ken"
        for suffix in (";", "/x", "'", '"', "%", "=", "&a=b", "\x7f"):
            with self.subTest(suffix=suffix):
                err, _ = self._refused("--stok", secret + suffix)
                self.assertNotIn(secret, err)
                self.assertNotIn(secret.lower(), err.lower())
                # Still says what is wrong with it, and where the limit is.
                self.assertIn("alphanumeric", err)
                self.assertIn("session credential", err)

    def test_the_refusal_still_describes_the_value(self):
        err, _ = self._refused("--stok", "tok en")
        self.assertIn("6 characters", err)
        self.assertIn("outside [A-Za-z0-9]", err)
        err, _ = self._refused("--stok", "a" * 200)
        self.assertIn("200 characters", err)
        self.assertIn(f"the limit is {device_list._STOK_MAX}", err)

    def test_no_fragment_of_a_refused_stok_survives_in_the_message(self):
        # Character-level: not even a three-character window of the token may
        # appear, which catches a truncated echo as well as a full one.
        secret = "Zq7Wm2Kx9Tb4Rn1P"
        err, _ = self._refused("--stok", secret + "!")
        for i in range(len(secret) - 2):
            self.assertNotIn(secret[i:i + 3], err)

    def test_a_refused_timeout_is_a_usage_error_and_no_request(self):
        for value in self.REFUSED_TIMEOUTS:
            with self.subTest(timeout=value):
                err, _ = self._refused("--timeout", value)
                self.assertIn("--timeout", err)

    def test_a_refused_host_is_not_an_empty_list(self):
        """The claim, stated as itself rather than through the exit code.

        `--offline` is the shape an operator would compare against: it prints
        an empty list and says so. A refused host used to be indistinguishable
        from it except that it did not even carry `"offline": true`.
        """
        code, out, _err, urls = self._run_cli(["--host", "http://192.168.1.202/"])
        self.assertEqual(code, 2)
        self.assertNotIn('"devices"', out)
        self.assertNotIn('"count"', out)
        self.assertEqual(urls, [])

    def test_a_refused_stok_never_substitutes_the_stored_one(self):
        """The failure was not the exit code, it was which token was sent."""
        with tempfile.TemporaryDirectory() as td:
            stok_file = Path(td) / "xq_stok"
            stok_file.write_text("storedtoken\n", encoding="utf-8")
            with patch.object(device_list, "STOK_FILE", stok_file), patch.dict(
                "os.environ", {"XQ_STOK": "envtoken"}, clear=False
            ):
                # The old path: resolve_stok skips a malformed candidate and
                # keeps going, which is right when nothing was typed...
                self.assertEqual(device_list.resolve_stok(None), "envtoken")
                # ...and was the bug when something was.
                code, out, err, urls = self._run_cli(["--host", "1.2.3.4", "--stok", "a/b"])
        self.assertEqual(code, 2)
        self.assertEqual(urls, [])
        self.assertNotIn("envtoken", out + err)
        self.assertNotIn("storedtoken", out + err)

    def test_accepted_values_are_unchanged(self):
        """The flags still work, and host:port is still legal here only.

        This is the one reader in the repo whose target is a full HTTP
        authority, so `_safe_host` keeps the port form — canonicalized, so the
        URL and the socket are one spelling.
        """
        cases = {
            "192.168.1.202": "192.168.1.202",
            "192.168.1.202:8080": "192.168.1.202:8080",
            "192.168.1.202:08080": "192.168.1.202:8080",
            "help": "help",
            "[fd00::1]": "[fd00::1]",
            # Padded but usable names the host it meant, the reading
            # luci/luci_shim.py gives LUCI_BIND and scripts/lib.sh gives
            # XH_OFFLINE: the space came from a paste or a file.
            "  192.168.1.202\t": "192.168.1.202",
        }
        for given, authority in cases.items():
            with self.subTest(host=given):
                code, out, _err, urls = self._run_cli(
                    ["--host", given, "--stok", "deadbeef00", "--timeout", "3"]
                )
                self.assertEqual(code, 0)
                self.assertIn('"devices"', out)
                self.assertTrue(urls, "a documented invocation must still query")
                self.assertEqual(urls[0].split("/")[2], authority)
                self.assertIn(";stok=deadbeef00/", urls[-1])

    def test_a_long_refused_value_is_not_a_long_message(self):
        code, _out, err, urls = self._run_cli(["--host", "x" * 4000])
        self.assertEqual(code, 2)
        self.assertEqual(urls, [])
        self.assertNotIn("x" * 200, err)

    def test_the_in_process_clamp_is_untouched(self):
        """_clamp_timeout is the reading for a caller default, not for argv.

        refresh(timeout=...) is called from luci_shim with a value that is not
        a typed one; falling back there is correct and stays.
        """
        self.assertEqual(device_list._clamp_timeout("abc"), device_list.DEFAULT_TIMEOUT)
        self.assertEqual(device_list._clamp_timeout(0), device_list.DEFAULT_TIMEOUT)
        self.assertEqual(device_list._clamp_timeout(1e400), device_list.MAX_TIMEOUT)


class CliConfigHostTests(CliArgTests):
    """The default target is a hub.yaml value, and it was the quiet one.

    _host_arg() made a refused --host exit 2 with nothing queried. The same
    value reaches the same URL builder from hub.yaml whenever --host is
    absent, which is the ordinary invocation, and that copy still went
    through _safe_host()'s "refuse by returning ''": fetch_topo skipped the
    GET, fetch_cap_devicelist skipped its own, and `xh devices` printed
    `{"count": 0, "devices": []}` and exited 0 — the code this file's epilog
    reads as "a device list was built (it may be empty when the LAN is
    unreachable)". Nothing was asked, so there is no gateway to report empty.

    Every other reader of production.host already answers for it by name:
    scripts/peers.py and mesh/meshctl.py both exit 2, lib/mesh_role.py
    records bad_host_not_probed rather than no_cap, lib/miio_discover.py
    drops it from the target list with a reason, and scripts/status.sh and
    scripts/lan-ip.sh print "skipped"/"the route hint was skipped". This was
    the reader that stayed quiet.

    Inherits the harness from CliArgTests, whose recording urlopen is what
    proves no request is made.
    """

    # Refused for the reasons the flag's own cases are: a scheme, a userinfo
    # smuggle, a path, a query, whitespace inside, a port that is not one, and
    # a value too long to be a name.
    REFUSED_CONFIG_HOSTS = (
        "http://192.168.1.202/",
        "192.168.1.202@evil.example",
        "192.168.1.202/api",
        "192.168.1.202?q=1",
        "192.168.1.202 evil",
        "192.168.1.202:70000",
        "192.168.1.202:",
        "x" * 300,
    )

    @contextlib.contextmanager
    def _config(self, value):
        with patch.object(device_list, "_production_host", lambda: value):
            yield

    def test_config_host_reports_one_of_host_or_reason(self):
        host, why = device_list.config_host()
        self.assertEqual((host, why), (device_list._production_host(), ""))
        for value in self.REFUSED_CONFIG_HOSTS:
            with self.subTest(host=value), self._config(value):
                host, why = device_list.config_host()
                self.assertEqual(host, "")
                self.assertIn("production.host in hub.yaml", why)

    def test_a_refused_config_host_is_exit_2_and_no_request(self):
        for value in self.REFUSED_CONFIG_HOSTS:
            with self.subTest(host=value), self._config(value):
                code, out, err, urls = self._run_cli([])
                self.assertEqual(code, 2, f"{value!r} did not exit 2: {out}")
                self.assertEqual(urls, [], f"{value!r} opened a request")
                self.assertEqual(out, "", f"{value!r} printed a payload")
                self.assertIn("production.host in hub.yaml", err)
                self.assertIn("nothing was queried", err)
                self.assertNotIn("Traceback", err)

    def test_a_refused_config_host_is_not_an_empty_device_list(self):
        """The claim, stated as itself rather than through the exit code."""
        with self._config("192.168.1.202@evil.example"):
            code, out, _err, urls = self._run_cli([])
        self.assertEqual(code, 2)
        self.assertNotIn('"devices"', out)
        self.assertNotIn('"count"', out)
        self.assertEqual(urls, [])

    def test_an_explicit_host_still_overrides_a_refused_config_host(self):
        """--host is the documented way past a hub.yaml this command refuses."""
        with self._config("192.168.1.202@evil.example"):
            code, out, _err, urls = self._run_cli(["--host", "10.0.0.7"])
        self.assertEqual(code, 0)
        self.assertIn('"devices"', out)
        self.assertEqual([u.split("/")[2] for u in urls], ["10.0.0.7"])

    def test_offline_never_consults_the_config_host(self):
        """--offline is inventory-only, so hub.yaml has nothing to refuse.

        refresh() does not look at a host on that path, so refusing one would
        be a new failure for a flag documented as touching nothing.
        """
        for argv, env in ((["--offline"], {}), ([], {"XH_OFFLINE": "1"})):
            with self.subTest(argv=argv, env=env):
                with self._config("192.168.1.202@evil.example"), patch.dict(
                    "os.environ", env, clear=False
                ):
                    code, out, err, urls = self._run_cli(argv)
                self.assertEqual(code, 0)
                self.assertEqual(urls, [])
                self.assertIn('"offline": true', out)
                self.assertNotIn("production.host in hub.yaml", err)

    def test_a_usable_config_host_still_queries_it(self):
        # Canonicalized the same way --host is: the URL, the Host header and
        # the socket end up on one spelling.
        cases = {
            "192.168.1.202": "192.168.1.202",
            "  192.168.1.202\t": "192.168.1.202",
            "192.168.1.202:8080": "192.168.1.202:8080",
            "192.168.1.202:08080": "192.168.1.202:8080",
        }
        for value, authority in cases.items():
            with self.subTest(host=value), self._config(value):
                code, out, _err, urls = self._run_cli([])
                self.assertEqual(code, 0)
                self.assertIn('"devices"', out)
                self.assertEqual([u.split("/")[2] for u in urls], [authority])

    def test_a_long_refused_config_host_is_not_a_long_message(self):
        with self._config("x" * 4000):
            code, _out, err, urls = self._run_cli([])
        self.assertEqual(code, 2)
        self.assertEqual(urls, [])
        self.assertNotIn("x" * 200, err)

    def test_help_still_answers_without_reading_hub_yaml(self):
        for argv in (["-h"], ["--help"], ["help"]):
            with self.subTest(argv=argv), self._config("192.168.1.202@evil.example"):
                code, out, _err, urls = self._run_cli(argv)
                self.assertEqual(code, 0)
                self.assertEqual(urls, [])
                self.assertIn("usage: xh devices", out)

    def test_refresh_itself_is_unchanged(self):
        """The library call stays non-raising: the shim serves on it.

        luci_shim's devicelist route calls refresh() on a request thread
        inside `except Exception`, and a SystemExit is not one. The refusal
        belongs to the CLI, where the exit code is the answer.
        """
        with tempfile.TemporaryDirectory() as td:
            with self._config("192.168.1.202@evil.example"), patch.object(
                device_list, "STORE_PATH", Path(td) / "device_list.json"
            ), patch.object(
                device_list, "DEFAULT_INVENTORY", Path(td) / "no-such-inventory.json"
            ), patch(
                "device_list.urllib.request.urlopen",
                lambda *_a, **_k: self.fail("refresh opened a socket"),
            ):
                payload = device_list.refresh()
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["devices"], [])


class CliBlankConfigHostTests(CliArgTests):
    """`production.host:` with no value is not the same as no such key.

    CliConfigHostTests locked down every *malformed* spelling of this key, but
    it reaches config_host() through a patched _production_host(), so the one
    value that never got there was the one _production_host() itself made:
    hubconf.production_host() passes DEFAULT_HOST to get() as the absent-key
    default, so a blank key already came back "" — and the `if host:` in
    _production_host() turned that "" back into 192.168.1.202. config_host()
    then found a usable authority, and `xh devices` GET topo_graph off a
    gateway hub.yaml had explicitly stopped naming.

    Both siblings that read this key for a probe read it through that same
    absent-key default and refuse the empty string: scripts/peers.py
    _config_host() and mesh/meshctl.py _config_host() are each exit 2. The
    xh_prod_host / xh_hub_named fallbacks in scripts/lib.sh do put the
    documented name back for a blank key, but those are report-only.

    Drives hub.yaml itself rather than patching the helper — the absent/blank
    distinction *is* the grammar under test.
    """

    def setUp(self):
        super().setUp()
        self._td = tempfile.TemporaryDirectory()
        self.addCleanup(self._td.cleanup)
        self.hub = Path(self._td.name) / "hub.yaml"
        self._orig_hub = hubconf.HUB
        hubconf.HUB = self.hub
        self.addCleanup(hubconf.invalidate_cache)
        self.addCleanup(setattr, hubconf, "HUB", self._orig_hub)

    @contextlib.contextmanager
    def _hub(self, body):
        self.hub.write_text(body, encoding="utf-8")
        hubconf.invalidate_cache()
        try:
            yield
        finally:
            hubconf.invalidate_cache()

    BLANK = "production:\n  host:\n  did: \"1\"\n"
    ABSENT = "production:\n  did: \"1\"\n"

    def test_a_blank_key_is_not_the_documented_default(self):
        with self._hub(self.BLANK):
            self.assertEqual(device_list._production_host(), "")
            host, why = device_list.config_host()
        self.assertEqual(host, "")
        self.assertIn("production.host in hub.yaml", why)

    def test_a_blank_key_is_exit_2_and_no_request(self):
        with self._hub(self.BLANK):
            code, out, err, urls = self._run_cli([])
        self.assertEqual(code, 2, out)
        self.assertEqual(urls, [], "a blank production.host was still queried")
        self.assertEqual(out, "")
        self.assertIn("production.host in hub.yaml", err)
        self.assertIn("nothing was queried", err)
        self.assertNotIn("Traceback", err)

    def test_a_blank_key_does_not_reach_the_documented_default_host(self):
        """The reproduction, named: no socket to 192.168.1.202."""
        with self._hub(self.BLANK):
            _code, _out, _err, urls = self._run_cli([])
        self.assertNotIn(device_list.DEFAULT_HOST, " ".join(urls))

    def test_an_absent_key_still_falls_back_to_the_documented_default(self):
        """The other half: hub.yaml that never mentions the key is unchanged."""
        with self._hub(self.ABSENT):
            self.assertEqual(device_list._production_host(), device_list.DEFAULT_HOST)
            code, out, _err, urls = self._run_cli([])
        self.assertEqual(code, 0)
        self.assertIn('"devices"', out)
        self.assertEqual([u.split("/")[2] for u in urls], [device_list.DEFAULT_HOST])

    def test_an_unreadable_hubconf_is_still_the_documented_default(self):
        """A broken install is not a hub.yaml that declined to name a gateway."""
        real_import = builtins.__import__

        def no_hubconf(name, *args, **kwargs):
            if name == "hubconf":
                raise ImportError("no lib/ on the path")
            return real_import(name, *args, **kwargs)

        with patch.object(builtins, "__import__", no_hubconf):
            self.assertEqual(device_list._production_host(), device_list.DEFAULT_HOST)

    def test_a_blank_key_is_still_overridable_and_still_offline(self):
        """The two documented ways past a refused hub.yaml keep working."""
        with self._hub(self.BLANK):
            code, out, _err, urls = self._run_cli(["--host", "10.0.0.7"])
            self.assertEqual(code, 0)
            self.assertEqual([u.split("/")[2] for u in urls], ["10.0.0.7"])

            code, out, err, urls = self._run_cli(["--offline"])
        self.assertEqual(code, 0)
        self.assertEqual(urls, [])
        self.assertIn('"offline": true', out)
        self.assertNotIn("production.host in hub.yaml", err)

    def test_refresh_stays_non_raising_on_a_blank_key(self):
        """The shim serves on refresh(); a blank key is an empty list, not an exit.

        Same reason as CliConfigHostTests.test_refresh_itself_is_unchanged:
        luci_shim calls this on a request thread inside `except Exception`.
        """
        with tempfile.TemporaryDirectory() as td:
            with self._hub(self.BLANK), patch.object(
                device_list, "STORE_PATH", Path(td) / "device_list.json"
            ), patch.object(
                device_list, "DEFAULT_INVENTORY", Path(td) / "no-such-inventory.json"
            ), patch(
                "device_list.urllib.request.urlopen",
                lambda *_a, **_k: self.fail("refresh opened a socket"),
            ):
                payload = device_list.refresh()
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["devices"], [])


class CliLeadingHyphenHostTests(CliArgTests):
    """A host may not begin with "-", the way every other reader of it says.

    xh_host in scripts/lib.sh refuses `-*` and its comment names this module
    and scripts/peers.py as keeping the same grammar; safe_host in
    mesh/backends/xiaomi_cab.py and safe_target in lib/miio_discover.py refuse
    it through a per-label pattern. These two did not, so
    `production.host: -evil.example` was refused by name in `xh status`,
    `xh detect` and `xh lan discover` while `xh devices` went and queried it.

    argv had the same hole from the other side: scripts/lan.sh refuses a value
    beginning with "-" for `--host`, but only in the separate-word form, so
    `xh devices --host=-evil.example` reached the URL builder untouched.
    """

    HYPHEN_HOSTS = ("-evil.example", "-", "--flag", "-192.168.1.202")

    @contextlib.contextmanager
    def _config(self, value):
        with patch.object(device_list, "_production_host", lambda: value):
            yield

    def test_safe_host_refuses_a_leading_hyphen(self):
        for bad in self.HYPHEN_HOSTS:
            with self.subTest(host=bad):
                self.assertEqual(device_list._safe_host(bad), "")
                self.assertEqual(device_list._safe_host(f"{bad}:8080"), "")

    def test_a_hyphen_anywhere_else_is_still_a_host(self):
        """The pattern narrowed in one position; nothing else moved."""
        for good in ("mi-router.lan", "a-b-c", "x-", "1-2.example", "a"):
            with self.subTest(host=good):
                self.assertEqual(device_list._safe_host(good), good)
                self.assertEqual(device_list._safe_host(f"{good}:8080"), f"{good}:8080")

    def test_config_host_refuses_it_by_name(self):
        for bad in self.HYPHEN_HOSTS:
            with self.subTest(host=bad), self._config(bad):
                host, why = device_list.config_host()
                self.assertEqual(host, "")
                self.assertIn("production.host in hub.yaml", why)

    def test_a_hyphenated_config_host_is_exit_2_and_no_request(self):
        for bad in self.HYPHEN_HOSTS:
            with self.subTest(host=bad), self._config(bad):
                code, out, err, urls = self._run_cli([])
                self.assertEqual(code, 2, f"{bad!r} did not exit 2: {out}")
                self.assertEqual(urls, [], f"{bad!r} was queried")
                self.assertIn("production.host in hub.yaml", err)
                self.assertIn("nothing was queried", err)
                self.assertNotIn("Traceback", err)

    def test_the_glued_argv_form_is_exit_2_and_no_request(self):
        for bad in self.HYPHEN_HOSTS:
            with self.subTest(host=bad):
                code, _out, err, urls = self._run_cli([f"--host={bad}"])
                self.assertEqual(code, 2)
                self.assertEqual(urls, [])
                self.assertIn("bare hostname, IP literal or host:port", err)


class CapPairKeysTests(EnvBase):
    """The gateway the CAP pairing rule looks for, versus the one queried.

    coalesce_ap_pairs() joins the topo row for a gateway (address, no DID)
    with the inventory row for the same box (DID, no address). Its last
    resort — used for the CAP, which topo_graph reports as itself and
    inventory carries by DID — compared against the literal 192.168.1.202
    and the literal hardware token "rd08", while the topo row it is pairing
    came from whatever config_host() resolved out of hub.yaml's
    production.host, and hub.yaml carries the CAP's model beside it as
    production.model with no reader at all.

    So `production.host: 192.168.1.5` had `xh devices` query .5, get both
    halves of that gateway, and then look for a leftover at .202: one
    gateway on two rows, one with no DID and one with no address. A
    `production.model: xiaomi.router.rp03` CAP never paired either, at any
    address. Both keys are now read, and `--host` moves the first one too,
    because the row being paired came from that authority and not from the
    key.
    """

    CAP_NAME = "Xiaomi_0001"
    INV_NAME = "客厅路由器"

    def setUp(self):
        super().setUp()
        self._td = tempfile.TemporaryDirectory()
        self.addCleanup(self._td.cleanup)
        self.hub = Path(self._td.name) / "hub.yaml"
        self._orig_hub = hubconf.HUB
        hubconf.HUB = self.hub
        self.addCleanup(hubconf.invalidate_cache)
        self.addCleanup(setattr, hubconf, "HUB", self._orig_hub)

    @contextlib.contextmanager
    def _hub(self, *, host="192.168.1.202", model="xiaomi.router.rd08"):
        self.hub.write_text(
            f"production:\n  host: {host}\n  did: \"1\"\n  model: {model}\n",
            encoding="utf-8",
        )
        hubconf.invalidate_cache()
        try:
            yield
        finally:
            hubconf.invalidate_cache()

    def _rows(self, ip, model):
        """The two halves of one gateway, as topo and inventory report it."""
        return [
            {"ip": ip, "name": self.CAP_NAME, "did": "", "isap": 1,
             "source": "topo", "model": "", "hardware": ""},
            {"did": CAP_DID, "name": self.INV_NAME, "model": model, "ip": "",
             "source": "inventory", "isap": 1},
        ]

    def _assert_one_row(self, rows, ip):
        self.assertEqual(len(rows), 1, rows)
        self.assertEqual(rows[0].get("ip"), ip)
        self.assertEqual(rows[0].get("did"), CAP_DID)
        self.assertEqual(rows[0].get("name"), self.INV_NAME)

    def test_the_checked_in_pair_still_merges(self):
        with self._hub():
            rows = coalesce_ap_pairs(self._rows(CAP_IP, "xiaomi.router.rd08"))
        self._assert_one_row(rows, CAP_IP)

    def test_a_relocated_gateway_merges_at_the_address_hub_yaml_names(self):
        """The reproduction: the rule looked for .202 while .5 was queried."""
        moved = "192.168.1.5"
        with self._hub(host=moved):
            rows = coalesce_ap_pairs(self._rows(moved, "xiaomi.router.rd08"))
        self._assert_one_row(rows, moved)

    def test_the_old_literal_is_no_longer_the_key(self):
        """A row at .202 is not the CAP once hub.yaml names another gateway."""
        with self._hub(host="192.168.1.5"):
            rows = coalesce_ap_pairs(self._rows(CAP_IP, "xiaomi.router.rd08"))
        self.assertEqual(len(rows), 2, rows)

    def test_the_configured_gateway_model_is_the_other_key(self):
        """The half hub.yaml carried as production.model with no reader."""
        for model in ("xiaomi.router.rp03", "xiaomi.router.rn01"):
            with self.subTest(model=model), self._hub(model=model):
                rows = coalesce_ap_pairs(self._rows(CAP_IP, model))
            self._assert_one_row(rows, CAP_IP)

    def test_absent_or_blank_keys_are_the_documented_defaults(self):
        for body in (
            "production:\n  did: \"1\"\n",                    # neither key
            "production:\n  host:\n  model:\n  did: \"1\"\n",  # both blank
            "production:\n  model:\n  did: \"1\"\n",           # model only
        ):
            with self.subTest(hub=body):
                self.hub.write_text(body, encoding="utf-8")
                hubconf.invalidate_cache()
                try:
                    self.assertEqual(device_list._cap_pair_token(), "rd08")
                    if "host:" not in body:
                        rows = coalesce_ap_pairs(
                            self._rows(CAP_IP, "xiaomi.router.rd08")
                        )
                        self._assert_one_row(rows, CAP_IP)
                finally:
                    hubconf.invalidate_cache()

    def test_a_blank_host_pairs_nothing_rather_than_falling_back(self):
        """config_host() refuses a blank key; this must not merge on it.

        Pairing two rows on the strength of an address nobody wrote would
        assert that a gateway this command refuses to query is the one the
        inventory DID belongs to.
        """
        with self._hub(host=""):
            self.assertEqual(device_list._cap_pair_ip(), "")
            rows = coalesce_ap_pairs(self._rows(CAP_IP, "xiaomi.router.rd08"))
        self.assertEqual(len(rows), 2, rows)

    def test_a_host_the_module_would_not_dial_pairs_nothing(self):
        for bad in ("192.168.1.202@evil.example", "http://192.168.1.202/",
                    "192.168.1.202 evil", "192.168.1.202:70000"):
            with self.subTest(host=bad), self._hub(host=bad):
                self.assertEqual(device_list._cap_pair_ip(), "")

    def test_a_configured_port_is_not_part_of_the_address(self):
        """_safe_host() allows host:port; a topo row carries an address."""
        with self._hub(host="192.168.1.5:8080"):
            self.assertEqual(device_list._cap_pair_ip(), "192.168.1.5")
            rows = coalesce_ap_pairs(self._rows("192.168.1.5", "xiaomi.router.rd08"))
        self._assert_one_row(rows, "192.168.1.5")

    def test_a_model_that_is_not_one_leaves_the_rows_apart(self):
        """No token any row carries, so nothing is merged onto the wrong box."""
        with self._hub(model="not-a-model"):
            rows = coalesce_ap_pairs(self._rows(CAP_IP, "xiaomi.router.rd08"))
        self.assertEqual(len(rows), 2, rows)

    def test_the_queried_authority_wins_over_the_key(self):
        """--host is the documented override, so it moves the pairing too."""
        with self._hub(host=CAP_IP):
            rows = coalesce_ap_pairs(
                self._rows("10.0.0.7", "xiaomi.router.rd08"), cap_host="10.0.0.7"
            )
        self._assert_one_row(rows, "10.0.0.7")

    def test_build_and_refresh_carry_the_authority_through(self):
        topo = {"code": 0, "show": 1,
                "graph": {"ip": "10.0.0.7", "name": self.CAP_NAME, "leafs": []}}
        inventory = {"devices": [{"did": CAP_DID, "name": self.INV_NAME,
                                  "model": "xiaomi.router.rd08", "isap": 1}]}
        with self._hub(host=CAP_IP):
            payload = build(topo=topo, inventory=inventory, cap_host="10.0.0.7")
        self._assert_one_row(payload["devices"], "10.0.0.7")

        td, inv = self._inventory_dir(json.dumps(inventory))
        calls: list[str] = []
        routes = {"topo_graph": json.dumps(topo).encode()}
        with self._hub(host=CAP_IP), patch.object(
            device_list, "STORE_PATH", td / "device_list.json"
        ), patch("device_list.urllib.request.urlopen", _json_urlopen(calls, routes)):
            payload = device_list.refresh(host="10.0.0.7", inventory_path=inv)
        self.assertTrue(any("10.0.0.7" in url for url in calls), calls)
        self._assert_one_row(
            [r for r in payload["devices"] if r.get("did") == CAP_DID], "10.0.0.7"
        )

    def test_an_unreadable_hubconf_keeps_the_documented_model(self):
        real_import = builtins.__import__

        def no_hubconf(name, *args, **kwargs):
            if name == "hubconf":
                raise ImportError("no lib/ on the path")
            return real_import(name, *args, **kwargs)

        with patch.object(builtins, "__import__", no_hubconf):
            self.assertEqual(device_list._cap_pair_token(), "rd08")


def _json_urlopen(calls, routes, default=b'{"code": 0}'):
    """Fake urlopen that answers per-URL and records what was asked for."""

    class _Resp:
        status = 200

        def __init__(self, body, url):
            self._body = body
            self.url = url

        def read(self, n=-1):
            return self._body if n < 0 else self._body[:n]

        def geturl(self):
            return self.url

        def __enter__(self):
            return self

        def __exit__(self, *_a):
            return False

    def fake_urlopen(req, timeout=0):
        url = req.full_url
        calls.append(url)
        for needle, body in routes.items():
            if needle in url:
                return _Resp(body, url)
        return _Resp(default, url)

    return fake_urlopen


class DefaultPathTests(EnvBase):
    """With no offline env set, refresh keeps its historical semantics."""

    def _refresh(self, td, inv, **kwargs):
        return device_list.refresh(
            host="192.168.1.202", inventory_path=inv, **kwargs
        )

    def test_refresh_default_fetches_topo_and_devicelist(self):
        td, inv = self._inventory_dir()
        calls = []
        fake = _json_urlopen(
            calls,
            {
                "topo_graph": json.dumps(TOPO).encode(),
                "devicelist": json.dumps(CAP_BODY).encode(),
            },
        )
        with patch("device_list.urllib.request.urlopen", fake), patch.object(
            device_list, "STORE_PATH", td / "store" / "device_list.json"
        ), patch.dict("os.environ", {"XQ_STOK": "deadbeef"}, clear=False):
            payload = self._refresh(td, inv)
        self.assertEqual(len(calls), 2)
        self.assertTrue(all(u.startswith("http://192.168.1.202/") for u in calls), calls)
        self.assertEqual(payload["sources"], ["topo", "cap", "inventory"])
        self.assertNotIn("offline", payload)
        ips = [d.get("ip") for d in payload["devices"]]
        self.assertIn(CAP_IP, ips)
        self.assertIn("192.168.1.80", ips)

    def test_refresh_default_without_stok_skips_devicelist(self):
        td, inv = self._inventory_dir()
        calls = []
        fake = _json_urlopen(calls, {"topo_graph": json.dumps(TOPO).encode()})
        with patch("device_list.urllib.request.urlopen", fake), patch.object(
            device_list, "STORE_PATH", td / "store" / "device_list.json"
        ), patch.object(device_list, "STOK_FILE", td / "no-such-stok"), patch.dict(
            "os.environ", {"XQ_STOK": ""}, clear=False
        ):
            payload = self._refresh(td, inv)
        self.assertEqual(len(calls), 1)
        self.assertIn("topo_graph", calls[0])
        self.assertEqual(payload["sources"], ["topo", "inventory"])

    def test_explicit_offline_kwarg_without_env(self):
        td, inv = self._inventory_dir()
        with patch.object(device_list, "_urlopen", _boom), patch.object(
            device_list, "resolve_stok", _boom
        ), patch.object(device_list, "STORE_PATH", td / "store" / "device_list.json"):
            payload = device_list.refresh(inventory_path=inv, offline=True)
        self.assertTrue(payload["offline"])
        self.assertEqual(payload["sources"], ["inventory"])


class OfflineSwitchTests(EnvBase):
    """XH_OFFLINE=1: refresh answers from disk and opens nothing."""

    OFFLINE_ENV = ENV_OFFLINE

    def _refresh(self, **kwargs):
        td, inv = self._inventory_dir()
        with patch.object(device_list, "_urlopen", _boom), patch.object(
            device_list, "_discover_miio", _boom
        ), patch.object(device_list, "resolve_stok", _boom), patch.object(
            device_list, "STORE_PATH", td / "store" / "device_list.json"
        ), patch.dict("os.environ", {"XQ_STOK": "deadbeef"}, clear=False):
            payload = device_list.refresh(inventory_path=inv, **kwargs)
        return td, payload

    def test_env_offline_refresh_is_inventory_only(self):
        td, payload = self._refresh()
        self.assertTrue(payload["ok"])
        self.assertTrue(payload["offline"])
        self.assertEqual(payload["sources"], ["inventory"])
        self.assertIn(LAMP_DID, [d.get("did") for d in payload["devices"]])
        stored = load(td / "store" / "device_list.json")
        self.assertEqual(stored["count"], payload["count"])
        self.assertTrue(stored["offline"])

    def test_env_offline_ignores_scan_request(self):
        _td, payload = self._refresh(scan=True)
        self.assertTrue(payload["offline"])
        self.assertNotIn("miio", payload["sources"])

    def test_env_offline_beats_explicit_offline_false(self):
        _td, payload = self._refresh(offline=False, host="192.168.1.202")
        self.assertTrue(payload["offline"])
        self.assertEqual(payload["sources"], ["inventory"])

    def test_env_offline_blocks_fetch_helpers(self):
        with patch.object(device_list, "_urlopen", _boom):
            self.assertIsNone(fetch_topo("192.168.1.202"))
            self.assertIsNone(fetch_cap_devicelist("192.168.1.202", "deadbeef"))
            self.assertEqual(device_list._http_json("http://192.168.1.202/x", 1.0),
                             (0, None))

    def test_env_offline_refresh_opens_no_socket(self):
        td, inv = self._inventory_dir()
        with patch.object(device_list, "STORE_PATH", td / "store" / "device_list.json"), \
                patch.object(socket, "socket", _boom), \
                patch.object(socket, "create_connection", _boom), \
                patch.object(socket, "getaddrinfo", _boom):
            payload = device_list.refresh(inventory_path=inv, scan=True, host=CAP_IP)
        self.assertTrue(payload["offline"])
        self.assertGreaterEqual(payload["count"], 1)

    def test_scoped_env_var_also_offline(self):
        with patch.dict("os.environ", ENV_OFFLINE_SCOPED, clear=False):
            td, inv = self._inventory_dir()
            with patch.object(device_list, "_urlopen", _boom), patch.object(
                device_list, "STORE_PATH", td / "store" / "device_list.json"
            ):
                payload = device_list.refresh(inventory_path=inv)
        self.assertTrue(payload["offline"])


class OfflineModeFlagTests(EnvBase):
    def test_truthy_spellings(self):
        for name in device_list.OFFLINE_ENV_VARS:
            for value in ("1", "true", "TRUE", "Yes", " on ", "on"):
                with patch.dict("os.environ", dict(ENV_ONLINE, **{name: value}), clear=False):
                    self.assertTrue(offline_mode(), f"{name}={value!r}")

    def test_falsy_spellings(self):
        for name in device_list.OFFLINE_ENV_VARS:
            for value in ("", "0", "no", "off", "false", "maybe", "2"):
                with patch.dict("os.environ", dict(ENV_ONLINE, **{name: value}), clear=False):
                    self.assertFalse(offline_mode(), f"{name}={value!r}")
                    self.assertTrue(offline_mode(True), f"{name}={value!r}")

    def test_env_is_a_floor_not_a_default(self):
        with patch.dict("os.environ", ENV_ONLINE, clear=False):
            self.assertFalse(offline_mode(False))
            self.assertFalse(offline_mode(None))
        with patch.dict("os.environ", ENV_OFFLINE, clear=False):
            self.assertTrue(offline_mode(False))
            self.assertTrue(offline_mode(None))


class NetworkGuardTests(EnvBase):
    def test_opener_refuses_redirects_and_proxies(self):
        handlers = device_list._NO_REDIRECT_OPENER.handlers
        redirects = [h for h in handlers
                     if isinstance(h, urllib.request.HTTPRedirectHandler)]
        self.assertTrue(redirects)
        for handler in redirects:
            self.assertIsInstance(handler, device_list._NoRedirect)
            self.assertIsNone(
                handler.redirect_request(None, None, 302, "Found", {},
                                         "http://evil.example/")
            )
    def test_opener_ignores_http_proxy(self):
        with patch.dict("os.environ",
                        {"http_proxy": "http://proxy.example:3128"}, clear=False):
            stock = urllib.request.build_opener()
        self.assertTrue(
            any(getattr(h, "proxies", None) for h in stock.handlers),
            "sanity check: the stdlib opener would honour http_proxy",
        )
        self.assertFalse(
            any(getattr(h, "proxies", None)
                for h in device_list._NO_REDIRECT_OPENER.handlers)
        )

    def test_sitecustomize_style_urlopen_wrap_is_still_called(self):
        # scripts/test-shell.sh replaces urlopen before device_list is
        # imported. Matching on import-time identity would treat that wrap
        # as stock and send the request through the opener, so the wrap
        # would never see it.
        seen: list[str] = []

        def tripwire(req, timeout=0):  # noqa: ARG001
            seen.append(getattr(req, "full_url", str(req)))
            raise urllib.error.URLError("blocked by the unit-test tripwire")

        with patch("urllib.request.urlopen", tripwire):
            self.assertFalse(device_list._urlopen_is_stdlib())
            self.assertIsNone(fetch_topo(CAP_IP, 1.0))
        self.assertEqual(len(seen), 1)
        self.assertTrue(seen[0].startswith(f"http://{CAP_IP}/"), seen)

    def test_redirect_status_body_is_never_parsed(self):
        def redirecting(req, timeout=0):
            raise urllib.error.HTTPError(
                req.full_url, 302, "Found", hdrs=None,
                fp=io.BytesIO(json.dumps(TOPO).encode()),
            )

        with patch("device_list.urllib.request.urlopen", redirecting):
            self.assertIsNone(fetch_topo("192.168.1.202"))

    def test_answer_from_another_host_is_dropped_without_leaking_stok(self):
        calls = []
        fake = _json_urlopen(calls, {}, default=json.dumps(CAP_BODY).encode())

        def elsewhere(req, timeout=0):
            resp = fake(req, timeout)
            resp.url = "http://evil.example/whatever"
            return resp

        buf = io.StringIO()
        with patch("device_list.urllib.request.urlopen", elsewhere), \
                patch("sys.stderr", buf):
            self.assertIsNone(fetch_topo("192.168.1.202"))
            self.assertIsNone(fetch_cap_devicelist("192.168.1.202", "deadbeef"))
        self.assertIn("host mismatch", buf.getvalue())
        self.assertNotIn("deadbeef", buf.getvalue())
        self.assertNotIn("evil.example", buf.getvalue())

    def test_clamp_timeout(self):
        clamp = device_list._clamp_timeout
        self.assertEqual(clamp(1.5), 1.5)
        self.assertEqual(clamp("1.5"), 1.5)
        self.assertEqual(clamp(10**9), device_list.MAX_TIMEOUT)
        for bad in (None, "abc", 0, -1, float("nan"), object()):
            self.assertEqual(clamp(bad), device_list.DEFAULT_TIMEOUT, repr(bad))

    def test_refresh_timeout_reaches_urlopen(self):
        td, inv = self._inventory_dir()
        seen = []

        def timed(req, timeout=0):
            seen.append(timeout)
            raise urllib.error.URLError("nope")

        with patch("device_list.urllib.request.urlopen", timed), patch.object(
            device_list, "STORE_PATH", td / "store" / "device_list.json"
        ), patch.object(device_list, "STOK_FILE", td / "no-such-stok"), patch.dict(
            "os.environ", {"XQ_STOK": ""}, clear=False
        ):
            device_list.refresh(host=CAP_IP, inventory_path=inv, timeout=10**9)
        self.assertEqual(seen, [device_list.MAX_TIMEOUT])


class RealLoopbackOpenerTests(EnvBase):
    """The production opener, over a real socket to 127.0.0.1.

    Every other fetch test replaces urlopen, so nothing would otherwise
    exercise _NO_REDIRECT_OPENER — the object that actually carries the
    no-redirect / no-proxy guarantees. This one binds an ephemeral loopback
    port (as test_luci_shim and test_mock_ot already do) and leaves the
    stdlib urlopen in place. It never addresses anything but 127.0.0.1.
    """

    def setUp(self):
        env = patch.dict("os.environ", self.OFFLINE_ENV, clear=False)
        env.start()
        self.addCleanup(env.stop)
        self.assertIs(urllib.request.urlopen, device_list._STOCK_URLOPEN,
                      "this case must run on the production code path")
        self.hits = []
        test = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *_a):
                pass

            def do_GET(self):
                test.hits.append(self.path)
                # One request per connection: keep-alive would park this
                # single-threaded server in a read until the client times out.
                self.close_connection = True
                if self.path.startswith("/redirect"):
                    self.send_response(302)
                    self.send_header("Location", test.topo_url)
                    self.send_header("Content-Length", "0")
                    self.send_header("Connection", "close")
                    self.end_headers()
                    return
                body = json.dumps(TOPO).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(body)

        self.httpd = HTTPServer(("127.0.0.1", 0), Handler)
        self.host = "127.0.0.1:%d" % self.httpd.server_address[1]
        self.topo_url = f"http://{self.host}/cgi-bin/luci/api/misystem/topo_graph"
        thread = threading.Thread(
            target=self.httpd.serve_forever, args=(0.01,), daemon=True
        )
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(self.httpd.server_close)
        self.addCleanup(self.httpd.shutdown)

    def test_real_fetch_topo_round_trip(self):
        body = fetch_topo(self.host, 2.0)
        self.assertIsNotNone(body)
        self.assertEqual(body["code"], 0)
        self.assertEqual(self.hits, ["/cgi-bin/luci/api/misystem/topo_graph"])

    def test_real_redirect_is_not_followed(self):
        status, body = device_list._http_json(f"http://{self.host}/redirect", 2.0)
        self.assertEqual(status, 302)
        self.assertIsNone(body)
        self.assertEqual(self.hits, ["/redirect"])

    def test_real_http_proxy_env_is_ignored(self):
        # Port 9 (discard) is closed here: if the opener honoured the proxy
        # the fetch would fail and the server would see nothing.
        with patch.dict("os.environ", {"http_proxy": "http://127.0.0.1:9/",
                                       "https_proxy": "http://127.0.0.1:9/"},
                        clear=False):
            body = fetch_topo(self.host, 2.0)
        self.assertIsNotNone(body)
        self.assertEqual(self.hits, ["/cgi-bin/luci/api/misystem/topo_graph"])

    def test_real_offline_env_never_connects(self):
        with patch.dict("os.environ", ENV_OFFLINE, clear=False):
            self.assertIsNone(fetch_topo(self.host, 2.0))
            self.assertIsNone(fetch_cap_devicelist(self.host, "deadbeef", 2.0))
        self.assertEqual(self.hits, [])


class MalformedHttpReplyTests(EnvBase):
    """A peer that answers with something that is not HTTP.

    _http_json says "never raises" and refresh() is written against that, but
    http.client.HTTPException is neither an OSError nor a ValueError, so
    BadStatusLine and LineTooLong went straight through the guard and out of
    `xh devices` as a traceback.

    This needs no hostile peer to reach. The default target is
    production.host, so it is any of: an ssh or telnet banner on that port, a
    TLS listener, a captive portal appliance, or simply a different device
    holding that lease today. All of those have to read as "no device list",
    which is what the rest of this module already does with an unreachable
    host.

    Raw sockets rather than HTTPServer, because the whole point is bytes
    HTTPServer would not emit. Ephemeral loopback only; nothing here addresses
    production.host.
    """

    def _responder(self, reply: bytes):
        """An ephemeral 127.0.0.1 listener that answers `reply` and hangs up."""
        srv = socket.socket()
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        srv.listen(8)
        # Polled rather than blocking: closing a listener does not reliably
        # wake a thread already sitting in accept(), so a blocking loop makes
        # every teardown wait out the join timeout instead of the microsecond
        # it should take.
        srv.settimeout(0.05)
        stop = threading.Event()

        def loop():
            while not stop.is_set():
                try:
                    conn, _ = srv.accept()
                except (TimeoutError, OSError):
                    continue
                try:
                    conn.recv(65536)
                    if reply:
                        conn.sendall(reply)
                except OSError:
                    pass
                finally:
                    conn.close()

        thread = threading.Thread(target=loop, daemon=True)
        thread.start()
        # Cleanups run last-registered-first: close, then stop, then join.
        self.addCleanup(thread.join, 5)
        self.addCleanup(stop.set)
        self.addCleanup(srv.close)
        return "127.0.0.1:%d" % srv.getsockname()[1]

    # Kept as data so the CLI case below covers exactly the same replies.
    REPLIES = {
        "garbage status line": b"NOT-HTTP AT ALL\r\n\r\n",
        "ssh banner": b"SSH-2.0-OpenSSH_9.2p1\r\n",
        "header line past the stdlib limit":
            b"HTTP/1.1 200 OK\r\nX-Pad: " + b"A" * 200000
            + b"\r\nContent-Length: 2\r\n\r\n{}",
        "connection closed without a byte": b"",
    }

    def setUp(self):
        super().setUp()
        # The production opener, not the _boom_urlopen tripwire: this is about
        # what the real stdlib client raises.
        urllib.request.urlopen = device_list._STOCK_URLOPEN

    def test_fetch_topo_reports_nothing_instead_of_raising(self):
        for name, reply in self.REPLIES.items():
            with self.subTest(reply=name):
                host = self._responder(reply)
                self.assertIsNone(fetch_topo(host, 3.0))

    def test_fetch_cap_devicelist_reports_nothing_instead_of_raising(self):
        for name, reply in self.REPLIES.items():
            with self.subTest(reply=name):
                host = self._responder(reply)
                self.assertIsNone(fetch_cap_devicelist(host, "deadbeef", 3.0))

    def test_http_json_returns_the_unreachable_shape(self):
        # (0, None) is what an unreachable host already produces, and callers
        # branch on it. A malformed reply must not invent a third shape.
        host = self._responder(self.REPLIES["garbage status line"])
        self.assertEqual(device_list._http_json(f"http://{host}/x", 3.0), (0, None))

    def test_refresh_still_returns_a_device_list(self):
        # The contract refresh() is written against: a dead-or-lying gateway
        # degrades to inventory-only, it does not abort the command.
        host = self._responder(self.REPLIES["garbage status line"])
        _dir, inventory = self._inventory_dir()
        payload = device_list.refresh(host=host, inventory_path=inventory, timeout=3.0)
        self.assertIsInstance(payload, dict)
        self.assertTrue(payload.get("devices"))

    def test_the_cli_exits_cleanly_with_no_traceback(self):
        import os
        import subprocess
        import sys

        # The child reads its own STORE_PATH, so EnvBase's rebinding does not
        # reach it and refresh() saved into the checkout. XIAOMIHUB_ROOT is
        # what moves a child's whole tree; see RepoRootTests.
        sandbox = tempfile.TemporaryDirectory()
        self.addCleanup(sandbox.cleanup)
        for name, reply in self.REPLIES.items():
            with self.subTest(reply=name):
                host = self._responder(reply)
                env = dict(os.environ,
                           XIAOMIHUB_ROOT=sandbox.name,
                           PYTHONPATH=str(Path(device_list.__file__).parent))
                env.pop("XH_OFFLINE", None)
                env.pop("XH_DEVICE_LIST_OFFLINE", None)
                proc = subprocess.run(
                    [sys.executable, device_list.__file__,
                     "--host", host, "--timeout", "3"],
                    capture_output=True, text=True, timeout=60, env=env,
                )
                self.assertNotIn("Traceback", proc.stderr)
                self.assertNotIn("HTTPException", proc.stderr)
                self.assertEqual(proc.returncode, 0, proc.stderr)
                self.assertIn("devices", json.loads(proc.stdout))


class EchoedStokTests(MalformedHttpReplyTests):
    """A peer that quotes our request back hands us our own session token.

    fetch_cap_devicelist() puts the stok in the request line. A reply that
    quotes the URI -- an error page naming what it refused, a proxy's X-Echo, a
    `name` copied out of the query -- carries the token into every field the
    builders render, and from there into

      * data/local/device_list.json, which luci/luci_shim.py serves on its
        misystem/devicelist route, so a LAN client that cannot reach
        production.host at all is handed a live credential for it;
      * the `ip  name  source` summary `xh devices` writes to stderr.

    Found against a loopback peer, not reasoned about: the token was in all
    three of stdout, stderr and the saved store.

    Subclasses MalformedHttpReplyTests for its raw `_responder` -- the point is
    bytes an HTTPServer would not emit, and the stdlib client is left in place
    so this runs through the real parse. Nothing here addresses anything but an
    ephemeral 127.0.0.1 port.
    """

    STOK = "CANARYSTOK0123456789abcdef"

    # `REPLIES` is inherited and its cases run again here, which is what makes
    # the four malformed shapes stok-checked as well; these are the two that
    # are about the echo itself.
    @staticmethod
    def _echo_uri(uri: bytes) -> bytes:
        """A 200 whose device name, model and did are the request URI."""
        body = (b'{"code":0,"list":[{"name":"' + uri + b'","model":"' + uri
                + b'","did":"' + uri + b'","ip":"10.0.0.9",'
                b'"mac":"aa:bb:cc:dd:ee:01","online":1}]}')
        return (b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
                b"Content-Length: %d\r\n\r\n%s" % (len(body), body))

    @staticmethod
    def _echo_token(uri: bytes) -> bytes:
        """The other echo: the bare token, with no `;stok=` left to match on."""
        match = re.search(rb";stok=([A-Za-z0-9]+)", uri)
        token = match.group(1) if match else b"none"
        body = (b'{"code":0,"list":[{"name":"device ' + token
                + b'","model":"' + token + b'","did":"' + token + b'",'
                b'"ip":"10.0.0.9","mac":"aa:bb:cc:dd:ee:01","online":1}]}')
        return (b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s"
                % (len(body), body))

    def _echoing_responder(self, shape):
        """A 127.0.0.1 listener that answers `shape(request_uri)`."""
        srv = socket.socket()
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        srv.listen(8)
        srv.settimeout(0.05)
        stop = threading.Event()

        def loop():
            while not stop.is_set():
                try:
                    conn, _ = srv.accept()
                except (TimeoutError, OSError):
                    continue
                try:
                    data = conn.recv(65536)
                    parts = data.split(b" ")
                    conn.sendall(shape(parts[1] if len(parts) > 1 else b"/"))
                except OSError:
                    pass
                finally:
                    conn.close()

        thread = threading.Thread(target=loop, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 5)
        self.addCleanup(stop.set)
        self.addCleanup(srv.close)
        return "127.0.0.1:%d" % srv.getsockname()[1]

    def test_no_reply_shape_returns_our_stok_to_a_caller(self):
        shapes = {"uri echoed into every field": self._echo_uri,
                  "bare token, no ;stok= prefix": self._echo_token}
        for name, shape in shapes.items():
            with self.subTest(reply=name):
                host = self._echoing_responder(shape)
                body = fetch_cap_devicelist(host, self.STOK, 3.0)
                self.assertIsNotNone(body, "the peer answered; this is a real body")
                self.assertNotIn(self.STOK, json.dumps(body, ensure_ascii=False))

    def test_no_reply_shape_puts_our_stok_in_the_saved_store(self):
        # The one that matters most: the shim serves this file.
        shapes = (self._echo_uri, self._echo_token)
        for shape in shapes:
            with self.subTest(shape=shape.__name__):
                host = self._echoing_responder(shape)
                _dir, inventory = self._inventory_dir()
                payload = device_list.refresh(
                    host=host, stok=self.STOK, inventory_path=inventory, timeout=3.0
                )
                self.assertNotIn(self.STOK, json.dumps(payload, ensure_ascii=False))
                saved = device_list.STORE_PATH
                self.assertTrue(saved.exists(), "refresh() saved nothing to check")
                self.assertNotIn(self.STOK, saved.read_text(encoding="utf-8"))

    def test_the_malformed_shapes_do_not_return_it_either(self):
        # The inherited REPLIES, now asked the stok question too.
        for name, reply in self.REPLIES.items():
            with self.subTest(reply=name):
                host = self._responder(reply)
                body = fetch_cap_devicelist(host, self.STOK, 3.0)
                self.assertNotIn(self.STOK, json.dumps(body, ensure_ascii=False))

    def test_the_echo_really_is_an_echo(self):
        # Non-vacuity: without the scrub these bodies do carry the token, so a
        # future edit cannot pass this class by answering nothing at all.
        for shape in (self._echo_uri, self._echo_token):
            with self.subTest(shape=shape.__name__):
                uri = f"/cgi-bin/luci/;stok={self.STOK}/api/misystem/devicelist"
                self.assertIn(self.STOK.encode(), shape(uri.encode()))

    def test_a_row_is_still_a_row_after_the_scrub(self):
        # The redaction replaces, it does not drop: the device the peer really
        # reported is still in the list, at the address it gave.
        host = self._echoing_responder(self._echo_uri)
        body = fetch_cap_devicelist(host, self.STOK, 3.0)
        rows = from_cap_devicelist(body)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["ip"], "10.0.0.9")
        self.assertIn(";stok=<redacted>", rows[0]["name"])


class UnstokUnitTests(unittest.TestCase):
    """_stok_of() and _unstok() on their own, including what they must not touch."""

    def test_the_token_is_read_back_out_of_the_url_we_built(self):
        read = device_list._stok_of
        self.assertEqual(
            read("http://h/cgi-bin/luci/;stok=abc123DEF/api/misystem/devicelist"),
            "abc123DEF",
        )
        self.assertEqual(read("http://h/cgi-bin/luci/%3Bstok=abc123DEF/api"), "abc123DEF")
        # The topo request carries none, and that is not an error.
        self.assertEqual(read("http://h/cgi-bin/luci/api/misystem/topo_graph"), "")

    def test_both_spellings_of_an_echo_are_replaced_at_any_depth(self):
        token = "abc123DEF456"
        nested = {"list": [{"name": f"/luci/;stok={token}/api"},
                           {"name": f"plain {token} here"},
                           {"deep": {"deeper": [f";STOK={token}"]}}]}
        out = device_list._unstok(nested, token, 0)
        self.assertNotIn(token, json.dumps(out))
        self.assertIn(";stok=<redacted>", json.dumps(out))

    def test_a_pattern_echo_goes_even_when_the_token_is_not_ours(self):
        # A stale stok from an earlier session, or the topo request's reply
        # quoting somebody else's URI: still a credential, still not stored.
        out = device_list._unstok({"n": "/luci/;stok=somebodyelses/api"}, "", 0)
        self.assertEqual(out["n"], "/luci/;stok=<redacted>/api")

    def test_ordinary_values_come_through_untouched(self):
        for keep in ("phone", "客厅", "Xiaomi_0001", "10.0.0.9", "", "no stok here",
                     "stokholm", "restock"):
            with self.subTest(value=keep):
                self.assertEqual(device_list._unstok(keep, "abc123DEF", 0), keep)

    def test_a_token_too_short_to_replace_does_not_mangle_the_row(self):
        # _STOK_RE allows a one-character stok. Replacing "a" everywhere would
        # destroy every name in the list to protect a token that short.
        out = device_list._unstok({"name": "lamp"}, "a", 0)
        self.assertEqual(out["name"], "lamp")

    def test_non_strings_and_cycles_are_survivable(self):
        self.assertEqual(device_list._unstok(7, "abc123DEF", 0), 7)
        self.assertIsNone(device_list._unstok("x", "abc123DEF",
                                              device_list._MAX_SECRET_DEPTH))
        cycle = {}
        cycle["self"] = cycle
        # Bounded rather than a RecursionError, as _scrub() is.
        json.dumps(device_list._unstok(cycle, "abc123DEF", 0))


class _Trickle:
    """A response that answers in pieces, charging a fake clock for each.

    The twin of lib/test_miio_discover.py's: one piece is one recv's worth,
    and a peer that keeps sending — however little, however slowly — never
    trips the timeout socketserver arms per recv. `read()` blocks until it has
    everything it asked for and charges every byte of it; `read1()` comes back
    with one piece.
    """

    status = 200

    def __init__(self, body: bytes, clock: list, per_byte: float, piece: int = 1):
        self._body = body
        self._pos = 0
        self._clock = clock
        self._per_byte = per_byte
        self._piece = piece
        self.reads = 0

    def _take(self, count: int) -> bytes:
        self.reads += 1
        chunk = self._body[self._pos:self._pos + count]
        self._pos += len(chunk)
        self._clock[0] += self._per_byte * len(chunk)
        return chunk

    def read(self, size=-1):
        left = len(self._body) - self._pos
        return self._take(left if size is None or size < 0 else min(size, left))

    def read1(self, size=-1):
        if size == 0:
            return b""
        return self._take(self._piece if size < 0 else min(size, self._piece))

    def __enter__(self):
        return self

    def __exit__(self, *_a):
        return False


class BodyDeadlineTests(EnvBase):
    """`timeout` is the whole request, not one recv of it.

    socket.settimeout() bounds a single recv, and reading a body is many:
    `read(MAX_BODY_BYTES + 1)` returns when the body ends or when that many
    bytes have arrived, and every recv on the way got the full timeout again.
    So whatever holds production.host's lease today could keep this GET — which
    the shim's devicelist route makes on a request path, and `xh devices` makes
    twice — for as long as it cared to trickle bytes at it. The cap bounded
    memory; nothing bounded the clock.

    lib/miio_discover.py's init_info GET is the same shape for the same reason
    and is fixed in the same commit; the two are this repo's only HTTP reads
    onto the LAN and they fail the same way on purpose.
    """

    TOPO_BODY = json.dumps(TOPO).encode()

    def test_a_gateway_that_trickles_its_body_fails_closed(self):
        clock = [1000.0]
        # 0.05s a byte: this body is half a minute of wall clock against a
        # one-second budget, which is the overrun this is about.
        resp = _Trickle(self.TOPO_BODY, clock, 0.05)
        with patch("device_list.urllib.request.urlopen",
                   lambda req, timeout=0: resp):
            status, body = device_list._http_json(
                f"http://{CAP_IP}/cgi-bin/luci/api/misystem/topo_graph",
                1.0,
                now=lambda: clock[0],
            )
        self.assertIsNone(body, "a trickled body must not be parsed")
        self.assertEqual(status, 200)
        self.assertLessEqual(clock[0] - 1000.0, 1.05)
        self.assertGreater(resp.reads, 1)

    def test_a_body_that_arrives_in_pieces_is_still_one_document(self):
        # Reading in pieces has to reassemble exactly what the peer sent, not
        # a duplicated or truncated prefix of it.
        clock = [1000.0]
        resp = _Trickle(self.TOPO_BODY, clock, 0.0)
        with patch("device_list.urllib.request.urlopen",
                   lambda req, timeout=0: resp):
            status, body = device_list._http_json(
                f"http://{CAP_IP}/x", 1.0, now=lambda: clock[0]
            )
        self.assertEqual(status, 200)
        self.assertEqual(body, TOPO)
        self.assertEqual(resp.reads, len(self.TOPO_BODY) + 1)

    def test_the_body_cap_still_holds_across_pieces(self):
        clock = [1000.0]
        raw = json.dumps({"code": 0, "pad": "a" * (device_list.MAX_BODY_BYTES + 16)}).encode()
        resp = _Trickle(raw, clock, 0.0, piece=8192)
        with patch("device_list.urllib.request.urlopen",
                   lambda req, timeout=0: resp):
            _status, body = device_list._http_json(
                f"http://{CAP_IP}/x", 1.0, now=lambda: clock[0]
            )
        self.assertIsNone(body)

    def test_the_two_lan_get_paths_still_answer_a_trickle_alike(self):
        """The twins the README says these are, asserted rather than assumed.

        This module and lib/miio_discover.py are the repo's only HTTP reads onto
        the LAN, and the whole reason each carries a copy of the other's guards
        is that a peer must not be able to pick the softer one. So the same
        trickling response goes through both readers, and both have to give up
        at the deadline and stop at the cap.
        """
        import miio_discover

        for mod, cap in ((device_list, device_list.MAX_BODY_BYTES),
                         (miio_discover, miio_discover._MAX_BODY_BYTES)):
            with self.subTest(module=mod.__name__):
                clock = [1000.0]
                trickle = _Trickle(self.TOPO_BODY, clock, 0.05)
                self.assertIsNone(
                    mod._read_bounded(trickle, cap, 1000.5, lambda c=clock: c[0])
                )
                self.assertLessEqual(clock[0] - 1000.0, 0.55)
                clock = [1000.0]
                whole = _Trickle(self.TOPO_BODY, clock, 0.0)
                self.assertEqual(
                    mod._read_bounded(whole, cap, 1001.0, lambda c=clock: c[0]),
                    self.TOPO_BODY,
                )
                over = _Trickle(b"x" * (cap + 8), [1000.0], 0.0, piece=8192)
                self.assertGreater(
                    len(mod._read_bounded(over, cap, 1001.0, lambda: 1000.0)), cap
                )
                # And in both, the cap has to bound the memory the read costs
                # and not the number of recvs it took. See _read_bounded.
                self._assert_memory_bounded_by_cap(mod)
                # And neither opener may follow a 3xx or honour a proxy.
                handlers = (mod._NO_REDIRECT_OPENER.handlers
                            if mod is device_list else mod._LAN_OPENER.handlers)
                self.assertTrue(any(isinstance(h, mod._NoRedirect) for h in handlers))
                self.assertFalse(
                    any(isinstance(h, urllib.request.ProxyHandler) for h in handlers)
                )
                self.assertTrue(
                    any(isinstance(h, mod._DeadlineHTTPHandler) for h in handlers)
                )

    # A byte per recv is what a peer trickling fast enough to stay inside the
    # deadline delivers, and read1() returns exactly what one recv brought.
    # Kept well clear of both real caps so the test costs a fraction of a
    # second; the ratio is what is asserted, not the absolute size.
    MEMORY_PROBE_CAP = 200_000
    MEMORY_PROBE_RATIO = 4

    def _assert_memory_bounded_by_cap(self, mod):
        """`cap` must bound the bytes the read costs, not the recvs it took.

        A list of chunks made it the latter: one 34-byte bytes object plus a
        list slot per body byte, i.e. ninety times the cap — 178 MB against
        MAX_BODY_BYTES here, 22 MB against miio_discover's 256 KiB — on a
        request path the shim takes. Four times the cap leaves room for the one
        copy a bytearray plus its final bytes() costs (measured at 2.1x).
        """
        cap = self.MEMORY_PROBE_CAP
        clock = [1000.0]
        one_byte_per_recv = _Trickle(b"x" * cap, clock, 0.0)
        # What this read cost, which is the peak *over the baseline* and not
        # the peak. Three things had to be got right and none of them were:
        #
        #   * start() is a no-op when tracing is already on, and does not
        #     clear the peak it did not set. With tracemalloc already running
        #     -- PYTHONTRACEMALLOC=1 in the environment is all it takes --
        #     this read was charged the high-water mark of every test before
        #     it: measured at 91,924,512 bytes against a 200,000-byte cap,
        #     a failure about the whole suite reported as a failure about one
        #     function.
        #   * reset_peak() alone does not fix it. It sets the peak to the
        #     *current* size, so a process holding the suite's live objects
        #     still reads a peak in the tens of MB before this function has
        #     allocated anything.
        #   * the unconditional stop() turned an outer session off for
        #     everything after it.
        #
        # So: only start what we started, reset the peak, and subtract the
        # baseline. The result is what _read_bounded added, which is the thing
        # the ratio was always about -- MEMORY_PROBE_RATIO is 4 because a
        # bytearray plus its final bytes() measured at 2.1x the cap, and that
        # is a statement about the delta, not about the process.
        was_tracing = tracemalloc.is_tracing()
        if not was_tracing:
            tracemalloc.start()
        try:
            tracemalloc.reset_peak()
            before = tracemalloc.get_traced_memory()[0]
            raw = mod._read_bounded(one_byte_per_recv, cap, 2000.0,
                                    lambda: clock[0])
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            if not was_tracing:
                tracemalloc.stop()
        cost = peak - before
        self.assertEqual(len(raw), cap)
        self.assertEqual(one_byte_per_recv.reads, cap + 1)
        self.assertLess(
            cost, cap * self.MEMORY_PROBE_RATIO,
            f"{mod.__name__}._read_bounded cost {cost} bytes ({peak} peak over "
            f"a {before} baseline) reading a {cap}-byte body one byte at a time",
        )

    def test_the_memory_probe_measures_this_read_and_not_the_suite(self):
        """The same bound, asserted with tracemalloc already running.

        This is how the probe was found to be measuring the wrong number:
        `PYTHONTRACEMALLOC=1 sh scripts/test.sh` reported _read_bounded
        peaking at 91,924,512 bytes against a 200,000-byte cap, because
        start() does not clear a peak it did not set and the peak it read was
        the suite's.

        The ballast stays live for the whole probe, which is the part
        reset_peak() on its own cannot survive: it sets the peak to the
        current size, so held memory is still counted against the read unless
        the baseline is subtracted. It is several times the ratio, so a probe
        measuring the process rather than the read cannot pass this.

        And the session has to survive, because the probe used to stop tracing
        for everything after it.
        """
        outer_was_tracing = tracemalloc.is_tracing()
        if not outer_was_tracing:
            tracemalloc.start()
            self.addCleanup(tracemalloc.stop)
        ballast = bytearray(self.MEMORY_PROBE_CAP * self.MEMORY_PROBE_RATIO * 4)
        try:
            self.assertGreater(
                tracemalloc.get_traced_memory()[0],
                self.MEMORY_PROBE_CAP * self.MEMORY_PROBE_RATIO,
                "the ballast is not held; this case proves nothing",
            )
            self._assert_memory_bounded_by_cap(device_list)
        finally:
            del ballast
        self.assertTrue(tracemalloc.is_tracing(),
                        "the probe stopped a tracemalloc session it did not start")


class RealTricklingPeerTests(EnvBase):
    """The same bound, over a real socket and through the real opener.

    No fake clock and no fake response: an ephemeral 127.0.0.1 listener that
    sends a usable topo_graph one byte at a time, staying inside the per-recv
    timeout the whole way. Before this change `fetch_topo` read it to the end
    and returned it, minutes after the budget it was given.
    """

    def setUp(self):
        super().setUp()
        # The production opener, not the EnvBase tripwire: this case is about
        # what the real stdlib client does with a slow peer.
        urllib.request.urlopen = device_list._STOCK_URLOPEN

    TOPO_BODY = json.dumps({"code": 0, "graph": {"ip": "127.0.0.1"}}).encode()

    def _slow_peer(self, reply: bytes, per_byte: float, fast: int = 0) -> str:
        """A 127.0.0.1 listener that sends `reply` a byte at a time past `fast`.

        Bounded by the reply it has to send, so a client that (as before this
        change) reads to the end finishes rather than hanging the suite.
        """
        srv = socket.socket()
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        srv.listen(4)
        srv.settimeout(0.05)
        stop = threading.Event()

        def loop():
            while not stop.is_set():
                try:
                    conn, _peer = srv.accept()
                except (TimeoutError, OSError):
                    continue
                try:
                    conn.recv(65536)
                    if fast:
                        conn.sendall(reply[:fast])
                    for i in range(fast, len(reply)):
                        if stop.is_set():
                            break
                        conn.sendall(reply[i:i + 1])
                        time.sleep(per_byte)
                except OSError:
                    pass
                finally:
                    conn.close()

        thread = threading.Thread(target=loop, daemon=True)
        thread.start()
        self.addCleanup(thread.join, 10)
        self.addCleanup(stop.set)
        self.addCleanup(srv.close)
        return "127.0.0.1:%d" % srv.getsockname()[1]

    def _reply(self, body: bytes) -> tuple[bytes, int]:
        head = (
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
            b"Content-Length: %d\r\nConnection: close\r\n\r\n" % len(body)
        )
        return head + body, len(head)

    def test_a_trickled_body_is_given_up_on_inside_the_budget(self):
        reply, head = self._reply(self.TOPO_BODY)
        host = self._slow_peer(reply, 0.1, fast=head)
        started = time.monotonic()
        got = fetch_topo(host, 0.5)
        elapsed = time.monotonic() - started
        self.assertIsNone(got)
        self.assertLess(elapsed, 2.0, "the request outlived its whole budget")

    def test_trickled_headers_are_given_up_on_too(self):
        # The half a body cap cannot reach: the status line and the headers
        # arrive before there is a body to bound, and http.client reads them
        # with the socket's timeout per recv. See _DeadlineReader.
        reply, _head = self._reply(self.TOPO_BODY)
        host = self._slow_peer(reply, 0.05)
        started = time.monotonic()
        got = fetch_topo(host, 0.5)
        elapsed = time.monotonic() - started
        self.assertIsNone(got)
        self.assertLess(elapsed, 2.0, "the request outlived its whole budget")

    def test_an_ordinary_reply_still_arrives_through_the_bounded_reader(self):
        # The reader is in the production path, so the ordinary case has to run
        # through it: one prompt reply, parsed, off a real socket.
        reply, _head = self._reply(self.TOPO_BODY)
        host = self._slow_peer(reply, 0.0, fast=len(reply))
        self.assertEqual(fetch_topo(host, 2.0), json.loads(self.TOPO_BODY))

    def test_a_host_named_rather_than_addressed_still_resolves(self):
        # _connect_bounded() does the lookup create_connection used to do, so
        # the ordinary name path has to keep working — including the fallback
        # through the addresses that do not answer, which is what "localhost"
        # on a server bound to 127.0.0.1 exercises when ::1 comes back first.
        reply, _head = self._reply(self.TOPO_BODY)
        port = self._slow_peer(reply, 0.0, fast=len(reply)).split(":")[1]
        self.assertEqual(
            fetch_topo(f"localhost:{port}", 2.0), json.loads(self.TOPO_BODY)
        )

    def test_a_name_lookup_that_spends_the_budget_dials_nothing(self):
        # getaddrinfo takes no timeout, so the lookup cannot be interrupted —
        # it is charged instead. A `production.host` written as a name pointed
        # at a resolver that drops queries used to spend half a minute outside
        # the budget and then open the connection anyway.
        reply, _head = self._reply(self.TOPO_BODY)
        host = self._slow_peer(reply, 0.0, fast=len(reply))
        real_lookup = socket.getaddrinfo
        real_connect = socket.socket.connect
        addr, port = host.split(":")
        connects: list = []

        def slow_lookup(*_a, **_kw):
            time.sleep(0.6)
            return real_lookup(addr, int(port), socket.AF_INET, socket.SOCK_STREAM)

        def record(self, sockaddr):
            connects.append(sockaddr)
            return real_connect(self, sockaddr)

        started = time.monotonic()
        with patch.object(socket, "getaddrinfo", slow_lookup), \
                patch.object(socket.socket, "connect", record):
            got = fetch_topo(f"gw.invalid:{port}", 0.5)
        self.assertIsNone(got)
        self.assertLess(time.monotonic() - started, 2.0)
        self.assertEqual(connects, [],
                         "a budget spent on the lookup still dialled a gateway")


class SecretHygieneTests(EnvBase):
    SECRET_ROW = {
        "ip": "192.168.1.66",
        "mac": "aa:bb:cc:dd:ee:66",
        "name": "leaky",
        "source": "cap",
        "token": "tok-1",
        "Token": "tok-2",
        "token_present": True,
        "ntoken": "tok-3",
        "miot_key": "key-1",
        "bind_key": "key-2",
        "key_material": "key-3",
        "luci_password": "pw-1",
        "passwd": "pw-2",
        "wifi_psk": "psk-1",
        "SECRET": "s-1",
        "credentials": "c-1",
    }
    SECRET_VALUES = ("tok-1", "tok-2", "tok-3", "key-1", "key-2", "key-3",
                     "pw-1", "pw-2", "psk-1", "s-1", "c-1")

    def test_ordinary_fields_are_not_mistaken_for_secrets(self):
        keep = set(device_list._FILL_FIELDS) | {
            "isap", "online", "onlines", "source", "type", "did", "monkey",
        }
        for field in keep:
            self.assertFalse(device_list._is_secret_key(field), field)

    def test_secrets_never_survive_merge_build_or_save(self):
        payload = build(cap_list={"code": 0, "list": [dict(self.SECRET_ROW)]},
                        miio=[dict(self.SECRET_ROW)])
        merged = merge([[dict(self.SECRET_ROW)]])
        self.assertEqual(len(merged), 1)
        payload["devices"].extend(merged)
        # save() also has to strip a secret bolted onto the payload itself.
        payload.update({"token": "tok-1", "miot_key": "key-1"})
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "device_list.json"
            save(payload, path)
            text = path.read_text(encoding="utf-8")
        blob = json.dumps(payload["devices"], ensure_ascii=False) + text
        for value in self.SECRET_VALUES:
            self.assertNotIn(value, blob, value)
        for row in payload["devices"] + merged:
            for key in row:
                self.assertFalse(device_list._is_secret_key(key), key)

    def test_luci_view_of_a_leaky_row_is_clean(self):
        luci = as_luci_devicelist([dict(self.SECRET_ROW)])
        blob = json.dumps(luci, ensure_ascii=False)
        for value in self.SECRET_VALUES:
            self.assertNotIn(value, blob, value)


class NestedSecretTests(EnvBase):
    """The filter was one level deep, and it is the guard for arbitrary shapes.

    _SECRET_PARTS says "rows reach us from inventory.json and from callers", and
    save() applies _drop_secrets to the whole payload as the last thing before
    device_list.json is written — the file the shim renders on its devicelist
    route. A guard against a value nobody in this module chose cannot assume the
    value is flat, and `{"blob": {"token": ...}}` went to disk verbatim.
    """

    TOKEN = "d3adb33fd3adb33fd3adb33fd3adb33f"

    def _saved(self, payload):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "device_list.json"
            save(payload, path)
            text = path.read_text(encoding="utf-8")
            leftovers = [p.name for p in Path(td).iterdir()
                         if p.name != "device_list.json"]
        self.assertEqual(leftovers, [], "save() left a temp file behind")
        return text

    def test_a_secret_nested_in_a_row_does_not_reach_the_snapshot(self):
        text = self._saved({"ok": True, "devices": [
            {"ip": "1.1.1.1", "did": "1", "blob": {"token": self.TOKEN}},
            {"ip": "1.1.1.2", "did": "2", "list": [{"ntoken": self.TOKEN}]},
            {"ip": "1.1.1.3", "did": "3",
             "deep": {"a": {"b": {"luci_password": self.TOKEN}}}},
            {"ip": "1.1.1.4", "did": "4", "pair": [[{"wifi_psk": self.TOKEN}]]},
        ]})
        self.assertNotIn(self.TOKEN, text)

    def test_a_secret_nested_in_the_payload_itself_does_not_either(self):
        text = self._saved({"ok": True, "devices": [],
                            "meta": {"auth": {"token": self.TOKEN}},
                            "trail": [{"bind_key": self.TOKEN}]})
        self.assertNotIn(self.TOKEN, text)

    def test_the_key_rule_is_the_same_at_every_depth(self):
        # Whatever _is_secret_key refuses at the top it refuses nested.
        for key in ("token", "Token", "ntoken", "miot_key", "bind_key",
                    "key_material", "luci_password", "passwd", "wifi_psk",
                    "SECRET", "credentials", "access_token"):
            with self.subTest(key=key):
                scrubbed = device_list._drop_secrets(
                    {"outer": {"inner": {key: self.TOKEN}}})
                self.assertNotIn(self.TOKEN, json.dumps(scrubbed), key)

    def test_ordinary_nested_data_survives(self):
        payload = {"ok": True, "count": 1, "sources": ["topo", "cap"],
                   "devices": [{"ip": "1.1.1.1", "did": "1", "name": "lamp",
                                "onlines": 3, "isap": 1, "online": 1,
                                "extra": {"room": "attic", "floors": [1, 2]}}]}
        got = json.loads(self._saved(payload))
        self.assertEqual(got["sources"], ["topo", "cap"])
        self.assertEqual(got["devices"][0]["extra"],
                         {"room": "attic", "floors": [1, 2]})
        self.assertEqual(got["devices"][0]["name"], "lamp")

    def test_a_row_this_module_builds_is_unchanged_by_the_recursion(self):
        # The four builders write flat scalar columns, so there is nothing to
        # walk: the filter must be exactly what it was for them.
        rows = (flatten_topo({"ip": "192.168.1.1", "name": "gw",
                              "leafs": [{"ip": "192.168.1.2", "name": "leaf"}]})
                + from_cap_devicelist({"code": 0, "list": [
                    {"mac": "aa:bb:cc:dd:ee:01", "ip": "192.168.1.3", "name": "x"}]})
                + from_inventory({"devices": [{"did": "9", "name": "n",
                                               "model": "m"}]})
                + from_miio([{"ip": "192.168.1.4", "did": "8"}]))
        self.assertTrue(rows)
        for row in rows:
            with self.subTest(row=row):
                self.assertEqual(device_list._drop_secrets(row), row)

    def test_a_payload_that_refers_to_itself_is_still_written(self):
        # json.dumps answers this with ValueError("Circular reference
        # detected"), which came straight out of save() -- and refresh() calls
        # save() on every scan, including behind the shim's devicelist route.
        payload = {"ok": True, "devices": []}
        payload["self"] = payload
        text = self._saved(payload)
        got = json.loads(text)
        self.assertIs(got["ok"], True)
        self.assertEqual(got["devices"], [])

    def test_a_payload_nested_past_the_bound_is_still_written(self):
        # And this one was a RecursionError out of the same call.
        deep = cur = {}
        for _ in range(3000):
            cur["n"] = {}
            cur = cur["n"]
        text = self._saved({"ok": True, "devices": [{"ip": "1.1.1.1", "d": deep}]})
        got = json.loads(text)
        self.assertEqual(got["devices"][0]["ip"], "1.1.1.1")

    def test_a_cyclic_payload_is_pruned_rather_than_written_forever(self):
        payload = {"ok": True, "devices": []}
        payload["self"] = payload
        scrubbed = device_list._drop_secrets(payload)
        depth = 0
        cur = scrubbed
        while isinstance(cur, dict) and "self" in cur and cur["self"] is not None:
            cur = cur["self"]
            depth += 1
            self.assertLessEqual(depth, device_list._MAX_SECRET_DEPTH + 1)
        self.assertLessEqual(depth, device_list._MAX_SECRET_DEPTH)

    def test_a_secret_below_the_depth_bound_is_pruned_with_it(self):
        # Nothing survives past the bound, so nothing secret can either.
        deep = cur = {}
        for _ in range(device_list._MAX_SECRET_DEPTH + 50):
            cur["n"] = {}
            cur = cur["n"]
        cur["token"] = self.TOKEN
        self.assertNotIn(self.TOKEN,
                         json.dumps(device_list._drop_secrets({"d": deep})))
        self.assertNotIn(self.TOKEN, self._saved({"ok": True, "devices": [deep]}))

    def test_what_save_writes_is_still_readable_by_load(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "device_list.json"
            payload = {"ok": True, "devices": [{"ip": "1.1.1.1", "did": "1"}]}
            payload["self"] = payload
            save(payload, path)
            got = device_list.load(path)
        self.assertIsInstance(got, dict)
        self.assertEqual(got["devices"], [{"ip": "1.1.1.1", "did": "1"}])

    def test_drop_secrets_still_answers_a_non_dict_with_an_empty_dict(self):
        for value in (None, [], "x", 0, 1.5, True, (), {"a": 1}):
            with self.subTest(value=value):
                got = device_list._drop_secrets(value)
                self.assertIsInstance(got, dict)


class MergeDedupTests(EnvBase):
    def test_same_mac_two_ips_stays_one_row(self):
        rows = merge([
            [{"mac": "aa:bb:cc:dd:ee:02", "ip": "192.168.1.6", "source": "topo"}],
            [{"mac": "aa:bb:cc:dd:ee:02", "ip": "192.168.1.7", "name": "dual",
              "source": "cap"}],
            [{"ip": "192.168.1.7", "model": "yeelink.light", "source": "miio"}],
        ])
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["ip"], "192.168.1.6")
        self.assertEqual(rows[0]["name"], "dual")
        self.assertEqual(rows[0]["model"], "yeelink.light")
        self.assertEqual(rows[0]["source"], "topo+cap+miio")

    def test_distinct_devices_are_not_collapsed(self):
        rows = merge([
            [{"mac": "aa:bb:cc:dd:ee:03", "ip": "192.168.1.8", "source": "topo"}],
            [{"mac": "aa:bb:cc:dd:ee:04", "ip": "192.168.1.9", "source": "topo"}],
            [{"did": "5551212", "name": "lamp", "source": "inventory"}],
        ])
        self.assertEqual(len(rows), 3)

    def test_a_row_naming_two_halves_of_one_device_joins_them(self):
        # The ordinary case: topo reports the mac, inventory.json reports the
        # address, and the CAP devicelist is the first source to carry both.
        # Only the first matching alias used to win, so the other row stayed
        # in the output and one device was listed twice — once per half of its
        # identity, with the second copy missing everything the first had
        # already absorbed.
        rows = merge([
            [{"mac": "aa:bb:cc:dd:ee:05", "name": "by-mac", "source": "topo"}],
            [{"ip": "192.168.1.11", "model": "xiaomi.router.rd08",
              "source": "inventory"}],
            [{"mac": "aa:bb:cc:dd:ee:05", "ip": "192.168.1.11", "source": "cap"}],
        ])
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual(row["mac"], "aa:bb:cc:dd:ee:05")
        self.assertEqual(row["ip"], "192.168.1.11")
        self.assertEqual(row["name"], "by-mac")
        self.assertEqual(row["model"], "xiaomi.router.rd08")
        self.assertEqual(row["source"], "topo+inventory+cap")

    def test_three_halves_join_and_a_later_source_finds_the_survivor(self):
        # mac, ip and did each start out on their own row; the fourth row
        # names all three. A fifth source that mentions only the did has to
        # land on the survivor rather than resurrect a row.
        rows = merge([
            [{"mac": "aa:bb:cc:dd:ee:06", "source": "topo"},
             {"ip": "192.168.1.12", "source": "topo"},
             {"did": "5551213", "source": "topo"}],
            [{"mac": "aa:bb:cc:dd:ee:06", "ip": "192.168.1.12",
              "did": "5551213", "source": "cap"}],
            [{"did": "5551213", "name": "late", "source": "miio"}],
        ])
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["name"], "late")
        self.assertEqual(rows[0]["source"], "topo+cap+miio")

    def test_the_survivor_is_the_row_the_most_trusted_alias_names(self):
        # Alias order is mac, then ip, then did, and it decides which row's
        # values are kept when two of them disagree. Joining must not change
        # that: the mac row's ip is the one that survives.
        rows = merge([
            [{"mac": "aa:bb:cc:dd:ee:07", "ip": "192.168.1.13", "source": "topo"}],
            [{"did": "5551214", "ip": "192.168.1.14", "source": "inventory"}],
            [{"mac": "aa:bb:cc:dd:ee:07", "did": "5551214", "source": "cap"}],
        ])
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["ip"], "192.168.1.13")
        self.assertEqual(rows[0]["did"], "5551214")

    def test_a_joining_row_does_not_merge_unrelated_neighbours(self):
        rows = merge([
            [{"mac": "aa:bb:cc:dd:ee:08", "source": "topo"},
             {"mac": "aa:bb:cc:dd:ee:09", "ip": "192.168.1.16", "source": "topo"}],
            [{"ip": "192.168.1.15", "source": "inventory"}],
            [{"mac": "aa:bb:cc:dd:ee:08", "ip": "192.168.1.15", "source": "cap"}],
        ])
        self.assertEqual(len(rows), 2)
        self.assertEqual(
            sorted(r["mac"] for r in rows),
            ["aa:bb:cc:dd:ee:08", "aa:bb:cc:dd:ee:09"],
        )

    def test_source_labels_never_repeat_when_rows_are_folded(self):
        rows = merge([
            [{"mac": "aa:bb:cc:dd:ee:0a", "source": "topo"}],
            [{"ip": "192.168.1.17", "source": "topo"}],
            [{"mac": "aa:bb:cc:dd:ee:0a", "ip": "192.168.1.17", "source": "topo"}],
        ])
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["source"], "topo")

    def test_two_macs_on_one_address_stay_two_devices(self):
        # The mirror image of test_same_mac_two_ips_stays_one_row, and the
        # same rule: mac is the authority, ip is only consulted when there is
        # no mac. A stale topo row and a live devicelist row after a DHCP
        # reassignment share an address and are not one device — they used to
        # merge on the ip alias, and _fill() folded one device's name and
        # model onto the other's.
        rows = merge([
            [{"mac": "aa:bb:cc:dd:ee:20", "ip": "192.168.1.30",
              "name": "old-tenant", "model": "yeelink.light", "source": "topo"}],
            [{"mac": "aa:bb:cc:dd:ee:21", "ip": "192.168.1.30",
              "name": "new-tenant", "source": "cap"}],
        ])
        self.assertEqual(len(rows), 2)
        by_mac = {r["mac"]: r for r in rows}
        self.assertEqual(by_mac["aa:bb:cc:dd:ee:20"]["name"], "old-tenant")
        self.assertEqual(by_mac["aa:bb:cc:dd:ee:21"]["name"], "new-tenant")
        self.assertNotIn("model", by_mac["aa:bb:cc:dd:ee:21"])

    def test_two_dids_on_one_address_stay_two_devices(self):
        rows = merge([
            [{"did": "5551220", "ip": "192.168.1.31", "source": "inventory"}],
            [{"did": "5551221", "ip": "192.168.1.31", "source": "miio"}],
        ])
        self.assertEqual(len(rows), 2)

    def test_a_row_with_no_mac_still_joins_one_that_has_one(self):
        # The conflict rule must only fire when both rows carry the field:
        # inventory.json routinely has no mac, and that is the merge this
        # module is for.
        rows = merge([
            [{"mac": "aa:bb:cc:dd:ee:22", "ip": "192.168.1.32", "source": "topo"}],
            [{"ip": "192.168.1.32", "name": "named", "source": "inventory"}],
        ])
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["name"], "named")
        self.assertEqual(rows[0]["mac"], "aa:bb:cc:dd:ee:22")

    def test_a_conflicting_row_is_not_folded_into_a_survivor_either(self):
        # The transitive fold has to apply the same rule: a row reached
        # through the ip alias must not be merged into one reached through
        # the mac alias when the two disagree about the device.
        rows = merge([
            [{"mac": "aa:bb:cc:dd:ee:23", "source": "topo"}],
            [{"ip": "192.168.1.33", "did": "5551222", "source": "inventory"}],
            [{"mac": "aa:bb:cc:dd:ee:23", "ip": "192.168.1.33",
              "did": "5551223", "source": "cap"}],
        ])
        self.assertEqual(len(rows), 2)
        dids = sorted(str(r.get("did") or "") for r in rows)
        self.assertEqual(dids, ["5551222", "5551223"])

    def test_a_conflicting_row_does_not_take_an_alias_off_the_row_it_lost_to(self):
        # A row kept apart by _conflicts() still claimed the alias it collided
        # on, so a later source following that alias landed on the wrong row.
        # What a DHCP lease that changed hands looks like with a stale source
        # still in play: the live topo row, a stale row for the old lease
        # holder, and the miio hello for the live device again by did. The
        # third row shares nothing with the stale row's mac and should have
        # merged cleanly into the first — it followed the stolen ip alias to
        # the stale row instead, disagreed with it on did, and became a third
        # row, so one device was listed twice and its did was on neither half.
        rows = merge([
            [{"mac": "aa:bb:cc:dd:ee:25", "ip": "192.168.1.35", "name": "live",
              "source": "topo"}],
            [{"mac": "aa:bb:cc:dd:ee:26", "ip": "192.168.1.35", "did": "5551224",
              "source": "cap"}],
            [{"ip": "192.168.1.35", "did": "5551225", "source": "miio"}],
        ])
        self.assertEqual(len(rows), 2)
        by_mac = {r["mac"]: r for r in rows}
        live = by_mac["aa:bb:cc:dd:ee:25"]
        self.assertEqual(live["name"], "live")
        self.assertEqual(live["did"], "5551225")
        self.assertEqual(live["source"], "topo+miio")
        self.assertEqual(by_mac["aa:bb:cc:dd:ee:26"]["did"], "5551224")

    def test_two_rows_that_agree_merge_even_past_a_row_they_both_conflict_with(self):
        # Only the first claim on an alias used to be reachable, so whether two
        # rows merged depended on a third row neither shares a field with.
        # R holds ip:.35. B disagrees with R on mac and becomes its own row; A
        # disagrees with R on mac too, so it also became its own row -- even
        # though A and B contradict nothing and, with R absent, are one device.
        # R disagrees with the CAP row on did and with the miio row on mac, so
        # it is correctly apart from both. The CAP row and the miio row
        # contradict nothing: the CAP row has no mac, the miio row has no did.
        rows = merge([
            [{"mac": "aa:bb:cc:dd:ee:27", "ip": "192.168.1.35",
              "did": "5551200", "source": "topo"}],
            [{"ip": "192.168.1.35", "did": "5551226", "name": "cap-row",
              "source": "cap"}],
            [{"mac": "aa:bb:cc:dd:ee:28", "ip": "192.168.1.35",
              "model": "yeelink.light", "source": "miio"}],
        ])
        self.assertEqual(len(rows), 2)
        joined = [r for r in rows if str(r.get("did") or "") == "5551226"]
        self.assertEqual(len(joined), 1)
        self.assertEqual(joined[0]["name"], "cap-row")
        self.assertEqual(joined[0]["model"], "yeelink.light")
        self.assertEqual(joined[0]["mac"], "aa:bb:cc:dd:ee:28")
        self.assertEqual(joined[0]["source"], "cap+miio")

    def test_whether_two_rows_merge_does_not_depend_on_an_unrelated_third(self):
        # The principle stated directly: merge() is order-sensitive by design
        # only in *which* row survives, never in *whether* a merge happens. The
        # pair merges on its own, so it must merge with the stale row present
        # too.
        pair = [
            [{"ip": "192.168.1.36", "did": "5551227", "name": "cap-row",
              "source": "cap"}],
            [{"mac": "aa:bb:cc:dd:ee:29", "ip": "192.168.1.36", "source": "miio"}],
        ]
        alone = merge([list(g) for g in pair])
        self.assertEqual(len(alone), 1)
        # A stale row on the same address that disagrees with both halves: on
        # did with the CAP row, on mac with the miio row.
        stale = [{"mac": "aa:bb:cc:dd:ee:2a", "ip": "192.168.1.36",
                  "did": "5551299", "source": "topo"}]
        with_third = merge([list(stale)] + [list(g) for g in pair])
        self.assertEqual(len(with_third), 2)
        joined = [r for r in with_third if str(r.get("did") or "") == "5551227"]
        self.assertEqual(len(joined), 1)
        self.assertEqual(joined[0]["mac"], "aa:bb:cc:dd:ee:29")

    def test_an_alias_is_only_followed_to_a_bounded_number_of_rows(self):
        # The rows behind the first claim can only be rows that pairwise
        # conflict, and a MAX_TOPO_NODES topo can put thousands of them on one
        # address. Walking all of them would be the O(n**2) scan
        # coalesce_ap_pairs() is bucketed to avoid, on the same request path.
        n = device_list._MAX_ALIAS_CLAIMS * 40
        rows = merge([[{"mac": "%012x" % i, "ip": "192.168.1.37"}
                       for i in range(1, n + 1)]])
        # Every distinct NIC is still its own row: the cap bounds the search,
        # not the output.
        self.assertEqual(len(rows), n)
        self.assertEqual(
            len({device_list._mac_key(r.get("mac")) for r in rows}), n
        )

    def test_repeated_claims_on_one_alias_do_not_fill_the_bound(self):
        # remember() is called several times per merge with overlapping alias
        # sets, so a survivor must be recorded once per alias rather than once
        # per call: listing it repeatedly would spend the claim bound on one row
        # and shut the later ones out of the walk. More sources than the bound,
        # all describing one device, still collapse to one row.
        sources = [f"s{i}" for i in range(device_list._MAX_ALIAS_CLAIMS * 3)]
        rows = merge([
            [{"mac": "aa:bb:cc:dd:ee:2c", "ip": "192.168.1.39", "source": s}]
            for s in sources
        ])
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["source"], "+".join(sources))

    def test_mac_case_does_not_create_a_conflict(self):
        rows = merge([
            [{"mac": "AA:BB:CC:DD:EE:24", "ip": "192.168.1.34", "source": "topo"}],
            [{"mac": "aa:bb:cc:dd:ee:24", "name": "same-nic", "source": "cap"}],
        ])
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["name"], "same-nic")

    def test_the_output_holds_no_two_rows_with_the_same_alias(self):
        # The invariant the join exists for, stated directly: after a merge no
        # mac, ip or did may appear on two rows.
        rows = merge([
            [{"mac": "aa:bb:cc:dd:ee:0b", "source": "topo"},
             {"ip": "192.168.1.18", "source": "topo"},
             {"did": "5551215", "source": "topo"}],
            [{"mac": "aa:bb:cc:dd:ee:0b", "ip": "192.168.1.18", "source": "cap"}],
            [{"ip": "192.168.1.18", "did": "5551215", "source": "miio"}],
        ])
        seen: dict[str, dict] = {}
        for row in rows:
            for alias in device_list._alias_keys(row):
                self.assertNotIn(alias, seen, f"{alias} is on two rows")
                seen[alias] = row
        self.assertEqual(len(rows), 1)


class PlaceholderMacTests(EnvBase):
    """00:00:00:00:00:00 is "no mac", and it was read as one device's address.

    Every source in the module ends its mac field with
    `_str(item.get("mac")).lower()` and nothing checked the result was an
    address, so the alias built from it made all of topo's mac-less nodes one
    device — they left `xh devices` and the shim devicelist entirely — while
    also making a mac-less row *disagree* with the row that had the real
    address, which listed one device twice.
    """

    UNSPEC = "00:00:00:00:00:00"

    def test_mac_key_accepts_an_address_in_any_separator_style(self):
        for written in ("aa:bb:cc:dd:ee:01", "AA-BB-CC-DD-EE-01", "aabbccddee01",
                        "aabb.ccdd.ee01", "  aa:bb:cc:dd:ee:01  "):
            self.assertEqual(device_list._mac_key(written), "aabbccddee01", written)

    def test_mac_key_refuses_what_is_not_one_devices_address(self):
        for junk in (self.UNSPEC, "ff:ff:ff:ff:ff:ff", "FF-FF-FF-FF-FF-FF",
                     "unknown", "N/A", "-", "", "0", None, 0, [], {},
                     "aa:bb:cc:dd:ee", "aa:bb:cc:dd:ee:01:02", "aa:bb:cc:dd:ee:zz"):
            self.assertEqual(device_list._mac_key(junk), "", repr(junk))

    def test_three_nodes_with_no_mac_stay_three_devices(self):
        # The reported case, through the real topo parser: a CAP that has no
        # mac for its leafs reports the unspecified address for each, and all
        # three used to merge into whichever arrived first.
        rows = merge([flatten_topo({"graph": {
            "ip": "192.168.1.1", "mac": "aa:bb:cc:dd:ee:01", "name": "gw",
            "leafs": [
                {"ip": "192.168.1.5", "name": "lamp", "mac": self.UNSPEC},
                {"ip": "192.168.1.6", "name": "plug", "mac": self.UNSPEC},
                {"ip": "192.168.1.7", "name": "vacuum", "mac": self.UNSPEC},
            ],
        }})])
        self.assertEqual([r["name"] for r in rows], ["gw", "lamp", "plug", "vacuum"])

    def test_the_broadcast_address_does_not_join_devices_either(self):
        rows = merge([[
            {"mac": "ff:ff:ff:ff:ff:ff", "ip": "192.168.1.5", "name": "a"},
            {"mac": "ff:ff:ff:ff:ff:ff", "ip": "192.168.1.6", "name": "b"},
        ]])
        self.assertEqual(sorted(r["name"] for r in rows), ["a", "b"])

    def test_a_placeholder_does_not_disagree_with_the_real_address(self):
        # The mirror failure out of the same unchecked field: read as an
        # address, the placeholder conflicted with every real mac, so the topo
        # row and the CAP row for one device stayed apart.
        rows = merge([
            [{"mac": self.UNSPEC, "ip": "192.168.1.5", "name": "lamp",
              "source": "topo"}],
            [{"mac": "aa:bb:cc:dd:ee:09", "ip": "192.168.1.5",
              "model": "yeelink.light", "source": "cap"}],
        ])
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["name"], "lamp")
        self.assertEqual(rows[0]["model"], "yeelink.light")
        self.assertEqual(rows[0]["source"], "topo+cap")

    def test_the_merged_row_shows_the_real_address_not_the_placeholder(self):
        # _fill() only replaced a *blank* mac, so the survivor kept displaying
        # 00:00:00:00:00:00 in the column an operator reads while a row that
        # had just folded into it carried the address.
        rows = merge([
            [{"mac": self.UNSPEC, "ip": "192.168.1.5", "source": "topo"}],
            [{"mac": "aa:bb:cc:dd:ee:0b", "ip": "192.168.1.5", "source": "cap"}],
        ])
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["mac"], "aa:bb:cc:dd:ee:0b")

    def test_one_nic_written_two_ways_is_one_row(self):
        rows = merge([
            [{"mac": "AA:BB:CC:DD:EE:0A", "ip": "192.168.1.8", "name": "by-colon",
              "source": "topo"}],
            [{"mac": "aa-bb-cc-dd-ee-0a", "model": "m1", "source": "cap"}],
            [{"mac": "aabbccddee0a", "did": "5551230", "source": "miio"}],
        ])
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["name"], "by-colon")
        self.assertEqual(rows[0]["model"], "m1")
        self.assertEqual(rows[0]["did"], "5551230")

    def test_a_row_whose_only_identity_is_a_placeholder_is_dropped(self):
        # merge() documents "Drop entries with no ip, no mac, and no did", and
        # a row carrying only the unspecified address has none of the three.
        # It used to be merged onto an unrelated placeholder row instead,
        # which put its name on whichever device came first.
        rows = merge([[
            {"mac": self.UNSPEC, "ip": "192.168.1.5", "name": "real"},
            {"mac": self.UNSPEC, "name": "identity-less"},
        ]])
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["name"], "real")

    def test_two_real_macs_on_one_address_are_still_two_devices(self):
        # _mac_key must not weaken the rule it is folded into.
        rows = merge([
            [{"mac": "aa:bb:cc:dd:ee:20", "ip": "192.168.1.30", "name": "old"}],
            [{"mac": "aa:bb:cc:dd:ee:21", "ip": "192.168.1.30", "name": "new"}],
        ])
        self.assertEqual(sorted(r["name"] for r in rows), ["new", "old"])

    def test_an_ap_pair_prefers_the_inventory_address_over_a_placeholder(self):
        rows = coalesce_ap_pairs(
            [
                {"ip": "192.168.1.30", "mac": self.UNSPEC, "isap": 1,
                 "model": "xiaomi.router.rp03", "source": "topo"},
                {"did": RP03_DID, "mac": "aa:bb:cc:dd:ee:30", "name": "study",
                 "model": "xiaomi.router.rp03", "source": "inventory"},
            ],
            cap_host="192.168.1.202",
        )
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["mac"], "aa:bb:cc:dd:ee:30")
        self.assertEqual(rows[0]["did"], RP03_DID)

    def test_build_keeps_mac_less_topo_leafs_apart_end_to_end(self):
        # The reachable path: a CAP topo has an address for every leaf and a
        # did for almost none, so the placeholder mac was the only alias those
        # rows had in common -- and it was the same one. This is what `xh
        # devices` and the shim's devicelist route are built from.
        payload = build(topo={"code": 0, "graph": {
            "ip": CAP_IP, "mac": "aa:bb:cc:dd:ee:01", "name": "gw",
            "leafs": [
                {"ip": "192.168.1.5", "name": "lamp", "mac": self.UNSPEC},
                {"ip": "192.168.1.6", "name": "plug", "mac": self.UNSPEC},
                {"ip": "192.168.1.7", "name": "vacuum", "mac": self.UNSPEC},
            ],
        }})
        self.assertEqual(payload["count"], 4)
        # Address order, and the gateway is .202.
        self.assertEqual([r["name"] for r in payload["devices"]],
                         ["lamp", "plug", "vacuum", "gw"])
        # And through the renderer the shim actually serves.
        served = as_luci_devicelist(payload["devices"])
        self.assertEqual([r["name"] for r in served["list"]],
                         ["lamp", "plug", "vacuum", "gw"])

    def test_no_two_output_rows_share_a_real_mac(self):
        # The invariant stated directly. A placeholder is not a mac, so rows
        # that carry one are exempt: what must never happen is two rows
        # claiming one NIC.
        rows = merge([
            [{"mac": self.UNSPEC, "ip": "192.168.1.5", "name": "a"},
             {"mac": self.UNSPEC, "ip": "192.168.1.6", "name": "b"},
             {"mac": "aa:bb:cc:dd:ee:40", "ip": "192.168.1.7"}],
            [{"mac": "AA-BB-CC-DD-EE-40", "ip": "192.168.1.8", "name": "same-nic"},
             {"mac": self.UNSPEC, "ip": "192.168.1.9", "name": "c"}],
        ])
        seen: set[str] = set()
        for row in rows:
            key = device_list._mac_key(row.get("mac"))
            if not key:
                continue
            self.assertNotIn(key, seen, f"{key} is on two rows")
            seen.add(key)
        # The three placeholder rows stay apart; the two spellings of ...:40
        # are one row, and _fill() gives it the name the second one carried.
        self.assertEqual(sorted(r.get("name", "") for r in rows),
                         ["a", "b", "c", "same-nic"])
        self.assertEqual(sorted(seen), ["aabbccddee40"])


class RowLabelTests(EnvBase):
    """`xh devices` prints one line per device; a name must not add or hide one.

    Every label came through device_list._str(), which strips outer whitespace and nothing
    else, so the two fields nobody types — name and model — could rewrite the
    table they were printed in. flatten_topo() and from_cap_devicelist() build
    them out of the gateway's HTTP bodies, so the value arrives over the LAN.
    """

    def _table(self, rows):
        """The lines `xh devices` would print for `rows`."""
        return [f"{device_list._str(r.get('ip')) or '-'}  {device_list._str(r.get('name')) or '-'}  "
                f"{device_list._str(r.get('source')) or '-'}" for r in rows]

    def test_a_newline_in_a_name_cannot_forge_a_row(self):
        rows = from_inventory({"devices": [
            {"id": "1", "ip": "192.168.1.9",
             "name": "lamp\nFAKEROW 10.0.0.1  evil  topo"},
        ]})
        table = self._table(rows)
        self.assertEqual(len(table), 1)
        self.assertNotIn("\n", table[0])
        self.assertNotIn("10.0.0.1", table[0].split("  ")[0])

    def test_a_carriage_return_cannot_hide_the_row_it_is_on(self):
        # "\r" returns the cursor to column 0, so "plug\rHIDDEN" overwrites the
        # address of a device that really is on the LAN.
        rows = from_inventory({"devices": [
            {"id": "1", "ip": "192.168.1.10", "name": "plug\rHIDDEN"}]})
        self.assertNotIn("\r", rows[0]["name"])
        self.assertIn("192.168.1.10", self._table(rows)[0])

    def test_an_escape_sequence_does_not_reach_the_terminal(self):
        rows = from_inventory({"devices": [
            {"id": "1", "ip": "192.168.1.11", "name": "vac\x1b[2J\x1b[31mRED"}]})
        self.assertNotIn("\x1b", rows[0]["name"])

    def test_every_control_character_is_dropped_from_a_label(self):
        raw = "".join(chr(c) for c in list(range(0x20)) + [0x7f])
        rows = from_inventory({"devices": [
            {"id": "1", "ip": "192.168.1.9", "name": f"a{raw}b",
             "model": f"m{raw}2"}]})
        self.assertEqual(rows[0]["name"], "ab")
        self.assertEqual(rows[0]["model"], "m2")

    def test_the_line_enders_outside_the_c0_block_go_too(self):
        # \x00-\x1f\x7f is not the whole set. python ends a line at \x85,
        # \u2028 and \u2029 as well — str.splitlines() splits on all three —
        # and so does most of what reads a table or a container log. This is
        # the same charset lib/miio_info.py _field() applies to the did, model
        # and mac of the same identity, lib/identity_store.py refuses on
        # submit, and luci/luci_shim.py strips from its own log lines; the two
        # label readers claimed it and had the narrow set. The rest of C1 goes
        # with them: nothing legitimate in a device name is in \x80-\x9f.
        for sep in ("\x85", "\u2028", "\u2029", "\x80", "\x9f"):
            with self.subTest(sep=repr(sep)):
                rows = from_inventory({"devices": [{
                    "id": "1",
                    "ip": f"192.168.1.9{sep}FORGED 10.0.0.1  ghost  x",
                    "name": f"lamp{sep}FAKEROW 10.0.0.1  evil  topo",
                    "model": f"xiaomi.router.rd08{sep}m",
                }]})
                for field in ("ip", "name", "model"):
                    self.assertNotRegex(rows[0][field], sep, field)
                for line in self._table(rows):
                    self.assertEqual(len(line.splitlines()), 1, repr(line))

    def test_a_label_is_bounded(self):
        rows = from_inventory({"devices": [
            {"id": "1", "ip": "192.168.1.9", "name": "x" * 5000,
             "model": "y" * 5000}]})
        self.assertEqual(len(rows[0]["name"]), device_list._MAX_LABEL)
        self.assertEqual(len(rows[0]["model"]), device_list._MAX_LABEL)

    def test_the_topo_body_off_the_wire_is_read_the_same_way(self):
        rows = flatten_topo({"code": 0, "graph": {
            "ip": "192.168.1.202", "name": "cap", "hardware": "RD08",
            "leafs": [{"ip": "192.168.1.9",
                       "name": "gw\nFORGED 10.0.0.1  evil  cap",
                       "hardware": "RD08\r", "locale": "hall\ttab",
                       "link_type": "wired\n"}]}})
        table = self._table(rows)
        self.assertEqual(len(table), 2)
        for line in table:
            self.assertNotIn("\n", line)
        leaf = [r for r in rows if r["ip"] == "192.168.1.9"][0]
        for field in ("name", "hardware", "locale", "link_type", "model",
                      "hostname"):
            self.assertNotRegex(leaf[field], r"[\x00-\x1f\x7f]", field)

    def test_the_cap_devicelist_body_is_read_the_same_way(self):
        row = from_cap_devicelist({"list": [{
            "mac": "aa:bb:cc:dd:ee:01", "ip": "192.168.1.9",
            "name": "n\x1b[2J", "hostname": "h\n2", "model": "m\r3"}]})[0]
        for field in ("name", "hostname", "model"):
            self.assertNotRegex(row[field], r"[\x00-\x1f\x7f]", field)

    def test_miio_rows_are_read_the_same_way(self):
        row = from_miio([{"ip": "192.168.1.9", "did": "5551230",
                          "name": "n\n2", "model": "m\r3"}])[0]
        self.assertEqual(row["name"], "n2")
        self.assertEqual(row["model"], "m3")

    def test_a_readable_name_is_untouched(self):
        rows = from_inventory({"devices": [
            {"id": "1", "ip": "192.168.1.13", "name": "客厅灯",
             "model": "xiaomi.router.rd08"}]})
        self.assertEqual(rows[0]["name"], "客厅灯")
        self.assertEqual(rows[0]["model"], "xiaomi.router.rd08")
        # model still drives the router classification it always did.
        self.assertEqual(rows[0]["isap"], 1)

    def test_a_numeric_name_still_reads_as_its_digits(self):
        rows = from_inventory({"devices": [
            {"id": "1", "ip": "192.168.1.9", "name": 42, "model": 7}]})
        self.assertEqual(rows[0]["name"], "42")
        self.assertEqual(rows[0]["model"], "7")

    def test_a_container_is_not_coerced_into_a_name(self):
        # `str({"a": 1})` is "{'a': 1}", which is not a name anybody wrote.
        rows = from_inventory({"devices": [
            {"id": "1", "ip": "192.168.1.9", "name": {"a": 1},
             "model": ["x"]}]})
        self.assertEqual(rows[0]["name"], "")
        self.assertEqual(rows[0]["model"], "")

    def test_this_module_agrees_with_miio_discover_about_these_fields(self):
        # Both read name and model out of the same inventory.json, and both
        # print them as a column. miio_discover._label returns None to mean
        # "leave the discovered row alone"; here an absent label is "".
        import miio_discover
        for value in ("a\nb", "a\rb", "a\tb", "\x1b[2J", "x" * 300, "客厅",
                      5, 5.5, "", "  s  ", "\x7f", "ok"):
            with self.subTest(value=repr(value)[:24]):
                self.assertEqual(device_list._label(value),
                                 miio_discover._label(value) or "")

    def test_a_label_never_raises_on_a_shape_it_did_not_choose(self):
        for value in (None, True, False, 0, -1, 1 << 200, float("nan"),
                      float("inf"), b"", bytearray(b"\xff"), [], {}, (), set(),
                      frozenset(), object(), "\ud800", "\ufeff"):
            with self.subTest(value=repr(value)[:24]):
                self.assertIsInstance(device_list._label(value), str)

    def test_an_ip_cannot_forge_a_row_either(self):
        # The other column of the same line. A topo leaf whose ip carries a
        # newline printed as two rows, the second reading as a device at an
        # address nothing had answered from.
        rows = flatten_topo({"code": 0, "graph": {
            "ip": "192.168.1.202", "name": "cap", "hardware": "RD08",
            "leafs": [{"ip": "192.168.1.9\nFORGED 10.0.0.1  ghost  topo",
                       "name": "gw"},
                      {"ip": "192.168.1.10\rHIDDEN", "name": "plug"},
                      {"ip": "\x1b[2J192.168.1.11", "name": "esc"}]}})
        table = self._table(rows)
        self.assertEqual(len(table), 4)
        for line in table:
            self.assertNotRegex(line, r"[\x00-\x1f\x7f]")

    def test_an_ip_is_bounded(self):
        rows = flatten_topo({"code": 0, "graph": {
            "ip": "1" * 4000, "name": "x", "hardware": "RD08"}})
        self.assertEqual(len(rows[0]["ip"]), device_list._MAX_ADDR)

    def test_the_ip_of_every_source_is_read_the_same_way(self):
        forged = "192.168.1.9\nFORGED 10.0.0.1  ghost  x"
        for label, rows in (
            ("cap", from_cap_devicelist({"list": [
                {"mac": "aa:bb:cc:dd:ee:01", "ip": forged,
                 "parent": "192.168.1.202\nP"}]})),
            ("cap-nested", from_cap_devicelist({"list": [
                {"mac": "aa:bb:cc:dd:ee:02", "onip": [{"ip": forged}]}]})),
            ("inventory", from_inventory({"devices": [
                {"id": "1", "ip": forged}]})),
            ("miio", from_miio([{"ip": forged, "did": "5551230"}])),
        ):
            with self.subTest(source=label):
                for field in ("ip", "onip", "parent"):
                    self.assertNotRegex(device_list._str(rows[0].get(field)),
                                        r"[\x00-\x1f\x7f]", field)

    def test_an_ordinary_address_is_untouched_and_still_sorts_numerically(self):
        # _addr sanitizes; it does not validate. _ip_sort_key documents that
        # this field may hold a hostname or an IPv6 literal, and merge() keys
        # identity on it, so no legitimate spelling may change.
        for value, group in (("192.168.1.9", 1), ("192.168.1.202", 1),
                             ("fe80::1", 2), ("router.local", 2), ("", 0)):
            with self.subTest(value=value):
                self.assertEqual(device_list._addr(value), value)
                self.assertEqual(
                    device_list._ip_sort_key(device_list._addr(value))[0], group)

    def test_addr_never_raises_on_a_shape_it_did_not_choose(self):
        for value in (None, True, 0, 1 << 200, float("nan"), float("inf"),
                      b"", bytearray(b"\xff"), [], {}, (), set(), object(),
                      "\ud800"):
            with self.subTest(value=repr(value)[:24]):
                self.assertIsInstance(device_list._addr(value), str)

    def test_the_saved_snapshot_carries_no_control_characters(self):
        # The shim renders this file on its devicelist route, so the labels
        # that reach the panel are the ones that were stored.
        payload = build(
            topo={"code": 0, "graph": {"ip": "192.168.1.202", "name": "cap\n1",
                                       "hardware": "RD08"}},
            inventory={"devices": [{"id": "1", "ip": "192.168.1.9\nFORGED",
                                    "name": "lamp\rX", "model": "m\x1b[2J"}]},
        )
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "device_list.json"
            save(payload, path)
            text = path.read_text(encoding="utf-8")
            stored = load(path)
        # No raw control character, and none smuggled back as a JSON escape.
        for bad in ("\\u001b", "\\r", "\\n\\", "\\u000a"):
            self.assertNotIn(bad, text, bad)
        for row in stored.get("devices", []):
            for field in ("name", "model", "hostname", "ip", "onip", "parent",
                          "locale", "hardware", "link_type"):
                self.assertNotRegex(device_list._str(row.get(field)), r"[\x00-\x1f\x7f]",
                                    f"{field} in {row}")


class MergeInvariantTests(EnvBase):
    """The properties merge() holds for any input, checked over random ones.

    Every bug fixed in this function so far was a specific arrangement of rows
    on one address or one mac, found one shape at a time. These are the rules
    those shapes were all violating, stated once and checked against a seeded
    generator so the next arrangement is caught without being guessed first.

    Deterministic on purpose: the seed range is fixed, so a failure names an
    input that can be replayed rather than a flake.
    """

    SEEDS = 3000
    MACS = ("aa:bb:cc:dd:ee:00", "aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02")
    # A value in the mac field that is not one device's address. _mac_key() has
    # to read all of these as the absent field they stand for.
    NON_MACS = ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff", "unknown", "")
    IPS = ("192.168.1.9", "192.168.1.10", "192.168.1.11")
    DIDS = ("5551230", "5551231", "5551232")

    def _row(self, rng):
        row = {"source": rng.choice(("topo", "cap", "miio", "inventory"))}
        pick = rng.random()
        if pick < 0.5:
            row["mac"] = rng.choice(self.MACS)
        elif pick < 0.75:
            row["mac"] = rng.choice(self.NON_MACS)
        if rng.random() < 0.8:
            row["ip"] = rng.choice(self.IPS)
        if rng.random() < 0.5:
            row["did"] = rng.choice(self.DIDS)
        if rng.random() < 0.4:
            row["name"] = f"n{rng.randrange(4)}"
        if rng.random() < 0.2:
            row["token"] = "SECRET"
        return row

    def _parts(self, seed):
        rng = random.Random(seed)
        return [[self._row(rng) for _ in range(rng.randrange(0, 4))]
                for _ in range(rng.randrange(1, 4))]

    def test_agreeing_rows_never_both_survive_sharing_an_alias(self):
        # The rule merge() implements, as a property of its output: two rows
        # both survive while sharing an alias only when _conflicts() has
        # decided they are different devices. Every "one device listed twice"
        # bug in this function's history is a violation of this line.
        for seed in range(self.SEEDS):
            parts = self._parts(seed)
            rows = merge(parts)
            for i, first in enumerate(rows):
                for second in rows[i + 1:]:
                    shared = (set(device_list._alias_keys(first))
                              & set(device_list._alias_keys(second)))
                    if shared and not device_list._conflicts(first, second):
                        self.fail(
                            f"seed {seed}: rows agree but both survive sharing "
                            f"{sorted(shared)}\n  {first}\n  {second}\n"
                            f"  input {parts}"
                        )

    def test_no_nic_and_no_did_ever_leaves_the_list(self):
        # A merge joins rows; it must never drop the identity of one. This is
        # the invariant the placeholder mac broke -- three devices went in and
        # one row came out, so two NICs left the list entirely.
        for seed in range(self.SEEDS):
            parts = self._parts(seed)
            flat = [row for group in parts for row in group]
            rows = merge(parts)
            for field, key in (("mac", device_list._mac_key),
                               ("did", lambda v: str(v or "").strip())):
                went_in = {key(r.get(field)) for r in flat} - {""}
                came_out = {key(r.get(field)) for r in rows} - {""}
                self.assertEqual(
                    went_in - came_out, set(),
                    f"seed {seed}: {field} left the list\n  input {parts}\n"
                    f"  output {rows}",
                )

    def test_a_merge_never_invents_a_row_or_carries_a_credential(self):
        for seed in range(self.SEEDS):
            parts = self._parts(seed)
            flat = [row for group in parts for row in group]
            rows = merge(parts)
            self.assertLessEqual(len(rows), len(flat), f"seed {seed}")
            for row in rows:
                # Every surviving row has an identity: merge() documents that
                # it drops entries with no ip, no mac and no did.
                self.assertTrue(device_list._alias_keys(row),
                                f"seed {seed}: identity-less row {row}")
                for key in row:
                    low = key.lower()
                    self.assertFalse(
                        any(part in low for part in device_list._SECRET_PARTS),
                        f"seed {seed}: {key} reached the snapshot",
                    )

    def test_the_output_is_always_in_the_documented_order(self):
        for seed in range(self.SEEDS):
            rows = merge(self._parts(seed))
            self.assertEqual(rows, sorted(rows, key=device_list._row_sort_key),
                             f"seed {seed}")

    def test_merge_never_raises_on_a_shape_it_did_not_choose(self):
        # build() reaches this from a hand-edited device_list.json or
        # inventory.json, so the argument is not always a list of lists of
        # dicts.
        for parts in (None, 5, "abc", {}, object(), [None], [5], ["ab"],
                      [[None]], [[5]], [[[]]], [{}], [[{"mac": None}]],
                      [[{"ip": []}]], [[{"did": {}}]], ((),), [()],
                      [[{"mac": float("nan")}]], [[{"ip": float("inf")}]]):
            with self.subTest(parts=repr(parts)[:40]):
                out = merge(parts)
                self.assertIsInstance(out, list)

    def test_the_order_a_group_arrives_in_never_changes_the_result(self):
        # merge() states the rule: "which row survives a merge may depend on
        # arrival order, whether one happens must not". The order a gateway
        # lists its devices in is not this module's to fix, so the same rows in
        # a different order have to come out as the same devices -- and as the
        # same rows, since the output is sorted by content.
        for seed in range(self.SEEDS):
            rng = random.Random(seed)
            group = [self._row(rng) for _ in range(rng.randrange(2, 6))]
            want = merge([[dict(r) for r in group]])
            for _ in range(6):
                shuffled = [dict(r) for r in group]
                rng.shuffle(shuffled)
                self.assertEqual(
                    merge([shuffled]), want,
                    f"seed {seed}: shuffling one group changed the answer\n"
                    f"  group {group}",
                )

    def test_the_four_rows_a_reordered_lease_used_to_split(self):
        # The exact arrangement that came out as two devices or as three
        # depending on which of the two rows on .9 the gateway sent first. See
        # merge()'s `claimants` and _row_rank(). Two devices hold one address (a
        # DHCP lease that changed hands), one row carries a mac for the second
        # of them, and one carries a mac and no did at all.
        rows = [
            {"ip": "192.168.1.9", "did": "111", "source": "topo"},
            {"ip": "192.168.1.9", "did": "222", "source": "topo"},
            {"mac": "aa:bb:cc:dd:ee:01", "did": "222", "source": "topo"},
            {"mac": "aa:bb:cc:dd:ee:02", "ip": "192.168.1.9", "source": "topo"},
        ]
        want = merge([[dict(r) for r in rows]])
        # Two devices: did 111 and did 222. Neither is listed twice.
        self.assertEqual(len(want), 2, want)
        self.assertEqual(sorted(str(r.get("did") or "") for r in want),
                         ["111", "222"])
        for order in itertools.permutations(range(len(rows))):
            with self.subTest(order=order):
                self.assertEqual(merge([[dict(rows[i]) for i in order]]), want)

    def test_group_order_still_decides_which_value_wins(self):
        # Canonicalising the order *within* a group must not touch the order
        # *between* them: that is the field precedence build() relies on, so
        # topo's live address still beats a stale one from inventory.json.
        topo = [{"ip": "192.168.1.9", "did": "5551230", "name": "live",
                 "source": "topo"}]
        inv = [{"ip": "192.168.1.99", "did": "5551230", "name": "stale",
                "source": "inventory"}]
        first = merge([topo, inv])
        self.assertEqual(len(first), 1, first)
        self.assertEqual(first[0]["ip"], "192.168.1.9")
        self.assertEqual(first[0]["name"], "live")
        # The mirror: with the groups the other way round the other one wins,
        # which is what "later groups only fill what earlier ones left" means.
        second = merge([inv, topo])
        self.assertEqual(len(second), 1, second)
        self.assertEqual(second[0]["ip"], "192.168.1.99")
        self.assertEqual(second[0]["name"], "stale")

    def test_row_rank_reads_nothing_but_the_row(self):
        # _row_rank() is the whole of the guarantee above, so it must not be
        # able to see anything that varies between two runs on one LAN.
        row = {"mac": "aa:bb:cc:dd:ee:01", "ip": "192.168.1.9", "did": "111",
               "name": "n", "model": "m", "source": "topo"}
        self.assertEqual(device_list._row_rank(dict(row)),
                         device_list._row_rank(dict(row)))
        # A better-evidenced identity ranks first: it is the stronger claim on
        # an address the two share.
        both = device_list._row_rank(
            {"mac": "aa:bb:cc:dd:ee:01", "did": "111", "ip": "192.168.1.9"})
        neither = device_list._row_rank({"ip": "192.168.1.9"})
        self.assertLess(both, neither)

    def test_canonical_group_keeps_a_row_it_cannot_order(self):
        # _row_rank() reads fields a caller supplies, so a value that is not
        # orderable must cost the ordering, not the rows.
        rows = [{"ip": "192.168.1.9", "did": "1"},
                {"ip": "192.168.1.10", "did": "2"}]
        self.assertEqual(len(device_list._canonical_group(rows)), 2)
        self.assertEqual(
            device_list._canonical_group([{"ip": "1.2.3.4"}, "junk", None, 5]),
            [{"ip": "1.2.3.4"}],
        )


class AddressOrderTests(EnvBase):
    """The address column is what an operator reads down; .100 is not .1x.

    lib/miio_discover.py has sorted its rows by numeric octet for a while,
    with the reason written next to the key. `xh devices` and the shim's
    devicelist sorted the same LAN as text, so one command listed .1, .10,
    .100, .11, .2 and the other listed .1, .2, .10, .11, .100.
    """

    LAN = ("192.168.1.2", "192.168.1.10", "192.168.1.9", "192.168.1.100",
           "192.168.1.21", "192.168.1.1")
    ORDER = ("192.168.1.1", "192.168.1.2", "192.168.1.9", "192.168.1.10",
             "192.168.1.21", "192.168.1.100")

    def test_merge_orders_addresses_numerically(self):
        rows = merge([[{"ip": ip, "mac": f"aa:bb:cc:dd:ee:{i:02x}"}
                       for i, ip in enumerate(self.LAN)]])
        self.assertEqual(tuple(r["ip"] for r in rows), self.ORDER)

    def test_the_luci_devicelist_orders_them_the_same_way(self):
        out = device_list.as_luci_devicelist([{"ip": ip} for ip in self.LAN])
        self.assertEqual(tuple(r["onip"] for r in out["list"]), self.ORDER)

    def test_coalesce_reorders_numerically_when_it_pairs(self):
        # coalesce_ap_pairs only re-sorts when it actually joins a pair, so
        # the fixture has to give it one: a topo AP with an address and no
        # did, plus the inventory router row for the same hardware.
        rows = coalesce_ap_pairs(
            [{"ip": ip, "mac": f"aa:bb:cc:dd:ee:{i:02x}"}
             for i, ip in enumerate(self.LAN)]
            + [
                {"ip": "192.168.1.7", "model": "xiaomi.router.rd08",
                 "source": "topo"},
                {"did": "5551217", "model": "xiaomi.router.rd08",
                 "name": "the-ap", "source": "inventory"},
            ]
        )
        self.assertEqual(
            [r["ip"] for r in rows],
            ["192.168.1.1", "192.168.1.2", "192.168.1.7", "192.168.1.9",
             "192.168.1.10", "192.168.1.21", "192.168.1.100"],
        )

    def test_a_whole_build_comes_out_in_numeric_order(self):
        topo = {"leafs": [
            {"ip": ip, "mac": f"aa:bb:cc:dd:ee:{i:02x}"}
            for i, ip in enumerate(self.LAN)
        ]}
        payload = build(topo=topo)
        self.assertEqual(tuple(d["ip"] for d in payload["devices"]), self.ORDER)

    def test_a_row_with_no_address_still_sorts_first(self):
        # This key replaces a bare _str(ip), where "" sorted first. Nothing
        # may move except the rows that were misordered.
        rows = merge([[{"did": "5551216"}, {"ip": "192.168.1.10", "mac": "aa"},
                       {"ip": "192.168.1.2", "mac": "bb"}]])
        self.assertEqual([r.get("ip", "") for r in rows],
                         ["", "192.168.1.2", "192.168.1.10"])

    def test_names_that_are_not_addresses_sort_after_the_quads_by_text(self):
        rows = merge([[{"ip": "router.local", "mac": "aa"},
                       {"ip": "192.168.1.10", "mac": "bb"},
                       {"ip": "::1", "mac": "cc"},
                       {"ip": "192.168.1.2", "mac": "dd"}]])
        self.assertEqual([r["ip"] for r in rows],
                         ["192.168.1.2", "192.168.1.10", "::1", "router.local"])

    def test_things_that_are_not_one_dotted_quad_sort_by_text(self):
        # Same grammar lib/miio_discover.py _ip_sort_key uses (ascii decimal
        # octets), plus a 0-255 bound, so a value that is not four octets
        # cannot land between two that are.
        for value in ("0xc0.0xa8.0x1.0xca", "3232235978", "192.168.1.2020",
                      "192.168.1", "١٩٢.168.1.2", "192.168.1.256"):
            with self.subTest(value=value):
                self.assertEqual(device_list._ip_sort_key(value)[0], 2)
        self.assertEqual(device_list._ip_sort_key("192.168.1.202"),
                         (1, (192, 168, 1, 202), "192.168.1.202"))

    def test_the_sort_is_total_over_mixed_junk(self):
        rows = [{"ip": v} for v in
                ("192.168.1.10", "", None, 5, [], "x", "192.168.1.2", {})]
        self.assertEqual(len(sorted(rows, key=device_list._row_sort_key)), len(rows))

    def test_secondary_keys_still_break_ties_by_name_then_did(self):
        rows = merge([[
            {"ip": "192.168.1.5", "mac": "aa:bb:cc:dd:ee:10", "name": "zulu"},
            {"ip": "192.168.1.5", "mac": "aa:bb:cc:dd:ee:11", "name": "alpha"},
        ]])
        self.assertEqual([r["name"] for r in rows], ["alpha", "zulu"])


class JunkShapeTests(EnvBase):
    """A snapshot or an inventory file can be hand-edited into another shape.

    Every reader in this module answers a shape it does not understand with an
    empty list; these three raised TypeError from their own `for`/`len`
    instead. `as_luci_devicelist` is the reachable one: the shim renders
    `data/local/device_list.json` through load(), so `{"devices": 5}` in that
    file was a traceback where an empty devicelist belongs.
    """

    JUNK = (None, True, False, 0, 1, -1, 1.5, float("nan"), 5, object(),
            set(), b"\xff")

    def test_as_luci_devicelist_of_junk_is_an_empty_list(self):
        for value in self.JUNK:
            with self.subTest(value=value):
                self.assertEqual(device_list.as_luci_devicelist(value),
                                 {"code": 0, "list": []})

    def test_merge_of_junk_is_empty(self):
        for value in self.JUNK:
            with self.subTest(value=value):
                self.assertEqual(merge(value), [])
                self.assertEqual(merge([value]), [])

    def test_coalesce_of_junk_is_empty(self):
        for value in self.JUNK:
            with self.subTest(value=value):
                self.assertEqual(coalesce_ap_pairs(value), [])

    def test_build_survives_a_devices_key_that_is_not_a_list(self):
        for value in self.JUNK:
            with self.subTest(value=value):
                payload = build(topo=value, cap_list=value,
                                inventory=value, miio=value)
                self.assertTrue(payload["ok"])
                self.assertEqual(payload["devices"], [])

    def test_a_snapshot_file_holding_a_scalar_devices_key_renders_empty(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "device_list.json"
            path.write_text(json.dumps({"count": 3, "devices": 5}),
                            encoding="utf-8")
            payload = load(path)
        self.assertEqual(payload["devices"], 5)
        self.assertEqual(device_list.as_luci_devicelist(payload["devices"]),
                         {"code": 0, "list": []})


class SourceRowCapTests(EnvBase):
    """One capped body must not name more rows than the module is built for.

    _read_capped() bounds a gateway body at MAX_BODY_BYTES and _load_inventory()
    bounds inventory.json at MAX_STORE_BYTES. Both are bounds on *bytes*, and a
    row costs two orders of magnitude more than the JSON object it is read from:
    `{"mac":"...","ip":"10.0.0.1"}` is 30 bytes on the wire and a twelve-key
    dict here. So one CAP devicelist answer at exactly the cap made 53774 rows,
    a hundred megabytes of dicts and two seconds in build() — on the request
    path luci/luci_shim.py devicelist takes, against whichever host holds that
    address today.

    flatten_topo() reads the other body from that same host and has stopped at
    MAX_TOPO_NODES all along, and merge()'s _MAX_ALIAS_CLAIMS is sized against
    that number too; these three readers were the ones with no ceiling at all.
    """

    @staticmethod
    def _wire_bytes(body):
        """What the body costs on the wire, which is what MAX_BODY_BYTES caps."""
        return len(json.dumps(body, separators=(",", ":")).encode("utf-8"))

    @staticmethod
    def _cap_body(count, *, dense=False):
        """A well-formed CAP devicelist naming `count` distinct devices.

        `dense=True` is one address per item and nothing else — the shape that
        buys the most rows per byte, which is the one a hostile answer uses.
        Every item still names a distinct device, so nothing merges away.
        """
        rows = []
        for i in range(count):
            row = {"ip": f"10.{(i >> 16) & 255}.{(i >> 8) & 255}.{i & 255}"}
            if not dense:
                row["mac"] = f"{i:012x}"
                row["name"] = f"dev{i}"
                row["online"] = 1
            rows.append(row)
        return {"code": 0, "list": rows}

    def test_a_cap_body_inside_the_byte_cap_still_stops_at_the_row_cap(self):
        count = device_list.MAX_SOURCE_ROWS + 2000
        body = self._cap_body(count)
        # The premise: this is a body _read_capped() would hand over whole, so
        # the byte cap is not what bounds the rows.
        self.assertLessEqual(self._wire_bytes(body), device_list.MAX_BODY_BYTES)
        rows = from_cap_devicelist(body)
        self.assertEqual(len(rows), device_list.MAX_SOURCE_ROWS)
        # The rows kept are the ones the gateway sent first, in order.
        self.assertEqual(rows[0]["mac"], f"{0:012x}")
        self.assertEqual(rows[-1]["mac"],
                         f"{device_list.MAX_SOURCE_ROWS - 1:012x}")

    def test_an_inventory_inside_its_byte_cap_stops_at_the_row_cap_too(self):
        count = device_list.MAX_SOURCE_ROWS + 2000
        payload = {"devices": [{"did": str(i), "name": f"dev{i}"}
                               for i in range(count)]}
        self.assertLessEqual(len(json.dumps(payload)),
                             device_list.MAX_STORE_BYTES)
        rows = from_inventory(payload)
        self.assertEqual(len(rows), device_list.MAX_SOURCE_ROWS)
        self.assertEqual(rows[0]["did"], "0")

    def test_a_caller_handing_in_miio_rows_stops_at_the_row_cap(self):
        count = device_list.MAX_SOURCE_ROWS + 100
        rows = from_miio([{"did": str(i), "ip": f"10.0.0.{i % 256}"}
                          for i in range(count)])
        self.assertEqual(len(rows), device_list.MAX_SOURCE_ROWS)

    def test_the_row_cap_is_no_smaller_than_the_topo_walk_already_kept(self):
        # A change that lowered this below MAX_TOPO_NODES would silently drop
        # rows a real topo graph is allowed to have.
        self.assertGreaterEqual(device_list.MAX_SOURCE_ROWS, MAX_TOPO_NODES)

    def test_a_snapshot_already_holding_too_many_rows_still_renders_bounded(self):
        """The read side: a file written before the cap existed is still read.

        load() takes anything up to MAX_STORE_BYTES, which is tens of thousands
        of rows, and as_luci_devicelist() is what the shim's devicelist response
        is built from. Nothing shrinks such a file either — the refresh that
        would rewrite it only runs when the stored list has no CAP row, and a
        list that long has one — so the shim answered every request with a
        ten-megabyte list until somebody deleted the snapshot.
        """
        count = device_list.MAX_SOURCE_ROWS + 2000
        rows = [
            {
                "ip": f"10.{(i >> 16) & 255}.{(i >> 8) & 255}.{i & 255}",
                "mac": f"{i:012x}",
                "did": str(i),
                "name": f"dev{i}",
                "online": 1,
                "source": "cap",
            }
            for i in range(count)
        ]
        payload = {"ok": True, "count": len(rows), "devices": rows}
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "device_list.json"
            save(payload, path)
            # The premise: load() accepts this file, so the cap on the reader is
            # the only thing between it and the shim's response.
            self.assertLessEqual(path.stat().st_size,
                                 device_list.MAX_STORE_BYTES)
            loaded = load(path)
        self.assertEqual(len(loaded["devices"]), count)
        rendered = as_luci_devicelist(loaded["devices"])
        self.assertEqual(len(rendered["list"]), device_list.MAX_SOURCE_ROWS)
        self.assertEqual(rendered["code"], 0)

    def test_the_snapshot_such_a_body_writes_is_one_load_can_read_back(self):
        """The damage outlived the response, which is what made it a bug.

        refresh() saves what it built. Unbounded, one CAP answer wrote a 13 MB
        data/local/device_list.json — past MAX_STORE_BYTES, which load() reads
        as no snapshot at all. The shim then found no CAP row on every later
        request, re-ran the refresh REFRESH_GATE exists to avoid, and served the
        empty list the file was written to prevent: one answer from one host
        left the device list broken until somebody deleted the file.
        """
        one = from_cap_devicelist(self._cap_body(1, dense=True))
        per_row = len(json.dumps(one[0]))
        # Enough rows that an uncapped reader would write a snapshot load()
        # refuses, derived from the row shape rather than hardcoded.
        count = device_list.MAX_STORE_BYTES // per_row + 1000
        self.assertGreater(count, device_list.MAX_SOURCE_ROWS)
        body = self._cap_body(count, dense=True)
        self.assertLessEqual(self._wire_bytes(body), device_list.MAX_BODY_BYTES)
        payload = build(cap_list=body)
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "device_list.json"
            save(payload, path)
            self.assertLessEqual(path.stat().st_size,
                                 device_list.MAX_STORE_BYTES)
            self.assertEqual(load(path).get("count"), payload["count"])
        self.assertEqual(payload["count"], device_list.MAX_SOURCE_ROWS)


class JsonInfinityTests(EnvBase):
    """json.loads accepts Infinity/-Infinity/NaN; RFC 8259 §6 has no such
    literals, so every numeric field this module reads can hold one.

    int(inf) is an OverflowError, which is neither a TypeError nor a
    ValueError, so it walked out of three parsers whose callers up to
    `xh devices` treat a bad body as an empty list rather than a traceback.
    """

    def test_json_really_does_parse_these(self):
        self.assertEqual(json.loads('{"code": Infinity}')["code"], float("inf"))

    def test_int_coercion_never_raises(self):
        for value in (float("inf"), float("-inf"), float("nan"), "x", None,
                      [], {}, object(), "1e400"):
            with self.subTest(value=value):
                self.assertEqual(device_list._int(value, -7), -7)
        # A big *int* is not an overflow — int() hands it straight back, and
        # JSON can carry one — so it must not be folded into the default.
        self.assertEqual(device_list._int(10**400), 10**400)

    def test_an_infinite_code_reads_as_a_body_we_do_not_trust(self):
        with patch.object(
            device_list, "_http_json",
            lambda *_a, **_k: (200, json.loads('{"code": Infinity}')),
        ):
            self.assertIsNone(device_list.fetch_topo("192.168.1.9"))
            self.assertIsNone(
                device_list.fetch_cap_devicelist("192.168.1.9", "abc123")
            )

    def test_an_infinite_isap_or_onlines_does_not_break_a_parse(self):
        body = json.loads('{"list": [{"ip": "192.168.1.9", "isap": Infinity}]}')
        rows = device_list.from_cap_devicelist(body)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["isap"], 0)
        topo = json.loads('{"ip": "192.168.1.9", "onlines": -Infinity}')
        rows = device_list.flatten_topo(topo)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["onlines"], 0)

    def test_a_whole_build_survives_infinities_everywhere(self):
        topo = json.loads(
            '{"ip": "192.168.1.9", "onlines": Infinity,'
            ' "leafs": [{"ip": "192.168.1.10", "onlines": NaN}]}'
        )
        cap = json.loads(
            '{"list": [{"ip": "192.168.1.10", "isap": -Infinity,'
            ' "online": NaN}]}'
        )
        payload = device_list.build(topo=topo, cap_list=cap)
        self.assertTrue(payload["ok"])
        self.assertEqual(payload["count"], 2)

    def test_a_luci_devicelist_row_survives_them_too(self):
        rows = json.loads('[{"ip": "192.168.1.9", "type": Infinity,'
                          ' "isap": -Infinity}]')
        out = device_list.as_luci_devicelist(rows)
        self.assertEqual(out["list"][0]["type"], 0)
        self.assertEqual(out["list"][0]["isap"], 0)

    def test_a_timeout_too_large_for_a_double_clamps(self):
        self.assertEqual(device_list._clamp_timeout(10**400),
                         device_list.DEFAULT_TIMEOUT)
        self.assertEqual(device_list._clamp_timeout(-(10**400)),
                         device_list.DEFAULT_TIMEOUT)
        self.assertEqual(device_list._clamp_timeout(10**3), device_list.MAX_TIMEOUT)


class SaveDurabilityTests(EnvBase):
    """save() is the shim's devicelist source; an empty one reads as a dead LAN.

    os.replace makes the swap atomic but does not order the data against the
    rename, so without the fsync a crash in that window leaves a zero-length
    device_list.json — and refresh() calls this on every scan, so a writer
    killed between mkstemp and os.replace also leaked a temp file that nothing
    collected.
    """

    def _payload(self):
        return build(topo=TOPO, inventory=INVENTORY, miio=MIIO)

    def _aged(self, parent, name, age):
        stray = parent / name
        stray.write_text("{}", encoding="utf-8")
        old = time.time() - age
        os.utime(stray, (old, old))
        return stray

    def test_the_data_is_fsynced_before_the_rename(self):
        calls = []
        real_fsync = os.fsync
        real_replace = os.replace

        def spy_fsync(fd):
            calls.append(("fsync", fd))
            return real_fsync(fd)

        def spy_replace(src, dst):
            calls.append(("replace", str(src)))
            return real_replace(src, dst)

        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "device_list.json"
            with patch.object(device_list.os, "fsync", spy_fsync), patch.object(
                device_list.os, "replace", spy_replace
            ):
                save(self._payload(), path)
        kinds = [c[0] for c in calls]
        self.assertIn("fsync", kinds)
        self.assertIn("replace", kinds)
        self.assertLess(kinds.index("fsync"), kinds.index("replace"))

    def _fsync_kinds(self, path):
        """(file fsyncs, directory fsyncs) performed by one save()."""
        seen = []
        real_fsync = os.fsync

        def spy(fd):
            seen.append(os.path.isdir(f"/proc/self/fd/{fd}"))
            return real_fsync(fd)

        with patch.object(device_list.os, "fsync", spy):
            save(self._payload(), path)
        return seen.count(False), seen.count(True)

    def test_the_rename_is_fsynced_too_not_just_the_data(self):
        if not os.path.isdir("/proc/self/fd"):
            self.skipTest("no /proc/self/fd on this platform")
        # The data fsync only puts the temp file's *contents* on disk. The
        # directory entry that gives them the final name is a separate write
        # and os.replace does not order the two, so a crash right after the
        # rename could leave device_list.json holding the previous snapshot
        # while the new bytes sat under the temp name -- which the sweep above
        # then removes. lib/identity_store.py write_private() fsyncs both.
        with tempfile.TemporaryDirectory() as td:
            files, dirs = self._fsync_kinds(Path(td) / "device_list.json")
        self.assertGreaterEqual(files, 1, "the data was not fsynced")
        self.assertGreaterEqual(dirs, 1, "the rename was not fsynced")

    def test_the_directory_fsync_happens_after_the_rename(self):
        if not os.path.isdir("/proc/self/fd"):
            self.skipTest("no /proc/self/fd on this platform")
        order = []
        real_fsync = os.fsync
        real_replace = os.replace

        def spy_fsync(fd):
            order.append("dir" if os.path.isdir(f"/proc/self/fd/{fd}") else "data")
            return real_fsync(fd)

        def spy_replace(src, dst):
            order.append("replace")
            return real_replace(src, dst)

        with tempfile.TemporaryDirectory() as td:
            with patch.object(device_list.os, "fsync", spy_fsync), \
                 patch.object(device_list.os, "replace", spy_replace):
                save(self._payload(), Path(td) / "device_list.json")
        self.assertEqual(order, ["data", "replace", "dir"])

    def test_a_directory_that_cannot_be_fsynced_still_saves(self):
        # A read-only mount or a filesystem that refuses the fsync has already
        # taken the write; failing now would lose it for certain.
        real_fsync = os.fsync

        def dir_fsync_fails(fd):
            if os.path.isdir(f"/proc/self/fd/{fd}"):
                raise OSError("fsync on a directory is not supported here")
            return real_fsync(fd)

        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "device_list.json"
            with patch.object(device_list.os, "fsync", dir_fsync_fails):
                self.assertEqual(save(self._payload(), path), path)
            self.assertGreaterEqual(load(path)["count"], 3)

    def test_a_directory_that_cannot_be_opened_still_saves(self):
        real_open = os.open

        def dir_open_fails(path, flags, *a, **kw):
            if flags & getattr(os, "O_DIRECTORY", 0):
                raise OSError("EACCES")
            return real_open(path, flags, *a, **kw)

        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "device_list.json"
            with patch.object(device_list.os, "open", dir_open_fails):
                self.assertEqual(save(self._payload(), path), path)
            self.assertGreaterEqual(load(path)["count"], 3)

    def test_repeated_saves_leak_no_descriptor(self):
        if not os.path.isdir("/proc/self/fd"):
            self.skipTest("no /proc/self/fd on this platform")
        # _fsync_dir opens the directory on every save; refresh() calls save()
        # on every scan, and the shim's process is long-lived.
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "device_list.json"
            save(self._payload(), path)
            before = len(os.listdir("/proc/self/fd"))
            for _ in range(200):
                save(self._payload(), path)
            self.assertEqual(len(os.listdir("/proc/self/fd")), before)

    def test_a_temp_file_older_than_the_bound_is_collected(self):
        with tempfile.TemporaryDirectory() as td:
            parent = Path(td)
            stray = self._aged(parent, ".device_list.dead.tmp",
                               device_list._STALE_TMP_AGE + 60)
            save(self._payload(), parent / "device_list.json")
            self.assertFalse(stray.exists())
            self.assertGreaterEqual(load(parent / "device_list.json")["count"], 3)

    def test_a_fresh_temp_file_is_left_alone(self):
        with tempfile.TemporaryDirectory() as td:
            parent = Path(td)
            stray = self._aged(parent, ".device_list.inflight.tmp", 5)
            save(self._payload(), parent / "device_list.json")
            self.assertTrue(stray.exists())

    def test_the_sweep_only_claims_its_own_names(self):
        with tempfile.TemporaryDirectory() as td:
            parent = Path(td)
            keep = [
                self._aged(parent, name, device_list._STALE_TMP_AGE * 3)
                for name in ("inventory.json", "mesh_role.json", "dinfo.json",
                             ".mesh_role.other.tmp", ".device_list.x.notatmp",
                             "device_list.json.bak", "xq_stok")
            ]
            save(self._payload(), parent / "device_list.json")
            for path in keep:
                with self.subTest(name=path.name):
                    self.assertTrue(path.exists(), f"{path.name} was swept")

    def test_a_directory_named_like_a_temp_file_is_not_removed(self):
        with tempfile.TemporaryDirectory() as td:
            parent = Path(td)
            stray = parent / ".device_list.dir.tmp"
            stray.mkdir()
            old = time.time() - device_list._STALE_TMP_AGE * 2
            os.utime(stray, (old, old))
            save(self._payload(), parent / "device_list.json")
            self.assertTrue(stray.is_dir())

    def test_a_sweep_that_cannot_read_the_directory_is_not_a_failed_save(self):
        with tempfile.TemporaryDirectory() as td:
            parent = Path(td)
            with patch.object(Path, "iterdir", side_effect=OSError("EACCES")):
                device_list._sweep_stale_tmp(parent)
            self._aged(parent, ".device_list.dead.tmp",
                       device_list._STALE_TMP_AGE * 2)
            with patch.object(Path, "unlink", side_effect=OSError("EPERM")):
                out = save(self._payload(), parent / "device_list.json")
            self.assertTrue(out.is_file())

    def test_repeated_saves_do_not_grow_the_directory(self):
        with tempfile.TemporaryDirectory() as td:
            parent = Path(td)
            payload = self._payload()
            for _ in range(50):
                save(payload, parent / "device_list.json")
            self.assertEqual(sorted(p.name for p in parent.iterdir()),
                             ["device_list.json"])

    def test_a_failed_write_leaves_no_temp_file_and_keeps_the_old_snapshot(self):
        with tempfile.TemporaryDirectory() as td:
            parent = Path(td)
            path = parent / "device_list.json"
            save(self._payload(), path)
            before = path.read_text(encoding="utf-8")
            with patch.object(device_list.os, "replace",
                              side_effect=OSError("no space")):
                with self.assertRaises(OSError):
                    save(self._payload(), path)
            self.assertEqual(path.read_text(encoding="utf-8"), before)
            self.assertEqual(list(parent.glob(".device_list.*")), [])


class UnencodableSnapshotTests(EnvBase):
    """A device name is not this module's text, and utf-8 cannot hold all of it.

    Names come out of inventory.json and out of gateway HTTP bodies, and JSON
    carries lone surrogates: `json.loads('"\\ud800"')` is one character that
    `open(..., encoding="utf-8")` cannot write. refresh() calls save() on every
    scan, including from the shim's devicelist route, so one such name meant
    `xh devices` fetched the whole list and then died writing it down — every
    time, with the rows already on stderr.
    """

    LONE = json.loads(r'"\ud800"')

    def test_json_hands_over_a_character_utf8_cannot_write(self):
        self.assertEqual(len(self.LONE), 1)
        with self.assertRaises(UnicodeEncodeError):
            self.LONE.encode("utf-8")

    def test_a_surrogate_name_is_saved_and_read_back_unchanged(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "device_list.json"
            save({"ok": True, "count": 1,
                  "devices": [{"name": self.LONE, "ip": "192.168.1.9"}]}, path)
            loaded = load(path)
        self.assertEqual(loaded["devices"][0]["name"], self.LONE)
        self.assertEqual(loaded["devices"][0]["ip"], "192.168.1.9")

    def test_the_file_stays_valid_utf8(self):
        # ensure_ascii, not surrogatepass: load() decodes strictly, so invalid
        # utf-8 on disk would read as a corrupt snapshot — an empty device
        # list, which is what the shim would then serve for the whole LAN.
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "device_list.json"
            save({"devices": [{"name": self.LONE}]}, path)
            raw = path.read_bytes()
        self.assertEqual(raw, raw.decode("utf-8").encode("utf-8"))
        self.assertNotEqual(load_from_bytes(raw), {})

    def test_an_ordinary_snapshot_keeps_its_chinese_names_readable(self):
        # Only the fallback path escapes non-ASCII; this file is read by people.
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "device_list.json"
            save({"devices": [{"name": "客厅路由"}]}, path)
            self.assertIn("客厅路由", path.read_text(encoding="utf-8"))

    def test_dump_snapshot_never_raises(self):
        for value in (self.LONE, "\udfff", "a\udc80b", "客厅", "ok", ""):
            with self.subTest(value=value):
                text = device_list._dump_snapshot({"devices": [{"name": value}]})
                text.encode("utf-8")
                self.assertEqual(
                    json.loads(text)["devices"][0]["name"], value
                )

    def test_the_odd_value_fallback_still_works_alongside_it(self):
        # default=str is the other reason this dump is not a plain json.dumps.
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "device_list.json"
            save({"devices": [{"name": self.LONE}], "from": Path("/tmp/x"),
                  "tags": {"a"}}, path)
            loaded = load(path)
        self.assertEqual(loaded["devices"][0]["name"], self.LONE)
        self.assertEqual(loaded["from"], "/tmp/x")

    def test_a_refresh_over_a_surrogate_inventory_writes_its_snapshot(self):
        # End to end, the way it arrives: an escape in the file on disk.
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            (tmp / "inventory.json").write_text(
                '{"devices": [{"id": "1990000423", "did": "1990000423",'
                ' "name": "\\ud800", "ip": "192.168.1.9",'
                ' "model": "xiaomi.router.rd08"}]}',
                encoding="utf-8",
            )
            store = tmp / "device_list.json"
            with patch.object(device_list, "DEFAULT_INVENTORY",
                              tmp / "inventory.json"), patch.object(
                device_list, "STORE_PATH", store
            ), patch.object(device_list, "_urlopen", _boom), patch.object(
                device_list, "_discover_miio", _boom
            ):
                payload = device_list.refresh(offline=True)
            self.assertTrue(store.is_file())
            self.assertEqual(load(store)["devices"][0]["name"], self.LONE)
        self.assertEqual(payload["count"], 1)

    def test_no_temp_file_is_left_behind_either_way(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            save({"devices": [{"name": self.LONE}]}, tmp / "device_list.json")
            self.assertEqual(sorted(p.name for p in tmp.iterdir()),
                             ["device_list.json"])


def load_from_bytes(raw: bytes) -> dict:
    with tempfile.TemporaryDirectory() as td:
        path = Path(td) / "device_list.json"
        path.write_bytes(raw)
        return load(path)


class StokFileTests(EnvBase):
    def test_oversized_stok_file_is_not_read(self):
        with tempfile.TemporaryDirectory() as td:
            stok_file = Path(td) / "xq_stok"
            stok_file.write_text("a" * (device_list.MAX_STOK_FILE_BYTES + 1),
                                 encoding="utf-8")
            with patch.object(device_list, "STOK_FILE", stok_file), patch.dict(
                "os.environ", {"XQ_STOK": ""}, clear=False
            ):
                self.assertEqual(resolve_stok(), "")

    def test_first_line_only(self):
        with tempfile.TemporaryDirectory() as td:
            stok_file = Path(td) / "xq_stok"
            stok_file.write_text("abc123\nsecond\n", encoding="utf-8")
            with patch.object(device_list, "STOK_FILE", stok_file), patch.dict(
                "os.environ", {"XQ_STOK": ""}, clear=False
            ):
                self.assertEqual(resolve_stok(), "abc123")


class FileSizeBoundTests(unittest.TestCase):
    """The bound has to be on what enters memory, and on one number per file.

    Both of these were divergences between readers of one file rather than
    absolute limits: the cap was checked against st_size and then the file was
    read whole, and inventory.json's cap here was this module's *snapshot* cap,
    eight times what every other reader of that file uses.
    """

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)

    def write(self, name, payload):
        path = self.dir / name
        path.write_text(payload, encoding="utf-8")
        return path

    def lying_stat(self, path):
        """Patch so `path` stats as size 0 while still reading long.

        Not a contrived shape: a procfs entry is S_ISREG and reports st_size 0
        while yielding content, and a file rewritten in place can be statted
        short and read long. inventory.json is mounted read-only off the host,
        so whether it is replaced atomically is not this repo's choice.
        """
        real = os.stat
        target = str(path)

        def fake(p, *a, **kw):
            st = real(p, *a, **kw)
            if str(p) == target:
                return os.stat_result(tuple(st)[:6] + (0,) + tuple(st)[7:])
            return st

        patcher = patch("os.stat", fake)
        patcher.start()
        self.addCleanup(patcher.stop)
        real_path_stat = Path.stat
        p2 = patch.object(
            Path, "stat",
            lambda self, **kw: fake(str(self)) if str(self) == target
            else real_path_stat(self, **kw))
        p2.start()
        self.addCleanup(p2.stop)

    def test_the_inventory_cap_is_the_one_every_other_reader_uses(self):
        import mesh_view
        import miio_discover

        self.assertEqual(device_list.MAX_INVENTORY_BYTES,
                         mesh_view._INVENTORY_MAX_BYTES)
        self.assertEqual(device_list.MAX_INVENTORY_BYTES,
                         miio_discover._MAX_INVENTORY_BYTES)
        # And it is not this module's own snapshot cap, which is what it was.
        self.assertLess(device_list.MAX_INVENTORY_BYTES,
                        device_list.MAX_STORE_BYTES)

    def test_an_inventory_over_the_shared_cap_is_read_by_nobody(self):
        # Between the two bounds is the range that used to be read here and
        # skipped by the mesh panel, the shim's devicelist route and xh lan scan.
        import mesh_view

        cap = device_list.MAX_INVENTORY_BYTES
        pad = "x" * (cap + 1024)
        big = self.write("inventory.json", json.dumps(
            {"devices": [{"did": "7", "model": "xiaomi.router.rd08",
                          "name": "Attic", "pad": pad}]}))
        self.assertGreater(big.stat().st_size, cap)
        self.assertLess(big.stat().st_size, device_list.MAX_STORE_BYTES)
        self.assertIsNone(device_list._load_inventory(big))
        mesh_view._inventory_key = None
        mesh_view._inventory_val = {}
        self.assertEqual(mesh_view._load_inventory(str(big)), {})

    def test_an_inventory_under_the_cap_is_read_by_everybody(self):
        import mesh_view

        small = self.write("inventory.json", json.dumps(
            {"devices": [{"did": "7", "model": "xiaomi.router.rd08",
                          "name": "Attic"}]}))
        self.assertEqual(device_list._load_inventory(small)["devices"][0]["did"],
                         "7")
        mesh_view._inventory_key = None
        mesh_view._inventory_val = {}
        self.assertEqual(list(mesh_view._load_inventory(str(small))), ["7"])

    def test_a_stat_that_reports_zero_does_not_lift_the_inventory_cap(self):
        cap = device_list.MAX_INVENTORY_BYTES
        big = self.write("inventory.json", json.dumps(
            {"devices": [{"did": "7", "pad": "x" * (cap + 1024)}]}))
        self.lying_stat(big)
        self.assertEqual(big.stat().st_size, 0)
        self.assertIsNone(device_list._load_inventory(big))

    def test_a_stat_that_reports_zero_does_not_lift_the_snapshot_cap(self):
        cap = device_list.MAX_STORE_BYTES
        big = self.write("device_list.json", json.dumps(
            {"count": 1, "devices": [], "pad": "x" * (cap + 1024)}))
        self.lying_stat(big)
        self.assertEqual(big.stat().st_size, 0)
        self.assertEqual(device_list.load(big), {})

    def test_a_stat_that_reports_zero_does_not_lift_the_state_cap(self):
        import mesh_role

        cap = mesh_role.MAX_STATE_BYTES
        big = self.write("mesh_role.json", json.dumps(
            {"role": "re", "reason": "x" * (cap + 1024)}))
        self.lying_stat(big)
        self.assertEqual(big.stat().st_size, 0)
        self.assertEqual(mesh_role.load(big), mesh_role.default_state())

    def test_a_document_at_the_cap_exactly_is_still_read(self):
        # Off-by-one on a bound that reads cap + 1 bytes: a file of exactly cap
        # bytes is inside it and must not be refused.
        cap = device_list.MAX_INVENTORY_BYTES
        head = '{"devices": [{"did": "7", "pad": "'
        tail = '"}]}'
        body = head + "x" * (cap - len(head) - len(tail)) + tail
        self.assertEqual(len(body), cap)
        path = self.write("inventory.json", body)
        self.assertEqual(path.stat().st_size, cap)
        got = device_list._load_inventory(path)
        self.assertEqual(got["devices"][0]["did"], "7")
        # And one byte more is outside it.
        over = self.write("over.json", body[:-len(tail)] + "x" + tail)
        self.assertEqual(over.stat().st_size, cap + 1)
        self.assertIsNone(device_list._load_inventory(over))

    def test_a_truncated_document_is_refused_not_half_parsed(self):
        for payload in ('{"devices": [{"did": "7"}',
                        '{"devices": ',
                        '{"devices": [{"did": "7"}]',
                        ''):
            with self.subTest(payload=payload):
                path = self.write("inventory.json", payload)
                self.assertIsNone(device_list._load_inventory(path))
                self.assertEqual(device_list.load(path), {})

    def test_a_fifo_where_a_file_belongs_does_not_block_any_reader(self):
        import mesh_role

        fifo = self.dir / "fifo.json"
        os.mkfifo(fifo)
        for name, call in (
            ("device_list.load", lambda: device_list.load(fifo)),
            ("device_list._load_inventory",
             lambda: device_list._load_inventory(fifo)),
            ("mesh_role.load", lambda: mesh_role.load(fifo)),
        ):
            with self.subTest(reader=name):
                box = {}

                def run(fn=call, out=box):
                    out["value"] = fn()

                thread = threading.Thread(target=run, daemon=True)
                thread.start()
                thread.join(5.0)
                self.assertFalse(thread.is_alive(), f"{name} blocked on a FIFO")

    def test_a_non_utf8_file_is_refused_rather_than_decoded_loosely(self):
        path = self.dir / "inventory.json"
        path.write_bytes(b'{"devices": [{"did": "\xff\xfe"}]}')
        self.assertIsNone(device_list._load_inventory(path))
        self.assertEqual(device_list.load(path), {})

    def test_a_missing_file_is_still_the_documented_empty_value(self):
        import mesh_role

        gone = self.dir / "nope.json"
        self.assertIsNone(device_list._load_inventory(gone))
        self.assertEqual(device_list.load(gone), {})
        self.assertEqual(mesh_role.load(gone), mesh_role.default_state())

    def test_a_saved_snapshot_still_loads_back(self):
        path = self.dir / "out" / "device_list.json"
        payload = device_list.build(inventory={"devices": [
            {"did": "7", "name": "Attic", "model": "xiaomi.router.rd08",
             "ip": "10.0.0.7"}]})
        device_list.save(payload, path)
        self.assertEqual(device_list.load(path)["count"], payload["count"])


class InventoryPathTypeTests(StoreGuard):
    """One file, three readers, and only one of them cared about the type.

    inventory.json is read here, in lib/mesh_view.py and in lib/miio_discover.py.
    The other two take `str`: mesh_view's _load_inventory() is typed `str | None`
    and luci_shim's mesh_snapshot() hands it `str(inv)`. That same string here
    was an AttributeError off `.is_file()`, so a caller who copied the working
    line got a traceback out of a function whose first line promises None -- and
    refresh() does not guard the call, because it is entitled to that promise.
    """

    _READERS = ("device_list", "mesh_view", "miio_discover")

    def setUp(self):
        super().setUp()
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        # `test_refresh_takes_the_string...` calls refresh(), which saves: the
        # snapshot belongs in here rather than in the checkout.
        snapshot = patch.object(
            device_list, "STORE_PATH", self.dir / "store" / "device_list.json"
        )
        snapshot.start()
        self.addCleanup(snapshot.stop)
        self.path = self.dir / "inventory.json"
        self.path.write_text(json.dumps(
            {"devices": [{"did": "7", "name": "Attic", "model": "m"}]}),
            encoding="utf-8")

    def _read(self, name, value):
        """Each reader's answer for `value`, or the exception it raised."""
        import mesh_view
        import miio_discover

        calls = {
            "device_list": device_list._load_inventory,
            "mesh_view": mesh_view._load_inventory,
            "miio_discover": miio_discover._inventory_file,
        }
        try:
            return calls[name](value)
        except Exception as exc:  # noqa: BLE001 - the thing under test
            self.fail(f"{name} raised {type(exc).__name__}: {exc}")

    def test_a_string_path_reads_the_same_file_a_Path_does(self):
        as_path = device_list._load_inventory(self.path)
        as_str = device_list._load_inventory(str(self.path))
        self.assertEqual(as_str, as_path)
        self.assertEqual(as_str["devices"][0]["did"], "7")

    def test_refresh_takes_the_string_its_sibling_reader_is_handed(self):
        # The luci_shim spelling, against this module's entry point.
        payload = device_list.refresh(inventory_path=str(self.path), offline=True)
        self.assertEqual(payload["count"], 1)
        self.assertEqual(payload["devices"][0]["did"], "7")
        self.assertTrue(payload["offline"])

    def test_no_reader_of_this_file_raises_for_any_argument_type(self):
        for value in ("nope.json", b"nope.json", 0, 1, 2, -1, [], {}, (),
                      1.5, True, object(), Path("bad\x00path"), Path("\ud800"),
                      "bad\x00path", "\ud800", "x" * 5000):
            for name in self._READERS:
                with self.subTest(value=repr(value)[:40], reader=name):
                    self._read(name, value)

    def test_a_number_is_never_taken_as_a_file_descriptor(self):
        """open() reads an int as an fd, so a number must not reach the read.

        lib/mesh_view.py _stat_key() documents where this goes: _load_inventory(0)
        blocked reading stdin and _load_inventory(1) closed stdout. Path(0) is a
        TypeError, which is what keeps a number out of open() here.
        """
        readable, writable = os.pipe()
        self.addCleanup(os.close, writable)
        os.write(writable, json.dumps({"devices": [{"did": "9"}]}).encode())
        try:
            for name in self._READERS:
                with self.subTest(reader=name):
                    got = self._read(name, readable)
                    self.assertNotIn("9", json.dumps(got, default=str),
                                     f"{name} read through the fd")
            # Still open, still holding its content: nobody read or closed it.
            self.assertEqual(os.read(readable, 1), b"{")
        finally:
            os.close(readable)

    def test_a_directory_is_not_an_inventory_for_any_reader(self):
        for name in self._READERS:
            with self.subTest(reader=name):
                self.assertFalse(self._read(name, str(self.dir)))
                self.assertFalse(self._read(name, self.dir))


class PathReaderTypeTests(unittest.TestCase):
    """Every reader in this repo that takes a path, against a number and a str.

    open() takes an int as a *file descriptor*, so a number arriving at one of
    these does not name a file -- it addresses whatever this process already has
    open. lib/mesh_view.py _stat_key() documents where that went: reading fd 0
    blocked on stdin and reading fd 1 closed stdout. mesh_view was fixed;
    device_list._read_json_file() was still open to it, and it is the shared
    bottom of both public readers in that module.

    The `str` half is the same question from the other side. These readers are
    typed `Path | None` but their siblings in lib/mesh_view.py and
    lib/miio_discover.py are typed `str`, luci_shim hands the mesh_view one
    `str(inv)`, and a promise of "Never raises" should not depend on the caller
    guessing which of the two a given module wants.
    """

    def _readers(self):
        import mesh_role
        import mesh_view
        import miio_discover

        return {
            "device_list.load": device_list.load,
            "device_list._load_inventory": device_list._load_inventory,
            "device_list._read_json_file":
                lambda v: device_list._read_json_file(v, 1 << 20),
            "mesh_role.load": mesh_role.load,
            "mesh_view._load_inventory": mesh_view._load_inventory,
            "miio_discover._inventory_file": miio_discover._inventory_file,
        }

    def test_a_number_is_never_opened_as_a_file_descriptor(self):
        """No reader may read through, or close, an fd it was handed."""
        for name, call in self._readers().items():
            readable, writable = os.pipe()
            os.write(writable, b'{"devices": [{"did": "LEAKED"}], "role": "re"}')
            os.close(writable)
            try:
                try:
                    got = call(readable)
                except Exception as exc:  # noqa: BLE001
                    self.fail(f"{name} raised {type(exc).__name__}: {exc}")
                with self.subTest(reader=name, part="content"):
                    self.assertNotIn("LEAKED", json.dumps(got, default=str),
                                     f"{name} read through the fd")
                with self.subTest(reader=name, part="still open"):
                    try:
                        os.fstat(readable)
                    except OSError:
                        self.fail(f"{name} closed an fd it was handed")
            finally:
                try:
                    os.close(readable)
                except OSError:
                    pass

    def test_the_readers_do_not_close_this_process_stdout(self):
        """The concrete form of the hazard, in a child so a failure is survivable.

        fd 1 is the one that matters: `xh devices` and the shim both write JSON
        to it, so a reader that closes it turns a bad path into a silent
        truncation of the answer rather than an error.
        """
        read_fd, write_fd = os.pipe()
        script = (
            "import os, sys\n"
            "sys.path.insert(0, %r)\n"
            "import device_list, mesh_role, mesh_view, miio_discover\n"
            "calls = [\n"
            "  ('device_list.load', device_list.load),\n"
            "  ('device_list._load_inventory', device_list._load_inventory),\n"
            "  ('device_list._read_json_file',\n"
            "   lambda v: device_list._read_json_file(v, 1 << 20)),\n"
            "  ('mesh_role.load', mesh_role.load),\n"
            "  ('mesh_view._load_inventory', mesh_view._load_inventory),\n"
            "  ('miio_discover._inventory_file', miio_discover._inventory_file),\n"
            "]\n"
            "bad = []\n"
            "for name, call in calls:\n"
            "    try:\n"
            "        call(1)\n"
            "    except Exception as exc:\n"
            "        bad.append(name + ' raised ' + type(exc).__name__)\n"
            "    try:\n"
            "        os.fstat(1)\n"
            "    except OSError:\n"
            "        bad.append(name + ' closed stdout')\n"
            "        break\n"
            # pass_fds keeps the descriptor at the number it has here.
            "os.write(%d, repr(bad).encode())\n"
        ) % (str(Path(device_list.__file__).parent), write_fd)
        try:
            proc = subprocess.run(
                [sys.executable, "-c", script],
                pass_fds=(write_fd,), capture_output=True, timeout=60,
            )
            os.close(write_fd)
            write_fd = None
            reported = os.read(read_fd, 4096).decode()
        finally:
            if write_fd is not None:
                os.close(write_fd)
            os.close(read_fd)
        self.assertEqual(proc.returncode, 0, proc.stderr.decode()[:400])
        self.assertEqual(reported, "[]", reported)

    def test_a_string_path_reads_what_a_Path_reads(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        directory = Path(tmp.name)
        snapshot = directory / "device_list.json"
        snapshot.write_text(json.dumps(
            {"count": 1, "devices": [{"did": "7"}]}), encoding="utf-8")
        state = directory / "mesh_role.json"
        state.write_text(json.dumps({"role": "re", "reason": "test"}),
                         encoding="utf-8")
        import mesh_role

        self.assertEqual(device_list.load(str(snapshot)),
                         device_list.load(snapshot))
        self.assertEqual(device_list.load(str(snapshot))["count"], 1)
        self.assertEqual(mesh_role.load(str(state))["role"],
                         mesh_role.load(state)["role"])
        self.assertEqual(mesh_role.load(str(state))["role"], "re")

    def test_no_path_reader_raises_for_any_argument_type(self):
        for name, call in self._readers().items():
            for value in ("nope.json", b"nope", 0, 1, 2, -1, [], {}, (), 1.5,
                          True, object(), Path("bad\x00path"), Path("\ud800"),
                          "bad\x00path", "\ud800", "x" * 5000, None):
                with self.subTest(reader=name, value=repr(value)[:40]):
                    try:
                        call(value)
                    except Exception as exc:  # noqa: BLE001
                        self.fail(f"{name} raised {type(exc).__name__}: {exc}")

    def test_the_default_path_is_still_what_no_argument_means(self):
        # The coercion must not have changed which file a bare call reads.
        import mesh_role

        self.assertEqual(device_list.load(None), device_list.load())
        self.assertEqual(mesh_role.load(None)["role"], mesh_role.load()["role"])


class CliTests(EnvBase):
    def _run(self, argv, env_offline=False):
        td, inv = self._inventory_dir()
        out, err = io.StringIO(), io.StringIO()
        env = ENV_OFFLINE if env_offline else ENV_ONLINE
        with patch.object(device_list, "_urlopen", _boom), patch.object(
            device_list, "_discover_miio", _boom
        ), patch.object(device_list, "DEFAULT_INVENTORY", inv), patch.object(
            device_list, "STORE_PATH", td / "store" / "device_list.json"
        ), patch.dict("os.environ", env, clear=False), patch(
            "sys.stdout", out
        ), patch("sys.stderr", err):
            rc = device_list._cli(argv)
        return rc, out.getvalue(), err.getvalue()

    def test_cli_offline_flag_prints_inventory_json(self):
        rc, out, err = self._run(["--offline"])
        self.assertEqual(rc, 0)
        data = json.loads(out)
        self.assertTrue(data["offline"])
        self.assertIn(LAMP_DID, [d["did"] for d in data["devices"]])
        self.assertIn("offline", err)

    def test_cli_offline_env_needs_no_flag(self):
        rc, out, _err = self._run([], env_offline=True)
        self.assertEqual(rc, 0)
        self.assertTrue(json.loads(out)["offline"])

    def test_cli_offline_never_resolves_a_stok(self):
        with patch.object(device_list, "resolve_stok", _boom):
            rc, out, _err = self._run(["--offline", "--stok", "deadbeef"])
        self.assertEqual(rc, 0)
        self.assertTrue(json.loads(out)["offline"])

    def test_cli_help_documents_the_switch(self):
        for flag in ("-h", "--help", "help"):
            rc, out, err = self._run([flag])
            self.assertEqual(rc, 0, flag)
            self.assertEqual(err, "")
            self.assertIn("--offline", out)
            self.assertIn("XH_OFFLINE", out)


class ClosedSinkTests(EnvBase):
    """`xh devices` writes one stderr row per device, then the document.

    That ordering makes this the most reachable form of the closed-pipe bug
    lib/jsonout.py was written for. `xh devices 2>&1 | head -2` puts both sinks
    on the same pipe; head stops reading after the second row and the third
    row's write raised BrokenPipeError out of _cli(), so the JSON document -- the
    command's API -- was never emitted at all. The row count is the LAN's, not
    this module's, so there is no size at which it is a corner case: measured on
    a 600-row inventory the child exited 120 with nothing, where the same run
    with an open stdout produced the whole list and exit 0.
    """

    def _many_rows(self, count=600):
        devices = [
            {
                "id": str(9000000 + i),
                "did": str(9000000 + i),
                "name": f"dev-{i}",
                "model": "xiaomi.router.rd08",
                "ip": f"192.168.1.{i % 250 + 1}",
            }
            for i in range(count)
        ]
        return self._inventory_dir(json.dumps({"devices": devices}))

    def _run(self, argv, inv, td, out, err, env=ENV_OFFLINE):
        with patch.object(device_list, "_urlopen", _boom), \
             patch.object(device_list, "_discover_miio", _boom), \
             patch.object(device_list, "DEFAULT_INVENTORY", inv), \
             patch.object(device_list, "STORE_PATH", td / "store" / "device_list.json"), \
             patch.dict("os.environ", env, clear=False), \
             patch.object(jsonout, "_stderr_lost", False), \
             patch("sys.stdout", out), patch("sys.stderr", err):
            return device_list._cli(argv)

    def test_the_document_survives_a_stderr_that_dies_on_the_first_row(self):
        td, inv = self._many_rows()
        out = io.StringIO()
        self.assertEqual(self._run(["--offline"], inv, td, out, _BrokenSink()), 0)
        self.assertEqual(len(json.loads(out.getvalue())["devices"]), 600)

    def test_the_rows_are_dropped_after_the_first_failure_not_retried(self):
        td, inv = self._many_rows(count=40)
        sink = _BrokenSink()
        out = io.StringIO()
        self.assertEqual(self._run(["--offline"], inv, td, out, sink), 0)
        # One attempt for the whole run, including the offline note and all 40
        # rows: the same contract jsonout.write() keeps for stdout.
        self.assertEqual(sink.writes, 1)

    def test_a_working_stderr_still_gets_every_row(self):
        """The control: the guard must not cost the diagnostics it protects."""
        td, inv = self._many_rows(count=12)
        out, err = io.StringIO(), io.StringIO()
        self.assertEqual(self._run(["--offline"], inv, td, out, err), 0)
        lines = err.getvalue().splitlines()
        self.assertEqual(lines[0], "offline: inventory only, no request to the gateway")
        self.assertEqual(len(lines), 13)
        self.assertIn("192.168.1.1  dev-0  inventory", lines[1])

    def test_a_merged_closed_pipe_is_a_quiet_status_not_one_twenty(self):
        """End to end, with a pipe whose read end is gone before the child starts.

        120 is CPython's status for a failed flush at exit and is not a status
        this CLI chooses. Exit 1 is: it is what jsonout.emit() already answers
        for a document that could not be written, which is the honest report
        when stdout is the API and stdout is gone.
        """
        td, inv = self._many_rows()
        runner = (
            "import sys,pathlib,device_list;"
            "device_list.DEFAULT_INVENTORY=pathlib.Path(sys.argv[1]);"
            "device_list.STORE_PATH=pathlib.Path(sys.argv[2]);"
            "raise SystemExit(device_list.cli(['--offline']))"
        )
        env = dict(os.environ)
        env.update(XH_OFFLINE="1", PYTHONPATH=str(Path(device_list.__file__).parent))
        read_fd, write_fd = os.pipe()
        os.close(read_fd)
        try:
            proc = subprocess.run(
                [sys.executable, "-c", runner, str(inv), str(td / "dl.json")],
                stdout=write_fd, stderr=write_fd, env=env, timeout=120,
            )
        finally:
            os.close(write_fd)
        self.assertEqual(proc.returncode, 1)

    def test_the_same_loss_through_an_ordinary_shell_pipeline(self):
        """`2>&1 | head -2`, the spelling a caller types."""
        td, inv = self._many_rows()
        runner = (
            "import sys,pathlib,device_list;"
            "device_list.DEFAULT_INVENTORY=pathlib.Path(sys.argv[1]);"
            "device_list.STORE_PATH=pathlib.Path(sys.argv[2]);"
            "raise SystemExit(device_list.cli(['--offline']))"
        )
        env = dict(os.environ)
        env.update(XH_OFFLINE="1", PYTHONPATH=str(Path(device_list.__file__).parent))
        proc = subprocess.run(
            [
                "bash", "-c",
                f"{shlex.quote(sys.executable)} -c {shlex.quote(runner)} "
                f"{shlex.quote(str(inv))} {shlex.quote(str(td / 'dl.json'))} "
                f"2>&1 | head -2; exit ${{PIPESTATUS[0]}}",
            ],
            capture_output=True, text=True, env=env, timeout=120,
        )
        # The reader's two lines, and nothing about how the writer felt about
        # losing it: a traceback would have arrived on this same merged stream.
        self.assertEqual(
            proc.stdout.splitlines(),
            ["offline: inventory only, no request to the gateway",
             "192.168.1.1  dev-0  inventory"],
        )
        self.assertNotIn("Traceback", proc.stdout + proc.stderr)
        self.assertNotIn("BrokenPipeError", proc.stdout + proc.stderr)
        self.assertNotIn("Exception ignored", proc.stdout + proc.stderr)
        self.assertEqual(proc.returncode, 1, "120 is a failed flush, not a status")

    def test_an_open_run_is_unchanged_end_to_end(self):
        """The whole list and exit 0, which is what the pipe used to cost."""
        td, inv = self._many_rows()
        runner = (
            "import sys,pathlib,device_list;"
            "device_list.DEFAULT_INVENTORY=pathlib.Path(sys.argv[1]);"
            "device_list.STORE_PATH=pathlib.Path(sys.argv[2]);"
            "raise SystemExit(device_list.cli(['--offline']))"
        )
        env = dict(os.environ)
        env.update(XH_OFFLINE="1", PYTHONPATH=str(Path(device_list.__file__).parent))
        proc = subprocess.run(
            [sys.executable, "-c", runner, str(inv), str(td / "dl.json")],
            capture_output=True, text=True, env=env, timeout=120,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(json.loads(proc.stdout)["count"], 600)
        # 600 rows plus the offline note, all still on stderr.
        self.assertEqual(len(proc.stderr.splitlines()), 601)

    def test_the_hub_yaml_refusal_keeps_its_exit_two(self):
        """A usage-class refusal must not depend on anyone reading the reason.

        ENV_ONLINE rather than the offline default: --offline never resolves a
        host, so this branch is only reachable on the path that would query one.
        Nothing is dialled -- config_host() refuses before a socket exists, which
        is what the exit 2 means.
        """
        td, inv = self._inventory_dir()
        out = io.StringIO()
        with patch.object(device_list, "config_host",
                          return_value=(None, "production.host is not set")):
            rc = self._run([], inv, td, out, _BrokenSink(), env=ENV_ONLINE)
        self.assertEqual(rc, 2)

    def test_a_parser_refusal_keeps_its_exit_two(self):
        td, inv = self._inventory_dir()
        out = io.StringIO()
        self.assertEqual(self._run(["--nope"], inv, td, out, _BrokenSink()), 2)

    def test_help_still_reaches_a_stdout_that_works(self):
        td, inv = self._inventory_dir()
        for flag in ("-h", "--help", "help"):
            with self.subTest(flag=flag):
                out = io.StringIO()
                rc = self._run([flag], inv, td, out, _BrokenSink())
                self.assertEqual(rc, 0)
                self.assertIn("--offline", out.getvalue())
                self.assertIn("XH_OFFLINE", out.getvalue())


class NoSinkTests(EnvBase):
    """A pipe with no reader is not the only broken sink; a *missing* one is.

    ClosedSinkTests above hands the child a pipe whose read end is gone, so the
    guards see BrokenPipeError. A stream whose fd was closed *before* exec is
    not a closed file: sys.stdout and sys.stderr are None, every call on them is
    an AttributeError, and that is in none of those clauses. Measured:

        python3 lib/device_list.py --help >&-   ->  exit 1 and two tracebacks,
            against the 0 every --help in this repo answers with. Two, because
            jsonout.settle() raises again out of the `finally` meant to keep the
            refusal paths quiet;
        python3 lib/device_list.py --nope 2>&-  ->  exit 2, correct, with the
            usage block on *stdout*: argparse's error() opens with
            print_usage(_sys.stderr), and print_usage substitutes stdout for a
            `file` of None. stdout here is a JSON document, which is the one
            stream this module goes through jsonout to keep parseable.

    `>&-`/`2>&-` and not a redirect to /dev/null: this state cannot be reached
    from inside the interpreter (`os.close(1)` leaves a TextIOWrapper on a bad
    fd, which fails EBADF and is caught), so only a shell closing the descriptor
    across the exec produces it.
    """

    RUNNER = (
        "import sys,pathlib,device_list;"
        "device_list.DEFAULT_INVENTORY=pathlib.Path(sys.argv[1]);"
        "device_list.STORE_PATH=pathlib.Path(sys.argv[2]);"
        "raise SystemExit(device_list.cli(sys.argv[3:]))"
    )

    def _no_sink(self, argv, close="1"):
        td, inv = self._inventory_dir()
        env = dict(os.environ)
        env.update(XH_OFFLINE="1",
                   PYTHONPATH=str(Path(device_list.__file__).parent))
        command = " ".join(
            shlex.quote(word)
            for word in (sys.executable, "-c", self.RUNNER, str(inv),
                         str(td / "dl.json"), *argv)
        )
        redirect = ">&-" if close == "1" else "2>&-"
        return subprocess.run(
            ["sh", "-c", f"exec {command} {redirect}"],
            capture_output=True, text=True, env=env, timeout=120,
        )

    def test_the_shell_really_hands_the_child_a_none_stdout(self):
        """The control for _no_sink(): without this the cases below prove nothing."""
        proc = subprocess.run(
            ["sh", "-c", 'exec "$1" -c "$2" >&-', "sh", sys.executable,
             "import sys; sys.stderr.write(repr(sys.stdout))"],
            capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(proc.stderr, "None")

    def test_help_answers_zero_with_no_stdout(self):
        for flag in ("-h", "--help", "help"):
            with self.subTest(flag=flag):
                proc = self._no_sink([flag])
                self.assertNotIn("Traceback", proc.stderr)
                self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_a_document_that_cannot_be_written_is_the_same_status_as_a_dead_pipe(self):
        """Exit 1, which is what jsonout.emit() answers for an unwritable document."""
        proc = self._no_sink(["--offline"])
        self.assertNotIn("Traceback", proc.stderr)
        self.assertEqual(proc.returncode, 1)

    def test_a_usage_error_keeps_its_exit_two_with_no_stderr(self):
        for argv in (["--nope"], ["--host", ""], ["--host", "bad host"]):
            with self.subTest(argv=argv):
                proc = self._no_sink(argv, close="2")
                self.assertEqual(proc.returncode, 2, proc.stdout)

    def test_the_usage_block_never_falls_back_to_the_document_stream(self):
        for argv in (["--nope"], ["--host", "bad host"]):
            with self.subTest(argv=argv):
                proc = self._no_sink(argv, close="2")
                self.assertEqual(proc.stdout, "")

    def test_a_document_is_still_written_when_only_stderr_is_gone(self):
        """Only the sink that is gone is affected; the rows go with it."""
        proc = self._no_sink(["--offline"], close="2")
        self.assertEqual(proc.returncode, 0)
        self.assertTrue(json.loads(proc.stdout)["offline"])

    def test_a_usage_error_still_prints_all_three_lines_on_a_real_stderr(self):
        """The control: removing argparse's substitution must not lose the usage."""
        td, inv = self._inventory_dir()
        env = dict(os.environ)
        env.update(XH_OFFLINE="1",
                   PYTHONPATH=str(Path(device_list.__file__).parent))
        proc = subprocess.run(
            [sys.executable, "-c", self.RUNNER, str(inv), str(td / "dl.json"),
             "--nope"],
            capture_output=True, text=True, env=env, timeout=120,
        )
        self.assertEqual(proc.returncode, 2)
        self.assertEqual(proc.stdout, "")
        self.assertIn("usage: xh devices", proc.stderr)
        self.assertIn("error: unrecognized arguments", proc.stderr)
        self.assertIn("--help", proc.stderr)


class RepoRootTests(EnvBase):
    """The three paths this module roots, and the variable the tree is found by.

    STORE_PATH, DEFAULT_INVENTORY and STOK_FILE were rooted at wherever `lib/`
    sits, while luci/luci_shim.py ROOT, lan/miio_scan.py ROOT,
    lan/miio_probe.py ROOT and lib/mesh_role.py repo_root() all read
    XIAOMIHUB_ROOT for the same tree. The shipped configurations make the two
    answers the same string, so this is about the case where they differ: the
    shim reads hub.yaml from its ROOT and calls refresh() from the devicelist
    route, and a snapshot cached under a different root — or a gateway token
    looked for under one — is a split tree rather than a fallback.
    """

    def _fresh(self, root):
        """device_list imported again, with XIAOMIHUB_ROOT as `root`.

        A fresh module rather than a reload: the paths are import-time
        constants (patched per test by name everywhere else in this file), so
        the env has to be in place before the module body runs.
        """
        import importlib.util

        env = {} if root is None else {"XIAOMIHUB_ROOT": root}
        with patch.dict("os.environ", env, clear=False):
            if root is None:
                os.environ.pop("XIAOMIHUB_ROOT", None)
            spec = importlib.util.spec_from_file_location(
                "device_list_rooted_probe", Path(device_list.__file__)
            )
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
        return mod

    def test_the_rooted_paths_follow_xiaomihub_root(self):
        td = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, td, True)
        mod = self._fresh(str(td))
        self.assertEqual(mod.REPO, td)
        self.assertEqual(mod.STORE_PATH, td / "data" / "local" / "device_list.json")
        self.assertEqual(mod.DEFAULT_INVENTORY, td / "inventory.json")
        self.assertEqual(mod.STOK_FILE, td / "identity" / "incoming" / "xq_stok")

    def test_an_unset_root_is_still_the_directory_lib_sits_in(self):
        # The shipped answer, unchanged: this is what every caller that does
        # not set the variable has always got.
        mod = self._fresh(None)
        self.assertEqual(mod.REPO, Path(device_list.__file__).resolve().parent.parent)

    def test_a_blank_root_is_not_the_current_directory(self):
        """`XIAOMIHUB_ROOT=` must not put the snapshot under the cwd.

        Path("") is Path("."), which is the failure luci_shim `_env_dir`
        documents: an env file written without a value, or a compose
        interpolation of an unset variable, would have moved all three paths to
        whatever directory the process happened to start in.
        """
        expected = Path(device_list.__file__).resolve().parent.parent
        for blank in ("", " ", "\t", "  \n "):
            with self.subTest(value=repr(blank)):
                self.assertEqual(self._fresh(blank).REPO, expected)

    def test_a_padded_root_still_names_the_directory_it_meant(self):
        td = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, td, True)
        self.assertEqual(self._fresh(f"  {td}  ").REPO, td)

    def test_the_shim_and_this_module_agree_on_the_root(self):
        """The split this closes, asserted against the other reader.

        luci/luci_shim.py imports this module and calls refresh() from its
        devicelist route, so the two disagreeing about where the tree is meant
        the shim answered from one root's hub.yaml and cached under another's
        data/.
        """
        import importlib.util

        td = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, td, True)
        shim_path = Path(device_list.__file__).resolve().parents[1] / "luci" / "luci_shim.py"
        with patch.dict("os.environ", {"XIAOMIHUB_ROOT": str(td)}, clear=False):
            spec = importlib.util.spec_from_file_location(
                "luci_shim_rooted_probe", shim_path
            )
            shim = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(shim)
        self.assertEqual(shim.ROOT, self._fresh(str(td)).REPO)

    def test_the_cli_saves_under_the_root_it_was_given_and_nowhere_else(self):
        """A child process is the only way to check this, and the reason to.

        `refresh()` calls `save(payload)` with no path on every run, including
        from the CLI, and STORE_PATH is an import-time constant: patching it in
        this process does nothing for a subprocess. Before the root was read
        from the environment there was no way to redirect that child at all,
        and the CLI cases in this file wrote a real
        `data/local/device_list.json` into the checkout they were running from
        — gitignored, so nothing showed it. On a hub that is the live cache the
        shim serves on its devicelist route, replaced with a fixture.
        """
        td = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, td, True)
        (td / "data" / "local").mkdir(parents=True)
        # CHECKOUT_STORE, not STORE_PATH: EnvBase rebinds that name to a
        # temporary directory, so asserting against it would be asserting that
        # the child did not write a path it was never told about.
        before = CHECKOUT_STORE.read_bytes() if CHECKOUT_STORE.is_file() else None

        env = dict(os.environ, XIAOMIHUB_ROOT=str(td),
                   PYTHONPATH=str(Path(device_list.__file__).parent))
        env["XH_OFFLINE"] = "1"  # no socket from the child, on any path
        proc = subprocess.run(
            [sys.executable, device_list.__file__, "--offline"],
            capture_output=True, text=True, timeout=60, env=env,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertNotIn("Traceback", proc.stderr)

        sandboxed = td / "data" / "local" / "device_list.json"
        self.assertTrue(sandboxed.is_file(), "the child saved nothing under its root")
        self.assertTrue(json.loads(sandboxed.read_text(encoding="utf-8"))["offline"])
        after = CHECKOUT_STORE.read_bytes() if CHECKOUT_STORE.is_file() else None
        self.assertEqual(before, after, "the child wrote the checkout's own snapshot")


class DiscoverBridgeTests(unittest.TestCase):
    """_discover_miio(), the one function here every other test stubs out.

    It is stubbed because it is the part of this module that puts a UDP
    broadcast on the wire, so nothing ever ran it -- and it is a bridge to
    another module, which is exactly the shape that breaks in silence: every
    failure inside it is `return []`, and [] is also what a successful scan of a
    quiet segment returns. A signature change in miio_discover.discover() would
    have made `xh devices --scan` report success with nothing found.

    No network here either. `discover` is replaced by a stub that records how it
    was called, which is the whole contract this side owns: one call, carrying
    the bound. The real signature is checked separately, without calling it.
    """

    def _bridge(self, behaviour):
        """Run the real _discover_miio() against a stub discover().

        Patched into sys.modules, because the bridge imports the name inside
        the function -- which is the point: an import that fails is one of the
        failures it has to absorb.
        """
        import miio_discover

        calls = []

        def stub(**kwargs):
            calls.append(kwargs)
            return behaviour(kwargs)

        with patch.object(miio_discover, "discover", stub):
            return calls, device_list._discover_miio()

    def test_the_scan_is_called_once_and_carries_the_bound(self):
        calls, got = self._bridge(lambda _kw: [])
        self.assertEqual(calls, [{"timeout": device_list.MIIO_SCAN_TIMEOUT}])
        self.assertEqual(got, [])

    def test_the_bound_is_shorter_than_the_http_budget(self):
        # The two are different budgets, not one scaled: MIIO_SCAN_TIMEOUT is a
        # UDP sweep of the segment, DEFAULT_TIMEOUT is a fetch from one gateway.
        self.assertLess(device_list.MIIO_SCAN_TIMEOUT,
                        device_list.DEFAULT_TIMEOUT)
        self.assertGreater(device_list.MIIO_SCAN_TIMEOUT, 0)

    def test_refresh_does_not_scale_the_scan_with_its_own_timeout(self):
        # `refresh(timeout=...)` is the per-fetch HTTP budget. It reached the
        # two fetches and never this one, and the docstring now says so.
        calls = []

        def stub(**kwargs):
            calls.append(kwargs)
            return []

        mod = sys.modules["miio_discover"]
        with tempfile.TemporaryDirectory() as td, \
                patch.object(mod, "discover", stub), \
                patch.object(device_list, "fetch_topo", lambda *a, **k: None), \
                patch.object(device_list, "fetch_cap_devicelist",
                             lambda *a, **k: None), \
                patch.object(device_list, "resolve_stok", lambda *a, **k: ""), \
                patch.object(device_list, "STORE_PATH",
                             Path(td) / "device_list.json"), \
                patch.dict("os.environ", {"XH_OFFLINE": "", "XQ_STOK": ""},
                           clear=False):
            device_list.refresh(host="10.0.0.9", scan=True, timeout=25.0,
                                inventory_path=Path(td) / "absent.json")
        self.assertEqual(calls, [{"timeout": device_list.MIIO_SCAN_TIMEOUT}])

    def test_a_typeerror_from_inside_the_scan_is_not_retried(self):
        # This is the regression. The removed arm answered a TypeError by
        # calling discover() again with no timeout -- discover's own 2.0s
        # default -- so the one path that ever put a scan on the wire unbounded
        # from here was the error handler of the function that exists to bound
        # it. A TypeError is now an exception like any other.
        def raiser(_kw):
            raise TypeError("unsupported operand type(s): 'NoneType' + 'float'")

        calls, got = self._bridge(raiser)
        self.assertEqual(calls, [{"timeout": device_list.MIIO_SCAN_TIMEOUT}])
        self.assertEqual(got, [])

    def test_the_real_discover_accepts_the_call_this_bridge_makes(self):
        """The contract the removed retry was standing in for.

        Checked with signature().bind and never called, so this asserts the
        call is *well formed* without opening a socket. If discover() ever stops
        taking `timeout`, this fails here rather than at a caller who would
        instead get a scan with no bound, or (now) silently nothing.
        """
        import miio_discover

        sig = inspect.signature(miio_discover.discover)
        sig.bind(timeout=device_list.MIIO_SCAN_TIMEOUT)
        param = sig.parameters.get("timeout")
        self.assertIsNotNone(param, "discover() no longer takes a timeout")
        self.assertEqual(param.kind, inspect.Parameter.KEYWORD_ONLY)
        # And the default the retry used to fall back to is still the larger
        # number, which is what made that fallback a loosening rather than a
        # no-op.
        self.assertGreater(param.default, device_list.MIIO_SCAN_TIMEOUT)

    def test_an_unimportable_discover_is_an_empty_scan_not_a_traceback(self):
        # The scan is an enrichment of a list built from three other sources;
        # a missing module must not be why `xh devices` has no answer.
        with patch.dict(sys.modules, {"miio_discover": None}):
            self.assertEqual(device_list._discover_miio(), [])

    def test_a_scan_that_fails_on_the_wire_is_an_empty_scan(self):
        for exc in (OSError("no route to host"), RuntimeError("boom"),
                    ValueError("bad reply")):
            with self.subTest(exc=type(exc).__name__):
                def raiser(_kw, _e=exc):
                    raise _e

                _calls, got = self._bridge(raiser)
                self.assertEqual(got, [])

    def test_every_row_reaches_build_as_a_dict(self):
        # discover() is typed list[dict], but this is what a caller of *this*
        # function is promised regardless: from_miio() reads .get() off each row.
        calls, got = self._bridge(
            lambda _kw: [{"did": "1"}, "bare-string", 42, None]
        )
        self.assertEqual(calls, [{"timeout": device_list.MIIO_SCAN_TIMEOUT}])
        self.assertTrue(all(isinstance(row, dict) for row in got))
        self.assertEqual(got, [{"did": "1"}, {"did": "bare-string"},
                               {"did": "42"}, {"did": "None"}])
        # And they survive the merge, which is the reason the coercion is here.
        device_list.from_miio(got)

    def test_a_dict_result_is_read_from_either_key(self):
        for payload, want in (
            ({"devices": [{"did": "a"}]}, [{"did": "a"}]),
            ({"list": [{"did": "b"}]}, [{"did": "b"}]),
            # An empty `devices` falls through to `list`, which is what `or`
            # does here and is the more useful of the two readings.
            ({"devices": [], "list": [{"did": "c"}]}, [{"did": "c"}]),
            ({"devices": "not-a-list"}, []),
            ({}, []),
        ):
            with self.subTest(payload=payload):
                _calls, got = self._bridge(lambda _kw, p=payload: p)
                self.assertEqual(got, want)

    def test_a_result_that_is_neither_shape_is_empty(self):
        for payload in (None, "devices", 7, object()):
            with self.subTest(payload=type(payload).__name__):
                _calls, got = self._bridge(lambda _kw, p=payload: p)
                self.assertEqual(got, [])

    def test_the_only_call_to_discover_here_passes_the_bound(self):
        """One call site, and it names `timeout`.

        Read from the AST rather than by counting text, because "discover(" is
        also a substring of "_discover_miio(" and of the prose above it. A second
        call site needs its own bound, and an unbounded one is what the removed
        retry was; this is where either gets noticed.
        """
        tree = ast.parse(Path(device_list.__file__).read_text(encoding="utf-8"))
        sites = [
            node for node in ast.walk(tree)
            if isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "discover"
        ]
        self.assertEqual(len(sites), 1, "discover() is called more than once")
        self.assertEqual(sites[0].args, [], "discover() is keyword-only")
        self.assertEqual([kw.arg for kw in sites[0].keywords], ["timeout"])

    def test_load_returns_deep_copies_isolated_from_cache(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "devices.json"
            device_list.save({"devices": [{"did": "123", "name": "Light", "extra": {"k": "v"}}]}, path=p)
            d1 = device_list.load(path=p)
            d1["devices"][0]["name"] = "MUTATED"
            d1["devices"][0]["extra"]["k"] = "POISON"
            d1["devices"].clear()

            d2 = device_list.load(path=p)
            self.assertEqual(len(d2["devices"]), 1)
            self.assertEqual(d2["devices"][0]["name"], "Light")
            self.assertEqual(d2["devices"][0]["extra"]["k"], "v")


if __name__ == "__main__":
    unittest.main()
