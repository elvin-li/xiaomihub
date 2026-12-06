import json
import os
import socket
import tempfile
import threading
import time
import unittest
from unittest import mock
from pathlib import Path

import mesh_view
from mesh_view import (
    OFFLINE_ENV_VARS,
    as_devicelist,
    as_mesh_info,
    as_scan_mesh_node,
    display_mac,
    live_devices,
    mesh_rows,
    offline_mode,
    snapshot,
)

LOCAL_DID = "1990000423"
LOCAL_MAC = "02:00:00:00:04:23"
RP03_DID = "200000004"
PROD_DID = "100000001"

DEVICES = [
    {
        "did": LOCAL_DID,
        "ip": "192.168.1.206",
        "model": "xiaomi.router.rd08",
        "name": "XiaomiHub_Local",
        "token": "aabbccddeeff00112233445566778899",
    },
    {
        "did": RP03_DID,
        "ip": "192.168.1.30",
        "model": "xiaomi.router.rp03",
        "name": "rp03_minet_0004",
    },
    {
        "did": PROD_DID,
        "ip": "192.168.1.202",
        "model": "xiaomi.router.rd08",
        "name": "客厅路由器",
    },
]

LOCAL = {
    "ip": "192.168.1.206",
    "did": LOCAL_DID,
    "mac": LOCAL_MAC,
    "name": "XiaomiHub_Local",
    "model": "xiaomi.router.rd08",
}


def _restore_env(name: str, value: str | None) -> None:
    if value is None:
        os.environ.pop(name, None)
    else:
        os.environ[name] = value


class _EnvPinned(unittest.TestCase):
    """Pins every offline switch this module reads, unset unless asked.

    Each test states the whole environment it wants, so the suite asserts the
    same things under `XH_OFFLINE=1 sh scripts/test.sh` as under a bare run.
    """

    def setUp(self):
        super().setUp()
        self.pin_env()

    def pin_env(self, **values):
        for name in OFFLINE_ENV_VARS:
            self.addCleanup(_restore_env, name, os.environ.get(name))
        for name in OFFLINE_ENV_VARS:
            value = values.get(name)
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value


class MeshViewTests(_EnvPinned):
    def test_mesh_rows_drops_local_keeps_neighbors(self):
        rows = mesh_rows(DEVICES, LOCAL_DID)
        dids = [_did(r) for r in rows]
        self.assertEqual(len(rows), 2)
        self.assertNotIn(LOCAL_DID, dids)
        self.assertIn(RP03_DID, dids)
        self.assertIn(PROD_DID, dids)

    def test_as_devicelist_local_first_and_isap(self):
        rows = mesh_rows(DEVICES, LOCAL_DID)
        payload = as_devicelist(rows, LOCAL)
        lst = payload["list"]
        self.assertEqual(payload["code"], 0)
        self.assertEqual(len(lst), 3)
        self.assertEqual(lst[0]["did"], LOCAL_DID)
        self.assertEqual(lst[0]["isap"], 1)
        self.assertEqual(lst[0]["mac"], LOCAL_MAC)
        dids = [item["did"] for item in lst]
        self.assertIn(PROD_DID, dids)
        self.assertNotEqual(dids, [PROD_DID])
        self.assertGreater(len(dids), 1)

    def test_as_scan_mesh_node_excludes_local(self):
        rows = mesh_rows(DEVICES, LOCAL_DID)
        payload = as_scan_mesh_node(rows)
        self.assertEqual(payload["code"], 0)
        self.assertEqual(len(payload["list"]), 2)
        dumped = json.dumps(payload)
        self.assertNotIn(LOCAL_DID, dumped)

    def test_display_mac_from_did(self):
        mac = display_mac(RP03_DID)
        self.assertTrue(mac.startswith("02:00:"))

    def test_display_mac_garbage_gets_its_own_address(self):
        # A DID this module cannot spell out still gets an address of its own
        # rather than the shared 02:00:00:00:00:00 it used to; see
        # DisplayMacIsInjectiveTests. Only an absent DID answers that value.
        self.assertNotEqual(display_mac("not-a-did"), "02:00:00:00:00:00")
        self.assertTrue(display_mac("not-a-did").startswith("02:"))
        self.assertEqual(display_mac(None), "02:00:00:00:00:00")
        self.assertEqual(display_mac(""), "02:00:00:00:00:00")
        self.assertEqual(display_mac("", fallback="aa:bb:cc:dd:ee:ff"), "aa:bb:cc:dd:ee:ff")
        # A caller that knows an address still beats the derived one.
        self.assertEqual(display_mac("not-a-did", fallback="aa:bb:cc:dd:ee:ff"),
                         "aa:bb:cc:dd:ee:ff")

    def test_json_has_no_secrets(self):
        rows = mesh_rows(DEVICES, LOCAL_DID)
        snap = snapshot(
            DEVICES,
            local_did=LOCAL_DID,
            local_ip=LOCAL["ip"],
            local_mac=LOCAL_MAC,
            local_name=LOCAL["name"],
            local_model=LOCAL["model"],
        )
        blob = json.dumps([
            as_devicelist(rows, LOCAL),
            as_scan_mesh_node(rows),
            as_mesh_info(rows, LOCAL),
            snap,
        ])
        self.assertNotIn("luci_password", blob)
        self.assertNotIn("aabbccddeeff00112233445566778899", blob)

    def test_snapshot_none_does_not_scan(self):
        import mesh_view as mv

        def boom(*_a, **_k):
            raise AssertionError("discover must not run")

        orig = mv.live_devices
        mv.live_devices = boom
        try:
            snap = snapshot(
                None,
                local_did=LOCAL_DID,
                local_ip=LOCAL["ip"],
                local_mac=LOCAL_MAC,
                local_name=LOCAL["name"],
                local_model=LOCAL["model"],
            )
            self.assertEqual(snap["local"]["did"], LOCAL_DID)
            self.assertEqual(snap["rows"], [])
        finally:
            mv.live_devices = orig

    def test_snapshot_enriches_inventory_names(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "inventory.json"
            path.write_text(json.dumps({
                "devices": [{
                    "id": RP03_DID,
                    "name": "rp03_minet_0004",
                    "model": "xiaomi.router.rp03",
                }],
            }))
            snap = snapshot(
                [{"did": RP03_DID, "ip": "192.168.1.30"}],
                local_did=LOCAL_DID,
                local_ip=LOCAL["ip"],
                local_mac=LOCAL_MAC,
                local_name=LOCAL["name"],
                local_model=LOCAL["model"],
                inventory_path=str(path),
            )
            self.assertEqual(len(snap["rows"]), 1)
            self.assertEqual(snap["rows"][0]["name"], "rp03_minet_0004")
            self.assertEqual(snap["rows"][0]["model"], "xiaomi.router.rp03")

    def test_snapshot_unions_inventory_routers_without_scan(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "inventory.json"
            path.write_text(json.dumps({
                "devices": [{
                    "id": RP03_DID,
                    "name": "rp03_minet_0004",
                    "model": "xiaomi.router.rp03",
                }],
            }))
            snap = snapshot(
                [],
                local_did=LOCAL_DID,
                local_ip=LOCAL["ip"],
                local_mac=LOCAL_MAC,
                local_name=LOCAL["name"],
                local_model=LOCAL["model"],
                inventory_path=str(path),
            )
            self.assertEqual(len(snap["rows"]), 1)
            self.assertEqual(snap["rows"][0]["did"], RP03_DID)
            self.assertEqual(snap["rows"][0]["name"], "rp03_minet_0004")

    def test_oversized_inventory_file_is_ignored(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "inventory.json"
            payload = {
                "devices": [{"id": RP03_DID, "model": "xiaomi.router.rp03"}],
                "padding": "x" * (2 * 1024 * 1024),
            }
            path.write_text(json.dumps(payload))
            snap = snapshot(
                [],
                local_did=LOCAL_DID,
                local_ip=LOCAL["ip"],
                local_mac=LOCAL_MAC,
                local_name=LOCAL["name"],
                local_model=LOCAL["model"],
                inventory_path=str(path),
            )
            self.assertEqual(snap["rows"], [])

    def test_malformed_inventory_shapes_are_ignored(self):
        with tempfile.TemporaryDirectory() as td:
            for i, blob in enumerate((
                "not-json{",
                json.dumps([["nested"], 1, "text"]),
                json.dumps({"devices": "not-a-list"}),
            )):
                path = Path(td) / f"inventory-{i}.json"
                path.write_text(blob)
                snap = snapshot(
                    [],
                    local_did=LOCAL_DID,
                    local_ip=LOCAL["ip"],
                    local_mac=LOCAL_MAC,
                    local_name=LOCAL["name"],
                    local_model=LOCAL["model"],
                    inventory_path=str(path),
                )
                self.assertEqual(snap["rows"], [])

    def test_missing_inventory_path_is_ignored(self):
        snap = snapshot(
            [],
            local_did=LOCAL_DID,
            local_ip=LOCAL["ip"],
            local_mac=LOCAL_MAC,
            local_name=LOCAL["name"],
            local_model=LOCAL["model"],
            inventory_path="/nonexistent/inventory.json",
        )
        self.assertEqual(snap["rows"], [])


class OfflineModeTests(_EnvPinned):
    def test_env_spellings_that_mean_offline(self):
        for name in OFFLINE_ENV_VARS:
            for value in ("1", "true", "TRUE", "yes", "on", " 1 "):
                with self.subTest(name=name, value=value):
                    self.pin_env(**{name: value})
                    self.assertTrue(offline_mode())

    def test_env_spellings_that_do_not_mean_offline(self):
        for name in OFFLINE_ENV_VARS:
            for value in ("", "0", "false", "no", "off", "maybe"):
                with self.subTest(name=name, value=value):
                    self.pin_env(**{name: value})
                    self.assertFalse(offline_mode())

    def test_explicit_argument_alone_means_offline(self):
        self.assertTrue(offline_mode(True))
        self.assertFalse(offline_mode(False))
        self.assertFalse(offline_mode(None))

    def test_env_wins_over_explicit_online(self):
        for name in OFFLINE_ENV_VARS:
            with self.subTest(name=name):
                self.pin_env(**{name: "1"})
                self.assertTrue(offline_mode(False))

    def test_miio_discover_shares_the_repo_wide_switch(self):
        """One XH_OFFLINE=1 must silence both halves of the discover path."""
        import miio_discover

        self.assertIn("XH_OFFLINE", miio_discover.OFFLINE_ENV_VARS)
        self.assertIn("XH_OFFLINE", OFFLINE_ENV_VARS)
        for name in miio_discover.OFFLINE_ENV_VARS:
            self.assertIn(name, OFFLINE_ENV_VARS)


class LiveDevicesOfflineTests(_EnvPinned):
    def setUp(self):
        super().setUp()
        self._reset_cache()
        self.addCleanup(self._reset_cache)

    def _reset_cache(self):
        mesh_view._cached_at = 0.0
        mesh_view._cached_devices = []

    def _no_discover(self):
        """discover() itself is the UDP broadcast, so calling it is the bug."""
        def boom(*_a, **_k):
            raise AssertionError("offline live_devices called miio discover")

        return mock.patch("miio_discover.discover", boom)

    def test_env_var_returns_empty_without_discovering(self):
        for name in OFFLINE_ENV_VARS:
            with self.subTest(name=name):
                self._reset_cache()
                self.pin_env(**{name: "1"})
                with self._no_discover():
                    self.assertEqual(live_devices(), [])

    def test_offline_argument_returns_empty_without_discovering(self):
        with self._no_discover():
            self.assertEqual(live_devices(offline=True), [])

    def test_env_var_beats_explicit_offline_false(self):
        for name in OFFLINE_ENV_VARS:
            with self.subTest(name=name):
                self._reset_cache()
                self.pin_env(**{name: "1"})
                with self._no_discover():
                    self.assertEqual(live_devices(0.6, offline=False), [])

    def test_offline_does_not_poison_the_cache(self):
        rows = [{"did": RP03_DID, "ip": "192.168.1.30"}]
        with mock.patch("miio_discover.discover", lambda **_k: list(rows)):
            self.assertEqual(live_devices(), rows)
        self.pin_env(XH_OFFLINE="1")
        with self._no_discover():
            self.assertEqual(live_devices(), [])
        self.pin_env()
        with self._no_discover():  # served from the cache the online call filled
            self.assertEqual(live_devices(), rows)

    def test_online_still_discovers_by_default(self):
        """Guard the other direction: nothing above disabled the real scan."""
        calls: list[dict] = []

        def fake(**kwargs):
            calls.append(kwargs)
            return [{"did": PROD_DID, "ip": "192.168.1.202"}]

        with mock.patch("miio_discover.discover", fake):
            devices = live_devices(0.6)
        self.assertEqual(len(calls), 1)
        self.assertEqual(devices, [{"did": PROD_DID, "ip": "192.168.1.202"}])

    def test_snapshot_of_offline_live_devices_is_inventory_only(self):
        """What the shim ends up serving: local row, no scanned neighbours."""
        self.pin_env(XH_MESH_VIEW_OFFLINE="1")
        with self._no_discover():
            snap = snapshot(
                live_devices(),
                local_did=LOCAL_DID,
                local_ip=LOCAL["ip"],
                local_mac=LOCAL_MAC,
                local_name=LOCAL["name"],
                local_model=LOCAL["model"],
            )
        self.assertEqual(snap["rows"], [])
        self.assertEqual(snap["local"]["did"], LOCAL_DID)


class LiveDevicesCacheTests(_EnvPinned):
    """The cache is shared by the shim's request threads.

    luci_shim answers on a thread per connection, so before the scan lock
    N concurrent devicelist GETs that missed the cache meant N UDP
    broadcasts at once, each holding a socket for the whole timeout, plus
    N racing writes to the same two module globals.
    """

    def setUp(self):
        super().setUp()
        self._reset_cache()
        self.addCleanup(self._reset_cache)

    def _reset_cache(self):
        mesh_view._cached_at = 0.0
        mesh_view._cached_devices = []

    def test_concurrent_misses_produce_one_scan(self):
        started = threading.Barrier(8, timeout=10)
        calls = []
        lock = threading.Lock()

        def slow_discover(**_kwargs):
            with lock:
                calls.append(1)
            time.sleep(0.05)
            return [{"did": RP03_DID, "ip": "192.168.1.30"}]

        results = []

        def worker():
            started.wait()
            results.append(live_devices())

        with mock.patch("miio_discover.discover", slow_discover):
            threads = [threading.Thread(target=worker) for _ in range(8)]
            for t in threads:
                t.start()
            for t in threads:
                t.join(10)
        self.assertEqual(len(calls), 1, "one cache miss per thread became one scan each")
        self.assertEqual(len(results), 8)
        for rows in results:
            self.assertEqual(rows, [{"did": RP03_DID, "ip": "192.168.1.30"}])

    def test_a_failed_scan_keeps_the_last_known_list(self):
        rows = [{"did": RP03_DID, "ip": "192.168.1.30"}]
        with mock.patch("miio_discover.discover", lambda **_k: list(rows)):
            self.assertEqual(live_devices(), rows)
        mesh_view._cached_at = 0.0  # expire it
        def boom(**_k):
            raise OSError("[Errno 101] Network is unreachable")

        with mock.patch("miio_discover.discover", boom):
            # A transient LAN failure used to pin [] in the cache for the
            # whole TTL, blanking a list that was good a second ago.
            self.assertEqual(live_devices(), rows)
        tries = []

        def counted(**_k):
            tries.append(1)
            raise OSError("[Errno 101] Network is unreachable")

        with mock.patch("miio_discover.discover", counted):
            # And it is not retried on every request: the failed attempt
            # renewed the TTL even though the list did not change.
            self.assertEqual(live_devices(), rows)
        self.assertEqual(tries, [])

    def test_an_empty_scan_still_clears_the_list(self):
        # Distinct from a failure: the LAN answered, and it answered nothing.
        rows = [{"did": RP03_DID, "ip": "192.168.1.30"}]
        with mock.patch("miio_discover.discover", lambda **_k: list(rows)):
            self.assertEqual(live_devices(), rows)
        mesh_view._cached_at = 0.0
        with mock.patch("miio_discover.discover", lambda **_k: []):
            self.assertEqual(live_devices(), [])

    def test_callers_cannot_mutate_the_cache(self):
        rows = [{"did": RP03_DID, "ip": "192.168.1.30"}]
        with mock.patch("miio_discover.discover", lambda **_k: list(rows)):
            first = live_devices()
        first[0]["ip"] = "10.0.0.1"
        first.append({"did": "9"})
        self.assertEqual(live_devices(), rows)


class InventoryCacheTests(_EnvPinned):
    """snapshot() runs per mesh/devicelist GET; the inventory parse should not.

    The shim answers both routes from this module, and _load_inventory
    re-opened and re-parsed inventory.json on each of them.
    """

    def setUp(self):
        super().setUp()
        self.tmp = tempfile.TemporaryDirectory()
        self.path = str(Path(self.tmp.name) / "inventory.json")
        self._write({"devices": [{"did": RP03_DID, "model": "xiaomi.router.rp03",
                                  "name": "study"}]})
        mesh_view._inventory_key = None
        mesh_view._inventory_val = {}
        self.addCleanup(self.tmp.cleanup)

    def _write(self, payload):
        Path(self.path).write_text(json.dumps(payload), encoding="utf-8")

    def _snapshot(self):
        return snapshot([], local_did=LOCAL_DID, local_ip="192.168.1.206",
                        local_mac="", local_name="hub", local_model="",
                        inventory_path=self.path)

    def test_repeated_snapshots_parse_it_once(self):
        self.assertEqual(len(self._snapshot()["rows"]), 1)
        parses = []
        real = json.load

        def counting(fh, *a, **kw):
            parses.append(1)
            return real(fh, *a, **kw)

        with mock.patch.object(mesh_view.json, "load", counting):
            for _ in range(50):
                self._snapshot()
        self.assertEqual(parses, [])

    def test_an_edited_inventory_is_picked_up(self):
        self.assertEqual(len(self._snapshot()["rows"]), 1)
        time.sleep(0.01)
        self._write({"devices": [
            {"did": RP03_DID, "model": "xiaomi.router.rp03"},
            {"did": "1990000999", "model": "xiaomi.router.rd08"},
        ]})
        self.assertEqual(len(self._snapshot()["rows"]), 2)

    def test_an_oversized_inventory_is_not_parsed(self):
        self._write({"devices": [{"did": RP03_DID, "model": "xiaomi.router.rp03",
                                  "pad": "x" * mesh_view._INVENTORY_MAX_BYTES}]})
        self.assertEqual(self._snapshot()["rows"], [])

    def test_a_missing_or_unparseable_inventory_is_empty(self):
        Path(self.path).unlink()
        self.assertEqual(mesh_view._load_inventory(self.path), {})
        Path(self.path).write_text("{not json", encoding="utf-8")
        self.assertEqual(mesh_view._load_inventory(self.path), {})
        self.assertEqual(mesh_view._load_inventory(None), {})

    def test_a_file_replaced_within_one_mtime_tick_is_still_seen(self):
        # inventory.json is written by rename, so the inode moves even when
        # the mtime does not: that is why st_ino is in the key.
        self.assertEqual(len(self._snapshot()["rows"]), 1)
        st = os.stat(self.path)
        other = Path(self.tmp.name) / "next.json"
        other.write_text(json.dumps({"devices": []}), encoding="utf-8")
        os.replace(other, self.path)
        os.utime(self.path, ns=(st.st_atime_ns, st.st_mtime_ns))
        self.assertEqual(self._snapshot()["rows"], [])


class InventoryRowCapTests(_EnvPinned):
    """The bytes cap is not a row cap, and every row here becomes eleven keys.

    lib/device_list.py from_inventory() stops at MAX_SOURCE_ROWS on this same
    file for this same reason; this module read all of them, on the routes the
    shim answers from mesh_snapshot() with no stok.
    """

    def setUp(self):
        super().setUp()
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = str(Path(self.tmp.name) / "inventory.json")
        self.rows = mesh_view.MAX_INVENTORY_ROWS + 50
        Path(self.path).write_text(json.dumps({"devices": [
            {"id": "d%d" % i, "model": "xiaomi.router.rp03", "name": "n%d" % i}
            for i in range(self.rows)
        ]}), encoding="utf-8")
        mesh_view._inventory_key = None
        mesh_view._inventory_val = {}

    def test_the_file_under_test_is_a_legal_one(self):
        # Under the byte cap: the point is that the bytes were bounded and the
        # rows were not.
        self.assertLess(Path(self.path).stat().st_size,
                        mesh_view._INVENTORY_MAX_BYTES)
        self.assertGreater(self.rows, mesh_view.MAX_INVENTORY_ROWS)

    def test_the_index_stops_at_the_cap(self):
        self.assertEqual(len(mesh_view._load_inventory(self.path)),
                         mesh_view.MAX_INVENTORY_ROWS)

    def test_the_rows_the_shim_serves_stop_there_too(self):
        snap = snapshot([], local_did=LOCAL_DID, local_ip="192.168.1.206",
                        local_mac="", local_name="hub", local_model="",
                        inventory_path=self.path)
        self.assertEqual(len(snap["rows"]), mesh_view.MAX_INVENTORY_ROWS)
        # Each row is an eleven-key dict with a nested list on the way out.
        rendered = mesh_view.as_devicelist(snap["rows"], snap["local"])
        self.assertEqual(len(rendered["list"]),
                         mesh_view.MAX_INVENTORY_ROWS + 1)  # + the local row
        self.assertEqual(len(mesh_view.as_mesh_info(
            snap["rows"], snap["local"])["info"]["slave"]),
            mesh_view.MAX_INVENTORY_ROWS)
        self.assertEqual(len(mesh_view.as_scan_mesh_node(snap["rows"])["list"]),
                         mesh_view.MAX_INVENTORY_ROWS)

    def test_the_rows_kept_are_the_ones_the_file_lists_first(self):
        index = mesh_view._load_inventory(self.path)
        self.assertIn("d0", index)
        self.assertNotIn("d%d" % (self.rows - 1), index)

    def test_the_cap_is_the_one_device_list_puts_on_the_same_file(self):
        import device_list
        self.assertEqual(mesh_view.MAX_INVENTORY_ROWS,
                         device_list.MAX_SOURCE_ROWS)


class InventoryKeyAgreementTests(unittest.TestCase):
    """One inventory.json, three readers, three different ideas of its key.

    The file is mounted read-only off the host, so its key names are whatever
    exported it -- which is why each reader accepts aliases. They accepted
    different ones: device_list took did/device_id/id, this module took id/did,
    and miio_discover.enrich took id alone. So a `device_id`-keyed file was
    invisible here while `xh devices` listed the router, and a `did`-keyed one
    was folded by both of those while `xh lan scan` printed the row unnamed.
    """

    # Not LOCAL_DID: snapshot() drops the local sidecar's own row.
    DID = RP03_DID
    KEYS = ("did", "device_id", "id")

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def _inventory(self, key):
        path = Path(self.tmp.name) / ("inv_%s.json" % key)
        path.write_text(json.dumps({"devices": [
            {key: self.DID, "name": "AtticRouter",
             "model": "xiaomi.router.rp03", "ip": "192.168.1.30"}]}),
            encoding="utf-8")
        mesh_view._inventory_key = None
        mesh_view._inventory_val = {}
        return path

    def test_every_key_the_other_readers_accept_is_indexed_here(self):
        for key in self.KEYS:
            with self.subTest(key=key):
                self.assertIn(self.DID, mesh_view._load_inventory(
                    str(self._inventory(key))))

    def test_a_router_named_by_any_of_them_reaches_the_mesh_list(self):
        for key in self.KEYS:
            with self.subTest(key=key):
                snap = snapshot([], local_did=LOCAL_DID, local_ip="192.168.1.206",
                                local_mac="", local_name="hub", local_model="",
                                inventory_path=str(self._inventory(key)))
                self.assertEqual([_did(r) for r in snap["rows"]], [self.DID])
                self.assertEqual(snap["rows"][0]["model"], "xiaomi.router.rp03")

    def test_the_three_readers_agree_about_which_key_names_a_device(self):
        import device_list
        import miio_discover
        for key in self.KEYS:
            with self.subTest(key=key):
                path = self._inventory(key)
                payload = json.loads(path.read_text(encoding="utf-8"))

                from_dl = device_list.from_inventory(payload)
                self.assertEqual([r["did"] for r in from_dl], [self.DID])

                self.assertIn(self.DID, mesh_view._load_inventory(str(path)))

                rows = miio_discover.enrich(
                    [{"did": self.DID, "ip": "192.168.1.30"}], path)
                self.assertEqual(rows[0].get("name"), "AtticRouter")

    def test_did_wins_when_a_row_carries_more_than_one(self):
        # from_inventory's order, so all three pick the same one.
        path = Path(self.tmp.name) / "both.json"
        path.write_text(json.dumps({"devices": [
            {"did": "111", "device_id": "222", "id": "333",
             "model": "xiaomi.router.rp03", "name": "n"}]}), encoding="utf-8")
        mesh_view._inventory_key = None
        mesh_view._inventory_val = {}
        self.assertEqual(list(mesh_view._load_inventory(str(path))), ["111"])

        import device_list
        import miio_discover
        self.assertEqual(
            [r["did"] for r in device_list.from_inventory(
                json.loads(path.read_text(encoding="utf-8")))],
            ["111"])
        rows = miio_discover.enrich([{"did": "111", "ip": "10.0.0.1"}], path)
        self.assertEqual(rows[0].get("name"), "n")

    def test_a_row_with_no_usable_key_is_still_skipped(self):
        for row in ({}, {"did": ""}, {"id": None}, {"device_id": ""},
                    {"name": "nameless"}, {"did": "", "id": "", "device_id": ""}):
            with self.subTest(row=row):
                path = Path(self.tmp.name) / "none.json"
                path.write_text(json.dumps({"devices": [row]}), encoding="utf-8")
                mesh_view._inventory_key = None
                mesh_view._inventory_val = {}
                self.assertEqual(mesh_view._load_inventory(str(path)), {})

    def test_inventory_did_never_raises_on_a_shape_it_did_not_choose(self):
        for row in ({}, {"did": []}, {"did": {}}, {"id": 0}, {"did": 0},
                    {"did": False}, {"device_id": 1.5}, {"did": True}):
            with self.subTest(row=row):
                got = mesh_view._inventory_did(row)
                self.assertIsInstance(got, str)

    def test_a_model_spelled_any_of_its_aliases_still_yields_a_row(self):
        # This is the one that cost a whole row rather than a column:
        # mesh_rows() keeps a neighbour on model.startswith("xiaomi.router."),
        # so a model this module could not find dropped the router out of the
        # panel while `xh devices` listed it from the same file.
        for key in ("model", "spec_type", "type"):
            with self.subTest(key=key):
                path = Path(self.tmp.name) / ("m_%s.json" % key)
                path.write_text(json.dumps({"devices": [
                    {"did": self.DID, key: "xiaomi.router.rp03",
                     "name": "R"}]}), encoding="utf-8")
                mesh_view._inventory_key = None
                mesh_view._inventory_val = {}
                snap = snapshot([], local_did=LOCAL_DID,
                                local_ip="192.168.1.206", local_mac="",
                                local_name="hub", local_model="",
                                inventory_path=str(path))
                self.assertEqual([_did(r) for r in snap["rows"]], [self.DID])
                self.assertEqual(snap["rows"][0]["model"], "xiaomi.router.rp03")

    def test_a_name_ip_or_mac_under_any_alias_reaches_the_row(self):
        for field, key, value in (
            ("name", "name", "Attic"), ("name", "hostname", "Attic"),
            ("name", "localName", "Attic"), ("name", "local_name", "Attic"),
            ("ip", "ip", "192.168.1.30"), ("ip", "localIp", "192.168.1.30"),
            ("ip", "local_ip", "192.168.1.30"),
        ):
            with self.subTest(field=field, key=key):
                path = Path(self.tmp.name) / "f.json"
                path.write_text(json.dumps({"devices": [
                    {"did": self.DID, "model": "xiaomi.router.rp03",
                     key: value}]}), encoding="utf-8")
                mesh_view._inventory_key = None
                mesh_view._inventory_val = {}
                snap = snapshot([], local_did=LOCAL_DID,
                                local_ip="192.168.1.206", local_mac="",
                                local_name="hub", local_model="",
                                inventory_path=str(path))
                self.assertEqual(snap["rows"][0][field], value)

    def test_a_mac_under_either_alias_beats_a_placeholder(self):
        for key in ("mac", "macAddress"):
            with self.subTest(key=key):
                inv = {self.DID: {"did": self.DID, key: "aa:bb:cc:dd:ee:99"}}
                got = mesh_view._enrich(
                    {"did": self.DID, "mac": "00:00:00:00:00:00"}, inv)
                self.assertEqual(got["mac"], "aa:bb:cc:dd:ee:99")

    def test_the_alias_lists_are_the_ones_device_list_reads(self):
        # Both readers serve the LuCI panel for one LAN off this one file.
        import device_list
        for field, keys in (("name", mesh_view._INV_NAME),
                            ("model", mesh_view._INV_MODEL),
                            ("ip", mesh_view._INV_IP),
                            ("mac", mesh_view._INV_MAC),
                            ("did", mesh_view._INV_DID)):
            for key in keys:
                with self.subTest(field=field, key=key):
                    row = {"did": self.DID, "model": "xiaomi.router.rp03"}
                    row[key] = ("xiaomi.router.rp03" if field == "model"
                                else "192.168.1.30" if field == "ip"
                                else "aa:bb:cc:dd:ee:99" if field == "mac"
                                else self.DID if field == "did" else "Attic")
                    out = device_list.from_inventory({"devices": [row]})
                    self.assertTrue(out, "device_list drops %r" % key)
                    self.assertTrue(out[0][field],
                                    "device_list has no %s for %r" % (field, key))

    def test_an_empty_alias_falls_through_to_the_next_spelling(self):
        self.assertEqual(
            mesh_view._inv_field({"name": "", "localName": "Attic"},
                                 mesh_view._INV_NAME),
            "Attic")

    def test_inv_field_never_raises_on_a_shape_it_did_not_choose(self):
        for item in (None, [], "x", 5, {"name": []}, {"name": {}},
                     {"name": None}, {"model": 0}, {"ip": False}):
            with self.subTest(item=item):
                self.assertIsInstance(
                    mesh_view._inv_field(item, mesh_view._INV_NAME), str)

    # The four falsy json values `value is None or value == ""` did not cover.
    # `or` skips every one of them, so from_inventory() reads past them.
    FALSY = (0, False, [], {})

    def test_a_falsy_alias_falls_through_the_way_the_or_chain_does(self):
        for field, keys, value in (("name", mesh_view._INV_NAME, "Attic"),
                                   ("model", mesh_view._INV_MODEL,
                                    "xiaomi.router.rp03"),
                                   ("ip", mesh_view._INV_IP, "192.168.1.30"),
                                   ("mac", mesh_view._INV_MAC,
                                    "aa:bb:cc:dd:ee:99"),
                                   ("did", mesh_view._INV_DID, "rp03-0004")):
            for dead in self.FALSY:
                with self.subTest(field=field, dead=dead):
                    row = {keys[0]: dead, keys[-1]: value}
                    self.assertEqual(mesh_view._inv_field(row, keys), value)

    def test_device_list_reads_a_falsy_alias_the_same_way(self):
        # The two readers of this file have to agree about what it says, and
        # this is the assertion in the direction that found the difference:
        # from_inventory()'s `a or b or c` never stopped on one of these.
        import device_list
        for dead in self.FALSY:
            with self.subTest(dead=dead):
                row = {"did": self.DID, "model": "xiaomi.router.rp03",
                       "name": dead, "hostname": "Attic"}
                out = device_list.from_inventory({"devices": [row]})
                self.assertEqual(out[0]["name"], "Attic")
                self.assertEqual(
                    mesh_view._inv_field(row, mesh_view._INV_NAME), "Attic")

    def test_a_falsy_model_alias_still_yields_the_row(self):
        # Same consequence as an unknown alias, and for the same reason:
        # snapshot() keeps an inventory neighbour on
        # model.startswith("xiaomi.router."), so a model this reader stopped on
        # dropped the router out of the mesh panel while `xh devices` listed it.
        for dead in self.FALSY:
            with self.subTest(dead=dead):
                path = Path(self.tmp.name) / "falsy_model.json"
                path.write_text(json.dumps({"devices": [
                    {"did": self.DID, "model": dead,
                     "spec_type": "xiaomi.router.rp03", "name": "R"}]}),
                    encoding="utf-8")
                mesh_view._inventory_key = None
                mesh_view._inventory_val = {}
                snap = snapshot([], local_did=LOCAL_DID,
                                local_ip="192.168.1.206", local_mac="",
                                local_name="hub", local_model="",
                                inventory_path=str(path))
                self.assertEqual([_did(r) for r in snap["rows"]], [self.DID])

    def test_a_false_name_is_not_the_router_s_name(self):
        row = {"did": self.DID, "name": False, "hostname": "kitchen"}
        self.assertEqual(mesh_view._inv_field(row, mesh_view._INV_NAME),
                         "kitchen")

    def test_a_non_empty_container_still_answers_blank(self):
        # `or` stops at a truthy value, and device_list's _label() renders a
        # container as "" — so both readers say the same nothing here.
        import device_list
        row = {"did": self.DID, "name": ["Attic"], "hostname": "kitchen"}
        self.assertEqual(mesh_view._inv_field(row, mesh_view._INV_NAME), "")
        out = device_list.from_inventory({"devices": [dict(row)]})
        self.assertEqual(out[0]["name"], "")


class InventoryPathIsAPathTests(unittest.TestCase):
    """os.stat() takes file descriptors as well as paths, and this took one.

    An `inventory_path` that is an int addressed whatever this process had open
    on that number instead of failing: _stat_key() returned a key for it and
    _index_inventory() then `open()`ed the same int and let the `with` block
    close it. The shim is a threaded HTTP server and calls snapshot() on every
    mesh and devicelist GET, so the descriptors in reach are its listening
    socket, the client sockets of the requests running beside this one, and
    fds 0/1/2. Anything else that is not a path raised TypeError out of the
    same call.
    """

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = str(Path(self.tmp.name) / "inventory.json")
        Path(self.path).write_text(
            json.dumps({"devices": [{"did": RP03_DID,
                                     "model": "xiaomi.router.rp03"}]}),
            encoding="utf-8")
        mesh_view._inventory_key = None
        mesh_view._inventory_val = {}

    NOT_PATHS = (0, 1, 2, 5, True, False, 3.5, [], {}, ("a",), object(),
                 set(), 10 ** 40)

    def test_nothing_that_is_not_a_path_gets_a_cache_key(self):
        for value in self.NOT_PATHS:
            with self.subTest(value=value):
                self.assertIsNone(mesh_view._stat_key(value))

    def test_nothing_that_is_not_a_path_is_read_as_an_inventory(self):
        for value in self.NOT_PATHS:
            with self.subTest(value=value):
                self.assertEqual(mesh_view._load_inventory(value), {})

    def test_snapshot_does_not_raise_for_one(self):
        # Every non-int here used to be a TypeError out of the shim's GET.
        for value in self.NOT_PATHS:
            with self.subTest(value=value):
                snap = snapshot([], local_did=LOCAL_DID, local_ip="192.168.1.206",
                                local_mac="", local_name="hub", local_model="",
                                inventory_path=value)
                self.assertEqual(snap["rows"], [])

    def test_a_descriptor_this_process_owns_is_not_closed(self):
        fd = os.open(self.path, os.O_RDONLY)
        self.addCleanup(lambda: os.close(fd) if _fd_live(fd) else None)
        self.assertEqual(mesh_view._load_inventory(fd), {})
        self.assertTrue(_fd_live(fd), "fd %d was closed by _load_inventory" % fd)

    def test_a_live_socket_is_not_closed_either(self):
        srv = socket.socket()
        self.addCleanup(srv.close)
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        fd = srv.fileno()
        self.assertEqual(mesh_view._load_inventory(fd), {})
        # getsockname() on a closed descriptor is EBADF.
        self.assertTrue(srv.getsockname())

    def test_the_standard_descriptors_are_not_touched(self):
        for fd in (0, 1, 2):
            with self.subTest(fd=fd):
                self.assertEqual(mesh_view._load_inventory(fd), {})
                self.assertTrue(_fd_live(fd))

    def test_a_real_path_still_works_in_every_spelling_os_stat_takes(self):
        for value in (self.path, Path(self.path), os.fsencode(self.path)):
            with self.subTest(value=value):
                mesh_view._inventory_key = None
                mesh_view._inventory_val = {}
                self.assertEqual(list(mesh_view._load_inventory(value)),
                                 [RP03_DID])

    def test_a_path_shaped_object_that_lies_reads_as_a_missing_file(self):
        class Bad:
            def __fspath__(self):
                return 7  # not a str or bytes

        class Boom:
            def __fspath__(self):
                raise ValueError("no path here")

        for value in (Bad(), Boom()):
            with self.subTest(value=type(value).__name__):
                self.assertIsNone(mesh_view._stat_key(value))
                self.assertEqual(mesh_view._load_inventory(value), {})


def _fd_live(fd: int) -> bool:
    try:
        os.fstat(fd)
    except OSError:
        return False
    return True


class InventoryMustBeARegularFileTests(unittest.TestCase):
    """A path that stats is not yet a file that can be read.

    inventory.json is not this repo's file — docker-compose mounts it read-only
    off the host — so whatever is at that path on the host is what this reader
    opens, and snapshot() opens it on every mesh and devicelist GET the shim
    answers. Two shapes cost the route rather than the row, and both stat as
    size 0 so the 1 MiB bound never saw either.
    """

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.real = self.dir / "inventory.json"
        self.real.write_text(
            json.dumps({"devices": [{"did": RP03_DID,
                                     "model": "xiaomi.router.rp03"}]}),
            encoding="utf-8")
        self.reset_cache()

    def reset_cache(self):
        mesh_view._inventory_key = None
        mesh_view._inventory_val = {}

    def read_with_deadline(self, path, seconds=5.0):
        """_load_inventory(path), or the marker BLOCKED if it does not return."""
        box = {}

        def run():
            try:
                box["value"] = mesh_view._load_inventory(path)
            except BaseException as exc:  # noqa: BLE001 - recorded, not raised
                box["error"] = exc

        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        thread.join(seconds)
        if thread.is_alive():
            return "BLOCKED"
        if "error" in box:
            raise box["error"]
        return box["value"]

    def test_a_fifo_does_not_block_the_read(self):
        # open() on a FIFO with no writer blocks with no timeout and nothing to
        # interrupt it. The handler thread never returns and the next request
        # starts another one.
        fifo = self.dir / "fifo.json"
        os.mkfifo(fifo)
        self.assertIsNone(mesh_view._stat_key(str(fifo)))
        self.assertEqual(self.read_with_deadline(str(fifo)), {})

    def test_a_fifo_does_not_block_a_snapshot(self):
        fifo = self.dir / "fifo2.json"
        os.mkfifo(fifo)
        box = {}

        def run():
            box["snap"] = snapshot([], local_did=LOCAL_DID,
                                   local_ip="192.168.1.206", local_mac="",
                                   local_name="hub", local_model="",
                                   inventory_path=str(fifo))

        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        thread.join(5.0)
        self.assertFalse(thread.is_alive(), "snapshot() blocked on a FIFO")
        self.assertEqual(box["snap"]["rows"], [])

    def test_a_character_device_is_not_read_without_bound(self):
        # /dev/zero stats as size 0, so the size bound passed it and json.load
        # read from it until the process ran out of memory.
        for name in ("/dev/zero", "/dev/null", "/dev/urandom"):
            with self.subTest(name=name):
                if not Path(name).exists():
                    continue
                self.reset_cache()
                self.assertIsNone(mesh_view._stat_key(name))
                self.assertEqual(self.read_with_deadline(name), {})

    def test_a_symlink_to_a_character_device_is_refused_too(self):
        link = self.dir / "zero.json"
        link.symlink_to("/dev/zero")
        self.assertIsNone(mesh_view._stat_key(str(link)))
        self.assertEqual(self.read_with_deadline(str(link)), {})

    def test_a_directory_reads_as_a_missing_inventory(self):
        self.assertIsNone(mesh_view._stat_key(str(self.dir)))
        self.assertEqual(mesh_view._load_inventory(str(self.dir)), {})

    def test_a_regular_file_is_still_read(self):
        self.assertIsNotNone(mesh_view._stat_key(str(self.real)))
        self.assertEqual(list(mesh_view._load_inventory(str(self.real))),
                         [RP03_DID])

    def test_a_symlink_to_a_regular_file_is_still_read(self):
        # os.stat() follows symlinks and so does this check: a mounted path is
        # routinely spelled as one, and refusing it would drop a real file.
        link = self.dir / "linked.json"
        link.symlink_to(self.real)
        self.assertIsNotNone(mesh_view._stat_key(str(link)))
        self.assertEqual(list(mesh_view._load_inventory(str(link))), [RP03_DID])

    def test_the_cache_is_not_poisoned_by_a_refused_path(self):
        # A key of None must not be stored, or the next good read hits it.
        fifo = self.dir / "fifo3.json"
        os.mkfifo(fifo)
        self.assertEqual(self.read_with_deadline(str(fifo)), {})
        self.assertIsNone(mesh_view._inventory_key)
        self.assertEqual(list(mesh_view._load_inventory(str(self.real))),
                         [RP03_DID])


class InventoryCacheKeyTests(unittest.TestCase):
    """A stat cannot tell whether inventory.json still says what it said.

    The key was `(st_mtime_ns, st_size, st_ino)`. A filesystem timestamp is only
    as granular as the kernel's coarse clock, so a generator that rewrites this
    file in place with a document of the same length changed no field of it, and
    the shim's mesh and devicelist routes then served the previous index for as
    long as the process lived. The inode is not an identity either: it is unique
    only within one filesystem, and it is handed back out once the file holding
    it is unlinked.

    So the key is a digest of the bytes the index was built from. These tests
    are the ways the old one could repeat.
    """

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        mesh_view._inventory_key = None
        mesh_view._inventory_val = {}
        self.addCleanup(self._clear)

    def _clear(self):
        mesh_view._inventory_key = None
        mesh_view._inventory_val = {}

    def _write(self, name, did, label):
        path = self.dir / name
        path.write_text(json.dumps({"devices": [
            {"id": did, "name": label, "model": "xiaomi.router.rp03"}]}),
            encoding="utf-8")
        return path

    def test_a_filesystem_timestamp_is_too_coarse_to_key_on(self):
        # The measurement the fix rests on, and it measures the *host*. It used
        # to assert unconditionally, and on a filesystem that stamps every
        # write distinctly — GitHub's runners, where this suite had been red
        # for days — that read as a failure. It is not one: "a filesystem
        # timestamp is only as granular as the kernel's coarse clock" stays
        # true of every filesystem that has a coarse one, and a suite that goes
        # red for something that is not a bug is a suite whose real regressions
        # nobody looks at.
        #
        # Asserted where the repeat is observable, skipped with the number
        # where it is not. The behaviour that depends on it does not rest on
        # this either way: test_a_rewrite_is_seen_even_with_the_timestamp_
        # forced_back() builds the repeat with os.utime() rather than waiting
        # for one, and runs everywhere. The same change in lib/test_hubconf.py
        # StaleCacheTests, which makes the same measurement about the same
        # kind of key.
        path = self.dir / "probe.json"
        stamps = set()
        for _ in range(200):
            path.write_text("x" * 10, encoding="utf-8")
            stamps.add(path.stat().st_mtime_ns)
        if len(stamps) == 200:
            self.skipTest(
                "this filesystem gave all 200 writes a distinct st_mtime_ns, "
                "so the coarse-clock repeat cannot be observed here; the "
                "index key is still not allowed to rest on the timestamp "
                "(see test_a_rewrite_is_seen_even_with_the_timestamp_forced_back)"
            )
        self.assertLess(len(stamps), 200)

    def test_an_in_place_rewrite_of_the_same_length_is_seen(self):
        # Same path, same inode, same size, same timestamp tick: every field of
        # the old key, and a different set of devices.
        path = self._write("inventory.json", "111", "ALPHA")
        before = path.stat()
        self.assertEqual(list(mesh_view._load_inventory(str(path))), ["111"])
        self._write("inventory.json", "222", "BETAX")
        after = path.stat()
        self.assertEqual(before.st_size, after.st_size)
        self.assertEqual(before.st_ino, after.st_ino)
        self.assertEqual(list(mesh_view._load_inventory(str(path))), ["222"])

    def test_a_rewrite_is_seen_even_with_the_timestamp_forced_back(self):
        path = self._write("inventory.json", "111", "ALPHA")
        stamp = path.stat().st_mtime_ns
        self.assertEqual(list(mesh_view._load_inventory(str(path))), ["111"])
        self._write("inventory.json", "222", "BETAX")
        os.utime(path, ns=(stamp, stamp))
        self.assertEqual(path.stat().st_mtime_ns, stamp)
        self.assertEqual(list(mesh_view._load_inventory(str(path))), ["222"])

    def test_two_files_whose_stats_agree_are_not_one_file(self):
        # Same mtime and same size; only the path and the inode differ, and
        # neither the path nor the device was in the old key.
        alpha = self._write("a.json", "111", "ALPHA")
        beta = self._write("b.json", "222", "BETAX")
        self.assertEqual(alpha.stat().st_size, beta.stat().st_size)
        stamp = alpha.stat().st_mtime_ns
        os.utime(beta, ns=(stamp, stamp))
        self.assertEqual(list(mesh_view._load_inventory(str(alpha))), ["111"])
        self.assertEqual(list(mesh_view._load_inventory(str(beta))), ["222"])
        self.assertEqual(list(mesh_view._load_inventory(str(alpha))), ["111"])

    def test_a_reused_inode_is_not_the_file_that_had_it(self):
        # A generator that rewrites this file by unlink-and-create rather than
        # by rename gets the same inode number back.
        first = self._write("c.json", "333", "GAMMA")
        self.assertEqual(list(mesh_view._load_inventory(str(first))), ["333"])
        old = first.stat()
        first.unlink()
        second = self._write("d.json", "444", "DELTA")
        self.assertEqual(old.st_size, second.stat().st_size,
                         "test needs two same-length documents")
        os.utime(second, ns=(old.st_mtime_ns, old.st_mtime_ns))
        self.assertEqual(list(mesh_view._load_inventory(str(second))), ["444"])

    def test_an_unchanged_file_is_still_answered_from_the_cache(self):
        # The point of the cache is to keep the parse off every mesh GET, so an
        # unchanged file must not rebuild the index.
        path = self._write("inventory.json", "111", "ALPHA")
        first = mesh_view._load_inventory(str(path))
        self.assertIsNotNone(mesh_view._inventory_key)
        second = mesh_view._load_inventory(str(path))
        self.assertIs(first, second, "the index was rebuilt for an unchanged file")

    def test_two_paths_with_the_same_bytes_share_one_index(self):
        # Not a collision: the index is a pure function of the bytes.
        alpha = self._write("a.json", "111", "ALPHA")
        beta = self._write("b.json", "111", "ALPHA")
        self.assertIs(mesh_view._load_inventory(str(alpha)),
                      mesh_view._load_inventory(str(beta)))

    def test_the_size_the_bound_reads_is_the_size_stat_reported(self):
        # _load_inventory() reads st_size out of the stat tuple positionally, so
        # the named accessor and the layout have to agree.
        path = self._write("inventory.json", "111", "ALPHA")
        key = mesh_view._stat_key(str(path))
        self.assertEqual(mesh_view._key_size(key), path.stat().st_size)

    def test_an_oversized_file_is_refused_by_both_bounds(self):
        path = self.dir / "inventory.json"
        path.write_text("[" + "0," * (mesh_view._INVENTORY_MAX_BYTES // 2)
                        + "0]", encoding="utf-8")
        self.assertGreater(path.stat().st_size, mesh_view._INVENTORY_MAX_BYTES)
        self.assertEqual(mesh_view._load_inventory(str(path)), {})
        # And again with the read as the only bound: st_size says 0 for a
        # procfs entry that yields content.
        self.assertIsNone(mesh_view._read_inventory("/dev/zero"))

    def test_read_inventory_refuses_what_is_not_a_regular_file(self):
        # The check is on the descriptor, not the path, so a name that becomes a
        # FIFO after _stat_key() approved it cannot park the opener either.
        fifo = self.dir / "fifo.json"
        os.mkfifo(fifo)
        box = {}
        thread = threading.Thread(
            target=lambda: box.setdefault(
                "got", mesh_view._read_inventory(str(fifo))),
            daemon=True)
        thread.start()
        thread.join(5.0)
        self.assertFalse(thread.is_alive(), "_read_inventory blocked on a FIFO")
        self.assertIsNone(box["got"])
        self.assertIsNone(mesh_view._read_inventory(str(self.dir)))
        self.assertIsNone(mesh_view._read_inventory(str(self.dir / "gone")))

    def test_read_inventory_never_raises_on_a_path_it_did_not_choose(self):
        for value in (None, 0, 1, True, 1.5, [], {}, object(), "bad\x00path",
                      "\ud800", "x" * 5000):
            with self.subTest(value=repr(value)[:40]):
                self.assertIsNone(mesh_view._read_inventory(value))

    def test_every_reader_of_inventory_json_answers_the_same_way(self):
        # lib/device_list.py and lib/mesh_role.py reach this through
        # Path.is_file(); this module reaches it through os.stat(). One file, one
        # answer -- and lib/identity_store.py already refuses both shapes for
        # its own store files.
        import device_list
        import mesh_role

        fifo = self.dir / "shared.json"
        os.mkfifo(fifo)
        for name, call in (
            ("mesh_view._load_inventory",
             lambda: mesh_view._load_inventory(str(fifo)) or {}),
            ("device_list._load_inventory",
             lambda: device_list._load_inventory(Path(fifo)) or {}),
            ("device_list.load", lambda: device_list.load(Path(fifo))),
            ("mesh_role.load", lambda: mesh_role.load(Path(fifo))),
        ):
            with self.subTest(reader=name):
                box = {}

                def run(fn=call, out=box):
                    out["value"] = fn()

                thread = threading.Thread(target=run, daemon=True)
                thread.start()
                thread.join(5.0)
                self.assertFalse(thread.is_alive(), f"{name} blocked on a FIFO")
                self.assertIsInstance(box["value"], dict)


class JunkShapeTests(unittest.TestCase):
    """This is the read-only view the shim serves on unauthenticated routes.

    Rows reach it from a discover result, from inventory.json and from
    callers, so a shape it does not understand has to contribute nothing.
    Every one of the calls below used to be an AttributeError or a TypeError
    out of the request handler.
    """

    JUNK = (None, True, False, 0, 1, -1, 1.5, float("nan"), "", "   ", "x",
            b"", b"\xff", [], (), {}, [[]], [None], ["x"], [5], object(), set())

    LOCAL = dict(local_did="1990000423", local_ip="192.168.1.206",
                 local_mac="02:00:00:00:04:23", local_name="hub",
                 local_model="xiaomi.router.rd08")

    def test_mesh_rows_of_junk_is_empty(self):
        for value in self.JUNK:
            with self.subTest(value=value):
                self.assertEqual(mesh_rows(value, "1990000423"), [])

    def test_mesh_rows_keeps_the_dicts_and_drops_the_rest(self):
        rows = mesh_rows(
            [None, "x", 5, {"did": "5551230"}, [], {"did": "5551231",
                                                    "model": "yeelink.light"}],
            "1990000423",
        )
        self.assertEqual([_did(r) for r in rows], ["5551230"])

    def test_the_render_helpers_survive_junk_rows_and_a_junk_local(self):
        for value in self.JUNK:
            with self.subTest(value=value):
                self.assertEqual(as_scan_mesh_node(value)["code"], 0)
                out = as_devicelist(value, value)
                self.assertEqual(out["code"], 0)
                # The local row is always present, even with nothing to say.
                self.assertEqual(len(out["list"]), 1)
                self.assertEqual(out["list"][0]["isap"], 1)
                info = as_mesh_info(value, value)
                self.assertEqual(info["info"]["master"]["isMaster"], 1)
                self.assertEqual(info["info"]["slave"], [])

    def test_snapshot_survives_junk_devices(self):
        for value in self.JUNK:
            with self.subTest(value=value):
                snap = snapshot(value, **self.LOCAL)
                self.assertEqual(snap["rows"], [])
                self.assertEqual(snap["local"]["did"], "1990000423")

    def test_snapshot_drops_junk_rows_but_keeps_the_real_ones(self):
        snap = snapshot([None, "x", {"did": "5551232",
                                     "model": "xiaomi.router.rp03"}],
                        **self.LOCAL)
        self.assertEqual([_did(r) for r in snap["rows"]], ["5551232"])

    def test_an_inventory_that_is_a_list_of_junk_does_not_break_a_snapshot(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "inventory.json"
            path.write_text(
                json.dumps({"devices": [None, 5, "x", [],
                                        {"id": "5551233",
                                         "model": "xiaomi.router.rp03"}]}),
                encoding="utf-8",
            )
            mesh_view._inventory_key = None
            snap = snapshot([], inventory_path=str(path), **self.LOCAL)
        self.assertEqual([_did(r) for r in snap["rows"]], ["5551233"])

    def test_an_unstattable_inventory_path_reads_as_a_missing_one(self):
        # os.stat raises ValueError for an embedded NUL and UnicodeEncodeError
        # for a lone surrogate (what a filename decoded from the environment
        # with surrogateescape carries). Neither is an OSError, so both came
        # out of snapshot() — the call the shim makes on every mesh GET.
        for path in ("bad\x00path/inventory.json", "\udcffinventory.json"):
            with self.subTest(path=path):
                self.assertIsNone(mesh_view._stat_key(path))
                self.assertEqual(mesh_view._load_inventory(path), {})
                snap = snapshot([], inventory_path=path, **self.LOCAL)
                self.assertEqual(snap["rows"], [])

    def test_an_unstattable_path_does_not_poison_the_inventory_cache(self):
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "inventory.json"
            path.write_text(
                json.dumps({"devices": [{"id": "5551234",
                                         "model": "xiaomi.router.rp03"}]}),
                encoding="utf-8",
            )
            mesh_view._inventory_key = None
            self.assertEqual(
                list(mesh_view._load_inventory(str(path))), ["5551234"]
            )
            self.assertEqual(mesh_view._load_inventory("bad\x00path"), {})
            self.assertEqual(
                list(mesh_view._load_inventory(str(path))), ["5551234"]
            )


class PlaceholderMacTests(unittest.TestCase):
    """A mac that is not an address must not be one node's identity here.

    display_mac() exists to hand each node a distinct stable address when
    there is no real one. It was only reached for a *blank* mac field, so a
    topo 00:00:00:00:00:00 — "no mac" written in the shape of one — kept the
    slot, and every node topo had no mac for came out carrying the same
    address on all three routes the panel reads.
    """

    LOCAL = {"did": "1990000423", "ip": "192.168.1.206", "mac": "",
             "name": "hub", "model": "xiaomi.router.rd08"}

    def _routers(self, macs):
        return [{"did": str(5551230 + i), "ip": f"192.168.1.{9 + i}",
                 "model": "xiaomi.router.rp03", "name": f"r{i}", "mac": mac}
                for i, mac in enumerate(macs)]

    def test_real_mac_accepts_an_address_in_any_separator_style(self):
        for value in ("aa:bb:cc:dd:ee:01", "AA-BB-CC-DD-EE-01",
                      "aabb.ccdd.ee01", "aabbccddee01",
                      "  aa:bb:cc:dd:ee:01  "):
            self.assertEqual(mesh_view._real_mac(value), "aabbccddee01", value)

    def test_real_mac_refuses_what_is_not_one_nics_address(self):
        for value in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff", "FF:FF:FF:FF:FF:FF",
                      "unknown", "n/a", "", "   ", "aa:bb", "gg:bb:cc:dd:ee:01",
                      "aa:bb:cc:dd:ee:01:02", None, 5, [], {}):
            self.assertEqual(mesh_view._real_mac(value), "", repr(value))

    def test_this_module_agrees_with_device_list_about_the_mac_field(self):
        # The panel reads this mesh list and device_list's devicelist for one
        # LAN. Two readers of one inventory.json must not disagree about what
        # its mac field means.
        import device_list
        for value in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff", "unknown", "",
                      "aa:bb:cc:dd:ee:01", "AA-BB-CC-DD-EE-01", "aabbccddee01",
                      "aabb.ccdd.ee01", "aa:bb", "gg:bb:cc:dd:ee:01", None, 5,
                      [], {}, "  aa:bb:cc:dd:ee:01  ", "0" * 12, "f" * 12):
            self.assertEqual(mesh_view._real_mac(value),
                             device_list._mac_key(value), repr(value))

    def test_two_mac_less_routers_do_not_render_as_one_node(self):
        rows = self._routers(["00:00:00:00:00:00", "00:00:00:00:00:00"])
        macs = [item["mac"] for item in as_devicelist(rows, self.LOCAL)["list"]]
        self.assertEqual(len(set(macs)), len(macs), macs)
        self.assertNotIn("00:00:00:00:00:00", macs)

    def test_the_broadcast_address_is_not_a_node_address_either(self):
        rows = self._routers(["ff:ff:ff:ff:ff:ff", "ff:ff:ff:ff:ff:ff"])
        macs = [item["mac"] for item in as_devicelist(rows, self.LOCAL)["list"]]
        self.assertEqual(len(set(macs)), len(macs), macs)
        self.assertNotIn("ff:ff:ff:ff:ff:ff", macs)

    def test_every_route_the_panel_reads_gets_distinct_addresses(self):
        rows = self._routers(["00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff",
                              "unknown", ""])
        for label, macs in (
            ("devicelist",
             [i["mac"] for i in as_devicelist(rows, self.LOCAL)["list"]]),
            ("mesh_info",
             [s["mac"] for s in as_mesh_info(rows, self.LOCAL)["info"]["slave"]]),
            ("scan_mesh_node",
             [s["mac"] for s in as_scan_mesh_node(rows)["list"]]),
        ):
            with self.subTest(route=label):
                self.assertEqual(len(set(macs)), len(macs), macs)
                for mac in macs:
                    self.assertTrue(mesh_view._real_mac(mac), mac)

    def test_a_real_address_is_reported_exactly_as_its_source_wrote_it(self):
        # Only the comparison is canonicalised: this module reports what it
        # was told, so an operator can match the column against the router.
        for written in ("AA:BB:CC:DD:EE:01", "aa-bb-cc-dd-ee-01", "aabbccddee01"):
            rows = self._routers([written])
            item = as_devicelist(rows, self.LOCAL)["list"][-1]
            self.assertEqual(item["mac"], written)
            self.assertEqual(
                as_mesh_info(rows, self.LOCAL)["info"]["slave"][0]["mac"], written)
            self.assertEqual(
                as_scan_mesh_node(rows)["list"][0]["mac"], written)

    def test_the_derived_address_is_the_documented_did_one(self):
        rows = self._routers(["00:00:00:00:00:00"])
        item = as_devicelist(rows, self.LOCAL)["list"][-1]
        self.assertEqual(item["mac"], display_mac("5551230"))

    def test_non_numeric_dids_do_not_render_as_one_node(self):
        # The other half of the same bug: _node_mac() was reached, and the
        # address it handed back was the same one for every DID that is not a
        # decimal number. See DisplayMacIsInjectiveTests.
        rows = [{"did": did, "ip": f"192.168.1.{9 + i}", "name": f"r{i}",
                 "model": "xiaomi.router.rp03", "mac": "00:00:00:00:00:00"}
                for i, did in enumerate(("rp03-0004", "rd08-bb17", "cr8809-xy"))]
        for label, macs in (
            ("devicelist",
             [i["mac"] for i in as_devicelist(rows, self.LOCAL)["list"]]),
            ("mesh_info",
             [s["mac"] for s in as_mesh_info(rows, self.LOCAL)["info"]["slave"]]),
            ("scan_mesh_node",
             [s["mac"] for s in as_scan_mesh_node(rows)["list"]]),
        ):
            with self.subTest(route=label):
                self.assertEqual(len(set(macs)), len(macs), macs)
                self.assertNotIn("02:00:00:00:00:00", macs)
                for mac in macs:
                    self.assertTrue(mesh_view._real_mac(mac), mac)

    def test_enrich_prefers_the_inventory_address_over_a_placeholder(self):
        got = mesh_view._enrich(
            {"did": "5551230", "mac": "00:00:00:00:00:00"},
            {"5551230": {"mac": "aa:bb:cc:dd:ee:01"}},
        )
        self.assertEqual(got["mac"], "aa:bb:cc:dd:ee:01")

    def test_enrich_does_not_copy_a_placeholder_onto_a_blank_field(self):
        # Copying it would only block _node_mac() from deriving a distinct
        # address from the did.
        got = mesh_view._enrich(
            {"did": "5551230"}, {"5551230": {"mac": "00:00:00:00:00:00"}})
        self.assertEqual(mesh_view._real_mac(got.get("mac")), "")

    def test_enrich_still_fills_a_blank_field_from_inventory(self):
        got = mesh_view._enrich(
            {"did": "5551230"}, {"5551230": {"mac": "aa:bb:cc:dd:ee:02"}})
        self.assertEqual(got["mac"], "aa:bb:cc:dd:ee:02")

    def test_a_real_mac_is_never_replaced_by_inventory(self):
        got = mesh_view._enrich(
            {"did": "5551230", "mac": "aa:bb:cc:dd:ee:01"},
            {"5551230": {"mac": "aa:bb:cc:dd:ee:99"}},
        )
        self.assertEqual(got["mac"], "aa:bb:cc:dd:ee:01")

    def test_snapshot_keeps_mac_less_inventory_routers_apart_end_to_end(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "inventory.json"
            path.write_text(json.dumps({"devices": [
                {"id": "5551230", "model": "xiaomi.router.rp03",
                 "name": "study", "ip": "192.168.1.9",
                 "mac": "00:00:00:00:00:00"},
                {"id": "5551231", "model": "xiaomi.router.rp03",
                 "name": "attic", "ip": "192.168.1.10",
                 "mac": "00:00:00:00:00:00"},
            ]}), encoding="utf-8")
            snap = snapshot(None, local_did="1990000423",
                            local_ip="192.168.1.206", local_mac=LOCAL_MAC,
                            local_name="hub", local_model="xiaomi.router.rd08",
                            inventory_path=str(path))
        macs = [item["mac"]
                for item in as_devicelist(snap["rows"], snap["local"])["list"]]
        self.assertEqual(len(set(macs)), len(macs), macs)
        self.assertEqual(sorted(r["name"] for r in snap["rows"]),
                         ["attic", "study"])

    def test_a_node_with_no_did_and_no_mac_still_gets_one_address(self):
        # The old code produced 00:00:00:00:00:00 here; the derived address is
        # at least in the locally-administered range this module owns.
        item = as_devicelist([], {"did": "", "ip": "", "mac": "",
                                  "name": "", "model": ""})["list"][0]
        self.assertTrue(item["mac"].startswith("02:00:"))


class DisplayMacIsInjectiveTests(unittest.TestCase):
    """Two DIDs must never be handed the same synthesised address.

    display_mac() is what _node_mac() falls back to when a node has no real
    address, and the LuCI panel keys its device rows on mac — so an address
    shared by two DIDs renders two mesh nodes as one, which is the exact
    collision _node_mac() was written to avoid. `int(str(did).strip())` shared
    one in five ways: everything it raised on collapsed onto a single
    02:00:00:00:00:00, and the mask `n &= 0xFFFFFFFF` plus int()'s own
    normalisation folded four families of number together.
    """

    # (a, b): two DIDs that used to answer the same address.
    COLLIDED = (
        ("rp03-0004", "rd08-bb17"),      # neither is a number at all
        ("not-a-did", "other-did"),
        ("100", str(100 + 2 ** 32)),     # differ only above bit 32
        ("1", str(1 + 2 ** 32)),
        ("-5", str(2 ** 32 - 5)),        # a negative, after masking
        ("12", "0012"),                  # int() drops a leading zero
        ("12", "+12"),                   # ... and a leading plus
        ("12", "1_2"),                   # ... and an underscore separator
        ("12", "\uff11\uff12"),          # fullwidth digits
        ("12", "\u0661\u0662"),          # Arabic-Indic digits
        ("0", ""),                       # zero vs. no DID at all
    )

    def test_every_pair_that_used_to_share_an_address_now_has_two(self):
        for a, b in self.COLLIDED:
            with self.subTest(a=a, b=b):
                self.assertNotEqual(display_mac(a), display_mac(b))

    def test_a_decimal_did_keeps_the_documented_spelling(self):
        # No address a device already answers to may move, so the arithmetic
        # form is unchanged for every DID it can hold.
        for did in ("1", "12", "5551230", "200000004", "1990000423",
                    str(2 ** 32 - 1)):
            with self.subTest(did=did):
                n = int(did)
                self.assertEqual(
                    display_mac(did),
                    "02:00:{:02x}:{:02x}:{:02x}:{:02x}".format(
                        (n >> 24) & 0xFF, (n >> 16) & 0xFF,
                        (n >> 8) & 0xFF, n & 0xFF),
                )

    def test_a_derived_address_never_lands_in_the_arithmetic_range(self):
        # The second octet is 00 only for a DID that was spelled out, so the
        # two forms cannot collide with each other however many DIDs there are.
        for did in ("rp03-0004", "0012", "0", str(2 ** 40), "-1", " x ",
                    "\uff11\uff12", "a" * 200, "1_2"):
            with self.subTest(did=did):
                mac = display_mac(did)
                self.assertTrue(mac.startswith("02:"), mac)
                self.assertNotEqual(mac.split(":")[1], "00", mac)

    def test_only_an_absent_did_answers_the_all_zero_suffix(self):
        for did in ("", "   ", None):
            self.assertEqual(display_mac(did), "02:00:00:00:00:00", repr(did))
        for did in ("0", "rp03-0004", "0012", str(2 ** 32)):
            self.assertNotEqual(display_mac(did), "02:00:00:00:00:00", did)

    def test_every_derived_address_is_one_this_module_calls_real(self):
        # _node_mac() returns this value as a node's identity, so _real_mac()
        # has to accept it or the row is carrying a mac the module itself says
        # is not one.
        for did in ("rp03-0004", "0", "0012", str(2 ** 32), "-5", "\uff11\uff12",
                    "\U0001f600", "did\nwith\nnewlines", "5551230"):
            with self.subTest(did=did):
                self.assertTrue(mesh_view._real_mac(display_mac(did)), did)

    def test_the_derived_address_is_stable_and_not_process_salted(self):
        # It is the key the panel groups a node's rows by, so hash() (salted
        # per process) would move a node on every restart.
        import subprocess
        import sys
        want = display_mac("rp03-0004")
        got = subprocess.run(
            [sys.executable, "-c",
             "import mesh_view; print(mesh_view.display_mac('rp03-0004'))"],
            cwd=os.path.dirname(os.path.abspath(mesh_view.__file__)),
            capture_output=True, text=True, timeout=60,
        )
        self.assertEqual(got.returncode, 0, got.stderr)
        self.assertEqual(got.stdout.strip(), want)

    def test_it_is_a_locally_administered_unicast_address(self):
        for did in ("rp03-0004", "5551230", "", "0", str(2 ** 32)):
            with self.subTest(did=did):
                first = int(display_mac(did).split(":")[0], 16)
                self.assertTrue(first & 0x02, "not locally administered")
                self.assertFalse(first & 0x01, "multicast bit set")

    def test_a_thousand_distinct_dids_get_a_thousand_addresses(self):
        dids = [f"router-{i}" for i in range(500)]
        dids += [str(i * (2 ** 32) + 7) for i in range(1, 251)]
        dids += ["%04d" % i for i in range(250)]
        macs = {display_mac(d) for d in dids}
        self.assertEqual(len(macs), len(set(dids)))

    def test_it_never_raises_on_a_did_of_any_shape(self):
        for did in (None, "", 0, 1, -1, 2 ** 70, 1.5, float("nan"),
                    float("inf"), True, False, [], {}, (), b"bytes",
                    "\ud800", "\x00did", object()):
            with self.subTest(did=repr(did)):
                mac = display_mac(did)
                self.assertRegex(mac, r"^02:[0-9a-f]{2}(:[0-9a-f]{2}){4}$")

    def test_whitespace_around_a_did_is_not_a_different_node(self):
        # _did_of() strips before this is called, and _local_row() documents
        # that _node_mac() has to be idempotent, so padding must not move it.
        for did in ("5551230", "rp03-0004"):
            with self.subTest(did=did):
                self.assertEqual(display_mac(did), display_mac(f"  {did}  "))
                self.assertEqual(display_mac(did), display_mac(f"\t{did}\n"))

    def test_node_mac_of_a_derived_address_returns_it_unchanged(self):
        # _local_row() -> _row_item() re-reads the row it built; a mac that
        # changed on the second pass would be a node whose identity depends on
        # how many times it was rendered.
        for did in ("rp03-0004", "0012", "5551230", ""):
            with self.subTest(did=did):
                once = mesh_view._node_mac({"mac": ""}, did)
                twice = mesh_view._node_mac({"mac": once}, did)
                self.assertEqual(once, twice)


class LocalRowAgreementTests(unittest.TestCase):
    """The two routes served the same local node as two different rows.

    as_devicelist() resolved its first item through _row_item(), so a local mac
    that is not an address became the stable DID-derived one. as_mesh_info()
    spelled the master out by hand as `str(src.get("mac") or "")` and kept
    whatever was there. The LuCI panel keys rows on mac and reads both routes
    for one LAN, so the CAP was one node on the devicelist page and another on
    the mesh page — and while a placeholder was kept, the master could carry
    the same mac as a slave.
    """

    NEIGHBOURS = [{"did": "222", "ip": "192.168.1.6", "mac": "00:00:00:00:00:00",
                   "name": "re1", "model": "xiaomi.router.a"}]

    def _both(self, local):
        """(devicelist's local item, mesh_info's master) for one local dict."""
        rows = mesh_rows([dict(d) for d in self.NEIGHBOURS], str(local.get("did") or ""))
        return (as_devicelist(rows, local)["list"][0],
                as_mesh_info(rows, local)["info"]["master"])

    def test_the_two_routes_report_one_mac_for_the_local_node(self):
        # Every one of these disagreed between the two routes before.
        for mac in ("00:00:00:00:00:00", "", "ff:ff:ff:ff:ff:ff", "unknown",
                    "n/a", "  aa:bb:cc:dd:ee:01  ", "AA-BB-CC-DD-EE-01",
                    "aa:bb:cc:dd:ee:01", None, "not a mac at all"):
            with self.subTest(mac=mac):
                local = {"did": "111", "ip": "192.168.1.5", "mac": mac,
                         "name": "cap", "model": "xiaomi.router.z"}
                item, master = self._both(local)
                self.assertEqual(item["mac"], master["mac"])

    def test_every_other_local_column_agrees_too(self):
        local = {"did": " 111 ", "ip": " 192.168.1.5 ", "mac": "aa:bb:cc:dd:ee:01",
                 "name": "  cap  ", "model": " xiaomi.router.z "}
        item, master = self._both(local)
        # onip is _row_item's scalar spelling of the address ip[] carries.
        self.assertEqual(item["onip"], master["ip"])
        self.assertEqual(item["did"], master["did"])
        self.assertEqual(item["name"], master["name"])
        self.assertEqual(item["model"], master["model"])
        # And each is the stripped reading, not the padded one it came in as.
        self.assertEqual(master["ip"], "192.168.1.5")
        self.assertEqual(master["name"], "cap")
        self.assertEqual(master["model"], "xiaomi.router.z")
        self.assertEqual(master["did"], "111")

    def test_a_mac_less_master_does_not_collide_with_a_mac_less_slave(self):
        # Both wear 00:00:00:00:00:00, which is "no mac" in the shape of one.
        local = {"did": "111", "ip": "192.168.1.5", "mac": "00:00:00:00:00:00",
                 "name": "cap", "model": "xiaomi.router.z"}
        info = as_mesh_info(mesh_rows([dict(d) for d in self.NEIGHBOURS], "111"),
                            local)["info"]
        macs = [info["master"]["mac"]] + [s["mac"] for s in info["slave"]]
        self.assertEqual(len(set(macs)), len(macs), macs)
        for mac in macs:
            self.assertNotEqual(mesh_view._real_mac(mac), "")

    def test_the_master_reads_the_field_spellings_the_module_documents(self):
        # _did_of/_ip_of/_name_of accept these aliases; the hand-built master
        # read none of them and served empty columns for a row of this shape.
        local = {"id": "111", "addr": "192.168.1.5", "hostname": "cap",
                 "model": "xiaomi.router.z", "mac": "aa:bb:cc:dd:ee:01"}
        item, master = self._both(local)
        self.assertEqual(master["did"], "111")
        self.assertEqual(master["ip"], "192.168.1.5")
        self.assertEqual(master["name"], "cap")
        self.assertEqual(item["did"], master["did"])
        self.assertEqual(item["onip"], master["ip"])
        self.assertEqual(item["name"], master["name"])

    def test_the_scan_route_agrees_about_a_neighbour_with_both_of_them(self):
        rows = mesh_rows([dict(d) for d in self.NEIGHBOURS], "111")
        local = {"did": "111", "ip": "192.168.1.5", "mac": "00:00:00:00:00:00",
                 "name": "cap", "model": "xiaomi.router.z"}
        dl = {d["did"]: d["mac"] for d in as_devicelist(rows, local)["list"]}
        mi = {s["did"]: s["mac"] for s in as_mesh_info(rows, local)["info"]["slave"]}
        scan = {}
        for node in as_scan_mesh_node(rows)["list"]:
            scan[node["mac"]] = node["ip"]
        self.assertEqual(mi["222"], dl["222"])
        self.assertIn(mi["222"], scan)

    def test_a_local_that_is_not_a_dict_still_yields_one_agreed_row(self):
        for local in (None, [], "cap", 7, object()):
            with self.subTest(local=local):
                item = as_devicelist([], local)["list"][0]
                master = as_mesh_info([], local)["info"]["master"]
                self.assertEqual(item["mac"], master["mac"])
                self.assertEqual(item["did"], master["did"])
                self.assertEqual(item["name"], master["name"])
                # Still an address rather than a blank the panel cannot key on.
                self.assertTrue(master["mac"].startswith("02:00:"))

    def test_local_row_is_idempotent_so_row_item_can_reapply_it(self):
        # _row_item() runs the accessors again over _local_row()'s output, so a
        # second pass has to be a no-op or the two routes drift apart again.
        for local in ({"did": "111", "mac": "00:00:00:00:00:00"},
                      {"did": "111", "mac": "  aa:bb:cc:dd:ee:01  "},
                      {"did": "not-an-int", "mac": "unknown"},
                      {"did": "", "ip": " 10.0.0.1 ", "hostname": " x "}):
            with self.subTest(local=local):
                once = mesh_view._local_row(local)
                self.assertEqual(mesh_view._local_row(once), once)

    def test_the_local_row_of_a_snapshot_agrees_across_both_routes(self):
        # End to end through the call the shim actually makes.
        for local_mac in ("00:00:00:00:00:00", "", "ff:ff:ff:ff:ff:ff",
                          "aa:bb:cc:dd:ee:01"):
            with self.subTest(local_mac=local_mac):
                snap = snapshot(
                    [dict(d) for d in self.NEIGHBOURS],
                    local_did="111", local_ip="192.168.1.5", local_mac=local_mac,
                    local_name="cap", local_model="xiaomi.router.z",
                )
                item = as_devicelist(snap["rows"], snap["local"])["list"][0]
                master = as_mesh_info(snap["rows"], snap["local"])["info"]["master"]
                self.assertEqual(item["mac"], master["mac"])
                self.assertNotEqual(mesh_view._real_mac(master["mac"]), "")

    def test_no_two_rows_of_either_route_share_a_mac(self):
        # Three routers, none with a usable mac, plus a mac-less local.
        rows = mesh_rows([
            {"did": "222", "ip": "192.168.1.6", "mac": "00:00:00:00:00:00",
             "model": "xiaomi.router.a"},
            {"did": "333", "ip": "192.168.1.7", "mac": "ff:ff:ff:ff:ff:ff",
             "model": "xiaomi.router.a"},
            {"did": "444", "ip": "192.168.1.8", "mac": "unknown",
             "model": "xiaomi.router.a"},
        ], "111")
        local = {"did": "111", "ip": "192.168.1.5", "mac": "",
                 "model": "xiaomi.router.z", "name": "cap"}
        dl_macs = [d["mac"] for d in as_devicelist(rows, local)["list"]]
        info = as_mesh_info(rows, local)["info"]
        mi_macs = [info["master"]["mac"]] + [s["mac"] for s in info["slave"]]
        scan_macs = [n["mac"] for n in as_scan_mesh_node(rows)["list"]]
        for label, macs in (("devicelist", dl_macs), ("mesh_info", mi_macs),
                            ("scan", scan_macs)):
            with self.subTest(route=label):
                self.assertEqual(len(set(macs)), len(macs), macs)
        # And the two routes that both carry the local node agree on the set.
        self.assertEqual(sorted(dl_macs), sorted(mi_macs))


class AddressOrderTests(unittest.TestCase):
    """The shim serves this list beside device_list's, for the same LAN.

    `sort(key=_ip_of)` is a text sort, so ".9" came after ".100" here while
    lib/device_list.py and lib/miio_discover.py both ordered the same rows
    numerically. An operator reading down the address column for a router got
    one order on the mesh page and another on the devicelist page.
    """

    LOCAL = dict(local_did="1990000423", local_ip="192.168.1.206",
                 local_mac="02:00:00:00:04:23", local_name="hub",
                 local_model="xiaomi.router.rd08")

    def _rows(self, ips):
        return [{"did": str(5551000 + i), "ip": ip,
                 "model": "xiaomi.router.rp03"} for i, ip in enumerate(ips)]

    def test_mesh_rows_orders_addresses_numerically(self):
        ips = ["192.168.1.10", "192.168.1.9", "192.168.1.100", "192.168.1.2",
               "192.168.1.11", "192.168.1.1"]
        got = [r["ip"] for r in mesh_rows(self._rows(ips), "1990000423")]
        self.assertEqual(got, ["192.168.1.1", "192.168.1.2", "192.168.1.9",
                               "192.168.1.10", "192.168.1.11",
                               "192.168.1.100"])

    def test_a_row_with_no_address_still_sorts_first(self):
        # This key replaces a bare text key under which "" sorted first, so
        # no row may move except the misordered ones.
        ips = ["192.168.1.10", "", "192.168.1.2"]
        got = [r["ip"] for r in mesh_rows(self._rows(ips), "1990000423")]
        self.assertEqual(got, ["", "192.168.1.2", "192.168.1.10"])

    def test_names_that_are_not_addresses_sort_after_the_quads(self):
        ips = ["rp03.lan", "192.168.1.10", "fd00::1", "192.168.1.2"]
        got = [r["ip"] for r in mesh_rows(self._rows(ips), "1990000423")]
        self.assertEqual(got, ["192.168.1.2", "192.168.1.10", "fd00::1",
                               "rp03.lan"])

    def test_what_is_not_four_decimal_octets_sorts_as_text(self):
        for value in ("3232235778", "0xc0.0xa8.0x1.0xa", "192.168.1",
                      "192.168.1.256", "192.168.1.10.1", "192.168.1.-1",
                      "١٩٢.١٦٨.١.١٠", "192.168.1.1000", "192.168.1.x"):
            with self.subTest(value=value):
                self.assertEqual(mesh_view._ip_sort_key(value)[0], 2)
        self.assertEqual(mesh_view._ip_sort_key("192.168.1.10")[0], 1)

    def test_a_leading_zero_octet_sorts_where_the_address_belongs(self):
        # This is a sort key, not a validator: the readers that must refuse
        # "192.168.001.10" as a second spelling of an address do so elsewhere
        # (miio_info._ipv4, identity_store._dotted_quad, xh_ipv4). Here the
        # only requirement is that it lands next to the address it reads as,
        # so a list holding both spellings is not shuffled.
        self.assertEqual(mesh_view._ip_sort_key("192.168.001.010")[:2],
                         mesh_view._ip_sort_key("192.168.1.10")[:2])
        ips = ["192.168.1.100", "192.168.001.010", "192.168.1.2"]
        got = [r["ip"] for r in mesh_rows(self._rows(ips), "1990000423")]
        self.assertEqual(got, ["192.168.1.2", "192.168.001.010",
                               "192.168.1.100"])

    def test_ties_break_by_name_then_did(self):
        rows = [
            {"did": "5551002", "ip": "192.168.1.9", "model": "xiaomi.router.rp03"},
            {"did": "5551001", "ip": "192.168.1.9", "model": "xiaomi.router.rp03"},
            {"did": "5551000", "ip": "192.168.1.9", "name": "aa",
             "model": "xiaomi.router.rp03"},
        ]
        got = [r["did"] for r in mesh_rows(rows, "1990000423")]
        self.assertEqual(got, ["5551001", "5551002", "5551000"])

    def test_the_sort_is_total_over_mixed_junk(self):
        # A key that ever compares a tuple against a str is a TypeError out
        # of the shim's mesh GET.
        rows = [{"did": str(i), "ip": ip} for i, ip in enumerate(
            ["192.168.1.9", "", "host.lan", "192.168.1.100", "fd00::1",
             "3232235778", "192.168.1.1", "0.0.0.0", "255.255.255.255"])]
        self.assertEqual(len(mesh_rows(rows, "nope")), len(rows))

    def test_mesh_view_and_device_list_agree_on_one_lan(self):
        # The point of the change: two modules, one address column.
        import device_list

        ips = ["192.168.1.10", "192.168.1.9", "192.168.1.100", "192.168.1.2",
               "", "host.lan"]
        mine = [r["ip"] for r in mesh_rows(self._rows(ips), "1990000423")]
        theirs = [
            d.get("ip")
            for d in device_list.build(inventory={"devices": [
                {"id": r["did"], "did": r["did"], "ip": r["ip"],
                 "model": r["model"]} for r in self._rows(ips)]})["devices"]
        ]
        self.assertEqual(mine, theirs)
        self.assertEqual(mesh_view._ip_sort_key("192.168.1.9"),
                         device_list._ip_sort_key("192.168.1.9"))

    def test_the_rendered_devicelist_keeps_the_order(self):
        ips = ["192.168.1.10", "192.168.1.9", "192.168.1.2"]
        rows = mesh_rows(self._rows(ips), "1990000423")
        out = as_devicelist(rows, {"did": "1990000423", "ip": "192.168.1.206"})
        # Local first, then the neighbours in the order mesh_rows fixed.
        self.assertEqual([item["onip"] for item in out["list"]],
                         ["192.168.1.206", "192.168.1.2", "192.168.1.9",
                          "192.168.1.10"])

    def test_a_whole_snapshot_comes_out_in_numeric_order(self):
        ips = ["192.168.1.10", "192.168.1.9", "192.168.1.100", "192.168.1.2"]
        snap = snapshot(self._rows(ips), **self.LOCAL)
        self.assertEqual([r["ip"] for r in snap["rows"]],
                         ["192.168.1.2", "192.168.1.9", "192.168.1.10",
                          "192.168.1.100"])


class LiveDevicesTimeoutTests(_EnvPinned):
    """The clamp on the value that becomes a socket timeout has to be one.

    live_devices() is what the shim calls on every devicelist GET that misses
    the CAP, and its `timeout` can come from a JSON body or a query string.
    """

    def setUp(self):
        super().setUp()
        mesh_view._cached_at = 0.0
        mesh_view._cached_devices = []
        self.addCleanup(setattr, mesh_view, "_cached_at", 0.0)
        self.addCleanup(setattr, mesh_view, "_cached_devices", [])

    def _timeout_seen(self, value):
        seen = []

        def fake_discover(timeout=None, **_k):
            seen.append(timeout)
            return []

        mesh_view._cached_at = 0.0
        with mock.patch("miio_discover.discover", fake_discover):
            live_devices(timeout=value)
        self.assertEqual(len(seen), 1)
        return seen[0]

    def test_an_int_too_large_for_a_double_is_not_an_overflow_error(self):
        # float() raises OverflowError, not ValueError, and it came out of
        # live_devices() rather than being clamped.
        self.assertEqual(mesh_view._clamp_timeout(10 ** 400),
                         mesh_view._DISCOVER_TIMEOUT_S)
        self.assertEqual(self._timeout_seen(10 ** 400),
                         mesh_view._DISCOVER_TIMEOUT_S)

    def test_nan_never_reaches_the_socket(self):
        # Every comparison against NaN is false, so min() and max() both
        # returned it unchanged. "nan" is also what the plain string parses to.
        for value in (float("nan"), "nan", "NaN", "-nan"):
            with self.subTest(value=value):
                got = self._timeout_seen(value)
                self.assertEqual(got, got, "NaN reached discover()")
                self.assertEqual(got, mesh_view._DISCOVER_TIMEOUT_S)

    def test_the_bound_still_holds_at_both_ends(self):
        self.assertEqual(self._timeout_seen(5.0), mesh_view._DISCOVER_TIMEOUT_S)
        self.assertEqual(self._timeout_seen(float("inf")),
                         mesh_view._DISCOVER_TIMEOUT_S)
        self.assertEqual(self._timeout_seen(-1), 0.0)
        self.assertEqual(self._timeout_seen(float("-inf")), 0.0)
        self.assertEqual(self._timeout_seen(0.3), 0.3)

    def test_unusable_values_fall_back_to_the_default(self):
        for value in (None, "x", "", "  ", [], {}, object(), b"junk"):
            with self.subTest(value=value):
                self.assertEqual(mesh_view._clamp_timeout(value),
                                 mesh_view._DISCOVER_TIMEOUT_S)

    def test_the_clamped_value_is_always_a_usable_socket_timeout(self):
        for value in (float("nan"), 10 ** 400, float("inf"), -1, "nan", None,
                      0.3, 0, "0.5", True):
            with self.subTest(value=value):
                got = mesh_view._clamp_timeout(value)
                self.assertIsInstance(got, float)
                self.assertEqual(got, got)
                self.assertGreaterEqual(got, 0.0)
                self.assertLessEqual(got, mesh_view._DISCOVER_TIMEOUT_S)


class SnapshotLocalRowTests(_EnvPinned):
    """snapshot()'s local row must be the row the other two routes read.

    The shim builds every mesh view off one snapshot() call: as_devicelist()
    and as_mesh_info() each re-read `snap["local"]` through _local_row(), and
    _mesh_rows_as_miio() reads it with nothing but str().strip(). So a local
    row that only survives the first two readings intact is a box that has one
    identity on one route and another on the next.
    """

    def setUp(self):
        super().setUp()
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.inv = Path(self.tmp.name) / "inventory.json"
        self.write_inventory([
            {"did": LOCAL_DID, "name": "AtticHub",
             "model": "xiaomi.router.rd08", "ip": "192.168.1.206"},
        ])

    def write_inventory(self, rows):
        self.inv.write_text(json.dumps({"devices": rows}), encoding="utf-8")
        mesh_view._inventory_key = None
        mesh_view._inventory_val = {}

    def local_of(self, **kwargs):
        args = dict(local_did=LOCAL_DID, local_ip="192.168.1.206",
                    local_mac=LOCAL_MAC, local_name="", local_model="",
                    inventory_path=str(self.inv))
        args.update(kwargs)
        return snapshot([], **args)["local"]

    def test_a_placeholder_local_mac_becomes_the_same_stable_address_here(self):
        # 00:00:00:00:00:00 is what topo writes for "no mac". Kept verbatim it
        # collides with every other row still wearing one, which is the whole
        # reason _node_mac() derives an address from the did instead.
        want = display_mac(LOCAL_DID)
        for mac in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff", "unknown",
                    "", "   ", "none", "n/a", "0:0:0:0:0:0"):
            with self.subTest(mac=mac):
                self.assertEqual(self.local_of(local_mac=mac)["mac"], want)

    def test_all_three_readers_of_the_local_row_report_one_mac(self):
        # The bug this pins: the mac the shim's mesh route reported for this
        # box was not the mac its devicelist route reported for the same box.
        for mac in ("00:00:00:00:00:00", "", "unknown", LOCAL_MAC,
                    " " + LOCAL_MAC + " "):
            with self.subTest(mac=mac):
                local = self.local_of(local_mac=mac)
                raw = str(local.get("mac") or "").strip()  # _mesh_rows_as_miio
                self.assertEqual(raw, as_devicelist([], local)["list"][0]["mac"])
                self.assertEqual(
                    raw, as_mesh_info([], local)["info"]["master"]["mac"]
                )

    def test_the_local_row_is_stripped_on_the_way_out(self):
        local = self.local_of(
            local_did=f"  {LOCAL_DID}  ",
            local_ip=" 192.168.1.206 ",
            local_mac=f"\t{LOCAL_MAC}\n",
            local_name="  AtticHub  ",
            local_model=" xiaomi.router.rd08 ",
        )
        for key, value in local.items():
            with self.subTest(key=key):
                self.assertEqual(value, value.strip())
        self.assertEqual(local["did"], LOCAL_DID)
        self.assertEqual(local["mac"], LOCAL_MAC)

    def test_a_padded_did_still_finds_its_own_inventory_row(self):
        # The neighbour filter strips, so it recognised the padded did as this
        # box and dropped that inventory row from the list; the fill-in did
        # not, so it did not use it either. The one row describing this device
        # was used for nothing.
        for did in (LOCAL_DID, f" {LOCAL_DID} ", f"{LOCAL_DID}\t",
                    f"\n{LOCAL_DID}"):
            with self.subTest(did=did):
                local = self.local_of(local_did=did)
                self.assertEqual(local["did"], LOCAL_DID)
                self.assertEqual(local["name"], "AtticHub")
                self.assertEqual(local["model"], "xiaomi.router.rd08")

    def test_a_padded_did_is_still_not_listed_as_its_own_neighbour(self):
        self.write_inventory([
            {"did": LOCAL_DID, "name": "AtticHub", "model": "xiaomi.router.rd08"},
            {"did": RP03_DID, "name": "rp03", "model": "xiaomi.router.rp03"},
        ])
        for did in (LOCAL_DID, f" {LOCAL_DID} "):
            with self.subTest(did=did):
                snap = snapshot([], local_did=did, local_ip="192.168.1.206",
                                local_mac=LOCAL_MAC, local_name="",
                                local_model="", inventory_path=str(self.inv))
                dids = [_did(row) for row in snap["rows"]]
                self.assertEqual(dids, [RP03_DID])

    def test_re_reading_the_local_row_changes_nothing(self):
        # _local_row() is applied again by both consumers, so it has to be
        # idempotent on its own output or the row drifts between routes.
        for kwargs in (
            {},
            {"local_mac": "00:00:00:00:00:00"},
            {"local_mac": f" {LOCAL_MAC} "},
            {"local_did": f" {LOCAL_DID} "},
            {"local_name": " Attic ", "local_model": " xiaomi.router.rd08 "},
            {"local_did": "", "local_mac": ""},
        ):
            with self.subTest(**kwargs):
                local = self.local_of(**kwargs)
                self.assertEqual(mesh_view._local_row(local), local)

    def test_the_row_keeps_the_five_keys_its_consumers_read(self):
        self.assertEqual(sorted(self.local_of()),
                         ["did", "ip", "mac", "model", "name"])

    def test_an_explicit_local_name_still_wins_over_inventory(self):
        local = self.local_of(local_name="FromIdentity",
                              local_model="xiaomi.router.rp03")
        self.assertEqual(local["name"], "FromIdentity")
        self.assertEqual(local["model"], "xiaomi.router.rp03")

    def test_the_local_row_survives_an_inventory_that_names_nothing(self):
        for payload in ("{}", "[]", "null", "not json", '{"devices": 5}',
                        '{"devices": [5, null, "x"]}'):
            with self.subTest(payload=payload):
                self.inv.write_text(payload, encoding="utf-8")
                mesh_view._inventory_key = None
                mesh_view._inventory_val = {}
                local = self.local_of(local_name="Attic")
                self.assertEqual(local["did"], LOCAL_DID)
                self.assertEqual(local["name"], "Attic")
                self.assertEqual(local["mac"], LOCAL_MAC)

    def test_a_did_less_local_row_is_still_a_row(self):
        # No did means no DID-derived mac either; the row must still answer.
        local = self.local_of(local_did="", local_mac="")
        self.assertEqual(local["did"], "")
        self.assertIsInstance(local["mac"], str)
        as_devicelist([], local)
        as_mesh_info([], local)

    def test_no_inventory_path_at_all_still_builds_the_local_row(self):
        snap = snapshot([], local_did=LOCAL_DID, local_ip="192.168.1.206",
                        local_mac="00:00:00:00:00:00", local_name="Attic",
                        local_model="xiaomi.router.rd08")
        self.assertEqual(snap["local"]["mac"], display_mac(LOCAL_DID))
        self.assertEqual(snap["rows"], [])


class FieldCharsetTests(unittest.TestCase):
    """The name, model and ip this module renders, against the charset series.

    Every field reader here was `str(value).strip()`, which removes outer
    whitespace and nothing else -- so an interior newline, a carriage return or
    an ESC survived, and so did a value of any length. Both halves reach the
    wire: as_scan_mesh_node() renders `name` as a mesh node's `ssid` and
    as_mesh_info() as a master/slave `name`, on routes luci/luci_shim.py serves
    from this module, and the values come off inventory.json -- a file this repo
    does not write, mounted read-only off the host by docker-compose.

    The devicelist route beside them reads the same fields of the same file
    through lib/device_list.py _label() and _addr(), which strip and bound. So
    one inventory.json described one router two ways depending on which route
    asked, which is what the _INV_* alias lists exist to prevent. This is that
    module's RowLabelTests for this one.
    """

    # Names and models get 128, addresses 255, both from lib/device_list.py.
    def test_a_newline_in_a_name_cannot_forge_a_field(self):
        self.assertEqual(mesh_view._name_of({"name": "a\nrole: cap\n"}),
                         "arole: cap")

    def test_a_carriage_return_is_dropped(self):
        self.assertEqual(mesh_view._name_of({"name": "plug\rHIDDEN"}),
                         "plugHIDDEN")

    def test_an_escape_sequence_does_not_reach_the_terminal(self):
        self.assertNotIn("\x1b", mesh_view._name_of({"name": "vac\x1b[2JRED"}))

    def test_every_control_character_is_dropped(self):
        raw = "".join(chr(c) for c in list(range(0x20)) + [0x7f])
        self.assertEqual(mesh_view._name_of({"name": f"a{raw}b"}), "ab")
        self.assertEqual(mesh_view._model_of({"model": f"m{raw}2"}), "m2")
        self.assertEqual(mesh_view._ip_of({"ip": f"10.0.0.1{raw}"}), "10.0.0.1")

    def test_the_line_enders_outside_the_c0_block_go_too(self):
        # str.splitlines() splits on \x85, \u2028 and \u2029 as well, and the
        # rest of C1 goes with them. Same set lib/miio_info.py _field()
        # applies, lib/identity_store.py refuses on submit, and
        # lib/mesh_role.py _line() strips from the state it prints.
        for sep in ("\x85", "\u2028", "\u2029", "\x80", "\x9f"):
            with self.subTest(sep=repr(sep)):
                self.assertEqual(
                    mesh_view._name_of({"name": f"lamp{sep}FORGED"}),
                    "lampFORGED")

    def test_a_label_is_bounded_and_an_address_is_bounded(self):
        self.assertEqual(len(mesh_view._name_of({"name": "x" * 90000})),
                         mesh_view._MAX_LABEL)
        self.assertEqual(len(mesh_view._model_of({"model": "x" * 90000})),
                         mesh_view._MAX_LABEL)
        self.assertEqual(len(mesh_view._ip_of({"ip": "1" * 90000})),
                         mesh_view._MAX_ADDR)

    def test_the_bounds_are_the_ones_the_sibling_reader_uses(self):
        import device_list

        self.assertEqual(mesh_view._MAX_LABEL, device_list._MAX_LABEL)
        self.assertEqual(mesh_view._MAX_ADDR, device_list._MAX_ADDR)
        self.assertEqual(mesh_view._FIELD_CTRL_RE.pattern,
                         device_list._LABEL_CTRL_RE.pattern)

    def test_chinese_and_spaces_are_left_alone(self):
        # The charset drops control characters, not legible text: these names
        # are the normal case in this repo's inventory.json.
        for name in ("卧室 AP", "客厅路由器", "Attic Router", "a-b_c.d"):
            with self.subTest(name=name):
                self.assertEqual(mesh_view._name_of({"name": name}), name)

    def test_a_container_is_not_coerced_into_a_name(self):
        for value in ({}, [], (), {"a": 1}, [1]):
            with self.subTest(value=value):
                self.assertEqual(mesh_view._name_of({"name": value}), "")
                self.assertEqual(mesh_view._model_of({"model": value}), "")

    def test_the_inventory_reader_cleans_the_same_three_fields(self):
        row = {"name": "a\nb", "model": "m\nx", "ip": "1\n2",
               "hostname": "h\ni"}
        self.assertEqual(mesh_view._inv_field(row, mesh_view._INV_NAME), "ab")
        self.assertEqual(mesh_view._inv_field(row, mesh_view._INV_MODEL), "mx")
        self.assertEqual(mesh_view._inv_field(row, mesh_view._INV_IP), "12")

    def test_the_did_reader_still_matches_its_sibling_exactly(self):
        """did is deliberately *not* cleaned here, because it is not there.

        lib/device_list.py from_inventory() reads did with _str(), so
        tightening this side alone would move the divergence rather than close
        it. If did should be cleaned it has to change in both readers at once;
        this test is here so that stays a decision rather than an oversight.
        """
        import device_list

        raw = "d\ne"
        self.assertEqual(mesh_view._inv_field({"did": raw},
                                              mesh_view._INV_DID), raw)
        rows = device_list.from_inventory({"devices": [{"did": raw}]})
        self.assertEqual(rows[0]["did"], raw)

    def test_a_rendered_mesh_node_carries_no_control_character(self):
        rows = [{"did": "5551234", "name": "a\nrole: cap", "ip": "10.0.0.9\r",
                 "model": "xiaomi.router.rd08\x1b[2J",
                 "mac": "aa:bb:cc:dd:ee:09"}]
        scan = mesh_view.as_scan_mesh_node(rows)
        node = scan["list"][0]
        for key in ("ssid", "ip", "model", "mac"):
            with self.subTest(key=key):
                value = node[key]
                self.assertNotIn("\n", value)
                self.assertNotIn("\r", value)
                self.assertNotIn("\x1b", value)
        info = mesh_view.as_mesh_info(rows, {"did": "1990000423"})
        for slave in info["info"]["slave"]:
            for key in ("name", "ip", "model"):
                with self.subTest(where="slave", key=key):
                    self.assertNotIn("\n", str(slave.get(key, "")))
                    self.assertNotIn("\x1b", str(slave.get(key, "")))


def _did(dev: dict) -> str:
    return str(dev.get("did") or "")


if __name__ == "__main__":
    unittest.main()
