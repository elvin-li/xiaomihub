"""Offline unit tests for ot/miio_spec_responder.py."""
from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
for _p in (str(REPO / "lib"), str(REPO / "ot"), str(REPO)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from identity_store import IdentityStore  # noqa: E402
import miio_spec_responder as mod  # noqa: E402


class SpecSessionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.store = IdentityStore(Path(self.tmp.name))
        self.store.save_public(
            {
                "did": "200000002",
                "model": "xiaomi.router.rd08",
                "mac": "02:00:00:00:02:06",
            },
        )
        self.session = mod.SpecSession(self.store)

    def test_get_properties_router_and_led(self):
        req = {
            "id": 42,
            "method": "get_properties",
            "params": [
                {"did": "200000002", "siid": 2, "piid": 1},
                {"did": "200000002", "siid": 2, "piid": 3},
                {"did": "200000002", "siid": 2, "piid": 20},
                {"did": "200000002", "siid": 5, "piid": 1},
                {"did": "200000002", "siid": 8, "piid": 1},
                {"did": "200000002", "siid": 99, "piid": 1},
            ],
        }
        resp = self.session.reply_for(req)
        self.assertIsNotNone(resp)
        self.assertEqual(resp["id"], 42)
        rows = {(r["siid"], r["piid"]): r for r in resp["result"]}
        self.assertEqual(rows[(2, 1)]["code"], 0)
        self.assertEqual(rows[(2, 1)]["value"], 0)
        self.assertEqual(rows[(2, 3)]["value"], 1)
        self.assertEqual(rows[(2, 20)]["value"], "[]")
        self.assertIs(rows[(5, 1)]["value"], True)
        self.assertEqual(len(rows[(8, 1)]["value"]), 32)
        self.assertEqual(rows[(99, 1)]["code"], -4001)

    def test_siid_7_ignored_for_miot_central(self):
        req = {
            "id": 77,
            "method": "get_properties",
            "params": [{"did": "200000002", "siid": 7, "piid": 1}],
        }
        self.assertIsNone(self.session.reply_for(req))

    def test_set_properties_toggles_led(self):
        resp = self.session.reply_for(
            {
                "id": 55,
                "method": "set_properties",
                "params": [{"did": "200000002", "siid": 5, "piid": 1, "value": False}],
            }
        )
        self.assertEqual(resp["result"][0]["code"], 0)
        get_resp = self.session.reply_for(
            {
                "id": 56,
                "method": "get_properties",
                "params": [{"did": "200000002", "siid": 5, "piid": 1}],
            }
        )
        self.assertIs(get_resp["result"][0]["value"], False)

    def test_ignores_other_did_and_internal_methods(self):
        self.assertIsNone(
            self.session.reply_for(
                {
                    "id": 1,
                    "method": "get_properties",
                    "params": [{"did": "100000001", "siid": 2, "piid": 1}],
                }
            )
        )
        self.assertIsNone(
            self.session.reply_for({"id": 2, "method": "_internal.info"})
        )

    def test_miio_info_reply(self):
        resp = self.session.reply_for({"id": 9, "method": "miIO.info"})
        self.assertIsNotNone(resp)
        self.assertEqual(resp["id"], 9)
        self.assertEqual(resp["result"]["model"], "xiaomi.router.rd08")
        self.assertEqual(resp["result"]["mac"], "02:00:00:00:02:06")

    def test_extract_objects_handles_concatenated_and_partial(self):
        buf = b'{"id":1,"method":"a"}{"id":2,"method":"b"}\n{"id":3'
        objs, rem = mod._extract_objects(buf)
        self.assertEqual([o["id"] for o in objs], [1, 2])
        self.assertEqual(rem, b'{"id":3')

    def test_extract_objects_recovers_after_malformed_line(self):
        buf = b'{not-json\n{"id":2,"method":"get_properties"}\n'
        objs, rem = mod._extract_objects(buf)
        self.assertEqual(objs, [{"id": 2, "method": "get_properties"}])
        self.assertEqual(rem, b"")

    def test_read_central_pack_version(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "os-release"
            p.write_text('NAME=Buildroot\nXIAOMI_VERSION=v0.11.5\n', encoding="utf-8")
            self.assertEqual(mod.read_central_pack_version(p), "0.11.5")
            self.assertEqual(mod.read_central_pack_version(Path(td) / "missing"), "")

    def test_cached_dinfo_detects_same_mtime_same_size_did_change(self):
        self.assertEqual(self.session._local_did(), "200000002")
        dinfo_path = self.store.dinfo_path
        st_before = os.stat(dinfo_path)
        self.store.save_public(
            {
                "did": "200000009",
                "model": "xiaomi.router.rd08",
                "mac": "02:00:00:00:02:06",
            },
        )
        # Preserve original mtime on same-size rewrite to simulate coarse filesystem ticks.
        os.utime(dinfo_path, ns=(st_before.st_atime_ns, st_before.st_mtime_ns))
        st_after = os.stat(dinfo_path)
        self.assertEqual(st_after.st_mtime_ns, st_before.st_mtime_ns)
        self.assertEqual(st_after.st_size, st_before.st_size)
        self.assertEqual(self.session._local_did(), "200000009")


if __name__ == "__main__":
    unittest.main()
