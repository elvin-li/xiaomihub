"""Offline unit tests for ot/mips_hotdatasync.py."""
from __future__ import annotations

import contextlib
import json
import os
import sqlite3
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
for _p in (ROOT / "lib", ROOT / "ot", ROOT):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import mips_hotdatasync as mhd  # noqa: E402
from wire import mips as mips_wire  # noqa: E402


class _FakeBus:
    """Minimal in-memory `MipsBusClient` test double."""

    def __init__(self) -> None:
        self.topics: dict[str, object] = {}
        self.on_connect_cbs: list[object] = []
        self.subscribed: list[str] = []
        self.unsubscribed: list[str] = []
        self.published: list[tuple[str, bytes | str]] = []
        self.replies: list[tuple[int, str, str]] = []
        self.errors: list[tuple[int, int, str]] = []
        self.connected = True

    def register_topic(self, topic: str, fn, *, subscribe: bool = True) -> None:
        self.topics[topic] = fn

    def register_on_connect(self, fn) -> None:
        self.on_connect_cbs.append(fn)

    def subscribe_dynamic(self, topics) -> bool:
        self.subscribed.extend(topics)
        return True

    def unsubscribe_dynamic(self, topics) -> bool:
        self.unsubscribed.extend(topics)
        return True

    def is_connected(self) -> bool:
        return self.connected

    def publish_mips(self, topic: str, payload: bytes | str, **_kw) -> bool:
        self.published.append((topic, payload))
        return True

    def reply(self, req_msg: mips_wire.MipsMessage, payload: bytes | str, **_kw) -> bool:
        text = payload.decode("utf-8") if isinstance(payload, bytes) else payload
        self.replies.append((req_msg.msg_id, req_msg.reply_topic or "", text))
        return True

    def reply_error(self, req_msg: mips_wire.MipsMessage, code: int, message: str) -> bool:
        self.errors.append((req_msg.msg_id, code, message))
        return True


def _sample_elf(*, extra: bytes = b"") -> bytes:
    return (
        b"\x7fELF\x01\x01\x01" + b"\x00" * 57
        + b"hotDataSync\x00v3.4\x00"
        + b"local/hotDataSync/sync2\x00"
        + b"local/hotDataSync/getSecondaryReady\x00"
        + b"master/hotDataSync/secondaryReady\x00"
        + b"local/central/selfRoleChange\x00"
        + b"hot_data_v2.db\x00"
        + b"PRAGMA journal_mode=WAL;\x00"
        + b"replace\x00change\x00delete\x00apiLevel\x00"
        + extra
    )


def _msg(msg_id: int, body: object) -> mips_wire.MipsMessage:
    raw = body.encode("utf-8") if isinstance(body, str) else json.dumps(body).encode("utf-8")
    return mips_wire.MipsMessage(msg_id=msg_id, version="master", reply_topic="local/test/reply", payload=raw)


class HotDataSyncCompatTests(unittest.TestCase):
    def test_probe_caches_by_sha256_and_detects_incompatible_ota(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            rfs = Path(td) / "rootfs"
            data = Path(td) / "data"
            bin_p = rfs / "usr" / "bin" / "hotdatasync_secondary"
            bin_p.parent.mkdir(parents=True)
            bin_p.write_bytes(_sample_elf())

            ok, spec, _reason = mhd.probe_hotdatasync_compat(rfs, data)
            self.assertTrue(ok)
            self.assertEqual(spec.version, "v3.4")
            self.assertEqual(spec.db_name, "hot_data_v2.db")
            self.assertEqual(spec.source, "elf")

            ok2, spec2, _ = mhd.probe_hotdatasync_compat(rfs, data)
            self.assertTrue(ok2)
            self.assertEqual(spec2.source, "cache")

            # OTA swaps in a binary advertising sync3 -> auto-fallback to chroot
            bin_p.write_bytes(_sample_elf(extra=b"local/hotDataSync/sync3\x00"))
            ok3, _spec3, reason3 = mhd.probe_hotdatasync_compat(rfs, data)
            self.assertFalse(ok3)
            self.assertIn("sync3", reason3)

            mhd.invalidate_compat_cache(data)
            self.assertFalse((data / "local" / mhd._CACHE_NAME).exists())

    def test_probe_honors_env_disable_and_absent_binary(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            rfs = Path(td) / "rootfs"
            data = Path(td) / "data"
            with mock.patch.dict(os.environ, {"XH_NATIVE_HOTDATASYNC": "0"}, clear=False):
                ok, _spec, reason = mhd.probe_hotdatasync_compat(rfs, data)
                self.assertFalse(ok)
                self.assertIn("XH_NATIVE_HOTDATASYNC", reason)
            # Absent vendor binary defaults to chroot path unless explicitly forced
            ok2, _spec2, _ = mhd.probe_hotdatasync_compat(rfs, data)
            self.assertFalse(ok2)
            with mock.patch.dict(os.environ, {"XH_NATIVE_HOTDATASYNC": "1"}, clear=False):
                ok3, _spec3, _ = mhd.probe_hotdatasync_compat(rfs, data)
                self.assertTrue(ok3)


class HotDataSyncHandlerTests(unittest.TestCase):
    def _wait_rows(self, db_path: Path, table: str, expected: dict[str, object]) -> dict[str, object]:
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            if db_path.is_file():
                try:
                    with contextlib.closing(sqlite3.connect(str(db_path))) as conn:
                        rows = {
                            k: json.loads(v)
                            for k, v in conn.execute(f'SELECT key, value FROM "{table}"').fetchall()
                        }
                        if rows == expected:
                            return rows
                except sqlite3.Error:
                    pass
            time.sleep(0.02)
        with contextlib.closing(sqlite3.connect(str(db_path))) as conn:
            return {k: json.loads(v) for k, v in conn.execute(f'SELECT key, value FROM "{table}"').fetchall()}

    def test_status_ready_and_sync2_crud_clear_and_validation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            data = Path(td) / "data"
            bus = _FakeBus()
            h = mhd.HotDataSyncSecondaryHandler(bus, data)  # type: ignore[arg-type]
            h.attach()
            h.set_enabled(True)
            try:
                self.assertIn(("master/hotDataSync/secondaryReady", '{"apiLevel":1}'), bus.published)

                h.handle("local/hotDataSync/getServiceReady", _msg(1, {}))
                h.handle("local/hotDataSync/getServiceStatus", _msg(2, {}))
                h.handle("local/hotDataSync/getSecondaryReady", _msg(3, {}))
                self.assertEqual(bus.replies[0][2], '{"result":true}')
                self.assertEqual(bus.replies[1][2], '{"version":"v3.4","resourceSynced":true}')
                self.assertEqual(bus.replies[2][2], '{"apiLevel":1}')

                # Replace populates table and replies ONLY after SQLite commit succeeds
                db_path = data / "local" / "hotdatasync" / "hot_data_v2.db"
                h.handle(
                    "local/hotDataSync/sync2",
                    _msg(4, {"data": {"appMsg": {"replace": {"k1": {"v": 1}, "k2": {"v": 2}}}}}),
                )
                deadline = time.monotonic() + 3.0
                while not any(r[0] == 4 for r in bus.replies) and time.monotonic() < deadline:
                    time.sleep(0.01)
                self.assertEqual([r for r in bus.replies if r[0] == 4][-1][2], '{"result":true}')
                with contextlib.closing(sqlite3.connect(str(db_path))) as conn:
                    rows = {k: json.loads(v) for k, v in conn.execute('SELECT key, value FROM "appMsg"').fetchall()}
                self.assertEqual(rows, {"k1": {"v": 1}, "k2": {"v": 2}})

                # Empty replace falls through without wiping existing keys; change + delete work
                h.handle(
                    "local/hotDataSync/sync2",
                    _msg(
                        5,
                        {
                            "data": {
                                "appMsg": {
                                    "replace": {},
                                    "change": {"k2": {"v": 20}, "k3": {"v": 3}},
                                    "delete": ["k1"],
                                }
                            }
                        },
                    ),
                )
                self.assertEqual(self._wait_rows(db_path, "appMsg", {"k2": {"v": 20}, "k3": {"v": 3}}), {"k2": {"v": 20}, "k3": {"v": 3}})

                # clear:true drops all prior tables before writing new data
                h.handle(
                    "local/hotDataSync/sync2",
                    _msg(6, {"clear": True, "data": {"config": {"replace": {"mode": "ok"}}}}),
                )
                self.assertEqual(self._wait_rows(db_path, "config", {"mode": "ok"}), {"mode": "ok"})
                with contextlib.closing(sqlite3.connect(str(db_path))) as conn:
                    tbls = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
                    self.assertNotIn("appMsg", tbls)

                # Invalid payloads return -10002
                h.handle("local/hotDataSync/sync2", _msg(7, "not-json{"))
                h.handle("local/hotDataSync/sync2", _msg(8, {"clear": "yes"}))
                h.handle("local/hotDataSync/sync2", _msg(9, {"data": {"bad;table": {"change": {"a": 1}}}}))
                h.handle("local/hotDataSync/sync2", _msg(10, {"data": {"sqlite_master": {"change": {"a": 1}}}}))
                self.assertEqual(
                    [(c, m) for _id, c, m in bus.errors],
                    [
                        (-10002, "Invalid payload"),
                        (-10002, "Invalid clear field"),
                        (-10002, "Invalid data field"),
                        (-10002, "Invalid data field"),
                    ],
                )
            finally:
                h.close()

            # After close(), DB connection must be released cleanly for primary mode
            with contextlib.closing(sqlite3.connect(str(data / "local" / "hotdatasync" / "hot_data_v2.db"))) as conn:
                self.assertEqual(conn.execute("PRAGMA integrity_check;").fetchone()[0], "ok")

    def test_corrupt_db_self_heals_on_enable(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            data = Path(td) / "data"
            db_dir = data / "local" / "hotdatasync"
            db_dir.mkdir(parents=True)
            db_path = db_dir / "hot_data_v2.db"
            db_path.write_bytes(b"corrupt-sqlite-header-bytes" * 64)

            bus = _FakeBus()
            h = mhd.HotDataSyncSecondaryHandler(bus, data)  # type: ignore[arg-type]
            h.attach()
            h.set_enabled(True)
            try:
                h.handle("local/hotDataSync/sync2", _msg(1, {"data": {"config": {"replace": {"healed": 1}}}}))
                self.assertEqual(self._wait_rows(db_path, "config", {"healed": 1}), {"healed": 1})
            finally:
                h.close()

    def test_coalesce_merge_preserves_order_and_deletes(self) -> None:
        c, t = mhd._merge_batch(
            False,
            {"cfg": mhd._TablePatch(change={"a": "1", "b": "2"})},
            False,
            {"cfg": mhd._TablePatch(change={"c": "3"}, delete={"a"})},
        )
        self.assertFalse(c)
        self.assertEqual(t["cfg"].change, {"b": "2", "c": "3"})
        self.assertEqual(t["cfg"].delete, {"a"})

        c2, t2 = mhd._merge_batch(c, t, True, {"cfg": mhd._TablePatch(replace={"x": "9"})})
        self.assertTrue(c2)
        self.assertEqual(t2["cfg"].replace, {"x": "9"})

    def test_sync2_errors_when_conn_unavailable_or_commit_fails(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            data = Path(td) / "data"
            bus = _FakeBus()
            h = mhd.HotDataSyncSecondaryHandler(bus, data)  # type: ignore[arg-type]
            h.attach()
            h.set_enabled(True)
            try:
                # Commit failure replies error instead of result=true
                with mock.patch.object(h, "_apply_batch", side_effect=sqlite3.OperationalError("disk I/O error")):
                    h.handle("local/hotDataSync/sync2", _msg(21, {"data": {"t": {"change": {"a": 1}}}}))
                    deadline = time.monotonic() + 3.0
                    while not any(e[0] == 21 for e in bus.errors) and time.monotonic() < deadline:
                        time.sleep(0.01)
                self.assertFalse(any(r[0] == 21 for r in bus.replies))
                self.assertTrue(any(e[0] == 21 and "commit failed" in e[2].lower() for e in bus.errors))

                # _conn=None replies error immediately without false success
                saved_conn = h._conn
                h._conn = None
                try:
                    h.handle("local/hotDataSync/sync2", _msg(22, {"data": {"t": {"change": {"b": 2}}}}))
                finally:
                    h._conn = saved_conn
                self.assertFalse(any(r[0] == 22 for r in bus.replies))
                self.assertTrue(any(e[0] == 22 and "unavailable" in e[2].lower() for e in bus.errors))
            finally:
                h.close()

    def test_stop_keeps_ownership_and_prevents_concurrent_writer_if_alive(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            data = Path(td) / "data"
            bus = _FakeBus()
            h = mhd.HotDataSyncSecondaryHandler(bus, data)  # type: ignore[arg-type]
            h.attach()

            class _FakeConn:
                def __init__(self) -> None:
                    self.interrupted = False
                    self.closed = False

                def interrupt(self) -> None:
                    self.interrupted = True

                def close(self) -> None:
                    self.closed = True

            class _StuckThread:
                def __init__(self) -> None:
                    self.alive = True

                def is_alive(self) -> bool:
                    return self.alive

                def join(self, timeout: float | None = None) -> None:
                    pass

            fake_conn = _FakeConn()
            stuck = _StuckThread()
            h._enabled = True
            h._conn = fake_conn  # type: ignore[assignment]
            h._writer_thread = stuck  # type: ignore[assignment]
            h._writer_gen = 1
            h._active_gen = 1
            h._pending_waiters = [(1, _msg(99, {}))]

            h.set_enabled(False)
            self.assertTrue(fake_conn.interrupted)
            self.assertFalse(fake_conn.closed)
            self.assertIs(h._writer_thread, stuck)
            self.assertTrue(any(e[0] == 99 for e in bus.errors))

            # Attempting to re-enable while stuck writer is alive must NOT start a second writer
            with mock.patch("ot.mips.hotdatasync.threading.Thread") as m_th:
                h.set_enabled(True)
                m_th.assert_not_called()
            stuck.alive = False


if __name__ == "__main__":
    unittest.main()
