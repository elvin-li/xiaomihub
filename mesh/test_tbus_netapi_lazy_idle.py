"""sqlite3 stays out of the process until the room-name lookup needs it."""
from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import mesh.tbus_netapi as netapi

REPO = Path(__file__).resolve().parents[1]


class LazySqliteTests(unittest.TestCase):
    def test_import_does_not_load_sqlite3(self):
        code = (
            "import sys; sys.path[:0] = [%r, %r, %r]\n"
            "import mesh.tbus_netapi\n"
            "bad = [m for m in ('sqlite3', '_sqlite3') if m in sys.modules]\n"
            "print(bad); sys.exit(1 if bad else 0)\n"
        ) % (str(REPO), str(REPO / "lib"), str(REPO / "lan"))
        r = subprocess.run(
            [sys.executable, "-c", code], capture_output=True, text=True, timeout=60
        )
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def _tree(self, make_db):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        cur = root / "identity" / "current"
        cur.mkdir(parents=True)
        (cur / "dinfo.json").write_text(json.dumps({"did": "100000002"}))
        db_dir = root / "data" / "share" / "custom" / "devInfo"
        db_dir.mkdir(parents=True)
        make_db(db_dir / "devInfo.db")
        return root

    def _lookup(self, root):
        env = {k: v for k, v in os.environ.items() if k != "XH_DATA_DIR"}
        with patch.object(netapi, "_ROOT", root), patch.dict(os.environ, env, clear=True):
            return netapi._synced_room_locale()

    def test_room_name_is_read_from_devinfo_db(self):
        def make(path):
            c = sqlite3.connect(path)
            c.execute("CREATE TABLE device_v4 (did TEXT, room_name TEXT)")
            c.execute("INSERT INTO device_v4 VALUES (?, ?)", ('"100000002"', '"Study"'))
            c.commit()
            c.close()

        self.assertEqual(self._lookup(self._tree(make)), "Study")

    def test_corrupt_db_gives_empty(self):
        def make(path):
            path.write_bytes(b"not a database" * 100)

        self.assertEqual(self._lookup(self._tree(make)), "")


if __name__ == "__main__":
    unittest.main()
