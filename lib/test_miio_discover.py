from __future__ import annotations

import json
import os
import socket
import tempfile
import threading
import time
import unittest
from unittest import mock
from pathlib import Path

import miio_discover
from miio_discover import OFFLINE_ENV_VARS, discover, enrich, luci_init_info, offline_mode
from miio_frame import FF16, MAGIC, is_hello


DID = 1990000423


def _reply(did: int = DID, stamp: int = 7, checksum: bytes = FF16) -> bytes:
    return (
        MAGIC
        + (32).to_bytes(2, "big")
        + (0).to_bytes(4, "big")
        + did.to_bytes(4, "big")
        + stamp.to_bytes(4, "big")
        + checksum
    )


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


class _NoSocket:
    """A socket the offline paths must not touch at all."""

    def __getattr__(self, name):
        raise AssertionError(f"offline discover used sock.{name}")


class _BoomSock:
    def sendto(self, data, addr):
        raise OSError("Network is unreachable")

    def settimeout(self, value):
        self.timeout = value

    def gettimeout(self):
        return getattr(self, "timeout", None)

    def recvfrom(self, n):
        raise TimeoutError("timed out")


class _BudgetSock:
    """A discover() socket that records what it was asked, and answers nothing.

    sendto() gets a sockaddr now rather than a (host, port) it has to resolve
    itself, so the whole tuple is what gets recorded.
    """

    def __init__(self):
        self.sent: list = []
        self.timeouts: list = []
        self.reads = 0
        self.closed = 0

    def setsockopt(self, *_args):
        pass

    def bind(self, _addr):
        pass

    def close(self):
        self.closed += 1

    def sendto(self, data, dest):
        self.sent.append(dest)

    def settimeout(self, value):
        self.timeouts.append(value)

    def gettimeout(self):
        return None

    def recvfrom(self, _n):
        self.reads += 1
        raise TimeoutError("timed out")


class _FakeSocketModule:
    """The socket module miio_discover reaches through, with a costly resolver.

    Offline by construction: getaddrinfo is this fake, socket() hands back a
    stand-in, and the addresses it answers with are TEST-NET-1. A numeric
    destination never arrives here at all — resolve() builds the sockaddr for
    one itself — so a literal in `asked` is the assertion failing.
    """

    AF_INET = socket.AF_INET
    SOCK_DGRAM = socket.SOCK_DGRAM
    SOL_SOCKET = socket.SOL_SOCKET
    SO_BROADCAST = socket.SO_BROADCAST
    IPPROTO_UDP = socket.IPPROTO_UDP
    timeout = socket.timeout

    def __init__(self, clock, sock, cost=0.0, error=None, answers=None):
        self.clock = clock
        self.sock = sock
        self.cost = cost
        self.error = error
        self.answers = answers or {}
        self.asked: list = []
        self.opened = 0

    def getaddrinfo(self, host, port, family, kind):
        self.asked.append((host, port, family, kind))
        self.clock[0] += self.cost
        if self.error is not None:
            raise self.error
        addr = self.answers.get(host, "192.0.2.1")
        return [(family, kind, socket.IPPROTO_UDP, "", (addr, port))]

    def socket(self, family, kind):
        self.opened += 1
        return self.sock


class DiscoverTests(_EnvPinned):
    def setUp(self):
        super().setUp()
        self.rsock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.rsock.bind(("127.0.0.1", 0))
        self.port = self.rsock.getsockname()[1]
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self._loop, daemon=True)
        self.thread.start()
        self.csock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.csock.bind(("127.0.0.1", 0))

    def _loop(self):
        self.rsock.settimeout(0.1)
        reply = _reply()
        while not self.stop.is_set():
            try:
                data, peer = self.rsock.recvfrom(1024)
            except socket.timeout:
                continue
            except OSError:
                break
            if is_hello(data):
                try:
                    self.rsock.sendto(reply, peer)
                except OSError:
                    break

    def tearDown(self):
        self.stop.set()
        try:
            self.rsock.close()
        except OSError:
            pass
        try:
            self.csock.close()
        except OSError:
            pass

    def test_discover_loopback_hello(self):
        devices = discover(
            timeout=0.8,
            broadcasts=[],
            targets=["127.0.0.1"],
            port=self.port,
            sock=self.csock,
        )
        self.assertEqual(len(devices), 1)
        dev = devices[0]
        self.assertEqual(dev["ip"], "127.0.0.1")
        self.assertEqual(dev["did"], "1990000423")
        self.assertFalse(dev["token_present"])
        dumped = json.dumps(devices)
        self.assertNotRegex(dumped, r"(?i)\b[0-9a-f]{32}\b")

    def test_enrich_from_inventory(self):
        devices = [{"ip": "127.0.0.1", "port": 1, "did": "1990000423",
                    "stamp": 0, "token_present": False}]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "inventory.json"
            path.write_text(json.dumps({
                "devices": [{
                    "id": "1990000423",
                    "name": "local-fake",
                    "model": "xiaomi.router.rd08",
                }],
            }))
            out = enrich(devices, path)
        self.assertEqual(out[0]["name"], "local-fake")
        self.assertEqual(out[0]["model"], "xiaomi.router.rd08")

    def test_enrich_missing_file_unchanged(self):
        devices = [{"ip": "127.0.0.1", "did": "1990000423"}]
        self.assertEqual(enrich(devices, Path("/no/such/inventory.json")), devices)

    def test_enrich_reads_inventory_as_utf8_not_as_the_locale(self):
        # A device named in Chinese is the normal case for this repo. The
        # read used to take its codec from LC_ALL, so under a C locale the
        # decode raised UnicodeDecodeError — a ValueError, which was not
        # caught and ended `xh lan scan` in a traceback.
        devices = [{"ip": "127.0.0.1", "did": "1990000423"}]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "inventory.json"
            path.write_text(
                json.dumps({"devices": [{"id": "1990000423", "name": "客厅路由"}]}),
                encoding="utf-8",
            )
            with mock.patch("locale.getpreferredencoding", return_value="ascii"):
                out = enrich(devices, path)
        self.assertEqual(out[0]["name"], "客厅路由")

    def test_enrich_survives_bytes_that_are_not_utf8(self):
        # errors="replace", the same choice luci_shim makes for platform.conf
        # and device_list makes for a gateway body: a bad byte costs that one
        # character, not the whole scan.
        devices = [{"ip": "127.0.0.1", "did": "1990000423"}]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "inventory.json"
            path.write_bytes(b'{"devices": [{"id": "1990000423", "name": "a\xffb"}]}')
            out = enrich(devices, path)
        self.assertEqual(out[0]["ip"], "127.0.0.1")
        self.assertEqual(out[0]["name"], "a\ufffdb")

    def test_enrich_survives_bytes_that_break_the_json(self):
        # A replacement character inside the structure, not inside a string,
        # makes the document unparseable. Still no traceback: the scan comes
        # back unenriched.
        devices = [{"ip": "127.0.0.1", "did": "1990000423"}]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "inventory.json"
            path.write_bytes(b'{"devices"\xff [{"id": "1990000423"}]}')
            self.assertEqual(enrich(devices, path), devices)

    def test_enrich_refuses_an_oversized_inventory(self):
        # mesh_view and device_list have capped this file all along; the
        # scan path read it whole.
        devices = [{"ip": "127.0.0.1", "did": "1990000423"}]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "inventory.json"
            padding = "x" * (miio_discover._MAX_INVENTORY_BYTES + 1)
            path.write_text(
                json.dumps(
                    {"devices": [{"id": "1990000423", "name": "local", "pad": padding}]}
                ),
                encoding="utf-8",
            )
            self.assertGreater(
                path.stat().st_size, miio_discover._MAX_INVENTORY_BYTES
            )
            opened = []
            real = Path.read_text

            def spy(self, *a, **kw):
                opened.append(str(self))
                return real(self, *a, **kw)

            with mock.patch.object(Path, "read_text", spy):
                self.assertEqual(enrich(devices, path), devices)
            self.assertEqual(opened, [])

    def test_enrich_ignores_a_directory_in_place_of_inventory(self):
        devices = [{"ip": "127.0.0.1", "did": "1990000423"}]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "inventory.json"
            path.mkdir()
            self.assertEqual(enrich(devices, path), devices)


class EnrichShapeTests(_EnvPinned):
    """"Never raises" has to hold for the two `for` loops it does not choose.

    inventory.json is hand-edited and machine-written, and `devices` is
    whatever a caller has. lib/device_list.py from_inventory() and
    lib/mesh_view.py _index_inventory() each already answer a `devices` key
    that is not a list with "no names to fold"; this reader of the same file
    iterated it and let the TypeError out of `xh lan scan`.
    """

    ROWS = [{"ip": "192.168.1.9", "port": 54321, "did": "1990000423",
             "stamp": 0, "token_present": False}]
    _DEFAULT = object()

    def _with_inventory(self, body, devices=_DEFAULT):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "inventory.json"
            path.write_text(body, encoding="utf-8")
            rows = ([dict(r) for r in self.ROWS]
                    if devices is self._DEFAULT else devices)
            return enrich(rows, path)

    def test_a_devices_key_that_is_not_a_list_folds_nothing(self):
        # `{"devices": 5}` was TypeError: 'int' object is not iterable.
        for body in ('{"devices": 5}', '{"devices": 1.5}', '{"devices": true}',
                     '{"devices": "abc"}', '{"devices": {"a": {"id": "1"}}}',
                     '{"devices": null}', '{}', '{"list": [{"id": "1"}]}'):
            with self.subTest(body=body):
                self.assertEqual(self._with_inventory(body), self.ROWS)

    def test_the_three_readers_of_this_file_agree_on_that_shape(self):
        import device_list
        import mesh_view

        payload = {"devices": 5}
        self.assertEqual(device_list.from_inventory(payload), [])
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "inventory.json"
            path.write_text(json.dumps(payload), encoding="utf-8")
            mesh_view._inventory_key = None
            self.assertEqual(mesh_view._load_inventory(str(path)), {})
            self.assertEqual(enrich([dict(r) for r in self.ROWS], path),
                             self.ROWS)

    def test_a_row_that_is_not_a_dict_passes_through(self):
        body = '{"devices": [{"id": "1990000423", "name": "hall"}]}'
        rows = [None, "x", 5, [], {"did": "1990000423"}]
        out = self._with_inventory(body, devices=list(rows))
        self.assertEqual(out[:4], [None, "x", 5, []])
        self.assertEqual(out[4], {"did": "1990000423", "name": "hall"})

    def test_a_devices_argument_that_is_not_a_list_comes_back_unchanged(self):
        body = '{"devices": [{"id": "1990000423", "name": "hall"}]}'
        for value in (None, 5, "abc", {"did": "1990000423"}, object()):
            with self.subTest(value=value):
                self.assertIs(self._with_inventory(body, devices=value), value)

    def test_a_str_path_enriches_the_same_as_a_path(self):
        # `.is_file()` on a str was an AttributeError; the annotation was the
        # only thing that ever required a Path.
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "inventory.json"
            path.write_text('{"devices": [{"id": "1990000423", "name": "hall"}]}',
                            encoding="utf-8")
            for arg in (path, str(path)):
                with self.subTest(arg=type(arg).__name__):
                    out = enrich([dict(r) for r in self.ROWS], arg)
                    self.assertEqual(out[0]["name"], "hall")

    def test_a_path_that_cannot_be_stat_ed_reads_as_a_missing_one(self):
        # ValueError for an embedded NUL, UnicodeEncodeError for a lone
        # surrogate. Path.is_file() swallows only OSError, so neither was.
        for bad in ("a\x00b/inventory.json", "\udcffinventory.json", 5, b"x",
                    object(), ""):
            with self.subTest(bad=bad):
                self.assertIsNone(miio_discover._inventory_file(bad))
                rows = [dict(r) for r in self.ROWS]
                self.assertEqual(enrich(rows, bad), self.ROWS)

    def test_a_top_level_list_inventory_folds_nothing_rather_than_raising(self):
        # A bare array is a shape mesh_view accepts and this reader does not;
        # what matters is that disagreeing costs no names, not a traceback.
        self.assertEqual(
            self._with_inventory('[{"id": "1990000423", "name": "hall"}]'),
            self.ROWS,
        )

    def test_an_item_with_a_junk_id_is_skipped_not_indexed(self):
        body = json.dumps({"devices": [
            None, 5, "x", [], {}, {"id": None}, {"id": ""},
            {"id": "1990000423", "name": "hall"},
        ]})
        out = self._with_inventory(body)
        self.assertEqual(out[0]["name"], "hall")

    def test_the_rows_handed_in_are_not_mutated(self):
        body = '{"devices": [{"id": "1990000423", "name": "hall"}]}'
        rows = [dict(r) for r in self.ROWS]
        out = self._with_inventory(body, devices=rows)
        self.assertNotIn("name", rows[0])
        self.assertEqual(out[0]["name"], "hall")

    def test_every_key_the_other_readers_name_a_device_by_folds_here_too(self):
        # This index took `id` alone while device_list took did/device_id/id and
        # mesh_view took id/did, so a `did`-keyed inventory.json named the router
        # for `xh devices` and left the same row unnamed in `xh lan scan`.
        for key in ("did", "device_id", "id"):
            with self.subTest(key=key):
                body = json.dumps({"devices": [
                    {key: "1990000423", "name": "hall"}]})
                self.assertEqual(self._with_inventory(body)[0]["name"], "hall")

    def test_the_three_readers_agree_on_which_key_names_a_device(self):
        import device_list
        import mesh_view

        for key in ("did", "device_id", "id"):
            with self.subTest(key=key):
                payload = {"devices": [{key: "1990000423", "name": "hall",
                                        "model": "xiaomi.router.rp03"}]}
                self.assertEqual(
                    [r["did"] for r in device_list.from_inventory(payload)],
                    ["1990000423"])
                with tempfile.TemporaryDirectory() as tmp:
                    path = Path(tmp) / "inventory.json"
                    path.write_text(json.dumps(payload), encoding="utf-8")
                    mesh_view._inventory_key = None
                    mesh_view._inventory_val = {}
                    self.assertIn("1990000423",
                                  mesh_view._load_inventory(str(path)))
                    self.assertEqual(
                        enrich([dict(r) for r in self.ROWS], path)[0]["name"],
                        "hall")

    def test_did_wins_when_a_row_carries_more_than_one_key(self):
        body = json.dumps({"devices": [
            {"did": "1990000423", "device_id": "999", "id": "888",
             "name": "hall"}]})
        self.assertEqual(self._with_inventory(body)[0]["name"], "hall")
        # The row the other two keys would have named is not the one indexed.
        rows = [{"ip": "192.168.1.9", "did": "888"}]
        self.assertNotIn("name", self._with_inventory(body, devices=rows)[0])

    def test_a_row_with_no_usable_key_is_still_skipped(self):
        body = json.dumps({"devices": [
            None, 5, "x", [], {}, {"id": None}, {"id": ""}, {"did": ""},
            {"device_id": None}, {"name": "nameless"},
            {"did": "1990000423", "name": "hall"},
        ]})
        self.assertEqual(self._with_inventory(body)[0]["name"], "hall")

    def test_inventory_did_never_raises_on_a_shape_it_did_not_choose(self):
        for row in ({}, {"did": []}, {"did": {}}, {"id": 0}, {"did": 0},
                    {"did": False}, {"device_id": 1.5}, {"did": True}):
            with self.subTest(row=row):
                self.assertIsInstance(miio_discover._inventory_did(row), str)

    def test_a_name_or_model_under_any_alias_folds(self):
        for field, key in (("name", "name"), ("name", "hostname"),
                           ("name", "localName"), ("name", "local_name"),
                           ("model", "model"), ("model", "spec_type"),
                           ("model", "type")):
            with self.subTest(field=field, key=key):
                want = "xiaomi.router.rp03" if field == "model" else "Attic"
                body = json.dumps({"devices": [{"did": "1990000423", key: want}]})
                self.assertEqual(self._with_inventory(body)[0][field], want)

    def test_an_empty_alias_falls_through_to_the_next_spelling(self):
        # device_list.from_inventory's `a or b or c` reads it that way, and both
        # readers describe the same device off the same file.
        body = json.dumps({"devices": [
            {"did": "1990000423", "name": "", "localName": "Attic"}]})
        self.assertEqual(self._with_inventory(body)[0]["name"], "Attic")

        import device_list
        out = device_list.from_inventory({"devices": [
            {"did": "1990000423", "name": "", "localName": "Attic"}]})
        self.assertEqual(out[0]["name"], "Attic")

    def test_a_json_null_leaves_the_discovered_value_alone(self):
        # Distinct from "": null is the row saying nothing about the field.
        body = json.dumps({"devices": [{"did": "1990000423", "name": None}]})
        rows = self._with_inventory(body, devices=[
            {"did": "1990000423", "name": "stale"}])
        self.assertEqual(rows[0]["name"], "stale")

    def test_inventory_value_distinguishes_absent_from_blank(self):
        absent = miio_discover._ABSENT
        cases = (
            ({}, absent),
            ({"name": None}, absent),
            ({"other": "x"}, absent),
            ({"name": ""}, ""),
            ({"hostname": ""}, ""),
            ({"name": "", "localName": ""}, ""),
            ({"name": "", "localName": "Attic"}, "Attic"),
            ({"localName": "Attic"}, "Attic"),
        )
        for item, want in cases:
            with self.subTest(item=item):
                self.assertEqual(
                    miio_discover._inventory_value(item, miio_discover._INV_NAME),
                    want)

    def test_the_alias_lists_match_the_other_two_readers(self):
        import mesh_view
        self.assertEqual(miio_discover._INV_DID, mesh_view._INV_DID)
        self.assertEqual(miio_discover._INV_NAME, mesh_view._INV_NAME)
        self.assertEqual(miio_discover._INV_MODEL, mesh_view._INV_MODEL)

    def test_every_falsy_alias_falls_through_not_only_the_empty_string(self):
        # `a or b or c` skips all five, and `value == ""` is true of one. The
        # other four stopped the walk here while the readers this is written to
        # agree with went on to the next spelling.
        for empty in (0, 0.0, False, [], {}, ""):
            with self.subTest(empty=repr(empty)):
                body = json.dumps({"devices": [
                    {"did": "1990000423", "name": empty, "localName": "Attic"}]})
                self.assertEqual(self._with_inventory(body)[0]["name"], "Attic")

    def test_a_falsy_did_alias_still_indexes_the_row_by_the_next_one(self):
        # This is the failure the alias table is about, reached through a value
        # instead of a key name: keyed on "0"/"False"/"[]", the lookup in
        # enrich() (by the *discovered* did) missed the row altogether, so
        # `xh lan scan` printed the router with no name and no model while
        # `xh devices` and the mesh panel named it off the same file.
        for empty in (0, False, [], {}, 0.0, ""):
            with self.subTest(empty=repr(empty)):
                row = {"did": empty, "id": "1990000423", "name": "Attic",
                       "model": "xiaomi.router.rp03"}
                self.assertEqual(miio_discover._inventory_did(row), "1990000423")
                got = self._with_inventory(json.dumps({"devices": [row]}))[0]
                self.assertEqual(got["name"], "Attic")
                self.assertEqual(got["model"], "xiaomi.router.rp03")

    def test_a_falsy_name_is_never_folded_as_its_own_digits(self):
        # _label() renders an int, so `{"name": 0}` folded the name "0" -- a
        # name nobody wrote, in the column `xh lan scan` prints.
        body = json.dumps({"devices": [
            {"did": "1990000423", "name": 0, "model": 0}]})
        got = self._with_inventory(body, devices=[
            {"did": "1990000423", "name": "stale", "model": "stale.model"}])[0]
        self.assertEqual(got["name"], "")
        self.assertEqual(got["model"], "")

    def test_a_falsy_only_spelling_still_blanks_the_field(self):
        # Falsy lands where "" already did, so the documented overwrite (a row
        # that names the field and leaves it empty says the device has no name)
        # is unchanged rather than turned into _ABSENT.
        for empty in (0, False, [], {}, ""):
            with self.subTest(empty=repr(empty)):
                self.assertEqual(
                    miio_discover._inventory_value({"name": empty},
                                                   miio_discover._INV_NAME),
                    "")

    def test_a_non_empty_container_is_still_left_to_the_label_check(self):
        # Not falsy, so it is returned and _label() refuses it -- this module's
        # own documented reading ("the row keeps the name it was discovered
        # with"), which is a different question from the one above.
        self.assertEqual(
            miio_discover._inventory_value({"name": {"zh": "kitchen"}},
                                           miio_discover._INV_NAME),
            {"zh": "kitchen"})
        body = json.dumps({"devices": [
            {"did": "1990000423", "name": {"zh": "kitchen"}}]})
        got = self._with_inventory(body, devices=[
            {"did": "1990000423", "name": "stale"}])[0]
        self.assertEqual(got["name"], "stale")

    def test_the_three_readers_agree_about_a_falsy_alias(self):
        import device_list
        import mesh_view

        rows = (
            {"did": 0, "id": "1990000423", "name": "Attic",
             "model": "xiaomi.router.rp03"},
            {"id": "1990000423", "name": 0, "localName": "Attic",
             "model": "xiaomi.router.rp03"},
            {"id": "1990000423", "name": "Attic", "model": [],
             "spec_type": "xiaomi.router.rp03"},
        )
        for row in rows:
            with self.subTest(row=row):
                want = ("1990000423", "Attic", "xiaomi.router.rp03")
                built = device_list.from_inventory({"devices": [dict(row)]})[0]
                self.assertEqual(
                    (built["did"], built["name"], built["model"]), want)
                with tempfile.TemporaryDirectory() as tmp:
                    path = Path(tmp) / "inventory.json"
                    path.write_text(json.dumps({"devices": [dict(row)]}),
                                    encoding="utf-8")
                    mesh_view._set_inventory_cache(None, {})
                    index = mesh_view._load_inventory(str(path))
                    self.assertEqual(
                        [(did, mesh_view._inv_field(it, mesh_view._INV_NAME),
                          mesh_view._inv_field(it, mesh_view._INV_MODEL))
                         for did, it in index.items()],
                        [want])
                    got = enrich([{"did": "1990000423"}], path)[0]
                self.assertEqual(
                    (miio_discover._inventory_did(dict(row)),
                     got.get("name", "Attic"), got.get("model", "xiaomi.router.rp03")),
                    want)


class EnrichedLabelTests(_EnvPinned):
    """The two fields folded on were the only untyped values in a scan row.

    discover() builds every field with str/int/bool; enrich() dropped
    `extra["name"]` and `extra["model"]` in raw off json.loads. A name of
    `Infinity` — a literal json.loads accepts and RFC 8259 §6 does not define —
    came back out of `xh lan scan` as `"name": Infinity`, which is not a
    document a strict reader will parse, on the stdout lib/jsonout.py exists to
    keep parseable.
    """

    ROWS = [{"ip": "192.168.1.9", "port": 54321, "did": "1990000423",
             "stamp": 0, "token_present": False}]

    def _fold(self, body):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "inventory.json"
            path.write_text(body, encoding="utf-8")
            return enrich([dict(r) for r in self.ROWS], path)[0]

    def test_label_coerces_a_scalar_and_refuses_a_container(self):
        for value, want in (("hall", "hall"), ("  hall  ", "hall"), ("", ""),
                            (5, "5"), (1.5, "1.5"), (float("inf"), "inf"),
                            (float("nan"), "nan")):
            with self.subTest(value=value):
                self.assertEqual(miio_discover._label(value), want)
        for value in ({"a": 1}, [1], (), None, True, False, b"x", object()):
            with self.subTest(value=value):
                self.assertIsNone(miio_discover._label(value))

    def test_a_non_finite_name_becomes_text_so_stdout_stays_json(self):
        row = self._fold('{"devices":[{"id":"1990000423","name":Infinity,'
                         '"model":NaN}]}')
        self.assertEqual(row["name"], "inf")
        self.assertEqual(row["model"], "nan")
        # The check a strict client-side parser makes: parse_constant fires
        # only for the three tokens JSON does not define.
        def refuse(token):
            raise AssertionError(f"stdout is not standard JSON: {token}")

        text = json.dumps({"devices": [row]}, ensure_ascii=False)
        json.loads(text, parse_constant=refuse)

    def test_the_other_reader_of_this_file_agrees_on_that_field(self):
        # lib/device_list.py from_inventory() coerces the same field of the
        # same file with _str(); two readers of one file should not disagree
        # about what its name means.
        import device_list

        payload = json.loads('{"devices":[{"id":"1990000423","name":Infinity}]}')
        self.assertEqual(device_list.from_inventory(payload)[0]["name"], "inf")
        self.assertEqual(
            self._fold('{"devices":[{"id":"1990000423","name":Infinity}]}')["name"],
            "inf",
        )

    def test_a_container_leaves_the_discovered_row_alone(self):
        # str({"nested": 1}) is "{'nested': 1}", which is not a name anybody
        # wrote, and this field is printed as a column.
        row = self._fold('{"devices":[{"id":"1990000423","name":{"nested":1},'
                         '"model":["a"]}]}')
        self.assertNotIn("name", row)
        self.assertNotIn("model", row)
        self.assertEqual(row["ip"], "192.168.1.9")

    def test_a_control_character_cannot_break_the_row_it_is_printed_on(self):
        # `xh lan scan` prints one row per device; a newline in a name is a row
        # that does not line up with the ones around it.
        row = self._fold(json.dumps({"devices": [
            {"id": "1990000423", "name": "hall\nkitchen\r\x00", "model": "a\tb"},
        ]}))
        self.assertEqual(row["name"], "hallkitchen")
        self.assertEqual(row["model"], "ab")

    def test_the_line_enders_outside_the_c0_block_go_too(self):
        # \x00-\x1f\x7f is not the whole set: python ends a line at \x85,
        # \u2028 and \u2029 as well (str.splitlines() splits on all three), and
        # so does most of what reads a scan table or a container log. That is
        # the charset lib/miio_info.py _field() already applies to the did,
        # model and mac it publishes and lib/identity_store.py refuses on
        # submit; this reader and lib/device_list.py _label() claimed to share
        # it and had the narrow one. The rest of C1 goes with them.
        for sep in ("\x85", "\u2028", "\u2029", "\x80", "\x9f"):
            with self.subTest(sep=repr(sep)):
                row = self._fold(json.dumps({"devices": [{
                    "id": "1990000423",
                    "name": f"hall{sep}FAKEROW 10.0.0.1",
                    "model": f"xiaomi.router.rd08{sep}m",
                }]}))
                for field in ("name", "model"):
                    self.assertNotRegex(row[field], sep, field)
                line = f"{row['ip']}  {row['name']}  {row['model']}"
                self.assertEqual(len(line.splitlines()), 1, repr(line))

    def test_a_name_is_bounded(self):
        row = self._fold(json.dumps({"devices": [
            {"id": "1990000423", "name": "x" * 5000},
        ]}))
        self.assertEqual(len(row["name"]), miio_discover._MAX_LABEL)

    def test_a_readable_name_still_folds_unchanged(self):
        row = self._fold(json.dumps({"devices": [
            {"id": "1990000423", "name": "客厅", "model": "xiaomi.router.rd08"},
        ]}))
        self.assertEqual(row["name"], "客厅")
        self.assertEqual(row["model"], "xiaomi.router.rd08")

    def test_an_empty_name_still_overwrites_as_it_did(self):
        rows = enrich([{"did": "1990000423", "name": "stale"}], None)
        self.assertEqual(rows[0]["name"], "stale")
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "inventory.json"
            path.write_text('{"devices":[{"id":"1990000423","name":""}]}',
                            encoding="utf-8")
            out = enrich([{"did": "1990000423", "name": "stale"}], path)
        self.assertEqual(out[0]["name"], "")

    def test_send_oserror_returns_empty(self):
        devices = discover(
            timeout=0.2,
            broadcasts=[],
            targets=["127.0.0.1"],
            port=1,
            sock=_BoomSock(),
        )
        self.assertEqual(devices, [])

    def test_collect_caps_result_flood(self):
        import miio_discover

        class _FloodSock:
            def __init__(self):
                self.i = 0

            def sendto(self, data, addr):
                pass

            def settimeout(self, value):
                pass

            def gettimeout(self):
                return None

            def recvfrom(self, n):
                self.i += 1
                did = self.i
                ip = f"10.0.{(self.i >> 8) & 0xFF}.{self.i & 0xFF}"
                return _reply(did=did), (ip, 54321)

        prev = miio_discover._MAX_DEVICES
        miio_discover._MAX_DEVICES = 5
        try:
            devices = discover(
                timeout=2.0,
                broadcasts=[],
                targets=["127.0.0.1"],
                port=54321,
                sock=_FloodSock(),
            )
        finally:
            miio_discover._MAX_DEVICES = prev
        self.assertEqual(len(devices), 5)


class DiscoverSendFailureTests(_EnvPinned):
    """A hello that never left the box cannot be answered.

    Every sendto() failing used to be a scan that held its socket for the
    whole timeout anyway and then reported nothing found, with no line
    saying which is which. A container with no LAN answers ENETUNREACH and a
    caller-supplied socket without SO_BROADCAST answers EACCES, so this is
    the ordinary shape of "run the scan somewhere with no network" — and
    lib/mesh_view.py reaches it on the shim's request path, where the wait
    is per devicelist GET that misses the CAP.
    """

    class _Sock(_BudgetSock):
        def __init__(self, error, failing=None):
            super().__init__()
            self.error = error
            self.failing = failing

        def sendto(self, data, dest):
            if self.failing is None or dest[0] in self.failing:
                raise self.error
            super().sendto(data, dest)

    def test_every_send_failing_stops_the_wait_and_says_why(self):
        dropped = []
        sock = self._Sock(OSError("Network is unreachable"))
        self.assertEqual(
            discover(timeout=2.0, broadcasts=["255.255.255.255"],
                     targets=["127.0.0.1"], sock=sock,
                     on_drop=lambda host, why: dropped.append((host, why))),
            [],
        )
        self.assertEqual(sock.reads, 0)
        # Never armed for a collect; the one value is the caller's own
        # timeout being put back on the way out.
        self.assertEqual(sock.timeouts, [None])
        # One line per destination, not one per pass.
        self.assertEqual([host for host, _why in dropped],
                         ["255.255.255.255", "127.0.0.1"])
        for _host, why in dropped:
            self.assertIn("Network is unreachable", why)

    def test_one_destination_failing_still_collects_for_the_others(self):
        # A broadcast refused on a caller's socket must not take the unicast
        # probes down with it.
        sock = self._Sock(OSError("Permission denied"),
                          failing={"255.255.255.255"})
        self.assertEqual(
            discover(timeout=0.05, broadcasts=["255.255.255.255"],
                     targets=["127.0.0.1"], sock=sock),
            [],
        )
        self.assertEqual(sock.sent, [("127.0.0.1", 54321)] * 2)
        self.assertEqual(sock.reads, 1)


class CollectTimeoutTests(_EnvPinned):
    """The number that reaches socket.settimeout() has to be one it accepts.

    `_collect` used to compute its deadline with `max(timeout, 0.0)`, which is
    neither a floor nor a ceiling: NaN compares false against everything so
    max() returns it, and inf is already the larger value. settimeout() then
    raised ValueError for NaN and OverflowError for inf — neither an OSError
    nor a TimeoutError, so both left discover(), whose documented result is a
    list of rows, as a traceback. lan/miio_scan.py --timeout is the one path a
    caller can reach this from and it refuses those spellings now; the clamp
    is here because this is where the value is used.
    """

    def test_seconds_clamps_to_the_ceiling(self):
        seconds = miio_discover._seconds
        self.assertEqual(seconds(0.2), 0.2)
        self.assertEqual(seconds(-5), 0.0)
        self.assertEqual(seconds(float("inf")), miio_discover.MAX_TIMEOUT_S)
        self.assertEqual(seconds(10 ** 9), miio_discover.MAX_TIMEOUT_S)

    def test_seconds_reads_a_non_number_as_no_wait(self):
        for bad in (float("nan"), None, "abc", object()):
            with self.subTest(bad=bad):
                self.assertEqual(miio_discover._seconds(bad), 0.0)

    def test_non_finite_timeout_collects_nothing_instead_of_raising(self):
        # A real socket, so settimeout() is the real one: NaN must come back
        # as an empty list and inf must not be handed over at all.
        for bad in (float("nan"), float("-inf")):
            with self.subTest(bad=bad):
                sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                sock.bind(("127.0.0.1", 0))
                self.addCleanup(sock.close)
                self.assertEqual(
                    discover(timeout=bad, broadcasts=[], targets=[], sock=sock),
                    [],
                )

    def test_an_infinite_timeout_does_not_wait_forever(self):
        # The ceiling is what makes this finite; shrink it so the assertion is
        # about the clamp rather than about waiting 30 seconds for it.
        prev = miio_discover.MAX_TIMEOUT_S
        miio_discover.MAX_TIMEOUT_S = 0.2
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(("127.0.0.1", 0))
        self.addCleanup(sock.close)
        try:
            started = time.monotonic()
            self.assertEqual(
                discover(timeout=float("inf"), broadcasts=[],
                         targets=["127.0.0.1"], sock=sock),
                [],
            )
            waited = time.monotonic() - started
        finally:
            miio_discover.MAX_TIMEOUT_S = prev
        self.assertLess(waited, 5.0)

    def test_an_unusable_timeout_now_sends_nothing_at_all(self):
        # The clamp is at the top of discover() rather than at the socket,
        # because the budget starts before the first lookup: a timeout that
        # reads as no seconds is a scan with nothing left to send with, so
        # settimeout() never sees the value and neither does the LAN.
        for bad in (float("nan"), float("-inf"), None, "abc", -1, 0):
            with self.subTest(bad=bad):
                sock = _RecordSock()
                self.assertEqual(
                    discover(timeout=bad, broadcasts=["255.255.255.255"],
                             targets=["127.0.0.1"], sock=sock),
                    [],
                )
                self.assertEqual(sock.sent, [])

    def test_collect_still_clamps_the_number_it_hands_settimeout(self):
        # discover() bounds what reaches here, but _collect() is where
        # settimeout() is called and it stays independently correct: NaN is no
        # wait at all, and inf is the module ceiling. The clock is injected,
        # so the ceiling is asserted rather than waited out.
        clock = [100.0]
        for value, want in ((float("nan"), []), (None, []), (10 ** 400, []),
                            (float("inf"), [miio_discover.MAX_TIMEOUT_S]),
                            (1.5, [1.5])):
            with self.subTest(value=value):
                sock = _BudgetSock()
                self.assertEqual(
                    miio_discover._collect(sock, value, now=lambda: clock[0]),
                    [],
                )
                self.assertEqual(sock.timeouts, want)


class DiscoverLookupBudgetTests(_EnvPinned):
    """`timeout` is the whole scan, and the name lookups are part of it.

    sendto((host, port)) resolved each destination itself, as part of the
    send, inside no budget at all: `timeout` bounded the phase that collects
    replies, and glibc gives a nameserver 5s, twice over, per resolv.conf
    entry. So a `production.host` written as a name — or an `xh lan scan
    --target` that is one — against a DNS server that drops queries sat for
    half a minute before the 2s the scan asked for even started, and the two
    send passes paid for it twice. lan/miio_probe.py resolve() is the same
    fix on the one-host path.

    Offline throughout: the resolver is the fake above, the clock is
    injected, and every literal is a loopback, a broadcast or TEST-NET-1.
    """

    def setUp(self):
        super().setUp()
        self.clock = [100.0]

    def _run(self, *, cost=0.0, error=None, answers=None, **kwargs):
        """discover() with a fake resolver, a fake clock and no real socket."""
        sock = _BudgetSock()
        fake = _FakeSocketModule(
            self.clock, sock, cost=cost, error=error, answers=answers
        )
        kwargs.setdefault("timeout", 2.0)
        kwargs.setdefault("broadcasts", [])
        with mock.patch.object(miio_discover, "socket", fake):
            found = discover(now=lambda: self.clock[0], **kwargs)
        return found, sock, fake

    def test_the_lookup_is_charged_against_the_scan_budget(self):
        # 0.5s on the resolver leaves 1.5s of the documented 2s to collect
        # replies with, rather than 2s starting after however long it took.
        found, sock, _fake = self._run(cost=0.5, targets=["gw.local"])
        self.assertEqual(found, [])
        self.assertEqual(sock.timeouts, [1.5])
        self.assertEqual(self.clock[0], 100.5)

    def test_two_send_passes_are_one_lookup_not_two(self):
        # The hello goes out twice because UDP is lossy; the name behind it
        # was looked up twice as well, once inside each sendto().
        found, sock, fake = self._run(targets=["gw.local"])
        self.assertEqual(found, [])
        self.assertEqual(
            fake.asked,
            [("gw.local", 54321, socket.AF_INET, socket.SOCK_DGRAM)],
        )
        self.assertEqual(sock.sent, [("192.0.2.1", 54321)] * 2)

    def test_a_lookup_that_spends_the_budget_opens_no_socket(self):
        found, sock, fake = self._run(cost=5.0, targets=["gw.local"])
        self.assertEqual(found, [])
        self.assertEqual(fake.opened, 0)
        self.assertEqual(sock.sent, [])
        self.assertEqual(sock.reads, 0)

    def test_a_slow_name_costs_the_names_behind_it_not_the_command(self):
        # getaddrinfo takes no timeout, so a lookup cannot be interrupted —
        # only charged. Re-checking the budget before each one is what keeps
        # three dead names from costing three times the resolver's schedule.
        found, _sock, fake = self._run(
            cost=1.5, targets=["a.example", "b.example", "c.example"]
        )
        self.assertEqual(found, [])
        self.assertEqual([host for host, *_rest in fake.asked],
                         ["a.example", "b.example"])
        self.assertEqual(fake.opened, 0)

    def test_a_lookup_failure_drops_that_destination_and_keeps_the_rest(self):
        # A scan is one question put to several hosts; a name that does not
        # resolve must not silence the broadcasts beside it.
        for error in (socket.gaierror("Name or service not known"),
                      OSError("resolver unavailable"),
                      UnicodeError("encoding of hostname failed"),
                      TypeError("encoding of hostname failed")):
            with self.subTest(error=type(error).__name__):
                found, sock, fake = self._run(
                    error=error,
                    broadcasts=["255.255.255.255"],
                    targets=["gw.local", "127.0.0.1"],
                )
                self.assertEqual(found, [])
                self.assertEqual(
                    set(sock.sent),
                    {("255.255.255.255", 54321), ("127.0.0.1", 54321)},
                )
                self.assertEqual([host for host, *_r in fake.asked], ["gw.local"])

    def test_a_dropped_destination_is_reported_rather_than_silent(self):
        # A host that got no hello looks exactly like a host that answered
        # nothing, which is why lan/miio_scan.py already says "not probing
        # production.host" out loud for the other way a destination drops.
        dropped = []
        found, _sock, _fake = self._run(
            error=socket.gaierror("Name or service not known"),
            broadcasts=["255.255.255.255"],
            targets=["gw.local"],
            on_drop=lambda host, why: dropped.append((host, why)),
        )
        self.assertEqual(found, [])
        self.assertEqual(len(dropped), 1)
        self.assertEqual(dropped[0][0], "gw.local")
        self.assertIn("lookup failed", dropped[0][1])
        self.assertIn("Name or service not known", dropped[0][1])

    def test_a_name_never_looked_up_says_where_the_budget_went(self):
        dropped = []
        self._run(
            cost=1.5,
            targets=["a.example", "b.example", "c.example", "d.example"],
            on_drop=lambda host, why: dropped.append((host, why)),
        )
        self.assertEqual([host for host, _why in dropped],
                         ["c.example", "d.example"])
        for _host, why in dropped:
            self.assertIn("budget", why)

    def test_a_destination_refused_by_the_grammar_is_the_caller_s_to_report(self):
        # Both entry points already name that one: argparse for --target,
        # production_target() for hub.yaml's. Reporting it here as well would
        # print it twice.
        dropped = []
        self._run(
            targets=["http://evil.example/", "127.0.0.1"],
            on_drop=lambda host, why: dropped.append((host, why)),
        )
        self.assertEqual(dropped, [])

    def test_a_callback_that_raises_does_not_end_the_scan(self):
        def boom(_host, _why):
            raise RuntimeError("the diagnostic blew up")

        found, sock, _fake = self._run(
            error=socket.gaierror("no"),
            broadcasts=["255.255.255.255"],
            targets=["gw.local"],
            on_drop=boom,
        )
        self.assertEqual(found, [])
        self.assertEqual(set(sock.sent), {("255.255.255.255", 54321)})

    def test_a_scan_with_nowhere_left_to_send_opens_no_socket(self):
        found, sock, fake = self._run(
            error=socket.gaierror("no"), targets=["gw.local"]
        )
        self.assertEqual(found, [])
        self.assertEqual(fake.opened, 0)
        self.assertEqual(sock.sent, [])

    def test_a_refused_destination_list_opens_no_socket_either(self):
        # Every spelling here is one safe_target() drops, so there is nothing
        # to send and nothing that could answer.
        found, sock, fake = self._run(
            targets=["http://evil.example/", "1@evil.example", "", "   "]
        )
        self.assertEqual(found, [])
        self.assertEqual(fake.asked, [])
        self.assertEqual(fake.opened, 0)
        self.assertEqual(sock.sent, [])

    def test_the_caller_s_socket_is_untouched_when_there_is_nowhere_to_send(self):
        self.assertEqual(
            discover(timeout=2.0, broadcasts=[], targets=["gw name"],
                     sock=_NoSocket()),
            [],
        )

    def test_a_zero_budget_never_reaches_the_wire(self):
        # The same answer lan/miio_probe.py gives a spent budget: a hello
        # nobody can hear the reply to is not worth putting on the LAN.
        dropped = []
        found, sock, fake = self._run(
            timeout=0, targets=["gw.local", "127.0.0.1"],
            on_drop=lambda host, why: dropped.append((host, why)),
        )
        self.assertEqual(found, [])
        self.assertEqual(fake.asked, [])
        self.assertEqual(fake.opened, 0)
        self.assertEqual(sock.sent, [])
        # Every destination said out loud, and for the reason that is true of
        # a budget of nothing: it was gone, not spent on a lookup.
        self.assertEqual([host for host, _why in dropped],
                         ["gw.local", "127.0.0.1"])
        for _host, why in dropped:
            self.assertIn("gone before its turn", why)

    def test_an_address_is_never_a_question(self):
        # An IPv4 literal has one spelling by the time safe_target() is done
        # with it, and (addr, port) is the sockaddr getaddrinfo would build.
        # So the default scan — both broadcasts and a production.host that is
        # an address — costs no lookups, and cannot be delayed by a resolver.
        found, sock, fake = self._run(
            broadcasts=["255.255.255.255", "192.168.9.255"],
            targets=["127.0.0.1", "192.168.9.9"],
        )
        self.assertEqual(found, [])
        self.assertEqual(fake.asked, [])
        self.assertEqual(len(sock.sent), 8)
        self.assertEqual(
            set(sock.sent),
            {("255.255.255.255", 54321), ("192.168.9.255", 54321),
             ("127.0.0.1", 54321), ("192.168.9.9", 54321)},
        )

    def test_resolve_hands_back_a_literal_without_asking_anyone(self):
        def boom(*_a, **_k):
            raise AssertionError("an address was handed to the resolver")

        with mock.patch("socket.getaddrinfo", boom):
            for host in ("127.0.0.1", "255.255.255.255", "192.168.9.255"):
                with self.subTest(host=host):
                    self.assertEqual(
                        miio_discover.resolve(host, 54321), (host, 54321)
                    )

    def test_resolve_refuses_an_ipv6_literal_for_this_af_inet_socket(self):
        # safe_target() accepts one bare or bracketed, and the datagram leaves
        # from an AF_INET socket, so it cannot go anywhere. A numeric literal
        # is inet_pton rather than a query, so this stays offline: gaierror is
        # an OSError, and the destination is dropped.
        for host in ("fd00::1", "::1"):
            with self.subTest(host=host):
                with self.assertRaises(OSError):
                    miio_discover.resolve(host, 54321)

    def test_two_spellings_of_one_host_are_one_hello(self):
        # The dedupe used to be by spelling; the resolver is what tells two
        # spellings of one host apart.
        found, sock, fake = self._run(
            answers={"localhost": "127.0.0.1"},
            targets=["127.0.0.1", "localhost"],
        )
        self.assertEqual(found, [])
        self.assertEqual([host for host, *_r in fake.asked], ["localhost"])
        self.assertEqual(sock.sent, [("127.0.0.1", 54321)] * 2)

    def test_one_host_as_a_string_is_not_a_list_of_its_letters(self):
        # `list("gw.local")` is eight one-character hostnames, six of which
        # safe_target() accepts — so this was six DNS queries for `g`, `w`,
        # `l`, `o`, `c` and `a`, and no hello to the host that was named.
        found, sock, fake = self._run(targets="gw.local")
        self.assertEqual(found, [])
        self.assertEqual([host for host, *_r in fake.asked], ["gw.local"])
        self.assertEqual(sock.sent, [("192.0.2.1", 54321)] * 2)

    def test_hosts_normalizes_the_shapes_a_caller_can_pass(self):
        self.assertEqual(miio_discover._hosts("gw.local"), ["gw.local"])
        self.assertEqual(miio_discover._hosts(""), [""])
        self.assertEqual(miio_discover._hosts(b"gw"), [b"gw"])
        self.assertEqual(miio_discover._hosts(["a", "b"]), ["a", "b"])
        self.assertEqual(miio_discover._hosts(("a",)), ["a"])
        self.assertEqual(miio_discover._hosts([]), [])
        self.assertEqual(miio_discover._hosts(5), [5])
        self.assertEqual(miio_discover._hosts(None), [None])

    def test_the_collect_phase_still_gets_the_whole_budget_when_nothing_is_looked_up(self):
        # The other direction: with no name to resolve, the fold costs the
        # scan nothing and `timeout` is still what it always was.
        found, sock, _fake = self._run(timeout=2.0, targets=["127.0.0.1"])
        self.assertEqual(found, [])
        self.assertEqual(sock.timeouts, [2.0])
        self.assertEqual(self.clock[0], 100.0)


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


class DiscoverOfflineTests(_EnvPinned):
    def _no_socket_at_all(self):
        """socket.socket() itself is a failure: offline opens no fd."""
        return mock.patch(
            "socket.socket",
            side_effect=AssertionError("offline discover opened a socket"),
        )

    def test_env_var_returns_empty_without_touching_the_wire(self):
        for name in OFFLINE_ENV_VARS:
            with self.subTest(name=name):
                self.pin_env(**{name: "1"})
                with self._no_socket_at_all():
                    self.assertEqual(discover(timeout=5.0), [])

    def test_offline_argument_returns_empty_without_touching_the_wire(self):
        with self._no_socket_at_all():
            self.assertEqual(discover(timeout=5.0, offline=True), [])

    def test_env_var_beats_explicit_offline_false(self):
        for name in OFFLINE_ENV_VARS:
            with self.subTest(name=name):
                self.pin_env(**{name: "1"})
                with self._no_socket_at_all():
                    self.assertEqual(discover(timeout=5.0, offline=False), [])

    def test_caller_supplied_socket_is_never_used(self):
        self.pin_env(XH_OFFLINE="1")
        self.assertEqual(
            discover(timeout=5.0, targets=["127.0.0.1"], broadcasts=["255.255.255.255"],
                     sock=_NoSocket()),
            [],
        )

    def test_offline_sends_no_hello_to_a_listening_socket(self):
        """The end-to-end claim: a loopback listener hears nothing."""
        listener = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.addCleanup(listener.close)
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
        listener.settimeout(0.3)
        client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.addCleanup(client.close)
        client.bind(("127.0.0.1", 0))

        self.pin_env(XH_MIIO_DISCOVER_OFFLINE="1")
        self.assertEqual(
            discover(timeout=0.3, broadcasts=[], targets=["127.0.0.1"], port=port, sock=client),
            [],
        )
        with self.assertRaises((TimeoutError, socket.timeout)):
            listener.recvfrom(1024)

    def test_online_still_broadcasts_by_default(self):
        """Guard the other direction: nothing above disabled the real scan."""
        sent: list[tuple] = []

        class _RecordSock:
            def sendto(self, data, addr):
                sent.append((data, addr))

            def settimeout(self, value):
                pass

            def gettimeout(self):
                return None

            def recvfrom(self, n):
                raise TimeoutError("timed out")

        self.assertEqual(
            discover(timeout=0.1, broadcasts=["255.255.255.255"], targets=["127.0.0.1"],
                     sock=_RecordSock()),
            [],
        )
        self.assertTrue(sent)
        self.assertEqual({addr[0] for _data, addr in sent}, {"255.255.255.255", "127.0.0.1"})

    def test_default_broadcasts_empty_when_offline(self):
        self.pin_env(XH_OFFLINE="1")
        with self._no_socket_at_all():
            self.assertEqual(miio_discover._default_broadcasts(), [])

    def test_default_broadcasts_include_global_when_online(self):
        self.assertIn("255.255.255.255", miio_discover._default_broadcasts())

    def test_luci_init_info_offline_opens_nothing(self):
        def boom(*_a, **_k):
            raise AssertionError("offline luci_init_info opened a connection")

        for name in OFFLINE_ENV_VARS:
            with self.subTest(name=name):
                self.pin_env(**{name: "1"})
                with mock.patch.object(miio_discover._LAN_OPENER, "open", boom):
                    self.assertIsNone(luci_init_info("127.0.0.1"))
        self.pin_env()
        with mock.patch.object(miio_discover._LAN_OPENER, "open", boom):
            self.assertIsNone(luci_init_info("127.0.0.1", offline=True))


class _Body:
    """Minimal urlopen-style response: read(n) is honoured, not ignored."""

    def __init__(self, raw: bytes):
        self._raw = raw

    def read(self, size=-1):
        return self._raw if size is None or size < 0 else self._raw[:size]

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        return False


class LuciInitInfoTests(_EnvPinned):
    """The one HTTP call in this module, against whoever answered a hello.

    lib/device_list.py already refuses redirects, ignores http_proxy and caps
    the body it reads. This call used to do none of those: it was a bare
    urlopen, so a device that replied to a broadcast could bounce the "LAN
    probe" to any host (including off-LAN) with a 302, have it routed through
    an inherited proxy, or answer with an endless body.
    """

    OK_BODY = json.dumps(
        {"code": 0, "inited": 1, "bound": 0, "miioDid": "1990000423",
         "model": "xiaomi.router.rd08", "routername": "test"}
    ).encode()

    def _opener(self, response):
        calls = []

        def fake_open(req, timeout=None):
            calls.append(getattr(req, "full_url", str(req)))
            if isinstance(response, Exception):
                raise response
            return _Body(response)

        return calls, fake_open

    def test_happy_path_reads_the_documented_fields(self):
        calls, fake = self._opener(self.OK_BODY)
        with mock.patch.object(miio_discover._LAN_OPENER, "open", fake):
            got = luci_init_info("192.168.1.9")
        self.assertEqual(got["miioDid"], "1990000423")
        self.assertEqual(got["model"], "xiaomi.router.rd08")
        self.assertEqual(calls, ["http://192.168.1.9/cgi-bin/luci/api/xqsystem/init_info"])

    def _probe(self, body):
        raw = body if isinstance(body, bytes) else json.dumps(body).encode()
        _calls, fake = self._opener(raw)
        with mock.patch.object(miio_discover._LAN_OPENER, "open", fake):
            return luci_init_info("192.168.1.9")

    # Long enough to be far past _MAX_LABEL, short enough that two of them
    # still fit inside _MAX_BODY_BYTES so the body is parsed rather than
    # dropped: the point is the field bound, not the body bound.
    LONG = "A" * 100_000

    def test_a_routername_off_the_wire_is_bounded_like_every_other_label(self):
        got = self._probe({"code": 0, "routername": self.LONG,
                           "model": self.LONG.replace("A", "B")})
        self.assertEqual(len(got["routername"]), miio_discover._MAX_LABEL)
        self.assertEqual(len(got["model"]), miio_discover._MAX_LABEL)

    def test_control_characters_do_not_survive_the_probe(self):
        got = self._probe({
            "code": 0,
            "routername": "lamp\nFORGED 10.0.0.1  ghost",
            "model": "xiaomi\r.router\x1b[2J.rd08",
            "miioDid": "8646\x0070001",
        })
        for field in ("routername", "model", "miioDid"):
            with self.subTest(field=field):
                self.assertNotRegex(got[field], r"[\x00-\x1f\x7f]")
        self.assertEqual(got["routername"], "lampFORGED 10.0.0.1  ghost")

    def test_a_non_scalar_where_an_identifier_belongs_is_not_reported(self):
        # miioDid of {"did": ...} used to be reported as a device's did.
        got = self._probe({"code": 0, "miioDid": {"did": "100000001"},
                           "model": ["xiaomi.router.rd08"],
                           "routername": {"n": 1}})
        self.assertIsNone(got["miioDid"])
        self.assertIsNone(got["model"])
        self.assertIsNone(got["routername"])

    def test_the_flags_are_the_zero_or_one_the_endpoint_writer_emits(self):
        # luci/luci_shim.py init_info() emits 1/0 for both.
        for value, want in ((1, 1), (0, 0), (True, 1), (False, 0), ("1", 1),
                            ("true", 1), ("no", 0), ("", 0), (None, 0),
                            (2, 1), (-1, 1), ([], 0), ({}, 0), (1.5, 1),
                            (0.0, 0)):
            with self.subTest(value=value):
                got = self._probe({"code": 0, "inited": value, "bound": value})
                self.assertEqual(got["inited"], want)
                self.assertEqual(got["bound"], want)

    def test_a_non_finite_flag_does_not_reach_the_encoder(self):
        # json.loads accepts these; lib/jsonout.py cannot encode them as
        # standard JSON and falls back to re-serialising the whole payload, so
        # one unreadable flag from one peer degraded every row of the scan.
        got = self._probe(b'{"code": 0, "inited": Infinity, "bound": NaN}')
        self.assertEqual((got["inited"], got["bound"]), (0, 0))
        for value in got.values():
            with self.subTest(value=value):
                self.assertNotIsInstance(value, float)

    def test_the_whole_reply_is_always_encodable_as_standard_json(self):
        for body in (
            b'{"code": 0, "miioDid": Infinity, "inited": NaN}',
            b'{"code": 0, "miioDid": -Infinity}',
            json.dumps({"code": 0, "routername": "A" * 100_000}).encode(),
            json.dumps({"code": 0, "model": {"a": [1, 2]}}).encode(),
            json.dumps({"code": 0, "routername": "客厅路由器\n\x1b"}).encode(),
        ):
            with self.subTest(body=body[:40]):
                got = self._probe(body)
                text = json.dumps(got, allow_nan=False)
                self.assertEqual(json.loads(text), got)

    def test_the_field_names_the_caller_reads_are_still_all_there(self):
        got = self._probe(b'{"code": 0}')
        self.assertEqual(sorted(got),
                         ["bound", "inited", "miioDid", "model", "routername"])

    def test_the_probe_and_enrich_treat_a_label_the_same_way(self):
        # enrich() has put the same fields through _label() all along; this call
        # was the one output of the module that copied them raw.
        for value in (self.LONG, "lamp\nFORGED", "\x1b[2J", "客厅灯",
                      "xiaomi.router.rd08", 100000001):
            with self.subTest(value=value):
                self.assertEqual(self._probe({"code": 0, "model": value})["model"],
                                 miio_discover._label(value))

    def test_an_ordinary_reply_is_untouched(self):
        got = self._probe(self.OK_BODY)
        self.assertEqual(got, {"inited": 1, "bound": 0, "miioDid": "1990000423",
                               "model": "xiaomi.router.rd08",
                               "routername": "test"})

    def test_the_opener_refuses_redirects(self):
        handlers = miio_discover._LAN_OPENER.handlers
        self.assertTrue(
            any(isinstance(h, miio_discover._NoRedirect) for h in handlers),
            "the LAN opener must refuse 3xx",
        )
        self.assertIsNone(
            miio_discover._NoRedirect().redirect_request(
                None, None, 302, "Found", {}, "http://evil.example/"
            )
        )

    def test_an_inherited_http_proxy_is_not_used(self):
        # Not a wiring assertion but a functional one: build_opener with an
        # empty ProxyHandler registers no proxy handler at all, so the check
        # that matters is where the connection actually goes.
        self.assertFalse(
            any(
                isinstance(h, miio_discover.urllib.request.ProxyHandler)
                for h in miio_discover._LAN_OPENER.handlers
            ),
            "a ProxyHandler in the LAN opener could route a LAN read off-box",
        )
        import http.client

        dialled = []

        def record(self):
            dialled.append((self.host, self.port))
            raise OSError("blocked by the test")

        env = {"http_proxy": "http://proxy.invalid:3128",
               "HTTP_PROXY": "http://proxy.invalid:3128",
               "ALL_PROXY": "http://proxy.invalid:3128"}
        with mock.patch.dict(os.environ, env):
            with mock.patch.object(http.client.HTTPConnection, "connect", record):
                self.assertIsNone(luci_init_info("192.168.1.9"))
        self.assertEqual(dialled, [("192.168.1.9", 80)])

    def test_a_redirect_is_an_error_the_caller_skips(self):
        # _NoRedirect turns the 3xx into an HTTPError (a URLError), so the
        # port is skipped and nothing from the redirect target is parsed.
        import urllib.error

        exc = urllib.error.HTTPError(
            "http://192.168.1.9/", 302, "Found", {}, None
        )
        _calls, fake = self._opener(exc)
        with mock.patch.object(miio_discover._LAN_OPENER, "open", fake):
            self.assertIsNone(luci_init_info("192.168.1.9"))

    def test_oversized_body_is_dropped_not_parsed(self):
        raw = b'{"code": 0, "pad": "' + b"a" * (miio_discover._MAX_BODY_BYTES + 64) + b'"}'
        _calls, fake = self._opener(raw)
        with mock.patch.object(miio_discover._LAN_OPENER, "open", fake):
            self.assertIsNone(luci_init_info("192.168.1.9"))

    def test_body_is_read_with_a_cap(self):
        seen = []

        class _Recorder(_Body):
            def read(self, size=-1):
                seen.append(size)
                return super().read(size)

        def fake_open(req, timeout=None):  # noqa: ARG001
            return _Recorder(self.OK_BODY)

        with mock.patch.object(miio_discover._LAN_OPENER, "open", fake_open):
            luci_init_info("192.168.1.9")
        self.assertEqual(seen, [miio_discover._MAX_BODY_BYTES + 1])

    def test_non_unicast_targets_open_no_socket(self):
        def boom(*_a, **_k):
            raise AssertionError("a malformed target reached the opener")

        bad = [
            "evil.com", "1@evil.com", "127.0.0.1:8086", "127.0.0.1/../x",
            "http://127.0.0.1", "", "   ", "192.168.001.9", "0.0.0.0",
            "0.1.2.3", "224.0.0.1", "239.1.1.1", "255.255.255.255",
            "::1", "[::1]", None, 42, b"192.168.1.9", "192.168.1.9.",
        ]
        with mock.patch.object(miio_discover._LAN_OPENER, "open", boom):
            for value in bad:
                with self.subTest(target=value):
                    self.assertIsNone(luci_init_info(value))

    def test_trailing_whitespace_is_accepted_after_canonicalization(self):
        # inet_aton-style surprises are the reason _probe_target exists:
        # " 192.168.1.9 " is the same host, "192.168.001.9" is not obviously so.
        self.assertEqual(miio_discover._probe_target(" 192.168.1.9 "), "192.168.1.9")
        self.assertEqual(miio_discover._probe_target("192.168.001.9"), "")

    def test_malformed_http_response_is_skipped_not_raised(self):
        from http.client import BadStatusLine

        _calls, fake = self._opener(BadStatusLine("garbage"))
        with mock.patch.object(miio_discover._LAN_OPENER, "open", fake):
            self.assertIsNone(luci_init_info("192.168.1.9"))

    def test_junk_json_and_wrong_code_are_skipped(self):
        for raw in (b"not json", b"[]", b'"text"', b'{"code": 1}', b""):
            with self.subTest(raw=raw):
                _calls, fake = self._opener(raw)
                with mock.patch.object(miio_discover._LAN_OPENER, "open", fake):
                    self.assertIsNone(luci_init_info("192.168.1.9"))


class LuciInitInfoTimeoutTests(_EnvPinned):
    """The timeout reaches settimeout(); it has to be bounded like the UDP one.

    `_seconds()` exists in this module because socket.settimeout() refuses
    NaN with a ValueError and inf with an OverflowError, and neither walked
    out of the *discover* path any more. The HTTP probe never went through it,
    so the same two values — plus a non-numeric one, a TypeError — came
    straight out of a function documented as returning None, and `None`
    itself meant "blocking", which is not a bounded LAN read at all.
    """

    def _timeouts_seen(self, value, body=b'{"code": 0}'):
        seen = []

        def fake_open(req, timeout=None):  # noqa: ARG001
            seen.append(timeout)
            return _Body(body)

        with mock.patch.object(miio_discover._LAN_OPENER, "open", fake_open):
            luci_init_info("192.168.1.9", value)
        return seen

    def test_unusable_timeouts_become_do_not_wait_rather_than_raising(self):
        for value in (None, "abc", object(), float("nan"), [], -1, -0.5):
            with self.subTest(timeout=value):
                self.assertEqual(self._timeouts_seen(value), [0.0])

    def test_an_int_too_large_for_a_double_does_not_overflow(self):
        # float(10 ** 400) is an OverflowError, which is neither a TypeError
        # nor a ValueError, so _seconds() used to raise it back at the caller
        # on this path and on discover()'s.
        self.assertEqual(miio_discover._seconds(10**400), 0.0)
        self.assertEqual(miio_discover._seconds(-(10**400)), 0.0)
        self.assertEqual(self._timeouts_seen(10**400), [0.0])

    def test_an_infinite_timeout_is_clamped_to_the_module_ceiling(self):
        for value in (float("inf"), miio_discover.MAX_TIMEOUT_S * 3):
            with self.subTest(timeout=value):
                self.assertEqual(
                    self._timeouts_seen(value), [miio_discover.MAX_TIMEOUT_S]
                )

    def test_a_usable_timeout_is_passed_through_unchanged(self):
        self.assertEqual(self._timeouts_seen(1.0), [1.0])
        self.assertEqual(self._timeouts_seen("2.5"), [2.5])
        self.assertEqual(self._timeouts_seen(0), [0.0])

    def test_the_default_is_still_what_the_signature_says(self):
        seen = []

        def fake_open(req, timeout=None):  # noqa: ARG001
            seen.append(timeout)
            return _Body(b'{"code": 0}')

        with mock.patch.object(miio_discover._LAN_OPENER, "open", fake_open):
            luci_init_info("192.168.1.9")
        self.assertEqual(seen, [1.0])

    def test_the_timeout_is_the_whole_lookup_not_one_request_per_port(self):
        """A local address is tried on two ports, so `timeout` was doubled.

        _luci_ports() adds the shim's port for an address that is one of this
        box's own, and every reply to the hello discover() sends to 127.0.0.1
        is one of those. lan/miio_scan.py hands this the smaller of
        LUCI_TIMEOUT_S and what is left of its own budget so that the last
        device "cannot overrun the budget by a whole request"; a request per
        port overran it by two.
        """
        clock = [100.0]
        seen = []

        def fake_open(req, timeout=None):  # noqa: ARG001
            seen.append(timeout)
            clock[0] += 0.6
            return _Body(b'{"code": 9}')  # not a usable answer: try next port

        with mock.patch.object(miio_discover, "_local_ips",
                               return_value={"192.168.9.9"}):
            with mock.patch("hubconf.get", return_value="18088"):
                with mock.patch.object(miio_discover._LAN_OPENER, "open",
                                       fake_open):
                    self.assertIsNone(
                        luci_init_info("192.168.9.9", 1.0,
                                       now=lambda: clock[0])
                    )
        # 0.6s of a 1s budget on port 80 leaves 0.4s for the shim port, not a
        # second full second.
        self.assertEqual(len(seen), 2)
        self.assertEqual(seen[0], 1.0)
        self.assertAlmostEqual(seen[1], 0.4)
        self.assertAlmostEqual(clock[0], 101.2)

    def test_a_spent_budget_does_not_start_the_second_port(self):
        clock = [100.0]
        seen = []

        def fake_open(req, timeout=None):  # noqa: ARG001
            seen.append(timeout)
            clock[0] += 1.0
            return _Body(b'{"code": 9}')

        with mock.patch.object(miio_discover, "_local_ips",
                               return_value={"192.168.9.9"}):
            with mock.patch("hubconf.get", return_value="18088"):
                with mock.patch.object(miio_discover._LAN_OPENER, "open",
                                       fake_open):
                    self.assertIsNone(
                        luci_init_info("192.168.9.9", 1.0,
                                       now=lambda: clock[0])
                    )
        self.assertEqual(seen, [1.0])

    def test_the_first_port_answering_costs_nothing_extra(self):
        # The ordinary case: one request, the whole budget, no second port.
        seen = []

        def fake_open(req, timeout=None):  # noqa: ARG001
            seen.append(timeout)
            return _Body(b'{"code": 0, "routername": "test"}')

        with mock.patch.object(miio_discover, "_local_ips",
                               return_value={"192.168.9.9"}):
            with mock.patch("hubconf.get", return_value="18088"):
                with mock.patch.object(miio_discover._LAN_OPENER, "open",
                                       fake_open):
                    got = luci_init_info("192.168.9.9", 1.0)
        self.assertEqual(got["routername"], "test")
        self.assertEqual(seen, [1.0])

    def test_a_blocking_timeout_never_reaches_a_real_socket(self):
        # The failure this is really about: settimeout(None) put the connect on
        # the kernel's retry schedule, minutes per port, on a path
        # lan/miio_scan.py walks once per discovered device.
        import http.client

        seen = []
        real = http.client.HTTPConnection.__init__

        def record(self, *args, **kwargs):
            seen.append(kwargs.get("timeout", args[1] if len(args) > 1 else None))
            real(self, *args, **kwargs)
            raise OSError("blocked by the test")

        with mock.patch.object(http.client.HTTPConnection, "__init__", record):
            self.assertIsNone(luci_init_info("192.168.1.9", None))
        self.assertEqual(seen, [0.0])


class _Trickle:
    """A response that answers in pieces, charging a fake clock for each.

    One piece is one recv's worth. settimeout() arms the socket per recv, so a
    peer that keeps sending — however little, however slowly — never trips it,
    and this stands in for exactly that peer: `read()` blocks until it has all
    it asked for (charging every byte), `read1()` comes back with one piece.
    """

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

    def __exit__(self, *_exc):
        return False


class LuciBodyDeadlineTests(_EnvPinned):
    """`timeout` is the whole request, not one recv of it.

    socket.settimeout() bounds a single recv, and reading a body is many:
    `read(_MAX_BODY_BYTES + 1)` returns when the body ends or when that many
    bytes have arrived, and every recv on the way got the full timeout again.
    So a device that answered a broadcast hello and then trickled one byte per
    timeout held one `--luci` lookup for as long as it cared to keep sending,
    while lan/miio_scan.py budgets that lookup at LUCI_TIMEOUT_S (1s) and only
    re-checks its own budget between devices. The body cap bounded memory;
    nothing bounded the clock.
    """

    OK = json.dumps({"code": 0, "routername": "trickle"}).encode()

    def _open(self, resp):
        def fake_open(req, timeout=None):  # noqa: ARG001
            return resp

        return mock.patch.object(miio_discover._LAN_OPENER, "open", fake_open)

    def test_a_device_that_trickles_its_body_fails_closed(self):
        clock = [1000.0]
        # 0.05s a byte: the whole answer is 2s of wall clock against a 1s
        # budget, which is the overrun this is about.
        resp = _Trickle(self.OK, clock, 0.05)
        with self._open(resp):
            got = luci_init_info("192.168.1.9", 1.0, now=lambda: clock[0])
        self.assertIsNone(got, "a trickled body must not be used")
        self.assertLessEqual(clock[0] - 1000.0, 1.05)
        # Incremental, or the deadline check above would never have run.
        self.assertGreater(resp.reads, 1)

    def test_a_body_that_arrives_in_pieces_is_still_one_document(self):
        # The other half: reading in pieces must reassemble exactly the bytes
        # the peer sent, not a duplicated or truncated prefix of them.
        clock = [1000.0]
        resp = _Trickle(self.OK, clock, 0.0)
        with self._open(resp):
            got = luci_init_info("192.168.1.9", 1.0, now=lambda: clock[0])
        self.assertEqual(got["routername"], "trickle")
        self.assertEqual(resp.reads, len(self.OK) + 1)

    def test_the_body_cap_still_holds_across_pieces(self):
        clock = [1000.0]
        raw = b'{"code": 0, "pad": "' + b"a" * (miio_discover._MAX_BODY_BYTES + 64) + b'"}'
        resp = _Trickle(raw, clock, 0.0, piece=8192)
        with self._open(resp):
            self.assertIsNone(luci_init_info("192.168.1.9", 1.0,
                                             now=lambda: clock[0]))

    def _slow_peer(self, reply: bytes, per_byte: float, fast: int = 0) -> int:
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
        return srv.getsockname()[1]

    def _reply(self, body: bytes) -> tuple[bytes, int]:
        head = (
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
            b"Content-Length: %d\r\nConnection: close\r\n\r\n" % len(body)
        )
        return head + body, len(head)

    def test_a_real_peer_trickling_the_body_is_given_up_on(self):
        # No fake clock and no fake response: a real socket, the real opener
        # and a peer that stays inside the per-recv timeout the whole way. The
        # body is a usable init_info, so this used to come back — seconds of
        # it — out of a request budgeted at half a second.
        reply, head = self._reply(self.OK)
        port = self._slow_peer(reply, 0.1, fast=head)
        started = time.monotonic()
        got = miio_discover._get_json(f"http://127.0.0.1:{port}/init_info", 0.5)
        elapsed = time.monotonic() - started
        self.assertIsNone(got)
        self.assertLess(elapsed, 2.0, "the request outlived its whole budget")

    def test_a_real_peer_trickling_its_headers_is_given_up_on_too(self):
        # The half a body cap cannot reach: the status line and the headers
        # arrive before there is a body to bound, and http.client reads them
        # with the socket's timeout per recv — 64 KiB per line and up to a
        # hundred lines of it. See _DeadlineReader.
        reply, _head = self._reply(self.OK)
        port = self._slow_peer(reply, 0.05)
        started = time.monotonic()
        got = miio_discover._get_json(f"http://127.0.0.1:{port}/init_info", 0.5)
        elapsed = time.monotonic() - started
        self.assertIsNone(got)
        self.assertLess(elapsed, 2.0, "the request outlived its whole budget")

    def test_an_ordinary_reply_still_arrives_through_the_bounded_reader(self):
        # The reader is in the production path, so the ordinary case has to run
        # through it: one prompt reply, parsed, off a real socket.
        reply, head = self._reply(self.OK)
        port = self._slow_peer(reply, 0.0, fast=len(reply))
        got = miio_discover._get_json(f"http://127.0.0.1:{port}/init_info", 2.0)
        self.assertEqual(got, json.loads(self.OK))
        self.assertGreater(head, 0)


class SafeTargetTests(_EnvPinned):
    """Every destination a hello goes to, checked next to the sendto().

    lan/miio_scan.py has always run `--target` through this grammar. The
    default target did not: `production.host` out of hub.yaml went from
    `_default_targets()` into sendto() untouched, and so did any list an
    in-process caller handed to discover().
    """

    def test_accepts_literals_and_plain_names(self):
        for good, want in (
            ("192.168.1.202", "192.168.1.202"),
            (" 127.0.0.1 ", "127.0.0.1"),
            ("255.255.255.255", "255.255.255.255"),
            ("localhost", "localhost"),
            ("gw.local", "gw.local"),
            ("a-b.example.", "a-b.example."),
            ("fd00::1", "fd00::1"),
            ("[fd00::1]", "fd00::1"),
        ):
            with self.subTest(good=good):
                self.assertEqual(miio_discover.safe_target(good), want)

    def test_refuses_a_non_ascii_label(self):
        # The crash half: getaddrinfo IDNA-encodes the name first, and a
        # character it cannot encode raises TypeError ("encoding of hostname
        # failed") — not an OSError and not a UnicodeError, so it walked past
        # the `except OSError: continue` in discover()'s send loop.
        for bad in ("\u3002192.168.1.202", "gw\u00ff", "\u4e2d\u6587.example"):
            with self.subTest(bad=bad):
                self.assertEqual(miio_discover.safe_target(bad), "")

    def test_refuses_the_non_ascii_spellings_idna_folds(self):
        # The quieter half: these do encode, and NFKC folds them, so the hello
        # went somewhere nobody wrote in hub.yaml. "１９２.168.1.202" is
        # 192.168.1.202 to getaddrinfo and "ｅｖｉｌ.example" is evil.example.
        for bad in ("\uff11\uff19\uff12.168.1.202",
                    "\uff45\uff56\uff49\uff4c.example"):
            with self.subTest(bad=bad):
                self.assertEqual(miio_discover.safe_target(bad), "")

    def test_refuses_anything_url_shaped(self):
        for bad in ("http://192.168.1.202/", "1@evil.example",
                    "192.168.1.202:54321", "192.168.1.202/24", "gw name",
                    "gw\nname", "-gw.example", "gw-.example",
                    "under_score.example", "", "   ", "x" * 254,
                    "fd00::1%en0", None, 42, b"192.168.1.202"):
            with self.subTest(bad=bad):
                self.assertEqual(miio_discover.safe_target(bad), "")

    def test_refuses_alternate_inet_aton_spellings(self):
        # ipaddress refuses these, and the name pattern alone let them back
        # through as hostnames — where the resolver reads them as addresses,
        # and not the ones they look like: "192.168.010.202" is 192.168.8.202
        # and "3232235978" is 192.168.1.202. The same one-spelling-per-address
        # rule xh_ipv4, miio_info._ipv4 and mdns_advertise.advertisable keep.
        for bad in ("192.168.010.202", "192.168.001.202", "192.168.462",
                    "3232235978", "0x7f000001", "0xc0.0xa8.0x1.0xca"):
            with self.subTest(bad=bad):
                self.assertEqual(miio_discover.safe_target(bad), "")


class _RecordSock:
    """A discover() socket that records the destinations, and answers nothing."""

    def __init__(self):
        self.sent = []

    def sendto(self, data, addr):
        self.sent.append(addr[0])

    def settimeout(self, value):
        pass

    def gettimeout(self):
        return None

    def recvfrom(self, n):
        raise TimeoutError("timed out")


def _hub(configured=None, *, absent=False):
    """hubconf.get patched the way hubconf.get really answers.

    The caller default comes back only for an *absent* key; a key that is
    present with no value is the empty string. `return_value=` could not say
    which of the two it meant, and that distinction is the whole of
    production_target(): the default belongs to the absent key, and a blank one
    is a gateway hub.yaml stopped naming.
    """

    def fake(dotted, default=""):
        if dotted != "production.host":
            return default
        return default if absent else configured

    return mock.patch("hubconf.get", side_effect=fake)


class ProductionTargetTests(_EnvPinned):
    def _target(self, configured):
        with _hub(configured):
            return miio_discover.production_target()

    def test_a_usable_host_is_the_default_target(self):
        host, why = self._target("192.168.9.9")
        self.assertEqual(host, "192.168.9.9")
        self.assertEqual(why, "")
        with _hub("192.168.9.9"):
            self.assertEqual(
                miio_discover._default_targets(), ["192.168.9.9", "127.0.0.1"]
            )

    def test_an_absent_key_falls_back_to_the_documented_default(self):
        """A hub.yaml that never mentions the key keeps the address it always had."""
        with _hub(absent=True):
            self.assertEqual(
                miio_discover.production_target(),
                (miio_discover._DEFAULT_PROD, ""),
            )
            self.assertEqual(
                miio_discover._default_targets(),
                [miio_discover._DEFAULT_PROD, "127.0.0.1"],
            )

    def test_a_blank_key_is_refused_and_not_the_documented_default(self):
        """`production.host:` with no value names nothing to send a hello to.

        It used to be spelled `get("production.host") or "" ... or _DEFAULT_PROD`
        — no default passed to get() and one applied here — so a key that named
        no gateway read exactly like a file that never mentioned one, and this
        module unicast a hello to the live CAP anyway. Every other reader of
        this key refuses a blank: scripts/peers.py and mesh/meshctl.py exit 2,
        lib/mesh_role.py records bad_host_not_probed, lib/device_list.py is
        exit 2 through the CLI.
        """
        for configured in ("", "   ", None):
            with self.subTest(configured=configured):
                host, why = self._target(configured)
                self.assertEqual(host, "")
                self.assertIn("production.host", why)
                with _hub(configured):
                    self.assertEqual(
                        miio_discover._default_targets(), ["127.0.0.1"]
                    )

    def test_a_refused_host_drops_out_and_names_the_key(self):
        # Not a fallback to 192.168.1.202: probing that because hub.yaml named
        # something else is a hello to a host nobody asked for. The reason
        # names the key the way scripts/status.sh and scripts/lan-ip.sh do.
        for configured in ("\u3002192.168.1.202", "http://192.168.1.202/",
                           "192.168.010.202", "1@evil.example"):
            with self.subTest(configured=configured):
                host, why = self._target(configured)
                self.assertEqual(host, "")
                self.assertIn("production.host", why)
                with _hub(configured):
                    self.assertEqual(
                        miio_discover._default_targets(), ["127.0.0.1"]
                    )

    def test_a_blank_key_sends_no_hello_to_the_default_address(self):
        """The reproduction, named: no unicast to 192.168.1.202.

        `xh devices --scan` reaches discover() with every lan_plane gate still
        false, so this is a packet to the live CAP out of the default config
        plus one blank line in hub.yaml.
        """
        sock = _RecordSock()
        with _hub(""):
            discover(timeout=0.05, broadcasts=[], sock=sock)
        self.assertEqual(set(sock.sent), {"127.0.0.1"})
        self.assertNotIn(miio_discover._DEFAULT_PROD, sock.sent)

    def test_a_refused_host_is_bounded_in_the_message(self):
        _host, why = self._target("a b" * 500)
        self.assertLess(len(why), 200)
        self.assertTrue(why.endswith("...'"), why)

    def test_an_unreadable_hub_yaml_is_the_documented_default(self):
        with mock.patch("hubconf.get", side_effect=OSError("no hub.yaml")):
            self.assertEqual(
                miio_discover.production_target(),
                (miio_discover._DEFAULT_PROD, ""),
            )


class DiscoverTargetFilterTests(_EnvPinned):
    """A destination that is not a host is dropped before getaddrinfo sees it.

    lib/mesh_view.py and lib/device_list.py both call discover() without a
    target list of their own, so the check cannot live in one caller.
    """

    _RecordSock = _RecordSock

    def test_a_non_ascii_default_target_is_no_longer_a_traceback(self):
        # The reproduction: `production.host: "。192.168.1.202"` in hub.yaml
        # against a real socket. sendto() raises TypeError for it, which the
        # send loop does not catch, so this left discover() — documented as
        # returning a list of rows — as a traceback out of `xh lan discover`.
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(("127.0.0.1", 0))
        self.addCleanup(sock.close)
        with mock.patch("hubconf.get", return_value="\u3002192.168.1.202"):
            self.assertEqual(
                discover(timeout=0.05, broadcasts=[], sock=sock), []
            )

    def test_a_refused_target_never_reaches_sendto(self):
        sock = self._RecordSock()
        self.assertEqual(
            discover(
                timeout=0.05,
                broadcasts=["255.255.255.255", "http://evil.example/"],
                targets=["127.0.0.1", "\uff11\uff19\uff12.168.1.202",
                         "192.168.010.202", "1@evil.example", ""],
                sock=sock,
            ),
            [],
        )
        self.assertEqual(set(sock.sent), {"255.255.255.255", "127.0.0.1"})

    def test_a_destination_is_dialled_once_per_pass(self):
        # The dedupe is the same one _default_targets() does, moved next to
        # the socket: a broadcast that is also a target is not two hellos.
        sock = self._RecordSock()
        discover(
            timeout=0.05,
            broadcasts=["127.0.0.1"],
            targets=["127.0.0.1", " 127.0.0.1 "],
            sock=sock,
        )
        self.assertEqual(sock.sent, ["127.0.0.1", "127.0.0.1"])


class LuciPortsTests(_EnvPinned):
    """Which ports the init_info GET is tried on.

    The extra one is this box's own shim port from hub.yaml, so it goes through
    the grammar luci/luci_shim.py _port() applies before it binds the same
    value. A bare int() accepted a leading "+", PEP 515 underscores and
    non-ascii decimal digits, which meant reading a port the shim had refused
    to listen on.
    """

    def _ports(self, configured):
        with mock.patch.object(miio_discover, "_local_ips", return_value={"10.0.0.5"}):
            with mock.patch("hubconf.get", return_value=configured):
                return miio_discover._luci_ports("10.0.0.5")

    def test_a_configured_port_is_added(self):
        self.assertEqual(self._ports("18088"), [80, 18088])
        self.assertEqual(self._ports(" 8443 "), [80, 8443])

    def test_a_remote_address_is_only_tried_on_80(self):
        with mock.patch.object(miio_discover, "_local_ips", return_value=set()):
            self.assertEqual(miio_discover._luci_ports("192.168.1.9"), [80])

    def test_garbage_and_folded_spellings_fall_back_to_the_default(self):
        for raw in ("abc", "", "0", "70000", "+18088", "1_8088",
                    "\uff11\uff18\uff10\uff18\uff18", "9" * 5000):
            with self.subTest(raw=raw):
                self.assertEqual(self._ports(raw), [80, 18088])


class ResolveDeadlineTests(unittest.TestCase):
    def test_blocking_getaddrinfo_times_out_within_budget(self):
        import threading
        import time

        release = threading.Event()

        def _hang(*_args, **_kwargs):
            release.wait(5.0)
            return [(2, 2, 17, "", ("192.0.2.1", 54321))]

        t0 = time.monotonic()
        with mock.patch("socket.getaddrinfo", side_effect=_hang):
            with self.assertRaises(TimeoutError):
                miio_discover.resolve("slow-host.invalid", 54321, timeout=0.15)
        elapsed = time.monotonic() - t0
        release.set()
        self.assertLess(elapsed, 1.0)


if __name__ == "__main__":
    unittest.main()
