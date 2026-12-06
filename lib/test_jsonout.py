"""stdout is the API of `xh devices` and `xh lan scan`; it has to be utf-8.

The locale cases run in a subprocess: the codec for sys.stdout is chosen by
the interpreter at startup from the environment, so no in-process patch
reaches it. They are offline — nothing here opens a socket.
"""
from __future__ import annotations

import io
import json
import os
import shlex
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

import jsonout

REPO = Path(__file__).resolve().parents[1]

# LC_ALL=C with the coercion and UTF-8 mode both off is what a bare
# container, a cron job or BusyBox init actually gives a process.
ASCII_ENV = {
    "LC_ALL": "C",
    "LANG": "C",
    "PYTHONCOERCECLOCALE": "0",
    "PYTHONUTF8": "0",
}


def ascii_locale_env(**extra) -> dict:
    env = dict(os.environ)
    # PYTHONIOENCODING outranks the locale for stdin/stdout/stderr, so a caller
    # that exports it (many shells and IDE terminals export utf-8 here) turned
    # every case below into a utf-8 run: the plain print the fix replaced then
    # succeeded, and the cases that expect the C locale proved nothing.
    env.pop("PYTHONIOENCODING", None)
    env.update(ASCII_ENV)
    env.setdefault("PYTHONPATH", str(REPO / "lib"))
    env.update(extra)
    return env


def _run_with_stdout_closed(code: str) -> subprocess.CompletedProcess:
    """Run `code` with fd 1 closed *before* exec, which makes sys.stdout None.

    `os.close(1)` from inside the interpreter is a different thing entirely:
    sys.stdout is already a TextIOWrapper by then, so its writes fail EBADF —
    an OSError, which every guard here already catches — and the interpreter's
    own final flush turns the run into exit 120. Only a stream whose fd was
    gone at startup is None, and only a shell can arrange that.
    """
    return subprocess.run(
        ["sh", "-c", 'exec "$1" -c "$2" >&-', "sh", sys.executable, code],
        cwd=str(REPO), stderr=subprocess.PIPE, timeout=60,
    )


class _Recorder(io.StringIO):
    """A text stream with no `.buffer`, the way a patched stdout looks."""


class _BrokenText:
    def write(self, *_args):
        raise BrokenPipeError(32, "Broken pipe")

    def flush(self):
        raise BrokenPipeError(32, "Broken pipe")

    def fileno(self):
        raise OSError("no fd here")


class _BrokenBuffer:
    """A real-looking stdout whose byte layer is the one that is closed."""

    class _Buf:
        def write(self, *_args):
            raise BrokenPipeError(32, "Broken pipe")

        def flush(self):
            raise BrokenPipeError(32, "Broken pipe")

    def __init__(self):
        self.buffer = self._Buf()

    def write(self, *_args):
        return 0

    def flush(self):
        return None

    def fileno(self):
        raise OSError("no fd here")


class EmitShapeTests(unittest.TestCase):
    def test_a_payload_round_trips_through_a_plain_text_stream(self):
        out = _Recorder()
        with mock.patch("sys.stdout", out):
            rc = jsonout.emit({"count": 1, "name": "客厅"})
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(out.getvalue()), {"count": 1, "name": "客厅"})

    def test_indent_is_passed_through(self):
        out = _Recorder()
        with mock.patch("sys.stdout", out):
            jsonout.emit({"a": 1}, indent=2)
        self.assertIn("\n  ", out.getvalue())

    def test_the_document_ends_in_exactly_one_newline(self):
        out = _Recorder()
        with mock.patch("sys.stdout", out):
            jsonout.emit({"a": 1})
        self.assertTrue(out.getvalue().endswith("}\n"))
        self.assertFalse(out.getvalue().endswith("\n\n"))

    def test_non_ascii_is_not_escaped(self):
        out = _Recorder()
        with mock.patch("sys.stdout", out):
            jsonout.emit({"name": "客厅"})
        # ensure_ascii=False: the names are meant to be read.
        self.assertIn("客厅", out.getvalue())
        self.assertNotIn("\\u5ba2", out.getvalue())

    def test_a_payload_json_cannot_write_is_a_document_not_a_traceback(self):
        # json.dumps was called outside the guard write() puts around the write
        # itself, so a payload it had no rendering for left emit() as a
        # traceback -- the exact outcome this module exists to prevent, one
        # statement earlier than the one it prevents it in.
        cases = {
            "Infinity": (json.loads('{"onlines": Infinity}'), {"onlines": None}),
            "NaN": (json.loads('{"code": NaN}'), {"code": None}),
            "nested -Infinity": (json.loads('{"devices":[{"onlines":-Infinity}]}'),
                                 {"devices": [{"onlines": None}]}),
            "Path": ({"path": Path("/tmp/x")}, {"path": "/tmp/x"}),
            "set": ({"s": {1}}, {"s": "{1}"}),
            "bytes": ({"b": b"ab"}, {"b": "b'ab'"}),
            "tuple key": ({(1, 2): "x"}, {"(1, 2)": "x"}),
        }
        for label, (payload, want) in cases.items():
            with self.subTest(label=label):
                out = _Recorder()
                with mock.patch("sys.stdout", out):
                    rc = jsonout.emit(payload)
                self.assertEqual(rc, 0)
                self.assertEqual(json.loads(out.getvalue()), want)

    def test_stdout_is_always_standard_json_a_strict_reader_accepts(self):
        # The invariant. json.loads is lenient about the three tokens RFC 8259
        # §6 does not define; parse_constant is how a strict reader refuses
        # them, and a value carrying one reaches here from any body or
        # inventory.json that went through json.loads.
        def refuse(token):
            raise AssertionError(f"stdout is not standard JSON: {token}")

        for payload in (json.loads('{"a": Infinity}'),
                        json.loads('{"a": [NaN, -Infinity]}'),
                        json.loads('{"a": {"b": {"c": NaN}}}'),
                        {"a": float("inf")}, [float("nan")], float("inf"),
                        {"ok": 1, "name": "客厅"}):
            with self.subTest(payload=payload):
                out = _Recorder()
                with mock.patch("sys.stdout", out):
                    rc = jsonout.emit(payload)
                self.assertEqual(rc, 0)
                json.loads(out.getvalue(), parse_constant=refuse)

    def test_the_two_values_the_encoder_refuses_are_null_in_a_key_too(self):
        # _plain() replaced a non-finite float in value position and handed one
        # in *key* position straight back, so the fallback encoder raised the
        # same ValueError the fast path had just raised: emit() returned 1 and
        # wrote nothing at all -- the whole device list lost to one odd key,
        # which is the outcome this function exists to prevent. json.dumps
        # renders a number key as a string and refuses exactly the same two
        # values there as in a value.
        big = 10 ** (sys.get_int_max_str_digits() + 1)
        cases = {
            "NaN key": ({float("nan"): 1}, {"null": 1}),
            "Infinity key": ({float("inf"): "x"}, {"null": "x"}),
            "unrenderable int value": ({"n": big}, {"n": None}),
            "unrenderable int key": ({big: "x"}, {"null": "x"}),
            "nested": ({"devices": [{"onlines": big}]},
                       {"devices": [{"onlines": None}]}),
        }
        for label, (payload, want) in cases.items():
            with self.subTest(label=label):
                out = _Recorder()
                with mock.patch("sys.stdout", out):
                    rc = jsonout.emit(payload)
                self.assertEqual(rc, 0)
                self.assertEqual(json.loads(out.getvalue()), want)

    def test_the_keys_json_already_rendered_are_rendered_the_same_way(self):
        # The fix must not restate what a key means: json.dumps writes an int,
        # float, bool or None key as its own spelling, and these payloads
        # reached the fallback before the two broken cases were fixed.
        # True is not its own key beside 1 (they are equal and hash alike), so
        # the booleans get a payload of their own.
        cases = {
            "numbers": ({1: "a", 2.5: "b", None: "d", (3, 4): "e"},
                        {"1": "a", "2.5": "b", "null": "d", "(3, 4)": "e"}),
            "booleans": ({True: "c", False: "f"}, {"true": "c", "false": "f"}),
        }
        for label, (payload, want) in cases.items():
            with self.subTest(label=label):
                out = _Recorder()
                with mock.patch("sys.stdout", out):
                    rc = jsonout.emit(payload)
                self.assertEqual(rc, 0)
                self.assertEqual(json.loads(out.getvalue()), want)

    def test_an_int_a_device_list_really_holds_is_untouched(self):
        # The renderable check is a bit-length comparison, not a rewrite: dids,
        # timestamps and rssi values go through it unchanged.
        payload = {"did": 200000008, "ts": 1756139400, "rssi": -57,
                   "big_but_legal": 10 ** 300}
        out = _Recorder()
        with mock.patch("sys.stdout", out):
            rc = jsonout.emit(payload)
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(out.getvalue()), payload)

    def test_a_structure_that_refers_to_itself_terminates(self):
        # json.dumps answers this with ValueError; _plain has no seen-set, so
        # the depth bound is what makes it stop.
        circular: dict = {"name": "loop"}
        circular["self"] = circular
        out = _Recorder()
        with mock.patch("sys.stdout", out):
            rc = jsonout.emit(circular)
        self.assertEqual(rc, 0)
        text = out.getvalue()
        self.assertLess(len(text), 1 << 16)
        node = json.loads(text)
        depth = 0
        while isinstance(node, dict) and "self" in node and node["self"] is not None:
            node = node["self"]
            depth += 1
        self.assertLessEqual(depth, jsonout._MAX_DEPTH)

    def test_a_payload_nested_past_the_encoders_limit_is_an_exit_status(self):
        deep: dict = {}
        node = deep
        for _ in range(50000):
            node["n"] = {}
            node = node["n"]
        out = _Recorder()
        with mock.patch("sys.stdout", out):
            rc = jsonout.emit(deep)
        # Either a truncated document or a clean 1 -- never a RecursionError
        # out of a CLI whose stdout is its API.
        self.assertIn(rc, (0, 1))
        if rc == 0:
            json.loads(out.getvalue())

    def test_an_ordinary_payload_is_untouched_by_any_of_this(self):
        # The fast path still runs for everything a device list actually holds,
        # so no value that was already fine changes shape.
        payload = {"count": 2, "offline": True, "devices": [
            {"ip": "192.168.1.9", "name": "客厅", "isap": 1, "online": 0,
             "did": "200000008", "model": None},
            {"ip": "192.168.1.10", "name": "", "isap": 0, "online": 1},
        ]}
        out = _Recorder()
        with mock.patch("sys.stdout", out):
            rc = jsonout.emit(payload, indent=2)
        self.assertEqual(rc, 0)
        self.assertEqual(json.loads(out.getvalue()), payload)

    def test_bytes_go_through_the_buffer_when_there_is_one(self):
        raw = io.BytesIO()

        class WithBuffer(io.StringIO):
            buffer = raw

        out = WithBuffer()
        with mock.patch("sys.stdout", out):
            jsonout.emit({"name": "客厅"})
        # The text layer stays empty; the bytes are utf-8.
        self.assertEqual(out.getvalue(), "")
        self.assertEqual(json.loads(raw.getvalue().decode("utf-8")), {"name": "客厅"})


class ClosedPipeTests(unittest.TestCase):
    """`xh lan scan | head -1` is a normal invocation, not a failure."""

    def test_a_closed_text_stream_is_exit_1_not_a_traceback(self):
        with mock.patch("sys.stdout", _BrokenText()):
            self.assertEqual(jsonout.emit({"ok": True}), 1)

    def test_a_closed_byte_layer_is_exit_1_not_a_traceback(self):
        with mock.patch("sys.stdout", _BrokenBuffer()):
            self.assertEqual(jsonout.emit({"ok": True}), 1)

    def test_head_closing_the_pipe_leaves_no_noise_on_stderr(self):
        script = (
            "import sys; sys.path.insert(0, %r); import jsonout;"
            "raise SystemExit(jsonout.emit({'devices': [{'name': 'x'}] * 5000}))"
            % str(REPO / "lib")
        )
        # shlex.quote both words rather than wrapping the script in double
        # quotes: the script carries repr(REPO / "lib") inside it, so under a
        # checkout path holding a `$`, a backtick or a `"` the shell either
        # expanded it or lost the quoting altogether — and the two assertions
        # below are about what is *absent* from stderr, which is exactly what a
        # child that never started produces.
        head = subprocess.run(
            f"{shlex.quote(sys.executable)} -c {shlex.quote(script)} | head -c 10",
            shell=True,
            capture_output=True,
            text=True,
            timeout=60,
        )
        # The interpreter's final flush must not print "Exception ignored".
        self.assertNotIn("Exception ignored", head.stderr)
        self.assertNotIn("BrokenPipeError", head.stderr)
        self.assertEqual(head.stderr, "", "stderr must be silent, not merely quiet")
        # And the reader really did get its 10 bytes, so the pipe really closed
        # under a writer that had 5000 rows left to emit.
        self.assertEqual(len(head.stdout), 10)


class UnencodableTextTests(unittest.TestCase):
    """utf-8 has no encoding for a lone surrogate. JSON can produce one.

    `json.loads('"\\ud800"')` is a one-character str holding U+D800, so any
    `\\udXXX` escape in a gateway HTTP body or in inventory.json travels
    through a device row and reaches the encoder. `text.encode("utf-8")` then
    raised UnicodeEncodeError — a ValueError, not a BrokenPipeError — out of a
    command whose stdout is its API, after the human-readable rows had already
    been written to stderr.
    """

    LONE = json.loads(r'"\ud800"')

    def test_json_really_does_decode_a_lone_surrogate(self):
        self.assertEqual(len(self.LONE), 1)
        self.assertEqual(ord(self.LONE), 0xD800)
        with self.assertRaises(UnicodeEncodeError):
            self.LONE.encode("utf-8")

    def test_encode_never_raises_and_always_returns_utf8(self):
        for text in (self.LONE, "客厅" + self.LONE, "\udfff", "\udcff",
                     "ok", "", "a\udc80b"):
            with self.subTest(text=text):
                data = jsonout._encode(text)
                self.assertIsInstance(data, bytes)
                # Decodable as utf-8 with surrogateescape, i.e. real bytes.
                data.decode("utf-8", "surrogateescape")

    def test_a_surrogate_in_a_payload_is_a_document_not_a_traceback(self):
        raw = io.BytesIO()

        class WithBuffer(io.StringIO):
            buffer = raw

        out = WithBuffer()
        with mock.patch("sys.stdout", out):
            rc = jsonout.emit({"name": self.LONE, "ip": "192.168.1.9"})
        self.assertEqual(rc, 0)
        body = json.loads(raw.getvalue().decode("utf-8", "surrogateescape"))
        self.assertEqual(body["ip"], "192.168.1.9")

    def test_a_smuggled_byte_comes_back_out_as_that_byte(self):
        # surrogateescape before backslashreplace: "\udcff" is byte 0xff that
        # was decoded from the environment or a filename, so it round-trips.
        raw = io.BytesIO()

        class WithBuffer(io.StringIO):
            buffer = raw

        with mock.patch("sys.stdout", WithBuffer()):
            self.assertEqual(jsonout.emit({"name": "\udcff"}), 0)
        self.assertIn(b"\xff", raw.getvalue())

    def test_a_write_that_cannot_happen_is_an_exit_status(self):
        # Not only BrokenPipeError: ENOSPC and EIO reach the same place, and
        # this is the last thing a CLI does, so a traceback after a partial
        # document is worse than a non-zero exit.
        for failure in (OSError(28, "No space left on device"),
                        OSError(5, "Input/output error"),
                        ValueError("stream is closed")):
            with self.subTest(failure=failure):
                class Broken(io.StringIO):
                    class _Buf:
                        def write(self, *_a, err=failure):
                            raise err

                        def flush(self):
                            return None

                    buffer = _Buf()

                with mock.patch("sys.stdout", Broken()):
                    self.assertEqual(jsonout.emit({"ok": True}), 1)

    def test_xh_devices_survives_a_surrogate_in_inventory_json(self):
        # End to end, the way it happens: an escape in the file, not a str
        # built in the test.
        import tempfile

        with tempfile.TemporaryDirectory() as tmpname:
            tmp = Path(tmpname)
            (tmp / "inventory.json").write_text(
                '{"devices": [{"id": "1990000423", "did": "1990000423",'
                ' "name": "\\ud800", "ip": "192.168.1.9",'
                ' "model": "xiaomi.router.rd08"}]}',
                encoding="utf-8",
            )
            proc = subprocess.run(
                [
                    sys.executable,
                    "-c",
                    "import sys,pathlib,device_list;"
                    "device_list.DEFAULT_INVENTORY=pathlib.Path(sys.argv[1]);"
                    "device_list.STORE_PATH=pathlib.Path(sys.argv[2]);"
                    "raise SystemExit(device_list._cli(['--offline']))",
                    str(tmp / "inventory.json"),
                    str(tmp / "device_list.json"),
                ],
                cwd=str(REPO),
                env=ascii_locale_env(XH_OFFLINE="1"),
                capture_output=True,
                timeout=60,
            )
        self.assertEqual(proc.returncode, 0,
                         proc.stderr.decode("utf-8", "replace"))
        self.assertNotIn(b"Traceback", proc.stderr)
        self.assertNotIn(b"UnicodeEncodeError", proc.stderr)
        body = json.loads(proc.stdout.decode("utf-8", "surrogateescape"))
        self.assertEqual(body["devices"][0]["ip"], "192.168.1.9")


class AsciiLocaleTests(unittest.TestCase):
    """The bug: stdout's codec came from LANG, and the names are Chinese."""

    def _run(self, script: str, env: dict | None = None) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, "-c", script],
            cwd=str(REPO),
            env=env if env is not None else ascii_locale_env(),
            capture_output=True,
            timeout=60,
        )

    def test_emit_writes_utf8_under_an_ascii_locale(self):
        # The script itself is pure ascii; the non-ascii value is built from
        # escapes so the command line survives the C locale too.
        proc = self._run(
            "import jsonout;"
            "raise SystemExit(jsonout.emit({'name': '\\u5ba2\\u5385'}))"
        )
        self.assertEqual(proc.returncode, 0, proc.stderr.decode("utf-8", "replace"))
        self.assertEqual(
            json.loads(proc.stdout.decode("utf-8")), {"name": "客厅"}
        )

    def test_the_plain_print_this_replaced_really_does_fail(self):
        # Guards the fix against being quietly reverted: if stdout stopped
        # being locale-bound, the tests above would pass for the wrong
        # reason and this one would start failing.
        proc = self._run(
            "import json;print(json.dumps({'name': '\\u5ba2\\u5385'}, ensure_ascii=False))"
        )
        self.assertEqual(proc.returncode, 1)
        self.assertIn(b"UnicodeEncodeError", proc.stderr)

    def test_utf8_is_still_utf8_when_the_locale_is_already_utf8(self):
        env = dict(os.environ)
        env.update(LC_ALL="C.UTF-8", LANG="C.UTF-8", PYTHONPATH=str(REPO / "lib"))
        proc = self._run(
            "import jsonout;"
            "raise SystemExit(jsonout.emit({'name': '\\u5ba2\\u5385'}))",
            env=env,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr.decode("utf-8", "replace"))
        self.assertEqual(json.loads(proc.stdout.decode("utf-8")), {"name": "客厅"})


class CliOutputTests(unittest.TestCase):
    """The two commands whose stdout carries device names, end to end."""

    def _sandbox(self, tmp: Path) -> dict:
        (tmp / "inventory.json").write_text(
            json.dumps(
                {
                    "devices": [
                        {
                            "id": "1990000423",
                            "did": "1990000423",
                            "name": "客厅路由",
                            "model": "xiaomi.router.rd08",
                            "ip": "192.168.1.9",
                        }
                    ]
                }
            ),
            encoding="utf-8",
        )
        # XH_OFFLINE pins both commands off the wire; nothing here probes
        # production.host.
        return ascii_locale_env(XH_OFFLINE="1")

    def test_xh_devices_prints_a_chinese_name_under_an_ascii_locale(self):
        import tempfile

        with tempfile.TemporaryDirectory() as tmpname:
            tmp = Path(tmpname)
            env = self._sandbox(tmp)
            proc = subprocess.run(
                [
                    sys.executable,
                    "-c",
                    "import sys,pathlib,device_list;"
                    "device_list.DEFAULT_INVENTORY=pathlib.Path(sys.argv[1]);"
                    "device_list.STORE_PATH=pathlib.Path(sys.argv[2]);"
                    "raise SystemExit(device_list._cli(['--offline']))",
                    str(tmp / "inventory.json"),
                    str(tmp / "device_list.json"),
                ],
                cwd=str(REPO),
                env=env,
                capture_output=True,
                timeout=60,
            )
            self.assertEqual(
                proc.returncode, 0, proc.stderr.decode("utf-8", "replace")
            )
            body = json.loads(proc.stdout.decode("utf-8"))
        self.assertEqual(body["devices"][0]["name"], "客厅路由")
        self.assertTrue(body["offline"])

    def test_xh_lan_scan_prints_a_chinese_name_under_an_ascii_locale(self):
        import tempfile

        with tempfile.TemporaryDirectory() as tmpname:
            tmp = Path(tmpname)
            self._sandbox(tmp)
            env = ascii_locale_env(
                XH_OFFLINE="1", XIAOMIHUB_ROOT=str(tmp), PYTHONPATH=str(REPO / "lib")
            )
            proc = subprocess.run(
                [sys.executable, str(REPO / "lan" / "miio_scan.py")],
                cwd=str(REPO),
                env=env,
                capture_output=True,
                timeout=60,
            )
            self.assertEqual(
                proc.returncode, 0, proc.stderr.decode("utf-8", "replace")
            )
            body = json.loads(proc.stdout.decode("utf-8"))
        # Offline, so the scan itself finds nothing.
        self.assertTrue(body["offline"])
        self.assertEqual(body["count"], 0)

    def test_the_scan_emitter_carries_a_chinese_name_off_the_wire(self):
        # The offline run above finds no devices, so it never reaches the
        # encoder with a name. This drives miio_scan's own _emit with the
        # row an enriched scan would produce.
        env = ascii_locale_env(XH_OFFLINE="1")
        proc = subprocess.run(
            [
                sys.executable,
                "-c",
                "import sys;sys.path.insert(0, sys.argv[1]);import miio_scan;"
                "raise SystemExit(miio_scan._emit("
                "{'ok': True, 'count': 1, 'offline': False,"
                " 'devices': [{'ip': '192.168.1.9',"
                " 'name': '\\u5ba2\\u5385\\u8def\\u7531'}]}))",
                str(REPO / "lan"),
            ],
            cwd=str(REPO),
            env=env,
            capture_output=True,
            timeout=60,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr.decode("utf-8", "replace"))
        body = json.loads(proc.stdout.decode("utf-8"))
        self.assertEqual(body["devices"][0]["name"], "客厅路由")


class _BrokenStderr:
    """A stderr whose every write and flush fails, counting the attempts."""

    def __init__(self, exc=None):
        self.exc = exc or BrokenPipeError(32, "Broken pipe")
        self.writes = 0
        self.flushes = 0

    def write(self, _text):
        self.writes += 1
        raise self.exc

    def flush(self):
        self.flushes += 1
        raise self.exc

    def fileno(self):
        raise OSError("no fd here")


class NoteTests(unittest.TestCase):
    """The other sink. stdout is these CLIs' API; stderr carries notes about it.

    Both were print()s straight to the stream, which reopened the closed-pipe
    hole one redirection away: `2>&1` puts both on the same pipe, and the notes
    are written *before* the document. `xh devices 2>&1 | head -1` lost the JSON
    document to the device rows; `mesh.meshctl detect 2>&1 | head -1` under
    XH_OFFLINE=1 lost the payload to the "not detecting" line.
    """

    def setUp(self):
        # Module-level flag: a test that trips it must not leak into the next.
        self.addCleanup(setattr, jsonout, "_stderr_lost", jsonout._stderr_lost)
        jsonout._stderr_lost = False

    def test_a_note_reaches_a_working_stderr_and_is_flushed(self):
        out = io.StringIO()
        with mock.patch("sys.stderr", out):
            jsonout.note("offline: inventory only")
            jsonout.note("cap_devicelist=401")
        self.assertEqual(
            out.getvalue(), "offline: inventory only\ncap_devicelist=401\n"
        )

    def test_several_parts_join_with_spaces_like_print(self):
        out = io.StringIO()
        with mock.patch("sys.stderr", out):
            jsonout.note("try", 3, "of", 5)
        self.assertEqual(out.getvalue(), "try 3 of 5\n")

    def test_a_closed_stderr_is_absorbed_and_not_retried(self):
        for exc in (BrokenPipeError(32, "Broken pipe"),
                    OSError(5, "Input/output error"),
                    ValueError("stream is closed")):
            with self.subTest(exc=type(exc).__name__):
                jsonout._stderr_lost = False
                broken = _BrokenStderr(exc)
                with mock.patch("sys.stderr", broken):
                    jsonout.note("first")
                    self.assertTrue(jsonout._stderr_lost)
                    jsonout.note("second")
                    jsonout.note("third")
                self.assertEqual(broken.writes, 1, "dropped, not retried")

    def test_a_lost_stderr_does_not_stop_the_document(self):
        """The whole point: the note must not take the payload with it."""
        raw = io.BytesIO()

        class WithBuffer(io.StringIO):
            buffer = raw

        broken = _BrokenStderr()
        with mock.patch("sys.stderr", broken), mock.patch("sys.stdout", WithBuffer()):
            jsonout.note("not detecting: XH_OFFLINE=1")
            self.assertEqual(jsonout.emit({"found": [], "offline": True}), 0)
        self.assertEqual(
            json.loads(raw.getvalue().decode("utf-8")),
            {"found": [], "offline": True},
        )

    def test_note_text_keeps_the_newlines_it_was_given(self):
        """argparse builds its own line breaks; trimming one would lose a blank line."""
        out = io.StringIO()
        with mock.patch("sys.stderr", out):
            jsonout.note_text("usage: meshctl [-h]\n\nsecond block\n")
        self.assertEqual(out.getvalue(), "usage: meshctl [-h]\n\nsecond block\n")

    def test_note_text_writes_nothing_for_an_empty_message(self):
        out = io.StringIO()
        with mock.patch("sys.stderr", out):
            jsonout.note_text("")
        self.assertEqual(out.getvalue(), "")

    def test_a_note_that_is_not_a_string_is_rendered_like_print_does(self):
        out = io.StringIO()
        with mock.patch("sys.stderr", out):
            jsonout.note(SystemExit("error: nope").code)
            jsonout.note({"k": 1})
        self.assertEqual(out.getvalue(), "error: nope\n{'k': 1}\n")


class SettleTests(unittest.TestCase):
    """A deferred write is the one the interpreter answers with exit 120."""

    def setUp(self):
        self.addCleanup(setattr, jsonout, "_stderr_lost", jsonout._stderr_lost)
        jsonout._stderr_lost = False

    def test_both_sinks_are_flushed(self):
        out, err = io.StringIO(), io.StringIO()
        flushed = []
        out.flush = lambda: flushed.append("stdout")
        err.flush = lambda: flushed.append("stderr")
        with mock.patch("sys.stdout", out), mock.patch("sys.stderr", err):
            jsonout.settle()
        self.assertEqual(flushed, ["stdout", "stderr"])

    def test_a_flush_that_cannot_happen_is_absorbed(self):
        for exc in (BrokenPipeError(32, "Broken pipe"),
                    OSError(28, "No space left on device"),
                    ValueError("stream is closed")):
            with self.subTest(exc=type(exc).__name__):
                jsonout._stderr_lost = False
                bad_out = _BrokenStderr(exc)
                bad_err = _BrokenStderr(exc)
                with mock.patch("sys.stdout", bad_out), \
                     mock.patch("sys.stderr", bad_err):
                    jsonout.settle()          # must not raise
                    self.assertTrue(jsonout._stderr_lost)
                self.assertEqual((bad_out.flushes, bad_err.flushes), (1, 1))

    def test_a_broken_stdout_does_not_stop_stderr_being_flushed(self):
        bad_out = _BrokenStderr()
        err = io.StringIO()
        flushed = []
        err.flush = lambda: flushed.append("stderr")
        with mock.patch("sys.stdout", bad_out), mock.patch("sys.stderr", err):
            jsonout.settle()
        self.assertEqual(flushed, ["stderr"])
        self.assertFalse(jsonout._stderr_lost, "stderr was fine")

    def test_settling_a_working_pair_changes_nothing(self):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch("sys.stdout", out), mock.patch("sys.stderr", err):
            jsonout.settle()
        self.assertEqual((out.getvalue(), err.getvalue()), ("", ""))
        self.assertFalse(jsonout._stderr_lost)


class NoneSinkTests(unittest.TestCase):
    """sys.stdout / sys.stderr are None when the fd was closed before exec.

    Not a closed file, and not a stand-in: the attribute itself is None, so
    every write is an AttributeError — which is in none of the exception
    clauses this module's guards carry. See jsonout._usable().
    """

    def setUp(self):
        self.addCleanup(setattr, jsonout, "_stderr_lost", jsonout._stderr_lost)
        jsonout._stderr_lost = False

    def test_write_to_a_none_stdout_is_a_status_and_not_a_traceback(self):
        with mock.patch("sys.stdout", None):
            self.assertEqual(jsonout.write("{}\n"), 1)

    def test_emit_to_a_none_stdout_is_a_status_and_not_a_traceback(self):
        with mock.patch("sys.stdout", None):
            self.assertEqual(jsonout.emit({"devices": []}), 1)

    def test_a_note_on_a_none_stderr_is_dropped_and_latched(self):
        with mock.patch("sys.stderr", None):
            jsonout.note("warning: no --host given")
            self.assertTrue(jsonout._stderr_lost)

    def test_a_note_on_a_none_stderr_never_reaches_stdout(self):
        """print(file=None) falls back to sys.stdout; a note must not do that.

        The document is stdout's, and a diagnostic landing in it is worse than
        a diagnostic nobody reads: a caller parsing the JSON gets prose.
        """
        out = _Recorder()
        with mock.patch("sys.stdout", out), mock.patch("sys.stderr", None):
            jsonout.note("warning: no --host given")
        self.assertEqual(out.getvalue(), "")

    def test_settle_survives_either_sink_being_none(self):
        for out, err in ((None, io.StringIO()),
                         (io.StringIO(), None),
                         (None, None)):
            with self.subTest(out=out is None, err=err is None):
                jsonout._stderr_lost = False
                with mock.patch("sys.stdout", out), mock.patch("sys.stderr", err):
                    jsonout.settle()          # must not raise

    def test_settle_still_flushes_the_sink_that_is_there(self):
        flushed = []
        err = io.StringIO()
        err.flush = lambda: flushed.append("stderr")
        with mock.patch("sys.stdout", None), mock.patch("sys.stderr", err):
            jsonout.settle()
        self.assertEqual(flushed, ["stderr"])

    def test_exit_status_keeps_its_status_when_stderr_is_none(self):
        with mock.patch("sys.stderr", None):
            self.assertEqual(jsonout.exit_status(SystemExit("error: nope")), 1)
            self.assertEqual(jsonout.exit_status(SystemExit(2)), 2)

    def test_a_json_cli_keeps_its_documented_status_with_stdout_closed(self):
        """`>&-` closes fd 1 before exec, which is how stdout becomes None.

        `backends` prints a fixed table out of the registry, so 0 is the only
        answer it has; it exited 1 with two tracebacks, the second one raised
        out of the `finally` that exists to keep the refusal paths quiet.
        """
        proc = _run_with_stdout_closed(
            "import sys; sys.path.insert(0, %r); "
            "import mesh.meshctl as m; raise SystemExit(m.cli(['backends']))"
            % str(REPO / "lib")
        )
        self.assertEqual(proc.returncode, 0,
                         proc.stderr.decode("utf-8", "replace"))
        self.assertNotIn(b"Traceback", proc.stderr)

    def test_a_json_cli_help_keeps_exit_zero_with_stdout_closed(self):
        """argparse prints help through jsonout.write() here; 0 is documented."""
        proc = _run_with_stdout_closed(
            "import sys; sys.path.insert(0, %r); "
            "import device_list; raise SystemExit(device_list.cli(['--help']))"
            % str(REPO / "lib")
        )
        self.assertEqual(proc.returncode, 0,
                         proc.stderr.decode("utf-8", "replace"))
        self.assertNotIn(b"Traceback", proc.stderr)


class ExitStatusTests(unittest.TestCase):
    """What the interpreter would have done, minus the write that cannot fail safely."""

    def setUp(self):
        self.addCleanup(setattr, jsonout, "_stderr_lost", jsonout._stderr_lost)
        jsonout._stderr_lost = False

    def test_an_int_code_passes_through_and_says_nothing(self):
        err = io.StringIO()
        with mock.patch("sys.stderr", err):
            for code in (0, 1, 2, 3, 42):
                with self.subTest(code=code):
                    self.assertEqual(jsonout.exit_status(SystemExit(code)), code)
        self.assertEqual(err.getvalue(), "")

    def test_a_bare_exit_is_zero(self):
        for exc in (SystemExit(), SystemExit(None)):
            with self.subTest(exc=repr(exc)):
                self.assertEqual(jsonout.exit_status(exc), 0)

    def test_a_string_code_is_reported_on_stderr_and_is_exit_one(self):
        err = io.StringIO()
        with mock.patch("sys.stderr", err):
            self.assertEqual(jsonout.exit_status(SystemExit("error: bad magic")), 1)
        self.assertEqual(err.getvalue(), "error: bad magic\n")

    def test_a_string_code_on_a_closed_stderr_is_still_exit_one(self):
        """The status is the point; the message was only ever the explanation."""
        broken = _BrokenStderr()
        with mock.patch("sys.stderr", broken):
            self.assertEqual(jsonout.exit_status(SystemExit("error: nope")), 1)
        self.assertEqual(broken.writes, 1)

    def test_a_true_boolean_code_keeps_pythons_own_reading(self):
        # bool is an int; SystemExit(True) exits 1 for the interpreter too.
        self.assertEqual(jsonout.exit_status(SystemExit(True)), 1)
        self.assertEqual(jsonout.exit_status(SystemExit(False)), 0)


if __name__ == "__main__":
    unittest.main()
