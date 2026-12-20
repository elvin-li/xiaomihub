"""Offline socket-hygiene tests for the xiaomi_cab backend.

All sockets are mocks; nothing connects to 192.168.1.202. These tests lock
two behaviors: join refuses before opening any socket while the hub.yaml
gate is closed, and every socket the backend opens is closed on every path.

The offline switches are cleared for the whole file — see `setUpModule`. That
is not tidiness: `detect()` answers `offline_mode()` before it looks at
anything else, so with `XH_OFFLINE=1` in the caller's environment this suite
stops describing the backend at all.
"""
import hashlib
import os
import socket
import ssl
import threading
import time
import unittest
from unittest.mock import MagicMock, patch

from mesh.backends.xiaomi_cab import (
    DEFAULT_TIMEOUT,
    HDR_LEN,
    COMMON_LEN,
    MAX_TIMEOUT,
    MSG_AUTH_REPLY,
    MSG_AUTH_REQ,
    MSG_CAP_ACK,
    MSG_SYNC_REQ,
    OFFLINE_ENV_VARS,
    CabHandshakeProfile,
    XiaomiCabBackend,
    _SESSION_TIMEOUT_FACTOR,
    _dial,
    _handshake,
    _needs_lookup,
    _recv_frame,
    address_text,
    cap_listen_target,
    encode_frame,
    make_auth_req,
    port_digits,
    safe_host,
    safe_port,
    safe_timeout,
)

_MOD = "mesh.backends.xiaomi_cab"

_FAKE_SEED = "a" * 32
_FAKE_MAC = "02:00:00:00:00:01"
_FAKE_AUTH_REQUEST = b"A" * 163
_FAKE_AUTH_REPLY = b"\x01" + b"\x00" * 31
_FAKE_CAP_ID_TEXT = "0123456789abcd"
_FAKE_CAP_ID = _FAKE_CAP_ID_TEXT.encode("ascii") + b"\x00\x00"
_FAKE_CAP_AUTH = make_auth_req(_FAKE_CAP_ID_TEXT, "02:00:00:00:00:02", _FAKE_SEED, cap=True)
_FAKE_SYNC_REQUEST = b"C" * 512
_FAKE_SYNC_REPLY = b"\x01" + b"D" * 28 + b"\x00" * 3
_FAKE_PROFILE = CabHandshakeProfile(
    hmac_seed=_FAKE_SEED,
    auth_request=_FAKE_AUTH_REQUEST,
    auth_reply=_FAKE_AUTH_REPLY,
    sync_reply=_FAKE_SYNC_REPLY,
    expected_cap_id_sha256=hashlib.sha256(_FAKE_CAP_ID).hexdigest(),
    re_mac=_FAKE_MAC,
)

# Read from the backend rather than transcribed, so a switch added to
# OFFLINE_ENV_VARS is neutralised here without anyone remembering to.
_CLEAN_ENV = {name: "" for name in OFFLINE_ENV_VARS}
_ENV_PIN = None
_PROFILE_PIN = None


def setUpModule():
    """Clear the ambient offline switches and pin fake handshake profile."""
    global _ENV_PIN, _PROFILE_PIN
    _ENV_PIN = patch.dict(os.environ, _CLEAN_ENV, clear=False)
    _ENV_PIN.start()
    _PROFILE_PIN = patch.object(CabHandshakeProfile, "load", return_value=_FAKE_PROFILE)
    _PROFILE_PIN.start()


def tearDownModule():
    if _PROFILE_PIN is not None:
        _PROFILE_PIN.stop()
    if _ENV_PIN is not None:
        _ENV_PIN.stop()


def _join_replies():
    return [
        encode_frame(MSG_AUTH_REPLY, _FAKE_AUTH_REPLY),
        encode_frame(MSG_AUTH_REQ, _FAKE_CAP_AUTH),
        encode_frame(MSG_SYNC_REQ, _FAKE_SYNC_REQUEST),
    ]


def _no_network(*_a, **_k):
    raise AssertionError("tests must stay offline: socket.create_connection was called")


class DetectSocketTests(unittest.TestCase):
    def _fake_ctx(self, wrap_result=None, wrap_error=None):
        ctx = MagicMock()
        if wrap_error is not None:
            ctx.wrap_socket.side_effect = wrap_error
        else:
            ctx.wrap_socket.return_value = wrap_result
        return ctx

    def test_detect_success_closes_both_sockets(self):
        raw = MagicMock()
        ss = MagicMock()
        ss.cipher.return_value = ("TLS_MOCK", "TLSv1.2", 128)
        ss.version.return_value = "TLSv1.2"
        with patch(f"{_MOD}.socket.create_connection", return_value=raw):
            with patch(f"{_MOD}.tls_context", return_value=self._fake_ctx(wrap_result=ss)):
                nodes = XiaomiCabBackend(host="203.0.113.9").detect()
        self.assertEqual(len(nodes), 1)
        self.assertEqual(nodes[0].role, "whc_cap")
        self.assertEqual(nodes[0].detail["join"], "gated")
        ss.close.assert_called()
        raw.close.assert_called()
        ss.sendall.assert_not_called()

    def test_detect_closes_raw_when_tls_wrap_fails(self):
        raw = MagicMock()
        with patch(f"{_MOD}.socket.create_connection", return_value=raw):
            with patch(
                f"{_MOD}.tls_context",
                return_value=self._fake_ctx(wrap_error=ssl.SSLError("handshake failed")),
            ):
                with self.assertRaises(ssl.SSLError):
                    XiaomiCabBackend(host="203.0.113.9").detect()
        raw.close.assert_called()

    def test_detect_closes_sockets_on_non_oserror_too(self):
        raw = MagicMock()
        ss = MagicMock()
        ss.cipher.return_value = None
        ss.version.side_effect = ValueError("no tls version")
        with patch(f"{_MOD}.socket.create_connection", return_value=raw):
            with patch(f"{_MOD}.tls_context", return_value=self._fake_ctx(wrap_result=ss)):
                with self.assertRaises(ValueError):
                    XiaomiCabBackend(host="203.0.113.9").detect()
        ss.close.assert_called()
        raw.close.assert_called()


class JoinSocketTests(unittest.TestCase):
    def test_gate_closed_refuses_before_any_socket(self):
        # Pin the join gate closed: checked-in hub.yaml has cab_meshd_join
        # true (WHC RE), and this case is about the refusal, not the file.
        with patch(f"{_MOD}.lanplane.open_gate", return_value=False):
            with patch(f"{_MOD}.socket.create_connection", side_effect=_no_network) as conn:
                with self.assertRaises(RuntimeError) as ctx:
                    XiaomiCabBackend().join()
        conn.assert_not_called()
        msg = str(ctx.exception)
        self.assertIn("join refused", msg)
        self.assertIn("cab_meshd_join", msg)
        self.assertIn("hub.yaml", msg)

    def test_gate_open_wrap_failure_closes_raw(self):
        raw = MagicMock()
        ctx = MagicMock()
        ctx.wrap_socket.side_effect = OSError("tls setup failed")
        with patch(f"{_MOD}.lanplane.open_gate", return_value=True):
            with patch(f"{_MOD}.socket.create_connection", return_value=raw):
                with patch(f"{_MOD}.tls_context", return_value=ctx):
                    with self.assertRaises(OSError):
                        XiaomiCabBackend(host="203.0.113.9").join()
        raw.close.assert_called()

    def test_gate_open_owned_socket_closed_on_success(self):
        raw = MagicMock()
        ss = MagicMock()
        ss.recv.side_effect = _join_replies()
        ctx = MagicMock()
        ctx.wrap_socket.return_value = ss
        with patch(f"{_MOD}.lanplane.open_gate", return_value=True):
            with patch(f"{_MOD}.socket.create_connection", return_value=raw):
                with patch(f"{_MOD}.tls_context", return_value=ctx):
                    XiaomiCabBackend(host="203.0.113.9").join()
        self.assertEqual(ss.sendall.call_count, 3)
        ss.close.assert_called()
        raw.close.assert_called()

    def test_gate_open_owned_socket_closed_on_protocol_error(self):
        raw = MagicMock()
        ss = MagicMock()
        ss.recv.side_effect = [b""]  # peer closes before the header
        ctx = MagicMock()
        ctx.wrap_socket.return_value = ss
        with patch(f"{_MOD}.lanplane.open_gate", return_value=True):
            with patch(f"{_MOD}.socket.create_connection", return_value=raw):
                with patch(f"{_MOD}.tls_context", return_value=ctx):
                    with self.assertRaises(RuntimeError) as err:
                        XiaomiCabBackend(host="203.0.113.9").join()
        self.assertIn("incomplete", str(err.exception))
        ss.close.assert_called()
        raw.close.assert_called()

    def test_caller_provided_socket_is_not_closed(self):
        sock = MagicMock()
        sock.recv.side_effect = _join_replies()
        with patch(f"{_MOD}.lanplane.open_gate", return_value=True):
            with patch(f"{_MOD}.socket.create_connection", side_effect=_no_network):
                XiaomiCabBackend().join(sock=sock)
        self.assertEqual(sock.sendall.call_count, 3)
        sock.close.assert_not_called()


class JoinSendFailureTests(unittest.TestCase):
    """The RE_INIT send is the other half of "protocol incomplete".

    `join` documents one failure shape — RuntimeError, after closing a socket
    we own — and the read of the reply was wrapped to produce it. The write
    that has to happen first was not, so the transport error came out raw from
    the one point on the connection where a peer that has gone away is most
    likely to be noticed: the first byte we send it.

    `ssl.SSLSocket.sendall` on a socket whose SSL layer is gone raises
    ValueError, not an OSError, so that one went past `except (RuntimeError,
    OSError)` in mesh/meshctl.py cmd_join as well — `xh mesh join` ended in a
    traceback where every other unreachable-CAP case exits 3.
    """

    def _joined(self, error, *, own_socket=True):
        """join() against a transport whose first send raises `error`."""
        if own_socket:
            raw = MagicMock()
            ss = MagicMock()
            ss.sendall.side_effect = error
            ss.recv.side_effect = AssertionError("the send failed; nothing to read")
            ctx = MagicMock()
            ctx.wrap_socket.return_value = ss
            with patch(f"{_MOD}.lanplane.open_gate", return_value=True):
                with patch(f"{_MOD}.CabHandshakeProfile.load", return_value=_FAKE_PROFILE):
                    with patch(f"{_MOD}.socket.create_connection", return_value=raw):
                        with patch(f"{_MOD}.tls_context", return_value=ctx):
                            with self.assertRaises(Exception) as err:
                                XiaomiCabBackend(host="203.0.113.9").join()
            return err.exception, ss, raw
        sock = MagicMock()
        sock.sendall.side_effect = error
        sock.recv.side_effect = AssertionError("the send failed; nothing to read")
        with patch(f"{_MOD}.lanplane.open_gate", return_value=True):
            with patch(f"{_MOD}.CabHandshakeProfile.load", return_value=_FAKE_PROFILE):
                with patch(f"{_MOD}.socket.create_connection", side_effect=_no_network):
                    with self.assertRaises(Exception) as err:
                        XiaomiCabBackend().join(sock=sock)
        return err.exception, sock, None

    def test_a_value_error_from_sendall_is_the_documented_runtime_error(self):
        # The spelling that is not an OSError, so it is the one that used to
        # reach a traceback rather than an exit code.
        exc, _ss, _raw = self._joined(
            ValueError("Write on closed or unwrapped SSL socket.")
        )
        self.assertIsInstance(exc, RuntimeError)
        self.assertIn("protocol incomplete", str(exc))
        self.assertIn("ValueError", str(exc))

    def test_a_reset_on_the_first_send_reads_as_protocol_incomplete(self):
        exc, _ss, _raw = self._joined(ConnectionResetError(104, "Connection reset"))
        self.assertIsInstance(exc, RuntimeError)
        self.assertIn("protocol incomplete", str(exc))
        self.assertIn("ConnectionResetError", str(exc))

    def test_an_ssl_eof_on_the_first_send_reads_the_same_way(self):
        exc, _ss, _raw = self._joined(ssl.SSLEOFError("EOF in violation of protocol"))
        self.assertIsInstance(exc, RuntimeError)
        self.assertIn("protocol incomplete", str(exc))

    def test_a_broken_pipe_on_an_injected_transport_converts_too(self):
        # An injected transport is the caller's, but the error contract is
        # this method's and does not change with who opened the socket.
        exc, sock, _ = self._joined(BrokenPipeError(32, "Broken pipe"), own_socket=False)
        self.assertIsInstance(exc, RuntimeError)
        self.assertIn("protocol incomplete", str(exc))
        sock.close.assert_not_called()

    def test_the_socket_we_opened_is_still_closed_when_the_send_fails(self):
        # The wrapping must not have moved the failure out from under the
        # finally that releases what we opened.
        _exc, ss, raw = self._joined(ValueError("Write on closed SSL socket."))
        ss.close.assert_called()
        raw.close.assert_called()

    def test_meshctl_reports_a_failed_send_as_exit_3(self):
        # The whole point of the conversion: cmd_join catches (RuntimeError,
        # OSError), and a ValueError from sendall is neither.
        from mesh import meshctl

        sock = MagicMock()
        sock.sendall.side_effect = ValueError("Write on closed SSL socket.")

        class _Injected:
            def join(self):
                return XiaomiCabBackend().join(sock=sock)

        with patch(f"{_MOD}.lanplane.open_gate", return_value=True):
            with patch(f"{_MOD}.CabHandshakeProfile.load", return_value=_FAKE_PROFILE):
                with patch.object(meshctl.lanplane, "open_gate", return_value=True):
                    with patch.object(meshctl, "_backend", lambda *_a: _Injected()):
                        rc = meshctl.main(["join", "--backend", "xiaomi_cab"])
        self.assertEqual(rc, 3)

    def test_a_recv_frame_runtime_error_is_not_wrapped_twice(self):
        # _recv_frame raises RuntimeError itself for a peer that closes early.
        # RuntimeError is not in the converted tuple, so the message stays the
        # one it wrote rather than gaining a second "protocol incomplete".
        sock = MagicMock()
        sock.recv.side_effect = [b""]
        with patch(f"{_MOD}.lanplane.open_gate", return_value=True):
            with patch(f"{_MOD}.socket.create_connection", side_effect=_no_network):
                with self.assertRaises(RuntimeError) as err:
                    XiaomiCabBackend().join(sock=sock)
        self.assertEqual(str(err.exception).count("protocol incomplete"), 1)
        self.assertIn("closed before header", str(err.exception))


class HostGrammarTests(unittest.TestCase):
    """`self.host` is checked here, where it becomes a lookup and an SNI name.

    mesh/meshctl.py refused a URL-shaped --host (and a URL-shaped
    production.host) as a usage error, but lib/mesh_role.py reads the same
    key for the same probe and constructs this backend directly, so
    `xh role sync` dialled values `xh detect` had already refused. A grammar
    one of two callers knows about is not a guard on the value.
    """

    BAD = (
        "192.168.1.202@evil.example",  # userinfo: names evil.example
        "192.168.1.202:19553",         # a port glued onto the host
        "http://192.168.1.202/",
        "192.168.1.202/../x",
        "-Fevil",                      # an option to whatever takes a host
        "192.168.1.202 evil.example",
        "",
        "   ",
        "fd00::1%en0",                 # scope id; cab_meshd is on br-lan
    )

    def test_detect_refuses_a_bad_host_before_any_lookup(self):
        for bad in self.BAD:
            with self.subTest(host=bad):
                with patch(f"{_MOD}.socket.create_connection", side_effect=_no_network) as conn:
                    with self.assertRaises(RuntimeError) as err:
                        XiaomiCabBackend(host=bad).detect()
                conn.assert_not_called()
                self.assertIn("xiaomi_cab", str(err.exception))

    def test_join_refuses_a_bad_host_before_any_lookup(self):
        for bad in self.BAD:
            with self.subTest(host=bad):
                with patch(f"{_MOD}.lanplane.open_gate", return_value=True):
                    with patch(f"{_MOD}.socket.create_connection",
                               side_effect=_no_network) as conn:
                        with self.assertRaises(RuntimeError):
                            XiaomiCabBackend(host=bad).join()
                conn.assert_not_called()

    def test_the_refused_value_is_bounded_in_the_message(self):
        # hub.yaml is hand-edited and this value can be any length; a refusal
        # is not a place to paste it back at the operator.
        with patch(f"{_MOD}.socket.create_connection", side_effect=_no_network):
            with self.assertRaises(RuntimeError) as err:
                XiaomiCabBackend(host="e" * 5000).detect()
        self.assertLess(len(str(err.exception)), 200)

    def test_a_bracketed_ipv6_literal_is_dialled_bare(self):
        # create_connection wants fd00::1, not the [fd00::1] a URL spells,
        # and the SNI name has to be the same string.
        raw = MagicMock()
        ss = MagicMock()
        ss.cipher.return_value = ("TLS_MOCK", "TLSv1.2", 128)
        ss.version.return_value = "TLSv1.2"
        ctx = MagicMock()
        ctx.wrap_socket.return_value = ss
        with patch(f"{_MOD}.socket.create_connection", return_value=raw) as conn:
            with patch(f"{_MOD}.tls_context", return_value=ctx):
                nodes = XiaomiCabBackend(host="[fd00::1]", port=19553).detect()
        conn.assert_called_once()
        self.assertEqual(conn.call_args[0][0], ("fd00::1", 19553))
        self.assertEqual(ctx.wrap_socket.call_args.kwargs["server_hostname"], "fd00::1")
        # Reported bracketed, because `fd00::1:19553` names no address: the
        # colon before the port cannot be told from the ones in the host.
        self.assertEqual(nodes[0].address, "[fd00::1]:19553")
        self.assertEqual(safe_host(nodes[0].address.rsplit(":", 1)[0]), "fd00::1")

    def test_an_injected_transport_is_not_judged_by_self_host(self):
        # A caller-supplied socket is already connected to somebody, and
        # self.host is not what it is connected to.
        sock = MagicMock()
        sock.recv.side_effect = _join_replies()
        with patch(f"{_MOD}.lanplane.open_gate", return_value=True):
            with patch(f"{_MOD}.socket.create_connection", side_effect=_no_network):
                XiaomiCabBackend(host="192.168.1.202@evil.example").join(sock=sock)
        self.assertEqual(sock.sendall.call_count, 3)

    def test_a_reported_address_splits_back_into_the_pair_it_names(self):
        # The one property a report of "host:port" has to have: rsplit(":", 1)
        # gives back the host and the port for every spelling of both.
        for host, port in (
            ("203.0.113.9", 19553),
            ("cap.lan", 443),
            ("fd00::1", 19553),
            ("::1", 1),
            ("fd00:0:0:0:0:0:0:1", 65535),
        ):
            with self.subTest(host=host, port=port):
                text = address_text(host, port)
                shown_host_part, shown_port = text.rsplit(":", 1)
                self.assertEqual(safe_host(shown_host_part), safe_host(host))
                self.assertEqual(safe_port(shown_port), port)

    def test_the_role_state_file_spells_an_address_the_same_way(self):
        # lib/mesh_role.py records this string as cap_address and the LuCI
        # panel shows it, so the two must not disagree about brackets.
        import mesh_role

        for host, port in (("203.0.113.9", 19553), ("fd00::1", 19553)):
            with self.subTest(host=host):
                self.assertEqual(
                    mesh_role._address_text(host, port), address_text(host, port)
                )

    def test_meshctl_and_the_backend_share_one_grammar(self):
        # Not two copies that can drift: meshctl's usage error and the
        # refusal at the socket have to be answering the same question.
        from mesh import meshctl

        self.assertIs(meshctl.safe_host, safe_host)


class PortGrammarTests(unittest.TestCase):
    """`self.port` is checked here, where it becomes a getaddrinfo service.

    The tuple handed to socket.create_connection is resolved, not dialled
    literally, and its second element is a *service*: a string is looked up in
    /etc/services and an int is truncated to sixteen bits. So an unchecked
    `port` was not "an int that might be wrong" — `port="http"` opened a
    socket to 80 and `port=70000` opened one to 4464, on a host that defaults
    to the production gateway, with neither number appearing anywhere a reader
    could see it.

    mesh/meshctl.py and lib/mesh_role.py both refuse those spellings for the
    hub.yaml key already; neither could speak for a caller constructing this
    dataclass, which is the same argument HostGrammarTests above records for
    the host half of the address.
    """

    BAD = (
        "http",            # a service name: getaddrinfo answers 80
        70000,             # truncated to sixteen bits: 4464
        65536,             # the first one that wraps, to 0
        0,                 # not a port to dial
        -1,
        "",
        "   ",
        None,
        "19553 evil",
        "+19553",          # the spellings int() folds
        "1_9553",
        "\uff11\uff19\uff15\uff15\uff13",
        19553.0,           # "19553.0" is not a run of digits
        True,
        "0x4c61",
        "9" * 5000,        # longer than int() will even convert
    )

    GOOD = ((19553, 19553), ("19553", 19553), ("  19553  ", 19553),
            (1, 1), (65535, 65535), (80, 80))

    def test_the_grammar_answers_for_each_spelling(self):
        for bad in self.BAD:
            with self.subTest(port=bad):
                self.assertEqual(safe_port(bad), 0)
        for raw, wanted in self.GOOD:
            with self.subTest(port=raw):
                self.assertEqual(safe_port(raw), wanted)

    def test_detect_refuses_a_bad_port_before_any_lookup(self):
        for bad in self.BAD:
            with self.subTest(port=bad):
                with patch(f"{_MOD}.socket.create_connection", side_effect=_no_network) as conn:
                    with self.assertRaises(RuntimeError) as err:
                        XiaomiCabBackend(host="203.0.113.9", port=bad).detect()
                conn.assert_not_called()
                msg = str(err.exception)
                self.assertIn("xiaomi_cab", msg)
                self.assertIn("TCP port", msg)

    def test_join_refuses_a_bad_port_before_any_lookup(self):
        for bad in self.BAD:
            with self.subTest(port=bad):
                with patch(f"{_MOD}.lanplane.open_gate", return_value=True):
                    with patch(f"{_MOD}.socket.create_connection",
                               side_effect=_no_network) as conn:
                        with self.assertRaises(RuntimeError):
                            XiaomiCabBackend(host="203.0.113.9", port=bad).join()
                conn.assert_not_called()

    def test_a_service_name_never_becomes_a_lookup(self):
        # The one that is not a failed connect: "http" resolves, so this used
        # to be a successful TLS probe of port 80 reported as a CAP.
        with patch(f"{_MOD}.socket.create_connection", side_effect=_no_network) as conn:
            with self.assertRaises(RuntimeError) as err:
                XiaomiCabBackend(host="203.0.113.9", port="http").detect()
        conn.assert_not_called()
        self.assertIn("'http'", str(err.exception))

    def test_an_out_of_range_port_is_refused_not_wrapped(self):
        # 70000 & 0xFFFF is 4464. A refusal names 70000; a wrap dials 4464.
        with patch(f"{_MOD}.socket.create_connection", side_effect=_no_network) as conn:
            with self.assertRaises(RuntimeError) as err:
                XiaomiCabBackend(host="203.0.113.9", port=70000).detect()
        conn.assert_not_called()
        msg = str(err.exception)
        self.assertIn("70000", msg)
        self.assertNotIn("4464", msg)

    def test_a_usable_port_is_dialled_as_the_number_it_names(self):
        raw = MagicMock()
        ss = MagicMock()
        ss.cipher.return_value = ("TLS_MOCK", "TLSv1.2", 128)
        ss.version.return_value = "TLSv1.2"
        ctx = MagicMock()
        ctx.wrap_socket.return_value = ss
        with patch(f"{_MOD}.socket.create_connection", return_value=raw) as conn:
            with patch(f"{_MOD}.tls_context", return_value=ctx):
                nodes = XiaomiCabBackend(host="203.0.113.9", port="  19553  ").detect()
        self.assertEqual(conn.call_args[0][0], ("203.0.113.9", 19553))
        self.assertIsInstance(conn.call_args[0][0][1], int)
        # And the reported address is the port that was dialled, not the
        # padded string it was written as.
        self.assertEqual(nodes[0].address, "203.0.113.9:19553")

    def test_the_refused_value_is_bounded_in_the_message(self):
        with patch(f"{_MOD}.socket.create_connection", side_effect=_no_network):
            with self.assertRaises(RuntimeError) as err:
                XiaomiCabBackend(host="203.0.113.9", port="9" * 5000).detect()
        self.assertLess(len(str(err.exception)), 200)

    def test_an_injected_transport_is_not_judged_by_self_port(self):
        # Same as the host: a caller-supplied socket is already connected to
        # somebody, and self.port is not the port it is connected to.
        sock = MagicMock()
        sock.recv.side_effect = _join_replies()
        with patch(f"{_MOD}.lanplane.open_gate", return_value=True):
            with patch(f"{_MOD}.socket.create_connection", side_effect=_no_network):
                XiaomiCabBackend(port="http").join(sock=sock)
        self.assertEqual(sock.sendall.call_count, 3)

    def test_meshctl_and_the_backend_share_one_port_grammar(self):
        from mesh import meshctl

        self.assertIs(meshctl.safe_port, safe_port)
        self.assertIs(meshctl._numeric_port, port_digits)

    def test_every_reader_of_the_port_key_gives_the_same_answer(self):
        """The socket, the CLI and the role probe read one key three ways.

        mesh/meshctl.py config_port() now asks safe_port; lib/mesh_role.py
        _cab_port() still carries its own copy of the grammar, because it has
        to answer in a tree that has no mesh/ to import from. A copy that
        agrees today can drift tomorrow, so the agreement is asserted rather
        than assumed.
        """
        from mesh import meshctl
        import mesh_role

        values = ("19553", "1", "65535", "  20000  ", "0", "65536", "70000",
                  "http", "+19553", "1_9553", "\uff19\uff15\uff15\uff13",
                  "9" * 5000, "19553 evil", "-1", "19553.0")
        for raw in values:
            with self.subTest(raw=raw):
                wanted = safe_port(raw)
                with patch("mesh.meshctl._hub_get", return_value=raw):
                    cli_port, cli_why = meshctl.config_port()
                with patch.object(mesh_role, "get", return_value=raw):
                    role_port, role_why = mesh_role._cab_port()
                self.assertEqual(cli_port, wanted)
                self.assertEqual(role_port, wanted)
                self.assertEqual(bool(cli_why), not wanted)
                self.assertEqual(bool(role_why), not wanted)


class SessionTimeoutTests(unittest.TestCase):
    """`timeout` is a dataclass field, so the deadline is built from anything.

    RecvDeadlineTests below covers what the deadline does once it exists.
    These cover the number it is made of: `time.monotonic() + nan` is `nan`,
    every comparison against it is false, and the read loop went back to being
    unbounded — the exact behaviour the deadline was added to stop, reached
    without anything being raised to say so. lib/mesh_view.py _clamp_timeout()
    is the same clamp on the discover timeout for the same reason.
    """

    UNUSABLE = (float("nan"), float("inf"), float("-inf"), -1.0, 0, 0.0,
                "junk", "", None, [], 10 ** 400, object())

    def test_an_unusable_timeout_becomes_the_default(self):
        for bad in self.UNUSABLE:
            with self.subTest(timeout=bad):
                self.assertEqual(safe_timeout(bad), DEFAULT_TIMEOUT)

    def test_a_usable_timeout_is_kept_and_a_huge_one_is_capped(self):
        for good in (0.05, 1.5, 4.0, 30.0, MAX_TIMEOUT):
            with self.subTest(timeout=good):
                self.assertEqual(safe_timeout(good), good)
        self.assertEqual(safe_timeout("1.5"), 1.5)
        self.assertEqual(safe_timeout(MAX_TIMEOUT + 1), MAX_TIMEOUT)
        self.assertEqual(safe_timeout(1e9), MAX_TIMEOUT)

    def test_the_clamped_value_is_one_settimeout_accepts(self):
        # settimeout raises ValueError for NaN and for a negative number and
        # OverflowError for infinity — none of them an OSError, so each was a
        # traceback out of detect and past cmd_join's except clause.
        sock = socket.socket()
        self.addCleanup(sock.close)
        for raw in self.UNUSABLE + (0.05, 1e9, MAX_TIMEOUT):
            with self.subTest(timeout=raw):
                sock.settimeout(safe_timeout(raw))
                self.assertGreater(sock.gettimeout(), 0.0)

    def _deadline_for(self, timeout):
        """The deadline join builds over a socket it was handed."""
        seen = {}

        replies = iter(
            [
                (MSG_AUTH_REPLY, _FAKE_AUTH_REPLY),
                (MSG_AUTH_REQ, _FAKE_CAP_AUTH),
                (MSG_SYNC_REQ, _FAKE_SYNC_REQUEST),
            ]
        )

        def fake_recv_frame(_reader, deadline=None, **_kw):
            seen["deadline"] = deadline
            return next(replies)

        sock = MagicMock()
        with patch(f"{_MOD}._recv_frame", side_effect=fake_recv_frame):
            with patch(f"{_MOD}.lanplane.open_gate", return_value=True):
                with patch(f"{_MOD}.socket.create_connection", side_effect=_no_network):
                    XiaomiCabBackend(timeout=timeout).join(sock=sock)
        return seen["deadline"]

    def test_an_unusable_timeout_still_produces_a_real_deadline(self):
        ceiling = DEFAULT_TIMEOUT * _SESSION_TIMEOUT_FACTOR
        for bad in self.UNUSABLE:
            with self.subTest(timeout=bad):
                started = time.monotonic()
                deadline = self._deadline_for(bad)
                self.assertIsNotNone(deadline)
                self.assertEqual(deadline, deadline, "a NaN deadline is not one")
                self.assertGreater(deadline, started)
                self.assertLessEqual(deadline, started + ceiling + 1.0)

    def test_a_usable_timeout_is_the_one_the_deadline_uses(self):
        started = time.monotonic()
        deadline = self._deadline_for(0.05)
        self.assertLessEqual(deadline, started + 0.05 * _SESSION_TIMEOUT_FACTOR + 1.0)

    def test_detect_hands_the_socket_a_timeout_it_can_use(self):
        for bad in self.UNUSABLE:
            with self.subTest(timeout=bad):
                raw = MagicMock()
                ss = MagicMock()
                ss.cipher.return_value = ("TLS_MOCK", "TLSv1.2", 128)
                ss.version.return_value = "TLSv1.2"
                ctx = MagicMock()
                ctx.wrap_socket.return_value = ss
                with patch(f"{_MOD}.socket.create_connection", return_value=raw) as conn:
                    with patch(f"{_MOD}.tls_context", return_value=ctx):
                        XiaomiCabBackend(host="203.0.113.9", timeout=bad).detect()
                self.assertEqual(conn.call_args[0][1], DEFAULT_TIMEOUT)
                raw.settimeout.assert_called_once_with(DEFAULT_TIMEOUT)


class DialBudgetTests(unittest.TestCase):
    """The name lookup is charged to `timeout` instead of running outside it.

    `socket.create_connection((host, port), timeout)` resolved the name itself,
    and getaddrinfo takes no timeout: glibc's default is 5s per nameserver,
    tried twice, per resolv.conf entry. `safe_host` accepts a name, hub.yaml's
    production.host may be one and `--host` may be one, so a resolver that
    drops queries held `xh detect` — and `xh role sync`, which runs detect on a
    timer — for half a minute before the 4s budget started. It then gave every
    address the name returned the whole `timeout` apiece.

    No resolver is touched by any test here: getaddrinfo is patched, and the
    clock is injected where the arithmetic is what is being asserted.
    """

    RESOLVED = [
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("198.51.100.7", 19553)),
    ]

    def _no_lookup(self, *_a, **_k):
        raise AssertionError("an IP literal must not become a name lookup")

    def test_an_ip_literal_is_not_a_question(self):
        # The call this module has always made, argument for argument: the
        # default target (192.168.1.202) must not start costing a lookup.
        raw = MagicMock()
        with patch(f"{_MOD}.socket.getaddrinfo", side_effect=self._no_lookup):
            with patch(f"{_MOD}.socket.create_connection", return_value=raw) as conn:
                self.assertIs(_dial("203.0.113.9", 19553, 4.0, "203.0.113.9:19553"), raw)
        self.assertEqual(conn.call_args[0], (("203.0.113.9", 19553), 4.0))

    def test_the_literal_check_is_asked_of_the_value_that_is_dialled(self):
        for literal in ("203.0.113.9", "127.0.0.1", "fd00::1", "::1"):
            with self.subTest(host=literal):
                self.assertFalse(_needs_lookup(literal))
        # A name, and the inet_aton spellings safe_host returns as written:
        # getaddrinfo answers those without leaving the box, so charging them
        # costs nothing and assuming it would is how the budget goes missing.
        for name in ("cap.lan", "gw", "192.168.001.202", "3232235978"):
            with self.subTest(host=name):
                self.assertTrue(_needs_lookup(name))

    def test_a_name_is_dialled_as_the_address_it_resolved_to(self):
        # One resolved address, not the name: handing create_connection a name
        # is what let it look the same thing up a second time and try every
        # answer with the full budget.
        raw = MagicMock()
        with patch(f"{_MOD}.socket.getaddrinfo", return_value=self.RESOLVED) as gai:
            with patch(f"{_MOD}.socket.create_connection", return_value=raw) as conn:
                _dial("cap.lan", 19553, 4.0, "cap.lan:19553")
        self.assertEqual(gai.call_args[0][:2], ("cap.lan", 19553))
        self.assertEqual(conn.call_args[0][0], ("198.51.100.7", 19553))

    def test_only_the_first_address_is_dialled(self):
        # Four A records used to be four times the budget the caller asked
        # for. cab_meshd is one hop away on br-lan, so a second address is not
        # a fallback path — the same choice miio_discover.resolve() makes.
        many = self.RESOLVED + [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", (f"198.51.100.{n}", 19553))
            for n in (8, 9, 10)
        ]
        with patch(f"{_MOD}.socket.getaddrinfo", return_value=many):
            with patch(f"{_MOD}.socket.create_connection",
                       return_value=MagicMock()) as conn:
                _dial("cap.lan", 19553, 4.0, "cap.lan:19553")
        conn.assert_called_once()
        self.assertEqual(conn.call_args[0][0], ("198.51.100.7", 19553))

    def test_the_lookup_is_charged_to_the_budget(self):
        clock = [1000.0]

        def slow_lookup(*_a, **_k):
            clock[0] += 1.25
            return self.RESOLVED

        with patch(f"{_MOD}.socket.getaddrinfo", side_effect=slow_lookup):
            with patch(f"{_MOD}.socket.create_connection",
                       return_value=MagicMock()) as conn:
                _dial("cap.lan", 19553, 4.0, "cap.lan:19553",
                      now=lambda: clock[0])
        self.assertAlmostEqual(conn.call_args[0][1], 2.75, places=6)

    def test_a_lookup_that_spends_the_budget_never_dials(self):
        clock = [1000.0]

        def endless_lookup(*_a, **_k):
            clock[0] += 30.0  # glibc's default, near enough
            return self.RESOLVED

        with patch(f"{_MOD}.socket.getaddrinfo", side_effect=endless_lookup):
            with patch(f"{_MOD}.socket.create_connection",
                       side_effect=_no_network) as conn:
                with self.assertRaises(TimeoutError) as err:
                    _dial("cap.lan", 19553, 4.0, "cap.lan:19553",
                          now=lambda: clock[0])
        conn.assert_not_called()
        msg = str(err.exception)
        self.assertIn("xiaomi_cab", msg)
        self.assertIn("cap.lan:19553", msg)
        self.assertIn("4s", msg)
        # An OSError, which is what mesh/meshctl.py cmd_join and
        # lib/mesh_role.py _detect_cap already handle for a refused connect.
        self.assertIsInstance(err.exception, OSError)

    def test_detect_dials_a_named_host_through_the_budget(self):
        raw = MagicMock()
        ss = MagicMock()
        ss.cipher.return_value = ("TLS_MOCK", "TLSv1.2", 128)
        ss.version.return_value = "TLSv1.2"
        ctx = MagicMock()
        ctx.wrap_socket.return_value = ss
        with patch(f"{_MOD}.socket.getaddrinfo", return_value=self.RESOLVED) as gai:
            with patch(f"{_MOD}.socket.create_connection", return_value=raw) as conn:
                with patch(f"{_MOD}.tls_context", return_value=ctx):
                    nodes = XiaomiCabBackend(host="cap.lan").detect()
        gai.assert_called_once()
        self.assertEqual(conn.call_args[0][0], ("198.51.100.7", 19553))
        # The report and the SNI name stay the host that was configured; only
        # the socket gets the resolved address.
        self.assertEqual(nodes[0].address, "cap.lan:19553")
        self.assertEqual(ctx.wrap_socket.call_args.kwargs["server_hostname"], "cap.lan")

    def test_join_dials_a_named_host_through_the_same_budget(self):
        raw = MagicMock()
        ss = MagicMock()
        ss.recv.side_effect = _join_replies()
        ctx = MagicMock()
        ctx.wrap_socket.return_value = ss
        with patch(f"{_MOD}.lanplane.open_gate", return_value=True):
            with patch(f"{_MOD}.CabHandshakeProfile.load", return_value=_FAKE_PROFILE):
                with patch(f"{_MOD}.socket.getaddrinfo", return_value=self.RESOLVED) as gai:
                    with patch(f"{_MOD}.socket.create_connection", return_value=raw) as conn:
                        with patch(f"{_MOD}.tls_context", return_value=ctx):
                            XiaomiCabBackend(host="cap.lan").join()
        gai.assert_called_once()
        self.assertEqual(conn.call_args[0][0], ("198.51.100.7", 19553))
        raw.close.assert_called()

    def test_a_closed_gate_still_resolves_nothing(self):
        # The gate check comes before any name is looked up, not merely
        # before any socket is opened: a DNS query is traffic too.
        with patch(f"{_MOD}.lanplane.open_gate", return_value=False):
            with patch(f"{_MOD}.lanplane.why_closed", return_value="lan_plane.cab_meshd_join is false"):
                with patch(f"{_MOD}.socket.getaddrinfo", side_effect=self._no_lookup) as gai:
                    with patch(f"{_MOD}.socket.create_connection", side_effect=_no_network):
                        with self.assertRaises(RuntimeError):
                            XiaomiCabBackend(host="cap.lan").join()
        gai.assert_not_called()

    def test_offline_still_resolves_nothing(self):
        for var in OFFLINE_ENV_VARS:
            with self.subTest(var=var):
                with patch.dict(os.environ, {var: "1"}):
                    with patch(f"{_MOD}.socket.getaddrinfo",
                               side_effect=self._no_lookup) as gai:
                        with patch(f"{_MOD}.socket.create_connection",
                                   side_effect=_no_network):
                            self.assertEqual(
                                XiaomiCabBackend(host="cap.lan").detect(), []
                            )
                gai.assert_not_called()

    def test_a_refused_host_or_port_is_refused_before_the_lookup(self):
        for host, port in (("1@evil.example", 19553), ("cap.lan", "http")):
            with self.subTest(host=host, port=port):
                with patch(f"{_MOD}.socket.getaddrinfo",
                           side_effect=self._no_lookup) as gai:
                    with patch(f"{_MOD}.socket.create_connection",
                               side_effect=_no_network):
                        with self.assertRaises(RuntimeError):
                            XiaomiCabBackend(host=host, port=port).detect()
                gai.assert_not_called()


class RecvDeadlineTests(unittest.TestCase):
    """settimeout() is an idle timeout, so the session needed its own bound.

    A peer that returns one byte per read, each just inside the socket
    timeout, kept the read loop going for HDR_LEN + 65535 reads. At the 4s
    default that is roughly 73 hours with `xh mesh join` apparently hung and
    the TLS socket held open throughout. ot/mock_ot.py documents the same
    distinction on the server side; this is the client half of it.

    No clocks are patched into sleeping here — the deadline is passed as an
    absolute monotonic value, so a deadline in the past exercises the same
    branch instantly.
    """

    def _frame_reader(self, body_len=0xFFFF, delay=0.0):
        """One byte per call, out of a full-size CAP_ACK frame.

        `delay` stands in for a peer that dribbles just inside the socket's
        idle timeout. It has to be a real (tiny) sleep rather than a patched
        clock, because the loop reads time.monotonic() itself.
        """
        frame = encode_frame(MSG_CAP_ACK, b"\x00" * body_len)
        state = {"i": 0}

        def read(_n):
            i = state["i"]
            state["i"] += 1
            if delay:
                time.sleep(delay)
            return frame[i:i + 1]

        return read, state

    def test_no_deadline_keeps_the_old_unbounded_behaviour(self):
        # The injected-reader tests hand over chunks with no clock involved,
        # and must go on working exactly as before.
        read, state = self._frame_reader()
        msg_type, body = _recv_frame(read)
        self.assertEqual(msg_type, MSG_CAP_ACK)
        self.assertEqual(len(body), 0xFFFF)
        self.assertEqual(state["i"], HDR_LEN + COMMON_LEN + 0xFFFF)

    def test_a_deadline_already_past_stops_before_the_header(self):
        read, state = self._frame_reader()
        with self.assertRaises(RuntimeError) as err:
            _recv_frame(read, time.monotonic() - 1.0)
        self.assertIn("timed out", str(err.exception))
        self.assertIn("header", str(err.exception))
        self.assertEqual(state["i"], 0, "not a single read should have happened")

    def test_a_deadline_reached_mid_body_names_how_far_it_got(self):
        read, state = self._frame_reader(delay=0.0005)
        started = time.monotonic()
        with self.assertRaises(RuntimeError) as err:
            _recv_frame(read, started + 0.15)
        elapsed = time.monotonic() - started
        # Without the deadline this reader needs 65541 * 0.0005s ≈ 33s.
        self.assertLess(elapsed, 5.0)
        self.assertLess(state["i"], HDR_LEN + COMMON_LEN + 0xFFFF, "the frame must not have completed")
        msg = str(err.exception)
        self.assertIn("timed out", msg)
        self.assertIn("/65535", msg)

    def test_a_peer_that_answers_at_once_is_unaffected(self):
        frame = encode_frame(MSG_CAP_ACK, b"\x00" * 0xFFFF)
        chunks = iter([frame])
        msg_type, body = _recv_frame(lambda _n: next(chunks, b""),
                                     time.monotonic() + 30.0)
        self.assertEqual(msg_type, MSG_CAP_ACK)
        self.assertEqual(len(body), 0xFFFF)

    def test_join_over_a_socket_it_opened_carries_a_deadline(self):
        raw = MagicMock()
        ss = MagicMock()
        read, state = self._frame_reader(delay=0.0005)
        ss.recv.side_effect = read
        ctx = MagicMock()
        ctx.wrap_socket.return_value = ss
        backend = XiaomiCabBackend(host="203.0.113.9", timeout=0.05)
        started = time.monotonic()
        with patch(f"{_MOD}.lanplane.open_gate", return_value=True):
            with patch(f"{_MOD}.socket.create_connection", return_value=raw):
                with patch(f"{_MOD}.tls_context", return_value=ctx):
                    with self.assertRaises(RuntimeError) as err:
                        backend.join()
        # 0.05s * the session factor, not 65541 idle timeouts.
        self.assertLess(time.monotonic() - started, 10.0)
        self.assertLess(state["i"], HDR_LEN + COMMON_LEN + 0xFFFF)
        self.assertIn("timed out", str(err.exception))
        # And the socket it opened is still released on this path.
        ss.close.assert_called()
        raw.close.assert_called()

    def test_a_join_timeout_is_the_backend_failure_meshctl_reports(self):
        # cmd_join catches (RuntimeError, OSError) and exits 3. The message
        # has to name itself, since it is not wrapped in "protocol incomplete"
        # the way the OSError/ValueError paths are.
        read, _state = self._frame_reader(delay=0.0005)
        with self.assertRaises(RuntimeError) as err:
            _recv_frame(read, time.monotonic() + 0.05)
        self.assertTrue(str(err.exception).startswith("xiaomi_cab join:"))

    def test_an_injected_reader_is_still_the_callers_clock(self):
        # An injected reader/writer is somebody else's live connection; we do
        # not get to impose our socket timeout on it.
        wire = b"".join(_join_replies())
        state = {"i": 0}

        def read(_n):
            index = state["i"]
            state["i"] += 1
            return wire[index:index + 1]

        with patch(f"{_MOD}.lanplane.open_gate", return_value=True):
            with patch(f"{_MOD}.socket.create_connection", side_effect=_no_network):
                XiaomiCabBackend(timeout=0.0).join(reader=read, writer=lambda _b: None)
        self.assertEqual(state["i"], len(wire))


class HandshakeCeilingTests(unittest.TestCase):
    """The TLS handshake's ceiling is the socket timeout, and it is one.

    This module used to record the opposite as a caveat — that `settimeout`
    only bounds one read, so a peer fragmenting its handshake records could
    hold `detect` past `timeout`, and budgeting it would need a non-blocking
    socket. That is not what CPython does: `_ssl` builds one deadline per
    `do_handshake()` call and recomputes the remainder before each select, so
    the whole handshake gets `timeout`. Believing otherwise is not harmless —
    the obvious "fix" is a hand-rolled non-blocking handshake with a budget of
    its own, which can only be looser than the bound already there.

    So the bound is asserted against a real peer rather than described, and
    the peer is on 127.0.0.1 with an ephemeral port. Nothing here dials the
    LAN; the offline switches are cleared only so the probe under test runs at
    all.
    """

    # One byte per interval, well inside the client's idle timeout, so an
    # idle-timer reading of `timeout` would never fire.
    DRIBBLE_INTERVAL = 0.02
    TIMEOUT = 0.2

    def setUp(self):
        self.stop = threading.Event()
        self.addCleanup(self.stop.set)

    def _dribble_server(self, mode="one_big_record"):
        """A 127.0.0.1 port whose handshake never finishes and never stalls.

        `one_big_record` sends a handshake record header claiming 16 KiB and
        then feeds the body a byte at a time: OpenSSL will not act on a record
        until it is whole, so this one is never acted on. `tiny_records` sends
        an endless stream of complete one-byte records instead, which is the
        case where OpenSSL *does* keep making progress — a per-read idle timer
        would never fire for either.
        """
        srv = socket.socket()
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        srv.settimeout(10.0)
        self.addCleanup(srv.close)

        def serve():
            try:
                conn, _peer = srv.accept()
            except OSError:
                return
            with conn:
                conn.settimeout(5.0)
                try:
                    conn.recv(65536)  # the ClientHello, discarded
                    if mode == "one_big_record":
                        conn.sendall(b"\x16\x03\x03\x40\x00")
                        chunk = b"\x00"
                    else:
                        chunk = b"\x16\x03\x03\x00\x01\x00"
                    while not self.stop.is_set():
                        conn.sendall(chunk)
                        time.sleep(self.DRIBBLE_INTERVAL)
                except OSError:
                    pass

        threading.Thread(target=serve, daemon=True).start()
        return srv.getsockname()[1]

    def _detect_in_a_thread(self, backend):
        """detect() off the main thread, so a lost ceiling fails the test.

        A daemon thread rather than a direct call: if the bound were ever
        removed this probe would run for 16384 dribble intervals, and a test
        that hangs the suite for that long reports nothing. This way the
        assertion is "detect came back", which is the property at issue.
        """
        result = {}

        def run():
            try:
                result["nodes"] = backend.detect()
            except BaseException as exc:  # noqa: BLE001 - recorded, then asserted
                result["error"] = exc

        thread = threading.Thread(target=run, daemon=True)
        started = time.monotonic()
        thread.start()
        thread.join(20.0)
        return thread, result, time.monotonic() - started

    def _offline_switches_cleared(self):
        env = {k: v for k, v in os.environ.items() if k not in OFFLINE_ENV_VARS}
        return patch.dict(os.environ, env, clear=True)

    def test_a_dribbled_handshake_is_cut_off_at_the_socket_timeout(self):
        for mode in ("one_big_record", "tiny_records"):
            with self.subTest(mode=mode):
                port = self._dribble_server(mode)
                backend = XiaomiCabBackend(
                    host="127.0.0.1", port=port, timeout=self.TIMEOUT
                )
                with self._offline_switches_cleared():
                    thread, result, elapsed = self._detect_in_a_thread(backend)
                self.assertFalse(
                    thread.is_alive(), "detect outlived the handshake ceiling"
                )
                self.assertNotIn("nodes", result, "a dribbling peer is not a CAP")
                # TimeoutError is an OSError, which is what mesh/meshctl.py
                # cmd_join and lib/mesh_role.py _detect_cap already handle.
                self.assertIsInstance(result.get("error"), OSError)
                self.assertLess(elapsed, 10.0)

    def test_the_timeout_names_the_address_that_stalled(self):
        # `_ssl.c:983: The handshake operation timed out` names neither the
        # address nor the budget, and it is what `xh detect` puts in errors[].
        port = self._dribble_server()
        backend = XiaomiCabBackend(host="127.0.0.1", port=port, timeout=self.TIMEOUT)
        with self._offline_switches_cleared():
            thread, result, _elapsed = self._detect_in_a_thread(backend)
        self.assertFalse(thread.is_alive())
        msg = str(result.get("error"))
        self.assertIn("xiaomi_cab", msg)
        self.assertIn("handshake", msg)
        self.assertIn(f"127.0.0.1:{port}", msg)
        self.assertIn("0.2s", msg)

    def test_the_stalled_probe_leaves_no_socket_behind(self):
        # detect runs on a timer through `xh role sync`, so a socket leaked on
        # the timeout path is one leaked per sync.
        port = self._dribble_server()
        opened = []
        real_create = socket.create_connection

        def spy(*args, **kwargs):
            sock = real_create(*args, **kwargs)
            opened.append(sock)
            return sock

        backend = XiaomiCabBackend(host="127.0.0.1", port=port, timeout=self.TIMEOUT)
        with self._offline_switches_cleared():
            with patch(f"{_MOD}.socket.create_connection", side_effect=spy):
                thread, result, _elapsed = self._detect_in_a_thread(backend)
        self.assertFalse(thread.is_alive())
        self.assertIsInstance(result.get("error"), OSError)
        self.assertEqual(len(opened), 1)
        self.assertEqual(opened[0].fileno(), -1, "the TCP socket was not closed")

    def test_the_handshake_never_runs_on_a_socket_without_a_timeout(self):
        """The precondition the whole ceiling rests on.

        CPython builds no handshake deadline when the socket has no timeout —
        0 is non-blocking and None blocks forever — so a `timeout` that
        reached the socket as either would remove the bound with nothing
        raised to say so. `safe_timeout` refuses both, and this asserts the
        socket handed to wrap_socket for every spelling of an unusable value.
        """
        for bad in SessionTimeoutTests.UNUSABLE + (0.05, 1e9, MAX_TIMEOUT):
            with self.subTest(timeout=bad):
                raw = MagicMock()
                seen = {}

                def wrap(sock, out=seen, **_kwargs):
                    out["timeout"] = sock.settimeout.call_args[0][0]
                    ss = MagicMock()
                    ss.cipher.return_value = ("TLS_MOCK", "TLSv1.2", 128)
                    ss.version.return_value = "TLSv1.2"
                    return ss

                ctx = MagicMock()
                ctx.wrap_socket.side_effect = wrap
                with patch(f"{_MOD}.socket.create_connection", return_value=raw):
                    with patch(f"{_MOD}.tls_context", return_value=ctx):
                        XiaomiCabBackend(host="203.0.113.9", timeout=bad).detect()
                self.assertIsInstance(seen["timeout"], float)
                self.assertGreater(seen["timeout"], 0.0)
                self.assertTrue(seen["timeout"] == seen["timeout"], "NaN is not one")
                self.assertLessEqual(seen["timeout"], MAX_TIMEOUT)

    def test_join_bounds_its_own_handshake_the_same_way(self):
        # join opens the same kind of socket for the same unauthenticated
        # peer; the reply frame's deadline says nothing about a handshake that
        # never completes.
        port = self._dribble_server()
        backend = XiaomiCabBackend(host="127.0.0.1", port=port, timeout=self.TIMEOUT)
        result = {}

        def run():
            try:
                with patch(f"{_MOD}.lanplane.open_gate", return_value=True):
                    backend.join()
            except BaseException as exc:  # noqa: BLE001 - recorded, then asserted
                result["error"] = exc

        thread = threading.Thread(target=run, daemon=True)
        with self._offline_switches_cleared():
            thread.start()
            thread.join(20.0)
        self.assertFalse(thread.is_alive(), "join outlived the handshake ceiling")
        msg = str(result.get("error"))
        self.assertIn("handshake", msg)
        self.assertIn(f"127.0.0.1:{port}", msg)

    def test_a_handshake_error_that_is_not_a_timeout_is_passed_through(self):
        # Only the timeout is re-raised. An SSLError still has to arrive as
        # itself: DetectSocketTests relies on it, and meshctl reports it.
        raw = MagicMock()
        ctx = MagicMock()
        ctx.wrap_socket.side_effect = ssl.SSLError("no shared cipher")
        with patch(f"{_MOD}.tls_context", return_value=ctx):
            with self.assertRaises(ssl.SSLError):
                _handshake(raw, "203.0.113.9", "203.0.113.9:19553", 1.5)
        raw.settimeout.assert_called_once_with(1.5)

    def test_the_original_timeout_is_kept_as_the_cause(self):
        raw = MagicMock()
        original = TimeoutError("_ssl.c:983: The handshake operation timed out")
        ctx = MagicMock()
        ctx.wrap_socket.side_effect = original
        with patch(f"{_MOD}.tls_context", return_value=ctx):
            with self.assertRaises(TimeoutError) as err:
                _handshake(raw, "fd00::1", "[fd00::1]:19553", 0.5)
        self.assertIs(err.exception.__cause__, original)
        self.assertIn("[fd00::1]:19553", str(err.exception))
        self.assertIn("0.5s", str(err.exception))


class AuditHardeningTests(unittest.TestCase):
    def test_hung_dns_is_aborted_at_deadline_without_dialling(self):
        unblock = threading.Event()
        self.addCleanup(unblock.set)

        def hung_lookup(*_a, **_k):
            unblock.wait(5.0)
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("198.51.100.7", 19553))]

        t0 = time.monotonic()
        with patch(f"{_MOD}.socket.getaddrinfo", side_effect=hung_lookup):
            with patch(f"{_MOD}.socket.create_connection", side_effect=_no_network) as conn:
                with self.assertRaises(TimeoutError):
                    _dial("slow.invalid", 19553, 0.15, "slow.invalid:19553")
        elapsed = time.monotonic() - t0
        conn.assert_not_called()
        self.assertLess(elapsed, 1.0)

    def test_join_enforces_timeout_on_caller_blocking_socket(self):
        a, b = socket.socketpair()
        self.addCleanup(a.close)
        self.addCleanup(b.close)
        a.settimeout(None)  # blocking socket
        backend = XiaomiCabBackend(timeout=0.1)
        t0 = time.monotonic()
        with patch(f"{_MOD}.lanplane.open_gate", return_value=True):
            with self.assertRaises(RuntimeError):
                backend.join(sock=a)
        elapsed = time.monotonic() - t0
        self.assertIsNotNone(a.gettimeout())
        self.assertLessEqual(a.gettimeout(), 0.1)
        self.assertLess(elapsed, 1.5)

    def test_serve_enforces_timeout_on_caller_blocking_socket(self):
        a, b = socket.socketpair()
        self.addCleanup(a.close)
        self.addCleanup(b.close)
        a.settimeout(None)  # blocking socket
        backend = XiaomiCabBackend(timeout=0.1, mac="02:00:00:00:00:02")
        t0 = time.monotonic()
        with patch(f"{_MOD}.lanplane.open_gate", return_value=True):
            with self.assertRaises(RuntimeError):
                backend.serve(sock=a)
        elapsed = time.monotonic() - t0
        self.assertIsNotNone(a.gettimeout())
        self.assertLessEqual(a.gettimeout(), 0.1)
        self.assertLess(elapsed, 1.5)

    def test_cap_listen_target_refuses_hostname_resolving_to_production_ip(self):
        prod_infos = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.168.1.202", 19553))]
        safe_infos = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("198.51.100.9", 19553))]
        with patch(f"{_MOD}.lanplane.open_gate", return_value=True):
            with patch(f"{_MOD}.offline_mode", return_value=False):
                with patch(f"{_MOD}.socket.getaddrinfo", return_value=prod_infos):
                    with self.assertRaisesRegex(RuntimeError, "production CAP"):
                        cap_listen_target("alias.example", 19553)
                with patch(f"{_MOD}.socket.getaddrinfo", return_value=safe_infos):
                    host, port = cap_listen_target("safe.example", 19553)
        self.assertEqual((host, port), ("198.51.100.9", 19553))


if __name__ == "__main__":
    unittest.main()
