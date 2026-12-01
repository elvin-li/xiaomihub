"""serve_forever() when close() wins the race before the loop is set up."""

import os
import threading
import unittest

from mesh.tbus_netapi import NetapiIdentity, NetapiServer, load_identity  # noqa: F401


def _fd_count() -> int:
    return len(os.listdir("/dev/fd"))


class CloseRaceTests(unittest.TestCase):
    def _server(self):
        os.environ.setdefault("XH_TBUS_LOCALE", "test")
        return NetapiServer(bind="127.0.0.1", port=0, identity=load_identity())

    def test_listener_closed_before_setup_is_a_stop(self):
        # Same state close() leaves when it runs between serve_forever()
        # reading self._sock and calling settimeout(): fd closed, no poke.
        for stop in (None, threading.Event()):
            srv = self._server()
            srv._sock.close()
            before = _fd_count()
            srv.serve_forever(stop)  # must return, not raise EBADF
            self.assertEqual(_fd_count(), before)
            self.assertIsNone(srv._wake_w)
            srv.close()


if __name__ == "__main__":
    unittest.main()
