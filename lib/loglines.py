"""Routine log lines stay in RAM; important lines are also appended to disk.

Two processes log to stderr all day on a disk the owner wants left alone: the
Apple-container supervisor (PID 1, ~79% mesh keepalive / ack lines) and the Mac
host daemon (~62% "forwarded N MiBeacon frames", ~22% "Mesh 2.0 connecting
verified", ~8% "ignoring production heartbeat"). None of those lines explains an
incident. The lines that do -- a role change or election, a start, stop or
restart, a traceback or any error -- are rare, so they alone go to disk.

is_important(line)  the classifier.
Tee                 replaces sys.stdout / sys.stderr: every complete line goes to
                    the original stream and to a RAM ring; an important line is
                    also appended (O_APPEND, one write per line, no fsync) to a
                    disk file, at most 60 a minute, the file capped at ~1 MiB
                    plus one `.1`.
LogServer           the ring on a UNIX socket (`dump`, `follow`), for a process
                    whose stderr is not itself a RAM file.

Stdlib only; runs on the Mac's /usr/bin/python3 (3.9).
"""
from __future__ import annotations

import collections
import faulthandler
import os
import re
import selectors
import socket
import stat
import threading
import time

try:
    from net import wake_loop
except ImportError:
    from lib.net import wake_loop  # type: ignore[no-redef]

RING_LINES = 4000
_CLIENT_QUEUE_MAX = 512
DISK_LINES_PER_MIN = 60
BLOCKS_PER_MIN = 10
REPEAT_WINDOW_S = 60.0   # an identical line this soon after the previous one is counted, not written
REPEAT_FLUSH_S = 600.0   # ... and a pending count goes out at the latest after this
DISK_CAP_BYTES = 1024 * 1024
DISK_CHECK_S = 60.0
MAX_CLIENTS = 4
_MAX_LINE = 4096
MAX_BLOCK_LINES = 200  # a traceback keeps its first 100 and last 99 lines (+1 note)
_CLIENT_SEND_TIMEOUT_S = 0.5

# Role and election, lifecycle, problems (lower case; the line is lowered).
_MARKERS = (
    # role and election
    "gw_role ->", "role=1", "role=primary", "hyperconnect", "negotiated primary",
    "departed", "temporarily absent", "failover", "promot", "demot",
    "_miot-central", "evicted", "revived peer", "masterhub", "topology",
    # lifecycle
    "started", "stopped", "exited", "restarting", "giving up", "rejected",
    "starting", "stopping", "exiting", "shutting down", "shutdown", "interrupted",
    "connected primary=", "primary moved",
    # problems
    "traceback", "error", "failed", "exception", "refus", "denied",
    "timed out", "timeout", "cannot ", "missing", "unavailable",
    # per-event or per-start lines an operator needs after an incident
    "bt_gateway_changed", "bt_gateway_enable", "bt_gateway_disable", "registered",
    "identity", "not a usable", "wipe", "not advertising", "client disabled",
    # election lane (opt2/p2-elect-b): who is followed, who is dropped, who listens
    "not followed (other family)", "family mid taken", "treated as rmv",
    "tcp[central-tls] listening", "tcp[central-tls] closed", "listens only while",
    "predates this hostd", "succeeds again",
    "left by a previous bridge", "asked mdnsresponder to reconfirm",
    "reconfirm", "no live primary", "found no srv",
)
_MARKER_RE = re.compile("|".join(re.escape(m) for m in _MARKERS))
_OTA_RE = re.compile(r"\b(?:ota|exit)\b")

# `key=value` fields that carry a marker word as their NAME. `demoted=N` is the
# BLE keepalive ack's count of filtered devices ("keepalive ack count=3 intvl=60
# demoted=2"), 79% of the supervisor log; it is not a role change, so the field
# is removed before matching whatever N is. The others are removed only at 0 /
# none / false ("failed=0" says nothing happened; "failed=2" is kept).
_DEMOTED_RE = re.compile(r"\bdemoted=\S*")
_COUNTER_RE = re.compile(
    r"\b(?:promoted|failed|errors?|timeouts?|refused|denied|rejected|"
    r"evicted|departed|exceptions?|failovers?)=(?:0|none|false)\b",
)

# Routine by shape, whatever words they carry: a keepalive ack or a keepalive
# tick is the supervisor's heartbeat with the cloud, not an event. An ack that
# reports an error is not matched here ("keepalive error code=..." is not an ack).
_ROUTINE_RE = re.compile(
    r"^\s*(?:\[[^\]]*\]\s*)?(?:mesh )?keepalive(?: ack|\((?:first,)?uptype=\d\))(?![a-z0-9_])",
    re.IGNORECASE,
)


# `"GET /identity HTTP/1.1" 200 -`: the path is whatever a LAN peer asked for, so
# only the status decides (5xx, 401, 403 are kept).
_ACCESS_RE = re.compile(r'"[A-Z]{3,7} \S* HTTP/\d(?:\.\d)?" (\d{3}) ')


def is_important(line: str) -> bool:
    """True for a line that must outlive a restart (see the module docstring)."""
    if not line:
        return False
    if " HTTP/" in line:
        m = _ACCESS_RE.search(line)
        if m:
            code = m.group(1)
            return code[0] == "5" or code in ("401", "403")
    low = line.lower()
    if "=" in low:
        low = _COUNTER_RE.sub(" ", _DEMOTED_RE.sub(" ", low))
    if "keepalive" in low and _ROUTINE_RE.match(low):
        # An ack line may still carry a real problem word outside the counters.
        rest = _ROUTINE_RE.sub(" ", low, count=1)
        return _MARKER_RE.search(rest) is not None
    return _MARKER_RE.search(low) is not None or _OTA_RE.search(low) is not None


def _clip(line: str) -> str:
    """Keep at most _MAX_LINE characters of a line in the ring and on disk."""
    if len(line) <= _MAX_LINE:
        return line
    return line[:_MAX_LINE] + "...[+%d chars]\n" % (len(line) - _MAX_LINE)


class _DiskLog:
    """The important lines' file: rate limit, summary line, ~1 MiB + `.1` cap."""

    def __init__(self, path: str, per_minute: int = DISK_LINES_PER_MIN,
                 cap: int = DISK_CAP_BYTES, check_s: float = DISK_CHECK_S,
                 clock=time.monotonic) -> None:
        self.path = path
        self.per_minute = per_minute
        self.cap = cap
        self.check_s = check_s
        self._clock = clock
        self._fd = -1
        self._win = None
        self._written = 0
        self._dropped = 0
        self._blocks = 0
        self._last = None
        self._last_seen = 0.0
        self._run_start = 0.0
        self._repeats = 0
        self._next_check = 0.0
        self.bytes_written = 0
        self.crash_dumps = False  # faulthandler follows this file across reopen/rotation
        self._crash_fd = -1

    def _open(self) -> int:
        if self._fd < 0:
            self._fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o644)
            if self.crash_dumps:
                self._arm_crash_dumps()
        return self._fd

    def _arm_crash_dumps(self) -> None:
        # A dup of its own: _close_fd() may close self._fd, and faulthandler would
        # then hold a number the next socket or file could get.
        new = os.dup(self._fd)
        try:
            faulthandler.enable(file=new)
        except BaseException:
            try:
                os.close(new)
            except OSError:
                pass
            raise
        old, self._crash_fd = self._crash_fd, new
        if old >= 0:
            os.close(old)

    def _append(self, data: bytes) -> None:
        os.write(self._open(), data)
        self.bytes_written += len(data)

    def _rotate_if_needed(self, now: float) -> None:
        if now < self._next_check:
            return
        self._next_check = now + self.check_s
        try:
            fd_st = os.fstat(self._open())
        except OSError:
            return
        try:
            path_st = os.stat(self.path)
            stale = (
                (path_st.st_dev, path_st.st_ino) != (fd_st.st_dev, fd_st.st_ino)
                or path_st.st_size < fd_st.st_size
            )
        except FileNotFoundError:
            stale = True
        except OSError:
            stale = False
        if stale:
            # External truncation or replacement leaves a stale fd offset whose next
            # O_APPEND write creates a sparse NUL hole (notably on VirtioFS).
            self._fd = self._close_fd()
            try:
                fd_st = os.fstat(self._open())
            except OSError:
                return
        if fd_st.st_size <= self.cap:
            return
        rot = self.path + ".1"
        if fd_st.st_size > self.cap * 2:
            # Oversized pre-existing log from before cap or burst: keep newest tail.
            try:
                with open(self.path, "rb") as rf:
                    rf.seek(max(0, fd_st.st_size - self.cap))
                    tail = rf.read(self.cap)
                nl = tail.find(b"\n")
                if nl >= 0 and nl + 1 < len(tail):
                    tail = tail[nl + 1 :]
                tmp_rot = self.path + ".rot.tmp"
                fd_r = os.open(tmp_rot, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
                try:
                    os.write(fd_r, tail)
                finally:
                    os.close(fd_r)
                os.replace(tmp_rot, rot)
                fd_t = os.open(self.path, os.O_WRONLY | os.O_TRUNC, 0o644)
                os.close(fd_t)
            except OSError:
                try:
                    os.replace(self.path, rot)
                except OSError:
                    return
        else:
            try:
                os.replace(self.path, rot)
            except OSError:
                return
        old, self._fd = self._fd, -1
        try:
            os.close(old)
        except OSError:
            pass

    def write(self, line: str, block: bool = False) -> None:
        """Append one line (or one multi-line block); never raises.

        A block counts once against the per-minute limit and is still written
        when the limit is used up (a traceback is what an operator needs most),
        but at most BLOCKS_PER_MIN of them a minute.
        """
        try:
            now = self._clock()
            if self._win is None or now - self._win >= 60.0:
                self._summary()
                self._win, self._written, self._dropped, self._blocks = now, 0, 0, 0
            if line == self._last and now - self._last_seen < REPEAT_WINDOW_S \
                    and now - self._run_start < REPEAT_FLUSH_S:
                # "certs missing; waiting" every 5 s would push the incident lines
                # out of the 1 MiB file within a day: count it instead.
                self._repeats += 1
                self._last_seen = now
                return
            self._flush_repeats(now)
            if block:
                if self._blocks >= BLOCKS_PER_MIN:
                    self._dropped += 1
                    return
                self._blocks += 1
            elif self._written >= self.per_minute:
                self._dropped += 1
                return
            self._rotate_if_needed(now)
            self._written += 1
            self._append(line.encode("utf-8", "backslashreplace"))
            # Only a line that is on disk can be "the previous line" of a count.
            self._last, self._last_seen, self._run_start = line, now, now
        except (OSError, ValueError):
            # Disk full, read-only, directory gone: logging goes on in RAM.
            self._fd = self._close_fd()

    def _flush_repeats(self, now: float) -> None:
        # The span is first to last repeat, not up to `now`: the next different
        # line can come hours after the repeats stopped.
        if self._repeats:
            self._append(
                ("[loglines] previous line repeated %d more times over %d s\n"
                 % (self._repeats, max(1, int(self._last_seen - self._run_start)))).encode("ascii")
            )
            self._repeats = 0

    def _close_fd(self) -> int:
        if self._fd >= 0:
            try:
                os.close(self._fd)
            except OSError:
                pass
        return -1

    def _summary(self) -> None:
        if self._dropped:
            self._append(
                ("[loglines] %d important lines not written to disk in the last minute "
                 "(rate limit %d/min); they are in the RAM log\n"
                 % (self._dropped, self.per_minute)).encode("ascii")
            )
            self._dropped = 0

    def flush_summary(self) -> None:
        """Write the pending repeat count and 'not written' summary (shutdown)."""
        try:
            self._flush_repeats(self._clock())
            self._summary()
        except (OSError, ValueError):
            self._dropped = self._repeats = 0

    def close(self) -> None:
        self.flush_summary()
        self._fd = self._close_fd()
        if self._crash_fd >= 0:
            try:
                faulthandler.disable()
            except Exception:
                pass
            try:
                os.close(self._crash_fd)
            except OSError:
                pass
            self._crash_fd = -1


class _TeeBuffer:
    """Binary stream proxy so ``sys.stdout.buffer.write(...)`` reaches ``Tee``."""

    def __init__(self, tee) -> None:
        self._tee = tee

    def write(self, data) -> int:
        raw = bytes(data)
        orig_exc = None
        orig = self._tee._orig
        orig_buf = getattr(orig, "buffer", None) if orig is not None else None
        if orig_buf is not None:
            try:
                orig_buf.write(raw)
            except (OSError, ValueError) as exc:
                orig_exc = exc
        self._tee._ingest(raw.decode("utf-8", "backslashreplace"))
        if orig_exc is not None:
            raise orig_exc
        return len(raw)

    def flush(self) -> None:
        self._tee.flush()

    def fileno(self) -> int:
        orig = self._tee._orig
        orig_buf = getattr(orig, "buffer", None) if orig is not None else None
        if orig_buf is not None:
            return orig_buf.fileno()
        return self._tee.fileno()

    def writable(self) -> bool:
        return True

    def __getattr__(self, name):
        orig = self._tee._orig
        orig_buf = getattr(orig, "buffer", None) if orig is not None else None
        if orig_buf is None:
            raise AttributeError(name)
        return getattr(orig_buf, name)


class Tee:
    """A text stream that fans each complete line out. Replaces sys.stdout/stderr."""

    def __init__(self, original, disk_path=None, ring=None, *, per_minute: int = DISK_LINES_PER_MIN,
                 cap: int = DISK_CAP_BYTES, clock=time.monotonic) -> None:
        self._orig = original
        self.ring = ring if ring is not None else LineRing()
        self._disk = (
            _DiskLog(disk_path, per_minute=per_minute, cap=cap, clock=clock) if disk_path else None
        )
        self._lock = threading.Lock()
        self._partial = ""
        self._buf = None
        self.errors = getattr(original, "errors", "strict")

    def _ingest(self, text: str) -> None:
        with self._lock:
            if not self._partial and text.endswith("\n") and text.find("\n") == len(text) - 1:
                self._line(text)
            else:
                self._partial += text
                if "\n" in self._partial:
                    *lines, self._partial = self._partial.split("\n")
                    for ln in lines:
                        self._line(ln + "\n")
                elif len(self._partial) > _MAX_LINE * 4:
                    self._line(self._partial + "\n")
                    self._partial = ""

    # -- stream protocol -------------------------------------------------
    def write(self, text) -> int:
        if not isinstance(text, str):
            raise TypeError("write() argument must be str, not %s" % type(text).__name__)
        n = len(text)
        orig_exc = None
        if self._orig is not None:
            try:
                self._orig.write(text)
            except (OSError, ValueError) as exc:
                orig_exc = exc
        self._ingest(text)
        if orig_exc is not None:
            raise orig_exc
        return n

    def _line(self, line: str) -> None:
        line = _clip(line)
        self.ring.add(line)
        if self._disk is not None and is_important(line):
            self._disk.write(line)

    def write_block(self, text: str, important: bool = True) -> None:
        """A multi-line report (a traceback) as one unit. Never raises.

        The original stream gets all of it, the ring every line, and the disk
        one append that counts once against the per-minute limit. Longer than
        MAX_BLOCK_LINES lines, the disk copy keeps the first 100 and the last 99
        (the exception line is last) with one note between them.
        """
        lines = text.splitlines(True)
        if not lines:
            return
        if not lines[-1].endswith("\n"):
            lines[-1] += "\n"
        if self._orig is not None:
            try:
                self._orig.write("".join(lines))
            except (OSError, ValueError):
                pass
        with self._lock:
            lines = [_clip(ln) for ln in lines]
            for ln in lines:
                self.ring.add(ln)
            if important and self._disk is not None:
                kept = lines
                if len(lines) > MAX_BLOCK_LINES:
                    half = MAX_BLOCK_LINES // 2
                    kept = (lines[:half]
                            + ["[loglines] ... %d lines omitted ...\n" % (len(lines) - (MAX_BLOCK_LINES - 1))]
                            + lines[-(MAX_BLOCK_LINES - half - 1):])
                self._disk.write("".join(kept), block=True)

    def flush(self) -> None:
        if self._orig is not None:
            self._orig.flush()

    def fileno(self) -> int:
        if self._orig is None:
            raise ValueError("no underlying stream")
        return self._orig.fileno()

    def isatty(self) -> bool:
        try:
            return bool(self._orig.isatty())
        except (AttributeError, ValueError):
            return False

    def writable(self) -> bool:
        return True

    @property
    def encoding(self):
        return getattr(self._orig, "encoding", "utf-8")

    @property
    def buffer(self):
        if self._buf is None:
            self._buf = _TeeBuffer(self)
        return self._buf

    def __getattr__(self, name):
        # Only reached for names the Tee does not define.
        orig = self.__dict__.get("_orig")
        if orig is None:
            raise AttributeError(name)
        return getattr(orig, name)

    def close_disk(self) -> None:
        with self._lock:
            if self._partial:
                self._line(self._partial + "\n")
                self._partial = ""
            if self._disk is not None:
                self._disk.close()

    def crash_dumps_to_disk(self) -> bool:
        """Point faulthandler at the disk log, and keep it there after a rotation.

        Without this a dump written after the second rotation lands in an
        unlinked inode. False (faulthandler untouched) when there is no disk log
        or it cannot be opened. Never raises.
        """
        if self._disk is None:
            return False
        with self._lock:
            try:
                self._disk.crash_dumps = True
                self._disk._fd = self._disk._close_fd()
                self._disk._open()
                return True
            except (OSError, ValueError, RuntimeError):
                self._disk.crash_dumps = False
                return False

    @property
    def disk_bytes(self) -> int:
        return self._disk.bytes_written if self._disk is not None else 0


class LineRing:
    """The last RING_LINES lines, with subscribers for `follow`."""

    def __init__(self, maxlen: int = RING_LINES) -> None:
        self._maxlen = max(0, int(maxlen))
        self._lines = collections.deque(maxlen=self._maxlen)
        self._lock = threading.Lock()
        self._subs = []

    def add(self, line: str) -> None:
        if self._maxlen == 0 and not self._subs:
            return
        with self._lock:
            if self._maxlen > 0:
                self._lines.append(line)
            subs = list(self._subs) if self._subs else ()
        for sub in subs:
            sub.offer(line)

    def snapshot(self) -> list:
        with self._lock:
            return list(self._lines)

    def subscribe(self, sub) -> list:
        """Register `sub` and return the buffered lines, atomically."""
        with self._lock:
            self._subs.append(sub)
            return list(self._lines)

    def unsubscribe(self, sub) -> None:
        with self._lock:
            if sub in self._subs:
                self._subs.remove(sub)


class _Client:
    """One socket client; a bounded queue so a slow reader costs logging nothing."""

    __slots__ = ("conn", "ring", "_q", "_cv", "_dead", "_wake")

    def __init__(self, conn: socket.socket, ring: LineRing) -> None:
        self.conn = conn
        self.ring = ring
        self._q = collections.deque(maxlen=_CLIENT_QUEUE_MAX)
        self._cv = threading.Condition()
        self._dead = False
        self._wake = wake_loop.WakePipe()

    def offer(self, line: str) -> None:
        with self._cv:
            if self._dead:
                return
            was_empty = not self._q
            self._q.append(line)
            self._cv.notify()
        if was_empty:
            self._wake.poke()

    def kill(self) -> None:
        with self._cv:
            self._dead = True
            self._cv.notify_all()
        self._wake.poke()

    def run(self) -> None:
        sel = None
        try:
            try:
                self.conn.settimeout(2.0)
                cmd = self.conn.recv(64).split(b"\n", 1)[0].strip()
            except (OSError, ValueError):
                return
            if cmd not in (b"dump", b"follow"):
                return
            follow = cmd == b"follow"
            if follow:
                backlog = self.ring.subscribe(self)
            else:
                backlog = self.ring.snapshot()
            try:
                self.conn.settimeout(_CLIENT_SEND_TIMEOUT_S)
                for i in range(0, len(backlog), 128):
                    self.conn.sendall("".join(backlog[i : i + 128]).encode("utf-8", "backslashreplace"))
                if follow:
                    sel = selectors.DefaultSelector()
                    sel.register(self.conn, selectors.EVENT_READ, data="conn")
                    if self._wake.r is not None:
                        sel.register(self._wake.r, selectors.EVENT_READ, data="wake")
                while follow:
                    with self._cv:
                        if self._dead:
                            return
                        if self._q:
                            batch = list(self._q)
                            self._q.clear()
                        else:
                            batch = []
                    if not batch:
                        events = sel.select(timeout=60.0 if self._wake.r is not None else 1.0)
                        for key, _ in events:
                            if key.data == "wake":
                                self._wake.drain()
                            elif key.data == "conn":
                                try:
                                    if not self.conn.recv(64):
                                        return
                                except (OSError, ValueError):
                                    return
                        continue
                    for ln in batch:
                        self.conn.sendall(ln.encode("utf-8", "backslashreplace"))
            except (OSError, ValueError):
                return  # a client that does not read is dropped
        finally:
            if sel is not None:
                try:
                    sel.close()
                except Exception:
                    pass
            self._wake.close()
            self.ring.unsubscribe(self)
            try:
                self.conn.close()
            except OSError:
                pass


class LogServer:
    """The ring on a UNIX socket (mode 0600). `dump\\n`, `follow\\n`; 4 clients."""

    def __init__(self, ring: LineRing, path: str, max_clients: int = MAX_CLIENTS) -> None:
        self.ring = ring
        self.path = path
        self.max_clients = max_clients
        self._srv = None
        self._stop = threading.Event()
        self._thread = None
        self._wake: wake_loop.WakePipe | None = None
        self._active = 0
        self._lock = threading.Lock()
        self._clients = []
        self.error = None
        self._ino = None

    def start(self) -> bool:
        srv = None
        wake = None
        try:
            try:
                st = os.lstat(self.path)
                if stat.S_ISSOCK(st.st_mode):
                    os.unlink(self.path)  # a stale one
            except FileNotFoundError:
                pass
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            old = os.umask(0o177)
            try:
                srv.bind(self.path)
            finally:
                os.umask(old)
            os.chmod(self.path, 0o600)
            self._ino = os.lstat(self.path).st_ino
            srv.listen(8)
            srv.setblocking(False)
            wake = wake_loop.WakePipe()
        except OSError as exc:
            self.error = exc
            if wake is not None:
                wake.close()
            if srv is not None:
                try:
                    srv.close()
                except OSError:
                    pass
            return False
        self._srv = srv
        self._wake = wake
        self._thread = threading.Thread(target=self._accept_loop, name="loglines-sock", daemon=True)
        self._thread.start()
        return True

    def _accept_loop(self) -> None:
        sel = selectors.DefaultSelector()
        try:
            sel.register(self._srv, selectors.EVENT_READ, data="accept")
            if self._wake is not None and self._wake.r is not None:
                sel.register(self._wake.r, selectors.EVENT_READ, data="wake")
            while not self._stop.is_set():
                try:
                    events = sel.select(timeout=None)
                except (OSError, ValueError):
                    return
                for key, _ in events:
                    if key.data == "wake":
                        if self._wake is not None:
                            self._wake.drain(64)
                        return
                    try:
                        conn, _ = self._srv.accept()
                    except BlockingIOError:
                        continue
                    except OSError:
                        if self._stop.is_set():
                            return
                        continue
                    conn.setblocking(True)
                    with self._lock:
                        if self._active >= self.max_clients:
                            refuse = True
                        else:
                            refuse = False
                            self._active += 1
                    if refuse:
                        try:
                            conn.close()
                        except OSError:
                            pass
                        continue
                    cl = _Client(conn, self.ring)
                    with self._lock:
                        self._clients.append(cl)
                    try:
                        threading.Thread(target=self._serve, args=(cl,), name="loglines-client", daemon=True).start()
                    except Exception:
                        with self._lock:
                            self._active = max(0, self._active - 1)
                            if cl in self._clients:
                                self._clients.remove(cl)
                        try:
                            conn.close()
                        except OSError:
                            pass
        finally:
            try:
                sel.close()
            except Exception:
                pass

    def _serve(self, cl: _Client) -> None:
        try:
            cl.run()
        finally:
            with self._lock:
                self._active -= 1
                if cl in self._clients:
                    self._clients.remove(cl)

    def close(self) -> None:
        self._stop.set()
        wake = self._wake
        if wake is not None:
            wake.poke()
        with self._lock:
            clients = list(self._clients)
            thread = self._thread
            self._thread = None
        for cl in clients:
            cl.kill()
            try:
                cl.conn.close()
            except OSError:
                pass
        if thread is not None:
            thread.join(timeout=2.0)
        with self._lock:
            srv = self._srv
            self._srv = None
            ino = self._ino
            self._ino = None
            wake = self._wake
            self._wake = None
        if srv is not None:
            try:
                srv.close()
            except OSError:
                pass
        if wake is not None:
            wake.close()
        # Only our own socket: a newer process may have bound the same path.
        try:
            if ino is not None and os.lstat(self.path).st_ino == ino:
                os.unlink(self.path)
        except OSError:
            pass


def _is_file(stream, path) -> bool:
    try:
        a, b = os.fstat(stream.fileno()), os.stat(path)
    except (AttributeError, OSError, TypeError, ValueError):
        return False
    return (a.st_dev, a.st_ino) == (b.st_dev, b.st_ino)


def install(disk_path, socket_path=None, *, ring_maxlen: int = RING_LINES):
    """Replace sys.stdout and sys.stderr with Tees sharing one ring and one disk log.

    Returns (ring, server_or_None, uninstall). Never raises.
    """
    import sys

    ring = LineRing(maxlen=ring_maxlen)
    out, err = sys.stdout, sys.stderr
    # One disk log object for both streams (one rate limit, one cap).
    t_err = Tee(err, disk_path, ring)
    t_out = Tee(out, None, ring)
    if t_err._disk is not None:
        t_out._disk = t_err._disk
        t_out._lock = t_err._lock
    sys.stdout, sys.stderr = t_out, t_err
    old_hooks = (sys.excepthook, threading.excepthook, sys.unraisablehook)

    def _excepthook(exc_type, exc, tb):
        try:
            import traceback

            t_err.write_block("".join(traceback.format_exception(exc_type, exc, tb)))
        except Exception:  # noqa: BLE001 - a hook must not raise
            old_hooks[0](exc_type, exc, tb)

    def _thread_hook(args):
        if args.exc_type is SystemExit:
            return
        try:
            import traceback

            name = args.thread.name if args.thread is not None else "<unknown>"
            t_err.write_block(
                "Exception in thread %s:\n" % name
                + "".join(traceback.format_exception(args.exc_type, args.exc_value, args.exc_traceback))
            )
        except Exception:  # noqa: BLE001
            old_hooks[1](args)

    def _unraisable_hook(u):
        # "Exception ignored in: ..." (a __del__, a weakref callback): whole on disk.
        try:
            import traceback

            head = "%s: %r\n" % (u.err_msg or "Exception ignored in", u.object)
            t_err.write_block(head + "".join(
                traceback.format_exception(u.exc_type, u.exc_value, u.exc_traceback)))
        except Exception:  # noqa: BLE001
            old_hooks[2](u)

    sys.excepthook, threading.excepthook = _excepthook, _thread_hook
    sys.unraisablehook = _unraisable_hook
    server = None
    if socket_path:
        server = LogServer(ring, socket_path)
        if not server.start():
            err_msg = server.error
            server = None
            msg = "[loglines] log socket failed to start: %s (%s)\n" % (socket_path, err_msg)
            with t_err._lock:
                t_err._line(msg)  # ring + disk once
            if not _is_file(err, disk_path):  # fd 2 that IS the disk log would repeat it
                try:
                    err.write(msg)
                except (OSError, ValueError):
                    pass

    def uninstall() -> None:
        if server is not None:
            server.close()
        if sys.excepthook is _excepthook:
            sys.excepthook = old_hooks[0]
        if threading.excepthook is _thread_hook:
            threading.excepthook = old_hooks[1]
        if sys.unraisablehook is _unraisable_hook:
            sys.unraisablehook = old_hooks[2]
        t_err.close_disk()
        if sys.stderr is t_err:
            sys.stderr = err
        if sys.stdout is t_out:
            sys.stdout = out

    return ring, server, uninstall
