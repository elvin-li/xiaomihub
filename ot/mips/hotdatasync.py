#!/usr/bin/env python3
"""Native Python replacement for vendor `hotdatasync_secondary` (`v3.4`).

Runs over the shared `MipsBusClient` (`xh-mips-bus`) without spawning `qemu-arm`
or an extra MQTT connection, persisting incoming `local/hotDataSync/sync2`
patches to `<data_dir>/local/hotdatasync/hot_data_v2.db` via a single
coalescing SQLite WAL writer thread.

Before enabling native mode at startup (or after an OTA update changes
`/usr/bin/hotdatasync_secondary`), `probe_hotdatasync_compat()` inspects the
vendor ELF markers and caches the check by SHA-256; if a future OTA changes the
protocol incompatibly, `central_pack_runtime` automatically falls back to
spawning the vendor binary inside chroot.
"""
from __future__ import annotations

import contextlib
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import sys
import threading
import time

ROOT = Path((os.environ.get("XIAOMIHUB_ROOT") or "").strip() or Path(__file__).resolve().parents[2])
for _p in (ROOT / "lib", ROOT / "ot", ROOT):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from loglimit import RateLimitedLog, flush_all, write_line
import runtime
from wire import mips as mips_wire

from ot.mips.bus import MipsBusClient
from ot.mips.compat import invalidate_cache_file, probe_cached_elf

SERVICE_NAME = "hotDataSync"
DEFAULT_VERSION = "v3.4"
DEFAULT_DB_NAME = "hot_data_v2.db"

_PROBE_VERSION = 1
_ELF_MAX_BYTES = 2 * 1024 * 1024
_CACHE_MAX_BYTES = 8 * 1024
_CACHE_NAME = ".xh_hdsync_compat.json"
_ERR_INVALID_PARAMS = -10002
_ERR_DB_ERROR = -10003
_MAX_PENDING_WAITERS = 512
_RETRY_SLEEP_S = 0.5
_MAX_CONSECUTIVE_DB_FAILS = 20

_DC_SLOTS = runtime.DC_SLOTS
_TABLE_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_VERSION_RE = re.compile(rb"v\d+\.\d+(?:\.\d+)?")

_HOTDATASYNC_TOPICS: tuple[str, ...] = (
    "local/hotDataSync/getServiceReady",
    "local/hotDataSync/getServiceStatus",
    "local/hotDataSync/getSecondaryReady",
    "local/hotDataSync/sync2",
)

_REQUIRED_ELF_MARKERS: tuple[bytes, ...] = (
    b"local/hotDataSync/sync2",
    b"local/hotDataSync/getSecondaryReady",
    b"master/hotDataSync/secondaryReady",
    b"local/central/selfRoleChange",
    b"hot_data_v2.db",
    b"PRAGMA journal_mode=WAL;",
    b"replace",
    b"change",
    b"delete",
    b"apiLevel",
)
_INCOMPAT_ELF_MARKERS: tuple[bytes, ...] = (
    b"local/hotDataSync/sync3",
    b"hot_data_v3.db",
)


def log(msg: str) -> None:
    write_line(sys.stderr, f"[mips-hdsync] {msg}\n")


_log_limited = RateLimitedLog(log, burst=5, window=60.0)


@dataclass(frozen=True, **_DC_SLOTS)
class HotDataSyncCompat:
    """Extracted protocol parameters from vendor `hotdatasync_secondary`."""

    version: str = DEFAULT_VERSION
    db_name: str = DEFAULT_DB_NAME
    source: str = "default"


def invalidate_compat_cache(data_dir: Path) -> None:
    """Remove cached ``hotdatasync_secondary`` compatibility result if present."""
    invalidate_cache_file(data_dir, _CACHE_NAME)


def inspect_hotdatasync_elf(elf_bytes: bytes) -> tuple[bool, HotDataSyncCompat, str]:
    """Validate `hotdatasync_secondary` ELF protocol markers statically."""
    if len(elf_bytes) < 64 or elf_bytes[:4] != b"\x7fELF":
        return False, HotDataSyncCompat(), "not an ELF binary"

    for incompat in _INCOMPAT_ELF_MARKERS:
        if incompat in elf_bytes:
            return False, HotDataSyncCompat(), f"unsupported marker {incompat.decode('ascii', 'replace')}"

    missing = [m.decode("ascii", "replace") for m in _REQUIRED_ELF_MARKERS if m not in elf_bytes]
    if missing:
        return False, HotDataSyncCompat(), f"missing protocol markers: {', '.join(missing[:3])}"

    version = DEFAULT_VERSION
    anchor = elf_bytes.find(b"hotDataSync")
    if anchor >= 0:
        win_start = max(0, anchor - 128)
        win_end = min(len(elf_bytes), anchor + 256)
        m = _VERSION_RE.search(elf_bytes[win_start:win_end])
        if m is not None:
            version = m.group(0).decode("ascii", "replace")
    if version == DEFAULT_VERSION:
        for m in _VERSION_RE.finditer(elf_bytes):
            cand = m.group(0).decode("ascii", "replace")
            if not cand.startswith("v1.") and not cand.startswith("v2."):
                version = cand
                break

    return True, HotDataSyncCompat(version=version, db_name=DEFAULT_DB_NAME, source="elf"), "elf ok"


def probe_hotdatasync_compat(rootfs: Path, data_dir: Path) -> tuple[bool, HotDataSyncCompat, str]:
    """Check whether native ``HotDataSyncSecondaryHandler`` is compatible with vendor rootfs."""
    return probe_cached_elf(
        rootfs / "usr" / "bin" / "hotdatasync_secondary",
        data_dir,
        cache_name=_CACHE_NAME,
        probe_version=_PROBE_VERSION,
        max_bytes=_ELF_MAX_BYTES,
        cache_max_bytes=_CACHE_MAX_BYTES,
        env_var="XH_NATIVE_HOTDATASYNC",
        default_spec=HotDataSyncCompat(source="env"),
        inspect_fn=inspect_hotdatasync_elf,
        decode_cache_fn=lambda cached: HotDataSyncCompat(
            version=str(cached.get("version") or DEFAULT_VERSION),
            db_name=str(cached.get("db_name") or DEFAULT_DB_NAME),
            source="cache",
        ),
        encode_cache_fn=lambda spec: {"version": spec.version, "db_name": spec.db_name},
        label="hotdatasync_secondary",
    )


@dataclass(**_DC_SLOTS)
class _TablePatch:
    """Normalized patch operations for a single SQLite key-value table."""

    replace: dict[str, str] | None = None
    change: dict[str, str] | None = None
    delete: set[str] | None = None


def _valid_table_name(name: object) -> bool:
    return (
        isinstance(name, str)
        and bool(_TABLE_RE.fullmatch(name))
        and not name.lower().startswith("sqlite_")
    )


def _encode_value(val: object) -> str:
    return json.dumps(val, separators=(",", ":"), ensure_ascii=False)


def parse_sync2_payload(raw_bytes: bytes) -> tuple[bool, dict[str, _TablePatch]] | tuple[None, str]:
    """Validate and normalize a `local/hotDataSync/sync2` JSON payload.

    Returns ``(clear, tables)`` on success or ``(None, error_message)`` on invalid input.
    """
    try:
        root = json.loads(raw_bytes.decode("utf-8", "replace"))
    except Exception:
        return None, "Invalid payload"
    if not isinstance(root, dict):
        return None, "Invalid payload"

    clear_val = False
    if "clear" in root:
        raw_clear = root["clear"]
        if not isinstance(raw_clear, bool):
            return None, "Invalid clear field"
        clear_val = raw_clear

    tables: dict[str, _TablePatch] = {}
    if "data" in root:
        raw_data = root["data"]
        if not isinstance(raw_data, dict):
            return None, "Invalid data field"
        for tbl_name, raw_tbl in raw_data.items():
            if not _valid_table_name(tbl_name) or not isinstance(raw_tbl, dict):
                return None, "Invalid data field"

            rep_map: dict[str, str] | None = None
            raw_rep = raw_tbl.get("replace")
            if raw_rep is not None:
                if not isinstance(raw_rep, dict):
                    return None, "Invalid data field"
                if raw_rep:
                    rep_map = {}
                    for k, v in raw_rep.items():
                        if not isinstance(k, str):
                            return None, "Invalid data field"
                        rep_map[k] = _encode_value(v)

            if rep_map is not None:
                tables[tbl_name] = _TablePatch(replace=rep_map)
                continue

            chg_map: dict[str, str] | None = None
            raw_chg = raw_tbl.get("change")
            if raw_chg is not None:
                if not isinstance(raw_chg, dict):
                    return None, "Invalid data field"
                if raw_chg:
                    chg_map = {}
                    for k, v in raw_chg.items():
                        if not isinstance(k, str):
                            return None, "Invalid data field"
                        chg_map[k] = _encode_value(v)

            del_set: set[str] | None = None
            raw_del = raw_tbl.get("delete")
            if raw_del is not None:
                if not isinstance(raw_del, list):
                    return None, "Invalid data field"
                if raw_del:
                    del_set = set()
                    for k in raw_del:
                        if not isinstance(k, str):
                            return None, "Invalid data field"
                        del_set.add(k)
                        if chg_map is not None:
                            chg_map.pop(k, None)

            if chg_map or del_set:
                tables[tbl_name] = _TablePatch(
                    change=chg_map or None,
                    delete=del_set or None,
                )

    return clear_val, tables


def _merge_batch(
    dst_clear: bool,
    dst_tables: dict[str, _TablePatch],
    src_clear: bool,
    src_tables: dict[str, _TablePatch],
) -> tuple[bool, dict[str, _TablePatch]]:
    """Merge newer patch `(src_clear, src_tables)` on top of older `(dst_clear, dst_tables)`."""
    if src_clear:
        dst_clear = True
        dst_tables.clear()

    for tbl, sop in src_tables.items():
        if sop.replace is not None:
            dst_tables[tbl] = _TablePatch(replace=dict(sop.replace))
            continue

        dop = dst_tables.get(tbl)
        if dop is None:
            dst_tables[tbl] = _TablePatch(
                change=dict(sop.change) if sop.change else None,
                delete=set(sop.delete) if sop.delete else None,
            )
            continue

        if dop.replace is not None:
            if sop.delete:
                for k in sop.delete:
                    dop.replace.pop(k, None)
            if sop.change:
                dop.replace.update(sop.change)
            continue

        if sop.delete:
            if dop.delete is None:
                dop.delete = set(sop.delete)
            else:
                dop.delete.update(sop.delete)
            if dop.change:
                for k in sop.delete:
                    dop.change.pop(k, None)

        if sop.change:
            if dop.change is None:
                dop.change = dict(sop.change)
            else:
                dop.change.update(sop.change)
            if dop.delete:
                for k in sop.change:
                    dop.delete.discard(k)

    return dst_clear, dst_tables


class HotDataSyncSecondaryHandler:
    """Native `hotDataSync` secondary (`v3.4`) over shared `MipsBusClient`."""

    def __init__(
        self,
        bus: MipsBusClient,
        data_dir: Path,
        *,
        version: str = DEFAULT_VERSION,
        db_name: str = DEFAULT_DB_NAME,
    ) -> None:
        self.bus = bus
        self.data_dir = Path(data_dir)
        self.version = version or DEFAULT_VERSION
        self.db_name = db_name or DEFAULT_DB_NAME
        self._db_dir = self.data_dir / "local" / "hotdatasync"
        self._db_path = self._db_dir / self.db_name

        self._lock = threading.Lock()
        self._cond = threading.Condition(self._lock)
        self._enabled = False
        self._stopping = False
        self._pending_has_data = False
        self._pending_clear = False
        self._pending_tables: dict[str, _TablePatch] = {}
        self._pending_waiters: list[tuple[int, mips_wire.MipsMessage]] = []
        self._writer_gen = 0
        self._active_gen = 0
        self._writer_thread: threading.Thread | None = None
        self._conn: sqlite3.Connection | None = None
        self._known_tables: set[str] = set()

    def attach(self) -> None:
        for topic in _HOTDATASYNC_TOPICS:
            self.bus.register_topic(topic, self.handle, subscribe=False)
        self.bus.register_on_connect(self._on_connect)

    def _on_connect(self, _conn_stop: threading.Event) -> None:
        with self._lock:
            enabled = self._enabled
        if enabled:
            self._publish_ready()

    def _publish_ready(self) -> None:
        self.bus.publish_mips("local/hotDataSync/serviceReady", "{}")
        self.bus.publish_mips("local/hotDataSync/serviceStatusChange", '{"resourceSynced":true}')
        self.bus.publish_mips("master/hotDataSync/secondaryReady", '{"apiLevel":1}')
        log(f"hotDataSync secondary ready ({self.version}, db={self._db_path.name})")

    def _open_db(self) -> sqlite3.Connection:
        self._db_dir.mkdir(parents=True, exist_ok=True)
        last_exc: Exception | None = None
        for attempt in range(2):
            conn: sqlite3.Connection | None = None
            try:
                conn = sqlite3.connect(
                    str(self._db_path),
                    isolation_level=None,
                    timeout=5.0,
                    check_same_thread=False,
                )
                row = conn.execute("PRAGMA integrity_check;").fetchone()
                if row is None or str(row[0]).lower() != "ok":
                    raise sqlite3.DatabaseError(f"integrity_check returned {row!r}")
                conn.execute("PRAGMA journal_mode=WAL;")
                conn.execute("PRAGMA wal_autocheckpoint=500;")
                conn.execute("PRAGMA synchronous=FULL;")
                rows = conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%';"
                ).fetchall()
                self._known_tables = {str(r[0]) for r in rows if r and _valid_table_name(str(r[0]))}
                return conn
            except sqlite3.DatabaseError as exc:
                last_exc = exc
                if conn is not None:
                    with contextlib.suppress(sqlite3.Error):
                        conn.close()
                if attempt == 0:
                    log(f"integrity_check failed ({exc}); recreating {self._db_path.name}")
                    for suffix in ("", "-wal", "-shm"):
                        with contextlib.suppress(OSError):
                            Path(f"{self._db_path}{suffix}").unlink(missing_ok=True)
        raise last_exc if last_exc is not None else sqlite3.DatabaseError("failed to open hot_data db")

    def _close_db(self) -> None:
        conn = self._conn
        self._conn = None
        self._known_tables.clear()
        if conn is not None:
            with contextlib.suppress(sqlite3.Error):
                conn.close()

    def _reply_waiters_ok(self, waiters: list[tuple[int, mips_wire.MipsMessage]], gen: int) -> None:
        for wgen, wmsg in waiters:
            if wgen == gen:
                self.bus.reply(wmsg, '{"result":true}')
            else:
                self.bus.reply_error(wmsg, _ERR_DB_ERROR, "Writer generation superseded")

    def _reply_waiters_error(
        self,
        waiters: list[tuple[int, mips_wire.MipsMessage]],
        code: int,
        message: str,
    ) -> None:
        for _wgen, wmsg in waiters:
            self.bus.reply_error(wmsg, code, message)

    def _apply_batch(
        self,
        conn: sqlite3.Connection,
        clear_all: bool,
        tables: dict[str, _TablePatch],
    ) -> bool:
        """Apply batch atomically inside a transaction; return True if VACUUM is needed."""
        need_vacuum = False
        conn.execute("BEGIN;")
        try:
            if clear_all:
                for old_tbl in list(self._known_tables):
                    conn.execute(f'DROP TABLE IF EXISTS "{old_tbl}";')
                self._known_tables.clear()
                need_vacuum = True

            for tbl, op in tables.items():
                if tbl not in self._known_tables:
                    conn.execute(f'CREATE TABLE IF NOT EXISTS "{tbl}"(key CHAR PRIMARY KEY, value CHAR NOT NULL);')
                    self._known_tables.add(tbl)
                if op.replace is not None:
                    conn.execute(f'DELETE FROM "{tbl}";')
                    need_vacuum = True
                    if op.replace:
                        conn.executemany(
                            f'REPLACE INTO "{tbl}" (key,value) VALUES (?,?);',
                            op.replace.items(),
                        )
                else:
                    if op.delete:
                        conn.executemany(
                            f'DELETE FROM "{tbl}" WHERE key=?;',
                            ((k,) for k in op.delete),
                        )
                    if op.change:
                        conn.executemany(
                            f'REPLACE INTO "{tbl}" (key,value) VALUES (?,?);',
                            op.change.items(),
                        )
            conn.execute("COMMIT;")
        except Exception:
            with contextlib.suppress(sqlite3.Error):
                conn.execute("ROLLBACK;")
            raise
        return need_vacuum

    def _writer_loop(self, my_gen: int) -> None:
        fails = 0
        try:
            while True:
                with self._cond:
                    while (
                        not self._pending_has_data
                        and not self._stopping
                        and self._writer_gen == my_gen
                    ):
                        self._cond.wait()
                    if self._writer_gen != my_gen:
                        return
                    if not self._pending_has_data and self._stopping:
                        return
                    clear_all = self._pending_clear
                    tables = self._pending_tables
                    waiters = self._pending_waiters
                    self._pending_has_data = False
                    self._pending_clear = False
                    self._pending_tables = {}
                    self._pending_waiters = []
                    conn = self._conn

                if conn is None:
                    if self._stopping:
                        self._reply_waiters_error(waiters, _ERR_DB_ERROR, "Database unavailable")
                        return
                    try:
                        conn = self._open_db()
                        with self._cond:
                            if self._writer_gen != my_gen:
                                with contextlib.suppress(sqlite3.Error):
                                    conn.close()
                                self._reply_waiters_error(waiters, _ERR_DB_ERROR, "Database unavailable")
                                return
                            self._conn = conn
                    except Exception as exc:
                        fails += 1
                        _log_limited(f"hdsync open failed: {exc!r}")
                        self._reply_waiters_error(waiters, _ERR_DB_ERROR, "Database unavailable")
                        with self._cond:
                            self._requeue_failed_locked(clear_all, tables)
                            if self._stopping and fails >= _MAX_CONSECUTIVE_DB_FAILS:
                                return
                        time.sleep(_RETRY_SLEEP_S)
                        continue

                try:
                    need_vacuum = self._apply_batch(conn, clear_all, tables)
                    fails = 0
                except sqlite3.Error as exc:
                    fails += 1
                    _log_limited(f"Failed to write base patch to db, retry ({exc})")
                    self._reply_waiters_error(waiters, _ERR_DB_ERROR, f"Database commit failed: {exc}")
                    with self._cond:
                        self._requeue_failed_locked(clear_all, tables)
                        if self._stopping and fails >= _MAX_CONSECUTIVE_DB_FAILS:
                            return
                    if fails >= 3:
                        self._close_db()
                    time.sleep(_RETRY_SLEEP_S)
                    continue

                # Acknowledge durability ONLY after SQLite COMMIT succeeded.
                self._reply_waiters_ok(waiters, my_gen)
                if need_vacuum and not self._stopping:
                    with contextlib.suppress(sqlite3.Error):
                        conn.execute("VACUUM;")
        finally:
            remaining: list[tuple[int, mips_wire.MipsMessage]] = []
            with self._cond:
                if self._pending_waiters:
                    keep: list[tuple[int, mips_wire.MipsMessage]] = []
                    for item in self._pending_waiters:
                        if item[0] == my_gen:
                            remaining.append(item)
                        else:
                            keep.append(item)
                    self._pending_waiters = keep
                is_owner = self._writer_gen == my_gen
                if is_owner:
                    self._active_gen = 0
                    self._writer_thread = None
            if remaining:
                self._reply_waiters_error(remaining, _ERR_DB_ERROR, "Service stopping")
            if is_owner:
                self._close_db()
            flush_all()

    def _requeue_failed_locked(self, old_clear: bool, old_tables: dict[str, _TablePatch]) -> None:
        if self._pending_clear:
            return
        merged_clear, merged_tables = _merge_batch(
            old_clear,
            old_tables,
            self._pending_clear,
            self._pending_tables,
        )
        self._pending_clear = merged_clear
        self._pending_tables = merged_tables
        self._pending_has_data = bool(merged_clear or merged_tables)

    def set_enabled(self, enabled: bool) -> None:
        if enabled:
            shutil.rmtree(self.data_dir / "local" / "hot_data", ignore_errors=True)
            with self._cond:
                if self._enabled and self._writer_thread is not None and self._writer_thread.is_alive():
                    return
                if (self._writer_thread is not None and self._writer_thread.is_alive()) or self._active_gen != 0:
                    _log_limited("previous hdsync writer thread still alive; refusing concurrent start")
                    return
                self._stopping = False
                self._enabled = True
                if self._conn is None:
                    self._conn = self._open_db()
                self._writer_gen += 1
                my_gen = self._writer_gen
                self._active_gen = my_gen
                t = threading.Thread(
                    target=self._writer_loop,
                    args=(my_gen,),
                    name="xh-hdsync-writer",
                    daemon=True,
                )
                self._writer_thread = t
                t.start()
            if self.bus.subscribe_dynamic(_HOTDATASYNC_TOPICS) and self.bus.is_connected():
                self._publish_ready()
            return

        with self._cond:
            was_enabled = self._enabled
            self._enabled = False
            self._stopping = True
            writer = self._writer_thread
            conn = self._conn
            dropped_waiters = self._pending_waiters
            self._pending_waiters = []
            self._cond.notify_all()

        if dropped_waiters:
            self._reply_waiters_error(dropped_waiters, _ERR_DB_ERROR, "Service stopping")
        if conn is not None:
            with contextlib.suppress(sqlite3.Error):
                conn.interrupt()
        if self.bus.unsubscribe_dynamic(_HOTDATASYNC_TOPICS) and was_enabled and self.bus.is_connected():
            log("hotDataSync secondary unsubscribed for role transition")
        if writer is not None:
            writer.join(timeout=3.0)
            if writer.is_alive():
                _log_limited("hdsync writer thread did not exit within timeout; retaining DB ownership")
                return
        with self._cond:
            if self._writer_thread is writer:
                self._writer_thread = None
                self._active_gen = 0
        self._close_db()

    def close(self) -> None:
        self.set_enabled(False)
        flush_all()

    def handle(self, topic: str, msg: mips_wire.MipsMessage) -> None:
        with self._lock:
            enabled = self._enabled
        if not enabled:
            return
        if topic == "local/hotDataSync/getServiceReady":
            self.bus.reply(msg, '{"result":true}')
            return
        if topic == "local/hotDataSync/getServiceStatus":
            self.bus.reply(msg, f'{{"version":"{self.version}","resourceSynced":true}}')
            return
        if topic == "local/hotDataSync/getSecondaryReady":
            self.bus.reply(msg, '{"apiLevel":1}')
            return
        if topic != "local/hotDataSync/sync2":
            return

        parsed = parse_sync2_payload(msg.payload)
        if parsed[0] is None:
            self.bus.reply_error(msg, _ERR_INVALID_PARAMS, parsed[1])
            return
        clear_val, tables = parsed
        with self._cond:
            if not self._enabled or self._stopping:
                self.bus.reply_error(msg, _ERR_DB_ERROR, "Service stopping")
                return
            if self._conn is None or self._writer_thread is None or not self._writer_thread.is_alive():
                self.bus.reply_error(msg, _ERR_DB_ERROR, "Database unavailable")
                return
            if not clear_val and not tables:
                no_op = True
            else:
                if len(self._pending_waiters) >= _MAX_PENDING_WAITERS:
                    self.bus.reply_error(msg, _ERR_DB_ERROR, "Sync queue full")
                    return
                no_op = False
                self._pending_clear, self._pending_tables = _merge_batch(
                    self._pending_clear,
                    self._pending_tables,
                    clear_val,
                    tables,
                )
                self._pending_has_data = True
                self._pending_waiters.append((self._writer_gen, msg))
                self._cond.notify()
        if no_op:
            self.bus.reply(msg, '{"result":true}')
