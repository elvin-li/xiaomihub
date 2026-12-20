"""Multi-proxy ESPHome Native API (:6053) Bluetooth Proxy pool for XiaomiHub.

Provides:
  - Persistent connections to up to 16 ESPHome `bluetooth_proxy` nodes with
    jittered exponential backoff and per-proxy circuit breakers.
  - Shared `0xFE95` MiBeacon & `0x1828` Mesh GATT Proxy discovery across all proxies.
  - Active GATT Proxy (`0x1828` -> `0x2ADD`/`0x2ADE`) and `0xFE95` provisioning
    sessions over ESPHome `:6053` with HCI `0x3E` retry & 12 ms chunk pacing.
"""
from __future__ import annotations

import asyncio
import contextlib
import math
import random
import sys
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from enum import Enum

_DC_SLOTS = {"slots": True} if sys.version_info >= (3, 10) else {}

from .api import (
    BLE_HCI_ERR_CONN_FAIL_TO_ESTABLISH,
    EspHomeApiError,
    EspHomeProxyClient,
    GattCharacteristic,
    ParsedBleAdv,
    _log,
    finish_cleanup,
    mac_str_to_int,
)

PROXY_DATA_IN_UUID = "00002add-0000-1000-8000-00805f9b34fb"
PROXY_DATA_OUT_UUID = "00002ade-0000-1000-8000-00805f9b34fb"
PROV_VERSION_UUID = "00000004-0000-1000-8000-00805f9b34fb"
PROV_CONTROL_UUID = "00000010-0000-1000-8000-00805f9b34fb"
PROV_SECURE_AUTH_UUID = "00000016-0000-1000-8000-00805f9b34fb"
_GATT_CHUNK_PACE_S = 0.012
_MAX_MISMATCHED_NIDS = 16
_MAX_CONCURRENT_ADV_PROXIES = 2
_ADV_TX_STAGGER_S = 0.025
_ADV_TX_GRACE_S = 0.15
_CLUSTER_HYSTERESIS = 12.0
_CLUSTER_MIN_HOLD_S = 60.0
_PREFERRED_HEALTH_MIN = 60.0
_STABLE_CONN_WINDOW_S = 30.0
_MAX_BACKOFF_EXPONENT = 64
_DISCONNECTED = object()


async def _await_while_connected(aw, disc_ev: asyncio.Event, client: EspHomeProxyClient):
    """Await `aw` unless `disc_ev` fires or `client` disconnects first."""
    if disc_ev.is_set() or not client.connected:
        if asyncio.iscoroutine(aw):
            aw.close()
        return _DISCONNECTED
    getter = asyncio.ensure_future(aw)
    waiter = asyncio.ensure_future(disc_ev.wait())
    try:
        await asyncio.wait({getter, waiter}, return_when=asyncio.FIRST_COMPLETED)
        if getter.done():
            return getter.result()
        return _DISCONNECTED
    finally:
        for task in (getter, waiter):
            if not task.done():
                task.cancel()
        await asyncio.gather(getter, waiter, return_exceptions=True)


class ConnectionBackoff:
    """Jittered exponential backoff helper."""

    __slots__ = ("initial", "multiplier", "maximum", "jitter", "_attempts", "_next_ts")

    def __init__(self, initial: float = 2.0, multiplier: float = 1.6, maximum: float = 45.0, jitter: float = 0.25) -> None:
        self.initial = float(initial)
        self.multiplier = float(multiplier)
        self.maximum = float(maximum)
        self.jitter = float(jitter)
        self._attempts = 0
        self._next_ts = 0.0

    def reset(self) -> None:
        self._attempts = 0
        self._next_ts = 0.0

    def ready(self, now: float | None = None) -> bool:
        return (time.monotonic() if now is None else now) >= self._next_ts

    def remaining(self, now: float | None = None) -> float:
        rem = self._next_ts - (time.monotonic() if now is None else now)
        return rem if rem > 0.0 else 0.0

    def schedule_failure(self, now: float | None = None) -> float:
        cur = time.monotonic() if now is None else now
        exp = min(self._attempts, _MAX_BACKOFF_EXPONENT)
        try:
            raw = self.initial * (self.multiplier ** exp)
        except OverflowError:
            raw = self.maximum
        if not math.isfinite(raw):
            raw = self.maximum
        base = min(self.maximum, max(0.0, raw))
        if self._attempts < _MAX_BACKOFF_EXPONENT:
            self._attempts += 1
        jit = max(0.0, self.jitter)
        delay = base * (1.0 + random.uniform(-jit, jit))
        max_delay = max(0.2, self.maximum * (1.0 + jit))
        if not math.isfinite(delay):
            delay = max_delay
        delay = min(max_delay, max(0.2, delay))
        self._next_ts = cur + delay
        return delay


class BreakerState(str, Enum):
    CLOSED = "closed"
    OPEN = "open"
    HALF_OPEN = "half_open"


class ProxyCircuitBreaker:
    """Per-proxy circuit breaker preventing flapping proxy thrashing."""

    __slots__ = (
        "failure_threshold",
        "recovery_s",
        "state",
        "consecutive_failures",
        "_opened_at",
        "_half_open_in_flight",
        "_half_open_gen",
        "_half_open_owner",
    )

    def __init__(self, failure_threshold: int = 3, recovery_s: float = 60.0) -> None:
        self.failure_threshold = max(1, int(failure_threshold))
        self.recovery_s = max(5.0, float(recovery_s))
        self.state = BreakerState.CLOSED
        self.consecutive_failures = 0
        self._opened_at = 0.0
        self._half_open_in_flight = False
        self._half_open_gen = 0
        self._half_open_owner: int | None = None

    def acquire(self, now: float | None = None) -> tuple[bool, int | None]:
        """Try to acquire permission to connect; returns `(allowed, half_open_owner)`."""
        cur = time.monotonic() if now is None else now
        if self.state is BreakerState.CLOSED:
            return True, None
        if self.state is BreakerState.OPEN:
            if (cur - self._opened_at) >= self.recovery_s:
                self.state = BreakerState.HALF_OPEN
                self._half_open_gen += 1
                self._half_open_owner = self._half_open_gen
                self._half_open_in_flight = True
                return True, self._half_open_owner
            return False, None
        if not self._half_open_in_flight:
            self._half_open_gen += 1
            self._half_open_owner = self._half_open_gen
            self._half_open_in_flight = True
            return True, self._half_open_owner
        return False, None

    def allow(self, now: float | None = None) -> bool:
        return self.acquire(now)[0]

    def release_half_open(self, owner: int | None) -> bool:
        """Release a half-open probe slot only if still owned by `owner`."""
        if (
            owner is None
            or self.state is not BreakerState.HALF_OPEN
            or not self._half_open_in_flight
            or self._half_open_owner != owner
        ):
            return False
        self._half_open_in_flight = False
        self._half_open_owner = None
        return True

    def record_success(self, owner: int | None = None) -> None:
        if (
            self.state is BreakerState.HALF_OPEN
            and owner is not None
            and self._half_open_owner is not None
            and owner != self._half_open_owner
        ):
            return
        self.consecutive_failures = 0
        self.state = BreakerState.CLOSED
        self._half_open_in_flight = False
        self._half_open_owner = None

    def record_failure(self, now: float | None = None, owner: int | None = None) -> bool:
        if (
            self.state is BreakerState.HALF_OPEN
            and owner is not None
            and self._half_open_owner is not None
            and owner != self._half_open_owner
        ):
            return False
        cur = time.monotonic() if now is None else now
        self.consecutive_failures += 1
        self._half_open_in_flight = False
        self._half_open_owner = None
        if self.state is BreakerState.HALF_OPEN or self.consecutive_failures >= self.failure_threshold:
            tripped = self.state is not BreakerState.OPEN
            self.state = BreakerState.OPEN
            self._opened_at = cur
            return tripped
        return False

    def remaining(self, now: float | None = None) -> float:
        if self.state is not BreakerState.OPEN:
            return 0.0
        rem = (self._opened_at + self.recovery_s) - (time.monotonic() if now is None else now)
        return rem if rem > 0.0 else 0.0


@dataclass(frozen=True, **_DC_SLOTS)
class EspHomeProxyEntry:
    """Sanitized ESPHome proxy endpoint definition."""

    host: str
    port: int = 6053
    noise_psk: str = ""
    name: str = ""

    @property
    def key(self) -> str:
        return f"{self.host}:{self.port}"


@dataclass(frozen=True, **_DC_SLOTS)
class EspHomeGattTarget:
    """Candidate BLE target heard via an ESPHome proxy node."""

    proxy_key: str
    mac: str
    address_type: int = 0


@dataclass(**_DC_SLOTS)
class ProxyHealth:
    """Per-proxy EWMA latency and operation success/error health tracker."""

    gatt_tx_ok: int = 0
    gatt_tx_err: int = 0
    adv_tx_ok: int = 0
    adv_tx_err: int = 0
    ema_rtt_ms: float | None = None
    connect_ok: int = 0
    connect_err: int = 0

    def update_rtt(self, rtt_ms: float | None) -> None:
        if rtt_ms is None:
            return
        sample = max(0.0, float(rtt_ms))
        self.ema_rtt_ms = sample if self.ema_rtt_ms is None else (0.7 * self.ema_rtt_ms + 0.3 * sample)

    def record_connect(self, ok: bool, rtt_ms: float | None = None) -> None:
        if ok:
            self.connect_ok += 1
            self.update_rtt(rtt_ms)
        else:
            self.connect_err += 1

    def record_gatt(self, ok: bool) -> None:
        if ok:
            self.gatt_tx_ok += 1
        else:
            self.gatt_tx_err += 1

    def record_adv(self, ok: bool) -> None:
        if ok:
            self.adv_tx_ok += 1
        else:
            self.adv_tx_err += 1

    def score(self, rtt_ms: float | None, free_slots: int, reported: bool) -> float:
        eff_rtt = max(0.0, float(rtt_ms)) if rtt_ms is not None else (
            self.ema_rtt_ms if self.ema_rtt_ms is not None else 50.0
        )
        rtt_pen = min(40.0, eff_rtt * 0.2)
        slot_adj = (min(int(free_slots), 3) * 3.0 if free_slots > 0 else -40.0) if reported else 0.0
        total_ops = (
            self.gatt_tx_ok
            + self.gatt_tx_err
            + self.adv_tx_ok
            + self.adv_tx_err
            + self.connect_ok
            + self.connect_err
        )
        total_errs = self.gatt_tx_err + self.adv_tx_err + self.connect_err
        err_pen = (40.0 * (total_errs / (total_ops + 2.0))) if total_ops > 0 else 0.0
        return 100.0 - rtt_pen + slot_adj - err_pen

    def snapshot(self) -> dict[str, object]:
        return {
            "gatt_tx_ok": self.gatt_tx_ok,
            "gatt_tx_err": self.gatt_tx_err,
            "adv_tx_ok": self.adv_tx_ok,
            "adv_tx_err": self.adv_tx_err,
            "ema_rtt_ms": round(self.ema_rtt_ms, 2) if self.ema_rtt_ms is not None else None,
            "connect_ok": self.connect_ok,
            "connect_err": self.connect_err,
        }


@dataclass(**_DC_SLOTS)
class _ProxySlot:
    entry: EspHomeProxyEntry
    client: EspHomeProxyClient
    backoff: ConnectionBackoff = field(default_factory=ConnectionBackoff)
    breaker: ProxyCircuitBreaker = field(default_factory=ProxyCircuitBreaker)
    health: ProxyHealth = field(default_factory=ProxyHealth)
    task: asyncio.Task | None = None
    last_error: str = ""


class EspHomeScannerPool:
    """Manages connections, BLE scanning, and GATT proxy sessions across ESPHome nodes."""

    __slots__ = (
        "_on_adv",
        "_slots",
        "_notify_handlers",
        "_ble_disc_events",
        "_wake_ev",
        "_stop_ev",
        "_stop",
        "_adv_tx_count",
        "_cluster_primary",
        "_cluster_secondary",
        "_cluster_changed_at",
        "_stable_conn_s",
        "mismatched_network_ids",
    )

    def __init__(
        self,
        *,
        on_adv: Callable[[str, ParsedBleAdv], None] | None = None,
    ) -> None:
        self._on_adv = on_adv
        self._slots: dict[str, _ProxySlot] = {}
        self._notify_handlers: dict[tuple[str, int, int], Callable[[bytes], None]] = {}
        self._ble_disc_events: dict[tuple[str, int], asyncio.Event] = {}
        self._wake_ev: asyncio.Event | None = None
        self._stop_ev: asyncio.Event | None = None
        self._stop = False
        self._adv_tx_count = 0
        self._cluster_primary = ""
        self._cluster_secondary = ""
        self._cluster_changed_at: float | None = None
        self._stable_conn_s = _STABLE_CONN_WINDOW_S
        self.mismatched_network_ids: dict[str, str] = {}

    @property
    def supports_adv_tx(self) -> bool:
        return any(s.client.connected and s.client.supports_adv_tx for s in self._slots.values())

    def record_mismatched_network_id(self, nid_hex: str, source: str = "") -> None:
        clean = str(nid_hex or "").strip().lower()
        if not clean:
            return
        if clean not in self.mismatched_network_ids and len(self.mismatched_network_ids) >= _MAX_MISMATCHED_NIDS:
            self.mismatched_network_ids.pop(next(iter(self.mismatched_network_ids)), None)
        self.mismatched_network_ids[clean] = source

    def stats(self) -> tuple[int, int, int, int]:
        """Return `(configured, connected, conflict, adv_tx)` counters."""
        cfg_n = len(self._slots)
        conn_n = 0
        conf_n = 0
        for s in self._slots.values():
            if s.client.connected:
                conn_n += 1
            if s.client.subscription_conflict:
                conf_n += 1
        return cfg_n, conn_n, conf_n, self._adv_tx_count

    def _wake(self) -> None:
        if self._wake_ev is not None:
            self._wake_ev.set()

    def _schedule_close(self, client: EspHomeProxyClient) -> None:
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return
        task = loop.create_task(client.close(), name=f"esphome-drop-{client.name}")

        def _done(t: asyncio.Task) -> None:
            if not t.cancelled():
                with contextlib.suppress(BaseException):
                    t.exception()

        task.add_done_callback(_done)

    def _drop_slot_state(self, key: str, slot: _ProxySlot) -> None:
        self._wake_proxy_sessions(key)
        for nk in [nk for nk in self._notify_handlers if nk[0] == key]:
            self._notify_handlers.pop(nk, None)
        for bk in [bk for bk in self._ble_disc_events if bk[0] == key]:
            self._ble_disc_events.pop(bk, None)
        if self._cluster_primary == key:
            self._cluster_primary = ""
        if self._cluster_secondary == key:
            self._cluster_secondary = ""
        if slot.task is not None:
            slot.task.cancel()
        self._schedule_close(slot.client)

    def set_proxies(self, entries: list[EspHomeProxyEntry]) -> None:
        desired: dict[str, EspHomeProxyEntry] = {}
        for e in entries[:16]:
            if e.host:
                desired[e.key] = e

        changed = False
        for k in [k for k in self._slots if k not in desired]:
            slot = self._slots.pop(k)
            changed = True
            self._drop_slot_state(k, slot)

        on_adv = self._on_adv
        for k, entry in desired.items():
            old = self._slots.get(k)
            if old is not None and old.entry == entry:
                continue
            changed = True
            if old is not None:
                self._drop_slot_state(k, old)
            client = EspHomeProxyClient(
                entry.host,
                entry.port,
                noise_psk=entry.noise_psk,
                name=entry.name or entry.key,
            )
            if on_adv is not None:

                def _on_raw_adv(
                    _n: str,
                    adv: ParsedBleAdv,
                    pk: str = k,
                    cli: EspHomeProxyClient = client,
                    cb: Callable[[str, ParsedBleAdv], None] = on_adv,
                ) -> None:
                    s = self._slots.get(pk)
                    if s is not None and s.client is cli:
                        cb(pk, adv)

                client._on_raw_adv = _on_raw_adv

            def _on_gatt_notify(
                _n: str,
                addr: int,
                handle: int,
                data: bytes,
                pk: str = k,
                cli: EspHomeProxyClient = client,
            ) -> None:
                s = self._slots.get(pk)
                if s is not None and s.client is cli:
                    self._dispatch_notify_key(pk, addr, handle, data)

            def _on_ble_disc(
                _n: str,
                addr: int,
                err: int,
                pk: str = k,
                cli: EspHomeProxyClient = client,
            ) -> None:
                s = self._slots.get(pk)
                if s is not None and s.client is cli:
                    self._dispatch_ble_disconnect(pk, addr, err)

            client._on_gatt_notify = _on_gatt_notify
            client._on_ble_disconnect = _on_ble_disc
            self._slots[k] = _ProxySlot(entry=entry, client=client)
        if changed:
            self._wake()

    def _dispatch_notify_key(self, key: str, addr: int, handle: int, data: bytes) -> None:
        cb = self._notify_handlers.get((key, addr, handle))
        if cb is not None:
            with contextlib.suppress(Exception):
                cb(data)

    def _dispatch_ble_disconnect(self, key: str, addr: int, _err: int) -> None:
        ev = self._ble_disc_events.get((key, addr))
        if ev is not None:
            ev.set()

    def _wake_proxy_sessions(self, key: str) -> None:
        for (pk, _addr), ev in list(self._ble_disc_events.items()):
            if pk == key:
                ev.set()

    async def _wait_stop(self, timeout_s: float) -> None:
        if self._stop or timeout_s <= 0.0:
            return
        stop_ev = self._stop_ev
        if stop_ev is None:
            await asyncio.sleep(timeout_s)
            return
        with contextlib.suppress(TimeoutError, asyncio.TimeoutError):
            await asyncio.wait_for(stop_ev.wait(), timeout=timeout_s)

    def _supervise_slot_task(self, key: str, slot: _ProxySlot, task: asyncio.Task, stop_flag: Callable[[], bool]) -> None:
        def _on_done(t: asyncio.Task) -> None:
            if t.cancelled():
                return
            exc = t.exception()
            if exc is not None:
                slot.last_error = type(exc).__name__
                slot.backoff.schedule_failure()
                _log(f"slot task failed for proxy {slot.entry.key}: {type(exc).__name__}: {exc}")
                if self._slots.get(key) is slot and not stop_flag() and not self._stop:
                    self._wake()

        task.add_done_callback(_on_done)

    async def run(self, stop_flag: Callable[[], bool]) -> None:
        """Keep all configured proxy clients connected until `stop_flag()` becomes True."""
        self._stop = False
        self._wake_ev = asyncio.Event()
        self._stop_ev = asyncio.Event()
        try:
            while not stop_flag() and not self._stop:
                for k, slot in list(self._slots.items()):
                    if slot.task is None or slot.task.done():
                        t = asyncio.create_task(
                            self._run_slot(k, slot, stop_flag),
                            name=f"esphome-slot-{k}",
                        )
                        slot.task = t
                        self._supervise_slot_task(k, slot, t, stop_flag)
                self._wake_ev.clear()
                await self._wake_ev.wait()
        finally:
            await self.close()

    async def _run_slot(self, key: str, slot: _ProxySlot, stop_flag: Callable[[], bool]) -> None:
        while key in self._slots and self._slots[key] is slot and not stop_flag() and not self._stop:
            now = time.monotonic()
            allowed, ho_owner = slot.breaker.acquire(now)
            if not allowed:
                await self._wait_stop(max(0.5, min(slot.breaker.remaining(now), 60.0)))
                continue
            if not slot.backoff.ready(now):
                if ho_owner is not None:
                    slot.breaker.release_half_open(ho_owner)
                await self._wait_stop(max(0.2, min(slot.backoff.remaining(now), 45.0)))
                continue
            disc_ev = asyncio.Event()
            cli = slot.client

            def _on_proxy_disc(
                _n: str,
                _r: str,
                ev: asyncio.Event = disc_ev,
                pk: str = key,
                c: EspHomeProxyClient = cli,
            ) -> None:
                s = self._slots.get(pk)
                if s is None or s.client is not c:
                    return
                ev.set()
                self._wake_proxy_sessions(pk)

            cli._on_disconnect = _on_proxy_disc
            outcome_recorded = False
            try:
                await slot.client.connect(timeout=10.0)
                slot.health.update_rtt(slot.client.rtt_ms)
                if not slot.client.supports_ble_proxy:
                    slot.last_error = "no bluetooth_proxy"
                    slot.backoff.schedule_failure()
                    outcome_recorded = True
                    if slot.breaker.record_failure(owner=ho_owner):
                        _log(f"circuit breaker open for proxy {slot.entry.key} ({slot.last_error})")
                    continue
                await slot.client.subscribe_ble_advertisements(raw=True)
                slot.health.record_connect(True, slot.client.rtt_ms)
                slot.last_error = ""
                if key in self._slots and self._slots[key] is slot and not stop_flag() and not disc_ev.is_set() and slot.client.connected:
                    stable_s = max(0.0, float(self._stable_conn_s))
                    if stable_s > 0.0:
                        try:
                            await asyncio.wait_for(disc_ev.wait(), timeout=stable_s)
                        except (TimeoutError, asyncio.TimeoutError):
                            if key in self._slots and self._slots[key] is slot and not stop_flag() and not disc_ev.is_set() and slot.client.connected:
                                slot.backoff.reset()
                                slot.breaker.record_success(owner=ho_owner)
                                outcome_recorded = True
                                await disc_ev.wait()
                        else:
                            if key in self._slots and self._slots[key] is slot and not stop_flag() and not self._stop:
                                slot.last_error = slot.client.last_error or "early disconnect"
                                slot.backoff.schedule_failure()
                                outcome_recorded = True
                                if slot.breaker.record_failure(owner=ho_owner):
                                    _log(f"circuit breaker open for proxy {slot.entry.key} ({slot.last_error})")
                    else:
                        slot.backoff.reset()
                        slot.breaker.record_success(owner=ho_owner)
                        outcome_recorded = True
                        await disc_ev.wait()
                elif key in self._slots and self._slots[key] is slot and not stop_flag() and not self._stop:
                    slot.last_error = slot.client.last_error or "early disconnect"
                    slot.backoff.schedule_failure()
                    outcome_recorded = True
                    if slot.breaker.record_failure(owner=ho_owner):
                        _log(f"circuit breaker open for proxy {slot.entry.key} ({slot.last_error})")
            except asyncio.CancelledError:
                break
            except Exception as exc:
                slot.last_error = type(exc).__name__
                slot.health.record_connect(False)
                slot.backoff.schedule_failure()
                outcome_recorded = True
                if slot.breaker.record_failure(owner=ho_owner):
                    _log(f"circuit breaker open for proxy {slot.entry.key} ({slot.last_error})")
            finally:
                if not outcome_recorded and ho_owner is not None:
                    slot.breaker.release_half_open(ho_owner)
                self._wake_proxy_sessions(key)
                await finish_cleanup(slot.client.close())
            if not stop_flag() and not self._stop and key in self._slots:
                await self._wait_stop(1.0)

    def _pick_client(self, preferred_key: str) -> tuple[str, EspHomeProxyClient] | None:
        slot = self._slots.get(preferred_key)
        if slot is not None and slot.client.connected and slot.client.supports_active_ble:
            has_free = not (slot.client.connections_reported and slot.client.connections_free <= 0)
            h_score = slot.health.score(slot.client.rtt_ms, slot.client.connections_free, slot.client.connections_reported)
            if has_free and h_score >= _PREFERRED_HEALTH_MIN:
                return preferred_key, slot.client
        best: tuple[tuple[float, float], str, EspHomeProxyClient] | None = None
        for k, s in self._slots.items():
            if not s.client.connected or not s.client.supports_active_ble:
                continue
            if s.client.connections_reported and s.client.connections_free <= 0:
                continue
            h_score = s.health.score(s.client.rtt_ms, s.client.connections_free, s.client.connections_reported)
            rtt = s.client.rtt_ms if s.client.rtt_ms is not None else 50.0
            rank = (h_score, -rtt)
            if best is None or rank > best[0]:
                best = (rank, k, s.client)
        return (best[1], best[2]) if best is not None else None

    best_proxy_candidate = _pick_client

    def cluster_roles(self, now: float | None = None) -> tuple[str, str]:
        """Elect deterministic `(primary_key, secondary_key)` with 12.0 hysteresis and 60s min-hold."""
        cur_now = time.monotonic() if now is None else float(now)
        cands: list[tuple[float, float, str]] = []
        for k, s in self._slots.items():
            if not s.client.connected or not s.client.supports_ble_proxy:
                continue
            rtt = (
                s.client.rtt_ms
                if s.client.rtt_ms is not None
                else (s.health.ema_rtt_ms if s.health.ema_rtt_ms is not None else 50.0)
            )
            sc = s.health.score(s.client.rtt_ms, s.client.connections_free, s.client.connections_reported)
            cands.append((sc, rtt, k))
        if not cands:
            self._cluster_primary = ""
            self._cluster_secondary = ""
            return "", ""
        cands.sort(key=lambda item: (-item[0], item[1], item[2]))
        scores_by_key = {k: sc for sc, _rtt, k in cands}
        best_sc, _, best_key = cands[0]
        hold_elapsed = (
            self._cluster_changed_at is not None and (cur_now - self._cluster_changed_at) >= _CLUSTER_MIN_HOLD_S
        )

        cur_p = self._cluster_primary
        if cur_p not in scores_by_key:
            primary = best_key
            self._cluster_primary = primary
            self._cluster_changed_at = cur_now
        elif best_key != cur_p and hold_elapsed and best_sc >= (scores_by_key[cur_p] + _CLUSTER_HYSTERESIS):
            primary = best_key
            self._cluster_primary = primary
            self._cluster_changed_at = cur_now
        else:
            primary = cur_p

        rem = [item for item in cands if item[2] != primary]
        if not rem:
            secondary = ""
        else:
            best_sec_sc, _, best_sec_key = rem[0]
            cur_s = self._cluster_secondary
            if cur_s in scores_by_key and cur_s != primary:
                if (
                    best_sec_key != cur_s
                    and hold_elapsed
                    and best_sec_sc >= (scores_by_key[cur_s] + _CLUSTER_HYSTERESIS)
                ):
                    secondary = best_sec_key
                else:
                    secondary = cur_s
            else:
                secondary = best_sec_key
        self._cluster_secondary = secondary
        return primary, secondary

    def proxy_health_snapshot(self) -> dict[str, dict[str, object]]:
        """Return per-proxy health and capability metrics keyed by proxy key."""
        out: dict[str, dict[str, object]] = {}
        for k, s in self._slots.items():
            snap = s.health.snapshot()
            snap["connected"] = s.client.connected
            snap["supports_ble_proxy"] = s.client.supports_ble_proxy
            snap["supports_active_ble"] = s.client.supports_active_ble
            snap["supports_adv_tx"] = s.client.supports_adv_tx
            snap["rtt_ms"] = round(s.client.rtt_ms, 2) if s.client.rtt_ms is not None else None
            snap["connections_free"] = s.client.connections_free
            snap["connections_limit"] = s.client.connections_limit
            snap["score"] = round(
                s.health.score(s.client.rtt_ms, s.client.connections_free, s.client.connections_reported),
                2,
            )
            out[k] = snap
        return out

    async def send_adv_pdus(self, pdus: list[bytes]) -> bool:
        """Broadcast encrypted Mesh PDUs with staggered co-TX across top 2 healthy `send_mesh_pdu` proxies."""
        if not pdus:
            return False
        candidates = [s for s in self._slots.values() if s.client.connected and s.client.supports_adv_tx]
        if not candidates:
            return False
        candidates.sort(
            key=lambda s: (
                -s.health.score(s.client.rtt_ms, s.client.connections_free, s.client.connections_reported),
                s.client.rtt_ms if s.client.rtt_ms is not None else 50.0,
                s.entry.key,
            )
        )
        selected = candidates[:_MAX_CONCURRENT_ADV_PROXIES]
        if len(selected) == 1:
            slot = selected[0]
            try:
                n = await slot.client.send_mesh_adv_pdus(pdus)
                slot.health.record_adv(n > 0)
                self._adv_tx_count += n
                return n > 0
            except asyncio.CancelledError:
                raise
            except Exception:
                slot.health.record_adv(False)
                return False

        async def _send_slot(slot: _ProxySlot, delay_s: float) -> int:
            if delay_s > 0.0:
                await asyncio.sleep(delay_s)
            try:
                n = await slot.client.send_mesh_adv_pdus(pdus)
            except asyncio.CancelledError:
                raise
            except Exception:
                slot.health.record_adv(False)
                return 0
            slot.health.record_adv(n > 0)
            return n

        primary_slot, secondary_slot = selected[0], selected[1]
        t1 = asyncio.create_task(_send_slot(primary_slot, 0.0), name=f"esphome-adv-1-{primary_slot.entry.key}")
        t2 = asyncio.create_task(
            _send_slot(secondary_slot, _ADV_TX_STAGGER_S),
            name=f"esphome-adv-2-{secondary_slot.entry.key}",
        )
        tasks = {t1, t2}
        try:
            done, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
            if pending:
                done2, pending2 = await asyncio.wait(pending, timeout=_ADV_TX_GRACE_S)
                done = done | done2
                for pt in pending2:
                    pt.cancel()
                if pending2:
                    await asyncio.gather(*pending2, return_exceptions=True)
            total = 0
            for dt in done:
                if not dt.cancelled() and dt.exception() is None:
                    total += int(dt.result())
            self._adv_tx_count += total
            return total > 0
        except asyncio.CancelledError:
            for t in tasks:
                if not t.done():
                    t.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            raise

    async def run_gatt_proxy_session(
        self,
        target: EspHomeGattTarget,
        *,
        on_connected: Callable[[int], None],
        on_notify: Callable[[bytes], None],
        get_tx_chunks: Callable[[], asyncio.Future | Awaitable[list[bytes] | None]],
        should_stop: Callable[[], bool],
    ) -> str:
        """Maintain one `0x1828` GATT Proxy session via ESPHome proxy; returns end reason."""
        picked = self._pick_client(target.proxy_key)
        if picked is None:
            return "no active BLE proxy available"
        pkey, client = picked
        slot = self._slots.get(pkey)
        addr_int = mac_str_to_int(target.mac)
        reason = "closed"
        in_char: GattCharacteristic | None = None
        out_char: GattCharacteristic | None = None
        ble_disc_ev = asyncio.Event()
        self._ble_disc_events[(pkey, addr_int)] = ble_disc_ev
        try:
            if addr_int in client.ble_connected_addrs:
                await finish_cleanup(client.gatt_disconnect(addr_int))
            mtu = 23
            for attempt in range(2):
                ble_disc_ev.clear()
                try:
                    mtu = await client.gatt_connect(addr_int, target.address_type, timeout=15.0)
                    break
                except EspHomeApiError as exc:
                    if attempt == 0 and exc.error_code == BLE_HCI_ERR_CONN_FAIL_TO_ESTABLISH:
                        await finish_cleanup(client.gatt_disconnect(addr_int))
                        await asyncio.sleep(0.35)
                        continue
                    raise
            svcs = await client.gatt_get_services(addr_int, timeout=10.0)
            if addr_int not in client.ble_connected_addrs:
                return "BLE device disconnected"
            for s in svcs:
                for c in s.characteristics:
                    cu = c.uuid.lower()
                    if cu == PROXY_DATA_IN_UUID:
                        in_char = c
                    elif cu == PROXY_DATA_OUT_UUID:
                        out_char = c
            if in_char is None or out_char is None:
                return "0x2ADD/0x2ADE characteristics not found"

            self._notify_handlers[(pkey, addr_int, out_char.handle)] = on_notify
            try:
                await client.gatt_start_notify(addr_int, out_char.handle, cccd_handle=out_char.cccd_handle)
            except EspHomeApiError as exc:
                if out_char.cccd_handle or addr_int not in client.ble_connected_addrs or not client.connected:
                    raise exc
                # Some proxies fail CCCD write when descriptor is implicit
            if addr_int not in client.ble_connected_addrs or not client.connected:
                return "BLE device disconnected"
            on_connected(mtu)
            while not should_stop() and client.connected and not ble_disc_ev.is_set():
                chunks = await _await_while_connected(get_tx_chunks(), ble_disc_ev, client)
                if chunks is _DISCONNECTED:
                    reason = "BLE device disconnected" if ble_disc_ev.is_set() else "proxy disconnected"
                    break
                if chunks is None:
                    continue
                for idx, chunk in enumerate(chunks):
                    try:
                        await client.gatt_write_characteristic(addr_int, in_char.handle, chunk, response=False)
                    except Exception:
                        if slot is not None:
                            slot.health.record_gatt(False)
                        raise
                    if slot is not None:
                        slot.health.record_gatt(True)
                    if idx + 1 < len(chunks):
                        await asyncio.sleep(_GATT_CHUNK_PACE_S)
        except asyncio.CancelledError:
            reason = "cancelled"
        except Exception as exc:
            reason = "BLE device disconnected" if ble_disc_ev.is_set() else f"{type(exc).__name__}: {exc}"
            if slot is not None:
                slot.health.record_gatt(False)
        finally:
            self._ble_disc_events.pop((pkey, addr_int), None)
            if out_char is not None:
                self._notify_handlers.pop((pkey, addr_int, out_char.handle), None)
                if client.connected and (addr_int in client.ble_connected_addrs or not ble_disc_ev.is_set()):
                    with contextlib.suppress(Exception):
                        await finish_cleanup(
                            client.gatt_stop_notify(addr_int, out_char.handle, cccd_handle=out_char.cccd_handle)
                        )
            if client.connected and (addr_int in client.ble_connected_addrs or not ble_disc_ev.is_set()):
                with contextlib.suppress(Exception):
                    await finish_cleanup(client.gatt_disconnect(addr_int))
        return reason

    async def run_prov_session(
        self,
        target: EspHomeGattTarget,
        *,
        on_connected: Callable[[int, str], None],
        on_notify: Callable[[str, bytes], None],
        next_cmd: Callable[[], Awaitable[dict | None]],
        should_stop: Callable[[], bool],
    ) -> str:
        """Maintain one `0xFE95` provisioning GATT session via ESPHome proxy."""
        picked = self._pick_client(target.proxy_key)
        if picked is None:
            return "no active BLE proxy available"
        pkey, client = picked
        slot = self._slots.get(pkey)
        addr_int = mac_str_to_int(target.mac)
        chars: dict[str, GattCharacteristic] = {}
        ver_str = ""
        reason = "closed"
        ble_disc_ev = asyncio.Event()
        self._ble_disc_events[(pkey, addr_int)] = ble_disc_ev
        try:
            if addr_int in client.ble_connected_addrs:
                await finish_cleanup(client.gatt_disconnect(addr_int))
            ble_disc_ev.clear()
            mtu = await client.gatt_connect(addr_int, target.address_type, timeout=15.0)
            svcs = await client.gatt_get_services(addr_int, timeout=10.0)
            if addr_int not in client.ble_connected_addrs:
                return "BLE device disconnected"
            for s in svcs:
                for c in s.characteristics:
                    cu = c.uuid.lower()
                    if cu == PROV_VERSION_UUID:
                        chars["version"] = c
                    elif cu == PROV_CONTROL_UUID:
                        chars["control"] = c
                    elif cu == PROV_SECURE_AUTH_UUID:
                        chars["secure_auth"] = c
            if "control" not in chars or "secure_auth" not in chars:
                return "0xFE95 control/secure_auth not found"
            if "version" in chars:
                with contextlib.suppress(Exception):
                    vraw = await client.gatt_read_characteristic(addr_int, chars["version"].handle)
                    ver_str = vraw.decode("ascii", errors="ignore").strip("\x00 ")[:32]
            for cname in ("control", "secure_auth"):
                ch = chars[cname]
                self._notify_handlers[(pkey, addr_int, ch.handle)] = lambda raw, n=cname: on_notify(n, raw)
                await client.gatt_start_notify(addr_int, ch.handle, cccd_handle=ch.cccd_handle)
            if addr_int not in client.ble_connected_addrs or not client.connected:
                return "BLE device disconnected"
            on_connected(mtu, ver_str)
            while not should_stop() and client.connected and not ble_disc_ev.is_set():
                cmd = await _await_while_connected(next_cmd(), ble_disc_ev, client)
                if cmd is _DISCONNECTED:
                    reason = "BLE device disconnected" if ble_disc_ev.is_set() else "proxy disconnected"
                    break
                if cmd is None:
                    continue
                if cmd.get("op") == "prov_disconnect":
                    break
                if cmd.get("op") == "prov_write":
                    cname = str(cmd.get("char") or "")
                    ch = chars.get(cname)
                    dhex = str(cmd.get("data") or "").strip()
                    if ch is not None and dhex and len(dhex) <= 1024:
                        raw_w = None
                        with contextlib.suppress(ValueError):
                            raw_w = bytes.fromhex(dhex)
                        if raw_w is not None:
                            use_resp = (cname == "control") and not (
                                ch.properties and (ch.properties & 0x04) and not (ch.properties & 0x08)
                            )
                            try:
                                await client.gatt_write_characteristic(
                                    addr_int, ch.handle, raw_w, response=use_resp
                                )
                            except Exception:
                                if slot is not None:
                                    slot.health.record_gatt(False)
                                raise
                            if slot is not None:
                                slot.health.record_gatt(True)
        except asyncio.CancelledError:
            reason = "cancelled"
        except Exception as exc:
            reason = "BLE device disconnected" if ble_disc_ev.is_set() else f"{type(exc).__name__}: {exc}"
            if slot is not None:
                slot.health.record_gatt(False)
        finally:
            self._ble_disc_events.pop((pkey, addr_int), None)
            for cname in ("control", "secure_auth"):
                ch = chars.get(cname)
                if ch is not None:
                    self._notify_handlers.pop((pkey, addr_int, ch.handle), None)
                    if client.connected and (addr_int in client.ble_connected_addrs or not ble_disc_ev.is_set()):
                        with contextlib.suppress(Exception):
                            await finish_cleanup(client.gatt_stop_notify(addr_int, ch.handle, cccd_handle=ch.cccd_handle))
            if client.connected and (addr_int in client.ble_connected_addrs or not ble_disc_ev.is_set()):
                with contextlib.suppress(Exception):
                    await finish_cleanup(client.gatt_disconnect(addr_int))
        return reason

    async def close(self) -> None:
        self._stop = True
        if self._stop_ev is not None:
            self._stop_ev.set()
        self._wake()
        for ev in list(self._ble_disc_events.values()):
            ev.set()
        slots = list(self._slots.values())
        for s in slots:
            if s.task is not None:
                s.task.cancel()
        if len(slots) == 1:
            await finish_cleanup(slots[0].client.close())
        elif slots:
            await finish_cleanup(asyncio.gather(*(s.client.close() for s in slots), return_exceptions=True))
        self._notify_handlers.clear()
        self._ble_disc_events.clear()
