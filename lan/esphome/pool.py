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
        base = min(self.maximum, self.initial * (self.multiplier ** self._attempts))
        self._attempts += 1
        delay = base * (1.0 + random.uniform(-self.jitter, self.jitter))
        self._next_ts = cur + max(0.2, delay)
        return delay


class BreakerState(str, Enum):
    CLOSED = "closed"
    OPEN = "open"
    HALF_OPEN = "half_open"


class ProxyCircuitBreaker:
    """Per-proxy circuit breaker preventing flapping proxy thrashing."""

    __slots__ = ("failure_threshold", "recovery_s", "state", "consecutive_failures", "_opened_at", "_half_open_in_flight")

    def __init__(self, failure_threshold: int = 3, recovery_s: float = 60.0) -> None:
        self.failure_threshold = max(1, int(failure_threshold))
        self.recovery_s = max(5.0, float(recovery_s))
        self.state = BreakerState.CLOSED
        self.consecutive_failures = 0
        self._opened_at = 0.0
        self._half_open_in_flight = False

    def allow(self, now: float | None = None) -> bool:
        cur = time.monotonic() if now is None else now
        if self.state is BreakerState.CLOSED:
            return True
        if self.state is BreakerState.OPEN:
            if (cur - self._opened_at) >= self.recovery_s:
                self.state = BreakerState.HALF_OPEN
                self._half_open_in_flight = True
                return True
            return False
        if not self._half_open_in_flight:
            self._half_open_in_flight = True
            return True
        return False

    def record_success(self) -> None:
        self.consecutive_failures = 0
        self.state = BreakerState.CLOSED
        self._half_open_in_flight = False

    def record_failure(self, now: float | None = None) -> bool:
        cur = time.monotonic() if now is None else now
        self.consecutive_failures += 1
        self._half_open_in_flight = False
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
class _ProxySlot:
    entry: EspHomeProxyEntry
    client: EspHomeProxyClient
    backoff: ConnectionBackoff = field(default_factory=ConnectionBackoff)
    breaker: ProxyCircuitBreaker = field(default_factory=ProxyCircuitBreaker)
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

    def set_proxies(self, entries: list[EspHomeProxyEntry]) -> None:
        desired: dict[str, EspHomeProxyEntry] = {}
        for e in entries[:16]:
            if e.host:
                desired[e.key] = e

        changed = False
        for k in [k for k in self._slots if k not in desired]:
            slot = self._slots.pop(k)
            changed = True
            if slot.task is not None:
                slot.task.cancel()

        on_adv = self._on_adv
        for k, entry in desired.items():
            old = self._slots.get(k)
            if old is not None and old.entry == entry:
                continue
            changed = True
            if old is not None and old.task is not None:
                old.task.cancel()
            client = EspHomeProxyClient(
                entry.host,
                entry.port,
                noise_psk=entry.noise_psk,
                name=entry.name or entry.key,
                on_raw_adv=(lambda _n, adv, pk=k, cb=on_adv: cb(pk, adv)) if on_adv is not None else None,
                on_gatt_notify=lambda _n, addr, handle, data, pk=k: self._dispatch_notify_key(pk, addr, handle, data),
                on_ble_disconnect=lambda _n, addr, err, pk=k: self._dispatch_ble_disconnect(pk, addr, err),
            )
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

    async def run(self, stop_flag: Callable[[], bool]) -> None:
        """Keep all configured proxy clients connected until `stop_flag()` becomes True."""
        self._stop = False
        self._wake_ev = asyncio.Event()
        self._stop_ev = asyncio.Event()
        try:
            while not stop_flag() and not self._stop:
                for k, slot in list(self._slots.items()):
                    if slot.task is None or slot.task.done():
                        slot.task = asyncio.create_task(
                            self._run_slot(k, slot, stop_flag),
                            name=f"esphome-slot-{k}",
                        )
                self._wake_ev.clear()
                await self._wake_ev.wait()
        finally:
            await self.close()

    async def _run_slot(self, key: str, slot: _ProxySlot, stop_flag: Callable[[], bool]) -> None:
        while key in self._slots and self._slots[key] is slot and not stop_flag() and not self._stop:
            now = time.monotonic()
            if not slot.breaker.allow(now):
                await self._wait_stop(max(0.5, min(slot.breaker.remaining(now), 60.0)))
                continue
            if not slot.backoff.ready(now):
                await self._wait_stop(max(0.2, min(slot.backoff.remaining(now), 45.0)))
                continue
            disc_ev = asyncio.Event()

            def _on_proxy_disc(_n: str, _r: str, ev: asyncio.Event = disc_ev, pk: str = key) -> None:
                ev.set()
                self._wake_proxy_sessions(pk)

            slot.client._on_disconnect = _on_proxy_disc
            try:
                await slot.client.connect(timeout=10.0)
                await slot.client.subscribe_ble_advertisements(raw=True)
                slot.backoff.reset()
                slot.breaker.record_success()
                slot.last_error = ""
                if key in self._slots and self._slots[key] is slot and not stop_flag() and not disc_ev.is_set() and slot.client.connected:
                    await disc_ev.wait()
            except asyncio.CancelledError:
                break
            except Exception as exc:
                slot.last_error = type(exc).__name__
                slot.backoff.schedule_failure()
                if slot.breaker.record_failure():
                    _log(f"circuit breaker open for proxy {slot.entry.key} ({slot.last_error})")
            finally:
                self._wake_proxy_sessions(key)
                await finish_cleanup(slot.client.close())
            if not stop_flag() and not self._stop and key in self._slots:
                await self._wait_stop(1.0)

    def _pick_client(self, preferred_key: str) -> tuple[str, EspHomeProxyClient] | None:
        slot = self._slots.get(preferred_key)
        if (
            slot is not None
            and slot.client.connected
            and slot.client.supports_active_ble
            and not (slot.client.connections_reported and slot.client.connections_free <= 0)
        ):
            return preferred_key, slot.client
        best: tuple[float, str, EspHomeProxyClient] | None = None
        for k, s in self._slots.items():
            if not s.client.connected or not s.client.supports_active_ble:
                continue
            if s.client.connections_reported and s.client.connections_free <= 0:
                continue
            score = -(s.client.rtt_ms if s.client.rtt_ms is not None else 50.0)
            if best is None or score > best[0]:
                best = (score, k, s.client)
        return (best[1], best[2]) if best is not None else None

    best_proxy_candidate = _pick_client

    async def send_adv_pdus(self, pdus: list[bytes]) -> bool:
        """Broadcast encrypted Mesh PDUs concurrently via proxies exposing `send_mesh_pdu`."""
        if not pdus:
            return False
        clients = [s.client for s in self._slots.values() if s.client.connected and s.client.supports_adv_tx]
        if not clients:
            return False
        if len(clients) == 1:
            with contextlib.suppress(Exception):
                n = await clients[0].send_mesh_adv_pdus(pdus)
                self._adv_tx_count += n
                return n > 0
            return False
        results = await asyncio.gather(*(c.send_mesh_adv_pdus(pdus) for c in clients), return_exceptions=True)
        total = sum(r for r in results if isinstance(r, int))
        self._adv_tx_count += total
        return total > 0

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
        addr_int = mac_str_to_int(target.mac)
        reason = "closed"
        in_char: GattCharacteristic | None = None
        out_char: GattCharacteristic | None = None
        ble_disc_ev = asyncio.Event()
        self._ble_disc_events[(pkey, addr_int)] = ble_disc_ev
        try:
            mtu = 23
            for attempt in range(2):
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
                if out_char.cccd_handle:
                    raise exc
                # Some proxies fail CCCD write when descriptor is implicit
            on_connected(mtu)
            while not should_stop() and client.connected and not ble_disc_ev.is_set():
                chunks = await _await_while_connected(get_tx_chunks(), ble_disc_ev, client)
                if chunks is _DISCONNECTED:
                    reason = "BLE device disconnected" if ble_disc_ev.is_set() else "proxy disconnected"
                    break
                if chunks is None:
                    continue
                for idx, chunk in enumerate(chunks):
                    await client.gatt_write_characteristic(addr_int, in_char.handle, chunk, response=False)
                    if idx + 1 < len(chunks):
                        await asyncio.sleep(_GATT_CHUNK_PACE_S)
        except asyncio.CancelledError:
            reason = "cancelled"
        except Exception as exc:
            reason = f"{type(exc).__name__}: {exc}"
        finally:
            self._ble_disc_events.pop((pkey, addr_int), None)
            if out_char is not None:
                self._notify_handlers.pop((pkey, addr_int, out_char.handle), None)
                if not ble_disc_ev.is_set() and client.connected:
                    with contextlib.suppress(Exception):
                        await finish_cleanup(
                            client.gatt_stop_notify(addr_int, out_char.handle, cccd_handle=out_char.cccd_handle)
                        )
            if not ble_disc_ev.is_set() and client.connected:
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
        addr_int = mac_str_to_int(target.mac)
        chars: dict[str, GattCharacteristic] = {}
        ver_str = ""
        reason = "closed"
        ble_disc_ev = asyncio.Event()
        self._ble_disc_events[(pkey, addr_int)] = ble_disc_ev
        try:
            mtu = await client.gatt_connect(addr_int, target.address_type, timeout=15.0)
            svcs = await client.gatt_get_services(addr_int, timeout=10.0)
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
                        with contextlib.suppress(ValueError):
                            await client.gatt_write_characteristic(
                                addr_int, ch.handle, bytes.fromhex(dhex), response=(cname == "control")
                            )
        except asyncio.CancelledError:
            reason = "cancelled"
        except Exception as exc:
            reason = f"{type(exc).__name__}: {exc}"
        finally:
            self._ble_disc_events.pop((pkey, addr_int), None)
            for cname in ("control", "secure_auth"):
                ch = chars.get(cname)
                if ch is not None:
                    self._notify_handlers.pop((pkey, addr_int, ch.handle), None)
                    if not ble_disc_ev.is_set() and client.connected:
                        with contextlib.suppress(Exception):
                            await finish_cleanup(client.gatt_stop_notify(addr_int, ch.handle, cccd_handle=ch.cccd_handle))
            if not ble_disc_ev.is_set() and client.connected:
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
