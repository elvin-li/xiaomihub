"""Read-only UDP miio hello discover. No encrypted methods, no tokens in output.

``discover()`` sends UDP miio hello broadcasts to ``255.255.255.255`` and the
local /24 plus unicast probes to ``production.host``. ``XH_OFFLINE=1`` /
``XH_MIIO_DISCOVER_OFFLINE=1`` suppress all sockets and packets.

All destinations are validated by ``safe_target()`` and resolved within the
scan's monotonic ``timeout`` budget before replies are collected.
``luci_init_info()`` performs redirect-free, proxy-free, byte-capped,
deadline-bounded HTTP GETs only against canonical unicast IPv4 addresses.
"""

from __future__ import annotations

import functools
import http.client
import ipaddress
import json
import math
import os
import re
import socket
import threading
import time
import urllib.request
from http.client import HTTPException
from pathlib import Path
from urllib.error import HTTPError, URLError

try:
    import safeio
except ImportError:
    from lib import safeio  # type: ignore[no-redef]
try:
    from net import http_deadline
except ImportError:
    from lib.net import http_deadline  # type: ignore[no-redef]
from miio_frame import HELLO, is_hello, parse_hello_reply

_DEFAULT_PROD = "192.168.1.202"

OFFLINE_ENV_VARS = ("XH_OFFLINE", "XH_MIIO_DISCOVER_OFFLINE")
_TRUE_FLAGS = frozenset({"1", "true", "yes", "on"})

_MAX_DEVICES = 512
_MAX_BODY_BYTES = 256 * 1024
_MAX_INVENTORY_BYTES = 1 << 20
_MAX_LABEL = 128
# Strip C0, DEL, C1 (including \x85 NEL), and Unicode line/paragraph separators.
_LABEL_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")
MAX_TIMEOUT_S = 30.0


def _env_flag(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in _TRUE_FLAGS


def offline_mode(explicit: bool | None = None) -> bool:
    """Return True when env switches or ``explicit`` prohibit sending miio hellos."""
    if any(_env_flag(name) for name in OFFLINE_ENV_VARS):
        return True
    return bool(explicit)


# Dotted DNS hostname (ASCII labels, inner dashes). Checked via fullmatch().
_NAME_RE = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)*\.?$"
)

# Reject non-canonical numeric/hex tails (e.g. 192.168.010.202 or 0xc0.0xa8.0x1.0xca).
_NUMERIC_TAIL_RE = re.compile(r"(?:^|\.)(?:[0-9]+|0[xX][0-9A-Fa-f]*)\.?$")

_MAX_SHOWN = 64


def safe_target(value) -> str:
    """Validate ``value`` as a bare hostname or IP literal for ``sendto()``, else ''."""
    text = value.strip() if isinstance(value, str) else ""
    if not text or len(text) > 253 or not text.isascii() or "%" in text:
        return ""
    if len(text) > 2 and text.startswith("[") and text.endswith("]"):
        text = text[1:-1].strip()
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        pass
    if not _NAME_RE.fullmatch(text) or _NUMERIC_TAIL_RE.search(text):
        return ""
    return text


def shown_target(value) -> str:
    """Format a bounded representation of a refused target for diagnostics."""
    text = value.strip() if isinstance(value, str) else str(value)
    return repr(text[:_MAX_SHOWN] + "..." if len(text) > _MAX_SHOWN else text)


def production_target() -> tuple[str, str]:
    """Return ``(host, why_refused)`` from ``production.host`` in ``hub.yaml``.

    Absent keys default to ``_DEFAULT_PROD``; an explicitly blank or invalid
    value returns ``("", reason)`` so no unconfigured host is probed.
    """
    try:
        from hubconf import get

        raw = str(get("production.host", _DEFAULT_PROD) or "").strip()
    except Exception:
        raw = _DEFAULT_PROD
    host = safe_target(raw)
    if host:
        return host, ""
    return "", (
        f"production.host in hub.yaml is not a bare hostname or IP: "
        f"{shown_target(raw)}"
    )


def _default_targets() -> list[str]:
    host, _why = production_target()
    out: list[str] = []
    for ip in (host, "127.0.0.1"):
        if ip and ip not in out:
            out.append(ip)
    return out


_RESOLVE_SLOTS = threading.BoundedSemaphore(4)


def resolve(host: str, port: int, timeout: float | None = None) -> tuple:
    """Resolve ``host`` to an AF_INET sockaddr tuple. Raises OSError / UnicodeError.

    IPv4 literals bypass DNS entirely. When ``timeout`` is provided, hostname
    resolution runs in a bounded daemon worker so a stalled NSS/DNS call cannot
    exceed the caller's deadline.
    """
    try:
        ipaddress.IPv4Address(host)
    except ValueError:
        pass
    else:
        return (host, port)
    if timeout is None:
        infos = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_DGRAM)
        if not infos:  # pragma: no cover - getaddrinfo raises instead
            raise OSError(f"no address for {host}")
        return infos[0][4]
    wait_s = float(timeout)
    if wait_s <= 0:
        raise TimeoutError(f"lookup deadline expired for {host}")
    t0 = time.monotonic()
    if not _RESOLVE_SLOTS.acquire(timeout=wait_s):
        raise TimeoutError(f"DNS resolver busy for {host}")
    rem = wait_s - (time.monotonic() - t0)
    if rem <= 0:
        _RESOLVE_SLOTS.release()
        raise TimeoutError(f"lookup deadline expired for {host}")
    done = threading.Event()
    box: dict[str, object] = {}

    def _run() -> None:
        try:
            box["infos"] = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_DGRAM)
        except BaseException as exc:  # pragma: no cover - re-raised in caller
            box["err"] = exc
        finally:
            done.set()
            _RESOLVE_SLOTS.release()

    threading.Thread(target=_run, name="miio-dns-resolve", daemon=True).start()
    if not done.wait(rem):
        raise TimeoutError(f"lookup timed out for {host}")
    if "err" in box:
        err = box["err"]
        if isinstance(err, BaseException):
            raise err
        raise OSError(f"lookup failed for {host}")
    infos = box.get("infos")
    if not infos:
        raise OSError(f"no address for {host}")
    return infos[0][4]


def _hosts(value) -> list:
    """Normalize a single host or iterable of hosts into a list."""
    if isinstance(value, (str, bytes)):
        return [value]
    try:
        return list(value)
    except TypeError:
        return [value]


def _note(on_drop, host: str, why: str) -> None:
    """Invoke ``on_drop(host, why)`` if provided without raising."""
    if on_drop is None:
        return
    try:
        on_drop(host, why)
    except Exception:
        pass


def _destinations(
    hosts: list, port: int, deadline: float, now, on_drop=None
) -> list[tuple]:
    """Validate, resolve within ``deadline``, and deduplicate destination sockaddrs."""
    dests: list[tuple] = []
    seen_hosts: set[str] = set()
    seen_dests: set[tuple] = set()
    for addr in hosts:
        host = safe_target(addr)
        if not host or host in seen_hosts:
            continue
        seen_hosts.add(host)
        remaining = deadline - now()
        if remaining <= 0:
            _note(on_drop, host, "the scan's budget was gone before its turn")
            continue
        try:
            dest = resolve(host, port, timeout=remaining)
        except (OSError, UnicodeError, TypeError) as exc:
            _note(on_drop, host, f"lookup failed: {exc}")
            continue
        if dest not in seen_dests:
            seen_dests.add(dest)
            dests.append(dest)
    return dests


def _route_ip() -> str | None:
    """Return the local outbound IPv4 address for the default route, or None."""
    try:
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            probe.connect(("192.0.2.1", 9))
            return probe.getsockname()[0]
        finally:
            probe.close()
    except OSError:
        return None


def _iface_broadcast() -> str | None:
    """RFC1918 /24 directed broadcast from the route to 192.0.2.1, or None."""
    host = _route_ip()
    if not host:
        return None
    try:
        parts = host.split(".")
        if len(parts) != 4:
            return None
        a, b, c, _d = (int(p) for p in parts)
        if a == 192 and b == 168:
            return f"{a}.{b}.{c}.255"
        return None
    except (ValueError, IndexError):
        return None


def _default_broadcasts() -> list[str]:
    if offline_mode():
        return []
    out = ["255.255.255.255"]
    extra = _iface_broadcast()
    if extra and extra not in out:
        out.append(extra)
    return out


def discover(
    *,
    timeout: float = 2.0,
    port: int = 54321,
    broadcasts: list[str] | None = None,
    targets: list[str] | None = None,
    sock: socket.socket | None = None,
    offline: bool | None = None,
    now=time.monotonic,
    on_drop=None,
) -> list[dict]:
    """Broadcast a miio hello and collect replies within ``timeout`` seconds.

    Returns ``[]`` immediately when ``offline_mode(offline)`` holds, when no
    destinations remain after validation/resolution, when the budget expires
    during resolution, or when every ``sendto()`` fails.
    """
    if offline_mode(offline):
        return []
    deadline = now() + _seconds(timeout)
    if broadcasts is None:
        broadcasts = _default_broadcasts()
    if targets is None:
        targets = _default_targets()
    dests = _destinations(
        _hosts(broadcasts) + _hosts(targets), port, deadline, now, on_drop
    )
    if not dests or deadline - now() <= 0:
        return []

    owned = sock is None
    if owned:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            sock.bind(("0.0.0.0", 0))
        except OSError:
            sock.close()
            raise

    prev_timeout = None
    try:
        try:
            prev_timeout = sock.gettimeout()
        except (OSError, AttributeError):
            prev_timeout = None
        # Send two passes because UDP hello packets are lossy.
        sent = 0
        for attempt in range(2):
            for dest in dests:
                try:
                    sock.sendto(HELLO, dest)
                except OSError as exc:
                    if attempt == 0:
                        _note(on_drop, dest[0], f"send failed: {exc}")
                    continue
                sent += 1
        if not sent:
            return []
        return _collect(sock, deadline - now(), now=now)
    finally:
        if owned:
            sock.close()
        else:
            try:
                sock.settimeout(prev_timeout)
            except (OSError, AttributeError):
                pass


def _seconds(timeout) -> float:
    """Clamp ``timeout`` to ``[0.0, MAX_TIMEOUT_S]``, mapping non-numbers/NaN to 0.0."""
    try:
        value = float(timeout)
    except (TypeError, ValueError, OverflowError):
        return 0.0
    if math.isnan(value):
        return 0.0
    return min(max(value, 0.0), MAX_TIMEOUT_S)


def _collect(sock: socket.socket, timeout: float, now=time.monotonic) -> list[dict]:
    found: dict[tuple[str, str], dict] = {}
    deadline = now() + _seconds(timeout)
    while True:
        remain = deadline - now()
        if remain <= 0:
            break
        try:
            sock.settimeout(remain)
            data, peer = sock.recvfrom(4096)
        except (TimeoutError, OSError):
            break
        if is_hello(data):
            continue
        parsed = parse_hello_reply(data)
        if not parsed:
            continue
        ip = peer[0]
        did = str(parsed["did"])
        key = (ip, did)
        if key in found:
            continue
        if len(found) >= _MAX_DEVICES:
            break
        found[key] = {
            "ip": ip,
            "port": int(peer[1]),
            "did": did,
            "stamp": int(parsed["stamp"]),
            "token_present": bool(parsed["token_present"]),
        }
    return sorted(found.values(), key=_ip_sort_key)


def _ip_sort_key(dev: dict) -> tuple:
    """Numeric octet order so .9 sorts before .10."""
    return safeio.ip_sort_key(dev.get("ip"), blank_first=False)


def _inventory_file(inventory_path) -> Path | None:
    """Return ``inventory_path`` as an existing regular file Path, or None."""
    if inventory_path is None:
        return None
    try:
        path = inventory_path if isinstance(inventory_path, Path) \
            else Path(inventory_path)
        return path if path.is_file() else None
    except (OSError, ValueError, UnicodeError, TypeError):
        return None


_INV_DID = ("did", "device_id", "id")
_INV_MODEL = ("model", "spec_type", "type")
_INV_NAME = ("name", "hostname", "localName", "local_name")
_INV_FIELDS = (("name", _INV_NAME), ("model", _INV_MODEL))

_ABSENT = object()


def _inventory_value(item: dict, keys):
    """Return first truthy alias in ``keys``, '' if only falsy/blank, or ``_ABSENT``."""
    if not isinstance(item, dict):
        return _ABSENT
    blank = False
    for key in keys:
        value = item.get(key)
        if value is None:
            continue
        if not value:
            blank = True
            continue
        return value
    return "" if blank else _ABSENT


def _inventory_did(item: dict) -> str:
    """Return the DID for an inventory row, or ''."""
    value = _inventory_value(item, _INV_DID)
    return "" if value is _ABSENT or value == "" else str(value)


def _label(value) -> str | None:
    """Normalize ``value`` as a bounded single-line label, or None for non-scalars."""
    if isinstance(value, str):
        text = value
    elif isinstance(value, (int, float)) and not isinstance(value, bool):
        text = str(value)
    else:
        return None
    return _LABEL_CTRL_RE.sub("", text).strip()[:_MAX_LABEL]


def enrich(devices: list[dict], inventory_path: Path | None) -> list[dict]:
    """Fold ``inventory.json`` names and models onto discovered rows. Never raises."""
    if not isinstance(devices, (list, tuple)):
        return devices
    path = _inventory_file(inventory_path)
    if path is None:
        return devices
    raw = safeio.read_bytes_capped(
        path, _MAX_INVENTORY_BYTES, follow_symlinks=True, nonblock=True
    )
    if not raw:
        return devices
    try:
        payload = json.loads(raw.decode("utf-8", errors="replace"))
    except (ValueError, UnicodeError, RecursionError, TypeError):
        return devices
    if not isinstance(payload, dict):
        return devices
    items = payload.get("devices")
    if not isinstance(items, list):
        return devices
    by_id: dict[str, dict] = {}
    for item in items:
        if not isinstance(item, dict):
            continue
        ident = _inventory_did(item)
        if ident:
            by_id[ident] = item
    out: list[dict] = []
    for dev in devices:
        if not isinstance(dev, dict):
            out.append(dev)
            continue
        extra = by_id.get(str(dev.get("did") or ""))
        if not extra:
            out.append(dev)
            continue
        merged = dict(dev)
        for field, keys in _INV_FIELDS:
            value = _inventory_value(extra, keys)
            if value is _ABSENT:
                continue
            label = _label(value)
            if label is not None:
                merged[field] = label
        out.append(merged)
    return out


def _local_ips() -> set[str]:
    found = {"127.0.0.1", "localhost"}
    host = _route_ip()
    if host:
        found.add(host)
    return found


def _luci_ports(ip: str) -> list[int]:
    """Return ``[80]`` plus ``local.luci_port`` when ``ip`` belongs to this host."""
    ports = [80]
    if ip not in _local_ips():
        return ports
    extra = 18088
    try:
        from hubconf import get

        raw = str(get("local.luci_port", "18088") or "18088").strip()
        if raw.isascii() and raw.isdigit() and len(raw) <= 5 and 1 <= int(raw) <= 65535:
            extra = int(raw)
    except (ImportError, TypeError, ValueError):
        extra = 18088
    if extra not in ports:
        ports.append(extra)
    return ports


_NoRedirect = http_deadline.NoRedirectHandler
_DeadlineReader = http_deadline.DeadlineReader
_DeadlineResponse = http_deadline.DeadlineResponse


class _DeadlineHTTPHandler(urllib.request.HTTPHandler):
    """HTTP handler reading under a per-Request ``xh_deadline`` monotonic bound."""

    def http_open(self, req):
        deadline = getattr(req, "xh_deadline", None)
        if deadline is None:
            return self.do_open(http.client.HTTPConnection, req)
        now = getattr(req, "xh_now", time.monotonic)

        def connection(host, **kwargs):
            conn = http.client.HTTPConnection(host, **kwargs)
            conn.response_class = functools.partial(
                _DeadlineResponse, deadline=deadline, now=now
            )
            return conn

        return self.do_open(connection, req)


# Disable proxy handling so LAN probes never egress via inherited http_proxy.
_LAN_OPENER = urllib.request.build_opener(
    urllib.request.ProxyHandler({}), _NoRedirect, _DeadlineHTTPHandler
)


def _probe_target(ip) -> str:
    """Return canonical unicast IPv4 string for ``ip``, or ''."""
    if not isinstance(ip, str):
        return ""
    try:
        addr = ipaddress.IPv4Address(ip.strip())
    except ValueError:
        return ""
    packed = addr.packed[0]
    if packed == 0 or packed >= 224:
        return ""
    return str(addr)


def _read_bounded(resp, cap: int, deadline: float, now) -> bytes | None:
    """Read at most ``cap + 1`` bytes from ``resp`` before ``deadline``, or return ``None``."""
    return http_deadline.read_bounded(resp, cap, deadline, now)


def _get_json(url: str, timeout: float, *, now=time.monotonic) -> dict | None:
    """Perform a capped, redirect-free, proxy-free, deadline-bounded GET. Never raises."""
    timeout = _seconds(timeout)
    deadline = now() + timeout
    req = urllib.request.Request(url, method="GET")
    req.xh_deadline = deadline
    req.xh_now = now
    try:
        with _LAN_OPENER.open(req, timeout=timeout) as resp:
            raw = _read_bounded(resp, _MAX_BODY_BYTES, deadline, now)
    except HTTPError as exc:
        try:
            return None
        finally:
            try:
                exc.close()
            except Exception:
                pass
    except (OSError, URLError, TimeoutError, ValueError, HTTPException):
        return None
    if raw is None or len(raw) > _MAX_BODY_BYTES:
        return None
    try:
        body = json.loads(raw.decode("utf-8", errors="replace"))
    except (ValueError, UnicodeError, RecursionError):
        return None
    return body if isinstance(body, dict) else None


def _probe_flag(value) -> int:
    """Normalize an ``init_info`` flag to ``0`` or ``1``."""
    if isinstance(value, str):
        return 1 if value.strip().lower() in _TRUE_FLAGS else 0
    if isinstance(value, float):
        return 1 if math.isfinite(value) and value else 0
    if isinstance(value, (bool, int)):
        return 1 if value else 0
    return 0


def luci_init_info(
    ip: str,
    timeout: float = 1.0,
    *,
    offline: bool | None = None,
    now=time.monotonic,
) -> dict | None:
    """Read-only ``init_info`` GET against a unicast IPv4 LAN device.

    Shares one monotonic ``timeout`` budget across candidate ports and
    normalizes returned scalars via ``_probe_flag()`` / ``_label()``.
    """
    if offline_mode(offline):
        return None
    target = _probe_target(ip)
    if not target:
        return None
    budget = _seconds(timeout)
    deadline = now() + budget
    left = budget
    for port in _luci_ports(target):
        host = target if port == 80 else f"{target}:{port}"
        body = _get_json(
            f"http://{host}/cgi-bin/luci/api/xqsystem/init_info", left, now=now
        )
        if body is None or body.get("code") != 0:
            left = deadline - now()
            if left <= 0:
                break
            continue
        return {
            "inited": _probe_flag(body.get("inited")),
            "bound": _probe_flag(body.get("bound")),
            "miioDid": _label(body.get("miioDid")),
            "model": _label(body.get("model")),
            "routername": _label(body.get("routername")),
        }
    return None
