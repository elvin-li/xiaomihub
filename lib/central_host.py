"""Resolve the family's 中枢 MQTT host.

``production.host`` (192.168.1.202) is both the WHC CAP and the production 中枢
owning :18883. Resolution prefers ``XH_CENTRAL_HOST`` and otherwise falls back
to ``production.host``, refusing any address belonging to this box.
``browse_mdns()`` / ``a_for_instance()`` remain read-only helpers.
"""
from __future__ import annotations

import contextlib
from dataclasses import dataclass
import os
from pathlib import Path
import socket
import struct
import sys
import time

from hubconf import _sections as _hubconf_sections, get
import lanplane
try:
    from wire import mdns as mdns_wire
except ImportError:
    from lib.wire import mdns as mdns_wire  # type: ignore[no-redef]
import safeio

ENV_HOST = "XH_CENTRAL_HOST"
ENV_SEEN = "XH_PRODUCTION_SEEN_FILE"
ENV_MDNS = "XH_CENTRAL_MDNS"
SEEN_NAME = "production-central.seen"
SEEN_TTL_S = 45
_MAX_SEEN_BYTES = 256
_MAX_POLICY_BYTES = 65536
MDNS_GROUP = "224.0.0.251"
MDNS_PORT = 5353
MDNS_WAIT_S = 0.25
SERVICE = "_miot-central._tcp.local"
DEFAULT_PRODUCTION_HOST = "192.168.1.202"
DEFAULT_CENTRAL_INSTANCE = "xiaomi-gateway-hub1-0001"
OWN_DEFAULTS = frozenset({"192.168.1.204", "192.168.1.206"})
_MAX_LABEL = 63
_MAX_NAME = 255
_MAX_NAME_JUMPS = 16
TYPE_A, TYPE_PTR, TYPE_SRV = 1, 12, 33
_DEFAULT_ROOT = Path(__file__).resolve().parents[1]


class CentralRefused(RuntimeError):
    """No usable 中枢, or resolved host points at this box."""


@dataclass(frozen=True)
class Resolved:
    host: str
    source: str


def _env(name: str) -> str:
    return (os.environ.get(name) or "").strip()


def _root() -> Path:
    return safeio.repo_root(_DEFAULT_ROOT)


def ipv4(value: object) -> str:
    """Canonical dotted-quad unicast IPv4, or ``""``."""
    return lanplane.unicast_ipv4(value)


def is_loopback(ip: str) -> bool:
    return bool(ip) and ip.startswith("127.")


def own_addresses() -> set[str]:
    """Return LAN addresses belonging to this box."""
    out = set(OWN_DEFAULTS)
    local = _hubconf_sections().get("local")
    if isinstance(local, dict):
        for key in ("host", "mac_host"):
            ip = ipv4(local.get(key, ""))
            if ip:
                out.add(ip)
    return out


def is_self(value: object) -> bool:
    if isinstance(value, str) and is_loopback(value.strip()):
        return True
    ip = ipv4(value)
    return bool(ip) and ip in own_addresses()


def production_host() -> str:
    """Return production 中枢 IPv4 from ``hub.yaml`` ``production.host``."""
    return ipv4(get("production.host", DEFAULT_PRODUCTION_HOST)) or DEFAULT_PRODUCTION_HOST


def central_instance() -> str:
    """Return live ``_miot-central`` instance label."""
    value = get("production.central_instance", DEFAULT_CENTRAL_INSTANCE)
    text = value.strip() if isinstance(value, str) else ""
    return text or DEFAULT_CENTRAL_INSTANCE


def yaml_central() -> str:
    """Return unicast mDNS hint target (``production.host``)."""
    return production_host()


def seen_path() -> Path:
    raw = _env(ENV_SEEN)
    if raw:
        return Path(raw)
    return _root() / "data" / "local" / SEEN_NAME


def _read_capped_ascii(path: Path, max_bytes: int) -> str | None:
    """Read a regular non-symlink ASCII file up to ``max_bytes``, or ``None``."""
    raw = safeio.read_bytes_capped(path, max_bytes, follow_symlinks=False, nonblock=True)
    if raw is None:
        return None
    try:
        return raw.decode("ascii")
    except UnicodeError:
        return None


def read_seen(path: Path | None = None) -> tuple[str, int] | None:
    """Return ``(ip, unix_ts)`` from a valid ``<ts> <ip>`` seen file, or ``None``."""
    target = path if path is not None else seen_path()
    text = _read_capped_ascii(target, _MAX_SEEN_BYTES)
    if text is None:
        return None
    line = text.splitlines()[0].strip() if text else ""
    parts = line.split(" ")
    if len(parts) != 2:
        return None
    ts_s, host = parts
    if not ts_s or not ts_s.isascii() or not ts_s.isdigit() or len(ts_s) > 10:
        return None
    ip = ipv4(host)
    if not ip:
        return None
    return ip, int(ts_s)


def seen_fresh(path: Path | None = None, *, now: float | None = None) -> str:
    """Return fresh non-self seen IP, or ``""``."""
    parsed = read_seen(path)
    if parsed is None:
        return ""
    ip, ts = parsed
    stamp = time.time() if now is None else now
    age = stamp - ts
    if age < 0 or age > SEEN_TTL_S:
        return ""
    if is_self(ip):
        return ""
    return ip


def _mdns_disabled() -> bool:
    return (
        safeio.env_flag("XH_OFFLINE")
        or safeio.parse_bool(os.environ.get(ENV_MDNS)) is False
    )


def _encode_name(name: str) -> bytes:
    return mdns_wire.encode_name(name, max_label=_MAX_LABEL, max_name=_MAX_NAME)


def _decode_name(data: bytes, off: int) -> tuple[str, int]:
    return mdns_wire.decode_name(data, off, max_jumps=_MAX_NAME_JUMPS, max_name=_MAX_NAME)


def a_for_instance(data: bytes, instance: str) -> str:
    """Return non-self IPv4 of ``instance``'s SRV target in a DNS packet, or ``""``."""
    if len(data) < 12:
        return ""
    try:
        qd, an, ns, ar = struct.unpack(">HHHH", data[4:12])
    except struct.error:
        return ""
    inst = f"{instance}.{SERVICE}".lower().rstrip(".")
    off = 12
    for _ in range(min(qd, 64)):
        _name, end = _decode_name(data, off)
        if end <= off or end + 4 > len(data):
            return ""
        off = end + 4
    srv_target = ""
    addrs: dict[str, str] = {}
    for _ in range(min(an + ns + ar, 256)):
        name, end = _decode_name(data, off)
        if end <= off or end + 10 > len(data):
            break
        try:
            rtype, _rclass, _ttl, rdlen = struct.unpack(">HHIH", data[end:end + 10])
        except struct.error:
            break
        start = end + 10
        finish = start + rdlen
        if finish > len(data):
            break
        n = name.lower().rstrip(".")
        if rtype == TYPE_SRV and n == inst and rdlen >= 6:
            target, _tend = _decode_name(data, start + 6)
            if target:
                srv_target = target.lower().rstrip(".")
        elif rtype == TYPE_A and rdlen == 4:
            ip = ipv4(socket.inet_ntoa(data[start:start + 4]))
            if ip:
                addrs[n] = ip
        off = finish
    if not srv_target:
        return ""
    alt = (
        srv_target.removesuffix(".local").rstrip(".")
        if srv_target.endswith(".local")
        else f"{srv_target}.local"
    )
    for key in (srv_target, alt):
        ip = addrs.get(key)
        if ip and not is_self(ip):
            return ip
    return ""


def _ptr_query() -> bytes:
    return (
        struct.pack(">HHHHHH", 0, 0, 1, 0, 0, 0)
        + _encode_name(SERVICE)
        + struct.pack(">HH", TYPE_PTR, 1)
    )


def browse_mdns(*, timeout: float = MDNS_WAIT_S, instance: str | None = None) -> str:
    """Send a read-only PTR query for ``_miot-central._tcp`` and return IP or ``""``."""
    if _mdns_disabled():
        return ""
    label = instance if instance is not None else central_instance()
    if not label:
        return ""
    query = _ptr_query()
    dests = [(MDNS_GROUP, MDNS_PORT)]
    hint = yaml_central()
    if hint and not is_self(hint):
        dests.append((hint, MDNS_PORT))
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.bind(("0.0.0.0", 0))
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 255)
        wait_s = max(0.05, float(timeout))
        sock.settimeout(wait_s)
        for dest in dests:
            with contextlib.suppress(OSError):
                sock.sendto(query, dest)
        deadline = time.monotonic() + wait_s
        while time.monotonic() < deadline:
            try:
                data, _peer = sock.recvfrom(4096)
            except (socket.timeout, OSError, ValueError):
                break
            ip = a_for_instance(data, label)
            if ip:
                return ip
    except OSError:
        return ""
    finally:
        with contextlib.suppress(OSError):
            sock.close()
    return ""


def resolve() -> Resolved:
    """Resolve the 中枢 IPv4 and source step, refusing self-addresses."""
    env_raw = _env(ENV_HOST)
    if env_raw:
        ip = ipv4(env_raw)
        if not ip:
            raise CentralRefused(f"{ENV_HOST} is not a unicast IPv4: {env_raw!r}")
        if is_self(ip):
            raise CentralRefused(
                f"{ENV_HOST}={ip} is this box; refusing to splice 18883 to ourselves"
            )
        return Resolved(ip, "env")
    cap = production_host()
    if cap and not is_self(cap):
        return Resolved(cap, "production.host")
    raise CentralRefused(
        f"resolved central would be this box ({cap or 'none'}); "
        "refusing to splice 18883 to ourselves"
    )


def central_host() -> str:
    return resolve().host


def _atomic_write(path: Path, text: str) -> None:
    if path.is_symlink():
        path.unlink()
    safeio.atomic_write_bytes(path, text.encode("ascii"), sync=True, refuse_symlink=False)


def _policy_set(text: str, key: str, value: str) -> str:
    lines = text.splitlines()
    found = False
    out: list[str] = []
    prefix = key + "="
    for line in lines:
        if line.startswith(prefix):
            out.append(f"{key}={value}")
            found = True
        else:
            out.append(line)
    if not found:
        out.append(f"{key}={value}")
    body = "\n".join(out)
    return body if body.endswith("\n") else body + "\n"


def _policy_paths() -> tuple[Path, Path]:
    root = _root()
    policy = _env("GW_POLICY")
    role = _env("GW_ROLEFILE")
    return (
        Path(policy) if policy else root / "data" / "local" / "role-policy",
        Path(role) if role else root / "data" / "local" / "gw_role",
    )


def sync_role_policy(
    policy_path: Path | None = None,
    role_path: Path | None = None,
) -> list[str]:
    """Update ``role-policy`` from ``hub.yaml`` without modifying ``gw_role``."""
    changes: list[str] = []
    default_policy, _default_role = _policy_paths()
    policy = policy_path if policy_path is not None else default_policy
    host = production_host()
    if is_self(host):
        raise CentralRefused(
            f"production.host={host} is this box; refusing to write it as PROD_HOST"
        )
    allow_s = "1" if lanplane.open_gate("allow_primary") else "0"
    try:
        if policy.is_symlink():
            policy.unlink()
            current = ""
        else:
            loaded = _read_capped_ascii(policy, _MAX_POLICY_BYTES)
            current = loaded if loaded is not None else ""
    except OSError:
        current = ""
    orig = current if not current or current.endswith("\n") else current + "\n"
    updated = _policy_set(orig, "PROD_HOST", host)
    updated = _policy_set(updated, "ALLOW_PRIMARY", allow_s)
    if updated != orig:
        _atomic_write(policy, updated)
        orig_lines = orig.splitlines()
        if f"PROD_HOST={host}" not in orig_lines:
            changes.append(f"PROD_HOST -> {host} (hub.yaml production.host)")
        if f"ALLOW_PRIMARY={allow_s}" not in orig_lines:
            changes.append(f"ALLOW_PRIMARY -> {allow_s} (hub.yaml lan_plane.allow_primary)")
    return changes


def _emit(text: str) -> int:
    try:
        sys.stdout.write(text + "\n")
        sys.stdout.flush()
    except BrokenPipeError:
        return 1
    return 0


if __name__ == "__main__":
    argv = sys.argv[1:]
    cmd = argv[0] if argv else "host"
    if cmd in ("-h", "--help", "help"):
        print("usage: central_host.py [host|source|instance|sync-role]")
        raise SystemExit(0)
    try:
        if cmd == "instance":
            raise SystemExit(_emit(central_instance()))
        if cmd == "sync-role":
            changes = sync_role_policy()
            for line in changes:
                sys.stderr.write(f"[central-host] {line}\n")
            raise SystemExit(0)
        got = resolve()
        if cmd == "source":
            raise SystemExit(_emit(f"{got.host} {got.source}"))
        if cmd == "host":
            raise SystemExit(_emit(got.host))
        print(f"central_host.py: unknown command {cmd!r}", file=sys.stderr)
        raise SystemExit(2)
    except CentralRefused as exc:
        print(f"central_host: {exc}", file=sys.stderr)
        raise SystemExit(2) from exc
