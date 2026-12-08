"""Resolve the family's 中枢 MQTT host.

production.host (192.168.1.202) is both the WHC CAP (cab_meshd, geek UI, tbus)
and the production 中枢 that owns :18883. The resolver always prefers XH_CENTRAL_HOST
and otherwise falls back to production.host, ignoring any other router's heartbeat
or mDNS answer. The heartbeat writer (lan/mdns_advertise.py) accepts only
production.host's primary profile.
A resolved address that is this box (local.host / local.mac_host /
192.168.1.204 / 192.168.1.206 / loopback) is refused: splicing 18883 to
ourselves is the Address-already-in-use loop in central-pass.log.
browse_mdns() / a_for_instance() remain as read-only helpers (one PTR query,
nothing advertised) but resolve() no longer calls them.
Scripts must not rewrite hub.yaml; this module only reads it.
"""
from __future__ import annotations

import os
import socket
import struct
import sys
import time
from dataclasses import dataclass
from pathlib import Path

from hubconf import get, load as load_hubconf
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
# This box's LAN addresses even when hub.yaml local.host has not caught up.
OWN_DEFAULTS = frozenset({"192.168.1.204", "192.168.1.206"})
_TRUE = frozenset({"1", "true", "yes", "on"})
_FALSE = frozenset({"0", "false", "no", "off"})
_MAX_LABEL = 63
_MAX_NAME = 255
_MAX_NAME_JUMPS = 16
TYPE_A, TYPE_PTR, TYPE_SRV = 1, 12, 33


class CentralRefused(RuntimeError):
    """No usable 中枢, or the operator pointed us at ourselves."""


@dataclass(frozen=True)
class Resolved:
    host: str
    source: str


def _env(name: str) -> str:
    return (os.environ.get(name) or "").strip()


def _root() -> Path:
    raw = _env("XIAOMIHUB_ROOT")
    if raw:
        return Path(raw)
    return Path(__file__).resolve().parents[1]


def ipv4(value: object) -> str:
    """Canonical dotted-quad unicast IPv4, or ""."""
    if not isinstance(value, str):
        return ""
    parts = value.strip().split(".")
    if len(parts) != 4:
        return ""
    octets: list[int] = []
    for part in parts:
        if not (1 <= len(part) <= 3) or not part.isascii() or not part.isdigit():
            return ""
        num = int(part)
        if num > 255:
            return ""
        octets.append(num)
    if octets[0] == 0 or octets[0] >= 224:
        return ""
    return ".".join(str(n) for n in octets)


def is_loopback(ip: str) -> bool:
    return bool(ip) and ip.startswith("127.")


def own_addresses() -> set[str]:
    """Addresses that mean 'this box'. Splicing 18883 to one of these loops."""
    out = set(OWN_DEFAULTS)
    local = load_hubconf().get("local")
    if isinstance(local, dict):
        for key in ("host", "mac_host"):
            ip = ipv4(local.get(key, ""))
            if ip:
                out.add(ip)
    return out


def is_self(value: object) -> bool:
    ip = ipv4(value) if not (isinstance(value, str) and is_loopback(value.strip())) else value.strip()
    if not ip:
        raw = value.strip() if isinstance(value, str) else ""
        if raw.startswith("127."):
            return True
        return False
    if is_loopback(ip):
        return True
    return ip in own_addresses()


def production_host() -> str:
    """The production 中枢 (primary) and WHC CAP: hub.yaml production.host."""
    return ipv4(get("production.host", DEFAULT_PRODUCTION_HOST)) or DEFAULT_PRODUCTION_HOST


def central_instance() -> str:
    """Live _miot-central instance label, never production.mdns_instance."""
    value = get("production.central_instance", DEFAULT_CENTRAL_INSTANCE)
    text = value.strip() if isinstance(value, str) else ""
    return text or DEFAULT_CENTRAL_INSTANCE


def yaml_central() -> str:
    """Unicast mDNS hint: production.host, not a separate hardcoded 中枢.

    browse_mdns() and the observer query both multicast and unicast because
    multicast often drops the first packet on this LAN; the unicast target is
    production.host.
    """
    return production_host()


def seen_path() -> Path:
    raw = _env(ENV_SEEN)
    if raw:
        return Path(raw)
    return _root() / "data" / "local" / SEEN_NAME


def _read_capped_ascii(path: Path, max_bytes: int) -> str | None:
    """Read a regular non-symlink ASCII file up to `max_bytes`, or None."""
    raw = safeio.read_bytes_capped(path, max_bytes, follow_symlinks=False, nonblock=True)
    if raw is None:
        return None
    try:
        return raw.decode("ascii")
    except UnicodeError:
        return None


def read_seen(path: Path | None = None) -> tuple[str, int] | None:
    """(`ip`, unix_ts) from a well-formed seen file, or None.

    Same shape gw_runlevel.local production_seen() requires: `<ts> <ip>` and
    nothing else. A symlink, extra field, or non-digit ts is rejected.
    """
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
    """Fresh seen IP, or "". Self-addresses are not a central."""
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


def _env_flag(name: str) -> bool:
    return _env(name).lower() in _TRUE


def _mdns_disabled() -> bool:
    if _env_flag("XH_OFFLINE"):
        return True
    raw = _env(ENV_MDNS).lower()
    if raw in _FALSE:
        return True
    return False


def _encode_name(name: str) -> bytes:
    return mdns_wire.encode_name(name, max_label=_MAX_LABEL, max_name=_MAX_NAME)


def _decode_name(data: bytes, off: int) -> tuple[str, int]:
    return mdns_wire.decode_name(data, off, max_jumps=_MAX_NAME_JUMPS, max_name=_MAX_NAME)


def a_for_instance(data: bytes, instance: str) -> str:
    """IPv4 of `instance`'s SRV target in a DNS packet, or "".

    Compression pointers in SRV/PTR rdata point into the whole datagram, so
    names are decoded against `data`, not against a sliced rdata copy.
    """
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
    keys = [srv_target]
    if srv_target.endswith(".local"):
        keys.append(srv_target[: -len(".local")].rstrip("."))
    else:
        keys.append(srv_target + ".local")
    for key in keys:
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
    """Read-only PTR of _miot-central._tcp. Empty on any failure.

    One query, multicast plus a unicast hint at production.host when
    that is not this box. Does not advertise, does not write the seen file.
    """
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
        sock.settimeout(max(0.05, float(timeout)))
        for dest in dests:
            try:
                sock.sendto(query, dest)
            except OSError:
                continue
        deadline = time.monotonic() + max(0.05, float(timeout))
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
        try:
            sock.close()
        except OSError:
            pass
    return ""


def resolve() -> Resolved:
    """The 中枢 IPv4 and which step produced it. Never this box."""
    env_raw = _env(ENV_HOST)
    if env_raw:
        ip = ipv4(env_raw)
        if not ip:
            raise CentralRefused(
                f"{ENV_HOST} is not a unicast IPv4: {env_raw!r}"
            )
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
        f"refusing to splice 18883 to ourselves"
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
    """Rewrite a stale role-policy so hub.yaml wins.
    PROD_HOST is always production.host, never a heartbeat or mDNS answer:
    gw_runlevel's production_seen() compares the heartbeat IP to this key, so
    any other value lets a different router satisfy the gate. ALLOW_PRIMARY
    follows lan_plane.allow_primary.
    gw_role is deliberately not touched (role_path is accepted for callers
    that pass it). A `primary` there is turned into the durable
    primary-blocked fuse by gw_runlevel's auto; rewriting it here to
    local.intended_role made auto believe the election had said `secondary`
    and so never wrote the fuse.
    """
    changes: list[str] = []
    default_policy, _default_role = _policy_paths()
    policy = policy_path if policy_path is not None else default_policy
    host = production_host()
    if is_self(host):
        raise CentralRefused(
            f"production.host={host} is this box; refusing to write it as PROD_HOST"
        )
    allow_primary = lanplane.open_gate("allow_primary")
    allow_s = "1" if allow_primary else "0"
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
        if f"PROD_HOST={host}" not in orig.splitlines():
            changes.append(f"PROD_HOST -> {host} (hub.yaml production.host)")
        if f"ALLOW_PRIMARY={allow_s}" not in orig.splitlines():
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
