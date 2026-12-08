"""Pure ``miIO.info`` payload builders without binding UDP 54321.

Validates identity and network fields from environment and config so invalid
values degrade to safe defaults. The device token is never returned.
"""
from __future__ import annotations

import math
import os
import re
import socket

from hubconf import _sections as _hubconf_sections, get
from lanplane import ipv4 as _ipv4, unicast_ipv4 as _unicast_ipv4

_HUBCONF_GET = get

DEFAULT_FW_VER = "1.1.96"
DEFAULT_GW = "192.168.1.202"
NO_GATEWAY = "0.0.0.0"
DEFAULT_ADVERTISE_IP = "192.168.1.206"
ORBSTACK_VM_IP = "192.168.139.2"
_EXCLUDED_ADVERTISE_IPS = frozenset({ORBSTACK_VM_IP, DEFAULT_GW})

_FW_VER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+\-]{0,31}$")
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")
_MAX_FIELD = 128
MAX_ID_CHARS = _MAX_FIELD


def firmware_ver() -> str:
    """Return validated RD08 ROM version from ``MIIO_FW_VER`` or ``DEFAULT_FW_VER``."""
    val = (os.environ.get("MIIO_FW_VER") or "").strip()
    return val if _FW_VER_RE.fullmatch(val) else DEFAULT_FW_VER


def _advertisable(value) -> str:
    """Return canonical unicast IPv4 usable by the App, or ``""``."""
    ip = _unicast_ipv4(value, exclude=_EXCLUDED_ADVERTISE_IPS)
    if not ip:
        return ""
    try:
        from identity_store import is_production_host

        if is_production_host(ip):
            return ""
    except Exception:
        pass
    return ip


def _probe_ip() -> str:
    """Return the kernel-selected source IPv4 for a LAN send without emitting packets."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    except OSError:
        return ""
    try:
        sock.connect(("192.0.2.1", 1))
        return str(sock.getsockname()[0] or "")
    except (OSError, IndexError, TypeError):
        return ""
    finally:
        sock.close()


def advertise_ip() -> str:
    """Return canonical unicast LAN IPv4 from env, ``local.host``, or ``DEFAULT_ADVERTISE_IP``."""
    for key in ("MIIO_ADVERTISE_IP", "MDNS_IP"):
        ip = _advertisable(os.environ.get(key))
        if ip:
            return ip
    ip = _advertisable(get("local.host"))
    if ip:
        return ip
    return DEFAULT_ADVERTISE_IP


def _gw_from_raw(raw: object) -> str:
    text = raw.strip() if isinstance(raw, str) else ""
    if not text:
        return NO_GATEWAY
    return _ipv4(text) or NO_GATEWAY


def production_gateway() -> str:
    """Return ``netif.gw``: ``production.host`` (default ``DEFAULT_GW``), or ``NO_GATEWAY``."""
    return _gw_from_raw(get("production.host", DEFAULT_GW))


def info_config() -> tuple[str, str, str]:
    """Return ``(firmware_ver, advertise_ip, production_gateway)`` with at most one config read."""
    fw = firmware_ver()
    if get is not _HUBCONF_GET:
        return fw, advertise_ip(), production_gateway()
    adv = ""
    for key in ("MIIO_ADVERTISE_IP", "MDNS_IP"):
        adv = _advertisable(os.environ.get(key))
        if adv:
            break
    sections = _hubconf_sections()
    if not adv:
        local_sec = sections.get("local")
        local_host = local_sec.get("host", "") if isinstance(local_sec, dict) else ""
        adv = _advertisable(local_host) or DEFAULT_ADVERTISE_IP
    prod_sec = sections.get("production")
    if isinstance(prod_sec, dict) and "host" in prod_sec:
        raw_gw = prod_sec["host"]
    else:
        raw_gw = DEFAULT_GW
    return fw, adv, _gw_from_raw(raw_gw)


def _field(value) -> str:
    """Return a sanitized, length-bounded scalar identifier, or ``""``."""
    if isinstance(value, str):
        text = value
    elif isinstance(value, int) and not isinstance(value, bool):
        text = str(value)
    else:
        return ""
    return _CTRL_RE.sub("", text).strip()[:_MAX_FIELD]


def message_id(mid):
    """Return ``mid`` when valid standard JSON and within ``MAX_ID_CHARS``, else ``1``."""
    if isinstance(mid, str):
        return mid if len(mid) <= MAX_ID_CHARS else 1
    if isinstance(mid, int):
        return mid
    if isinstance(mid, float) and math.isfinite(mid):
        return mid
    return 1


def info_result(info: dict, fw_ver: str, local_ip: str, gw: str, mid=1) -> dict:
    """Build encrypted ``miIO.info`` response dict with empty token."""
    src = info if isinstance(info, dict) else {}
    ip = _advertisable(local_ip) or advertise_ip()
    gateway = _ipv4(gw) or DEFAULT_GW
    ver = fw_ver.strip() if isinstance(fw_ver, str) else ""
    if not _FW_VER_RE.fullmatch(ver):
        ver = DEFAULT_FW_VER
    return {
        "id": message_id(mid),
        "result": {
            "did": _field(src.get("did")),
            "model": _field(src.get("model")) or "xiaomi.router.rd08",
            "mac": _field(src.get("mac")),
            "token": "",
            "fw_ver": ver,
            "hw_ver": "Linux",
            "life": 0,
            "netif": {
                "localIp": ip,
                "mask": "255.255.255.0",
                "gw": gateway,
            },
        },
    }
