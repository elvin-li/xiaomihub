"""LAN-plane gates from ``hub.yaml``.

Each gate is committed on or off individually. ``open_gate()`` is live only
when ``lan_plane.enabled`` and the per-feature key are both true; a closed
gate keeps its process on loopback.

  lan_plane.enabled            master gate
  lan_plane.<name>             per-feature gate
"""
from __future__ import annotations

import os
import re

from hubconf import _sections as _hubconf_sections, get, load

_HUBCONF_LOAD = load

TRUE = frozenset({"1", "true", "yes", "on"})
FALSE = frozenset({"0", "false", "no", "off"})
_BOOL = TRUE | FALSE

GATES = (
    "miio_udp_54321",
    "mdns_miot_central",
    "miwifi_discovery",
    "allow_secondary",
    "allow_primary",
    "allow_production_identity",
    "mosquitto_18883",
    "cab_meshd_join",
    "cab_meshd_cap",
    "ble_mesh",
    "cloud_ot",
)

# lan_plane keys that configure a gate rather than acting as boolean switches.
_SETTINGS = frozenset({"enabled", "miio_bind", "mdns_instance", "miwifi_hostname"})

_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")
MAX_RISK_CHARS = 160

MAX_GATE_NAME = 48
_GATE_NAME_RE = re.compile(
    r"^[A-Za-z0-9][A-Za-z0-9._\-]{0,%d}$" % (MAX_GATE_NAME - 1)
)


def _section() -> dict:
    try:
        if load is _HUBCONF_LOAD:
            sec = _hubconf_sections().get("lan_plane", {})
        else:
            sec = load().get("lan_plane", {})
        return sec if isinstance(sec, dict) else {}
    except Exception:
        return {}


def _flag_in(section: dict, name: str, default: bool = False) -> bool:
    raw = section.get(name, "")
    if not isinstance(raw, str):
        raw = str(raw)
    clean = raw.strip().lower()
    return clean in TRUE if clean else default


def flag(name: str, default: bool = False) -> bool:
    raw = get(f"lan_plane.{name}", "").strip().lower()
    return raw in TRUE if raw else default


def enabled() -> bool:
    return flag("enabled")


def lan_wanted(armed: bool) -> bool:
    """Return True when ``armed`` is set and ``lan_plane.enabled`` is true."""
    return bool(armed) and enabled()


def open_gate(name: str) -> bool:
    """Return True only when the master gate and ``name`` are both true."""
    sec = _section()
    return _flag_in(sec, "enabled") and _flag_in(sec, name)


def bind_addr(name: str, key: str = "miio_bind") -> str:
    """Return configured LAN address when the gate is open, else loopback."""
    if not open_gate(name):
        return "127.0.0.1"
    return get(f"lan_plane.{key}", "127.0.0.1").strip() or "127.0.0.1"


def why_closed(name: str) -> str:
    sec = _section()
    if not _flag_in(sec, "enabled"):
        return "lan_plane.enabled is false in hub.yaml"
    if not _flag_in(sec, name):
        return f"lan_plane.{name} is false in hub.yaml"
    return ""


def risk(name: str) -> str:
    """Return sanitized, length-bounded ``lan_plane_risk.<name>`` text."""
    text = _CTRL_RE.sub("", get(f"lan_plane_risk.{name}", "")).strip()
    if len(text) > MAX_RISK_CHARS:
        return text[:MAX_RISK_CHARS] + "..."
    return text


def gate_names() -> tuple[str, ...]:
    """Return ``GATES`` followed by any sorted valid extra boolean gates in ``hub.yaml``."""
    try:
        return _gate_names_from(_section())
    except Exception:
        return GATES


def _gate_names_from(section: dict) -> tuple[str, ...]:
    extra = sorted(
        name
        for name, value in section.items()
        if name not in _SETTINGS
        and name not in GATES
        and isinstance(name, str)
        and _GATE_NAME_RE.fullmatch(name)
        and isinstance(value, str)
        and value.strip().lower() in _BOOL
    )
    return GATES + tuple(extra)


def state() -> dict:
    sec = _section()
    en = _flag_in(sec, "enabled")
    try:
        names = _gate_names_from(sec)
    except Exception:
        names = GATES
    return {"enabled": en, **{n: (en and _flag_in(sec, n)) for n in names}}


def shown_text(value: object, max_len: int = 64) -> str:
    """Format a bounded single-line printable label for log/error strings."""
    text = "" if value is None else str(value)
    if not text.isascii():
        clipped = text[:max_len]
        return ascii(clipped) + ("..." if len(text) > max_len else "")
    if len(text) > max_len:
        return text[:max_len] + "..."
    return text


def ipv4(value: object) -> str:
    """Return canonical dotted-quad IPv4 string, or ``""`` if invalid."""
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
    return ".".join(str(num) for num in octets)


def unicast_ipv4(value: object, *, exclude: frozenset[str] = frozenset()) -> str:
    """Return canonical bindable/dialable unicast IPv4, or ``""``."""
    ip = ipv4(value)
    if not ip or ip in exclude:
        return ""
    first = int(ip.split(".", 1)[0])
    if first == 0 or first >= 224:
        return ""
    return ip


def is_loopback(host: str) -> bool:
    ip = ipv4(host)
    return bool(ip) and ip.startswith("127.")


def parse_port(
    value: object,
    *,
    allow_ephemeral: bool = False,
    max_digits: int = 5,
) -> int | None:
    """Parse an integer/ASCII TCP or UDP port number inside ``1..65535``."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        num = value
    else:
        text = str(value if value is not None else "").strip()
        if not text or not (text.isascii() and text.isdigit()) or len(text) > max_digits:
            return None
        num = int(text)
    if num == 0 and allow_ephemeral:
        return 0
    if 1 <= num <= 65535:
        return num
    return None


def offline_reason(env_vars: tuple[str, ...]) -> str:
    """Return an offline-mode explanation when any env var in ``env_vars`` is enabled."""
    pinned = [
        name
        for name in env_vars
        if os.environ.get(name, "").strip().lower() in TRUE
    ]
    if not pinned:
        return ""
    return f"offline mode is pinned ({' / '.join(pinned)})"
