"""Protocol wire codecs (DNS/mDNS, MIPS TLV, MQTT v3.1.1)."""
from __future__ import annotations

import importlib

__all__ = ["mdns", "mips", "mqtt"]


def __getattr__(name: str):
    if name in ("mdns", "mips", "mqtt"):
        mod = importlib.import_module(f"{__name__}.{name}")
        globals()[name] = mod
        return mod
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(__all__))
