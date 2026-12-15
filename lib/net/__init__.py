"""Network transport helpers (bounded HTTP deadlines, TCP splice, wakeup pipes).

Lazy submodule loading via PEP 562 prevents ``from net import wake_loop`` or
``from net import tcp_splice`` from pulling ``http_deadline`` (``urllib`` / ``ssl`` /
``email.*``) into processes that do not perform outbound HTTP requests.
"""
from __future__ import annotations

import importlib

__all__ = ["http_deadline", "http_server", "mqtt_client", "tcp_splice", "wake_loop"]


def __getattr__(name: str):
    if name in __all__:
        mod = importlib.import_module(f"{__name__}.{name}")
        globals()[name] = mod
        return mod
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(__all__))
