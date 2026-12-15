"""Mesh management backend data types."""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class MeshNode:
    """One peer that answered at `address`, as `backend` reported it.

    `detail` reflects the peer's response; backends do not authenticate peers
    (see `xiaomi_cab.tls_context`).
    """

    role: str
    address: str
    backend: str
    detail: dict = field(default_factory=dict)
