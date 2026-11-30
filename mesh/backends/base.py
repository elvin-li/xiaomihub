"""Mesh management backends.

cab_meshd is Xiaomi WHC only. This interface is what can later drive
802.11s / batman-adv / EasyMesh without pretending they share a wire protocol.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Protocol


@dataclass(frozen=True)
class MeshNode:
    """One thing that answered at `address`, as `backend` understood it.

    `detail` is a claim by whatever answered, not a fact about it: no backend
    here authenticates the peer (see xiaomi_cab.tls_context), so a node in a
    detect result means "something answered on that address:port".
    """

    role: str
    address: str
    backend: str
    detail: dict = field(default_factory=dict)


class MeshBackend(Protocol):
    name: str
    # One line for `meshctl backends`, which builds its whole table out of the
    # registry. Part of the interface rather than of that command: a backend
    # reachable through `--backend` and absent from the listing is a name an
    # operator can only find by reading the source.
    description: str

    def detect(self, *, offline: bool | None = None) -> list[MeshNode]:
        """Read-only: is a controller reachable? Never joins.

        `offline` is a floor and not a default: a backend that honours the
        repo-wide switch must refuse to probe even when False is passed, so a
        caller deep in a sync loop cannot undo the operator's decision.
        Backends that never reach the wire accept it and ignore it — the two
        must answer the same call, or pinning one of them offline is a
        TypeError from the other.
        """

    def join(self) -> None:
        """Become a satellite. Must be explicitly requested."""
