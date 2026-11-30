"""Stub backend for later vanilla OpenWrt 802.11s / batman-adv.

Not Xiaomi WHC. Same meshctl, different wire.
"""
from __future__ import annotations

from mesh.backends.base import MeshNode


class OpenWrt11sBackend:
    name = "openwrt_11s"
    # What `meshctl backends` prints for this name. See cmd_backends() there:
    # the command used to hold its own copy of this line, so a backend added to
    # the registry was absent from the one command that lists the registry.
    description = "Stub for later 802.11s / batman-adv. Not WHC."

    def detect(self, *, offline: bool | None = None) -> list[MeshNode]:
        """Read-only stub: no probe is implemented, so nothing is ever found.

        `offline` is accepted and ignored, because there is nothing here to
        turn off. It is in the signature so the two backends answer the same
        call: mesh/meshctl.py does not pass it today, but a caller pinning one
        backend offline must not get a TypeError from the other.
        """
        return []

    def join(self) -> None:
        """Always refuses: there is no 802.11s join logic in this repo yet."""
        raise NotImplementedError(
            "openwrt_11s join is not implemented: this backend is a stub for a "
            "future vanilla OpenWrt 802.11s / batman-adv setup (uci mesh key, "
            "vlan, radio config). It never touches Xiaomi WHC and it does not "
            "change any gateway configuration."
        )
