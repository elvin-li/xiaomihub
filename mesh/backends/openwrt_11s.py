"""Stub backend for vanilla OpenWrt 802.11s / batman-adv."""
from __future__ import annotations

from mesh.backends.base import MeshNode


class OpenWrt11sBackend:
    name = "openwrt_11s"
    description = "Stub for later 802.11s / batman-adv. Not WHC."

    def detect(self, *, offline: bool | None = None) -> list[MeshNode]:
        """Read-only stub; accepts `offline` to match sibling backends and returns []."""
        return []

    def join(self) -> None:
        """Refuse join; no 802.11s join implementation exists yet."""
        raise NotImplementedError(
            "openwrt_11s join is not implemented: this backend is a stub for a "
            "future vanilla OpenWrt 802.11s / batman-adv setup (uci mesh key, "
            "vlan, radio config). It never touches Xiaomi WHC and it does not "
            "change any gateway configuration."
        )
