# Changelog

## 0.2.0

- Initial public Home Assistant OS Add-on release (`aarch64`, `armv7`, `amd64`).
- Pure-Python stdlib Linux mDNS auto-negotiator & MiWiFi responder (zero Avahi dependency).
- Unified single-process supervisor + native Alpine nginx (~25-30 MB RAM, zero idle `qemu-arm`).
- Automatic `/data/options.json` config generation, LAN IP auto-detection, and `/share/xiaomihub` asset import.
- In-place `/data/miot_rootfs` OTA applier without requiring Docker socket access.
