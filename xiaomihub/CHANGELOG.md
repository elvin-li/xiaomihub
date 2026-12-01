# Changelog

Newest first. Entries come from the repository history (`git log`); the add-on version is the `version` in `config.yaml`.

## Unreleased (after 0.3.1, up to 2026-12-01)

### Fixed

- Election: prevent a split brain when the primary role switches over, and detach `apple-hostd` (macOS host helper) cleanly.
- Failover: evict unreachable mDNS primaries and tell apart peers that share the `XiaoQiang.local` name.
- macOS `apple_hostd`: refresh the backup TXT profile immediately after a primary promotion.
- BLE gateway: report `_sync.bt_gateway_changed`, acknowledge cloud props reliably, answer `ble_mesh_ascribe`.
- BLE gateway: support passive BLE binding for several gateways and the HyperConnect MIPS bridge.
- BLE gateway and Mesh: register `_sync.ble_mesh_ctl_info`, align the RD08 props and the WHC DID.
- BLE gateway: keepalive `uptype=1` and Mesh `hops=0` now match hardware gateways.

### Changed

- Sanitized real device IDs, hashes and personal LAN details from docs and tests (the repository is public).

## 0.3.1 - 2026-11-30

### Changed

- Updated the RAM figures to about 27 MB (native sidecar) and about 95 MB (de-shelled `central_software_pack`) and refreshed the add-on description.

## 0.3.0 - 2026-11-30

### Added

- De-shelled `central_software_pack` with native http, stunnel and rsync, plus a Home Assistant MQTT bridge (auto discovery).
- Native Geek UI server (`lan/geek_ui.py`) and one unified `scripts/supervisor.py`.
- MiBeacon BLE broadcast gateway (macOS CoreBluetooth and Linux BlueZ) with the `enable_ble_gateway` option, default off.
- Experimental BLE Mesh 1.0/2.0 over GATT Proxy: device table, MIoT/SIG control plane, unprovisioned-device discovery, phone-bind takeover. BLE and Mesh are configurable on `:18088`.
- The BLE gateway answers `bt_gateway_status` and keeps the Mi Home app toggle in sync with `ble-gateway.json`; keepalives use the official uptype 3/2.

### Changed

- Single-process nginx, `exec python3 -OO` as PID 1, slimmer rootfs and images.
- `/identity` no longer renders the raw production DID.

### Fixed

- CI test isolation; `ot` entry points answer `--help`.

## 0.2.0 - 2026-11-30

- Initial public Home Assistant OS Add-on release (`aarch64`, `armv7`, `amd64`).
- Pure-Python stdlib Linux mDNS auto-negotiator and MiWiFi responder (zero Avahi dependency).
- Unified single-process supervisor + native Alpine nginx (~25-30 MB RAM, zero idle `qemu-arm`).
- Automatic `/data/options.json` config generation, LAN IP auto-detection, and `/share/xiaomihub` asset import.
- In-place `/data/miot_rootfs` OTA applier without requiring Docker socket access.
