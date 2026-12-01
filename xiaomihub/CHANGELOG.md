# Changelog

Newest first. Entries come from the repository history (`git log`); the add-on version is the `version` in `config.yaml`.

## 0.3.2 - 2026-12-01

### Fixed

- Central pack: an exception no longer stops the whole pack. A failed start is retried with backoff and prepares the rootfs once; vendor services that keep dying restart with backoff (2 s doubling to 300 s; broker, syslogd and property_service up to 30 s).
- BLE gateway and MIPS bridge: malformed input (deeply nested JSON, NaN/Infinity/1e999, a bad upRule) drops that one message instead of ending the worker. The remote device table is bounded and aged on the monotonic clock; sends on non-blocking sockets write whole messages, at most 2 s per message; a UTF-8 character split across reads stays whole; the stream resynchronises after a malformed object; past 128 in-flight requests only the oldest are evicted.
- MIPS http: the cloud accessToken is sent only to the expected Xiaomi host; the local/http job queue is bounded; an oversize MQTT packet is skipped instead of being parsed as frames.
- dnssd bridge: a bad port in `live-primary.json`, or an oversize or unreadable `live-peers.json`, no longer ends the bridge or reads as "no hubs"; no blocking I/O in its event loop.
- Home Assistant MQTT bridge: a bad incoming command no longer ends the bridge thread.
- Linux OTA: a failing request is set aside after five tries; `.prev` is never removed through a mount; hard links stay inside the rootfs.
- macOS `apple_hostd`: a restarted hostd keeps `live-peers.json` until it has found a primary, so a restart no longer tells the container that every hub left.
- Tests no longer write the checkout's `data/local`.
- Election: prevent a split brain when the primary role switches over, and detach `apple-hostd` (macOS host helper) cleanly.
- Failover: evict unreachable mDNS primaries and tell apart peers that share the `XiaoQiang.local` name.
- macOS `apple_hostd`: refresh the backup TXT profile immediately after a primary promotion.
- BLE gateway: report `_sync.bt_gateway_changed`, acknowledge cloud props reliably, answer `ble_mesh_ascribe`.
- BLE gateway: support passive BLE binding for several gateways and the HyperConnect MIPS bridge.
- BLE gateway and Mesh: register `_sync.ble_mesh_ctl_info`, align the RD08 props and the WHC DID.
- BLE gateway: keepalive `uptype=1` and Mesh `hops=0` now match hardware gateways.

### Changed

- Sanitized real device IDs, hashes and personal LAN details from docs and tests (the repository is public).
- `apple-supervisor.log` is capped at about 1 MiB plus one `.1` copy.
- BLE gateway status file: traffic counters are written with the 30 s flush, state changes at once.
- Geek UI: an idle WebSocket closes after 1 h; at most 8 per peer.
- `/identity` panel restyled (cards, section links, light and dark mode, phone layout); same fields and requests.
- Add-on store icon and logo; DOCS.md and option translations rewritten.
- New `scripts/apple-up.sh hostd` restarts only the macOS host helper and leaves the container running.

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
