<div align="center">

<img src="xiaomihub/icon.png" alt="XiaomiHub" width="88" />

# XiaomiHub

**Lightweight Xiaomi Central Hub Standby, Failover & Local-First BLE / Mesh 2.0 Gateway**

*小米中枢备网关 · 容灾接管 · 纯本地蓝牙 / BLE Mesh 2.0 网关*

[![Release](https://img.shields.io/github/v/release/elvin-li/xiaomihub?style=flat-square&color=1d70b8)](https://github.com/elvin-li/xiaomihub/releases)
[![Tests](https://img.shields.io/github/actions/workflow/status/elvin-li/xiaomihub/tests.yml?branch=main&style=flat-square&label=tests)](https://github.com/elvin-li/xiaomihub/actions/workflows/tests.yml)
[![GHCR Multi-Arch](https://img.shields.io/github/actions/workflow/status/elvin-li/xiaomihub/docker-publish.yml?branch=main&style=flat-square&label=GHCR%20multi-arch)](https://github.com/elvin-li/xiaomihub/actions/workflows/docker-publish.yml)
![Arch](https://img.shields.io/badge/arch-arm64%20%7C%20armv7%20%7C%20amd64-4c8bf5?style=flat-square)
![Platform](https://img.shields.io/badge/platform-HAOS%20%7C%20Docker%20%7C%20macOS-2ea44f?style=flat-square)
[![License](https://img.shields.io/badge/license-Source--Available%20(Non--Commercial%20%C2%B7%20No--Modification)-d97706?style=flat-square)](LICENSE)

[简体中文](README.md) · **English** · [Changelog](xiaomihub/CHANGELOG.md) · [HAOS Add-on Docs](xiaomihub/DOCS.md)

</div>

> [!IMPORTANT]
> **License Notice**: This repository is **Source-Available, Personal Non-Commercial, No-Modification**, **NOT open-source software**. Without prior written permission from `elvin-li`, any commercial use, any modification (including private patches, rebranding, or running modified versions), copying, derivative works, redistribution, or publishing third-party container images/add-on repositories is strictly prohibited. See [LICENSE](LICENSE) for full terms.

**XiaomiHub** is a lightweight **standby Xiaomi Central Hub, failover gateway, and local-first BLE / Mesh 2.0 bridge** for **Home Assistant OS (HAOS)**, **generic Linux (ARM / x86_64 Docker)**, and **macOS (Apple Silicon `container`)**. The entire runtime is consolidated into a single-process Python 3 unified supervisor (`scripts/supervisor.py`), delivering seamless interoperability with the Xiaomi Central Hub ecosystem and fully offline local control at minimal resource cost.

---

## Key Features

- **Minimal Footprint & Unified Single-Process Supervisor (`scripts/supervisor.py`)**: ~**27 MB** RAM in pure-native sidecar mode, or ~**95 MB PSS** when running a user-supplied de-shelled official `central_software_pack` (zero `nginx`, zero idle polling wakeups).
- **Official Primary/Standby Sync & Automatic Failover**: Tracks the active LAN primary hub via pure-Python mDNS and maintains an mTLS secondary link with real-time `fileSync` and `hotDataSync`. Primary/backup election stays strictly governed by official `central_service` (and Xiaomi Cloud): stays silently secondary while a primary hub is healthy, promotes automatically upon primary failure, and yields back once the primary recovers.
- **Cloud-Free Offline Mode, QR Key Extraction & Dual-Channel OTA (`v0.4.0+`)**: Built-in pure-local offline mode (strictly isolated from online mode, hot-switchable from the web UI without container restarts). Supports one-shot Xiaomi Home QR code scanning to extract all account BLE `beaconkey`/`bindkey` entries, BLE Mesh `NetKey`/`AppKey`, unicast addresses, and home/room metadata (`RC4-drop1024`, ephemeral cloud session discarded immediately after sync, stored `0600` in `offline-keys.json`), as well as JSON / ESPHome `xiaomi_ble` YAML paste import and standalone offline primary promotion. Preserves on-demand signed cloud OTA (`miIO.ota_central`) alongside one-click local atomic OTA from a staged `ota_package.tar.xz`.
- **MiBeacon Passive Gateway, BLE Mesh 1.0/2.0 GATT Proxy & ESP32 Distributed Proxy Pool (`v0.4.1–0.4.2`)**: Supports Linux BlueZ / macOS CoreBluetooth local scanning plus up to 16 ESPHome Bluetooth Proxy (`:6053` plaintext & Noise PSK) ESP32 nodes as distributed slave probes. Hot-switchable `auto` (central slave when primary is online, parallel local bridge when offline) / `central_slave` / `parallel` modes, and Xiaomi vendor model `0x038F` 8-byte `miot_payload_t` read/write alignment. Containers without host Bluetooth or `bleak` can operate purely through ESP32 proxies.
- **UniHome Link Native Binary Transport (`link-tcp` `:18089` / Unix Socket)**: Zero-dependency `v1` binary framing server (`lib/unihome_link.py`) giving UniHome / Home Assistant sub-millisecond sensor events, automatic `devInfo.db` / `bt_service_rpc.db` device name & room enrichment, and local BLE Mesh 2.0 control without an external MQTT broker. Automatically marks Mesh children read-only (`ERR_READONLY`, `-4003`) when the local GATT Proxy disconnects or when acting as a secondary BT gateway (`mips_bridge.role == 2`), and removes Mesh devices while keeping BLE devices when Mesh is disabled.
- **Home Assistant MQTT Auto-Discovery (`lib/ha_mqtt.py`)**: Built-in MQTT Discovery aligned with Home Assistant `2026.12` schema and bidirectional local Mesh control, operating seamlessly without internet access.
- **All-in-One Web Console (`:18088/identity`) & Zero-Touch Geek UI (`:18086`)**: Single-page hot-reloading console across 7 modules alongside the built-in `/centrallinkws/` Geek UI service—featuring one-click local 6-digit passcode lookup, `geek_auto_login` automatic EC-JPAKE handshake (initial screen and reconnect modal), and persistent local static-asset caching for offline use.

---

## Quick Start

### 1. Home Assistant OS (HAOS) Add-on (Recommended)

Supports `aarch64` (Raspberry Pi 4/5, ARM SBCs, Apple Silicon VMs), `armv7`, and `amd64`:

1. Click the badge below to add the add-on repository (or manually open Home Assistant **Settings → Add-ons → Add-on Store → ⋮ Menu → Repositories** and add `https://github.com/elvin-li/xiaomihub`):

   [![Open your Home Assistant instance and show the add add-on repository dialog with a specific repository URL pre-filled.](https://my.home-assistant.io/badges/supervisor_add_addon_repository.svg)](https://my.home-assistant.io/redirect/supervisor_add_addon_repository/?repository_url=https%3A%2F%2Fgithub.com%2Felvin-li%2Fxiaomihub)
2. Refresh the store and install **XiaomiHub (小米中枢备网关)**.
3. Open `http://<HAOS-IP>:18088/identity` after startup to import your **spare** router identity (never import your live production router DID) or import offline keys via QR / YAML; Geek UI is served at `http://<HAOS-IP>:18086`.
4. *(Optional)* To enable genuine Xiaomi Cloud OT or full official Central Pack sync/failover, extract matching `miio_client` or `armv7_image.tar` from hardware you legitimately own into HAOS `/share/xiaomihub/` (the public image contains zero proprietary Xiaomi binaries or firmware).

See [xiaomihub/DOCS.md](xiaomihub/DOCS.md) for full add-on options.

### 2. Generic ARM SBC / Linux Docker (Raspberry Pi / Armbian / N1 / OpenWrt / x86_64)

```sh
docker compose -f docker-compose.linux.yml up -d
```

Or run directly with `docker run` (`--memory 256m` recommended for both pure-native sidecar and full de-shelled pack modes):

```sh
docker run -d \
  --name xiaomihub \
  --restart unless-stopped \
  --network host \
  --memory 256m \
  -v ./data:/data \
  ghcr.io/elvin-li/xiaomihub:latest
```

Common environment variables (matching `docker-compose.linux.yml`):

| Variable | Default | Description |
| --- | --- | --- |
| `XH_LAN_IP` | Auto-detected | Primary LAN IPv4 address (leave blank to auto-detect; set manually on multi-NIC hosts) |
| `XH_PRODUCTION_HOST` | `192.168.1.1` | Primary hub / CAP fallback IP (used when mDNS finds no primary or for WHC Mesh) |
| `XH_PRODUCTION_DID` | `0` | Production router DID guardrail (identity panel refuses importing this DID) |
| `XH_MIWIFI_HOSTNAME` | `MiWiFi-RD08-0000` | Dedicated mDNS hostname (never use `XiaoQiang`) |
| `XH_GEEK_PORT` | `18086` | Built-in Geek Web UI port (`0` to disable) |
| `XH_LUCI_PORT` | `18088` | LuCI compatibility API and `/identity` management console port |
| `XH_MQTT_PORT` | `18883` | Transparent MQTT TLS relay port to active primary `:18883` (`0` to disable) |
| `XH_ENABLE_SECONDARY` | `true` | Enable mTLS secondary central hub link |
| `XH_ENABLE_MDNS` | `true` | Enable mDNS primary hub discovery and automatic tracking |
| `XH_ENABLE_MIWIFI_MDNS` | `true` | Advertise distinct `MiWiFi-{HW}-*` hostname without competing for `_miot-central._tcp` |
| `XH_ENABLE_MIIO_UDP` | `true` | Respond to LAN `54321/udp` miIO discovery |
| `XH_ENABLE_MQTT_SPLICE` | `true` | Enable LAN MQTT TLS splice relay |
| `XH_ENABLE_MESH_RE` | `false` | Enable WHC Mesh RE join (mutates live WHC topology; disabled by default) |
| `XH_ENABLE_CLOUD_OT` | `false` | Enable Xiaomi Cloud OT (requires user-supplied `miio_client` in `/data/tools/miio/`) |

### 3. macOS Apple Silicon Native `container` Runtime

The repository includes a full de-shelled Central Hub setup for macOS Apple `container` CLI (`2 CPU / 384 MiB`, ~`95 MiB` PSS steady-state):

1. Copy `hub.yaml` to git-ignored `hub.local.yaml` and fill in your local LAN IP, primary hub settings, and private parameters.
2. Start the container and host helper:
   ```sh
   ./scripts/apple-up.sh up
   ```
3. `apple-up.sh` automatically launches the container alongside the lightweight host daemon `apple-hostd` (handling macOS mDNS negotiation/failover, CoreBluetooth BLE/Mesh 2.0 scanning bridge, UDP/TCP loopback relays, and OTA triggers) and initializes `data/local/unihome-link.json` (`127.0.0.1:18089` enabled).

Common operational commands:

```sh
./scripts/apple-up.sh status        # Inspect container, apple-hostd, elected role & runtime status
./scripts/apple-up.sh logs          # View container & supervisor logs
./scripts/apple-up.sh hostd         # Restart host apple-hostd without restarting the container
./scripts/apple-up.sh hostd-log -f  # Follow host daemon RAM log stream
./scripts/apple-up.sh rebuild       # Rebuild xiaomihub-apple:local image and restart
./scripts/apple-up.sh down          # Stop and clean up container and host daemon
```

---

## Ports & Communication Channels

| Port / Path | Protocol | Purpose |
| --- | --- | --- |
| `18088/tcp` | HTTP | LuCI compatibility API & Web Management Console (`http://<IP>:18088/identity`) |
| `18089/tcp` & `/tmp/xiaomihub/link.sock` | Binary Streaming | **UniHome Link v1** (`link-tcp` / Unix Socket zero-broker local link) |
| `18086/tcp` | HTTP / WS | Built-in native Geek Web UI and `/centrallinkws/` service |
| `18883/tcp` | TLS | Spliced to active primary `:18883` in secondary mode; local central broker on failover |
| `54321/udp` | UDP | miIO LAN discovery and local handshake |
| `5353/udp` | mDNS | Monitors `_miot-central._tcp.local.` primary changes and answers dedicated hostname |
| `784/tcp` | TCP | Optional WHC Mesh RE `tbus` service (gated by `cab_meshd_join`) |

---

## `:18088/identity` Web Console & Local Integrations

Open `http://<IP>:18088/identity` to configure everything from a single page (remote or port-mapped saves require unlocking with the admin password defined in `hub.yaml` under `identity.default_admin_password`):

1. **Identity**: Import your **spare** router DID, Model, Vendor, MAC, Token, `miot_key`, and bind state (atomically persisted at `0600` under `identity/current/`, secrets masked; rejects `100000001` and any configured production router DID/IP).
2. **Mesh**: Inspect active Mesh role and connectivity state, with one-click local Mesh reset.
3. **BLE Gateway**: Toggle `0xFE95` MiBeacon passive scanning, configure local Bluetooth adapter, ESP32 distributed Bluetooth proxies (ESPHome `:6053` nodes & PSK), working mode (`auto` / `central_slave` / `parallel`), minimum RSSI, keepalive, and offline timeout.
4. **Mesh 2.0**: Toggle BLE Mesh 1.0/2.0 GATT Proxy (`0x1828`), RSSI thresholds, address filters, and reconnect intervals; inspect connected Mesh devices and TX/RX PDU counters.
5. **UniHome Link (`link-tcp` / Unix Socket)**: Toggle service live, configure TCP bind host (`0.0.0.0` for container port mapping, `127.0.0.1` for local host), TCP port (`18089`), Unix Socket path, optional HMAC-SHA256 shared secret and auth policy, and monitor live client/device/control counters.
6. **Offline Mode & Local Keys**: Hot-switch pure-local offline mode (stops `miio_client` and cloud reporting, strictly isolated from online mode), scan Xiaomi Home QR code to extract BLE/Mesh keys in one step (ephemeral cloud session destroyed immediately after sync), paste JSON / ESPHome `xiaomi_ble` YAML, enable standalone offline primary promotion, view/auto-fill the Geek UI 6-digit passcode, and trigger one-click local firmware pack updates from `/data/` or `/share/xiaomihub/` (while keeping cloud OTA intact).
7. **HA MQTT**: Optionally enable Home Assistant MQTT Auto-Discovery and local Mesh control bridge (Broker host, port, TLS, and topic prefix).

> Every configuration save above hot-reloads directly into the running `scripts/supervisor.py` process—**taking effect immediately without restarting the container**.

---

## Security Model, Gates & Protocol Boundaries

### `hub.yaml` Dual-Gate & Offline Floor

- Runtime code never mutates `hub.yaml`. All external behaviors under `lan_plane.*` enforce dual-gate authorization (`lanplane.open_gate()` requires both master `lan_plane.enabled` and the specific sub-gate to be `true`):
  - `miio_udp_54321`: LAN UDP 54321 discovery responses (enabled by default).
  - `mdns_miot_central`: `_miot-central._tcp` advertisement (enabled only on primary failover or standalone mode; disabled in standard secondary mode to avoid competing with the live primary).
  - `miwifi_discovery`: Advertises dedicated `MiWiFi-{HW}-*` hostname (never takes `XiaoQiang.local`).
  - `allow_primary` / `allow_production_identity` / `mosquitto_18883`: Hard-locked to `false` in HAOS and generic Docker config generators to prevent accidental takeover or cloud session collision with a production router.
  - `cab_meshd_join`: Gates non-loopback `tbus`/WHC MQTT and `meshctl` join calls (`false` by default so live WHC Mesh topology stays untouched).
- Environment variable `XH_OFFLINE=1` acts as the highest-priority global offline floor, locking all outbound and active LAN connections to loopback or silence.

### WHC Mesh TLS Boundary (`CERT_NONE`)

When communicating with a router's WHC `cab_meshd` (`:19553`) or WHC MQTT (`:8883`), router firmware presents built-in device self-signed certificates with no public CA trust chain. Matching authentic firmware behavior, `mesh/backends/xiaomi_cab.py` and `mesh/mqtt_whc.py` configure `ssl.CERT_NONE` (`@SECLEVEL=0`) to establish an **encrypted, unauthenticated TLS channel** where mutual peer authentication relies on the payload-layer shared `hmac_seed`. To avoid unbounded stalls against an unauthenticated peer, strict session timeout ceilings (`timeout * _SESSION_TIMEOUT_FACTOR`) are enforced across both `wrap_socket` and `do_handshake()`.

---

## Repository Layout

| Path | Description |
| --- | --- |
| `scripts/supervisor.py` | Unified single-process supervisor orchestrating OT, Geek UI, LuCI panel, BLE gateway, UniHome Link, HA MQTT, Mesh & secondary sync |
| `scripts/docker_config.py` | Config generator for HAOS `/data/options.json` and Linux Docker `XH_*` environment variables |
| `scripts/apple-up.sh` | One-command lifecycle, status, and log helper for macOS Apple `container` |
| `scripts/decrypt-unqlite-ot.py` | Offline decryptor for `ot_config_*` inside user-supplied miio UnQLite `config.db` (see [docs/ot-unqlite-decrypt.md](docs/ot-unqlite-decrypt.md)) |
| `lib/` | Core library: `unihome_link.py`, `ha_mqtt.py`, `ble_config.py`, `hubconf.py`, `lanplane.py`, `identity_store.py`, `safeio.py`, plus `offline/`, `wire/`, and `net/` subpackages |
| `ot/` | OT runtime & gateway core: `ble_gateway.py`, `ble_mesh_proxy.py`, `central_pack_runtime.py`, `mock_ot.py`, `cloud_bind.py`, `ota_apply.py` |
| `lan/` | LAN & host services: `geek_ui.py`, `central_secondary.py`, `apple_hostd.py`, `ble_scanner.py`, `mdns_advertise.py`, `miio_lan.py`, and `esphome/` subpackage |
| `luci/luci_shim.py` | Xiaoqiang LuCI compatibility endpoints & `:18088/identity` all-in-one web console |
| `mesh/` | `meshctl` CLI and WHC `cab_meshd` / `tbus` / `mqtt_whc` implementations |
| `xiaomihub/` | Home Assistant OS add-on manifests (`config.yaml`, `DOCS.md`, `CHANGELOG.md`, localized schemas) |
| `Dockerfile` / `Containerfile.apple` | Alpine musl production image & Apple Silicon container image definitions |
| `docker-compose.linux.yml` / `hub.yaml` | Generic Linux Docker Compose deployment & repository baseline config |
| `README.md` | 简体中文主文档 (Primary Chinese Documentation) |

---

## Running Offline Tests

The repository ships a comprehensive offline test suite (zero access to live LAN hosts, production routers, or Xiaomi Cloud):

```sh
sh scripts/test.sh          # Python unit suites across lib / mesh / lan / ot / scripts (3,800+ cases)
sh scripts/test.sh -j 1     # Serial per-root unittest discover mode for deterministic timing checks
bash scripts/test-shell.sh  # Shell & CLI entrypoint assertions (gate denials, injection guards, exit codes)
bash scripts/test-init.sh   # Startup config, container initialization & role policy suite
```

---

## License

Copyright (c) 2026 elvin-li. All rights reserved.

This project is **Source-Available for Personal Non-Commercial Use Only** (No-Modification), **NOT open-source software**. Without prior written permission from the copyright holder, you may not use the Software for any commercial purpose (including hardware pre-installation, paid setup services, hosted/SaaS offerings, or commercial promotion), modify or alter any part of it (whether for private/internal use or redistribution, or run any modified version), copy or extract code, create derivative works, redistribute, or publish third-party container images or add-on repositories. See [LICENSE](LICENSE) for full terms.
