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

[简体中文](README.md) · **English** · [Install Guide](docs/INSTALL.md) · [Tutorials](docs/TUTORIAL.md) · [FAQ](docs/FAQ.md) · [Changelog](xiaomihub/CHANGELOG.md) · [HAOS Add-on Docs](xiaomihub/DOCS.md)

</div>

> [!IMPORTANT]
> **License Notice**: This repository is **Source-Available, Personal Non-Commercial, No-Modification**, **NOT open-source software**. Without prior written permission from `elvin-li`, any commercial use, any modification (including private patches, rebranding, or running modified versions), copying, derivative works, redistribution, or publishing third-party container images/add-on repositories is strictly prohibited. See [LICENSE](LICENSE) for full terms.

> [!WARNING]
> **Discontinued / 停更说明**: This Python container branch (`main`, frozen at `v0.6.7`) is **discontinued** and receives no further feature updates, bug fixes, or releases. Please use the actively maintained **[Native Rust edition (`native` branch)](https://github.com/elvin-li/xiaomihub/tree/native)** (`~14 MB` RAM, zero container / zero `qemu-arm`). This branch is retained solely to track official Xiaomi central-hub update libraries as a reference for updating the Rust `native` version.

**XiaomiHub** (final frozen version `v0.6.7`) is a lightweight **standby Xiaomi Central Hub, failover gateway, and local-first BLE / Mesh 2.0 bridge** for **Home Assistant OS (HAOS)**, **generic Linux (ARM / x86_64 Docker)**, and **macOS (Apple Silicon `container`)**. The entire runtime is consolidated into a single-process Python 3 unified supervisor (`scripts/supervisor.py`), delivering seamless interoperability with the Xiaomi Central Hub ecosystem and fully offline local control at minimal resource cost.

---

## Companion Ecosystem Projects

| Project | Role | How It Pairs with XiaomiHub |
| --- | --- | --- |
| **[UniHome](https://github.com/elvin-li/unihome)** | Unified multi-ecosystem HA integration (15+ LAN brands, WebRTC, BLE Mesh, Energy, AI) | Connects to XiaomiHub over Link-TCP `:18089` for sub-ms BLE/Mesh pushes and automatic failover |
| **[XiaomiHub](https://github.com/elvin-li/xiaomihub)** *(this repo)* | Standby Xiaomi Central Hub, failover & local BLE/Mesh 2.0 gateway | Silent secondary sync, automatic primary takeover on hub failure, and offline BLE/Mesh bridging |
| **[ESPHome Xiaomi Mesh](https://github.com/elvin-li/esphome-xiaomi-mesh)** | Standalone ESP32/host BLE Mesh 1.0/2.0 & MiBeacon bridge | Pick this if you only want standalone HA BLE/Mesh integration without Xiaomi Central Hub failover or Geek UI |
| **[ESPHome Daikin BRY88AB151K](https://github.com/elvin-li/esphome-daikin-bry88ab151k)** | Solder-free wireless ESPHome firmware for Daikin BRY88AB151K air monitor | Works as an ESP32 Bluetooth Proxy + `0x2A` Mesh TX antenna for XiaomiHub |
| **[ZhongHong Local VRF](https://github.com/elvin-li/zhonghong-local)** | Zero-dependency `<1 ms` ZhongHong VRF AC integration (`UDP 43708` / `TCP 9999`) | Standalone HVAC integration for ZhongHong IP gateways |
| **[BE6500 Panel](https://github.com/elvin-li/be6500-panel)** | OpenWrt `:7777` panel for Xiaomi BE6500/BE6500Pro (`ShellCrash` + `runc` hub unpack) | Optimizes the primary hub router (`runc` saves 50–70 MB RAM); XiaomiHub provides off-box standby & failover |

---

## Key Features

- **Minimal Footprint & Major Reverse-Engineered De-Shelling (`v0.6.0`)**: ~**27 MB** RAM in pure-native sidecar mode, or **40.59 MiB PSS** (**4 resident processes**, **zero `qemu-arm`**, **zero `mosquitto` child**) in secondary mode with a user-supplied official `central_software_pack` under a **200 MiB** Apple container cap — powered by clean-room Python implementations of `property_service` (Android shared-memory ABI), `hotdatasync_secondary`, `central_service`, in-process `LocalMipsBroker`, lazy `dnssd_bridge`, and stdlib mTLS cert validation, with pre-launch ELF/symbol ABI-adaptive fallback and full official OTA compatibility.
- **3-Phase Cohesive Subpackage Architecture**: Shared primitives and transport layers extracted into `lib/runtime.py`, `lib/central_certs.py`, `lib/wire/central_profile.py`, `lib/net/mqtt_client.py`, and `lib/net/http_server.py`, with modules organized into `ot/{mips,ota,pack,ble}/`, `lan/{mdns,esphome}/`, and `luci/{auth,views}.py` behind thin root compatibility shims.
- **Official Primary/Standby Sync & Automatic Failover**: Tracks the active LAN primary hub via pure-Python mDNS and maintains an mTLS secondary link with real-time `fileSync` and `hotDataSync`. Election stays strictly governed by official `central_service`: silent secondary while primary is healthy, automatic promotion on failure, and clean yield-back upon recovery.
- **Cloud-Free Offline Mode, QR Key Extraction & Dual-Channel OTA**: Hot-switchable pure-local offline mode with one-shot Xiaomi Home QR code key extraction (`RC4-drop1024`, ephemeral session destroyed immediately after sync, stored `0600` in `offline-keys.json`), JSON / ESPHome `xiaomi_ble` YAML import, standalone offline primary promotion, and signed cloud OTA alongside one-click local `ota_package.tar.xz` atomic updates.
- **MiBeacon Passive Gateway, BLE Mesh 1.0/2.0 GATT Proxy & ESP32 Distributed Proxy Pool**: Linux BlueZ / macOS CoreBluetooth local scanning plus up to 16 ESPHome Bluetooth Proxy (`:6053` plaintext & Noise PSK) ESP32 nodes with cluster leader election, 25 ms staggered co-TX, 256-SEQ block reservation, `auto` / `central_slave` / `parallel` modes, Xiaomi `0x038F` 8-byte `miot_payload_t` framing, and SIG Light HSL.
- **UniHome Link Native Binary Transport (`link-tcp` `:18089` / Unix Socket)**: Zero-dependency `v1` binary framing (`lib/unihome_link.py`) enriching devices from `devInfo.db` / `bt_service_rpc.db` and automatically marking Mesh children read-only (`ERR_READONLY`, `-4003`) while acting as a secondary BT gateway (`mips_bridge.role == 2`).
- **Home Assistant MQTT Auto-Discovery (`lib/ha_mqtt.py`) & Zero-Touch Geek UI (`:18086`)**: HA `2026.12`-aligned MQTT Discovery plus `/centrallinkws/` Geek UI with 1-click 6-digit passcode lookup, `geek_auto_login` automatic EC-JPAKE login, and persistent offline frontend asset caching.

---

## Architecture & How It Works

![XiaomiHub Architecture & Working Principles](docs/architecture.svg)

1. **Zero-`qemu-arm` Reverse-Engineered Core & In-Process Bus (`ot/mips/`)**: In standby/secondary mode, pure-Python native implementations replace `property_service` (Android shared-memory red-black tree + pre-launch ELF/symbol ABI probe), `hotdatasync_secondary` (`hotDataSync v3.4`), `central_service` (mTLS link & arbitration), and 6 MIPS glue daemons over an in-process `LocalMipsBroker` (`mosquitto.sock`, zero `mosquitto` child process, zero eager `cryptography` Rust import) — shrinking runtime to 4 resident processes and `40.59 MiB PSS`.
2. **Dual-Channel Sync & Role Arbitration**: `lan/mdns/` tracks `_miot-central._tcp.local.` with tri-state pending/success/failure handling; `central_service` negotiates role over mTLS `:18883` while `hotdatasync` and `stunnel` (`TLS-PSK :18873`) synchronize live state and `devInfo.db` / Geek UI static bundles.
3. **BLE / Mesh 2.0 Engine & ESP32 Distributed Proxies**: Local host scanners and up to 16 ESPHome `:6053` nodes feed `ot/ble_gateway.py` and `ot/ble/` (`0xFE95` AES-CCM decryption, post-decrypt `(iv_index, seq, src)` deduplication, 256-SEQ block reservation, 25 ms staggered co-TX), pushed to Home Assistant via `UniHome Link` (`:18089`) and `HA MQTT`.
4. **Anti-Collision Read-Only Guard & Seamless Failover**: While a healthy primary hub is online in `auto` mode (`mips_bridge.role == 2`), Mesh writes return `ERR_READONLY` (`-4003`) so UniHome routes cleanly through the primary; on primary failure or offline standalone takeover, local control unlocks automatically and yields back cleanly upon recovery.

---

## Quick Start

> Full deployment details, port tables, and upgrade/uninstall steps: **[docs/INSTALL.md](docs/INSTALL.md)** · Step-by-step guides: **[docs/TUTORIAL.md](docs/TUTORIAL.md)**

### 1. Home Assistant OS (HAOS) Add-on (Recommended)

Supports `aarch64`, `armv7`, and `amd64`:

1. Click the badge below to add the repository (or add `https://github.com/elvin-li/xiaomihub` under **Settings → Add-ons → Add-on Store → ⋮ → Repositories**):

   [![Open your Home Assistant instance and show the add add-on repository dialog with a specific repository URL pre-filled.](https://my.home-assistant.io/badges/supervisor_add_addon_repository.svg)](https://my.home-assistant.io/redirect/supervisor_add_addon_repository/?repository_url=https%3A%2F%2Fgithub.com%2Felvin-li%2Fxiaomihub)
2. Install **XiaomiHub (小米中枢备网关)** and start it.
3. Open `http://<HAOS-IP>:18088/identity` and pick **Path A** (zero spare router: offline mode + one-shot Mi Home QR key sync) or **Path B** (import a **spare** router identity alongside your production router); Geek UI lives at `http://<HAOS-IP>:18086`.
4. *(Optional)* Copy matching `miio_client` or `armv7_image.tar` from hardware you legitimately own into HAOS `/share/xiaomihub/` (the public image contains zero proprietary Xiaomi binaries).

See [xiaomihub/DOCS.md](xiaomihub/DOCS.md) for full add-on options.

### 2. Generic ARM SBC / Linux Docker

```sh
docker compose -f docker-compose.linux.yml up -d
```

Or via `docker run`:

```sh
docker run -d \
  --name xiaomihub \
  --restart unless-stopped \
  --network host \
  --memory 256m \
  -v ./data:/data \
  ghcr.io/elvin-li/xiaomihub:latest
```

Common environment variables (`docker-compose.linux.yml`):

| Variable | Default | Description |
| --- | --- | --- |
| `XH_LAN_IP` | Auto-detected | Primary LAN IPv4 address (leave blank to auto-detect) |
| `XH_PRODUCTION_HOST` | `192.168.1.1` | Primary hub / CAP fallback IP |
| `XH_PRODUCTION_DID` | `0` | Production router DID guardrail |
| `XH_MIWIFI_HOSTNAME` | `MiWiFi-RD08-0000` | Dedicated mDNS hostname (never use `XiaoQiang`) |
| `XH_GEEK_PORT` / `XH_LUCI_PORT` / `XH_MQTT_PORT` | `18086` / `18088` / `18883` | Service ports (`0` disables Geek UI / MQTT splice) |
| `XH_ENABLE_SECONDARY` / `XH_ENABLE_MDNS` / `XH_ENABLE_MIWIFI_MDNS` | `true` | Secondary link, mDNS tracking & distinct hostname |
| `XH_ENABLE_MIIO_UDP` / `XH_ENABLE_MQTT_SPLICE` | `true` | UDP `54321` discovery & MQTT TLS splice |
| `XH_ENABLE_MESH_RE` / `XH_ENABLE_CLOUD_OT` | `false` | WHC Mesh RE join & Xiaomi Cloud OT (off by default) |

### 3. macOS Apple Silicon Native `container` Runtime

Recommended runtime profile: `2 CPU / 200 MiB` (`~41 MiB PSS` with 0 `qemu-arm` in secondary mode):

1. Copy `hub.yaml` to git-ignored `hub.local.yaml` and fill in your local LAN IP and primary hub settings.
2. Run `./scripts/apple-up.sh up` (`status` | `logs` | `hostd` | `hostd-log -f` | `rebuild` | `down`).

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

## `:18088/identity` Web Console

Open `http://<IP>:18088/identity` to configure all 7 hot-reloading modules without restarting the container (remote saves prompt for `identity.default_admin_password` from `hub.yaml`): **Identity** (rejects `100000001` & production DIDs), **Mesh**, **BLE Gateway**, **Mesh 2.0**, **UniHome Link**, **Offline Mode & Local Keys**, and **HA MQTT**.

---

## Quick FAQ

<details>
<summary><strong>1. Can I use XiaomiHub without a spare Xiaomi router?</strong></summary>

Yes. Use **Path A** under `:18088/identity` → **Offline Mode & Local Keys**: enable offline mode + standalone offline primary promotion, scan the one-shot Xiaomi Home QR code to extract your BLE/Mesh keys (cloud session destroyed immediately), and operate purely locally.
</details>

<details>
<summary><strong>2. Can a host without Bluetooth hardware still act as a BLE / Mesh 2.0 gateway?</strong></summary>

Yes. XiaomiHub natively connects up to 16 stock ESPHome `bluetooth_proxy` (`:6053` plaintext or Noise PSK) ESP32 nodes (including flashed [Daikin BRY88AB151K](https://github.com/elvin-li/esphome-daikin-bry88ab151k) monitors) with zero host Bluetooth or `bleak` required.
</details>

<details>
<summary><strong>3. Why does UniHome Link return <code>ERR_READONLY</code> (<code>-4003</code>) for Mesh devices while my primary hub is online?</strong></summary>

In default `auto` mode, XiaomiHub acts as a secondary Bluetooth gateway (`mips_bridge.role == 2`) whenever a healthy primary central hub is present on the LAN, intentionally letting UniHome route commands through the primary hub to avoid collisions. Failover or `parallel` mode immediately enables local writes.
</details>

<details>
<summary><strong>4. Why are <code>miio_client</code> and <code>armv7_image.tar</code> excluded from the public image?</strong></summary>

Public images contain zero proprietary Xiaomi binaries. The ~27 MB pure-native sidecar still delivers offline mode, QR key extraction, MiBeacon decoding, BLE Mesh 2.0 GATT Proxy, ESP32 proxies, UniHome Link `:18089`, and HA MQTT Discovery. Only extract and mount those files from hardware you own if you need official pack failover or genuine Xiaomi Cloud OT.
</details>

---

## Security Model, Gates & Protocol Boundaries

### `hub.yaml` Dual-Gate & Offline Floor

- Runtime code never mutates `hub.yaml`. External behaviors under `lan_plane.*` enforce dual-gate authorization (`lan_plane.enabled` + specific sub-gate).
- `allow_primary` / `allow_production_identity` / `mosquitto_18883` are hard-locked to `false` in HAOS and generic Docker generators; `cab_meshd_join` defaults to `false`.
- `XH_OFFLINE=1` acts as the highest-priority global offline floor.

### WHC Mesh TLS Boundary (`CERT_NONE`)

When communicating with a router's WHC `cab_meshd` (`:19553`) or WHC MQTT (`:8883`), firmware presents built-in device self-signed certificates with no public CA chain. Matching authentic firmware behavior, `mesh/backends/xiaomi_cab.py` and `mesh/mqtt_whc.py` use `ssl.CERT_NONE` (`@SECLEVEL=0`) with payload-layer shared `hmac_seed` mutual authentication and strict `wrap_socket` / `do_handshake()` timeout ceilings.

---

## Documentation & Repository Layout

- **[Installation Guide](docs/INSTALL.md)** · **[Tutorials](docs/TUTORIAL.md)** · **[FAQ](docs/FAQ.md)** · **[HAOS Add-on Docs](xiaomihub/DOCS.md)** · **[Changelog](xiaomihub/CHANGELOG.md)**

| Path | Description |
| --- | --- |
| `scripts/supervisor.py` / `docker_config.py` / `apple-up.sh` | Unified supervisor, config generator, and Apple Silicon `container` helper |
| `lib/` | Core library (`runtime.py`, `central_certs.py`, `unihome_link.py`, `ha_mqtt.py`, `ble_config.py`, `hubconf.py`, `lanplane.py`, `identity_store.py`, `safeio.py`, `offline/`, `wire/`, `net/`) |
| `ot/` / `lan/` / `luci/` / `mesh/` | Reverse-engineered `ot/{mips,ota,pack,ble}/` + BLE/Mesh core, `lan/{mdns,esphome}/` services, `luci/{luci_shim,auth,views}.py` `:18088/identity` console, and WHC Mesh |
| `xiaomihub/` / `Dockerfile` / `docker-compose.linux.yml` | HAOS add-on manifests, container definitions, and Linux Compose deployment |

---

## Running Offline Tests

```sh
sh scripts/test.sh          # Python unit suites across lib / mesh / lan / ot / scripts (4,020+ cases)
sh scripts/test.sh -j 1     # Serial per-root unittest discover mode
bash scripts/test-shell.sh  # Shell & CLI entrypoint assertions (3,950+ checks)
bash scripts/test-init.sh   # Startup config, container initialization & role policy suite (1,110+ checks)
```

---

## License

Copyright (c) 2026 elvin-li. All rights reserved.

This project is **Source-Available for Personal Non-Commercial Use Only** (No-Modification), **NOT open-source software**. Without prior written permission from the copyright holder, you may not use the Software for any commercial purpose (including hardware pre-installation, paid setup services, hosted/SaaS offerings, or commercial promotion), modify or alter any part of it (whether for private/internal use or redistribution, or run any modified version), copy or extract code, create derivative works, redistribute, or publish third-party container images or add-on repositories. See [LICENSE](LICENSE) for full terms.
