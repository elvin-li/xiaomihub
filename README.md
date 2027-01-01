<div align="center">

<img src="xiaomihub/icon.png" alt="XiaomiHub Native" width="88" />

# XiaomiHub

**Single-Binary Rust Xiaomi Central Hub Standby · Automatic Failover · Local-First BLE / Mesh 2.0 Gateway**

*小米中枢备网关 · 原生单文件 Rust 版（默认主分支）· 容灾接管 · 纯本地蓝牙 / BLE Mesh 2.0 网关*

[![Release](https://img.shields.io/github/v/release/elvin-li/xiaomihub?style=flat-square&color=1d70b8)](https://github.com/elvin-li/xiaomihub/releases/latest)
[![Native CI](https://img.shields.io/github/actions/workflow/status/elvin-li/xiaomihub/native-release.yml?branch=native&style=flat-square&label=native%20CI)](https://github.com/elvin-li/xiaomihub/actions/workflows/native-release.yml)
![Arch](https://img.shields.io/badge/arch-arm64%20%7C%20armv7%20%7C%20amd64-4c8bf5?style=flat-square)
![Platform](https://img.shields.io/badge/platform-macOS%20%7C%20Linux%20%7C%20Docker%20%7C%20HAOS-2ea44f?style=flat-square)
![Footprint](https://img.shields.io/badge/footprint-~14%20MB%20RAM%20%7C%20~4.6%20MB%20binary-059669?style=flat-square)
![Home Assistant](https://img.shields.io/badge/Home%20Assistant-2026.9%2B-41bdf5?style=flat-square)
[![License](https://img.shields.io/badge/license-Source--Available%20(Non--Commercial%20%C2%B7%20No--Modification)-d97706?style=flat-square)](LICENSE)

**English** · [简体中文](README_ZH.md) · [Install Guide](docs/INSTALL.md) · [Tutorials](docs/TUTORIAL.md) · [FAQ](docs/FAQ.md) · [Changelog](xiaomihub-native/CHANGELOG.md) · [Legacy Container Branch](https://github.com/elvin-li/xiaomihub/tree/main)

</div>

> [!IMPORTANT]
> **License Notice / 许可声明**: This repository is **Source-Available, Personal Non-Commercial, No-Modification**, **NOT open-source software**. Without prior written permission from `elvin-li`, any commercial use, modification (including private patches, rebranding, or running modified versions), copying, derivative works, or redistribution is strictly prohibited. See [LICENSE](LICENSE).
> 本项目为**源码公开・仅限个人非商用原样自用（严禁商用、严禁修改）**，**并非开源软件**，未经著作权人书面许可严禁任何商用、修改或再分发。详见 [LICENSE](LICENSE)。

**XiaomiHub Native (`v0.9.31-native`) is now the default and canonical branch of this repository.** Both the Home Assistant OS App Store packages (`xiaomihub` and `xiaomihub_native`) and the multi-arch Docker images (`ghcr.io/elvin-li/xiaomihub:latest` & `xiaomihub-native:latest`) ship the compiled **single-binary Rust** runtime (`~14 MB RAM`, `~4.6 MB` stripped binary) — with **zero Python, zero Docker requirement, zero `qemu-arm` / `mosquitto` / `stunnel` / `nginx`, and zero proprietary Xiaomi binaries ever required**.

> **Notice**: The previous Python container branch ([`main`](https://github.com/elvin-li/xiaomihub/tree/main), frozen at `v0.6.7`) is **discontinued** and receives no further feature updates, bug fixes, or releases. It is retained solely to track official Xiaomi central-hub update libraries/firmware changes as a reference for updating the Rust `native` edition.

### Why XiaomiHub Native?

- **What is a Xiaomi Central Hub & Geek UI?** In Xiaomi's smart-home ecosystem, a *Central Hub* coordinates LAN automation graphs ("Geek UI" / `.jsonz` DAG rules) and BLE / BLE Mesh 2.0 devices locally without routing every event through the cloud.
- **Zero Proprietary Files — Even for Failover & Cloud OT**: Unlike older container editions, Native Rust implements Cloud OT (`ots` TLS-PSK + `otu` UDP), standby `hotDataSync v3.4` / `fileSync`, lazy Primary failover, and the **11-node `.jsonz` DAG automation engine** from scratch in Rust. You never need to extract `miio_client` or `armv7_image.tar` from router firmware.
- **Ultra-Lean Single Binary (~14 MB RAM)**: Built with `LTO fat`, `opt-level = "z"`, ARMv8 hardware AES acceleration (`aes_armv8` / `polyval_armv8`, ~10x faster on ARM64), bundled SQLite WAL, and pure-Rust `rustls` mTLS / TLS 1.2 PSK. Runs directly as a standalone daemon on macOS or Linux, or inside HAOS / Docker.
- **Zero Host Bluetooth? Use ESP32 Proxies**: Connect up to **16 stock ESPHome `bluetooth_proxy` ESP32 nodes** over `:6053` (plaintext or Noise `NNpsk0`) — works cleanly inside headless VMs, NAS boxes, or mini PCs with no USB Bluetooth dongle.

---

## Table of Contents

- [Native Rust (Default) vs. Legacy Container Edition](#native-rust-default-vs-legacy-container-edition)
- [Two Deployment Paths at a Glance](#two-deployment-paths-at-a-glance)
- [Companion Ecosystem & Choosing the Right Tool](#companion-ecosystem--choosing-the-right-tool)
- [Key Features](#key-features)
- [Architecture Overview](#architecture-overview)
- [Quick Start](#quick-start)
- [CLI Commands, Zero-Cost `[features]` & Environment Variables](#cli-commands-zero-cost-features--environment-variables)
- [Ports & Communication Channels](#ports--communication-channels)
- [`:18088/identity` Web Console, APIs & Bilingual Note](#18088identity-web-console-apis--bilingual-note)
- [Quick FAQ](#quick-faq)
- [Security Model & Guardrails](#security-model--guardrails)
- [Documentation & Repository Layout](#documentation--repository-layout)
- [Support, Disclaimers & License](#support-disclaimers--license)

---

## Native Rust (Default) vs. Legacy Container Edition

| Aspect | Native Rust (`native` · **Default Branch**) | Legacy Python Container (`main` · `v0.6.6`) |
| --- | --- | --- |
| **Runtime & packaging** | Single compiled Rust binary (`~4.6 MB` stripped) | Python 3 + Alpine container + `stunnel` / `rsync` / `qemu-arm` |
| **Typical RAM footprint** | **~14 MB RAM** | ~27 MB (sidecar) / `40.59 MiB PSS` (secondary pack) |
| **Proprietary Xiaomi files** | **Never required** (even for Cloud OT & failover) | Optional BYO `armv7_image.tar` / `miio_client` for Path B |
| **Local automation engine** | Built-in **11-node `.jsonz` DAG** engine in Rust | Via official `central_software_pack` |
| **Mesh health monitoring** | **Phase-2 Lifeguard 3-state monitor** (`Online`/`Suspect`/`Offline`) | Basic timeout & proxy reconnect |
| **Subsystem overhead** | **13 zero-cost `[features]`** hot toggles (0 tasks/sockets when off) | Multi-service container config |
| **Config file & CLI** | `config.local.toml` (`xiaomihub run` / `check` / `service-unit`) | `hub.yaml` / `docker-compose.linux.yml` / `apple-up.sh` |
| **HAOS App Store & GHCR** | Canonical `xiaomihub` & `xiaomihub_native` (`0.9.31`), `ghcr.io/...:latest` | Archived on `main` branch (`v0.6.6`) |
| **Upgrades** | GitHub Release binary, Docker pull, or HAOS App Store | Container image / `ota_package.tar.xz` |

---

## Two Deployment Paths at a Glance

| Aspect | Path A · Cloud-Free Local Hub & BLE/Mesh 2.0 Gateway | Path B · Active/Standby Failover & Local DAG Hub |
| --- | --- | --- |
| **Hardware needed** | HAOS, Linux SBC/server, VM, or Mac (+ host BT or ESP32 proxies) | Same + a **live primary Xiaomi hub** and a **spare** router identity |
| **Proprietary Xiaomi files** | **None required** | **None required** |
| **RAM footprint** | **~14 MB** (or less with unused `[features]` disabled) | **~14 MB** (Primary stack stays lazy at 0 tasks until promoted) |
| **Cloud dependency** | **Zero** after one-shot QR key sync (or manual JSON/YAML import) | Optional native Cloud OT (`ots :443` / `otu :8053`); offline Geek cache |
| **Failover & automation** | Standalone offline primary promotion + local DAG rules | `hotDataSync v3.4` + `fileSync :18873`, auto-promote & clean abdication |
| **Home Assistant bridge** | HA MQTT Auto-Discovery (`2026.12`) & UniHome Link v1 `:18089` | Same + `ERR_READONLY` anti-collision guard while standby |
| **Best for** | Local-first HA users with Xiaomi BLE & Mesh 2.0 devices | Users with a live Xiaomi Central Hub wanting off-box redundancy |

---

## Companion Ecosystem & Choosing the Right Tool

| Project | Role | How It Pairs with XiaomiHub |
| --- | --- | --- |
| **[UniHome](https://github.com/elvin-li/unihome)** | Unified multi-ecosystem HA integration (15+ local brands, WebRTC, BLE Mesh, Energy, AI) | Connects over Link-TCP `:18089` / `link.sock` for sub-ms updates and failover |
| **[XiaomiHub](https://github.com/elvin-li/xiaomihub)** *(this repo)* | Single-binary Rust Xiaomi Central Hub standby, failover & local BLE/Mesh 2.0 gateway | Silent secondary sync, auto primary takeover, DAG automation & BLE/Mesh bridge |
| **[ESPHome Xiaomi Mesh](https://github.com/elvin-li/esphome-xiaomi-mesh)** | Lightweight ESP32 / host BLE Mesh 1.0/2.0 & MiBeacon HA integration | Pick this if you only want standalone HA BLE/Mesh without Central Hub failover |
| **[ESPHome Daikin BRY88AB151K](https://github.com/elvin-li/esphome-daikin-bry88ab151k)** | Solder-free wireless ESPHome firmware for Daikin BRY88AB151K air monitors | Works as an ESP32 Bluetooth Proxy (`:6053` + `0x2A` TX) for XiaomiHub |
| **[ZhongHong Local VRF](https://github.com/elvin-li/zhonghong-local)** | Zero-dependency `<1 ms` ZhongHong VRF HVAC integration (`UDP 43708` / `TCP 9999`) | Standalone local HVAC integration for ZhongHong IP gateways |
| **[BE6500 Panel](https://github.com/elvin-li/be6500-panel)** | OpenWrt `:7777` panel for Xiaomi BE6500/BE6500Pro (`ShellCrash` + `runc` unpack) | Optimizes the primary hub router; XiaomiHub provides off-box standby & failover |

---

## Key Features

- **Single-Binary Pure-Rust Executable (~14 MB RAM / ~4.6 MB Binary)**: Bundled SQLite WAL, pure-Rust `rustls` mTLS, TLS 1.2 PSK / ECDHE-PSK, AES-128-CCM / CMAC / RC4 / HKDF, Noise `NNpsk0`, and `zlib-rs` — plus ARMv8 hardware AES acceleration (`aes_armv8` / `polyval_armv8`). Zero Python, zero `qemu-arm`, zero external `mosquitto` / `stunnel` / `nginx`, and zero proprietary Xiaomi files.
- **13 Zero-Cost `[features]` Hot Toggles**: Every subsystem (`cloud_ot`, `secondary`, `primary_failover`, `primary_automation`, `geek_engine`, `ble_gateway`, `ble_mesh`, `esphome_proxies`, `host_ble`, `unihome_link`, `ha_mqtt`, `geek_ui`, `web_console`) can be turned off in `config.local.toml` or toggled live via `POST /api/features` — **disabled modules allocate 0 Tokio tasks, 0 sockets, and 0 memory buffers**.
- **Native Cloud OT & Hard Offline Barrier**: Built-in `ots` TLS-PSK (`:443`) + `otu` UDP (`:8053`) fallback + LAN miIO UDP (`:54321`), guarded by `core.offline_floor` and `XH_OFFLINE=1` process-wide egress blocking.
- **Standby Sync, Lazy Primary Failover & 11-Node `.jsonz` DAG Engine**: Tracks `_miot-central._tcp.local.` via native macOS Bonjour or Linux raw UDP mDNS; syncs `hotDataSync v3.4` (`:18883` mTLS) and `fileSync` (`:18873` TLS-PSK) silently while standby (Primary stack stays idle at zero tasks). Promotes automatically on primary loss — activating mTLS Broker (up to 64 clients), `devInfo`, `appMsg`, `lightGroup`, and the native **11-node `.jsonz` reactive DAG engine** — and abdicates cleanly when the primary returns.
- **MiBeacon v2–v5, BLE Mesh 1.0/2.0, 16 ESPHome Proxies & Lifeguard 3-State Health Monitor**: Host scanning via macOS CoreBluetooth / Linux raw BlueZ HCI plus up to **16 ESPHome `:6053` nodes** (plaintext & Noise `NNpsk0`, staggered co-TX). Includes 2048-slot pre-decrypt dedup, Xiaomi `0x038F` & SIG Mesh + HSL, `0xFE95` unprovisioned-device detection, `256-SEQ` block allocation, `ERR_READONLY` standby protection, and the **Phase-2 Lifeguard 3-State Mesh Health Monitor** (`src/ble/mesh_health.rs`: power-aware `Mains`/`Battery`/`Sleepy`/`EventOnly` classification, `Online`/`Suspect`/`Offline`, adaptive EMA/p75 silence & p90 RTT timeouts, circuit breaker, canary checks, and Hardwired vs. Flex switch bindings).
- **Home Assistant Integrations & Local Web Consoles**: Built-in **UniHome Link v1** (`:18089` / `link.sock`, `PIID_ACTION (90,10)` live-only, offline seed status + `avail` recovery, optional HMAC-SHA256), **HA MQTT Auto-Discovery** (`2026.12` schema, TCP/TLS, bidirectional Mesh control), **Geek UI** (`:18086` `/centrallinkws/` with the official EC-JPAKE passcode session, local rules & variables in `autoLocal/`, offline asset cache, 6-digit passcode lookup & auto-login), and pre-gzipped **Web Console** (`:18088/identity` with one-shot QR key sync, JSON/YAML import, and live APIs).
- **Structured Tokio Supervision & Service Unit Generator**: Per-task panic isolation, jittered exponential backoff restarts, bounded channels everywhere, graceful `SIGTERM`/`SIGINT` drain, automatic migration from legacy container `identity/` & `data/` directories (`hydrate_from_legacy_dirs`), and built-in `launchd` / `systemd` unit generation.

---

## Architecture Overview

![XiaomiHub Native Single-Binary Rust Architecture](docs/architecture.svg)

---

## Quick Start

> Full installation guides, 23 HAOS options, full `config.local.toml` schema & legacy migration: **[docs/INSTALL.md](docs/INSTALL.md)** · Step-by-step walkthroughs: **[docs/TUTORIAL.md](docs/TUTORIAL.md)**

### 1. Home Assistant OS (HAOS `2026.9+`) App Store (Recommended)

Both App Store entries now run the **identical Native Rust `0.9.31` image** (`aarch64`, `amd64`, `armv7`):
- **XiaomiHub (`xiaomihub`)** — canonical app (`ghcr.io/elvin-li/xiaomihub-addon-{arch}:0.9.31`)
- **XiaomiHub Native (`xiaomihub_native`)** — dedicated native slug (`ghcr.io/elvin-li/xiaomihub-native-addon-{arch}:0.9.31`)

1. Click the badge below (or add `https://github.com/elvin-li/xiaomihub` under **Settings → Apps → App Store → ⋮ → Repositories**):

   [![Open your Home Assistant instance and show the add add-on repository dialog with a specific repository URL pre-filled.](https://my.home-assistant.io/badges/supervisor_add_addon_repository.svg)](https://my.home-assistant.io/redirect/supervisor_add_addon_repository/?repository_url=https%3A%2F%2Fgithub.com%2Felvin-li%2Fxiaomihub)
2. Install **XiaomiHub** (or **XiaomiHub Native**), start it, and click **Open Web UI** (`http://<HAOS-IP>:18088/identity`).
3. Choose **Path A** (QR key sync / JSON import + offline mode) or **Path B** (import a **spare** router identity alongside your production router).

See [xiaomihub/DOCS.md](xiaomihub/DOCS.md) and [xiaomihub-native/DOCS.md](xiaomihub-native/DOCS.md) for all 23 options.

### 2. Prebuilt Standalone Binary (macOS & Linux — Zero Docker / Rust Required)

Download your platform archive from [Releases (`native-v0.9.31` / latest)](https://github.com/elvin-li/xiaomihub/releases/latest) and verify `SHA256SUMS.txt`:

| Platform | Archive | Notes |
| --- | --- | --- |
| macOS Apple Silicon (`arm64`) | `xiaomihub-darwin-arm64.tar.gz` | Native CoreBluetooth + Bonjour |
| macOS Intel (`x86_64`) | `xiaomihub-darwin-amd64.tar.gz` | Native CoreBluetooth + Bonjour |
| Linux `x86_64` (glibc) | `xiaomihub-linux-amd64.tar.gz` | Ubuntu / Debian / generic Linux |
| Linux `x86_64` (static musl) | `xiaomihub-linux-amd64-musl.tar.gz` | Alpine / zero shared-lib static binary |
| Linux `ARM64` (`aarch64`) | `xiaomihub-linux-arm64.tar.gz` | Raspberry Pi / ARM SBC / NAS |
| Linux `ARMv7` (`armv7hf`) | `xiaomihub-linux-armv7.tar.gz` | 32-bit ARM routers / boxes |

```sh
# 1. Download & extract (example: Linux arm64; swap archive name for your platform)
curl -fLO https://github.com/elvin-li/xiaomihub/releases/download/native-v0.9.31/xiaomihub-linux-arm64.tar.gz
tar -xzf xiaomihub-linux-arm64.tar.gz

# 2. Copy config, validate, and run
cp config.example.toml config.local.toml
./xiaomihub check --config config.local.toml
./xiaomihub run --config config.local.toml

# 3. Optional: generate a background service file (macOS launchd or Linux systemd)
./xiaomihub service-unit --platform linux --config ./config.local.toml > xiaomihub.service
./xiaomihub service-unit --platform macos --config ./config.local.toml > io.xiaomihub.native.plist
```

### 3. Multi-Arch Docker (`amd64` / `arm64` / `armv7`)

Both `ghcr.io/elvin-li/xiaomihub:latest` and `ghcr.io/elvin-li/xiaomihub-native:latest` serve the Native Rust image:

```sh
docker run -d \
  --name xiaomihub \
  --restart unless-stopped \
  --network host \
  --memory 128m \
  -v ./data:/data \
  ghcr.io/elvin-li/xiaomihub:latest
```

### 4. Building from Source

> Core wire codecs and cryptography (`mesh-core` and `protocols-core`) live in the private companion workspace `elvin-li/smarthome-core`. Public users should install via the prebuilt Release binaries, GHCR Docker images, or HAOS App Store above. Contributors with repository access can build with:
>
> ```sh
> cargo build --release --locked
> ./target/release/xiaomihub check --config config.example.toml
> ```

---

## CLI Commands, Zero-Cost `[features]` & Environment Variables

### CLI Subcommands

| Command | Description |
| --- | --- |
| `xiaomihub run --config <path> [--haos-options <options.json>]` | Run the supervised XiaomiHub native daemon |
| `xiaomihub check --config <path> [--haos-options <options.json>]` | Validate TOML config, guardrails, and print active features |
| `xiaomihub service-unit --platform <macos\|linux> --config <path>` | Print a `launchd` plist or `systemd` unit file to stdout |
| `xiaomihub -h \| --help` · `xiaomihub -V \| --version` | Print usage help or version (`0.9.31-native`) |

### `[features]` Hot Toggles (Zero Overhead When `false`)

| Flag | Default | Subsystem |
| --- | --- | --- |
| `cloud_ot` | `true` | Native `ots` TLS-PSK (`:443`), `otu` UDP (`:8053`), LAN miIO (`:54321`) |
| `secondary` | `true` | Standby mTLS (`:18883`), `hotDataSync v3.4`, `fileSync` (`:18873`) receiver |
| `primary_failover` | `true` | Lazy Primary hub (0 tasks until promoted or standalone offline primary) |
| `primary_automation` | `true` | Native 11-node reactive `.jsonz` DAG automation engine |
| `geek_engine` | `true` | Native Geek UI graph engine (26 node types, official `autoLocal` API). Owns `autoLocal/graphs`; while on, the DAG engine above loads only `cloudGraphs` |
| `ble_gateway` | `true` | MiBeacon `0xFE95` v2–v5 AES-128-CCM passive decryption & gateway |
| `ble_mesh` | `false` | BLE Mesh 1.0/2.0 GATT Proxy (`0x1828`), `0x038F` & SIG HSL, RDT provisioning |
| `esphome_proxies` | `true` | Up to 16 ESPHome Bluetooth Proxy (`:6053`) distributed ESP32 nodes |
| `host_ble` | `false` | Local host Bluetooth adapter (macOS CoreBluetooth / Linux BlueZ HCI) |
| `unihome_link` | `true` | UniHome Link v1 native binary stream (`:18089` / `link.sock`) |
| `ha_mqtt` | `false` | Home Assistant `2026.12` MQTT Auto-Discovery & Mesh command bridge |
| `geek_ui` | `true` | Native Geek Web UI (`:18086` `/centrallinkws/`) + offline asset cache |
| `web_console` | `true` | Web Management Console (`:18088/identity`) + live APIs |

### Environment Variables

| Variable | Default | Description |
| --- | --- | --- |
| `RUST_LOG` | `info` | Zero-dep log filter (e.g., `warn`, `xiaomihub=debug`) |
| `XH_OFFLINE` | Unset | `1`/`true`/`TRUE`/`yes` enforces a process-wide hard offline egress barrier |
| `XH_HAOS_OPTIONS` | Unset | Default path fallback for `--haos-options` |
| `XH_WORKER_THREADS` | `2` | Tokio multi-thread runtime worker count (512 KiB stack, max 8 blocking threads) |
| `XH_LAN_POLL_SECS` | `2` | Wi-Fi fallback polling interval in seconds (`2..=3600`; `0` disables polling) |
| `XH_LAN_POLL_MAX_DEVICES` | `16` | Most Wi-Fi devices polled for Geek rules (`1..=256`) |
| `XH_LAN_SUB_HOLD_SECS` | `90` | Primary hold time before safe Wi-Fi push subscription (`30..=3600`; `0` disables subscription) |

### Geek Engine Operational Limits

- Wi-Fi rule inputs poll every 2 seconds until the 90-second safe subscription hold ends; at most 16 Wi-Fi devices are tracked by default.
- Lock events without the required `operationMethod` are ignored.
- Holiday rules need a live Xiaomi Cloud session to refresh the holiday table.
- The BLE specification catalog is loaded at process start; restart after replacing it.

---

## Ports & Communication Channels

| Port / Path | Protocol | Purpose |
| --- | --- | --- |
| `18088/tcp` | HTTP | Gateway portal `/`, Web Console `/identity`, LuCI API & JSON APIs (`/api/status`, `/api/devices`, `/api/features`) |
| `18089/tcp` & `/tmp/xiaomihub/link.sock` | Binary Stream | **UniHome Link v1** uvarint stream (optional HMAC-SHA256; recommended on LAN) |
| `18086/tcp` | HTTP / WS | Native Geek UI & `/centrallinkws/` proxy with offline bundle cache |
| `18883/tcp` | mTLS | Standby sync link to primary; local Primary MQTT Broker on failover |
| `18873/tcp` | TLS-PSK | `fileSync` receiver (standby) / server (Primary) |
| `54321/udp` | UDP | Local miIO LAN discovery responder |
| `5353/udp` | mDNS | `_miot-central._tcp.local.` election (macOS Bonjour / Linux raw UDP) |

---

## `:18088/identity` Web Console, APIs & Bilingual Note

- **UI Language**: The HAOS App Store settings pages ship with native **English** and **Simplified Chinese** translations. The `:18088/identity` Web Console and Geek UI (`:18086`) currently render in **Simplified Chinese (`zh-CN`)**; browser auto-translate works cleanly, and **[docs/TUTORIAL.md](docs/TUTORIAL.md#3-18088identity-console-apis--en-zh-label-cheat-sheet)** contains a complete **EN ↔ ZH UI Label Cheat Sheet**.
- **Admin Password**: Non-loopback saves and `POST /api/features` require the admin password (default **`XiaomiHub`** in `identity.admin_password` — **change it immediately for LAN deployments**).
- **Operational JSON APIs**: `GET /api/status` (live counters, role, features), `GET /api/devices` (seeded & live device snapshot), `POST /api/features` (live hot-toggle all 12 flags with `x-xiaomihub-pass` header).
- **5 Sidebar Views**: `总览与向导` (*Overview & Wizard*), `身份与容灾` (*Identity & Failover*), `蓝牙与 Mesh 网关` (*BLE & Mesh Gateway*), `本地联动桥接` (*Local Bridges*), `离线模式与密钥` (*Offline Mode & Keys*).

---

## Quick FAQ

> Full 16-item troubleshooting guide: **[docs/FAQ.md](docs/FAQ.md)**

<details>
<summary><strong>1. Which branch should new users pick — <code>native</code> or <code>main</code>?</strong></summary>

**`native` (default branch).** It is a ~14 MB single Rust binary with zero Python, zero `qemu-arm`, zero proprietary Xiaomi files, built-in 11-node `.jsonz` DAG automation, and Phase-2 Lifeguard 3-state Mesh health monitoring. Both HAOS App Store entries and `ghcr.io/elvin-li/xiaomihub:latest` now point to Native Rust `0.9.31`. The `main` branch preserves the legacy Python container edition (`v0.6.6`).
</details>

<details>
<summary><strong>2. Do I need <code>miio_client</code> or <code>armv7_image.tar</code> anymore?</strong></summary>

**No.** Native Rust implements Cloud OT, `hotDataSync v3.4`, `fileSync`, mTLS Primary failover, and `.jsonz` DAG automation completely from scratch in Rust. Zero proprietary Xiaomi binaries are needed for either Path A or Path B.
</details>

<details>
<summary><strong>3. What is the difference between <code>xiaomihub</code> and <code>xiaomihub_native</code> in HAOS?</strong></summary>

Both run the **exact same `0.9.31` Native Rust single binary** and expose the exact same 23 configuration options. `xiaomihub` exists so existing HAOS users seamlessly upgrade from the legacy container edition without losing their App slug; `xiaomihub_native` is the dedicated native slug.
</details>

<details>
<summary><strong>4. Can I migrate automatically from the legacy Python container edition?</strong></summary>

**Yes.** On startup, `NativeConfig::hydrate_from_legacy_dirs()` automatically imports unset identity and runtime fields from `identity/current/{dinfo.json,secrets.json,luci_password}`, `data/local/basegw_state.json`, and `data/local/unihome-link.json`.
</details>

<details>
<summary><strong>5. Can I run BLE & Mesh 2.0 without host Bluetooth hardware?</strong></summary>

**Yes.** Keep `host_ble = false` and `esphome_proxies = true`, then add up to **16 stock ESPHome `bluetooth_proxy` ESP32 nodes** (`:6053` plaintext or Noise `NNpsk0`).
</details>

<details>
<summary><strong>6. Why does <code>POST /api/offline-ota</code> return HTTP 400 in Native Rust?</strong></summary>

Native Rust does not use container `ota_package.tar.xz` firmware packs. Update directly via GitHub Release binaries, `docker pull ghcr.io/elvin-li/xiaomihub:latest`, or the HAOS App Store Update button.
</details>

<details>
<summary><strong>7. Why are Mesh devices read-only (<code>ERR_READONLY</code>) when my primary hub is online?</strong></summary>

In default `auto` mode while a healthy primary hub is online, XiaomiHub acts as a standby gateway and returns `ERR_READONLY` on Mesh writes to prevent dual-controller collisions. Failover promotion or setting `ble.mode = "parallel"` unlocks direct writes immediately.
</details>

---

## Security Model & Guardrails

- **Production Router Guardrails (`src/config.rs`)**: `validate()` rejects well-known placeholder DID `100000001`, refuses `identity.did == core.production_did`, and blocks any `miwifi_hostname` starting with `XiaoQiang`.
- **Hard Offline Barrier**: `core.offline_floor = true` or `XH_OFFLINE=1` blocks all non-loopback cloud egress.
- **Credential Hygiene**: `config.local.toml` and key files are written atomically with `0600` permissions on Unix. One-shot Xiaomi Cloud QR login strictly allowlists Xiaomi HTTPS `:443` hosts and **never** persists `ssecurity`, `serviceToken`, or account credentials to disk.
- **Admin Rate Limiting**: Non-loopback console writes and `POST /api/features` require authentication guarded by `LoginThrottle`.
- **Do Not Loopback-Proxy Geek UI**: Do not expose `:18086` through a same-host reverse proxy, SSH tunnel, or port forward. Loopback is trusted for local auto-login; use the direct LAN port and the authenticated LuCI handoff link.
- **Zero-Cost Exposure Reduction**: Disabling unused `[features]` closes their listeners completely.

---

## Documentation & Repository Layout

| Path | Description |
| --- | --- |
| **[docs/INSTALL.md](docs/INSTALL.md)** | HAOS (23 options), standalone binary + `launchd`/`systemd`, Docker, legacy migration & full TOML schema |
| **[docs/TUTORIAL.md](docs/TUTORIAL.md)** | Path A/B setup, EN ↔ ZH Web Console cheat sheet, JSON APIs, Lifeguard 3-state monitor, UniHome Link & HA MQTT |
| **[docs/FAQ.md](docs/FAQ.md)** | 16 Q&As covering Native vs Container, security, ESP32 proxies, Lifeguard & troubleshooting |
| **[xiaomihub/DOCS.md](xiaomihub/DOCS.md)** · **[xiaomihub-native/DOCS.md](xiaomihub-native/DOCS.md)** | HAOS App Store docs (both `0.9.31` Native Rust) |
| **[xiaomihub-native/CHANGELOG.md](xiaomihub-native/CHANGELOG.md)** · **[xiaomihub/CHANGELOG.md](xiaomihub/CHANGELOG.md)** | Native Rust release history & historical container changelog |
| `src/main.rs` · `src/supervisor.rs` · `src/config.rs` · `src/bus.rs` · `src/store.rs` | CLI entrypoint, Tokio supervisor, TOML/HAOS config, bounded bus & SQLite WAL store |
| `src/cloud_ot/` · `src/mdns.rs` · `src/secondary/` · `src/primary/` | Cloud OT (`ots`/`otu`), mDNS election, standby sync, lazy Primary & 11-node `.jsonz` DAG engine |
| `src/ble/` (`macos_cb`, `linux_hci`, `mibeacon`, `mesh_proxy`, `mesh_health`) | Host BLE scanners, ESPHome proxies, MiBeacon, Mesh 2.0 & Phase-2 Lifeguard monitor |
| `src/integrations/` (`unihome_link`, `ha_mqtt`, `geek_ui`, `luci_api`, `offline_qr`) | UniHome Link v1, HA MQTT, Geek UI, Web Console & one-shot QR sync |

---

## Support, Disclaimers & License

- **Feedback & Issues**: Bug reports, compatibility findings, and security disclosures are welcome via [GitHub Issues](https://github.com/elvin-li/xiaomihub/issues).
- **Trademarks**: "Xiaomi", "Mijia", "MiWiFi", and related product names belong to their respective owners. This project is an independent third-party tool.
- **License**: Copyright (c) 2026 elvin-li. All rights reserved.

  This project is **Source-Available for Personal Non-Commercial Use Only** (No-Modification), **NOT open-source software**. Without prior written permission from the copyright holder, you may not use the Software for any commercial purpose, modify or alter any part of it (or run any modified version), copy or extract code, create derivative works, redistribute, or publish third-party container images or add-on repositories. See [LICENSE](LICENSE) for full terms.

  本项目为**源码公开・仅限个人非商用原样自用（严禁商用、严禁修改）**，**并非开源软件**。未经著作权人书面许可，严禁任何商业用途、严禁修改代码或运行修改版本、禁止复制移植或再分发。完整条款见 [LICENSE](LICENSE)。

[阅读完整简体中文文档 → README_ZH.md](README_ZH.md)
