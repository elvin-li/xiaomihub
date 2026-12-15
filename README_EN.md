<div align="center">

# XiaomiHub Native

**Zero-Container Single-Binary Rust Xiaomi Central Hub Standby, Failover & Local BLE / Mesh Gateway**

*小米中枢备网关 · 原生单文件版 · 容灾接管 · 纯本地蓝牙 / BLE Mesh 2.0 网关*

[简体中文](README.md) · **English** · [Releases](https://github.com/elvin-li/xiaomihub/releases) · [Main Container Branch](https://github.com/elvin-li/xiaomihub/tree/main) · [License](LICENSE)

</div>

> [!IMPORTANT]
> **License Notice**: This repository is **Source-Available, Personal Non-Commercial, No-Modification**, **NOT open-source software**. Without prior written permission from `elvin-li`, any commercial use, modification, redistribution, or rebranding is strictly prohibited. See [LICENSE](LICENSE) for full terms.

---

## Architecture Overview

![XiaomiHub Native Single-Binary Architecture](docs/architecture.svg)

## Key Features

- **Single-Binary Zero-Runtime Executable**: Compiled pure Rust binary with embedded SQLite WAL, pure-Rust mTLS & TLS 1.2 PSK, AES-128-CCM/CMAC/RC4/HKDF, and Noise `NNpsk0` — zero Python, zero Docker/container, and zero external `mosquitto` / `stunnel` / `nginx` processes.
- **Zero-Cost Modular Feature Toggles (`[features]`)**: Disabled subsystems spawn zero Tokio tasks, open zero sockets, and hold zero memory buffers:
  - **Native Cloud OT**: `ots` TLS-PSK (`:443`) + `otu` UDP (`:8053`) fallback + LAN miIO (`:54321`) with a strict `offline_floor` egress barrier.
  - **Standby Sync & Automatic Failover**: mTLS (`:18883`) `hotDataSync v3.4`, TLS-PSK (`:18873`) `fileSync`, `_miot-central._tcp` mDNS role arbitration (native Bonjour on macOS / raw UDP on Linux), lazy Primary promotion with `devInfo`, `appMsg`, `lightGroup`, and an 11-node `.jsonz` local automation DAG engine, plus clean abdication when the primary recovers.
  - **BLE, Mesh 1.0/2.0 & ESPHome Proxy Pool**: macOS CoreBluetooth and Linux BlueZ HCI host scanning plus up to 16 ESPHome `:6053` Bluetooth Proxy nodes (plaintext and Noise `NNpsk0`), MiBeacon v2–v5 decryption, Xiaomi `0x038F` & SIG Mesh control, `0xFE95` RDT provisioning, `256-SEQ` block allocation, and `ERR_READONLY` anti-collision protection while in standby.
  - **Home Assistant & Local Management UI**: Native **UniHome Link v1** (`:18089` / Unix socket), **HA MQTT Auto-Discovery**, **Geek UI** (`:18086` cached static assets + `/centrallinkws/` proxy + auto-login), and **Web Console** (`:18088/identity` with one-shot QR key sync, JSON/YAML import, and live `[features]` hot toggles).
- **Structured Supervision (`src/supervisor.rs`)**: Independent task panic isolation, jittered exponential backoff restarts, bounded queues across every hot path, graceful `SIGTERM`/`SIGINT` drain, and built-in `launchd` / `systemd` service installers.

## Home Assistant OS (HAOS) App Store

This repository serves two HA 2026+ compliant Home Assistant OS Apps on the default branch:

1. **XiaomiHub Native (`xiaomihub_native`)** *(Recommended)*: Ultra-lean single-binary Rust image (`ghcr.io/elvin-li/xiaomihub-native-addon-{arch}`) with native `/data/options.json` integration.
2. **XiaomiHub Container Edition (`xiaomihub`)**: Legacy container image (`0.6.4` from `main`) for setups requiring external `armv7_image.tar` / `miio_client`.

Add `https://github.com/elvin-li/xiaomihub` in Home Assistant → **Settings → Apps → App Store → ⋮ → Repositories**:

[![Open your Home Assistant instance and show the add add-on repository dialog with a specific repository URL pre-filled.](https://my.home-assistant.io/badges/supervisor_add_addon_repository.svg)](https://my.home-assistant.io/redirect/supervisor_add_addon_repository/?repository_url=https%3A%2F%2Fgithub.com%2Felvin-li%2Fxiaomihub)

## Prebuilt Releases (No Toolchain Required)

Download the archive for your platform from [Releases (`native-v*`)](https://github.com/elvin-li/xiaomihub/releases/tag/native-v0.9.7) and verify `SHA256SUMS.txt`:

| Platform | Archive | Notes |
| --- | --- | --- |
| macOS Apple Silicon (`arm64`) | `xiaomihub-darwin-arm64.tar.gz` | Native CoreBluetooth + Bonjour |
| macOS Intel (`x86_64`) | `xiaomihub-darwin-amd64.tar.gz` | Native CoreBluetooth + Bonjour |
| Linux `x86_64` (glibc) | `xiaomihub-linux-amd64.tar.gz` | Ubuntu / Debian / generic Linux |
| Linux `x86_64` (static musl) | `xiaomihub-linux-amd64-musl.tar.gz` | Alpine / zero shared-lib binary |
| Linux `ARM64` (`aarch64`) | `xiaomihub-linux-arm64.tar.gz` | Raspberry Pi / ARM SBC / NAS |
| Linux `ARMv7` (`armv7hf`) | `xiaomihub-linux-armv7.tar.gz` | 32-bit ARM routers / boxes |

```sh
curl -fLO https://github.com/elvin-li/xiaomihub/releases/download/native-v0.9.7/xiaomihub-darwin-arm64.tar.gz
tar -xzf xiaomihub-darwin-arm64.tar.gz
cp config.example.toml config.local.toml
./xiaomihub check --config config.local.toml
./xiaomihub run --config config.local.toml
```

## Building from Source

> Core cryptography and wire codecs live in the private companion workspace `smarthome-core`. Public users should use the prebuilt release binaries above; contributors with repository access can compile via `cargo build --release --locked`.
