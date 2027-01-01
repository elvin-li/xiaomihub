# XiaomiHub — Single-Binary Rust Xiaomi Central Hub & BLE/Mesh 2.0 Gateway

[English](#english) · [简体中文](#简体中文)

---

## English

**XiaomiHub (`0.9.31`)** runs the **single-binary Native Rust** runtime (`~14 MB RAM`, `~4.6 MB` stripped binary) on **Home Assistant OS `2026.9.0+`** (`aarch64`, `amd64`, `armv7`) — zero Python, zero `qemu-arm`, zero external `mosquitto` / `stunnel` / `nginx`, and **zero proprietary Xiaomi binaries required**.

> Both App Store entries (`xiaomihub` and `xiaomihub_native`) ship the **identical `0.9.31` Native Rust image**. The legacy Python container edition (`v0.6.6`) remains preserved on the [`main` branch](https://github.com/elvin-li/xiaomihub/tree/main).

![XiaomiHub Native Single-Binary Rust Architecture](https://raw.githubusercontent.com/elvin-li/xiaomihub/native/docs/architecture.svg)

### Quick Start

1. Click to add the repository (or add `https://github.com/elvin-li/xiaomihub` under **Settings → Apps → App Store → ⋮ → Repositories**):

   [![Open your Home Assistant instance and show the add add-on repository dialog with a specific repository URL pre-filled.](https://my.home-assistant.io/badges/supervisor_add_addon_repository.svg)](https://my.home-assistant.io/redirect/supervisor_add_addon_repository/?repository_url=https%3A%2F%2Fgithub.com%2Felvin-li%2Fxiaomihub)
2. Install and start **XiaomiHub**, then click **Open Web UI** (`http://<HAOS-IP>:18088/identity`; Geek UI is at `http://<HAOS-IP>:18086`).
   - *UI Language*: App Store options are translated natively in English and Simplified Chinese; the `:18088/identity` Web Console currently renders in `zh-CN` (see the [EN ↔ ZH Cheat Sheet](https://github.com/elvin-li/xiaomihub/blob/native/docs/TUTORIAL.md#3-18088identity-console-apis--en-zh-label-cheat-sheet)).
3. Pick your path:
   - **Path A (Cloud-Free Local Hub)**: Under `离线模式与密钥`, scan the one-shot Xiaomi Home QR code (ephemeral session — `ssecurity`/`serviceToken` never written to disk) or import JSON / ESPHome YAML, then enable **HA MQTT** or **UniHome Link**.
   - **Path B (Active/Standby Failover)**: Set `production_did`, import your **spare** router identity under `身份与容灾`, and leave `enable_secondary`, `enable_primary_failover`, and `enable_primary_automation` enabled (runs `hotDataSync v3.4`, `fileSync :18873`, lazy Primary mTLS Broker, and the 11-node `.jsonz` DAG automation engine with zero proprietary files).
4. **Upgrading from Legacy Container `v0.6.x`**: `NativeConfig::hydrate_from_legacy_dirs()` automatically imports unset fields from `/data/identity/current/*`, `basegw_state.json`, and `unihome-link.json`.

### Ports & Operational APIs

| Port / Path | Purpose |
| --- | --- |
| `18088/tcp` | Web Console (`/identity`), LuCI API & JSON APIs (`GET /api/status`, `GET /api/devices`, `POST /api/features`) |
| `18089/tcp` & `/tmp/xiaomihub/link.sock` | **UniHome Link v1** binary stream (`PIID_ACTION (90,10)` live-only, optional HMAC-SHA256) |
| `18086/tcp` | Native Geek UI & `/centrallinkws/` proxy with offline bundle cache |
| `18883/tcp` | mTLS standby sync / lazy Primary MQTT Broker |
| `18873/tcp` | TLS-PSK `fileSync` receiver / server |
| `54321/udp` / `5353/udp` | Local miIO discovery & `_miot-central._tcp.local.` mDNS election |

### App Configuration Options (23 Options — `options.json`)

| Option | Default | Description |
| --- | --- | --- |
| `lan_ip` | `""` | Blank auto-detects primary IPv4 |
| `production_host` | `"192.168.1.1"` | Fallback primary hub IP |
| `production_did` | `""` | Optional live production router DID guardrail |
| `miwifi_hostname` | `"MiWiFi-RD08-0000"` | Dedicated mDNS hostname (never `XiaoQiang*`) |
| `offline_floor` | `false` | Hard offline barrier blocking all non-loopback cloud egress |
| `luci_port` | `18088` | Web Console & API port |
| `geek_ui_port` | `18086` | Geek UI port (`0` disables listener) |
| `unihome_link_port` | `18089` | UniHome Link v1 TCP port (`0` disables TCP) |
| `mqtt_lan_port` | `18883` | Central hub mTLS sync / Broker port |
| `enable_cloud_ot` | `true` | Native `ots` TLS-PSK / `otu` UDP Cloud OT + `:54321` |
| `enable_secondary` | `true` | Standby `hotDataSync v3.4` + `fileSync` receiver |
| `enable_primary_failover` | `true` | Automatic Primary promotion & abdication on recovery |
| `enable_primary_automation` | `true` | Native 11-node `.jsonz` DAG automation engine |
| `enable_ble_gateway` | `true` | Local `0xFE95` MiBeacon v2–v5 AES-CCM decryption |
| `enable_ble_mesh` | `false` | BLE Mesh 1.0/2.0 GATT Proxy (`0x1828`), `0x038F` & unprovisioned-device detection |
| `enable_esphome_proxies` | `true` | Up to 16 ESPHome `:6053` Bluetooth Proxy nodes |
| `enable_host_ble` | `false` | Host BlueZ HCI scanner (`NET_ADMIN` + `NET_RAW`) |
| `enable_unihome_link` | `true` | UniHome Link v1 telemetry & control stream |
| `enable_ha_mqtt` | `false` | Home Assistant `2026.12` MQTT Auto-Discovery |
| `enable_geek_ui` | `true` | Native Geek UI proxy, cache & passcode lookup |
| `enable_geek_engine` | `true` | Native Geek UI rule engine (all 26 card types) while Primary |
| `ble_mode` | `"auto"` | `auto` (read-only while standby) \| `central_slave` \| `parallel` |
| `luci_password` | `""` | Optional direct-LAN Web Console password; blank generates one automatically |

### Key Highlights & Troubleshooting

- **Phase-2 Lifeguard 3-State Mesh Health Monitor**: Power-aware `Mains`/`Battery`/`Sleepy`/`EventOnly` classification, `Online`/`Suspect`/`Offline`, adaptive EMA/p90 timeouts & circuit breaker.
- **Admin Password**: Default is **`XiaomiHub`** — change it immediately on the Identity tab for LAN deployments.
- **Proxy warning**: Never expose `:18086` through a same-host reverse proxy, SSH tunnel, or port forward. Loopback is trusted for local auto-login; use the direct LAN port and the authenticated Web Console handoff link.
- **Mesh `ERR_READONLY`**: Expected in `auto` mode while a primary hub is online; switch to `parallel` if independent control is desired.
- **Geek engine limits**: Wi-Fi rule inputs poll every 2 seconds until the 90-second safe subscription hold ends (16 devices by default); lock events without `operationMethod` are ignored; holiday refresh needs a cloud session; restart after replacing the BLE specification catalog.
- **Full Guides**: [Install Guide](https://github.com/elvin-li/xiaomihub/blob/native/docs/INSTALL.md) · [Tutorials](https://github.com/elvin-li/xiaomihub/blob/native/docs/TUTORIAL.md) · [FAQ](https://github.com/elvin-li/xiaomihub/blob/native/docs/FAQ.md) · [CHANGELOG.md](CHANGELOG.md)
- **License**: Copyright (c) 2026 elvin-li. **Source-Available for Personal Non-Commercial Use Only (No-Modification)** — commercial use, any modification, derivative works, and redistribution are strictly prohibited; see [LICENSE](LICENSE).

---

## 简体中文

**XiaomiHub（`0.9.31`）** 运行在 **Home Assistant OS `2026.9.0+`**（`aarch64`、`amd64`、`armv7`）上，现已切换为**单文件原生 Rust 运行时**（常驻约 **14 MB 内存**、发布二进制约 **4.6 MB**）：无需 Python、无需 `qemu-arm`、无需外部 `mosquitto`/`stunnel`/`nginx`，**且无需任何自备小米私有二进制文件**。

> 应用商店中的 `xiaomihub` 与 `xiaomihub_native` 均运行**完全相同的 `0.9.31` 原生 Rust 镜像**。旧版 Python 容器版（`v0.6.6`）保留在 [`main` 分支](https://github.com/elvin-li/xiaomihub/tree/main)。

![XiaomiHub Native 单文件原生 Rust 架构](https://raw.githubusercontent.com/elvin-li/xiaomihub/native/docs/architecture_zh.svg)

### 快速上手

1. 点击下方按钮一键添加仓库（或在 **设置 → 应用 → 应用商店 → `⋮` → 仓库** 添加 `https://github.com/elvin-li/xiaomihub`）：

   [![Open your Home Assistant instance and show the add add-on repository dialog with a specific repository URL pre-filled.](https://my.home-assistant.io/badges/supervisor_add_addon_repository.svg)](https://my.home-assistant.io/redirect/supervisor_add_addon_repository/?repository_url=https%3A%2F%2Fgithub.com%2Felvin-li%2Fxiaomihub)
2. 安装并启动后点击 **打开 Web UI**（`http://<HAOS-IP>:18088/identity`；极客版位于 `http://<HAOS-IP>:18086`）。
3. 选择路线完成配置：
   - **路径 A（纯本地离线网关）**：在「离线模式与密钥」扫码一次性拉取密钥（绝不落盘云端令牌）或粘贴 JSON / ESPHome YAML，开启 **HA MQTT** 或 **UniHome Link**。
   - **路径 B（主备容灾与本地 DAG 自动化）**：设置 `production_did` 后在「身份与容灾」导入**闲置备用**路由器身份，保持 `enable_secondary`、`enable_primary_failover`、`enable_primary_automation` 开启即可自动同步、失联升主、回归让权。
4. **旧版容器升级**：启动时自动从 `/data/identity/current/*`、`basegw_state.json`、`unihome-link.json` 无痛导入已有身份配置。

### 端口与主要特性

- **端口**：`18088/tcp`（控制台与 `/api/status`、`/api/devices`、`/api/features`）、`18089/tcp` 与 `/tmp/xiaomihub/link.sock`（UniHome Link v1，`PIID_ACTION` 仅实时不回放）、`18086/tcp`（极客版离线缓存与自动登录）、`18883/tcp`（mTLS 协同 / Broker）、`18873/tcp`（TLS-PSK `fileSync`）、`54321/udp`（miIO）、`5353/udp`（mDNS）。
- **Phase-2 Lifeguard 三态健康监测**：按供电类型保护电池设备，市电设备在 `Online`/`Suspect`/`Offline` 间自适应流转并配备熔断与指令验证。
- **默认管理密码**：**`XiaomiHub`**，局域网使用请立即在「身份与容灾」页修改。
- **代理警告**：不要用同机反向代理、SSH 隧道或端口转发对外暴露 `:18086`。回环地址受本机自动登录信任；请直连局域网端口，并使用管理台生成的登录链接。
- **完整文档**：[安装手册](https://github.com/elvin-li/xiaomihub/blob/native/docs/INSTALL.md#简体中文) · [实战教程](https://github.com/elvin-li/xiaomihub/blob/native/docs/TUTORIAL.md#简体中文) · [常见问题](https://github.com/elvin-li/xiaomihub/blob/native/docs/FAQ.md#简体中文) · [CHANGELOG.md](CHANGELOG.md)
- **许可协议**：Copyright (c) 2026 elvin-li. 本项目为**源码公开・仅限个人非商用原样自用（严禁商用、严禁修改）**（非开源软件），未经书面许可严禁任何商业用途、严禁修改代码或制作/运行修改版本，亦禁止复制及再分发，完整条款见 [LICENSE](LICENSE)。
