# XiaomiHub Native Step-by-Step Tutorials / 原生 Rust 版实战教程

[English](#english) · [简体中文](#简体中文) · [Install Guide](INSTALL.md) · [FAQ](FAQ.md) · [Back to README](../README.md)

---

## English

### English Contents

1. [Path A: Cloud-Free Local Hub & One-Shot QR Key Sync](#1-path-a-cloud-free-local-hub--one-shot-qr-key-sync)
2. [Path B: Active/Standby Failover, Lazy Primary & 11-Node `.jsonz` DAG Engine](#2-path-b-activestandby-failover-lazy-primary--11-node-jsonz-dag-engine)
3. [`:18088/identity` Console, APIs & EN-ZH Label Cheat Sheet](#3-18088identity-console-apis--en-zh-label-cheat-sheet)
4. [Geek UI (`:18086`): Offline Asset Cache, Passcode & Auto-Login](#4-geek-ui-18086-offline-asset-cache-passcode--auto-login)
5. [BLE Gateway, Mesh 1.0/2.0, 16 ESP32 Proxies & Lifeguard Health Monitor](#5-ble-gateway-mesh-1020-16-esp32-proxies--lifeguard-health-monitor)
6. [UniHome Link v1 (`:18089`) & Home Assistant MQTT Auto-Discovery](#6-unihome-link-v1-18089--home-assistant-mqtt-auto-discovery)
7. [Updating XiaomiHub Native](#7-updating-xiaomihub-native)

---

### 1. Path A: Cloud-Free Local Hub & One-Shot QR Key Sync

Use Path A if you have **no spare Xiaomi router** and want a ~14 MB local-first BLE / BLE Mesh 2.0 gateway:

1. Open `http://<IP>:18088/identity`. Non-loopback saves prompt for the admin password (default **`XiaomiHub`**; change it immediately on the Identity tab).
2. Switch to the 5th sidebar tab **`离线模式与密钥`** (*Offline Mode & Keys*):
   - Turn on **`纯本地离线模式`** (*Pure-Local Offline Mode*) to halt cloud OT and cloud reporting while keeping local control active (or set `core.offline_floor = true` / `XH_OFFLINE=1` for a hard egress barrier).
   - Turn on **`离线独立升主`** (*Standalone Offline Primary Promotion*) to run locally with self-signed P-256 certificates and local DAG rules.
3. **Extract BLE & Mesh keys in one shot via Xiaomi Home QR Login** (temporarily disable `offline_floor` if active):
   - Enter your Xiaomi Cloud region (`cn`, `de`, `us`, `sg`, `ru`, `in`/`i2`, `tw` — the UI placeholder prints `cn / de / us / sg`; the backend delegates directly to `protocols_core::xiaomi_qr`).
   - Click **`扫码获取蓝牙/Mesh密钥`** and scan the QR code with the Xiaomi Home mobile app.
   - Only HTTPS `:443` Xiaomi auth/cloud hosts are allowlisted; **`ssecurity`, `serviceToken`, and account credentials are never written to disk**.
   - Extracted keys are merged into SQLite WAL / `offline-keys.json`, and `ble_gateway` reloads automatically.
   - Alternatively, enter `net_key` / `app_key` (32-char hex), `iv_index`, `uni_address` (`1–32767`), or paste JSON / ESPHome `xiaomi_ble` YAML directly.
4. Enable your host adapter or ESP32 proxies under **`蓝牙与 Mesh 网关`**, then connect Home Assistant via **HA MQTT** or **UniHome Link**.

---

### 2. Path B: Active/Standby Failover, Lazy Primary & 11-Node `.jsonz` DAG Engine

No `armv7_image.tar` or `miio_client` is required in Native Rust:

1. Set `core.production_did` and `core.production_host` in `config.local.toml` (or HAOS options) to protect your live primary router from accidental import.
2. Under **`身份与容灾`** (*Identity & Failover*), import your **spare** router identity (`did`, `mac`, `model`, `token`, `miot_key`).
3. Leave `secondary = true`, `primary_failover = true`, and `primary_automation = true`:
   - **Standby state**: Native mDNS (`_miot-central._tcp.local.`) tracks the live primary (macOS Bonjour / Linux raw UDP). `secondary` maintains mTLS `:18883` `hotDataSync v3.4` (`sync2`) and TLS-PSK `:18873` `fileSync` into SQLite WAL. **The Primary stack spawns zero Tokio tasks or sockets while standby.**
   - **Automatic promotion**: If the primary stays unreachable past `core.failover_timeout_secs` (default `60`), XiaomiHub promotes lazily — starting the mTLS `:18883` Primary Broker (up to 64 clients), `devInfo` (`device_v4`), `fileSync` server, `appMsg_service`, `lan_service`, `lightGroup_service`, and the **11-node reactive `.jsonz` DAG engine** (`src/primary/automation.rs`, decoding `u32_le len || raw DEFLATE JSON` up to 4 MiB with `legacyNumberLogic`, `logicAnd`/`logicOr`, `condition`, `duration`, `delay`, `legacyRPC`).
   - **Clean abdication**: When the primary hub returns online, XiaomiHub yields back to standby cleanly.

---

### 3. `:18088/identity` Console, APIs & EN-ZH Label Cheat Sheet

The pre-gzipped Web Console at `http://<IP>:18088/identity` currently renders in **Simplified Chinese (`zh-CN`)**; browser auto-translate works cleanly. Exact label reference:

| Chinese UI Label | English Meaning | Purpose |
| --- | --- | --- |
| `总览与向导` | Overview & Wizard | Health/role strip, Path A & B quick-start cards |
| `身份与容灾` | Identity & Failover | Spare router DID/Token/`miot_key` import & Mesh role reset |
| `蓝牙与 Mesh 网关` | BLE & Mesh Gateway | Host BT, up to 16 ESP32 proxies, `auto`/`central_slave`/`parallel`, `0x1828` Mesh Proxy |
| `本地联动桥接` | Local Bridges | UniHome Link v1 (`:18089` / `link.sock`) & HA MQTT Auto-Discovery |
| `离线模式与密钥` | Offline Mode & Keys | Offline toggle, standalone primary, Geek passcode/auto-login, QR sync, JSON/YAML import |
| `管理解锁` / `管理密码解锁` | Unlock Admin Session | Required for non-loopback saves (default `XiaomiHub`) |
| `复制脱敏诊断` | Copy Sanitized Diagnostics | Copies a key-redacted runtime summary |
| `启用普通蓝牙广播网关` | Enable MiBeacon (`0xFE95`) Gateway | Local v2–v5 AES-CCM passive decryption (`ble_gateway`) |
| `接入 ESPHome ESP32 蓝牙代理池` | Enable ESPHome Proxy Pool | Up to 16 ESP32 `:6053` nodes (`host[:port][,noise_psk[,name]]`) |
| `启用 BLE Mesh 1.0 / 2.0 代理通道` | Enable BLE Mesh GATT Proxy | `0x1828` Proxy, `0x038F` & SIG HSL, `0xFE95` unprovisioned-device detection |
| `获取极客版本地连接码` | Fetch Geek 6-Digit Passcode | Looks up local Geek UI EC-JPAKE passcode |
| `扫码获取蓝牙/Mesh密钥` | Start QR Key Extraction | Launches ephemeral Xiaomi Home QR login |

#### Operational JSON APIs (Pure Native Rust)

| Endpoint | Method | Auth | Purpose |
| --- | --- | --- | --- |
| `/api/status` | `GET` | Read-only | Live role, BLE/Mesh counters, HA MQTT stats, Geek cache count, Link clients/frames, store counts & `[features]` |
| `/api/devices` | `GET` | Read-only | Current UniHome Link device snapshot JSON |
| `/api/features` | `POST` | `x-xiaomihub-pass` (non-loopback) + `LoginThrottle` | Hot-toggle all 12 zero-cost `[features]` flags live and persist to `config.local.toml` |

Example live feature toggle:

```sh
curl -X POST http://127.0.0.1:18088/api/features \
  -H 'Content-Type: application/json' \
  -d '{"cloud_ot":false,"secondary":true,"primary_failover":true,"primary_automation":true,"ble_gateway":true,"ble_mesh":true,"esphome_proxies":true,"host_ble":false,"unihome_link":true,"ha_mqtt":true,"geek_ui":true,"web_console":true}'
```

---

### 4. Geek UI (`:18086`): Offline Asset Cache, Passcode & Auto-Login

With `features.geek_ui = true`, XiaomiHub proxies `/centrallinkws/` on port `18086` and persists static UI bundles to disk so automation canvases remain accessible offline:
- Click **`获取极客版本地连接码`** under `离线模式与密钥` for 1-click passcode lookup.
- Enable **`极客版免输 6 位连接码自动登录`** for automatic background EC-JPAKE login and reconnect recovery.

---

### 5. BLE Gateway, Mesh 1.0/2.0, 16 ESP32 Proxies & Lifeguard Health Monitor

- **Host & Proxy Scanning**: Uses macOS CoreBluetooth (`src/ble/macos_cb.m`) or Linux raw BlueZ HCI (`src/ble/linux_hci.rs`, requires `NET_ADMIN`/`NET_RAW`) plus up to **16 ESPHome Bluetooth Proxy** nodes (`:6053` plaintext & Noise `NNpsk0`) with staggered co-TX.
- **MiBeacon & Mesh Core**: v2–v5 `0xFE95` AES-128-CCM decryption with ARMv8 hardware acceleration (~10x speedup on ARM64), 2048-slot pre-decrypt dedup, EID mapping, Xiaomi `0x038F` & SIG Mesh + HSL control, `0xFE95` unprovisioned-device detection, and `256-SEQ` block allocation.
- **Arbitration Modes (`ble.mode`)**: `auto` (default — returns `ERR_READONLY` while standby to prevent dual-controller collisions), `central_slave`, or `parallel`.
- **Phase-2 Lifeguard 3-State Mesh Health Monitor (`src/ble/mesh_health.rs`)**:
  - Classifies power sources (`Mains`, `Battery`, `Sleepy`, `EventOnly`, `Unknown` — battery/sleepy/event-only stay passive-only so probes never drain batteries).
  - Tracks **`Online` / `Suspect` / `Offline`** states with adaptive EMA/p75 silence timeout and p90 RTT probe timeouts in bounded ring buffers.
  - Separates passive beacons from trusted decrypted traffic, guards against delayed probe races, isolates Lifeguard TX/RX faults with canary checks & circuit breaker, verifies learned probe commands (unverified commands never mark a node offline), and distinguishes explicit Hardwired wall switches from Flex switches (`灵动开关`).

---

### 6. UniHome Link v1 (`:18089`) & Home Assistant MQTT Auto-Discovery

- **UniHome Link v1 (`src/integrations/unihome_link.rs`)**: Binary uvarint streaming over TCP `:18089` and/or `/tmp/xiaomihub/link.sock`, with optional HMAC-SHA256 (`[unihome_link].key` — recommended when bound to `0.0.0.0`).
  - `PIID_ACTION` (`(90, 10)`) is **live-only** — stateless button/action events are never stored in `props` or replayed on reconnect snapshots.
  - Preserves offline BLE status on initial seed and emits `avail` cleanly on recovery.
  - Returns `ERR_READONLY` on Mesh writes when standby (`ble.mode = "auto"`).
- **Home Assistant MQTT Auto-Discovery (`src/integrations/ha_mqtt.rs`)**: MQTT 3.1.1 over TCP (`1883`) or TLS (`8883`), HA `2026.12` discovery payloads, and bidirectional Mesh commands. Configure via `[ha_mqtt]` in `config.local.toml`, `data/local/ha-bridge.json`, or the `本地联动桥接` tab.

---

### 7. Updating XiaomiHub Native

Native Rust does **not** use container `ota_package.tar.xz` files (`POST /api/offline-ota` intentionally returns HTTP 400):
- **Standalone binary**: Download the new `native-v*` release archive, verify `SHA256SUMS.txt`, replace the binary, and restart your service.
- **Docker**: `docker pull ghcr.io/elvin-li/xiaomihub:latest && docker restart xiaomihub`.
- **HAOS**: Click **Update** in the App Store page.

---

## 简体中文

### 中文目录

1. [路径 A：纯本地蓝牙 / Mesh 网关与一次性扫码提密](#1-路径-a纯本地蓝牙--mesh-网关与一次性扫码提密)
2. [路径 B：主备容灾、惰性升主与 11 节点 `.jsonz` DAG 自动化引擎](#2-路径-b主备容灾惰性升主与-11-节点-jsonz-dag-自动化引擎)
3. [`:18088/identity` 控制台、JSON 接口与标签对照](#3-18088identity-控制台json-接口与标签对照)
4. [极客版（`:18086`）：离线缓存、6 位连接码与自动免密登录](#4-极客版18086离线缓存6-位连接码与自动免密登录)
5. [蓝牙网关、Mesh 1.0/2.0、16 台 ESP32 代理与 Lifeguard 健康监测](#5-蓝牙网关mesh-102016-台-esp32-代理与-lifeguard-健康监测)
6. [UniHome Link v1（`:18089`）与 Home Assistant MQTT 自动发现](#6-unihome-link-v118089与-home-assistant-mqtt-自动发现)
7. [升级 Native Rust 版本](#7-升级-native-rust-版本)

---

### 1. 路径 A：纯本地蓝牙 / Mesh 网关与一次性扫码提密

手头没有备用小米路由器时，使用路径 A 即可运行约 14 MB 内存的纯本地蓝牙 / BLE Mesh 2.0 网关：

1. 打开 `http://<IP>:18088/identity`，非回环保存时输入管理密码（默认 **`XiaomiHub`**，建议立即在「身份与容灾」修改）。
2. 进入 **「离线模式与密钥」**：
   - 打开 **「纯本地离线模式」**（停止云端上报并保留本地控制；如需硬阻断一切非回环外连，可配置 `core.offline_floor = true` 或 `XH_OFFLINE=1`）；
   - 打开 **「离线独立升主」**（本地自签 P-256 证书运行本地 DAG 规则）。
3. **米家扫码一次性提取密钥**（如开启了硬离线屏障请临时关闭）：
   - 填写小米账号区域（`cn` / `de` / `us` / `sg` / `ru` / `in` / `i2` / `tw`），点击 **「扫码获取蓝牙/Mesh密钥」** 并用米家 App 确认；
   - 严格仅放行小米 HTTPS `:443` 域名，**`ssecurity`、`serviceToken` 与账号凭据绝不落盘**；
   - 亦可手动填写 `net_key`/`app_key`（32 位 hex）、`iv_index`、`uni_address`（`1–32767`）或直接粘贴 JSON / ESPHome `xiaomi_ble` YAML。
4. 在 **「蓝牙与 Mesh 网关」** 启用本机蓝牙或 ESP32 代理池，再经 **HA MQTT** 或 **UniHome Link** 接入 Home Assistant。

---

### 2. 路径 B：主备容灾、惰性升主与 11 节点 `.jsonz` DAG 自动化引擎

Native Rust **无需**任何 `armv7_image.tar` 或 `miio_client`：

1. 在 `config.local.toml`（或 HAOS 选项）配置 `core.production_did` 与 `core.production_host` 防误导入护栏。
2. 在 **「身份与容灾」** 导入**闲置备用**路由器身份（`did`、`mac`、`model`、`token`、`miot_key`）。
3. 保持 `secondary = true`、`primary_failover = true`、`primary_automation = true`：
   - **备机态**：原生 mDNS（macOS Bonjour / Linux 原生 UDP）监听 `_miot-central._tcp.local.`，通过 mTLS `:18883` 同步 `hotDataSync v3.4`（`sync2`）并经 TLS-PSK `:18873` 接收 `fileSync` 存入 SQLite WAL。**备机态升主栈零任务零 Socket。**
   - **自动升主**：主中枢失联超过 `core.failover_timeout_secs`（默认 `60` 秒）后惰性拉起 mTLS `:18883` Primary Broker（最多 64 客户端）、`devInfo`（`device_v4`）、`fileSync` 服务端、`appMsg_service`、`lan_service`、`lightGroup_service` 以及 **11 节点 `.jsonz` 本地自动化 DAG 引擎**（`src/primary/automation.rs`，解码 `u32_le len || raw DEFLATE JSON`，上限 4 MiB，支持 `legacyNumberLogic`、`logicAnd`/`logicOr`、`condition`、`duration`、`delay`、`legacyRPC`）。
   - **平滑让权**：主中枢恢复上线后自动退回备机态。

---

### 3. `:18088/identity` 控制台、JSON 接口与标签对照

预压缩控制台位于 `http://<IP>:18088/identity`（当前界面语言为 `zh-CN`），包含 5 个侧栏页签：`总览与向导`、`身份与容灾`、`蓝牙与 Mesh 网关`、`本地联动桥接`、`离线模式与密钥`。

#### 原生 JSON 运维接口

| 接口 | 方法 | 鉴权 | 用途 |
| --- | --- | --- | --- |
| `/api/status` | `GET` | 只读 | 实时角色、BLE/Mesh 计数、HA MQTT 状态、极客版缓存数、Link 客户端/帧数、数据库计数与 12 项开关 |
| `/api/devices` | `GET` | 只读 | 当前 UniHome Link 设备快照 JSON |
| `/api/features` | `POST` | 非回环需 `x-xiaomihub-pass` + `LoginThrottle` | 运行期热切换全部 12 项零开销 `[features]` 开关并持久化至 `config.local.toml` |

---

### 4. 极客版（`:18086`）：离线缓存、6 位连接码与自动免密登录

开启 `features.geek_ui = true` 后，Native Rust 在 `:18086` 代理 `/centrallinkws/` 并持久化缓存极客版前端资源以保障断网可用：
- 在「离线模式与密钥」点击 **「获取极客版本地连接码」** 一键取码；
- 开启 **「极客版免输 6 位连接码自动登录」** 即可自动完成后台 EC-JPAKE 登录与重连。

---

### 5. 蓝牙网关、Mesh 1.0/2.0、16 台 ESP32 代理与 Lifeguard 健康监测

- **扫描通道**：支持 macOS CoreBluetooth（`src/ble/macos_cb.m`）、Linux 原生 BlueZ HCI（`src/ble/linux_hci.rs`，需 `NET_ADMIN`/`NET_RAW`）及最多 **16 台 ESPHome `:6053` 蓝牙代理节点**（明文与 Noise `NNpsk0`，错峰协同发包）。
- **MiBeacon 与 Mesh 协议**：v2–v5 `0xFE95` AES-128-CCM 解密（ARMv8 硬件加速约 10 倍提速）、2048 槽预解密去重、EID 映射、Xiaomi `0x038F` 与 SIG Mesh + HSL 控制、`0xFE95` 未配网设备检测、`256-SEQ` 块预留。
- **仲裁模式（`ble.mode`）**：`auto`（默认，备机态返回 `ERR_READONLY` 防双控冲突）、`central_slave`、`parallel`。
- **Phase-2 Lifeguard 三态健康监测（`src/ble/mesh_health.rs`）**：
  - 严格供电分类（`Mains`、`Battery`、`Sleepy`、`EventOnly`、`Unknown` —— 电池/休眠/事件设备仅被动监听不主动探测）；
  - **`Online` / `Suspect` / `Offline`** 三态机，自适应 EMA/p75 静默超时与 p90 RTT 探测超时；
  - 分离被动广播与可信解密流量，防延迟回包竞态，支持 TX/RX 故障隔离、金丝雀检测、熔断器、已验证探测指令保护及硬接线/灵动开关（Flex Switch）供电绑定。

---

### 6. UniHome Link v1（`:18089`）与 Home Assistant MQTT 自动发现

- **UniHome Link v1（`src/integrations/unihome_link.rs`）**：TCP `:18089` 与 `/tmp/xiaomihub/link.sock` 二进制 uvarint 长连接，支持可选 HMAC-SHA256（`[unihome_link].key`，暴露于局域网建议填写）。`PIID_ACTION (90,10)` 仅实时推送不写入 `props` 防止重连回放历史按键；启动种子保留离线状态并在恢复时补发 `avail`；备机态 Mesh 写入返回 `ERR_READONLY`。
- **HA MQTT 自动发现（`src/integrations/ha_mqtt.rs`）**：MQTT 3.1.1（TCP `1883` / TLS `8883`），对齐 HA `2026.12` Schema 并支持双向 Mesh 控制；可通过 `config.local.toml`、`data/local/ha-bridge.json` 或「本地联动桥接」页配置。

---

### 7. 升级 Native Rust 版本

原生单文件 Rust 版不再使用 `ota_package.tar.xz` 本地容器固件包（`POST /api/offline-ota` 故意返回 HTTP 400）：
- **独立二进制**：从 GitHub Releases 下载新版 `native-v*` 压缩包，校验 `SHA256SUMS.txt` 后替换二进制并重启服务。
- **Docker**：`docker pull ghcr.io/elvin-li/xiaomihub:latest && docker restart xiaomihub`。
- **HAOS**：直接在应用商店点击 **更新**。
