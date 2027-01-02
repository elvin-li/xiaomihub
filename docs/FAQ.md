# XiaomiHub Native Frequently Asked Questions / 常见问题解答

[English](#english) · [简体中文](#简体中文) · [Install Guide](INSTALL.md) · [Tutorials](TUTORIAL.md) · [Back to README](../README.md)

---

## English

### A. Native Rust vs. Container Edition & Architecture

#### 1. Which branch is the primary branch now — `native` or `main`?
**`native` is now the default and canonical branch (`v0.9.32-native`).** It ships a single ~4.6 MB Rust binary (~14 MB RAM) with zero Python, zero `qemu-arm`, and zero proprietary Xiaomi files. Both HAOS App Store packages (`xiaomihub` and `xiaomihub_native`) and `ghcr.io/elvin-li/xiaomihub:latest` now point to Native Rust. The legacy Python container edition (`v0.6.6`) stays archived on `main`.

#### 2. Do I still need `miio_client` or `armv7_image.tar`?
**No.** Native Rust implements Cloud OT (`ots` TLS-PSK / `otu` UDP), `hotDataSync v3.4`, `fileSync`, lazy Primary mTLS Broker, and the 11-node `.jsonz` DAG automation engine completely from scratch in Rust. Zero proprietary binaries are required for Path A or Path B.

#### 3. What is the difference between `xiaomihub` and `xiaomihub_native` in HAOS?
Both run the **identical `0.9.32` Native Rust image** with the exact same 23 options. `xiaomihub` lets legacy container users upgrade in place without losing their App Store slug; `xiaomihub_native` is the dedicated native slug.

#### 4. Why can't I build from source without extra access?
Core wire codecs and cryptography (`mesh-core` and `protocols-core`) live in the private companion repo `elvin-li/smarthome-core`. Public users should install via the prebuilt Release binaries (6 platforms + `SHA256SUMS.txt`), GHCR Docker images, or HAOS App Store.

---

### B. Regions, Language & Web Console

#### 5. Which Xiaomi Cloud regions work with QR key sync & Cloud OT?
QR login delegates to `protocols_core::xiaomi_qr` and Cloud OT resolves hosts by `identity.country` (e.g., `cn`, `de`, `us`, `sg`, `ru`, `in`/`i2`, `tw`). Note that the UI input placeholder shows `cn / de / us / sg`. Ephemeral `ssecurity` / `serviceToken` credentials are never persisted to disk.

#### 6. What language are the HAOS UI, Web Console (`:18088`), and Geek UI (`:18086`) in?
The HAOS App Store configuration pages have native **English** (`en.yaml`) and **Simplified Chinese** (`zh-Hans.yaml`) translations. The `:18088/identity` Web Console and Geek UI currently render in **Simplified Chinese (`zh-CN`)**; browser auto-translate works cleanly, and [docs/TUTORIAL.md](TUTORIAL.md#3-18088identity-console-apis--en-zh-label-cheat-sheet) provides a label-by-label EN ↔ ZH cheat sheet.

#### 7. What is the default admin password and how do I change it?
The default is **`XiaomiHub`** (`identity.admin_password` in `config.local.toml`, or hydrated from `identity/current/luci_password`). Non-loopback saves and `POST /api/features` require it (rate-limited by `LoginThrottle`). Change it immediately on the Identity tab for LAN deployments.

#### 8. Geek UI (`:18086`) asks for a 6-digit passcode or won't open
Ensure `features.geek_ui = true` and `ports.geek_ui` is non-zero. Under `:18088/identity` → `离线模式与密钥`, click **`获取极客版本地连接码`** for 1-click lookup, or enable **`极客版免输 6 位连接码自动登录`**.

---

### C. BLE, Mesh 2.0, Lifeguard & UniHome Link

#### 9. Can a headless NAS or VM without Bluetooth run BLE & Mesh 2.0?
**Yes.** Keep `host_ble = false`, `esphome_proxies = true`, and add up to **16 stock ESPHome `bluetooth_proxy` ESP32 nodes** (`:6053` plaintext or Noise `NNpsk0`).

#### 10. How does the Phase-2 Lifeguard 3-State Health Monitor prevent false offline alerts?
`src/ble/mesh_health.rs` classifies devices by power source (`Mains`, `Battery`, `Sleepy`, `EventOnly`, `Unknown`) — battery/sleepy/event-only nodes stay passive-only. Mains devices transition cleanly across `Online` → `Suspect` → `Offline` using adaptive EMA/p75 silence and p90 RTT probe timeouts, circuit breakers, canary checks, and learned-command verification so unverified commands or proxy blips never falsely offline a healthy device.

#### 11. Why does UniHome Link return `ERR_READONLY` on Mesh devices?
In default `auto` mode while a healthy primary hub is online, XiaomiHub acts as a standby gateway and returns `ERR_READONLY` to avoid dual-controller collisions. Automatic failover promotion or setting `ble.mode = "parallel"` unlocks direct writes immediately.

#### 12. Does UniHome Link replay old button presses when HA/UniHome reconnects?
**No.** Since `native-v0.9.13`, `PIID_ACTION` (`(90, 10)`) is live-only — stateless button/action events are never stored in `props` or included in reconnect snapshots.

---

### D. Networking, Security, CLI & Troubleshooting

#### 13. How do I disable unused modules completely to minimize RAM and open ports?
Set any of the 13 flags under `[features]` in `config.local.toml` to `false` (or call `POST /api/features`). Disabled subsystems spawn **zero Tokio tasks, zero sockets, and zero buffers**.

#### 14. How do I upgrade from the legacy Python container edition?
`NativeConfig::hydrate_from_legacy_dirs()` automatically imports unset fields from `identity/current/{dinfo.json,secrets.json,luci_password}`, `data/local/basegw_state.json`, and `data/local/unihome-link.json`. On HAOS, simply update the `xiaomihub` app in place.

#### 15. Why does `POST /api/offline-ota` return HTTP 400?
Native Rust does not apply container `ota_package.tar.xz` firmware packs. Update directly via GitHub Releases, `docker pull ghcr.io/elvin-li/xiaomihub:latest`, or the HAOS App Store.

#### 16. How do I enable debug logs or force hard offline mode?
Run with `RUST_LOG=xiaomihub=debug ./xiaomihub run --config config.local.toml` for verbose logs (zero-dep filter parser). Set `XH_OFFLINE=1` (or `core.offline_floor = true`) to block all non-loopback cloud egress.

---

## 简体中文

### 一、Native Rust 与旧版容器及架构选型

#### 1. 现在默认主分支是 `native` 还是 `main`？
**`native` 现已成为默认主分支（`v0.9.32-native`）。** 交付约 4.6 MB 单文件 Rust 二进制（常驻约 14 MB 内存），零 Python、零 `qemu-arm`、零小米私有文件。HAOS 商店双入口（`xiaomihub`、`xiaomihub_native`）及 `ghcr.io/elvin-li/xiaomihub:latest` 均已指向 Native Rust。旧版 Python 容器版（`v0.6.6`）归档在 `main` 分支。

#### 2. 还需要自备 `miio_client` 或 `armv7_image.tar` 吗？
**完全不需要。** 原生 Rust 已实现云 OT（`ots`/`otu`）、`hotDataSync v3.4`、`fileSync`、惰性升主 mTLS Broker 与 11 节点 `.jsonz` DAG 自动化引擎，路径 A/B 均无需任何私有二进制。

#### 3. HAOS 应用商店里 `xiaomihub` 和 `xiaomihub_native` 有什么区别？
两者运行**完全相同的 `0.9.32` Native Rust 镜像**且共享全部 23 项配置。`xiaomihub` 用于老用户原地平滑升级；`xiaomihub_native` 为独立原生标识。

#### 4. 为什么普通用户无法直接 `cargo build`？
底层协议编解码与密码学库（`mesh-core`、`protocols-core`）位于私有伴生仓库 `elvin-li/smarthome-core`。公开用户请直接使用 Releases 预编译二进制（6 平台 + `SHA256SUMS.txt`）、GHCR 镜像或 HAOS 应用商店。

---

### 二、区域、语言与管理控制台

#### 5. 扫码提密与云 OT 支持哪些区域？
扫码由 `protocols_core::xiaomi_qr` 处理，云 OT 按 `identity.country` 解析域名（如 `cn`、`de`、`us`、`sg`、`ru`、`in`/`i2`、`tw`）；界面提示文字为 `cn / de / us / sg`。临时 `ssecurity` / `serviceToken` 绝不落盘。

#### 6. 控制台与 HAOS 配置页是什么语言？
HAOS 应用配置页提供原生**简体中文**与**英文**翻译；`:18088/identity` 控制台与极客版（`:18086`）当前为**简体中文（`zh-CN`）**。

#### 7. 管理密码默认值是多少？如何修改？
默认为 **`XiaomiHub`**（`config.local.toml` 中 `identity.admin_password`，或自动继承 `identity/current/luci_password`）。非回环写入与 `POST /api/features` 均需鉴权并受 `LoginThrottle` 保护，局域网部署请立即在「身份与容灾」页修改。

#### 8. 极客版（`:18086`）反复弹窗要 6 位连接码怎么办？
确认 `features.geek_ui = true` 且 `ports.geek_ui` 不为 `0`。前往 `:18088/identity` →「离线模式与密钥」点击 **「获取极客版本地连接码」** 或开启 **「极客版免输 6 位连接码自动登录」**。每个连接码可反复使用；连续输错 5 次会暂时锁定该 IP。云端「恢复与备份」需要小米云，本机版不提供。

---

### 三、蓝牙、Mesh 2.0、Lifeguard 与 UniHome Link

#### 9. 无蓝牙硬件的 NAS 或虚拟机能用吗？
**可以。** 保持 `host_ble = false`、`esphome_proxies = true`，添加最多 **16 台**标准 ESPHome `bluetooth_proxy` ESP32 节点（`:6053` 明文或 Noise `NNpsk0`）。

#### 10. Phase-2 Lifeguard 三态健康监测如何减少误报离线？
`src/ble/mesh_health.rs` 按供电分类（`Mains`、`Battery`、`Sleepy`、`EventOnly`、`Unknown`），电池/休眠/事件类仅被动监听；市电设备通过自适应 EMA/p75 静默超时与 p90 RTT 探测超时在 `Online` / `Suspect` / `Offline` 间平滑流转，配合熔断器、金丝雀检测与探测指令验证避免代理抖动导致误判离线。

#### 11. 为什么主中枢在线时 Mesh 设备返回 `ERR_READONLY`？
默认 `auto` 模式下备机态返回 `ERR_READONLY` 以防双控冲突；主失联升主或将 `ble.mode` 改为 `"parallel"` 后立刻开放直控。

#### 12. UniHome 重连时会不会误触发历史按键事件？
**不会。** 自 `native-v0.9.13` 起，`PIID_ACTION`（`(90, 10)`）为仅实时推送，无状态按键/动作不会写入 `props` 或出现在重连快照中。

---

### 四、网络、安全、CLI 与排障

#### 13. 如何彻底关闭用不到的子系统以节省内存和端口？
在 `config.local.toml` 的 `[features]` 中将对应项设为 `false`（或调用 `POST /api/features` 热切换）。关闭的子系统占 **0 Tokio 任务、0 Socket、0 缓冲**。

#### 14. 如何从旧版 Python 容器版迁移？
启动时 `NativeConfig::hydrate_from_legacy_dirs()` 自动从 `identity/current/{dinfo.json,secrets.json,luci_password}`、`data/local/basegw_state.json`、`data/local/unihome-link.json` 回填未设字段。HAOS 直接原地更新即可。

#### 15. 为什么 `POST /api/offline-ota` 返回 HTTP 400？
原生 Rust 版不再使用 `ota_package.tar.xz` 本地容器固件包，请直接通过 GitHub Releases、`docker pull ghcr.io/elvin-li/xiaomihub:latest` 或 HAOS 应用商店更新。

#### 16. 如何开启调试日志或硬离线屏障？
设置 `RUST_LOG=xiaomihub=debug` 可输出详细调试日志；设置 `XH_OFFLINE=1`（或 `core.offline_floor = true`）可硬性阻止一切非回环云端外连。
