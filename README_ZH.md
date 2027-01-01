<div align="center">

<img src="xiaomihub/icon.png" alt="XiaomiHub Native" width="88" />

# XiaomiHub

**小米中枢备网关 · 原生单文件 Rust 版（默认主分支）· 自动容灾接管 · 纯本地蓝牙 / BLE Mesh 2.0 网关**

*Single-Binary Rust Xiaomi Central Hub Standby · Automatic Failover · Local-First BLE / Mesh 2.0 Gateway*

[![Release](https://img.shields.io/github/v/release/elvin-li/xiaomihub?style=flat-square&color=1d70b8)](https://github.com/elvin-li/xiaomihub/releases/latest)
[![Native CI](https://img.shields.io/github/actions/workflow/status/elvin-li/xiaomihub/native-release.yml?branch=native&style=flat-square&label=native%20CI)](https://github.com/elvin-li/xiaomihub/actions/workflows/native-release.yml)
![Arch](https://img.shields.io/badge/arch-arm64%20%7C%20armv7%20%7C%20amd64-4c8bf5?style=flat-square)
![Platform](https://img.shields.io/badge/platform-macOS%20%7C%20Linux%20%7C%20Docker%20%7C%20HAOS-2ea44f?style=flat-square)
![Footprint](https://img.shields.io/badge/footprint-~14%20MB%20RAM%20%7C%20~4.6%20MB%20binary-059669?style=flat-square)
![Home Assistant](https://img.shields.io/badge/Home%20Assistant-2026.9%2B-41bdf5?style=flat-square)
[![License](https://img.shields.io/badge/license-Source--Available%20(Non--Commercial%20%C2%B7%20No--Modification)-d97706?style=flat-square)](LICENSE)

[English](README.md) · **简体中文** · [安装手册](docs/INSTALL.md#简体中文) · [实战教程](docs/TUTORIAL.md#简体中文) · [常见问题 FAQ](docs/FAQ.md#简体中文) · [更新日志](xiaomihub-native/CHANGELOG.md) · [旧版容器分支](https://github.com/elvin-li/xiaomihub/tree/main)

</div>

> [!IMPORTANT]
> **许可声明 / License**：本项目为 **源码公开・仅限个人非商用原样自用（严禁商用、严禁修改）**（Source-Available, Personal Non-Commercial, No-Modification），**并非开源软件**。未经 `elvin-li` 书面许可，禁止任何商业用途、禁止任何形式的代码修改或制作/运行修改版、禁止复制移植、禁止再分发或发布第三方镜像。详见 [LICENSE](LICENSE)。

**XiaomiHub Native（`v0.9.31-native`）现已成为本仓库默认主分支。** HAOS 应用商店双入口（`xiaomihub` 与 `xiaomihub_native`）以及多架构 Docker 镜像（`ghcr.io/elvin-li/xiaomihub:latest` 与 `xiaomihub-native:latest`）均已统一切换为**单文件编译型 Rust 原生运行时**（常驻仅约 **14 MB 内存**、发布二进制约 **4.6 MB**）：**无需 Python、无需 Docker/容器、无需 `qemu-arm` / `mosquitto` / `stunnel` / `nginx`，且无需任何自备小米私有二进制文件。**

> **停更说明**：旧版 Python 容器分支（[`main`](https://github.com/elvin-li/xiaomihub/tree/main)，止步于 `v0.6.7`）**已停更**，不再接收新功能、修复或新版本发布；未来仅用于跟踪获取小米官方中枢更新库，辅助 Rust 原生版（`native`）持续更新。

### 为什么选择 XiaomiHub Native？

- **完全无需自备小米私有文件（包括云端 OT 与容灾升主）**：纯 Rust 从零原生实现小米云 OT（`ots` TLS-PSK + `otu` UDP）、备中枢 `hotDataSync v3.4` / `fileSync`、惰性升主接管与 **11 节点 `.jsonz` 本地自动化 DAG 引擎**，不再需要从路由器提取 `miio_client` 或 `armv7_image.tar`。
- **极致轻量单文件（约 14 MB 内存）**：启用 `LTO fat`、`opt-level = "z"`、ARMv8 硬件 AES 加速（`aes_armv8` / `polyval_armv8`，ARM64 提速约 10 倍）、内嵌 SQLite WAL 与纯 Rust `rustls` mTLS / TLS 1.2 PSK，可直接作为 macOS / Linux 原生守护运行，也可通过 Docker / HAOS 部署。
- **宿主机无蓝牙也能全屋覆盖**：支持接入最多 **16 台标准 ESPHome `bluetooth_proxy` ESP32 节点**（`:6053` 明文或 Noise `NNpsk0`），无 USB 蓝牙的 NAS、虚拟机或软路由同样可用。

---

## 目录

- [Native Rust 主分支 vs 旧版 Python 容器分支](#native-rust-主分支-vs-旧版-python-容器分支)
- [双路线部署对比一览](#双路线部署对比一览)
- [关联项目与生态选型](#关联项目与生态选型)
- [核心特性](#核心特性)
- [架构概览](#架构概览)
- [快速部署](#快速部署)
- [CLI 命令、零开销 `[features]` 开关与环境变量](#cli-命令零开销-features-开关与环境变量)
- [端口与通信通道一览](#端口与通信通道一览)
- [`:18088/identity` 管理台与 JSON 接口](#18088identity-管理台与-json-接口)
- [高频问答精选（FAQ）](#高频问答精选faq)
- [安全模型与防冲突护栏](#安全模型与防冲突护栏)
- [文档导航与仓库目录](#文档导航与仓库目录)
- [反馈、声明与许可协议](#反馈声明与许可协议)

---

## Native Rust 主分支 vs 旧版 Python 容器分支

| 对比维度 | Native Rust（`native` · **当前默认主分支**） | 旧版 Python 容器（`main` · `v0.6.6`） |
| --- | --- | --- |
| **运行时与打包** | 单文件静态编译 Rust 二进制（约 **4.6 MB**） | Python 3 + Alpine 容器 + `stunnel` / `rsync` / `qemu-arm` |
| **典型内存占用** | **约 14 MB 内存** | ~27 MB（侧车）/ `40.59 MiB PSS`（备中枢包） |
| **自备小米私有文件** | **完全不需要**（含云 OT 与容灾接管） | 路径 B 需自备 `armv7_image.tar` / `miio_client` |
| **本地自动化引擎** | 内置纯 Rust **11 节点 `.jsonz` DAG** 引擎 | 依赖自备官方 `central_software_pack` |
| **Mesh 健康监测** | **Phase-2 Lifeguard 三态健康监测**（`Online`/`Suspect`/`Offline`） | 基础超时与重连 |
| **子系统按需开关** | **13 项零开销 `[features]`** 热开关（关闭即 0 任务/0 句柄） | 多服务容器配置 |
| **配置文件与 CLI** | `config.local.toml`（`xiaomihub run` / `check` / `service-unit`） | `hub.yaml` / `docker-compose.linux.yml` / `apple-up.sh` |
| **HAOS 与 GHCR** | 主线 `xiaomihub` 与 `xiaomihub_native`（`0.9.31`）及 `:latest` | 归档于 `main` 分支（`v0.6.6`） |
| **升级方式** | GitHub Release 二进制 / Docker Pull / HAOS 更新 | 容器镜像 / `ota_package.tar.xz` |

---

## 双路线部署对比一览

| 对比维度 | 路径 A · 纯本地蓝牙 / Mesh 2.0 网关 | 路径 B · 主备容灾与本地 DAG 自动化中枢 |
| --- | --- | --- |
| **硬件需求** | HAOS、Linux 盒子/服务器、VM 或 Mac（本机蓝牙或 ESP32 二选一） | 同上 + **现网主中枢** + 一台**闲置备用**小米路由身份 |
| **自备私有文件** | **完全不需要** | **完全不需要** |
| **内存占用** | **约 14 MB**（关闭闲置开关更低） | **约 14 MB**（升主栈在备机态保持零任务惰性待命） |
| **云端依赖** | 扫码提密或导入 JSON/YAML 后**零云端依赖** | 可选原生云 OT（`ots :443` / `otu :8053`）；极客版资产本地缓存 |
| **容灾与自动化** | 离线独立升主 + 本地 DAG 规则 | `hotDataSync v3.4` + `fileSync :18873` 实时同步，失联升主、回归让权 |
| **HA 接入方式** | HA MQTT 自动发现（`2026.12`）& UniHome Link v1 `:18089` | 同上 + 备机态 `ERR_READONLY` 防双控冲突 |
| **适用人群** | 仅需本地掌控小米 BLE / Mesh 2.0 设备的用户 | 已有小米主中枢、需要超轻量异机容灾热备的用户 |

---

## 关联项目与生态选型

| 项目 | 定位与职责 | 与 XiaomiHub 的协同关系 |
| --- | --- | --- |
| **[UniHome](https://github.com/elvin-li/unihome)** | 全屋多生态本地统一 HA 集成（15+ 品牌直连 / WebRTC / BLE Mesh / 能源 / AI） | 通过 Link-TCP `:18089` / `link.sock` 直连，亚毫秒推送与自动容灾路由 |
| **[XiaomiHub](https://github.com/elvin-li/xiaomihub)**（当前项目） | 单文件 Rust 小米中枢备网关、容灾接管与纯本地 BLE / Mesh 2.0 网关 | 静默同步、失联升主、DAG 本地自动化与纯本地蓝牙/Mesh 网关 |
| **[ESPHome Xiaomi Mesh](https://github.com/elvin-li/esphome-xiaomi-mesh)** | 轻量 ESP32 / 本机 BLE Mesh 1.0/2.0 与被动蓝牙 HA 集成 | 若不需要中枢容灾与极客版，只想轻量接入蓝牙/Mesh 可选它 |
| **[ESPHome Daikin BRY88AB151K](https://github.com/elvin-li/esphome-daikin-bry88ab151k)** | 大金空气质量检测仪免拆机无线直刷 ESPHome 预编译固件 | 可作为 XiaomiHub 的 ESP32 蓝牙代理节点（`:6053` + `0x2A` TX） |
| **[ZhongHong Local VRF](https://github.com/elvin-li/zhonghong-local)** | 中弘中央空调 VRF `<1 ms` 零依赖 HA 集成（`UDP 43708` / `TCP 9999`） | 专项对接中弘网关本地协议的轻量集成 |
| **[BE6500 Panel](https://github.com/elvin-li/be6500-panel)** | 小米 BE6500 / BE6500Pro OpenWrt `:7777` 管理面板（`ShellCrash` + `runc` 拆包） | 优化路由器端主中枢，XiaomiHub 为其提供异机热备 |

---

## 核心特性

- **单文件纯 Rust 零运行时可执行程序（约 14 MB 内存 / 约 4.6 MB 二进制）**：静态内嵌 SQLite WAL、纯 Rust `rustls` mTLS、TLS 1.2 PSK / ECDHE-PSK、AES-128-CCM / CMAC / RC4 / HKDF、Noise `NNpsk0`、`zlib-rs` 与 ARMv8 硬件 AES 加速（`aes_armv8` / `polyval_armv8`）。无需 Python、Docker、`qemu-arm`、`mosquitto`、`stunnel`、`nginx` 或任何私有二进制。
- **13 项零开销 `[features]` 热开关**：关闭任一子系统即 **0 Tokio 任务、0 Socket、0 内存缓冲**，并支持通过 `POST /api/features` 运行期热切换。
- **原生小米云 OT 与硬离线屏障**：原生 `ots` TLS-PSK（`:443`）+ `otu` UDP（`:8053`）回退 + 本地 miIO UDP（`:54321`），支持 `core.offline_floor` 与 `XH_OFFLINE=1` 全局硬离线外连阻断。
- **备中枢实时同步、惰性升主与 11 节点 `.jsonz` DAG 引擎**：macOS Bonjour / Linux 原生 UDP mDNS 监听 `_miot-central._tcp.local.`；常态下同步 `hotDataSync v3.4`（mTLS `:18883`）与 `fileSync`（TLS-PSK `:18873`），升主栈保持零任务待命；主中枢失联自动升主接管 mTLS Broker（最多 64 客户端）、`devInfo`、`appMsg`、`lightGroup` 与 **11 节点 `.jsonz` 本地自动化 DAG 引擎**，主恢复后平滑让权。
- **MiBeacon v2–v5、BLE Mesh 1.0/2.0、16 台 ESP32 代理与 Lifeguard 三态健康监测**：支持 macOS CoreBluetooth / Linux 原生 BlueZ HCI 及最多 **16 台 ESPHome `:6053` 节点**（明文与 Noise `NNpsk0`），内置 2048 槽预解密去重、Xiaomi `0x038F` 与 SIG Mesh + HSL、`0xFE95` 未配网设备检测、`256-SEQ` 块预留、备机 `ERR_READONLY` 防冲突保护以及 **Phase-2 Lifeguard 三态健康监测**（`src/ble/mesh_health.rs`：供电分类 `Mains`/`Battery`/`Sleepy`/`EventOnly`、`Online`/`Suspect`/`Offline` 状态机、EMA/p75 静默超时与 p90 RTT 探测超时、熔断隔离、金丝雀检测及硬接线/灵动开关供电绑定）。
- **HA 联动与本地管理控制台**：内置 **UniHome Link v1**（`:18089` / `link.sock`，`PIID_ACTION (90,10)` 仅实时推送不回放、离线启动状态保真与恢复补发 `avail`、可选 HMAC-SHA256）、**HA MQTT 自动发现**（`2026.12` Schema、TCP/TLS 双向控制）、**极客版**（`:18086` `/centrallinkws/` 官方 EC-JPAKE 登录码会话、规则与变量存本地 `autoLocal/`、资产离线缓存、取码与自动登录）及预压缩 **Web 管理台**（`:18088/identity`，一键扫码取密与 JSON/YAML 导入）。
- **Tokio 结构化监督与服务生成**：每任务独立 panic 隔离、抖动指数退避重启、全局有界队列、`SIGTERM`/`SIGINT` 优雅退出、自动迁移旧容器版 `identity/` 与 `data/` 目录（`hydrate_from_legacy_dirs`），以及一键输出 `launchd` / `systemd` 服务文件。

---

## 架构概览

![XiaomiHub Native 单文件原生 Rust 架构](docs/architecture_zh.svg)

---

## 快速部署

> 完整 23 项 HAOS 配置、`config.local.toml` 全字段与旧版迁移步骤见 **[安装手册 docs/INSTALL.md](docs/INSTALL.md#简体中文)** · 实操教程见 **[实战教程 docs/TUTORIAL.md](docs/TUTORIAL.md#简体中文)**

### 1. Home Assistant OS（HAOS `2026.9+`）应用商店（推荐）

两个商店入口现已统一运行**相同的 Native Rust `0.9.31` 镜像**（`aarch64`、`amd64`、`armv7`）：
- **XiaomiHub（`xiaomihub`）**：主入口（`ghcr.io/elvin-li/xiaomihub-addon-{arch}:0.9.31`）
- **XiaomiHub Native（`xiaomihub_native`）**：原生独立标识（`ghcr.io/elvin-li/xiaomihub-native-addon-{arch}:0.9.31`）

1. 点击下方按钮一键添加仓库（或前往 **设置 → 应用 → 应用商店 → `⋮` → 仓库** 添加 `https://github.com/elvin-li/xiaomihub`）：

   [![Open your Home Assistant instance and show the add add-on repository dialog with a specific repository URL pre-filled.](https://my.home-assistant.io/badges/supervisor_add_addon_repository.svg)](https://my.home-assistant.io/redirect/supervisor_add_addon_repository/?repository_url=https%3A%2F%2Fgithub.com%2Felvin-li%2Fxiaomihub)
2. 安装并启动，点击 **打开 Web UI**（`http://<HAOS-IP>:18088/identity`），选择路径 A 或路径 B 完成配置。

完整说明见 [xiaomihub/DOCS.md](xiaomihub/DOCS.md#简体中文) 与 [xiaomihub-native/DOCS.md](xiaomihub-native/DOCS.md#简体中文)。

### 2. 直接下载预编译二进制（macOS / Linux，零 Docker / 零 Rust 环境）

前往 [Releases (`native-v0.9.31` / latest)](https://github.com/elvin-li/xiaomihub/releases/latest) 下载并校验 `SHA256SUMS.txt`：

| 平台架构 | 压缩包文件名 | 说明 |
| --- | --- | --- |
| macOS Apple Silicon (`arm64`) | `xiaomihub-darwin-arm64.tar.gz` | 含原生 CoreBluetooth + Bonjour |
| macOS Intel (`x86_64`) | `xiaomihub-darwin-amd64.tar.gz` | 含原生 CoreBluetooth + Bonjour |
| Linux `x86_64` (glibc) | `xiaomihub-linux-amd64.tar.gz` | Ubuntu / Debian / 通用 x86_64 |
| Linux `x86_64` (静态 musl) | `xiaomihub-linux-amd64-musl.tar.gz` | Alpine / 零动态库静态二进制 |
| Linux `ARM64` (`aarch64`) | `xiaomihub-linux-arm64.tar.gz` | 树莓派 / ARM 软路由 / NAS |
| Linux `ARMv7` (`armv7hf`) | `xiaomihub-linux-armv7.tar.gz` | 32 位 ARM 路由器 / 盒子 |

```sh
# 1. 下载解压（以 Linux arm64 为例）
curl -fLO https://github.com/elvin-li/xiaomihub/releases/download/native-v0.9.31/xiaomihub-linux-arm64.tar.gz
tar -xzf xiaomihub-linux-arm64.tar.gz

# 2. 复制配置、校验并运行
cp config.example.toml config.local.toml
./xiaomihub check --config config.local.toml
./xiaomihub run --config config.local.toml

# 3. 可选：生成后台托管服务文件（Linux systemd / macOS launchd）
./xiaomihub service-unit --platform linux --config ./config.local.toml > xiaomihub.service
./xiaomihub service-unit --platform macos --config ./config.local.toml > io.xiaomihub.native.plist
```

### 3. 多架构 Docker（`amd64` / `arm64` / `armv7`）

`ghcr.io/elvin-li/xiaomihub:latest` 与 `ghcr.io/elvin-li/xiaomihub-native:latest` 均已指向 Native Rust 镜像：

```sh
docker run -d \
  --name xiaomihub \
  --restart unless-stopped \
  --network host \
  --memory 128m \
  -v ./data:/data \
  ghcr.io/elvin-li/xiaomihub:latest
```

### 4. 源码编译

> 底层协议编解码与密码学组件（`mesh-core`、`protocols-core`）位于私有伴生仓库 `elvin-li/smarthome-core`。公开用户请直接使用上方预编译 Release 二进制、GHCR Docker 镜像或 HAOS 应用商店；拥有仓库权限的开发者可执行 `cargo build --release --locked` 编译。

---

## CLI 命令、零开销 `[features]` 开关与环境变量

### CLI 子命令

| 命令 | 说明 |
| --- | --- |
| `xiaomihub run --config <path> [--haos-options <options.json>]` | 启动受监督的 XiaomiHub 原生守护进程 |
| `xiaomihub check --config <path> [--haos-options <options.json>]` | 校验 TOML 配置、防冲突护栏并打印启用特性 |
| `xiaomihub service-unit --platform <macos\|linux> --config <path>` | 输出 macOS `launchd` plist 或 Linux `systemd` 单元文件 |
| `xiaomihub -h \| --help` · `xiaomihub -V \| --version` | 输出帮助或版本号（`0.9.31-native`） |

### `[features]` 零开销开关

| 开关名 | 默认值 | 对应子系统 |
| --- | --- | --- |
| `cloud_ot` | `true` | 原生 `ots` TLS-PSK（`:443`）、`otu` UDP（`:8053`）、本地 miIO（`:54321`） |
| `secondary` | `true` | 备中枢 mTLS（`:18883`）、`hotDataSync v3.4`、`fileSync`（`:18873`）接收 |
| `primary_failover` | `true` | 惰性升主中枢（备机态零任务，升主或离线独立模式时拉起） |
| `primary_automation` | `true` | 原生 11 节点 `.jsonz` DAG 自动化引擎 |
| `geek_engine` | `true` | 原生极客版图引擎（26 种节点，官方 `autoLocal` API）。接管 `autoLocal/graphs`；开启时上面的 DAG 引擎只加载 `cloudGraphs` |
| `ble_gateway` | `true` | MiBeacon `0xFE95` v2–v5 AES-128-CCM 被动解密网关 |
| `ble_mesh` | `false` | BLE Mesh 1.0/2.0 GATT Proxy（`0x1828`）、`0x038F` 与 SIG HSL、未配网设备检测 |
| `esphome_proxies` | `true` | 最多 16 台 ESPHome Bluetooth Proxy（`:6053`）节点池 |
| `host_ble` | `false` | 宿主机蓝牙适配器（macOS CoreBluetooth / Linux BlueZ HCI） |
| `unihome_link` | `true` | UniHome Link v1 二进制通道（`:18089` / `link.sock`） |
| `ha_mqtt` | `false` | Home Assistant `2026.12` MQTT 自动发现与双向控制 |
| `geek_ui` | `true` | 原生极客版（`:18086` `/centrallinkws/`）+ 离线资产缓存 |
| `web_console` | `true` | Web 管理台（`:18088/identity`）+ 运行期 JSON 接口 |

### 环境变量

| 变量 | 默认值 | 说明 |
| --- | --- | --- |
| `RUST_LOG` | `info` | 零依赖日志过滤器（如 `warn`、`xiaomihub=debug`） |
| `XH_OFFLINE` | 未设置 | `1`/`true`/`TRUE`/`yes` 强制开启进程级硬离线外连屏障 |
| `XH_HAOS_OPTIONS` | 未设置 | `--haos-options` 的环境变量回退路径 |
| `XH_WORKER_THREADS` | `2` | Tokio 多线程工作线程数（每线程 512 KiB 栈，最多 8 个阻塞线程） |
| `XH_LAN_POLL_SECS` | `2` | Wi-Fi 兜底轮询间隔秒数（`2..=3600`；`0` 关闭轮询） |
| `XH_LAN_POLL_MAX_DEVICES` | `16` | 极客规则最多轮询的 Wi-Fi 设备数（`1..=256`） |
| `XH_LAN_SUB_HOLD_SECS` | `90` | 升主后安全订阅 Wi-Fi 推送的等待秒数（`30..=3600`；`0` 关闭订阅） |

### 极客规则引擎的已知限制

- 升主后的前 90 秒，Wi-Fi 规则输入每 2 秒轮询一次；默认最多跟踪 16 台 Wi-Fi 设备。
- 缺少 `operationMethod` 的门锁事件会被忽略。
- 节假日表刷新需要有效的小米云连接。
- 蓝牙规格对照表只在程序启动时加载；替换后需要重启。

---

## 端口与通信通道一览

| 端口 / 路径 | 协议 | 用途 |
| --- | --- | --- |
| `18088/tcp` | HTTP | 门户 `/`、控制台 `/identity`、LuCI 兼容接口与 JSON API（`/api/status`、`/api/devices`、`/api/features`） |
| `18089/tcp` & `/tmp/xiaomihub/link.sock` | 二进制长连接 | **UniHome Link v1** uvarint 通道（可选 HMAC-SHA256，局域网暴露建议配置密钥） |
| `18086/tcp` | HTTP / WS | 原生极客版与 `/centrallinkws/` 代理（含离线缓存） |
| `18883/tcp` | mTLS | 备中枢同步链路；升主接管时作本地中枢 MQTT Broker |
| `18873/tcp` | TLS-PSK | `fileSync` 同步接收端（备）/ 服务端（主） |
| `54321/udp` | UDP | 本地 miIO 局域网发现响应 |
| `5353/udp` | mDNS | `_miot-central._tcp.local.` 主备选举（macOS Bonjour / Linux 原生 UDP） |

---

## `:18088/identity` 管理台与 JSON 接口

- **界面语言**：HAOS 应用商店配置页已提供原生**简体中文**与**英文**翻译；`:18088/identity` 控制台与极客版（`:18086`）当前为**简体中文（`zh-CN`）**。
- **管理密码**：非回环保存修改与 `POST /api/features` 需使用管理密码（默认 **`XiaomiHub`**，位于 `identity.admin_password`，**局域网使用请立即修改**）。
- **常用 JSON 接口**：`GET /api/status`（实时统计、角色与开关状态）、`GET /api/devices`（设备快照）、`POST /api/features`（携带 `x-xiaomihub-pass` 请求头热切换 13 项开关）。
- **5 大侧栏视图**：`总览与向导`、`身份与容灾`、`蓝牙与 Mesh 网关`、`本地联动桥接`、`离线模式与密钥`。

---

## 高频问答精选（FAQ）

> 完整 16 问排错指引见 **[常见问题解答 docs/FAQ.md](docs/FAQ.md#简体中文)**

<details>
<summary><strong>1. 新用户应该用 <code>native</code> 分支还是 <code>main</code> 分支？</strong></summary>

**直接用默认的 <code>native</code> 分支。** 常驻仅约 14 MB 内存，单文件零依赖、零 `qemu-arm`、零私有二进制需求，并内置 11 节点 `.jsonz` DAG 引擎与 Phase-2 Lifeguard 三态健康监测。HAOS 应用商店与 `ghcr.io/elvin-li/xiaomihub:latest` 均已指向 Native Rust `0.9.31`。`main` 分支保留旧版 Python 容器版（`v0.6.6`）。
</details>

<details>
<summary><strong>2. 还需要自己准备 <code>miio_client</code> 或 <code>armv7_image.tar</code> 吗？</strong></summary>

**完全不需要。** Native Rust 已用纯 Rust 从零实现云端 OT、`hotDataSync v3.4`、`fileSync`、mTLS 升主与 `.jsonz` DAG 引擎，无论路径 A 还是路径 B 都不再依赖任何小米私有二进制文件。
</details>

<details>
<summary><strong>3. HAOS 商店里的 <code>xiaomihub</code> 和 <code>xiaomihub_native</code> 有什么区别？</strong></summary>

两者运行**完全相同的 Native Rust `0.9.31` 镜像**且共享全部 23 项配置选项。`xiaomihub` 便于旧版容器用户无痛原地升级；`xiaomihub_native` 为独立原生标识。
</details>

<details>
<summary><strong>4. 能从旧版 Python 容器版无缝迁移身份配置吗？</strong></summary>

**可以。** 启动时 `NativeConfig::hydrate_from_legacy_dirs()` 会自动从 `identity/current/{dinfo.json,secrets.json,luci_password}`、`data/local/basegw_state.json` 和 `data/local/unihome-link.json` 回填未设置的字段。
</details>

<details>
<summary><strong>5. 没有宿主机蓝牙硬件也能用蓝牙和 Mesh 2.0 吗？</strong></summary>

**可以。** 保持 `host_ble = false`、`esphome_proxies = true`，填入最多 **16 台**标准 ESPHome `bluetooth_proxy` ESP32 节点（`:6053` 明文或 Noise `NNpsk0`）即可。
</details>

<details>
<summary><strong>6. 为什么 <code>POST /api/offline-ota</code> 返回 400？</strong></summary>

原生单文件 Rust 版无需 `ota_package.tar.xz` 容器固件包，请直接通过 GitHub Release 二进制、`docker pull ghcr.io/elvin-li/xiaomihub:latest` 或 HAOS 应用商店更新。
</details>

---

## 安全模型与防冲突护栏

- **生产路由硬拦截（`src/config.rs`）**：`validate()` 拒绝测试 DID `100000001`，禁止 `identity.did == core.production_did`，禁止 `miwifi_hostname` 以 `XiaoQiang` 开头。
- **硬离线外连屏障**：`core.offline_floor = true` 或 `XH_OFFLINE=1` 阻止一切非回环云端外连。
- **凭据安全**：`config.local.toml` 与密钥文件以 `0600` 原子写入。米家扫码登录仅允许访问小米官方 HTTPS `:443` 域名，且**绝不**将 `ssecurity`、`serviceToken` 或账号凭据落盘。
- **限速鉴权与最小暴露面**：非回环控制台写入及 `POST /api/features` 均受 `LoginThrottle` 保护；关闭未用的 `[features]` 即彻底关闭对应监听端口。
- **不要把极客版转成回环代理**：不要用同机反向代理、SSH 隧道或端口转发对外暴露 `:18086`。回环地址受本机自动登录信任；请直连局域网端口，并使用管理台生成的登录链接。

---

## 文档导航与仓库目录

| 路径 | 说明 |
| --- | --- |
| **[docs/INSTALL.md](docs/INSTALL.md#简体中文)** | HAOS 23 项配置、独立二进制与 `launchd`/`systemd`、Docker、旧版迁移与完整 TOML 字段参考 |
| **[docs/TUTORIAL.md](docs/TUTORIAL.md#简体中文)** | 路径 A/B 上手、控制台英中对照、JSON API、Lifeguard 三态监测、UniHome Link 与 HA MQTT |
| **[docs/FAQ.md](docs/FAQ.md#简体中文)** | 16 项高频问答（Native vs 容器、安全、ESP32 代理、Lifeguard 与排障） |
| **[xiaomihub/DOCS.md](xiaomihub/DOCS.md#简体中文)** · **[xiaomihub-native/DOCS.md](xiaomihub-native/DOCS.md#简体中文)** | HAOS 应用商店说明页（均为 `0.9.31` 原生 Rust） |
| **[xiaomihub-native/CHANGELOG.md](xiaomihub-native/CHANGELOG.md)** · **[xiaomihub/CHANGELOG.md](xiaomihub/CHANGELOG.md)** | 原生 Rust 版本迭代与历史容器版更新记录 |
| `src/main.rs` · `src/supervisor.rs` · `src/config.rs` · `src/bus.rs` · `src/store.rs` | CLI 入口、Tokio 监督器、TOML/HAOS 配置、有界总线与 SQLite WAL 存储 |
| `src/cloud_ot/` · `src/mdns.rs` · `src/secondary/` · `src/primary/` | 云 OT（`ots`/`otu`）、mDNS 选举、备机同步、惰性升主与 11 节点 `.jsonz` DAG 引擎 |
| `src/ble/`（`macos_cb`、`linux_hci`、`mibeacon`、`mesh_proxy`、`mesh_health`） | 宿主机蓝牙扫描、ESPHome 代理池、MiBeacon、Mesh 2.0 与 Phase-2 Lifeguard 监测 |
| `src/integrations/`（`unihome_link`、`ha_mqtt`、`geek_ui`、`luci_api`、`offline_qr`） | UniHome Link v1、HA MQTT、极客版、Web 控制台与一次性扫码同步 |

---

## 反馈、声明与许可协议

- **问题反馈**：欢迎通过 [GitHub Issues](https://github.com/elvin-li/xiaomihub/issues) 提交 Bug 报告、设备兼容性反馈与安全漏洞披露。
- **商标声明**："Xiaomi"、"Mijia"、"MiWiFi" 及相关名称归各自权利人所有。本项目为独立第三方工具。
- **许可协议 / License**：Copyright (c) 2026 elvin-li. All rights reserved.

  本项目为 **源码公开・仅限个人非商用原样自用（严禁商用、严禁修改）**（Source-Available, Personal Non-Commercial, No-Modification），**并非开源软件**。未经著作权人书面许可，**严禁任何商业用途**、**严禁修改或改编代码及运行修改版本**，亦禁止复制移植、再分发或发布第三方镜像与加载项仓库。完整条款见 [LICENSE](LICENSE)。

[English Documentation → README.md](README.md)
