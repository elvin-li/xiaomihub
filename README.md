# XiaomiHub Native (`native` 分支 · 单文件原生二进制)

> **[English](README_EN.md)** · **[`main` 分支](https://github.com/elvin-li/xiaomihub/tree/main)** 提供面向 HAOS / Docker / Apple `container` 的部署版本；**本分支（`native`）** 是彻底去除容器与运行时包袱的**单文件编译型 Rust 原生二进制**版本，全部更新直接通过 GitHub 推送与 Release 二进制完成。

![XiaomiHub Native 单文件原生架构](docs/architecture.svg)

## 核心特征

- **单文件零依赖可执行程序**：纯 Rust 编写（静态内嵌 SQLite WAL + 纯 Rust mTLS + 纯 Rust TLS 1.2 PSK + 纯 Rust AES-128-CCM / CMAC / RC4 / HKDF / Noise `NNpsk0`），无需 Python、无需 Docker/容器，无需独立 `mosquitto` / `stunnel` / `nginx`。
- **全功能支持 + 按需零开销开关**：
  - **小米云端 OT 客户端**：原生 `ots` TLS-PSK (`:443`) + `otu` UDP (`:8053`) 自动回退 + 本地 miIO UDP (`:54321`)，支持硬离线屏障模式。
  - **备中枢 mTLS 实时同步与故障升主**：mTLS (`:18883`) `hotDataSync v3.4` + TLS-PSK (`:18873`) `fileSync` 实时同步；主节点失联时按 mDNS 优先级自动升主并接管 mTLS Broker、`devInfo`、`appMsg`、`lightGroup` 与 11 节点 `.jsonz` 本地自动化 DAG 引擎，恢复后平滑回退。
  - **MiBeacon + BLE Mesh 1.0/2.0 网关 & ESPHome 代理池**：支持 macOS 原生 CoreBluetooth / Linux BlueZ HCI 扫描以及最多 16 个 ESPHome `:6053` 蓝牙代理节点（明文与 Noise `NNpsk0`），实现 MiBeacon v2–v5 解密、Xiaomi `0x038F` 与 SIG Mesh 主动控制、`0xFE95` RDT 配网、`256-SEQ` 分段保留与 `ERR_READONLY` 防冲突保护。
  - **本地联动与管理界面**：内置 **UniHome Link v1**（TCP `:18089` / `link.sock`）、**HA MQTT 自动发现与双向控制**、**极客版**（`:18086` 资产缓存/免码/WS 代理）以及 **Web 管理台**（`:18088/identity` + 米家一键扫码拉取离线密钥与模块热开关）。
  - 所有子系统均配有 `[features]` 热开关：**关闭即 0 线程、0 Socket、0 内存句柄**。
- **极致稳定性**：基于 Tokio 结构化监督器（`src/supervisor.rs`），每个子系统独立 panic 隔离、指数退避重启（含随机抖动）、全部读/写通道有界（bounded queue）以及 `SIGTERM`/`SIGINT` 优雅排空退出，并提供 `launchd` / `systemd` 服务一键生成。

## Home Assistant OS (HAOS) App Store 安装

本仓库同时为 Home Assistant OS 提供两个官方规范 App（均兼容 HA 2026+）：

1. **XiaomiHub Native (`xiaomihub_native`)** *(推荐)*：单文件原生 Rust 镜像（`ghcr.io/elvin-li/xiaomihub-native-addon-{arch}`），内置 `/data/options.json` 自动对接，零 Python / 容器内嵌包袱。
2. **XiaomiHub 容器兼容版 (`xiaomihub`)**：完整保留基于 [`main` 分支](https://github.com/elvin-li/xiaomihub/tree/main)（`0.6.4`）的容器版图像与自备官方软件包挂载能力。

在 Home Assistant → **设置 → 应用 → 应用商店 → ⋮ → 仓库** 添加 `https://github.com/elvin-li/xiaomihub`，或点击下方按钮一键添加：

[![Open your Home Assistant instance and show the add add-on repository dialog with a specific repository URL pre-filled.](https://my.home-assistant.io/badges/supervisor_add_addon_repository.svg)](https://my.home-assistant.io/redirect/supervisor_add_addon_repository/?repository_url=https%3A%2F%2Fgithub.com%2Felvin-li%2Fxiaomihub)

## 直接下载预编译二进制 (无需安装 Rust / 容器)

前往 [Releases (`native-v*`)](https://github.com/elvin-li/xiaomihub/releases/tag/native-v0.9.7) 下载对应平台压缩包并校验 `SHA256SUMS.txt`：

| 平台架构 | 压缩包文件名 | 说明 |
| --- | --- | --- |
| macOS Apple Silicon (`arm64`) | `xiaomihub-darwin-arm64.tar.gz` | 含原生 CoreBluetooth + Bonjour |
| macOS Intel (`x86_64`) | `xiaomihub-darwin-amd64.tar.gz` | 含原生 CoreBluetooth + Bonjour |
| Linux `x86_64` (glibc) | `xiaomihub-linux-amd64.tar.gz` | Ubuntu / Debian / 通用 x86_64 |
| Linux `x86_64` (静态 musl) | `xiaomihub-linux-amd64-musl.tar.gz` | Alpine / 零动态库静态二进制 |
| Linux `ARM64` (`aarch64`) | `xiaomihub-linux-arm64.tar.gz` | 树莓派 / ARM 软路由 / NAS |
| Linux `ARMv7` (`armv7hf`) | `xiaomihub-linux-armv7.tar.gz` | 32 位 ARM 路由器 / 盒子 |

```sh
# 1. 下载解压（以 macOS arm64 为例）
curl -fLO https://github.com/elvin-li/xiaomihub/releases/download/native-v0.9.7/xiaomihub-darwin-arm64.tar.gz
tar -xzf xiaomihub-darwin-arm64.tar.gz

# 2. 准备配置（按需关闭不需要的开关）
cp config.example.toml config.local.toml

# 3. 校验配置并运行
./xiaomihub check --config config.local.toml
./xiaomihub run --config config.local.toml
```

## 源码编译

> 注：底层协议库与密码学组件托管在私有工作区 `smarthome-core`，公开构建推荐直接使用上方预编译 Release 二进制；拥有权限时可通过 `cargo build --release --locked` 编译。

```sh
cargo build --release --locked
cp config.example.toml config.local.toml
./target/release/xiaomihub check --config config.local.toml
./target/release/xiaomihub run --config config.local.toml
```

## 许可协议

本仓库采用个人非商业、禁止修改授权条款，详见 [LICENSE](LICENSE)。
