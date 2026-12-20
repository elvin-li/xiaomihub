<div align="center">

<img src="xiaomihub/icon.png" alt="XiaomiHub" width="88" />

# XiaomiHub

**小米中枢备网关 · 容灾接管 · 纯本地蓝牙 / BLE Mesh 2.0 网关**

*Lightweight Xiaomi Central Hub Standby, Failover & Local-First BLE / Mesh 2.0 Gateway*

[![Release](https://img.shields.io/github/v/release/elvin-li/xiaomihub?style=flat-square&color=1d70b8)](https://github.com/elvin-li/xiaomihub/releases)
[![Tests](https://img.shields.io/github/actions/workflow/status/elvin-li/xiaomihub/tests.yml?branch=main&style=flat-square&label=tests)](https://github.com/elvin-li/xiaomihub/actions/workflows/tests.yml)
[![GHCR Multi-Arch](https://img.shields.io/github/actions/workflow/status/elvin-li/xiaomihub/docker-publish.yml?branch=main&style=flat-square&label=GHCR%20multi-arch)](https://github.com/elvin-li/xiaomihub/actions/workflows/docker-publish.yml)
![Arch](https://img.shields.io/badge/arch-arm64%20%7C%20armv7%20%7C%20amd64-4c8bf5?style=flat-square)
![Platform](https://img.shields.io/badge/platform-HAOS%20%7C%20Docker%20%7C%20macOS-2ea44f?style=flat-square)
[![License](https://img.shields.io/badge/license-Source--Available%20(Non--Commercial%20%C2%B7%20No--Modification)-d97706?style=flat-square)](LICENSE)

**简体中文** · [English](README_EN.md) · [安装手册](docs/INSTALL.md) · [实战教程](docs/TUTORIAL.md) · [常见问题 FAQ](docs/FAQ.md) · [更新日志](xiaomihub/CHANGELOG.md) · [HAOS 加载项文档](xiaomihub/DOCS.md)

</div>

> [!IMPORTANT]
> **许可声明 / License**：本项目为 **源码公开・仅限个人非商用原样自用（严禁商用、严禁修改）**（Source-Available, Personal Non-Commercial, No-Modification），**并非开源软件**。未经 `elvin-li` 书面许可，禁止任何商业用途、禁止任何形式的代码修改或制作/运行修改版、禁止复制移植、禁止再分发或发布第三方镜像。详见 [LICENSE](LICENSE)。

> [!WARNING]
> **停更说明 / Discontinued**：本 Python 容器分支（`main`，止步于 `v0.6.7`）**已停止更新**，不再接收新功能、修复或新版本发布。请使用活跃维护的 **[原生 Rust 版（`native` 分支）](https://github.com/elvin-li/xiaomihub/tree/native)**（`~14 MB` 内存、零容器/零 `qemu-arm`）。本分支未来仅用于跟踪获取小米官方中枢更新库，辅助 Rust `native` 版本持续迭代。
>
> *This Python container branch (`main`, frozen at `v0.6.7`) is **discontinued** and receives no further features, bug fixes, or releases. Please switch to the actively maintained **[Native Rust edition (`native` branch)](https://github.com/elvin-li/xiaomihub/tree/native)**. This branch is retained solely to track official Xiaomi central-hub update libraries as a reference for updating the Rust `native` version.*

**XiaomiHub**（最终冻结版本 `v0.6.7`）是面向 **Home Assistant OS（HAOS）**、**通用 Linux（ARM / x86_64 Docker）** 与 **macOS（Apple Silicon `container`）** 的小米中枢**备网关、容灾网关与纯本地蓝牙 / BLE Mesh 2.0 接入网关**。整个运行时收拢为单进程 Python 3 统一守护进程（`scripts/supervisor.py`），以极低资源占用实现与小米中枢生态的无缝协同及断网本地化控制。

---

## 目录

- [关联项目与生态选型](#关联项目与生态选型)
- [核心特性](#核心特性)
- [架构与工作原理](#架构与工作原理)
- [快速部署](#快速部署)
- [端口与通信通道一览](#端口与通信通道一览)
- [`:18088/identity` 管理面板与双路径上手](#18088identity-管理面板与双路径上手)
- [高频问答精选（FAQ）](#高频问答精选faq)
- [安全设计、门控开关与协议边界](#安全设计门控开关与协议边界)
- [文档导航与仓库目录](#文档导航与仓库目录)
- [运行离线测试](#运行离线测试)
- [许可协议 / License](#许可协议--license)

---

## 关联项目与生态选型

| 项目 | 定位与职责 | 与 XiaomiHub 的协同关系 |
| --- | --- | --- |
| **[UniHome](https://github.com/elvin-li/unihome)** | 全屋多生态本地统一 HA 集成（15+ 品牌直连 / WebRTC / BLE Mesh / 能源 / AI） | **全屋主控制台**：通过 Link-TCP `:18089` 直连 XiaomiHub，实现亚毫秒推送与主中枢离线自动热备接管 |
| **[XiaomiHub](https://github.com/elvin-li/xiaomihub)**（当前项目） | 小米中枢备网关、容灾接管、极客版服务与纯本地 BLE / Mesh 2.0 网关 | 平时静默作备中枢同步数据、主中枢故障自动接管，同时可独立作为纯本地蓝牙/Mesh 网关使用 |
| **[ESPHome Xiaomi Mesh](https://github.com/elvin-li/esphome-xiaomi-mesh)** | 用普通 ESP32 蓝牙代理或本机蓝牙接入小米 BLE Mesh 1.0/2.0 与被动蓝牙 | 若不需要小米中枢容灾与极客版，只想在 HA 里轻量直连蓝牙/Mesh，可直接选它 |
| **[ESPHome Daikin BRY88AB151K](https://github.com/elvin-li/esphome-daikin-bry88ab151k)** | 大金空气质量检测仪免拆机无线直刷 ESPHome 预编译固件 | 可直接作为 XiaomiHub 的分布式 ESP32 蓝牙代理节点（`:6053` + `0x2A` TX）接入 |
| **[ZhongHong Local VRF](https://github.com/elvin-li/zhonghong-local)** | 中弘中央空调 VRF `<1 ms` 零依赖 HA 集成（`UDP 43708` / `TCP 9999`） | 专项对接中弘网关本地协议的轻量集成 |
| **[BE6500 Panel](https://github.com/elvin-li/be6500-panel)** | 小米 BE6500 / BE6500Pro OpenWrt `:7777` 统一管理面板 | 在路由器端管理 ShellCrash 并对内置小米主中枢做 Tier-2 `runc` 拆包，XiaomiHub 则为其提供异机容灾热备 |

---

## 核心特性

- **极低内存与单进程统一守护（`scripts/supervisor.py`）**：纯原生侧车模式约 **27 MB** 内存；加载自备去壳官方 `central_software_pack` 经 `v0.6.0` **重大底层逆向去壳**后，备中枢模式实现 **零 `qemu-arm`** 与 **零 `mosquitto` 子进程**（纯 Python 原生重写 `property_service` Android 共享内存协议、`hotdatasync_secondary` 与 `central_service`，内置进程内 `LocalMipsBroker` 并按需延迟加载 `dnssd_bridge` 与标准库证书校验），常驻仅 **4 个进程**约 **40.59 MiB PSS**（由 `v0.5.5` 约 76 MB 大幅压降），同时通过启动前 ELF/符号 ABI 自适应探测保留自动回退与官方云/本地 OTA 升级能力。
- **三阶段全仓架构重构与内聚子包化**：抽离共享运行时与网络基元（`lib/runtime.py`、`lib/wire/central_profile.py`、`lib/central_certs.py`、`lib/net/mqtt_client.py`、`lib/net/http_server.py`，消除 ~776 行重复 MQTT 状态机），将扁平脚本重组为 `ot/{mips,ota,pack,ble}/`、`lan/{mdns,esphome}/` 与 `luci/{auth,views}.py` 等内聚子包并保留顶层兼容入口。
- **官方主备同步与自动故障接管**：纯 Python mDNS 自动跟踪局域网主中枢，建立 mTLS 备中枢链路并支持 `fileSync` 与 `hotDataSync` 实时同步。主备角色严格交由官方 `central_service`（与小米云）仲裁：平时作为备中枢静默跟随；仅当主中枢离线或故障时升主接管；主中枢恢复后自动交还。
- **纯本地离线模式、米家扫码提取密钥与双通道 OTA**：内置纯本地离线运行模式（与在线模式严格隔离，网页热切换）。支持通过米家 App 扫码一次性提取账号下全部 BLE `beaconkey`/`bindkey`、BLE Mesh `NetKey`/`AppKey`、单播地址与家庭房间目录（纯标准库 `RC4-drop1024`，用后即焚不留云端 Token，以 `0600` 权限落盘 `offline-keys.json`），同时支持粘贴 JSON / ESPHome `xiaomi_ble` YAML 离线导入与独立升主；完整保留云端 `miIO.ota_central` 按需验签 OTA，并支持放置 `ota_package.tar.xz` 后网页一键触发本地原子更新。
- **MiBeacon 蓝牙广播 & BLE Mesh 1.0/2.0 GATT Proxy + ESP32 分布式从网关**：支持 Linux BlueZ / macOS CoreBluetooth 被动扫描，原生接入最多 16 台 ESPHome Bluetooth Proxy（`:6053` 明文及 Noise PSK）ESP32 节点（支持集群主备选举、25 ms 错峰协同发包与 256 步块 SEQ 预留减损），支持热切换 `auto` / `central_slave` / `parallel` 模式；对齐小米 `0x038F` 厂商模型 8 字节 `miot_payload_t` 读写帧与标准 SIG Light HSL 彩光。
- **UniHome Link 原生二进制直连（`link-tcp` `:18089` / Unix Socket）**：内置零依赖 `v1` 二进制长连接服务端（`lib/unihome_link.py`），无需额外 MQTT Broker 即可为 UniHome 提供亚毫秒级事件推送、自动读取 `devInfo.db` / `bt_service_rpc.db` 补全设备名与房间元数据。当 GATT Proxy 断开或处于备蓝牙网关模式（`mips_bridge.role == 2`，主中枢在线）时，自动将 Mesh 子设备置只读并返回 `ERR_READONLY`（`-4003`），确保无缝回退至主中枢或云端通道。
- **Home Assistant MQTT 自动发现（`lib/ha_mqtt.py`）**：内置对齐 HA `2026.12` Schema 的标准 MQTT Discovery 与本地反向控制桥接，断外网同样秒级联动。
- **一体化控制台（`:18088/identity`）与极客版自动免密登录（`:18086`）**：单页 7 大模块热重载；内置 `/centrallinkws/` 原生极客版服务，支持管理页一键读取本地 6 位连接码或开启 `geek_auto_login` 自动完成首屏与断线重连 EC-JPAKE 登录，并持久化缓存极客版前端资源以保障断网可用。

---

## 架构与工作原理

![XiaomiHub 中枢网关结构与工作原理](docs/architecture.svg)

1. **零 `qemu-arm` 逆向去壳与进程内总线（`ot/mips/`）**：备中枢模式下，以纯 Python 原生替代 `property_service`（Android 共享内存红黑树 + ELF/符号 ABI 启动前探测）、`hotdatasync_secondary`（`hotDataSync v3.4`）、`central_service`（mTLS 链路与主备仲裁）以及 6 项 MIPS 胶水服务，并由进程内 `LocalMipsBroker` 直接承载 `mosquitto.sock` 消息路由（消除独立 `mosquitto` 子进程与启动期 `cryptography` Rust 依赖），仅余 4 个常驻进程，总 PSS 压降至 `40.59 MiB`。
2. **双通道主备同步与状态机仲裁**：由 `lan/mdns/` 跟踪局域网 `_miot-central._tcp.local.` 主中枢（严格分离等待/成功/失败三态），`central_service` 维护 mTLS `:18883` 心跳与身份鉴权，`hotdatasync` 与 `stunnel`（TLS-PSK `:18873`）分别持续同步设备热状态与 `devInfo.db`/极客版前端静态包。
3. **蓝牙 / BLE Mesh 2.0 与分布式 Proxy 协同**：本机蓝牙扫描与最多 16 台 ESP32 Proxy（`:6053`）汇入 `ot/ble_gateway.py`；经过 `mibeacon` AES-CCM 解密、后置 `(iv_index, seq, src)` 去重与 256 步块 SEQ 协同调度后，通过 `UniHome Link`（`:18089`）和 `HA MQTT` 低延迟推送。
4. **防抢占写入门控与平滑故障接管**：当主中枢健康在线且工作在 `auto` 模式时，本地蓝牙网关处于从角色（`mips_bridge.role == 2`），自动对 Mesh 子设备返回 `ERR_READONLY`（`-4003`）避免双控冲突；一旦主中枢失联或切换纯离线独立升主，网关自动放开本地写入并接管服务，主中枢恢复后自动平滑交还。

---

## 快速部署

> 完整全平台安装参数、端口清单与升级卸载步骤请参阅 **[详细安装手册 docs/INSTALL.md](docs/INSTALL.md)**。

### 1. Home Assistant OS (HAOS) 加载项（推荐）

支持 `aarch64`（树莓派 4/5、ARM 盒子、Apple Silicon VM）、`armv7`、`amd64`：

1. 点击下方按钮一键添加加载项仓库（或手动进入 Home Assistant **设置 → 加载项 → 加载项商店 → 右上角菜单 → 仓库**，添加 `https://github.com/elvin-li/xiaomihub`）：

   [![Open your Home Assistant instance and show the add add-on repository dialog with a specific repository URL pre-filled.](https://my.home-assistant.io/badges/supervisor_add_addon_repository.svg)](https://my.home-assistant.io/redirect/supervisor_add_addon_repository/?repository_url=https%3A%2F%2Fgithub.com%2Felvin-li%2Fxiaomihub)
2. 刷新商店并安装 **XiaomiHub (小米中枢备网关)**。
3. 启动后打开 **Web UI**（`http://<HAOS-IP>:18088/identity`），按管理台顶部的 **双路径向导** 初始化（极客版位于 `http://<HAOS-IP>:18086`）。
4. *(可选)* 如需真实小米云 OT 或完整官方中枢包同步/接管，请从合法拥有的路由器提取对应架构的 `miio_client` 或 `armv7_image.tar` 放入 `/share/xiaomihub/`（公开镜像不包含任何小米私有固件或二进制文件）。

完整加载项说明见 [xiaomihub/DOCS.md](xiaomihub/DOCS.md)。

### 2. 通用 ARM 盒子 / Linux Docker（N1 / 树莓派 / Armbian / OpenWrt / x86_64）

```sh
docker compose -f docker-compose.linux.yml up -d
```

或直接使用 `docker run`（推荐 `--memory 256m`）：

```sh
docker run -d \
  --name xiaomihub \
  --restart unless-stopped \
  --network host \
  --memory 256m \
  -v ./data:/data \
  ghcr.io/elvin-li/xiaomihub:latest
```

常用环境变量（完整列表见 [docs/INSTALL.md](docs/INSTALL.md) 与 `docker-compose.linux.yml`）：

| 变量 | 默认值 | 说明 |
| --- | --- | --- |
| `XH_LAN_IP` | 自动探测 | 留空自动探测本机主局域网 IPv4，多网卡环境可手动指定 |
| `XH_PRODUCTION_HOST` | `192.168.1.1` | 主中枢 / CAP 回退 IP（mDNS 未发现主中枢或接入 WHC Mesh 时使用） |
| `XH_PRODUCTION_DID` | `0` | 生产主路由 DID 保护值（身份面板将拒绝导入该 DID） |
| `XH_MIWIFI_HOSTNAME` | `MiWiFi-RD08-0000` | mDNS 独立主机名（不可使用 `XiaoQiang`） |
| `XH_GEEK_PORT` / `XH_LUCI_PORT` / `XH_MQTT_PORT` | `18086` / `18088` / `18883` | 极客版、控制台与 MQTT TLS 透传端口（极客版与 MQTT 填 `0` 可关闭） |
| `XH_ENABLE_SECONDARY` / `XH_ENABLE_MDNS` | `true` | 启用 mTLS 备中枢接入与 mDNS 主中枢自动跟踪 |
| `XH_ENABLE_MIWIFI_MDNS` / `XH_ENABLE_MIIO_UDP` / `XH_ENABLE_MQTT_SPLICE` | `true` | 独立主机名广播、UDP `54321` 发现与 MQTT TLS 透传 |
| `XH_ENABLE_MESH_RE` / `XH_ENABLE_CLOUD_OT` | `false` | WHC Mesh 节点接入与小米云 OT（默认关闭） |

### 3. macOS Apple Silicon `container` 原生方案

仓库为 macOS 原生 `container` CLI 提供去壳完整中枢方案（`2 CPU / 200 MiB`，备中枢零 `qemu-arm` 实测常驻约 `41 MiB PSS`）：

1. 复制 `hub.yaml` 到被 `.gitignore` 忽略的 `hub.local.yaml`，填入本机局域网 IP、主中枢信息等私有配置。
2. 运行启动命令：
   ```sh
   ./scripts/apple-up.sh up
   ```
3. 常用运维命令：`./scripts/apple-up.sh status` | `logs` | `hostd` | `hostd-log -f` | `rebuild` | `down`。

---

## 端口与通信通道一览

| 端口 / 路径 | 协议 | 用途 |
| --- | --- | --- |
| `18088/tcp` | HTTP | LuCI 兼容接口与 Web 管理面板（`http://<IP>:18088/identity`） |
| `18089/tcp` & `/tmp/xiaomihub/link.sock` | 二进制长连接 | **UniHome Link v1**（`link-tcp` / Unix Socket 本地零中间商通道） |
| `18086/tcp` | HTTP / WS | 内置原生极客版 Web UI 与 `/centrallinkws/` 服务 |
| `18883/tcp` | TLS | 备中枢模式下透传至主中枢 `:18883`；升主接管时对外服务 |
| `54321/udp` | UDP | miIO 局域网发现与本地握手 |
| `5353/udp` | mDNS | 监听 `_miot-central._tcp.local.` 主中枢变化并应答独立主机名 |
| `784/tcp` | TCP | 可选 WHC Mesh RE `tbus` 服务（受 `cab_meshd_join` 门控） |

---

## `:18088/identity` 管理面板与双路径上手

打开 `http://<IP>:18088/identity` 即可一处热重载完成全部 7 大模块配置（非回环访问保存时会提示输入 `hub.yaml` 中 `identity.default_admin_password` 管理员密码解锁；详细步骤请看 **[实战教程 docs/TUTORIAL.md](docs/TUTORIAL.md)**）：

- **路径 A（零备用路由器 / 纯离线主中枢）**：在「离线模式与本地密钥」开启纯离线与独立升主 → 点击「米家扫码提取密钥」（用后即焚不留云端 Token）或粘贴 JSON/YAML → 开启蓝牙网关 / Mesh 2.0 / UniHome Link 或 HA MQTT。
- **路径 B（闲置小米路由器 / 主备容灾）**：设置生产 `production_did` 护栏 → 在「身份」导入**备用**路由器 DID/Token/`miot_key`（拒绝 `100000001` 与生产 DID/IP）→ 按需放置自备 `miio_client` / `armv7_image.tar` 实现同步接管。

7 大模块均支持保存后即时生效、无需重启容器：**身份** · **Mesh** · **蓝牙网关**（本地适配器 + 最多 16 台 ESP32 代理 + `auto`/`central_slave`/`parallel`）· **Mesh 2.0** · **UniHome Link** · **离线模式与本地密钥**（含极客版取码/自动登录与本地 OTA）· **HA MQTT**。

---

## 高频问答精选（FAQ）

> 完整 15+ 问与详细排错指引请见 **[常见问题解答 docs/FAQ.md](docs/FAQ.md)**。

<details>
<summary><strong>1. 手头没有闲置小米路由器，只有一台 HAOS/Linux 机器能用吗？</strong></summary>

**可以。** 直接走路径 A（纯本地离线主中枢）：在 `:18088/identity` →「离线模式与本地密钥」打开纯本地离线模式与独立升主，通过米家 App 扫码一次性提取家庭 BLE/Mesh 密钥（用后即焚不留凭据），再搭配本机蓝牙或 ESP32 蓝牙代理即可独立运行。
</details>

<details>
<summary><strong>2. 为什么公开镜像不包含 <code>miio_client</code> 和 <code>armv7_image.tar</code>？缺少它们能用哪些功能？</strong></summary>

出于合规限制，公开镜像不含任何小米私有二进制。不自备这两个文件仍可使用完整的 ~27 MB 纯原生侧车能力（纯离线模式、扫码提密、MiBeacon 解密、BLE Mesh 2.0 GATT Proxy、ESP32 代理池、UniHome Link `:18089` 与 HA MQTT）。仅需完整官方中枢包主备同步/真实云 OT 时再从自用设备提取放入。
</details>

<details>
<summary><strong>3. 容器宿主机没有蓝牙硬件（比如 NAS 或普通 VM），能作为蓝牙 / Mesh 网关吗？</strong></summary>

**可以。** XiaomiHub 支持接入最多 16 台标准 ESPHome `bluetooth_proxy`（`:6053` 明文/Noise PSK）ESP32 节点（包括刷了固件的 [大金 BRY88AB151K](https://github.com/elvin-li/esphome-daikin-bry88ab151k)），无需宿主机蓝牙适配器即可完成全屋扫描与控制。
</details>

<details>
<summary><strong>4. 为什么 UniHome 连接 <code>:18089</code> 后，Mesh 子设备返回只读（<code>ERR_READONLY</code> / <code>-4003</code>）？</strong></summary>

在默认 `auto` 模式下，当检测到局域网主中枢在线时，XiaomiHub 会自动处于备蓝牙网关角色（`mips_bridge.role == 2`），主动把 Mesh 子设备标记只读，使 UniHome 无缝走主中枢通道避免双控冲突；主中枢离线接管或切为 `parallel` 模式后立刻自动开放本地控制。
</details>

<details>
<summary><strong>5. 访问 <code>:18086</code> 极客版反复弹出 6 位连接码或保存配置提示输密码怎么办？</strong></summary>

保存配置解锁密码见 `hub.yaml` 的 `identity.default_admin_password`（默认 `XiaomiHub`）。极客版在 `:18088/identity` →「离线模式与本地密钥」支持一键读取本地 6 位连接码，或直接开启 `geek_auto_login` 实现首屏与重连自动免密握手。
</details>

---

## 安全设计、门控开关与协议边界

### `hub.yaml` 门控与离线屏障

- 代码从不改写 `hub.yaml`。`lan_plane.*` 下的所有对外行为均采用双层门控（`lanplane.open_gate()` 要求总开关 `lan_plane.enabled` 与对应子开关同时为 `true`）：
  - `miio_udp_54321`、`mdns_miot_central`（仅升主/独立运行需要，常规备中枢模式关闭）、`miwifi_discovery`（独立 `MiWiFi-{HW}-*` 主机名，不占 `XiaoQiang.local`）。
  - `allow_primary` / `allow_production_identity` / `mosquitto_18883`：在 HAOS 与通用 Docker 配置生成器中**强制锁定为 `false`**，避免误抢主中枢或云端挤掉生产主路由。
  - `cab_meshd_join`：门控非回环 `tbus`/WHC MQTT 及 `meshctl` 入网动作（默认 `false`）。
- 环境变量 `XH_OFFLINE=1` 为全局最高优先级离线屏障，设置后所有对外与局域网主动连接全部锁定在回环或静默。

### WHC Mesh TLS 安全说明（`CERT_NONE`）

与主路由 WHC `cab_meshd`（`:19553`）及 WHC MQTT（`:8883`）通信时，由于路由器固件内置设备自签证书没有公共 CA 信任链，本仓库与固件真实行为一致，在 `mesh/backends/xiaomi_cab.py` 与 `mesh/mqtt_whc.py` 中使用 `ssl.CERT_NONE`（`@SECLEVEL=0`）建立**加密但未校验服务端证书身份（unauthenticated）的 TLS 通道**，并依靠载荷层共享 `hmac_seed` 完成双向身份认证，且在 `wrap_socket` 与 `do_handshake()` 施加严格会话超时上限。

---

## 文档导航与仓库目录

### 文档索引

| 文档 | 说明 |
| --- | --- |
| **[安装与部署手册](docs/INSTALL.md)** | HAOS 加载项全选项、Linux Docker `XH_*` 环境变量、macOS Apple `container` 与端口防火墙说明 |
| **[实战使用教程](docs/TUTORIAL.md)** | 路径 A/B 双路线上手、极客版自动免密、ESP32 代理协同、UniHome Link / HA MQTT 对接与双通道 OTA |
| **[常见问题 FAQ](docs/FAQ.md)** | 15+ 常见报错排查、权限密码、模式切换与安全边界解释 |
| **[HAOS 加载项文档](xiaomihub/DOCS.md)** · **[更新日志](xiaomihub/CHANGELOG.md)** | 加载项商店说明页与版本迭代细节 |

### 仓库核心路径

| 路径 | 说明 |
| --- | --- |
| `scripts/supervisor.py` / `scripts/docker_config.py` / `scripts/apple-up.sh` | 单进程统一守护、HAOS/Docker 配置生成器与 Apple Silicon 启停脚本 |
| `lib/` | 核心库：含 `runtime.py`、`central_certs.py`、`unihome_link.py`、`ha_mqtt.py`、`ble_config.py`、`hubconf.py`、`lanplane.py`、`identity_store.py`、`safeio.py` 及 `offline/`、`wire/`、`net/` 子包 |
| `ot/` | OT 与逆向原生中枢核心：`mips/`（原生 `property_service`/`hotdatasync`/`central_service`/`broker`）、`ota/`、`pack/`、`ble/` 及顶层兼容入口、`mock_ot.py`、`cloud_bind.py` |
| `lan/` | 局域网与宿主机侧服务：`geek_ui.py`、`central_secondary.py`、`apple_hostd.py`、`ble_scanner.py`、`miio_lan.py` 及 `mdns/`、`esphome/` 子包 |
| `luci/` / `mesh/` / `xiaomihub/` | `:18088/identity` 控制台与 LuCI 兼容层（`luci_shim.py`、`auth.py`、`views.py`）、WHC `cab_meshd`/`tbus`/`mqtt_whc` 与 HAOS 加载项清单 |

---

## 运行离线测试

仓库自带完整的离线测试套件（全程不触碰真实局域网、生产路由或小米云）：

```sh
sh scripts/test.sh          # Python 单元测试套件（覆盖 lib / mesh / lan / ot / scripts，共 4,020+ 用例）
sh scripts/test.sh -j 1     # 串行模式（逐根目录 unittest discover，用于复现时序问题）
bash scripts/test-shell.sh  # Shell 与 CLI 入口测试（3,950+ 断言：门控拒绝、注入防护、退出码）
bash scripts/test-init.sh   # 启动配置、容器初始化与角色策略脚本测试（1,110+ 断言）
```

---

## 许可协议 / License

Copyright (c) 2026 elvin-li. All rights reserved.

本项目为 **源码公开・仅限个人非商用原样自用（严禁商用、严禁修改）**（Source-Available, Personal Non-Commercial, No-Modification），**并非开源软件**。未经著作权人书面许可，**严禁任何商业用途**（含硬件预装、收费代装、SaaS 服务或商业推广），**严禁修改或改编任何代码及界面**（含个人或内部修改并运行修改版本），亦禁止复制移植、再分发或发布第三方镜像与加载项仓库。完整条款见 [LICENSE](LICENSE)。
