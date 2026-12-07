# XiaomiHub — 小米中枢备网关与本地直连网关（HAOS Add-on / Linux Docker / macOS）

> **许可声明 / License**：本项目为 **源码公开・仅限个人非商用原样自用**（Source-Available, Personal Non-Commercial, No-Derivatives），非开源软件。未经 `elvin-li` 书面许可，禁止复制代码、修改衍生、再分发及任何商业用途。详见 [LICENSE](LICENSE)。

**XiaomiHub** 是面向 Home Assistant OS（HAOS）、通用 Linux（ARM/x86 Docker）与 macOS（Apple Silicon `container`）的小米中枢**备网关、容灾网关与本地蓝牙/Mesh 2.0 接入网关**。整个运行时收拢为单进程 Python 3 统一守护进程（`scripts/supervisor.py`）：

- **超低内存占用**：纯原生侧车模式约 **27 MB** 内存；加载自备去壳官方 `central_software_pack` 约 **95 MB PSS**（零 `nginx`，无闲置轮询唤醒）。
- **官方主备同步与自动故障接管**：通过 mDNS 自动跟踪局域网主中枢，建立 mTLS 备中枢链路，支持 `fileSync` 与 `hotDataSync` 实时同步。主备角色严格交由官方 `central_service`（与小米云）仲裁：平时作为备中枢静默跟随；仅当局域网内探测不到主中枢时（主中枢离线或故障）按官方逻辑升主接管；主中枢恢复后自动交还。
- **UniHome Link 原生二进制直连（`link-tcp` `:18089` / Unix Socket）**：内置零依赖 `v1` 二进制长连接服务端（`lib/unihome_link.py`），供 UniHome / Home Assistant 无需额外部署 MQTT Broker，即可实现亚毫秒级传感器事件推送、自动读取 `devInfo.db` / `bt_service_rpc.db` 补全真实设备名与房间元数据，以及 BLE Mesh 2.0 本地控制。当本机 GATT Proxy 未连接/断开，或当前处于备蓝牙网关模式（`mips_bridge.role == 2`，主中枢在线）时，会自动将 Mesh 子设备置为只读并返回 `ERR_READONLY`（`-4003`），确保 UniHome 无缝回退至主中枢或云端通道；关闭 Mesh 时自动从 UniHome Link 清理 Mesh 设备并保留标准 BLE 设备。
- **MiBeacon 蓝牙广播网关 & BLE Mesh 1.0/2.0 GATT Proxy（本机蓝牙 + ESP32 分布式从网关）**：支持 macOS CoreBluetooth / Linux BlueZ 被动扫描以及接入多个 ESPHome `bluetooth_proxy` ESP32 探头作为分布式从网关触角；支持在 `:18088/identity` 选择 `自动协同（有主中枢即作从网关，离线自动切平行直连）/ 强制中枢从网关 / 强制平行直连` 三种运行模式，无 `bleak` 依赖的容器也可纯靠 ESP32 代理入网与上报主中枢。
- **Home Assistant MQTT 自动发现**：内置标准 HA MQTT Discovery 桥接（`lib/ha_mqtt.py`），断外网同样可自动建实体并反向控制。
- **一体化控制台（`:18088/identity`）与极客版 UI（`:18086`）**：单页支持备用身份导入、Mesh 状态查看、蓝牙网关、Mesh 2.0、UniHome Link、HA MQTT 与**纯本地离线模式**热配置（支持米家扫码一次性提取蓝牙/Mesh 密钥或粘贴 ESPHome YAML、极客版免输 6 位连接码自动登录、本地/在线双模式无缝切换无需重启容器），内置原生 `/centrallinkws/` 极客版服务与 `/data/miot_rootfs` 在线/本地原地验签 OTA。

---

## 快速部署

### 1. Home Assistant OS (HAOS) 加载项（推荐）

支持 `aarch64`（树莓派 4/5、ARM 盒子、Apple Silicon VM）、`armv7`、`amd64`：

1. 点击下方按钮一键添加加载项仓库（或手动进入 Home Assistant **设置 → 加载项 → 加载项商店 → 右上角菜单 → 仓库**，添加 `https://github.com/elvin-li/xiaomihub`）：

   [![Open your Home Assistant instance and show the add add-on repository dialog with a specific repository URL pre-filled.](https://my.home-assistant.io/badges/supervisor_add_addon_repository.svg)](https://my.home-assistant.io/redirect/supervisor_add_addon_repository/?repository_url=https%3A%2F%2Fgithub.com%2Felvin-li%2Fxiaomihub)
2. 刷新商店并安装 **XiaomiHub (小米中枢备网关)**。
3. 启动后访问 `http://<HAOS-IP>:18088/identity` 导入你的**备用**路由器身份信息（切勿导入正在服役的主路由 DID），极客版页面位于 `http://<HAOS-IP>:18086`。
4. （可选）如需真实小米云 OT 或完整官方中枢包同步/接管，请从合法拥有的路由器提取对应架构的 `miio_client` 或 `armv7_image.tar` 放入 HAOS 共享目录 `/share/xiaomihub/`（公开镜像不包含任何小米私有固件或二进制文件）。

完整加载项说明见 [xiaomihub/DOCS.md](xiaomihub/DOCS.md)。

### 2. 通用 ARM 盒子 / Linux Docker（N1 / 树莓派 / Armbian / OpenWrt / x86_64）

```sh
docker compose -f docker-compose.linux.yml up -d
```

或直接使用 `docker run`（推荐 `--memory 256m`，同时兼容纯原生模式与完整官方中枢包模式）：

```sh
docker run -d \
  --name xiaomihub \
  --restart unless-stopped \
  --network host \
  --memory 256m \
  -v ./data:/data \
  ghcr.io/elvin-li/xiaomihub:latest
```

常用环境变量（均对应 `docker-compose.linux.yml`）：

| 变量 | 默认值 | 说明 |
| --- | --- | --- |
| `XH_LAN_IP` | 自动探测 | 留空自动探测本机主局域网 IPv4，多网卡环境可手动指定 |
| `XH_PRODUCTION_HOST` | `192.168.1.1` | 主中枢 / CAP 回退 IP（mDNS 未发现主中枢或接入 WHC Mesh 时使用） |
| `XH_PRODUCTION_DID` | `0` | 生产主路由 DID 保护值（身份面板将拒绝导入该 DID） |
| `XH_MIWIFI_HOSTNAME` | `MiWiFi-RD08-0000` | mDNS 独立主机名（不可使用 `XiaoQiang`） |
| `XH_GEEK_PORT` | `18086` | 内置极客版 Web UI 端口（填 `0` 关闭） |
| `XH_LUCI_PORT` | `18088` | LuCI 兼容接口与 `/identity` 管理面板端口 |
| `XH_MQTT_PORT` | `18883` | 到主中枢 `:18883` 的 MQTT TLS 透传端口（填 `0` 关闭） |
| `XH_ENABLE_SECONDARY` | `true` | 启用 mTLS 备中枢接入 |
| `XH_ENABLE_MDNS` | `true` | 启用 mDNS 主中枢发现与自动跟踪 |
| `XH_ENABLE_MIWIFI_MDNS` | `true` | 广播独立的 `MiWiFi-{HW}-*` 主机名（不竞争 `_miot-central._tcp`） |
| `XH_ENABLE_MIIO_UDP` | `true` | 响应局域网 `54321/udp` miIO 发现 |
| `XH_ENABLE_MQTT_SPLICE` | `true` | 启用局域网 MQTT TLS 自动透传 |
| `XH_ENABLE_MESH_RE` | `false` | 启用 WHC Mesh 节点接入（会修改现网 WHC 拓扑，默认关闭） |
| `XH_ENABLE_CLOUD_OT` | `false` | 启用小米云 OT（需在 `/data/tools/miio/` 自备 `miio_client`） |

### 3. macOS Apple Silicon `container` 原生方案

仓库为 macOS 原生 `container` CLI 提供去壳完整中枢方案（`2 CPU / 384 MiB`，实测常驻约 `95 MiB` PSS）：

1. 复制 `hub.yaml` 到被 `.gitignore` 忽略的 `hub.local.yaml`，填入本机局域网 IP、主中枢信息等私有配置。
2. 运行启动命令：
   ```sh
   ./scripts/apple-up.sh up
   ```
3. `apple-up.sh` 会自动拉起容器及宿主机轻守护 `apple-hostd`（负责 macOS mDNS 自动协商与故障切换、CoreBluetooth BLE/Mesh 2.0 扫描桥接、UDP/TCP 环回转发与 OTA 触发），并默认初始化 `data/local/unihome-link.json`（开启 `127.0.0.1:18089`）。

常用运维命令：

```sh
./scripts/apple-up.sh status        # 查看容器、apple-hostd、角色协商与运行状态
./scripts/apple-up.sh logs          # 查看容器与 supervisor 日志
./scripts/apple-up.sh hostd         # 仅重启宿主机 apple-hostd（不中断容器）
./scripts/apple-up.sh hostd-log -f  # 实时跟踪宿主机守护 RAM 日志
./scripts/apple-up.sh rebuild       # 重建 xiaomihub-apple:local 镜像并重启
./scripts/apple-up.sh down          # 停止并清理容器与守护进程
```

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

## `:18088/identity` 管理面板与本地集成

打开 `http://<IP>:18088/identity` 即可在一处完成全部日常配置（非回环或端口映射访问修改配置时，会提示输入管理密码解锁，默认密码见 `hub.yaml` 中的 `identity.default_admin_password`）：

1. **身份**：导入**备用**路由器的 DID、Model、Vendor、MAC、Token、`miot_key` 与绑定状态（全部以 `0600` 权限原子写入 `identity/current/`，密钥不回显；拒绝导入 `100000001` 或已设置的生产主路由 DID/IP）。
2. **Mesh**：查看当前 Mesh 角色与接入状态，并支持一键重置本地 Mesh 状态。
3. **蓝牙网关**：开关 MiBeacon 被动扫描，调整最小 RSSI、保活与离线超时。
4. **Mesh 2.0**：开关 BLE Mesh 1.0/2.0 GATT Proxy（`0x1828`），配置信号阈值、黑名单过滤与重连间隔；支持查看在线 Mesh 子设备数与收发 PDU 统计。
5. **UniHome Link（`link-tcp` / Unix Socket）**：在线开关服务，配置 TCP 监听地址（容器映射用 `0.0.0.0`，宿主机直跑用 `127.0.0.1`）、TCP 端口（默认 `18089`）、Unix Socket 路径、可选 HMAC-SHA256 共享密钥与认证策略；实时展示已连客户端数、已注册设备数、接收控制数与发送帧数。
6. **HA MQTT**：可选开启 Home Assistant MQTT 自动发现与本地 Mesh 控制桥接，配置 Broker 地址、端口、TLS 与主题前缀。

> 以上模块配置保存后均直接热重载到 `scripts/supervisor.py` 内存实例，**即时生效，无需重启容器**。

---

## 安全设计、门控开关与协议边界

### `hub.yaml` 门控与离线屏障

- 代码从不改写 `hub.yaml`。`lan_plane.*` 下的所有对外行为均采用双层门控（`lanplane.open_gate()` 要求总开关 `lan_plane.enabled` 与对应子开关同时为 `true`）：
  - `miio_udp_54321`：对外响应 UDP 54321 发现（默认开启）。
  - `mdns_miot_central`：对外广播 `_miot-central._tcp`（仅升主接管或独立运行模式需要；常规备中枢模式下关闭，避免与主中枢抢占 App/BLE 控制权）。
  - `miwifi_discovery`：广播独立的 `MiWiFi-{HW}-*` 主机名（不占 `XiaoQiang.local`）。
  - `allow_primary` / `allow_production_identity` / `mosquitto_18883`：在 HAOS 与通用 Docker 配置生成器中**强制锁定为 `false`**，避免误抢主中枢或云端挤掉生产主路由。
  - `cab_meshd_join`：门控非回环 `tbus`/WHC MQTT 及 `meshctl` 入网动作（默认 `false`，避免改动现网 WHC Mesh）。
- 环境变量 `XH_OFFLINE=1` 为全局最高优先级离线屏障，设置后所有对外与局域网主动连接全部锁定在回环或静默。

### WHC Mesh TLS 安全说明（`CERT_NONE`）

与主路由 WHC `cab_meshd`（`:19553`）及 WHC MQTT（`:8883`）通信时，由于路由器固件内置设备自签证书没有公共 CA 信任链，本仓库与固件真实行为一致，在 `mesh/backends/xiaomi_cab.py` 与 `mesh/mqtt_whc.py` 中使用 `ssl.CERT_NONE`（`@SECLEVEL=0`）建立**加密但未校验服务端证书身份（unauthenticated）的 TLS 通道**，并依靠载荷层共享 `hmac_seed` 完成双向身份认证。为避免在未认证对端上无限期阻塞，`wrap_socket` 阶段与随后的 `do_handshake()` 均施加了严格的会话超时上限（`timeout * _SESSION_TIMEOUT_FACTOR`）。

---

## 仓库目录结构

| 路径 | 说明 |
| --- | --- |
| `scripts/supervisor.py` | 单进程统一守护：串联 OT、Geek UI、LuCI 面板、蓝牙网关、UniHome Link、HA MQTT、Mesh 与备中枢同步 |
| `scripts/docker_config.py` | HAOS `/data/options.json` 与 Linux Docker `XH_*` 环境变量配置生成器 |
| `scripts/apple-up.sh` | macOS Apple `container` 一键启停、状态查询与日志工具 |
| `scripts/decrypt-unqlite-ot.py` | 离线解密自备 miio UnQLite `config.db` 中的 `ot_config_*`（说明见 [docs/ot-unqlite-decrypt.md](docs/ot-unqlite-decrypt.md)） |
| `lib/` | 核心库：`unihome_link.py`、`ha_mqtt.py`、`ble_config.py`、`hubconf.py`、`lanplane.py`、`identity_store.py`、`miio_*` 等 |
| `ot/` | OT 运行时与网关核心：`ble_gateway.py`、`ble_mesh_proxy.py`、`central_pack_runtime.py`、`mock_ot.py`、`cloud_bind.py`、`ota_apply.py` |
| `lan/` | 局域网与宿主机侧服务：`geek_ui.py`、`central_secondary.py`、`apple_hostd.py`、`ble_scanner.py`、`mdns_advertise.py`、`miio_lan.py` |
| `luci/luci_shim.py` | Xiaoqiang LuCI 兼容接口与 `:18088/identity` 一体化管理控制台 |
| `mesh/` | `meshctl` CLI、WHC `cab_meshd` / `tbus` / `mqtt_whc` 实现 |
| `xiaomihub/` | Home Assistant OS 加载项清单（`config.yaml`、`DOCS.md`、`CHANGELOG.md`、多语言配置说明） |
| `Dockerfile` / `Containerfile.apple` | Alpine musl 生产镜像与 Apple Silicon 容器镜像定义 |
| `docker-compose.linux.yml` / `hub.yaml` | Linux Docker 部署编排与仓库基准配置 |

---

## 运行离线测试

仓库自带完整的离线测试套件（全程不触碰真实局域网、生产路由或小米云）：

```sh
sh scripts/test.sh          # Python 单元测试套件（覆盖 lib / mesh / lan / ot / scripts，共 3,700+ 用例）
sh scripts/test.sh -j 1     # 串行模式（逐根目录 unittest discover，用于复现时序问题）
bash scripts/test-shell.sh  # Shell 与 CLI 入口测试（门控拒绝、注入防护、退出码断言）
bash scripts/test-init.sh   # 启动配置、容器初始化与角色策略脚本测试
```

---

## English Overview

**XiaomiHub** is a lightweight standby Xiaomi Central Hub, failover gateway, and local BLE / Mesh 2.0 bridge for **Home Assistant OS Add-on**, **Linux Docker** (`aarch64` / `armv7` / `amd64`), and **macOS Apple `container`**.

- **Unified single-process supervisor (`scripts/supervisor.py`)**: ~27 MB RAM in pure-native sidecar mode, or ~95 MB PSS with a user-supplied `central_software_pack` (zero `nginx`, real-time `fileSync` + `hotDataSync`, and official `central_service` primary/backup failover).
- **UniHome Link (`link-tcp` `:18089` & `/tmp/xiaomihub/link.sock`)**: Zero-dependency v1 binary framing server (`lib/unihome_link.py`) giving UniHome / Home Assistant sub-millisecond BLE / Mesh 2.0 state updates and local control without an MQTT broker, with automatic `ERR_READONLY` fallback when the local GATT Proxy disconnects or when running as a secondary BT gateway (`mips_bridge.role == 2`), and clearing Mesh devices while retaining BLE devices when Mesh is disabled.
- **All-in-one Web Console (`:18088/identity`)**: Live-reloading management UI for spare identity import, BLE gateway, Mesh 2.0 GATT Proxy, UniHome Link, and optional HA MQTT Discovery, alongside the built-in Geek UI (`:18086`).
- **Offline verification**: Run `sh scripts/test.sh`, `bash scripts/test-shell.sh`, and `bash scripts/test-init.sh`.

---

## License / 许可协议

Copyright (c) 2026 elvin-li. All rights reserved.

本项目为 **源码公开・仅限个人非商用原样自用**（Source-Available, Personal Non-Commercial, No-Derivatives），**并非开源软件**。未经著作权人书面许可，禁止复制代码、修改衍生、再分发、发布第三方镜像/加载项仓库或用于任何商业用途（含硬件预装与收费代装）。完整条款见 [LICENSE](LICENSE)。
