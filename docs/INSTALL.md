# XiaomiHub 详细安装与部署手册 / Installation Guide

[中文部署手册](#中文部署手册) | [English Deployment Guide](#english-deployment-guide)

---

## 中文部署手册

### 1. 运行要求与架构支持

| 检查项 | 要求说明 |
| --- | --- |
| **支持架构** | `aarch64` / `arm64`（树莓派 4/5、ARM 盒子、Apple Silicon）、`armv7`、`amd64` / `x86_64` |
| **内存需求** | 纯原生侧车模式约 **27 MB**；加载自备官方 `central_software_pack` 在 `v0.6.0` 重大逆向全原生去壳重构后实现 **备中枢零 `qemu-arm` 与零 `mosquitto` 子进程**，常驻仅 4 进程约 **41 MB PSS**（Apple `container` 上限 `200 MiB`，Docker 建议 `--memory 200m`–`256m`，遇固件 ABI 变动或升主自动回退） |
| **网络条件** | 必须与局域网内现有小米主中枢处于**同一二层局域网**（Docker 需使用 `--network host` 或 HAOS `host_network: true` 以确保 mDNS 与 UDP `54321` 正常收发） |
| **身份/文件前置** | 二选一：<br>1. **零备用路由（路径 A）**：直接纯本地离线模式 + 米家扫码一次性提取密钥；<br>2. **主备容灾（路径 B）**：准备一台**闲置备用**小米路由器的身份信息（DID / Token / `miot_key`），**切勿**使用正在服役的主路由 DID；如需真实云端 OT 或官方中枢包同步，需从合法自用路由器自备同架构 `miio_client` 或 `armv7_image.tar`（公开镜像不含任何小米私有二进制） |

---

### 2. 方式一：Home Assistant OS（HAOS）加载项（推荐）

1. **一键添加仓库**：

   [![Open your Home Assistant instance and show the add add-on repository dialog with a specific repository URL pre-filled.](https://my.home-assistant.io/badges/supervisor_add_addon_repository.svg)](https://my.home-assistant.io/redirect/supervisor_add_addon_repository/?repository_url=https%3A%2F%2Fgithub.com%2Felvin-li%2Fxiaomihub)

   也可手动前往 Home Assistant **设置 → 加载项 → 加载项商店 → 右上角 `⋮` 菜单 → 仓库**，添加 `https://github.com/elvin-li/xiaomihub`。
2. 刷新加载项商店，安装 **XiaomiHub (小米中枢备网关)**。
3. *(可选)* 若需启用官方 `central_software_pack` 同步/容灾或云端 OT，请先通过 Samba / SSH 将自备文件放入 HAOS 共享目录 `/share/xiaomihub/`：
   - `/share/xiaomihub/miio_client`（开启 `enable_cloud_ot: true` 时首次自动复制到 `/data/tools/miio/`）
   - `/share/xiaomihub/armv7_image.tar`（首次自动解包至 `/data/miot_rootfs`）
4. 启动加载项，点击 **打开 Web UI**（或直接访问 `http://<HAOS-IP>:18088/identity`）。

#### HAOS 加载项配置选项一览（`options.json`）

| 选项 | 默认值 | 说明 |
| --- | --- | --- |
| `lan_ip` | `""` | 留空自动探测主局域网 IPv4（自动跳过 `docker` / `tun` / `wg` / `tailscale` 等虚拟网卡）；多网卡可手动指定 |
| `production_host` | `"192.168.1.1"` | mDNS 未发现主中枢或接入 WHC Mesh 时的回退主中枢 IP |
| `production_did` | `""` | 现网生产主路由 DID（4–16 位数字），面板将硬性拦截防误导入 |
| `miwifi_hostname` | `"MiWiFi-RD08-0000"` | mDNS 独立主机名（不可使用 `XiaoQiang` 开头） |
| `geek_ui_port` | `18086` | 内置极客版 Web UI 端口（填 `0` 关闭） |
| `luci_port` | `18088` | LuCI 兼容接口与 `/identity` 管理面板端口 |
| `mqtt_lan_port` | `18883` | 到主中枢 `:18883` 的 MQTT TLS 透传端口（填 `0` 关闭） |
| `enable_secondary` | `true` | 启用 mTLS 备中枢同步与官方主备仲裁 |
| `enable_mdns_auto_negotiate` | `true` | 监听 `_miot-central._tcp.local.` 自动跟踪局域网主中枢 |
| `enable_miwifi_mdns` | `true` | 广播独立 `MiWiFi-*` 主机名，不与主中枢争抢 `_miot-central._tcp` |
| `enable_miio_udp` | `true` | 响应局域网 `54321/udp` miIO 发现 |
| `enable_mqtt_splice` | `true` | 启用局域网 MQTT TLS 自动透传 |
| `enable_mesh_re` | `false` | 启用 WHC Mesh 节点接入（会改变现网 WHC 拓扑，默认关闭） |
| `enable_cloud_ot` | `false` | 启用小米云 OT（需自备 `/share/xiaomihub/miio_client`） |
| `enable_ble_gateway` | `false` | 启用宿主机蓝牙广播网关基础支持 |

> **说明**：修改加载项设置页参数后需重启加载项才会重新生成 `/data/hub.yaml`；而 `:18088/identity` 面板内全部 7 大模块参数支持**保存即热重载**。

---

### 3. 方式二：Linux / ARM 盒子 Docker 部署（N1 / 树莓派 / Armbian / OpenWrt / x86_64）

#### 使用 Docker Compose（推荐）

```sh
git clone https://github.com/elvin-li/xiaomihub.git
cd xiaomihub
docker compose -f docker-compose.linux.yml up -d
```

#### 或直接使用 `docker run`

```sh
docker run -d \
  --name xiaomihub \
  --restart unless-stopped \
  --network host \
  --memory 256m \
  -v ./data:/data \
  ghcr.io/elvin-li/xiaomihub:latest
```

> **关于宿主机蓝牙**：如果容器宿主机有内置或 USB 蓝牙适配器并希望直接扫描 `0xFE95` / 直连 `0x1828`，可额外挂载 `-v /run/dbus:/run/dbus:ro` 并按需加回蓝牙权限；**若宿主机完全无蓝牙适配器（或跑在无蓝牙 NAS/VM 上）**，无需折腾蓝牙直通——直接给家里 1 台以上 ESP32（或大金 `BRY88AB151K`）刷标准 ESPHome `bluetooth_proxy`，并在 `:18088/identity` 的「蓝牙网关」填入代理 IP 即可。

完整 `XH_*` 环境变量请参照仓库根目录 [`docker-compose.linux.yml`](../docker-compose.linux.yml)：

| 变量 | 默认值 | 说明 |
| --- | --- | --- |
| `XH_LAN_IP` | 自动探测 | 本机主局域网 IPv4（留空自动探测） |
| `XH_PRODUCTION_HOST` | `192.168.1.1` | 主中枢 / CAP 回退 IP |
| `XH_PRODUCTION_DID` | `0` | 生产主路由 DID 保护值 |
| `XH_MIWIFI_HOSTNAME` | `MiWiFi-RD08-0000` | 独立 mDNS 主机名 |
| `XH_GEEK_PORT` / `XH_LUCI_PORT` / `XH_MQTT_PORT` | `18086` / `18088` / `18883` | 对应服务端口（极客版与 MQTT 填 `0` 可关闭） |
| `XH_ENABLE_SECONDARY` / `XH_ENABLE_MDNS` / `XH_ENABLE_MIWIFI_MDNS` | `true` | 备中枢链路、mDNS 跟踪与独立主机名广播 |
| `XH_ENABLE_MIIO_UDP` / `XH_ENABLE_MQTT_SPLICE` | `true` | miIO UDP `54321` 与 MQTT TLS 透传 |
| `XH_ENABLE_MESH_RE` / `XH_ENABLE_CLOUD_OT` | `false` | WHC Mesh 接入与小米云 OT（默认安全关闭） |
| `XH_OFFLINE` | 未设置 | 设为 `1` 时作为全局最高优先级离线屏障，静默所有主动外连 |

---

### 4. 方式三：macOS Apple Silicon 原生 `container` 方案

适合使用 macOS 原生 `container` CLI 运行去壳完整官方中枢包（`2 CPU / 200 MiB`，备中枢零 `qemu-arm` 常驻 4 进程，实测约 `41 MiB PSS`）：

1. 复制基准配置 `hub.yaml` 到被 `.gitignore` 忽略的 `hub.local.yaml`：
   ```sh
   cp hub.yaml hub.local.yaml
   ```
   编辑 `hub.local.yaml`，填写本机局域网 IP、生产主中枢 IP/DID 保护值与私有参数。
2. 一键拉起容器与宿主机轻守护 `apple-hostd`：
   ```sh
   ./scripts/apple-up.sh up
   ```
   `apple-up.sh` 会自动初始化 `data/local/unihome-link.json`（默认开启 `127.0.0.1:18089`），并由 `apple-hostd` 负责 macOS 原生 mDNS 协商与故障切换、CoreBluetooth BLE/Mesh 2.0 扫描桥接、UDP/TCP 环回转发与 OTA 触发。
3. 常用运维命令：
   ```sh
   ./scripts/apple-up.sh status        # 查看容器、apple-hostd、角色协商与运行状态
   ./scripts/apple-up.sh logs          # 查看容器与 supervisor 日志
   ./scripts/apple-up.sh hostd         # 仅重启宿主机 apple-hostd（不中断容器）
   ./scripts/apple-up.sh hostd-log -f  # 实时跟踪宿主机守护 RAM 日志
   ./scripts/apple-up.sh rebuild       # 重建 xiaomihub-apple:local 镜像并重启
   ./scripts/apple-up.sh down          # 停止并清理容器与守护进程
   ```

---

### 5. 端口与防火墙清单

| 端口 / 路径 | 协议 | 用途 |
| --- | --- | --- |
| `18088/tcp` | HTTP | Web 门户 `/`、一体化控制台 `/identity` 与 LuCI 兼容接口 |
| `18089/tcp` & `/tmp/xiaomihub/link.sock` | 二进制长连接 | **UniHome Link v1** 本地直连通道（在控制台启用） |
| `18086/tcp` | HTTP / WS | 内置原生极客版 Web UI 与 `/centrallinkws/` 服务 |
| `18883/tcp` | TLS | 备中枢透传至主中枢 `:18883`；升主接管时对外服务 |
| `54321/udp` | UDP | miIO 局域网发现与本地握手 |
| `5353/udp` | mDNS | 监听 `_miot-central._tcp.local.` 主中枢并广播独立 `MiWiFi-*` |
| `784/tcp` | TCP | 可选 WHC Mesh RE `tbus` 服务（受 `cab_meshd_join` 门控） |

---

### 6. 升级、备份与卸载

- **升级**：HAOS 加载项在商店直接点击更新；Docker 执行 `docker compose -f docker-compose.linux.yml pull && docker compose -f docker-compose.linux.yml up -d`；macOS 执行 `git pull && ./scripts/apple-up.sh rebuild`。
- **备份**：核心状态保存在持久化卷 `./data/`（HAOS 为 `/data/`）及 `identity/current/`（均含密钥，注意加密保存与权限 `0600`）。
- **卸载**：HAOS 在加载项详情页卸载；Docker 执行 `docker compose -f docker-compose.linux.yml down`；macOS 执行 `./scripts/apple-up.sh down`。

---

## English Deployment Guide

### 1. System Requirements

* **Architectures**: `aarch64` / `arm64`, `armv7`, `amd64`.
* **Memory**: ~`27 MB` in pure-native sidecar mode; ~`41 MB PSS` in secondary mode (`v0.6.0` major reverse-engineered zero-`qemu-arm` native central pack + in-process broker across 4 resident processes; `200–256 MB` container limit recommended, with automatic ABI-adaptive & primary fallback).
* **Network**: Must share the Layer-2 LAN with your primary Xiaomi Central Hub (`host_network: true` / `--network host`).

### 2. Deployment Options

1. **HAOS Add-on (Recommended)**: Add repository `https://github.com/elvin-li/xiaomihub`, install **XiaomiHub**, optionally copy your own `miio_client` / `armv7_image.tar` into `/share/xiaomihub/`, start, and open `http://<HAOS-IP>:18088/identity`.
2. **Linux Docker**: Run `docker compose -f docker-compose.linux.yml up -d` (see all `XH_*` environment variables above).
3. **macOS Apple Silicon `container`**: Copy `hub.yaml` to `hub.local.yaml` and run `./scripts/apple-up.sh up`.
