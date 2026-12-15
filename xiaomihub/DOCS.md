# XiaomiHub 小米中枢备网关

XiaomiHub 是运行在 Home Assistant OS 上的小米中枢**备网关、容灾网关与本地蓝牙/Mesh 2.0 接入网关**。平时被动接入局域网内现有的主中枢，同时提供 MiBeacon 蓝牙广播解密、BLE Mesh 2.0 GATT Proxy 本地直控、**UniHome Link (`link-tcp`)** 原生二进制直连以及 Home Assistant MQTT 自动发现。

单进程 Python 3 运行时，经 `v0.6.0` **重大底层逆向去壳与三阶段架构重构**：纯原生侧车模式约 **27 MB** 内存；放入自备完整官方 `central_software_pack` 后，备中枢模式以纯 Python 原生实现 `property_service`（Android 共享内存协议）、`hotdatasync_secondary`、`central_service` 与进程内 `LocalMipsBroker`，实现 **零 `qemu-arm`** 与 **零 `mosquitto` 子进程**（常驻仅 4 进程约 **41 MB PSS**），支持主备实时同步（`fileSync` + `hotDataSync`）、主中枢离线自动接管，并在固件升级 ABI 变动或升主时自动回退官方二进制，完整保留云/本地 OTA 升级能力。

![XiaomiHub 中枢网关结构与工作原理](https://raw.githubusercontent.com/elvin-li/xiaomihub/main/docs/architecture.svg)

## 运行要求

- Home Assistant OS，支持架构 `aarch64`、`armv7` 或 `amd64`。
- 加载项使用宿主机网络（`host_network: true`），需与局域网主中枢处于同一二层网络。
- **两条适用路线二选一**：
  - **路径 A（无备用路由器）**：纯本地离线模式 + 离线独立升主 + 米家扫码一次性提取密钥；
  - **路径 B（主备容灾）**：一台**备用**小米路由器的身份信息（DID、token、`miot_key` 等）。**切勿**导入正在服役的主路由身份；如需真实小米云 OT 或官方中枢包同步，另需自备同架构 `miio_client` 与 `armv7_image.tar`（公开镜像不含任何小米私有二进制或固件）。

## 安装与首次使用

1. 点击下方按钮一键添加加载项仓库（或手动进入 Home Assistant **设置 → 加载项 → 加载项商店 → 右上角菜单 → 仓库**，添加 `https://github.com/elvin-li/xiaomihub`）：

   [![Open your Home Assistant instance and show the add add-on repository dialog with a specific repository URL pre-filled.](https://my.home-assistant.io/badges/supervisor_add_addon_repository.svg)](https://my.home-assistant.io/redirect/supervisor_add_addon_repository/?repository_url=https%3A%2F%2Fgithub.com%2Felvin-li%2Fxiaomihub)
2. 刷新商店并安装 **XiaomiHub (小米中枢备网关)**。
3. 启动加载项后，直接点击 HAOS 侧边栏「打开 Web UI」即可进入一体化中枢管理台 `http://<HAOS-IP>:18088/identity`（`http://<HAOS-IP>:18088/` 门户页同样提供跳转入口；极客版自动化面板位于 `http://<HAOS-IP>:18086`），按页面顶部的**快速部署向导**二选一完成初始化：
   - **路径 A（零备用路由器 / 纯离线主中枢）**：在「离线模式与本地密钥」开启纯离线与独立升主，点击「米家扫码提取密钥」，扫码获取 BLE `beaconkey` 与 Mesh 密钥后即焚凭据并本地接管。
   - **路径 B（闲置小米路由器 / 主备容灾）**：在配置页填好 `production_did` 后，将备用路由器身份写入管理台，并按需在 `/share/xiaomihub/` 放置自备 `miio_client` 与 `armv7_image.tar`。
4. 如配合 **[UniHome](https://github.com/elvin-li/unihome)** 使用：在 `:18088/identity` 的「UniHome Link」开启 `:18089`（或 `/tmp/xiaomihub/link.sock`），再在 UniHome 面板「高级 → 网关与中枢」填入即可获得亚毫秒级推送与热备接管。

## 网页与端口

加载项直接使用宿主机网络与端口：

| 端口 / 路径 | 用途 |
| --- | --- |
| `18086/tcp` | 内置原生极客版自动化面板与 `/centrallinkws/` 服务 |
| `18088/tcp` | 加载项默认 Web UI：网关门户页 `/`、一体化中枢管理台 `/identity` 与 LuCI 兼容接口 |
| `18089/tcp` & `/tmp/xiaomihub/link.sock` | **UniHome Link v1** 本地二进制直连通道（免 MQTT Broker，在 `:18088/identity` 开启与配置） |
| `18883/tcp` | 备中枢模式下自动透传至主中枢 `:18883`；升主接管时对外提供中枢 MQTT 服务 |
| `54321/udp` | miIO 局域网发现与本地握手 |
| `5353/udp` | mDNS 主中枢发现与独立 `MiWiFi-*` 主机名应答 |

## `:18088/identity` 管理面板说明

控制台提供 7 个核心模块，配置均支持**保存后热重载即时生效（无需重启加载项）**：

1. **身份**：导入或更新备用路由器身份信息，密钥以 `0600` 权限落盘且绝不回显。
2. **Mesh**：展示当前协商角色与 Mesh 状态，支持一键重置。
3. **蓝牙网关**：开启/关闭 `0xFE95` MiBeacon 被动扫描，配置本机蓝牙、ESP32 分布式蓝牙代理（ESPHome `:6053`，最多 16 台）以及 `auto / central_slave / parallel` 工作模式与 RSSI/保活/离线阈值。
4. **Mesh 2.0**：开启/关闭 BLE Mesh 1.0/2.0 GATT Proxy（`0x1828`），配置信号阈值、过滤规则与重连间隔。
5. **UniHome Link（`link-tcp` / Unix Socket）**：开启后 UniHome / Home Assistant 可通过 `127.0.0.1:18089` 或 `/tmp/xiaomihub/link.sock` 亚毫秒级接收 BLE/Mesh 状态与下发控制（自动融合 `devInfo.db` / `bt_service_rpc.db` 设备名与房间信息；当 GATT Proxy 断开或处于备蓝牙网关 `mips_bridge.role == 2` 时自动置只读并返回 `ERR_READONLY`，让 UniHome 无缝回退主中枢/云端；关闭 Mesh 时自动移除 Mesh 设备并保留 BLE 设备）。
6. **离线模式与本地密钥**：可选开启纯本地离线模式（停止 `miio_client` 与云端上报，并与在线模式严格隔离、支持随时热切回在线），支持**米家扫码一次性拉取蓝牙 `beaconkey` 与 Mesh 网络密钥**（用后即焚不留云端 Token）或粘贴 JSON / ESPHome YAML 离线导入、**极客版免输 6 位连接码自动登录**，以及从 `/data/` 或 `/share/xiaomihub/` 一键触发本地固件包更新（在线云端 OTA 同样完整保留）。
7. **HA MQTT**：可选开启标准 Home Assistant MQTT Auto-Discovery 与本地 Mesh 控制桥接。

> 注意：非回环或跨网段访问面板保存修改时，需先输入管理密码解锁（见 `hub.yaml` 的 `identity.default_admin_password`，默认 `XiaomiHub`）。

## 加载项配置选项（`options.json`）

选项名与默认值与 `config.yaml` 一致；无效的端口、IP、主机名或 DID 会自动回落到安全默认值：

| 选项 | 默认值 | 说明 |
| --- | --- | --- |
| `lan_ip` | `""` | 留空自动探测本机 IPv4；多网卡环境可手动指定 |
| `production_host` | `"192.168.1.1"` | 回退地址：mDNS 未发现主中枢或接入 WHC Mesh 时使用 |
| `production_did` | `""` | 可选（4–16 位数字）。填写现网主路由 DID 作为防误导入保护 |
| `miwifi_hostname` | `"MiWiFi-RD08-0000"` | mDNS 独立主机名（不可使用 `XiaoQiang` 开头） |
| `geek_ui_port` | `18086` | 极客版 Web UI 端口（填 `0` 关闭内置极客版服务） |
| `luci_port` | `18088` | LuCI 与 `/identity` 管理面板端口（1–65535） |
| `mqtt_lan_port` | `18883` | 到主中枢 `:18883` 的 MQTT TLS 透传端口（填 `0` 关闭） |
| `enable_secondary` | `true` | 启用 mTLS 备中枢接入（由官方选举决定主备切换与回退） |
| `enable_mdns_auto_negotiate` | `true` | 监听 `_miot-central._tcp.local.` 自动跟踪局域网主中枢 |
| `enable_miwifi_mdns` | `true` | 广播独立的 MiWiFi 主机名，不主动竞争 `_miot-central._tcp` |
| `enable_miio_udp` | `true` | 响应局域网 `54321/udp` miIO 发现请求 |
| `enable_mqtt_splice` | `true` | 按 `mqtt_lan_port` 透传至主中枢 |
| `enable_mesh_re` | `false` | 启用 WHC Mesh 节点接入（会改动现网 WHC 拓扑，默认关闭） |
| `enable_cloud_ot` | `false` | 启用小米云 OT（需在 `/share/xiaomihub/` 自备同架构 `miio_client`） |
| `enable_ble_gateway` | `false` | 启用蓝牙广播网关基础支持（需宿主机蓝牙可用并配合面板开关） |

> 修改上述加载项配置页选项后需重启加载项，启动时会重新生成 `/data/hub.yaml`；而 `:18088/identity` 面板内的身份、蓝牙、Mesh 2.0、UniHome Link 与 HA MQTT 参数均持久化保存在独立配置中且支持热生效。

## 可选：自备文件（`/share/xiaomihub/`）

出于版权与隐私保护，公开镜像**不包含**任何小米私有二进制或固件文件。如需启用完整官方能力，请将以下文件放入 HAOS 共享目录 `/share/xiaomihub/`：

- `miio_client`：与宿主机 CPU 架构匹配的 `miio_client`，并开启 `enable_cloud_ot`。首次启动自动复制到 `/data/tools/miio/`（已存在时不覆盖）。
- `armv7_image.tar`：官方中枢软件包 rootfs 归档。首次启动自动解包至 `/data/miot_rootfs`，后续官方 OTA 会在 `/data` 内原地验签应用。

## 安全说明

- **官方选举裁决**：加载官方中枢包时完全遵循官方 `central_service` 主备仲裁逻辑——主中枢在线时本机仅为备中枢且不竞争 `_miot-central._tcp.local.` 广播；仅主中枢不可达时接管，回归后交还。
- **强制隔离门控**：`allow_primary`、`allow_production_identity`、`mosquitto_18883` 由配置生成器强制写死为 `false`，杜绝新装节点劫持现网主中枢。
- **防冲突与脱敏**：身份面板严格拦截现网生产 DID 与生产主路由 IP；`token`、`miot_key`、`beaconkey` 等密钥以 `0600` 权限存储且绝不写入日志或回显到网页。

## 常见问题

| 现象 | 排查方向 |
| --- | --- |
| `/identity` 打不开 | 检查加载项是否运行中，端口是否与 `luci_port` 一致 |
| 保存配置提示要密码 | 非回环访问保存需要输入 `hub.yaml` 的 `identity.default_admin_password`（默认 `XiaomiHub`） |
| 多网卡日志 IP 错误 | 在配置页 `lan_ip` 手动填写正确的局域网 IPv4 |
| 端口冲突 | 修改 `geek_ui_port` / `mqtt_lan_port`（填 `0` 可关闭对应服务） |
| 极客版反复弹窗要 6 位码 | 在 `:18088/identity` 第 6 模块一键取码或开启 `geek_auto_login` 自动登录 |
| 云端 OT 未连接 | 确认 `/share/xiaomihub/miio_client` 架构正确且 `enable_cloud_ot` 已开启 |
| UniHome 连不上 `18089` | 在 `:18088/identity` 的「UniHome Link」卡片中确认服务已启用且监听地址（如 `0.0.0.0`）正确 |
| Mesh 子设备返回只读 | 主中枢在线且 `auto` 模式下处于备蓝牙网关（`role == 2`），属防抢占设计；可在需要独立直控时切至 `parallel` |

## 链接与许可协议

- 仓库主页：<https://github.com/elvin-li/xiaomihub>
- 详细安装与教程：[安装手册](https://github.com/elvin-li/xiaomihub/blob/main/docs/INSTALL.md) · [实战教程](https://github.com/elvin-li/xiaomihub/blob/main/docs/TUTORIAL.md) · [完整 FAQ](https://github.com/elvin-li/xiaomihub/blob/main/docs/FAQ.md)
- 更新记录：见加载项 **Changelog** 标签页或 [CHANGELOG.md](CHANGELOG.md)。
- 许可协议：Copyright (c) 2026 elvin-li. 本项目为**源码公开・仅限个人非商用原样自用（严禁商用、严禁修改）**（非开源软件），未经书面许可严禁任何商业用途、严禁修改代码或制作/运行修改版本，亦禁止复制及再分发，完整条款见 [LICENSE](LICENSE)。

## English Summary

XiaomiHub runs as a unified Xiaomi Central Hub & local BLE/Mesh gateway add-on on Home Assistant OS (`aarch64`, `armv7`, `amd64`). Following the `v0.6.0` major reverse-engineering de-shelling and 3-phase subpackage refactor, the secondary pack runs with **zero `qemu-arm`** and **zero `mosquitto` child processes** (~**41 MB PSS** across 4 resident processes, or ~**27 MB** in pure-native sidecar mode) via native `property_service`, `hotdatasync_secondary`, `central_service`, and an in-process `LocalMipsBroker`, with automatic ABI-adaptive fallback and full OTA compatibility. Click **Open Web UI** (`http://<HAOS-IP>:18088/identity`) to follow the built-in two-path onboarding guide: **Path A** (offline standalone primary via one-shot MiHome QR key sync, zero spare router needed) or **Path B** (import a **spare** router identity for HA/failover alongside your live primary router). Configure the BLE gateway, Mesh 2.0 GATT Proxy, UniHome Link (`:18089` / `/tmp/xiaomihub/link.sock`), and optional HA MQTT Discovery with live reload; open Geek UI at `:18086`. Place your own `miio_client` / `armv7_image.tar` under `/share/xiaomihub/` if needed for Cloud OT and official pack failover. See full guides at <https://github.com/elvin-li/xiaomihub/tree/main/docs>.

License: Copyright (c) 2026 elvin-li. Source-Available for personal non-commercial use of unmodified releases only — commercial use, modification, derivative works, and redistribution are strictly prohibited; see [LICENSE](LICENSE).
