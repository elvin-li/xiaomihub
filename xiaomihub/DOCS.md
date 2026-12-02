# XiaomiHub 小米中枢备网关

XiaomiHub 是运行在 Home Assistant OS 上的小米中枢**备网关**：被动接入局域网里现有的主中枢，并提供 BLE / Mesh 2.0 网关与 Home Assistant MQTT 自动发现。
纯原生侧车模式约 **27 MB** 内存；加载你自备的完整官方 `central_software_pack` 后约 **95 MB**（PSS），并支持主备实时同步（`fileSync` + `hotDataSync`）与独立主中枢故障接管。

## 要求

- Home Assistant OS，架构 `aarch64`、`armv7` 或 `amd64`。
- 加载项使用宿主机网络（`host_network`），需要与家里的小米中枢处于同一局域网。
- 一台**备用**小米路由器的身份信息（DID、token、miot_key 等）。**不要**使用正在服役的主路由身份。
- 可选：自行从你合法拥有的路由器提取的 `miio_client` 与 `armv7_image.tar`（见下文）。公开镜像不含任何小米私有二进制或固件。

## 安装

1. 进入 **设置 → 加载项 → 加载项商店 → 右上角菜单 → 仓库**，添加：
   `https://github.com/elvin-li/xiaomihub`
2. 刷新后安装 **XiaomiHub (小米中枢备网关)**。
3. 默认配置即可运行；需要改端口或开关时，在「配置」页调整（见下表），然后启动。

## 首次使用

1. 先在「配置」页把正在服役的主路由 DID 填进 `production_did`，身份面板会拒绝导入它，避免误导入后云端把主路由挤下线。
2. 启动后在日志里找到 `identity & LuCI panel ready on http://<IP>:<端口>/identity`。
3. 浏览器打开 `http://<HAOS-IP>:18088/identity`，导入**备用**路由器的身份信息。面板写入加载项的 `identity/current`；token 与密钥留空表示保持原值。
4. 打开 `http://<HAOS-IP>:18086` 查看极客版页面。

## 网页与端口

加载项直接使用宿主机端口：

| 端口 | 用途 |
| --- | --- |
| `18086`/TCP | 极客版 Web UI（加载项的 Web UI 入口指向此处） |
| `18088`/TCP | LuCI 兼容接口与身份面板 `/identity` |
| `18883`/TCP | 到主中枢 `:18883` 的 TLS 透传 |
| `54321`/UDP | miIO 局域网发现 |
| `5353`/UDP | mDNS 组播（监听主中枢广播，应答自己的 MiWiFi 主机名） |

## 配置选项

选项名与默认值与 `config.yaml` 一致。无效的端口、IP、主机名、DID 会回落到默认值。

| 选项 | 默认 | 说明 |
| --- | --- | --- |
| `lan_ip` | `""` | 留空则自动探测本机 IPv4；多网卡时可手动指定。填入无效地址按留空处理。 |
| `production_host` | `"192.168.1.1"` | 回退地址：mDNS 尚未发现主中枢或接入 WHC Mesh 时使用；留空或无效时用 192.168.1.1。 |
| `production_did` | `""` | 可选，4–16 位数字。填写正在服役的主路由 DID，身份面板将拒绝导入该 DID。 |
| `miwifi_hostname` | `"MiWiFi-RD08-0000"` | mDNS 使用的独立主机名：字母、数字、连字符，最长 63 位，不得以 XiaoQiang 开头，否则用默认值。 |
| `geek_ui_port` | `18086` | 极客版页面端口（默认 18086，填 0 关闭内置极客版服务）。 |
| `luci_port` | `18088` | 身份面板地址为 http://<HAOS-IP>:<端口>/identity（默认 18088，范围 1–65535）。 |
| `mqtt_lan_port` | `18883` | 将此端口的连接转发至自动协商出的主中枢 :18883（默认 18883；端口冲突时填 0 关闭）。 |
| `enable_secondary` | `true` | 通过 mTLS 接入局域网主中枢，平时作为「备中枢」。主备由官方选举决定：只有本机在局域网上看不到主中枢时（主中枢离线，或本机自己断网）才可能接管，主中枢回来后交还。 |
| `enable_mdns_auto_negotiate` | `true` | 监听 _miot-central._tcp.local. 并自动跟踪当前主中枢。 |
| `enable_miwifi_mdns` | `true` | 仅广播独立的 MiWiFi 主机名，不广播竞争性的 _miot-central._tcp 服务。 |
| `enable_miio_udp` | `true` | 响应局域网内 UDP 54321 的 miIO 发现请求，使 App 能发现本节点。 |
| `enable_mqtt_splice` | `true` | 按 mqtt_lan_port 转发至主中枢；关闭后等同于 mqtt_lan_port 填 0。 |
| `enable_mesh_re` | `false` | 加入会改动现网 WHC Mesh；仅在已导入独立备用机身份且熟悉 WHC Mesh 时开启。 |
| `enable_cloud_ot` | `false` | 需把与架构匹配的 miio_client 放到 /share/xiaomihub/miio_client。 |
| `enable_ble_gateway` | `false` | 被动扫描 0xFE95 MiBeacon 广播，解密后经云端 OT 上报（需同时启用小米云 OT）。 |

保存选项后重启加载项才生效。启动时 `options.json` 会重新生成 `/data/hub.yaml`，手工改动会被覆盖。

## 可选：自备文件

出于版权与隐私，公开镜像**不包含**任何小米私有文件。需要时把文件放进 HAOS 的共享目录 `/share/xiaomihub/`：

- `miio_client`：与你 CPU 架构匹配的 `miio_client`，同时开启 `enable_cloud_ot`。首次启动时复制到 `/data/tools/miio/`；目标已存在则不会覆盖。
- `armv7_image.tar`：中枢软件包 rootfs 归档。首次启动时复制并解包到持久化的 `/data/miot_rootfs`，之后收到官方 OTA 时在 `/data` 内原地验签解包并重启生效。

## 安全说明

- 主备切换用官方逻辑：加载了官方中枢软件包时，由官方 `central_service`（和小米云）决定本机是备中枢还是主中枢。平时它是备中枢；只有本机在局域网上看不到主中枢时（主中枢离线，或本机自己断网；看的是局域网 mDNS），官方选举才可能让本机接管；主中枢回来后，本机按官方逻辑交还，退回备中枢。
- 本机做备中枢时只监听 mDNS `_miot-central._tcp.local.`，不广播中枢服务记录；只有官方软件选本机为主中枢时，才按官方注册的内容广播，退回备中枢时撤回。
- `allow_primary`、`allow_production_identity`、`mosquitto_18883` 由配置生成器固定写为 `false`，也没有对应的加载项选项；它们只作用于旧的 compose 部署，不改变上面的官方选举。
- 身份面板拒绝导入生产 DID 与生产主机地址。切勿导入正在服役的主路由身份：云端出现重复 DID 会让真正的主路由掉线。
- `enable_mesh_re` 会改动现网 WHC Mesh，默认关闭；`enable_cloud_ot`、`enable_ble_gateway` 默认也是关闭。
- 密钥类内容（`beaconkey`、token 等）不写入日志。

## 常见问题

| 现象 | 处理 |
| --- | --- |
| `/identity` 打不开 | 确认加载项已启动，端口与 `luci_port` 一致；日志里会打印实际地址。 |
| 日志里的 IP 不对（多网卡） | 在 `lan_ip` 手填局域网 IPv4。自动探测失败时会回落到 `127.0.0.1`。 |
| 端口被占用 | 修改对应端口；`geek_ui_port` 与 `mqtt_lan_port` 填 `0` 即关闭该服务。 |
| 改了选项没有变化 | 重启加载项；启动时才会重新生成 `/data/hub.yaml`。 |
| 云 OT 没有连上 | 确认 `/share/xiaomihub/miio_client` 存在、架构匹配，且 `enable_cloud_ot` 已开启。 |
| 蓝牙网关没有数据 | `enable_ble_gateway` 默认关闭，且需要同时启用云 OT 与可用的宿主机蓝牙。 |

## 链接与许可协议

- 仓库与完整说明：<https://github.com/elvin-li/xiaomihub>
- 更新记录：见本加载项的 Changelog 页。
- 许可协议：Copyright (c) 2026 elvin-li. 本项目为**源码公开・仅限个人非商用原样自用**（非开源软件），未经书面授权禁止复制代码、修改衍生、再分发及任何商业用途（含预装硬件与收费代装），完整条款见仓库根目录 `LICENSE`。

## English summary

XiaomiHub is a **standby** Xiaomi central-hub gateway for Home Assistant OS. It joins your live primary hub passively, offers BLE / Mesh 2.0 and Home Assistant MQTT discovery. Install it from `https://github.com/elvin-li/xiaomihub`, open `http://<HAOS-IP>:18088/identity` and import the identity of a **spare** router, never the live one. The table above lists every option and its default. With your own `central_software_pack` it also supports primary/backup sync and failover, and the official election decides the roles: normally it is a backup hub; it takes over only when it can no longer see the primary hub on the LAN (the primary is off, or this box lost its own network), and hands back when that hub returns.
