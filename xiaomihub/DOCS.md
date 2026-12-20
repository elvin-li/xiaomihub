# XiaomiHub — Standby Xiaomi Central Hub & Local BLE/Mesh 2.0 Gateway

[English](#english) · [简体中文](#简体中文)

---

## English

**XiaomiHub** (`v0.6.5`) is a lightweight **standby Xiaomi Central Hub, automatic failover gateway, and local-first BLE / BLE Mesh 2.0 bridge** for **Home Assistant OS `2026.9.0+`**. It connects passively to an existing primary Xiaomi Central Hub on your LAN while providing MiBeacon decryption, BLE Mesh 2.0 GATT Proxy local control, **UniHome Link (`link-tcp`)** binary streaming, and **Home Assistant MQTT Auto-Discovery** (`2026.12` schema).

Running as a single-process Python 3 supervisor (`scripts/supervisor.py`), pure-native sidecar mode uses **~27 MB** RAM. When paired with a user-supplied `central_software_pack`, `v0.6.0+` clean-room Python replacements (`property_service`, `hotdatasync_secondary`, `central_service`, and in-process `LocalMipsBroker`) eliminate `qemu-arm` and `mosquitto` child processes in standby mode (**~40.59 MiB PSS** across 4 resident processes), with automatic ABI-adaptive fallback and full cloud/local OTA compatibility.

![XiaomiHub Architecture & How It Works](https://raw.githubusercontent.com/elvin-li/xiaomihub/main/docs/architecture_en.svg)

### Requirements

- Home Assistant OS (`2026.9.0+`) on `aarch64`, `armv7`, or `amd64`.
- Uses `host_network: true` (must share the Layer-2 LAN with your Xiaomi devices / primary hub).
- **Choose one path**:
  - **Path A (No spare router)**: Pure-local offline mode + standalone offline primary promotion + one-shot Xiaomi Home QR key sync across **all 7 regions** (`cn`, `de`, `us`, `sg`, `ru`, `in`/`i2`, `tw`), or JSON / ESPHome YAML import — zero proprietary files needed.
  - **Path B (Active/Standby failover)**: A **spare** Xiaomi router identity (DID, Token, `miot_key` — **never** import your live production router DID), plus optional arch-matched `miio_client` and `armv7_image.tar` copied from hardware you legitimately own (public images contain zero Xiaomi binaries).

### Installation & First-Time Setup

1. Click to add the repository (or add `https://github.com/elvin-li/xiaomihub` under **Settings → Add-ons → Add-on Store → ⋮ → Repositories**):

   [![Open your Home Assistant instance and show the add add-on repository dialog with a specific repository URL pre-filled.](https://my.home-assistant.io/badges/supervisor_add_addon_repository.svg)](https://my.home-assistant.io/redirect/supervisor_add_addon_repository/?repository_url=https%3A%2F%2Fgithub.com%2Felvin-li%2Fxiaomihub)
2. Refresh the store and install **XiaomiHub (小米中枢备网关)**.
3. Start the add-on and click **Open Web UI** (`http://<HAOS-IP>:18088/identity`; Geek UI runs at `http://<HAOS-IP>:18086`).
   - *UI Language Note*: Add-on configuration options are translated in English and Simplified Chinese; the `:18088/identity` Web Console currently renders in `zh-CN` (browser translation works well; see the [EN ↔ ZH Cheat Sheet](https://github.com/elvin-li/xiaomihub/blob/main/docs/TUTORIAL.md#3-18088identity-console-5-tabs-7-modules--en-zh-cheat-sheet)).
4. Follow the built-in onboarding cards for **Path A** (`离线模式与密钥`) or **Path B** (`身份与容灾`).
5. For **[UniHome](https://github.com/elvin-li/unihome)**: enable UniHome Link (`127.0.0.1:18089` or `/tmp/xiaomihub/link.sock`) on `:18088/identity` (remember: non-loopback binds such as `0.0.0.0` require a non-empty HMAC-SHA256 key since `v0.6.5`).

### Ports & Channels

| Port / Path | Purpose |
| --- | --- |
| `18086/tcp` | Built-in native Geek UI automation canvas & `/centrallinkws/` |
| `18088/tcp` | Default Web UI: gateway portal `/`, Web Console `/identity`, and LuCI API |
| `18089/tcp` & `/tmp/xiaomihub/link.sock` | **UniHome Link v1** binary stream (non-loopback TCP requires HMAC-SHA256 key) |
| `18883/tcp` | Spliced to primary `:18883` in standby; local central broker on failover |
| `54321/udp` | miIO LAN discovery and local handshake |
| `5353/udp` | mDNS primary tracking (`_miot-central._tcp.local.`) & dedicated `MiWiFi-*` hostname |

### `:18088/identity` Console (5 Tabs / 7 Hot-Reloading Modules)

All 7 modules hot-reload immediately without restarting the add-on (all mutating API calls require unlocking with the admin password; on first boot a random strong password is generated and persisted to `/data/identity/current/luci_password` with mode `0600`, or set via `LUCI_PASSWORD`. `LUCI_BIND` defaults to `127.0.0.1` unless explicitly overridden):

1. **Identity (`身份`)**: Import spare router identity (`0600`, never echoed). Rejects `100000001` & production DID/IP.
2. **Mesh (`Mesh`)**: Live WHC Mesh role & one-click reset.
3. **BLE Gateway (`蓝牙网关`)**: MiBeacon (`0xFE95`, default ON) host adapter + up to **16 ESPHome Bluetooth Proxies** (`:6053` plaintext or Noise PSK), `auto` / `central_slave` / `parallel` modes.
4. **Mesh 2.0 (`Mesh 2.0`)**: BLE Mesh 1.0/2.0 GATT Proxy (`0x1828`, default OFF), `k3(NetKey)` verification, optional `mesh_proxy_filter` substring match, and `0xFE95` provisioning.
5. **UniHome Link (`UniHome Link`)**: Native `v1` binary link (`:18089` / `link.sock`), `devInfo.db` enrichment, `ERR_READONLY` (`-4003`) guard when primary is online, `v0.6.5` `siid == 0` event dedup & `SUB` replay protection.
6. **Offline Mode & Local Keys (`离线模式与本地密钥`)**: Pure-local offline toggle, standalone offline primary promotion, 7-region QR extraction (`cn`/`de`/`us`/`sg`/`ru`/`in`/`i2`/`tw`, ephemeral cloud session), manual/JSON/YAML import, Geek UI 6-digit lookup & `geek_auto_login`, and local `ota_package.tar.xz` OTA.
7. **HA MQTT (`HA MQTT`)**: Standard Home Assistant MQTT Auto-Discovery (`2026.12` schema) & local control bridge.

### Add-on Configuration Options (`options.json`)

| Option | Default | Description |
| --- | --- | --- |
| `lan_ip` | `""` | Blank auto-detects primary IPv4 (skips virtual NICs & `100.64.0.0/10`); set on multi-NIC hosts |
| `production_host` | `"192.168.1.1"` | Fallback primary hub / CAP IP |
| `production_did` | `""` | Optional (4–16 digits). Live production router DID blocked by Identity tab |
| `miwifi_hostname` | `"MiWiFi-RD08-0000"` | Dedicated mDNS hostname (never starts with `XiaoQiang`) |
| `geek_ui_port` | `18086` | Geek UI port (`0` disables) |
| `luci_port` | `18088` | Management Console & LuCI port (`1–65535`; note HA Supervisor **Open Web UI** stays on `18088` under `host_network: true`) |
| `mqtt_lan_port` | `18883` | Primary hub `:18883` TLS splice port (`0` disables) |
| `enable_secondary` | `true` | Passive mTLS standby hub mode (official election governs promotion) |
| `enable_mdns_auto_negotiate` | `true` | Track `_miot-central._tcp.local.` primary hub |
| `enable_miwifi_mdns` | `true` | Advertise own `MiWiFi-*` hostname only |
| `enable_miio_udp` | `true` | Answer `54321/udp` miIO discovery |
| `enable_mqtt_splice` | `true` | Forward `mqtt_lan_port` to primary hub |
| `enable_mesh_re` | `false` | Join WHC Mesh as RE (advanced; modifies live WHC mesh) |
| `enable_cloud_ot` | `false` | Enable vendor Cloud OT (requires `/share/xiaomihub/miio_client`) |
| `enable_ble_gateway` | `false` | Enable base host MiBeacon BLE broadcast gate |

> Changing HAOS Add-on options regenerates `/data/hub.yaml` on restart; settings inside `:18088/identity` persist independently and hot-reload.

### Optional User-Supplied Files (`/share/xiaomihub/`)

Public images contain zero proprietary Xiaomi binaries. If using Path B or Cloud OT, place your own files from hardware you legitimately own in `/share/xiaomihub/`:
- `miio_client`: Arch-matched `miio_client` (copied to `/data/tools/miio/` when absent).
- `armv7_image.tar`: Official `central_software_pack` rootfs archive (extracted to `/data/miot_rootfs` on first boot).

### Security & Quick Troubleshooting

- **Security**: `allow_primary`, `allow_production_identity`, and `mosquitto_18883` are locked `false` by config generation; secrets and the auto-generated admin password are stored `0600` and never logged or echoed. `/share` is mounted read-only (`share:ro`).
- **Troubleshooting**:

| Symptom | Check |
| --- | --- |
| `/identity` unreachable | Verify add-on is running and check `luci_port` (`18088`) |
| Save asks for password | All configuration writes require a session token; read the generated password from `/data/identity/current/luci_password` (`0600`) or set `LUCI_PASSWORD` |
| Wrong IP detected | Set `lan_ip` explicitly on multi-NIC hosts |
| UniHome Link 400 on `0.0.0.0` | `v0.6.5+` requires a non-empty HMAC-SHA256 `key` for non-loopback TCP |
| Mesh devices read-only (`-4003`) | Expected in `auto` mode while primary is online (`role == 2`); switch to `parallel` if independent control is desired |
| Geek UI asks for 6-digit code | Click 1-click passcode lookup or enable `geek_auto_login` under `离线模式与密钥` |

### Links & License

- Repository: <https://github.com/elvin-li/xiaomihub>
- Full Guides: [Install Guide](https://github.com/elvin-li/xiaomihub/blob/main/docs/INSTALL.md) · [Tutorials](https://github.com/elvin-li/xiaomihub/blob/main/docs/TUTORIAL.md) · [FAQ](https://github.com/elvin-li/xiaomihub/blob/main/docs/FAQ.md) · [CHANGELOG.md](CHANGELOG.md)
- License: Copyright (c) 2026 elvin-li. **Source-Available for Personal Non-Commercial Use Only (No-Modification)** — commercial use, any modification, derivative works, and redistribution are strictly prohibited; see [LICENSE](LICENSE).

---

## 简体中文

**XiaomiHub**（`v0.6.5`）是运行在 **Home Assistant OS `2026.9.0+`** 上的小米中枢**备网关、自动容灾网关与纯本地蓝牙 / BLE Mesh 2.0 接入网关**。平时静默接入局域网主中枢，同时提供 MiBeacon 蓝牙广播解密、BLE Mesh 2.0 GATT Proxy 本地直控、**UniHome Link (`link-tcp`)** 原生二进制直连以及 **Home Assistant MQTT 自动发现**（对齐 `2026.12` Schema）。

单进程 Python 3 运行时（`scripts/supervisor.py`）：纯原生侧车模式约 **27 MB** 内存；放入自备完整官方 `central_software_pack` 后，`v0.6.0+` 原生实现 `property_service`、`hotdatasync_secondary`、`central_service` 与进程内 `LocalMipsBroker`，实现**零 `qemu-arm` 与零 `mosquitto` 子进程**（常驻 4 进程约 **40.59 MiB PSS**），支持实时同步、自动升主接管、ABI 自适应回退与完整云/本地 OTA 能力。

![XiaomiHub 中枢网关结构与工作原理](https://raw.githubusercontent.com/elvin-li/xiaomihub/main/docs/architecture.svg)

### 运行要求

- Home Assistant OS（`2026.9.0+`），支持架构 `aarch64`、`armv7`、`amd64`。
- 使用宿主机网络（`host_network: true`），需与小米设备及主中枢处于同一二层局域网。
- **两条适用路线二选一**：
  - **路径 A（无备用路由器）**：纯本地离线模式 + 离线独立升主 + **全球 7 区**（`cn`/`de`/`us`/`sg`/`ru`/`in`/`i2`/`tw`）米家扫码一次性提密或 JSON/YAML 导入，零私有文件需求；
  - **路径 B（主备容灾）**：一台**备用**小米路由器身份（**切勿**导入现网主路由 DID），按需从合法自用设备自备同架构 `miio_client` 与 `armv7_image.tar`（公开镜像不含任何小米私有二进制）。

### 安装与首次使用

1. 点击下方按钮一键添加加载项仓库（或手动在 **设置 → 加载项 → 加载项商店 → `⋮` → 仓库** 添加 `https://github.com/elvin-li/xiaomihub`）：

   [![Open your Home Assistant instance and show the add add-on repository dialog with a specific repository URL pre-filled.](https://my.home-assistant.io/badges/supervisor_add_addon_repository.svg)](https://my.home-assistant.io/redirect/supervisor_add_addon_repository/?repository_url=https%3A%2F%2Fgithub.com%2Felvin-li%2Fxiaomihub)
2. 刷新商店并安装 **XiaomiHub (小米中枢备网关)**。
3. 启动后点击 **打开 Web UI** 进入 `http://<HAOS-IP>:18088/identity`（极客版位于 `http://<HAOS-IP>:18086`），按页面向导选择路径 A 或路径 B 完成初始化。
4. 如配合 **[UniHome](https://github.com/elvin-li/unihome)** 使用：在 `:18088/identity` 开启 `:18089` 或 `/tmp/xiaomihub/link.sock`（注：自 `v0.6.5` 起，监听 `0.0.0.0` 等非回环地址必须填写非空 HMAC-SHA256 共享密钥）。

### 网页与端口

| 端口 / 路径 | 用途 |
| --- | --- |
| `18086/tcp` | 内置原生极客版自动化面板与 `/centrallinkws/` |
| `18088/tcp` | 默认 Web UI：门户 `/`、控制台 `/identity` 与 LuCI 兼容接口 |
| `18089/tcp` & `/tmp/xiaomihub/link.sock` | **UniHome Link v1** 二进制直连通道（非回环 TCP 强制要求 HMAC 密钥） |
| `18883/tcp` | 备中枢透传至主中枢 `:18883`；升主接管时对外服务 |
| `54321/udp` | miIO 局域网发现与握手 |
| `5353/udp` | mDNS 主中枢跟踪与独立 `MiWiFi-*` 主机名应答 |

### `:18088/identity` 管理面板（5 页签 / 7 模块热重载）

所有写操作均需先使用管理密码解锁会话（首次启动自动生成强随机密码并写入 `/data/identity/current/luci_password`，权限 `0600`；亦可通过环境变量 `LUCI_PASSWORD` 指定；`LUCI_BIND` 默认绑定 `127.0.0.1`）：

1. **身份**：导入备用身份（`0600` 落盘，绝不回显），硬拦截 `100000001` 与生产 DID/IP。
2. **Mesh**：展示当前协商角色并支持一键重置。
3. **蓝牙网关**：MiBeacon（`0xFE95`，默认开启）本机蓝牙 + 最多 **16 台 ESPHome 代理**（`:6053` 明文/Noise PSK），支持 `auto` / `central_slave` / `parallel`。
4. **Mesh 2.0**：BLE Mesh 1.0/2.0 GATT Proxy（`0x1828`，默认关闭）、`k3(NetKey)` 校验、可选节点名称过滤（`mesh_proxy_filter`）与 `0xFE95` 安全配网。
5. **UniHome Link**：原生 `v1` 长连接（`:18089` / `link.sock`）、`devInfo.db` 融合、`role == 2` 防抢占 `ERR_READONLY`（`-4003`）及 `v0.6.5` `siid == 0` 去重与回放防护。
6. **离线模式与本地密钥**：纯本地离线热开关、离线独立升主、7 区扫码一次性提密（用后即焚）、手动/JSON/YAML 导入、极客版取码与 `geek_auto_login`、本地 `ota_package.tar.xz` OTA。
7. **HA MQTT**：标准 Home Assistant MQTT 自动发现（`2026.12` Schema）与本地直控桥接。

### 加载项配置选项（`options.json`）

| 选项 | 默认值 | 说明 |
| --- | --- | --- |
| `lan_ip` | `""` | 留空自动探测主局域网 IPv4；多网卡手动指定 |
| `production_host` | `"192.168.1.1"` | mDNS 未发现主中枢或 WHC Mesh 回退 IP |
| `production_did` | `""` | 可选（4–16 位数字），防误导入现网主路由保护 |
| `miwifi_hostname` | `"MiWiFi-RD08-0000"` | mDNS 独立主机名（不可使用 `XiaoQiang` 开头） |
| `geek_ui_port` | `18086` | 极客版端口（`0` 关闭） |
| `luci_port` | `18088` | 管理面板与 LuCI 端口（`1–65535`；`host_network: true` 下 HA 快捷按钮固定指向 `18088`） |
| `mqtt_lan_port` | `18883` | 到主中枢 `:18883` 的 MQTT TLS 透传端口（`0` 关闭） |
| `enable_secondary` | `true` | 启用 mTLS 备中枢接入与官方选举 |
| `enable_mdns_auto_negotiate` | `true` | 监听 `_miot-central._tcp.local.` 自动跟踪主中枢 |
| `enable_miwifi_mdns` | `true` | 仅广播独立 `MiWiFi-*` 主机名 |
| `enable_miio_udp` | `true` | 响应 `54321/udp` miIO 发现 |
| `enable_mqtt_splice` | `true` | 按 `mqtt_lan_port` 透传至主中枢 |
| `enable_mesh_re` | `false` | 启用 WHC Mesh 节点接入（高级，会改动现网拓扑） |
| `enable_cloud_ot` | `false` | 启用小米云 OT（需自备 `/share/xiaomihub/miio_client`） |
| `enable_ble_gateway` | `false` | 启用宿主机蓝牙广播网关基础门控 |

### 可选自备文件（`/share/xiaomihub/`，只读挂载 `share:ro`）

公开镜像**不包含**任何小米私有二进制。仅路径 B 或云端 OT 需从合法自用硬件提取以下文件放入 `/share/xiaomihub/`：
- `miio_client`：与宿主机架构匹配的 `miio_client`（首次自动复制到 `/data/tools/miio/`）。
- `armv7_image.tar`：官方中枢软件包归档（首次自动解包至 `/data/miot_rootfs`）。

### 链接与许可协议

- 仓库主页：<https://github.com/elvin-li/xiaomihub>
- 中文文档：[安装手册](https://github.com/elvin-li/xiaomihub/blob/main/docs/INSTALL.md#简体中文) · [实战教程](https://github.com/elvin-li/xiaomihub/blob/main/docs/TUTORIAL.md#简体中文) · [常见问题](https://github.com/elvin-li/xiaomihub/blob/main/docs/FAQ.md#简体中文) · [CHANGELOG.md](CHANGELOG.md)
- 许可协议：Copyright (c) 2026 elvin-li. 本项目为**源码公开・仅限个人非商用原样自用（严禁商用、严禁修改）**（非开源软件），未经书面许可严禁任何商业用途、严禁修改代码或制作/运行修改版本，亦禁止复制及再分发，完整条款见 [LICENSE](LICENSE)。
