# XiaomiHub 实战使用教程 / Tutorials

本文档覆盖 **路径 A（无备用路由纯本地中枢）**、**路径 B（闲置路由主备容灾）**、**极客版自动免密登录**、**ESP32 分布式蓝牙从网关** 与 **UniHome Link / HA MQTT 接入** 的完整实操步骤。安装方法见 [安装手册](INSTALL.md)，排查疑难见 [常见问题](FAQ.md)。

---

## 目录

1. [路径 A：零备用路由器，开启纯离线本地中枢（扫码提取密钥）](#1-路径-a零备用路由器开启纯离线本地中枢扫码提取密钥)
2. [路径 B：闲置小米路由器，主备同步与自动故障接管](#2-路径-b闲置小米路由器主备同步与自动故障接管)
3. [`:18088/identity` 管理解锁与 7 大模块热重载](#3-18088identity-管理解锁与-7-大模块热重载)
4. [极客版（`:18086`）一键读取 6 位连接码与自动免密登录](#4-极客版18086一键读取-6-位连接码与自动免密登录)
5. [蓝牙网关、Mesh 2.0 与 ESP32 分布式从网关协同](#5-蓝牙网关mesh-20-与-esp32-分布式从网关协同)
6. [对接 UniHome（Link-TCP `:18089`）与 Home Assistant MQTT](#6-对接-unihomelink-tcp-18089与-home-assistant-mqtt)
7. [双通道 OTA 更新与自备 UnQLite 配置库解密](#7-双通道-ota-更新与自备-unqlite-配置库解密)

---

## 1. 路径 A：零备用路由器，开启纯离线本地中枢（扫码提取密钥）

如果你手头没有多余的小米路由器，只想把 XiaomiHub 当作**纯本地蓝牙 / BLE Mesh 2.0 网关 + 独立中枢**：

1. 打开 `http://<IP>:18088/identity`，如果从非本机回环地址访问，保存修改时会提示输入管理密码（默认配置在 `hub.yaml` 的 `identity.default_admin_password`）。
2. 展开第 6 模块 **「离线模式与本地密钥」**：
   - 打开 **「纯本地离线模式」**（会立即停止 `miio_client` 与云端上报，并与在线模式严格隔离，可随时热切回）；
   - 开启 **「离线独立升主」**（自动生成本地 P-256 证书，无需外网仲裁）。
3. 点击 **「米家扫码一次性提取密钥」**：
   - 使用 **米家 App** 扫描屏幕上生成的二维码；
   - XiaomiHub 通过内置纯标准库 PNG 解析与 `RC4-drop1024` 加密接口，一次性拉取你账号下的全部 BLE `beaconkey`/`bindkey`、BLE Mesh `NetKey`/`AppKey`、设备单播地址及家庭房间目录，以 `0600` 权限落盘至 `offline-keys.json`；
   - **提取完成后立即销毁云端临时会话**，不在磁盘保留账号密码或持久云端 Token。
   - 也可以在同页直接粘贴 JSON 或 ESPHome `xiaomi_ble` YAML 离线导入。
4. 随后即可在 **「蓝牙网关」** 与 **「Mesh 2.0」** 模块打开本地或 ESP32 代理，实现 100% 断网本地运行。

---

## 2. 路径 B：闲置小米路由器，主备同步与自动故障接管

如果你家里有一台正在服役的主小米中枢（如 BE6500 / 中枢网关）和一台**闲置备用**的小米路由器：

1. **设置生产保护护栏**：在 HAOS 加载项配置页或 `docker-compose.linux.yml` 中，填入现网主路由的 `production_did` 与 `production_host`（这样控制台会硬性拒绝导入现网主路由身份，避免云端抢占）。
2. **准备备用身份与可选自备文件**：
   - 在 `:18088/identity` 第 1 模块 **「身份」** 填入**备用**路由器的 DID、Model、Vendor、MAC、Token、`miot_key` 与绑定状态（全部以 `0600` 原子写入 `identity/current/`，密钥不回显）。
   - 如需完整官方中枢包主备同步（`fileSync` + `hotDataSync`）及真正接管能力，从你合法拥有的备用路由器提取 `armv7_image.tar` 与 `miio_client` 放入 `/share/xiaomihub/`（HAOS）或 `./data/image/`、`./data/tools/miio/`（Docker）。
3. **观察主备仲裁与自动容灾**：
   - 平时主中枢在线时，XiaomiHub 静默作为**备中枢（Secondary）**通过 mDNS 跟踪主中枢，建立 mTLS 链路实时同步规则与数据，**不抢占 `_miot-central._tcp` 广播**；
   - 当主中枢断电或离线超过判定窗口时，按官方 `central_service` 仲裁逻辑自动升主接管；
   - 主中枢重新恢复上线后，XiaomiHub 自动交还主中枢角色，保证全屋极客版与本地自动化不中断。

---

## 3. `:18088/identity` 管理解锁与 7 大模块热重载

管理台采用单页聚合接口（`/api/bootstrap`），7 大模块全部支持**保存后热重载到 `scripts/supervisor.py` 内存，无需重启容器**：

| 模块 | 核心操作 |
| --- | --- |
| **1. 身份** | 导入/校验备用路由器身份信息（自动拦截 `100000001` 与已配置的生产 DID/IP） |
| **2. Mesh** | 查看当前 WHC Mesh 角色与接入状态，一键重置本地 Mesh 状态 |
| **3. 蓝牙网关** | 开关 `0xFE95` MiBeacon 扫描、配置本机蓝牙 / 最多 16 台 ESP32 代理、切换 `auto` / `central_slave` / `parallel` 三态模式、最小 RSSI 与离线超时 |
| **4. Mesh 2.0** | 开关 BLE Mesh 1.0/2.0 GATT Proxy（`0x1828`）、信号阈值、黑名单过滤与重连间隔，实时查看在线子节点与 PDU 收发数 |
| **5. UniHome Link** | 开关 `link-tcp`（默认 `18089`）/ Unix Socket（`/tmp/xiaomihub/link.sock`），设置绑定 IP（容器映射用 `0.0.0.0`，本机直连用 `127.0.0.1`）与可选 HMAC-SHA256 密钥 |
| **6. 离线与本地密钥** | 热切换纯离线模式、米家扫码提密、JSON/YAML 导入、离线升主、极客版取码/自动登录与本地 OTA |
| **7. HA MQTT** | 开关 Home Assistant MQTT 自动发现与反向控制桥接（Broker 地址、端口、TLS、主题前缀） |

---

## 4. 极客版（`:18086`）一键读取 6 位连接码与自动免密登录

XiaomiHub 内置原生 `/centrallinkws/` 极客版服务端（默认端口 `18086`），同时会自动持久化缓存极客版前端资源，确保彻底断网后仍可打开自动化画布：

1. 在浏览器打开 `http://<IP>:18086` 时，极客版需要输入 6 位连接码完成 EC-JPAKE 登录。
2. **手动快速查看**：在 `:18088/identity` → **「离线模式与本地密钥」** 点击一键读取本地 6 位连接码（直接通过本地 MIPS 总线查询 `autoWebConfig_service`）。
3. **开启自动免密登录（推荐）**：在同一模块开启 **`geek_auto_login`** 并保存。此后打开 `:18086` 首屏或遇到断线重连弹窗时，页面会自动在后台实时取码并完成 EC-JPAKE 握手登录，无需手工抄码。

---

## 5. 蓝牙网关、Mesh 2.0 与 ESP32 分布式从网关协同

### 5.1 接入分布式 ESP32 蓝牙代理（无宿主机蓝牙也能用）
1. 给房间内的 ESP32（或已刷机的大金 `BRY88AB151K`）刷入标准 ESPHome `bluetooth_proxy`（推荐同时带上 `xiaomi_mesh_adv` 组件支持 `0x2A` 广播直发）。
2. 在 `:18088/identity` → **「蓝牙网关」** 启用 ESP32 分布式蓝牙代理，添加最多 16 台节点 IP（默认 `:6053`）及可选 Noise PSK（保存后密钥以 `***` 脱敏回显）。
3. 打开 **「Mesh 2.0」** 开关，XiaomiHub 会自动从多个 ESP32 中择优建立 `0x1828` GATT Proxy 长连接并对齐小米 `0x038F` 11 字节读写帧。

### 5.2 三种蓝牙工作模式（`auto` / `central_slave` / `parallel`）如何选择
- **`auto`（默认推荐）**：自动感知主中枢状态——主中枢在线（`mips_bridge.role == 2`）时作为分布式从网关协同工作；主中枢离线或无主中枢时自动切换为平行网关直接服务本地控制。
- **`central_slave`**：强制作为小米中枢从网关运行。
- **`parallel`**：主动向主中枢上报 `gateway_flag: 0` 退网，独立平行接收和直控全屋蓝牙与 Mesh 设备（例如配合离线密钥纯本地接管）。

---

## 6. 对接 UniHome（Link-TCP `:18089`）与 Home Assistant MQTT

### 方式一：对接 UniHome（UniHome Link v1，零 MQTT Broker，亚毫秒级）
1. 在 XiaomiHub `:18088/identity` → **「UniHome Link」** 启用服务：
   - 若 UniHome 与 XiaomiHub 跑在同一台宿主机/HAOS，推荐保持 `127.0.0.1:18089` 或启用 Unix Socket `/tmp/xiaomihub/link.sock`；
   - 若跨机器访问，将监听地址改为 `0.0.0.0`，建议配置 HMAC-SHA256 共享密钥。
2. 在 **UniHome 面板 → 高级 → 网关与中枢** 填入 XiaomiHub 的 Link 地址与端口（或 Socket 路径）。
3. **防抢占设计**：当本机 GATT Proxy 断开或处于备蓝牙网关模式（`role == 2`，主中枢在线）时，XiaomiHub 会自动将 Mesh 子设备置为只读并返回 `ERR_READONLY`（`-4003`），让 UniHome 无缝回退走主中枢通道；当主中枢离线接管时立刻无缝放开本地读写。

### 方式二：独立对接 Home Assistant MQTT 自动发现
若未使用 UniHome，可在 `:18088/identity` → **「HA MQTT」** 填入 Mosquitto Broker 的 IP、端口与认证信息并启用，XiaomiHub 会按 Home Assistant `2026.12` Schema 自动发布全部蓝牙传感器与 Mesh 开关/灯具实体。

---

## 7. 双通道 OTA 更新

- **双通道 OTA**：
  - 在线模式下完整保留官方 `miIO.ota_central` 按需验签升级；
  - 断网/本地测试可将升级包 `ota_package.tar.xz` 放入 `/data/` 或 HAOS `/share/xiaomihub/`，然后在 `:18088/identity` 第 6 模块点击一键触发本地原子更新。
