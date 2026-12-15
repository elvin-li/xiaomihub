# XiaomiHub 常见问题解答 / FAQ & Troubleshooting

这里汇总了部署、主备切换、极客版、蓝牙/Mesh 2.0 与 UniHome Link 对接中的高频疑问与排查方法。

---

## 一、定位与选型

### 1. 我同时看到了 XiaomiHub、UniHome、ESPHome Xiaomi Mesh 和 BE6500 Panel，它们是什么关系？
- **[XiaomiHub](https://github.com/elvin-li/xiaomihub)**（本仓库）：小米中枢备网关、容灾接管与极客版服务，同时充当纯本地 BLE / Mesh 2.0 网关；
- **[UniHome](https://github.com/elvin-li/unihome)**：Home Assistant 全屋多生态控制台；接入 XiaomiHub 的 `:18089` Link-TCP 后可获得 `<2 ms` 本地状态推送与容灾路由；
- **[ESPHome Xiaomi Mesh](https://github.com/elvin-li/esphome-xiaomi-mesh)**：如果你不需要小米中枢容灾与极客版，只想在 HA 里用 ESP32 蓝牙代理直连蓝牙 Mesh 设备，用它或 UniHome 即可；
- **[BE6500 Panel](https://github.com/elvin-li/be6500-panel)**：小米 BE6500 路由器的网页运维面板，可在路由器端把原厂小米中枢 Docker 拆包为 `runc` 节省 50–70 MB 内存；XiaomiHub 则可作为这台路由器在 HAOS / Linux / Mac 上的**热备与容灾中枢**。

### 2. 手头没有闲置的小米路由器，还能使用 XiaomiHub 吗？
**完全可以。** 请使用 **路径 A（纯离线本地模式）**：在 `:18088/identity` 的「离线模式与本地密钥」开启纯离线模式与「离线独立升主」，再用米家扫码一次性提取账号的 BLE/Mesh 密钥（用后即焚不留云端 Token），即可搭配本机蓝牙或 ESP32 代理独立运行本地 BLE/Mesh 2.0 网关与 HA MQTT / UniHome Link。

### 3. 为什么严禁导入正在服役的生产主路由器 DID？
同一个路由器 DID 在小米云端和局域网 mDNS 中只能对应一台物理设备。如果把正在服役的主路由 DID 导入备机并开启在线通信，会导致云端会话互相踢下线、主路由绑定的设备异常掉线甚至主中枢失灵。面板和配置生成器已内置 `XH_PRODUCTION_DID` / `production_did` 硬拦截，请务必只导入**闲置备用**设备的身份或走路径 A 离线模式。

### 4. 公开镜像为什么不包含 `miio_client` 和 `armv7_image.tar`？不放这两个文件能用吗？
出于版权与合规限制，本仓库及 GHCR 公开镜像**绝不包含**任何小米私有固件或二进制文件。
- **不放这两个文件**：仍可使用完整的纯原生侧车模式（~27 MB 内存），包含纯离线模式、米家扫码提取密钥、MiBeacon 扫描解密、BLE Mesh 2.0 GATT Proxy、ESP32 代理池、UniHome Link `:18089`、HA MQTT 自动发现与基础面板功能；
- **放入自备文件**：经 `v0.6.0` 重大逆向去壳重构后，备中枢模式以纯 Python 原生替代 `property_service`、`hotdatasync_secondary`、`central_service` 并内置进程内 `LocalMipsBroker`，实现 **零 `qemu-arm` 与零 `mosquitto` 子进程**（常驻 4 进程仅约 `40.59 MiB PSS`）；如果未来官方 OTA 升级改变了二进制 ABI 或本机故障接管升为主中枢，启动前 ELF/符号 ABI 探测与升主路径会自动回退官方组件，完整保留云端与本地 OTA 升级能力。
- **排障开关**：如需临时关闭特定原生去壳组件进行对比排查，可通过环境变量（如 `XH_NATIVE_PROPERTY_SERVICE=0`、`XH_NATIVE_HOTDATASYNC=0`、`XH_NATIVE_CENTRAL_SERVICE=0`、`XH_NATIVE_MIPS_BROKER=0`）细粒度回退至官方进程或 `mosquitto`。

---

## 二、控制台、权限与极客版

### 5. 打开 `http://<IP>:18088/identity` 保存配置时提示要密码，密码是什么？
当你从非本机回环地址（如局域网另一台电脑）或端口映射环境保存修改时，面板会要求输入管理员密码解锁以防止局域网未授权篡改。默认密码定义在仓库 `hub.yaml` 的 `identity.default_admin_password` 字段中（默认 `XiaomiHub`）。

### 6. 访问 `:18086` 极客版页面连不上、白屏或总弹出 6 位连接码怎么办？
1. 确认配置中 `geek_ui_port`（Docker `XH_GEEK_PORT`）未设为 `0` 且端口未被占用；
2. 确认已开启或同步过官方极客版前端资源（`XH_ENABLE_SECONDARY=true` 接入主中枢时会自动同步并持久化缓存极客版资源）；
3. 若每次打开都提示输入 6 位连接码，进入 `:18088/identity` → **「离线模式与本地密钥」**，点击一键读取本地 6 位连接码，或直接开启 **`geek_auto_login`** 由本地 MIPS 自动完成 EC-JPAKE 登录。

---

## 三、蓝牙网关、Mesh 2.0 与 UniHome Link

### 7. 容器宿主机没有蓝牙硬件（比如 NAS 或普通虚拟机），还能用 XiaomiHub 管蓝牙设备吗？
**可以。** XiaomiHub 原生支持接入最多 **16 台标准 ESPHome Bluetooth Proxy（`:6053` 明文及 Noise PSK）** ESP32 节点（包括刷了固件的 [大金空气检测仪 BRY88AB151K](https://github.com/elvin-li/esphome-daikin-bry88ab151k)）。无需宿主机蓝牙或 `bleak`，在 `:18088/identity` → 「蓝牙网关」开启 ESP32 分布式蓝牙代理并填入节点 IP 即可。

### 8. UniHome 连接 `:18089` 后，为什么部分 Mesh 子设备显示只读或返回 `ERR_READONLY`（`-4003`）？
这是刻意设计的防抢占保护。当工作模式为 `auto` 且局域网主中枢健康在线时，XiaomiHub 会自动处于备蓝牙网关角色（`mips_bridge.role == 2`），主动把 Mesh 子设备设为只读并返回 `ERR_READONLY`（`-4003`），让 UniHome 无缝走主中枢发控；只有当本机切换为 `parallel`、离线升主，或主中枢故障接管且 GATT Proxy 就绪时，才会开放本地 Mesh 直控。如果关闭了 Mesh 开关，XiaomiHub 会自动清理 Mesh 子设备但保留普通 BLE 传感器。

### 9. 蓝牙网关的 `auto`、`central_slave`、`parallel` 三种模式怎么选？
- **`auto`（推荐）**：有主中枢时协同作从网关，主中枢离线自动切平行网关；
- **`central_slave`**：始终只作主中枢从网关；
- **`parallel`**：脱离主中枢从网关队列（向主中枢上报 `gateway_flag: 0` 退网），完全独立平行控制本地已导入密钥的蓝牙与 Mesh 设备。

### 10. 开启 UniHome Link 后 UniHome 连不上 `18089` 端口怎么办？
1. 进入 `:18088/identity` → **「UniHome Link」**，确认服务已启用；
2. 如果跨容器或跨主机连接，检查监听地址是否已设为 `0.0.0.0`（设为 `127.0.0.1` 仅允许同机回环连接）；
3. 若启用了 HMAC-SHA256 认证，核对 UniHome 侧填写的共享密钥与面板一致；
4. 检查实时统计中的「已连客户端数」与「已注册设备数」。

---

## 四、网络、安全与运行排障

### 11. 多网卡主机（如装了 Docker / Tailscale / WireGuard）日志显示绑错了局域网 IP 怎么办？
XiaomiHub `detect_lan_ip()` 会自动跳过 `docker*`、`tun*`、`wg*`、`tailscale*` 及 `100.64.0.0/10` 等虚拟网段；如果机器仍有多个物理局域网网卡，请在 HAOS 加载项选项 `lan_ip` 或 Docker 环境变量 `XH_LAN_IP` 中手动指定正确的局域网 IPv4。

### 12. 环境变量 `XH_OFFLINE=1` 和管理面板里的「纯本地离线模式」有什么区别？
- **面板「纯本地离线模式」**：热开关，停止 `miio_client` 与云端上报，但保留局域网本地发现与控制，支持随时在网页切回在线模式；
- **环境变量 `XH_OFFLINE=1`**：全局最高优先级离线屏障（通常用于单元测试或严格隔离环境），设置后所有对外及局域网主动外连全部锁定在回环地址或静默状态。

### 13. 与主路由 WHC `cab_meshd` 通信使用 `ssl.CERT_NONE` 安全吗？
由于小米路由器固件内置设备自签证书没有公共 CA 信任链，XiaomiHub 与官方固件一致采用 `ssl.CERT_NONE`（`@SECLEVEL=0`）建立加密通道，并通过**载荷层共享 `hmac_seed` 完成双向身份认证**，同时对 `wrap_socket` 和 `do_handshake()` 施加严格超时上限防止无限期阻塞。仅当你显式开启 `enable_mesh_re` / `cab_meshd_join` 时才会触发。

### 14. 端口 `18086`、`18088`、`18883` 与宿主机已有服务冲突怎么解决？
HAOS 可在加载项配置页修改 `geek_ui_port`、`luci_port`、`mqtt_lan_port`（将 `geek_ui_port` 或 `mqtt_lan_port` 设为 `0` 可直接关闭对应服务）；Docker 可通过 `XH_GEEK_PORT`、`XH_LUCI_PORT`、`XH_MQTT_PORT` 调整。

### 15. 如何安全运行本地离线测试与导出脱敏诊断？
- **一键复制脱敏诊断**：在 `:18088/identity` 顶部运行总览条点击「复制脱敏诊断」，会自动遮蔽所有密钥后复制到剪贴板；
- **运行仓库离线测试**（全程零网络触碰）：
  ```sh
  sh scripts/test.sh          # Python 单元测试（4,020+ 用例）
  bash scripts/test-shell.sh  # Shell 与 CLI 门控测试（3,950+ 断言）
  bash scripts/test-init.sh   # 初始化与角色策略测试（1,110+ 断言）
  ```
