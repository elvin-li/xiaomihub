# XiaomiHub (HAOS Add-on)

小米中枢备网关与容灾接管加载项（纯原生侧车模式约 **27 MB** 内存；加载完整去壳官方 `central_software_pack` 后约 **95 MB** PSS 内存），支持 **aarch64 / armv7 / amd64**。
内置主中枢自动协商、官方实时主备同步（`fileSync` 按需唤醒 `rsync` + `hotDataSync`）与独立主中枢故障接管、小米 BLE 广播及 Mesh 2.0 GATT Proxy 网关、Home Assistant MQTT 自动发现、零 nginx 原生极客版 Web UI 与身份配置面板。

## 安装步骤

1. 在 Home Assistant 中进入 **设置 → 加载项 → 加载项商店 → 右上角菜单 → 仓库**，添加：
   `https://github.com/elvin-li/xiaomihub`
2. 刷新后安装 **XiaomiHub (小米中枢备网关)**。
3. 在「配置」页按需调整端口（默认 `18086` 极客版、`18088` 身份面板、`18883` 中枢 TLS 透传），点击启动。
4. 浏览器打开 `http://<你的HAOS-IP>:18088/identity`，导入你自己的**备用**小米路由器身份信息（切勿导入正在服役的主路由 DID）。

## 可选：启用真实小米云 OT 与官方中枢包 OTA

出于版权与隐私安全，本公开镜像**不包含**任何小米私有二进制文件或固件包。如需连接小米云 OT 或接收中枢软件包 OTA，请自行从你合法拥有的小米路由器提取文件并放入 HAOS 的 Samba 共享目录 `/share/xiaomihub/`：

- `/share/xiaomihub/miio_client`：与你的 HAOS CPU 架构匹配的 `miio_client`（如 `aarch64` 或 `armv7` musl 版本），并在配置中开启 **启用小米云 OT 在线**。
- `/share/xiaomihub/armv7_image.tar`：中枢软件包 rootfs 归档（首次启动自动解包至持久化 `/data/miot_rootfs`，后续收到官方 OTA 时自动在 `/data` 原地验签解包并重启生效）。

## 安全说明

- 所有竞争性主中枢开关（`allow_primary`、`allow_production_identity`、`mosquitto_18883`）在配置生成器中默认强制关闭，不会抢占家里现有的主中枢。
- 备模式下仅监听 mDNS `_miot-central._tcp.local.` 进行主中枢自动协商，绝不向外广播竞争性的中枢服务记录。
