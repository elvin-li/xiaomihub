# XiaomiHub Native — Single-Binary Rust Xiaomi Central Hub & BLE/Mesh 2.0 Gateway

[English](#english) · [简体中文](#简体中文)

---

## English

**XiaomiHub Native (`0.9.32`)** is an ultra-lean **single-binary Rust** Home Assistant OS `2026.9.0+` App (`~14 MB RAM`, `~4.6 MB` stripped binary, `aarch64` / `amd64` / `armv7`) — zero Python, zero `qemu-arm`, zero external `mosquitto` / `stunnel` / `nginx`, and **zero proprietary Xiaomi binaries required**.

> Both `xiaomihub_native` and the canonical `xiaomihub` App Store entries run the identical `0.9.32` Native Rust image. The legacy Python container edition (`v0.6.6`) stays preserved on the [`main` branch](https://github.com/elvin-li/xiaomihub/tree/main).

![XiaomiHub Native Single-Binary Rust Architecture](https://raw.githubusercontent.com/elvin-li/xiaomihub/native/docs/architecture.svg)

### Quick Start

1. Add `https://github.com/elvin-li/xiaomihub` in Home Assistant **Settings → Apps → App Store → ⋮ → Repositories** (or click below):

   [![Open your Home Assistant instance and show the add add-on repository dialog with a specific repository URL pre-filled.](https://my.home-assistant.io/badges/supervisor_add_addon_repository.svg)](https://my.home-assistant.io/redirect/supervisor_add_addon_repository/?repository_url=https%3A%2F%2Fgithub.com%2Felvin-li%2Fxiaomihub)
2. Install and start **XiaomiHub Native**, then click **Open Web UI** (`http://<HAOS-IP>:18088/identity`; Geek UI at `http://<HAOS-IP>:18086`).
   - *UI Language*: App Store options are translated natively in English and Simplified Chinese; the `:18088/identity` Web Console currently renders in `zh-CN` (see the [EN ↔ ZH Cheat Sheet](https://github.com/elvin-li/xiaomihub/blob/native/docs/TUTORIAL.md#3-18088identity-console-apis--en-zh-label-cheat-sheet)).
3. Choose **Path A** (pure-local offline hub + one-shot Xiaomi Home QR key sync or JSON/YAML import) or **Path B** (import a **spare** router identity + `production_did` guard for `hotDataSync v3.4`, `fileSync :18873`, lazy Primary mTLS failover, and 11-node `.jsonz` DAG local automation).
4. Connect Home Assistant via **UniHome Link v1** (`:18089` / `/tmp/xiaomihub/link.sock`, `PIID_ACTION (90,10)` live-only) or **HA MQTT Auto-Discovery** (`2026.12` schema).

### Key Features & 23 Options

All 23 HAOS options (`lan_ip`, `production_host`, `production_did`, `miwifi_hostname`, `offline_floor`, `luci_port`, `geek_ui_port`, `unihome_link_port`, `mqtt_lan_port`, `enable_cloud_ot`, `enable_secondary`, `enable_primary_failover`, `enable_primary_automation`, `enable_ble_gateway`, `enable_ble_mesh`, `enable_esphome_proxies`, `enable_host_ble`, `enable_unihome_link`, `enable_ha_mqtt`, `enable_geek_ui`, `enable_geek_engine`, `ble_mode`, `luci_password`) map directly onto zero-cost Rust `[features]` toggles — disabled subsystems spawn zero Tokio tasks, sockets, or buffers.

- **Phase-2 Lifeguard 3-State Mesh Health Monitor**: Power-aware `Mains`/`Battery`/`Sleepy`/`EventOnly` classification, `Online`/`Suspect`/`Offline`, adaptive EMA/p90 timeouts & circuit breaker.
- **Geek engine limits**: Wi-Fi rule inputs poll every 2 seconds until the 90-second safe subscription hold ends (16 devices by default); lock events without `operationMethod` are ignored; holiday refresh needs a cloud session; restart after replacing the BLE specification catalog.
- **Default Admin Password**: **`XiaomiHub`** — change it immediately on the Identity tab for LAN deployments.
- **Proxy warning**: Never expose `:18086` through a same-host reverse proxy, SSH tunnel, or port forward. Loopback is trusted for local auto-login; use the direct LAN port and the authenticated Web Console handoff link.
- **Full Guides**: [Install Guide](https://github.com/elvin-li/xiaomihub/blob/native/docs/INSTALL.md) · [Tutorials](https://github.com/elvin-li/xiaomihub/blob/native/docs/TUTORIAL.md) · [FAQ](https://github.com/elvin-li/xiaomihub/blob/native/docs/FAQ.md) · [CHANGELOG.md](CHANGELOG.md)
- **License**: Copyright (c) 2026 elvin-li. **Source-Available for Personal Non-Commercial Use Only (No-Modification)** — commercial use, any modification, derivative works, and redistribution are strictly prohibited; see [LICENSE](LICENSE).

---

## 简体中文

**XiaomiHub Native（`0.9.32`）** 是超轻量**单文件原生 Rust** 小米中枢备网关 HAOS `2026.9.0+` 应用（常驻约 **14 MB 内存**、发布二进制约 **4.6 MB**，支持 `aarch64` / `amd64` / `armv7`），无需 Python、无需 `qemu-arm`、无需外部 `mosquitto`/`stunnel`/`nginx`，**且无需任何自备小米私有二进制文件**。

> 商店中的 `xiaomihub_native` 与主入口 `xiaomihub` 均运行完全相同的 `0.9.32` 原生 Rust 镜像；旧版 Python 容器版（`v0.6.6`）保留在 [`main` 分支](https://github.com/elvin-li/xiaomihub/tree/main)。

![XiaomiHub Native 单文件原生 Rust 架构](https://raw.githubusercontent.com/elvin-li/xiaomihub/native/docs/architecture_zh.svg)

### 快速上手

1. 在 Home Assistant **设置 → 应用 → 应用商店 → `⋮` → 仓库** 添加 `https://github.com/elvin-li/xiaomihub`（或点击下方按钮）：

   [![Open your Home Assistant instance and show the add add-on repository dialog with a specific repository URL pre-filled.](https://my.home-assistant.io/badges/supervisor_add_addon_repository.svg)](https://my.home-assistant.io/redirect/supervisor_add_addon_repository/?repository_url=https%3A%2F%2Fgithub.com%2Felvin-li%2Fxiaomihub)
2. 安装并启动 **XiaomiHub Native** 后，点击 **打开 Web UI**（`http://<HAOS-IP>:18088/identity`；极客版位于 `http://<HAOS-IP>:18086`）。
3. 按需完成配置：
   - **纯本地离线 / 独立升主（路径 A）**：在「离线模式与密钥」一键扫码拉取 BLE/Mesh 密钥（不存云端令牌）或导入 JSON / ESPHome YAML。
   - **主备容灾 / 本地自动化（路径 B）**：配置 `production_did` 后在「身份与容灾」导入**闲置备用**路由器身份，自动通过 mTLS（`:18883`）与 `fileSync`（`:18873`）同步，主失联自动升主并接管 11 节点 `.jsonz` DAG 本地自动化，恢复后平滑让权。
4. 联动 Home Assistant：
   - **UniHome Link v1**：默认监听 `:18089` 与 `/tmp/xiaomihub/link.sock`（`PIID_ACTION` 仅实时不回放）。
   - **HA MQTT 自动发现**：开启 `enable_ha_mqtt` 并填入 Mosquitto 地址（对齐 HA `2026.12` Schema）。

- **默认管理密码**：**`XiaomiHub`**，局域网使用请立即在「身份与容灾」页修改。
- **代理警告**：不要用同机反向代理、SSH 隧道或端口转发对外暴露 `:18086`。回环地址受本机自动登录信任；请直连局域网端口，并使用管理台生成的登录链接。
- **极客规则限制**：升主后的前 90 秒，Wi-Fi 规则输入每 2 秒轮询一次（默认最多 16 台）；缺少 `operationMethod` 的门锁事件会被忽略；节假日刷新需要云连接；替换蓝牙规格对照表后需要重启。
- **完整文档**：[安装手册](https://github.com/elvin-li/xiaomihub/blob/native/docs/INSTALL.md#简体中文) · [实战教程](https://github.com/elvin-li/xiaomihub/blob/native/docs/TUTORIAL.md#简体中文) · [常见问题](https://github.com/elvin-li/xiaomihub/blob/native/docs/FAQ.md#简体中文) · [CHANGELOG.md](CHANGELOG.md)
- **许可协议**：Copyright (c) 2026 elvin-li. 本项目为**源码公开・仅限个人非商用原样自用（严禁商用、严禁修改）**（非开源软件），未经书面许可严禁任何商业用途、严禁修改代码或制作/运行修改版本，亦禁止复制及再分发，完整条款见 [LICENSE](LICENSE)。
