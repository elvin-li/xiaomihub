# XiaomiHub Native Installation & Deployment Guide / 原生 Rust 版安装手册

[English](#english) · [简体中文](#简体中文) · [Back to README](../README.md) · [返回中文主页](../README_ZH.md)

---

## English

### 1. System Requirements & Native vs. Legacy Container Matrix

| Item | XiaomiHub Native (`native` · **Default Branch**) | Legacy Container (`main` · `v0.6.6`) |
| --- | --- | --- |
| **Architectures** | `aarch64` / `arm64`, `amd64` / `x86_64`, `armv7` (`darwin` + `linux`) | `aarch64`, `armv7`, `amd64` (Linux / HAOS / Apple `container`) |
| **Home Assistant Floor** | **HAOS `2026.9.0+`** (MQTT Discovery aligned with `2026.12`) | HAOS `2026.9.0+` |
| **Memory & Binary** | **~14 MB RAM**, **~4.6 MB** stripped single Rust binary | ~27 MB sidecar / `40.59 MiB PSS` secondary pack |
| **Runtime Dependencies** | **None** (pure Rust, bundled SQLite WAL, `rustls`, static musl available) | Python 3, Alpine, `stunnel`, `rsync`, `qemu-arm` |
| **Proprietary Xiaomi Files** | **Never required** (even for Cloud OT, failover & `.jsonz` DAG) | Optional BYO `armv7_image.tar` / `miio_client` |
| **Network Topology** | Layer-2 LAN with Xiaomi devices / primary hub (`host_network: true` / `--network host`) | Same |

---

### 2. Option 1: Home Assistant OS (HAOS `2026.9+`) App Store (Recommended)

Both App Store entries in this repository deploy the **exact same `0.9.32` Native Rust single-binary image**:
- **`xiaomihub`** — canonical app (`ghcr.io/elvin-li/xiaomihub-addon-{arch}:0.9.32`) so existing container users upgrade seamlessly.
- **`xiaomihub_native`** — dedicated native app slug (`ghcr.io/elvin-li/xiaomihub-native-addon-{arch}:0.9.32`).

1. **Add the repository**:

   [![Open your Home Assistant instance and show the add add-on repository dialog with a specific repository URL pre-filled.](https://my.home-assistant.io/badges/supervisor_add_addon_repository.svg)](https://my.home-assistant.io/redirect/supervisor_add_addon_repository/?repository_url=https%3A%2F%2Fgithub.com%2Felvin-li%2Fxiaomihub)

   Or add `https://github.com/elvin-li/xiaomihub` manually under **Settings → Apps → App Store → ⋮ → Repositories**.
2. Install **XiaomiHub** (or **XiaomiHub Native**), start it, and click **Open Web UI** (`http://<HAOS-IP>:18088/identity`).
3. No files need to be copied into `/share/xiaomihub/` — Native Rust is 100% self-contained.

#### All 23 HAOS Configuration Options (`options.json`)

Passed via `--haos-options /data/options.json`, overlaying `/data/config.local.toml` while **preserving all saved identity credentials** (both `en.yaml` and `zh-Hans.yaml` translations are included):

| Option | Default | Description |
| --- | --- | --- |
| `lan_ip` | `""` | Blank auto-detects primary IPv4; set explicitly on multi-NIC hosts |
| `production_host` | `"192.168.1.1"` | Fallback primary hub IP before mDNS discovery completes |
| `production_did` | `""` | Optional live production router DID guard (refused on import) |
| `miwifi_hostname` | `"MiWiFi-RD08-0000"` | Dedicated mDNS hostname (never starts with `XiaoQiang`) |
| `offline_floor` | `false` | Hard offline egress barrier blocking all non-loopback cloud connections |
| `luci_port` | `18088` | Web Console (`/identity`) & API port (`1–65535`) |
| `geek_ui_port` | `18086` | Geek UI & `/centrallinkws/` port (`0` disables listener) |
| `unihome_link_port` | `18089` | UniHome Link v1 TCP port (`0` disables TCP) |
| `mqtt_lan_port` | `18883` | Central hub mTLS sync / Primary Broker port (`0` disables) |
| `enable_cloud_ot` | `true` | Native `ots` TLS-PSK (`:443`) + `otu` UDP (`:8053`) + miIO `:54321` |
| `enable_secondary` | `true` | Standby mTLS `hotDataSync v3.4` + `fileSync :18873` receiver |
| `enable_primary_failover` | `true` | Lazy Primary promotion on primary loss & clean abdication on recovery |
| `enable_primary_automation` | `true` | Native 11-node `.jsonz` reactive DAG engine when Primary |
| `enable_geek_engine` | `true` | Native Geek UI graph engine; owns `autoLocal/graphs` (the DAG engine then loads only `cloudGraphs`). Off: Geek UI graph/variable APIs answer `autoLocal service not ready` |
| `enable_ble_gateway` | `true` | Local `0xFE95` MiBeacon v2–v5 AES-128-CCM passive decryption |
| `enable_ble_mesh` | `false` | BLE Mesh 1.0/2.0 GATT Proxy (`0x1828`), `0x038F` & unprovisioned-device detection |
| `enable_esphome_proxies` | `true` | Connect up to 16 ESPHome `:6053` Bluetooth Proxy ESP32 nodes |
| `enable_host_ble` | `false` | Host BlueZ HCI scanner (requires `NET_ADMIN` + `NET_RAW`) |
| `enable_unihome_link` | `true` | UniHome Link v1 binary telemetry & control stream |
| `enable_ha_mqtt` | `false` | Home Assistant `2026.12` MQTT Auto-Discovery & Mesh control bridge |
| `enable_geek_ui` | `true` | Native Geek Web UI proxy, disk cache & passcode auto-login |
| `ble_mode` | `"auto"` | `auto` (read-only while standby) \| `central_slave` \| `parallel` |
| `luci_password` | `""` | Optional Web Console password for direct LAN login (blank: auto-generated in `identity/current/luci_password`; Ingress does not need it) |

---

### 3. Option 2: Standalone Binary (macOS & Linux — Zero Docker Required)

Download the archive for your platform from [Releases (`native-v0.9.32` / latest)](https://github.com/elvin-li/xiaomihub/releases/latest):

| Platform | Archive | Notes |
| --- | --- | --- |
| macOS Apple Silicon (`arm64`) | `xiaomihub-darwin-arm64.tar.gz` | Native CoreBluetooth + Bonjour |
| macOS Intel (`x86_64`) | `xiaomihub-darwin-amd64.tar.gz` | Native CoreBluetooth + Bonjour |
| Linux `x86_64` (glibc) | `xiaomihub-linux-amd64.tar.gz` | Ubuntu / Debian / generic Linux |
| Linux `x86_64` (static musl) | `xiaomihub-linux-amd64-musl.tar.gz` | Alpine / zero shared-lib binary |
| Linux `ARM64` (`aarch64`) | `xiaomihub-linux-arm64.tar.gz` | Raspberry Pi / ARM SBC / NAS |
| Linux `ARMv7` (`armv7hf`) | `xiaomihub-linux-armv7.tar.gz` | 32-bit ARM routers / boxes |

```sh
# 1. Download & verify SHA256
VER="native-v0.9.32"
ASSET="xiaomihub-linux-arm64.tar.gz"
curl -fLO "https://github.com/elvin-li/xiaomihub/releases/download/${VER}/${ASSET}"
curl -fLO "https://github.com/elvin-li/xiaomihub/releases/download/${VER}/SHA256SUMS.txt"
grep "$ASSET" SHA256SUMS.txt | sha256sum -c -    # on macOS use: shasum -a 256 -c -

# 2. Extract, prepare config, validate & start
tar -xzf "$ASSET"
cp config.example.toml config.local.toml
./xiaomihub check --config config.local.toml
./xiaomihub run --config config.local.toml
```

#### Installing as a Background Service (`launchd` / `systemd`)

- **macOS (`launchd`)**:
  ```sh
  ./xiaomihub service-unit --platform macos --config ./config.local.toml > ~/Library/LaunchAgents/io.xiaomihub.native.plist
  launchctl load -w ~/Library/LaunchAgents/io.xiaomihub.native.plist
  ```
- **Linux (`systemd`)**:
  ```sh
  sudo ./xiaomihub service-unit --platform linux --config /etc/xiaomihub/config.local.toml > /etc/systemd/system/xiaomihub.service
  sudo systemctl daemon-reload && sudo systemctl enable --now xiaomihub
  ```
- **Linux BlueZ host Bluetooth (`host_ble = true`)**: Grant raw HCI capabilities if running without root (not needed when using ESPHome proxies only):
  ```sh
  sudo setcap 'cap_net_raw,cap_net_admin+eip' /usr/local/bin/xiaomihub
  ```

---

### 4. Option 3: Multi-Arch Docker (`amd64` / `arm64` / `armv7`)

Both `ghcr.io/elvin-li/xiaomihub:latest` and `ghcr.io/elvin-li/xiaomihub-native:latest` serve the `0.9.32` Native Rust image (`debian:bookworm-slim` + static binary + `ca-certificates` + `tzdata`):

```sh
docker run -d \
  --name xiaomihub \
  --restart unless-stopped \
  --network host \
  --memory 128m \
  -v ./data:/data \
  ghcr.io/elvin-li/xiaomihub:latest
```

Example `docker-compose.yml`:

```yaml
services:
  xiaomihub:
    image: ghcr.io/elvin-li/xiaomihub:latest
    container_name: xiaomihub
    restart: unless-stopped
    network_mode: host
    mem_limit: 128m
    volumes:
      - ./data:/data
    environment:
      RUST_LOG: info
      # XH_OFFLINE: "1"  # Uncomment to hard-block all non-loopback cloud egress
```

*(Add `cap_add: [NET_ADMIN, NET_RAW]` only if enabling `enable_host_ble: true` with a host Bluetooth adapter.)*

---

### 5. Migrating from Legacy Python Container Edition (`v0.6.x`)

Native Rust automatically hydrates unset fields on startup via `NativeConfig::hydrate_from_legacy_dirs()`:
- `identity/current/dinfo.json` → `did`, `mac`, `sn`, `hardware`, `display_name`, `model`
- `identity/current/secrets.json` → `token`, `miot_key`, `partner_id`, `bind_key`, `country`
- `identity/current/luci_password` → `admin_password` (if still default `XiaomiHub`)
- `data/local/basegw_state.json` → `uid`, `homeid`, `did`
- `data/local/unihome-link.json` → `host`, `key`, `server_name`, `require_auth_on_unix`, `tcp_port`, `socket_path`

Simply point `core.data_dir` and `core.identity_dir` at your existing directories (or upgrade your HAOS `xiaomihub` app in place). You can safely archive old `miio_client` / `armv7_image.tar` files once verified.

---

### 6. Full `config.local.toml` & Environment Variable Reference

| Section | Key | Default | Description |
| --- | --- | --- | --- |
| `[core]` | `lan_ip` | `""` | Blank auto-detects primary LAN IPv4 |
| | `production_host` / `production_port` | `"192.168.1.1"` / `0` | Fallback primary hub IP / port override |
| | `production_did` | `"0"` | Live production router DID guardrail |
| | `miwifi_hostname` / `mdns_instance` | `"MiWiFi-RD08-0000"` / `""` | Dedicated mDNS hostname (never `XiaoQiang*`) & instance label |
| | `failover_timeout_secs` | `60` | Silence window before promoting to Primary |
| | `data_dir` / `identity_dir` | `"./data"` / `"./identity"` | Persistent SQLite/state & identity directories (HAOS defaults `/data`) |
| | `offline_floor` | `false` | Hard offline barrier blocking all non-loopback cloud egress |
| `[identity]` | `did`, `uid`, `homeid`, `mac`, `sn` | `""` | Spare router identity metadata |
| | `token`, `miot_key`, `partner_id`, `bind_key` | `""` | Spare router credentials (`miot_key`: 16-byte Cloud OT PSK) |
| | `country` / `model` / `hardware` / `display_name` | `"cn"` / `"xiaomi.router.rd08"` / `"RD08"` / `"XiaomiHub Native"` | Region & device profile |
| | `priority` / `admin_password` | `"160.0.0"` / `""` | mDNS election priority & console password (auto-generated in `identity/current/luci_password` `0600` if empty) |
| `[ports]` | `luci_http` / `geek_ui` | `18088` / `18086` | Web Console & Geek UI ports |
| | `unihome_link_tcp` / `unihome_link_sock` | `18089` / `"/tmp/xiaomihub/link.sock"` | UniHome Link v1 listeners |
| | `central_mqtt_tls` / `filesync_tls_psk` / `miio_udp` | `18883` / `18873` / `54321` | mTLS sync/broker, `fileSync` & miIO UDP |
| `[ble]` | `mode` | `"auto"` | `auto` \| `central_slave` \| `parallel` |
| | `rssi_threshold` / `offline_timeout_secs` | `-92` / `600` | Signal cutoff & offline timeout |
| | `esphome_nodes` | `[]` | Up to 16 ESPHome `:6053` proxy addresses |
| `[ha_mqtt]` | `broker_host` / `broker_port` | `"127.0.0.1"` / `1883` | Mosquitto address & port (also reads `data/local/ha-bridge.json` for `tls`/`topic_prefix`) |
| | `username` / `password` / `discovery_prefix` | `""` / `""` / `"homeassistant"` | MQTT credentials & Discovery prefix |
| `[unihome_link]` | `host` / `key` | `"0.0.0.0"` / `""` | Bind IP & optional HMAC-SHA256 shared key (recommended on LAN) |
| | `require_auth_on_unix` / `server_name` | `false` / `"xiaomihub"` | Unix socket auth toggle & advertised name |

*(All 13 `[features]` flags are listed in [README.md](../README.md#features-hot-toggles-zero-overhead-when-false).)*

#### Environment Variables

| Variable | Default | Description |
| --- | --- | --- |
| `RUST_LOG` | `info` | Log filter (e.g., `warn`, `xiaomihub=debug`) |
| `XH_OFFLINE` | Unset | `1` / `true` / `TRUE` / `yes` forces global offline barrier |
| `XH_HAOS_OPTIONS` | Unset | Fallback path for `--haos-options` |
| `XH_WORKER_THREADS` | `2` | Tokio worker thread count (512 KiB stack, max 8 blocking threads) |
| `XH_LAN_POLL_SECS` | `2` | Wi-Fi fallback polling interval in seconds (`2..=3600`; `0` disables polling) |
| `XH_LAN_POLL_MAX_DEVICES` | `16` | Most Wi-Fi devices polled for Geek rules (`1..=256`) |
| `XH_LAN_SUB_HOLD_SECS` | `90` | Primary hold time before safe Wi-Fi push subscription (`30..=3600`; `0` disables subscription) |

#### Geek Engine Operational Limits

- Wi-Fi rule inputs poll every 2 seconds until the 90-second safe subscription hold ends; at most 16 Wi-Fi devices are tracked by default.
- Lock events without `operationMethod` are ignored.
- Holiday rules need a live Xiaomi Cloud session to refresh the holiday table.
- The BLE specification catalog is loaded at process start; restart after replacing it.

---

### 7. First-Boot Security Checklist, Ports & Maintenance

1. Open `http://<IP>:18088/identity` and unlock with default password **`XiaomiHub`**.
2. **Immediately change `admin_password`** on the Identity tab (`身份与容灾` → `管理密码`) if reachable on your LAN.
3. If using UniHome Link over LAN, set a shared HMAC-SHA256 `key` in `[unihome_link]` or the Web Console.
4. For Path B, configure `production_did` before importing any spare router DID.
5. **Ports**: `18088/tcp` (Web Console & APIs), `18089/tcp` & `/tmp/xiaomihub/link.sock` (UniHome Link v1), `18086/tcp` (Geek UI / WS), `18883/tcp` (mTLS sync/Broker), `18873/tcp` (TLS-PSK `fileSync`), `54321/udp` (miIO), `5353/udp` (mDNS).
6. **Upgrade / Backup / Uninstall**:
   - Upgrade: Replace binary from GitHub Releases, run `docker pull ghcr.io/elvin-li/xiaomihub:latest`, or click **Update** in HAOS.
   - Backup: Back up `data/` (SQLite WAL, `offline-keys.json`, Geek cache), `identity/`, and `config.local.toml` (`0600` encrypted).
   - Uninstall: Remove the service unit (`launchctl unload` / `systemctl disable --now`), `docker rm -f xiaomihub`, or uninstall the HAOS app.

---

## 简体中文

### 1. 运行要求与 Native / 旧版容器对比

| 检查项 | XiaomiHub Native（`native` · **默认主分支**） | 旧版 Python 容器（`main` · `v0.6.6`） |
| --- | --- | --- |
| **支持架构** | `aarch64` / `arm64`、`amd64` / `x86_64`、`armv7`（`darwin` + `linux`） | `aarch64`、`armv7`、`amd64`（Linux / HAOS / Apple `container`） |
| **Home Assistant 版本** | **HAOS `2026.9.0+`**（MQTT 自动发现对齐 `2026.12`） | HAOS `2026.9.0+` |
| **内存与二进制体积** | **约 14 MB 内存**，单文件约 **4.6 MB** | ~27 MB 侧车 / `40.59 MiB PSS` 备中枢包 |
| **运行依赖** | **零依赖**（纯 Rust、内嵌 SQLite WAL、`rustls`、提供静态 musl） | Python 3、Alpine、`stunnel`、`rsync`、`qemu-arm` |
| **小米私有文件** | **完全不需要**（含云 OT、升主接管与 `.jsonz` DAG） | 路径 B 需自备 `armv7_image.tar` / `miio_client` |
| **网络拓扑** | 与小米设备 / 主中枢同二层局域网（`host_network: true` / `--network host`） | 同左 |

---

### 2. 方式一：Home Assistant OS（HAOS `2026.9+`）应用商店（推荐）

仓库内两个商店条目均运行**完全相同的 Native Rust `0.9.32` 镜像**：
- **`xiaomihub`**：主入口（`ghcr.io/elvin-li/xiaomihub-addon-{arch}:0.9.32`），供老用户原地无痛升级。
- **`xiaomihub_native`**：独立原生标识（`ghcr.io/elvin-li/xiaomihub-native-addon-{arch}:0.9.32`）。

1. **一键添加仓库**：

   [![Open your Home Assistant instance and show the add add-on repository dialog with a specific repository URL pre-filled.](https://my.home-assistant.io/badges/supervisor_add_addon_repository.svg)](https://my.home-assistant.io/redirect/supervisor_add_addon_repository/?repository_url=https%3A%2F%2Fgithub.com%2Felvin-li%2Fxiaomihub)

   也可在 **设置 → 应用 → 应用商店 → `⋮` → 仓库** 手动添加 `https://github.com/elvin-li/xiaomihub`。
2. 安装并启动，点击 **打开 Web UI**（`http://<HAOS-IP>:18088/identity`）。无需向 `/share/xiaomihub/` 复制任何私有文件。

#### 全部 23 项 HAOS 配置选项（`options.json`）

通过 `--haos-options /data/options.json` 叠加到 `/data/config.local.toml`，**保留已有身份与密钥凭据**（中英文翻译已完整同步）：

| 选项 | 默认值 | 说明 |
| --- | --- | --- |
| `lan_ip` | `""` | 留空自动探测主局域网 IPv4；多网卡手动指定 |
| `production_host` | `"192.168.1.1"` | mDNS 尚未发现主中枢时的回退地址 |
| `production_did` | `""` | 现网主路由 DID 护栏（拒绝误导入） |
| `miwifi_hostname` | `"MiWiFi-RD08-0000"` | 独立 mDNS 主机名（不得以 `XiaoQiang` 开头） |
| `offline_floor` | `false` | 硬离线外连屏障，阻止一切非回环云端连接 |
| `luci_port` | `18088` | Web 管理控制台（`/identity`）与 API 端口（`1–65535`） |
| `geek_ui_port` | `18086` | 极客版面板与 `/centrallinkws/` 端口（填 `0` 关闭） |
| `unihome_link_port` | `18089` | UniHome Link v1 TCP 端口（填 `0` 关闭） |
| `mqtt_lan_port` | `18883` | 中枢 mTLS 协同与本地 Broker 端口（填 `0` 关闭） |
| `enable_cloud_ot` | `true` | 原生 `ots` TLS-PSK（`:443`）+ `otu` UDP（`:8053`）+ miIO `:54321` |
| `enable_secondary` | `true` | 备中枢 mTLS `hotDataSync v3.4` 与 `fileSync :18873` 接收 |
| `enable_primary_failover` | `true` | 主失联惰性升主接管，回归平滑让权 |
| `enable_primary_automation` | `true` | 升主后本地执行 11 节点 `.jsonz` DAG 自动化规则 |
| `enable_geek_engine` | `true` | 原生极客版规则引擎（26 种卡片），负责 `autoLocal/graphs`（此时 DAG 引擎只读 `cloudGraphs`）。关闭后极客版规则/变量接口返回 `autoLocal service not ready` |
| `enable_ble_gateway` | `true` | 本地解密 `0xFE95` MiBeacon v2–v5 广播 |
| `enable_ble_mesh` | `false` | BLE Mesh 1.0/2.0 GATT 代理（`0x1828`）、`0x038F` 与 未配网设备检测 |
| `enable_esphome_proxies` | `true` | 接入最多 16 台 ESPHome `:6053` 蓝牙代理节点 |
| `enable_host_ble` | `false` | 宿主机 BlueZ HCI 监听（需 `NET_ADMIN` + `NET_RAW`） |
| `enable_unihome_link` | `true` | UniHome Link v1 高速二进制通道 |
| `enable_ha_mqtt` | `false` | Home Assistant `2026.12` MQTT 自动发现与双向控制 |
| `enable_geek_ui` | `true` | 极客版代理、磁盘离线缓存与连接码自动登录 |
| `ble_mode` | `"auto"` | `auto`（备机只读防冲突）\| `central_slave` \| `parallel` |
| `luci_password` | `""` | 局域网直连管理台的密码（留空自动生成到 `identity/current/luci_password`；Ingress 不需要） |

---

### 3. 方式二：直接下载独立二进制（macOS / Linux，零 Docker 依赖）

前往 [Releases (`native-v0.9.32` / latest)](https://github.com/elvin-li/xiaomihub/releases/latest) 下载：

| 平台架构 | 压缩包文件名 | 说明 |
| --- | --- | --- |
| macOS Apple Silicon (`arm64`) | `xiaomihub-darwin-arm64.tar.gz` | 含原生 CoreBluetooth + Bonjour |
| macOS Intel (`x86_64`) | `xiaomihub-darwin-amd64.tar.gz` | 含原生 CoreBluetooth + Bonjour |
| Linux `x86_64` (glibc) | `xiaomihub-linux-amd64.tar.gz` | Ubuntu / Debian / 通用 x86_64 |
| Linux `x86_64` (静态 musl) | `xiaomihub-linux-amd64-musl.tar.gz` | Alpine / 零动态库静态二进制 |
| Linux `ARM64` (`aarch64`) | `xiaomihub-linux-arm64.tar.gz` | 树莓派 / ARM 软路由 / NAS |
| Linux `ARMv7` (`armv7hf`) | `xiaomihub-linux-armv7.tar.gz` | 32 位 ARM 路由器 / 盒子 |

```sh
# 1. 下载并校验 SHA256（以 Linux arm64 为例）
VER="native-v0.9.32"
ASSET="xiaomihub-linux-arm64.tar.gz"
curl -fLO "https://github.com/elvin-li/xiaomihub/releases/download/${VER}/${ASSET}"
curl -fLO "https://github.com/elvin-li/xiaomihub/releases/download/${VER}/SHA256SUMS.txt"
grep "$ASSET" SHA256SUMS.txt | sha256sum -c -    # macOS 请用: shasum -a 256 -c -

# 2. 解压、准备配置、校验并启动
tar -xzf "$ASSET"
cp config.example.toml config.local.toml
./xiaomihub check --config config.local.toml
./xiaomihub run --config config.local.toml
```

#### 配置为系统后台服务（`launchd` / `systemd`）

- **macOS (`launchd`)**：
  ```sh
  ./xiaomihub service-unit --platform macos --config ./config.local.toml > ~/Library/LaunchAgents/io.xiaomihub.native.plist
  launchctl load -w ~/Library/LaunchAgents/io.xiaomihub.native.plist
  ```
- **Linux (`systemd`)**：
  ```sh
  sudo ./xiaomihub service-unit --platform linux --config /etc/xiaomihub/config.local.toml > /etc/systemd/system/xiaomihub.service
  sudo systemctl daemon-reload && sudo systemctl enable --now xiaomihub
  ```
- **Linux 宿主机蓝牙授权（仅 `host_ble = true` 时需要）**：
  ```sh
  sudo setcap 'cap_net_raw,cap_net_admin+eip' /usr/local/bin/xiaomihub
  ```

---

### 4. 方式三：多架构 Docker 部署（`amd64` / `arm64` / `armv7`）

`ghcr.io/elvin-li/xiaomihub:latest` 与 `ghcr.io/elvin-li/xiaomihub-native:latest` 均已运行 `0.9.32` Native Rust 镜像：

```sh
docker run -d \
  --name xiaomihub \
  --restart unless-stopped \
  --network host \
  --memory 128m \
  -v ./data:/data \
  ghcr.io/elvin-li/xiaomihub:latest
```

`docker-compose.yml` 示例：

```yaml
services:
  xiaomihub:
    image: ghcr.io/elvin-li/xiaomihub:latest
    container_name: xiaomihub
    restart: unless-stopped
    network_mode: host
    mem_limit: 128m
    volumes:
      - ./data:/data
    environment:
      RUST_LOG: info
      # XH_OFFLINE: "1"  # 取消注释可强制阻断一切非回环云端外连
```

*（仅当启用 `enable_host_ble: true` 使用宿主机蓝牙时追加 `cap_add: [NET_ADMIN, NET_RAW]`。）*

---

### 5. 从旧版 Python 容器版（`v0.6.x`）自动迁移

Native Rust 启动时自动通过 `NativeConfig::hydrate_from_legacy_dirs()` 回填未设置字段：
- `identity/current/dinfo.json` → `did`、`mac`、`sn`、`hardware`、`display_name`、`model`
- `identity/current/secrets.json` → `token`、`miot_key`、`partner_id`、`bind_key`、`country`
- `identity/current/luci_password` → `admin_password`（仅当仍为默认值 `XiaomiHub` 时）
- `data/local/basegw_state.json` → `uid`、`homeid`、`did`
- `data/local/unihome-link.json` → `host`、`key`、`server_name`、`require_auth_on_unix`、`tcp_port`、`socket_path`

只需保留现有 `data/` 与 `identity/` 目录（或在 HAOS 中原地更新 `xiaomihub` 应用），验证正常后即可移除旧版 `miio_client` / `armv7_image.tar`。

---

### 6. `config.local.toml` 全字段与环境变量参考

| 配置段 | 字段 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `[core]` | `lan_ip` | `""` | 留空自动探测主局域网 IPv4 |
| | `production_host` / `production_port` | `"192.168.1.1"` / `0` | 回退主中枢 IP / 端口覆盖 |
| | `production_did` | `"0"` | 生产主路由 DID 护栏 |
| | `miwifi_hostname` / `mdns_instance` | `"MiWiFi-RD08-0000"` / `""` | 独立 mDNS 主机名（不可用 `XiaoQiang*`）与实例名 |
| | `failover_timeout_secs` | `60` | 主中枢失联多久后自动升主 |
| | `data_dir` / `identity_dir` | `"./data"` / `"./identity"` | 数据与身份目录（HAOS 默认 `/data`） |
| | `offline_floor` | `false` | 硬离线外连屏障 |
| `[identity]` | `did`, `uid`, `homeid`, `mac`, `sn` | `""` | 备用路由器身份信息 |
| | `token`, `miot_key`, `partner_id`, `bind_key` | `""` | 备用路由器密钥（`miot_key` 为 16 字节 Cloud OT PSK） |
| | `country` / `model` / `hardware` / `display_name` | `"cn"` / `"xiaomi.router.rd08"` / `"RD08"` / `"XiaomiHub Native"` | 区域与机型元数据 |
| | `priority` / `admin_password` | `"160.0.0"` / `""` | mDNS 选举优先级与管理密码（留空则首次启动随机生成至 `identity/current/luci_password` `0600`） |
| `[ports]` | `luci_http` / `geek_ui` | `18088` / `18086` | 控制台与极客版端口 |
| | `unihome_link_tcp` / `unihome_link_sock` | `18089` / `"/tmp/xiaomihub/link.sock"` | UniHome Link v1 监听 |
| | `central_mqtt_tls` / `filesync_tls_psk` / `miio_udp` | `18883` / `18873` / `54321` | mTLS 协同、`fileSync` 与 miIO UDP |
| `[ble]` | `mode` | `"auto"` | `auto` \| `central_slave` \| `parallel` |
| | `rssi_threshold` / `offline_timeout_secs` | `-92` / `600` | 信号阈值与离线超时 |
| | `esphome_nodes` | `[]` | 最多 16 台 ESPHome `:6053` 代理地址 |
| `[ha_mqtt]` | `broker_host` / `broker_port` | `"127.0.0.1"` / `1883` | Mosquitto 地址（亦读取 `data/local/ha-bridge.json` 中的 `tls`/`topic_prefix`） |
| | `username` / `password` / `discovery_prefix` | `""` / `""` / `"homeassistant"` | 凭据与发现前缀 |
| `[unihome_link]` | `host` / `key` | `"0.0.0.0"` / `""` | 监听地址与可选 HMAC-SHA256 密钥（局域网暴露建议填写） |
| | `require_auth_on_unix` / `server_name` | `false` / `"xiaomihub"` | Unix Socket 鉴权与服务名 |

*(12 项 `[features]` 开关详见 [README_ZH.md](../README_ZH.md#features-零开销开关)。)*

#### 环境变量

| 变量 | 默认值 | 说明 |
| --- | --- | --- |
| `RUST_LOG` | `info` | 日志过滤器（如 `warn`、`xiaomihub=debug`） |
| `XH_OFFLINE` | 未设置 | `1` / `true` / `TRUE` / `yes` 开启进程级硬离线屏障 |
| `XH_HAOS_OPTIONS` | 未设置 | `--haos-options` 环境变量回退路径 |
| `XH_WORKER_THREADS` | `2` | Tokio 工作线程数（512 KiB 栈，最多 8 个阻塞线程） |
| `XH_LAN_POLL_SECS` | `2` | Wi-Fi 兜底轮询间隔秒数（`2..=3600`；`0` 关闭轮询） |
| `XH_LAN_POLL_MAX_DEVICES` | `16` | 极客规则最多轮询的 Wi-Fi 设备数（`1..=256`） |
| `XH_LAN_SUB_HOLD_SECS` | `90` | 升主后安全订阅 Wi-Fi 推送的等待秒数（`30..=3600`；`0` 关闭订阅） |

#### 极客规则引擎的已知限制

- 升主后的前 90 秒，Wi-Fi 规则输入每 2 秒轮询一次；默认最多跟踪 16 台 Wi-Fi 设备。
- 缺少 `operationMethod` 的门锁事件会被忽略。
- 节假日表刷新需要有效的小米云连接。
- 蓝牙规格对照表只在程序启动时加载；替换后需要重启。

---

### 7. 首次启动安全清单、端口与升级备份

1. 打开 `http://<IP>:18088/identity`，使用 `identity/current/luci_password` 中首次启动生成的随机密码（或 HAOS `luci_password` / `LUCI_PASSWORD` 配置）解锁；通过 HA Ingress 访问无需密码。
2. 局域网部署请**立即在「身份与容灾」页修改 `admin_password`**。
3. 跨机接入 UniHome Link 建议配置 `[unihome_link].key` HMAC-SHA256 共享密钥。
4. 路径 B 导入前请务必设置 `production_did` 防护栏。
5. **端口**：`18088/tcp`（控制台与 API）、`18089/tcp` 与 `/tmp/xiaomihub/link.sock`（UniHome Link v1）、`18086/tcp`（极客版 / WS）、`18883/tcp`（mTLS 协同 / Broker）、`18873/tcp`（TLS-PSK `fileSync`）、`54321/udp`（miIO）、`5353/udp`（mDNS）。
6. **升级 / 备份 / 卸载**：
   - 升级：替换 GitHub Releases 二进制、执行 `docker pull ghcr.io/elvin-li/xiaomihub:latest`，或在 HAOS 应用商店点击更新。
   - 备份：加密备份 `data/`、`identity/` 与 `config.local.toml`（`0600`）。
   - 卸载：卸载系统服务（`launchctl unload` / `systemctl disable --now`）、执行 `docker rm -f xiaomihub` 或在 HAOS 卸载应用。
