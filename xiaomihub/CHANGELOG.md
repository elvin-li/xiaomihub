# Changelog / 更新日志

Starting with **`0.9.14`**, the canonical `xiaomihub` HAOS App and Docker image (`ghcr.io/elvin-li/xiaomihub:latest`) run the **single-binary Native Rust** edition from the default `native` branch. Earlier entries (`0.6.4`–`0.2.0`) document the legacy Python container edition preserved on `main`.

自 **`0.9.14`** 起，主线 `xiaomihub` HAOS 应用与 Docker 镜像已统一切换为 **`native` 默认主分支的单文件 Rust 原生版**；下方 `0.6.4`–`0.2.0` 为历史 Python 容器版记录（归档于 `main` 分支）。

## 0.9.32 - 2027-01-02

- **BLE Mesh & Core Reliability (#15)**: integrated `smarthome-core` segmented TX, Segment ACK drain, replay persistence, and dropped legacy Segment ACK CTL workaround.
- **Audit Hardening (#13)**: hardened primary/secondary election, auth, fileSync, HA discovery, and BLE caches; replaced realistic test fixtures with dummy values.
- **Hotpath Performance (#14)**: bounded pending Geek device request queue, shared MiBeacon EID decoding, pre-reserved bus fanout slots, single-pass mDNS primary selection, and eliminated HA discovery allocation scans.

## 0.9.31 - 2026-12-31

- **Full 0.9.30 audit and hardening**: fixes a crashable BLE dictionary expression, isolates bad dictionary rows, restores built-in sensor mappings, validates event arguments, negotiates Geek `.cfg` fileSync support across mixed versions, forwards OTU CloudRpc replies, and removes private test fixtures.
- **LAN trigger reliability**: rule actions queue instead of disappearing above 32 in flight; push ownership survives lost replies and graph edits; watchdog demotion stays demoted; late pushes no longer cause false demotion; equal-value pushes are forwarded; request ids are shared with miIO; unsafe clocks cannot subscribe.
- **Primary-role safety and Geek UI limits**: an established session closes before a secondary write; late device replies cannot continue a rule chain after demotion; global and per-IP pre-auth caps preserve connection headroom; UI logs are bounded per call and session.
- **HAOS and docs**: adds the missing `enable_geek_engine` option to both Apps, updates all versions and option counts, documents LAN tuning and limits, and warns against same-host loopback proxies for Geek UI.
- **全面审核修复**：修复蓝牙公式崩溃、主备混版规则配置丢失、Wi-Fi 推送误降级与动作丢失、让位后旧规则继续控制设备等问题；补齐 HAOS 极客引擎开关、测试与说明。

## 0.9.30 - 2026-12-30

- **Wi-Fi device pushes without competing**: when this hub has been primary for 90 s (`XH_LAN_SUB_HOLD_SECS`), it subscribes LAN devices a rule listens to with `miIO.sub` like the official central, but only devices whose subscription is stale; a device subscribed by another central during our primary term is left alone, a device taken back is released for good, and nothing is unsubscribed on demotion (as official). Pushed `properties_changed` / `event_occured` become notify payloads at once, so Wi-Fi events work as triggers too. Until then, and for the rest, listened properties are polled every 2 s (pushing devices: 60 s watchdog).
- **Wi-Fi 设备推送且不抢**：当主中枢满 90 秒后，只订阅没人在用的设备；别的中枢在用就不碰，被收回就放手，让位时不退订；之前每 2 秒读一次。

## 0.9.29 - 2026-12-30

- **LAN Wi-Fi devices as Geek triggers**: a primary-only poller reads the properties loaded rules listen to (batched `get_properties`, 10 s ± 20 %, up to 16 devices, `XH_LAN_POLL_SECS` / `XH_LAN_POLL_MAX_DEVICES`) and publishes a notify only on change; offline backoff up to 300 s; legacy non-MIoT devices skipped. The official central uses `miIO.sub` push instead; native does not subscribe so it never competes with the production hub.
- **miIO fixes**: `unknown_method` replies are errors (`-32601`), and request ids no longer restart at 1 (a real Roborock dropped repeated ids after a restart).
- **局域网 Wi-Fi 设备可作触发**：只读轮询规则用到的属性，变化才上报；修复 miIO 未知方法被当成功、重启后请求编号重复。

## 0.9.28 - 2026-12-30

- **Native Geek UI automation engine (`src/primary/geek/`)**: clean-room reimplementation of the official `autoLocal` engine with all 26 node types, official storage (`autoLocal/graphs/<id>.jsonz` + `<id>.cfg`, JSONZ with XXH3 trailer), v3 rule log, variables, holidays (cloud sync via `_sync.get_weekday_info`), sunrise/sunset and calculator. Runs on the primary only; `features.geek_engine` defaults on and the old DAG engine then loads `cloudGraphs` only. Official engine bugs are fixed rather than copied (holiday table gaps, varChange restore, timers survive restart, validate before write, events without arguments, statusLast, counter cap, loop interval, number clamping).
- **Geek UI API**: graphs, variables, getLog, getNodeVersion, kv, getDevList, backup/restore (local store, auto backup, 25 kept) and home info served by the engine with official error codes; old-format rules and `geek_vars.json` are migrated on start.
- **Devices**: new `appMsg` `rpcReq`/`get` service controls BLE Mesh and LAN miIO devices; BLE MiBeacon readings and button events are also published with real MIoT spec ids (from `appMsgDictionary.db` / `bt_service_rpc.db`); fileSync carries `.cfg` files.
- **Central link hardening**: fragmented WebSocket messages, per-IP pre-auth cap, atomic passcode guess counting, no GCM nonce reuse, size caps.
- **原生极客版自动化引擎**：26 种卡片全部实现，存储和日志与官方一致，修掉官方毛病；恢复与备份可用；可控制蓝牙 Mesh 和局域网设备；蓝牙传感器和按钮按官方编号上报。

## 0.9.27 - 2026-12-29

- **Geek UI passcode login now works (`#2`)**: `/centrallinkws/` speaks the official binary central-link protocol (`PROTOCOL_LIST` → `SELECTED_PROTOCOL` → secp256k1 EC J-PAKE → `SESSION_KEY_EXCHANGE` → AES-128-GCM `DATA` with raw-DEFLATE JSON-RPC) instead of a private JSON protocol, so the 6-digit passcode no longer always fails with 「登录码错误」. Serves `getDevList`, rule CRUD (`share/custom/autoLocal/graphs/*.jsonz`, `cfg.enable=false` rules are skipped by the engine), global/rule variables and `getLog`; cloud backup APIs return an explicit error. Wrong passcodes get an `ERROR` frame with per-IP lockout; legacy JSON clients still work. Auto-login waits for the keypad before spending the one-shot handoff token.
- **极客版 6 位登录码登录修复（`#2`）**：`/centrallinkws/` 实现官方 EC J-PAKE 二进制协议；支持设备列表、规则增删改查、变量与日志；云备份接口明确报错；错误登录码回 ERROR 帧并按 IP 锁定；免输码自动登录等键盘出现后再取码。

## 0.9.26 - 2026-12-26

- **Zero-Length MiBeacon Button Events, Local Automation Bus & Dynamic HA MQTT Action (`smarthome-core@45264d1e`, `UniHome #140`)**: Synced `mesh-core` / `protocols-core` so zero-length MiBeacon v2–v5 button/event TLVs (`0x560C`–`0x560E` on `linp.sensor_ht.ks2bb`, `0x4A0C`–`0x4A0E`, `0x4E0C`–`0x4E0E`, `0x4A13`, `0x4A1C`/`0x561C`/`0x5661`, etc.) decrypt and map into `(SENSOR_SIID=90, PIID_ACTION=10, "single"|"double"|"long")` on `local/appMsg/notify/iot/<did>` (unlocking local `.jsonz` DAG automation triggers and dynamic HA MQTT `action` sensor discovery) while preserving raw `(0, eid, "00" | hex)` passthrough on UniHome Link and truncating trailing `00 00 00` padding.

## 0.9.25 - 2026-12-25

- **Security, Link Capacity & Reconnect Hardening (`smarthome-core@1a828a80`)**: Added `verify_peer_cert_uid_strict` and empty-UID CN mismatch warning, bounded TLS chunk reads to `256 KiB`, raised `LINK_BROADCAST_CAP` from `512` to `2048`, added SplitMix64 `±20%` `jitter_ot_backoff`, enforced header-only `X-XH-Geek-Handoff` (removing URL query token fallback), fixed `BoundedDedup` exact-cap eviction with `2x` deque compaction, and consolidated all 17 hard-split Rust fragments.

## 0.9.24 - 2026-12-24

- **Sync `smarthome-core` to `a981335` (`Waves 1–9`)**: Inherits 12-crate security/DoS/zero-alloc hot-path optimizations (single-hash BLE dedup, zero-copy MQTT/MIPS payload slices, stack varint framing, `SigLightExtra`, `FxHashMap` `EventGateCore`, QR cookie UTF-8 & CTL/semicolon sanitization) and 84k+ PRNG/differential fuzz hardening.
- **LuCI Auth, OfflineKeys, macOS CoreBluetooth & Reliability Hardening (46+ fixes)**:
  - Added single-use bounded nonce replay tracking (`used_nonces`) and `StokStore::clear()` on password rotation in `luci_auth.rs`; restricted loopback `X-Ingress-Path` trust behind `XIAOMIHUB_TRUST_LOOPBACK_INGRESS=1`; tightened `dinfo.json` and `mesh_role.json` to `0o600`; normalized leading zeros in the production DID guard; added proper IPv6 parsing in ESPHome proxy configs; capped form-urlencoded pairs (`128`) and trimmed whitespace before JSON sniffing; and sanitized raw internal errors in HTTP JSON responses.
  - Propagated `save_atomic`, JSON serialization, `ble-gateway.json`, and `clear_keys` write failures as `503 SERVICE_UNAVAILABLE` before mutating in-memory state; serialized `OfflineKeys` read-modify-write behind `HubStore::update_offline_keys` with collection caps & 32-hex validation; bounded QR worker pool/timeouts/cancellation; hardened `macos_cb.rs`/`.m` with `CB_CTRL` lock, `spawn_blocking` stop, `nil` checks, and `catch_unwind`; replaced direct indexing with `.get()`/`.get_mut()`; and wired `bus.dropped_messages()` into `/api/status` with tracked lag recovery.
  - Hardened `certs.rs`, `store.rs` (`0o600`/WAL/tx rollback), `cloud_ot`, `primary` mTLS/fileSync journal retention, `automation` DAG cycle/budget checks, `ble` `probe_inflight` / `adv_rx`, and `geek_ui` tests; added 15+ deterministic `xorshift64` PRNG fuzz & concurrent `OfflineKeys` tests (`161/161` tests green).

## 0.9.23 - 2026-12-23

- Sync `smarthome-core` to `8b33f9e` (`mesh-core` BTHome v2 `0x62`–`0x67` objects and `0xF0`–`0xF2` metadata framing).

## 0.9.22 - 2026-12-22

- **Security, Cluster Stability & Durable Timers (`smarthome-core@5dc5c0c`)**: Dynamic `Host`-aware CSRF validation, IPv4-mapped IPv6 (`::ffff:`) normalization, and LAN-only `/cgi-bin/luci/;stok=` guard (`luci_auth.rs`); `_`-prefixed internal SQLite table isolation (`_automation_timers` survives `sync2` hot replication); durable SQLite automation `delay`/`for`/`cooldown` timers across restarts; hysteresis cluster primary election; and dynamic HA MQTT BLE capability discovery.
- **Zero-Config UniHome `LINK-01` Handshake & UI Refresh**: Auto-generate `<data_dir>/local/unihome-link.json` (`0600` atomic fsync) with HMAC-SHA256 PSK and TLS cert SHA-256 fingerprint for zero-config local UniHome discovery, filter Apple `0x004C` Continuity BLE noise on macOS CoreBluetooth, and upgrade `:18088` / `:18086` console UI.

## 0.9.21 - 2026-12-22

- Sync `smarthome-core` (`b9fbe36`): honor SIG Mesh transition target fields (`0x8204`, `0x8208`, `0x824E`, `0x8260`, `0x8266`), clamp low `0x8260` CTL lightness to `1..=100%`, support `wy0*` `0..=100` percentage SIG lightness scale, and suppress spurious `1..=100` `0x824E` broadcasts on confirmed 16-bit lights.
- Multi-element SIG Mesh RX/TX routing (`ele_num` element indexing for multi-rocker switches & secondary CTL Temperature elements) and native SIG `2.2` Lightness / `2.3` CTL Temp / `2.4` HSL TX encoding in `ble::mesh_proxy`.

## 0.9.20 - 2026-12-21

### Changed, Optimized & Fixed / 架构去重、性能优化与修复

- **Shared `smarthome-core@21e2a1d` Kernel Unification** / **统一收敛至 `smarthome-core@21e2a1d` 共享内核**：
  - Deduplicated `src/ble/mesh_health.rs` (`PowerSource`, `WIFI_OVERRIDE_MODELS`, `is_wifi_override_model`, `classify_power_source`, `PowerSupplyBinding`, `SupplyBindingMode`, and `LifeguardObserver`) onto zero-allocation `mesh_core::classify` and `mesh_core::health`.
  - Deduplicated `src/ble/mibeacon.rs` (`0x5C01`/`0x5C02`/`0x484F`/`0x4850` EID decoding, `is_mibeacon_event_eid`, `is_zero_payload_event_eid`) onto `mesh_core::mibeacon`.
  - Deduplicated `src/integrations/unihome_link.rs` `LINK-01` authenticated framing (`FEATURE_FRAME_AUTH`, directional session MAC keys, `wrap_auth_frame`/`unwrap_auth_frame`, `try_decode_raw_frame`) onto `protocols_core::unihome_link`.
- **Zero Production `.unwrap()` / `.expect()` Guarantee** / **生产代码零 `.unwrap()` / `.expect()` 稳定性加固**：
  - Eliminated all remaining production `.unwrap()` calls across `src/ble/mesh_health.rs`, `src/ble/mibeacon.rs`, and `src/integrations/unihome_link.rs`.
- **Flash/SSD Disk-Wear & HA Recorder Reduction** / **闪存/SSD 磨损抑制与 HA 遥测去抖**：
  - Delegated `src/config.rs` atomic persistence to `mesh_core::persist::atomic_write_if_changed` (nofollow byte-equality + permissions check before temp-file allocation or `fsync`).
  - Integrated stateful 60s `mesh_core::telemetry::TelemetryGate` into `src/integrations/ha_mqtt.rs` so sub-deadband BLE temperature/humidity/illuminance/RSSI ADC noise updates in-memory state without flooding MQTT or Home Assistant Recorder SQLite/PostgreSQL, while discrete states and control replies publish immediately.
- **Management Console Visual Polish (`src/integrations/console.html`)** / **管理控制台排版与视觉打磨**：
  - Added frosted translucent sticky topbar, softened card borders, and enforced `tabular-nums` across live counters, tiles, badges, and status lines to eliminate numeric jitter.

## 0.9.19 - 2026-12-21

### Changed & Fixed / 变更与修复

- Aligned shared `smarthome-core` crates (`mesh-core` with `health` & `bthome` features, `protocols-core`) to `aa205d8`, migrating BLE Mesh health ring buffers and adaptive EMA/quantile timeout math to zero-allocation `mesh_core::health`. / 升级共享内核至 `smarthome-core@aa205d8`（启用 `health` 与 `bthome` 特性），将 BLE Mesh 健康监测环形缓冲与分位数超时计算迁移至零堆分配 `mesh_core::health`。
- Added unverified BLE Mesh probe candidate rotation, exponential retry backoff, and long-silence offline convergence (`unverified_silence_timeout`). / 新增未验证 BLE Mesh 探测候选轮换、指数退避与长静默离线收敛（`unverified_silence_timeout`）。

## 0.9.18 - 2026-12-21

### Changed / 变更

- Aligned shared `smarthome-core` crates (`mesh-core`, `protocols-core`) to `052c122` (Round 5 security & stability hardening: `tls-psk` key zeroization, strict bounds/fallback checks). / 对齐共享内核 `smarthome-core@052c122`（Round 5 安全与稳定性加固）。

## 0.9.17 - 2026-12-21

### Fixed / 修复

- **MiBeacon Extended Decoders & Raw EID Passthrough (`src/ble/mibeacon.rs`, `src/ble/mod.rs`)** / **MiBeacon 扩展解码与原始 EID 透传**：
  - Added direct `SENSOR_SIID=90` decoders for `0x5C01` (temperature), `0x5C02` (humidity), `0x484F` (no-one minutes), and `0x4850` (has-someone minutes).
  - Parsed AES-CCM authenticated v4/v5 frames with `stop_on_zero = false` so zero-length button/reset/doorbell event TLVs are preserved.
  - Passed through unmapped EIDs and richer UniHome `objects.py` EIDs (`0x484F`, `0x4850`, `0x5412`, `0x5413`, `0x560C/D/E`, `0x5661`, `0x561C`, etc.) to UniHome Link as raw `(0, eid, hex)` (with `"00"` for zero-length event TLVs) while keeping `local/appMsg/notify/iot/*` strictly on `siid > 0`.
- **Live Event EID Push & Non-Caching (`src/integrations/unihome_link.rs`)** / **事件类原始 EID 实时推送与免缓存**：
  - Classified legacy (`0x0003`/`0x0006`/`0x0007`/`0x000B`/`0x000F`/`0x0010`/`0x1001`/`0x3003`) and MIoT Spec v2 BLE event EIDs (`0x4800..=0x7FFF` with bit `0x0200`) as live events so repeated presses broadcast every time and never persist in `SUB` snapshots, while stateful raw property EIDs (`0x5413`, `0x484F`, etc.) remain cached and deduplicated.
- **Occupancy Power Classification & `proxy.*` Offline Parity (`src/ble/mesh_health.rs`, `src/ble/mesh_proxy.rs`)** / **存在传感器供电分类与 `proxy.*` 离线判定对齐**：
  - Synced `MAINS_OCCUPANCY_MODELS` / `MAINS_OCCUPANCY_PREFIXES` with UniHome `v0.6.20` (including `rhj.sensor_occupy.l730a` and `linp.sensor_occupy.es4b` as `PowerSource::Mains`).
  - Exempted `proxy.*` alongside `blt.*` from authoritative Mesh offline veto and Mesh unicast tracking.

## 0.9.16 - 2026-12-20

### Security & Fixed / 安全与修复

- **`LINK-01` (`src/integrations/unihome_link.rs`)**: Implemented byte-exact UniHome `v0.6.18` feature-bound HMAC-SHA256 proofs (`FEATURE_FRAME_AUTH = 0x01`), directional session MAC keys (`xhl1-mac-c2s` / `xhl1-mac-s2c`), and framed integrity envelopes (`[uvarint len][dir(1B)][seq(8B BE)][inner][hmac(32B)]`) for all post-`READY` traffic including broadcasts; keyed TCP rejects unframed downgrade by default unless `allow_unframed_tcp_auth = true`.
- **`LINK-07` (`src/integrations/ha_mqtt.rs`)**: Tracked per-topic SHA-256 discovery payload hashes and periodically refreshed device metadata so updated names/models re-publish retained HA MQTT discovery without reconnecting.
- **`PKG-01` / `PKG-05` (`src/integrations/luci_api.rs`, `src/integrations/mod.rs`, `src/integrations/console.html`, `xiaomihub*/config.yaml`)**: Enabled verified HA Supervisor Ingress (`ingress: true`, `ingress_port: 18088`, `ingress_entry: /identity`, `host_dbus: true`, `homeassistant: "2026.9.0"`) trusting only `172.30.32.2`/loopback with validated `X-Ingress-Path`, rejecting spoofed LAN headers.
- **`LAN-09` (`src/integrations/luci_api.rs`)**: Enforced `Origin`/`Referer` CSRF checks on loopback identity/config writes even when a valid `stok` token is supplied.
- **`LAN-05` (`src/integrations/geek_ui.rs`, `src/integrations/luci_api.rs`)**: Blocked cross-origin and anonymous non-loopback access to `/__xh_geek_passcode` and added single-use 60s handoff tokens (`?xh_handoff=...`) issued by authenticated LuCI `/api/geek-passcode`.
- **Random first-boot admin password (`src/config.rs`, `config.example.toml`)**: Removed hardcoded `"XiaomiHub"` default password fallback; generates a strong random password to `identity/current/luci_password` (`0600`) on first boot while honoring `LUCI_PASSWORD` env var and HAOS `luci_password` option.
- **`PKG-04` (`xiaomihub*/build.yaml`, `xiaomihub*/Dockerfile`)**: Replaced circular `build_from` references with `ghcr.io/elvin-li/xiaomihub:0.9.16`.
- **`PKG-07`**: Synced documentation versions to `0.9.16` / `0.9.16-native` with HA `2026.9.0+` floor.

## 0.9.15 - 2026-12-20

### Fixed / 修复

- **Virtual central hub MiIO LAN UDP & OT RPC replies (`src/cloud_ot/mod.rs`, `adaff75`)** / **虚拟中枢 MiIO LAN UDP 与 OT RPC 应答修复**：
  - Unified `build_miio_rpc_response` and added `serve_lan_miio_sock` so `get_properties`, `set_properties`, and `action` return structured MiIO responses (`code: -4001` for unsupported hub-level properties/actions) instead of generic `["ok"]`, alongside `miIO.info` / `_otc.info` / `local.status`.
- **Audit fixes (`UH-05`, `LINK-06`, `PKG-11/12`, `dd2178d`)** / **审计问题修复**：
  - **`UH-05` (`src/ble/mesh_health.rs`)**: Advanced `next_probe_at` by `offline_backoff_s` when an `Offline` device yields a non-failure or unverified probe result (and `Suspect` retry backoff on unverified commands) to prevent tight probe loops.
  - **`LINK-06` (`src/integrations/unihome_link.rs`)**: Failed closed with `FT_ERROR` (`E_AUTH`) when `require_auth_on_unix` is enabled and the auth key is empty.
  - **`PKG-11/12` (`xiaomihub/config.yaml`)**: Added `homeassistant: "2026.9.0"` minimum version floor and set `/share` mapping to `read_only: true`.

## 0.9.14 - 2026-12-19

### Changed & Added / 重大切换与新增

- **Canonical `xiaomihub` switched to Native Rust (`01cd735`)** / **主线镜像切换为原生 Rust 单文件版**：
  - `xiaomihub` now ships the identical `0.9.14` Native Rust image (~14 MB RAM, ~4.6 MB binary, zero Python / `qemu-arm` / proprietary files) across `aarch64`, `amd64`, and `armv7`.
  - Automatically migrates unset fields from legacy `identity/current/*`, `basegw_state.json`, and `unihome-link.json`.
  - Synced `xiaomihub/translations/{en,zh-Hans}.yaml` to all 21 Native Rust configuration options.
- **Phase-2 Lifeguard three-state BLE Mesh health monitor (`038ebde`)** / **Phase-2 Lifeguard 三态健康监测**：
  - Power-aware `Mains`/`Battery`/`Sleepy`/`EventOnly` classification, `Online`/`Suspect`/`Offline`, adaptive EMA/p90 timeouts, circuit breaker, canary checks, and Flex switch bindings.
- **UniHome Link & `smarthome-core@d706d0b` (`945517b`, `b57c5dd`)**:
  - Preserved offline BLE status on seed and emitted `avail` on recovery; `PIID_ACTION (90,10)` live-only (no button replay on reconnect).
  - Strict `tls_psk` ECDHE-PSK / plain-PSK isolation, IPv6 normalization, and `io_mqtt` QoS 2 / `CONNACK` / `DISCONNECT` hardening.

> See [xiaomihub-native/CHANGELOG.md](../xiaomihub-native/CHANGELOG.md) for `0.9.7`–`0.9.13` Native Rust release notes.

---

### Legacy Python Container Edition History (`main` branch)

## 0.6.4 - 2026-12-15

### Fixed

- **小米扫码登录分片域名与全链路容错加固 (`lib/offline/xiaomi_cloud.py`, `luci/luci_shim.py`)**：
  - 放行 `*.account.xiaomi.com`（如 `c3.lp.account.xiaomi.com`、`c3.account.xiaomi.com`）、`*.id.mi.com`、`*.api.io.mi.com` 与 `*.fds.api.xiaomi.com` 分片子域，配合严格 DNS 标签、端口与无凭据 URL 校验防 SSRF。
  - 修复 STS 多跳重定向（最多 8 跳 + `skipUrl` 回退），过滤 `EXPIRED`/`deleted`/`null`/`none` 及占位符 Token，按域名与 Cookie 名分级优先选用 `.api.io.mi.com` 的 `serviceToken` / `yetAnotherServiceToken`。
  - 兼容长轮询省略 JSON `userId` 而由 `cUserId` 或 STS Cookie 下发身份的场景，并在 RC4 请求 Cookie 中按需携带 `cUserId`（仅含 `cUserId` 时不发送空 `userId=`）。
  - 区分长轮询 `lp` 瞬态错误（HTTP `408`/`429`/`5xx` 与最多 8 次连接重置自动等待重试）、终态过期（HTTP `401`/`404`/`410` 与码 `70016`/`87001`/`10002`/`20003`/`21327`）与拒绝错误，透出安全域名校验后的 `notificationUrl`，并在 `luci_shim.py` 保留 `400`/`403`/`404` 响应码。
- **Mesh 识别、二维码画布与管理页交互 (`lib/offline/xiaomi_cloud.py`, `luci/views.py`)**：将 `pid == 21` 纳入 BLE Mesh 设备识别，改用浮点模块步距估算；修复管理页重复刷新二维码画布逐次缩小问题，并在同步成功后展示共享家庭/占位密钥告警提示。

## 0.6.2 - 2026-12-15

### Fixed

- **Repo Hygiene CI Checks (`lib/test_checked_in_config.py`)**: Excluded hex literals (`0x...`) from `FieldCapAgreementTests._CENSUS_RE` as documented, and exempted `ot/ble/protocol_core.py` `__all__` constants (`MESH_GROUP_ADDR_MIN` / `MESH_GROUP_ADDR_MAX`) from `RunnerEnvironmentTests` env-var scan.

## 0.6.1 - 2026-12-15

### Improved & Fixed

- **Mesh SEQ 水位持久化写屏障**：加固 `ot/ble_gateway.py` 的 `_save_seq_watermark()`（引入 `_seq_synced` 与 `want_sync` 判定），跨段推进、IV 变更或强制落盘时触发 `sync=True`，避免常规步进频繁触发同步刷盘。
- **本地 MIPS 属性实时推送至 UniHomeLink**：在 `lib/unihome_link.py` 新增 `publish_mips_props()` 并于 `ot/mips/bt_bridge.py` 本地及远端 `properties_changed` / `event_occured` 回调接入实时转发，减少 UniHome 侧主动轮询。
- **共享协议核心与跨仓黄金向量测试**：接入字节级一致的 `ot/ble/protocol_core.py`，由 `ot/ble/mesh_proxy.py` 与 `ot/ble/mibeacon.py` 统一委托纯函数，新增 `ot/fixtures/xiaomi_protocol_vectors.json` 与 `ot/test_protocol_vectors_parity.py`。
- **成员身份 / 能力 / 控制权限非破坏性保护**：在 `lib/unihome_link.py` 防止占位目录项、被动只读或 `ble` 广播覆盖已有身份与 `mesh` / `writable` 权限；在 `ot/mips/central_service.py` 通过 `self._client_identities` 在客户端离网重连或主备切换时保留成员 IP 与扩展身份元数据；同步包含多镜像层 OCI whiteout/opaque 目录合并修复（`apple_apply`）。

## 0.6.0 - 2026-12-14

### Major Refactor & Performance (备中枢全原生去壳零 `qemu-arm`、进程内 Broker、三阶段子包架构重构与 `200 MiB` 容器上限)

- **备中枢全原生去壳（零 `qemu-arm`）与 ABI 自适应回退**：
  - 原生实现 `ot/mips/property_service.py`（完整兼容 Android 共享内存属性协议、`mgetprop` / `msetprop`、`persist.*` 持久化迁移及启动前 ELF/符号 ABI 自适应探测与回退）、`ot/mips/hotdatasync.py`（`hotDataSync` v3.4 协议与 `hot_data_v2.db` 实时同步）及 `ot/mips/central_service.py`（mTLS 备中枢链路、主备协商、设备清单与全套 `mips_callapi` 响应）。
  - 完整保留官方二进制及云端/本地 OTA 升级能力；当检测到固件更新导致 ABI 不兼容或角色升为主中枢时自动平滑回退官方组件。
- **进程内 MIPS Broker 与运行时瘦身（常驻 4 进程、总 PSS 降至 `40.59 MiB`）**：
  - 新增纯 Python 进程内 MQTT 代理 `LocalMipsBroker`（`ot/mips/broker.py`，支持 `XH_NATIVE_MIPS_BROKER=0` 回退 `mosquitto`），消除独立的 `mosquitto` 子进程。
  - 在 `central_service` 原生运行时跳过空闲 `dnssd_bridge` 并改为按需延迟启动；在 `lib/central_certs.py` 中使用标准库校验 mTLS 证书对，避免 PID 1 启动阶段加载 `cryptography`（Rust/CFFI）。
  - Apple `container` 备中枢模式实测常驻仅 4 个进程（`supervisor.py`、`stunnel`、`miio_client`、`syslogd`，**0 个 `qemu-arm`**、**0 个 `mosquitto` 子进程**），总 PSS 由 `72.23 MiB` 降至 `40.59 MiB`（`41,566 kB`）。
- **三阶段核心架构重构与子包模块化**：
  - 抽离公共运行时基元与网络基础设施：`lib/runtime.py`、`lib/wire/central_profile.py`、`lib/central_certs.py`、`lib/net/mqtt_client.py`（消除 ~776 行重复 MQTT 状态机）、`lib/net/http_server.py`。
  - 将扁平模块重组为内聚 Python 子包 `ot/mips/`、`ot/ota/`、`ot/pack/`、`ot/ble/`、`lan/mdns/` 与 `luci/{auth,views}.py`，同时保留顶层兼容入口与完整测试覆盖；`luci/luci_shim.py` 拆离 `IDENTITY_HTML` 至 `luci/views.py` 后体积显著精简。
- **本机 Apple `container` 内存上限下调至 `200 MiB`**：
  - `scripts/apple-up.sh` 将 `--memory` 上限由 `384M` 下调至 `200M`，同步更新 `Dockerfile`、`Containerfile.apple`、`docker-compose.linux.yml`、`README.md`、`README_EN.md` 与 `docs/INSTALL.md` 中的资源基线说明。

## 0.5.5 - 2026-12-14

### Fixed & Optimized (`/identity` 顶栏胶囊像素对齐、公共函数抽离、内存与容器体积精简)

- **修复 `/identity` 顶栏状态徽章与按钮高度差及 `[hidden]` 误显示（`luci/luci_shim.py`）**：
  - 将全局 `.warn` 样式收窄为 `p.warn` 并为 `.badge` 清零 `margin`，消除 `<span class="badge warn">`（`#hdr-role` / `#hdr-auth`）因 `margin-bottom: 10px` 引起的 `5px` 纵向错位。
  - 为 `.top-acts .badge, .top-acts button.sm` 统一固定 `block-size:30px`（`pointer:coarse` 下 `34px`）、`padding:0 12px`、`font-weight:600` 与 `line-height:1`，实现两枚状态徽章与右侧按钮像素级对齐。
  - 添加全局 `[hidden]{display:none!important}`，解决 `.top-acts button.sm{display:inline-flex}` 覆盖浏览器 `[hidden]` 导致未解锁时仍显示 `退出会话` 按钮的问题，并为 `.card` 与 `.tile` 增加 `contain:layout style` 隔离局部重排；在 `lib/test_identity_page_ui.py` 新增回归测试。
- **公共逻辑抽离与死代码清理（`lib/safeio.py` 等 18 个模块）**：
  - 在 `lib/safeio.py` 提取公共 `env_str`、`first_env_flag`、`clean_text`（遵循统一控制字符集）与 `ip_sort_key`，复用替换 `lib/`、`lan/`、`ot/`、`mesh/` 下多处重复辅助函数；删除未使用别名/结构体与多余导入，并将 `ot/central_pack_runtime.py` 循环内正则提升为模块常量 `_SAFE_IDENT_RE`；重写多处陈旧或过去式注释。
- **内存与包体积进一步收紧（实测总 PSS 降至 ~74.33 MiB）**：
  - 为 `LoginThrottle`、`RefreshGate`、`NoiseHandshake`、`BeaconBridge`、`PrimaryBrokerListener`、`_OrphanZombieReaper` 添加精确 `__slots__`。
  - 在 `ot/linux_ota_apply.py` 的 `_PRUNE_PATHS` 补充已由原生总线接管的 5 个胶水二进制（`centralCtl_service`、`othook_service`、`file_sync_secondary`、`ot_service`、`basegw_service`）。
  - 收紧 `.dockerignore`、在 `Dockerfile` / `Containerfile.apple` 追加裁剪 Alpine Python 冗余标准库并统一配置 `MALLOC_ARENA_MAX=1` 与 `MALLOC_TRIM_THRESHOLD_=65536`，更新 `docs/INSTALL.md` 内存基线说明。

## 0.5.4 - 2026-12-14

### Changed & Optimized (两梯队 QEMU 胶水进程合并与共享单总线重构，容器内存再降 25 MB)

- **两梯队共 5 个胶水 `qemu-arm` 进程整合与共享单总线（`ot/mips_bus.py`、`ot/mips_glue_services.py`、`ot/mips_http_service.py`、`ot/central_pack_runtime.py`、`scripts/supervisor.py`）**：
  - 提取公共传输客户端 `MipsBusClient`（单条连接、单个 `selectors` + `WakePipe` 循环、支持动态增减订阅与额外非阻塞 socket 复用），使原生 `http` 与 5 个胶水服务共享 PID 1 内同一条 `xh-mips-bus` 线程与单个 `mosquitto.sock` 连接。
  - 在完整保留云端/本地 OTA（`miio_spec_responder`、`othook` 动态加载 `/etc/othook_config.json`、`centralCtl` 原子写 `ota-apply.request`）及 `secondary -> primary` 故障接管能力的前提下，以原生模块替代 `centralCtl_service`、`othook_service`、`file_sync_secondary`、`ot_service`、`basegw_service`，并将 `bridge_service` 与 `proxy_service` 收敛至 `primary`-only（容器常驻 `qemu-arm` 由 **10 个降至 3 个**，`pack_active` 时跳过空闲 `centralctl_peer` 轮询线程）。
  - 提取公共流式 JSON 解析 `lib/wire/mips.py::extract_json_objects` 与 `lib/wire/mqtt.py::build_unsubscribe`，消除 `ot/miio_spec_responder.py` 重复解析代码与约 148 行冗余 MQTT 循环代码。
  - 本地 `xiaomihub` 容器实测（`gw_role=secondary`）：总内存由 `103,203 kB (100.78 MiB)` 降至 `77,571 kB (75.75 MiB)`（**净降 25.03 MiB / -24.8%**）。
- **控制台对齐与宿主机/PID 1 内存优化**：
  - 修复 `/identity` 顶部 `#hdr-auth` 徽章组垂直对齐，并压低 PID 1 与 macOS `CoreBluetooth` 扫描端内存占用。

## 0.5.3 - 2026-12-13

### Changed (`/identity` 控制台 5 分区侧栏工作台重构)

- **侧栏 + 顶栏 5 分区桌面工作台（`luci/luci_shim.py`）**：将原单列平铺长页重构为粘性左侧导航栏与主工作区 5 个独立视图（`总览与向导`、`身份与容灾`、`蓝牙与 Mesh 网关`、`本地联动桥接`、`离线模式与密钥`），并新增顶栏全局状态与 `#hdr-auth` 点击解锁条、侧栏运行节点实时摘要、独立本地 OTA 维护卡片及均衡双栏卡片布局。
- **交互与响应式细节优化**：采用 `hidden="until-found"` 配合 `beforematch`、`hashchange` 与 `invalid` 自动切页和展开折叠项；修复 `.side-meta` 多行换行转义与卡片间距，修复 `@media (max-width:960px)` 下移动端横向溢出（侧栏收起为内部横向滚动导航条，零横向溢出）；同步将 `lib/test_identity_page_ui.py` 中的 `PAGE_LIMIT` 放宽至 `80_000`（未压缩 67.3 KB / gzip 19.8 KB），保留全部表单契约、无障碍与安全校验不变。

## 0.5.2 - 2026-12-13

### Fixed (`apple_hostd` 启动清理与 UDP `:54321` 端口冲突降级)

- **修复 `lan/apple_hostd.py` 启动 `finally:` 未绑定变量异常**：在 `try:` 外提前初始化 `mqtt_l` 与 `mdns_wake`，确保早期端口绑定失败时正常执行已打开桥接资源的清理与日志落盘而不会抛出 `UnboundLocalError`。
- **UDP `54321` 端口占用优雅降级**：当宿主机其他服务占用 `UDP :54321`（`EADDRINUSE`）导致 `apple_bridge.UdpBridge` 无法绑定时，记录告警日志并继续启动 TCP 端口桥接（Geek UI `:18086`、LuCI `:18088`、FileSync `:18873`）、`central-tls`、mDNS 自动协商、CoreBluetooth BLE 扫描与 OTA 监视器，避免连带退出。

## 0.5.1 - 2026-12-13

### Changed & Optimized (吸收 `UniHome v0.3.6..v0.3.9+` 修订与五域全面加固提速)

- **吸收 `UniHome v0.3.6..v0.3.9+` BLE/Mesh、ESPHome 与底层 I/O 修订**：
  - `ot/ble_mesh_proxy.py`：为 `OP_LIGHTNESS_STATUS`（`824E`）、`OP_CTL_STATUS`（`8260`）、`OP_CTL_TEMP_STATUS`（`8266`）补充 5/9 字节过渡尾字节解析；将 `_raw_pdu_dedup` 后移至 `decrypt_network_pdu` 验密之后，并新增 `(iv_index, seq, src)` 后置 `_net_dedup`（上限 `512`）在解密上层载荷前丢弃中继降 TTL 重复帧；新增 `_max_rule_ele_num()` 自动补齐次要元素映射。
  - `ot/ble_gateway.py` 与 `ot/ble_mesh_provision.py`：解析 `MiBeaconFrame.registered` 并引入 60s 有界 `_registered_seen` 防止双广播交替误报未配网，批量读写限制每包上限 `64` 条，关闭 BLE 时清理 `_pending_rssi`，并为云端鉴权/绑定结果透传 `req_id`（`inflight_rid`）拦截过期会话应答。
  - `lan/esphome/api.py` 与 `lan/ble_scanner.py`：加入 TCP Keepalive 探测参数、`cccd_handle` 短 UUID 匹配、单次遍历 `_parse_relevant_ad_structures`、`_writer_needs_drain` 快路径、Future 身份校验 `.pop()`、`close()` 同步停任务、`0x1828` Proxy 15s 强信号防降级保护及每 128 包批量淘汰。
  - `lib/safeio.py`、`lib/wire/mips.py` 与 `lib/net/tcp_splice.py`：将 `_IDENTICAL_SHORT_CIRCUIT_LIMIT` 提至 `4 MiB` 并跳过纯读校验无谓 `fsync`；`unpack_mips_payload` / `unpack_mips_message` 通过 O(1) NUL 探测直接拒绝超长 `reply_topic`；`tcp_splice` 对普通事件对象将 `select` 等待封顶为 `0.5s`。
- **五域（`mesh/`、`ot/`、`lan/`、`lib/`、`luci/`）事件驱动唤醒、防泄漏与热路径优化**：
  - `mesh/`（`mqtt_whc.py`、`xiaomi_cab.py`、`tbus_ubus.py`、`tbus_apinfo.py`、`tbus_netapi.py`、`meshctl.py`）：引入会话级 `WakePipe` / `WakeableEvent` 消除 1 Hz 空转，完善连接拨号 `BaseException` FD 防泄漏、`blake2b`/SQLite+WAL 缓存签名、预编码静态帧与 `@lru_cache` blobmsg 头部及断管安全日志。
  - `ot/`、`lan/`、`lib/` 与 `luci/`：修复 `_CloudOpener.fetch` 异常处理缺失 `import contextlib` 隐患；为 `ot/mips_http_service.py` 连接池接入 `select` EOF 探测；为 `ot/miio_spec_responder.py` 缓存签名引入 64 KiB 以内 `blake2b` 内容摘要；为 `lan/geek_ui.py` 与 `luci/luci_shim.py` 的缓存/HEAD 路由免解压直出压缩载荷，新增 QR 轮询 `_qsid` 代际防重入与 `isprintable()` 日志/正则加速。

## 0.5.0 - 2026-12-12

### Changed & Optimized (开启 `0.5.x`：吸收 `UniHome v0.3.1..v0.3.5+` 核心 I/O、ESPHome 集群、BLE Mesh 2.0 与配网加固)

- **核心 I/O 减损、二进制协议零切片与云端加解密加速（`lib/`）**：
  - `lib/safeio.py` 新增 1 MiB 以内 `_matches_existing_nofollow` 字节一致性短路（`O_NOFOLLOW | O_CLOEXEC` 校验常规文件并在必要时修复权限或执行 `fsync`），降低长期运行的闪存重复写损耗；`lib/device_list.py` 默认透传 `skip_if_unchanged=skip_unchanged` 保持原子替换契约；
  - `lib/unihome_link.py` 支持 `dec_uvarint` / `_dec` / `decode_frame_inner` 与 `FrameDecoder.feed()` 在 `[pos, limit)` 原区间零切片解码，消除每帧 `memoryview` 切片开销，将排空 `_buf` 收缩阈值收紧至 4096 B，并按热路径重排 `_enc()` 类型分支；
  - `lib/wire/mips.py` 新增 `unpack_mips_payload()` 无 `MipsMessage` 分配快路径与 `@lru_cache` 编码头缓存；`lib/ha_mqtt.py` 为 `node_id_for_did()` 启用 `@functools.lru_cache(maxsize=2048)`；
  - `lib/offline/xiaomi_cloud.py` 将 `RC4` S-box 转为 `bytearray(range(256))`，新增线程安全 `_rc4_drop1024_crypt`（优先调用 `cryptography` C `ARC4`，不可用时回退纯 Python `RC4`），并将 `_signed_nonce` / `_rc4_params_signature` 升级为流式 `hashlib.update()`。
- **ESPHome 代理集群、CoreBluetooth MAC 恢复与 LAN 通道（`lan/`）**：
  - `lan/esphome/api.py` 模块级缓存 `ChaCha20Poly1305`，增加 2 字节 varint 快路径与零切片 AD 解析（直接跳过 `0x02 0x01 xx` flags），热路径优先分发原始广播与 GATT 通知，新增 `ble_connected_addrs`、`supports_ble_proxy`、`_peer_disconnecting` 断开竞态保护，并在 BLE 掉线时重抛 `gatt_start_notify` CCCD 异常；
  - `lan/esphome/pool.py` 与 `lan/esphome/__init__.py` 新增 `ProxyHealth`、`cluster_roles()`（`12.0` 滞回与 `60s` 最小保持期）、`proxy_health_snapshot()` 与最多 2 节点的错峰协同 ADV 发包（`25 ms` 错峰、`150 ms` 宽限与取消清理）；隔离旧客户端过期回调、清理移除代理、跳过无蓝牙代理能力的 ESP8266 节点、清除重试前的旧 `ble_disc_ev` 与孤儿连接并清理被取消的 BLE 槽位，同时在 `run_prov_session` 中识别 `properties & 0x04` 无响应写特征；
  - `lan/ble_scanner.py` 新增有界 `_uuid_mac` 缓存（上限 512）从带内嵌 MAC 的 `0xFE95` 帧恢复 macOS CoreBluetooth UUID 对应的真实 MAC，并在退出时清理 `seen_devices` 与等待取消的 `adv_tx_tasks`；`lan/central_secondary.py` 证书指纹纳入 `st_ino`；`lan/miio_lan.py` 预计算 `_PAD_BYTES` 消除每包填充字节分配。
- **BLE Mesh 2.0 安全性、配网兼容与 MiBeacon 网关加固（`ot/`）**：
  - `ot/ble_mesh_proxy.py` 在 `ProxySarAssembler.feed()` 复制前拦截超长首包，使用普通 `dict` 替代 `OrderedDict` 做原始 PDU 去重，预编译 `_ST_SEG_HDR` 打包分段头，拒绝同 IV Index 下 `SEQ` 回绕复用并在 `PROXY_MSG_BEACON` 推进 IV Index 时重置 `seq = 1`，新增 0.8s / 32 条 Indication ACK 去重，并为 `UnprovMeshDevice` 增加 `was_known` 标记；
  - `ot/ble_gateway.py` 引入 `_SEQ_BLOCK_RESERVE = 256` 减少常规运行期 `mesh-seq.json` 写盘（`force=True` 仍落精确 `seq`），`_MAX_CACHED_DEVS` 优先淘汰无 `beaconkey` 设备，`decrypt_mibeacon()` 使用预编译 `_STRUCT_NONCE_V4` / `_STRUCT_NONCE_V2` 直接索引打包，接入 Indication ACK 0.8s 去重与已配网 Mesh 复位 `was_known` 标记，并以 `not (fctrl & 0x0100)` 防止已注册设备误判为未配网；
  - `ot/ble_mesh_provision.py` 区分 `RDT_TYPE_DEV_SIGN = 0x04` 与 `RDT_TYPE_SERVER_SIGN = 0x08`（保留 `RDT_TYPE_SIGN` 别名），`wait_dev_sign` 同时兼容设备端签名类型 `0x04` 与 `0x08`。

## 0.4.6 - 2026-12-10

### Changed & Optimized (0.4.x 收口全域重构、跨项目优化吸收与控制台升级)

- **小米原生 `central_software_pack` 解包与运行期确定性补丁（`ot/linux_ota_apply.py`、`ot/central_pack_runtime.py`）**：
  - 自动阻断 `basegw_service` 可能触发的清库与宿主重启脚本（`basegw_system_restore*.sh` / `basegw_system_clear_*.sh`），并修正 `persist.http.expire_time` 属性错写；
  - 补齐缺失的 `#!/bin/sh` 解释器声明与 POSIX `$RANDOM` 空值兜底（修复 `miio_ota_on_online.sh` 非法 JSON），修复 `get_autowebconfig_url.sh` 错失 `"$@"` 的 `reply_error`、精确化 `mgetconfig.sh` 键解析并加固 `diag_ping.sh`、`othook_config.json` 与 `mosquitto.conf`（`127.0.0.1:8884` + `notifications false`）；
  - 进一步清理 16 个损坏的 `procps-ng` ELF 与 `libmosquittopp.so*`（再减 ~1.78 MiB），为常用运维命令重建 BusyBox 软链，重新映射 `etc/ssl/certs/<hash>.0` 与 `cert.pem` 至 `ca-certificates.crt` 恢复 `libcurl` TLS 校验，并自动将当前路由器 `model` 加入 `acl.json`。
- **吸收 `unihome` (`v0.2.8..v0.3.0`) 与 `esphome-xiaomi-mesh` (`v0.9.2..v0.11.1`) 协议与性能优化**：
  - `lib/unihome_link.py` 对齐 `4 MiB` 帧上限（鉴权前限制 `4096 B`）、1 字节 varint / `FrameDecoder` 零拷贝快路径、512 KiB `SUB` 分片、`_state_rev` 缓存与 `PROPS` 属性去重，支持无 `devInfo.db` 时直接加载独立 `offline-keys.json` 并把 `devInfo.db-wal` 纳入签名；
  - `ot/ble_mesh_proxy.py`、`ot/ble_gateway.py` 与 `lib/offline/xiaomi_cloud.py` 新增小米 `0x038F` `OP_MIOT_INDICATION`/`ACK`、`C3`/`C4`/`C5`/`CE` 强类型载荷、SIG Light HSL (`826D`/`8276`–`8278`)、OnOff 过渡态、`rules_by_notify` 多规则共存、Provisioner 地址过滤、MiBeacon 零分配 RSSI 早筛、占位 `beaconkey` 拦截、完整 v5 EID 表及扫码次级 `NetKey`/`AppKey` 对账；
  - `lan/esphome/` 与 `lan/ble_scanner.py` 修复非请求态断连僵尸 GATT 会话、重订阅冲突上限、Noise 帧边界检查、零分配原始广播解析与 `adv_tx` 回退。
- **Web 门户页、`/identity` 控制台与部署体验升级（`luci/luci_shim.py`、`scripts/`、`xiaomihub/`）**：
  - `GET /` 升级为 `2,066 B` 明暗双色网关门户卡片，新增 1-RTT `/api/bootstrap` 聚合接口并将 `IDENTITY_HTML` 精简至 `~54.3 KB`；新增吸顶角色/会话栏、4 宫格运行总览与一键脱敏诊断复制、双路径部署向导、密码显隐开关、HTTP 剪贴板回退及高级参数折叠；
  - 修复 HAOS `xiaomihub/build.yaml` 指向多架构预编译镜像并直连 `webui` 至 `/identity`；升级 `detect_lan_ip()` 自动跳过 `tun*`/`wg*`/`tailscale*`/`docker*`/`100.64.0.0/10` 虚拟网卡，并为 `scripts/apple-up.sh` / `Containerfile.apple` 增加 `docker.io` 回退镜像支持。
- **线程、内存与非商业不可修改许可加固**：
  - `lib/net/tcp_splice.py` 重构为单线程双向 `selectors` 多路复用；`scripts/supervisor.py` 合并守护循环并将 `gc.freeze()` 前移至工作线程启动前（容器 PSS `~100.9 MB`，`PID 1` 常驻线程降至 `16`）；全仓、容器元数据与控制台统一声明严格非商业且禁止修改许可。

### Fixed

- 移除 `lan/mdns_common.py` 硬编码个人 `mid`，修复多用户局域网 `0x14` 主中枢自动认领；加固 `lan/linux_mdns.py` 启动保护期与故障切换；修复 `lib/identity_store.py` 瞬时读错抹除、`lib/offline/store.py` 批提交死锁、`lib/ha_mqtt.py` QoS>0 `PUBLISH` 偏移与 `rbuf` 失步、`lan/central_secondary.py` TLS 1.3 Ticket 阻塞、`lan/geek_ui.py` 坏 Gzip 连接泄漏、`ot/mock_ot.py` 二进制 `0x7b` 帧头卡死、`ot/dnssd_bridge.py` `SCM_RIGHTS` 阻塞写、`mesh/mqtt_whc.py` 半包卡顿及 `lib/test_mock_ot.py` / `lib/test_luci_shim_security.py` 并发测试竞争。

## 0.4.5 - 2026-12-09

### Fixed

- **Linux Python 3.12 工作线程 C 栈溢出（`SIGSEGV`）修复**：移除 `ot/mock_ot.py`、`ot/run.py`、`scripts/supervisor.py`、`lan/apple_hostd.py`、`lan/central_pass.py` 与 `lan/prod_splice.py` 中的 `threading.stack_size(256 * 1024)` 覆盖，保持平台默认按需分页线程栈容量（物理 RSS 零额外开销），确保深层嵌套 JSON 解析等 C 扩展递归在 CPython 3.12（`Py_C_RECURSION_LIMIT = 10000`）下正常抛出可捕获的 `RecursionError` 而非触发进程级 `SIGSEGV`。

## 0.4.4 - 2026-12-09

### Changed & Optimized (全仓深度重构、性能与瘦身优化)

- **全仓架构精简与公共逻辑收口（107 个生产文件净减 12,564 行 / -733 KB / -24.9%）**：扩展 `lib/safeio.py`（`repo_root`、`data_dir`、`env_flag`、`is_offline_env`、`local_config_path`）、`lan/mdns_common.py`、`ot/ota_common.py` 与 `scripts/lib.sh` 公共辅助并统一复用，并在 `luci/luci_shim.py` 合并统一配置写入路由；清理多模块未使用的死函数、僵尸变量、冗余封装与无效导入；全仓注释与文档字符串统一重写为精炼准确的现时态说明。
- **Web 控制台常驻内存释放与渲染性能优化**：`luci/luci_shim.py` 初始化后即释放未压缩的 `IDENTITY_HTML` 与字节副本，仅常驻 `~16 KB` Gzip 压缩体并通过 `__getattr__` 按需解压（释放约 105 KB 常驻内存）；首屏下方分区启用 `content-visibility: auto` 隔离重排，前端 `$()` 升级为 O(1) DOM 查找缓存；`lan/geek_ui.py` 免码自动登录由高频定时轮询升级为 `MutationObserver` + `visibilitychange` + `document.hidden` 按需触发，后台页签零无效唤醒。
- **核心热路径加速与容器镜像瘦身**：`ot/ble_gateway.py` 与 `ot/ble_mesh_proxy.py` 预编译 `struct.Struct` 格式与 MIoT/SIG 编解码查找表，`ot/mock_ot.py` 与 `ot/miio_spec_responder.py` 增加 ASCII 快速路径与单包响应直出；`Dockerfile`、`Containerfile.apple` 与 `.dockerignore` 对齐 `PYTHONOPTIMIZE=2` / `MALLOC_ARENA_MAX=2` 并进一步裁剪运行期无关标准库（`xmlrpc`、`curses`、`pydoc`、`doctest`）及构建上下文；容器全进程总 PSS 降至 `~100.8 MB`（`PID 1` 常驻线程由 24 降至 17）。

### Fixed

- 修正 `lib/ha_mqtt.py` `load_devinfo_catalog` 在显式符号链接拒绝与空离线目录边界下的返回签名，并完善 `lan/mdns_common.py` 正则命名与单调时钟对齐以适配全平台 CI 门禁检查。

## 0.4.3 - 2026-12-08

### Fixed (重大 Bug 修复)

- **macOS CoreBluetooth 原生 `@autoreleasepool` 严重内存泄漏修复（`1.94 GB -> 66 MB`）**：修复 `lan/ble_scanner.py` 在 macOS 上经 PyObjC 持续回调 CoreBluetooth 时未在 `asyncio` 事件循环周期排空 Objective-C 自动释放池的原生堆泄漏（连续运行数天会累积上千万个 `__NSFastEnumerationEnumerator` / `Swift.StringStorage` 对象并占满系统压缩内存，而常规 `ps` RSS 仅显示十余 MB）；同时在原生层通过 `objectForKey_("kCBAdvDataServiceData")` 与 `CBUUID`（`FE95` / `1828`）O(1) 预过滤跳过非米家广播遍历，实测原生堆稳定在 `~13 MB`、压缩内存 `0 B` 且长期零增长。
- **BLE / BLE Mesh 控制循环慢连接阻塞与命令静默丢弃修复**：将 `ot/ble_gateway.py` 与 `ot/mips_bt_bridge.py` 中对 `miio_client`、Mesh Proxy 与 MIPS 总线的同步阻塞发送替换为 `512 KiB` 有界非阻塞写缓冲 + `select` 可写事件驱动冲刷（停滞满 2 秒自动断连重连），避免下游慢连接拖停整个 BLE/Mesh 控制循环；同时修复 `ha_cmd_q` 满 256 条时静默挤掉旧命令却返回已接受的问题，改为显式返回忙（背压）。
- **Linux mDNS 异步探测误清失败计数导致主备故障切换停滞修复**：修复 `lan/linux_mdns.py` 非阻塞 TCP 存活探测在 `EINPROGRESS` 连接等待期间误判为成功并清零 `fail_counts`，导致主中枢失联后无法按预期触发 mDNS 重新确认与故障接管的问题；将等待（`None`）、存活（`True`）、失败（`False`）三态严格分离并在探测完成当轮立即推进重确认。
- **离线密钥库并发写丢失更新与文件锁重入自锁修复**：将 `lib/offline/store.py` 的学习密钥持久化升级为单写者 Group-Commit 批量合并原子落盘 + 同线程可重入跨进程 `fcntl.flock`，彻底消除并发写入覆盖丢数据及同线程重入自锁。
- **宿主机守护备角色与 macOS 系统 Python 3.9 兼容修复**：修复 `lan/apple_hostd.py` 备中枢角色下 `BeaconBridge` 属性异常，并补齐 macOS `/usr/bin/python3`（Python 3.9）兼容支持。

### Changed & Optimized (性能与内存优化)

- **UniHome Link 后台目录刷新、广播合并与大规模订阅分块**：`lib/unihome_link.py` 将 `devInfo.db` SQLite 读取移至后台合并线程（避免锁表阻塞控制循环），按 15 ms 窗口合并子设备发现广播（300 台设备重复编码量从 `3.31 MB` 降至 `~22 KB`），并对超 `8,192` 项属性的大规模 `SUB` 快照自动拆分为 `RESULT` + `PROPS` 分块下发。
- **LuCI 管理页缓存优先冷加载与容器瘦身**：`luci/luci_shim.py` 与 `lib/device_list.py` 支持命中磁盘缓存即时返回并后台并发刷新拓扑与扫描；Web 控制台静态页改为 gzip 驻留按需解压、核心子包改为 PEP 562 按需懒加载，容器 `supervisor.py` 常驻线程由 24 降至 17，并支持在启用 `CONFIG_COMPAT=y` 的 ARM64 内核上免 `qemu-arm` 原生直跑 32 位中枢组件。

## 0.4.2 - 2026-12-07

### Fixed

- **小米 `0x038F` 厂商模型 BLE Mesh 写属性帧对齐**：修正 `ot/ble_mesh_proxy.py` 中 `OP_MIOT_SET`（`0xC3`）与 `OP_MIOT_SET_UNACK`（`0xC4`）的参数格式为官方 8 字节 `miot_payload_t`（`[siid][piid][value 4B LE][tid][type]`，整包 11 字节单帧不拆包，支持 `MIOT_TYPE_NUMBER` / `MIOT_TYPE_BOOL` / `MIOT_TYPE_FLOAT`），同步兼容 8 字节 `0xC5`/`0xCE` 状态回包解析、`0xCF` Indication 确认及动作输入参数 4 字节对齐，解决纯厂商模型 Mesh 插座/开关「能读状态但控制无反应」问题。

## 0.4.1 - 2026-12-07

### Added

- **ESP32 分布式蓝牙/Mesh 从网关池（`lan/esphome/`）**：原生支持接入最多 16 台 ESPHome Bluetooth Proxy（`:6053` Plaintext 与 `Noise_NNpsk0_25519_ChaChaPoly_SHA256` 加密握手），并发聚合 v2 `0xFE95` MiBeacon 广播、自动择优建立 `0x1828` Mesh 1.0/2.0 GATT Proxy 与 `0xFE95` 配网连接、支持 `xiaomi_mesh_adv` 广播发送及消息 `126` 扫描态冲突检测；无宿主机蓝牙或未安装 `bleak` 的容器亦可纯靠 ESP32 代理提供完整蓝牙与 Mesh 能力。
- **蓝牙从网关三态模式切换（`auto` / `central_slave` / `parallel`）**：默认 `auto` 自动感知局域网主中枢在线角色（`role == 2` 时作为小米中枢分布式从网关协同工作，主中枢不存在或离线时自动切换为平行网关直接服务本地 UniHome Link / HA MQTT）；支持手动锁定 `central_slave` 或 `parallel`（切至 `parallel` 时主动向主中枢上报 `gateway_flag: 0` 退网），并在纯原生侧车模式下支持经 `:18883` `central_secondary` 受限中继接入 MIPS 蓝牙总线。
- **`:18088/identity` 面板热配置与实时状态**：蓝牙网关卡片新增工作模式选择、本机蓝牙适配器开关、ESP32 分布式蓝牙代理开关与节点列表（PSK 以 `***` 脱敏回显与保底保留），实时展示当前生效模式与 ESP32 在线/配置台数。

### Fixed

- 补充 `lib/test_checked_in_config.py` 对 `lib/offline/xiaomi_cloud.py` `_epoch_minutes()` 日历时间戳的登记，并增强 `ot/mips_bt_bridge.py` 对 `lan.central_secondary` 的模块导入兼容。

## 0.4.0 - 2026-12-07

### Added

- **纯本地离线模式与米家扫码一键提取密钥（`lib/offline/`）**：在 `:18088/identity` 新增「离线模式与本地密钥」卡片，支持使用官方扫码通道（纯标准库 PNG 解析 + 本地 Canvas 渲染，RC4-drop1024 加密接口）一次性拉取账号下蓝牙子设备 `beaconkey`/`bindkey`、BLE Mesh `NetKey`/`AppKey`、节点单播地址与房间目录并以 `0600` 权限落盘（提取后立即销毁云端临时会话）；同时支持粘贴 JSON / ESPHome `xiaomi_ble` YAML 离线导入、纯本地独立升主（自动生成本地 P-256 证书）以及 `bt_service_rpc.db` 五表完整预加载。
- **极客版免输 6 位连接码自动登录**：`:18088/identity` 支持一键读取本地极客版 6 位连接码（经本地 MIPS 总线直接查询 `autoWebConfig_service`），并可开启 `geek_auto_login` 在访问 `:18086` 时自动完成首屏与断线重连弹窗的 EC-JPAKE 握手；同时新增极客版前端资源持久化本地缓存（断外网时自动回落本地缓存）。
- **本地固件包一键更新 & 在线/离线严格隔离**：完整保留原版在线 `miio_client`、云端按需验签 OTA 与在线 BLE/Mesh 自动同步（默认 `offline_mode=false` 行为不变，支持网页热切换在线/离线即时生效）；同时支持在 `/data/` 或 `/share/xiaomihub/` 放置 `ota_package.tar.xz` 后通过控制台一键触发本地原子更新。

### Changed & Optimized

- 完成 `lan/`、`lib/`、`luci/`、`mesh/`、`ot/` 与 `scripts/` 共 40+ 个核心模块的公共逻辑抽离、热路径缓冲优化、无效/重复代码清理与现时态文档注释精简。

## 0.3.3 - 2026-12-06

### Added

- **UniHome Link v1 原生二进制通道**：新增零依赖本地长连接服务（`lib/unihome_link.py`，支持 TCP `:18089` 与 Unix Socket `/tmp/xiaomihub/link.sock`），让 UniHome / Home Assistant 无需部署额外 MQTT Broker 即可亚毫秒级同步 BLE / Mesh 2.0 设备状态并下发本地控制。
- **`:18088/identity` 面板集成 UniHome Link**：在 Web 控制台新增 UniHome Link 配置卡片与 `/api/unihome-link` 接口，支持热更新开关、监听地址/端口/Socket 路径、HMAC-SHA256 共享密钥管理以及客户端与设备实时统计；`scripts/apple-up.sh` 首次初始化自动生成默认启用配置。
- **真实设备元数据与缓存预加载**：自动读取本地 `devInfo.db` 与 `bt_service_rpc.db` 补全 BLE / Mesh 子设备的真实名称、型号、房间与 URN，支持开机预加载及数据库变更热刷新。
- **HAOS 一键添加加载项按钮**：在 `README.md` 与 `xiaomihub/DOCS.md` 中加入官方 My Home Assistant 加载项仓库一键添加徽章。

### Changed & Optimized

- **公共协议与网络子包抽离**：将新增通用能力重组为清晰 Python 子包 `lib/wire/`（`mdns`、`mips`、`mqtt`）与 `lib/net/`（`http_deadline`、`tcp_splice`、`wake_loop`），配套 `lib/safeio.py`、`ot/ota_common.py` 与 Shell 公共辅助减少重复逻辑；完成全仓注释现时态精简重写。
- **热路径与镜像体积优化**：优化 `ble_gateway`、`unihome_link`、`ha_mqtt`、`mips_http_service`、`mips_bt_bridge` 的内存分配与缓冲区处理，并为 Web UI / 控制台 / 图标服务加入按需 gzip 压缩与 ETag/304 缓存；精简 Alpine 容器构建层与 `.dockerignore`。
- **Home Assistant `2026.12.0` 对齐**：使用 HA `2026.12.0` Core MQTT Discovery Schema 完成 `lib/ha_mqtt.py` 全量校验。

### Fixed

- **Mesh GATT Proxy 断开与备网关状态自动回退**：`ble_gateway` 与 `unihome_link` 实时同步 GATT Proxy 连通状态及主/备蓝牙网关角色；当 Proxy 不可用或处于备蓝牙网关模式（`mips_bridge.role == 2`）时自动将 Mesh 子设备置为只读并拒绝假成功（返回 `ERR_READONLY` `-4003`），保证 UniHome 自动切换至主中枢或云端通道控制灯光；关闭 Mesh（`mesh_enabled: false`）时从 UniHome Link 自动移除 Mesh 设备并保留 BLE 设备。
- **链路与运行时健壮性**：停止服务发送 `BYE` 时避开未刷完的出站缓冲区防止帧错位；完善监听绑定错误回显、协议边界校验、空闲唤醒消除、`safeio` 标准真值集合与 `lib/wire/mdns.py` 边界登记。

## 0.3.2 - 2026-12-01

### Fixed

- **官方中枢包与守护稳定性**：单个内置服务异常崩溃不再拖垮主进程，改为退避自恢复；优化 `ble_gateway`、`mips_bt_bridge`、`dnssd_bridge` 与 `ha_mqtt` 对畸形报文及超时连接的隔离处理。
- **主备选举与防脑裂**：修复主备角色切换窗口内的状态竞争；排除不可达的 mDNS 过期主中枢记录，精准区分共享 `XiaoQiang.local` 主机名的不同网关；角色晋升后立即刷新 mDNS 备/主 TXT 记录。
- **蓝牙与 Mesh 协议对齐**：对齐官方 `uptype` 心跳、`hops=0`、`bt_gateway_status`、`_sync.ble_mesh_ctl_info` 与 `ble_mesh_ascribe` 上报，支持多网关协同与 HyperConnect MIPS 桥接。
- **OTA 与日志治理**：原地 OTA 失败 5 次自动隔离，严格限制在持久化 `rootfs` 目录内操作；`apple-supervisor.log` 限制为约 1 MiB 轮转，降低内存与磁盘占用。

### Changed

- 全面重构 `:18088/identity` 管理面板（卡片式分区导航、亮暗色主题适配、移动端布局）。
- 新增 `scripts/apple-up.sh hostd` 与 `hostd-log` 支持单独重启和追踪 macOS 宿主机守护进程。
- 清理公开仓库与文档中的个人设备信息，补充 `DOCS.md`、多语言翻译及加载项图标资源。

## 0.3.1 - 2026-11-30

### Changed

- 更新内存实测基线：纯原生侧车模式约 27 MB，加载去壳官方 `central_software_pack` 约 95 MB PSS。

## 0.3.0 - 2026-11-30

### Added

- 去壳集成官方 `central_software_pack`（原生 HTTP、stunnel 与实时 rsync 同步）及内置原生极客版服务（`lan/geek_ui.py`）。
- 整合为单进程统一守护 `scripts/supervisor.py`，移除对 `nginx` 的依赖。
- 新增 MiBeacon 蓝牙广播网关（支持 macOS CoreBluetooth 与 Linux BlueZ）以及实验性 BLE Mesh 1.0/2.0 GATT Proxy。
- 新增 Home Assistant MQTT Auto-Discovery 本地直控桥接（`lib/ha_mqtt.py`）。

## 0.2.0 - 2026-11-30

### Added

- 首个公开 Home Assistant OS 加载项版本（支持 `aarch64` / `armv7` / `amd64`）。
- 纯 Python 标准库实现的 Linux mDNS 主备自动协商与独立 `MiWiFi-*` 发现服务（零 Avahi 依赖）。
- 支持 `/data/options.json` 自动生成配置、局域网 IP 自动探测、`/share/xiaomihub` 自备资产导入与原地 OTA 升级。
