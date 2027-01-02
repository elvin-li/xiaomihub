# Changelog / 更新日志

Release history for **XiaomiHub Native (`native` default branch, single-binary Rust)**. Bilingual entries (English first) from `0.9.14`.

**XiaomiHub Native（`native` 默认主分支，单文件 Rust 原生版）**更新日志。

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

### Added & Changed / 新增与变更

- **Phase-2 Lifeguard three-state BLE Mesh health monitor (`src/ble/mesh_health.rs`, `038ebde`)** / **移植 Phase-2 Lifeguard 三态健康监测至原生 Rust**：
  - Power-aware classification (`Mains`, `Battery`, `Sleepy`, `EventOnly`, `Unknown`), `Online`/`Suspect`/`Offline` state machine, adaptive EMA/p75 silence & p90 RTT probe timeouts, circuit breaker, canary checks, learned probe verification, and Hardwired vs. Flex switch (`灵动开关`) supply bindings.
- **Canonical Docker & HAOS packages switched to Native Rust (`01cd735`)** / **主线 Docker 与 HAOS 应用统一切换为原生 Rust**：
  - Both `xiaomihub` and `xiaomihub_native` (`0.9.14`) and `ghcr.io/elvin-li/xiaomihub:latest` (`amd64`/`arm64`/`armv7`) now deploy the single-binary Rust runtime (~14 MB RAM, zero Python / `qemu-arm`).
- **UniHome Link offline seed status fix (`945517b`)** / **修复 UniHome Link 离线种子状态与恢复通知**：
  - Preserved offline BLE status on initial seed and emitted `avail` cleanly on recovery.
- **Synced `smarthome-core@d706d0b` (`b57c5dd`)**:
  - `tls_psk` ECDHE-PSK / plain-PSK strict negotiation isolation and bracketed IPv6 normalization across `tls_psk`, `io_mqtt`, `io_ws`, `io_net`, and `io_hub`.
  - `io_mqtt` disjoint QoS 2 packet-ID ownership, `CONNACK`-coalesced trailing error handling, graceful `DISCONNECT` flush, and `mqtt_wire` partial decode support.
- **Documentation & HAOS Translations / 文档与翻译补全**：
  - Upgraded `native` branch docs to English-first bilingual parity (`README.md`, `README_ZH.md`, `docs/{INSTALL,TUTORIAL,FAQ}.md`, bilingual SVGs, `xiaomihub/DOCS.md`, `xiaomihub-native/DOCS.md`) and synced `xiaomihub/translations/{en,zh-Hans}.yaml` to the 21-option Native Rust schema.

## 0.9.13

- Synced `smarthome-core@a3050f3`:
  - `tls_psk` handshake record/header reassembly, bounds enforcement (`16384` plaintext / max handshake size), peer alert reporting, and trailing-byte rejection.
  - `http_client` case-insensitive schemes, port `0` / malformed IPv6 rejection, conflicting `Content-Length` detection, and chunked framing validation.
  - `mesh_pdu` RPL replay protection beyond 512 PDUs, out-of-order SAR reassembly hardening, and `IV=0` / IVI / invalid `src` checks.
  - `mibeacon` rejection of encrypted empty-object frames and placeholder `bindkey` with pre-expanded ciphers.
  - `cloud_rc4` empty `signed_nonce` guard & base64 ASCII whitespace tolerance, `mqtt_wire` truncated `CONNACK` guard, and `Rc4Keystream::apply_advance`.
- Made `PIID_ACTION` (`(SENSOR_SIID, PIID_ACTION)` = `(90, 10)`) live-only in `unihome_link::publish_mibeacon` so stateless button/action events are never stored in `d.props` or replayed on reconnect snapshots.
- Aligned `xiaomihub-native` add-on manifest, `build.yaml`, and `Dockerfile` versions to `0.9.13`.

## 0.9.10 – 0.9.12

- **0.9.12**: Low-RAM SQLite / Mesh SEQ hardening, removed runtime `unwrap`/`expect`, pinned `smarthome-core@0479a34`.
- **0.9.11**: Synced `smarthome-core@af16954` with `esphome-proxy` fixes; CI marks `native-v*` releases as latest.
- **0.9.10**: Wave 2 P0 safety and P1 stability/security fixes; synced `smarthome-core@a58049d`.

## 0.9.9

- Synced `smarthome-core@c46cd54`:
  - Runtime reconfigure monotonicity & epoch isolation.
  - Catalog unified memory budget.
  - Proxy reachability routing & wire protocol upgrades.

## 0.9.8

- Adopted modular `smarthome-core@c42dd0e` feature-gating (`172 -> 147` dependency crates, ~9.3% smaller stripped binary).
- Replaced heavy CLI/logging/HTTP dependencies with zero-dep CLI/filter parsing, sync `rustls` QR/cloud HTTP client, and pre-gzipped static console assets.
- Hardened TLS/SSRF/auth redirect checks, SQLite batch write throughput, mDNS/BLE event-driven wakeup, and offloaded blocking I/O in hot paths.
- Fixed Linux HCI scanner compilation (`src/ble/linux_hci.rs`) and removed unused import warning (`src/mdns.rs`).

## 0.9.7

- Upgraded core crate (`smarthome-core@f04b780`) with ARMv8 hardware-accelerated AES decryption (`aes_armv8` / `polyval_armv8`, ~10x speedup on ARMv8/ARM64), single-pass AES-CCM, zero-copy MiBeacon decoding, and `zlib-rs`.
- Stage 2D runtime optimizations: event-driven idle wakeup elimination, BLE pre-decrypt deduplication, O(1) internal bus dispatch, SQLite WAL/transaction tuning, and ~13% smaller release binary (~4.6 MB).
- Added official Home Assistant OS App (`xiaomihub_native`) with native `/data/options.json` overlay support (`--haos-options`).
- Restored HAOS App Store `repository.yaml` and dual app manifests on the default `native` branch (`xiaomihub` + `xiaomihub_native`) compliant with Home Assistant 2026+ schemas.
- Automated multi-arch (`amd64` / `aarch64`) GHCR image publishing alongside binary release archives.
