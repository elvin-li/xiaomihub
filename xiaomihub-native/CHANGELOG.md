# Changelog

## 0.9.14

- Synced `smarthome-core@d706d0b`:
  - `tls_psk` ECDHE-PSK / plain-PSK strict negotiation isolation and bracketed IPv6 literal normalization across `tls_psk`, `io_mqtt`, `io_ws`, `io_net`, and `io_hub`.
  - `io_mqtt` disjoint QoS 2 packet-ID ownership, `CONNACK`-coalesced trailing error handling, graceful `DISCONNECT` flush, and `mqtt_wire` partial decode support.
- Aligned `xiaomihub-native` add-on manifest, `build.yaml`, and `Dockerfile` versions to `0.9.14` (zero new external crates).

## 0.9.13

- Synced `smarthome-core@a3050f3`:
  - `tls_psk` handshake record/header reassembly, bounds enforcement (`16384` plaintext / max handshake size), peer alert reporting, and trailing-byte rejection.
  - `http_client` case-insensitive schemes, port `0` / malformed IPv6 rejection, conflicting `Content-Length` detection, and chunked framing validation.
  - `mesh_pdu` RPL replay protection beyond 512 PDUs, out-of-order SAR reassembly hardening, and `IV=0` / IVI / invalid `src` checks.
  - `mibeacon` rejection of encrypted empty-object frames and placeholder `bindkey` with pre-expanded ciphers.
  - `cloud_rc4` empty `signed_nonce` guard & base64 ASCII whitespace tolerance, `mqtt_wire` truncated `CONNACK` guard, and `Rc4Keystream::apply_advance`.
- Made `PIID_ACTION` (`(SENSOR_SIID, PIID_ACTION)` = `(90, 10)`) live-only in `unihome_link::publish_mibeacon` so stateless button/action events are never stored in `d.props` or replayed on reconnect snapshots.
- Aligned `xiaomihub-native` add-on manifest, `build.yaml`, and `Dockerfile` versions to `0.9.13`.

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
- Restored HAOS App Store `repository.yaml` and dual app manifests on the default `native` branch (`xiaomihub` container edition + `xiaomihub-native` single-binary Rust edition) compliant with Home Assistant 2026+ schemas.
- Automated multi-arch (`amd64` / `aarch64`) GHCR image publishing alongside binary release archives.
