# Changelog

## 0.9.7

- Upgraded core crate (`smarthome-core@f04b780`) with ARMv8 hardware-accelerated AES decryption (`aes_armv8` / `polyval_armv8`, ~10x speedup on ARMv8/ARM64), single-pass AES-CCM, zero-copy MiBeacon decoding, and `zlib-rs`.
- Stage 2D runtime optimizations: event-driven idle wakeup elimination, BLE pre-decrypt deduplication, O(1) internal bus dispatch, SQLite WAL/transaction tuning, and ~13% smaller release binary (~4.6 MB).
- Added official Home Assistant OS App (`xiaomihub_native`) with native `/data/options.json` overlay support (`--haos-options`).
- Restored HAOS App Store `repository.yaml` and dual app manifests on the default `native` branch (`xiaomihub` container edition + `xiaomihub-native` single-binary Rust edition) compliant with Home Assistant 2026+ schemas.
- Automated multi-arch (`amd64` / `aarch64`) GHCR image publishing alongside binary release archives.
