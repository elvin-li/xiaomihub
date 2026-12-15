# Changelog

## 0.9.7

- Added official Home Assistant OS App (`xiaomihub_native`) with native `/data/options.json` overlay support (`--haos-options`).
- Restored HAOS App Store `repository.yaml` and dual app manifests on the default `native` branch (`xiaomihub` container edition + `xiaomihub-native` single-binary Rust edition) compliant with Home Assistant 2026+ schemas.
- Automated multi-arch (`amd64` / `aarch64`) GHCR image publishing alongside binary release archives.
