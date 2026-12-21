# Thin wrapper for local HAOS builds when not pulling prebuilt GHCR images.
# Official multi-arch native Rust images are published by GitHub Actions from
# Dockerfile.haos-native to ghcr.io/elvin-li/xiaomihub-addon-{arch}.
ARG BUILD_FROM=ghcr.io/elvin-li/xiaomihub:0.9.18
FROM ${BUILD_FROM}

LABEL org.opencontainers.image.licenses="LicenseRef-XiaomiHub-NonCommercial-NoModification"
