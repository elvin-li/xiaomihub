# Thin wrapper for local HAOS builds when not pulling prebuilt GHCR images.
# Official multi-arch images are published by GitHub Actions directly from the
# repository root Dockerfile to ghcr.io/elvin-li/xiaomihub-addon-{arch}.
ARG BUILD_FROM=ghcr.io/elvin-li/xiaomihub:0.5.0
FROM ${BUILD_FROM}

LABEL org.opencontainers.image.licenses="LicenseRef-XiaomiHub-NonCommercial-NoModification"
