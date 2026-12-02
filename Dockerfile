ARG BUILD_FROM=public.ecr.aws/docker/library/alpine:3.20
FROM ${BUILD_FROM}

LABEL org.opencontainers.image.title="XiaomiHub" \
      org.opencontainers.image.description="Xiaomi Central Hub backup & failover gateway (~27 MB pure-native / ~95 MB full de-shelled central_software_pack, BLE/Mesh 2.0 & HA MQTT) for ARM/x86 Linux Docker and Home Assistant OS" \
      org.opencontainers.image.source="https://github.com/elvin-li/xiaomihub" \
      org.opencontainers.image.licenses="LicenseRef-XiaomiHub-NonCommercial-NoDerivatives"

ENV PYTHONDONTWRITEBYTECODE=1

# Native musl Alpine runtime (~27 MB pure-native; ~95 MB PSS with full de-shelled central_software_pack).
# Install qemu-arm only on non-armv7 hosts so on-demand vendor armv7 OTA works;
# native armv7 ARM boxes execute armv7 binaries without emulation.
RUN apk add --no-cache \
      python3 \
      py3-cryptography \
      ca-certificates \
      mosquitto \
      stunnel \
      rsync \
    && ARCH="$(uname -m)" \
    && case "$ARCH" in armv7*|armhf) ;; *) apk add --no-cache qemu-arm || true ;; esac \
    && find /usr/lib/python3* -depth \( -name '__pycache__' -o -name '*.pyc' -o -name '*.pyo' \) -exec rm -rf {} + \
    && rm -rf /usr/lib/python3*/test /usr/lib/python3*/unittest /usr/lib/python3*/pydoc_data \
              /usr/lib/python3*/idlelib /usr/lib/python3*/tkinter /usr/lib/python3*/turtledemo \
              /usr/lib/python3*/ensurepip /usr/lib/python3*/lib2to3 \
              /usr/share/man /usr/share/doc /usr/share/info \
    && mkdir -p /app /data /.tools

WORKDIR /app

# Copy source-available runtime code only (no secrets, no vendor firmware blobs).
COPY LICENSE hub.yaml platform.conf /app/
COPY lib/ /app/lib/
COPY lan/ /app/lan/
COPY luci/ /app/luci/
COPY mesh/ /app/mesh/
COPY ot/ /app/ot/
COPY scripts/ /app/scripts/

# Strip unit test files from the runtime image and wire persistent /data symlinks.
RUN find /app -name 'test_*.py' -delete \
    && chmod +x /app/scripts/docker-entrypoint.sh /app/scripts/supervisor.py /app/scripts/apple_supervisor.py \
    && rm -rf /app/data /app/identity /app/external \
    && ln -s /data /app/data \
    && ln -s /data/identity /app/identity \
    && ln -s /data/external /app/external

VOLUME ["/data"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD python3 -OO -c "import os, urllib.request; p = os.environ.get('LUCI_PORT', '18088'); urllib.request.urlopen(f'http://127.0.0.1:{p}/cgi-bin/luci/api/xqsystem/init_info', timeout=3).read(16)" || exit 1

ENTRYPOINT ["/app/scripts/docker-entrypoint.sh"]
