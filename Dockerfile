ARG BUILD_FROM=public.ecr.aws/docker/library/alpine:3.20
FROM ${BUILD_FROM}

LABEL org.opencontainers.image.title="XiaomiHub" \
      org.opencontainers.image.description="Xiaomi Central Hub backup & failover gateway (~27 MB pure-native / ~41 MB full de-shelled central_software_pack, 0 qemu-arm in secondary mode, BLE/Mesh 2.0 & HA MQTT) for ARM/x86 Linux Docker and Home Assistant OS" \
      org.opencontainers.image.source="https://github.com/elvin-li/xiaomihub" \
      org.opencontainers.image.licenses="LicenseRef-XiaomiHub-NonCommercial-NoModification"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONOPTIMIZE=2 \
    MALLOC_ARENA_MAX=1 \
    MALLOC_TRIM_THRESHOLD_=65536

# Native musl Alpine runtime (~27 MB pure-native; ~41 MB PSS with full de-shelled central_software_pack, 0 qemu-arm in secondary mode).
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
    && find /usr/lib/python3* -depth \( -name '__pycache__' -o -name '*.pyc' -o -name '*.pyo' -o -name '*.pyi' -o -name '*.dist-info' \) -exec rm -rf {} + \
    && rm -rf /usr/lib/python3*/test /usr/lib/python3*/unittest /usr/lib/python3*/pydoc_data \
              /usr/lib/python3*/idlelib /usr/lib/python3*/tkinter /usr/lib/python3*/turtledemo \
              /usr/lib/python3*/ensurepip /usr/lib/python3*/lib2to3 \
              /usr/lib/python3*/xmlrpc /usr/lib/python3*/curses \
              /usr/lib/python3*/turtle.py /usr/lib/python3*/wsgiref \
              /usr/lib/python3*/venv /usr/lib/python3*/dbm \
              /usr/lib/python3*/sqlite3/test \
              /usr/lib/python3*/pydoc.py /usr/lib/python3*/doctest.py \
              /usr/share/man /usr/share/doc /usr/share/info \
              /var/cache/apk/* /tmp/* \
    && PYTHONDONTWRITEBYTECODE= python3 -OO -m compileall -q -f /usr/lib/python3* \
    && mkdir -p /app /data /.tools

WORKDIR /app

# Copy runtime code only (.dockerignore excludes tests, docs, C sources, and local data).
COPY LICENSE hub.yaml platform.conf /app/
COPY lib/ /app/lib/
COPY lan/ /app/lan/
COPY luci/ /app/luci/
COPY mesh/ /app/mesh/
COPY ot/ /app/ot/
COPY scripts/ /app/scripts/

# Wire persistent /data symlinks, executable entrypoints, and precompiled -OO bytecode.
RUN chmod +x /app/scripts/docker-entrypoint.sh /app/scripts/supervisor.py \
    && PYTHONDONTWRITEBYTECODE= python3 -OO -m compileall -q -f /app/lib /app/lan /app/luci /app/mesh /app/ot /app/scripts \
    && rm -rf /app/data /app/identity /app/external \
    && ln -s /data /app/data \
    && ln -s /data/identity /app/identity \
    && ln -s /data/external /app/external

VOLUME ["/data"]

HEALTHCHECK --interval=60s --timeout=5s --start-period=15s --retries=3 \
  CMD wget -q -T 3 -O /dev/null "http://127.0.0.1:${XH_LUCI_PORT:-${LUCI_PORT:-18088}}/cgi-bin/luci/api/xqsystem/init_info" || exit 1

ENTRYPOINT ["/app/scripts/docker-entrypoint.sh"]
