#!/bin/sh
# Ultra-lean pure-native arm64 Apple container entrypoint for xiaomihub.
#
# Runs ZERO idle qemu-arm processes (~22 MB real RAM, fits inside 192 MiB VM):
#   1. Unified native arm64 Python supervisor (apple_supervisor.py):
#      - real native aarch64 miio_client + helper_client + miio_spec_responder
#        (reports central_software_pack version on boot & runs official miio_ota
#        on-demand with ephemeral native mosquitto only during OTA)
#      - central_link (:18765), luci_shim (:18088)
#      - WHC Mesh RE (tbus :784 + mqtt_whc + tbus_apinfo)
#      - auto-negotiated mTLS backup central client (lan/central_secondary.py)
#      - zero-fork UDP LAN relay (0.0.0.0:15432 -> SIDECAR_LAN_IP:54321)
#   2. Native arm64 Alpine nginx (:18086 Geek UI + /centrallinkws/ WS proxy, ~1.5 MB)
set -eu

ROOT=/work
ROOTFS=/opt/miot_rootfs
if [ -z "${XIAOMIHUB_CONFIG:-}" ] && [ -f "$ROOT/hub.local.yaml" ]; then
  export XIAOMIHUB_CONFIG="$ROOT/hub.local.yaml"
fi
LOGDIR="$ROOT/data/log"
mkdir -p "$LOGDIR" /run/nginx /tmp/nginx_body /tmp/nginx_proxy

log() {
  printf '[xh-apple] %s\n' "$*"
}

SIDECAR_IP="${SIDECAR_LAN_IP:-192.168.1.206}"
GEEK_PORT=18086

# 1. Register static-pie qemu-arm in binfmt_misc for on-demand miio_ota only (0 MB idle).
mount -t binfmt_misc binfmt_misc /proc/sys/fs/binfmt_misc 2>/dev/null || true
if [ ! -e /proc/sys/fs/binfmt_misc/qemu-arm ]; then
  printf '%s' ':qemu-arm:M::\x7fELF\x01\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\x28\x00:\xff\xff\xff\xff\xff\xff\xff\x00\xff\xff\xff\xff\xff\xff\xff\xff\xfe\xff\xff\xff:/usr/bin/qemu-arm:OCF' \
    > /proc/sys/fs/binfmt_misc/register
fi

# 2. Minimal mounts in $ROOTFS needed by on-demand chroot miio_ota.sh.
mkdir -p "$ROOTFS/tmp" "$ROOTFS/data" "$ROOTFS/dev"
mount -t tmpfs -o mode=1777 tmpfs "$ROOTFS/tmp"
mount --rbind /dev "$ROOTFS/dev"
mount --make-rslave "$ROOTFS/dev"
mount --bind "$ROOT/data" "$ROOTFS/data"
if [ -f /etc/resolv.conf ]; then
  [ -h "$ROOTFS/etc/resolv.conf" ] && rm -f "$ROOTFS/etc/resolv.conf"
  cp /etc/resolv.conf "$ROOTFS/etc/resolv.conf" 2>/dev/null || true
fi

# Patch missing #!/bin/sh on vendor scripts so on-demand miio_ota.sh never fails 127.
for _sh in "$ROOTFS"/usr/bin/*.sh; do
  [ -f "$_sh" ] && [ ! -h "$_sh" ] && [ -x "$_sh" ] || continue
  IFS= read -r _first <"$_sh" || _first=""
  case "$_first" in
    '#!'*) ;;
    *)
      _tmp="${_sh}.shebang.$$"
      { printf '#!/bin/sh\n'; cat "$_sh"; } >"$_tmp"
      chmod 0755 "$_tmp"
      mv "$_tmp" "$_sh"
      ;;
  esac
done

# 3. Assign SIDECAR_LAN_IP/31 onto eth0 natively (for miio_client UDP source)
#    and record secondary role (0 background loops, 0 qemu-arm).
if ! ip -4 addr show dev eth0 2>/dev/null | grep -q "inet ${SIDECAR_IP}/"; then
  ip addr add "${SIDECAR_IP}/31" dev eth0 2>/dev/null || true
fi
printf 'secondary\n' > "$ROOT/data/local/gw_role"

# 4. Write ultra-lean native arm64 nginx config for Geek UI (:18086).
cat > /tmp/geek_nginx.conf <<EOF
worker_processes 1;
daemon off;
pid /tmp/geek_nginx.pid;
error_log /dev/null crit;

events {
    worker_connections 64;
}

http {
    access_log off;
    client_body_temp_path /tmp/nginx_body;
    proxy_temp_path /tmp/nginx_proxy;
    fastcgi_temp_path /tmp/nginx_body;
    uwsgi_temp_path /tmp/nginx_body;
    scgi_temp_path /tmp/nginx_body;

    server {
        listen ${GEEK_PORT};
        proxy_ssl_verify on;
        proxy_ssl_verify_depth 5;
        proxy_ssl_trusted_certificate /etc/ssl/certs/ca-certificates.crt;
        proxy_ssl_protocols TLSv1.2 TLSv1.3;
        resolver 223.5.5.5 114.114.114.114 1.1.1.1 ipv6=off;
        resolver_timeout 10s;
        set \$upstream_endpoint cnbj1.fds.api.xiaomi.com/mijia-tob/prod/ai-config/ai-config-v5;

        if (\$request_uri ~* "(<|>|%3c|%3e|%3C|%3E|<script|</script)") {
            return 400 "Bad Request";
        }

        location = / {
            add_header Cache-Control "max-age=0, no-cache, no-store, must-revalidate";
            add_header Pragma "no-cache";
            add_header x-mijia-geek-version "2.0.0";
            proxy_pass https://\$upstream_endpoint/index.html;
            limit_except GET HEAD { deny all; }
        }

        location / {
            add_header Cache-Control "max-age=0, no-cache, no-store, must-revalidate";
            add_header Pragma "no-cache";
            add_header x-mijia-geek-version "2.0.0";
            proxy_pass https://\$upstream_endpoint/\$request_uri;
            limit_except GET HEAD { deny all; }
        }

        location = /centrallinkws/ {
            proxy_pass http://127.0.0.1:18765;
            proxy_http_version 1.1;
            proxy_set_header Upgrade \$http_upgrade;
            proxy_set_header Connection "Upgrade";
            proxy_set_header Host \$host;
            proxy_read_timeout 86400s;
        }
    }
}
EOF

export XIAOMIHUB_ROOT="$ROOT"
export XIAOMIHUB_LIB="$ROOT/lib"
export IDENTITY_DIR="$ROOT/identity/current"
export EXTERNAL_DIR="$ROOT/external"
export PLATFORM_CONF="$ROOT/platform.conf"
export PYTHONPATH="$ROOT/lib:$ROOT/ot:$ROOT/lan:$ROOT/luci:$ROOT"
export MOCK_OT_HOST="127.0.0.1"
export SIDECAR_LAN_IP="$SIDECAR_IP"
export SIDECAR_LAN_GW="${SIDECAR_LAN_GW:-192.168.1.202}"
export XH_MIIO_BINDLOCAL="${XH_MIIO_BINDLOCAL:-0}"
export XH_MIIO_SPEC_RESPONDER="${XH_MIIO_SPEC_RESPONDER:-1}"
export XH_NATIVE_OTA_HANDLER="${XH_NATIVE_OTA_HANDLER:-1}"
export MALLOC_ARENA_MAX="2"

SUP_PID=""
NGINX_PID=""

cleanup() {
  log "shutting down"
  for p in "$NGINX_PID" "$SUP_PID"; do
    [ -n "$p" ] && kill "$p" 2>/dev/null || true
  done
  sleep 1
  for p in "$NGINX_PID" "$SUP_PID"; do
    [ -n "$p" ] && kill -9 "$p" 2>/dev/null || true
  done
  wait 2>/dev/null || true
  exit 0
}
trap cleanup TERM INT

python3 -O -u "$ROOT/scripts/apple_supervisor.py" >>"$LOGDIR/apple-supervisor.log" 2>&1 &
SUP_PID=$!
log "native supervisor started (pid=$SUP_PID, zero idle qemu-arm)"

/usr/sbin/nginx -c /tmp/geek_nginx.conf >/dev/null 2>&1 &
NGINX_PID=$!
log "native arm64 geek UI nginx started (pid=$NGINX_PID, port=$GEEK_PORT)"

while true; do
  if ! kill -0 "$SUP_PID" 2>/dev/null; then
    log "supervisor exited unexpectedly"
    cleanup
  fi
  if ! kill -0 "$NGINX_PID" 2>/dev/null; then
    log "nginx exited unexpectedly"
    cleanup
  fi
  sleep 2
done
