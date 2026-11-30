#!/bin/sh
# Ultra-lean native Linux entrypoint for HAOS Add-on & generic ARM/x86 Docker.
#
# Runs ONE Python 3 supervisor + ONE optional native nginx worker (~25-30 MB RAM,
# zero idle qemu-arm, zero Avahi/systemd dependencies):
#   - Auto-configures /data/hub.yaml from HAOS /data/options.json or Docker env
#   - Auto-detects host LAN IP when lan_ip / XH_LAN_IP is unset
#   - In-process Linux mDNS primary-hub auto-negotiator & MiWiFi responder
#   - Passive mTLS backup central hub client + dynamic :18883 TLS splice
#   - LuCI shim & Web Identity Panel (:18088)
#   - Optional vendor miio_client (from /data/tools/miio/miio_client) or mock_ot
#   - Optional on-demand official miio_ota + in-place /data/miot_rootfs OTA swap
#   - Native nginx Geek UI + /centrallinkws/ WebSocket proxy (:18086)
set -eu

APP_DIR="${XIAOMIHUB_ROOT:-/app}"
DATA_DIR="${XH_DATA_DIR:-/data}"
ROOTFS_DIR="${XH_MIOT_ROOTFS:-$DATA_DIR/miot_rootfs}"
LOGDIR="$DATA_DIR/log"

mkdir -p "$DATA_DIR/identity/current" "$DATA_DIR/identity/incoming" \
  "$DATA_DIR/local/miio_prop" "$DATA_DIR/local/central_service" \
  "$DATA_DIR/external" "$LOGDIR" "$DATA_DIR/tools/miio" "$DATA_DIR/image" \
  /run/nginx /tmp/nginx_body /tmp/nginx_proxy

log() {
  printf '[xiaomihub] %s\n' "$*"
}

# 1. Generate/load /data/hub.yaml from HAOS options.json or Docker XH_* env.
export XIAOMIHUB_ROOT="$APP_DIR"
export XIAOMIHUB_LIB="$APP_DIR/lib"
export XH_DATA_DIR="$DATA_DIR"
export PYTHONPATH="$APP_DIR/lib:$APP_DIR/ot:$APP_DIR/lan:$APP_DIR/luci:$APP_DIR"

CFG_OUT="$(python3 -O "$APP_DIR/scripts/docker_config.py")"
LAN_IP="127.0.0.1"
PROD_HOST="192.168.1.1"
GEEK_PORT="18086"
LUCI_PORT="18088"
MQTT_PORT="18883"
CLOUD_OT="0"
while IFS='=' read -r _k _v; do
  case "$_k" in
    LAN_IP) LAN_IP="$_v" ;;
    PROD_HOST) PROD_HOST="$_v" ;;
    GEEK_PORT) GEEK_PORT="$_v" ;;
    LUCI_PORT) LUCI_PORT="$_v" ;;
    MQTT_PORT) MQTT_PORT="$_v" ;;
    CLOUD_OT) CLOUD_OT="$_v" ;;
  esac
done <<EOF
$CFG_OUT
EOF

export XIAOMIHUB_CONFIG="$DATA_DIR/hub.yaml"
export IDENTITY_DIR="$DATA_DIR/identity/current"
export EXTERNAL_DIR="$DATA_DIR/external"
export PLATFORM_CONF="$APP_DIR/platform.conf"
export MOCK_OT_HOST="127.0.0.1"
export SIDECAR_LAN_IP="$LAN_IP"
export SIDECAR_LAN_GW="$PROD_HOST"
export LUCI_PORT="$LUCI_PORT"
export XH_MIOT_ROOTFS="$ROOTFS_DIR"
export XH_LINUX_HOST_MODE="1"
export XH_MIIO_BINDLOCAL="${XH_MIIO_BINDLOCAL:-0}"
export XH_MIIO_SPEC_RESPONDER="${XH_MIIO_SPEC_RESPONDER:-1}"
export XH_NATIVE_OTA_HANDLER="${XH_NATIVE_OTA_HANDLER:-1}"
export MALLOC_ARENA_MAX="2"

# 2. Wire optional user-supplied vendor miio_client binary (never bundled in public image).
if [ -x "$DATA_DIR/tools/miio/miio_client" ]; then
  rm -rf /.tools/miio
  mkdir -p /.tools
  ln -s "$DATA_DIR/tools/miio" /.tools/miio
fi

if [ -z "${XH_VENDOR_OT:-}" ]; then
  if [ "$CLOUD_OT" = "1" ] && [ -x "/.tools/miio/miio_client" ]; then
    export XH_VENDOR_OT="1"
  else
    export XH_VENDOR_OT="0"
  fi
fi

# 3. Optionally unpack user-supplied armv7_image.tar into persistent /data/miot_rootfs
#    for central_software_pack version reporting and on-demand official OTA.
if [ -f "$DATA_DIR/image/armv7_image.tar" ] && [ ! -f "$ROOTFS_DIR/usr/lib/os-release" ]; then
  log "extracting user-supplied armv7_image.tar into $ROOTFS_DIR"
  mkdir -p "$ROOTFS_DIR"
  tar -xf "$DATA_DIR/image/armv7_image.tar" -C "$ROOTFS_DIR" || true
fi

if [ -d "$ROOTFS_DIR/usr/bin" ]; then
  for _sh in "$ROOTFS_DIR"/usr/bin/*.sh; do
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
  if [ -f /etc/resolv.conf ]; then
    mkdir -p "$ROOTFS_DIR/etc" "$ROOTFS_DIR/tmp" "$ROOTFS_DIR/data"
    [ -h "$ROOTFS_DIR/etc/resolv.conf" ] && rm -f "$ROOTFS_DIR/etc/resolv.conf"
    cp /etc/resolv.conf "$ROOTFS_DIR/etc/resolv.conf" 2>/dev/null || true
  fi
fi

# Register qemu-arm binfmt_misc if available (for arm64/amd64 on-demand OTA; armv7 is native).
if [ -x /usr/bin/qemu-arm ] && [ -d /proc/sys/fs/binfmt_misc ]; then
  if [ ! -e /proc/sys/fs/binfmt_misc/qemu-arm ] && [ -w /proc/sys/fs/binfmt_misc/register ]; then
    printf '%s' ':qemu-arm:M::\x7fELF\x01\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\x28\x00:\xff\xff\xff\xff\xff\xff\xff\x00\xff\xff\xff\xff\xff\xff\xff\xff\xfe\xff\xff\xff:/usr/bin/qemu-arm:OCF' \
      > /proc/sys/fs/binfmt_misc/register 2>/dev/null || true
  fi
fi

printf 'secondary\n' > "$DATA_DIR/local/gw_role"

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

log "starting supervisor (lan_ip=$LAN_IP luci=$LUCI_PORT geek=$GEEK_PORT mqtt=$MQTT_PORT vendor_ot=${XH_VENDOR_OT})"
python3 -O -u "$APP_DIR/scripts/apple_supervisor.py" &
SUP_PID=$!

# 4. Ultra-lean native nginx for Geek UI + /centrallinkws/ proxy (~3 MB RAM).
if [ "$GEEK_PORT" != "0" ] && [ -x /usr/sbin/nginx ]; then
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
  /usr/sbin/nginx -c /tmp/geek_nginx.conf >/dev/null 2>&1 &
  NGINX_PID=$!
  log "geek UI nginx started on http://${LAN_IP}:${GEEK_PORT}"
fi

log "identity & LuCI panel ready on http://${LAN_IP}:${LUCI_PORT}/identity"

while true; do
  if ! kill -0 "$SUP_PID" 2>/dev/null; then
    log "supervisor exited"
    cleanup
  fi
  if [ -n "$NGINX_PID" ] && ! kill -0 "$NGINX_PID" 2>/dev/null; then
    log "nginx exited"
    cleanup
  fi
  sleep 2
done
