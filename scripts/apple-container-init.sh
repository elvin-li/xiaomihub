#!/bin/sh
# Ultra-lean pure-native arm64 Apple container entrypoint for xiaomihub.
#
# One-shot prep then `exec python3 -OO` as PID 1 (3 processes total, 0 idle
# qemu-arm, 0 sleep loops, ~22-24 MB real private RAM):
#   - PID 1: apple_supervisor.py (OT + spec responder + central_link + luci +
#            WHC Mesh + backup central mTLS + :18883 splice + UDP relay)
#   - Child 1: native aarch64 miio_client (~0.5 MB ANON)
#   - Child 2: single-process native nginx (`master_process off`, ~2 MB ANON)
set -eu

ROOT=/work
ROOTFS=/opt/miot_rootfs
if [ -z "${XIAOMIHUB_CONFIG:-}" ] && [ -f "$ROOT/hub.local.yaml" ]; then
  export XIAOMIHUB_CONFIG="$ROOT/hub.local.yaml"
fi
LOGDIR="$ROOT/data/log"
mkdir -p "$LOGDIR" /run/nginx /tmp/nginx_body /tmp/nginx_proxy

SIDECAR_IP="${SIDECAR_LAN_IP:-192.168.1.206}"

# 1. Register qemu-arm in binfmt_misc for on-demand miio_ota only (0 MB idle).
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

# 3. Assign SIDECAR_LAN_IP/31 onto eth0 via BusyBox ip (for miio_client UDP source).
if ! ip -4 addr show dev eth0 2>/dev/null | grep -q "inet ${SIDECAR_IP}/"; then
  ip addr add "${SIDECAR_IP}/31" dev eth0 2>/dev/null || true
fi
printf 'secondary\n' > "$ROOT/data/local/gw_role"

export XIAOMIHUB_ROOT="$ROOT"
export XIAOMIHUB_LIB="$ROOT/lib"
export IDENTITY_DIR="$ROOT/identity/current"
export EXTERNAL_DIR="$ROOT/external"
export PLATFORM_CONF="$ROOT/platform.conf"
export PYTHONPATH="$ROOT/lib:$ROOT/ot:$ROOT/lan:$ROOT/luci:$ROOT"
export MOCK_OT_HOST="127.0.0.1"
export SIDECAR_LAN_IP="$SIDECAR_IP"
export SIDECAR_LAN_GW="${SIDECAR_LAN_GW:-192.168.1.202}"
export XH_GEEK_NGINX_PORT="18086"
export XH_MIIO_BINDLOCAL="${XH_MIIO_BINDLOCAL:-0}"
export XH_MIIO_SPEC_RESPONDER="${XH_MIIO_SPEC_RESPONDER:-1}"
export XH_NATIVE_OTA_HANDLER="${XH_NATIVE_OTA_HANDLER:-1}"
export PYTHONDONTWRITEBYTECODE="1"
export MALLOC_ARENA_MAX="2"

exec python3 -OO -u "$ROOT/scripts/apple_supervisor.py" >>"$LOGDIR/apple-supervisor.log" 2>&1
