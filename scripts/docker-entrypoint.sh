#!/bin/sh
# Ultra-lean native Linux entrypoint for HAOS Add-on & generic ARM/x86 Docker.
#
# One-shot prep then `exec python3 -OO` as PID 1 (~27 MB pure-native / ~76 MB
# PSS with full de-shelled central_software_pack, zero nginx, zero shell loops):
#   - Auto-configures /data/hub.yaml from HAOS /data/options.json or Docker env
#   - In-process Linux mDNS primary-hub auto-negotiator & MiWiFi responder
#   - Passive mTLS backup central hub client + dynamic :18883 TLS splice
#   - LuCI shim & Web Identity Panel (:18088)
#   - Single-process native nginx Geek UI + /centrallinkws/ proxy (:18086)
#   - Optional vendor miio_client + on-demand OTA + in-place /data/miot_rootfs swap
set -eu

APP_DIR="${XIAOMIHUB_ROOT:-/app}"
DATA_DIR="${XH_DATA_DIR:-/data}"
ROOTFS_DIR="${XH_MIOT_ROOTFS:-$DATA_DIR/miot_rootfs}"
LOGDIR="$DATA_DIR/log"

mkdir -p "$DATA_DIR/identity/current" "$DATA_DIR/identity/incoming" \
  "$DATA_DIR/local/miio_prop" "$DATA_DIR/local/central_service" \
  "$DATA_DIR/external" "$LOGDIR" "$DATA_DIR/tools/miio" "$DATA_DIR/image"
chmod 0700 "$DATA_DIR/external" 2>/dev/null || true

log() {
  printf '[xiaomihub] %s\n' "$*"
}

export XIAOMIHUB_ROOT="$APP_DIR"
export XIAOMIHUB_LIB="$APP_DIR/lib"
export XH_DATA_DIR="$DATA_DIR"
export PYTHONPATH="$APP_DIR/lib:$APP_DIR/ot:$APP_DIR/lan:$APP_DIR/luci:$APP_DIR"
export PYTHONDONTWRITEBYTECODE="1"

# 1. Generate/load /data/hub.yaml from HAOS options.json or Docker XH_* env.
CFG_OUT="$(python3 -OO "$APP_DIR/scripts/docker_config.py")"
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
export XH_GEEK_NGINX_PORT="$GEEK_PORT"
export XH_MIOT_ROOTFS="$ROOTFS_DIR"
export XH_LINUX_HOST_MODE="1"
export XH_MIIO_BINDLOCAL="${XH_MIIO_BINDLOCAL:-0}"
export XH_MIIO_SPEC_RESPONDER="${XH_MIIO_SPEC_RESPONDER:-1}"
export XH_NATIVE_OTA_HANDLER="${XH_NATIVE_OTA_HANDLER:-1}"
export MALLOC_ARENA_MAX="1"
export MALLOC_TRIM_THRESHOLD_="65536"

# 2. Wire optional user-supplied vendor miio_client binary (never bundled).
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

# 3. Optionally unpack user-supplied armv7_image.tar into persistent /data/miot_rootfs.
is_mounted() {
  _mp_target="$1"
  [ -r /proc/mounts ] || return 1
  awk -v mp="$_mp_target" '$2 == mp { found = 1 } END { exit !found }' /proc/mounts
}

require_mount() {
  _rm_target="$1"
  shift
  if is_mounted "$_rm_target"; then
    return 0
  fi
  if ! mount "$@"; then
    log "ERROR: required vendor mount failed for $_rm_target (requires SYS_ADMIN / privileged mount capability)"
    exit 1
  fi
}

if [ -f "$DATA_DIR/image/armv7_image.tar" ] && [ ! -f "$ROOTFS_DIR/usr/lib/os-release" ]; then
  log "extracting user-supplied armv7_image.tar into $ROOTFS_DIR"
  mkdir -p "$ROOTFS_DIR"
  if ! tar -xf "$DATA_DIR/image/armv7_image.tar" -C "$ROOTFS_DIR"; then
    log "ERROR: failed to extract $DATA_DIR/image/armv7_image.tar into $ROOTFS_DIR"
    exit 1
  fi
  python3 -OO -c 'import sys; from pathlib import Path; import linux_ota_apply as m; p = Path(sys.argv[1]); m.prune_miot_rootfs(p); m.patch_rootfs_shebangs(p); m.patch_miot_rootfs_bugs(p)' "$ROOTFS_DIR" 2>/dev/null || true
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
    mkdir -p "$ROOTFS_DIR/etc" "$ROOTFS_DIR/proc" "$ROOTFS_DIR/sys" "$ROOTFS_DIR/tmp" "$ROOTFS_DIR/data" "$ROOTFS_DIR/dev"
    [ -h "$ROOTFS_DIR/etc/resolv.conf" ] && rm -f "$ROOTFS_DIR/etc/resolv.conf"
    cp /etc/resolv.conf "$ROOTFS_DIR/etc/resolv.conf" 2>/dev/null || true
    require_mount "$ROOTFS_DIR/proc" -t proc proc "$ROOTFS_DIR/proc"
    require_mount "$ROOTFS_DIR/sys" -t sysfs sysfs "$ROOTFS_DIR/sys"
    require_mount "$ROOTFS_DIR/tmp" -t tmpfs -o mode=1777 tmpfs "$ROOTFS_DIR/tmp"
    mkdir -p "$ROOTFS_DIR/tmp/miot_central" "$ROOTFS_DIR/tmp/external"
    require_mount "$ROOTFS_DIR/tmp/miot_central" --bind "$DATA_DIR/external" "$ROOTFS_DIR/tmp/miot_central"
    require_mount "$ROOTFS_DIR/dev" --rbind /dev "$ROOTFS_DIR/dev"
    if ! mount --make-rslave "$ROOTFS_DIR/dev"; then
      log "ERROR: required mount --make-rslave failed for $ROOTFS_DIR/dev"
      exit 1
    fi
    require_mount "$ROOTFS_DIR/data" --bind "$DATA_DIR" "$ROOTFS_DIR/data"
  fi
fi

# Register qemu-arm binfmt_misc ONLY when the host kernel lacks native armv7 (AArch32) execution.
# ARM64 SBCs with CONFIG_COMPAT=y (Raspberry Pi 4, RK3566/3568/3588, Amlogic N1/S905x) run armv7
# binaries natively on silicon with zero QEMU TCG JIT memory (~35 MB saved) and native CPU speed.
_need_qemu=1
if [ -x "$ROOTFS_DIR/usr/bin/busybox" ] && [ ! -e /proc/sys/fs/binfmt_misc/qemu-arm ]; then
  if chroot "$ROOTFS_DIR" /usr/bin/busybox true >/dev/null 2>&1; then
    _need_qemu=0
    log "native kernel armv7 execution active (skipping qemu-arm emulation)"
  fi
fi
if [ "$_need_qemu" = "1" ] && [ -x /usr/bin/qemu-arm ] && [ -d /proc/sys/fs/binfmt_misc ]; then
  if [ ! -e /proc/sys/fs/binfmt_misc/qemu-arm ] && [ -w /proc/sys/fs/binfmt_misc/register ]; then
    printf '%s' ':qemu-arm:M::\x7fELF\x01\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\x28\x00:\xff\xff\xff\xff\xff\xff\xff\x00\xff\xff\xff\xff\xff\xff\xff\xff\xfe\xff\xff\xff:/usr/bin/qemu-arm:OCF' \
      > /proc/sys/fs/binfmt_misc/register 2>/dev/null || true
  fi
fi

_cur_role=""
[ -f "$DATA_DIR/local/gw_role" ] && IFS= read -r _cur_role <"$DATA_DIR/local/gw_role" 2>/dev/null || true
[ "$_cur_role" = "secondary" ] || printf 'secondary\n' > "$DATA_DIR/local/gw_role"

log "starting supervisor (lan_ip=$LAN_IP luci=$LUCI_PORT geek=$GEEK_PORT mqtt=$MQTT_PORT vendor_ot=${XH_VENDOR_OT})"
log "identity & LuCI panel ready on http://${LAN_IP}:${LUCI_PORT}/identity"
exec python3 -OO -u "$APP_DIR/scripts/supervisor.py"
