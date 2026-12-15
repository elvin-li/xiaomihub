#!/bin/sh
# Apple container entrypoint for xiaomihub (Secondary Sync + Primary Failover).
#
# Prepares binfmt_misc (`qemu-arm`), chroot mounts (`/proc`, `/sys`, `/dev`,
# `/tmp`, `/data`, `/tmp/miot_central`), puts `SIDECAR_LAN_IP/31` with valid
# broadcast address FIRST on `eth0` while preserving outbound vmnet NAT route,
# then `exec python3 -OO` as PID 1 (`scripts/supervisor.py`).
set -eu

ROOT=/work
ROOTFS=/opt/miot_rootfs
if [ -z "${XIAOMIHUB_CONFIG:-}" ] && [ -f "$ROOT/hub.local.yaml" ]; then
  export XIAOMIHUB_CONFIG="$ROOT/hub.local.yaml"
fi
LOGDIR="$ROOT/data/log"
mkdir -p "$LOGDIR" "$ROOT/data/local" "$ROOT/external"

# Routine log lines live in RAM, important ones are appended to $LOGDIR by
# supervisor.py (lib/loglines.py). PID 1's stdout/stderr therefore go to a file
# on a tmpfs, not to $ROOT/data (a virtiofs bind of the Mac's internal disk).
# BEGIN ramlog
# xh_log_medium MOUNTS DIR: prints "tmpfs" when DIR is a mount point of type
# tmpfs in the /proc/mounts-style file MOUNTS (the last matching line wins, as
# with stacked mounts), else "none".
xh_log_medium() {
  _xm_fs=none
  while IFS=' ' read -r _xm_dev _xm_mp _xm_fs_now _xm_rest; do
    [ "$_xm_mp" = "$2" ] && _xm_fs="$_xm_fs_now"
  done 2>/dev/null <"$1" || _xm_fs=none
  if [ "$_xm_fs" = tmpfs ]; then echo tmpfs; else echo none; fi
}
RAMLOG_DIR=/dev/shm/xiaomihub
if [ "$(xh_log_medium /proc/mounts /dev/shm)" != tmpfs ]; then
  RAMLOG_DIR=/run/xiaomihub-ram
  mkdir -p "$RAMLOG_DIR" 2>/dev/null &&
    mount -t tmpfs -o size=4m,mode=0700 tmpfs "$RAMLOG_DIR" 2>/dev/null || true
  [ "$(xh_log_medium /proc/mounts "$RAMLOG_DIR")" = tmpfs ] || RAMLOG_DIR=""
fi
SUPLOG="$LOGDIR/apple-supervisor.log"
if [ -n "$RAMLOG_DIR" ] && mkdir -p "$RAMLOG_DIR" && chmod 0700 "$RAMLOG_DIR" &&
  : >>"$RAMLOG_DIR/apple-supervisor.log"; then
  SUPLOG="$RAMLOG_DIR/apple-supervisor.log"
else
  echo "apple-container-init: no tmpfs for the supervisor log; keeping $SUPLOG on disk" >&2
fi
# END ramlog

SIDECAR_IP="${SIDECAR_LAN_IP:-192.168.1.206}"

# 1. Register qemu-arm in binfmt_misc for armv7 central_software_pack & miio_ota.
mount -t binfmt_misc binfmt_misc /proc/sys/fs/binfmt_misc 2>/dev/null || true
if [ ! -e /proc/sys/fs/binfmt_misc/qemu-arm ]; then
  printf '%s' ':qemu-arm:M::\x7fELF\x01\x01\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x02\x00\x28\x00:\xff\xff\xff\xff\xff\xff\xff\x00\xff\xff\xff\xff\xff\xff\xff\xff\xfe\xff\xff\xff:/usr/bin/qemu-arm:OCF' \
    > /proc/sys/fs/binfmt_misc/register
fi

# 2. Chroot mounts in $ROOTFS needed by central_software_pack & miio_ota.sh.
# Note: var/run -> ../run and var/log -> ../tmp inside rootfs, so create run/lock & tmp first.
mkdir -p "$ROOTFS/proc" "$ROOTFS/sys" "$ROOTFS/tmp" "$ROOTFS/data" "$ROOTFS/dev" "$ROOTFS/run/lock"
chmod 0777 "$ROOTFS/run"
mount -t proc proc "$ROOTFS/proc" 2>/dev/null || true
mount -t sysfs sysfs "$ROOTFS/sys" 2>/dev/null || true
mount -t tmpfs -o mode=1777 tmpfs "$ROOTFS/tmp"
mkdir -p "$ROOTFS/tmp/miot_central" "$ROOTFS/tmp/external"
chmod 1777 "$ROOTFS/tmp/external"
mount --bind "$ROOT/external" "$ROOTFS/tmp/miot_central"
mount --rbind /dev "$ROOTFS/dev"
mount --make-rslave "$ROOTFS/dev"
rm -f /dev/log 2>/dev/null || true
mount --bind "$ROOT/data" "$ROOTFS/data"
if [ -f /etc/resolv.conf ]; then
  [ -h "$ROOTFS/etc/resolv.conf" ] && rm -f "$ROOTFS/etc/resolv.conf"
  cp /etc/resolv.conf "$ROOTFS/etc/resolv.conf" 2>/dev/null || true
fi

# Patch missing #!/bin/sh on vendor scripts so chroot scripts never fail 127.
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

# 3. Put SIDECAR_LAN_IP/31 (with non-zero broadcast!) FIRST on eth0 while keeping
#    outbound vmnet NAT address + default gateway intact for central_service.
_bcast=""
_old_ifs="$IFS"
IFS=.
# shellcheck disable=SC2086 # Intentional IPv4 dotted-quad word split; validated below
set -- $SIDECAR_IP
IFS="$_old_ifs"
if [ $# -eq 4 ]; then
  case "$1$2$3$4" in
    '' | *[!0123456789]*) ;;
    *)
      if [ "$4" -ge 0 ] && [ "$4" -le 255 ] 2>/dev/null; then
        _bcast="$1.$2.$3.$(( $4 | 1 ))"
      fi
      ;;
  esac
fi
_nat_cidr="$(ip -4 addr show dev eth0 2>/dev/null | awk -v sip="$SIDECAR_IP" '/inet / && index($2, sip "/") != 1 {print $2; exit}')"
_nat_gw="$(ip -4 route show default 2>/dev/null | awk '{print $3; exit}')"
if ! ip -4 addr show dev eth0 2>/dev/null | grep -q "inet ${SIDECAR_IP}/"; then
  if [ -n "$_bcast" ]; then
    ip addr add "${SIDECAR_IP}/31" brd "$_bcast" dev eth0 2>/dev/null || true
  else
    ip addr add "${SIDECAR_IP}/31" dev eth0 2>/dev/null || true
  fi
fi
if [ -n "$_nat_cidr" ] && [ -n "$_nat_gw" ] && ip -4 addr show dev eth0 2>/dev/null | grep -q "inet ${SIDECAR_IP}/"; then
  ip addr del "$_nat_cidr" dev eth0 2>/dev/null || true
  ip addr add "$_nat_cidr" dev eth0 2>/dev/null || true
  ip route add default via "$_nat_gw" dev eth0 2>/dev/null || true
fi
_cur_role=""
[ -f "$ROOT/data/local/gw_role" ] && IFS= read -r _cur_role <"$ROOT/data/local/gw_role" 2>/dev/null || true
[ "$_cur_role" = "secondary" ] || printf 'secondary\n' > "$ROOT/data/local/gw_role"
if [ -d /dev/shm ] && [ -w /dev/shm ]; then
  mkdir -p /dev/shm/miio_ot
  rm -rf /tmp/miio_ot
  ln -sfn /dev/shm/miio_ot /tmp/miio_ot
fi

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
export MALLOC_ARENA_MAX="1"
export MALLOC_TRIM_THRESHOLD_="65536"
if [ -n "$RAMLOG_DIR" ]; then
  export XH_BLE_GW_STATUS_PATH="$RAMLOG_DIR/ble-gateway-status.json"
fi

_PYC_DIR="/tmp/xh-pyc"
if mkdir -p "$_PYC_DIR" 2>/dev/null; then
  PYTHONPYCACHEPREFIX="$_PYC_DIR" PYTHONDONTWRITEBYTECODE='' \
    python3 -OO -m compileall -q -x '/test_[^/]*\.py$' \
    "$ROOT/lib" "$ROOT/ot" "$ROOT/lan" "$ROOT/luci" "$ROOT/mesh" "$ROOT/scripts" >/dev/null 2>&1 || true
  export PYTHONPYCACHEPREFIX="$_PYC_DIR"
fi

# stdout goes to the RAM file; stderr stays on the disk log until supervisor.py has
# installed lib/loglines (then it moves stderr to the RAM file too), so an error
# before that point still reaches disk. Without a tmpfs both are the disk log.
if [ "$SUPLOG" = "$LOGDIR/apple-supervisor.log" ]; then
  exec python3 -OO -u "$ROOT/scripts/supervisor.py" >>"$SUPLOG" 2>&1
fi
exec python3 -OO -u "$ROOT/scripts/supervisor.py" >>"$SUPLOG" 2>>"$LOGDIR/apple-supervisor.log"
