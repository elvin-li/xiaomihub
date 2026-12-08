#!/bin/sh
# Reference copy of production 192.168.1.202 miot_central /usr/bin/gw_runlevel
# (overlay e3e53777bc2a...). Not executed here; sidecar differences live in
# scripts/gw_runlevel.local.

export PERP_BASE=/etc/perp

_BASE_SVCS="ot_service basegw_service monitor_service centralctl_service"
_ALL_OTHER_SVCS="othook_service bt_service http_service central_service miio_auto_ota bridge_service devinfo_service lan_service appmsg_service hotdatasync_primary hotdatasync_secondary filesync_primary filesync_secondary stunnel_server rsync_daemon automation_service lightgroup_service mosquitto autolocal_service autowebconfig_service autowebconfig_nginx autowebconfig_nginx_secondary proxy_service fds_backup_service"

_chmod_svcs() {
    mode="$1"
    shift
    for svc in "$@"; do
        /bin/chmod "$mode" "$PERP_BASE/$svc"
    done
}

_apply_level() {
    /bin/logger "$1"
    # shellcheck disable=SC2086  # intentional word splitting on service list
    _chmod_svcs +t $2
    # shellcheck disable=SC2086  # intentional word splitting on service list
    _chmod_svcs -t $3
    /usr/sbin/perphup
}

start_unbind_level()
{
    _apply_level "start_unbind_level" \
        "$_BASE_SVCS" \
        "$_ALL_OTHER_SVCS"
}

start_bind_level()
{
    _apply_level "start_bind_level" \
        "$_BASE_SVCS othook_service bt_service http_service central_service miio_auto_ota bridge_service proxy_service" \
        "devinfo_service lan_service appmsg_service hotdatasync_primary hotdatasync_secondary filesync_primary filesync_secondary stunnel_server rsync_daemon automation_service lightgroup_service mosquitto autolocal_service autowebconfig_service autowebconfig_nginx autowebconfig_nginx_secondary fds_backup_service"
}

start_secondary_level()
{
    _apply_level "start_secondary_level" \
        "$_BASE_SVCS othook_service bt_service http_service central_service miio_auto_ota bridge_service devinfo_service lan_service appmsg_service hotdatasync_primary hotdatasync_secondary stunnel_server rsync_daemon automation_service lightgroup_service mosquitto autolocal_service autowebconfig_service autowebconfig_nginx_secondary proxy_service" \
        "filesync_primary filesync_secondary autowebconfig_nginx fds_backup_service"
}

start_primary_level()
{
    _apply_level "start_primary_level" \
        "$_BASE_SVCS othook_service bt_service http_service central_service miio_auto_ota bridge_service devinfo_service lan_service appmsg_service hotdatasync_primary filesync_primary stunnel_server rsync_daemon automation_service lightgroup_service mosquitto autolocal_service autowebconfig_service autowebconfig_nginx proxy_service fds_backup_service" \
        "hotdatasync_secondary filesync_secondary autowebconfig_nginx_secondary"
}

start_none_level()
{
    _apply_level "start_none_level" \
        "" \
        "$_BASE_SVCS $_ALL_OTHER_SVCS"
}

start_level()
{
    case "$1" in
        bind) start_bind_level ;;
        unbind) start_unbind_level ;;
        primary) start_primary_level ;;
        secondary) start_secondary_level ;;
        none) start_none_level ;;
        *) /bin/echo "unknow gw_runlevel" ;;
    esac
}

help() {
    /bin/echo "use like this:"
    /bin/echo "\tgw_runlevel [-s runlevel]"
    /bin/echo "\trunlevel can be unbind bind primary secondary none"
}

while getopts 's:h' OPT; do
    case $OPT in
        s) start_level "$OPTARG";;
        h) help;;
        ?) help;;
    esac
done

exit 0
