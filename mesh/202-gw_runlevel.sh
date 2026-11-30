#!/bin/sh
# Read-only copy of production 192.168.1.202 miot_central /usr/bin/gw_runlevel
# (overlay e3e53777bc2a..., 2026-08-30). Not executed here. Sidecar differences
# live in scripts/gw_runlevel.local: bt/mosquitto stay gated, and bind waits
# on a production heartbeat because this box is not on 202's br-lan /24.

export PERP_BASE=/etc/perp


start_unbind_level()
{
    /bin/logger "start_unbind_level"
    /bin/chmod +t $PERP_BASE/ot_service
    /bin/chmod +t $PERP_BASE/basegw_service
    /bin/chmod +t $PERP_BASE/monitor_service
    /bin/chmod +t $PERP_BASE/centralctl_service

    /bin/chmod -t $PERP_BASE/othook_service
    /bin/chmod -t $PERP_BASE/bt_service
    /bin/chmod -t $PERP_BASE/http_service
    /bin/chmod -t $PERP_BASE/central_service
    /bin/chmod -t $PERP_BASE/miio_auto_ota
    /bin/chmod -t $PERP_BASE/bridge_service
    /bin/chmod -t $PERP_BASE/devinfo_service
    /bin/chmod -t $PERP_BASE/lan_service
    /bin/chmod -t $PERP_BASE/appmsg_service
    /bin/chmod -t $PERP_BASE/filesync_primary
    /bin/chmod -t $PERP_BASE/filesync_secondary
    /bin/chmod -t $PERP_BASE/hotdatasync_primary
    /bin/chmod -t $PERP_BASE/hotdatasync_secondary
    /bin/chmod -t $PERP_BASE/stunnel_server
    /bin/chmod -t $PERP_BASE/rsync_daemon
    /bin/chmod -t $PERP_BASE/automation_service
    /bin/chmod -t $PERP_BASE/lightgroup_service
    /bin/chmod -t $PERP_BASE/mosquitto
    /bin/chmod -t $PERP_BASE/autolocal_service
    /bin/chmod -t $PERP_BASE/autowebconfig_service
    /bin/chmod -t $PERP_BASE/autowebconfig_nginx
    /bin/chmod -t $PERP_BASE/autowebconfig_nginx_secondary
    /bin/chmod -t $PERP_BASE/proxy_service
    /bin/chmod -t $PERP_BASE/fds_backup_service
    /usr/sbin/perphup
}

start_bind_level()
{
    /bin/logger "start_bind_level"
    /bin/chmod +t $PERP_BASE/ot_service
    /bin/chmod +t $PERP_BASE/basegw_service
    /bin/chmod +t $PERP_BASE/monitor_service
    /bin/chmod +t $PERP_BASE/centralctl_service

    /bin/chmod +t $PERP_BASE/othook_service
    /bin/chmod +t $PERP_BASE/bt_service
    /bin/chmod +t $PERP_BASE/http_service
    /bin/chmod +t $PERP_BASE/central_service
    /bin/chmod +t $PERP_BASE/miio_auto_ota
    /bin/chmod +t $PERP_BASE/bridge_service
    /bin/chmod +t $PERP_BASE/proxy_service
    /bin/chmod -t $PERP_BASE/devinfo_service
    /bin/chmod -t $PERP_BASE/lan_service
    /bin/chmod -t $PERP_BASE/appmsg_service
    /bin/chmod -t $PERP_BASE/hotdatasync_primary
    /bin/chmod -t $PERP_BASE/hotdatasync_secondary
    /bin/chmod -t $PERP_BASE/filesync_primary
    /bin/chmod -t $PERP_BASE/filesync_secondary
    /bin/chmod -t $PERP_BASE/stunnel_server
    /bin/chmod -t $PERP_BASE/rsync_daemon
    /bin/chmod -t $PERP_BASE/automation_service
    /bin/chmod -t $PERP_BASE/lightgroup_service
    /bin/chmod -t $PERP_BASE/mosquitto
    /bin/chmod -t $PERP_BASE/autolocal_service
    /bin/chmod -t $PERP_BASE/autowebconfig_service
    /bin/chmod -t $PERP_BASE/autowebconfig_nginx
    /bin/chmod -t $PERP_BASE/autowebconfig_nginx_secondary
    /bin/chmod -t $PERP_BASE/fds_backup_service
    /usr/sbin/perphup
}

start_secondary_level()
{
    /bin/logger "start_secondary_level"
    /bin/chmod +t $PERP_BASE/ot_service
    /bin/chmod +t $PERP_BASE/basegw_service
    /bin/chmod +t $PERP_BASE/monitor_service
    /bin/chmod +t $PERP_BASE/centralctl_service

    /bin/chmod +t $PERP_BASE/othook_service
    /bin/chmod +t $PERP_BASE/bt_service
    /bin/chmod +t $PERP_BASE/http_service
    /bin/chmod +t $PERP_BASE/central_service
    /bin/chmod +t $PERP_BASE/miio_auto_ota
    /bin/chmod +t $PERP_BASE/bridge_service
    /bin/chmod -t $PERP_BASE/devinfo_service
    /bin/chmod -t $PERP_BASE/lan_service
    /bin/chmod -t $PERP_BASE/appmsg_service
    /bin/chmod -t $PERP_BASE/hotdatasync_primary
    /bin/chmod +t $PERP_BASE/hotdatasync_secondary
    /bin/chmod -t $PERP_BASE/filesync_primary
    /bin/chmod +t $PERP_BASE/filesync_secondary
    /bin/chmod +t $PERP_BASE/stunnel_server
    /bin/chmod +t $PERP_BASE/rsync_daemon
    /bin/chmod -t $PERP_BASE/automation_service
    /bin/chmod -t $PERP_BASE/lightgroup_service
    /bin/chmod -t $PERP_BASE/mosquitto
    /bin/chmod -t $PERP_BASE/autolocal_service
    /bin/chmod -t $PERP_BASE/autowebconfig_service
    /bin/chmod -t $PERP_BASE/autowebconfig_nginx
    /bin/chmod +t $PERP_BASE/autowebconfig_nginx_secondary
    /bin/chmod +t $PERP_BASE/proxy_service
    /bin/chmod -t $PERP_BASE/fds_backup_service
    /usr/sbin/perphup
}

start_primary_level()
{
    /bin/logger "start_primary_level"
    /bin/chmod +t $PERP_BASE/ot_service
    /bin/chmod +t $PERP_BASE/basegw_service
    /bin/chmod +t $PERP_BASE/monitor_service
    /bin/chmod +t $PERP_BASE/centralctl_service

    /bin/chmod +t $PERP_BASE/othook_service
    /bin/chmod +t $PERP_BASE/bt_service
    /bin/chmod +t $PERP_BASE/http_service
    /bin/chmod +t $PERP_BASE/central_service
    /bin/chmod +t $PERP_BASE/miio_auto_ota
    /bin/chmod +t $PERP_BASE/bridge_service
    /bin/chmod +t $PERP_BASE/devinfo_service
    /bin/chmod +t $PERP_BASE/lan_service
    /bin/chmod +t $PERP_BASE/appmsg_service
    /bin/chmod +t $PERP_BASE/hotdatasync_primary
    /bin/chmod -t $PERP_BASE/hotdatasync_secondary
    /bin/chmod +t $PERP_BASE/filesync_primary
    /bin/chmod -t $PERP_BASE/filesync_secondary
    /bin/chmod -t $PERP_BASE/stunnel_server
    /bin/chmod -t $PERP_BASE/rsync_daemon
    /bin/chmod +t $PERP_BASE/automation_service
    /bin/chmod +t $PERP_BASE/lightgroup_service
    /bin/chmod +t $PERP_BASE/mosquitto
    /bin/chmod +t $PERP_BASE/autolocal_service
    /bin/chmod +t $PERP_BASE/autowebconfig_service
    /bin/chmod +t $PERP_BASE/autowebconfig_nginx
    /bin/chmod -t $PERP_BASE/autowebconfig_nginx_secondary
    /bin/chmod +t $PERP_BASE/proxy_service
    /bin/chmod +t $PERP_BASE/fds_backup_service
    /usr/sbin/perphup
}

start_none_level()
{
    /bin/logger "start_none_level"
    /bin/chmod -t $PERP_BASE/ot_service
    /bin/chmod -t $PERP_BASE/basegw_service
    /bin/chmod -t $PERP_BASE/monitor_service
    /bin/chmod -t $PERP_BASE/centralctl_service

    /bin/chmod -t $PERP_BASE/othook_service
    /bin/chmod -t $PERP_BASE/bt_service
    /bin/chmod -t $PERP_BASE/http_service
    /bin/chmod -t $PERP_BASE/central_service
    /bin/chmod -t $PERP_BASE/miio_auto_ota
    /bin/chmod -t $PERP_BASE/bridge_service
    /bin/chmod -t $PERP_BASE/devinfo_service
    /bin/chmod -t $PERP_BASE/lan_service
    /bin/chmod -t $PERP_BASE/appmsg_service
    /bin/chmod -t $PERP_BASE/hotdatasync_primary
    /bin/chmod -t $PERP_BASE/hotdatasync_secondary
    /bin/chmod -t $PERP_BASE/filesync_primary
    /bin/chmod -t $PERP_BASE/filesync_secondary
    /bin/chmod -t $PERP_BASE/stunnel_server
    /bin/chmod -t $PERP_BASE/rsync_daemon
    /bin/chmod -t $PERP_BASE/automation_service
    /bin/chmod -t $PERP_BASE/lightgroup_service
    /bin/chmod -t $PERP_BASE/mosquitto
    /bin/chmod -t $PERP_BASE/autolocal_service
    /bin/chmod -t $PERP_BASE/autowebconfig_service
    /bin/chmod -t $PERP_BASE/autowebconfig_nginx
    /bin/chmod -t $PERP_BASE/autowebconfig_nginx_secondary
    /bin/chmod -t $PERP_BASE/proxy_service
    /bin/chmod -t $PERP_BASE/fds_backup_service
    /usr/sbin/perphup
}

start_level()
{
    if [ x"$1" = x"bind" ]; then
        start_bind_level
    elif [ x"$1" = x"unbind" ]; then
        start_unbind_level
    elif [ x"$1" = x"primary" ]; then
        start_primary_level
    elif [ x"$1" = x"secondary" ]; then
        start_secondary_level
    elif [ x"$1" = x"none" ]; then
        start_none_level
    else
        /bin/echo "unknow gw_runlevel"
    fi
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
