# shellcheck shell=sh
# The variables a test runner in this repo must not inherit. Source only.
#
# Sets $XH_TEST_ENV to the names, and clears them. Both runners source this
# before their first case, so neither can be decided by what the caller had
# exported.
#
# Why there is a list at all. Every name below is read by something under test:
# the offline switches, the four values the LuCI shim binds and answers from,
# the two the advertiser labels records with, the ports mock_ot binds, the
# identity store root, the stok the device list sends. A value in the caller's
# environment reaches the child through the same `env` the cases use, where it
# either overrides what the case set or supplies what the case deliberately
# left unset. Measured, on a tree with nothing wrong with it:
#
#   XH_OFFLINE=1 bash scripts/test-shell.sh              19 of 3517 failed
#   ...plus ten more an operator plausibly exports        34 of 3517 failed
#   LUCI_BIND=0.0.0.0 sh scripts/test.sh                   1 of 2227 failed
#                     (test_luci_shim.LoginThrottleTests
#                      .test_default_bind_is_loopback, which asserts the
#                      documented default while the module it loaded had
#                      taken the caller's value)
#
# XH_OFFLINE is the one that stings: the README calls it a floor and tells an
# operator to set it, so the people most likely to have it exported are the
# people running these suites, and what they got was two dozen red lines about
# the guards it exists to check.
#
# Unset rather than saved and restored, which is what scripts/test-shell.sh
# already did for PYTHONPATH and for the same reason: nothing in either runner
# reads any of them, and every case that needs one sets it on the command (or
# in os.environ) as a whole value, never appended to an inherited one. So
# clearing them changes nothing a case asked for.
#
# One copy, in one file, because two would drift -- and
# lib/test_checked_in_config.py checks this list against the environment names
# it finds in the shipping tree, so a variable added to a module has to be
# added here too rather than quietly becoming inheritable.
#
# Test-only switches are deliberately absent: XH_REQUIRE_OPTIONAL is CI's
# instruction to this suite (see lib/test_optional_deps.py), not a value any
# shipping module reads, and clearing it would undo the thing it exists to do.
#
# The second block below is the 69 names RunnerEnvironmentTests found the tree
# reading that this list did not clear. Every one of them is a knob a shipping
# module reads at import or at a call site, so every one is a way for a caller's
# environment to decide a case: XH_CAB_CAP_PORT moves the socket the CAP mesh
# handshake test dials, MIIO_PASS_DIAL and XH_PROD_SPLICE_DIAL_PORTS are exactly
# the two names the "refuse to listen on the live CAP" tests exist to read, and
# XH_VENDOR_OT selects musl miio_client over mock_ot for the whole ot suite.
# None of them was set by a case that then failed -- which is the shape that
# keeps a list like this honest: it grows by scan, not by incident.
XH_TEST_ENV="
XH_OFFLINE XH_STATUS_OFFLINE XH_PEERS_OFFLINE XH_DEVICE_LIST_OFFLINE
XH_MESH_OFFLINE XH_MESH_VIEW_OFFLINE XH_MIIO_DISCOVER_OFFLINE XH_LUCI_OFFLINE
XH_LAN_IP_OFFLINE XH_MIIO_LAN_OFFLINE XH_MDNS_ADVERTISE_OFFLINE
XH_ALLOW_DEFAULT_PEER XH_ALLOW_PROD XH_HOST XH_DID XH_MAC XH_HW XH_TOKEN
XH_MIOT_KEY XH_BIND_KEY XH_PARTNER_ID XH_COUNTRY XH_BOUND XH_STAGE XH_SRC
XH_DST XH_ROOT XH_GATE XH_PROBE_TARGET XH_RP_DID XH_RP_HOST XH_DINFO_PATH
XH_DINFO_FIELD XH_LUCI_BASE XH_LUCI_PW XH_LUCI_PW_FILE XH_SOCKET_TRIPWIRE
XH_LOOKUP_TRIPWIRE
XIAOMIHUB_ROOT XIAOMIHUB_LIB IDENTITY_DIR EXTERNAL_DIR PLATFORM_CONF
LUCI_PORT LUCI_BIND LUCI_PASSWORD LUCI_ROMVERSION
MOCK_OT_PORTS MOCK_OT_HOST MIIO_LAN_PORT MIIO_FW_VER MIIO_ADVERTISE_IP
MDNS_INSTANCE MDNS_HOST MDNS_IP MDNS_SRV_PORT MIWIFI_HOSTNAME SIDECAR_LAN_IP
MESH_ROLE_PATH XQ_STOK SSHPASS
GW_DATA_ROOT GW_DINFO GW_PERP_BASE GW_PERPHUP GW_POLICY GW_PROC_TCP
GW_ROLEFILE
GW_PRIMARY_BLOCKED GW_PROD_SEEN GW_SIDECAR_PLANE
MDNS_PROFILE_ROLE MDNS_REFLECT_BIND MDNS_REFLECT_PORT MDNS_REFLECT_TO
MDNS_SRV_TARGET
MESH_ICON_HOST MESH_ICON_LUCI_PORT MESH_ICON_PORT
MIIO_BT_BIN MIIO_BT_MUSL MIIO_CLIENT_HOST MIIO_CLIENT_PORT
MIIO_HELPER_TIMEOUT MIIO_PASS_DIAL MIIO_PASS_PORT SIDECAR_LAN_GW
XH_APPLE_BRIDGE_TCP XH_BIND_FORCE XH_BIND_RETRY_S XH_BIND_UID
XH_CAB_CAP_BIND XH_CAB_CAP_CERT XH_CAB_CAP_KEY XH_CAB_CAP_PORT XH_CAB_DEBUG
XH_CAB_HANDSHAKE_FILE XH_CAB_HOLD_S XH_CAB_MAC XH_CAP_LAN_MAC XH_CAP_SSH
XH_CENTRAL_CERT_DIR XH_CENTRAL_HOST XH_CENTRAL_LINK_PORT XH_CENTRAL_MDNS
XH_CENTRAL_PASS_BIND XH_CENTRAL_SECONDARY_OFFLINE XH_ETH_SPEED_IFACE XH_JSON_PATH
XH_LAN_ALIAS XH_LAN_ARMED XH_LAN_IFACE XH_LAN_NAT_CHECK_S XH_LAN_NAT_DRY_RUN
XH_LAN_NAT_DST XH_LAN_NAT_TO XH_MAC_PIDFILE
XH_MDNS_ADVERTISE_PIDFILE XH_MDNS_OBSERVER_ONLY XH_MDNS_OBSERVER_PIDFILE
XH_MESH_ID XH_MESH_LOCALE XH_MESH_SERVE XH_MIIO_BINDLOCAL
XH_MIIO_LAN_BIND_STATE XH_MIIO_LOGLEVEL XH_MIIO_SPEC_RESPONDER
XH_MQTT_RECONNECT_S XH_MQTT_SECRET XH_MQTT_USER XH_NATIVE_OTA_HANDLER
XH_OTA_APPLY XH_OTA_REQUEST XH_PRODUCTION_SEEN_FILE
XH_PROD_SPLICE_DIAL_PORTS XH_PROD_SPLICE_PORTS
XH_TBUS_APINFO_S XH_TBUS_BIND XH_TBUS_PORT XH_TBUS_TIMEOUT
XH_VENDOR_MDNSD XH_VENDOR_MIIO_BT XH_VENDOR_OT XIAOMIHUB_PYTHON_IMAGE
XIAOMIHUB_CONFIG XH_MIOT_ROOTFS XH_LINUX_HOST_MODE XH_DATA_DIR XH_SHARE_DIR
XH_REGEN_CONFIG XH_LAN_IP XH_PRODUCTION_HOST XH_PRODUCTION_DID
XH_MIWIFI_HOSTNAME XH_GEEK_PORT XH_LUCI_PORT XH_MQTT_PORT
XH_ENABLE_SECONDARY XH_ENABLE_MDNS XH_ENABLE_MIWIFI_MDNS XH_ENABLE_MIIO_UDP
XH_ENABLE_MQTT_SPLICE XH_ENABLE_MESH_RE XH_ENABLE_CLOUD_OT
XH_APPLE_BRIDGE_BIND XH_APPLE_TCP_TARGET XH_APPLE_UDP_TARGET
XH_GEEK_NGINX_PORT XH_BLE_GATEWAY_OFFLINE XH_BLE_UDP_PORT XH_BLE_TARGET_HOST
XH_ENABLE_BLE_GATEWAY XH_BLE_CONFIG_PATH XH_BLE_GW_STATUS_PATH XH_BLE_MESH_PORT
XH_HA_MQTT_CONFIG_PATH XH_HA_MQTT_OFFLINE
XH_GEEK_ROLE XH_CENTRAL_LINK_SOCK
XH_DNSSD_UDS_PATH XH_ENABLE_CENTRAL_PACK XH_MIPS_SOCK
XH_DEVINFO_DB_PATH XH_BT_RPC_DB_PATH XH_UNIHOME_LINK_CONFIG_PATH XH_UNIHOME_LINK_ENABLE XH_UNIHOME_LINK_OFFLINE
XH_NATIVE_PROPERTY_SERVICE XH_NATIVE_HOTDATASYNC XH_NATIVE_CENTRAL_SERVICE XH_NATIVE_MIPS_BROKER
"

# shellcheck disable=SC2086  # a deliberate list of names to unset
unset $XH_TEST_ENV
