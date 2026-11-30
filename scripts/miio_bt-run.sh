#!/bin/sh
# 202 host binary /usr/sbin/miio_bt. Official creates
# /tmp/miot_central/bt_gateway_server.sock; vendor bt_service in docker
# opens /tmp/external/bt_gateway_server.sock. This process must run with
# ./external bind-mounted at /tmp/miot_central so both paths are the same
# directory on the host. No radio takeover of 202's miio_bt.
set -eu
MUSL="${MIIO_BT_MUSL:-/musl}"
BT="${MIIO_BT_BIN:-/opt/miio_bt}"
exec "$MUSL/ld-musl-aarch64.so.1" --library-path "$MUSL" "$BT" -l 1
