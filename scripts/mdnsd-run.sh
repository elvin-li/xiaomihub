#!/bin/sh
# Apple mdnsd for vendor central_service (UDS /var/run/mdnsd).
# Hide docker/orb interfaces so Register completes and LAN packets match eth0.
# Invoked via xh_vendor nsenter into miot_central.
set -eu
BIN=/data/local/mdnsd-bin
# Hide docker0/br-* (202's mdnsd only sees br-lan+lo). This copy must not
# interpose socket() — AF_NETLINK then hangs DNSServiceRegister.
# libifhide presents eth0 prefixes stricter than /16 as /16 so src
# 192.168.1.202 and dst 192.168.139.2 pass mdnsd's same-subnet check.
exec "$BIN/ld-musl-aarch64.so.1" --library-path "$BIN" \
  --preload "$BIN/libifhide.so" "$BIN/mdnsd" -debug
