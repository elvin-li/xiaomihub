#!/bin/sh
# Import the extracted rootfs and start the local (unbound) central pack.
# Never arms LAN sockets; that stays behind scripts/lan.sh (flag + sidecar).
set -eu
ROOT="$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)"
# shellcheck source=lib.sh
. "$ROOT/scripts/lib.sh"
cd "$ROOT"

# echo and not `cat <<EOF`: this script already runs on a PATH that holds
# nothing but dirname (see scripts/test-init.sh), and help must not be the one
# thing on it that needs an external binary.
usage() {
  echo "usage: xh up"
  echo "Start the local hub: miot_central + sidecar + ot_host + xh_lan_nat, plus the Mac-side production observer. Takes no arguments."
  echo "Backup election additionally starts vendor mdnsd only when allow_secondary is enabled."
  echo "Never arms local LAN advertisements; that stays behind: xh lan start"
}

# This script read no argv at all, so every word on the line was dropped and it
# ran anyway — including the one word that is supposed to mean "tell me, do not
# do it". `xh up --help` unpacked and imported the vendor rootfs, rewrote
# data/local/role-policy (which the container init reads to decide whether the
# secondary services may start) and ran `docker compose up -d`, then exited 0
# with no usage anywhere in the output. `xh up statsu` did the same for a typo.
#
# Every other entrypoint in this repo answers help in plain shell and refuses an
# unexpected word before doing any work — scripts/status.sh, `argless` in
# scripts/lan.sh, scripts/role.sh, scripts/lan-ip.sh — and `xh` forwards "$@"
# here, so there was no layer above to catch it either. Kept ahead of the docker
# preflight below so help still answers on a box with no docker.
#
# Counted rather than tested through `${1:-}`, which reads a blank word as an
# absent argument: `xh up ""` still wrote data/local/role-policy and ran
# `docker compose up -d`, out of the one spelling of "the value I meant to pass
# is missing". The same expansion let the same word through every guard listed
# above.
if [ $# -gt 0 ]; then
  case "$1" in
    -h|--help|help) usage; exit 0 ;;
  esac
  echo "up: unexpected argument '$1' (up takes none)" >&2
  usage >&2
  exit 2
fi

command -v docker >/dev/null 2>&1 || {
  echo "up: docker not found on PATH" >&2
  exit 1
}

# python3 is the other hard requirement, and it was not preflighted. `set -e`
# then stopped the run at the role-policy heredoc below with nothing but the
# shell's own `python3: not found` and exit 127 — after the vendor rootfs had
# been unzipped and `docker import`ed, the data/ tree created and
# inventory.json touched. So the expensive half ran, the one thing that reads
# hub.yaml did not, and the message named neither hub.yaml nor role-policy.
#
# Worse on a re-run: data/local/role-policy is left holding whatever an
# earlier run wrote, so the gates the container init reads no longer follow
# hub.yaml and nothing said so. Preflighted beside docker, ahead of any work,
# and exit 1 like the other preflights rather than the shell's 127.
#
# Same check and the same wording as scripts/status.sh, which reads hub.yaml
# through python3 for every section it prints.
command -v python3 >/dev/null 2>&1 || {
  echo "up: python3 not found on PATH" >&2
  echo "up: data/local/role-policy is generated from hub.yaml through it; nothing was started" >&2
  exit 1
}

# The vendor archive is needed only to create the local image. A healthy,
# already-imported installation must remain restartable after the large source
# archive is removed.
if ! docker image inspect miot_central:local >/dev/null 2>&1; then
if [ ! -f central_docker.tar ]; then
  if [ ! -f central_docker.zip ]; then
    echo "up: central_docker.tar / central_docker.zip missing (vendor rootfs is not in git; copy it into $ROOT first)" >&2
    exit 1
  fi
  # unzip is the third hard requirement on this path and the only one with no
  # preflight, so `set -e` stopped the run on the line below with nothing but
  # the shell's own `unzip: not found` and exit 127 — the two blocks above are
  # there to replace exactly that, and this is the case they did not cover. It
  # is also the first thing a fresh checkout hits: central_docker.tar is not in
  # git, so a new box arrives with the zip and nothing else, and a BusyBox or
  # slim-container PATH is the kind that has docker and python3 but no unzip.
  #
  # Checked here rather than beside docker and python3 at the top on purpose: a
  # box that already holds central_docker.tar never runs the extraction, and
  # demanding unzip of it would refuse a hub that has everything it needs.
  #
  # Exit 1 with the alternative named, like the missing-archive branch just
  # above it and the two preflights above that, rather than the shell's 127.
  command -v unzip >/dev/null 2>&1 || {
    echo "up: unzip not found on PATH" >&2
    echo "up: central_docker.tar has to be extracted from central_docker.zip first; nothing was started" >&2
    echo "up: install unzip, or extract the archive into $ROOT by hand" >&2
    exit 1
  }
  unzip -o central_docker.zip
  # `unzip -o` extracts whatever names the archive happens to hold and exits 0
  # having done so, so a zip that does not carry central_docker.tar — the wrong
  # archive, or one that nests it in a subdirectory — was a success here and the
  # run walked on to `docker import central_docker.tar`. That fails with
  # docker's own "no such file or directory", which is a message about the tar
  # from a command that had nothing to do with why it is missing, and only if
  # the import is reached at all: `docker image inspect` short-circuits it when
  # an image from an earlier run is still there, and then the extraction that
  # produced nothing was never mentioned again.
  #
  # This script says what happened and what did not start everywhere else it
  # gives up (a missing archive, a directory where inventory.json belongs, no
  # python3 for role-policy). Same here, and before anything is imported.
  if [ ! -f central_docker.tar ]; then
    echo "up: central_docker.zip did not extract a central_docker.tar into $ROOT" >&2
    echo "up: nothing was imported and nothing was started; check the archive" >&2
    exit 1
  fi
fi
  docker import --platform linux/arm/v7 central_docker.tar miot_central:local
fi

mkdir -p data/local/miio_prop data/local/central_service data/local/hotdatasync \
  data/local/autoLocal data/local/autoWebConfig data/local/monitor \
  data/share/custom data/share/default data/log \
  external identity/current identity/incoming
# Host copy for luci stay-up when the virtiofs file-bind of hub.yaml goes
# stale. data/local is the directory bind that still works. Not secrets.
xh_sync_hub_fallback
# external is the one shared-scratch exception: the armv7 rootfs services and
# the unprivileged python sidecars create unix sockets here under different
# uids, so it must stay world-writable. Everything else keeps the umask.
chmod 777 external

# compose bind-mounts ./inventory.json as a single file; when the host path is
# missing, docker silently creates a *directory* there and the mount breaks.
if [ -d inventory.json ]; then
  echo "up: inventory.json is a directory (left behind by an earlier docker run)." >&2
  echo "up: remove it (rmdir inventory.json) and rerun; an empty file is created automatically." >&2
  exit 1
fi
[ -f inventory.json ] || touch inventory.json

xh_write_role_policy "$ROOT/data/local/role-policy"
# Sidecar plane marker (scripts/gw_runlevel.local). Without it auto at a fresh
# heartbeat goes to bind, where central_service runs a vendor election inside the
# VM that cannot see 192.168.1.202 and would elect this box primary. A symlink
# is not honoured by the reader, so replace it with a regular empty file.
[ -h data/local/central-sidecar ] && rm -f data/local/central-sidecar
[ -f data/local/central-sidecar ] || : > data/local/central-sidecar

# Vendor mosquitto (copied from /etc/mqtt_server_service/mosquitto.conf each
# start) loads data/local/central_service/{device.crt,device.key,ca.crt} with
# ciphers ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-ECDSA-AES128-GCM-SHA256. A
# bundle that is missing, whose cert and key are different types, or whose
# cert was not issued by ca.crt makes SSL_CTX_check_private_key fail and
# listener 206:18883 never stays up. mkdir above creates that directory and
# otherwise leaves it empty on a fresh checkout; a leftover RSA cert next to
# an ECDSA key is the live crash. A local ECDSA P-256 CA + device cert is
# enough for the broker to start. It is not cloud PKI and it does not clone
# production DID 100000001.
#
# openssl is the fourth hard requirement, but only on this side of the
# role-policy write: a box that cannot generate or check the bundle must not
# compose up, and a missing binary has to be a clear exit 1 rather than a
# half-written PEM tree. Checked here rather than beside docker/python3 so a
# ^C during the role-policy generator still lands in that trap
# (scripts/test-init.sh) and help still answers on a box with no openssl.
command -v openssl >/dev/null 2>&1 || {
  echo "up: openssl not found on PATH" >&2
  echo "up: vendor mosquitto needs an ECDSA P-256 bundle under data/local/central_service; nothing was started" >&2
  exit 1
}
XH_CENTRAL_CERT_DIR="$ROOT/data/local/central_service" \
  "$ROOT/scripts/ensure-central-certs.sh"

# A heartbeat belongs to the observer process, never to a previous boot. The
# observer recreates it only after a response whose source IP and compressed
# DNS names both identify production.host.
rm -f data/local/production-central.seen

# alpine xh_lan_nat has no python and no lib/. Resolve the live 中枢 here
# (after the stale seen file is gone so a previous boot cannot pin DNAT)
# and pass XH_CENTRAL_HOST into compose. A resolver failure must not stop
# xh up: lan-nat.sh falls through to production.host and says so.
if CENTRAL="$(python3 "$ROOT/lib/central_host.py" host)"; then
  XH_CENTRAL_HOST="$CENTRAL"
  export XH_CENTRAL_HOST
  echo "lan-nat central: $XH_CENTRAL_HOST"
else
  echo "up: central_host.py failed; xh_lan_nat will use its own default" >&2
  unset XH_CENTRAL_HOST || true
fi

# Leftover names from the old lan_plane / split LAN units / identity_panel /
# central_link / luci_shim / observer / vendor split (not in this compose
# file). xiaomihub_lan must not keep UDP 54321; sidecar's LAN child (only
# after xh lan start) is what binds it. restart: unless-stopped leftovers
# come back forever unless docker rm. ot_host is a current service, not a
# leftover — do not reap it here. xh_vendor is never started here
# (sidecar owns mDNS; gw_runlevel auto skips the vendor election) but it
# is still in the compose file on profile xh_vendor with restart:
# unless-stopped, so --remove-orphans will not take it: an old
# `compose --profile xh_vendor up` comes back forever unless docker rm
# names it.
docker rm -f xiaomihub_lan xiaomihub_identity_panel xiaomihub_miio_lan \
  xiaomihub_mdns xiaomihub_central_link xh_mdnsd xh_mdns_observer \
  xh_miio_bt xiaomihub_luci_shim xh_vendor >/dev/null 2>&1 || true
docker compose up -d --remove-orphans \
  miot_central sidecar ot_host xh_lan_nat
if xh_gate_open allow_secondary; then
  echo "backup bootstrap: observer enabled; vendor central plane stays off (sidecar owns mDNS/54321/18883)"
else
  echo "backup bootstrap: disabled (allow_secondary=false); observer is idle"
fi

# Mac-side docker load + compose recreate. The ot_host peer writes
# external/ota-apply.request; this process is the only thing on Darwin that
# can talk to the daemon. XH_OTA_APPLY=0 skips it (offline tests).
start_bg_py() {  # $1=label $2=script $3=pidfile $4=logfile $5=set_pypath
  xh_read_pidfile "$3"
  if [ -n "$xh_pid" ] && kill -0 "$xh_pid" 2>/dev/null; then
    echo "$1: already running (pid $xh_pid)"
    echo "log: $4"
    return 0
  fi
  rm -f "$3"
  mkdir -p "$ROOT/data/local" "$ROOT/data/log"
  if [ "${5:-0}" = 1 ]; then
    export PYTHONPATH="$ROOT/lib:$ROOT${PYTHONPATH:+:$PYTHONPATH}"
    export XIAOMIHUB_ROOT="$ROOT"
  fi
  if command -v nohup >/dev/null 2>&1; then
    nohup python3 -u "$2" >>"$4" 2>&1 </dev/null &
  else
    python3 -u "$2" >>"$4" 2>&1 </dev/null &
  fi
  printf '%s\n' "$!" >"$3"
  echo "$1: pid $!  $4"
}

if [ "${XH_OTA_APPLY:-}" != 0 ]; then
  start_bg_py "ota apply" "$ROOT/ot/ota_apply.py" \
    "$ROOT/data/local/ota-apply.pid" "$ROOT/data/log/ota-apply.log" 0
  SPLICE_PY="$ROOT/lan/prod_splice.py"
  if [ ! -f "$SPLICE_PY" ]; then
    echo "prod splice: skipped ($SPLICE_PY missing)"
  else
    start_bg_py "prod splice" "$SPLICE_PY" \
      "$ROOT/data/local/prod-splice.pid" "$ROOT/data/log/prod-splice.log" 1
  fi
  "$ROOT/scripts/mesh-up.sh" observe || true
fi

_ports="$(python3 -c '
import sys; sys.path.insert(0, sys.argv[1])
import hubconf
print(hubconf.get("local.luci_port", "18088") or "18088")
print(hubconf.get("local.geek_ui_port", "18086") or "18086")
print(hubconf.get("production.geek_ui_port", "8086") or "8086")
' "$ROOT/lib" 2>/dev/null || printf '18088\n18086\n8086\n')"
_nl='
'
_p1="${_ports%%"$_nl"*}"; _rest="${_ports#*"$_nl"}"
_p2="${_rest%%"$_nl"*}"; _p3="${_rest#*"$_nl"}"
LUCI_PORT_OUT="$(xh_port "${_p1:-18088}" 18088 || true)"
GEEK_PORT_OUT="$(xh_port "${_p2:-18086}" 18086 || true)"
PROD_GEEK_OUT="$(xh_port "${_p3:-8086}" 8086 || true)"
OT_PORT_OUT="$(xh_ot_ports 2>/dev/null || printf '%s' "$XH_DEFAULT_OT_PORTS")"
OT_PORT_OUT="${OT_PORT_OUT%% *}"
echo "local geek UI:  http://127.0.0.1:$GEEK_PORT_OUT  (login will fail; bind lives on production :$PROD_GEEK_OUT)"
echo "luci shim:      http://127.0.0.1:$LUCI_PORT_OUT/cgi-bin/luci/api/xqsystem/init_info"
echo "identity:       http://127.0.0.1:$LUCI_PORT_OUT/identity  (填写身份 + 重置 Mesh)"
echo "sidecar:        unprivileged host-net (luci :$LUCI_PORT_OUT, gated LAN, production observer)"
echo "ot_host: 127.0.0.1:$OT_PORT_OUT inside miot_central netns (empty identity until a new router is ingested)"
