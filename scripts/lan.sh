#!/bin/sh
# LAN plane control. Nothing here reaches the network until hub.yaml
# lan_plane.enabled plus the feature key are true.
#
# MiWiFi-{HW}-srv presence (git already has miwifi_discovery true):
#   1. Confirm lan_plane.enabled: true and lan_plane.miwifi_discovery: true
#   2. xh lan start
#   3. dns-sd -G v4 <name>.local  (`xh lan status` prints it; expect local.host)
set -eu
ROOT="$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)"
# shellcheck source=lib.sh
. "$ROOT/scripts/lib.sh"
cd "$ROOT"

# Plain shell only: help must work without python3/docker on PATH.
usage() {
  cat <<EOF
usage: xh lan [status|start|stop|probe [ip]|discover|devices|ip [up|down|status]]
  status    gates + sidecar + arm flag + local udp listeners (read-only; the default)
  start     arm LAN sockets inside sidecar (requires lan_plane.enabled: true)
  stop      disarm LAN sockets; sidecar stays up (idempotent)
  probe     miio hello to a target (default 127.0.0.1; LAN targets are gated)
  discover  miio broadcast scan (gated by lan_plane.enabled)
  devices   局域网 LAN 设备清单 (topo + inventory，无云)
  ip        local.host on the LAN NIC (up|down|status)

The default subcommand is status. Nothing here arms the LAN plane unless
lan_plane.enabled is true in hub.yaml and you explicitly run: xh lan start
EOF
}

# `xh devices` and `xh lan devices` are the same command; this is the one copy
# of its usage. device_list.py also refuses unknown flags, but help and a
# first-line check live here so a typo never starts python.
usage_devices() {
  cat <<'EOF'
usage: xh devices [--scan] [--offline] [--timeout SECONDS] [--stok STOK] [--host HOST]
  局域网 LAN 设备清单: topo + inventory.json (+ optional CAP devicelist / miio). No cloud.
  --scan          also run a miio broadcast discovery (LAN traffic)
  --offline       inventory.json only; never open a socket
  --timeout SEC   HTTP timeout in seconds, up to 30 (XH_OFFLINE=1 / XH_DEVICE_LIST_OFFLINE=1 also skip HTTP)
  --stok STOK     CAP LuCI session token, alphanumeric (default: XQ_STOK, else identity/incoming/xq_stok)
  --host HOST     gateway to query: hostname, IP or host:port (default: production.host from hub.yaml)

Without --host this queries production.host from hub.yaml over HTTP.
Same as: python3 lib/device_list.py

A value one of the three flags above will not use is a usage error, not a
quieter run: nothing is queried and no stored stok is substituted. The same
holds for the production.host this command falls back to when --host is
absent: a value it will not query is refused by name, never answered as a
gateway with nothing on it.

exit codes:
  0  a device list was built (it may be empty when the LAN is unreachable)
  2  usage error, or a production.host in hub.yaml this command will not
     query — nothing is queried either way
EOF
}

# Usage error for one subcommand: reason + usage on stderr, exit 2, stdout
# untouched. Nothing has run by the time this is called.
bad_usage() {  # $1 = "xh lan stop"-style prefix, $2 = reason, $3 = usage fn
  echo "$1: $2" >&2
  "${3:-usage}" >&2
  exit 2
}

# Subcommands that take no arguments must not run on the strength of a word
# nobody parsed: `xh lan stop --help` used to tear the LAN plane down and
# `xh lan status extra` used to run the whole status. Help answers first (still
# plain shell), anything else is a usage error before any docker or python call.
#
# The count, not `${1:-}`. A blank word is a word, and that expansion cannot
# tell one from an absent argument — so `xh lan stop ""` was still the LAN plane
# torn down on the strength of an argv nobody parsed, which is the case this
# guard was written for. `xh lan devices ""` in the same file already answers
# "unknown argument ''" and exit 2, and scripts/lan-ip.sh — added for this same
# reason and pointing here for it — counts with `[ $# -gt 1 ]` and refuses it.
# `probe` and `devices` are the two subcommands here that reach python3, and
# neither preflighted it — so the shell answered for them, with its own
# `lan.sh: 298: python3: not found`. That is a line number and a binary: it
# names neither subcommand, and for `probe` it does not say whether a hello
# went out. Both are the case gates_table() below and xh_lan_enabled in lib.sh
# were fixed for, one call further out.
#
# Wording per subcommand, like the six scripts in scripts/ that already answer
# this (status.sh, role.sh, lan-ip.sh, luci-shim.sh, miio_bind_local.sh,
# activate-identity.sh) and like need_python3 in scripts/xh. 127, the status all
# of them use for a missing interpreter.
#
# Called at the call site and never at the top of the file: `xh lan -h`, `xh lan
# status` and every usage error above must keep answering on a box with no
# python3 at all, which is what the "plain shell only" note at the top of this
# file promises.
need_python3() {  # $1 = "xh lan probe"-style prefix, $2 = what did not happen
  command -v python3 >/dev/null 2>&1 && return 0
  echo "$1: python3 not found on PATH" >&2
  echo "$1: $2" >&2
  exit 127
}

argless() {  # $1 = subcommand name, rest = the args it was handed
  _sub="$1"
  shift
  if [ $# -eq 0 ]; then
    return 0
  fi
  case "$1" in
    -h|--help|help) usage; exit 0 ;;
  esac
  bad_usage "xh lan $_sub" "unexpected argument '$1'"
}

# The gate table, and never the thing that ends the run. Every caller below is
# either a report or a refusal that has already been decided, and this block is
# a `python3` plus an import of lib/lanplane.py — so under `set -e` a tree that
# cannot answer took over the exit status from whoever asked:
#
#   * `xh lan start` with no python3 on PATH refuses (xh_lan_enabled fails
#     closed, which is the point), prints the refusal, and then died *inside*
#     the gate table it prints as evidence — so the documented exit 3 came back
#     as 127, and a caller testing for 3 read "the LAN plane was armed";
#   * `xh lan status` ended at its first line, so the container state and the
#     udp listeners — the sections you run this command for when the checkout
#     is in a state where that import fails — were never printed.
#
# scripts/status.sh answers the same import the same way ("gates unknown: ...
# incomplete checkout?"), and for the reason spelled out there: the guard is
# what makes an unanswerable gate table a missing paragraph rather than an
# outage.
gates() {
  gates_table || echo "gates unknown: lib/lanplane.py could not answer (incomplete checkout?)"
}

gates_table() {
  # Asked before it is run, so the caller's fallback line above is the whole
  # answer: without this the shell printed its own `lan.sh: 114: python3: not
  # found` first — a line number and a binary, naming neither the gate table nor
  # what was withheld — and then the fallback said the same thing properly. The
  # named refusal is the only one of the two an operator can act on. See
  # xh_lan_enabled in lib.sh, which was the same leak one call deeper.
  command -v python3 >/dev/null 2>&1 || return 1
  python3 - <<'PY'
import sys
sys.path.insert(0, "lib")
import lanplane
st = lanplane.state()
print(f"lan_plane.enabled            {'ON' if st.pop('enabled') else 'off'}")
for k, v in st.items():
    mark = "ON" if v else "off"
    note = f"  <- {lanplane.risk(k)}" if v else ""
    print(f"lan_plane.{k:<18} {mark}{note}")
PY
}

# The tool is asked for before its silence is read as an answer. Without the
# guard this section printed its header, then nothing at all, then
#
#   (empty above 5353 means only macOS mDNSResponder, not us)
#
# on a box with no lsof — a verdict about two ports nothing had looked at, in
# the same words an actually-idle Mac gets. That is the third answer
# scripts/status.sh already spells out for the NIC one command over ("advertise
# ... unknown (neither ifconfig nor ip is on PATH; the NIC was not read)"), and
# what the docker branch above says for its own missing binary; this was the
# last paragraph in the file that resolved "not read" to a verdict.
#
# It is also the paragraph `xh lan status` is run for: whether lan/miio_lan.py
# is bound to 54321 and whether lan/mdns_advertise.py holds 5353 is the
# question `xh lan start` sends an operator here to confirm, right after it
# prints `logs: docker logs -f xiaomihub_sidecar`.
#
# One tool and not a fallback chain: lsof is the tool this section's own
# wording is about, and naming a second one here without the parenthetical that
# goes with it would be the same unearned verdict one tool further on.
#
# The 2>/dev/null and the `|| true` below are unchanged — lsof exits 1 when
# nothing matches, which is the empty the parenthetical is written for.
listeners() {
  echo "-- udp 54321 / 5353 on this Mac --"
  if ! command -v lsof >/dev/null 2>&1; then
    echo "udp 54321 / 5353 unknown (lsof is not on PATH; no port was read)"
    return 0
  fi
  lsof -nP -iUDP:54321 2>/dev/null | sed 1d || true
  lsof -nP -iUDP:5353 2>/dev/null | sed 1d | grep -i python || true
  echo "(empty above 5353 means only macOS mDNSResponder, not us)"
}

# The count, not `${1:-status}`. `argless` above was fixed for the blank word
# that arrives *after* a subcommand; the subcommand slot itself still read one
# as no word at all, so `xh lan ""` ran the whole status — the gates read out of
# hub.yaml, a docker query, an lsof of two udp ports — out of the one spelling
# of "the subcommand I meant to pass is missing". The same slot in
# scripts/luci-shim.sh, scripts/identity-panel.sh and scripts/role.sh is
# counted for the same reason. A *missing* subcommand still means status.
if [ $# -eq 0 ]; then
  sub=status
else
  sub="$1"
  shift
fi

case "$sub" in
  status)
    argless status "$@"
    gates
    echo
    echo "MiWiFi-{HW}-srv: set lan_plane.enabled + lan_plane.miwifi_discovery, then xh lan start;"
    # The label the advertiser would publish, not the literal MiWiFi-RD08-srv
    # this line used to print: lan/mdns_advertise.py miwifi_hostname() takes
    # $MIWIFI_HOSTNAME, then hub.yaml lan_plane.miwifi_hostname, then the
    # hardware token of the identity model — so the dns-sd command handed to
    # the operator here named a record this box does not answer for as soon as
    # either of those moved. Same disagreement, and the same fix, as the
    # _miot-central instance in scripts/status.sh. `if`, so a tree that cannot
    # answer says so rather than aborting the rest of the status under set -e.
    if MIWIFI_NAME="$(xh_local_miwifi_hostname)"; then
      echo "  verify: dns-sd -G v4 ${MIWIFI_NAME}.local  (expect local.host)"
    else
      echo "  verify: name unknown: lan/mdns_advertise.py could not answer" \
           "(incomplete checkout?)"
    fi
    echo
    if command -v docker >/dev/null 2>&1; then
      # `docker ps`, not `docker compose ps`: compose's --filter takes exactly
      # one key, `status` (cmd/compose/ps.go parseFilter), and answers anything
      # else with `unknown filter label` and a non-zero exit *before* it talks
      # to the daemon. So this line could never print a container: on a box
      # with a working docker it fell into the `||` below and reported
      #
      #   docker: unreachable (daemon not running?) — LAN plane container state unknown
      #
      # every single time — the section `xh lan status` exists for, replaced by
      # a diagnosis about the daemon that was wrong, in the one command an
      # operator runs to find out whether this box is armed. `xh lan start`
      # prints `logs: docker logs -f xiaomihub_sidecar` and the status that
      # should confirm it said the daemon was down.
      #
      # By name and not by label. It filtered `label=xiaomihub.plane=lan`,
      # which was true while the LAN plane was its own compose service, and
      # there is no such service any more: the workers are lan/run.py's children
      # inside xiaomihub_sidecar, which carries `plane: local` because it is
      # also luci and also the observer. The filter kept working and kept
      # matching nothing, so this printed a header and no rows — the daemon
      # diagnosis was fixed and the section was still empty.
      #
      # Anchored, because `name` is a regex over the container name and an
      # unanchored `xiaomihub_lan` also matches anything that starts with it.
      # The three retired names stay in the net for the reason the label was
      # wider than `docker compose ps`: xh_stop_lan removes xiaomihub_miio_lan
      # and xiaomihub_mdns as well, leftovers from the old split LAN units that
      # are not services of this compose file at all, and an exited one holding
      # UDP 54321 is exactly what this report is for.
      #
      # `-a` is kept: an exited container is state this report is for.
      # 2>/dev/null and the `||` are unchanged, so a daemon that really is down
      # still says so — that branch is now reachable only when it is true.
      docker ps -a \
        --filter 'name=^xiaomihub_sidecar$' \
        --filter 'name=^xiaomihub_lan$' \
        --filter 'name=^xiaomihub_miio_lan$' \
        --filter 'name=^xiaomihub_mdns$' 2>/dev/null \
        || echo "docker: unreachable (daemon not running?) — LAN plane container state unknown"
    else
      echo "docker: not installed — sidecar cannot be running"
    fi
    if [ -f "$(xh_lan_armed_path)" ]; then
      echo "LAN armed: yes ($(xh_lan_armed_path))"
    else
      echo "LAN armed: no (xh lan start to arm; UDP 54321 / mDNS / :80 stay down)"
    fi
    echo
    listeners
    ;;
  start)
    argless start "$@"
    # Hard gate: never arm LAN sockets while the master gate is off.
    # This is the only place the LAN plane is armed; keep it behind hub.yaml.
    # The status, not just "non-zero": the two reasons the gate can say no are
    # different sentences, and this branch used to print the hub.yaml one for
    # both. See xh_lan_gate_reason in lib.sh. Refusal is unchanged either way —
    # anything but 0 stays exit 3.
    _gate=0
    xh_lan_enabled || _gate=$?
    if [ "$_gate" != 0 ]; then
      echo "refusing: $(xh_lan_gate_reason "$_gate") — LAN plane stays off" >&2
      if [ "$_gate" = 1 ]; then
        echo "  to arm: set lan_plane.enabled: true (plus the feature key you need)" >&2
        echo "  then re-run: xh lan start" >&2
      else
        echo "  the gate was not read, so this is a refusal and not a report about hub.yaml" >&2
      fi
      gates
      exit 3
    fi
    # The two preflights every other `start` in this repo has, and this one had
    # neither — it was the only place a bare `docker` was reached after a
    # decision had already been made:
    #
    #   * with no docker on PATH the shell answered for the script, with its own
    #     "docker: not found" and exit 127. The gate is *open* on that path, so
    #     the operator has just been told the LAN plane may be armed, and the
    #     one line that says whether it was is a diagnostic about a command not
    #     being installed;
    #   * a daemon that is down aborted here under `set -e` with compose's own
    #     status and no line of ours at all, so `logs: docker logs -f
    #     xiaomihub_lan` — the next thing this branch prints — was withheld
    #     without anything saying the container it names does not exist.
    #
    # scripts/luci-shim.sh and scripts/identity-panel.sh answer both cases for
    # their own `start` in exactly this shape (127 for the missing binary, 1 and
    # a "not started" line for the unreachable daemon), and scripts/lan.sh
    # already answers the first one for `stop` and `status`. After the gate, not
    # before it: a closed gate is still exit 3 on a box with no docker, which is
    # the refusal this file exists for and the one the tests pin.
    if ! command -v docker >/dev/null 2>&1; then
      echo "docker: not installed — cannot arm the LAN plane" >&2
      exit 127
    fi
    # sidecar must be up so the supervisor can spawn lan/run.py. Compose of
    # sidecar does not bind UDP 54321; the flag below is what arms it.
    # Copy hub.yaml into data/local *before* compose so the directory bind
    # already holds a readable master gate if the file-bind is stale.
    xh_sync_hub_fallback
    if ! docker compose up -d sidecar; then
      echo "docker compose failed (daemon not running?) — LAN plane not armed" >&2
      exit 1
    fi
    # virtiofs file-bind can go unreadable (`ls` shows `?????????`) while the
    # container is still up. Remount sidecar so /work/hub.yaml is a regular
    # file again; hubconf also reads data/local/hub.yaml either way.
    if ! docker exec xiaomihub_sidecar test -r /work/hub.yaml >/dev/null 2>&1; then
      if ! docker compose up -d --force-recreate --no-deps sidecar; then
        echo "docker compose failed (daemon not running?) — LAN plane not armed" >&2
        exit 1
      fi
    fi
    mkdir -p "$ROOT/data/local"
    : >"$(xh_lan_armed_path)"
    # Wake the supervisor so it does not wait for the next poll.
    docker kill -s USR1 xiaomihub_sidecar >/dev/null 2>&1 || true
    gates
    echo "logs: docker logs -f xiaomihub_sidecar"
    ;;
  stop)
    argless stop "$@"
    # Drop the flag even when docker is missing: sidecar polls it, so a
    # later `xh up` must not re-arm LAN sockets from a leftover start.
    rm -f "$(xh_lan_armed_path)" >/dev/null 2>&1 || true
    # Without docker there is no container to signal; say so and succeed
    # instead of tripping over "docker: command not found" under set -e.
    if ! command -v docker >/dev/null 2>&1; then
      echo "docker: not installed — nothing to stop (LAN plane cannot be running)"
      exit 0
    fi
    # xh_stop_lan tolerates already-gone containers, so stop stays idempotent.
    # It does not docker stop sidecar.
    xh_stop_lan
    echo "stopped"
    ;;
  probe)
    # Send a miio hello to a target (default loopback) and dump the reply.
    # Loopback is always allowed; a LAN target requires the master gate.
    case "${1:-}" in -h|--help|help) usage; exit 0 ;; esac
    # An option here used to become the probe target: `xh lan probe --help`
    # was refused as if "--help" were a LAN host, and with the gate open it
    # reached miio_probe.py and tried to resolve it.
    case "${1:-}" in
      -*) bad_usage "xh lan probe" "unknown option '$1' (expected an ip)" ;;
    esac
    [ $# -le 1 ] || bad_usage "xh lan probe" "unexpected argument '$2' (probe takes one ip)"
    # The count decides whether there is a target, not `${1:-127.0.0.1}`: that
    # expansion reads a blank word as an absent argument, and a blank word is
    # the one spelling of "the value I meant to pass is missing". So `xh lan
    # probe ""` sent the hello to 127.0.0.1 and reported the reply under a
    # target nobody typed, while `python3 lan/miio_probe.py ""` answers "bad
    # host ''" and exit 2 — and the docstring at the top of that module says
    # this script "refuses the same targets one layer earlier". An empty
    # `--host`/`--stok`/`--timeout` is already a usage error in `xh devices`
    # below, for the same reason: nothing is queried on a word that names
    # nothing.
    if [ $# -eq 0 ]; then
      target=127.0.0.1
    else
      [ -n "$1" ] || bad_usage "xh lan probe" \
        "empty target (probe takes one ip; omit it for 127.0.0.1)"
      target="$1"
    fi
    # The three spellings below are the documented ones and are answered in
    # plain shell, so the default target still needs no python3. Anything else
    # is put to lan/miio_probe.py, which is where "is this loopback?" is
    # decided one layer down: the literal set on its own called 127.0.0.2 and
    # LOCALHOST LAN targets and refused them with "lan_plane.enabled is false",
    # a reason about a gate that has nothing to say about loopback, while
    # running the script directly probed them. See xh_probe_loopback in lib.sh.
    case "$target" in
      127.0.0.1|::1|localhost) ;;
      *)
        if ! xh_probe_loopback "$target"; then
          _gate=0
          xh_lan_enabled || _gate=$?
          if [ "$_gate" != 0 ]; then
            echo "refusing miio probe of $target: $(xh_lan_gate_reason "$_gate")" >&2
            echo "  loopback probe is allowed: xh lan probe 127.0.0.1" >&2
            exit 3
          fi
        fi
        ;;
    esac
    # After the gate, for the reason `start` gives above: a closed gate is
    # still exit 3 on a box with no python3, which is the refusal this file
    # exists for. The loopback spellings above skip the gate entirely, so this
    # is the only preflight they get.
    need_python3 "xh lan probe" "lan/miio_probe.py needs it; no hello was sent to $target"
    python3 "$ROOT/lan/miio_probe.py" "$target"
    ;;
  discover)
    # Help answers ahead of the gate: reading it needs neither hub.yaml nor
    # python3, and it must never be the thing that arms a scan.
    case "${1:-}" in -h|--help|help) usage; exit 0 ;; esac
    # Active LAN discovery (miio broadcast scan). Keep it behind the master gate
    # so a closed hub.yaml never sprays the LAN.
    _gate=0
    xh_lan_enabled || _gate=$?
    if [ "$_gate" != 0 ]; then
      echo "refusing: $(xh_lan_gate_reason "$_gate") — LAN discovery stays off" >&2
      if [ "$_gate" = 1 ]; then
        echo "  to scan: set lan_plane.enabled: true, then xh lan discover" >&2
      else
        echo "  the gate was not read, so nothing was scanned and nothing was concluded" >&2
      fi
      exit 3
    fi
    exec python3 "$ROOT/lan/miio_scan.py" "$@"
    ;;
  devices)
    case "${1:-}" in -h|--help|help) usage_devices; exit 0 ;; esac
    # Rotate through the args, validating each and putting it back, so python
    # only ever sees a fully understood command line. device_list.py drops a
    # trailing "--host" with no value and then queries production.host, which
    # made a typo indistinguishable from an intentional probe.
    _n=$#
    _i=0
    while [ "$_i" -lt "$_n" ]; do
      _arg="$1"
      shift
      _i=$((_i + 1))
      case "$_arg" in
        --scan|--offline)
          set -- "$@" "$_arg"
          ;;
        --timeout=*|--stok=*|--host=*)
          [ -n "${_arg#*=}" ] || bad_usage "xh devices" \
            "${_arg%%=*} needs a value" usage_devices
          set -- "$@" "$_arg"
          ;;
        --timeout|--stok|--host)
          [ "$_i" -lt "$_n" ] || bad_usage "xh devices" \
            "$_arg needs a value" usage_devices
          _val="$1"
          shift
          _i=$((_i + 1))
          case "$_val" in
            "" | -*) bad_usage "xh devices" \
              "$_arg needs a value (got '$_val')" usage_devices ;;
          esac
          set -- "$@" "$_arg" "$_val"
          ;;
        *)
          bad_usage "xh devices" "unknown argument '$_arg'" usage_devices
          ;;
      esac
    done
    # After the argument rotation above, so a typo stays the documented exit 2
    # rather than becoming a report about a missing interpreter.
    need_python3 "xh devices" "lib/device_list.py needs it; nothing was queried"
    exec python3 "$ROOT/lib/device_list.py" "$@"
    ;;
  ip)
    exec "$ROOT/scripts/lan-ip.sh" "$@"
    ;;
  -h|--help|help)
    usage
    ;;
  *)
    # Named, like scripts/luci-shim.sh and scripts/role.sh: bare usage says
    # nothing at all about a subcommand that is a blank word.
    echo "xh lan: unknown subcommand '$sub'" >&2
    usage >&2
    exit 2
    ;;
esac

