#!/bin/sh
set -eu
ROOT="$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)"
# shellcheck source=lib.sh
. "$ROOT/scripts/lib.sh"

# Plain shell only: help must work without python3/docker on PATH, and must
# never fall through to the full (python/docker-heavy) status run.
usage() {
  cat <<'EOF'
usage: xh status
Read-only overview of the local plane; takes no subcommands.
Sections: compose ps, Mac supervisor, lan_plane gates, advertise IP, local UI/broker ports,
OT in the miot_central netns, role, identity slot, production geek (probe
only), mesh detect, expected mDNS instance.

XH_OFFLINE=1 / XH_STATUS_OFFLINE=1 skip everything that leaves this box:
the production geek probe and the mesh detect. Loopback checks still run.
EOF
}

# Counted, not tested through `${1:-}`: that expansion reads a blank word as an
# absent argument, so `xh status ""` fell through to the full run — including
# the production geek probe, the one section of this command that leaves the
# box — which is what the note above says help must never do. Same fix as
# `argless` in scripts/lan.sh and the guard in scripts/role.sh.
if [ $# -gt 0 ]; then
  case "$1" in
    -h|--help|help)
      usage
      exit 0
      ;;
  esac
  usage >&2
  exit 2
fi

# Every section below except the production probe reads hub.yaml or asks a
# module in lib/ or lan/ a question, and the first of those reads is the line
# after this comment. Under `set -eu` a `python3` that is not on PATH aborted
# the whole command there: no section header, no explanation, nothing on stdout
# at all, and the only thing an operator saw was the shell's own "python3: not
# found" on stderr. Every other paragraph in this file was given a `|| echo`
# for exactly that reason — docker absent, docker unreachable, lanplane not
# importable, a bad port, an unreadable dinfo.json — because the sections after
# the failure are what you came for. A missing interpreter is the one case that
# cannot be answered that way, since there is no paragraph left to print.
#
# So it is a preflight with its own code instead, the way scripts/role.sh (127,
# "'$sub' needs it") and scripts/lan-ip.sh (127, "nothing was changed") already
# answer it. Help is above this line and stays plain shell, so `xh status -h`
# keeps working on a box with no python3 at all.
if ! command -v python3 >/dev/null 2>&1; then
  echo "status.sh: python3 not found on PATH" >&2
  echo "status.sh: every section here but the production probe reads hub.yaml or lib/ through it; nothing was probed" >&2
  exit 127
fi

# lib/hubconf.py is the module all of those hub.yaml reads go through, and they
# are plain assignments — `PROD="$(xh_py ...)"` — so under `set -e` the first
# one aborted the command outright, in exactly the way the paragraph above
# describes:
#
#   * no lib/hubconf.py at all (an incomplete checkout) printed nothing on
#     stdout, no section header, no explanation, just python's own "can't open
#     file" on stderr, and exited 2;
#   * a syntax error inside it printed a traceback and nothing else.
#
# The gates section below already anticipates its sibling module going missing
# ("gates unknown: lib/lanplane.py could not answer (incomplete checkout?)"),
# but hubconf is read first, so that guard could never be reached and neither
# could role, identity or mesh detect.
#
# A hub.yaml that is absent, malformed, unparseable, binary or a directory is
# deliberately *not* this case: hubconf falls back to the caller default for
# every one of them and answers 0, so the whole report still prints. This
# refuses only the reader itself failing.
#
# Which is why the key asked for is one that does not exist. hubconf.get()
# answers an absent key with the caller default, so this reaches every line of
# the module without depending on, or restating, any real value — in
# particular not production.host, whose default is spelled once below where it
# is actually used.
#
# Exit 4 and not the 127 above: the interpreter is there, the tree it needs is
# not. That is the case scripts/role.sh answers with 4 ("hub.yaml is missing;
# role gates cannot be read"), and one code for "the config reader cannot
# answer" is better than two.
if ! xh_py xh.hubconf_preflight ok >/dev/null 2>&1; then
  echo "status.sh: lib/hubconf.py could not answer a hub.yaml lookup" >&2
  echo "status.sh: every section here but the production probe reads hub.yaml through it (incomplete checkout?); nothing was probed" >&2
  exit 4
fi

# The key, not xh_prod_host: this value is a curl target, and xh_prod_host is
# the guards' reading of production.host — it falls back for a blank key so
# `xh role gw` and the refusal in scripts/ingest-identity.sh name the host
# identity_store refuses. A target is the other case: `production.host:`
# written with no value names nothing to probe, and probing 192.168.1.202
# anyway is the substitution the block below refuses for every other unusable
# spelling. Same spelling as scripts/lan-ip.sh, and the same default an absent
# key gets in scripts/peers.py.
PROD="$(xh_py production.host 192.168.1.202)"
GEEK="$(xh_py production.geek_ui_port 8086)"
# Through the helper, not `xh_py production.mdns_instance ...`: this value is
# printed, never dialled, and hubconf.get() honours the default only for an
# absent key — so `mdns_instance:` written with no value had the last section of
# this report say "must not add a second _miot-central._tcp" and name nothing,
# while lan/mdns_advertise.py production_instance() went on refusing the
# documented instance name. PROD above stays a raw read on purpose; it is a
# curl target.
MDNS="$(xh_prod_mdns_instance)"
LOCAL_GEEK="$(xh_py local.geek_ui_port 18086)"
LUCI="$(xh_py local.luci_port 18088)"
MIPS="$(xh_py local.mips_port 8884)"
MQTT="$(xh_py local.mqtt_lan_port 18883)"

# The two ports below are interpolated into a URL rather than handed to
# connect(), so they go through the same grammar the embedded probe applies to
# the loopback ports (see xh_port in lib.sh). The rest stay raw here because
# the probe validates them where it uses them.
#
# GEEK gets no fallback: a probe of the live gateway on a port nobody wrote in
# hub.yaml is worse than no probe, and the empty result is how the section
# below knows to say so.
LUCI_URL_PORT="$(xh_port "$LUCI" 18088 || true)"
GEEK_PROBE_PORT="$(xh_port "$GEEK" '' || true)"
# production.host is the other half of that URL and had no check at all, which
# left the userinfo smuggle xh_port closed on the port side wide open one
# character to the left: `production.host: "192.168.1.202@evil.example"` reached
# curl as http://192.168.1.202@evil.example:8086/ — a request to evil.example,
# reported by this section as production.host's status code, out of the one
# line in this command that is allowed to leave the box. scripts/peers.py
# refuses the same key through safe_host(); this reader did not have one.
#
# No fallback here either, and for the same reason as the port: probing
# 192.168.1.202 because hub.yaml named something else is not a safer answer
# than not probing.
PROD_PROBE_HOST="$(xh_host "$PROD" '' || true)"

echo "== compose (local plane) =="
# A missing docker binary or a stopped daemon must not abort the whole status
# under set -e; report the state in this section and keep going. DOCKER_STATE
# also gates the netns/logs section below so it can explain instead of failing.
DOCKER_STATE=ok
if ! command -v docker >/dev/null 2>&1; then
  DOCKER_STATE=absent
  echo "docker: not installed — no local plane containers can be running"
elif ! docker compose -f "$ROOT/docker-compose.yml" ps 2>/dev/null; then
  DOCKER_STATE=unreachable
  echo "docker: unreachable (daemon not running?) — local plane container state unknown"
fi
echo "== Mac supervisor =="
# One pidfile for the host workers that used to be six. Best-effort: a
# missing lan/mac_run.py must not abort role / identity / mesh detect.
(
  cd "$ROOT" && PYTHONPATH="$ROOT/lib:$ROOT${PYTHONPATH:+:$PYTHONPATH}" \
    XIAOMIHUB_ROOT="$ROOT" python3 -m lan.mac_run status
) || echo "xh-mac unknown: lan/mac_run.py could not answer (incomplete checkout?)"
echo "== lan_plane gates =="
# `|| echo` rather than a bare call: under `set -e` an incomplete checkout (no
# lib/lanplane.py) would abort the whole status here, and the sections below —
# role, identity, mesh detect — are exactly what you came for when the tree is
# in a state where that import fails. Same treatment docker gets above.
cd "$ROOT" && python3 -c 'import sys; sys.path.insert(0,"lib"); import lanplane; s=lanplane.state(); print("enabled", s.pop("enabled")); print(" ".join(f"{k}={int(v)}" for k,v in s.items()))' \
  || echo "gates unknown: lib/lanplane.py could not answer (incomplete checkout?)"
echo "== advertise IP =="
# The same grammar scripts/lan-ip.sh applies to these two keys, through the
# same helper, because these two commands answer the same question from the
# same comparison: this section says whether an alias is required and lan-ip.sh
# adds or removes one. While the compare was textual they disagreed — an
# uncanonical mac_host reads here as "not on this Mac" (identical to a genuinely
# absent alias) while lan-ip.sh went on to alias, or remove, the Mac's own
# primary address. Neither the awk below nor ifconfig folds "192.168.001.206"
# onto the address it prints either, so an unusable value is reported as one
# rather than silently answered as "down".
LOCAL_HOST_RAW="$(xh_py local.host)"
MAC_HOST_RAW="$(xh_py local.mac_host)"
LOCAL_HOST="$(xh_ipv4 "$LOCAL_HOST_RAW" '' || true)"
MAC_HOST="$(xh_ipv4 "$MAC_HOST_RAW" '' || true)"
# Through xh_iface_holding, and not a bare `ifconfig` piped into awk. Sharing
# the grammar closed half of this disagreement; the other half was that only
# lan-ip.sh could read the NIC at all. That command takes ifconfig *or*
# iproute2 and preflights both (127, "nothing was changed"), while this line
# knew one of the two — so on a box with `ip` and no net-tools, which is every
# current Linux distribution, `ifconfig` was not found, awk got no input and
# exited 1, and the `else` below announced
#
#   advertise 192.168.1.204 not on this Mac (alias not required for .206 primary)
#
# about a NIC nothing had looked at, in the same words a genuinely absent alias
# gets. `xh ip status` on that same box printed `alias=up` for the alias it had
# added itself. "Not read" is a third answer and is now said as one, the way
# every other paragraph in this file says it (gates unknown, identity
# unreadable, role unknown) rather than resolving to either verdict.
NET_TOOL="$(xh_net_tool || true)"
ADV_IFACE=""
if [ -n "$LOCAL_HOST" ] && [ -n "$NET_TOOL" ]; then
  ADV_IFACE="$(xh_iface_holding "$LOCAL_HOST" "$NET_TOOL" || true)"
fi
if [ -z "$LOCAL_HOST" ] && [ -n "$LOCAL_HOST_RAW" ]; then
  echo "advertise skipped (local.host is not a canonical unicast IPv4 address)"
elif [ -n "$MAC_HOST_RAW" ] && [ -z "$MAC_HOST" ]; then
  echo "advertise ${LOCAL_HOST:-unset} unknown (local.mac_host is not a canonical unicast IPv4 address)"
elif [ -n "$LOCAL_HOST" ] && [ -z "$NET_TOOL" ]; then
  echo "advertise $LOCAL_HOST unknown (neither ifconfig nor ip is on PATH; the NIC was not read)"
elif [ -n "$ADV_IFACE" ]; then
  if [ -n "$MAC_HOST" ] && [ "$LOCAL_HOST" = "$MAC_HOST" ]; then
    echo "advertise $LOCAL_HOST (Mac primary, alias not required)"
  else
    echo "advertise $LOCAL_HOST up"
  fi
else
  echo "advertise ${LOCAL_HOST:-unset} not on this Mac (alias not required for .206 primary)"
fi
echo "== local UI / broker =="
# The sanitized port, not $LUCI: this is the URL an operator copies, and
# `local.luci_port: "1@evil.com"` made it name evil.com. scripts/luci-shim.sh
# and scripts/identity-panel.sh guarded their copies of this line; this one
# printed the value straight out of hub.yaml.
echo "identity http://127.0.0.1:${LUCI_URL_PORT}/identity"
# Ports come in as argv (never interpolated into the python source); a value
# from a malformed hub.yaml is reported and skipped rather than executed.
#
# `|| echo` because this whole section is best-effort: under `set -eu` a
# traceback here used to end the status run, so a single bad port in hub.yaml
# cost you role, identity, the production probe and mesh detect — every
# section below. Nothing in here should raise any more, but the guard is what
# makes that a bug rather than an outage.
python3 - "$LOCAL_GEEK" "$LUCI" "$MIPS" "$MQTT" <<'PY' || echo "port probe failed; continuing"
import socket, sys


def shown(raw):
    """ascii() of the value, bounded. A report is not a place to paste 5000
    characters of hub.yaml back at the operator, and the values this is used
    for include the very long ones."""
    return ascii(raw[:64]) + ("..." if len(raw) > 64 else "")


for raw in sys.argv[1:]:
    # Stripped, because the values are hub.yaml's and hubconf unwraps a quoted
    # value *after* stripping it: `luci_port: " 18088"` arrives here as
    # ' 18088'. Every python reader of these keys strips (luci_shim _port(),
    # mock_ot _parse_ports(), peers _port()), and so does xh_port in lib.sh —
    # which is the helper this loop's comment above says it shares a grammar
    # with, and which supplies the very port printed two lines earlier as the
    # identity URL. Without it this probe reported "skipped (not a port
    # number)" for the loopback port the shim was listening on.
    raw = raw.strip()
    # str.isdigit() alone was two bugs. It is true for characters int()
    # refuses ("\u00b2", "\u2460"), which raised ValueError; and true for
    # non-ascii digits int() silently folds ("\uff18\uff10" -> 80), which
    # probed a port nobody wrote in hub.yaml. Under LC_ALL=C argv decodes
    # with surrogateescape, so a non-ascii value arrives as lone surrogates
    # and isascii() rejects it there too.
    if not (raw.isascii() and raw.isdigit()):
        # ascii() and not the value: this line has to be printable under any
        # locale, which is the whole reason the value is suspect.
        print(f"127.0.0.1:{shown(raw)} skipped (not a port number)")
        continue
    if len(raw) > 5:
        # isdigit() bounds the alphabet, not how many characters there are, and
        # python refuses to convert a digit string longer than
        # sys.int_info.str_digits_check_threshold: five thousand nines in
        # hub.yaml raised ValueError from the int() below and cost the run
        # every section after this one. 65535 is five characters.
        print(f"127.0.0.1:{shown(raw)} skipped (port out of range)")
        continue
    p = int(raw)
    if not 1 <= p <= 65535:
        # connect() raises OverflowError for a port outside 0-65535, and
        # OverflowError is not an OSError, so the handler below never saw it.
        print(f"127.0.0.1:{p} skipped (port out of range)")
        continue
    s = socket.socket(); s.settimeout(0.4)
    try:
        s.connect(("127.0.0.1", p)); print(f"127.0.0.1:{p} open")
    except OSError as e:
        print(f"127.0.0.1:{p} closed ({e.errno})")
    finally:
        s.close()
PY
echo "== OT inside miot_central netns =="
if [ "$DOCKER_STATE" = ok ]; then
  # Every port ot/mock_ot.py binds, not the one this line used to have compiled
  # into it as `:D432`. Three separate things were wrong with that:
  #
  #   * D432 is 54322 written in hex, so hub.yaml's local.ot_ports could not
  #     move it. That was harmless only while docker-compose.yml pinned
  #     MOCK_OT_PORTS to the same two numbers; it no longer does, so this
  #     section reported on a port nothing binds. mock_ot's own docstring names
  #     this file and scripts/up.sh as the two that "tell an operator ot_host is
  #     on 127.0.0.1:54322";
  #   * only the first of the two documented ports was ever looked at, so
  #     54323 — which the App reaches through the shim's miio_ot report, and
  #     which mock_ot refuses to start without — had no line here at all;
  #   * `grep :D432 /proc/net/tcp` matched the *string*, in any column and any
  #     state. rem_address holds a port in exactly the same spelling, so one
  #     client connection out of the netns to somebody else's :54322 read as
  #     this listener being up — and, worse, a connection an App had already
  #     opened to ot_host kept reporting "open" for seconds after the process
  #     behind it died, which is the moment the report is being read.
  #
  # The pattern now pins all three columns: the port in local_address, an empty
  # rem_address, and st 0A (LISTEN). /proc/net/tcp6 is checked too because
  # MOCK_OT_HOST may spell loopback `::1`, and there the empty peer is 32 hex
  # digits rather than 8 (see _bind_family() in ot/mock_ot.py).
  OT_PROBE=""
  for _ot_p in $(xh_ot_ports 2>/dev/null || printf '%s' "$XH_DEFAULT_OT_PORTS"); do
    OT_PROBE="$OT_PROBE $_ot_p:$(printf '%04X' "$_ot_p")"
  done
  # || fallback: a stopped miot_central must not abort the rest of the status
  # output under set -e.
  #
  # The ports go over as positional arguments rather than being interpolated
  # into the script text, the same way the loopback probe above hands them to
  # python3: this string is evaluated by a shell inside a container, and a
  # hub.yaml value must not be able to become a command there. xh_ot_ports has
  # already reduced each one to ascii decimal digits, so this is the second
  # guard rather than the only one.
  #
  # shellcheck disable=SC2086  # OT_PROBE is a deliberate list of words
  docker exec miot_central sh -c '
for pair in "$@"; do
  port="${pair%%:*}"
  hex="${pair#*:}"
  if grep -q ":$hex 00000000:0000 0A" /proc/net/tcp 2>/dev/null ||
     grep -q ":$hex 00000000000000000000000000000000:0000 0A" /proc/net/tcp6 2>/dev/null
  then
    echo "127.0.0.1:$port open"
  else
    echo "127.0.0.1:$port closed"
  fi
done
' sh $OT_PROBE || echo "miot_central not running (xh up)"
  docker logs --tail 6 xiaomihub_ot_host 2>/dev/null || docker logs --tail 6 xiaomihub_host_sim 2>/dev/null || echo 'ot_host not running'
else
  echo "skipped: docker is $DOCKER_STATE — miot_central / sidecar / ot_host state unknown"
fi
echo "== role =="
# The status, not just the output. This was a pipeline, so `set -e` saw only
# sed's exit code and role.sh's was thrown away — and role.sh has four of its
# own, every one of which prints on stderr and nothing on stdout: 4 for a
# missing hub.yaml, 127 for a missing python3, 2 for a usage error, and
# whatever lib/mesh_role.py exits with when the checkout cannot answer (a
# syntax error in it, a missing lib/). All four came out here as the section
# header and then nothing at all, with the run continuing and exiting 0 — no
# "unknown", no reason, no reference to the command that failed. Every other
# paragraph in this file says so instead: "gates unknown: lib/lanplane.py could
# not answer (incomplete checkout?)", "identity unreadable; continuing", "port
# probe failed; continuing".
#
# Captured rather than piped because the exit status is the thing being read,
# and printed only when there is something to print so a role.sh that said
# nothing does not become a blank line. The truncation is unchanged: role.sh
# show prints exactly six lines, and the cap is what keeps a seventh (see
# scripts/role.sh on /data/local being a bind mount) from pushing a real one off
# the end.
#
# Still exit 0 overall, like every other degraded section here: this command is
# a report, and its status has never been a verdict about the plane.
ROLE_RC=0
ROLE_REPORT="$("$ROOT/scripts/role.sh")" || ROLE_RC=$?
if [ -n "$ROLE_REPORT" ]; then
  printf '%s\n' "$ROLE_REPORT" | sed -n '1,6p'
fi
if [ "$ROLE_RC" != 0 ]; then
  echo "role unknown: scripts/role.sh could not answer (exit $ROLE_RC); see stderr"
fi
echo "== identity =="
if [ -f "$ROOT/identity/current/dinfo.json" ]; then
  XH_DINFO_PATH="$ROOT/identity/current/dinfo.json" python3 - <<'PY' || echo "identity unreadable; continuing"
import json, os, sys

# Two failures used to end the status run here, under `set -eu`, with the
# production probe / mesh detect / mDNS sections never printed:
#
#   * a dinfo.json that is not valid JSON — a hand edit, a half-copied slot,
#     a file from an older layout. "The identity is broken" is the single
#     most useful thing this command can tell you, so it must not be the
#     thing that stops it from telling you anything.
#   * a non-ascii `model` (the router supplies it verbatim) printed through
#     sys.stdout, whose codec is the locale's: UnicodeEncodeError under
#     LC_ALL=C. The bytes are written to the buffer instead, the way
#     lib/jsonout.py and scripts/lib.sh do it, so the output is utf-8
#     whatever LANG says.


def out(text):
    data = (text + "\n").encode("utf-8", "backslashreplace")
    try:
        sys.stdout.flush()
        sys.stdout.buffer.write(data)
        sys.stdout.buffer.flush()
    except (OSError, ValueError, AttributeError):
        pass


try:
    import stat
    MAX_BYTES = 64 * 1024
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(os.environ["XH_DINFO_PATH"], flags)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError("not a regular file")
        chunks = []
        total = 0
        while total <= MAX_BYTES:
            chunk = os.read(fd, min(65536, MAX_BYTES + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
    finally:
        os.close(fd)
    raw = b"".join(chunks)
    if len(raw) > MAX_BYTES:
        raise ValueError("oversized dinfo.json")
    d = json.loads(raw.decode("utf-8", errors="replace"))
except (OSError, ValueError) as exc:
    out(f"unreadable ({type(exc).__name__}); re-ingest or fix the slot by hand")
    raise SystemExit(0)
if not isinstance(d, dict):
    out(f"unexpected shape ({type(d).__name__}, expected a JSON object)")
    raise SystemExit(0)
out(str({k: d.get(k) for k in ("source_host", "model", "bound", "has_key")}))
out(f"did_set {bool(d.get('did'))}")
PY
else
  echo "empty (waiting for a new router)"
fi
echo "== production geek (untouched) =="
# The only line in this status that leaves the box for a non-loopback address.
# peers.py, meshctl and the device list all honour XH_OFFLINE; this curl did
# not, so `XH_OFFLINE=1 xh status` still reached 192.168.1.202 — the one thing
# the switch exists to prevent. Read-only either way, but on CI or a machine
# sharing a segment with the live hub, "offline" has to mean offline.
# One spelling of the target for every branch below, built from the sanitized
# host and the sanitized port. `production.geek_ui_port: "80@evil.example"`
# used to reach curl as http://192.168.1.202:80@evil.example/ and
# `production.host: "192.168.1.202@evil.example"` as
# http://192.168.1.202@evil.example:8086/ — both a request to evil.example,
# reported as production.host's status code, out of the one section of this
# command that is allowed to leave the box.
#
# A refused host leaves no target to name, so the branches below print the key
# rather than echoing a value this command has decided it will not dial (and
# which a malformed hub.yaml can make arbitrarily long).
if [ -z "$PROD_PROBE_HOST" ]; then
  GEEK_TARGET="production.host"
elif [ -n "$GEEK_PROBE_PORT" ]; then
  GEEK_TARGET="${PROD_PROBE_HOST}:${GEEK_PROBE_PORT}"
else
  GEEK_TARGET="$PROD_PROBE_HOST"
fi
if xh_offline XH_STATUS_OFFLINE; then
  echo "$GEEK_TARGET skipped (offline)"
elif ! command -v curl >/dev/null 2>&1; then
  echo "$GEEK_TARGET skipped (curl not installed)"
elif [ -z "$PROD_PROBE_HOST" ]; then
  echo "$GEEK_TARGET skipped (production.host is not a hostname or IP address)"
elif [ -z "$GEEK_PROBE_PORT" ]; then
  echo "$GEEK_TARGET skipped (production.geek_ui_port is not a port number)"
else
  # --noproxy '*' for the reason scripts/peers.py gives for ProxyHandler({}):
  # the target is a LAN address, so an inherited http_proxy would turn a
  # reachability check into egress *and* report some other host's status code
  # as production.host's. This is a probe of a specific box, not a fetch.
  curl -sS -m 2 --noproxy '*' -o /dev/null \
    -w "$GEEK_TARGET %{http_code}\n" "http://${GEEK_TARGET}/" || true
fi
echo "== mesh detect =="
# meshctl reads XH_OFFLINE itself; XH_STATUS_OFFLINE is this script's name for
# the same intent, so hand it down rather than making the caller set both.
if xh_offline XH_STATUS_OFFLINE; then
  cd "$ROOT" && XH_OFFLINE=1 python3 -m mesh.meshctl detect --backend xiaomi_cab || true
else
  cd "$ROOT" && python3 -m mesh.meshctl detect --backend xiaomi_cab || true
fi
echo "== mDNS instance expected =="
if xh_gate_open mdns_miot_central; then
  # The label the advertiser would publish, not hub.yaml's raw
  # lan_plane.mdns_instance: this line is read as "what this box adds beside
  # the CAP", and instance_name() sanitizes the value, prefers $MDNS_INSTANCE
  # over the key, and withholds the records entirely rather than publish a name
  # that folds onto production's. With the raw read, `lan_plane.mdns_instance:
  # xiaomi-gateway-hub1-0001.local` was reported here as this box's instance
  # while the guard had already refused it — the report named the record the
  # guard exists to withhold. Same treatment as the gates section: a tree that
  # cannot answer says so instead of ending the run.
  if LOCAL_MDNS="$(xh_local_mdns_instance)"; then
    if [ -n "$LOCAL_MDNS" ]; then
      echo "local $LOCAL_MDNS  production $MDNS"
    else
      echo "local none: every candidate folds onto production $MDNS, so no" \
           "_miot-central records are published"
    fi
  else
    echo "local unknown: lan/mdns_advertise.py could not answer (incomplete" \
         "checkout?)  production $MDNS"
  fi
else
  echo "$MDNS  (local sidecar must not add a second _miot-central._tcp)"
fi

