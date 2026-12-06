# shellcheck shell=sh
# Shared by scripts/*. Source only. ROOT must be set by the caller.

# Character sets for the `case` guards here and in the scripts that source
# this file. Spelled out one character at a time rather than as ranges,
# because `[0-9]` and `[A-Za-z0-9._-]` are *collation* ranges: glibc's UTF-8
# collation sorts the fullwidth forms inside them, so under bash
#
#   case "１８０８８" in *[!0-9]*) echo "not a port" ;; esac
#
# prints nothing and the value is accepted. dash compares bytes and rejects
# it, which is why every guard in this repo written that way looked correct
# here and failed open on macOS, where /bin/sh *is* bash — the box this
# sidecar actually runs on. ASCII punctuation was refused either way; it is
# the non-ascii spellings that got through, and int() folds those onto real
# numbers ("１８０８８" is 18088), which is what made them worth refusing.
XH_DIGITS='0123456789'
XH_HOSTCHARS='abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-'
XH_HEXCOLON='0123456789abcdefABCDEF:.'

# Every character python's str.strip() removes, comma separated, in the utf-8
# bytes hub.yaml and the environment carry it as. This is the set xh_trim walks;
# see the note there for why the class it used instead was the same trap as
# `[0-9]` above.
#
# One `printf` when this file is sourced, not one per guard: the escapes are the
# only way to spell \011..\037 and the multibyte spaces without putting invisible
# bytes in this source, and POSIX printf reads `\ooo` identically in dash and
# bash (asserted in scripts/test-shell.sh). The comma is a safe separator
# because none of the 29 characters contains that byte — they are all \011..\040
# or \200..\343 — and the list ends with one so the \012 field is interior,
# where `$(...)` cannot eat it.
#
# Codepoint order, which is the order `c.isspace()` enumerates them in, so
# scripts/test-shell.sh can assert this string against python byte for byte
# rather than as a set.
XH_SPACE="$(printf '\011,\012,\013,\014,\015,\034,\035,\036,\037,\040,\302\205,\302\240,\341\232\200,\342\200\200,\342\200\201,\342\200\202,\342\200\203,\342\200\204,\342\200\205,\342\200\206,\342\200\207,\342\200\210,\342\200\211,\342\200\212,\342\200\250,\342\200\251,\342\200\257,\342\201\237,\343\200\200,')"

xh_py() {
  python3 "$ROOT/lib/hubconf.py" "$@"
}

# `$1` with leading and trailing whitespace removed, left in $xh_trimmed.
#
# Every value guard below reads a hub.yaml value, and every python reader of
# the same value strips it before applying its grammar: luci/luci_shim.py
# _port() and ot/mock_ot.py _parse_ports() call .strip() on the token,
# scripts/peers.py _port() and _local_priority() strip what get() returned,
# and safe_host() in scripts/peers.py, lib/device_list.py and
# mesh/backends/xiaomi_cab.py all begin `str(value).strip()`. The four guards
# here did not, and the difference is reachable: hubconf strips a bare value,
# but it unwraps a quoted one *after* stripping, so `luci_port: " 18099"` in
# hub.yaml arrives at both sides as ` 18099`, padding and all.
#
# One space in one quoted value therefore split every pair of readers of that
# key:
#
#   * `local.luci_port: " 18099"` — luci/luci_shim.py binds 18099 and
#     scripts/luci-shim.sh, scripts/identity-panel.sh and scripts/status.sh
#     all print and probe http://127.0.0.1:18088, because xh_port refused the
#     value and took the fallback. "The listener has to be where they say it
#     is" is the sentence _port() is written around, and this was the spelling
#     that made it false;
#   * `local.host: " 192.168.1.206"` — lan/mdns_advertise.py publishes the A
#     record and lan/miio_lan.py binds the address, while xh_ipv4 refuses it,
#     so scripts/lan-ip.sh will not manage the alias and `xh status` reports
#     "not on this Mac" about an address this box is answering on;
#   * `production.host: " 192.168.1.202"` — scripts/peers.py, mesh/meshctl.py,
#     lib/device_list.py and lib/mesh_role.py all dial it and xh_host does not,
#     so the shell reports a target it will not name while the probes use it.
#     (The refusal itself is unaffected: xh_refuse_production compares through
#     lib/identity_store.py, which folds and strips both sides.)
#
# Same treatment and the same reason as xh_offline below, which was given this
# loop for `XH_OFFLINE=" 1"`: one value has to mean one thing on both sides of
# the interface. Only the ends are stripped, so an interior space still refuses
# the value exactly as .strip() leaves it in the value the python guards then
# reject.
#
# $XH_SPACE and not `[[:space:]]`, which was the same trap as `[0-9]` at the top
# of this file and cost the same thing. A character class is resolved by the
# shell's locale, so the one function whose whole purpose is "one value means one
# thing everywhere" answered three different ways about one value. Measured under
# LC_ALL=C.UTF-8, on the twenty-nine characters str.strip() removes:
#
#   * \034..\037 (FS/GS/RS/US) are stripped by python and by neither shell.
#     POSIX [:space:] is space/\t/\n/\v/\f/\r and nothing else, so the class
#     never covered them;
#   * U+00A0 and U+0085 are stripped by python and by neither shell, because
#     glibc does not classify either as space;
#   * U+1680, U+2000..U+200A, U+2028, U+2029, U+202F, U+205F and U+3000 are
#     stripped by python and by bash [:space:], but not by dash — and /bin/sh
#     is bash on macOS and dash in the container — so explicit matching keeps both
#     shells consistent with Python's str.strip().
#
# What that cost is the switch this file gates. `XH_OFFLINE` with any of those
# nine leading characters — a fullwidth space from an IME in fullwidth mode,
# which is how the operator this file already spells $XH_DIGITS out for types,
# or an NBSP pasted from a web page — was *offline* to scripts/peers.py,
# lib/device_list.py and lib/mesh_view.py, and *online* here. The one thing
# xh_offline gates is the `curl` in scripts/status.sh that leaves the box for
# production.host: the operator set the floor, watched `xh devices` and
# `xh peers` honour it, and `xh status` dialled the live gateway anyway. That is
# verbatim the failure the note above xh_offline was written for, one byte over.
# It also split every pair in the list above again — `local.host` with a leading
# U+3000 is bound and advertised by the python workers and refused by xh_ipv4.
#
# Walked as a list of whole characters, never as a bracket expression: dash
# matches bytes, so `[$XH_SPACE]` there would strip a *byte* of U+00A0 off a
# value that legitimately begins with one of the many characters sharing \302,
# and hub.yaml carries non-ascii values (mdns_instance) on purpose.
#
# Still no subshell and no external command per call: the set is built once when
# this file is sourced and the result is left in a variable rather than printed,
# because these guards are on the path scripts/status.sh takes before it knows
# whether python3 is even installed, and `$(...)` is a fork apiece.
xh_trim() {  # $1 = raw value; result in $xh_trimmed
  xh_trimmed="${1:-}"
  while :; do
    # The pass is repeated only while it shortens the value, so a run of mixed
    # spaces comes off whatever order they are in and a clean value costs one
    # pass. Compared rather than flagged: an empty field in $XH_SPACE would
    # match every value and remove nothing, and a flag would spin on that
    # forever.
    _xt_prev="$xh_trimmed"
    _xt_rest="$XH_SPACE"
    while [ -n "$_xt_rest" ]; do
      _xt_c="${_xt_rest%%,*}"
      _xt_rest="${_xt_rest#*,}"
      [ -n "$xh_trimmed" ] || break
      case "$xh_trimmed" in
        "$_xt_c"*) xh_trimmed="${xh_trimmed#"$_xt_c"}" ;;
      esac
      case "$xh_trimmed" in
        *"$_xt_c") xh_trimmed="${xh_trimmed%"$_xt_c"}" ;;
      esac
    done
    [ "$xh_trimmed" != "$_xt_prev" ] || break
  done
}

# One hub.yaml key read the way the python guards read it: the documented
# default for a key that is absent *or* present with no value.
#
# hubconf.get() honours the caller default only for an absent key, so `key:`
# written with no value — a hand edit that removed the value and left the line,
# a generated or truncated hub.yaml — arrives from xh_py as the empty string.
# Empty is not the default; it is "nobody configured this at all", and the
# python readers refuse to infer that for the keys they act on
# (identity_store._hub_get, lib/mesh_role.py _cab_port,
# lan/mdns_advertise.py production_instance). A shell reporter that infers it
# anyway disagrees with the gates, which is the whole class of bug xh_prod_did
# and xh_prod_host below were fixed for.
#
# For values to *name*, not values to dial: a probe target reads its key
# directly and keeps refusing a blank one (see the note at xh_prod_host).
#
# The read's exit status is preserved so a caller under `set -e` still aborts
# on a python3 that could not answer instead of quietly taking the default.
xh_hub_named() {  # $1 = dotted key, $2 = documented default
  _xhn_rc=0
  _xhn_val="$(xh_py "$1" "$2")" || _xhn_rc=$?
  # hubconf strips the value, so "no value" and "only whitespace" both arrive
  # here as the empty string — the same test identity_store._hub_get makes.
  [ -n "$_xhn_val" ] || _xhn_val="$2"
  printf '%s\n' "$_xhn_val"
  return "$_xhn_rc"
}

# The _miot-central instance name the live CAP advertises, matching
# lan/mdns_advertise.py DEFAULT_PRODUCTION_INSTANCE and scripts/peers.py
# DEFAULT_MDNS_INSTANCE. Report-only for `xh status`; blank keys fall back
# to the documented default so it stays aligned with the collision guard.
xh_prod_mdns_instance() {
  xh_hub_named production.mdns_instance xiaomi-gateway-hub1-0001
}

# The _miot-central instance this sidecar would advertise: the label
# lan/mdns_advertise.py instance_name() publishes, empty when it publishes no
# _miot-central records at all.
#
# Not `xh_hub_named lan_plane.mdns_instance xiaomihub-local`, which printed the
# raw hub.yaml value. The advertiser publishes the *sanitized* label, prefers
# $MDNS_INSTANCE over hub.yaml, and refuses any candidate that folds onto
# production.mdns_instance — so `lan_plane.mdns_instance:
# xiaomi-gateway-hub1-0001.local` was reported as this box's instance while the
# collision guard had already refused it and published xiaomihub-local. The
# report named the one record that guard exists to withhold, which is the
# disagreement xh_prod_mdns_instance above was fixed for, in the other
# direction.
#
# One python read, like xh_py: the label grammar (dots to dashes, the .local
# strip, the charset, the case-insensitive compare) stays in the module that
# publishes it and is not reimplemented here. instance_name() is ascii by
# construction — _label() drops everything outside [A-Za-z0-9 _-] — so print()
# cannot fail on the locale the way hubconf._emit() exists to prevent.
#
# Empty output is an answer ("nothing would be advertised"); a python3 or a
# tree that cannot answer at all is a non-zero exit for the caller to report.
#
# `command -v python3` first, so what the caller reports is the only thing said:
# without it the shell wrote its own `lib.sh: 206: python3: not found` into the
# middle of the section, a line number and a binary saying nothing about which
# name was withheld, and the caller's named fallback then said it properly on
# the next line. Same reasoning and the same fix as xh_lan_enabled below.
xh_local_mdns_instance() {
  command -v python3 >/dev/null 2>&1 || return 1
  python3 -c 'import sys; sys.path.insert(0, sys.argv[1] + "/lan"); import mdns_advertise; print(mdns_advertise.instance_name())' "$ROOT"
}

# The MiWiFi-{HW}-srv label this sidecar advertises, resolved via
# lan/mdns_advertise.py miwifi_hostname() so status matches the live mDNS name.
#
# Two hand-editable inputs move that name and neither is this script's:
# lan_plane.miwifi_hostname in hub.yaml overrides it outright, and with the key
# absent or blank the label is derived from the identity model
# (xiaomi.router.rp03 -> MiWiFi-RP03-srv), with $MIWIFI_HOSTNAME ahead of both.
# So `xh lan status` handed the operator `dns-sd -G v4 MiWiFi-RD08-srv.local`
# for a box advertising something else — a verification command that resolves
# nothing while the advertiser is working, which reads as the gate having
# failed to arm. The advertiser's own idle line already names the label it
# would publish; only this report disagreed with it.
#
# One python read, like xh_local_mdns_instance above and for the same reason:
# the label grammar (the .local strip, dots to dashes, the charset, the
# hardware token) stays in the module that publishes it. miwifi_hostname() is
# ascii by construction — _label() drops everything outside [A-Za-z0-9 _-] —
# so print() cannot fail on the locale.
#
# It always names something (hardware_token() falls back to RD08), so unlike
# xh_local_mdns_instance empty output is not an answer here; a python3 or a
# tree that cannot answer is a non-zero exit for the caller to report.
xh_local_miwifi_hostname() {
  command -v python3 >/dev/null 2>&1 || return 1
  python3 -c 'import sys; sys.path.insert(0, sys.argv[1] + "/lan"); import mdns_advertise; print(mdns_advertise.miwifi_hostname())' "$ROOT"
}

# Is $1 a target lan/miio_probe.py will treat as this box's own address? Exit 0
# yes, non-zero for everything else — including a tree or a python3 that cannot
# answer, so an unanswerable question leaves the lan_plane gate in charge.
#
# Asked of the module that decides it, like the two helpers above, and for the
# same reason: `xh lan probe` matched the literal set `127.0.0.1|::1|localhost`
# while miio_probe.is_loopback() accepts every loopback address in any spelling
# safe_target() canonicalizes. So `xh lan probe 127.0.0.2` — a loopback alias,
# the ordinary way to reach a second local responder — was refused with
# "lan_plane.enabled is false in hub.yaml", naming a gate that has nothing to
# say about loopback, while `python3 lan/miio_probe.py 127.0.0.2` sent the hello.
# `LOCALHOST` was the same disagreement one case-fold further on.
#
# The target goes through the environment rather than argv so a value beginning
# with "-" is never an option to anything on the way (scripts/lan.sh refuses
# that form one layer up; this helper does not depend on it having done so).
xh_probe_loopback() {  # $1 = target; 0 = loopback, probe is always allowed
  [ -n "${1:-}" ] || return 1
  command -v python3 >/dev/null 2>&1 || return 1
  XH_PROBE_TARGET="$1" python3 -c '
import os, sys
sys.path.insert(0, sys.argv[1] + "/lan")
import miio_probe
sys.exit(0 if miio_probe.loopback_target(os.environ.get("XH_PROBE_TARGET", "")) else 1)
' "$ROOT" >/dev/null 2>&1
}

# The production gateway this repo refuses, in the spelling every reader that
# acts on it uses. The shell twin of lib/identity_store.production_host(), and
# for the reason spelled out at xh_prod_did below: hubconf.get() honours the
# caller default only for an *absent* key, so `production.host:` written with
# no value arrived here as the empty string — "there is no production hub" —
# out of a helper whose whole job is to name the one that must not be touched.
#
# Reporting helper aligned with identity_store fallback on blank hub.yaml lines
# (used by `xh role gw` and scripts/ingest-identity.sh).
#
# Probe targets read the key themselves and keep refusing a blank one, because
# a host nobody wrote must not be dialled on the strength of a fallback:
# scripts/status.sh and scripts/lan-ip.sh spell it `xh_py production.host
# 192.168.1.202` and then put it through xh_host, and scripts/peers.py,
# mesh/meshctl.py, lib/device_list.py and lib/mesh_role.py all refuse it by
# name.
xh_prod_host() {
  _xph_rc=0
  _xph_val="$(xh_py production.host 192.168.1.202)" || _xph_rc=$?
  [ -n "$_xph_val" ] || _xph_val=192.168.1.202
  printf '%s\n' "$_xph_val"
  return "$_xph_rc"
}

# A TCP port that is safe to interpolate into a URL or a probe, or $2 (return
# 1). Plain shell on purpose: the callers resolve this port before they know
# whether python3 is on PATH.
#
# Same grammar as luci/luci_shim.py _hub_yaml_port(), scripts/peers.py
# _port(), scripts/status.sh's port probe and ot/mock_ot.py _parse_ports():
# ascii decimal digits, 1-65535. Everything else is not a port, and each
# rejected spelling was its own outcome when the value came from a malformed
# hub.yaml:
#
#   * "1@evil.com" is a userinfo smuggle. `http://127.0.0.1:1@evil.com/` names
#     evil.com as the host, so the URL a script prints — or dials — is not the
#     one it claims. This is the case scripts/luci-shim.sh and
#     scripts/identity-panel.sh already refused by hand;
#   * "+18088", "1_8088" and fullwidth "１８０８８" are 18088 to int() and
#     nothing at all to a URL, so the shell and the listener disagreed about
#     which port they were talking about;
#   * "70000" is digits, and every hand-rolled `case` in this repo let it
#     through, but luci/luci_shim.py falls back to 18088 for it — so the URL
#     the operator was told to open pointed at a port nothing could ever hold.
#
# The five-digit bound is on the value as written, before any zero stripping,
# so this and luci/luci_shim.py _hub_yaml_port() accept and reject the same
# strings: the listener has to end up on the port whose URL was printed.
# Inside that bound leading zeros are normalized rather than refused, because
# "00080" is 80 to int() and to curl, and 80 is the spelling both sides can
# agree on. 0 is refused on both sides too — the shim's _port() takes it from
# LUCI_PORT, where it means "let the kernel pick" and the caller reads
# server_address back, but out of hub.yaml it is a port this reader cannot
# name, so the URL it printed would have pointed nowhere.
#
# Length is checked before the comparisons for a second reason: `test -lt`
# hands the digits to strtol, and what it does on overflow is the shell's
# business rather than ours.
xh_port() {  # $1 = raw value, $2 = fallback (may be empty: "no usable port")
  xh_trim "${1:-}"
  _xp_val="$xh_trimmed"
  # $XH_DIGITS (ASCII 0-9 only) matches luci/luci_shim.py instead of [0-9],
  # rejecting non-ASCII Unicode digits under bash.
  case "$_xp_val" in
    ''|*[!$XH_DIGITS]*) printf '%s' "${2:-}"; return 1 ;;
  esac
  if [ "${#_xp_val}" -gt 5 ]; then
    printf '%s' "${2:-}"
    return 1
  fi
  while [ "${#_xp_val}" -gt 1 ] && [ "${_xp_val#0}" != "$_xp_val" ]; do
    _xp_val="${_xp_val#0}"
  done
  if [ "$_xp_val" -lt 1 ] || [ "$_xp_val" -gt 65535 ]; then
    printf '%s' "${2:-}"
    return 1
  fi
  printf '%s' "$_xp_val"
}

# A hostname or address that is safe to interpolate into a URL, or to hand to a
# command as a target, or $2 (return 1). Same grammar as scripts/peers.py
# safe_host(), lib/device_list.py _safe_host() and the --host guard in
# scripts/ingest-identity.sh: a bare hostname/IPv4, or a bracketed IPv6
# literal. Nothing else — and the reasons are the same ones xh_port lists:
#
#   * "192.168.1.202@evil.example" is a userinfo smuggle. To a URL parser
#     http://192.168.1.202@evil.example:8086/ names evil.example, so a probe
#     the report labels production.host is a request to somebody else's server,
#     and their status code is what comes back as production's. This is
#     precisely the case xh_port already refuses on the other side of the
#     colon; the host had no check at all;
#   * "192.168.1.202:8086", "http://192.168.1.202/" and a value with a path or
#     a space put a second port, a scheme or a query into a URL that already
#     supplies its own;
#   * a leading "-" is an option to every command that takes a host as an
#     argument (`route -n get -f`, `ping -f`), not a host.
#
# The sets come from XH_HOSTCHARS / XH_HEXCOLON rather than being written as
# `[A-Za-z0-9._-]`, which is a collation range: see the note where they are
# defined. Lengths match peers.py's regex — 253 for a bare name, 2..45 inside
# brackets — so the shell and the python readers accept and refuse the same
# strings.
xh_host() {  # $1 = raw value, $2 = fallback (may be empty: "no usable host")
  xh_trim "${1:-}"
  _xh_val="$xh_trimmed"
  case "$_xh_val" in
    "["*"]")
      _xh_v6="${_xh_val#\[}"
      _xh_v6="${_xh_v6%\]}"
      case "$_xh_v6" in
        *[!$XH_HEXCOLON]*) printf '%s' "${2:-}"; return 1 ;;
      esac
      if [ "${#_xh_v6}" -lt 2 ] || [ "${#_xh_v6}" -gt 45 ]; then
        printf '%s' "${2:-}"
        return 1
      fi
      ;;
    ''|-*|*[!$XH_HOSTCHARS]*)
      printf '%s' "${2:-}"
      return 1
      ;;
    *)
      if [ "${#_xh_val}" -gt 253 ]; then
        printf '%s' "${2:-}"
        return 1
      fi
      ;;
  esac
  printf '%s' "$_xh_val"
}

# A canonical unicast IPv4 literal, or $2 (return 1). The shell twin of
# advertisable() in lan/mdns_advertise.py and _bindable() in lan/miio_lan.py,
# minus the 0.0.0.0 wildcard those two allow for a bind address: four decimal
# fields, no leading zeros, each 0..255, and a first octet of 1..223 so
# 0.0.0.0/8, multicast, reserved and broadcast are all out.
#
# Deliberately stricter than xh_host. xh_host is for values that go into a URL,
# where a name is a legitimate spelling. This is for values that *are* an
# address: hub.yaml local.host and local.mac_host are assigned to a NIC under
# sudo, handed to ping and arp as a target, and compared against what the NIC
# reports. A name there is not a looser spelling of the same thing — it is a
# DNS lookup, which is the egress `route -n get` already had to be kept away
# from in scripts/lan-ip.sh, and a leading "-" is an option to ping.
#
# Canonical, and not merely well-formed, because two of those uses are
# comparisons. inet_aton() reads "192.168.001.206" as a different host than the
# one an operator typed, and "0xc0.0xa8.0x1.0xce", "3232235982" and
# "192.168.1.206." as the same one — so a guard that compares the configured
# value against another configured value, or against the address ifconfig
# prints, needs exactly one spelling per address or it is answering about the
# string. This is the same reason xh_refuse_production folds a DID and a host
# before comparing instead of matching text.
#
# $XH_DIGITS and not [0-9]: see the note where it is defined. Under bash —
# /bin/sh on macOS, the box this sidecar runs on — glibc's collation sorts the
# fullwidth digits into [0-9], and "１９２.１６８.１.２０６" is not an address
# any of these commands can use.
xh_ipv4() {  # $1 = raw value, $2 = fallback (may be empty: "not an address")
  xh_trim "${1:-}"
  _xi_val="$xh_trimmed"
  case "$_xi_val" in
    ''|*[!$XH_DIGITS.]*|.*|*.|*..*) printf '%s' "${2:-}"; return 1 ;;
  esac
  _xi_rest="$_xi_val"
  _xi_n=0
  _xi_first=0
  while [ -n "$_xi_rest" ]; do
    _xi_n=$((_xi_n + 1))
    if [ "$_xi_n" -gt 4 ]; then
      printf '%s' "${2:-}"
      return 1
    fi
    case "$_xi_rest" in
      *.*) _xi_oct="${_xi_rest%%.*}"; _xi_rest="${_xi_rest#*.}" ;;
      *) _xi_oct="$_xi_rest"; _xi_rest="" ;;
    esac
    # 1..3 digits, and a leading zero only in the value "0" itself: "010" is
    # octal to inet_aton() and ten to the arithmetic below, so it is not one
    # address. The digit count is bounded before the comparison for the reason
    # xh_port gives: `test -gt` hands the digits to strtol.
    case "$_xi_oct" in
      ''|????*|0?*) printf '%s' "${2:-}"; return 1 ;;
    esac
    if [ "$_xi_oct" -gt 255 ]; then
      printf '%s' "${2:-}"
      return 1
    fi
    if [ "$_xi_n" = 1 ]; then
      _xi_first="$_xi_oct"
    fi
  done
  if [ "$_xi_n" != 4 ]; then
    printf '%s' "${2:-}"
    return 1
  fi
  if [ "$_xi_first" -lt 1 ] || [ "$_xi_first" -gt 223 ]; then
    printf '%s' "${2:-}"
    return 1
  fi
  printf '%s' "$_xi_val"
}

# The ports ot/mock_ot.py binds, space separated and in order. Never empty.
#
# The shell twin of _resolve_ports() there, and it exists because two scripts
# were each about to grow their own copy of that grammar. Both of them print
# the answer at an operator: scripts/up.sh ends with
# "ot_host: 127.0.0.1:54322 …" and scripts/status.sh probes the port inside
# miot_central's netns. mock_ot's own docstring names those two by path as the
# places that "tell an operator ot_host is on 127.0.0.1:54322" — and until
# docker-compose.yml stopped pinning MOCK_OT_PORTS, they were right by
# coincidence rather than by reading the key.
#
# Same grammar as _parse_ports(): comma separated, whitespace around a token
# ignored, ascii decimal digits only, at most five of them, 1..65535, an
# unusable token skipped rather than fatal, duplicates dropped and order kept.
# xh_port applies all of that per token, which is the point of going through
# it — a second hand-rolled `case` is how the two sides drift.
#
# A key that names no usable port at all falls back to $XH_DEFAULT_OT_PORTS,
# which is what _resolve_ports() does with hub.yaml (an operator naming ports
# in MOCK_OT_PORTS is the other case, and that variable is not this repo's to
# read). So this always names something, and a caller never has to decide what
# "no ports" would mean in a report.
XH_DEFAULT_OT_PORTS='54322 54323'

xh_ot_ports() {
  _xot_raw="$(xh_py local.ot_ports '' 2>/dev/null || printf '')"
  _xot_out=""
  while [ -n "$_xot_raw" ]; do
    case "$_xot_raw" in
      *,*) _xot_tok="${_xot_raw%%,*}"; _xot_raw="${_xot_raw#*,}" ;;
      *) _xot_tok="$_xot_raw"; _xot_raw="" ;;
    esac
    # `|| true`: the fallback is the empty string, not an error for a caller
    # under `set -e` to abort on.
    _xot_p="$(xh_port "$_xot_tok" '' || true)"
    [ -n "$_xot_p" ] || continue
    case " $_xot_out " in
      *" $_xot_p "*) continue ;;
    esac
    _xot_out="$_xot_out $_xot_p"
  done
  [ -n "$_xot_out" ] || _xot_out=" $XH_DEFAULT_OT_PORTS"
  printf '%s' "${_xot_out# }"
}

# Which of the two address tools this box has, in the order scripts/lan-ip.sh
# has always preferred them: BSD ifconfig (macOS, the box this sidecar runs on)
# first, Linux iproute2 second. Prints the name, or returns 1 for "neither".
xh_net_tool() {
  if command -v ifconfig >/dev/null 2>&1; then
    printf 'ifconfig'
  elif command -v ip >/dev/null 2>&1; then
    printf 'ip'
  else
    return 1
  fi
}

# The interface currently holding IPv4 address $1, or nothing at all. $2 is the
# tool to ask (from xh_net_tool); omitted, it is resolved here. Returns 1 when
# there is no tool to ask, which is *not* an answer about the address.
#
# Shared, because two commands answer one question about one NIC and they
# disagreed about it. scripts/lan-ip.sh adds and removes the local.host alias;
# the advertise line in scripts/status.sh says whether that alias is up. The
# comment on that section already notes the two "answer the same question from
# the same comparison" and folds both hub.yaml keys through xh_ipv4 so the
# comparison is about the host rather than about the text — but only the
# comparison was shared. The *read* was not: status.sh ran a bare `ifconfig`
# and nothing else, so on a box with iproute2 and no net-tools — every current
# Linux distribution, and the container this repo's tests run in — the read
# never happened. The pipeline's awk got no input, exited 1, and the section
# printed
#
#   advertise 192.168.1.204 not on this Mac (alias not required for .206 primary)
#
# which is the same line a genuinely absent alias gets, and which reads as a
# verdict. `xh ip status` on that same box, at that same moment, read the same
# NIC through `ip -4 -o addr show` and printed `alias=up` — about an alias it
# had put there itself. A status command that disagrees with the command that
# does the work is worse than no status command.
#
# `ifconfig -a` and not a bare `ifconfig`, which is the second half of the same
# disagreement: net-tools lists only interfaces that are UP without it, so an
# alias on a down interface was "not on this Mac" as well. lan-ip.sh has always
# passed -a; this is its parse, moved here rather than copied, so the two
# cannot drift again.
xh_iface_holding() {  # $1 = canonical IPv4 literal, $2 = tool (optional)
  [ -n "${1:-}" ] || return 1
  _xif_tool="${2:-}"
  [ -n "$_xif_tool" ] || _xif_tool="$(xh_net_tool)" || return 1
  if [ "$_xif_tool" = ifconfig ]; then
    ifconfig -a 2>/dev/null | awk -v ip="$1" '
      /^[^\t ]/ { name=$1; sub(":$", "", name) }
      $1 == "inet" && $2 == ip { print name; exit }
    '
  else
    ip -4 -o addr show 2>/dev/null | awk -v ip="$1" '
      {
        name = $2; sub(":$", "", name)
        for (i = 3; i < NF; i++)
          if ($i == "inet") { split($(i + 1), a, "/"); if (a[1] == ip) { print name; exit } }
      }
    '
  fi
}

# The mesh election priority the live CAP runs at. There is no hub.yaml key for
# it: it is a fact about a box this repo does not configure, recorded in
# mesh/202-stack.yaml and named PRIMARY_PRIORITY in scripts/peers.py.
XH_PRIMARY_PRIORITY='192.0.0'

# `$1` as the fields an election compares, space separated, or return 1.
#
# The shell twin of _rank() in scripts/peers.py: dotted ascii decimal fields, at
# most four of them and at most five digits each — the shape hub.yaml,
# platform.conf and mesh/202-stack.yaml all write this value in. Returning 1
# means "not a priority", which is an answer the caller has to give rather than
# guess at.
#
# $XH_DIGITS and not [0-9]: see the note where it is defined. int() folds the
# fullwidth digits onto real numbers, so "１６０" must not rank as 160 here
# while peers.py refuses it — the two readers of local.priority are supposed to
# answer the same way about the same string.
#
# The digit count is bounded before any comparison for the reason xh_port
# gives: `test -lt` hands the digits to strtol.
xh_priority_fields() {  # $1 = raw value
  xh_trim "${1:-}"
  _xpf_rest="$xh_trimmed"
  case "$_xpf_rest" in
    ''|*[!$XH_DIGITS.]*|.*|*.|*..*) return 1 ;;
  esac
  _xpf_n=0
  _xpf_out=""
  while : ; do
    case "$_xpf_rest" in
      *.*) _xpf_f="${_xpf_rest%%.*}"; _xpf_rest="${_xpf_rest#*.}" ;;
      *) _xpf_f="$_xpf_rest"; _xpf_rest="" ;;
    esac
    [ "${#_xpf_f}" -le 5 ] || return 1
    _xpf_n=$((_xpf_n + 1))
    [ "$_xpf_n" -le 4 ] || return 1
    _xpf_out="$_xpf_out $_xpf_f"
    [ -n "$_xpf_rest" ] || break
  done
  printf '%s' "${_xpf_out# }"
}

# `$1` against `$2` as the native election reads them: prints lower, equal,
# higher, or unknown (return 1) when either side is not a priority.
#
# The shell twin of _election() in scripts/peers.py, which exists because "this
# box loses the election" stops being true when local.priority changes. Fewer
# fields loses a tie the way a python tuple compare does — (160,) < (160,0,0) —
# so both readers answer the same way about the same pair of strings.
xh_priority_cmp() {  # $1 = local, $2 = primary
  _xpc_a="$(xh_priority_fields "${1:-}")" || { printf 'unknown\n'; return 1; }
  _xpc_b="$(xh_priority_fields "${2:-}")" || { printf 'unknown\n'; return 1; }
  while [ -n "$_xpc_a" ] || [ -n "$_xpc_b" ]; do
    if [ -z "$_xpc_a" ]; then printf 'lower\n'; return 0; fi
    if [ -z "$_xpc_b" ]; then printf 'higher\n'; return 0; fi
    _xpc_x="${_xpc_a%% *}"
    case "$_xpc_a" in *' '*) _xpc_a="${_xpc_a#* }" ;; *) _xpc_a="" ;; esac
    _xpc_y="${_xpc_b%% *}"
    case "$_xpc_b" in *' '*) _xpc_b="${_xpc_b#* }" ;; *) _xpc_b="" ;; esac
    if [ "$_xpc_x" -lt "$_xpc_y" ]; then printf 'lower\n'; return 0; fi
    if [ "$_xpc_x" -gt "$_xpc_y" ]; then printf 'higher\n'; return 0; fi
  done
  printf 'equal\n'
}

# The production DID this repo refuses, in the spelling every reader that acts
# on it uses. The shell twin of lib/identity_store.production_did().
#
# `xh_py production.did 100000001` was not that twin: hubconf.get() returns the
# caller default only when the *key is absent*, so `production.did:` written
# with no value — a hand edit that removed the number and left the key, a
# generated hub.yaml, a truncated copy — came back here as the empty string.
# Empty is not the documented default; it is "there is no production DID", and
# for this key that is the one answer that must never be inferred:
#
#   * lib/identity_store._hub_get falls back to the built-in value because
#     "an unset value here would disable refuse_if_production";
#   * scripts/up.sh refuse_target() falls back for the role-policy the router
#     init reads, because `PROD_DID=` let identity_ready() succeed under the
#     production identity;
#   * load_policy() in scripts/gw_runlevel.local falls back on the router
#     itself: "a key present but empty is a policy that forgot to name the
#     production DID, not a policy that permits it".
#
# So one blank line in hub.yaml had `xh role gw` print `production: … did `
# and scripts/ingest-identity.sh refuse with `refusing production DID` and
# nothing after it, while every guard on the box — including the `state:` line
# on the next line of that same report, which goes through
# xh_refuse_production and therefore through identity_store — went on refusing
# 100000001. A status command that disagrees with the gates is worse than no
# status command.
#
# xh_prod_host above gets the same treatment for the same reason. Neither
# helper is a probe target: the commands that dial production.host read the key
# themselves and go on refusing a blank one.
#
# The read's exit status is preserved: a caller under `set -e` still aborts on
# a python3 that could not answer instead of quietly taking the default.
xh_prod_did() {
  _xpd_rc=0
  _xpd_val="$(xh_py production.did 100000001)" || _xpd_rc=$?
  # hubconf strips the value, so "no value" and "only whitespace" both arrive
  # here as the empty string — the same test identity_store._hub_get makes.
  [ -n "$_xpd_val" ] || _xpd_val=100000001
  printf '%s\n' "$_xpd_val"
  return "$_xpd_rc"
}

# Read one public field out of a dinfo.json without shell-interpolating the
# path into a python -c string (avoids quoting/injection via $ROOT or
# filenames). Prints the value (possibly empty). A missing or garbage file
# prints nothing and still exits 0 — "no identity yet" is a normal state.
#
# The value is written as utf-8 bytes rather than print()ed. print() encodes
# through sys.stdout, whose codec comes from the locale and whose error
# handling is strict, so under LC_ALL=C a non-ascii value raised
# UnicodeEncodeError. That was not merely a crash: the caller reads this
# through `$(...)`, which keeps stdout and discards the exit status, so the
# guard on the activate path saw an empty DID and allowed the promote.
#
# An empty DID is not the same as a DID we failed to read, and the difference
# matters because int() folds non-ascii decimal digits: "١٠٠٠٠٠٠٠١" reaches
# miio as exactly the production DID 100000001, and is_production_did() knows
# that. Losing the value to the locale turned a refusal into an approval, so
# a write that fails now exits non-zero and the callers below check for it.
xh_dinfo_field() {  # $1 = path to dinfo.json, $2 = field name
  [ -n "${1:-}" ] && [ -f "$1" ] && [ ! -h "$1" ] || return 0
  XH_DINFO_PATH="$1" XH_DINFO_FIELD="$2" python3 - <<'PY'
import json, os, stat, sys
MAX_BYTES = 64 * 1024
try:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = os.open(os.environ["XH_DINFO_PATH"], flags)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise SystemExit(0)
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
        raise SystemExit(0)
    doc = json.loads(raw.decode("utf-8"))
    value = doc.get(os.environ["XH_DINFO_FIELD"]) if isinstance(doc, dict) else None
except SystemExit:
    raise
except Exception:
    raise SystemExit(0)
text = "{}".format(value) if value else ""
try:
    sys.stdout.buffer.write(text.encode("utf-8") + b"\n")
    sys.stdout.buffer.flush()
except Exception:
    # Never silently yield "" for a value we did read: that is the shape
    # that let a production alias past the guard.
    raise SystemExit(1)
PY
}

xh_dinfo_did() {  # $1 = path to dinfo.json
  xh_dinfo_field "${1:-}" did
}

xh_dinfo_source_host() {  # $1 = path to dinfo.json
  xh_dinfo_field "${1:-}" source_host
}

xh_dinfo_mac() {  # $1 = path to dinfo.json
  xh_dinfo_field "${1:-}" mac
}

# Refuse a production DID, host, or MAC unless explicitly allowed. Prints the
# reason on stderr and returns 3 so callers can `xh_refuse_production ... ||
# exit 3`. Never echoes secrets, only the (public) DID/host/MAC values already
# in hub.yaml.
#
# The comparison is identity_store's, not a string compare, because this is
# the *only* guard on the activate path: scripts/activate-identity.sh promotes
# identity/incoming with `cp -a`, never through IdentityStore. A string
# compare let every alias spelling through — "+100000001", "0100000001" and
# "100_000_001" all reach miio as 100000001, "192.168.001.202",
# "0xc0.0xa8.0x1.0xca", "3232235978" and "192.168.1.202." all name the
# production gateway, and "02-00-00-00-02-02" / "020000000202" name 202's
# LAN MAC (hub.yaml production.lan_mac).
#
# Deliberately stricter than IdentityStore.refuse_if_production: it does not
# consult lan_plane.allow_production_identity, so on this path only the
# explicit --allow flag overrides.
#
# Fails closed. If python3, lib/ or hub.yaml cannot answer, the answer is a
# refusal (exit 3), not a pass: the old version read the production DID into
# an empty string and then compared against it, so a broken checkout silently
# disabled the guard.
xh_refuse_production() {  # $1=did $2=host $3=allow(0/1) $4=mac $5=displayName $6=routername
  [ "${3:-0}" = 1 ] && return 0
  _xrp_rc=0
  # `|| _xrp_rc=$?` rather than a bare call: a caller running under `set -e`
  # would otherwise be aborted by the refusal instead of seeing exit 3.
  XH_ROOT="$ROOT" XH_RP_DID="${1:-}" XH_RP_HOST="${2:-}" XH_RP_MAC="${4:-}" \
    XH_RP_DISPLAY="${5:-}" XH_RP_ROUTERNAME="${6:-}" python3 - <<'PY' || _xrp_rc=$?
import os, sys
sys.path.insert(0, os.path.join(os.environ["XH_ROOT"], "lib"))
hint = " (set the relevant --allow flag to override)"


def _passed(name):
    """The env value as the bytes the shell actually passed.

    os.environ decodes the environment with the filesystem encoding, which
    under LC_ALL=C is ascii with surrogateescape — so a utf-8 DID arrives
    here as a run of lone surrogates. That matters because int() folds
    non-ascii decimal digits: "\u0661\u0660\u0660\u0660\u0660\u0660\u0660\u0660\u0661" is exactly the production DID
    100000001 by the time miio sees it, and is_production_did() catches it,
    but only if it is still those digits. Mangled into surrogates it is just
    an opaque string, which is not production, which is an approval.
    os.fsencode reverses precisely that decoding.
    """
    return os.fsencode(os.environ.get(name, "")).decode("utf-8", "replace")


try:
    import identity_store as store
    did, host, mac = _passed("XH_RP_DID"), _passed("XH_RP_HOST"), _passed("XH_RP_MAC")
    display, routername = _passed("XH_RP_DISPLAY"), _passed("XH_RP_ROUTERNAME")
    if store.is_production_did(did):
        sys.stderr.write(f"refusing production DID {store.production_did()}{hint}\n")
        raise SystemExit(3)
    if store.is_production_host(host):
        sys.stderr.write(f"refusing production host {store.production_host()}{hint}\n")
        raise SystemExit(3)
    if store.is_production_mac(mac):
        sys.stderr.write(f"refusing production MAC {store.production_mac()}{hint}\n")
        raise SystemExit(3)
    if store.is_production_hostname(display) or store.is_production_hostname(routername):
        sys.stderr.write(f"refusing production hostname {store.production_hostname()}{hint}\n")
        raise SystemExit(3)
except SystemExit:
    raise
except Exception as exc:
    sys.stderr.write(
        f"cannot check the identity against production ({type(exc).__name__}: {exc});"
        f" refusing{hint}\n"
    )
    raise SystemExit(3) from None
raise SystemExit(0)
PY
  [ "$_xrp_rc" = 0 ] && return 0
  # python3 missing (127) or killed: still a refusal, and say so once.
  if [ "$_xrp_rc" != 3 ]; then
    echo "cannot run the production identity check (python3 exit $_xrp_rc); refusing" >&2
  fi
  return 3
}

# True (0) when this process must not put anything on the wire. Same spelling
# and same "floor, never a default" semantics as the python side
# (lib/device_list.py, lib/mesh_view.py, scripts/peers.py): the repo-wide
# XH_OFFLINE plus a caller-scoped name the caller passes in.
#
# Plain shell on purpose — a status command must be able to say "skipped
# (offline)" on a box with no python3.
#
# The value is trimmed first because the python side reads it as
# `os.environ.get(name, "").strip().lower()` and this side did not. That is not
# a cosmetic difference: `XH_OFFLINE=" 1"` — an env file written as
# `XH_OFFLINE = 1`, a CI variable pasted with a trailing space, a value that
# came through `read` — was offline to every python reader and online here, and
# the one thing this side gates is the `curl` in scripts/status.sh that leaves
# the box for production.host. So the operator set the switch the README calls
# a floor, watched `xh devices` and `xh peers` honour it, and `xh status` still
# probed the live gateway. Disagreeing about the value is worse than either
# answer: the whole point of the shared spelling is that one variable means one
# thing everywhere.
#
# Trims the exact 29 whitespace codepoints Python str.strip() removes (rather
# than shell `[[:space:]]`, which diverges between bash and dash), only at
# both ends so interior spaces stay non-truthy just like `.strip()`.
xh_offline() {  # [extra env var names...]
  for _xo_name in XH_OFFLINE "$@"; do
    case "$_xo_name" in
      '' | [!A-Za-z_]* | *[!A-Za-z0-9_]*) continue ;;
    esac
    eval "_xo_val=\${$_xo_name:-}"
    # xh_trim, which is this loop: the four value guards above needed the same
    # trim for the same reason and there is now one copy of it.
    xh_trim "$_xo_val"
    _xo_val="$xh_trimmed"
    # Case-folded with a `case` pattern rather than `printf | tr`, because the
    # comment above promises this helper answers without an interpreter and
    # that spelling did not: `tr` is an external binary, so on a PATH that does
    # not hold it the command substitution failed, printed the shell's own
    # "tr: not found" into whatever the caller was reporting, and matched
    # nothing — which is *online*. A floor that fails open is the one direction
    # this switch must never fail in, and it is reachable: these scripts are
    # exercised on a PATH holding nothing but dirname (see scripts/test-init.sh)
    # and run from init sequences with a hand-built PATH.
    #
    # Each letter is a two-character set and not a range, for the reason
    # $XH_DIGITS is spelled out where it is defined: a range is a collation
    # range. The alphabet is the ascii one either way, which is what `tr 'A-Z'
    # 'a-z'` folded and what the python side's `.lower()` folds for these four
    # words, so the same values are truthy as before — and now with no fork.
    case "$_xo_val" in
      1|[Tt][Rr][Uu][Ee]|[Yy][Ee][Ss]|[Oo][Nn]) return 0 ;;
    esac
  done
  return 1
}

# LAN-plane master gate. Returns 0 only when hub.yaml lan_plane.enabled is true.
# The path to lib/ is passed via the environment, never interpolated into code.
#
# Three statuses, not two, because the callers print the reason and there were
# two different reasons behind one of them:
#
#   0  hub.yaml lan_plane.enabled is true
#   1  hub.yaml says it is false — the gate is closed
#   2  nobody could answer: no python3, no lib/lanplane.py, or the import raised
#
# Returns 2 explicitly when unreadable/missing python3/lanplane rather than
# collapsing into exit 1 so callers distinguish "disabled" from "unknown".
# where the key really is false, and wrong in the case that matters: an operator
# who has already set it to true is sent to edit a line that already says what
# the message asks for. Naming a cause this side did not verify is the same
# defect as `xh detect` answering "no controller responded" about a host it
# refused to dial, and as a report naming a number the thing it describes is not
# using.
#
# `command -v python3` first, so the refusal is a named line rather than the
# shell's own `lan.sh: 864: python3: not found` — a line number and a binary,
# saying nothing about which gate could not be read. scripts/status.sh,
# scripts/role.sh and scripts/lan-ip.sh all refuse this by name; this helper let
# the shell answer for them. Same reasoning as the bare `perphup` call in
# scripts/gw_runlevel.local.
xh_lan_enabled() {
  command -v python3 >/dev/null 2>&1 || return 2
  XH_ROOT="$ROOT" python3 - <<'PY'
import os, sys
try:
    sys.path.insert(0, os.path.join(os.environ["XH_ROOT"], "lib"))
    import lanplane
    _open = lanplane.enabled()
except BaseException:
    # 2, never 1: an unreadable gate must not be reported as a gate that was
    # read and found closed. lanplane.enabled() answers False for an absent or
    # unusable hub.yaml, so reaching here means the module itself could not.
    raise SystemExit(2)
raise SystemExit(0 if _open else 1)
PY
}

# A specific lan_plane feature gate (master gate AND the named key). Returns 0
# only when both are on. Gate name is passed via the environment.
#
# Same three statuses as xh_lan_enabled, for the same reason and so the two
# cannot drift: 0 open, 1 closed, 2 unanswerable.
xh_gate_open() {  # $1 = gate name
  command -v python3 >/dev/null 2>&1 || return 2
  XH_ROOT="$ROOT" XH_GATE="${1:?gate name required}" python3 - <<'PY'
import os, sys
try:
    sys.path.insert(0, os.path.join(os.environ["XH_ROOT"], "lib"))
    import lanplane
    _open = lanplane.open_gate(os.environ["XH_GATE"])
except BaseException:
    raise SystemExit(2)
raise SystemExit(0 if _open else 1)
PY
}

# Path of the explicit LAN start flag. The sidecar starts LAN workers only
# while this file exists and the hub.yaml master gate is open.
xh_lan_armed_path() {
  printf '%s\n' "${XH_LAN_ARMED:-$ROOT/data/local/lan-armed}"
}

# Keep a host-side fallback copy for container runtimes where a single-file
# hub.yaml bind can briefly become unreadable. This is public configuration,
# never identity or secret material.
xh_sync_hub_fallback() {
  mkdir -p "$ROOT/data/local" || return 0
  _xh_hub_src="$ROOT/hub.yaml"
  _xh_hub_dst="$ROOT/data/local/hub.yaml"
  if [ ! -f "$_xh_hub_src" ] || [ ! -r "$_xh_hub_src" ]; then
    return 0
  fi
  _xh_hub_tmp="$_xh_hub_dst.tmp.$$"
  if cat "$_xh_hub_src" >"$_xh_hub_tmp" && mv "$_xh_hub_tmp" "$_xh_hub_dst"; then
    return 0
  fi
  rm -f "$_xh_hub_tmp"
  return 0
}

# Why the LAN gate said no, as a clause for the operator. $1 is the status
# xh_lan_enabled (or xh_gate_open) returned; anything but 1 is "could not read".
#
# One copy, because three call sites in scripts/lan.sh print this and the whole
# defect was that they all printed the same sentence for two different facts.
xh_lan_gate_reason() {  # $1 = status from xh_lan_enabled
  if [ "${1:-2}" = 1 ]; then
    printf 'lan_plane.enabled is false in hub.yaml'
  else
    printf 'lan_plane.enabled could not be read (no python3, or lib/lanplane.py is missing)'
  fi
}

xh_read_pidfile() {
  xh_pid=""
  _xrp_pf="${1:?}"
  if [ -h "$_xrp_pf" ]; then
    rm -f "$_xrp_pf"
    return 0
  fi
  [ -f "$_xrp_pf" ] || return 0
  IFS= read -r xh_pid 2>/dev/null <"$_xrp_pf" || :
  case "$xh_pid" in
    '' | 0* | *[!$XH_DIGITS]*) xh_pid="" ;;
  esac
  if [ "${#xh_pid}" -gt 20 ]; then
    xh_pid=""
  fi
}

xh_stop_pidfile() {
  _xsp_pf="${1:?}"
  [ -f "$_xsp_pf" ] || [ -h "$_xsp_pf" ] || return 0
  _xsp_match="${2:-}"
  _xsp_kill9="${3:-0}"
  xh_read_pidfile "$_xsp_pf"
  if [ -n "$xh_pid" ] && kill -0 "$xh_pid" 2>/dev/null; then
    _xsp_ok=1
    if [ -n "$_xsp_match" ]; then
      _xsp_cmd="$(ps -p "$xh_pid" -o command= 2>/dev/null || true)"
      case "$_xsp_cmd" in
        *"$_xsp_match"*) _xsp_ok=1 ;;
        *) _xsp_ok=0 ;;
      esac
    fi
    if [ "$_xsp_ok" = "1" ]; then
      kill -TERM "$xh_pid" 2>/dev/null || true
      if [ "$_xsp_kill9" = "1" ]; then
        _xsp_i=0
        while [ "$_xsp_i" -lt 20 ] && kill -0 "$xh_pid" 2>/dev/null; do
          _xsp_i=$((_xsp_i + 1))
          sleep 0.1
        done
        kill -9 "$xh_pid" 2>/dev/null || true
      fi
    fi
  fi
  [ -f "$_xsp_pf" ] && rm -f "$_xsp_pf" || true
}

xh_write_role_policy() {
  _xwrp_dst="${1:-$ROOT/data/local/role-policy}"
  _xwrp_tmp="${_xwrp_dst%/*}/.role-policy.tmp.$$"
  trap 'rm -f "$_xwrp_tmp"; exit 129' HUP
  trap 'rm -f "$_xwrp_tmp"; exit 130' INT
  trap 'rm -f "$_xwrp_tmp"; exit 131' QUIT
  trap 'rm -f "$_xwrp_tmp"; exit 143' TERM
  trap 'rm -f "$_xwrp_tmp"' EXIT
  XH_ROOT="$ROOT" python3 - >"$_xwrp_tmp" <<'PY'
import os, re, sys
sys.path.insert(0, os.path.join(os.environ["XH_ROOT"], "lib"))
import hubconf, lanplane

def clean(v):
    return re.sub(r"[^A-Za-z0-9._:-]", "", str(v))

def is_did(v):
    return bool(v) and v.isascii() and v.isdigit()

def refuse_target(dotted, fallback, numeric=False):
    val = clean(hubconf.get(dotted, fallback))
    if numeric and not is_did(val):
        val = ""
    return val if val else clean(fallback)

print(f"PROD_DID={refuse_target('production.did', '100000001', numeric=True)}")
print(f"PROD_HOST={refuse_target('production.host', '192.168.1.202')}")
for gate, name in (
    ("allow_secondary", "ALLOW_SECONDARY"),
    ("allow_primary", "ALLOW_PRIMARY"),
    ("mosquitto_18883", "MQTT_LAN"),
    ("ble_mesh", "BLE_MESH"),
):
    print(f"{name}={1 if lanplane.open_gate(gate) else 0}")
PY
  mv "$_xwrp_tmp" "$_xwrp_dst"
  trap - HUP INT QUIT TERM EXIT
}

# Stop+rm compose profile lan (lan_plane) and leftover names from the old
# split miio_lan / mdns_advertise units so exited containers go away.
xh_stop_lan() {
  rm -f "$(xh_lan_armed_path)" >/dev/null 2>&1 || true
  docker kill -s USR1 xiaomihub_sidecar >/dev/null 2>&1 || true
  docker kill -s USR1 xiaomihub_luci_shim >/dev/null 2>&1 || true
  docker rm -f xiaomihub_lan xiaomihub_miio_lan xiaomihub_mdns >/dev/null 2>&1 || true
}
