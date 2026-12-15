#!/usr/bin/env bash
# Offline tests for the init / compose start path:
#   scripts/up.sh, scripts/clean.sh, scripts/gw_runlevel.local,
#   scripts/S98property-service, scripts/S99local-overrides.
#
# No network, no real docker, no writes outside throwaway tmp dirs. docker is
# shadowed by a fake that records its argv; gw_runlevel.local runs against a
# fake perp tree + policy/dinfo/proc files via its GW_* env overrides.
#
# Run:
#   scripts/test-init.sh
#   bash scripts/test-init.sh -v      # show each PASS line
#
# Independent of scripts/test-shell.sh and scripts/test.sh.
set -u

# Re-exec under bash when invoked as `sh scripts/test-init.sh` so dash/POSIX sh
# differences never affect test semantics (mirrors scripts/test-shell.sh).
if [ -z "${BASH_VERSION:-}" ]; then
  exec bash "$0" "$@"
fi

REPO="$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)"

# The same clear the other two runners do, and this one needs it for the GW_*
# names in particular: gw_runlevel.local reads its data root, dinfo, perp base,
# policy, /proc/net/tcp and role file from the environment, and this suite is
# what exercises them. It happens to survive a caller who exports one, because
# every case here sets them on the command -- which is exactly what was true of
# the SSHPASS sites in scripts/test-shell.sh until it was not. Structural
# rather than per-case, so a case added later cannot forget.
# shellcheck source=test-env.sh
. "$REPO/scripts/test-env.sh"

VERBOSE=0
[ "${1:-}" = "-v" ] && VERBOSE=1

PASS=0
FAIL=0
FAILED_NAMES=""

# Same two guards, and the same reasons, as scripts/test-shell.sh: the tally at
# the bottom is only reached if the whole file is read, so a truncation is the
# one case the final `[ "$FAIL" -eq 0 ]` cannot report on -- it is one of the
# lines that went missing. Checked from the top, where a cut cannot remove the
# check. This file happened to be luckier than test-shell.sh when it was
# actually cut (the block boundary gave bash a syntax error), but that is where
# the cut fell, not a property of the runner.
if ! grep -q '^_runner_complete$' "$0"; then
  echo "test-init.sh: source is truncated (no _runner_complete call at the end);" >&2
  echo "test-init.sh: refusing to report a status for a suite that is not all here" >&2
  exit 1
fi

# Floor on the assertions a complete run records, for the deletion case the
# truncation guard does not cover. See scripts/test-shell.sh.
MIN_ASSERTIONS=500

_runner_complete() {
  echo
  echo "===================================================="
  echo "init tests: $PASS passed, $FAIL failed"
  if [ "$FAIL" -ne 0 ]; then
    echo "failed cases:$FAILED_NAMES"
  fi
  rm -rf "$FAKE_BIN"
  if [ "$((PASS + FAIL))" -lt "$MIN_ASSERTIONS" ]; then
    echo "test-init.sh: only $((PASS + FAIL)) assertions ran, expected at" \
         "least $MIN_ASSERTIONS -- cases have gone missing" >&2
    return 1
  fi
  [ "$FAIL" -eq 0 ]
}

pass() {
  PASS=$((PASS + 1))
  [ "$VERBOSE" = 1 ] && echo "PASS: $1"
  return 0
}

fail() {
  FAIL=$((FAIL + 1))
  FAILED_NAMES="$FAILED_NAMES
  - $1"
  echo "FAIL: $1" >&2
}

assert_eq() { # <name> <expected> <actual>
  if [ "$2" = "$3" ]; then pass "$1"; else fail "$1 (expected [$2], got [$3])"; fi
}

# An empty needle is a substring of every string, so `case "$2" in *""*` matches
# any output at all and assert_contains below becomes a no-op that reports PASS.
# A needle is empty when the call site meant to interpolate something and got
# nothing -- an unset variable, a command substitution that produced no output --
# which is exactly when an assertion most needs to speak up. Refused by name.
#
# Unlike scripts/test-shell.sh, which carries the same guard, the `case` form
# here handles a multi-line needle correctly (a literal substring match, newline
# and all), so only the empty spelling is refused. See _needle_unusable there.
_empty_needle() { # <name> <needle> -> 0 and a failure when the needle is empty
  if [ -z "$2" ]; then
    fail "$1 (BUG in the test: empty needle matches any output)"
    return 0
  fi
  return 1
}

assert_contains() { # <name> <haystack> <needle>
  _empty_needle "$1" "$3" && return 0
  case "$2" in
    *"$3"*) pass "$1" ;;
    *) fail "$1 (missing [$3] in output)" ;;
  esac
}

assert_not_contains() { # <name> <haystack> <needle>
  _empty_needle "$1" "$3" && return 0
  case "$2" in
    *"$3"*) fail "$1 (unexpected [$3] in output)" ;;
    *) pass "$1" ;;
  esac
}

# The guard is the only thing between a typo and a suite that reports PASS
# without reading its input, so it is asserted like anything else, and before
# the first case. The probes run in a command substitution -- a subshell -- so
# the FAIL each records lands in a copy of the counter and this runner's tally
# is untouched, which is also what makes the probe's stderr readable as a value.
echo "== harness: an assertion must not be satisfiable by an empty needle =="
assert_contains "harness: assert_contains reports the empty-needle bug" \
  "$(assert_contains "probe" "any output" "" 2>&1)" "BUG in the test"
assert_contains "harness: assert_not_contains reports the empty-needle bug" \
  "$(assert_not_contains "probe" "any output" "" 2>&1)" "BUG in the test"
assert_contains "harness: an ordinary needle still matches" "any output" "output"
assert_not_contains "harness: an ordinary needle still misses" "any output" "absent"

run() { # capture combined output in $OUT and status in $ST
  OUT="$("$@" 2>&1)"
  ST=$?
}

# Helpers for validating the local ECDSA bundle generated for mosquitto.
cert_bundle_id() { # <dir>
  if [ -f "$1/device.crt" ] && [ -f "$1/device.key" ] && [ -f "$1/ca.crt" ]; then
    cksum "$1/device.crt" "$1/device.key" "$1/ca.crt"
  fi
}

write_rsa_ecdsa_mismatch() { # <dir>
  mkdir -p "$1"
  openssl req -new -x509 -batch -nodes -newkey rsa:2048 -sha256 -days 1 \
    -subj "/CN=rsa-device" -keyout "$1/.rsa.key" -out "$1/device.crt" \
    >/dev/null 2>&1
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 \
    -out "$1/device.key" >/dev/null 2>&1
  openssl req -new -x509 -batch -nodes -newkey rsa:2048 -sha256 -days 1 \
    -subj "/CN=unrelated-ca" -keyout "$1/ca.key" -out "$1/ca.crt" \
    >/dev/null 2>&1
  rm -f "$1/.rsa.key"
}

write_unrelated_p256_ca() { # <dir>
  openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:prime256v1 \
    -out "$1/.other-ca.key" >/dev/null 2>&1
  openssl req -new -x509 -batch -key "$1/.other-ca.key" -sha256 -days 1 \
    -subj "/CN=other-ca" -out "$1/ca.crt" >/dev/null 2>&1
  rm -f "$1/.other-ca.key"
}

assert_valid_local_bundle() { # <name-prefix> <dir>
  _p="$1"
  _d="$2"
  if [ -s "$_d/device.crt" ] && [ -s "$_d/device.key" ] && [ -s "$_d/ca.crt" ]; then
    pass "$_p wrote device.crt, device.key, ca.crt"
  else
    fail "$_p should write device.crt, device.key, ca.crt"
    return
  fi
  for _k in ca.key device.key; do
    if [ -n "$(find "$_d/$_k" -perm 644 2>/dev/null)" ]; then
      pass "$_p $_k is mode 644"
    else
      fail "$_p $_k should be mode 644 (got $(ls -l "$_d/$_k" 2>/dev/null || echo missing))"
    fi
  done
  _ct="$(openssl x509 -in "$_d/device.crt" -noout -text 2>/dev/null || true)"
  _cat="$(openssl x509 -in "$_d/ca.crt" -noout -text 2>/dev/null || true)"
  _kt="$(openssl pkey -in "$_d/device.key" -pubout 2>/dev/null | openssl pkey -pubin -noout -text 2>/dev/null || true)"
  case "$_ct" in
    *"ASN1 OID: prime256v1"*|*"NIST CURVE: P-256"*) pass "$_p device.crt is ECDSA P-256" ;;
    *) fail "$_p device.crt is not ECDSA P-256" ;;
  esac
  case "$_cat" in
    *"ASN1 OID: prime256v1"*|*"NIST CURVE: P-256"*) pass "$_p ca.crt is ECDSA P-256" ;;
    *) fail "$_p ca.crt is not ECDSA P-256" ;;
  esac
  case "$_kt" in
    *"ASN1 OID: prime256v1"*|*"NIST CURVE: P-256"*) pass "$_p device.key is ECDSA P-256" ;;
    *) fail "$_p device.key is not ECDSA P-256" ;;
  esac
  _c="$(openssl x509 -in "$_d/device.crt" -noout -pubkey 2>/dev/null || true)"
  _k="$(openssl pkey -in "$_d/device.key" -pubout 2>/dev/null || true)"
  if [ -n "$_c" ] && [ "$_c" = "$_k" ]; then
    pass "$_p device.crt matches device.key"
  else
    fail "$_p device.crt must match device.key"
  fi
  _v="$(openssl verify -CAfile "$_d/ca.crt" "$_d/device.crt" 2>/dev/null || true)"
  case "$_v" in
    *OK*) pass "$_p device.crt is issued by ca.crt" ;;
    *) fail "$_p device.crt must be issued by ca.crt (got [$_v])" ;;
  esac
  _subj="$(openssl x509 -in "$_d/device.crt" -noout -subject 2>/dev/null || true)"
  _iss="$(openssl x509 -in "$_d/device.crt" -noout -issuer 2>/dev/null || true)"
  _cas="$(openssl x509 -in "$_d/ca.crt" -noout -subject 2>/dev/null || true)"
  assert_contains "$_p device CN is xiaomihub-local" "$_subj" "xiaomihub-local"
  assert_contains "$_p device issuer is xiaomihub-local-ca" "$_iss" "xiaomihub-local-ca"
  assert_contains "$_p CA CN is xiaomihub-local-ca" "$_cas" "xiaomihub-local-ca"
  assert_not_contains "$_p device CN is not a production DID" "$_subj" "100000001"
  assert_not_contains "$_p CA is not MIOT CENTRAL GATEWAY" "$_cas" "MIOT CENTRAL"
  assert_not_contains "$_p CA is not the production instance" "$_cas" \
    "xiaomi-gateway-hub1-0001"
}

# ---------------------------------------------------------------------------
# Fake docker. FAKE_BIN goes first on PATH for the whole run.
# ---------------------------------------------------------------------------
FAKE_BIN="$(mktemp -d)"
DOCKER_MARKER="$FAKE_BIN/docker.calls"
: >"$DOCKER_MARKER"

# FAKE_LAN_RUNNING=1 makes `docker ps` report a running xiaomihub_lan, so a
# leftover-name case can be exercised without a real container.
cat >"$FAKE_BIN/docker" <<EOF
#!/bin/sh
echo "\$*" >> "$DOCKER_MARKER"
if [ "\${1:-}" = "image" ] && [ "\${2:-}" = "inspect" ] \
  && [ "\${FAKE_IMAGE_MISSING:-0}" = "1" ]; then
  exit 1
fi
if [ "\${1:-}" = "ps" ] && [ "\${FAKE_LAN_RUNNING:-0}" = "1" ]; then
  echo "xiaomihub_lan"
fi
exit 0
EOF
chmod +x "$FAKE_BIN/docker"
export PATH="$FAKE_BIN:$PATH"
# up.sh starts ot/ota_apply.py unless this is 0. make_sandbox also exports
# it, but `sb="$(make_sandbox ...)"` is a subshell so that export never
# reaches the tests that actually run up.sh.
export XH_OTA_APPLY=0
# up.sh now calls lib/central_host.py host; mDNS would send a UDP packet
# and a leftover XH_CENTRAL_HOST in the operator environment would pin
# the sandbox. Offline floor, same reason as XH_OTA_APPLY=0.
unset XH_CENTRAL_HOST || true
export XH_CENTRAL_MDNS=0

reset_docker_marker() { : >"$DOCKER_MARKER"; }

# ---------------------------------------------------------------------------
# Backgrounding a script into a process group of its own.
# ---------------------------------------------------------------------------
# Two groups of cases below need this. The up.sh interrupt cases signal the
# *group* rather than the pid, because the shell defers a caught signal until
# the foreground command it is waiting on has finished — the blocking fake
# python3 has to go down in the same delivery or the trap never runs. The S99
# `stop` cases run a script that has historically signalled its own process
# group, and must not be able to take the rest of this run with it.
#
# Both asked for that with `set -m`, and that is not something a script can
# rely on: job control is a property bash turns off in the subshell a command
# substitution runs in, and whether `set -m` there actually calls setpgid
# varies by bash version and by whether the run has a controlling terminal.
# When it quietly does nothing the group never exists, `kill -s TERM -$pid`
# fails with ESRCH, and the interrupted-run cases went on to observe an
# uninterrupted run: the fake python3 slept its full 30s, `set -e` picked up
# its exit 1, and the case reported 1 instead of 128+N — with every other
# assertion in it (no temp file, policy intact, nothing composed) still
# passing, because a clean exit satisfies all three.
#
# So the group is made explicitly instead, in the child, before it execs: one
# setpgid(2) plus a reset of the dispositions bash hands an asynchronous child
# (SIGINT and SIGQUIT are set to ignored without job control, and a signal
# ignored on entry to a script cannot be trapped at all). python3 is already a
# hard requirement of everything this file tests — up.sh preflights it and
# refuses to run without it — so this adds no dependency. The `set -m` spelling
# stays as the fallback for a box that somehow has no python3, where the rest
# of the suite has bigger problems anyway.
OWN_PGROUP_PY="$(command -v python3 2>/dev/null || true)"
OWN_PGROUP_EXEC="$FAKE_BIN/own_pgroup_exec.py"
cat >"$OWN_PGROUP_EXEC" <<'PY'
import os
import signal
import sys

os.setpgid(0, 0)
try:
    signal.pthread_sigmask(signal.SIG_SETMASK, [])
except (AttributeError, OSError):
    pass
for _name in ("SIGINT", "SIGQUIT", "SIGHUP", "SIGTERM", "SIGPIPE"):
    _sig = getattr(signal, _name, None)
    if _sig is None:
        continue
    try:
        signal.signal(_sig, signal.SIG_DFL)
    except (OSError, ValueError):
        pass
os.execvp(sys.argv[1], sys.argv[1:])
PY

# own_pgroup_bg <logfile> <cmd...> -> $OWN_PGROUP_PID
own_pgroup_bg() {
  _opg_log="$1"
  shift
  if [ -n "$OWN_PGROUP_PY" ]; then
    "$OWN_PGROUP_PY" "$OWN_PGROUP_EXEC" "$@" >"$_opg_log" 2>&1 &
    OWN_PGROUP_PID=$!
  else
    set -m
    "$@" >"$_opg_log" 2>&1 &
    OWN_PGROUP_PID=$!
    set +m
  fi
}

# own_pgroup_leader <pid> -- true when <pid> leads a process group of its own,
# which is what makes `kill -- -<pid>` reach it and nothing else. Checked rather
# than assumed: a case that signals a group that does not exist signals nothing,
# and "nothing was signalled" has to be a distinguishable answer.
own_pgroup_leader() {
  if [ -n "$OWN_PGROUP_PY" ]; then
    "$OWN_PGROUP_PY" -c 'import os, sys; p = int(sys.argv[1]); sys.exit(0 if os.getpgid(p) == p else 1)' "$1" 2>/dev/null
    return $?
  fi
  _opg_pgid="$(ps -o pgid= -p "$1" 2>/dev/null | tr -d ' ')"
  [ -n "$_opg_pgid" ] && [ "$_opg_pgid" = "$1" ]
}

# ---------------------------------------------------------------------------
# Sandbox for up.sh / clean.sh: copies of scripts/ + lib/, a hub.yaml with the
# requested gate values, and an empty central_docker.tar so unzip is skipped.
# Copies (not symlinks) matter: lib/hubconf.py resolves symlinks and would
# otherwise read the real repo's hub.yaml.
# ---------------------------------------------------------------------------
# make_sandbox <enabled> <allow_primary> <mosquitto> <ble_mesh> [allow_secondary]
# -> echoes root
make_sandbox() {
  # up.sh starts ot/ota_apply.py unless this is 0. Sandboxes copy scripts/
  # + lib/ only, so a live watcher would leak a background python.
  export XH_OTA_APPLY=0
  sb="$(mktemp -d)"
  cp -a "$REPO/scripts" "$sb/scripts"
  cp -a "$REPO/lib" "$sb/lib"
  # lan/ holds mac_run.py; mesh-up.sh daemonizes python3 -m lan.mac_run.
  cp -a "$REPO/lan" "$sb/lan"
  mkdir -p "$sb/identity/incoming" "$sb/identity/current"
  : >"$sb/central_docker.tar"
  cat >"$sb/hub.yaml" <<EOF
lan_plane:
  enabled: $1
  miio_udp_54321: false
  mdns_miot_central: false
  miwifi_discovery: false
  allow_secondary: ${5:-false}
  allow_primary: $2
  allow_production_identity: false
  mosquitto_18883: $3
  cab_meshd_join: false
  ble_mesh: $4

production:
  host: 192.168.1.202
  did: "100000001"
  geek_ui_port: 8086

local:
  host: "192.168.1.206"
  luci_port: 18088
  geek_ui_port: 18086

identity:
  incoming: identity/incoming
  current: identity/current
  refuse_production: true
EOF
  echo "$sb"
}

policy_val() { # <sandbox> <key>
  sed -n "s/^$2=//p" "$1/data/local/role-policy" | head -1
}

# Add one key to a section of the sandbox hub.yaml, immediately after the
# section header. awk and not `sed 's/^local:/local:\n  key: v/'`: a newline in
# a sed replacement is a GNU extension, and /usr/bin/sed on the Mac this
# sidecar runs on writes a literal "n" for it. Appending to the end of the file
# is not the same thing either — hub.yaml is read as sections, so a `ot_ports:`
# line after the last one defines identity.ot_ports and leaves local.ot_ports
# absent, which is a sandbox that agrees with an assertion for the wrong reason.
hub_insert() {  # <sandbox> <section> <line>
  awk -v sec="$2:" -v line="$3" '{ print } $0 == sec { print line }' \
    "$1/hub.yaml" >"$1/hub.yaml.tmp" && mv "$1/hub.yaml.tmp" "$1/hub.yaml"
}

# ===========================================================================
echo "== up.sh (fake docker, all gates off) =="

reset_docker_marker
sb="$(make_sandbox false false false false)"
run "$sb/scripts/up.sh"
assert_eq "up exits 0" 0 "$ST"
assert_contains "up names the resolved lan-nat central" "$OUT" \
  "lan-nat central: 192.168.1.202"

if [ -f "$sb/inventory.json" ] && [ ! -d "$sb/inventory.json" ]; then
  pass "up created inventory.json as a regular file"
else
  fail "up should create inventory.json as a regular file"
fi

if [ -f "$sb/data/local/role-policy" ]; then
  pass "up wrote data/local/role-policy"
else
  fail "up should write data/local/role-policy"
fi
if [ -f "$sb/data/local/central-sidecar" ] && [ ! -h "$sb/data/local/central-sidecar" ]; then
  pass "up created the sidecar-plane marker as a regular file"
else
  fail "up should create data/local/central-sidecar as a regular file"
fi
# gw_runlevel treats a symlinked marker as absent (vendor plane), so up has to
# replace a symlink with the regular file, and must not write through it.
sbl="$(make_sandbox false false false false)"
mkdir -p "$sbl/data/local"
printf 'keep\n' >"$sbl/linked-target"
ln -s "$sbl/linked-target" "$sbl/data/local/central-sidecar"
run "$sbl/scripts/up.sh"
assert_eq "up exits 0 over a symlinked sidecar marker" 0 "$ST"
if [ -f "$sbl/data/local/central-sidecar" ] && [ ! -h "$sbl/data/local/central-sidecar" ]; then
  pass "up replaced a symlinked sidecar-plane marker with a regular file"
else
  fail "up should replace a symlinked data/local/central-sidecar with a regular file"
fi
assert_eq "up did not write through the marker symlink" "keep" "$(cat "$sbl/linked-target")"
assert_eq "role-policy PROD_DID" "100000001" "$(policy_val "$sb" PROD_DID)"
assert_eq "role-policy PROD_HOST" "192.168.1.202" "$(policy_val "$sb" PROD_HOST)"
for key in ALLOW_SECONDARY ALLOW_PRIMARY MQTT_LAN BLE_MESH; do
  assert_eq "role-policy $key off by default" "0" "$(policy_val "$sb" "$key")"
done

leftover="$(find "$sb/data/local" -name '.role-policy.tmp*' | wc -l | tr -d ' ')"
assert_eq "no tmp policy leftover" "0" "$leftover"

# hubconf.get() returns the caller default only when the key is *absent*, so a
# `production.did:` written with no value came back as "" and up.sh wrote
# `PROD_DID=` into the policy the router reads. That is the one key where an
# empty value must not mean "nothing to refuse".
sb2="$(make_sandbox false false false false)"
sed 's/^  did: "100000001"/  did: ""/' "$sb2/hub.yaml" >"$sb2/hub.yaml.tmp" \
  && mv "$sb2/hub.yaml.tmp" "$sb2/hub.yaml"
run "$sb2/scripts/up.sh"
assert_eq "up exits 0 with a blank production.did" 0 "$ST"
assert_eq "role-policy PROD_DID falls back rather than going empty" \
  "100000001" "$(policy_val "$sb2" PROD_DID)"
rm -rf "$sb2"

# Same for a value made entirely of characters clean() strips.
sb2="$(make_sandbox false false false false)"
sed "s/^  did: \"100000001\"/  did: \"$(printf '\xd9\xa8\xd9\xa6')\"/" "$sb2/hub.yaml" >"$sb2/hub.yaml.tmp" \
  && mv "$sb2/hub.yaml.tmp" "$sb2/hub.yaml"
run "$sb2/scripts/up.sh"
assert_eq "up exits 0 with a non-ascii production.did" 0 "$ST"
assert_eq "role-policy PROD_DID falls back when clean() empties the value" \
  "100000001" "$(policy_val "$sb2" PROD_DID)"
rm -rf "$sb2"

# And for a value that survives clean() but is not a number. That is the same
# key with the same consequence one step further on: PROD_DID is only ever the
# right-hand side of gw_runlevel's fold-then-compare, so a value the fold
# cannot canonicalize matches nothing at all — and matching nothing *is* "there
# is no production DID to refuse". `production.did: bogus` therefore had the
# router treat 100000001 in dinfo.json as an ordinary identity. clean() removes
# the "+", "_" and whitespace norm_did folds, so the spellings that reach the
# policy unusable are the ones holding a character neither of them touches.
for baddid in bogus 100-000-001 100.000.001 ffff; do
  sb2="$(make_sandbox false false false false)"
  sed "s/^  did: \"100000001\"/  did: \"$baddid\"/" "$sb2/hub.yaml" >"$sb2/hub.yaml.tmp" \
    && mv "$sb2/hub.yaml.tmp" "$sb2/hub.yaml"
  run "$sb2/scripts/up.sh"
  assert_eq "up exits 0 with production.did [$baddid]" 0 "$ST"
  assert_eq "role-policy PROD_DID falls back for [$baddid]" \
    "100000001" "$(policy_val "$sb2" PROD_DID)"
  rm -rf "$sb2"
done

# The two spellings clean() folds are the *same* DID, not an unusable one, so
# they must still reach the policy as the number they name.
for gooddid in +100000001 100_000_001 0100000001; do
  sb2="$(make_sandbox false false false false)"
  sed "s/^  did: \"100000001\"/  did: \"$gooddid\"/" "$sb2/hub.yaml" >"$sb2/hub.yaml.tmp" \
    && mv "$sb2/hub.yaml.tmp" "$sb2/hub.yaml"
  run "$sb2/scripts/up.sh"
  assert_contains "role-policy PROD_DID keeps the number in [$gooddid]" \
    "$(policy_val "$sb2" PROD_DID)" "100000001"
  rm -rf "$sb2"
done

# A different, legitimate production.did must still reach the policy verbatim.
sb2="$(make_sandbox false false false false)"
sed 's/^  did: "100000001"/  did: "555000111"/' "$sb2/hub.yaml" >"$sb2/hub.yaml.tmp" \
  && mv "$sb2/hub.yaml.tmp" "$sb2/hub.yaml"
run "$sb2/scripts/up.sh"
assert_eq "role-policy PROD_DID still follows hub.yaml" \
  "555000111" "$(policy_val "$sb2" PROD_DID)"
rm -rf "$sb2"

if [ -n "$(find "$sb/external" -maxdepth 0 -perm -0777 2>/dev/null)" ]; then
  pass "external is world-writable (socket scratch dir)"
else
  fail "external should be chmod 777"
fi
# the other data dirs must NOT inherit 777
if [ -n "$(find "$sb/data/local" -maxdepth 0 -perm -0777 2>/dev/null)" ]; then
  fail "data/local must not be 777"
else
  pass "data/local kept umask permissions"
fi

CALLS="$(cat "$DOCKER_MARKER")"
assert_contains "up composes the core plus observer" "$CALLS" "compose up -d --remove-orphans miot_central sidecar ot_host xh_lan_nat"
assert_not_contains "up compose argv has no xh_mdnsd" "$CALLS" "sidecar xh_vendor"
assert_not_contains "up compose argv has no central_link service" "$CALLS" "sidecar central_link"
assert_not_contains "up never composes --profile lan" "$CALLS" "--profile lan"
assert_not_contains "up never starts lan_plane" "$CALLS" "up -d lan_plane"
assert_contains "up force-removes leftover xiaomihub_lan" "$CALLS" "rm -f xiaomihub_lan"
assert_contains "up force-removes leftover xh_mdnsd" "$CALLS" "xiaomihub_central_link xh_mdnsd"
assert_contains "up force-removes leftover xiaomihub_luci_shim" "$CALLS" "xiaomihub_luci_shim"
assert_contains "up force-removes leftover xh_vendor" "$CALLS" "xiaomihub_luci_shim xh_vendor"
assert_not_contains "up leftover list does not reap live ot_host" "$CALLS" "xiaomihub_ot_host"
if [ -e "$sb/data/local/ota-apply.pid" ]; then
  fail "up (XH_OTA_APPLY=0) must not start ota-apply"
else
  pass "up (XH_OTA_APPLY=0) did not start ota-apply"
fi
if [ -e "$sb/data/local/prod-splice.pid" ]; then
  fail "up (XH_OTA_APPLY=0) must not start prod-splice"
else
  pass "up (XH_OTA_APPLY=0) did not start prod-splice"
fi

if [ -f "$sb/data/local/hub.yaml" ]; then
  pass "up copies hub.yaml to data/local"
else
  fail "up should copy hub.yaml to data/local"
fi
HUBFB="$(cat "$sb/data/local/hub.yaml")"
assert_contains "up fallback is hub.yaml" "$HUBFB" "lan_plane:"
assert_not_contains "up fallback is not a luci_password" "$HUBFB" "luci_password"
assert_not_contains "up fallback is not a bind_key" "$HUBFB" "bind_key"
assert_not_contains "up fallback is not identity secrets.json" "$HUBFB" '"token"'

# Re-run: idempotent, keeps the existing inventory.json file.
printf '{"devices": []}' >"$sb/inventory.json"
run "$sb/scripts/up.sh"
assert_eq "up re-run exits 0" 0 "$ST"
assert_eq "up keeps existing inventory.json content" '{"devices": []}' "$(cat "$sb/inventory.json")"
rm -rf "$sb"

# inventory.json left behind as a directory (old docker bind-mount bug) -> hard
# error with a hint rather than composing a broken mount.
sb="$(make_sandbox false false false false)"
mkdir "$sb/inventory.json"
run "$sb/scripts/up.sh"
assert_eq "up refuses inventory.json directory (exit 1)" 1 "$ST"
assert_contains "up explains the directory fix" "$OUT" "rmdir inventory.json"
rm -rf "$sb"

# No archive is fine when the image is already installed (normal restart).
reset_docker_marker
sb="$(make_sandbox false false false false)"
rm -f "$sb/central_docker.tar"
run "$sb/scripts/up.sh"
assert_eq "up without rootfs archive reuses an installed image" 0 "$ST"
assert_not_contains "up with installed image never imports" \
  "$(cat "$DOCKER_MARKER")" "import --platform"
assert_contains "up with installed image still composes" \
  "$(cat "$DOCKER_MARKER")" "miot_central sidecar ot_host xh_lan_nat"
rm -rf "$sb"

# Neither image nor archive -> clear error, no compose.
reset_docker_marker
sb="$(make_sandbox false false false false)"
rm -f "$sb/central_docker.tar"
run env FAKE_IMAGE_MISSING=1 "$sb/scripts/up.sh"
assert_eq "up without image or rootfs archive exits 1" 1 "$ST"
assert_contains "up names the missing archive" "$OUT" "central_docker"
assert_not_contains "up without image/rootfs never composes" "$(cat "$DOCKER_MARKER")" "compose up"
rm -rf "$sb"

# ===========================================================================
echo "== up.sh: the summary named ports hub.yaml no longer decides =="
# The four lines `xh up` ends with are the URLs an operator copies, and they
# were literals: 18086, 18088 twice and 54322. That was survivable only while
# docker-compose.yml pinned LUCI_PORT and MOCK_OT_PORTS to the same numbers.
# It no longer does — the listeners follow local.luci_port and local.ot_ports —
# so moving a key moved the listener and left this script naming the old port,
# out of the *first* command an operator runs. scripts/status.sh,
# scripts/luci-shim.sh and scripts/identity-panel.sh have all resolved the key
# for a while; ot/mock_ot.py _resolve_ports() names this file by path as one of
# the two that "tell an operator ot_host is on 127.0.0.1:54322".
#
# Every port here is moved to a value that differs from the default, so a
# reader that ignored hub.yaml and printed the literal would fail rather than
# coincide with it.
reset_docker_marker
sb="$(make_sandbox false false false false)"
sed -e 's|^  luci_port: 18088|  luci_port: 18099|' \
    -e 's|^  geek_ui_port: 18086|  geek_ui_port: 18096|' \
    -e 's|^  geek_ui_port: 8086|  geek_ui_port: 8096|' \
    "$sb/hub.yaml" >"$sb/hub.yaml.tmp" && mv "$sb/hub.yaml.tmp" "$sb/hub.yaml"
hub_insert "$sb" local '  ot_ports: "54422,54423"'
run "$sb/scripts/up.sh"
assert_eq "up exits 0 with moved ports" 0 "$ST"
assert_contains "up prints the luci port hub.yaml names" "$OUT" \
  "http://127.0.0.1:18099/cgi-bin/luci"
assert_contains "up prints the identity URL on that same port" "$OUT" \
  "http://127.0.0.1:18099/identity"
assert_contains "up prints the geek UI port hub.yaml names" "$OUT" \
  "http://127.0.0.1:18096"
assert_contains "up prints the production geek port hub.yaml names" "$OUT" \
  "production :8096"
assert_contains "up prints the first ot port hub.yaml names" "$OUT" \
  "127.0.0.1:54422"
assert_not_contains "up no longer prints the compiled-in luci port" "$OUT" "18088"
assert_not_contains "up no longer prints the compiled-in ot port" "$OUT" "54322"
rm -rf "$sb"

# A value that is not a port must fall back to the documented default rather
# than reach a URL an operator pastes into a browser. "1@evil.com" is the
# userinfo smuggle scripts/luci-shim.sh and scripts/status.sh already refuse —
# http://127.0.0.1:1@evil.com/ names evil.com — and "70000" is the spelling
# every hand-rolled digit check lets through while luci/luci_shim.py falls back
# to 18088 for it, so a URL built from it points at a port nothing can hold.
for badluci in "1@evil.com" "70000" "" "018088" "$(printf '\xef\xbc\x91\xef\xbc\x98\xef\xbc\x90\xef\xbc\x99\xef\xbc\x99')"; do
  sb="$(make_sandbox false false false false)"
  sed "s|^  luci_port: 18088|  luci_port: \"$badluci\"|" "$sb/hub.yaml" \
    >"$sb/hub.yaml.tmp" && mv "$sb/hub.yaml.tmp" "$sb/hub.yaml"
  run "$sb/scripts/up.sh"
  assert_eq "up exits 0 with local.luci_port [$badluci]" 0 "$ST"
  assert_contains "up falls back to the default luci port [$badluci]" "$OUT" \
    "http://127.0.0.1:18088/identity"
  assert_not_contains "up never names another host [$badluci]" "$OUT" "evil.com"
  rm -rf "$sb"
done

# local.ot_ports through the grammar ot/mock_ot.py _parse_ports() applies to
# it, so the port this prints is the one that process binds: tokens are comma
# separated, surrounding whitespace is ignored, an unusable token is skipped
# rather than fatal, and a key that names none at all falls back to the first
# documented port the way _resolve_ports() does.
#   spec | the port mock_ot binds first
for otcase in "54422,54423=54422" "99999,54499=54499" " 54500 ,54501=54500" \
              "x,y=54322" "=54322" "0,54600=54600"; do
  otspec="${otcase%=*}"
  otwant="${otcase##*=}"
  sb="$(make_sandbox false false false false)"
  hub_insert "$sb" local "  ot_ports: \"$otspec\""
  run "$sb/scripts/up.sh"
  assert_eq "up exits 0 with local.ot_ports [$otspec]" 0 "$ST"
  assert_contains "up names ot port $otwant for [$otspec]" "$OUT" \
    "ot_host: 127.0.0.1:$otwant "
  rm -rf "$sb"
done

# ===========================================================================
echo "== up.sh (gates armed in hub.yaml) =="

reset_docker_marker
sb="$(make_sandbox true true true true)"
run "$sb/scripts/up.sh"
assert_eq "up (gates on) exits 0" 0 "$ST"
assert_eq "role-policy ALLOW_PRIMARY follows hub.yaml" "1" "$(policy_val "$sb" ALLOW_PRIMARY)"
assert_eq "role-policy MQTT_LAN follows hub.yaml" "1" "$(policy_val "$sb" MQTT_LAN)"
assert_eq "role-policy BLE_MESH follows hub.yaml" "1" "$(policy_val "$sb" BLE_MESH)"
assert_eq "role-policy ALLOW_SECONDARY still off" "0" "$(policy_val "$sb" ALLOW_SECONDARY)"
# Even with every gate on, up.sh must not start the LAN plane itself.
assert_not_contains "up (gates on) still never --profile lan" "$(cat "$DOCKER_MARKER")" "--profile lan"
rm -rf "$sb"

reset_docker_marker
sb="$(make_sandbox true false false false true)"
# A stale heartbeat from a previous observer must never authorize this boot.
mkdir -p "$sb/data/local"
printf '1 192.168.1.202\n' >"$sb/data/local/production-central.seen"
run "$sb/scripts/up.sh"
assert_eq "up (secondary gate on) exits 0" 0 "$ST"
assert_eq "role-policy ALLOW_SECONDARY follows hub.yaml" \
  "1" "$(policy_val "$sb" ALLOW_SECONDARY)"
assert_contains "up (secondary gate on) composes the core plus observer" \
  "$(cat "$DOCKER_MARKER")" \
  "compose up -d --remove-orphans miot_central sidecar ot_host xh_lan_nat"
assert_not_contains "up (secondary gate on) compose argv has no xh_mdnsd" \
  "$(cat "$DOCKER_MARKER")" "sidecar xh_vendor"
assert_contains "up (secondary gate on) names the sidecar plane" "$OUT" \
  "vendor central plane stays off"
if [ -e "$sb/data/local/production-central.seen" ]; then
  fail "up should clear the stale production heartbeat before compose"
else
  pass "up cleared the stale production heartbeat before compose"
fi
rm -rf "$sb"

# ===========================================================================
# A leftover xiaomihub_lan from the old compose profile must not keep UDP
# 54321. up.sh always --remove-orphans (there is no lan profile to protect)
# and docker rm -f that name, even if it is still running.
echo "== up.sh (leftover xiaomihub_lan is removed, --remove-orphans stays) =="

reset_docker_marker
sb="$(make_sandbox false false false false)"
export FAKE_LAN_RUNNING=1
run "$sb/scripts/up.sh"
unset FAKE_LAN_RUNNING
assert_eq "up (leftover lan) exits 0" 0 "$ST"
CALLS="$(cat "$DOCKER_MARKER")"
assert_contains "up (leftover lan) still composes the core plus observer" "$CALLS" "compose up -d --remove-orphans miot_central sidecar ot_host xh_lan_nat"
assert_not_contains "up (leftover lan) compose argv has no xh_mdnsd" "$CALLS" "sidecar xh_vendor"
assert_not_contains "up (leftover lan) compose argv has no central_link service" "$CALLS" "sidecar central_link"
assert_contains "up (leftover lan) keeps --remove-orphans" "$CALLS" "--remove-orphans"
assert_not_contains "up (leftover lan) never composes --profile lan" "$CALLS" "--profile lan"
assert_contains "up (leftover lan) force-removes xiaomihub_lan" "$CALLS" "rm -f xiaomihub_lan"
assert_not_contains "up (leftover lan) no longer skips orphans" "$OUT" "skipping --remove-orphans"
rm -rf "$sb"

# ===========================================================================
echo "== up.sh: no argv was read, so any word started the hub =="

# up.sh looked at no argument at all, and `xh up` forwards "$@" here. So
# `xh up --help` imported the vendor rootfs, rewrote data/local/role-policy —
# the file the container init reads to decide whether the secondary services
# may start — and ran `docker compose up -d`, then exited 0 with no usage
# anywhere in the output. `xh up statsu` did the same for a typo.
#
# What these assert is the absence of the work, not the wording of the usage:
# no compose call and no role-policy, for both answers.
reset_docker_marker
sb="$(make_sandbox false false false false)"
run "$sb/scripts/up.sh" --help
assert_eq "up --help exit 0" 0 "$ST"
assert_contains "up --help prints usage" "$OUT" "usage: xh up"
assert_not_contains "up --help never composes up" "$(cat "$DOCKER_MARKER")" "compose up"
if [ -e "$sb/data/local/role-policy" ]; then
  fail "up --help must not write role-policy"
else
  pass "up --help left role-policy alone"
fi
if [ -e "$sb/data/local/central-sidecar" ]; then
  fail "up --help must not create the sidecar-plane marker"
else
  pass "up --help left the sidecar-plane marker alone"
fi
rm -rf "$sb"

reset_docker_marker
sb="$(make_sandbox false false false false)"
run "$sb/scripts/up.sh" statsu
assert_eq "up [statsu] exit 2" 2 "$ST"
assert_contains "up [statsu] names the argument" "$OUT" "unexpected argument 'statsu'"
assert_not_contains "up [statsu] never composes up" "$(cat "$DOCKER_MARKER")" "compose up"
if [ -e "$sb/data/local/role-policy" ]; then
  fail "up [statsu] must not write role-policy"
else
  pass "up [statsu] left role-policy alone"
fi
if [ -e "$sb/data/local/central-sidecar" ]; then
  fail "up [statsu] must not create the sidecar-plane marker"
else
  pass "up [statsu] left the sidecar-plane marker alone"
fi
rm -rf "$sb"

# A blank word is a word. The guard tested `${1:-}`, which reads one as an
# absent argument, so `xh up ""` still imported the rootfs, wrote role-policy
# and composed up — the whole of what the guard was added to stop, in the one
# spelling of "the value I meant to pass is missing".
reset_docker_marker
sb="$(make_sandbox false false false false)"
run "$sb/scripts/up.sh" ""
assert_eq "up [blank] exit 2" 2 "$ST"
assert_contains "up [blank] names the argument" "$OUT" "unexpected argument ''"
assert_not_contains "up [blank] never composes up" "$(cat "$DOCKER_MARKER")" "compose up"
if [ -e "$sb/data/local/role-policy" ]; then
  fail "up [blank] must not write role-policy"
else
  pass "up [blank] left role-policy alone"
fi
if [ -e "$sb/data/local/central-sidecar" ]; then
  fail "up [blank] must not create the sidecar-plane marker"
else
  pass "up [blank] left the sidecar-plane marker alone"
fi
rm -rf "$sb"

# The guard sits ahead of the docker preflight, so a typo is blamed on the typo
# rather than on a box with no docker — the case the rest of this file already
# covers for clean.sh. dirname is the only external tool up.sh needs to get
# this far, which is also why usage() here is echo and not `cat <<EOF`.
NODOCKER_BIN="$(mktemp -d)"
ln -s "$(command -v dirname)" "$NODOCKER_BIN/dirname"
sb="$(make_sandbox false false false false)"
run env PATH="$NODOCKER_BIN" "$sb/scripts/up.sh" --help
assert_eq "up --help exit 0 without docker" 0 "$ST"
assert_contains "up --help prints usage without docker" "$OUT" "usage: xh up"
assert_not_contains "up --help without docker does not report docker missing" "$OUT" \
  "docker not found"

# And a real run without docker says so, rather than falling into `docker
# import` and letting the shell answer.
run env PATH="$NODOCKER_BIN" "$sb/scripts/up.sh"
assert_eq "up without docker exits 1" 1 "$ST"
assert_contains "up without docker names docker" "$OUT" "docker not found"
rm -rf "$NODOCKER_BIN" "$sb"

# ---- python3 is the other hard requirement, and it was not preflighted ------
# docker was preflighted; python3 was not, and role-policy is generated from
# hub.yaml through it. `set -eu` therefore stopped the run at that heredoc with
# nothing but the shell's own `python3: not found` and exit 127 — *after* the
# vendor rootfs had been unzipped and `docker import`ed, the data/ tree created
# and inventory.json touched. The expensive half ran, the one thing that reads
# hub.yaml did not, and the message named neither hub.yaml nor role-policy.
#
# On a re-run it is worse than a bad message: data/local/role-policy keeps
# whatever an earlier run wrote, so the gates the container init reads no longer
# follow hub.yaml and nothing said so. Asserted on that file specifically.
NOPY_BIN="$(mktemp -d)"
for t in dirname mkdir chmod touch mv rm cat sed unzip; do
  p="$(command -v "$t" 2>/dev/null)" && ln -s "$p" "$NOPY_BIN/$t"
done
cp "$FAKE_BIN/docker" "$NOPY_BIN/docker"

sb="$(make_sandbox false false false false)"
# A role-policy from a previous run, so "left stale and unmentioned" is
# distinguishable from "never written".
mkdir -p "$sb/data/local"
printf 'PROD_DID=111\nALLOW_PRIMARY=1\n' >"$sb/data/local/role-policy"
reset_docker_marker
run env PATH="$NOPY_BIN" "$sb/scripts/up.sh"
assert_eq "up without python3 exits 1, not the shell's 127" 1 "$ST"
assert_contains "up without python3 names python3" "$OUT" "python3 not found"
assert_contains "up without python3 names role-policy" "$OUT" "role-policy"
assert_contains "up without python3 says nothing was started" "$OUT" \
  "nothing was started"
assert_not_contains "up without python3 never imports the rootfs" \
  "$(cat "$DOCKER_MARKER")" "import"
assert_not_contains "up without python3 never composes up" \
  "$(cat "$DOCKER_MARKER")" "compose up"
assert_eq "up without python3 left the stale role-policy untouched" \
  "111" "$(policy_val "$sb" PROD_DID)"

# Help still answers on that box, the same way it does without docker.
run env PATH="$NOPY_BIN" "$sb/scripts/up.sh" --help
assert_eq "up --help exit 0 without python3" 0 "$ST"
assert_contains "up --help prints usage without python3" "$OUT" "usage: xh up"
assert_not_contains "up --help without python3 does not report python3 missing" \
  "$OUT" "python3 not found"

# And a typo is still blamed on the typo, not on the missing interpreter.
run env PATH="$NOPY_BIN" "$sb/scripts/up.sh" statsu
assert_eq "up [statsu] exit 2 without python3" 2 "$ST"
assert_contains "up [statsu] without python3 names the argument" "$OUT" \
  "unexpected argument 'statsu'"
rm -rf "$NOPY_BIN" "$sb"

# ---- unzip is the third hard requirement, and it had no preflight ----------
# central_docker.tar is not in git, so a fresh checkout arrives holding only
# central_docker.zip and this is the first thing it hits. docker and python3
# are preflighted above precisely so a missing tool is one clear message and
# exit 1 rather than a mid-run abort; unzip was the case that was left out, so
# `set -e` stopped the run on the extraction line with nothing but the shell's
# own `unzip: not found` and exit 127. A slim container or BusyBox PATH with
# docker and python3 but no unzip is the ordinary way to meet it.
#
# The PATH here carries everything up.sh needs *except* unzip, so the run gets
# all the way to the extraction rather than failing earlier for another reason.
NOUNZIP_BIN="$(mktemp -d)"
for t in dirname mkdir chmod touch mv rm cat sed grep python3 openssl; do
  p="$(command -v "$t" 2>/dev/null)" && ln -s "$p" "$NOUNZIP_BIN/$t"
done
cp "$FAKE_BIN/docker" "$NOUNZIP_BIN/docker"

reset_docker_marker
sb="$(make_sandbox false false false false)"
# The state a fresh checkout is in: the archive, and no extracted tar.
rm -f "$sb/central_docker.tar"
: >"$sb/central_docker.zip"
run env PATH="$NOUNZIP_BIN" FAKE_IMAGE_MISSING=1 "$sb/scripts/up.sh"
assert_eq "up without unzip exits 1, not the shell's 127" 1 "$ST"
assert_contains "up without unzip names unzip" "$OUT" "unzip not found"
assert_contains "up without unzip names the archive it cannot open" "$OUT" \
  "central_docker.zip"
assert_contains "up without unzip says nothing was started" "$OUT" \
  "nothing was started"
assert_contains "up without unzip offers the manual way out" "$OUT" "by hand"
assert_not_contains "up without unzip never imports the rootfs" \
  "$(cat "$DOCKER_MARKER")" "import"
assert_not_contains "up without unzip never composes up" \
  "$(cat "$DOCKER_MARKER")" "compose up"
if [ -e "$sb/data/local/role-policy" ]; then
  fail "up without unzip must not write role-policy"
else
  pass "up without unzip left role-policy alone"
fi
rm -rf "$sb"

# The check is where it is — inside the "no tar yet" branch — and not beside the
# docker and python3 preflights at the top, because a box that already holds
# central_docker.tar never runs the extraction. Demanding unzip of it would
# refuse a hub that has everything it needs.
reset_docker_marker
sb="$(make_sandbox false false false false)"
: >"$sb/central_docker.zip"
run env PATH="$NOUNZIP_BIN" FAKE_IMAGE_MISSING=1 "$sb/scripts/up.sh"
assert_eq "up with the tar already extracted does not need unzip" 0 "$ST"
assert_not_contains "up with the tar present says nothing about unzip" "$OUT" \
  "unzip not found"
assert_contains "up with the tar present still composes the core plus observer" \
  "$(cat "$DOCKER_MARKER")" "compose up -d --remove-orphans miot_central sidecar ot_host xh_lan_nat"
assert_not_contains "up with the tar present compose argv has no xh_mdnsd" \
  "$(cat "$DOCKER_MARKER")" "sidecar xh_vendor"
assert_not_contains "up with the tar present compose argv has no central_link service" \
  "$(cat "$DOCKER_MARKER")" "sidecar central_link"
rm -rf "$sb" "$NOUNZIP_BIN"

# And the other half: `unzip -o` extracts whatever names the archive holds and
# exits 0 having done so, so a zip that does not carry central_docker.tar was a
# success and the run walked on to `docker import central_docker.tar`. That
# fails with docker's own "no such file or directory" — a message about the tar
# from a command that had nothing to do with why it is missing — and only when
# the import is reached at all: `docker image inspect` short-circuits it when an
# image from an earlier run is still there, and then an extraction that produced
# nothing was never mentioned again and the hub came up on the stale image.
#
# The archive is built with python3's zipfile rather than a `zip` binary, which
# is not on every box this suite runs on. Nothing here touches the network.
if command -v unzip >/dev/null 2>&1; then
  reset_docker_marker
  sb="$(make_sandbox false false false false)"
  rm -f "$sb/central_docker.tar"
  XH_ZIP="$sb/central_docker.zip" python3 - <<'PY'
import os, zipfile
with zipfile.ZipFile(os.environ["XH_ZIP"], "w") as z:
    z.writestr("not-the-rootfs.txt", "wrong archive\n")
PY
  run env PATH="$FAKE_BIN:$PATH" FAKE_IMAGE_MISSING=1 "$sb/scripts/up.sh"
  assert_eq "up exits 1 when the zip carried no central_docker.tar" 1 "$ST"
  assert_contains "up names the tar the archive did not hold" "$OUT" \
    "did not extract a central_docker.tar"
  assert_contains "up says nothing was imported or started" "$OUT" \
    "nothing was imported and nothing was started"
  assert_not_contains "up imports nothing when the zip was the wrong one" \
    "$(cat "$DOCKER_MARKER")" "import"
  assert_not_contains "up composes nothing when the zip was the wrong one" \
    "$(cat "$DOCKER_MARKER")" "compose up"
  if [ -e "$sb/data/local/role-policy" ]; then
    fail "up with the wrong zip must not write role-policy"
  else
    pass "up with the wrong zip left role-policy alone"
  fi
  rm -rf "$sb"
else
  pass "skipped the wrong-archive case (no unzip on this box)"
fi

# ===========================================================================
echo "== up.sh: a ^C left the role-policy temp file behind =="
# up.sh writes data/local/role-policy through `.role-policy.tmp.$$` and cleaned
# it up with a single `trap 'rm -f "$POLICY_TMP"' EXIT`. An EXIT trap does not
# run when the shell is killed by a signal: bash runs it, dash does not, and
# `#!/bin/sh` is dash on every Linux box this repo is tested and deployed on. So
# a ^C between the redirect and the `mv` left the temporary file behind — in the
# directory bind-mounted into miot_central as /data/local, beside the
# role-policy the container init parses — and `$$` gives it a fresh name every
# time, so interrupted runs accumulate rather than overwrite.
#
# ^C is the ordinary way to stop this command: the `docker import` of the vendor
# rootfs and the `docker compose up -d` around this both take a while, and it is
# the script an operator re-runs after every hub.yaml edit.
#
# The window is opened by a fake python3 that blocks. The role-policy generator
# is the *first* python3 up.sh runs — the summary at the end reads hub.yaml
# through xh_py for the ports it prints, but that is after the `mv` — and the
# shell creates the temp file for its redirect before the interpreter runs, so
# the blocked call is that gap and no other. Nothing here touches the network.
UPSIG_BIN="$(mktemp -d)"
cat >"$UPSIG_BIN/python3" <<'EOS'
#!/bin/sh
# The redirect has already created the temp file; hold the window open.
sleep 30
exit 1
EOS
cp "$FAKE_BIN/docker" "$UPSIG_BIN/docker"
chmod +x "$UPSIG_BIN/python3" "$UPSIG_BIN/docker"

# up_signal_run <sandbox> <signal> <interpreter...> -- echoes the exit status,
# "notmp" when the temp file never appeared (which would make the case
# vacuous), "nogroup" when the run is not in a process group of its own (so the
# signal below would reach nothing), or "hung" when it outlived the signal.
#
# The group, not the pid, is what gets signalled: a shell defers a caught
# signal until the foreground command it is waiting on returns, so a SIGTERM
# delivered to up.sh alone would sit pending behind the fake python3's `sleep
# 30`. Signalling the group is also what a ^C at a terminal does.
up_signal_run() {
  _upsb="$1"
  _upsig="$2"
  shift 2
  own_pgroup_bg "$_upsb/signal.log" env PATH="$UPSIG_BIN:$PATH" "$@"
  _uppid="$OWN_PGROUP_PID"
  _uptmp=""
  _upspins=0
  while [ -z "$_uptmp" ] && [ "$_upspins" -lt 300 ]; do
    for _f in "$_upsb"/data/local/.role-policy.tmp.*; do
      [ -f "$_f" ] && _uptmp="$_f"
    done
    [ -n "$_uptmp" ] || { sleep 0.05; _upspins=$((_upspins + 1)); }
  done
  if [ -z "$_uptmp" ]; then
    kill -TERM "-$_uppid" 2>/dev/null
    kill -KILL "$_uppid" 2>/dev/null
    wait "$_uppid" 2>/dev/null
    echo notmp
    return
  fi
  if ! own_pgroup_leader "$_uppid"; then
    kill -KILL "$_uppid" 2>/dev/null
    wait "$_uppid" 2>/dev/null
    echo nogroup
    return
  fi
  # `--` before the negative pid: macOS kill treats `kill -s TERM -123`
  # as a signal name, so the group was never signalled and the 10s
  # SIGKILL reported every case as hung. `-TERM -123` does not need it.
  kill -s "$_upsig" -- "-$_uppid" 2>/dev/null
  # Bounded, because the unbounded version is indistinguishable from a wrong
  # answer: an unsignalled run sleeps 30s in the fake python3 and then exits 1
  # through `set -e`, which reads as "the trap ran and got the status wrong"
  # rather than "nothing was signalled at all".
  ( sleep 10; kill -KILL "-$_uppid" 2>/dev/null ) >/dev/null 2>&1 &
  _upwd=$!
  wait "$_uppid"
  _upst=$?
  kill "$_upwd" 2>/dev/null
  wait "$_upwd" 2>/dev/null
  [ "$_upst" = 137 ] && _upst=hung
  echo "$_upst"
}

# Driven through the shebang (which is the real invocation) and, when dash is
# separately installed, through dash by name as well. The distinction matters
# because the leftover is only observable under a shell that does not run EXIT
# traps on a signal: on a Mac, where /bin/sh is bash, the first pass would pass
# against either spelling of the trap. The exit status is 128 + the signal
# number either way — that is what a shell reports for a process a signal killed
# — so the file is the assertion with teeth.
UPSIG_SHELLS="shebang"
command -v dash >/dev/null 2>&1 && UPSIG_SHELLS="$UPSIG_SHELLS dash"
for upshell in $UPSIG_SHELLS; do
  # QUIT is here for the same reason as the other three and was the one left
  # out: ^\ is what an operator reaches for when ^C looks like it did nothing,
  # which is the shape of this script's slow half, and untrapped it terminates
  # the shell without running the EXIT trap under dash — so it left the temp
  # policy behind in the directory bind-mounted into miot_central as /data/local.
  for upcase in "INT 130" "QUIT 131" "TERM 143" "HUP 129"; do
    # shellcheck disable=SC2086
    set -- $upcase
    upsig="$1"
    upwant="$2"
    reset_docker_marker
    sb="$(make_sandbox false false false false)"
    # A role-policy from an earlier run, so "the interrupted run left the
    # previous policy alone" is something to observe rather than an absence.
    mkdir -p "$sb/data/local"
    printf 'PROD_DID=100000001\nALLOW_PRIMARY=0\n' >"$sb/data/local/role-policy"
    case "$upshell" in
      shebang) upst="$(up_signal_run "$sb" "$upsig" "$sb/scripts/up.sh")" ;;
      *) upst="$(up_signal_run "$sb" "$upsig" "$upshell" "$sb/scripts/up.sh")" ;;
    esac
    assert_eq "up ($upshell) interrupted by SIG$upsig exits $upwant" \
      "$upwant" "$upst"
    upleft=""
    for f in "$sb"/data/local/.role-policy.tmp.*; do
      [ -e "$f" ] && upleft="$upleft $f"
    done
    assert_eq "up ($upshell) interrupted by SIG$upsig leaves no temp policy" \
      "" "$upleft"
    # The rename never happened, so the policy the container init reads is
    # still the one the previous run wrote — not a truncated file, and not the
    # temp name.
    assert_eq "up ($upshell) interrupted by SIG$upsig left role-policy intact" \
      "100000001" "$(policy_val "$sb" PROD_DID)"
    assert_not_contains "up ($upshell) interrupted by SIG$upsig started nothing" \
      "$(cat "$DOCKER_MARKER")" "compose up"
    rm -rf "$sb"
  done
done
rm -rf "$UPSIG_BIN"
unset UPSIG_SHELLS upshell upcase upsig upwant upst upleft
unset _uppid _uptmp _upspins _upst _upwd 2>/dev/null || true

# ===========================================================================
# Vendor mosquitto loads data/local/central_service/{device.crt,device.key,ca.crt}
# with ECDHE-ECDSA ciphers. A missing file, an RSA cert next to an ECDSA key,
# or a cert that does not match the key makes SSL_CTX_check_private_key fail
# and 206:18883 never stays up. up.sh must write a matching ECDSA P-256 bundle
# before compose, skip a good one, and fail clearly when openssl is missing
# rather than leave a half tree.
#
# openssl is used only against throwaway dirs — never the repo's data/.
echo "== ensure-central-certs.sh (temp dir, skip vs rewrite) =="

if ! command -v openssl >/dev/null 2>&1; then
  fail "openssl is required for the cert bootstrap tests (not found on PATH)"
else
  CERT_TMP="$(mktemp -d)"

  run env XH_CENTRAL_CERT_DIR="$CERT_TMP" "$REPO/scripts/ensure-central-certs.sh"
  assert_eq "helper on an empty dir exits 0" 0 "$ST"
  assert_contains "helper on an empty dir writes the bundle" "$OUT" \
    "wrote ECDSA P-256 CA + device cert"
  assert_not_contains "helper on an empty dir does not claim skip" "$OUT" \
    "already valid"
  assert_not_contains "helper never prints PRIVATE KEY" "$OUT" "PRIVATE KEY"
  assert_not_contains "helper never prints a production DID" "$OUT" "100000001"
  assert_valid_local_bundle "helper (empty dir)" "$CERT_TMP"
  CERT_ID="$(cert_bundle_id "$CERT_TMP")"

  run env XH_CENTRAL_CERT_DIR="$CERT_TMP" "$REPO/scripts/ensure-central-certs.sh"
  assert_eq "helper on a good bundle exits 0" 0 "$ST"
  assert_contains "helper on a good bundle skips rewrite" "$OUT" "already valid"
  assert_not_contains "helper on a good bundle does not rewrite" "$OUT" \
    "wrote ECDSA P-256 CA + device cert"
  assert_eq "helper on a good bundle leaves the files alone" \
    "$CERT_ID" "$(cert_bundle_id "$CERT_TMP")"

  rm -f "$CERT_TMP/device.crt"
  run env XH_CENTRAL_CERT_DIR="$CERT_TMP" "$REPO/scripts/ensure-central-certs.sh"
  assert_eq "helper with device.crt missing exits 0" 0 "$ST"
  assert_contains "helper with a missing file rewrites" "$OUT" \
    "wrote ECDSA P-256 CA + device cert"
  assert_valid_local_bundle "helper (missing device.crt)" "$CERT_TMP"

  write_rsa_ecdsa_mismatch "$CERT_TMP"
  MISMATCH_ID="$(cert_bundle_id "$CERT_TMP")"
  run env XH_CENTRAL_CERT_DIR="$CERT_TMP" "$REPO/scripts/ensure-central-certs.sh"
  assert_eq "helper on RSA-cert/ECDSA-key mix exits 0" 0 "$ST"
  assert_contains "helper rewrites the RSA/ECDSA mix" "$OUT" \
    "wrote ECDSA P-256 CA + device cert"
  assert_valid_local_bundle "helper (RSA/ECDSA mix)" "$CERT_TMP"
  if [ "$(cert_bundle_id "$CERT_TMP")" = "$MISMATCH_ID" ]; then
    fail "helper (RSA/ECDSA mix) should replace the mismatched files"
  else
    pass "helper (RSA/ECDSA mix) replaced the mismatched files"
  fi

  # Matching P-256 cert+key is not enough: ca.crt still has to be the issuer.
  write_unrelated_p256_ca "$CERT_TMP"
  UNRELATED_ID="$(cert_bundle_id "$CERT_TMP")"
  run env XH_CENTRAL_CERT_DIR="$CERT_TMP" "$REPO/scripts/ensure-central-certs.sh"
  assert_eq "helper on an unrelated CA exits 0" 0 "$ST"
  assert_contains "helper rewrites an unrelated CA" "$OUT" \
    "wrote ECDSA P-256 CA + device cert"
  assert_valid_local_bundle "helper (unrelated CA)" "$CERT_TMP"
  if [ "$(cert_bundle_id "$CERT_TMP")" = "$UNRELATED_ID" ]; then
    fail "helper (unrelated CA) should replace ca.crt"
  else
    pass "helper (unrelated CA) replaced the unrelated CA"
  fi

  run env XH_CENTRAL_CERT_DIR="$CERT_TMP/identity/current" \
    "$REPO/scripts/ensure-central-certs.sh"
  assert_eq "helper refuses identity/ (exit 1)" 1 "$ST"
  assert_contains "helper names identity/ in the refusal" "$OUT" "identity/"
  if [ -e "$CERT_TMP/identity/current/device.key" ]; then
    fail "helper must not write a key into identity/"
  else
    pass "helper did not write into identity/"
  fi

  NOSSL_BIN="$(mktemp -d)"
  for t in dirname mkdir chmod touch mv rm cat; do
    p="$(command -v "$t" 2>/dev/null)" && ln -s "$p" "$NOSSL_BIN/$t"
  done
  EMPTY_CERT="$(mktemp -d)"
  run env PATH="$NOSSL_BIN" XH_CENTRAL_CERT_DIR="$EMPTY_CERT" \
    "$REPO/scripts/ensure-central-certs.sh"
  assert_eq "helper without openssl exits 1" 1 "$ST"
  assert_contains "helper without openssl names openssl" "$OUT" "openssl not found"
  assert_contains "helper without openssl says nothing was written" "$OUT" \
    "nothing was written"
  if [ -e "$EMPTY_CERT/device.crt" ] || [ -e "$EMPTY_CERT/device.key" ] \
    || [ -e "$EMPTY_CERT/ca.crt" ]; then
    fail "helper without openssl must not write a half bundle"
  else
    pass "helper without openssl left the empty dir empty"
  fi

  GARBAGE_CERT="$(mktemp -d)"
  printf 'not-a-cert\n' >"$GARBAGE_CERT/device.crt"
  printf 'not-a-key\n' >"$GARBAGE_CERT/device.key"
  printf 'not-a-ca\n' >"$GARBAGE_CERT/ca.crt"
  run env PATH="$NOSSL_BIN" XH_CENTRAL_CERT_DIR="$GARBAGE_CERT" \
    "$REPO/scripts/ensure-central-certs.sh"
  assert_eq "helper without openssl on garbage exits 1" 1 "$ST"
  assert_eq "helper without openssl left garbage device.crt alone" \
    "not-a-cert" "$(cat "$GARBAGE_CERT/device.crt")"
  assert_eq "helper without openssl left garbage device.key alone" \
    "not-a-key" "$(cat "$GARBAGE_CERT/device.key")"
  assert_eq "helper without openssl left garbage ca.crt alone" \
    "not-a-ca" "$(cat "$GARBAGE_CERT/ca.crt")"
  rm -rf "$NOSSL_BIN" "$EMPTY_CERT" "$GARBAGE_CERT" "$CERT_TMP"
fi

echo "== up.sh: mosquitto ECDSA bundle before compose =="

reset_docker_marker
sb="$(make_sandbox false false false false)"
run "$sb/scripts/up.sh"
assert_eq "up (fresh certs) exits 0" 0 "$ST"
assert_contains "up (fresh certs) writes the bundle" "$OUT" \
  "wrote ECDSA P-256 CA + device cert"
assert_not_contains "up (fresh certs) never prints PRIVATE KEY" "$OUT" \
  "PRIVATE KEY"
assert_valid_local_bundle "up (fresh certs)" "$sb/data/local/central_service"
assert_contains "up (fresh certs) still composes the core plus observer" \
  "$(cat "$DOCKER_MARKER")" "compose up -d --remove-orphans miot_central sidecar ot_host xh_lan_nat"
assert_not_contains "up (fresh certs) compose argv has no xh_mdnsd" \
  "$(cat "$DOCKER_MARKER")" "sidecar xh_vendor"
assert_not_contains "up (fresh certs) compose argv has no central_link service" \
  "$(cat "$DOCKER_MARKER")" "sidecar central_link"
UP_CERT_ID="$(cert_bundle_id "$sb/data/local/central_service")"

reset_docker_marker
run "$sb/scripts/up.sh"
assert_eq "up (good bundle) exits 0" 0 "$ST"
assert_contains "up (good bundle) skips rewrite" "$OUT" "already valid"
assert_not_contains "up (good bundle) does not rewrite" "$OUT" \
  "wrote ECDSA P-256 CA + device cert"
assert_eq "up (good bundle) leaves the files alone" \
  "$UP_CERT_ID" "$(cert_bundle_id "$sb/data/local/central_service")"
assert_contains "up (good bundle) still composes the core plus observer" \
  "$(cat "$DOCKER_MARKER")" "compose up -d --remove-orphans miot_central sidecar ot_host xh_lan_nat"
assert_not_contains "up (good bundle) compose argv has no xh_mdnsd" \
  "$(cat "$DOCKER_MARKER")" "sidecar xh_vendor"
assert_not_contains "up (good bundle) compose argv has no central_link service" \
  "$(cat "$DOCKER_MARKER")" "sidecar central_link"
rm -rf "$sb"

reset_docker_marker
sb="$(make_sandbox false false false false)"
write_rsa_ecdsa_mismatch "$sb/data/local/central_service"
run "$sb/scripts/up.sh"
assert_eq "up (RSA/ECDSA mix) exits 0" 0 "$ST"
assert_contains "up (RSA/ECDSA mix) rewrites the bundle" "$OUT" \
  "wrote ECDSA P-256 CA + device cert"
assert_valid_local_bundle "up (RSA/ECDSA mix)" "$sb/data/local/central_service"
assert_contains "up (RSA/ECDSA mix) still composes the core plus observer" \
  "$(cat "$DOCKER_MARKER")" "compose up -d --remove-orphans miot_central sidecar ot_host xh_lan_nat"
assert_not_contains "up (RSA/ECDSA mix) compose argv has no xh_mdnsd" \
  "$(cat "$DOCKER_MARKER")" "sidecar xh_vendor"
assert_not_contains "up (RSA/ECDSA mix) compose argv has no central_link service" \
  "$(cat "$DOCKER_MARKER")" "sidecar central_link"
rm -rf "$sb"

# openssl is checked after role-policy, so a missing binary is a clear exit 1
# with the dest left alone — not a half PEM tree and not compose up.
NOSSL_BIN="$(mktemp -d)"
for t in dirname mkdir chmod touch mv rm cat sed grep python3; do
  p="$(command -v "$t" 2>/dev/null)" && ln -s "$p" "$NOSSL_BIN/$t"
done
cp "$FAKE_BIN/docker" "$NOSSL_BIN/docker"

reset_docker_marker
sb="$(make_sandbox false false false false)"
mkdir -p "$sb/data/local/central_service"
printf 'not-a-cert\n' >"$sb/data/local/central_service/device.crt"
printf 'not-a-key\n' >"$sb/data/local/central_service/device.key"
printf 'not-a-ca\n' >"$sb/data/local/central_service/ca.crt"
run env PATH="$NOSSL_BIN" "$sb/scripts/up.sh"
assert_eq "up without openssl exits 1, not the shell's 127" 1 "$ST"
assert_contains "up without openssl names openssl" "$OUT" "openssl not found"
assert_contains "up without openssl names the cert dir" "$OUT" "central_service"
assert_contains "up without openssl says nothing was started" "$OUT" \
  "nothing was started"
assert_not_contains "up without openssl never composes up" \
  "$(cat "$DOCKER_MARKER")" "compose up"
assert_eq "up without openssl left the dest device.crt alone" \
  "not-a-cert" "$(cat "$sb/data/local/central_service/device.crt")"
assert_eq "up without openssl left the dest device.key alone" \
  "not-a-key" "$(cat "$sb/data/local/central_service/device.key")"
assert_eq "up without openssl left the dest ca.crt alone" \
  "not-a-ca" "$(cat "$sb/data/local/central_service/ca.crt")"
# role-policy is the step before this check, so it is written; compose is not.
if [ -f "$sb/data/local/role-policy" ]; then
  pass "up without openssl still wrote role-policy"
else
  fail "up without openssl should still write role-policy (certs are later)"
fi
rm -rf "$NOSSL_BIN" "$sb"

# ===========================================================================
echo "== clean.sh =="

reset_docker_marker
sb="$(make_sandbox false false false false)"
run "$sb/scripts/clean.sh"
assert_eq "clean exits 0" 0 "$ST"
CALLS="$(cat "$DOCKER_MARKER")"
assert_contains "clean force-removes leftover xiaomihub_lan" "$CALLS" "rm -f xiaomihub_lan"
assert_contains "clean force-removes leftover xiaomihub_luci_shim" "$CALLS" "xiaomihub_luci_shim"
assert_contains "clean force-removes leftover xh_mdns_observer" "$CALLS" "xh_mdns_observer"
assert_contains "clean force-removes leftover xh_mdnsd" "$CALLS" "xh_mdnsd"
assert_contains "clean force-removes leftover xh_miio_bt" "$CALLS" "xh_miio_bt"
assert_contains "clean force-removes leftover xh_vendor" "$CALLS" "xiaomihub_luci_shim xh_vendor"
assert_not_contains "clean leftover list does not reap live ot_host" "$CALLS" "xiaomihub_ot_host"
assert_not_contains "clean never docker-stops sidecar" "$CALLS" "stop sidecar"
assert_not_contains "clean never composes lan up" "$CALLS" "--profile lan up"
assert_not_contains "clean never uses profile lan" "$CALLS" "--profile lan"
rm -rf "$sb"

# ===========================================================================
echo "== clean.sh hardening (docker failing or absent) =="

# Daemon down: every docker call fails. clean must explain itself and exit 0
# instead of set -e aborting inside up.sh — and it must never reach compose up.
FAILING_BIN="$(mktemp -d)"
FAILING_MARKER="$FAILING_BIN/docker.calls"
: >"$FAILING_MARKER"
cat >"$FAILING_BIN/docker" <<EOF
#!/bin/sh
echo "\$*" >> "$FAILING_MARKER"
echo "Cannot connect to the Docker daemon" >&2
exit 1
EOF
chmod +x "$FAILING_BIN/docker"

sb="$(make_sandbox false false false false)"
run env PATH="$FAILING_BIN:$PATH" "$sb/scripts/clean.sh"
assert_eq "clean exits 0 when docker daemon is down" 0 "$ST"
assert_contains "clean names the unreachable daemon" "$OUT" "docker unreachable"
assert_contains "clean (daemon down) says nothing to clean" "$OUT" "nothing to clean"
assert_not_contains "clean (daemon down) never composes up" "$(cat "$FAILING_MARKER")" "compose up"
assert_not_contains "clean (daemon down) never claims the clean happened" "$OUT" "leftover xiaomihub_lan removed"
rm -rf "$FAILING_BIN" "$sb"

# docker absent from PATH entirely: build a minimal PATH holding only dirname
# (the one external tool clean.sh needs before its docker check, no docker
# anywhere) so `command -v docker` truly fails.
NODOCKER_BIN="$(mktemp -d)"
ln -s "$(command -v dirname)" "$NODOCKER_BIN/dirname"

sb="$(make_sandbox false false false false)"
run env PATH="$NODOCKER_BIN" "$sb/scripts/clean.sh"
assert_eq "clean exits 0 without docker" 0 "$ST"
assert_contains "clean names missing docker" "$OUT" "docker not installed"
assert_contains "clean (no docker) says nothing to clean" "$OUT" "nothing to clean"
assert_not_contains "clean (no docker) does not claim unreachable" "$OUT" "docker unreachable"
assert_not_contains "clean (no docker) never claims the clean happened" "$OUT" "leftover xiaomihub_lan removed"
rm -rf "$NODOCKER_BIN" "$sb"

# ===========================================================================
echo "== clean.sh: a failed up.sh used to skip the LAN teardown entirely =="

# clean.sh runs up.sh and then xh_stop_lan under `set -eu`, so every way up.sh
# exits non-zero aborted this script before the teardown — and the teardown is
# the half `xh clean` does that `xh up` does not. The LAN plane was left running
# by the one command whose job is to remove it.
#
# The vendor rootfs missing is the reachable spelling: central_docker.tar is not
# in git, so this is the state of a fresh checkout. make_sandbox creates an empty
# one; removing it puts up.sh on its "copy it into $ROOT first" branch (exit 1)
# after the docker/python3 preflights have passed.
reset_docker_marker
sb="$(make_sandbox false false false false)"
rm -f "$sb/central_docker.tar"
run env FAKE_IMAGE_MISSING=1 "$sb/scripts/clean.sh"
CALLS="$(cat "$DOCKER_MARKER")"
assert_eq "clean keeps up.sh's exit status when image and rootfs are missing" 1 "$ST"
assert_contains "clean (up failed) still removes leftover xiaomihub_lan" "$CALLS" \
  "rm -f xiaomihub_lan"
assert_contains "clean (up failed) removes the old split unit names" "$CALLS" \
  "xiaomihub_miio_lan"
assert_contains "clean (up failed) force-removes leftover xiaomihub_luci_shim" \
  "$CALLS" "xiaomihub_luci_shim"
assert_contains "clean (up failed) force-removes leftover xh_mdns_observer" \
  "$CALLS" "xh_mdns_observer"
assert_contains "clean (up failed) force-removes leftover xh_mdnsd" "$CALLS" "xh_mdnsd"
assert_contains "clean (up failed) force-removes leftover xh_miio_bt" "$CALLS" "xh_miio_bt"
assert_contains "clean (up failed) force-removes leftover xh_vendor" "$CALLS" \
  "xiaomihub_luci_shim xh_vendor"
assert_not_contains "clean (up failed) does not reap live ot_host" "$CALLS" \
  "xiaomihub_ot_host"
assert_contains "clean (up failed) says the teardown happened" "$OUT" \
  "leftover LAN containers removed"
assert_contains "clean (up failed) names up.sh's failure" "$OUT" "up.sh failed (exit 1)"
assert_contains "clean (up failed) does not claim the core units are up" "$OUT" \
  "may not be running"
# The teardown can only ever move the LAN plane toward off: stop and rm are the
# only verbs, and no branch of clean.sh composes the profile up.
assert_not_contains "clean (up failed) never composes lan up" "$CALLS" "--profile lan up"
assert_not_contains "clean (up failed) never composes anything up" "$CALLS" "compose up"
assert_not_contains "clean (up failed) never claims plain success" "$OUT" \
  "miot_central + sidecar + ot_host + xh_lan_nat (LAN disarmed, leftover xiaomihub_lan removed)"
rm -rf "$sb"

# A second, independent way for up.sh to fail, so the assertion above is about
# the teardown and not about that one branch: inventory.json left behind as a
# directory by an earlier docker run.
reset_docker_marker
sb="$(make_sandbox false false false false)"
mkdir -p "$sb/inventory.json"
run "$sb/scripts/clean.sh"
CALLS="$(cat "$DOCKER_MARKER")"
assert_eq "clean keeps up.sh's status for a directory inventory.json" 1 "$ST"
assert_contains "clean (inventory.json dir) still removes leftover xiaomihub_lan" \
  "$CALLS" "rm -f xiaomihub_lan"
assert_contains "clean (inventory.json dir) names up.sh's failure" "$OUT" "up.sh failed (exit 1)"
assert_not_contains "clean (inventory.json dir) never composes up" "$CALLS" "compose up"
rm -rf "$sb"

# The success path is unchanged: the core four come up, the profile is torn
# down, and the line that names all four is printed exactly as before.
reset_docker_marker
sb="$(make_sandbox false false false false)"
run "$sb/scripts/clean.sh"
assert_eq "clean still exits 0 when up.sh succeeds" 0 "$ST"
assert_contains "clean (up ok) prints the success line" "$OUT" \
  "clean: miot_central + sidecar + ot_host + xh_lan_nat (LAN disarmed, leftover xiaomihub_lan removed)"
assert_not_contains "clean (up ok) says nothing about a failed up" "$OUT" "up.sh failed"
rm -rf "$sb"

# ===========================================================================
echo "== clean.sh: no argv was read, so a help word tore the LAN plane down =="

# The same hole as up.sh, one layer worse: clean.sh runs up.sh and then
# xh_stop_lan, so `xh clean --help` brought the core three up *and* stopped and
# removed xiaomihub_lan — out of the word that means "do nothing yet".
reset_docker_marker
sb="$(make_sandbox false false false false)"
run "$sb/scripts/clean.sh" --help
assert_eq "clean --help exit 0" 0 "$ST"
assert_contains "clean --help prints usage" "$OUT" "usage: xh clean"
assert_eq "clean --help calls docker not at all" "" "$(cat "$DOCKER_MARKER")"
assert_not_contains "clean --help never claims the clean happened" "$OUT" \
  "leftover xiaomihub_lan removed"
rm -rf "$sb"

reset_docker_marker
sb="$(make_sandbox false false false false)"
run "$sb/scripts/clean.sh" bogus
assert_eq "clean [bogus] exit 2" 2 "$ST"
assert_contains "clean [bogus] names the argument" "$OUT" "unexpected argument 'bogus'"
assert_eq "clean [bogus] calls docker not at all" "" "$(cat "$DOCKER_MARKER")"
rm -rf "$sb"

# And the blank word up.sh's guard could not see either: `xh clean ""` brought
# the core three up and took the LAN plane down.
reset_docker_marker
sb="$(make_sandbox false false false false)"
run "$sb/scripts/clean.sh" ""
assert_eq "clean [blank] exit 2" 2 "$ST"
assert_contains "clean [blank] names the argument" "$OUT" "unexpected argument ''"
assert_eq "clean [blank] calls docker not at all" "" "$(cat "$DOCKER_MARKER")"
rm -rf "$sb"

# ===========================================================================
# gw_runlevel.local against a fake perp tree via the GW_* overrides.
# ===========================================================================
echo "== gw_runlevel.local (fake perp) =="

GW="$REPO/scripts/gw_runlevel.local"
ALL_SVCS="basegw_service monitor_service centralctl_service autowebconfig_nginx
hotdatasync_secondary filesync_secondary central_service lan_service
automation_service lightgroup_service filesync_primary hotdatasync_primary
appmsg_service mosquitto bt_service ot_service othook_service http_service
miio_auto_ota bridge_service devinfo_service autolocal_service
autowebconfig_service proxy_service fds_backup_service
autowebconfig_nginx_secondary stunnel_server rsync_daemon"

# make_gw_env -> sets GWD and exports the GW_* overrides
make_gw_env() {
  GWD="$(mktemp -d)"
  for s in $ALL_SVCS; do
    mkdir -p "$GWD/perp/$s"
  done
  cat >"$GWD/perphup" <<EOF
#!/bin/sh
echo hup >> "$GWD/perphup.calls"
exit 0
EOF
  chmod +x "$GWD/perphup"
  : >"$GWD/proc_tcp" # no :D432 -> OT down
  export GW_PERP_BASE="$GWD/perp"
  export GW_POLICY="$GWD/role-policy"
  export GW_DINFO="$GWD/identity/dinfo.json"
  export GW_ROLEFILE="$GWD/gw_role"
  export GW_PROD_SEEN="$GWD/production-central.seen"
  export GW_PRIMARY_BLOCKED="$GWD/primary-blocked"
  export GW_PERPHUP="$GWD/perphup"
  export GW_PROC_TCP="$GWD/proc_tcp"
  export GW_DATA_ROOT="$GWD/data"
  export GW_SIDECAR_PLANE="$GWD/central-sidecar"
  printf '%s 192.168.1.202\n' "$(date +%s)" >"$GW_PROD_SEEN"
}

clear_gw_env() {
  unset GW_PERP_BASE GW_POLICY GW_DINFO GW_ROLEFILE GW_PROD_SEEN \
    GW_PRIMARY_BLOCKED GW_PERPHUP GW_PROC_TCP GW_DATA_ROOT GW_SIDECAR_PLANE
  rm -rf "$GWD"
}

write_gw_dinfo() { # <did>  (JSON string form: "did": "…")
  mkdir -p "$GWD/identity"
  printf '{"did": "%s", "model": "xiaomi.router.rd08"}\n' "$1" >"$GWD/identity/dinfo.json"
}

write_gw_dinfo_num() { # <did>  (bare JSON number form: "did": …)
  mkdir -p "$GWD/identity"
  printf '{"did": %s, "model": "xiaomi.router.rd08"}\n' "$1" >"$GWD/identity/dinfo.json"
}

sticky() { # <svc> -> on/off
  if [ -k "$GWD/perp/$1" ]; then echo on; else echo off; fi
}

role() { cat "$GWD/gw_role" 2>/dev/null; }

# ---- empty identity stays unbind --------------------------------------------
make_gw_env
run sh "$GW" -s auto
assert_eq "gw auto (empty identity) exits 0" 0 "$ST"
assert_eq "gw auto (empty identity) role" "unbind" "$(role)"
assert_contains "gw auto explains unbind" "$OUT" "unbind"
assert_eq "gw unbind: basegw_service on" "on" "$(sticky basegw_service)"
assert_eq "gw unbind: central_service off" "off" "$(sticky central_service)"
assert_eq "gw unbind: mosquitto off" "off" "$(sticky mosquitto)"
assert_eq "gw unbind: bt_service off" "off" "$(sticky bt_service)"
assert_eq "gw unbind: ot_service off (no :D432)" "off" "$(sticky ot_service)"
assert_eq "gw unbind (empty identity): othook_service off" \
  "off" "$(sticky othook_service)"
assert_eq "gw unbind (empty identity): miio_auto_ota off" \
  "off" "$(sticky miio_auto_ota)"
if [ -s "$GWD/perphup.calls" ]; then pass "gw called perphup"; else fail "gw should call perphup"; fi
clear_gw_env

# ---- production DID is refused even with ALLOW_SECONDARY=1 ------------------
make_gw_env
write_gw_dinfo 100000001
printf 'PROD_DID=100000001\nPROD_HOST=192.168.1.202\nALLOW_SECONDARY=1\n' >"$GWD/role-policy"
run sh "$GW" -s auto
assert_eq "gw refuses production DID: role stays unbind" "unbind" "$(role)"
assert_eq "gw refuses production DID: no secondary sync" "off" "$(sticky hotdatasync_secondary)"
clear_gw_env

# ---- production DID as bare JSON number is refused too -----------------------
make_gw_env
write_gw_dinfo_num 100000001
printf 'PROD_DID=100000001\nPROD_HOST=192.168.1.202\nALLOW_SECONDARY=1\n' >"$GWD/role-policy"
run sh "$GW" -s auto
assert_eq "gw refuses numeric production DID: role stays unbind" "unbind" "$(role)"
assert_eq "gw refuses numeric production DID: no secondary sync" "off" "$(sticky hotdatasync_secondary)"
clear_gw_env

# ---- an aliased production DID is refused too --------------------------------
# dinfo.json is written by whatever last touched the router, and miio reads the
# did as a number: "0100000001" and "+100000001" are the production hub. A
# string compare against PROD_DID let both start the secondary services under
# the live identity.
for alias in 0100000001 +100000001 ' 100000001 '; do
  make_gw_env
  write_gw_dinfo "$alias"
  printf 'PROD_DID=100000001\nALLOW_SECONDARY=1\n' >"$GWD/role-policy"
  run sh "$GW" -s auto
  assert_eq "gw refuses aliased production DID [$alias]" "unbind" "$(role)"
  assert_eq "gw refuses aliased production DID [$alias]: no secondary sync" \
    "off" "$(sticky hotdatasync_secondary)"
  clear_gw_env
done

# The policy side can be spelled loosely as well; folding both sides means a
# padded PROD_DID still names the hub it was written to name.
make_gw_env
write_gw_dinfo 100000001
printf 'PROD_DID=0100000001\nALLOW_SECONDARY=1\n' >"$GWD/role-policy"
run sh "$GW" -s auto
assert_eq "gw refuses when the policy spells PROD_DID with a leading zero" \
  "unbind" "$(role)"
clear_gw_env

# ---- a PROD_DID this fold cannot canonicalize is refused, not compared ------
# identity_ready() already refuses a *dinfo* did that norm_did cannot fold, on
# the grounds that the compare would otherwise answer about a string. The other
# side of that same compare had no such guard, and it is the side that says
# what must not run: PROD_DID is only ever the right-hand side, so a value the
# fold cannot canonicalize matches nothing — and matching nothing is exactly
# "there is no production DID to refuse". So `PROD_DID=bogus` with
# ALLOW_SECONDARY=1 started the secondary services under the live gateway's
# 100000001, reported as exit 0, while a *blank* PROD_DID on the line above
# refused it correctly. Present-but-unusable is the same policy as
# present-but-empty and now gets the same fallback to the built-in DID.
#
# One line of hub.yaml reaches it: scripts/up.sh writes this key from
# production.did through a charset strip, and role-policy is also hand-editable
# and can be older than the up.sh that wrote it.
for badpolicy in bogus 100-000-001 100.000.001 "$(printf '\xef\xbc\x98\xef\xbc\x96')" -100000001; do
  for shell in sh bash; do
    make_gw_env
    write_gw_dinfo 100000001
    printf 'PROD_DID=%s\nALLOW_SECONDARY=1\n' "$badpolicy" >"$GWD/role-policy"
    run "$shell" "$GW" -s auto
    assert_eq "gw ($shell) refuses production for PROD_DID [$badpolicy]" \
      "unbind" "$(role)"
    assert_eq "gw ($shell) starts no secondary sync for PROD_DID [$badpolicy]" \
      "off" "$(sticky hotdatasync_secondary)"
    assert_contains "gw ($shell) names the unusable PROD_DID [$badpolicy]" "$OUT" \
      "PROD_DID in"
    assert_contains "gw ($shell) names the DID it refuses instead [$badpolicy]" \
      "$OUT" "100000001"
    clear_gw_env
  done
done

# The fallback must not over-refuse: an ordinary non-production identity still
# reaches bind, and the message is said once per run rather than once per
# load_policy call.
make_gw_env
write_gw_dinfo 1990000423
printf 'PROD_DID=bogus\nALLOW_SECONDARY=1\n' >"$GWD/role-policy"
run sh "$GW" -s auto
assert_eq "gw still applies bind for a non-production did" "bind" "$(role)"
assert_eq "gw says the PROD_DID line once" "1" \
  "$(printf '%s\n' "$OUT" | grep -c 'PROD_DID in')"
clear_gw_env

# A usable PROD_DID that is simply a *different* number stays in force.
make_gw_env
write_gw_dinfo 555000111
printf 'PROD_DID=555000111\nALLOW_SECONDARY=1\n' >"$GWD/role-policy"
run sh "$GW" -s auto
assert_eq "gw refuses the configured non-default PROD_DID" "unbind" "$(role)"
assert_not_contains "gw says nothing about a usable PROD_DID" "$OUT" "PROD_DID in"
clear_gw_env

# Folding must not swallow a different number that merely looks similar.
make_gw_env
write_gw_dinfo 1000000010
printf 'PROD_DID=100000001\nALLOW_SECONDARY=1\n' >"$GWD/role-policy"
run sh "$GW" -s auto
assert_eq "gw does not over-refuse a did with a trailing digit" \
  "bind" "$(role)"
clear_gw_env

# ---- a did this fold cannot canonicalize is refused, not compared -----------
# norm_did is sed, and sed cannot fold what int() folds. A did written in
# non-ascii decimal digits is an ordinary number by the time miio sends it,
# and lib/identity_store.py refuses those by name — but norm_did leaves them
# byte for byte, so the compare answered "not production" about a spelling it
# had never actually canonicalized. This init has no python3 to ask, so the
# answer is to stay unbind. The values here are deliberately not the
# production number: what is under test is that an unfoldable did fails
# closed at all, whichever number it spells.
for unfoldable in "$(printf '\xef\xbc\x91\xef\xbc\x92\xef\xbc\x93\xef\xbc\x94\xef\xbc\x95')" \
                  "$(printf '\xd9\xa1\xd9\xa2\xd9\xa3')" "12345x" "-12345" "+"; do
  for shell in sh bash; do
    make_gw_env
    write_gw_dinfo "$unfoldable"
    printf 'PROD_DID=100000001\nALLOW_SECONDARY=1\n' >"$GWD/role-policy"
    run "$shell" "$GW" -s auto
    assert_eq "gw ($shell) stays unbind for an unfoldable did" "unbind" "$(role)"
    assert_eq "gw ($shell) starts no secondary sync for an unfoldable did" \
      "off" "$(sticky hotdatasync_secondary)"
    clear_gw_env
  done
done

# And an ordinary ascii did still reaches bind under both shells, so the
# guard refuses more and not everything.
for shell in sh bash; do
  make_gw_env
  write_gw_dinfo 1990000423
  printf 'PROD_DID=100000001\nALLOW_SECONDARY=1\n' >"$GWD/role-policy"
  run "$shell" "$GW" -s auto
  assert_eq "gw ($shell) still accepts a plain did into bind" "bind" "$(role)"
  clear_gw_env
done

# ---- a dinfo.json naming "did" twice is refused, not read greedily ----------
# `.*"did"` is greedy, so identity_did() anchored on the *last* occurrence in a
# line while json.load() — how xh_dinfo_did in scripts/lib.sh and
# lib/identity_store.py read the same file — answers with the top-level key. The
# two disagreed in the one direction this init must never fail in: measured on
# the tree before this,
#
#   {"did": "100000001", "extra": {"did": "1"}}
#
# read as the production DID to every python reader and as `1` here, so `1` was
# what norm_did folded and compared against PROD_DID. It did not match, so
# identity_ready() said ready and can_secondary() started the secondary services
# under the live gateway's own identity.
#
# There is no occurrence that would be right to pick — duplicate keys at one
# level are last-wins to json.load() and a nested key is not a did at all — so
# the file is refused. "Stay unbind" is this script's safe answer.
write_gw_dinfo_raw() { # <raw json bytes>
  mkdir -p "$GWD/identity"
  printf '%s' "$1" >"$GWD/identity/dinfo.json"
}
for shell in sh bash; do
  # The production DID top-level with a decoy nested one: the case that used to
  # promote. Named separately from the others because it is the fail-open one.
  make_gw_env
  write_gw_dinfo_raw '{"did": "100000001", "extra": {"did": "1"}}'
  printf 'PROD_DID=100000001\nALLOW_SECONDARY=1\n' >"$GWD/role-policy"
  run "$shell" "$GW" -s auto
  assert_eq "gw ($shell) refuses a dinfo whose nested \"did\" masks production" \
    "unbind" "$(role)"
  assert_eq "gw ($shell) starts no secondary sync for a masked production did" \
    "off" "$(sticky hotdatasync_secondary)"
  clear_gw_env

  # The rest of the shapes that name the key twice, with a non-production did so
  # what is under test is the refusal itself rather than the DID compare.
  for twice in '{"extra": {"did": "1"}, "did": "1990000423"}' \
               '{"did": "1990000423", "did": "1"}' \
               '{"did": 1990000423, "leaf": {"did": 7}}'; do
    make_gw_env
    write_gw_dinfo_raw "$twice"
    printf 'PROD_DID=100000001\nALLOW_SECONDARY=1\n' >"$GWD/role-policy"
    run "$shell" "$GW" -s auto
    assert_eq "gw ($shell) stays unbind for a dinfo naming \"did\" twice [$twice]" \
      "unbind" "$(role)"
    clear_gw_env
  done

  # One key is still read, in every shape a real dinfo.json comes in: the string
  # form, the bare number form, and the pretty-printed form with the key on its
  # own line. The count is per file and not per line, so a nested *other* key
  # must not cost the read either.
  # The last two are the shapes the counter must NOT read as two keys: `"did":`
  # is a key and nothing else in valid JSON, because the same text inside a
  # string value has its closing quote escaped (`\"did\":`) and a longer key
  # ending in the same letters has no quote before them. A refusal there would be
  # this guard over-refusing a file lib/identity_store.py wrote.
  for once in '{"did": "1990000423", "model": "m"}' \
              '{"did": 1990000423, "model": "m"}' \
              '{
  "did": "1990000423",
  "model": "m"
}' \
              '{"did": "1990000423", "leaf": {"mac": "aa:bb:cc:dd:ee:01"}}' \
              '{"note": "my \"did\": 5", "did": "1990000423"}' \
              '{"parent_did": 7, "did": "1990000423"}'; do
    make_gw_env
    write_gw_dinfo_raw "$once"
    printf 'PROD_DID=100000001\nALLOW_SECONDARY=1\n' >"$GWD/role-policy"
    run "$shell" "$GW" -s auto
    assert_eq "gw ($shell) still reads a dinfo naming \"did\" once [$once]" \
      "bind" "$(role)"
    clear_gw_env
  done

  # And the refusal still applies to the production DID in each of those single
  # shapes, so the counter did not become the whole guard.
  make_gw_env
  write_gw_dinfo_raw '{"did": 100000001, "model": "m"}'
  printf 'PROD_DID=100000001\nALLOW_SECONDARY=1\n' >"$GWD/role-policy"
  run "$shell" "$GW" -s auto
  assert_eq "gw ($shell) still refuses production named once as a number" \
    "unbind" "$(role)"
  clear_gw_env
done

# ---- a policy that does not name PROD_DID still refuses production ----------
# PROD_DID is the opposite kind of key from the gates. A gate that is absent
# means "not permitted"; PROD_DID absent used to mean "nothing to refuse", so
# the one identity this init exists to stay away from read as ready. Three
# ways to get there, all of them ordinary: up.sh never ran, /data was wiped,
# or hub.yaml has `production.did:` with no value (hubconf returns "" for a
# present-but-empty key, and up.sh wrote that through verbatim).
make_gw_env
write_gw_dinfo 100000001
printf 'ALLOW_SECONDARY=1\n' >"$GWD/role-policy"
run sh "$GW" -s auto
assert_eq "gw refuses production DID with no PROD_DID in the policy" \
  "unbind" "$(role)"
assert_eq "gw refuses production DID with no PROD_DID: no secondary sync" \
  "off" "$(sticky hotdatasync_secondary)"
clear_gw_env

make_gw_env
write_gw_dinfo 100000001
printf 'PROD_DID=\nALLOW_SECONDARY=1\n' >"$GWD/role-policy"
run sh "$GW" -s auto
assert_eq "gw refuses production DID with an empty PROD_DID" "unbind" "$(role)"
clear_gw_env

# No role-policy file at all: the gates are off, so nothing starts anyway, but
# the refusal has to be the reason rather than a coincidence.
make_gw_env
write_gw_dinfo 100000001
rm -f "$GWD/role-policy"
run sh "$GW" -s auto
assert_eq "gw refuses production DID with no role-policy at all" "unbind" "$(role)"
clear_gw_env

# The default must not over-refuse: a non-production identity is still allowed
# to enter bind when the policy omits PROD_DID.
make_gw_env
write_gw_dinfo 123456789
printf 'ALLOW_SECONDARY=1\n' >"$GWD/role-policy"
run sh "$GW" -s auto
assert_eq "gw still allows a non-production did with no PROD_DID" \
  "bind" "$(role)"
clear_gw_env

# An explicit PROD_DID still wins over the built-in default, so a deployment
# that names a different hub is not silently pinned to the checked-in one.
make_gw_env
write_gw_dinfo 555000111
printf 'PROD_DID=555000111\nALLOW_SECONDARY=1\n' >"$GWD/role-policy"
run sh "$GW" -s auto
assert_eq "gw honours a PROD_DID the policy does name" "unbind" "$(role)"
clear_gw_env

# ---- numeric non-production did counts as identity (was misread as empty) ----
make_gw_env
write_gw_dinfo_num 111222333
printf 'PROD_DID=100000001\nALLOW_SECONDARY=1\n' >"$GWD/role-policy"
run sh "$GW" -s auto
assert_eq "gw numeric did enters bind" "bind" "$(role)"
assert_eq "gw numeric did: hotdatasync_secondary stays off before callback" \
  "off" "$(sticky hotdatasync_secondary)"
clear_gw_env

# ---- non-production identity + heartbeat -> bind, never sync yet ------------
make_gw_env
write_gw_dinfo 111222333
printf 'PROD_DID=100000001\nALLOW_SECONDARY=1\n' >"$GWD/role-policy"
run sh "$GW" -s auto
assert_eq "gw auto role is bind" "bind" "$(role)"
assert_eq "gw bind: hotdatasync_secondary off" "off" "$(sticky hotdatasync_secondary)"
assert_eq "gw bind: central_service on" "on" "$(sticky central_service)"
assert_eq "gw bind: mosquitto off" "off" "$(sticky mosquitto)"
clear_gw_env

# ---- production heartbeat is mandatory and exact ----------------------------
for heartbeat_case in missing stale wrong-host malformed; do
  make_gw_env
  write_gw_dinfo 111222333
  printf 'PROD_DID=100000001\nPROD_HOST=192.168.1.202\nALLOW_SECONDARY=1\n' \
    >"$GWD/role-policy"
  case "$heartbeat_case" in
    missing) rm -f "$GW_PROD_SEEN" ;;
    stale) printf '%s 192.168.1.202\n' "$(( $(date +%s) - 100 ))" >"$GW_PROD_SEEN" ;;
    wrong-host) printf '%s 192.168.1.203\n' "$(date +%s)" >"$GW_PROD_SEEN" ;;
    malformed) printf 'not-a-time 192.168.1.202 extra\n' >"$GW_PROD_SEEN" ;;
  esac
  run sh "$GW" -s auto
  assert_eq "gw auto heartbeat $heartbeat_case fails closed" "unbind" "$(role)"
  assert_eq "gw auto heartbeat $heartbeat_case keeps central off" \
    "off" "$(sticky central_service)"
  assert_eq "gw auto heartbeat $heartbeat_case keeps sync off" \
    "off" "$(sticky filesync_secondary)"
  run sh "$GW" -s secondary
  assert_eq "gw secondary heartbeat $heartbeat_case is refused" "unbind" "$(role)"
  clear_gw_env
done

# ---- auto boots bind; election callback is what selects primary/secondary ---
make_gw_env
write_gw_dinfo 111222333
printf 'PROD_DID=100000001\nALLOW_PRIMARY=1\nMQTT_LAN=1\nALLOW_SECONDARY=1\n' \
  >"$GWD/role-policy"
run sh "$GW" -s auto
assert_eq "gw auto (empty role) boots bind" "bind" "$(role)"
assert_contains "gw auto (empty role) names vendor election wait" "$OUT" \
  "waiting for vendor election"
assert_eq "gw auto (empty role): central_service on" \
  "on" "$(sticky central_service)"
assert_eq "gw auto (empty role): filesync_secondary off" \
  "off" "$(sticky filesync_secondary)"
assert_eq "gw auto (empty role): filesync_primary off" \
  "off" "$(sticky filesync_primary)"
run sh "$GW" -s primary
assert_eq "gw -s primary (ALLOW_PRIMARY=1) role" "primary" "$(role)"
assert_eq "gw -s primary: filesync_primary off" "off" "$(sticky filesync_primary)"
run sh "$GW" -s auto
assert_eq "gw auto keeps election primary" "primary" "$(role)"
clear_gw_env

# ---- vendor/basegw `-s unbind` always matches the production unbind level ---
# A ready identity and permissive policy do not reinterpret it as secondary:
# doing that used to start sync before the vendor election accepted this hub.
make_gw_env
write_gw_dinfo 111222333
printf 'PROD_DID=100000001\nALLOW_PRIMARY=1\nMQTT_LAN=1\nALLOW_SECONDARY=1\n' \
  >"$GWD/role-policy"
run sh "$GW" -s unbind
assert_eq "gw -s unbind (identity ready) exits 0" 0 "$ST"
assert_eq "gw -s unbind (identity ready) role" "unbind" "$(role)"
assert_not_contains "gw -s unbind (identity ready) is not mapped" \
  "$OUT" "mapped to secondary"
assert_eq "gw -s unbind (identity ready): central_service off" \
  "off" "$(sticky central_service)"
assert_eq "gw -s unbind (identity ready): filesync_secondary off" \
  "off" "$(sticky filesync_secondary)"
assert_eq "gw -s unbind (identity ready): filesync_primary off" \
  "off" "$(sticky filesync_primary)"
assert_eq "gw -s unbind (identity ready): mosquitto off" \
  "off" "$(sticky mosquitto)"
assert_eq "gw -s unbind (identity ready): othook_service on" \
  "on" "$(sticky othook_service)"
assert_eq "gw -s unbind (identity ready): miio_auto_ota on" \
  "on" "$(sticky miio_auto_ota)"
clear_gw_env

# Empty identity is still a real unbind: no 中枢. Same live policy as the
# identity-ready case above — ALLOW_PRIMARY=1 is not a stand-in for a DID.
make_gw_env
printf 'PROD_DID=100000001\nALLOW_PRIMARY=1\nMQTT_LAN=1\nALLOW_SECONDARY=1\n' \
  >"$GWD/role-policy"
run sh "$GW" -s unbind
assert_eq "gw -s unbind (empty identity) exits 0" 0 "$ST"
assert_eq "gw -s unbind (empty identity) role" "unbind" "$(role)"
assert_not_contains "gw -s unbind (empty identity) does not map to secondary" \
  "$OUT" "lost-election unbind mapped to secondary"
assert_eq "gw -s unbind (empty identity): central_service off" \
  "off" "$(sticky central_service)"
assert_eq "gw -s unbind (empty identity): mosquitto off" \
  "off" "$(sticky mosquitto)"
assert_eq "gw -s unbind (empty identity): othook_service off" \
  "off" "$(sticky othook_service)"
assert_eq "gw -s unbind (empty identity): miio_auto_ota off" \
  "off" "$(sticky miio_auto_ota)"
clear_gw_env

# Vendor strings also include `gw_runlevel -s bind`. This is the official
# bootstrap/election set: central_service on, synchronization still off.
make_gw_env
write_gw_dinfo 111222333
printf 'PROD_DID=100000001\nALLOW_PRIMARY=1\nMQTT_LAN=1\nALLOW_SECONDARY=1\n' \
  >"$GWD/role-policy"
run sh "$GW" -s bind
assert_eq "gw -s bind (identity ready) exits 0" 0 "$ST"
assert_eq "gw -s bind (identity ready) role" "bind" "$(role)"
assert_contains "gw -s bind (identity ready) names bootstrap" \
  "$OUT" "vendor bootstrap"
assert_eq "gw -s bind (identity ready): central_service on" \
  "on" "$(sticky central_service)"
assert_eq "gw -s bind (identity ready): filesync_secondary off" \
  "off" "$(sticky filesync_secondary)"
clear_gw_env

make_gw_env
write_gw_dinfo 111222333
printf 'PROD_DID=100000001\nALLOW_PRIMARY=0\nMQTT_LAN=1\nALLOW_SECONDARY=1\n' \
  >"$GWD/role-policy"
run sh "$GW" -s unbind
assert_eq "gw -s unbind (ALLOW_PRIMARY=0) role" "unbind" "$(role)"
assert_not_contains "gw -s unbind (ALLOW_PRIMARY=0) is not mapped" \
  "$OUT" "mapped to secondary"
assert_eq "gw -s unbind (ALLOW_PRIMARY=0): filesync_secondary off" \
  "off" "$(sticky filesync_secondary)"
assert_eq "gw -s unbind (ALLOW_PRIMARY=0): filesync_primary off" \
  "off" "$(sticky filesync_primary)"
clear_gw_env

# ALLOW_SECONDARY=0: vendor unbind must not start filesync onto a live 主.
make_gw_env
write_gw_dinfo 111222333
printf 'PROD_DID=100000001\nALLOW_PRIMARY=1\nMQTT_LAN=1\nALLOW_SECONDARY=0\n' \
  >"$GWD/role-policy"
run sh "$GW" -s unbind
assert_eq "gw -s unbind (ALLOW_SECONDARY=0) role" "unbind" "$(role)"
assert_not_contains "gw -s unbind (ALLOW_SECONDARY=0) never claims a role mapping" \
  "$OUT" "mapped to secondary"
assert_eq "gw -s unbind (ALLOW_SECONDARY=0): filesync_secondary off" \
  "off" "$(sticky filesync_secondary)"
assert_eq "gw -s unbind (ALLOW_SECONDARY=0): central_service off" \
  "off" "$(sticky central_service)"
clear_gw_env

make_gw_env
write_gw_dinfo 111222333
printf 'PROD_DID=100000001\nALLOW_PRIMARY=0\nMQTT_LAN=1\nALLOW_SECONDARY=0\n' \
  >"$GWD/role-policy"
printf 'secondary\n' >"$GWD/gw_role"
run sh "$GW" -s auto
assert_eq "gw auto (secondary gated) role" "unbind" "$(role)"
assert_eq "gw auto (secondary gated): filesync_secondary off" \
  "off" "$(sticky filesync_secondary)"
clear_gw_env

make_gw_env
write_gw_dinfo 111222333
printf 'PROD_DID=100000001\nALLOW_PRIMARY=1\nMQTT_LAN=1\nALLOW_SECONDARY=1\n' \
  >"$GWD/role-policy"
run sh "$GW" -s secondary
assert_eq "gw -s secondary (ALLOW_PRIMARY=1) role" "secondary" "$(role)"
assert_eq "gw -s secondary (ALLOW_PRIMARY=1): filesync_secondary off" \
  "off" "$(sticky filesync_secondary)"
assert_eq "gw -s secondary (ALLOW_PRIMARY=1): filesync_primary off" \
  "off" "$(sticky filesync_primary)"
assert_eq "gw -s secondary (ALLOW_PRIMARY=1): http_service on" \
  "on" "$(sticky http_service)"
assert_eq "gw -s secondary: stunnel_server off" "off" "$(sticky stunnel_server)"
assert_eq "gw -s secondary: rsync_daemon off" "off" "$(sticky rsync_daemon)"
assert_eq "gw -s secondary: hotdatasync_secondary off" \
  "off" "$(sticky hotdatasync_secondary)"
assert_eq "gw -s secondary (MQTT_LAN=1): mosquitto on" "on" "$(sticky mosquitto)"
assert_eq "gw -s secondary (MQTT_LAN=1): autowebconfig_nginx on" \
  "on" "$(sticky autowebconfig_nginx)"
assert_eq "gw -s secondary (MQTT_LAN=1): autowebconfig_nginx_secondary off" \
  "off" "$(sticky autowebconfig_nginx_secondary)"
assert_eq "gw -s secondary: proxy_service on" "on" "$(sticky proxy_service)"
clear_gw_env

# identity ready + ALLOW_SECONDARY=1 + MQTT_LAN=0 + -s secondary: mosquitto off
make_gw_env
write_gw_dinfo 111222333
printf 'PROD_DID=100000001\nALLOW_PRIMARY=1\nMQTT_LAN=0\nALLOW_SECONDARY=1\n' \
  >"$GWD/role-policy"
run sh "$GW" -s secondary
assert_eq "gw -s secondary (MQTT_LAN=0) role" "secondary" "$(role)"
assert_eq "gw -s secondary (MQTT_LAN=0): mosquitto off" "off" "$(sticky mosquitto)"
assert_eq "gw -s secondary (MQTT_LAN=0): filesync_secondary off" \
  "off" "$(sticky filesync_secondary)"
clear_gw_env

# ---- sidecar plane: vendor central components stay off at every level ------
# The marker file is the durable switch: while it exists, central_service /
# centralctl_service / mosquitto are ALWAYS_OFF, whatever the role says —
# MQTT_LAN=1 included. basegw and monitor stay on. Removing the marker
# restores the vendor plane on the next apply.
make_gw_env
write_gw_dinfo 111222333
printf 'PROD_DID=100000001\nALLOW_PRIMARY=1\nMQTT_LAN=1\nALLOW_SECONDARY=1\n' \
  >"$GWD/role-policy"
touch "$GW_SIDECAR_PLANE"
run sh "$GW" -s auto
assert_eq "gw sidecar auto role" "secondary" "$(role)"
assert_eq "gw sidecar: central_service off at secondary" \
  "off" "$(sticky central_service)"
assert_eq "gw sidecar: centralctl_service off at secondary" \
  "off" "$(sticky centralctl_service)"
assert_eq "gw sidecar: mosquitto off despite MQTT_LAN=1" \
  "off" "$(sticky mosquitto)"
assert_eq "gw sidecar: basegw_service stays on" "on" "$(sticky basegw_service)"
assert_eq "gw sidecar: monitor_service stays on" "on" "$(sticky monitor_service)"
assert_eq "gw sidecar: http_service stays on" "on" "$(sticky http_service)"
run sh "$GW" -s bind
assert_eq "gw sidecar bind redirects to secondary" "secondary" "$(role)"
assert_eq "gw sidecar bind keeps central_service off" \
  "off" "$(sticky central_service)"
run sh "$GW" -s unbind
assert_eq "gw sidecar unbind role" "unbind" "$(role)"
assert_eq "gw sidecar unbind keeps centralctl_service off" \
  "off" "$(sticky centralctl_service)"
rm -f "$GW_SIDECAR_PLANE"
run sh "$GW" -s auto
assert_eq "gw marker removed: central_service on again" \
  "on" "$(sticky central_service)"
clear_gw_env

make_gw_env
printf 'PROD_DID=100000001\nALLOW_PRIMARY=1\nMQTT_LAN=1\nALLOW_SECONDARY=1\n' \
  >"$GWD/role-policy"
run sh "$GW" -s bind
assert_eq "gw -s bind (empty identity) exits 0" 0 "$ST"
assert_eq "gw -s bind (empty identity) role" "unbind" "$(role)"
assert_not_contains "gw -s bind (empty identity) does not map to secondary" \
  "$OUT" "lost-election bind mapped to secondary"
assert_eq "gw -s bind (empty identity): central_service off" \
  "off" "$(sticky central_service)"
assert_eq "gw -s bind (empty identity): mosquitto off" \
  "off" "$(sticky mosquitto)"
clear_gw_env

# ---- primary is gated on ALLOW_PRIMARY --------------------------------------
make_gw_env
write_gw_dinfo 111222333
printf 'PROD_DID=100000001\nALLOW_SECONDARY=1\nALLOW_PRIMARY=0\n' >"$GWD/role-policy"
run sh "$GW" -s primary
assert_contains "gw primary refusal message" "$OUT" "primary election refused"
assert_eq "gw primary refusal trips the fuse" "blocked-primary" "$(role)"
assert_eq "gw primary refused: central_service off" "off" "$(sticky central_service)"
assert_eq "gw primary refused: filesync_primary off" "off" "$(sticky filesync_primary)"
assert_eq "gw primary refused: mosquitto off" "off" "$(sticky mosquitto)"
assert_eq "gw primary refused: othook_service on" "on" "$(sticky othook_service)"
assert_eq "gw primary refused: miio_auto_ota on" "on" "$(sticky miio_auto_ota)"
if [ -f "$GW_PRIMARY_BLOCKED" ]; then
  pass "gw primary refusal wrote the persistent fuse"
else
  fail "gw primary refusal should write $GW_PRIMARY_BLOCKED"
fi
run sh "$GW" -s auto
assert_eq "gw auto keeps the primary fuse" "blocked-primary" "$(role)"
assert_eq "gw primary fuse keeps central_service off" "off" "$(sticky central_service)"
assert_eq "gw primary fuse keeps filesync_primary off" "off" "$(sticky filesync_primary)"
assert_eq "gw primary fuse keeps mosquitto off" "off" "$(sticky mosquitto)"
assert_eq "gw primary fuse keeps othook_service on" "on" "$(sticky othook_service)"
assert_eq "gw primary fuse keeps miio_auto_ota on" "on" "$(sticky miio_auto_ota)"
clear_gw_env

# ---- primary needs a non-production identity --------------------------------
make_gw_env
printf 'PROD_DID=100000001\nALLOW_PRIMARY=1\n' >"$GWD/role-policy"
run sh "$GW" -s primary
assert_contains "gw primary without identity message" "$OUT" "identity"
assert_eq "gw primary without identity role" "unbind" "$(role)"
clear_gw_env

# ---- primary allowed: MQTT/BLE still individually gated ---------------------
make_gw_env
write_gw_dinfo 111222333
printf 'PROD_DID=100000001\nALLOW_PRIMARY=1\nMQTT_LAN=0\nBLE_MESH=0\n' >"$GWD/role-policy"
run sh "$GW" -s primary
assert_eq "gw primary role" "primary" "$(role)"
assert_eq "gw primary: central_service on" "on" "$(sticky central_service)"
assert_eq "gw primary: mosquitto stays off without MQTT_LAN" "off" "$(sticky mosquitto)"
assert_eq "gw primary: bt_service stays off without BLE_MESH" "off" "$(sticky bt_service)"
clear_gw_env

make_gw_env
write_gw_dinfo 111222333
printf 'PROD_DID=100000001\nALLOW_PRIMARY=1\nMQTT_LAN=1\nBLE_MESH=1\n' >"$GWD/role-policy"
run sh "$GW" -s primary
assert_eq "gw primary+gates role" "primary" "$(role)"
assert_eq "gw primary+gates: mosquitto on" "on" "$(sticky mosquitto)"
assert_eq "gw primary+gates: bt_service on" "on" "$(sticky bt_service)"
assert_eq "gw primary+gates: filesync_primary off" "off" "$(sticky filesync_primary)"
assert_eq "gw primary+gates: hotdatasync_primary off" "off" "$(sticky hotdatasync_primary)"
# hard-off services never come back
assert_eq "gw primary+gates: othook_service on" "on" "$(sticky othook_service)"
assert_eq "gw primary+gates: http_service on" "on" "$(sticky http_service)"
clear_gw_env

# ---- a second primary with the same desired set must not bounce --------------
# ALWAYS_OFF includes PRIMARY_EXTRA, so apply_list used to chmod -t then +t
# on central_service (and the rest of that set) every time. S99local-overrides
# re-runs `-s auto` every 15s; perp logged `deactivating service
# central_service` ~1.6s after start_election and the process never lived
# long enough to create /tmp/central_link_server.sock.
#
# First apply still perphups (unbind → primary is a real transition). A
# second apply that changes no sticky bit must leave PRIMARY_EXTRA on and
# not call perphup at all.
make_gw_env
write_gw_dinfo 111222333
printf 'PROD_DID=100000001\nALLOW_PRIMARY=1\nMQTT_LAN=1\n' >"$GWD/role-policy"
run sh "$GW" -s primary
assert_eq "gw primary first apply exits 0" 0 "$ST"
assert_eq "gw primary first apply role" "primary" "$(role)"
assert_eq "gw primary first apply: central_service on" \
  "on" "$(sticky central_service)"
assert_eq "gw primary first apply: mosquitto on" "on" "$(sticky mosquitto)"
hups1="$(wc -l <"$GWD/perphup.calls" | tr -d ' ')"
assert_eq "gw primary first apply called perphup once" "1" "$hups1"
run sh "$GW" -s primary
assert_eq "gw primary second apply exits 0" 0 "$ST"
assert_eq "gw primary second apply: central_service still on" \
  "on" "$(sticky central_service)"
assert_eq "gw primary second apply: mosquitto still on" "on" "$(sticky mosquitto)"
assert_eq "gw primary second apply: http_service still on" \
  "on" "$(sticky http_service)"
hups2="$(wc -l <"$GWD/perphup.calls" | tr -d ' ')"
assert_eq "gw primary second apply does not perphup" "$hups1" "$hups2"
clear_gw_env

# ---- role-policy is parsed, never sourced ------------------------------------
make_gw_env
write_gw_dinfo 111222333
cat >"$GWD/role-policy" <<EOF
PROD_DID=100000001
ALLOW_SECONDARY=1; touch "$GWD/PWNED-semicolon"
PWNED_SUB=\$(touch "$GWD/PWNED-subshell")
ALLOW_PRIMARY=yes
EOF
run sh "$GW" -s auto
if [ -e "$GWD/PWNED-semicolon" ] || [ -e "$GWD/PWNED-subshell" ]; then
  fail "role-policy contents were executed"
else
  pass "role-policy contents were not executed"
fi
# "1; touch ..." and "yes" are not exactly "1": both gates read as off.
assert_eq "gw tampered policy: role stays unbind" "unbind" "$(role)"
run sh "$GW" -s primary
assert_contains "gw tampered ALLOW_PRIMARY=yes is refused" "$OUT" "primary election refused"
clear_gw_env

# ---- OT sticky follows :D432 in proc tcp -------------------------------------
make_gw_env
printf ' 0: 0100007F:D432 00000000:0000 0A\n' >"$GWD/proc_tcp"
run sh "$GW" -s auto
assert_eq "gw ot_service on when :D432 listening" "on" "$(sticky ot_service)"
clear_gw_env

# ---- none / bad level / help --------------------------------------------------
make_gw_env
write_gw_dinfo 111222333
printf 'PROD_DID=100000001\nALLOW_SECONDARY=1\n' >"$GWD/role-policy"
sh "$GW" -s auto >/dev/null 2>&1
run sh "$GW" -s none
assert_eq "gw none exits 0" 0 "$ST"
assert_eq "gw none role" "none" "$(role)"
assert_eq "gw none: basegw_service off" "off" "$(sticky basegw_service)"
assert_eq "gw none: central_service off" "off" "$(sticky central_service)"
run sh "$GW" -s bogus
assert_eq "gw unknown level exits 1" 1 "$ST"
assert_contains "gw unknown level message" "$OUT" "unknown gw_runlevel"
run sh "$GW" -h
assert_eq "gw -h exits 0" 0 "$ST"
clear_gw_env

# ---- a word getopts discarded left every service as it found it --------------
# getopts stops at the first non-option word, so `gw_runlevel auto` (the level
# without its flag — a plausible hand-typed `docker exec miot_central
# gw_runlevel auto`), a trailing word, an unknown option, `-s` with no operand
# and a bare invocation all fell straight through to `exit 0` having applied no
# level at all. This script's job is to switch services off, so "did nothing"
# leaves http_service, stunnel_server, mosquitto and the LAN-facing
# PRIMARY_EXTRA set exactly as the image shipped them — and says it succeeded.
#
# The sticky bit is the assertion: usage wording is not what was broken.
for bad in "auto" "-s auto bogus" "-z" "-s"; do
  make_gw_env
  write_gw_dinfo 111222333
  printf 'PROD_DID=100000001\nALLOW_SECONDARY=1\n' >"$GWD/role-policy"
  chmod +t "$GWD/perp/http_service"
  # shellcheck disable=SC2086  # each entry is a whole argument list
  run sh "$GW" $bad
  assert_eq "gw [$bad] exit 2" 2 "$ST"
  assert_eq "gw [$bad] applied no level" "" "$(role)"
  assert_eq "gw [$bad] left http_service alone" "on" "$(sticky http_service)"
  if [ -s "$GWD/perphup.calls" ]; then
    fail "gw [$bad] must not call perphup"
  else
    pass "gw [$bad] did not call perphup"
  fi
  clear_gw_env
done

make_gw_env
run sh "$GW"
assert_eq "gw with no argument exits 2" 2 "$ST"
assert_contains "gw with no argument says so" "$OUT" "no level given"
assert_eq "gw with no argument applied no level" "" "$(role)"
clear_gw_env

# ---- a blank level is not the auto level -------------------------------------
# `-s` with no operand at all is the usage error just above. `-s ""` was not: a
# blank word is a word, so the operand check saw one, and the `""` that sat
# beside `auto` in start_level then read it as the auto level. So the one
# spelling of "the level I meant to pass is missing" — `gw_runlevel -s "$ROLE"`
# out of a wrapper whose variable never got set — applied a role: sticky bits
# across the whole perp tree, a perphup, and gw_role rewritten, reported as
# exit 0. Both shells, because /bin/sh is bash on some of the boxes this runs
# on.
for shell in sh bash; do
  make_gw_env
  write_gw_dinfo 111222333
  printf 'PROD_DID=100000001\nALLOW_SECONDARY=1\n' >"$GWD/role-policy"
  chmod +t "$GWD/perp/http_service"
  run "$shell" "$GW" -s ""
  assert_eq "gw ($shell) [-s blank] exit 2" 2 "$ST"
  assert_contains "gw ($shell) [-s blank] says the level is empty" "$OUT" \
    "-s needs a level"
  assert_eq "gw ($shell) [-s blank] applied no level" "" "$(role)"
  assert_eq "gw ($shell) [-s blank] left http_service alone" "on" "$(sticky http_service)"
  assert_eq "gw ($shell) [-s blank] started no secondary sync" \
    "off" "$(sticky hotdatasync_secondary)"
  if [ -s "$GWD/perphup.calls" ]; then
    fail "gw ($shell) [-s blank] must not call perphup"
  else
    pass "gw ($shell) [-s blank] did not call perphup"
  fi
  # The parse refuses before the mkdir, like every other usage error here.
  if [ -d "$GWD/data" ]; then
    fail "gw ($shell) [-s blank] must not create the data tree"
  else
    pass "gw ($shell) [-s blank] created no data tree"
  fi
  clear_gw_env
done

# The refusal is about the blank word only: -s auto still applies auto.
make_gw_env
write_gw_dinfo 111222333
printf 'PROD_DID=100000001\nALLOW_SECONDARY=1\n' >"$GWD/role-policy"
run sh "$GW" -s auto
assert_eq "gw -s auto still exits 0" 0 "$ST"
assert_eq "gw -s auto still applies bind" "bind" "$(role)"
clear_gw_env

# ---- the last line of role-policy was dropped when it had no newline --------
# `while IFS='=' read -r k v` throws away the iteration `read` fails on, and
# `read` fails at EOF-without-a-newline *after* assigning. So a role-policy
# whose final line is unterminated lost its final key. scripts/up.sh writes
# this file with print(), so every line it emits is terminated; the case is a
# hand-edited policy, which the file's own comments already anticipate, and
# `printf 'ALLOW_SECONDARY=1' >>` or an editor with no final newline is all it
# takes.
#
# Every gate here counts only an explicit "1" and PROD_DID falls back to the
# built-in, so it degraded safe — but the direction is an accident of which key
# up.sh prints last, and a line in the file that is not read is a parse bug
# either way. Asserted through the level, which is the only thing that shows a
# gate was honoured.
for shell in sh bash; do
  make_gw_env
  write_gw_dinfo 111222333
  printf 'PROD_DID=100000001\nALLOW_SECONDARY=1' >"$GWD/role-policy"
  run "$shell" "$GW" -s auto
  assert_eq "gw ($shell) unterminated role-policy exits 0" 0 "$ST"
  assert_eq "gw ($shell) read unterminated ALLOW_SECONDARY into bind" \
    "bind" "$(role)"
  clear_gw_env

  # The other side of the same read: the fallback must still fire for a key
  # that is unterminated *and* unusable, rather than the missing newline
  # hiding the bad value and looking like a pass.
  make_gw_env
  write_gw_dinfo 100000001
  printf 'ALLOW_SECONDARY=1\nPROD_DID=bogus' >"$GWD/role-policy"
  run "$shell" "$GW" -s auto
  assert_eq "gw ($shell) unterminated bad PROD_DID exits 0" 0 "$ST"
  assert_contains "gw ($shell) named the unusable unterminated PROD_DID" "$OUT" \
    "is not a number"
  assert_eq "gw ($shell) still refused the production DID" "unbind" "$(role)"
  clear_gw_env
done

# ---- perphup is what makes the level real, and it was called bare -----------
# The sticky bits are the record; perphup is what makes perp re-read them. On a
# box where /usr/sbin/perphup is missing the shell printed its own "not found"
# — a line number and a path, naming neither perp nor what had just been
# changed — and then, with no `set -e` here, the caller wrote gw_role and
# announced the role anyway and the script exited 0.
#
# So the level on stdout was one that had been *recorded*, while the service
# set perp was running was still the one from before — including every
# ALWAYS_OFF service whose sticky bit had just been cleared (http_service,
# stunnel_server, rsync_daemon, mosquitto, bt_service and the LAN-facing
# PRIMARY_EXTRA set). Same "did nothing, answered 0" shape as the argv guard at
# the bottom of that file, one layer in.
#
# Still exit 0 and gw_role still written: this is called from
# S99local-overrides during boot, and the sticky bits do survive to the next
# perphup. What is asserted is that it is said, on stderr and on the role line.
for shell in sh bash; do
  make_gw_env
  write_gw_dinfo 111222333
  printf 'PROD_DID=100000001\nALLOW_SECONDARY=1\n' >"$GWD/role-policy"
  chmod +t "$GWD/perp/http_service"
  export GW_PERPHUP="$GWD/no-such-perphup"
  run "$shell" "$GW" -s auto
  assert_eq "gw ($shell) missing perphup still exits 0" 0 "$ST"
  assert_contains "gw ($shell) names the missing perphup" "$OUT" \
    "missing or not executable"
  assert_contains "gw ($shell) says the running set is unchanged" "$OUT" \
    "running service set is unchanged"
  assert_contains "gw ($shell) marks the role line as recorded only" "$OUT" \
    "[recorded only:"
  assert_eq "gw ($shell) still recorded bind" "bind" "$(role)"
  # The record is the sticky bits, and they are still worth setting: this is
  # what the next perphup will pick up.
  assert_eq "gw ($shell) still keeps http_service on in bind" "on" "$(sticky http_service)"
  assert_eq "gw ($shell) still keeps secondary sync off before callback" \
    "off" "$(sticky hotdatasync_secondary)"
  clear_gw_env

  # A perphup that runs and fails leaves perp in the same un-reloaded state, so
  # it gets the same note instead of the bare status a caller with no `set -e`
  # never looked at.
  make_gw_env
  write_gw_dinfo 111222333
  printf 'PROD_DID=100000001\nALLOW_SECONDARY=1\n' >"$GWD/role-policy"
  printf '#!/bin/sh\nexit 3\n' >"$GWD/perphup"
  chmod +x "$GWD/perphup"
  run "$shell" "$GW" -s auto
  assert_eq "gw ($shell) failing perphup still exits 0" 0 "$ST"
  assert_contains "gw ($shell) names the failing perphup" "$OUT" "failed"
  assert_contains "gw ($shell) marks a failed perphup as recorded only" "$OUT" \
    "[recorded only:"
  assert_eq "gw ($shell) recorded bind past a failing perphup" \
    "bind" "$(role)"
  clear_gw_env
done

# `none` clears the whole tree and calls perphup on its own, outside apply_list.
make_gw_env
write_gw_dinfo 111222333
export GW_PERPHUP="$GWD/no-such-perphup"
run sh "$GW" -s none
assert_eq "gw -s none with a missing perphup still exits 0" 0 "$ST"
assert_contains "gw -s none names the missing perphup" "$OUT" \
  "missing or not executable"
assert_eq "gw -s none still recorded the level" "none" "$(role)"
clear_gw_env

# And the note is only there when it is earned: a working perphup gets a clean
# role line, so the assertions above are not passing on a string that is
# always printed.
make_gw_env
write_gw_dinfo 111222333
printf 'PROD_DID=100000001\nALLOW_SECONDARY=1\n' >"$GWD/role-policy"
run sh "$GW" -s auto
assert_eq "gw with a working perphup exits 0" 0 "$ST"
assert_not_contains "gw with a working perphup adds no note" "$OUT" \
  "[recorded only:"
assert_not_contains "gw with a working perphup mentions no perphup problem" \
  "$OUT" "missing or not executable"
if [ -s "$GWD/perphup.calls" ]; then
  pass "gw with a working perphup called it"
else
  fail "gw should have called the working perphup"
fi
clear_gw_env

# ---- gw_role is the other half of "what happened", and it was unchecked -----
# The sticky bits are what perp reads; gw_role is what a *caller* reads back —
# scripts/role.sh prints it as `container_role`, and the watch loop in
# S99local-overrides re-runs `-s auto` against it every 15s. It was written by
# an unchecked `mkdir -p` and an unchecked redirect, and nothing in that file
# runs under `set -e`, so a write that could not happen was silent in exactly
# the way the bare perphup above was: the shell printed its own "cannot create"
# with a line number, apply_secondary echoed "role secondary", and the script
# exited 0 while the file still held the level from before.
#
# It is the worst of the three to be quiet about, because the level really was
# applied: the box and the file disagree, and every later reader believes the
# file. A gw_role left behind as a directory is the offline spelling of the
# read-only / full /data the router produces after a failed fsck.
for shell in sh bash; do
  make_gw_env
  write_gw_dinfo 111222333
  printf 'PROD_DID=100000001\nALLOW_SECONDARY=1\n' >"$GWD/role-policy"
  mkdir -p "$GWD/gw_role"
  run "$shell" "$GW" -s auto
  assert_eq "gw ($shell) unwritable gw_role still exits 0" 0 "$ST"
  assert_contains "gw ($shell) names the gw_role it could not write" "$OUT" \
    "cannot write $GWD/gw_role"
  assert_contains "gw ($shell) says the level was applied but not recorded" "$OUT" \
    "applied but not recorded"
  assert_contains "gw ($shell) names the reader that still sees the old level" \
    "$OUT" "container_role"
  assert_contains "gw ($shell) marks the role line as unrecorded" "$OUT" \
    "[applied but not recorded:"
  # The shell's own diagnostic (a line number and a path, naming neither
  # gw_role nor what had just been applied) is what this branch replaces.
  assert_not_contains "gw ($shell) does not leak the shell's own redirect error" \
    "$OUT" "Is a directory"
  # The level really was applied, which is why the report has to say so: the
  # sticky bits are set and perp was told.
  assert_eq "gw ($shell) still keeps secondary sync off before callback" \
    "off" "$(sticky hotdatasync_secondary)"
  assert_eq "gw ($shell) still keeps http_service on in bind" "on" "$(sticky http_service)"
  if [ -s "$GWD/perphup.calls" ]; then
    pass "gw ($shell) still called perphup"
  else
    fail "gw ($shell) should still have called perphup"
  fi
  clear_gw_env
done

# A parent that cannot be created is the other half of the same write, and it
# has its own message: the level is applied, the directory is not there, and
# `mkdir -p` used to be the unchecked call that let the redirect fail second.
make_gw_env
write_gw_dinfo 111222333
printf 'PROD_DID=100000001\nALLOW_SECONDARY=1\n' >"$GWD/role-policy"
: >"$GWD/notadir"
export GW_ROLEFILE="$GWD/notadir/gw_role"
run sh "$GW" -s auto
assert_eq "gw unwritable gw_role parent still exits 0" 0 "$ST"
# The trailing ";" matters: the shell's own unchecked-`mkdir -p` diagnostic was
# "cannot create $GWD/notadir/gw_role: Not a directory", which this path's own
# message has to be told apart from.
assert_contains "gw names the parent it could not create" "$OUT" \
  "cannot create $GWD/notadir;"
assert_contains "gw (bad parent) marks the role line as unrecorded" "$OUT" \
  "[applied but not recorded:"
clear_gw_env

# `${ROLEFILE%/*}` is $ROLEFILE itself when the path holds no slash, so the
# unconditional `mkdir -p` created a *directory* at the very name the redirect
# then wrote — a relative GW_ROLEFILE could never be recorded, and the stray
# directory was left behind. Only a path with a parent has one to create.
make_gw_env
write_gw_dinfo 111222333
printf 'PROD_DID=100000001\nALLOW_SECONDARY=1\n' >"$GWD/role-policy"
GW_RELDIR="$(mktemp -d)"
export GW_ROLEFILE=gw_role_rel
# `cd` in a subshell rather than `env -C`, which is a GNU extension and is not
# on the Mac this repo is driven from.
OUT="$(cd "$GW_RELDIR" && sh "$GW" -s auto 2>&1)"
ST=$?
assert_eq "gw with a relative GW_ROLEFILE exits 0" 0 "$ST"
assert_eq "gw wrote bind to the relative gw_role file" \
  "bind" "$(cat "$GW_RELDIR/gw_role_rel" 2>/dev/null)"
if [ -d "$GW_RELDIR/gw_role_rel" ]; then
  fail "gw made a directory out of a relative GW_ROLEFILE"
else
  pass "gw made no directory out of a relative GW_ROLEFILE"
fi
assert_not_contains "gw (relative rolefile) adds no unrecorded note" "$OUT" \
  "[applied but not recorded:"
rm -rf "$GW_RELDIR"
clear_gw_env

# ---- and the redirect followed a symlink at that path -----------------------
# /data/local is a bind mount of the host's data/local, so the gw_role *path* is
# not ours even though the file is: `>` follows a link left there and truncates
# whatever it names, as root inside the container. Two things went wrong at
# once — a file nobody chose was overwritten with the level, and gw_role was
# then read back through the link, so scripts/role.sh reported a container_role
# out of it. The same hole S98property-service had at its log path and
# S99local-overrides had at its pidfile, one redirect instead of a pid read.
#
# Cleared rather than refused, like S98's log: refusing would leave the level
# applied and unrecorded, which is the outcome this whole block calls the worst
# of the three.
for shell in sh bash; do
  make_gw_env
  write_gw_dinfo 111222333
  printf 'PROD_DID=100000001\nALLOW_SECONDARY=1\n' >"$GWD/role-policy"
  GW_VICTIM="$GWD/not-the-rolefile"
  printf 'do not touch\n' >"$GW_VICTIM"
  ln -sf "$GW_VICTIM" "$GWD/gw_role"
  run "$shell" "$GW" -s auto
  assert_eq "gw ($shell) symlinked gw_role still exits 0" 0 "$ST"
  assert_contains "gw ($shell) names the symlink at gw_role" "$OUT" "is a symlink"
  assert_eq "gw ($shell) did not write the level through the symlink" \
    "do not touch" "$(cat "$GW_VICTIM")"
  # The level is still recorded, at the path this script was told to use, which
  # is why this is not a refusal.
  assert_eq "gw ($shell) recorded bind in a real gw_role" "bind" "$(role)"
  if [ -h "$GWD/gw_role" ]; then
    fail "gw ($shell) left a symlink at the gw_role path"
  else
    pass "gw ($shell) cleared the symlink at the gw_role path"
  fi
  assert_not_contains "gw ($shell) adds no unrecorded note for a cleared symlink" \
    "$OUT" "[applied but not recorded:"
  clear_gw_env
done

# A *dangling* symlink is the other half, and it is the one that used to create
# a file: the redirect through it wrote the level to a path nobody named.
make_gw_env
write_gw_dinfo 111222333
printf 'PROD_DID=100000001\nALLOW_SECONDARY=1\n' >"$GWD/role-policy"
GW_DANGLING="$GWD/created-by-the-redirect"
ln -sf "$GW_DANGLING" "$GWD/gw_role"
run sh "$GW" -s auto
assert_eq "gw with a dangling symlink gw_role exits 0" 0 "$ST"
if [ -e "$GW_DANGLING" ]; then
  fail "gw must not create the dangling symlink's target"
else
  pass "gw did not create the dangling symlink's target"
fi
assert_eq "gw recorded bind in a real gw_role (dangling case)" \
  "bind" "$(role)"
clear_gw_env

# And the note is only there when it is earned, like the perphup one above: a
# writable gw_role gets a clean role line.
make_gw_env
write_gw_dinfo 111222333
printf 'PROD_DID=100000001\nALLOW_SECONDARY=1\n' >"$GWD/role-policy"
run sh "$GW" -s auto
assert_eq "gw with a writable gw_role exits 0" 0 "$ST"
assert_eq "gw with a writable gw_role recorded bind" "bind" "$(role)"
assert_not_contains "gw with a writable gw_role adds no note" "$OUT" \
  "[applied but not recorded:"
assert_not_contains "gw with a writable gw_role mentions no write problem" \
  "$OUT" "cannot write"
clear_gw_env

# ===========================================================================
echo "== S98 / S99 init scripts (arg handling only, no host writes) =="

S98="$REPO/scripts/S98property-service"
S99_REAL="$REPO/scripts/S99local-overrides"

# host_copy <label> <src> <dst> <literal> <replacement> [<literal> <replacement>]...
# Writes <dst> as <src> with every <literal> replaced by its <replacement>, and
# proves the copy differs from <src> in those literals and nowhere else: each
# literal is in <src> (the substitution had something to take), is gone from
# <dst>, and putting the replacements back turns <dst> into <src> byte for
# byte. A copy that also changed a line of logic would fail the last check.
#
# The scripts these suites drive name fixed host paths (a pidfile and a config
# in /tmp, a pidfile in /var/run), so two suites at once share them: one's
# `rm -f` lands in the middle of the other's case. The copy lives in a mktemp
# directory of its own and the production file is not touched.
host_sed_lit() { printf '%s' "$1" | sed 's/[][\\.*^$|]/\\&/g'; }
host_sed_rep() { printf '%s' "$1" | sed 's/[&\\|]/\\&/g'; }
host_copy() {
  _hc_label="$1"
  _hc_src="$2"
  _hc_dst="$3"
  shift 3
  _hc_fwd="$_hc_dst.fwd.sed"
  _hc_rev="$_hc_dst.rev.sed"
  : >"$_hc_fwd"
  : >"$_hc_rev"
  while [ $# -ge 2 ]; do
    printf 's|%s|%s|g\n' "$(host_sed_lit "$1")" "$(host_sed_rep "$2")" >>"$_hc_fwd"
    printf 's|%s|%s|g\n' "$(host_sed_lit "$2")" "$(host_sed_rep "$1")" >>"$_hc_rev"
    if grep -Fq -- "$1" "$_hc_src"; then
      pass "$_hc_label: the original names [$1]"
    else
      fail "$_hc_label: the original no longer names [$1] (stale rewrite)"
    fi
    shift 2
  done
  sed -f "$_hc_fwd" "$_hc_src" >"$_hc_dst"
  chmod +x "$_hc_dst"
  if sed -f "$_hc_rev" "$_hc_dst" | cmp -s - "$_hc_src"; then
    pass "$_hc_label: the copy differs from the original only in the path literals"
  else
    fail "$_hc_label: the copy differs from the original in more than the path literals"
  fi
}

# The real script, and a copy of it for the cases that RUN it. S99local-overrides
# compiles in PIDFILE=/tmp/S99local-overrides.watch.pid, and the cases below
# write values into it and delete it; the copy keeps them in a directory of
# this run's own. The nginx conf and pidfile and the /tmp/external symlink pair
# move with it, so a `start` on a box that has them cannot reach the host either.
# /tmp/central_link_server.sock stays: it is a URL the script writes into a
# config, not a file it creates.
S99_ISO_TMP="$(mktemp -d)"
S99="$S99_ISO_TMP/S99local-overrides"
S99_PIDFILE="$S99_ISO_TMP/watch.pid"
host_copy "S99 isolated copy" "$S99_REAL" "$S99" \
  /tmp/S99local-overrides.watch.pid "$S99_PIDFILE" \
  /tmp/autowebconfig/nginx.conf "$S99_ISO_TMP/autowebconfig/nginx.conf" \
  /var/run/autowebconfig_nginx.pid "$S99_ISO_TMP/autowebconfig_nginx.pid" \
  /tmp/external "$S99_ISO_TMP/external" \
  /tmp/miot_central "$S99_ISO_TMP/miot_central"
for _lit in /tmp/S99local-overrides.watch.pid /tmp/autowebconfig/nginx.conf \
            /var/run/autowebconfig_nginx.pid /tmp/external /tmp/miot_central; do
  if grep -Fq -- "$_lit" "$S99"; then
    fail "S99 isolated copy still names the host path [$_lit]"
  else
    pass "S99 isolated copy no longer names the host path [$_lit]"
  fi
done
unset _lit

run sh "$S98"
assert_eq "S98 without args exits 1" 1 "$ST"
assert_contains "S98 usage" "$OUT" "Usage"

run sh "$S99"
assert_eq "S99 without args exits 1" 1 "$ST"
assert_contains "S99 usage" "$OUT" "Usage"

run sh "$S99" stop
assert_eq "S99 stop without watcher exits 0" 0 "$ST"

run sh "$S98" stop
assert_eq "S98 stop exits 0" 0 "$ST"

# Only meaningful where the container binary is absent (every dev/CI host)
# AND the qemu fallback /data/local/gw_runlevel.sh is also missing or not
# executable. When that fallback is present, start applies auto through it
# (rewritten-copy case below).
if [ ! -e /usr/bin/gw_runlevel ] && [ ! -x /data/local/gw_runlevel.sh ]; then
  run sh "$S99" start
  assert_eq "S99 start skips cleanly without gw_runlevel" 0 "$ST"
  assert_contains "S99 start names the missing binary" "$OUT" "gw_runlevel"
fi

# ---- a trailing word was dropped and the subcommand ran anyway ---------------
# Both scripts read only $1, so every word after it fell off the line and the
# subcommand ran regardless — and answered 0, so a typo read as success.
# `S99local-overrides start --help` applied a runlevel through gw_runlevel,
# killed the running watcher and spawned a new one; `stop --help` stopped the
# watcher, so the role was no longer re-applied every 15s;
# `S98property-service start --help` launched property_service.
#
# The S99 assertion is about the work, not the wording: stop_watch removes the
# pidfile unconditionally, so a refused command line that left it in place is a
# refusal that happened before the subcommand. "not-a-pid" is deliberately a
# value no guard would ever hand to kill, so nothing is signalled either way
# and the rm is the only thing under test.
for sub in start stop restart; do
  for extra in --help bogus; do
    run sh "$S98" "$sub" "$extra"
    assert_eq "S98 [$sub $extra] exit 1" 1 "$ST"
    assert_contains "S98 [$sub $extra] names the argument" "$OUT" \
      "unexpected argument '$extra'"

    printf 'not-a-pid\n' >"$S99_PIDFILE"
    run sh "$S99" "$sub" "$extra"
    assert_eq "S99 [$sub $extra] exit 1" 1 "$ST"
    assert_contains "S99 [$sub $extra] names the argument" "$OUT" \
      "unexpected argument '$extra'"
    assert_eq "S99 [$sub $extra] left the watcher pidfile alone" \
      "not-a-pid" "$(cat "$S99_PIDFILE" 2>/dev/null)"
  done
done
rm -f "$S99_PIDFILE"

# ---- a pidfile holding 0 made stop signal its own process group -------------
# The digits guard let "0" through, and pid 0 is not a process: kill signals
# every process in the *caller's* process group with it. Under init that is
# the init sequence, and `start` runs stop_watch too, so both subcommands
# SIGTERM'd the boot they were part of — starting with themselves, which is
# what makes it visible here as exit 143. $PIDFILE is a fixed name in
# world-writable /tmp, so the value is not only ours to write.
#
# Each run gets a process group of its own, so an unguarded kill reaches that
# job and nothing else — this test must not be able to take the rest of the run
# with it. own_pgroup_bg makes the group in the child rather than asking bash
# for job control, which is not reliable enough to stake the run on.
run_own_pgroup() { # <cmd...> -> $ST
  own_pgroup_bg /dev/null "$@"
  wait "$OWN_PGROUP_PID" 2>/dev/null
  ST=$?
}

for shell in sh bash; do
  # kill reads the value as a decimal number, so all three spellings are pid 0.
  for zero in 0 00 000; do
    printf '%s\n' "$zero" >"$S99_PIDFILE"
    run_own_pgroup "$shell" "$S99" stop
    assert_eq "S99 ($shell) stop survives a pidfile of [$zero]" 0 "$ST"
    if [ -e "$S99_PIDFILE" ]; then
      fail "S99 ($shell) stop should still clear a pidfile of [$zero]"
    else
      pass "S99 ($shell) stop cleared a pidfile of [$zero]"
    fi
  done
done

# And it refuses pid 0 only: a real pid still gets signalled, including with
# the leading zeros the strip loop exists for.
sleep 30 &
victim=$!
printf '000%s\n' "$victim" >"$S99_PIDFILE"
run sh "$S99" stop
assert_eq "S99 stop with a zero-padded pid exits 0" 0 "$ST"
i=0
while [ "$i" -lt 50 ] && kill -0 "$victim" 2>/dev/null; do
  sleep 0.1
  i=$((i + 1))
done
if kill -0 "$victim" 2>/dev/null; then
  fail "S99 stop must still kill a zero-padded pid"
  kill "$victim" 2>/dev/null
else
  pass "S99 stop killed the zero-padded pid"
fi
wait "$victim" 2>/dev/null

rm -f "$S99_PIDFILE"

# ---- the pidfile path is in /tmp too, and every read of it followed a symlink -
# The value in $PIDFILE was already treated as untrusted (the pid-0 cases
# above). The *path* was not, and it is the same fixed name under the same
# world-writable directory: `[ -f ]` and `cat` both follow a symlink planted
# there, so `stop` read a pid out of a file nobody meant as a pidfile and
# signalled it — as root, out of the init sequence. Anything on the box whose
# first line is digits is a kill target that way.
#
# Same reading as the O_NOFOLLOW in scripts/activate-identity.sh and in
# decrypt-unqlite-ot.py's report writer: a symlink at a path we own is a state
# to clear, not a value to resolve.
for shell in sh bash; do
  S99_VICTIM_FILE="$(mktemp)"
  sleep 30 &
  bystander=$!
  printf '%s\n' "$bystander" >"$S99_VICTIM_FILE"
  ln -sf "$S99_VICTIM_FILE" "$S99_PIDFILE"
  run "$shell" "$S99" stop
  assert_eq "S99 ($shell) stop through a symlinked pidfile exits 0" 0 "$ST"
  assert_contains "S99 ($shell) stop names the symlink" "$OUT" "is a symlink"
  if kill -0 "$bystander" 2>/dev/null; then
    pass "S99 ($shell) stop did not signal the pid behind the symlink"
  else
    fail "S99 ($shell) stop killed the pid behind the symlink"
  fi
  if [ -e "$S99_PIDFILE" ]; then
    fail "S99 ($shell) stop should clear a symlinked pidfile"
  else
    pass "S99 ($shell) stop cleared the symlinked pidfile"
  fi
  assert_eq "S99 ($shell) stop left the symlink target alone" \
    "$bystander" "$(cat "$S99_VICTIM_FILE")"
  kill "$bystander" 2>/dev/null
  wait "$bystander" 2>/dev/null
  rm -f "$S99_VICTIM_FILE" "$S99_PIDFILE"
done

# A *dangling* symlink is the other half, and it is how the write side was
# reached: `[ -f ]` is false for one, so stop_watch returned early and left it
# in place, and start_watch's `>` then created the file it names — with our pid
# in it — instead of the pidfile.
S99_DANGLING_TARGET="$(mktemp -u)"
ln -sf "$S99_DANGLING_TARGET" "$S99_PIDFILE"
run sh "$S99" stop
assert_eq "S99 stop with a dangling symlink pidfile exits 0" 0 "$ST"
if [ -h "$S99_PIDFILE" ]; then
  fail "S99 stop should clear a dangling symlink at the pidfile"
else
  pass "S99 stop cleared the dangling symlink"
fi
if [ -e "$S99_DANGLING_TARGET" ]; then
  fail "S99 stop must not create the dangling symlink's target"
  rm -f "$S99_DANGLING_TARGET"
else
  pass "S99 stop did not create the dangling symlink's target"
fi
rm -f "$S99_PIDFILE"

# ---- the pid read was the whole of a file anything on the box can grow -------
# `cat` pulled all of $PIDFILE into a shell variable. One line is all a pidfile
# has, and a pid is ten digits: a second line and a five-thousand-digit number
# are both "not a pid", and neither should be read or handed to kill. The
# assertion is that stop still completes and clears the file, because the
# failure mode was the read itself.
printf '%s\n%s\n' 0 12345 >"$S99_PIDFILE"
run sh "$S99" stop
assert_eq "S99 stop with a two-line pidfile exits 0" 0 "$ST"
if [ -e "$S99_PIDFILE" ]; then
  fail "S99 stop should clear a two-line pidfile"
else
  pass "S99 stop cleared the two-line pidfile"
fi

# And the digit run itself is bounded, the way xh_port bounds a port in
# scripts/lib.sh: the zero-strip loop exists so "0000123" is still pid 123, not
# so five thousand digits become one. start_watch writes `$!` with no padding
# at all, so anything near the bound came from a corrupt or planted file.
#
# Both sides of it, so the bound is a bound and not a refusal of everything: a
# live pid inside it is still signalled, the same value pushed past it is not.
sleep 30 &
padded=$!
printf '%020d\n' "$padded" >"$S99_PIDFILE"
run sh "$S99" stop
assert_eq "S99 stop with a 20-character padded pid exits 0" 0 "$ST"
i=0
while [ "$i" -lt 50 ] && kill -0 "$padded" 2>/dev/null; do
  sleep 0.1
  i=$((i + 1))
done
if kill -0 "$padded" 2>/dev/null; then
  fail "S99 stop must still kill a pid padded to the bound"
  kill "$padded" 2>/dev/null
else
  pass "S99 stop killed a pid padded to the bound"
fi
wait "$padded" 2>/dev/null

sleep 30 &
overlong=$!
printf '%021d\n' "$overlong" >"$S99_PIDFILE"
run sh "$S99" stop
assert_eq "S99 stop with a 21-character padded pid exits 0" 0 "$ST"
if kill -0 "$overlong" 2>/dev/null; then
  pass "S99 stop refused the pid padded past the bound"
else
  fail "S99 stop signalled a pid padded past the bound"
fi
kill "$overlong" 2>/dev/null
wait "$overlong" 2>/dev/null

rm -f "$S99_PIDFILE"
# The cases that follow copy the real script themselves.
S99="$S99_REAL"
rm -rf "$S99_ISO_TMP"
unset S99_ISO_TMP

# ---- start_watch's `>` wrote through whatever was at the pidfile path --------
# The two constants this script compiles in are a root-owned binary and a fixed
# /tmp path, so `start` cannot be exercised on a dev box at all — the existing
# case above only reaches its "missing $GW" branch. A copy with those two lines
# rewritten runs the real stop_watch/start_watch against a fake gw_runlevel and
# a throwaway pidfile, which is the only way to see the write.
#
# Deliberately a rewritten copy rather than env overrides: gw_runlevel.local
# takes GW_* overrides for this harness, but its paths are read-only inputs.
# This one is a path we write as root, and the guard under test is precisely
# "do not trust what is at it".
S99_TMP="$(mktemp -d)"
S99_COPY="$S99_TMP/S99local-overrides"
S99_FAKE_GW="$S99_TMP/gw_runlevel"
S99_COPY_PIDFILE="$S99_TMP/watch.pid"
cat >"$S99_FAKE_GW" <<EOF
#!/bin/sh
echo "\$*" >>"$S99_TMP/gw.calls"
exit 0
EOF
chmod +x "$S99_FAKE_GW"
sed -e "s|^GW=.*|GW=$S99_FAKE_GW|" -e "s|^PIDFILE=.*|PIDFILE=$S99_COPY_PIDFILE|" \
  "$S99" >"$S99_COPY"
chmod +x "$S99_COPY"

# The copy is only worth anything if the substitution took.
assert_contains "S99 copy points at the fake gw_runlevel" \
  "$(sed -n '1,16p' "$S99_COPY")" "GW=$S99_FAKE_GW"
assert_contains "S99 copy points at the throwaway pidfile" \
  "$(sed -n '1,16p' "$S99_COPY")" "PIDFILE=$S99_COPY_PIDFILE"

# `start` leaves a background watcher holding the fds it inherited, so the
# usual run() — which is a command substitution — would block until that
# watcher exited, i.e. forever. Collect through a file instead and wait only
# for the foreground script.
run_start() { # <cmd...> -> $OUT, $ST, without waiting on the watcher
  "$@" >"$S99_TMP/out" 2>&1
  ST=$?
  OUT="$(cat "$S99_TMP/out" 2>/dev/null)"
}

stop_copy_watcher() { # kill whatever the copy recorded, then clear the file
  if [ -f "$S99_COPY_PIDFILE" ]; then
    _wp="$(cat "$S99_COPY_PIDFILE" 2>/dev/null)"
    case "$_wp" in
      '' | *[!0123456789]*) ;;
      0) ;;
      *) kill "$_wp" 2>/dev/null ;;
    esac
  fi
  rm -f "$S99_COPY_PIDFILE"
}

S99_COPY_TARGET="$(mktemp -u)"
ln -sf "$S99_COPY_TARGET" "$S99_COPY_PIDFILE"
run_start sh "$S99_COPY" start
assert_eq "S99 start with a dangling symlink pidfile exits 0" 0 "$ST"
if [ -e "$S99_COPY_TARGET" ]; then
  fail "S99 start wrote the watcher pid through the dangling symlink"
  rm -f "$S99_COPY_TARGET"
else
  pass "S99 start did not write through the dangling symlink"
fi
if [ -h "$S99_COPY_PIDFILE" ]; then
  fail "S99 start left a symlink at the pidfile path"
elif [ -f "$S99_COPY_PIDFILE" ]; then
  pass "S99 start recorded the watcher in a regular pidfile"
else
  fail "S99 start recorded no watcher pid at all"
fi
stop_copy_watcher

# A path we cannot create the pidfile at is not a reason to leave an
# unrecordable watcher hammering gw_runlevel every 15s with nothing able to
# stop it. A directory stands in for "the create fails": it survives `rm -f`,
# which a planted symlink does not.
mkdir -p "$S99_COPY_PIDFILE"
run_start sh "$S99_COPY" start
assert_eq "S99 start with an uncreatable pidfile still exits 0" 0 "$ST"
assert_contains "S99 start says it could not record the watcher" "$OUT" \
  "cannot create $S99_COPY_PIDFILE"
if [ -s "$S99_TMP/gw.calls" ]; then
  pass "S99 start still applied the runlevel"
else
  fail "S99 start should have applied the runlevel before the watcher"
fi
rmdir "$S99_COPY_PIDFILE" 2>/dev/null || rm -rf "$S99_COPY_PIDFILE"

# The ordinary path, so the guards above are not passing by refusing everything.
: >"$S99_TMP/gw.calls"
run_start sh "$S99_COPY" start
assert_eq "S99 start on a clean pidfile path exits 0" 0 "$ST"
if [ -f "$S99_COPY_PIDFILE" ]; then
  pass "S99 start created the pidfile"
else
  fail "S99 start created no pidfile"
fi
S99_WATCHER="$(cat "$S99_COPY_PIDFILE" 2>/dev/null || echo)"
if [ -n "$S99_WATCHER" ] && kill -0 "$S99_WATCHER" 2>/dev/null; then
  pass "S99 start recorded a live watcher pid"
else
  fail "S99 start recorded no live watcher pid (got [$S99_WATCHER])"
fi
run sh "$S99_COPY" stop
assert_eq "S99 stop of the recorded watcher exits 0" 0 "$ST"
i=0
while [ "$i" -lt 50 ] && kill -0 "$S99_WATCHER" 2>/dev/null; do
  sleep 0.1
  i=$((i + 1))
done
if kill -0 "$S99_WATCHER" 2>/dev/null; then
  fail "S99 stop must kill the watcher it recorded"
  kill "$S99_WATCHER" 2>/dev/null
else
  pass "S99 stop killed the watcher it recorded"
fi
stop_copy_watcher
rm -rf "$S99_TMP"

# ---- missing /usr/bin/gw_runlevel applies auto via /data/local/gw_runlevel.sh
S99FB_TMP="$(mktemp -d)"
S99FB_COPY="$S99FB_TMP/S99local-overrides"
S99FB_MISSING="$S99FB_TMP/no-such-gw_runlevel"
S99FB_FALLBACK="$S99FB_TMP/gw_runlevel.sh"
S99FB_PIDFILE="$S99FB_TMP/watch.pid"
cat >"$S99FB_FALLBACK" <<EOF
#!/bin/sh
echo "\$*" >>"$S99FB_TMP/gw.calls"
exit 0
EOF
chmod +x "$S99FB_FALLBACK"
sed -e "s|^GW=.*|GW=$S99FB_MISSING|" \
    -e "s|^GW_FALLBACK=.*|GW_FALLBACK=$S99FB_FALLBACK|" \
    -e "s|^PIDFILE=.*|PIDFILE=$S99FB_PIDFILE|" \
  "$S99" >"$S99FB_COPY"
chmod +x "$S99FB_COPY"
assert_contains "S99 fallback copy points at a missing GW" \
  "$(sed -n '1,16p' "$S99FB_COPY")" "GW=$S99FB_MISSING"
assert_contains "S99 fallback copy points at the data/local stand-in" \
  "$(sed -n '1,16p' "$S99FB_COPY")" "GW_FALLBACK=$S99FB_FALLBACK"

run_fb_start() {
  "$@" >"$S99FB_TMP/out" 2>&1
  ST=$?
  OUT="$(cat "$S99FB_TMP/out" 2>/dev/null)"
}
stop_fb_watcher() {
  if [ -f "$S99FB_PIDFILE" ]; then
    _wp="$(cat "$S99FB_PIDFILE" 2>/dev/null)"
    case "$_wp" in
      '' | *[!0123456789]*) ;;
      0) ;;
      *) kill "$_wp" 2>/dev/null ;;
    esac
  fi
  rm -f "$S99FB_PIDFILE"
}

run_fb_start sh "$S99FB_COPY" start
assert_eq "S99 start with missing GW uses the fallback" 0 "$ST"
assert_contains "S99 start names the fallback path" "$OUT" \
  "using $S99FB_FALLBACK"
assert_eq "S99 start applied auto via the fallback" \
  "-s auto" "$(cat "$S99FB_TMP/gw.calls" 2>/dev/null | head -1)"
if [ -f "$S99FB_PIDFILE" ]; then
  pass "S99 fallback start created the watcher pidfile"
else
  fail "S99 fallback start created no pidfile (watcher would never re-apply)"
fi
S99FB_WATCHER="$(cat "$S99FB_PIDFILE" 2>/dev/null || echo)"
if [ -n "$S99FB_WATCHER" ] && kill -0 "$S99FB_WATCHER" 2>/dev/null; then
  pass "S99 fallback start recorded a live watcher pid"
else
  fail "S99 fallback start recorded no live watcher pid (got [$S99FB_WATCHER])"
fi
run sh "$S99FB_COPY" stop
assert_eq "S99 stop of the fallback watcher exits 0" 0 "$ST"
stop_fb_watcher

# Fallback present but not executable: skip, do not exec it, no watcher.
: >"$S99FB_TMP/gw.calls"
chmod a-x "$S99FB_FALLBACK"
run_fb_start sh "$S99FB_COPY" start
assert_eq "S99 start with no runnable GW still exits 0" 0 "$ST"
assert_contains "S99 start skips when fallback is not executable" "$OUT" \
  "missing or not executable, skipping"
assert_eq "S99 start did not exec a non-executable fallback" \
  "" "$(cat "$S99FB_TMP/gw.calls" 2>/dev/null)"
if [ -f "$S99FB_PIDFILE" ]; then
  fail "S99 start must not start_watch when neither GW is runnable"
else
  pass "S99 start started no watcher when neither GW is runnable"
fi
rm -rf "$S99FB_TMP"

# ---- S98's log path is the same fixed /tmp name, one redirect instead --------
# `>/tmp/property_service.log` follows a symlink planted there and truncates
# its target, as root from init. Beside a pidfile whose reads were already
# hardened, the log redirect was the untouched half of the same problem.
#
# The cases below run S98 against that log: a symlink planted at it, a regular
# file left in it. At the fixed host path two suites at once planted and removed
# each other's file mid-case, so they run a copy whose LOG is a path in a
# directory of this run's own. Only that literal moves: /usr/bin/property_service
# and /data/local/miio_prop stay, because "this box has no property_service" is
# what makes `start` open nothing here.
S98_REAL="$S98"
S98_ISO_TMP="$(mktemp -d)"
S98="$S98_ISO_TMP/S98property-service"
S98_LOG="$S98_ISO_TMP/property_service.log"
host_copy "S98 isolated copy" "$S98_REAL" "$S98" /tmp/property_service.log "$S98_LOG"
if grep -Fq -- /tmp/property_service.log "$S98"; then
  fail "S98 isolated copy still names the host path [/tmp/property_service.log]"
else
  pass "S98 isolated copy no longer names the host path [/tmp/property_service.log]"
fi

for shell in sh bash; do
  S98_VICTIM="$(mktemp)"
  printf 'not a log\n' >"$S98_VICTIM"
  ln -sf "$S98_VICTIM" "$S98_LOG"
  run "$shell" "$S98" start
  assert_eq "S98 ($shell) start with a symlinked log exits 0" 0 "$ST"
  assert_contains "S98 ($shell) start names the symlink" "$OUT" "is a symlink"
  assert_eq "S98 ($shell) start did not truncate the symlink target" \
    "not a log" "$(cat "$S98_VICTIM")"
  if [ -h "$S98_LOG" ]; then
    fail "S98 ($shell) start should clear a symlink at its log path"
  else
    pass "S98 ($shell) start cleared the symlink at its log path"
  fi
  rm -f "$S98_VICTIM" "$S98_LOG"
done

# A regular file there is the previous log and stays the caller's to truncate;
# without property_service on this box `start` opens nothing at all.
printf 'previous run\n' >"$S98_LOG"
run sh "$S98" start
assert_eq "S98 start with a regular log exits 0" 0 "$ST"
assert_eq "S98 start left the existing regular log alone" \
  "previous run" "$(cat "$S98_LOG")"
assert_contains "S98 start creates the log with noclobber" \
  "$(cat "$S98")" "set -C"
assert_contains "S98 start noclobber-creates the log path" \
  "$(cat "$S98")" ': >"$LOG"'

# This box has no /usr/bin/property_service, so the live redirect is never
# taken. Copy the script with those two absolute paths rewritten so start
# actually opens the log: a planted symlink at that moment used to be
# followed by `>`. noclobber (O_EXCL) must refuse it instead.
S98_FAKE="$(mktemp -d)"
S98_FAKE_BIN="$S98_FAKE/property_service"
printf '#!/bin/sh\nexit 0\n' >"$S98_FAKE_BIN"
chmod +x "$S98_FAKE_BIN"
S98_FAKE_LOG="$S98_FAKE/property_service.log"
S98_FAKE_DATA="$S98_FAKE/miio_prop"
S98_FAKE_SCRIPT="$S98_FAKE/S98property-service"
sed -e "s|/tmp/property_service.log|$S98_FAKE_LOG|g" \
    -e "s|/usr/bin/property_service|$S98_FAKE_BIN|g" \
    -e "s|/data/local/miio_prop|$S98_FAKE_DATA|g" \
    "$S98_REAL" >"$S98_FAKE_SCRIPT"
S98_VICTIM="$(mktemp)"
printf 'not a log\n' >"$S98_VICTIM"
ln -sf "$S98_VICTIM" "$S98_FAKE_LOG"
run sh "$S98_FAKE_SCRIPT" start
assert_eq "S98 fake-binary start with a planted log symlink exits 0" 0 "$ST"
assert_eq "S98 fake-binary start did not truncate the symlink target" \
  "not a log" "$(cat "$S98_VICTIM")"
if [ -h "$S98_FAKE_LOG" ]; then
  fail "S98 fake-binary start left a symlink at its log path"
else
  pass "S98 fake-binary start did not log through a planted symlink"
fi
rm -f "$S98_VICTIM"
rm -rf "$S98_FAKE"

# The data directory moved inside the property_service test, so `start` is a
# no-op on a box that has no property_service — which is what let the two
# symlink cases above run at all.
if [ ! -e /usr/bin/property_service ] && [ ! -d /data/local/miio_prop ]; then
  pass "S98 start created no /data/local/miio_prop without property_service"
fi

# ---- `restart` re-ran the file through $0, so it was the caller's to redirect -
# `restart` was the only subcommand that did not do its own work: it spelled
# itself `"$0" stop` and `"$0" start`. Both halves then depended on things the
# script does not control, and the `exit 0` at the bottom covers every branch,
# so each failure reported success:
#
#   * no execute bit on the file — what a `cp` out of this repo or an unpack
#     from a tarball leaves behind — turned both halves into "Permission
#     denied" from the shell, and restart stopped and started nothing;
#   * a slashless $0 (both dash and bash load a script operand with no slash
#     from the cwd but leave $0 as given) sent both halves back through a
#     *PATH lookup*, so an earlier directory on PATH decided what restart ran
#     — as root, out of the init sequence.
#
# Asserted on the work rather than the wording: the symlink at $LOG is cleared
# by do_start and by nothing else, so it is the marker that start actually
# ran. The decoy is named for the script and made executable, so a PATH lookup
# finds it in preference to the non-executable copy under test.
S98_RESTART_TMP="$(mktemp -d)"
S98_DECOY_BIN="$(mktemp -d)"
cp "$S98" "$S98_RESTART_TMP/S98property-service"
chmod 644 "$S98_RESTART_TMP/S98property-service"
printf '#!/bin/sh\necho "S98-DECOY-RAN $*"\nexit 0\n' \
  >"$S98_DECOY_BIN/S98property-service"
chmod +x "$S98_DECOY_BIN/S98property-service"

S98_VICTIM="$(mktemp)"
printf 'not a log\n' >"$S98_VICTIM"
ln -sf "$S98_VICTIM" "$S98_LOG"
OUT="$(cd "$S98_RESTART_TMP" \
  && PATH="$S98_DECOY_BIN:$PATH" sh S98property-service restart 2>&1)"
ST=$?
assert_eq "S98 restart without an execute bit exits 0" 0 "$ST"
assert_not_contains "S98 restart does not re-exec itself" "$OUT" \
  "Permission denied"
assert_not_contains "S98 restart does not take a PATH lookup" "$OUT" \
  "S98-DECOY-RAN"
assert_contains "S98 restart reached start" "$OUT" "is a symlink"
if [ -h "$S98_LOG" ]; then
  fail "S98 restart should clear a symlink at its log path"
else
  pass "S98 restart cleared the symlink at its log path"
fi
assert_eq "S98 restart did not truncate the symlink target" \
  "not a log" "$(cat "$S98_VICTIM")"
rm -f "$S98_VICTIM" "$S98_LOG"

# The execute-bit half on its own: an absolute $0 cannot be answered by a PATH
# lookup, so with the decoy out of the way the only outcome left for the
# re-exec was "Permission denied" — twice, and still exit 0.
S98_VICTIM="$(mktemp)"
printf 'not a log\n' >"$S98_VICTIM"
ln -sf "$S98_VICTIM" "$S98_LOG"
run sh "$S98_RESTART_TMP/S98property-service" restart
assert_eq "S98 restart via an absolute non-executable path exits 0" 0 "$ST"
assert_not_contains "S98 restart never shells out to its own path" "$OUT" \
  "Permission denied"
assert_contains "S98 restart via an absolute path reached start" "$OUT" \
  "is a symlink"
assert_eq "S98 restart via an absolute path spared the symlink target" \
  "not a log" "$(cat "$S98_VICTIM")"
rm -f "$S98_VICTIM" "$S98_LOG"
rm -rf "$S98_RESTART_TMP" "$S98_DECOY_BIN"

rm -f "$S98_LOG"
S98="$S98_REAL"
rm -rf "$S98_ISO_TMP"
unset S98_ISO_TMP S98_REAL

# ---- S99's `restart` had the same $0 re-exec, driving the role instead -------
# Same two failures as the S98 case above, on the script that pins the
# router's role. `sh S99local-overrides restart` on a copy without the execute
# bit got "Permission denied" twice and answered 0: the watcher already running
# was neither killed nor replaced, so it kept re-applying whatever role it was
# started with every 15s — precisely the state restart exists to get out of —
# and `gw_runlevel -s auto` never ran. A slashless $0 handed both halves to a
# PATH lookup, as root out of init.
#
# Same rewritten-copy harness as the start_watch cases above, for the same
# reason: the two constants this script compiles in are a root-owned binary
# and a fixed /tmp path.
S99R_TMP="$(mktemp -d)"
S99R_DECOY_BIN="$(mktemp -d)"
S99R_COPY="$S99R_TMP/S99local-overrides"
S99R_GW="$S99R_TMP/gw_runlevel"
S99R_PIDFILE="$S99R_TMP/watch.pid"
S99R_CALLS="$S99R_TMP/gw.calls"
cat >"$S99R_GW" <<EOF
#!/bin/sh
echo "\$*" >>"$S99R_CALLS"
exit 0
EOF
chmod +x "$S99R_GW"
sed -e "s|^GW=.*|GW=$S99R_GW|" -e "s|^PIDFILE=.*|PIDFILE=$S99R_PIDFILE|" \
  "$S99" >"$S99R_COPY"
chmod 644 "$S99R_COPY"
printf '#!/bin/sh\necho "S99-DECOY-RAN $*"\nexit 0\n' \
  >"$S99R_DECOY_BIN/S99local-overrides"
chmod +x "$S99R_DECOY_BIN/S99local-overrides"

assert_contains "S99 restart copy points at the fake gw_runlevel" \
  "$(sed -n '1,16p' "$S99R_COPY")" "GW=$S99R_GW"
assert_contains "S99 restart copy points at the throwaway pidfile" \
  "$(sed -n '1,16p' "$S99R_COPY")" "PIDFILE=$S99R_PIDFILE"

# The watcher `start` leaves behind holds the fds it inherited, so collect
# through a file and wait only on the foreground script — a command
# substitution would block on the watcher forever.
run_slashless_restart() { # -> $OUT, $ST, with $0 = the bare script name
  (
    cd "$S99R_TMP" \
      && PATH="$S99R_DECOY_BIN:$PATH" sh S99local-overrides restart
  ) >"$S99R_TMP/out" 2>&1
  ST=$?
  OUT="$(cat "$S99R_TMP/out" 2>/dev/null)"
}

: >"$S99R_CALLS"
run_slashless_restart
assert_eq "S99 restart without an execute bit exits 0" 0 "$ST"
assert_not_contains "S99 restart does not re-exec itself" "$OUT" \
  "Permission denied"
assert_not_contains "S99 restart does not take a PATH lookup" "$OUT" \
  "S99-DECOY-RAN"
assert_contains "S99 restart applied the runlevel" \
  "$(cat "$S99R_CALLS" 2>/dev/null)" "-s auto"
S99R_FIRST="$(cat "$S99R_PIDFILE" 2>/dev/null || echo)"
if [ -n "$S99R_FIRST" ] && kill -0 "$S99R_FIRST" 2>/dev/null; then
  pass "S99 restart recorded a live watcher pid"
else
  fail "S99 restart recorded no live watcher pid (got [$S99R_FIRST])"
fi

# And restart still cannot stack watchers: the second one has to replace the
# first, not join it. This is the invariant the file opens by claiming, and the
# re-exec was the only caller that reached it through a second process.
: >"$S99R_CALLS"
run_slashless_restart
assert_eq "S99 second restart exits 0" 0 "$ST"
assert_contains "S99 second restart re-applied the runlevel" \
  "$(cat "$S99R_CALLS" 2>/dev/null)" "-s auto"
i=0
while [ "$i" -lt 50 ] && kill -0 "$S99R_FIRST" 2>/dev/null; do
  sleep 0.1
  i=$((i + 1))
done
if kill -0 "$S99R_FIRST" 2>/dev/null; then
  fail "S99 restart must replace the previous watcher, not stack on it"
  kill "$S99R_FIRST" 2>/dev/null
else
  pass "S99 restart replaced the previous watcher"
fi
S99R_SECOND="$(cat "$S99R_PIDFILE" 2>/dev/null || echo)"
if [ -n "$S99R_SECOND" ] && kill -0 "$S99R_SECOND" 2>/dev/null; then
  pass "S99 second restart recorded a live watcher pid"
else
  fail "S99 second restart recorded no live watcher pid (got [$S99R_SECOND])"
fi
case "$S99R_SECOND" in
  '' | *[!0123456789]*) ;;
  0) ;;
  *) kill "$S99R_SECOND" 2>/dev/null ;;
esac

# The execute-bit half on its own, as for S98: an absolute $0 leaves the
# re-exec no PATH to be answered from, so the role simply stopped being
# re-applied while restart reported success.
: >"$S99R_CALLS"
sh "$S99R_COPY" restart >"$S99R_TMP/out" 2>&1
ST=$?
OUT="$(cat "$S99R_TMP/out" 2>/dev/null)"
assert_eq "S99 restart via an absolute non-executable path exits 0" 0 "$ST"
assert_not_contains "S99 restart never shells out to its own path" "$OUT" \
  "Permission denied"
assert_contains "S99 restart via an absolute path applied the runlevel" \
  "$(cat "$S99R_CALLS" 2>/dev/null)" "-s auto"
S99R_THIRD="$(cat "$S99R_PIDFILE" 2>/dev/null || echo)"
case "$S99R_THIRD" in
  '' | *[!0123456789]*) fail "S99 restart via an absolute path recorded no watcher" ;;
  0) fail "S99 restart via an absolute path recorded pid 0" ;;
  *)
    pass "S99 restart via an absolute path recorded a watcher"
    kill "$S99R_THIRD" 2>/dev/null
    ;;
esac
rm -rf "$S99R_TMP" "$S99R_DECOY_BIN"

# ---- S99 start lists ro.sys.lanip first on eth0 (fake ip, no real eth0) ----
# Vendor central_service advertises the first IPv4 on eth0. The live
# sequence that made it print ip:192.168.1.206 is add lanip/32, then
# del+readd of 192.168.139.2/24 so 206 is listed first and the OrbStack
# default route stays. Missing `ip`, missing lanip, or missing eth0 is
# skip, not a failed init. A failed add of 206 must not del the last IPv4.
#
# Same rewritten-copy harness as the start_watch cases: the constants
# this script compiles in are a root-owned binary, a fixed /tmp path,
# and /etc/platform.conf. A fake `ip` records argv and keeps a text
# state file; nothing here needs a real eth0, and PATH without `ip` is
# the skip the existing start cases already rely on.
echo "== S99 start: eth0 lanip order (fake ip, no real eth0) =="

# The watcher used to hammer gw_runlevel every 15s without re-listing
# lanip first on eth0. OrbStack DHCP / a leftover del+readd of 139.2 puts
# that address first again, and vendor central_service then advertises
# 192.168.139.2 until S99 restart. apply_br_lan_election stays out of the
# loop (it used to recreate dummy br-lan). Source, not a live 15s wait.
S99_WATCH_LOOP="$(awk '/^start_watch\(\)/,/^}/' "$S99")"
assert_contains "S99 watcher re-applies eth0 lanip order"   "$S99_WATCH_LOOP" "apply_eth0_lanip ||"
assert_contains "S99 watcher still restores OrbStack default after lanip"   "$S99_WATCH_LOOP" "ensure_orbstack_default ||"
assert_not_contains "S99 watcher still does not recreate dummy br-lan"   "$S99_WATCH_LOOP" "apply_br_lan_election ||"

S99IP_TMP="$(mktemp -d)"
S99IP_COPY="$S99IP_TMP/S99local-overrides"
S99IP_GW="$S99IP_TMP/gw_runlevel"
S99IP_PIDFILE="$S99IP_TMP/watch.pid"
S99IP_CONF="$S99IP_TMP/platform.conf"
S99IP_CALLS="$S99IP_TMP/ip.calls"
S99IP_STATE="$S99IP_TMP/ip.state"
S99IP_GWCALLS="$S99IP_TMP/gw.calls"
S99IP_BIN="$S99IP_TMP/bin"
mkdir -p "$S99IP_BIN"

cat >"$S99IP_GW" <<EOF
#!/bin/sh
echo "\$*" >>"$S99IP_GWCALLS"
exit 0
EOF
chmod +x "$S99IP_GW"

# Link real binaries by absolute path. `command -v kill`/`grep` are
# builtins on macOS and would plant a dangling relative symlink; a
# PATH that is only this directory then 127s on `rm`/`sh`/`kill`.
s99ip_link_tool() { # <dest> <name>
  if [ -x "/bin/$2" ]; then
    ln -sf "/bin/$2" "$1/$2"
  elif [ -x "/usr/bin/$2" ]; then
    ln -sf "/usr/bin/$2" "$1/$2"
  fi
}
for t in sh sleep kill sed rm mv cat mkdir ln chmod head grep; do
  s99ip_link_tool "$S99IP_BIN" "$t"
done

# Intercept the 45s TCP wait in start_watch so these cases stay offline
# and do not sleep; every other grep goes to the real binary. Unlink
# first: `>` follows the /usr/bin/grep symlink planted above.
S99IP_HOST_GREP="/usr/bin/grep"
[ -x "$S99IP_HOST_GREP" ] || S99IP_HOST_GREP="/bin/grep"
rm -f "$S99IP_BIN/grep"
cat >"$S99IP_BIN/grep" <<EOF
#!/bin/sh
for _g in "\$@"; do
  [ "\$_g" = "/proc/net/tcp" ] && exit 0
done
exec "$S99IP_HOST_GREP" "\$@"
EOF
chmod +x "$S99IP_BIN/grep"

cat >"$S99IP_BIN/ip" <<EOF
#!/bin/sh
echo "\$*" >>"$S99IP_CALLS"
if [ "\$1" = "addr" ] && [ "\$2" = "show" ]; then
  if [ -f "$S99IP_TMP/no_dev" ]; then
    echo "Device \\"eth0\\" does not exist." >&2
    exit 1
  fi
  cat "$S99IP_STATE"
  exit 0
fi
if [ "\$1" = "addr" ] && [ "\$2" = "add" ]; then
  _cidr="\$3"
  _addr="\${_cidr%%/*}"
  if [ -f "$S99IP_TMP/fail_add" ]; then
    echo "RTNETLINK answers: File exists" >&2
    exit 1
  fi
  if grep -q "inet \$_addr/" "$S99IP_STATE" 2>/dev/null; then
    echo "RTNETLINK answers: File exists" >&2
    exit 1
  fi
  _brd=""
  if [ "\$4" = "brd" ]; then
    _brd=" brd \$5"
  fi
  printf '    inet %s%s scope global eth0\\n' "\$_cidr" "\$_brd" >>"$S99IP_STATE"
  exit 0
fi
if [ "\$1" = "addr" ] && [ "\$2" = "del" ]; then
  _cidr="\$3"
  _addr="\${_cidr%%/*}"
  _n=0
  while read -r _a _b _rest || [ -n "\${_a:-}" ]; do
    [ "\$_a" = "inet" ] || continue
    _n=\$((_n + 1))
  done < "$S99IP_STATE"
  if [ "\$_n" -le 1 ]; then
    echo "S99-FAKE-IP: refusing to delete the last IPv4" >&2
    exit 1
  fi
  grep -v "inet \$_addr/" "$S99IP_STATE" >"$S99IP_TMP/ip.state.new" \
    && mv "$S99IP_TMP/ip.state.new" "$S99IP_STATE"
  exit 0
fi
exit 0
EOF
chmod +x "$S99IP_BIN/ip"

sed -e "s|^GW=.*|GW=$S99IP_GW|" \
    -e "s|^PIDFILE=.*|PIDFILE=$S99IP_PIDFILE|" \
    -e "s|^PLATFORM_CONF=.*|PLATFORM_CONF=$S99IP_CONF|" \
    "$S99" >"$S99IP_COPY"
chmod +x "$S99IP_COPY"

assert_contains "S99 lanip copy points at the fake gw_runlevel" \
  "$(sed -n '1,20p' "$S99IP_COPY")" "GW=$S99IP_GW"
assert_contains "S99 lanip copy points at the throwaway pidfile" \
  "$(sed -n '1,20p' "$S99IP_COPY")" "PIDFILE=$S99IP_PIDFILE"
assert_contains "S99 lanip copy points at the throwaway platform.conf" \
  "$(sed -n '1,20p' "$S99IP_COPY")" "PLATFORM_CONF=$S99IP_CONF"

s99ip_orb_first_state() {
  cat >"$S99IP_STATE" <<'EOS'
2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc pfifo_fast qlen 1000
    link/ether 00:11:22:33:44:55 brd ff:ff:ff:ff:ff:ff
    inet 192.168.139.2/24 brd 192.168.139.255 scope global eth0
EOS
}

s99ip_lan_first_state() {
  cat >"$S99IP_STATE" <<'EOS'
2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc pfifo_fast qlen 1000
    link/ether 00:11:22:33:44:55 brd ff:ff:ff:ff:ff:ff
    inet 192.168.1.206/31 brd 192.168.1.207 scope global eth0
    inet 192.168.139.2/24 brd 192.168.139.255 scope global eth0
EOS
}

s99ip_write_conf() { # <body>
  printf '%s\n' "$1" >"$S99IP_CONF"
}

s99ip_reset() {
  : >"$S99IP_CALLS"
  : >"$S99IP_GWCALLS"
  rm -f "$S99IP_TMP/fail_add" "$S99IP_TMP/no_dev"
  if [ -f "$S99IP_PIDFILE" ]; then
    _wp="$(cat "$S99IP_PIDFILE" 2>/dev/null)"
    case "$_wp" in
      '' | *[!0123456789]*) ;;
      0) ;;
      *) kill "$_wp" 2>/dev/null ;;
    esac
  fi
  rm -f "$S99IP_PIDFILE"
}

run_s99ip_start() { # PATH already includes S99IP_BIN
  PATH="$S99IP_BIN:$PATH" /bin/sh "$S99IP_COPY" start >"$S99IP_TMP/out" 2>&1
  ST=$?
  OUT="$(cat "$S99IP_TMP/out" 2>/dev/null)"
}

s99ip_line_of() { # <file> <needle>
  _n=0
  _found=""
  while IFS= read -r _l || [ -n "$_l" ]; do
    _n=$((_n + 1))
    case "$_l" in
      *"$2"*) _found="$_n"; break ;;
    esac
  done < "$1"
  printf '%s' "$_found"
}

s99ip_first_inet() {
  while read -r _a _b _rest || [ -n "${_a:-}" ]; do
    if [ "$_a" = "inet" ]; then
      printf '%s' "${_b%%/*}"
      return 0
    fi
  done < "$S99IP_STATE"
}

# Missing `ip`: skip quietly, still pin the runlevel, still start the watcher.
s99ip_reset
s99ip_write_conf "ro.sys.priority=160.0.0
ro.sys.mqttport=18883
ro.sys.lanip=192.168.1.206"
NOIP_BIN="$(mktemp -d)"
for t in sh sleep kill sed rm mv cat mkdir ln chmod head grep; do
  s99ip_link_tool "$NOIP_BIN" "$t"
done
# Keep the /proc/net/tcp intercept; do not copy the fake `ip`.
ln -sf "$S99IP_BIN/grep" "$NOIP_BIN/grep"
PATH="$NOIP_BIN" /bin/sh "$S99IP_COPY" start >"$S99IP_TMP/out" 2>&1
ST=$?
OUT="$(cat "$S99IP_TMP/out" 2>/dev/null)"
assert_eq "S99 start without ip exits 0" 0 "$ST"
assert_contains "S99 start without ip still applied the runlevel" \
  "$(cat "$S99IP_GWCALLS" 2>/dev/null)" "-s auto"
assert_not_contains "S99 start without ip does not mention ip" "$OUT" "ip addr"
assert_not_contains "S99 start without ip prints no production DID" "$OUT" \
  "100000001"
if [ -f "$S99IP_PIDFILE" ]; then
  pass "S99 start without ip still recorded the watcher"
else
  fail "S99 start without ip should still record the watcher"
fi
s99ip_reset
rm -rf "$NOIP_BIN"

# Missing lanip key: do not touch eth0 addresses. Still restore the
# OrbStack default that a previous del+readd of 139.2/24 may have dropped.
s99ip_reset
s99ip_orb_first_state
s99ip_write_conf "ro.sys.priority=160.0.0
ro.sys.mqttport=18883"
run_s99ip_start
assert_eq "S99 start without lanip exits 0" 0 "$ST"
assert_contains "S99 start without lanip still applied the runlevel" \
  "$(cat "$S99IP_GWCALLS" 2>/dev/null)" "-s auto"
assert_not_contains "S99 start without lanip never adds lanip" \
  "$(cat "$S99IP_CALLS" 2>/dev/null)" "addr add"
assert_not_contains "S99 start without lanip never dels 139.2" \
  "$(cat "$S99IP_CALLS" 2>/dev/null)" "addr del"
assert_contains "S99 start without lanip still restores OrbStack default" \
  "$(cat "$S99IP_CALLS" 2>/dev/null)" "route add default via 192.168.139.1 dev eth0"
s99ip_reset

# Invalid lanip: skip, do not pass garbage to `ip addr add`.
s99ip_reset
s99ip_orb_first_state
s99ip_write_conf "ro.sys.priority=160.0.0
ro.sys.lanip=not-an-ip"
run_s99ip_start
assert_eq "S99 start with invalid lanip exits 0" 0 "$ST"
assert_not_contains "S99 start with invalid lanip never adds lanip" \
  "$(cat "$S99IP_CALLS" 2>/dev/null)" "addr add"
assert_contains "S99 start with invalid lanip still restores OrbStack default" \
  "$(cat "$S99IP_CALLS" 2>/dev/null)" "route add default via 192.168.139.1 dev eth0"
s99ip_reset

# No eth0: show fails, skip, never add or del.
s99ip_reset
s99ip_orb_first_state
s99ip_write_conf "ro.sys.priority=160.0.0
ro.sys.mqttport=18883
ro.sys.lanip=192.168.1.206"
touch "$S99IP_TMP/no_dev"
run_s99ip_start
assert_eq "S99 start without eth0 exits 0" 0 "$ST"
assert_contains "S99 start without eth0 still applied the runlevel" \
  "$(cat "$S99IP_GWCALLS" 2>/dev/null)" "-s auto"
assert_not_contains "S99 start without eth0 never adds lanip" \
  "$(cat "$S99IP_CALLS" 2>/dev/null)" "addr add"
assert_not_contains "S99 start without eth0 never dels 139.2" \
  "$(cat "$S99IP_CALLS" 2>/dev/null)" "addr del"
s99ip_reset

# Failed add of 206: do not del the last (only) IPv4 on eth0.
s99ip_reset
s99ip_orb_first_state
s99ip_write_conf "ro.sys.priority=160.0.0
ro.sys.mqttport=18883
ro.sys.lanip=192.168.1.206"
touch "$S99IP_TMP/fail_add"
run_s99ip_start
assert_eq "S99 start when lanip add fails exits 0" 0 "$ST"
assert_contains "S99 start when lanip add fails still applied the runlevel" \
  "$(cat "$S99IP_GWCALLS" 2>/dev/null)" "-s auto"
assert_contains "S99 start when lanip add fails still tried the add" \
  "$(cat "$S99IP_CALLS" 2>/dev/null)" "addr add 192.168.1.206/31 brd 192.168.1.207 dev eth0"
assert_not_contains "S99 start when lanip add fails never dels 139.2" \
  "$(cat "$S99IP_CALLS" 2>/dev/null)" "addr del"
assert_contains "S99 start when lanip add fails left 139.2 on eth0" \
  "$(cat "$S99IP_STATE")" "inet 192.168.139.2/24"
s99ip_reset

# Already listed first: do not shuffle 139.2.
s99ip_reset
s99ip_lan_first_state
s99ip_write_conf "ro.sys.priority=160.0.0
ro.sys.mqttport=18883
ro.sys.lanip=192.168.1.206"
run_s99ip_start
assert_eq "S99 start when lanip is already first exits 0" 0 "$ST"
assert_not_contains "S99 start when lanip is already first never adds lanip" \
  "$(cat "$S99IP_CALLS" 2>/dev/null)" "addr add"
assert_not_contains "S99 start when lanip is already first never dels" \
  "$(cat "$S99IP_CALLS" 2>/dev/null)" "addr del"
assert_eq "S99 start when lanip is already first left 206 first" \
  "192.168.1.206" "$(s99ip_first_inet)"
assert_contains "S99 start when lanip is already first still restores OrbStack default" \
  "$(cat "$S99IP_CALLS" 2>/dev/null)" "route add default via 192.168.139.1 dev eth0"
s99ip_reset

# Live sequence: 139.2 first, add 206/31, del+readd 139.2/24, 206 listed first.
s99ip_reset
s99ip_orb_first_state
s99ip_write_conf "ro.sys.priority=160.0.0
ro.sys.mqttport=18883
ro.sys.lanip=192.168.1.206"
run_s99ip_start
assert_eq "S99 start (lanip order) exits 0" 0 "$ST"
assert_contains "S99 start (lanip order) still applied the runlevel" \
  "$(cat "$S99IP_GWCALLS" 2>/dev/null)" "-s auto"
assert_not_contains "S99 start (lanip order) prints no production DID" "$OUT" \
  "100000001"
S99IP_ADD="$(s99ip_line_of "$S99IP_CALLS" "addr add 192.168.1.206/31 brd 192.168.1.207 dev eth0")"
S99IP_DEL="$(s99ip_line_of "$S99IP_CALLS" "addr del 192.168.139.2/24 dev eth0")"
S99IP_RE="$(s99ip_line_of "$S99IP_CALLS" "addr add 192.168.139.2/24 brd 192.168.139.255 dev eth0")"
S99IP_DEF="$(s99ip_line_of "$S99IP_CALLS" "route add default via 192.168.139.1 dev eth0")"
if [ -n "$S99IP_ADD" ] && [ -n "$S99IP_DEL" ] && [ -n "$S99IP_RE" ] \
  && [ "$S99IP_ADD" -lt "$S99IP_DEL" ] && [ "$S99IP_DEL" -lt "$S99IP_RE" ]; then
  pass "S99 start added 206/31 then del+readd of 139.2/24"
else
  fail "S99 start should add 206/31, then del 139.2/24, then readd 139.2/24 (add=$S99IP_ADD del=$S99IP_DEL readd=$S99IP_RE calls=[$(tr '\n' ';' < "$S99IP_CALLS")])"
fi
if [ -n "$S99IP_RE" ] && [ -n "$S99IP_DEF" ] && [ "$S99IP_RE" -lt "$S99IP_DEF" ]; then
  pass "S99 start restored OrbStack default after del+readd of 139.2/24"
else
  fail "S99 start should restore default via 192.168.139.1 after readd (readd=$S99IP_RE def=$S99IP_DEF calls=[$(tr '\n' ';' < "$S99IP_CALLS")])"
fi
assert_eq "S99 start listed 192.168.1.206 first on eth0" \
  "192.168.1.206" "$(s99ip_first_inet)"
assert_contains "S99 start restored 139.2/24 after the reorder" \
  "$(cat "$S99IP_STATE")" "inet 192.168.139.2/24"
s99ip_reset

# Leftover wider prefix: the old /30 on-linked .204-.207 and blackholed the
# Mac's static .204. The VM's network state outlives a container restart, so
# start must replace a wrong-prefix lanip with the /31, even when it is first.
s99ip_reset
cat >"$S99IP_STATE" <<'EOS'
2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc pfifo_fast qlen 1000
    link/ether 00:11:22:33:44:55 brd ff:ff:ff:ff:ff:ff
    inet 192.168.1.206/30 brd 192.168.1.207 scope global eth0
    inet 192.168.139.2/24 brd 192.168.139.255 scope global eth0
EOS
s99ip_write_conf "ro.sys.priority=160.0.0
ro.sys.mqttport=18883
ro.sys.lanip=192.168.1.206"
run_s99ip_start
assert_eq "S99 start with leftover 206/30 exits 0" 0 "$ST"
assert_contains "S99 start deleted the leftover 206/30" \
  "$(cat "$S99IP_CALLS" 2>/dev/null)" "addr del 192.168.1.206/30 dev eth0"
assert_contains "S99 start re-added 206/31 after the migration" \
  "$(cat "$S99IP_CALLS" 2>/dev/null)" "addr add 192.168.1.206/31 brd 192.168.1.207 dev eth0"
assert_not_contains "S99 start left no 206/30 on eth0" \
  "$(cat "$S99IP_STATE")" "inet 192.168.1.206/30"
assert_contains "S99 start left 206/31 on eth0" \
  "$(cat "$S99IP_STATE")" "inet 192.168.1.206/31"
assert_eq "S99 start listed 192.168.1.206 first after the migration" \
  "192.168.1.206" "$(s99ip_first_inet)"
s99ip_reset
rm -rf "$S99IP_TMP"

# ===========================================================================
echo "== ota-apply watcher (XH_OTA_APPLY=0 gate + pidfile reap) =="

sb="$(make_sandbox false false false false)"
assert_contains "up.sh honors XH_OTA_APPLY=0" "$(cat "$sb/scripts/up.sh")" "XH_OTA_APPLY"
assert_contains "up.sh writes ota-apply pidfile" "$(cat "$sb/scripts/up.sh")" \
  "data/local/ota-apply.pid"
assert_contains "up.sh logs ota-apply under data/log" "$(cat "$sb/scripts/up.sh")" \
  "data/log/ota-apply.log"
assert_contains "clean.sh reaps ota-apply pidfile" "$(cat "$sb/scripts/clean.sh")" \
  "ota-apply.pid"
assert_contains "up.sh writes prod-splice pidfile" "$(cat "$sb/scripts/up.sh")" \
  "data/local/prod-splice.pid"
assert_contains "up.sh logs prod-splice under data/log" "$(cat "$sb/scripts/up.sh")" \
  "data/log/prod-splice.log"
assert_contains "up.sh starts lan/prod_splice.py" "$(cat "$sb/scripts/up.sh")" \
  "lan/prod_splice.py"
assert_contains "clean.sh reaps prod-splice pidfile" "$(cat "$sb/scripts/clean.sh")" \
  "prod-splice.pid"
assert_contains "clean.sh reaps xh-mac pidfile" "$(cat "$sb/scripts/clean.sh")" \
  "xh-mac.pid"
assert_not_contains "up.sh never names the blocked-primary fuse" \
  "$(cat "$sb/scripts/up.sh")" "primary-blocked"
rm -rf "$sb"

# Leftover host python from a previous xh up. clean.sh must SIGTERM it even
# though the sandbox exports XH_OTA_APPLY=0 (so up.sh will not start another).
reset_docker_marker
sb="$(make_sandbox false false false false)"
mkdir -p "$sb/data/local" "$sb/data/log"
sleep 120 &
dummy=$!
printf '%s\n' "$dummy" >"$sb/data/local/ota-apply.pid"
run "$sb/scripts/clean.sh"
assert_eq "clean (leftover ota-apply) exits 0" 0 "$ST"
_alive=1
for _i in 1 2 3 4 5 6 7 8 9 10; do
  if ! kill -0 "$dummy" 2>/dev/null; then
    _alive=0
    break
  fi
  sleep 0.1
done
if [ "$_alive" = 0 ]; then
  pass "clean SIGTERM'd leftover ota-apply"
else
  fail "clean should SIGTERM leftover ota-apply pid $dummy"
  kill -TERM "$dummy" 2>/dev/null || true
fi
if [ -e "$sb/data/local/ota-apply.pid" ]; then
  fail "clean should remove leftover ota-apply.pid"
else
  pass "clean removed leftover ota-apply.pid"
fi
rm -rf "$sb"

sb="$(make_sandbox false false false false)"
mkdir -p "$sb/data/local"
sleep 120 &
dummy=$!
printf '%s\n' "$dummy" >"$sb/data/local/ota-apply.pid"
run "$sb/scripts/mesh-up.sh" stop
assert_eq "mesh stop (leftover ota-apply) exits 0" 0 "$ST"
_alive=1
for _i in 1 2 3 4 5 6 7 8 9 10; do
  if ! kill -0 "$dummy" 2>/dev/null; then
    _alive=0
    break
  fi
  sleep 0.1
done
if [ "$_alive" = 0 ]; then
  pass "mesh stop SIGTERM'd leftover ota-apply"
else
  fail "mesh stop should SIGTERM leftover ota-apply pid $dummy"
  kill -TERM "$dummy" 2>/dev/null || true
fi
if [ -e "$sb/data/local/ota-apply.pid" ]; then
  fail "mesh stop should remove leftover ota-apply.pid"
else
  pass "mesh stop removed leftover ota-apply.pid"
fi
rm -rf "$sb"

reset_docker_marker
sb="$(make_sandbox false false false false)"
mkdir -p "$sb/data/local" "$sb/data/log"
sleep 120 &
dummy=$!
printf '%s\n' "$dummy" >"$sb/data/local/prod-splice.pid"
run "$sb/scripts/clean.sh"
assert_eq "clean (leftover prod-splice) exits 0" 0 "$ST"
_alive=1
for _i in 1 2 3 4 5 6 7 8 9 10; do
  if ! kill -0 "$dummy" 2>/dev/null; then
    _alive=0
    break
  fi
  sleep 0.1
done
if [ "$_alive" = 0 ]; then
  pass "clean SIGTERM'd leftover prod-splice"
else
  fail "clean should SIGTERM leftover prod-splice pid $dummy"
  kill -TERM "$dummy" 2>/dev/null || true
fi
if [ -e "$sb/data/local/prod-splice.pid" ]; then
  fail "clean should remove leftover prod-splice.pid"
else
  pass "clean removed leftover prod-splice.pid"
fi
rm -rf "$sb"

sb="$(make_sandbox false false false false)"
mkdir -p "$sb/data/local"
sleep 120 &
dummy=$!
printf '%s\n' "$dummy" >"$sb/data/local/prod-splice.pid"
run "$sb/scripts/mesh-up.sh" stop
assert_eq "mesh stop (leftover prod-splice) exits 0" 0 "$ST"
_alive=1
for _i in 1 2 3 4 5 6 7 8 9 10; do
  if ! kill -0 "$dummy" 2>/dev/null; then
    _alive=0
    break
  fi
  sleep 0.1
done
if [ "$_alive" = 0 ]; then
  pass "mesh stop SIGTERM'd leftover prod-splice"
else
  fail "mesh stop should SIGTERM leftover prod-splice pid $dummy"
  kill -TERM "$dummy" 2>/dev/null || true
fi
if [ -e "$sb/data/local/prod-splice.pid" ]; then
  fail "mesh stop should remove leftover prod-splice.pid"
else
  pass "mesh stop removed leftover prod-splice.pid"
fi
rm -rf "$sb"

# Real xh up (XH_OTA_APPLY unset) starts the watcher. Copy the module the
# sandbox otherwise omits, then let clean.sh reap it.
reset_docker_marker
sb="$(make_sandbox false false false false)"
mkdir -p "$sb/ot"
cp "$REPO/ot/ota_apply.py" "$sb/ot/ota_apply.py"
cp -a "$REPO/ot/ota" "$sb/ot/ota"
run env -u XH_OTA_APPLY "$sb/scripts/up.sh"
assert_eq "up (XH_OTA_APPLY unset) exits 0" 0 "$ST"
assert_contains "up (XH_OTA_APPLY unset) names the ota apply log" "$OUT" \
  "ota-apply.log"
_ota=""
if [ -f "$sb/data/local/ota-apply.pid" ]; then
  pass "up (XH_OTA_APPLY unset) wrote ota-apply.pid"
  IFS= read -r _ota <"$sb/data/local/ota-apply.pid" || :
else
  fail "up (XH_OTA_APPLY unset) should write ota-apply.pid"
fi
if [ -n "$_ota" ] && kill -0 "$_ota" 2>/dev/null; then
  pass "up (XH_OTA_APPLY unset) started ota-apply"
else
  fail "up (XH_OTA_APPLY unset) ota-apply is not running (pid [$_ota])"
fi
run "$sb/scripts/clean.sh"
_alive=0
if [ -n "$_ota" ] && kill -0 "$_ota" 2>/dev/null; then
  _alive=1
  for _i in 1 2 3 4 5 6 7 8 9 10; do
    if ! kill -0 "$_ota" 2>/dev/null; then
      _alive=0
      break
    fi
    sleep 0.1
  done
fi
if [ "$_alive" = 0 ]; then
  pass "clean reaped the up-started ota-apply"
else
  fail "clean should reap the up-started ota-apply pid $_ota"
  kill -TERM "$_ota" 2>/dev/null || true
fi
if [ -e "$sb/data/local/ota-apply.pid" ]; then
  fail "clean left ota-apply.pid after a real start"
else
  pass "clean cleared ota-apply.pid after a real start"
fi
rm -rf "$sb"
export XH_OTA_APPLY=0

# ===========================================================================
echo "== lan-nat.sh (18883/873 present, geek UI port absent) =="

sb="$(make_sandbox false false false false)"
NAT="$(cat "$sb/scripts/lan-nat.sh")"
assert_contains "lan-nat.sh DNATs MQTT 18883" "$NAT" "18883"
assert_contains "lan-nat.sh DNATs rsync 873" "$NAT" "873"
assert_contains "lan-nat.sh uses OUTPUT" "$NAT" "OUTPUT"
assert_contains "lan-nat.sh uses PREROUTING" "$NAT" "PREROUTING"
assert_not_contains "lan-nat.sh does not DNAT geek UI" "$NAT" "8086"
stale_rp02="$(printf '192.168.1.%d' 129)"
assert_not_contains "lan-nat.sh has no stale RP02 literal" "$NAT" "$stale_rp02"
assert_contains "lan-nat.sh last-resort is production.host" "$NAT" "192.168.1.202"
assert_contains "lan-nat.sh re-reads the observer seen file" "$NAT" \
  "production-central.seen"
assert_contains "lan-nat.sh re-check interval is 15s" "$NAT" "XH_LAN_NAT_CHECK_S:-15"
run env XH_LAN_NAT_DRY_RUN=1 "$sb/scripts/lan-nat.sh"
assert_eq "lan-nat dry-run exits 0" 0 "$ST"
assert_contains "lan-nat dry-run prints 18883" "$OUT" "18883"
assert_contains "lan-nat dry-run prints 873" "$OUT" "873"
assert_contains "lan-nat dry-run last-resort is 202" "$OUT" "192.168.1.202"
assert_not_contains "lan-nat dry-run omits stale RP02" "$OUT" "$stale_rp02"
assert_not_contains "lan-nat dry-run omits geek UI" "$OUT" "8086"
assert_contains "lan-nat dry-run names the re-check" "$OUT" "re-check"
assert_contains "lan-nat dry-run names the interval" "$OUT" "every 15s"
run env XH_LAN_NAT_DRY_RUN=1 XH_CENTRAL_HOST=192.168.1.50 "$sb/scripts/lan-nat.sh"
assert_eq "lan-nat dry-run honors XH_CENTRAL_HOST" 0 "$ST"
assert_contains "lan-nat dry-run DNATs the env host" "$OUT" "192.168.1.50"
assert_not_contains "lan-nat dry-run env host wins over last-resort" \
  "$OUT" "192.168.1.202"
run env XH_LAN_NAT_DRY_RUN=1 XH_CENTRAL_HOST=192.168.1.206 "$sb/scripts/lan-nat.sh"
assert_eq "lan-nat refuses this box as DST" 1 "$ST"
assert_contains "lan-nat names the refused DST" "$OUT" "refusing DNAT destination"
run env XH_LAN_NAT_DRY_RUN=1 XH_CENTRAL_HOST=127.0.0.1 "$sb/scripts/lan-nat.sh"
assert_eq "lan-nat refuses loopback as DST" 1 "$ST"
run env XH_LAN_NAT_DRY_RUN=1 MDNS_REFLECT_BIND=192.168.1.206 "$sb/scripts/lan-nat.sh"
assert_eq "lan-nat refuses this box as TO" 1 "$ST"
run "$sb/scripts/lan-nat.sh" --help
assert_eq "lan-nat --help exits 0" 0 "$ST"
assert_contains "lan-nat --help prints usage" "$OUT" "usage: lan-nat.sh"
assert_contains "lan-nat --help names the re-check interval" "$OUT" "every 15s"
assert_contains "lan-nat --help names the seen file" "$OUT" "production-central.seen"
assert_contains "lan-nat.sh is in default compose" \
  "$(cat "$REPO/docker-compose.yml")" "xh_lan_nat"
assert_not_contains "compose has no stale RP02 literal" \
  "$(cat "$REPO/docker-compose.yml")" "$stale_rp02"
assert_contains "compose passes XH_CENTRAL_HOST from the Mac" \
  "$(cat "$REPO/docker-compose.yml")" 'XH_CENTRAL_HOST: "${XH_CENTRAL_HOST:-}"'
assert_contains "ot_host is in default compose" \
  "$(cat "$REPO/docker-compose.yml")" $'\n  ot_host:'
assert_contains "xh up starts the Mac-side observer" \
  "$(cat "$REPO/scripts/up.sh")" 'mesh-up.sh" observe'
assert_contains "xh up resolves central_host.py on the Mac" \
  "$(cat "$REPO/scripts/up.sh")" 'central_host.py" host'
assert_contains "xh up names the lan-nat fallback" \
  "$(cat "$REPO/scripts/up.sh")" "xh_lan_nat will use its own default"
rm -rf "$sb"

# Resolver failure must not stop xh up: alpine lan-nat has its own last-resort.
reset_docker_marker
sb="$(make_sandbox false false false false)"
cat >"$sb/lib/central_host.py" <<'PY'
import sys
print("central_host: test-forced failure", file=sys.stderr)
raise SystemExit(2)
PY
run "$sb/scripts/up.sh"
assert_eq "up with failed central_host exits 0" 0 "$ST"
assert_contains "up names the lan-nat fallback on resolver failure" "$OUT" \
  "xh_lan_nat will use its own default"
assert_contains "up still composes after central_host failure" \
  "$(cat "$DOCKER_MARKER")" \
  "compose up -d --remove-orphans miot_central sidecar ot_host xh_lan_nat"
rm -rf "$sb"

# ===========================================================================
echo "== xh role retry (fuse stays until splice+nat+heartbeat) =="

sb="$(make_sandbox false false false false)"
mkdir -p "$sb/data/local"
printf '1\n' >"$sb/data/local/primary-blocked"
run "$sb/scripts/role.sh" retry
assert_eq "role retry without splice/nat/heartbeat exits 2" 2 "$ST"
assert_contains "role retry names the refusal" "$OUT" "role retry refused"
if [ -f "$sb/data/local/primary-blocked" ]; then
  pass "role retry left the fuse when preconditions were missing"
else
  fail "role retry must not delete the fuse when splice/nat/heartbeat are missing"
fi
rm -rf "$sb"

RETRY_BIN="$(mktemp -d)"
RETRY_EXEC="$RETRY_BIN/docker.exec"
: >"$RETRY_EXEC"
cat >"$RETRY_BIN/docker" <<EOF
#!/bin/sh
echo "\$*" >> "$RETRY_BIN/docker.calls"
case "\${1:-}" in
  info) exit 0 ;;
  inspect)
    printf '%s\n' true
    exit 0
    ;;
  exec)
    echo "\$*" >> "$RETRY_EXEC"
    exit 0
    ;;
esac
exit 0
EOF
chmod +x "$RETRY_BIN/docker"

sb="$(make_sandbox false false false false)"
mkdir -p "$sb/data/local"
printf '1\n' >"$sb/data/local/primary-blocked"
printf '%s 192.168.1.202\n' "$(date +%s)" >"$sb/data/local/production-central.seen"
run env PATH="$RETRY_BIN:$PATH" "$sb/scripts/role.sh" retry
assert_eq "role retry with nat+heartbeat but no splice exits 2" 2 "$ST"
if [ -f "$sb/data/local/primary-blocked" ]; then
  pass "role retry left the fuse when splice was missing"
else
  fail "role retry must not delete the fuse when splice is missing"
fi
assert_eq "role retry did not exec gw_runlevel without splice" \
  "" "$(cat "$RETRY_EXEC")"

sleep 120 &
dummy=$!
printf '%s\n' "$dummy" >"$sb/data/local/prod-splice.pid"
printf '1 192.168.1.202 extra\n' >"$sb/data/local/production-central.seen"
run env PATH="$RETRY_BIN:$PATH" "$sb/scripts/role.sh" retry
assert_eq "role retry with stale heartbeat exits 2" 2 "$ST"
if [ -f "$sb/data/local/primary-blocked" ]; then
  pass "role retry left the fuse when heartbeat was stale"
else
  fail "role retry must not delete the fuse when heartbeat is stale"
  printf '1\n' >"$sb/data/local/primary-blocked"
fi

printf '%s 192.168.1.202\n' "$(date +%s)" >"$sb/data/local/production-central.seen"
: >"$RETRY_EXEC"
run env PATH="$RETRY_BIN:$PATH" "$sb/scripts/role.sh" retry
assert_eq "role retry with splice+nat+heartbeat exits 0" 0 "$ST"
if [ -e "$sb/data/local/primary-blocked" ]; then
  fail "role retry should delete the fuse when preconditions are present"
else
  pass "role retry deleted the fuse when splice+nat+heartbeat were present"
fi
assert_contains "role retry execs gw_runlevel -s auto" \
  "$(cat "$RETRY_EXEC")" "exec miot_central gw_runlevel -s auto"
if kill -0 "$dummy" 2>/dev/null; then
  pass "role retry left the splice pid running"
  kill -TERM "$dummy" 2>/dev/null || true
else
  fail "role retry should not reap the splice pid"
fi
rm -f "$sb/data/local/prod-splice.pid"
rm -rf "$sb" "$RETRY_BIN"

# ===========================================================================
echo "== xh mesh up help / offline / compose still no xh_mdnsd =="

sb="$(make_sandbox false false false false)"
run "$sb/scripts/xh" mesh up -h
assert_eq "xh mesh up -h exit 0" 0 "$ST"
assert_contains "xh mesh up -h prints usage" "$OUT" "usage: xh mesh up"
assert_contains "xh mesh up -h names the pidfile" "$OUT" "data/local/xh-mac.pid"
assert_contains "xh mesh up -h names leftover splice pidfile" "$OUT" \
  "central-pass"
assert_contains "xh mesh up -h names leftover mdns pidfile" "$OUT" \
  "mdns-advertise"
assert_contains "xh mesh up -h names XH_OFFLINE" "$OUT" "XH_OFFLINE"
assert_contains "xh mesh up -h is --no-join" "$OUT" "--no-join"
assert_not_contains "xh mesh up -h does not claim cab join" "$OUT" "then cab join"
assert_not_contains "xh mesh up -h does not start tbus" "$OUT" "mesh up: pid"
assert_contains "mac_run.py reads production.lan_mac when XH_CAP_LAN_MAC is unset" \
  "$(cat "$sb/lan/mac_run.py")" "production.lan_mac"
assert_contains "mesh-up.sh reaps leftover mdns-advertise.pid" \
  "$(cat "$sb/scripts/mesh-up.sh")" "mdns-advertise.pid"
assert_contains "mesh-up.sh reaps leftover observer pidfile" \
  "$(cat "$sb/scripts/mesh-up.sh")" "mdns-observer.pid"
assert_contains "mesh-up.sh stop reaps ota-apply pidfile" \
  "$(cat "$sb/scripts/mesh-up.sh")" "ota-apply.pid"
assert_contains "mesh-up.sh stop reaps prod-splice pidfile" \
  "$(cat "$sb/scripts/mesh-up.sh")" "prod-splice.pid"
assert_contains "mesh-up.sh daemonizes lan.mac_run" \
  "$(cat "$sb/scripts/mesh-up.sh")" "lan.mac_run"
assert_contains "mac_run.py starts lan.mdns_advertise behind the gate" \
  "$(cat "$sb/lan/mac_run.py")" "lan.mdns_advertise"
assert_contains "mdnsd-run.sh execs vendor mdnsd" \
  "$(cat "$sb/scripts/mdnsd-run.sh")" '$BIN/mdnsd'
assert_contains "mdnsd-run.sh preloads getifaddrs ifhide" \
  "$(cat "$sb/scripts/mdnsd-run.sh")" 'libifhide.so'
assert_not_contains "mesh-up.sh does not pin MDNS_INSTANCE" \
  "$(cat "$sb/scripts/mesh-up.sh")" "MDNS_INSTANCE="
assert_not_contains "mesh-up.sh does not name the production instance" \
  "$(cat "$sb/scripts/mesh-up.sh")" "xiaomi-gateway-hub1-0001"
assert_contains "mac_run.py up passes --no-join" \
  "$(cat "$sb/lan/mac_run.py")" '"--no-join"'
assert_not_contains "mac_run.py does not export MDNS_PROFILE_ROLE=primary" \
  "$(cat "$sb/lan/mac_run.py")" 'MDNS_PROFILE_ROLE", "primary"'

run "$sb/scripts/xh" mesh stop -h
assert_eq "xh mesh stop -h exit 0" 0 "$ST"
assert_contains "xh mesh stop -h prints usage" "$OUT" "usage: xh mesh stop"
assert_contains "xh mesh stop -h names the supervisor pidfile" "$OUT" \
  "data/local/xh-mac.pid"
assert_contains "xh mesh stop -h names leftover splice pidfile" "$OUT" \
  "central-pass"
assert_contains "xh mesh stop -h names leftover mdns pidfile" "$OUT" \
  "mdns-advertise"

run "$sb/scripts/xh" mesh help
assert_contains "xh mesh help lists stop" "$OUT" "stop"

# Offline refuse is in the supervisor, before python3, so a spy that would
# listen if exec'd is never reached. Do not lsof live :784.
PYSPY_BIN="$(mktemp -d)"
PYSPY_CALLS="$PYSPY_BIN/python3.calls"
: >"$PYSPY_CALLS"
cat >"$PYSPY_BIN/python3" <<EOF
#!/bin/sh
echo "\$*" >>"$PYSPY_CALLS"
echo "spy would have listened" >&2
exit 0
EOF
chmod +x "$PYSPY_BIN/python3"
run env PATH="$PYSPY_BIN:$PATH" XH_OFFLINE=1 "$sb/scripts/xh" mesh up
assert_eq "offline xh mesh up exits 2" 2 "$ST"
assert_contains "offline xh mesh up names the switch" "$OUT" "XH_OFFLINE"
if [ -f "$sb/data/local/xh-mac.pid" ]; then
  fail "offline xh mesh up must not write a pidfile"
else
  pass "offline xh mesh up wrote no pidfile"
fi
if [ -f "$sb/data/local/central-pass.pid" ]; then
  fail "offline xh mesh up must not write a central-pass pidfile"
else
  pass "offline xh mesh up wrote no central-pass pidfile"
fi
if [ -f "$sb/data/local/mdns-advertise.pid" ]; then
  fail "offline xh mesh up must not write an mdns-advertise pidfile"
else
  pass "offline xh mesh up wrote no mdns-advertise pidfile"
fi
assert_eq "offline xh mesh up never invoked python3" "" "$(cat "$PYSPY_CALLS")"
rm -rf "$PYSPY_BIN" "$sb"

# Default compose (from an earlier up) still has no xh_mdnsd — restated here
# so this section owns the done-when item.
reset_docker_marker
sb="$(make_sandbox false false false false)"
run "$sb/scripts/up.sh"
assert_not_contains "default up still never composes xh_mdnsd" \
  "$(cat "$DOCKER_MARKER")" "sidecar xh_vendor"
rm -rf "$sb"

# ===========================================================================
echo "== checked-in hub.yaml: competing 中枢 faces stay off =="

HUBTXT="$(cat "$REPO/hub.yaml")"
assert_contains "hub.yaml advertises 备 _miot-central (prefix 0x04, not 主 0x14)" "$HUBTXT" \
  "  mdns_miot_central: true"
assert_contains "hub.yaml enables only heartbeat-gated secondary bootstrap" "$HUBTXT" \
  "  allow_secondary: true"
assert_contains "hub.yaml keeps mosquitto_18883 off" "$HUBTXT" \
  "  mosquitto_18883: false"
assert_contains "hub.yaml keeps 206:18883 closed" "$HUBTXT" \
  "  mosquitto_18883: false"
assert_contains "hub.yaml keeps allow_primary off" "$HUBTXT" \
  "  allow_primary: false"
assert_not_contains "hub.yaml does not set mosquitto_18883 true" "$HUBTXT" \
  "  mosquitto_18883: true"
assert_not_contains "hub.yaml does not set allow_primary true" "$HUBTXT" \
  "  allow_primary: true"

# ===========================================================================
# mesh-up daemonizes lan.mac_run. python3 is a spy: real interpreter for
# hubconf/lanplane, sleep for lan.mac_run. Gate honoring lives in
# lan/test_mac_run.py. Nothing here binds :18883, :784, or 224.0.0.251.
echo "== xh mesh up starts one supervisor; never 0001 =="

REAL_PY="$(command -v python3 || true)"
if [ -z "$REAL_PY" ] || [ ! -x "$REAL_PY" ]; then
  fail "python3 is required for mesh-up daemon tests (not found on PATH)"
else
  arm_mesh_hub() {  # $1 = sandbox
    sed "s/^  cab_meshd_join: false/  cab_meshd_join: true/" "$1/hub.yaml" \
      >"$1/hub.yaml.tmp" && mv "$1/hub.yaml.tmp" "$1/hub.yaml"
  }

  write_mesh_spy() {  # $1 = dir  (REAL_PY is captured above)
    _spy="$1"
    mkdir -p "$_spy"
    : >"$_spy/python3.calls"
    cat >"$_spy/python3" <<EOF
#!/bin/sh
echo "\$*" >> "$_spy/python3.calls"
echo "MDNS_INSTANCE=\${MDNS_INSTANCE-}" >> "$_spy/python3.calls"
_daemon=0
for _a in "\$@"; do
  case "\$_a" in
    lan.mac_run) _daemon=1 ;;
  esac
done
if [ "\$_daemon" -eq 0 ]; then
  exec "$REAL_PY" "\$@"
fi
echo "\$\$" > "$_spy/mac_run.pid"
exec sleep 60
EOF
    chmod +x "$_spy/python3"
  }

  wait_mesh_spy() {  # $1 = spy dir
    _wi=0
    while [ "$_wi" -lt 100 ] && [ ! -s "$1/mac_run.pid" ]; do
      sleep 0.05
      _wi=$((_wi + 1))
    done
  }

  read_test_pid() {  # $1 = pidfile
    [ -f "$1" ] || { echo ""; return 0; }
    _p=""
    IFS= read -r _p 2>/dev/null <"$1" || :
    printf '%s\n' "$_p"
  }

  pid_is_live() {  # $1 = pid
    [ -n "${1:-}" ] || return 1
    kill -0 "$1" 2>/dev/null
  }

  # --- up starts lan.mac_run all, writes xh-mac.pid ---
  SPY="$(mktemp -d)"
  write_mesh_spy "$SPY"
  sb="$(make_sandbox true false false false)"
  arm_mesh_hub "$sb"
  mkdir -p "$sb/data/local" "$sb/data/log"
  run env PATH="$SPY:$PATH" PYTHONPATH= MDNS_INSTANCE= \
    "$sb/scripts/xh" mesh up
  assert_eq "mesh up exits 0" 0 "$ST"
  assert_contains "mesh up names xh-mac" "$OUT" "xh-mac: pid"
  assert_contains "mesh up names mode all" "$OUT" "mode all"
  wait_mesh_spy "$SPY"
  MACPID="$(read_test_pid "$sb/data/local/xh-mac.pid")"
  if [ -n "$MACPID" ] && pid_is_live "$MACPID"; then
    pass "mesh up wrote live xh-mac.pid"
  else
    fail "mesh up should write live xh-mac.pid"
  fi
  CALLS="$(cat "$SPY/python3.calls")"
  assert_contains "mesh up invoked lan.mac_run" "$CALLS" "lan.mac_run"
  assert_contains "mesh up invoked lan.mac_run all" "$CALLS" "lan.mac_run all"
  assert_not_contains "mesh-up spy was not given production instance" "$CALLS" \
    "xiaomi-gateway-hub1-0001"
  assert_not_contains "mesh-up spy was not given production DID" "$CALLS" \
    "100000001"
  assert_not_contains "mesh up did not invoke children directly" "$CALLS" \
    "lan.central_pass"

  run env PATH="$SPY:$PATH" PYTHONPATH= MDNS_INSTANCE= \
    "$sb/scripts/xh" mesh up
  assert_eq "second mesh up is refused" 1 "$ST"
  assert_contains "second mesh up names already running" "$OUT" "already running"

  run env PATH="$SPY:$PATH" PYTHONPATH= "$sb/scripts/xh" mesh stop
  assert_eq "mesh stop exits 0 after up" 0 "$ST"
  sleep 0.2
  if pid_is_live "$MACPID"; then
    fail "mesh stop should SIGTERM the supervisor pid"
    kill -TERM "$MACPID" 2>/dev/null || true
  else
    pass "mesh stop SIGTERM'd xh-mac"
  fi
  if [ -e "$sb/data/local/xh-mac.pid" ]; then
    fail "mesh stop should remove xh-mac.pid"
  else
    pass "mesh stop removed xh-mac.pid"
  fi
  rm -rf "$SPY" "$sb"

  # --- leftover mesh-up.pid is reaped on stop ---
  SPY="$(mktemp -d)"
  write_mesh_spy "$SPY"
  sb="$(make_sandbox true false false false)"
  arm_mesh_hub "$sb"
  mkdir -p "$sb/data/local" "$sb/data/log"
  sleep 60 &
  TBUS_FAKE="$!"
  printf '%s\n' "$TBUS_FAKE" >"$sb/data/local/mesh-up.pid"
  run env PATH="$SPY:$PATH" PYTHONPATH= "$sb/scripts/xh" mesh up
  assert_eq "mesh up with leftover mesh-up.pid exits 0" 0 "$ST"
  wait_mesh_spy "$SPY"
  run env PATH="$SPY:$PATH" PYTHONPATH= "$sb/scripts/xh" mesh stop
  assert_eq "mesh stop after leftover mesh-up exits 0" 0 "$ST"
  sleep 0.2
  if pid_is_live "$TBUS_FAKE"; then
    fail "mesh stop should SIGTERM leftover mesh-up.pid"
    kill -TERM "$TBUS_FAKE" 2>/dev/null || true
  else
    pass "mesh stop SIGTERM'd leftover mesh-up.pid"
  fi
  wait "$TBUS_FAKE" 2>/dev/null || true
  rm -rf "$SPY" "$sb"

  # --- observe starts lan.mac_run observe, no all ---
  SPY="$(mktemp -d)"
  write_mesh_spy "$SPY"
  sb="$(make_sandbox true false false false true)"
  mkdir -p "$sb/data/local" "$sb/data/log"
  : >"$SPY/python3.calls"
  run env PATH="$SPY:$PATH" PYTHONPATH= \
    "$sb/scripts/xh" mesh observe
  assert_eq "mesh observe exits 0" 0 "$ST"
  assert_contains "mesh observe names mode observe" "$OUT" "mode observe"
  wait_mesh_spy "$SPY"
  CALLS="$(cat "$SPY/python3.calls")"
  assert_contains "mesh observe invoked lan.mac_run observe" "$CALLS" \
    "lan.mac_run observe"
  assert_not_contains "mesh observe did not start mode all" "$CALLS" \
    "lan.mac_run all"
  "$sb/scripts/xh" mesh stop >/dev/null 2>&1 || true
  rm -rf "$SPY" "$sb"
fi

# ---- rewrite_central_link_proxy followed a symlink at nginx.conf.xh-new ----
# $NGINX_CONF.xh-new is a well-known tmp next to nginx.conf. `>` after only
# `[ -h ]` followed a symlink planted in that window and truncated its
# target, as root — the hole S98 closed on /tmp/property_service.log and
# start_watch closed on the pidfile. Unlink + noclobber (O_EXCL).
echo "== S99 rewrite_central_link_proxy noclobber (fake nginx.conf) =="

S99NX_REWRITE="$(awk '/^rewrite_central_link_proxy\(\)/,/^}/' "$S99")"
assert_contains "S99 nginx rewrite noclobber-creates the tmp" \
  "$S99NX_REWRITE" "set -C"
assert_contains "S99 nginx rewrite unlinks the tmp first" \
  "$S99NX_REWRITE" 'rm -f "$tmp"'
assert_not_contains "S99 nginx rewrite no longer redirects through a check-then-open" \
  "$S99NX_REWRITE" 'if [ -h "$tmp" ]'

S99NX_TMP="$(mktemp -d)"
S99NX_COPY="$S99NX_TMP/S99local-overrides"
S99NX_GW="$S99NX_TMP/gw_runlevel"
S99NX_PIDFILE="$S99NX_TMP/watch.pid"
S99NX_CONF="$S99NX_TMP/platform.conf"
S99NX_NGINX="$S99NX_TMP/nginx.conf"
S99NX_VICTIM="$S99NX_TMP/victim"
S99NX_BIN="$S99NX_TMP/bin"
mkdir -p "$S99NX_BIN"
printf '#!/bin/sh\nexit 0\n' >"$S99NX_GW"
chmod +x "$S99NX_GW"
# No lanip: apply_eth0_lanip must not touch a real eth0.
printf 'ro.sys.priority=160.0.0\n' >"$S99NX_CONF"
printf 'proxy_pass http://unix:/tmp/central_link_server.sock;\n' >"$S99NX_NGINX"
printf 'not nginx\n' >"$S99NX_VICTIM"
s99nx_link_tool() {
  if [ -x "/bin/$2" ]; then
    ln -sf "/bin/$2" "$1/$2"
  elif [ -x "/usr/bin/$2" ]; then
    ln -sf "/usr/bin/$2" "$1/$2"
  fi
}
for t in sh sleep kill sed rm mv cat mkdir ln chmod head grep; do
  s99nx_link_tool "$S99NX_BIN" "$t"
done
S99NX_HOST_GREP="/usr/bin/grep"
[ -x "$S99NX_HOST_GREP" ] || S99NX_HOST_GREP="/bin/grep"
rm -f "$S99NX_BIN/grep"
cat >"$S99NX_BIN/grep" <<EOF
#!/bin/sh
for _g in "\$@"; do
  [ "\$_g" = "/proc/net/tcp" ] && exit 0
done
exec "$S99NX_HOST_GREP" "\$@"
EOF
chmod +x "$S99NX_BIN/grep"
sed -e "s|^GW=.*|GW=$S99NX_GW|" \
    -e "s|^PIDFILE=.*|PIDFILE=$S99NX_PIDFILE|" \
    -e "s|^PLATFORM_CONF=.*|PLATFORM_CONF=$S99NX_CONF|" \
    -e "s|^NGINX_CONF=.*|NGINX_CONF=$S99NX_NGINX|" \
    "$S99" >"$S99NX_COPY"
chmod +x "$S99NX_COPY"
assert_contains "S99 nginx copy points at the throwaway nginx.conf" \
  "$(sed -n '1,20p' "$S99NX_COPY")" "NGINX_CONF=$S99NX_NGINX"

ln -sf "$S99NX_VICTIM" "$S99NX_NGINX.xh-new"
PATH="$S99NX_BIN:$PATH" /bin/sh "$S99NX_COPY" start >"$S99NX_TMP/out" 2>&1
ST=$?
OUT="$(cat "$S99NX_TMP/out" 2>/dev/null)"
assert_eq "S99 start with a planted nginx.tmp symlink exits 0" 0 "$ST"
assert_eq "S99 nginx rewrite did not truncate the symlink target" \
  "not nginx" "$(cat "$S99NX_VICTIM")"
if [ -h "$S99NX_NGINX.xh-new" ]; then
  fail "S99 nginx rewrite left a symlink at nginx.conf.xh-new"
else
  pass "S99 nginx rewrite did not write through a planted symlink"
fi
assert_contains "S99 nginx rewrite replaced the sock upstream" \
  "$(cat "$S99NX_NGINX")" "http://127.0.0.1:18765"
assert_not_contains "S99 nginx rewrite no longer has the unix sock upstream" \
  "$(cat "$S99NX_NGINX")" "central_link_server.sock"
if [ -f "$S99NX_PIDFILE" ]; then
  _nxpid="$(cat "$S99NX_PIDFILE" 2>/dev/null)"
  case "$_nxpid" in
    '' | *[!0123456789]* | 0) ;;
    *) kill "$_nxpid" 2>/dev/null ;;
  esac
  rm -f "$S99NX_PIDFILE"
fi
rm -rf "$S99NX_TMP"

# ===========================================================================
# Must stay the last line; see the truncation guard at the top of this file.
_runner_complete
