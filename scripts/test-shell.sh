#!/usr/bin/env bash
# Offline test runner for the shell + CLI entrypoints in scripts/.
#
# Everything here runs without a network, without docker, and without touching
# the checked-in hub.yaml, lib/, or the repo's own identity/ dir. Each case that
# needs a different hub.yaml or an identity fixture builds a throwaway sandbox
# under $TMPDIR: it copies scripts/ and lib/ (read-only in the repo; the copies
# are disposable) and writes its own hub.yaml there, so lib/hubconf.py resolves
# to the sandbox rather than the real repo.
#
# docker/curl/sshpass are shadowed by fakes on PATH so no case can arm the LAN
# plane, reach a hub, or hit the network. A "docker compose ... up" attempt is
# recorded to a marker file and asserted against.
#
# Run:
#   scripts/test-shell.sh
#   bash scripts/test-shell.sh -v      # show each PASS line
#
# Exit status is 0 only if every assertion passed. This runner is independent of
# scripts/test.sh (the python unit suite); neither imports the other.
set -u

# Invoked as `sh scripts/test-shell.sh` (dash on Debian): dash `case` and
# command substitution drop or miss UTF-8 (the 客厅 model case). CI already
# uses bash; re-exec so `sh` and `bash` are the same runner.
if [ -z "${BASH_VERSION:-}" ]; then
  exec bash "$0" "$@"
fi

REPO="$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)"

# An inherited PYTHONPATH decides the sandbox cases, and it decides them the
# wrong way. The header above promises "lib/hubconf.py resolves to the sandbox
# rather than the real repo", and a sandbox arranges that by holding the only
# copy on the path — `cp -a "$REPO/lib"`, then `rm` of the one module the case
# is about. With $REPO/lib already on PYTHONPATH the child imports the real one
# instead, and nine cases invert: the incomplete-checkout branches of peers.py
# and of `xh_refuse_production` report the module as present, so
# "refuse fails closed without lib/identity_store.py" reads as exit 0.
#
# Those are the guards that say a missing module fails closed, so a run under
# `PYTHONPATH=/path/to/xiaomihub/lib bash scripts/test-shell.sh` — which is
# every run by someone who exported it for `python3 -m mesh.meshctl` — reports
# the identity refusal as failing open. It is a false alarm rather than a false
# pass, and it is the loudest possible one about the one thing this suite exists
# to check.
#
# Unset rather than saved and restored: nothing here reads it. Every case that
# needs a PYTHONPATH sets it on the command (`env PYTHONPATH=...`), always as a
# whole value and never appended to an inherited one, so clearing it changes
# nothing else. Same reasoning as run_online() below, which clears the offline
# switches for the cases whose subject is not the switch.
unset PYTHONPATH

# PYTHONPATH was not the only variable this runner inherits, and it is not the
# only one that decides cases: the offline switches, the values the shim binds
# and answers from, the ports mock_ot binds, the identity store root and the
# stok the device list sends are all read by something under test, and all
# reach the child through the same `env` the cases use. Measured, on a tree
# with nothing wrong with it: `XH_OFFLINE=1 bash scripts/test-shell.sh`
# reported 19 failures and a plausible developer environment reported 34.
#
# run_online() below was written for exactly this and says why; it covers the
# nine switches at the fourteen call sites that remembered to use it, and the
# sites that broke are the ones that did not. scripts/test-env.sh is the same
# answer applied where it cannot be forgotten, and it is a separate file
# because scripts/test.sh needs it too — see the note there.
# shellcheck source=test-env.sh
. "$REPO/scripts/test-env.sh"

VERBOSE=0
[ "${1:-}" = "-v" ] && VERBOSE=1

PASS=0
FAIL=0
FAILED_NAMES=""

# The tally at the bottom of this file is only reached if the whole file is
# read. A source cut short -- a bad merge, a partial checkout, a redirect that
# landed on the wrong file -- runs the cases up to the cut and then exits with
# the status of the last command it did reach, which for a `pass` is 0:
# `head -1500 scripts/test-shell.sh` was verified to report success having run
# a third of the suite and to say nothing about the rest. The final
# `[ "$FAIL" -eq 0 ]` cannot catch that, because a truncation is exactly the
# case where that line is one of the ones missing.
#
# So it is checked from the top, where a cut cannot remove the check, and what
# it looks for is the call at the very bottom. `^_runner_complete$` is a whole
# line, so this guard does not match itself and neither does the definition
# below it.
if ! grep -q '^_runner_complete$' "$0"; then
  echo "test-shell.sh: source is truncated (no _runner_complete call at the end);" >&2
  echo "test-shell.sh: refusing to report a status for a suite that is not all here" >&2
  exit 1
fi

# Floor on the assertions a complete run records. Deleting a block of cases is
# the other way this runner exits 0 without having checked what its header says
# it checks, and unlike a truncation it leaves the tally reachable, so the
# tally is what has to notice. Set below the real count with room for ordinary
# churn; raise it when the suite grows, and never lower it to make a deletion
# pass. lib/test_checked_in_config.py asserts this floor exists and is not
# nominal.
MIN_ASSERTIONS=3300

# Called as the last line of this file; see the guard above. Everything the run
# ends with lives here rather than inline so that "the end ran" is one word the
# guard can look for.
_runner_complete() {
  echo
  echo "===================================================="
  echo "shell tests: $PASS passed, $FAIL failed"
  if [ "$FAIL" -ne 0 ]; then
    echo "failed cases:$FAILED_NAMES"
  fi
  rm -rf "$FAKE_BIN"
  if [ "$((PASS + FAIL))" -lt "$MIN_ASSERTIONS" ]; then
    echo "test-shell.sh: only $((PASS + FAIL)) assertions ran, expected at" \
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

LF='
'

# _needle_unusable <needle> -> a reason on stdout, nothing when it is usable.
#
# Two spellings of a needle make an assertion pass by not looking, and both are
# a bug in the test rather than a fact about the output:
#
#   * "" is a substring of everything, so `grep -Fq -- ""` succeeds on any
#     output at all and assert_contains becomes a no-op that reports PASS. The
#     `case "$2" in *"$3"*` form scripts/test-init.sh uses is vacuous the same
#     way, and carries the same guard.
#   * grep -F reads a multi-line pattern as one alternative per line, so a
#     needle spanning lines asserts "any one of these lines is present", not
#     "this block is present". That is strictly weaker than the `case` form
#     this helper replaced -- the replacement was for the UTF-8 reason above,
#     and quietly changed this too. assert_not_contains inverts it into
#     something stricter than written, which is not a false pass but is still
#     not the assertion at the call site.
#
# Refused rather than repaired: a call site that wants a block can assert its
# lines one at a time, and a call site that passes "" by accident -- an
# unset variable, a command substitution that produced nothing -- wants to hear
# about that, which is the failure mode this whole helper exists for.
_needle_unusable() {
  if [ -z "$1" ]; then
    printf 'empty needle matches any output'
    return 0
  fi
  case "$1" in
    *"$LF"*)
      printf 'multi-line needle: grep -F reads one alternative per line'
      return 0
      ;;
  esac
  return 0
}

# assert_eq <name> <expected> <actual>
assert_eq() {
  if [ "$2" = "$3" ]; then
    pass "$1"
  else
    fail "$1 (expected [$2], got [$3])"
  fi
}

# assert_contains <name> <haystack> <needle>
# grep -F, not `case`, so a UTF-8 needle still matches when the runner is dash
# (`sh scripts/test-shell.sh`). dash `case` is single-byte and misses 客厅.
assert_contains() {
  _needle_why="$(_needle_unusable "$3")"
  if [ -n "$_needle_why" ]; then
    fail "$1 (BUG in the test: $_needle_why)"
    return 0
  fi
  if printf '%s' "$2" | grep -Fq -- "$3"; then
    pass "$1"
  else
    fail "$1 (missing [$3] in output)"
  fi
}

# The environment of a bare container, a cron job, BusyBox init: stdin/stdout
# encode as ascii and strictly. Several cases below need it, so it is spelled
# once here. LC_ALL=C alone is not enough on a modern interpreter —
# PYTHONCOERCECLOCALE and PYTHONUTF8 both have to be off to actually get the
# ascii codec rather than a silently coerced UTF-8 one.
ASCII_LOCALE="LC_ALL=C LANG=C PYTHONCOERCECLOCALE=0 PYTHONUTF8=0"

# assert_not_contains <name> <haystack> <needle>
assert_not_contains() {
  _needle_why="$(_needle_unusable "$3")"
  if [ -n "$_needle_why" ]; then
    fail "$1 (BUG in the test: $_needle_why)"
    return 0
  fi
  if printf '%s' "$2" | grep -Fq -- "$3"; then
    fail "$1 (unexpected [$3] in output)"
  else
    pass "$1"
  fi
}

# The two guards above are the only thing standing between a typo and a suite
# that reports PASS without reading its input, so they get asserted like
# anything else. Run here, before the first case, so a broken predicate is the
# first thing this runner says rather than something inferred from a silent run.
echo "== harness: an assertion must not be satisfiable by an unusable needle =="
assert_eq "harness: an empty needle is refused, not matched" \
  "empty needle matches any output" "$(_needle_unusable "")"
assert_eq "harness: a multi-line needle is refused" \
  "multi-line needle: grep -F reads one alternative per line" \
  "$(_needle_unusable "first${LF}second")"
assert_eq "harness: an ordinary needle is usable" "" "$(_needle_unusable "Usage")"
# The needle grep -F is here for in the first place; see the comment on this
# helper. A guard that refused it would have replaced one silent hole with a
# loud one in the same cases.
assert_eq "harness: a utf-8 needle is usable" "" "$(_needle_unusable "客厅")"
# And the guards are wired into both helpers, not just defined next to them.
# The probe runs inside a command substitution, which is a subshell, so the
# FAIL it records lands in a copy of the counter and this runner's own tally is
# untouched. That is also what makes the probe's stderr readable as a value.
assert_contains "harness: assert_contains reports the empty-needle bug" \
  "$(assert_contains "probe" "any output" "" 2>&1)" "BUG in the test"
assert_contains "harness: assert_not_contains reports the empty-needle bug" \
  "$(assert_not_contains "probe" "any output" "" 2>&1)" "BUG in the test"

# ---------------------------------------------------------------------------
# Fake external commands. FAKE_BIN goes first on PATH for the whole run.
# ---------------------------------------------------------------------------
FAKE_BIN="$(mktemp -d)"
DOCKER_MARKER="$FAKE_BIN/docker.calls"
: >"$DOCKER_MARKER"

cat >"$FAKE_BIN/docker" <<EOF
#!/bin/sh
echo "\$*" >> "$DOCKER_MARKER"
# Only fabricate success; never actually launch anything.
exit 0
EOF

cat >"$FAKE_BIN/curl" <<'EOF'
#!/bin/sh
exit 0
EOF

cat >"$FAKE_BIN/sshpass" <<'EOF'
#!/bin/sh
# Should never be reached in these offline tests; fail loudly if it is.
echo "sshpass invoked in offline test" >&2
exit 97
EOF

chmod +x "$FAKE_BIN/docker" "$FAKE_BIN/curl" "$FAKE_BIN/sshpass"
export PATH="$FAKE_BIN:$PATH"

reset_docker_marker() { : >"$DOCKER_MARKER"; }
# The whole word, not the substring. The fake docker records its argv, and the
# lines it records carry the sandbox root twice — `-f $ROOT/docker-compose.yml
# --project-directory $ROOT`. $ROOT comes from `mktemp -d`, whose suffix is ten
# random alphanumerics, so roughly one run in a few hundred produced a path with
# "up" in it and every assertion built on this predicate inverted: a teardown
# that composed no `up` was reported as having composed one. It is the predicate
# behind "must never compose up" in a dozen places, including the ones asserting
# that help and a usage error start no container, so a false positive here is a
# failure nobody can reproduce and a false negative would be a hole.
#
# `up` never appears as a standalone argv word except as the compose subcommand,
# and no path in these sandboxes is the single word "up".
docker_up_called() { grep -Eq '(^|[[:space:]])up([[:space:]]|$)' "$DOCKER_MARKER"; }

# ---------------------------------------------------------------------------
# Sandbox: a disposable ROOT with copies of scripts/ + lib/ and a custom
# hub.yaml. Copying (not symlinking) matters because lib/hubconf.py resolves
# symlinks, which would send it back to the real repo's hub.yaml.
# ---------------------------------------------------------------------------
# make_sandbox <enabled:true|false> [prod_host]  -> echoes the sandbox root
# prod_host defaults to the real production IP; peers tests pass 127.0.0.1 so
# any probe stays on loopback and never leaves this machine.
make_sandbox() {
  enabled="$1"
  prod_host="${2:-192.168.1.202}"
  sb="$(mktemp -d)"
  cp -a "$REPO/scripts" "$sb/scripts"
  cp -a "$REPO/lib" "$sb/lib"
  # lan/ too, since xh_local_mdns_instance asks lan/mdns_advertise.py what it
  # would publish rather than re-reading the key: a sandbox without it is the
  # incomplete-checkout branch, not a status report.
  cp -a "$REPO/lan" "$sb/lan"
  mkdir -p "$sb/identity/incoming" "$sb/identity/current"
  cat >"$sb/hub.yaml" <<EOF
lan_plane:
  enabled: $enabled
  miio_udp_54321: false
  mdns_miot_central: false
  miwifi_discovery: false
  allow_secondary: false
  allow_primary: false
  allow_production_identity: false
  mosquitto_18883: false
  cab_meshd_join: false
  ble_mesh: false

production:
  host: $prod_host
  did: "100000001"
  geek_ui_port: 8086
  cab_meshd_port: 19553
  mdns_instance: xiaomi-gateway-hub1-0001
  model: xiaomi.router.rd08

local:
  host: "192.168.1.206"
  mac_host: "192.168.1.206"
  luci_port: 18088
  geek_ui_port: 18086
  mqtt_lan_port: 18883
  mips_port: 18884
  identity_dir: identity/current

identity:
  incoming: identity/incoming
  current: identity/current
  refuse_production: true
EOF
  echo "$sb"
}

# write_dinfo <dir> <did> [source_host]
write_dinfo() {
  d="$1"; did="$2"; host="${3:-192.168.1.9}"; mac="${4:-aa:bb:cc:dd:ee:ff}"
  mkdir -p "$d"
  cat >"$d/dinfo.json" <<EOF
{
  "did": "$did",
  "model": "xiaomi.router.rd08",
  "vendor": "xiaomi",
  "mac": "$mac",
  "has_key": true,
  "bound": false,
  "source_host": "$host"
}
EOF
}

# run <capture-var-unused> ... helper: run a command, capture combined output in
# $OUT and status in $ST.
run() {
  OUT="$("$@" 2>&1)"
  ST=$?
}

# run_split ... : like run, but keep stdout ($OUT) and stderr ($ERR) apart,
# for cases that assert machine-readable stdout stays free of warnings.
run_split() {
  _errf="$FAKE_BIN/stderr.capture"
  OUT="$("$@" 2>"$_errf")"
  ST=$?
  ERR="$(cat "$_errf")"
  rm -f "$_errf"
}

# `run`, with every offline switch cleared first. For the assertions whose
# subject is that a probe *still runs* — a refused hub.yaml value named rather
# than dialled, a missing curl explained, `--noproxy` passed.
#
# lib/test_peers.py states the invariant these had lost: a test must not assert
# different things depending on the caller's environment, and the python suites
# are written so that `XH_OFFLINE=1 sh scripts/test.sh` asserts the same things
# as a bare run. This suite was not: under `XH_OFFLINE=1 bash
# scripts/test-shell.sh` each of those assertions got "skipped (offline)"
# instead, so two dozen guards reported themselves broken.
#
# What keeps these runs off the wire is the fake curl on PATH, which is what
# they were relying on all along; the switch is a separate and earlier answer,
# and the tests that are about *it* set it explicitly.
run_online() {  # [VAR=value...] <command> [args...]
  run env -u XH_OFFLINE -u XH_STATUS_OFFLINE -u XH_PEERS_OFFLINE \
    -u XH_DEVICE_LIST_OFFLINE -u XH_MESH_OFFLINE -u XH_MESH_VIEW_OFFLINE \
    -u XH_MIIO_DISCOVER_OFFLINE -u XH_LUCI_OFFLINE -u XH_LAN_IP_OFFLINE "$@"
}

# ===========================================================================
echo "== the runner's own environment =="

# The unset at the top of this file, asserted where the assertions live. A
# sandbox is only the only copy of lib/ on the path if nothing else is, and
# every case below that removes a module to check its absence depends on that.
assert_eq "runner cleared an inherited PYTHONPATH" "" "${PYTHONPATH-}"

# And the rest of the same unset. Asserted by walking $XH_TEST_ENV rather than
# by naming a few of them, so a variable added to that list is checked here
# without a second edit — and one dropped from it fails here rather than
# quietly going back to being inherited.
env_leaked=""
env_named=0
# Rebuilt by word splitting rather than matched against $XH_TEST_ENV directly:
# that variable is written one group of names per line, so its separators are
# newlines as well as spaces and `case " $XH_TEST_ENV " in *" $name "*)` misses
# every name that begins a line — which is XH_OFFLINE, the first one.
env_words=""
for _name in $XH_TEST_ENV; do
  env_named=$((env_named + 1))
  env_words="$env_words $_name"
  eval "_value=\${$_name-}"
  [ -z "$_value" ] || env_leaked="$env_leaked $_name=$_value"
done
assert_eq "runner cleared every variable the tree reads" "" "$env_leaked"

# The list is only worth asserting if it is a list: an empty or truncated
# $XH_TEST_ENV would satisfy the loop above by iterating nothing, which is the
# same way the tally at the bottom of this file can go vacuous.
if [ "$env_named" -ge 40 ]; then
  pass "the cleared-variable list still names $env_named of them"
else
  fail "XH_TEST_ENV names only $env_named variables; the tree reads more"
fi

# A floor, not a list: these three are the ones whose absence inverts a case
# rather than merely colouring one, so they are named as well as counted.
for _name in XH_OFFLINE IDENTITY_DIR LUCI_PORT; do
  case "$env_words " in
    *" $_name "*) pass "$_name is in the runner's cleared set" ;;
    *) fail "$_name is read by the tree and not cleared by this runner" ;;
  esac
done

# The sandbox is what the import must resolve to: proved by removing a module
# from one and checking that a child fails on it. This is the mechanism the
# nine inverted cases relied on, checked once here directly rather than only
# through what the scripts say about it.
pp_sb="$(mktemp -d)"
cp -a "$REPO/lib" "$pp_sb/lib"
rm -f "$pp_sb/lib/hubconf.py"
run env python3 -c 'import sys; sys.path.insert(0, sys.argv[1]); import hubconf' \
  "$pp_sb/lib"
assert_eq "a sandbox without hubconf.py cannot import it" 1 "$ST"
assert_contains "and says so as an import error" "$OUT" "ModuleNotFoundError"
rm -rf "$pp_sb"

# ===========================================================================
echo "== lan.sh gate (the load-bearing one) =="

# Gate closed: refuse, exit 3, and never call docker up.
reset_docker_marker
sb="$(make_sandbox false)"
run "$sb/scripts/lan.sh" start
assert_eq "lan start refused when gate closed (exit 3)" 3 "$ST"
assert_contains "lan start explains the closed gate" "$OUT" "lan_plane.enabled is false"
if docker_up_called; then
  fail "lan start MUST NOT compose up when gate closed"
else
  pass "lan start did not compose up when gate closed"
fi
if [ -f "$sb/data/local/lan-armed" ]; then
  fail "lan start must not write the arm flag when the gate is closed"
else
  pass "lan start did not write the arm flag when the gate is closed"
fi
rm -rf "$sb"

# Gate open: sidecar is composed up, the arm flag is written, never --profile lan.
reset_docker_marker
sb="$(make_sandbox true)"
run "$sb/scripts/lan.sh" start
assert_eq "lan start succeeds when gate open (exit 0)" 0 "$ST"
if docker_up_called; then
  pass "lan start composes up when gate open"
else
  fail "lan start should compose up when gate open"
fi
CALLS="$(cat "$DOCKER_MARKER")"
assert_contains "lan start composes sidecar" "$CALLS" "up -d sidecar"
assert_not_contains "lan start never composes --profile lan" "$CALLS" "--profile lan"
assert_not_contains "lan start never starts lan_plane" "$CALLS" "lan_plane"
if [ -f "$sb/data/local/lan-armed" ]; then
  pass "lan start writes the arm flag"
else
  fail "lan start should write data/local/lan-armed"
fi
if [ -f "$sb/data/local/hub.yaml" ]; then
  pass "lan start copies hub.yaml to data/local"
else
  fail "lan start should copy hub.yaml to data/local"
fi
HUBFB="$(cat "$sb/data/local/hub.yaml")"
assert_contains "lan start fallback is hub.yaml" "$HUBFB" "lan_plane:"
assert_not_contains "lan start fallback is not a luci_password" "$HUBFB" "luci_password"
assert_not_contains "lan start fallback is not a bind_key" "$HUBFB" "bind_key"
assert_not_contains "lan start fallback is not identity secrets.json" "$HUBFB" \
  '"token"'
rm -rf "$sb"

# discover is also gated.
sb="$(make_sandbox false)"
run "$sb/scripts/lan.sh" discover
assert_eq "lan discover refused when gate closed (exit 3)" 3 "$ST"
rm -rf "$sb"

# loopback probe is always allowed past the gate (it still tries to run the
# python probe, which is fine); a LAN-target probe is refused when gate closed.
sb="$(make_sandbox false)"
run "$sb/scripts/lan.sh" probe 192.168.1.50
assert_eq "lan probe of LAN target refused when gate closed (exit 3)" 3 "$ST"
assert_contains "lan probe refusal names the target" "$OUT" "192.168.1.50"
rm -rf "$sb"

# ===========================================================================
echo "== lan probe: which targets count as loopback, and who decides =="

# This script matched the literal set `127.0.0.1|::1|localhost` and sent
# everything else to the gate, while lan/miio_probe.py — the layer that
# actually sends the hello, and whose docstring says this script "refuses the
# same targets one layer earlier" — treats every loopback address it will
# canonicalize as always allowed. So `xh lan probe 127.0.0.2`, a loopback alias
# and the ordinary way to reach a second local responder, was answered with
# "lan_plane.enabled is false in hub.yaml" — a gate that has nothing to say
# about loopback — while `python3 lan/miio_probe.py 127.0.0.2` probed it.
# `LOCALHOST` was the same disagreement one case-fold further on.
sb="$(make_sandbox false)"

# The question itself, asked of the module that answers it. Cheap, and it is
# the decision the branch below turns into an exit code.
for loop in "127.0.0.1" "127.0.0.2" "127.0.0.53" "localhost" "LOCALHOST" "::1"; do
  run env ROOT="$sb" sh -c '. "$ROOT/scripts/lib.sh"; xh_probe_loopback "$1"' sh "$loop"
  assert_eq "xh_probe_loopback says yes for [$loop]" 0 "$ST"
done
for lan in "192.168.1.50" "gw.local" "0.0.0.0" "127.000.000.001" ""; do
  run env ROOT="$sb" sh -c '. "$ROOT/scripts/lib.sh"; xh_probe_loopback "$1"' sh "$lan"
  assert_eq "xh_probe_loopback says no for [$lan]" 1 "$ST"
done

# End to end, with the gate closed: a loopback alias is probed (no reply on
# this box, which is exit 1) instead of being refused as a LAN target.
run "$sb/scripts/lan.sh" probe 127.0.0.2
assert_not_contains "lan probe of a loopback alias is not a gate refusal" "$OUT" \
  "lan_plane.enabled is false"
if [ "$ST" = 3 ]; then
  fail "lan probe 127.0.0.2 was refused as a LAN target"
else
  pass "lan probe 127.0.0.2 reached the probe with the gate closed"
fi

# A python3 that cannot answer leaves the gate in charge: the helper fails
# closed, so an unanswerable question is still a refusal rather than a probe.
NOPY_BIN="$(mktemp -d)"
for tool in sh cat sed grep printf lsof docker; do
  command -v "$tool" >/dev/null 2>&1 && ln -sf "$(command -v "$tool")" "$NOPY_BIN/$tool"
done
run env PATH="$NOPY_BIN" ROOT="$sb" sh -c '. "$ROOT/scripts/lib.sh"; xh_probe_loopback 127.0.0.2'
assert_eq "xh_probe_loopback fails closed without python3" 1 "$ST"
rm -rf "$NOPY_BIN"

# And the gate still refuses a real LAN target, which is the whole point of it.
run "$sb/scripts/lan.sh" probe 192.168.1.50
assert_eq "lan probe of a LAN target is still exit 3" 3 "$ST"
assert_contains "the LAN refusal still names the gate" "$OUT" "lan_plane.enabled is false"
rm -rf "$sb"

# status never arms anything (no docker up), exits 0.
reset_docker_marker
sb="$(make_sandbox false)"
run "$sb/scripts/lan.sh" status
assert_eq "lan status exit 0" 0 "$ST"
if docker_up_called; then fail "lan status must not compose up"; else pass "lan status did not compose up"; fi
rm -rf "$sb"

# bad subcommand -> usage on stderr, exit 2, stdout stays empty.
sb="$(make_sandbox false)"
run_split "$sb/scripts/lan.sh" bogus
assert_eq "lan bad subcommand exit 2" 2 "$ST"
assert_contains "lan bad subcommand prints usage on stderr" "$ERR" "usage: xh lan"
assert_eq "lan bad subcommand keeps stdout empty" "" "$OUT"
rm -rf "$sb"

# -h/--help/help: plain-shell usage on stdout, exit 0, stderr stays empty,
# and nothing is composed up.
reset_docker_marker
sb="$(make_sandbox false)"
for arg in -h --help help; do
  run_split "$sb/scripts/lan.sh" "$arg"
  assert_eq "lan $arg exit 0" 0 "$ST"
  assert_contains "lan $arg prints usage on stdout" "$OUT" "usage: xh lan"
  assert_contains "lan $arg usage mentions start" "$OUT" "start"
  assert_eq "lan $arg keeps stderr empty" "" "$ERR"
done
if docker_up_called; then
  fail "lan help must not compose up"
else
  pass "lan help did not compose up"
fi

# Help stays plain shell: it must answer without python3 or docker on PATH.
NOPY_BIN="$(mktemp -d)"
for t in dirname cat; do
  p="$(command -v "$t" 2>/dev/null)" && [ -n "$p" ] && ln -s "$p" "$NOPY_BIN/$t"
done
run env PATH="$NOPY_BIN" "$sb/scripts/lan.sh" -h
assert_eq "lan -h still exit 0 without python3/docker" 0 "$ST"
assert_contains "lan -h (bare PATH) still prints usage" "$OUT" "usage: xh lan"
rm -rf "$NOPY_BIN" "$sb"

# ===========================================================================
echo "== lan.sh status/stop hardening (docker failing or absent) =="

sb="$(make_sandbox false)"

# Every docker call fails (containers already gone / daemon down). stop must
# stay idempotent and status must explain rather than silently print nothing.
FAILING_BIN="$(mktemp -d)"
cat >"$FAILING_BIN/docker" <<'EOF'
#!/bin/sh
echo "Error: No such container" >&2
exit 1
EOF
chmod +x "$FAILING_BIN/docker"

run env PATH="$FAILING_BIN:$PATH" "$sb/scripts/lan.sh" stop
assert_eq "lan stop exits 0 when containers are gone" 0 "$ST"
assert_contains "lan stop still reports stopped" "$OUT" "stopped"

run env PATH="$FAILING_BIN:$PATH" "$sb/scripts/lan.sh" status
assert_eq "lan status exits 0 when docker fails" 0 "$ST"
assert_contains "lan status notes unreachable docker" "$OUT" "docker: unreachable"
rm -rf "$FAILING_BIN"

# The LAN container section, against a docker that parses its argv the way the
# real one does. Every other docker stub in this file exits 0 whatever it is
# handed, which is what let this section be broken for as long as it existed:
#
#   docker compose ps -a --filter label=xiaomihub.plane=lan
#
# compose's --filter accepts exactly one key, `status`, and answers anything
# else with "unknown filter label" and exit 1 *before* it opens a socket to the
# daemon (cmd/compose/ps.go parseFilter). So on a box with a perfectly healthy
# docker this section always fell into its `||` and reported the daemon as
# down — in the command an operator runs to find out whether the LAN plane is
# armed, right after `xh lan start` told them to tail the container's logs.
#
# It was then broken a second time, quietly, by the rename that retired
# lan_plane: the call moved to `docker ps`, which does accept a label filter,
# and kept filtering `label=xiaomihub.plane=lan`, which no service in the
# compose file carries. Exit 0, a header, no rows.
#
# The stub is the smallest thing that tells both failures apart: compose ps
# refuses a non-status filter, and `docker ps` answers a name filter with a row
# *derived from the name it was handed* rather than a hard-coded one, so a
# filter that stopped naming the container the LAN plane actually runs in
# prints a header and nothing else — the second failure, which is silent.
STRICT_BIN="$(mktemp -d)"
cat >"$STRICT_BIN/docker" <<'EOF'
#!/bin/sh
# `docker compose ... --filter <key>=<val>` with key != status is a usage error.
if [ "${1:-}" = compose ]; then
  _want=no
  for a in "$@"; do
    _val=""
    if [ "$_want" = yes ]; then
      _val="$a"
      _want=no
    else
      case "$a" in
        --filter) _want=yes; continue ;;
        --filter=*) _val="${a#--filter=}" ;;
        *) continue ;;
      esac
    fi
    case "$_val" in
      status=*) ;;
      *) echo "unknown filter ${_val%%=*}" >&2; exit 1 ;;
    esac
  done
  exit 0
fi
# The engine does support name and label filters. Answer the anchored name form
# lan.sh asks for with a row naming what was asked about, so the rows this stub
# prints are a function of the filter and not of this file.
if [ "${1:-}" = ps ]; then
  echo "CONTAINER ID   IMAGE   COMMAND   CREATED   STATUS   PORTS   NAMES"
  for a in "$@"; do
    case "$a" in
      name=^*\$)
        n="${a#name=^}"
        echo "deadbeef1234   python:3   \"run.py\"   1 min ago   Up 1 min           ${n%\$}"
        ;;
    esac
  done
  exit 0
fi
exit 0
EOF
chmod +x "$STRICT_BIN/docker"

run env PATH="$STRICT_BIN:$PATH" "$sb/scripts/lan.sh" status
assert_eq "lan status exits 0 against an argv-checking docker" 0 "$ST"
assert_contains "lan status lists the container the LAN plane runs in" \
  "$OUT" "xiaomihub_sidecar"
assert_not_contains "lan status does not call a working docker unreachable" \
  "$OUT" "docker: unreachable"
rm -rf "$STRICT_BIN"

# docker absent from PATH entirely: build a minimal PATH holding only the
# tools lan.sh needs (no docker anywhere) so `command -v docker` truly fails.
NODOCKER_BIN="$(mktemp -d)"
for t in python3 sed grep dirname lsof; do
  p="$(command -v "$t" 2>/dev/null)" && [ -n "$p" ] && ln -s "$p" "$NODOCKER_BIN/$t"
done

run env PATH="$NODOCKER_BIN" "$sb/scripts/lan.sh" status
assert_eq "lan status exits 0 without docker" 0 "$ST"
assert_contains "lan status names missing docker" "$OUT" "docker: not installed"

run env PATH="$NODOCKER_BIN" "$sb/scripts/lan.sh" stop
assert_eq "lan stop exits 0 without docker" 0 "$ST"
assert_contains "lan stop explains nothing to stop" "$OUT" "nothing to stop"
assert_not_contains "lan stop without docker does not claim stopped" "$OUT" "stopped"

# `start` is the third subcommand that reaches docker, and it was the one with
# no preflight at all: `status` and `stop` above have answered a missing binary
# by name since they were written, and scripts/luci-shim.sh and
# scripts/identity-panel.sh answer it for their own `start` with 127. Here the
# shell answered instead, with its own "docker: not found", on the one path
# where the gate is already open — so the operator has just been told the LAN
# plane may be armed and the line that says whether it was is a diagnostic about
# a command not being installed.
#
# The gate stays first, which is what keeps a closed hub.yaml exit 3 on a box
# with no docker (asserted in the gate-table section below), so this needs a
# sandbox with the master gate open. Nothing can be composed either way: there
# is no docker on this PATH.
sb_open="$(make_sandbox true)"
run_split env PATH="$NODOCKER_BIN" "$sb_open/scripts/lan.sh" start
assert_eq "lan start exits 127 without docker" 127 "$ST"
assert_contains "lan start names missing docker" "$ERR" "docker: not installed"
assert_contains "lan start says the plane was not armed" "$ERR" "cannot arm the LAN plane"
assert_not_contains "lan start (no docker) prints no logs hint" "$OUT" "docker logs -f"
rm -rf "$NODOCKER_BIN"

# A daemon that is down is the other half. It aborted under `set -e` with
# compose's status and no line of ours, so `logs: docker logs -f xiaomihub_lan`
# was withheld with nothing saying the container it names does not exist.
FAILING_BIN="$(mktemp -d)"
cat >"$FAILING_BIN/docker" <<'EOF'
#!/bin/sh
echo "Cannot connect to the Docker daemon" >&2
exit 1
EOF
chmod +x "$FAILING_BIN/docker"
run_split env PATH="$FAILING_BIN:$PATH" "$sb_open/scripts/lan.sh" start
assert_eq "lan start exits 1 when the daemon is down" 1 "$ST"
assert_contains "lan start names the failed compose" "$ERR" "docker compose failed"
assert_contains "lan start says the plane was not armed (daemon down)" "$ERR" \
  "LAN plane not armed"
assert_not_contains "lan start (daemon down) prints no logs hint" "$OUT" \
  "docker logs -f"
rm -rf "$FAILING_BIN"

# And with a working (fake) docker the gate-open path is unchanged: the plane is
# composed up, the gate table prints, and so does the logs hint.
reset_docker_marker
run_split "$sb_open/scripts/lan.sh" start
assert_eq "lan start still exits 0 with a working docker" 0 "$ST"
assert_contains "lan start still prints the logs hint" "$OUT" "docker logs -f xiaomihub_sidecar"
assert_contains "lan start still prints the gate table" "$OUT" "lan_plane.enabled"
if docker_up_called; then
  pass "lan start still composes up when the gate is open"
else
  fail "lan start should still compose up when the gate is open"
fi
# The `up` just recorded is this block's, and the sections below read the same
# marker to assert that a refusal composed nothing.
reset_docker_marker
rm -rf "$sb_open" "$sb"

# ===========================================================================
echo "== lan.sh listeners: an absent lsof is not an idle port =="
# The last paragraph in lan.sh that read a tool's silence as an answer. With no
# lsof on PATH the section printed its header, then nothing, then
#
#   (empty above 5353 means only macOS mDNSResponder, not us)
#
# which is a verdict about two ports nothing had looked at, in the same words an
# actually-idle Mac gets. And it is the paragraph `xh lan status` is run for:
# whether lan/miio_lan.py is bound to 54321 and lan/mdns_advertise.py to 5353 is
# what `xh lan start` sends an operator here to confirm.
#
# scripts/status.sh says this properly for its own NIC read ("advertise ...
# unknown (neither ifconfig nor ip is on PATH; the NIC was not read)"), and the
# docker branch in this very section says it for its own binary. Note that every
# minimal PATH built elsewhere in this file symlinks lsof in, which is why the
# case was never covered.
#
# A PATH built from scratch, so lsof is absent whether or not this box has one —
# the same construction the NONET_BIN block near the end of this file uses to
# take both net tools away from status.sh.
sb="$(make_sandbox false)"
NOLSOF_BIN="$(mktemp -d)"
for t in python3 sh sed grep dirname cat printf; do
  p="$(command -v "$t" 2>/dev/null)" && [ -n "$p" ] && ln -s "$p" "$NOLSOF_BIN/$t"
done
run env PATH="$NOLSOF_BIN" "$sb/scripts/lan.sh" status
assert_eq "lan status exits 0 without lsof" 0 "$ST"
assert_contains "lan status says the ports were not read" "$OUT" \
  "unknown (lsof is not on PATH"
assert_not_contains "lan status does not blame mDNSResponder for an unread port" \
  "$OUT" "means only macOS mDNSResponder"
# A missing paragraph and not the end of the run: the header above it is what the
# older assertions in this file look for, and the gate table before it is the
# section an operator came for.
assert_contains "lan status (no lsof) still names the listener section" "$OUT" \
  "udp 54321"
assert_contains "lan status (no lsof) still prints the gate table" "$OUT" \
  "lan_plane.enabled"

# And with an lsof on PATH the section is unchanged: a stub rather than the real
# one, so both halves of this block are decided by the PATH and not by what
# happens to be installed. It prints the header lsof prints, which `sed 1d`
# drops, plus one row for each port.
cp -R "$NOLSOF_BIN" "$NOLSOF_BIN.with"
WITHLSOF_BIN="$NOLSOF_BIN.with"
cat >"$WITHLSOF_BIN/lsof" <<'EOF'
#!/bin/sh
echo "COMMAND   PID USER   FD   TYPE DEVICE SIZE/OFF NODE NAME"
case "$*" in
  *54321*) echo "python3 4242 tester  7u  IPv4 0x1234      0t0  UDP 127.0.0.1:54321" ;;
  *5353*)  echo "python3 4243 tester  8u  IPv4 0x1235      0t0  UDP *:5353" ;;
esac
EOF
chmod +x "$WITHLSOF_BIN/lsof"
run env PATH="$WITHLSOF_BIN" "$sb/scripts/lan.sh" status
assert_eq "lan status exits 0 with lsof present" 0 "$ST"
assert_contains "lan status still prints the lsof parenthetical" "$OUT" \
  "means only macOS mDNSResponder"
assert_not_contains "lan status does not claim lsof is missing when it is not" \
  "$OUT" "lsof is not on PATH"
assert_contains "lan status reports the 54321 listener" "$OUT" "127.0.0.1:54321"
assert_not_contains "lan status drops lsof's header row" "$OUT" "SIZE/OFF"
rm -rf "$NOLSOF_BIN" "$WITHLSOF_BIN" "$sb"

# ===========================================================================
echo "== lan.sh: the gate table must not take over the exit status =="
# `gates` is a python3 plus an import of lib/lanplane.py, and it was called bare
# under `set -e`. Two callers, two different kinds of wrong answer:
#
#   * `xh lan start` with no python3 refuses (xh_lan_enabled fails closed, which
#     is correct) and then prints the gate table as the evidence for the
#     refusal. The table was where the script died, so the documented exit 3
#     came back as 127 and a caller testing for 3 read "the LAN plane was
#     armed";
#   * `xh lan status` ended at its own first line, so the container state and
#     the udp listeners were never printed — the sections you run the command
#     for when the checkout is in the state that breaks the import.
#
# scripts/status.sh already answers the identical import with "gates unknown".
sb="$(make_sandbox false)"

# A python3 that is on PATH but cannot import lanplane: the sandbox's lib/ is
# moved aside, which is the incomplete checkout this branch exists for.
mv "$sb/lib" "$sb/lib.away"
run_split "$sb/scripts/lan.sh" start
assert_eq "lan start still refuses with exit 3 when lanplane cannot be read" 3 "$ST"
# The refusal, and the reason it can actually stand behind. This assertion used
# to read "lan_plane.enabled is false", which is what the branch printed for a
# gate it had not read — see the xh_lan_enabled block further down.
assert_contains "lan start still prints the refusal" "$ERR" "could not be read"
assert_not_contains "lan start does not claim hub.yaml says false here" "$ERR" \
  "is false in hub.yaml"
assert_contains "lan start says the gate table is unavailable" "$OUT" "gates unknown"
if docker_up_called; then
  fail "lan start must not compose up when the gates cannot be read"
else
  pass "lan start composed nothing up when the gates could not be read"
fi

run "$sb/scripts/lan.sh" status
assert_eq "lan status exits 0 when lanplane cannot be read" 0 "$ST"
assert_contains "lan status says the gate table is unavailable" "$OUT" "gates unknown"
assert_contains "lan status still reaches the MiWiFi section" "$OUT" "MiWiFi-{HW}-srv"
assert_contains "lan status still reaches the listener section" "$OUT" "udp 54321"
mv "$sb/lib.away" "$sb/lib"

# Without python3 at all, which is the shape the exit code was wrong for.
NOPY_BIN="$(mktemp -d)"
for t in sh dirname cat sed grep printf lsof; do
  p="$(command -v "$t" 2>/dev/null)" && [ -n "$p" ] && ln -s "$p" "$NOPY_BIN/$t"
done
run_split env PATH="$NOPY_BIN" "$sb/scripts/lan.sh" start
assert_eq "lan start refuses with exit 3 without python3" 3 "$ST"
assert_contains "lan start names the unread gate without python3" "$ERR" \
  "could not be read"
assert_not_contains "lan start does not claim hub.yaml says false without python3" \
  "$ERR" "is false in hub.yaml"
# And the shell's own `lan.sh: NNN: python3: not found` is gone with it: the
# named line above is the only one an operator can act on.
assert_not_contains "lan start does not leak the shell's python3 error" "$ERR" \
  "python3: not found"
run env PATH="$NOPY_BIN" "$sb/scripts/lan.sh" status
assert_eq "lan status exits 0 without python3" 0 "$ST"
assert_contains "lan status without python3 still reaches the listeners" "$OUT" \
  "udp 54321"
rm -rf "$NOPY_BIN"

# And with a working tree the table is still the table: this widened nothing.
run "$sb/scripts/lan.sh" status
assert_contains "lan status still prints the master gate" "$OUT" "lan_plane.enabled"
assert_not_contains "lan status says nothing about an unreadable gate table" \
  "$OUT" "gates unknown"
rm -rf "$sb"

# ===========================================================================
echo "== status.sh hardening (docker failing or absent) =="

sb="$(make_sandbox false)"

# Healthy fake docker: status runs to completion and never arms anything.
reset_docker_marker
run "$sb/scripts/status.sh"
assert_eq "status exits 0 with fake docker" 0 "$ST"
assert_contains "status reaches its last section" "$OUT" "mDNS instance expected"
if docker_up_called; then fail "status must not compose up"; else pass "status did not compose up"; fi

# -h/--help/help: plain-shell usage on stdout, exit 0, stderr stays empty,
# nothing is composed up, and the full status run is never reached.
reset_docker_marker
for arg in -h --help help; do
  run_split "$sb/scripts/status.sh" "$arg"
  assert_eq "status $arg exit 0" 0 "$ST"
  assert_contains "status $arg prints usage on stdout" "$OUT" "usage: xh status"
  assert_not_contains "status $arg never runs the full status" "$OUT" "== compose"
  assert_eq "status $arg keeps stderr empty" "" "$ERR"
done
if docker_up_called; then
  fail "status help must not compose up"
else
  pass "status help did not compose up"
fi

# Help stays plain shell: it must answer without python3 or docker on PATH.
NOPY_BIN="$(mktemp -d)"
for t in dirname cat; do
  p="$(command -v "$t" 2>/dev/null)" && [ -n "$p" ] && ln -s "$p" "$NOPY_BIN/$t"
done
run env PATH="$NOPY_BIN" "$sb/scripts/status.sh" -h
assert_eq "status -h still exit 0 without python3/docker" 0 "$ST"
assert_contains "status -h (bare PATH) still prints usage" "$OUT" "usage: xh status"

# A *full* status without python3 is the other half of the same PATH, and it
# used to be silent: the first hub.yaml read is a `$(xh_py ...)`, so under
# `set -eu` the command aborted there with nothing on stdout and only the
# shell's own "python3: not found" on stderr. Every other paragraph in that
# file degrades with a `|| echo` — docker absent, docker unreachable, lanplane
# not importable, a bad port, an unreadable dinfo.json — but a missing
# interpreter leaves no paragraph to print, so it is a preflight with its own
# code, the way scripts/role.sh and scripts/lan-ip.sh already answer it.
run_split env PATH="$NOPY_BIN" "$sb/scripts/status.sh"
assert_eq "status without python3 exits 127" 127 "$ST"
assert_eq "status without python3 keeps stdout empty" "" "$OUT"
assert_contains "status without python3 names the missing interpreter" "$ERR" \
  "python3 not found on PATH"
assert_contains "status without python3 says nothing was probed" "$ERR" \
  "nothing was probed"
assert_not_contains "status without python3 prints no half report" "$ERR" \
  "== compose"
rm -rf "$NOPY_BIN"

# --- and the module those reads go through, which had the same outage ---------
# The preflight above covers the interpreter. lib/hubconf.py is what it is
# asked to run, and every one of those reads is a plain assignment, so under
# `set -eu` the first one aborted the command in exactly the same way:
#
#   * no lib/hubconf.py at all (an incomplete checkout) printed nothing on
#     stdout, no section header and no explanation, just python's own "can't
#     open file", and exited 2;
#   * a syntax error inside it printed a traceback and nothing else.
#
# The gates section already anticipates its sibling module going missing
# ("gates unknown: lib/lanplane.py could not answer (incomplete checkout?)"),
# but hubconf is read first, so that guard could never be reached — and neither
# could role, identity or mesh detect.
sb_nohub="$(make_sandbox false)"
rm -f "$sb_nohub/lib/hubconf.py"
run_split "$sb_nohub/scripts/status.sh"
assert_eq "status without lib/hubconf.py exits 4" 4 "$ST"
assert_eq "status without lib/hubconf.py keeps stdout empty" "" "$OUT"
assert_contains "status without lib/hubconf.py names the module" "$ERR" \
  "lib/hubconf.py could not answer"
assert_contains "status without lib/hubconf.py says nothing was probed" "$ERR" \
  "nothing was probed"
assert_not_contains "status without lib/hubconf.py has no traceback" "$ERR" \
  "Traceback"
rm -rf "$sb_nohub"

sb_nohub="$(make_sandbox false)"
printf 'def broken(:\n' >"$sb_nohub/lib/hubconf.py"
run_split "$sb_nohub/scripts/status.sh"
assert_eq "status with a broken lib/hubconf.py exits 4" 4 "$ST"
assert_eq "status with a broken lib/hubconf.py keeps stdout empty" "" "$OUT"
assert_contains "status with a broken lib/hubconf.py names the module" "$ERR" \
  "lib/hubconf.py could not answer"
assert_not_contains "status with a broken lib/hubconf.py leaks a traceback" \
  "$ERR" "SyntaxError"
rm -rf "$sb_nohub"

# The refusal is about the reader, not about hub.yaml. hubconf falls back to the
# caller default for a hub.yaml that is absent, malformed, binary or a
# directory and answers 0 for all four, so the whole report must still print —
# otherwise this preflight would have turned every hand-edit slip into a dead
# command, which is the opposite of what the rest of the file does.
for broken_hub in absent tabs binary dir; do
  sb_badhub="$(make_sandbox false)"
  rm -rf "$sb_badhub/hub.yaml"
  case "$broken_hub" in
    absent) ;;
    tabs) printf 'lan_plane:\n\t- enabled\n' >"$sb_badhub/hub.yaml" ;;
    binary) head -c 200 /dev/urandom >"$sb_badhub/hub.yaml" ;;
    dir) mkdir "$sb_badhub/hub.yaml" ;;
  esac
  run "$sb_badhub/scripts/status.sh"
  assert_eq "status with a [$broken_hub] hub.yaml still exits 0" 0 "$ST"
  assert_contains "status with a [$broken_hub] hub.yaml still reports compose" \
    "$OUT" "== compose"
  assert_contains "status with a [$broken_hub] hub.yaml still reaches mesh detect" \
    "$OUT" "== mesh detect"
  # The module by name, not the bare phrase. scripts/role.sh has a hub.yaml
  # preflight of its own (exit 4, "role gates cannot be read"), so for the two
  # spellings where the file is not a readable file at all — absent, and a
  # directory — the role section now says role.sh could not answer, which is
  # true and is asserted a few sections below. This assertion is about the
  # *hubconf preflight* not refusing the run.
  assert_not_contains "status with a [$broken_hub] hub.yaml blames hubconf" \
    "$OUT" "lib/hubconf.py could not answer"
  rm -rf "$sb_badhub"
done

# status takes no subcommands: any argument gets usage on stderr only,
# exit 2, an empty stdout, and no compose up.
reset_docker_marker
run_split "$sb/scripts/status.sh" totally-bogus
assert_eq "status unknown argument exit 2" 2 "$ST"
assert_contains "status unknown argument prints usage on stderr" "$ERR" "usage: xh status"
assert_eq "status unknown argument keeps stdout empty" "" "$OUT"
if docker_up_called; then
  fail "status unknown argument must not compose up"
else
  pass "status unknown argument did not compose up"
fi

# A blank word is a word. The guard tested `${1:-}`, which reads one as an
# absent argument, so `xh status ""` fell through to the full run — the compose
# section, and the production geek probe that is the only part of this command
# allowed to leave the box.
run_split "$sb/scripts/status.sh" ""
assert_eq "status blank argument exit 2" 2 "$ST"
assert_eq "status blank argument keeps stdout empty" "" "$OUT"
assert_contains "status blank argument prints usage on stderr" "$ERR" "usage: xh status"
assert_not_contains "status blank argument never runs the full status" "$OUT" "== compose"

# Daemon down (every docker call fails): each docker section explains itself
# instead of set -e aborting the script at `docker compose ps`.
FAILING_BIN="$(mktemp -d)"
cat >"$FAILING_BIN/docker" <<'EOF'
#!/bin/sh
echo "Cannot connect to the Docker daemon" >&2
exit 1
EOF
chmod +x "$FAILING_BIN/docker"

run env PATH="$FAILING_BIN:$PATH" "$sb/scripts/status.sh"
assert_eq "status exits 0 when docker fails" 0 "$ST"
assert_contains "status notes unreachable docker" "$OUT" "docker: unreachable"
assert_contains "status (docker failing) still prints gates" "$OUT" "lan_plane gates"
assert_contains "status (docker failing) explains the skipped netns probe" "$OUT" "docker is unreachable"
assert_contains "status (docker failing) reaches its last section" "$OUT" "mDNS instance expected"
rm -rf "$FAILING_BIN"

# docker absent from PATH entirely: build a minimal PATH holding only the tools
# status.sh needs (no docker anywhere) so `command -v docker` truly fails. curl
# stays the offline fake so the production-geek line never leaves this machine.
NODOCKER_BIN="$(mktemp -d)"
for t in python3 sed grep awk dirname; do
  p="$(command -v "$t" 2>/dev/null)" && [ -n "$p" ] && ln -s "$p" "$NODOCKER_BIN/$t"
done
ln -s "$FAKE_BIN/curl" "$NODOCKER_BIN/curl"

run env PATH="$NODOCKER_BIN" "$sb/scripts/status.sh"
assert_eq "status exits 0 without docker" 0 "$ST"
assert_contains "status names missing docker" "$OUT" "docker: not installed"
assert_contains "status (no docker) explains the skipped netns probe" "$OUT" "docker is absent"
assert_contains "status (no docker) reaches its last section" "$OUT" "mDNS instance expected"
assert_not_contains "status (no docker) does not claim unreachable" "$OUT" "docker: unreachable"
rm -rf "$NODOCKER_BIN"

# The production geek probe is the one line here that leaves the box for a
# non-loopback address, and it did not honour XH_OFFLINE while peers.py,
# meshctl and the device list all did. A tripwire curl proves it: if the probe
# runs, the marker file appears.
CURL_BIN="$(mktemp -d)"
CURL_MARKER="$CURL_BIN/curl.calls"
cat >"$CURL_BIN/curl" <<EOF
#!/bin/sh
echo "\$*" >>"$CURL_MARKER"
exit 0
EOF
chmod +x "$CURL_BIN/curl"
for var in XH_OFFLINE XH_STATUS_OFFLINE; do
  : >"$CURL_MARKER"
  run env "$var=1" PATH="$CURL_BIN:$PATH" "$sb/scripts/status.sh"
  assert_eq "status exits 0 with $var=1" 0 "$ST"
  assert_contains "status says the geek probe was skipped ($var)" "$OUT" "skipped (offline)"
  assert_eq "status opens no curl with $var=1" "" "$(cat "$CURL_MARKER")"
  assert_contains "status ($var) still reaches its last section" "$OUT" "mDNS instance expected"
  # XH_STATUS_OFFLINE is handed down to meshctl, which reads XH_OFFLINE.
  assert_contains "status ($var) detect is offline too" "$OUT" "offline"
done
# Without the switch the probe still runs, so the section is not dead.
: >"$CURL_MARKER"
run_online PATH="$CURL_BIN:$PATH" "$sb/scripts/status.sh"
assert_not_contains "status probes production without the switch" "$OUT" "skipped (offline)"
if [ -s "$CURL_MARKER" ]; then
  pass "status still probes the production geek UI by default"
else
  fail "status should still probe the production geek UI by default"
fi
# A box without curl explains itself instead of aborting under set -e.
NOCURL_BIN="$(mktemp -d)"
for t in python3 sed grep awk dirname docker; do
  p="$(command -v "$t" 2>/dev/null)" && [ -n "$p" ] && ln -s "$p" "$NOCURL_BIN/$t"
done
run_online PATH="$NOCURL_BIN" "$sb/scripts/status.sh"
assert_eq "status exits 0 without curl" 0 "$ST"
assert_contains "status names the missing curl" "$OUT" "curl not installed"
assert_contains "status (no curl) reaches its last section" "$OUT" "mDNS instance expected"
rm -rf "$NOCURL_BIN" "$CURL_BIN" "$sb"

# ===========================================================================
echo "== status.sh role section: a role.sh that could not answer said nothing =="
# The role section was a pipeline — `role.sh | sed -n '1,6p'` — so `set -e` read
# sed's exit code and role.sh's was thrown away. role.sh has four of its own,
# every one of which prints on stderr and nothing on stdout, and all four came
# out here as the section header followed by nothing at all, with the run
# carrying on and exiting 0. Every other paragraph in that file says so instead
# ("gates unknown: lib/lanplane.py could not answer", "identity unreadable;
# continuing", "port probe failed; continuing"), which is what makes an empty
# section here the odd one out rather than a house style.
sb="$(make_sandbox false)"

# Healthy first, so the assertions below are about a failure and not about the
# section having stopped working: role.sh show prints exactly six lines.
run_split env XH_OFFLINE=1 "$sb/scripts/status.sh"
assert_eq "status exits 0 with a working role.sh" 0 "$ST"
assert_contains "status prints the role report" "$OUT" "role: alone"
assert_contains "status prints the whole six-line role report" "$OUT" "join_gate:"
assert_not_contains "status says nothing about role.sh when it answered" "$OUT" \
  "role unknown"

# A lib/mesh_role.py that cannot be imported: the incomplete checkout the gates
# section of this same command already anticipates for its own sibling module.
sb_norole="$(make_sandbox false)"
printf 'def broken(:\n' >"$sb_norole/lib/mesh_role.py"
run_split env XH_OFFLINE=1 "$sb_norole/scripts/status.sh"
assert_eq "status exits 0 with a broken lib/mesh_role.py" 0 "$ST"
assert_contains "status names role.sh when it could not answer" "$OUT" \
  "role unknown: scripts/role.sh could not answer"
assert_contains "status reaches its last section (broken mesh_role)" "$OUT" \
  "mDNS instance expected"
assert_not_contains "status keeps the traceback out of the report" "$OUT" \
  "SyntaxError"
rm -rf "$sb_norole"

sb_norole="$(make_sandbox false)"
rm -f "$sb_norole/lib/mesh_role.py"
run_split env XH_OFFLINE=1 "$sb_norole/scripts/status.sh"
assert_eq "status exits 0 without lib/mesh_role.py" 0 "$ST"
assert_contains "status names role.sh when the module is gone" "$OUT" \
  "role unknown: scripts/role.sh could not answer"
assert_contains "status reaches its last section (no mesh_role)" "$OUT" \
  "mDNS instance expected"
rm -rf "$sb_norole"

# The exit code itself is named, because role.sh documents four of them and they
# take four different fixes. 4 is "hub.yaml is missing; role gates cannot be
# read" — and a hub.yaml that is absent is deliberately *not* a refusal for the
# rest of this command (hubconf falls back for it and answers 0), so this is the
# one case where the report prints in full and only role.sh has nothing to say.
sb_norole="$(make_sandbox false)"
rm -f "$sb_norole/hub.yaml"
run_split env XH_OFFLINE=1 "$sb_norole/scripts/status.sh"
assert_eq "status exits 0 without hub.yaml" 0 "$ST"
assert_contains "status names role.sh's own exit code" "$OUT" \
  "role.sh could not answer (exit 4)"
assert_contains "status reaches its last section (no hub.yaml)" "$OUT" \
  "mDNS instance expected"
rm -rf "$sb_norole"

# The six-line cap is unchanged, and it is load-bearing: scripts/role.sh keeps
# /data/local/gw_role out of `container_role` precisely because a seventh line
# from that bind mount would push a real one off the end here. A stub role.sh is
# the only way to hand this section a seventh line.
sb_stub="$(make_sandbox false)"
cat >"$sb_stub/scripts/role.sh" <<'EOF'
#!/bin/sh
for n in 1 2 3 4 5 6 7; do echo "stubline$n"; done
EOF
chmod +x "$sb_stub/scripts/role.sh"
run_split env XH_OFFLINE=1 "$sb_stub/scripts/status.sh"
assert_contains "status still prints the sixth role line" "$OUT" "stubline6"
assert_not_contains "status still caps the role report at six lines" "$OUT" \
  "stubline7"
assert_not_contains "status blames a role.sh that exited 0" "$OUT" "role unknown"

# Output *and* a failure: the lines it managed to print are kept, and the note
# is added rather than replacing them.
cat >"$sb_stub/scripts/role.sh" <<'EOF'
#!/bin/sh
echo "stubline1"
exit 4
EOF
chmod +x "$sb_stub/scripts/role.sh"
run_split env XH_OFFLINE=1 "$sb_stub/scripts/status.sh"
assert_contains "status keeps the partial role report" "$OUT" "stubline1"
assert_contains "status still names a role.sh that printed and then failed" \
  "$OUT" "role.sh could not answer (exit 4)"

# A role.sh that says nothing at all must not become a blank line in the middle
# of the report, which is what `printf '%s\n' "$ROLE_REPORT"` would do unguarded.
cat >"$sb_stub/scripts/role.sh" <<'EOF'
#!/bin/sh
exit 0
EOF
chmod +x "$sb_stub/scripts/role.sh"
run_split env XH_OFFLINE=1 "$sb_stub/scripts/status.sh"
assert_contains "status keeps going past a silent role.sh" "$OUT" \
  "mDNS instance expected"
if printf '%s' "$OUT" | grep -A1 -Fx '== role ==' | grep -qx ''; then
  fail "a silent role.sh must not print a blank line into the report"
else
  pass "a silent role.sh printed no blank line into the report"
fi
rm -rf "$sb_stub" "$sb"

# ===========================================================================
echo "== status.sh: the OT probe named one port, in hex, in any column =="
# The "OT inside miot_central netns" section ran
#
#   grep -q :D432 /proc/net/tcp && echo 127.0.0.1:54322 open || … closed
#
# inside the container, and every part of that was pinned by hand. Three
# separate problems, all of them reachable now that docker-compose.yml no
# longer pins MOCK_OT_PORTS to the same numbers this line held:
#
#   * D432 is 54322 in hex, so local.ot_ports could not move it;
#   * local.ot_ports names two ports and mock_ot binds both, but only the
#     first ever had a line here;
#   * the grep matched the string in any column and any state, so a client
#     connection whose *rem_address* is :D432 read as this listener being up.
#
# The fake docker records argv, so the first two are observable from the marker
# — and the pattern text goes over as part of the same argv, which is what the
# third case below greps a fabricated /proc/net/tcp with. That is the real
# string status.sh sends, not a copy of it kept in step by hand.
sb="$(make_sandbox false)"
reset_docker_marker
run env XH_OFFLINE=1 "$sb/scripts/status.sh"
assert_eq "status exits 0 (default ot ports)" 0 "$ST"
OTCALLS="$(cat "$DOCKER_MARKER")"
assert_contains "the OT probe asks about the first documented port" "$OTCALLS" "54322:D432"
assert_contains "the OT probe asks about the second documented port too" "$OTCALLS" "54323:D433"
rm -rf "$sb"

# hub.yaml moves them, through the same grammar ot/mock_ot.py _parse_ports()
# applies: an unusable token is skipped rather than fatal, whitespace around one
# is ignored, and duplicates collapse.
#   local.ot_ports | the pairs the probe must carry
for otcase in "54422,54423=54422:D496 54423:D497" \
              " 54500 , 54500 ,54501=54500:D4E4 54501:D4E5" \
              "x,54600=54600:D548" \
              "99999,54601=54601:D549"; do
  otspec="${otcase%=*}"
  otwant="${otcase##*=}"
  sb="$(make_sandbox false)"
  sed -i.bak "s/^  mips_port: 18884/  mips_port: 18884\\
  ot_ports: \"$otspec\"/" "$sb/hub.yaml"
  reset_docker_marker
  run env XH_OFFLINE=1 "$sb/scripts/status.sh"
  assert_eq "status exits 0 with local.ot_ports [$otspec]" 0 "$ST"
  OTCALLS="$(cat "$DOCKER_MARKER")"
  for otpair in $otwant; do
    assert_contains "the OT probe carries $otpair for [$otspec]" "$OTCALLS" "$otpair"
  done
  assert_not_contains "the OT probe drops the compiled-in port for [$otspec]" \
    "$OTCALLS" "54322:D432"
  rm -rf "$sb"
done

# A key that names no usable port at all is the documented pair again, which is
# what ot/mock_ot.py _resolve_ports() falls back to rather than refusing to
# start.
for otspec in "x,y" "" "0,70000"; do
  sb="$(make_sandbox false)"
  sed -i.bak "s/^  mips_port: 18884/  mips_port: 18884\\
  ot_ports: \"$otspec\"/" "$sb/hub.yaml"
  reset_docker_marker
  run env XH_OFFLINE=1 "$sb/scripts/status.sh"
  assert_eq "status exits 0 with unusable local.ot_ports [$otspec]" 0 "$ST"
  assert_contains "the OT probe falls back to the documented pair [$otspec]" \
    "$(cat "$DOCKER_MARKER")" "54322:D432 54323:D433"
  rm -rf "$sb"
done

# The pattern itself, against a /proc/net/tcp that holds both shapes. Taken
# from the argv status.sh actually sent, with $hex substituted the way the
# container shell would, so this cannot pass against a pattern the file no
# longer uses.
#
# Line 0 is ot_host listening on 127.0.0.1:54322. Line 1 is a connection *to*
# somebody else's :54322 from inside the netns — the same four hex digits, in
# rem_address, state 01 (ESTABLISHED) — which is what the old substring grep
# could not tell apart. That is not a hypothetical: an App connection that
# outlives the process behind it keeps a socket in that table for seconds, so
# the report said "open" at exactly the moment it was being read to find out
# why ot_host was not answering.
OTPROC="$(mktemp -d)"
cat >"$OTPROC/listen" <<'EOF'
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:D432 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 4242 1 0000 100 0 0 10 0
EOF
cat >"$OTPROC/client" <<'EOF'
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:C350 0100007F:D432 01 00000000:00000000 00:00000000 00000000     0        0 4243 1 0000 100 0 0 10 0
EOF
# The IPv4 pattern as it appears in the argv, with the placeholder resolved.
OTPAT4=":D432 00000000:0000 0A"
if grep -qF "$OTPAT4" "$OTPROC/listen"; then
  pass "the OT probe pattern sees a real LISTEN on the port"
else
  fail "the OT probe pattern missed a LISTEN on the port"
fi
if grep -qF "$OTPAT4" "$OTPROC/client"; then
  fail "the OT probe pattern counted an outbound connection as the listener"
else
  pass "the OT probe pattern ignores a connection whose rem_address is the port"
fi
# And that this is the pattern status.sh sends, rather than one this test keeps
# in step with it by hand.
sb="$(make_sandbox false)"
reset_docker_marker
run env XH_OFFLINE=1 "$sb/scripts/status.sh"
assert_contains "status sends the LISTEN-pinned ipv4 pattern" \
  "$(cat "$DOCKER_MARKER")" ':$hex 00000000:0000 0A'
assert_contains "status sends the ipv6 form of it too" \
  "$(cat "$DOCKER_MARKER")" ':$hex 00000000000000000000000000000000:0000 0A'
rm -rf "$sb" "$OTPROC"

# ===========================================================================
echo "== status.sh: one bad value must not cost the rest of the report =="
# status.sh runs under `set -eu`, so any traceback out of one of its embedded
# python heredocs used to end the run there. The sections that die are the
# ones you came for: role, identity, the production probe, mesh detect. Each
# case below breaks exactly one input and asserts the last section still
# prints.
LAST_SECTION="mDNS instance expected"

# A port outside 1-65535. connect() answers that with OverflowError, which is
# not an OSError, so the `except OSError` in the probe never saw it.
sb="$(make_sandbox false)"
sed -i.bak 's/^  mips_port: 18884/  mips_port: 70000/' "$sb/hub.yaml"
run env XH_OFFLINE=1 "$sb/scripts/status.sh"
assert_eq "status exits 0 with an out-of-range port" 0 "$ST"
assert_contains "status names the out-of-range port" "$OUT" "70000 skipped (port out of range)"
assert_not_contains "status does not traceback on an out-of-range port" "$OUT" "Traceback"
assert_contains "status still reaches its last section (bad port)" "$OUT" "$LAST_SECTION"
# The other three ports are still probed; one bad value is not four.
assert_contains "status still probes the good ports" "$OUT" "127.0.0.1:18088"
rm -rf "$sb"

# str.isdigit() is true for characters int() refuses. "\u00b2" passed the old
# guard and then raised ValueError.
sb="$(make_sandbox false)"
sed -i.bak "s/^  mips_port: .*/  mips_port: $(printf '\xc2\xb2')/" "$sb/hub.yaml"
run env XH_OFFLINE=1 "$sb/scripts/status.sh"
assert_eq "status exits 0 with a superscript port" 0 "$ST"
assert_contains "status names the non-numeric port" "$OUT" "skipped (not a port number)"
assert_not_contains "status does not traceback on a superscript port" "$OUT" "Traceback"
assert_contains "status still reaches its last section (superscript port)" "$OUT" "$LAST_SECTION"
rm -rf "$sb"

# Non-ascii digits int() folds silently: "\uff18\uff10" became port 80, which
# is nothing anyone wrote in hub.yaml.
sb="$(make_sandbox false)"
sed -i.bak "s/^  mips_port: .*/  mips_port: $(printf '\xef\xbc\x98\xef\xbc\x90')/" "$sb/hub.yaml"
run env XH_OFFLINE=1 "$sb/scripts/status.sh"
assert_eq "status exits 0 with fullwidth digits for a port" 0 "$ST"
assert_contains "status refuses fullwidth digits as a port" "$OUT" "skipped (not a port number)"
assert_not_contains "status does not probe the folded port 80" "$OUT" "127.0.0.1:80 "
assert_contains "status still reaches its last section (fullwidth port)" "$OUT" "$LAST_SECTION"
rm -rf "$sb"

# A dinfo.json that is not valid JSON. "the identity is broken" is the single
# most useful thing this command can say, so it must not be what silences it.
sb="$(make_sandbox false)"
printf '{"did": "123", ' >"$sb/identity/current/dinfo.json"
run env XH_OFFLINE=1 "$sb/scripts/status.sh"
assert_eq "status exits 0 with a truncated dinfo.json" 0 "$ST"
assert_contains "status reports the unreadable identity" "$OUT" "unreadable (JSONDecodeError)"
assert_not_contains "status does not traceback on a truncated dinfo.json" "$OUT" "Traceback"
assert_contains "status still reaches its last section (bad dinfo)" "$OUT" "$LAST_SECTION"
rm -rf "$sb"

# A dinfo.json holding a JSON array: .get() would be an AttributeError.
sb="$(make_sandbox false)"
printf '[]' >"$sb/identity/current/dinfo.json"
run env XH_OFFLINE=1 "$sb/scripts/status.sh"
assert_eq "status exits 0 with a non-object dinfo.json" 0 "$ST"
assert_contains "status names the unexpected identity shape" "$OUT" "unexpected shape (list"
assert_contains "status still reaches its last section (list dinfo)" "$OUT" "$LAST_SECTION"
rm -rf "$sb"

# LC_ALL=C is a bare container, a cron job, BusyBox init. Two separate
# failures used to live here: hubconf.py's CLI printing a non-ascii hub.yaml
# value through the locale codec (which killed status.sh on its very first
# line, before any section printed), and the identity heredoc printing a
# non-ascii model the same way.
sb="$(make_sandbox false)"
printf '{"did":"123","model":"xiaomi.router.\xe5\xae\xa2\xe5\x8e\x85","bound":false,"has_key":true,"source_host":"192.168.1.9"}' \
  >"$sb/identity/current/dinfo.json"
run env LC_ALL=C LANG=C PYTHONCOERCECLOCALE=0 PYTHONUTF8=0 XH_OFFLINE=1 "$sb/scripts/status.sh"
assert_eq "status exits 0 under LC_ALL=C with a non-ascii model" 0 "$ST"
assert_not_contains "status does not raise UnicodeEncodeError on the model" "$OUT" "UnicodeEncodeError"
assert_contains "status prints the non-ascii model as utf-8" "$OUT" "xiaomi.router.客厅"
assert_contains "status still reaches its last section (LC_ALL=C model)" "$OUT" "$LAST_SECTION"
rm -rf "$sb"

# The same locale, with the non-ascii value in hub.yaml instead: this one used
# to produce no output at all, because $(xh_py ...) runs before section one.
sb="$(make_sandbox false)"
# production.mdns_instance is read with $(xh_py ...) on line 3 of the script.
sed -i.bak "s/^  mdns_instance: .*/  mdns_instance: $(printf '\xe5\xae\xa2\xe5\x8e\x85')-hub/" "$sb/hub.yaml"
run env LC_ALL=C LANG=C PYTHONCOERCECLOCALE=0 PYTHONUTF8=0 XH_OFFLINE=1 "$sb/scripts/status.sh"
assert_eq "status exits 0 under LC_ALL=C with a non-ascii hub.yaml value" 0 "$ST"
assert_not_contains "status does not raise UnicodeEncodeError reading hub.yaml" "$OUT" "UnicodeEncodeError"
assert_contains "status still prints its first section under LC_ALL=C" "$OUT" "== compose (local plane) =="
assert_contains "status still reaches its last section (LC_ALL=C hub.yaml)" "$OUT" "$LAST_SECTION"
rm -rf "$sb"

# An incomplete checkout: the gates cannot be read, and that is a line in the
# report rather than the end of it.
sb="$(make_sandbox false)"
rm -f "$sb/lib/lanplane.py"
run env XH_OFFLINE=1 "$sb/scripts/status.sh"
assert_eq "status exits 0 without lib/lanplane.py" 0 "$ST"
assert_contains "status says the gates are unknown" "$OUT" "gates unknown"
assert_contains "status still reaches its last section (no lanplane)" "$OUT" "$LAST_SECTION"
rm -rf "$sb"

# A run of digits long enough that int() refuses to convert it. isdigit() is
# true for it and says nothing about the length, so this reached int() inside
# the guard written to keep a ValueError off that line, and cost the run every
# section below.
sb="$(make_sandbox false)"
sed -i.bak "s/^  mips_port: .*/  mips_port: \"$(python3 -c "print('9'*5000)")\"/" "$sb/hub.yaml"
run env XH_OFFLINE=1 "$sb/scripts/status.sh"
assert_eq "status exits 0 with a 5000-digit port" 0 "$ST"
assert_not_contains "status does not traceback on a 5000-digit port" "$OUT" "Traceback"
assert_contains "status names the out-of-range port" "$OUT" "skipped (port out of range)"
assert_contains "status still reaches its last section (long port)" "$OUT" "$LAST_SECTION"
# The report says which value it refused, bounded — not 5000 characters of it.
assert_contains "status bounds the value it echoes back" "$OUT" "..."
rm -rf "$sb"

# ===========================================================================
echo "== status.sh: the two ports it puts in a URL =="
#
# The embedded probe validates the loopback ports where it connects to them.
# These two are interpolated into a URL instead and had no check at all:
# local.luci_port into the identity URL an operator copies, and
# production.geek_ui_port into the one curl in this command that is allowed to
# leave the box. `80@evil.example` is a port to neither of them and a userinfo
# smuggle to a URL parser, so `http://192.168.1.202:80@evil.example/` is a
# request to evil.example reported as production.host's status code.
#
# A tripwire curl proves where the request went, and that it did not happen.
GEEKCURL_BIN="$(mktemp -d)"
GEEKCURL_MARKER="$GEEKCURL_BIN/curl.calls"
cat >"$GEEKCURL_BIN/curl" <<EOF
#!/bin/sh
echo "\$*" >>"$GEEKCURL_MARKER"
exit 0
EOF
chmod +x "$GEEKCURL_BIN/curl"

for bad_geek in "80@evil.example" "$(printf '\xef\xbc\x98\xef\xbc\x90')" "+8086" "8_086" "99999" "0"; do
  sb="$(make_sandbox false)"
  sed -i.bak "s|^  geek_ui_port: 8086|  geek_ui_port: \"$bad_geek\"|" "$sb/hub.yaml"
  : >"$GEEKCURL_MARKER"
  run_online PATH="$GEEKCURL_BIN:$PATH" "$sb/scripts/status.sh"
  assert_eq "status exits 0 with a bad production.geek_ui_port" 0 "$ST"
  assert_contains "status names the refused geek port key" "$OUT" \
    "production.geek_ui_port is not a port number"
  assert_eq "status opens no curl for a bad geek port [$bad_geek]" "" "$(cat "$GEEKCURL_MARKER")"
  assert_not_contains "status never dials the smuggled host" "$OUT" "evil.example"
  assert_contains "status still reaches its last section (bad geek port)" "$OUT" "$LAST_SECTION"
  rm -rf "$sb"
done

# A good port still probes, on that port and no other.
sb="$(make_sandbox false)"
: >"$GEEKCURL_MARKER"
run_online PATH="$GEEKCURL_BIN:$PATH" "$sb/scripts/status.sh"
assert_contains "status still probes a valid geek port" "$(cat "$GEEKCURL_MARKER")" \
  "http://192.168.1.202:8086/"
rm -rf "$sb"

# ---------------------------------------------------------------------------
# The other half of that URL. production.host had no check at all, so the
# userinfo smuggle closed on the port side was open one character to the left:
# `production.host: "192.168.1.202@evil.example"` reached curl as
# http://192.168.1.202@evil.example:8086/, which is a request to evil.example
# reported as production.host's status code. scripts/peers.py refuses this key
# through safe_host(); this reader did not have one.
#
# The same tripwire curl proves where the request went, and that it did not
# happen.
for bad_host in "192.168.1.202@evil.example" "192.168.1.202:8086" \
                "http://evil.example/" "192.168.1.202/api" "192.168.1.202 evil" \
                "-x" "[fd00::1" "$(printf '\xef\xbc\x91\xef\xbc\x99\xef\xbc\x92')" ""; do
  sb="$(make_sandbox false)"
  sed -i.bak "s|^  host: 192.168.1.202\$|  host: \"$bad_host\"|" "$sb/hub.yaml"
  : >"$GEEKCURL_MARKER"
  run_online PATH="$GEEKCURL_BIN:$PATH" "$sb/scripts/status.sh"
  assert_eq "status exits 0 with a bad production.host [$bad_host]" 0 "$ST"
  assert_contains "status names the refused production host key" "$OUT" \
    "production.host is not a hostname or IP address"
  assert_eq "status opens no curl for a bad production.host [$bad_host]" "" \
    "$(cat "$GEEKCURL_MARKER")"
  assert_not_contains "status never dials the smuggled host [$bad_host]" "$OUT" \
    "evil.example"
  assert_contains "status still reaches its last section (bad production.host)" \
    "$OUT" "$LAST_SECTION"
  rm -rf "$sb"
done

# A refused host is refused ahead of the port, and neither value is echoed as a
# target this command would dial.
sb="$(make_sandbox false)"
sed -i.bak 's|^  host: 192.168.1.202$|  host: "192.168.1.202@evil.example"|' "$sb/hub.yaml"
sed -i.bak 's|^  geek_ui_port: 8086|  geek_ui_port: "80@evil.example"|' "$sb/hub.yaml"
: >"$GEEKCURL_MARKER"
run env PATH="$GEEKCURL_BIN:$PATH" "$sb/scripts/status.sh"
assert_eq "status opens no curl when host and port are both bad" "" \
  "$(cat "$GEEKCURL_MARKER")"
assert_not_contains "status echoes no target for a refused host" "$OUT" \
  "192.168.1.202@"
rm -rf "$sb"

# XH_OFFLINE keeps its own message: a refused host must not turn "skipped
# (offline)" into a different report, and still opens no socket.
sb="$(make_sandbox false)"
sed -i.bak 's|^  host: 192.168.1.202$|  host: "192.168.1.202@evil.example"|' "$sb/hub.yaml"
: >"$GEEKCURL_MARKER"
run env PATH="$GEEKCURL_BIN:$PATH" XH_OFFLINE=1 "$sb/scripts/status.sh"
assert_contains "status offline still says skipped (offline)" "$OUT" "skipped (offline)"
assert_eq "status opens no curl offline with a bad production.host" "" \
  "$(cat "$GEEKCURL_MARKER")"
rm -rf "$sb"

# Hosts the grammar has to keep accepting: the checked-in IPv4, a bare name and
# a bracketed IPv6 literal all still reach curl, on the configured port.
for good_host in "192.168.1.202" "cap.lan" "MiWiFi-RD08-srv.local" "[fd00::1]"; do
  sb="$(make_sandbox false)"
  sed -i.bak "s|^  host: 192.168.1.202\$|  host: \"$good_host\"|" "$sb/hub.yaml"
  : >"$GEEKCURL_MARKER"
  run_online PATH="$GEEKCURL_BIN:$PATH" "$sb/scripts/status.sh"
  assert_contains "status still probes a valid production.host [$good_host]" \
    "$(cat "$GEEKCURL_MARKER")" "http://${good_host}:8086/"
  rm -rf "$sb"
done
rm -rf "$GEEKCURL_BIN"

# xh_host itself, under whichever /bin/sh this box has: the grammar is the one
# scripts/peers.py safe_host() applies, and it has to agree with it. The
# character sets are spelled out in lib.sh rather than written as
# [A-Za-z0-9._-] for the collation reason recorded there, so a fullwidth
# spelling has to be refused under bash as well as dash.
sb="$(make_sandbox false)"
for good in "192.168.1.202" "cap.lan" "a" "[::1]" "[fd00::1]" \
            "$(python3 -c 'print("a" * 253)')"; do
  run env ROOT="$sb" sh -c '. "$ROOT/scripts/lib.sh"; xh_host "$1" FALLBACK' sh "$good"
  assert_eq "xh_host accepts [$(printf '%s' "$good" | cut -c1-24)]" "$good" "$OUT"
done
for bad in "1@evil.com" "192.168.1.202:80" "http://x/" "x/y" "x?y" "a b" "-x" "" \
           "fd00::1" "[fd00::1" "fd00::1]" "[]" "[zz]" "x%0aY" \
           "$(printf '\xef\xbc\x91\xef\xbc\x99\xef\xbc\x92')" \
           "$(python3 -c 'print("a" * 254)')"; do
  run env ROOT="$sb" sh -c '. "$ROOT/scripts/lib.sh"; xh_host "$1" FALLBACK || true' sh "$bad"
  assert_eq "xh_host refuses [$(printf '%s' "$bad" | cut -c1-24)]" "FALLBACK" "$OUT"
done
# The empty fallback is how status.sh spells "there is no usable host", and the
# refusal has to be visible in the exit status as well as the output.
run env ROOT="$sb" sh -c '. "$ROOT/scripts/lib.sh"; xh_host "1@evil.com" ""'
assert_eq "xh_host returns 1 for a refused host" 1 "$ST"
assert_eq "xh_host prints the empty fallback" "" "$OUT"
rm -rf "$sb"

# ===========================================================================
echo "== production.host grammar: xh_host refused a leading hyphen, two readers did not =="

# xh_host refuses `-x` above and its comment says it keeps "the same grammar as
# scripts/peers.py safe_host(), lib/device_list.py _safe_host()". It did not:
# both accepted a leading hyphen, and both read production.host. So one value
# split the repo down the middle — `xh status`, `xh detect` and `xh lan
# discover` refused it by name, `xh peers` reported it as `primary` and then
# resolved it, and `xh devices` queried it. A leading "-" is also an option to
# every command that takes a host as an argument, which is why every other
# reader refuses it.
hypsb="$(make_sandbox false "-evil.example")"
# mesh/ is not part of a stock sandbox; `xh detect` is one of the readers under
# comparison here, so this one needs it.
cp -a "$REPO/mesh" "$hypsb/mesh"

# The four readers that already refused it, unchanged. The refusal is the thing
# being compared, and offline is a different (earlier) answer in status.sh and
# device_list.py — so the two readers that have one run through `run_online`,
# which clears the switches rather than assuming the caller left them unset.
# The fake curl on PATH is what keeps status.sh's probe off the wire.
run env ROOT="$hypsb" sh -c '. "$ROOT/scripts/lib.sh"; xh_host "$1" FALLBACK || true' \
  sh "-evil.example"
assert_eq "xh_host still refuses a leading hyphen" "FALLBACK" "$OUT"
run_online "$hypsb/scripts/status.sh"
assert_contains "status still skips a hyphenated production.host" "$OUT" \
  "production.host is not a hostname or IP address"
run sh -c 'cd "$1" && python3 -m mesh.meshctl detect' sh "$hypsb"
assert_eq "detect still refuses a hyphenated production.host" 2 "$ST"
run env XH_OFFLINE=1 python3 -c 'import sys
sys.path.insert(0, sys.argv[1] + "/lib")
import miio_discover
print(miio_discover.production_target()[1])' "$hypsb"
assert_contains "lan discover still refuses a hyphenated production.host" "$OUT" \
  "is not a bare hostname or IP"

# The two that did not. Both now answer by name, with the exit code their own
# usage documents for a hub.yaml value they will not dial.
run env XH_OFFLINE=1 XH_ALLOW_DEFAULT_PEER=1 python3 "$hypsb/scripts/peers.py" --offline
assert_eq "peers exits 2 on a hyphenated production.host" 2 "$ST"
assert_not_contains "peers does not report it as the primary" "$OUT" '"primary"'
run_online python3 "$hypsb/lib/device_list.py"
assert_eq "devices exits 2 on a hyphenated production.host" 2 "$ST"
assert_not_contains "devices prints no device list for it" "$OUT" '"devices"'

# argv, glued: scripts/lan.sh refuses `--host -evil.example` (a separate word
# beginning with "-") but the `--host=` form goes straight through to python.
run sh -c '"$1/scripts/xh" devices --host=-evil.example' sh "$hypsb"
assert_eq "xh devices --host=-evil.example is a usage error" 2 "$ST"

# Nothing widened: a hyphen anywhere but the first character is still a host,
# in both readers and in the shell.
for good_host in "mi-router.lan" "192.168.1.202" "a-b-c"; do
  run env ROOT="$hypsb" sh -c '. "$ROOT/scripts/lib.sh"; xh_host "$1" FALLBACK' sh "$good_host"
  assert_eq "xh_host still accepts [$good_host]" "$good_host" "$OUT"
  run env XH_OFFLINE=1 XH_ALLOW_DEFAULT_PEER=1 python3 "$hypsb/scripts/peers.py" \
    --offline --host "$good_host"
  assert_eq "peers still accepts [$good_host]" 0 "$ST"
  assert_contains "peers names [$good_host] as the primary" "$OUT" "\"$good_host\""
done
rm -rf "$hypsb"

# local.luci_port reaches the printed identity URL. scripts/luci-shim.sh and
# scripts/identity-panel.sh sanitized their copies of this line; this one
# printed the value straight out of hub.yaml, so a malformed port moved the URL
# an operator was told to open onto another host.
for bad_luci in "1@evil.example" "$(printf '\xef\xbc\x91\xef\xbc\x98\xef\xbc\x90\xef\xbc\x98\xef\xbc\x98')" \
                "70000" "+18088" "1_8088" "0"; do
  sb="$(make_sandbox false)"
  sed -i.bak "s|^  luci_port: 18088|  luci_port: \"$bad_luci\"|" "$sb/hub.yaml"
  run env XH_OFFLINE=1 "$sb/scripts/status.sh"
  assert_eq "status exits 0 with a bad local.luci_port" 0 "$ST"
  assert_contains "status keeps the identity URL on the default port" "$OUT" \
    "identity http://127.0.0.1:18088/identity"
  # The value may still be named by the loopback port probe, which reports what
  # it refused on purpose. What must not exist is a URL built out of it.
  assert_not_contains "status builds no identity URL from [$bad_luci]" "$OUT" \
    "$bad_luci/identity"
  rm -rf "$sb"
done

# Whatever the three scripts print, the shim has to be listening there: a
# five-digit in-range port is honoured by all of them, and an out-of-range one
# by none. 70000 is the case every hand-rolled digits-only `case` let through
# and luci/luci_shim.py refused.
sb="$(make_sandbox false)"
sed -i.bak 's|^  luci_port: 18088|  luci_port: 18099|' "$sb/hub.yaml"
run env XH_OFFLINE=1 "$sb/scripts/status.sh"
assert_contains "status honours a valid non-default luci_port" "$OUT" \
  "identity http://127.0.0.1:18099/identity"
run "$sb/scripts/luci-shim.sh" start
assert_contains "luci-shim honours a valid non-default luci_port" "$OUT" \
  "http://127.0.0.1:18099"
run "$sb/scripts/identity-panel.sh" start
assert_contains "panel honours a valid non-default luci_port" "$OUT" \
  "http://127.0.0.1:18099/identity"
rm -rf "$sb"

for bad_luci in "70000" "018088" "$(printf '\xef\xbc\x91\xef\xbc\x98\xef\xbc\x90\xef\xbc\x98\xef\xbc\x98')"; do
  sb="$(make_sandbox false)"
  sed -i.bak "s|^  luci_port: 18088|  luci_port: \"$bad_luci\"|" "$sb/hub.yaml"
  # Under bash as well as the default sh: `case "$PORT" in *[!0-9]*)` is a
  # collation range, and bash sorts the fullwidth digits inside it.
  for shell in sh bash; do
    run "$shell" "$sb/scripts/luci-shim.sh" start
    assert_contains "luci-shim ($shell) falls back for luci_port [$bad_luci]" "$OUT" \
      "http://127.0.0.1:18088"
    run "$shell" "$sb/scripts/identity-panel.sh" start
    assert_contains "panel ($shell) falls back for luci_port [$bad_luci]" "$OUT" \
      "http://127.0.0.1:18088/identity"
  done
  rm -rf "$sb"
done

# ===========================================================================
echo "== luci-shim.sh hardening (python3/docker absent, loopback pinning) =="

sb="$(make_sandbox false)"

# Fake docker succeeds: start prints only loopback URLs and composes up.
reset_docker_marker
run "$sb/scripts/luci-shim.sh" start
assert_eq "luci start exit 0 with fake docker" 0 "$ST"
assert_contains "luci start prints the loopback base" "$OUT" "http://127.0.0.1:18088"
if docker_up_called; then pass "luci start composes up"; else fail "luci start should compose up"; fi

run "$sb/scripts/luci-shim.sh" stop
assert_eq "luci stop exit 0" 0 "$ST"
assert_contains "luci stop reports stopped" "$OUT" "stopped"

run "$sb/scripts/luci-shim.sh" bogus
assert_eq "luci bad subcommand exit 2" 2 "$ST"
assert_contains "luci bad subcommand prints usage" "$OUT" "usage:"

# -h/--help/help: usage on stdout, exit 0, stderr stays empty, and nothing
# is composed up.
reset_docker_marker
for arg in -h --help help; do
  run_split "$sb/scripts/luci-shim.sh" "$arg"
  assert_eq "luci $arg exit 0" 0 "$ST"
  assert_contains "luci $arg prints usage on stdout" "$OUT" "usage:"
  assert_contains "luci $arg usage names the subcommands" "$OUT" "start|stop|info|login"
  assert_eq "luci $arg keeps stderr empty" "" "$ERR"
done
if docker_up_called; then
  fail "luci help must not compose up"
else
  pass "luci help did not compose up"
fi

# login with no password on disk fails cleanly before touching the network.
run "$sb/scripts/luci-shim.sh" login
assert_eq "luci login without password exit 2" 2 "$ST"
assert_contains "luci login names the missing password" "$OUT" "no password yet"

# Daemon down (every docker call fails): start explains itself instead of
# set -e aborting mid-compose; stop stays an idempotent success.
FAILING_BIN="$(mktemp -d)"
cat >"$FAILING_BIN/docker" <<'EOF'
#!/bin/sh
echo "Cannot connect to the Docker daemon" >&2
exit 1
EOF
chmod +x "$FAILING_BIN/docker"
run env PATH="$FAILING_BIN:$PATH" "$sb/scripts/luci-shim.sh" start
assert_eq "luci start exit 1 when docker fails" 1 "$ST"
assert_contains "luci start explains the failed compose" "$OUT" "not started"
run env PATH="$FAILING_BIN:$PATH" "$sb/scripts/luci-shim.sh" stop
assert_eq "luci stop exit 0 when docker fails" 0 "$ST"
assert_contains "luci stop stays idempotent when docker fails" "$OUT" "stopped"
rm -rf "$FAILING_BIN"

# Shim down (curl fails): info gives a clear pointer instead of feeding an
# empty body to json.tool.
FAILCURL_BIN="$(mktemp -d)"
cat >"$FAILCURL_BIN/curl" <<'EOF'
#!/bin/sh
echo "curl: (7) Failed to connect" >&2
exit 7
EOF
chmod +x "$FAILCURL_BIN/curl"
run env PATH="$FAILCURL_BIN:$PATH" "$sb/scripts/luci-shim.sh" info
assert_eq "luci info exit 1 when the shim is down" 1 "$ST"
assert_contains "luci info explains the down shim" "$OUT" "not reachable"
rm -rf "$FAILCURL_BIN"

# docker absent from PATH entirely: start refuses with a clear 127, stop is a
# clean no-op, info still answers via curl (the offline fake here).
NODOCKER_BIN="$(mktemp -d)"
for t in python3 dirname cat; do
  p="$(command -v "$t" 2>/dev/null)" && [ -n "$p" ] && ln -s "$p" "$NODOCKER_BIN/$t"
done
ln -s "$FAKE_BIN/curl" "$NODOCKER_BIN/curl"
run env PATH="$NODOCKER_BIN" "$sb/scripts/luci-shim.sh" start
assert_eq "luci start exits 127 without docker" 127 "$ST"
assert_contains "luci start names missing docker" "$OUT" "docker: not installed"
run env PATH="$NODOCKER_BIN" "$sb/scripts/luci-shim.sh" stop
assert_eq "luci stop exits 0 without docker" 0 "$ST"
assert_contains "luci stop explains nothing to stop" "$OUT" "nothing to stop"
run env PATH="$NODOCKER_BIN" "$sb/scripts/luci-shim.sh" info
assert_eq "luci info exits 0 without docker" 0 "$ST"
rm -rf "$NODOCKER_BIN"

# python3 absent: start/stop/info keep working on the default loopback port;
# only login (which must hash the password) refuses with a clear 127.
NOPY_BIN="$(mktemp -d)"
for t in dirname cat; do
  p="$(command -v "$t" 2>/dev/null)" && [ -n "$p" ] && ln -s "$p" "$NOPY_BIN/$t"
done
ln -s "$FAKE_BIN/docker" "$NOPY_BIN/docker"
ln -s "$FAKE_BIN/curl" "$NOPY_BIN/curl"
run env PATH="$NOPY_BIN" "$sb/scripts/luci-shim.sh" start
assert_eq "luci start exits 0 without python3" 0 "$ST"
assert_contains "luci start (no python3) falls back to the default loopback port" "$OUT" "http://127.0.0.1:18088"
run env PATH="$NOPY_BIN" "$sb/scripts/luci-shim.sh" stop
assert_eq "luci stop exits 0 without python3" 0 "$ST"
assert_contains "luci stop (no python3) reports stopped" "$OUT" "stopped"
run env PATH="$NOPY_BIN" "$sb/scripts/luci-shim.sh" info
assert_eq "luci info exits 0 without python3 (raw body)" 0 "$ST"
run env PATH="$NOPY_BIN" "$sb/scripts/luci-shim.sh" login
assert_eq "luci login exits 127 without python3" 127 "$ST"
assert_contains "luci login names missing python3" "$OUT" "python3 not found"
# Help stays plain shell: same exit code and usage without python3.
run env PATH="$NOPY_BIN" "$sb/scripts/luci-shim.sh" --help
assert_eq "luci --help still exit 0 without python3" 0 "$ST"
assert_contains "luci --help (no python3) prints usage" "$OUT" "usage:"
rm -rf "$NOPY_BIN"

# curl absent: `info` is the subcommand that *is* curl, and it was the one tool
# on this path with no preflight. Every minimal PATH above symlinks curl in, so
# the state was never reached — and when it is, the substitution failed with the
# shell's own "curl: not found" and the guard blamed the shim: "not reachable at
# $BASE — start it with: $0 start". That is a diagnosis of the wrong machine and
# advice that cannot work, since starting the shim does not install curl.
NOCURL_LUCI_BIN="$(mktemp -d)"
for t in python3 dirname cat; do
  p="$(command -v "$t" 2>/dev/null)" && [ -n "$p" ] && ln -s "$p" "$NOCURL_LUCI_BIN/$t"
done
ln -s "$FAKE_BIN/docker" "$NOCURL_LUCI_BIN/docker"
run env PATH="$NOCURL_LUCI_BIN" "$sb/scripts/luci-shim.sh" info
assert_eq "luci info exits 127 without curl" 127 "$ST"
assert_contains "luci info names missing curl" "$OUT" "curl not found"
assert_not_contains "luci info does not blame the shim for a missing curl" "$OUT" \
  "not reachable"
assert_not_contains "luci info does not advise starting the shim" "$OUT" \
  "start it with"
# The subcommands that do not need curl are unaffected, which is what makes 127
# here a statement about `info` rather than about the PATH.
run env PATH="$NOCURL_LUCI_BIN" "$sb/scripts/luci-shim.sh" start
assert_eq "luci start exits 0 without curl" 0 "$ST"
run env PATH="$NOCURL_LUCI_BIN" "$sb/scripts/luci-shim.sh" stop
assert_eq "luci stop exits 0 without curl" 0 "$ST"
# Help is still plain shell.
run env PATH="$NOCURL_LUCI_BIN" "$sb/scripts/luci-shim.sh" --help
assert_eq "luci --help still exit 0 without curl" 0 "$ST"
# And a usage error on `info` is still answered before the preflight, the way
# the docker and python3 preflights are ordered after `argless`.
run env PATH="$NOCURL_LUCI_BIN" "$sb/scripts/luci-shim.sh" info extra
assert_eq "luci info [extra] exit 2 without curl" 2 "$ST"
assert_contains "luci info [extra] names the argument" "$OUT" "unexpected argument 'extra'"
rm -rf "$NOCURL_LUCI_BIN"

# A malformed luci_port must never move BASE off loopback (userinfo trick:
# "1@evil.com" would otherwise become http://127.0.0.1:1@evil.com/...).
sed 's/luci_port: 18088/luci_port: "1@evil.com"/' "$sb/hub.yaml" >"$sb/hub.yaml.tmp" \
  && mv "$sb/hub.yaml.tmp" "$sb/hub.yaml"
run "$sb/scripts/luci-shim.sh" start
assert_eq "luci start exit 0 with malformed luci_port" 0 "$ST"
assert_contains "luci malformed port falls back to loopback default" "$OUT" "http://127.0.0.1:18088"
assert_not_contains "luci malformed port never leaks the injected host" "$OUT" "evil.com"
rm -rf "$sb"

# ---------------------------------------------------------------------------
# `luci-shim.sh login` against a real loopback listener. It is the only command
# in scripts/ that handles the admin password and the resulting stok, and it
# used to hand both to the environment: the password on argv (world-readable
# through /proc/<pid>/cmdline) and both requests through whatever http_proxy
# happened to be set, because urllib does not bypass a proxy for 127.0.0.1.
#
# 127.0.0.1 only, on an ephemeral port, started and stopped by this block.
sb="$(make_sandbox false)"
SHIM_PORT=""
SHIM_PY="$sb/fake_shim.py"
cat >"$SHIM_PY" <<'EOF'
import hashlib, json, os, sys, threading, urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer

MODE = sys.argv[1] if len(sys.argv) > 1 else "json"
# FAKE_SHIM_PW turns this listener into one that actually checks the login,
# so a case can assert *which string* the client hashed rather than only that
# it posted something. The digest and the refusal are luci/luci_shim.py's:
# sha256(nonce + sha256(pw + XQ_KEY)), and a mismatch is HTTP 200 carrying
# {"code": 401} in the body — not an HTTP error status.
CHECK_PW = os.environ.get("FAKE_SHIM_PW")
XQ_KEY = "a2ffa5c9be07488bbb04a3a47d3c5f6a"
# The login token this listener hands back. Alnum by default, because that is
# what luci_shim.new_stok() mints (secrets.token_hex(16)) and what
# lib/device_list.py accepts; FAKE_SHIM_TOKEN is how the cases below play the
# part of something else answering on this port.
TOKEN = os.environ.get("FAKE_SHIM_TOKEN", "tokabc123")
# Every GET path this listener is asked for, so a case can assert which URL
# the second (authenticated) request actually went to — or that it never
# happened at all.
GETLOG = os.environ.get("FAKE_SHIM_GETLOG") or ""


class H(BaseHTTPRequestHandler):
    def _send(self, body, ctype="application/json"):
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if MODE == "html":
            self._send(b"<html>not the shim</html>", "text/html")
            return
        if CHECK_PW is not None:
            form = urllib.parse.parse_qs(raw.decode("utf-8", "replace"))
            nonce = (form.get("nonce") or [""])[0]
            given = (form.get("password") or [""])[0]
            inner = hashlib.sha256((CHECK_PW + XQ_KEY).encode()).hexdigest()
            if given != hashlib.sha256((nonce + inner).encode()).hexdigest():
                self._send(json.dumps({"code": 401, "msg": "Invalid login"}).encode())
                return
        # FAKE_SHIM_TOKEN="" is "the reply carries no token at all", which is
        # not the same case as a token this command will not use.
        payload = {"code": 0}
        if TOKEN:
            payload["token"] = TOKEN
        self._send(json.dumps(payload).encode())

    def do_GET(self):
        if GETLOG:
            with open(GETLOG, "a", encoding="utf-8") as fh:
                fh.write(self.path + "\n")
        if MODE == "surrogate":
            # A lone surrogate, as the escape a JSON document spells it with:
            # these bytes are pure ascii, so nothing on the way in rejects
            # them, and json.loads reads the value back as a one-character
            # str holding U+D800 — which utf-8 cannot encode. Any \udXXX
            # escape in a hand-edited dinfo.json reaches the client this way.
            self._send(b'{"model": "xiaomi.router.\\ud800", "did": "111"}')
            return
        # A Chinese model is the normal case for this router family, and it is
        # what made print() raise UnicodeEncodeError under LC_ALL=C.
        self._send(
            json.dumps({"model": "xiaomi.router.客厅", "did": "111"},
                       ensure_ascii=False).encode("utf-8")
        )

    def log_message(self, *a):
        pass


srv = HTTPServer(("127.0.0.1", 0), H)
print(srv.server_address[1], flush=True)
threading.Thread(target=srv.serve_forever, daemon=True).start()
try:
    sys.stdin.read()
finally:
    srv.shutdown()
EOF

# start_fake_shim <mode>: sets SHIM_PORT and SHIM_PID, points the sandbox
# hub.yaml at the port, and writes a password the login path will read.
start_fake_shim() {
  FIFO_DIR="$(mktemp -d)"
  mkfifo "$FIFO_DIR/in"
  SHIM_GETLOG="$FIFO_DIR/gets"
  : >"$SHIM_GETLOG"
  FAKE_SHIM_GETLOG="$SHIM_GETLOG" python3 "$SHIM_PY" "$1" <"$FIFO_DIR/in" >"$FIFO_DIR/port" 2>/dev/null &
  SHIM_PID=$!
  exec 9>"$FIFO_DIR/in"
  SHIM_PORT=""
  for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
    SHIM_PORT="$(head -1 "$FIFO_DIR/port" 2>/dev/null || true)"
    [ -n "$SHIM_PORT" ] && break
    sleep 0.2
  done
  sed "s/luci_port: .*/luci_port: $SHIM_PORT/" "$sb/hub.yaml" >"$sb/hub.yaml.tmp" \
    && mv "$sb/hub.yaml.tmp" "$sb/hub.yaml"
  printf 'pw-should-never-appear-in-argv\n' >"$sb/identity/current/luci_password"
}

stop_fake_shim() {
  exec 9>&-
  kill "$SHIM_PID" 2>/dev/null || true
  wait "$SHIM_PID" 2>/dev/null || true
  rm -rf "$FIFO_DIR"
}

start_fake_shim json
if [ -z "$SHIM_PORT" ]; then
  fail "could not start the loopback fake shim"
else
  pass "loopback fake shim started"

  run "$sb/scripts/luci-shim.sh" login
  assert_eq "luci login exit 0 against a live shim" 0 "$ST"
  assert_contains "luci login prints the stok" "$OUT" "tokabc123"
  assert_contains "luci login follows up with miio_ot" "$OUT" "xiaomi.router."
  assert_contains "luci login asks for the documented miio_ot route" \
    "$(cat "$SHIM_GETLOG")" "/;stok=tokabc123/api/xqsystem/miio_ot"

  # The password is only ever in the environment (/proc/<pid>/environ, 0400),
  # never on a command line (/proc/<pid>/cmdline, 0444). Asserted by watching
  # the process table while the command runs.
  #
  # The watcher below finds nothing in two different situations: no process has
  # the password in its argv, and `ps` cannot list processes at all (it is denied
  # in some sandboxes and CI runners: `ps` exits 1 with nothing on stdout, and
  # the 2>/dev/null hides why). Only the first is a pass. So the case first
  # proves the same `ps` can see this very shell, by pid, and is skipped, in this
  # suite's skip spelling, when it cannot.
  if ps -eo pid=,args= 2>/dev/null | awk -v me="$$" '$1 == me { found = 1 } END { exit !found }'; then
    PSOUT="$(mktemp)"
    ( for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do
        ps -eo args 2>/dev/null | grep -F 'pw-should-never-appear-in-argv' \
          | grep -v grep >>"$PSOUT" || true
        sleep 0.05
      done ) &
    WATCHER=$!
    run "$sb/scripts/luci-shim.sh" login
    wait "$WATCHER" 2>/dev/null || true
    assert_eq "luci login keeps the password out of every process command line" "" "$(cat "$PSOUT")"
    rm -f "$PSOUT"
  else
    pass "luci login keeps the password out of every process command line (skipped: ps cannot list this shell's own process, so an empty watcher proves nothing)"
  fi

  # An inherited http_proxy must not capture the password hash or the stok.
  # 10.255.255.1 is unroutable here, so if the proxy were honoured the command
  # would time out rather than answering.
  run env http_proxy="http://10.255.255.1:3128" \
      https_proxy="http://10.255.255.1:3128" \
      all_proxy="http://10.255.255.1:3128" \
      "$sb/scripts/luci-shim.sh" login
  assert_eq "luci login ignores an inherited http_proxy" 0 "$ST"
  assert_contains "luci login still reaches loopback through a proxy env" "$OUT" "tokabc123"

  # LC_ALL=C: a Chinese model in the miio_ot reply used to be a traceback out
  # of print(), after the login had already happened.
  run env LC_ALL=C LANG=C PYTHONCOERCECLOCALE=0 PYTHONUTF8=0 \
      "$sb/scripts/luci-shim.sh" login
  assert_eq "luci login exit 0 under LC_ALL=C" 0 "$ST"
  assert_not_contains "luci login does not raise UnicodeEncodeError" "$OUT" "UnicodeEncodeError"
  assert_contains "luci login prints the non-ascii model as utf-8" "$OUT" "xiaomi.router.客厅"

  stop_fake_shim
fi

# Something that is not the shim answering on the port: a clear message, not a
# JSONDecodeError traceback. (`info` has behaved this way all along.)
start_fake_shim html
if [ -n "$SHIM_PORT" ]; then
  run "$sb/scripts/luci-shim.sh" login
  assert_eq "luci login exit 1 when the reply is not JSON" 1 "$ST"
  assert_contains "luci login explains a non-JSON reply" "$OUT" "is not JSON"
  assert_not_contains "luci login does not traceback on a non-JSON reply" "$OUT" "Traceback"
  stop_fake_shim
fi

# A lone surrogate in the shim's reply. The LC_ALL=C case above is the locale
# choosing a codec that cannot spell the value; this is the *value* being one
# utf-8 has no encoding for at all, so it fails under every locale. emit() had
# ensure_ascii=False with the .encode() outside the try that turns write
# failures into an exit status, so this was a UnicodeEncodeError traceback out
# of `xh luci login` — after the login had already happened and the stok was
# already printed.
start_fake_shim surrogate
if [ -n "$SHIM_PORT" ]; then
  run "$sb/scripts/luci-shim.sh" login
  assert_eq "luci login exit 0 with a surrogate in the reply" 0 "$ST"
  assert_contains "luci login still prints the stok" "$OUT" "tokabc123"
  assert_not_contains "luci login does not raise on a surrogate reply" \
    "$OUT" "UnicodeEncodeError"
  assert_not_contains "luci login does not traceback on a surrogate reply" \
    "$OUT" "Traceback"
  # Escaped back to ascii rather than dropped: a reader parsing this stdout
  # gets the character the shim sent.
  assert_contains "luci login escapes the surrogate instead of raising" \
    "$OUT" '\ud800'
  # Under LC_ALL=C too — the fallback is about the value, not the codec.
  run env LC_ALL=C LANG=C PYTHONCOERCECLOCALE=0 PYTHONUTF8=0 \
      "$sb/scripts/luci-shim.sh" login
  assert_eq "luci login exit 0 with a surrogate under LC_ALL=C" 0 "$ST"
  assert_not_contains "luci login does not raise on a surrogate under LC_ALL=C" \
    "$OUT" "UnicodeEncodeError"
  stop_fake_shim
fi

# The token out of the login reply becomes a path segment of the *second*,
# authenticated request. It arrives from whatever is listening on
# local.luci_port — the block above already tests an HTML page and an ssh
# banner on that port — and it used to be interpolated with no grammar at all,
# while lib/device_list.py builds the same ";stok=<t>/api/..." URL and has
# refused this value through _clean_stok() all along.
#
# Each spelling below is its own outcome, and none of them is the route the
# code says it is asking for:
#
#   * "?" ends the path, so "/api/xqsystem/miio_ot" becomes a query string;
#   * "/../" moves the path, and the shim normalizes it (luci_shim _split()
#     uses posixpath.normpath), so a different handler answers and its reply
#     is printed as miio_ot;
#   * a non-ascii token is a UnicodeEncodeError from http.client, which is a
#     ValueError — not an OSError and not an HTTPException — so it walked past
#     the handler on that fetch and came back as a traceback, out of the one
#     command whose stated job there is to print a message instead.
#
# The GET log is the assertion that matters: a refused token means no second
# request was made, not merely that the output looked different.
LONG_TOK="$(printf '%0129d' 0 | tr '0' 'a')"
for bad_tok in 'AAAA?q=1' 'x/../../../../api/xqsystem/init_info' '令牌' 'tok abc' \
    "$LONG_TOK"; do
  export FAKE_SHIM_TOKEN="$bad_tok"
  start_fake_shim json
  shown_tok="$(printf '%.24s' "$bad_tok")"
  if [ -z "$SHIM_PORT" ]; then
    fail "could not start the loopback fake shim for token [$shown_tok]"
  else
    run "$sb/scripts/luci-shim.sh" login
    assert_eq "luci login exit 1 for a non-token token [$shown_tok]" 1 "$ST"
    assert_contains "luci login says why it refused [$shown_tok]" "$OUT" \
      "is not a session token"
    assert_not_contains "luci login does not traceback on [$shown_tok]" "$OUT" \
      "Traceback"
    assert_eq "luci login makes no miio_ot request with [$shown_tok]" "" \
      "$(cat "$SHIM_GETLOG")"
    stop_fake_shim
  fi
  unset FAKE_SHIM_TOKEN
done

# A token the shim itself could have minted is still followed up on: this is a
# guard on the value, not a way to stop asking for miio_ot. luci_shim's
# new_stok() is secrets.token_hex(16), so 32 hex characters is the real shape.
export FAKE_SHIM_TOKEN="0123456789abcdef0123456789abcdef"
start_fake_shim json
if [ -n "$SHIM_PORT" ]; then
  run "$sb/scripts/luci-shim.sh" login
  assert_eq "luci login exit 0 for a token_hex(16) stok" 0 "$ST"
  assert_contains "luci login follows up for a token_hex(16) stok" "$OUT" \
    "xiaomi.router."
  assert_contains "luci login keeps the miio_ot route for a real stok" \
    "$(cat "$SHIM_GETLOG")" \
    "/;stok=0123456789abcdef0123456789abcdef/api/xqsystem/miio_ot"
  stop_fake_shim
fi
unset FAKE_SHIM_TOKEN

# No token at all is not a refusal: the login reply is printed and the command
# succeeds, exactly as before. Only a token that is not one is refused.
export FAKE_SHIM_TOKEN=""
start_fake_shim json
if [ -n "$SHIM_PORT" ]; then
  run "$sb/scripts/luci-shim.sh" login
  assert_eq "luci login exit 0 when the reply carries no token" 0 "$ST"
  assert_not_contains "luci login does not refuse an absent token" "$OUT" \
    "is not a session token"
  assert_eq "luci login makes no miio_ot request without a token" "" \
    "$(cat "$SHIM_GETLOG")"
  stop_fake_shim
fi
unset FAKE_SHIM_TOKEN

# ---------------------------------------------------------------------------
# The password this command hashes has to be the one the shim compares against.
#
# Two readers of the same two sources had drifted apart. luci/luci_shim.py
# password() strips LUCI_PASSWORD, treats a whitespace-only value as absent,
# and reads one stripped line of identity/current/luci_password; luci-shim.sh
# read LUCI_PASSWORD raw (`:-` only falls back when it is *empty*) and slurped
# the whole file with `cat`. So each spelling below hashed a different string
# than the shim did and the correct password came back "Invalid login" — with
# every attempt also feeding the shim's login throttle.
#
# FAKE_SHIM_PW makes the listener check the digest, so these assert the string
# that was hashed, not just that a POST happened.
export FAKE_SHIM_PW='secret'
# Three fields: the case name, the bytes that go into luci_password, and the
# value of LUCI_PASSWORD ("-" = unset). Both are printf '%b' so the spaces
# these cases turn on are written as \040 rather than as trailing whitespace
# in this file, which is exactly the kind of thing an editor eats.
while IFS='|' read -r case_name pw_file pw_env; do
  [ -n "$case_name" ] || continue
  start_fake_shim json
  if [ -z "$SHIM_PORT" ]; then
    fail "could not start the password-checking fake shim [$case_name]"
    continue
  fi
  printf '%b' "$pw_file" >"$sb/identity/current/luci_password"
  if [ "$pw_env" = "-" ]; then
    run "$sb/scripts/luci-shim.sh" login
  else
    run env LUCI_PASSWORD="$(printf '%b' "$pw_env")" \
      "$sb/scripts/luci-shim.sh" login
  fi
  assert_eq "luci login exit 0 [$case_name]" 0 "$ST"
  assert_contains "luci login hashes what the shim expects [$case_name]" \
    "$OUT" "tokabc123"
  assert_not_contains "luci login is not refused [$case_name]" "$OUT" \
    "Invalid login"
  stop_fake_shim
done <<'CASES'
trailing space in the file|secret\040\n|-
second line in the file|secret\nnot-the-password\n|-
trailing space in LUCI_PASSWORD|secret\n|secret\040
leading space in LUCI_PASSWORD|secret\n|\040secret
whitespace-only LUCI_PASSWORD falls back to the file|secret\n|\040\040\040
CASES

# A wrong password is refused with HTTP 200 and {"code": 401} in the body, so
# the HTTPError clause never sees it: this printed "Invalid login", skipped
# miio_ot and exited 0. Anything chaining on `xh luci login` read that as a
# session it did not have.
start_fake_shim json
if [ -n "$SHIM_PORT" ]; then
  printf 'secret\n' >"$sb/identity/current/luci_password"
  run env LUCI_PASSWORD='definitely-wrong' "$sb/scripts/luci-shim.sh" login
  assert_eq "luci login exit 1 when the shim refuses the password" 1 "$ST"
  assert_contains "luci login says the login was refused" "$OUT" \
    "refused the login"
  assert_contains "luci login still prints the shim's reply" "$OUT" \
    "Invalid login"
  assert_not_contains "luci login does not traceback on a refusal" "$OUT" \
    "Traceback"
  assert_not_contains "luci login never echoes the password it tried" "$OUT" \
    "definitely-wrong"
  assert_eq "luci login makes no miio_ot request after a refusal" "" \
    "$(cat "$SHIM_GETLOG")"
  stop_fake_shim
fi
unset FAKE_SHIM_PW

# Something on the port that is not speaking HTTP at all. The case above still
# gets a well-formed HTTP response (an HTML one); this one gets a banner, which
# is what an ssh or telnet daemon, a TLS listener or a captive-portal appliance
# sends while the shim is down. http.client raises BadStatusLine for it, and
# that is an HTTPException — neither an OSError nor a ValueError — so it used to
# come back as a traceback instead of the "cannot reach the shim" message that
# names the address. MAX_BODY in the login block already allows that the shim is
# not always what is listening here.
cat >"$sb/banner.py" <<'EOF'
import socket, sys, threading
srv = socket.socket()
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", 0))
srv.listen(4)
srv.settimeout(0.05)
print(srv.getsockname()[1], flush=True)
stop = threading.Event()


def loop():
    while not stop.is_set():
        try:
            conn, _ = srv.accept()
        except (TimeoutError, OSError):
            continue
        try:
            conn.recv(65536)
            conn.sendall(b"SSH-2.0-OpenSSH_9.2p1\r\n")
        except OSError:
            pass
        finally:
            conn.close()


threading.Thread(target=loop, daemon=True).start()
try:
    sys.stdin.read()
finally:
    stop.set()
    srv.close()
EOF
BAN_DIR="$(mktemp -d)"
mkfifo "$BAN_DIR/in"
python3 "$sb/banner.py" <"$BAN_DIR/in" >"$BAN_DIR/port" 2>/dev/null &
BAN_PID=$!
exec 8>"$BAN_DIR/in"
BAN_PORT=""
for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
  BAN_PORT="$(head -1 "$BAN_DIR/port" 2>/dev/null || true)"
  [ -n "$BAN_PORT" ] && break
  sleep 0.2
done
if [ -z "$BAN_PORT" ]; then
  fail "could not start the non-HTTP loopback listener"
else
  sed "s/luci_port: .*/luci_port: $BAN_PORT/" "$sb/hub.yaml" >"$sb/hub.yaml.tmp" \
    && mv "$sb/hub.yaml.tmp" "$sb/hub.yaml"
  printf 'pw-should-never-appear-in-argv\n' >"$sb/identity/current/luci_password"
  run "$sb/scripts/luci-shim.sh" login
  assert_eq "luci login exit 1 against a non-HTTP listener" 1 "$ST"
  assert_not_contains "luci login does not traceback on a non-HTTP reply" "$OUT" "Traceback"
  assert_not_contains "luci login does not leak BadStatusLine" "$OUT" "BadStatusLine"
  assert_contains "luci login names the shim it could not reach" "$OUT" "cannot reach the shim"
  assert_not_contains "luci login never prints the password" \
    "$OUT" "pw-should-never-appear-in-argv"
fi
exec 8>&-
kill "$BAN_PID" 2>/dev/null || true
wait "$BAN_PID" 2>/dev/null || true
rm -rf "$BAN_DIR"
unset BAN_DIR BAN_PID BAN_PORT

# Nothing listening at all: a named refusal rather than a URLError traceback.
sed "s/luci_port: .*/luci_port: 1/" "$sb/hub.yaml" >"$sb/hub.yaml.tmp" \
  && mv "$sb/hub.yaml.tmp" "$sb/hub.yaml"
run "$sb/scripts/luci-shim.sh" login
assert_eq "luci login exit 1 when nothing is listening" 1 "$ST"
assert_contains "luci login names the unreachable shim" "$OUT" "cannot reach the shim"
assert_not_contains "luci login does not traceback when nothing is listening" "$OUT" "Traceback"
rm -rf "$sb"

# `info` pins itself to loopback the same way: --noproxy '*' is passed to curl,
# because curl routes 127.0.0.1 through http_proxy just as urllib does.
sb="$(make_sandbox false)"
ARGCURL_BIN="$(mktemp -d)"
ARGCURL_MARKER="$ARGCURL_BIN/curl.args"
cat >"$ARGCURL_BIN/curl" <<EOF
#!/bin/sh
echo "\$*" >>"$ARGCURL_MARKER"
echo '{}'
exit 0
EOF
chmod +x "$ARGCURL_BIN/curl"
: >"$ARGCURL_MARKER"
run env PATH="$ARGCURL_BIN:$PATH" "$sb/scripts/luci-shim.sh" info
assert_eq "luci info exit 0 with the arg-recording curl" 0 "$ST"
assert_contains "luci info tells curl to ignore proxies" "$(cat "$ARGCURL_MARKER")" "--noproxy"
: >"$ARGCURL_MARKER"
run_online PATH="$ARGCURL_BIN:$PATH" "$sb/scripts/status.sh"
assert_contains "status tells curl to ignore proxies for the production probe" "$(cat "$ARGCURL_MARKER")" "--noproxy"
rm -rf "$ARGCURL_BIN" "$sb"

# ===========================================================================
echo "== luci-shim.sh / identity-panel.sh: a trailing word ran the subcommand =="

# Only $1 was read, so every word after it fell off argv and the subcommand ran
# anyway: `luci-shim.sh stop --help` issued `docker compose stop luci_shim`,
# printed "stopped" and exited 0 — the shim went down and the operator was
# answered as though they had asked for help. `login typo` was worse: it went
# to the network carrying the admin password hash.
#
# scripts/xh refuses a second word before it dispatches here, but that guard
# cannot see a direct call, and the README documents both scripts by path.
#
# The assertion that matters is the marker: whatever is printed, no docker
# command may be issued for either answer.
sb="$(make_sandbox false)"

reset_docker_marker
run_split "$sb/scripts/luci-shim.sh" stop --help
assert_eq "luci stop --help exit 0" 0 "$ST"
assert_contains "luci stop --help prints usage on stdout" "$OUT" "usage:"
assert_eq "luci stop --help calls docker not at all" "" "$(cat "$DOCKER_MARKER")"

# Every subcommand, not just the one above: the guard is shared, and `login`
# is the one that would otherwise reach the network.
for sub in start stop info login; do
  reset_docker_marker
  run_split "$sb/scripts/luci-shim.sh" "$sub" totally-bogus
  assert_eq "luci $sub [totally-bogus] exit 2" 2 "$ST"
  assert_contains "luci $sub [totally-bogus] names the argument on stderr" "$ERR" \
    "unexpected argument 'totally-bogus' ($sub takes none)"
  assert_eq "luci $sub [totally-bogus] keeps stdout empty" "" "$OUT"
  assert_eq "luci $sub [totally-bogus] calls docker not at all" "" "$(cat "$DOCKER_MARKER")"
  # A blank word is a word: `${1:-}` read one as an absent argument, so
  # `luci-shim.sh start ""` still composed the shim up — while `xh luci start ""`
  # is a usage error one layer above, so the two readers of the same command
  # line disagreed for exactly this spelling.
  reset_docker_marker
  run_split "$sb/scripts/luci-shim.sh" "$sub" ""
  assert_eq "luci $sub [blank] exit 2" 2 "$ST"
  assert_contains "luci $sub [blank] names the argument on stderr" "$ERR" \
    "unexpected argument '' ($sub takes none)"
  assert_eq "luci $sub [blank] calls docker not at all" "" "$(cat "$DOCKER_MARKER")"
done

# The guard is plain shell and sits ahead of every preflight, so a typo is
# blamed on the typo rather than on a box with neither docker nor python3.
BAREBIN="$(mktemp -d)"
ln -s "$(command -v dirname)" "$BAREBIN/dirname"
run_split env PATH="$BAREBIN" "$sb/scripts/luci-shim.sh" login totally-bogus
assert_eq "luci login [totally-bogus] exit 2 on a bare PATH" 2 "$ST"
assert_not_contains "luci login [totally-bogus] does not blame python3" "$ERR" \
  "python3 not found"
rm -rf "$BAREBIN" "$sb"

# identity-panel.sh carries the same hole and the same guard; `stop --help`
# there took down the container serving the panel.
sb="$(make_sandbox false)"
reset_docker_marker
run_split "$sb/scripts/identity-panel.sh" stop --help
assert_eq "panel stop --help exit 0" 0 "$ST"
assert_contains "panel stop --help prints usage on stdout" "$OUT" "usage:"
assert_eq "panel stop --help calls docker not at all" "" "$(cat "$DOCKER_MARKER")"

reset_docker_marker
run_split "$sb/scripts/identity-panel.sh" start totally-bogus
assert_eq "panel start [totally-bogus] exit 2" 2 "$ST"
assert_contains "panel start [totally-bogus] names the argument on stderr" "$ERR" \
  "unexpected argument 'totally-bogus' (start takes none)"
assert_eq "panel start [totally-bogus] calls docker not at all" "" "$(cat "$DOCKER_MARKER")"

reset_docker_marker
run_split "$sb/scripts/identity-panel.sh" start ""
assert_eq "panel start [blank] exit 2" 2 "$ST"
assert_contains "panel start [blank] names the argument on stderr" "$ERR" \
  "unexpected argument '' (start takes none)"
assert_eq "panel start [blank] calls docker not at all" "" "$(cat "$DOCKER_MARKER")"
rm -rf "$sb"

# ===========================================================================
echo "== luci-shim.sh / identity-panel.sh: a blank subcommand ran start =="

# The guard above reads the words *after* the subcommand by count, so `start ""`
# is a usage error. The subcommand slot itself was still `sub="${1:-start}"`,
# which reads a blank word as no word at all — so the same blank word, one
# position to the left, composed the shim up:
#
#   * `scripts/luci-shim.sh ""` ran `docker compose up -d luci_shim` and exited
#     0, the very work `scripts/luci-shim.sh start ""` is refused for, out of
#     the same argv and in the same script;
#   * `xh luci ""` and `xh identity ""` did it too, and for a second reason: the
#     dispatcher forwarded `"${1:-start}"`, so the blank word was rewritten into
#     `start` before either script could see it.
#
# scripts/role.sh reads its own slot by count for exactly this case
# (`role.sh ""` used to run show). The marker is the assertion: no docker
# command may be issued for a subcommand nobody typed.
sb="$(make_sandbox false)"

reset_docker_marker
run_split "$sb/scripts/luci-shim.sh" ""
assert_eq "luci with a blank subcommand exit 2" 2 "$ST"
assert_eq "luci blank subcommand keeps stdout empty" "" "$OUT"
assert_contains "luci names the blank subcommand" "$ERR" "unknown subcommand ''"
assert_contains "luci blank subcommand prints usage on stderr" "$ERR" "usage:"
assert_eq "luci blank subcommand calls docker not at all" "" "$(cat "$DOCKER_MARKER")"

reset_docker_marker
run_split "$sb/scripts/identity-panel.sh" ""
assert_eq "panel with a blank subcommand exit 2" 2 "$ST"
assert_eq "panel blank subcommand keeps stdout empty" "" "$OUT"
assert_contains "panel names the blank subcommand" "$ERR" "unknown subcommand ''"
assert_eq "panel blank subcommand calls docker not at all" "" "$(cat "$DOCKER_MARKER")"

# Through the dispatcher: same answer, because it forwards the argument list
# instead of re-spelling a blank word as the default.
for pair in "luci:luci-shim.sh" "identity:identity-panel.sh"; do
  reset_docker_marker
  run_split "$sb/scripts/xh" "${pair%%:*}" ""
  assert_eq "xh ${pair%%:*} with a blank subcommand exit 2" 2 "$ST"
  assert_eq "xh ${pair%%:*} blank subcommand keeps stdout empty" "" "$OUT"
  assert_contains "xh ${pair%%:*} blank subcommand named on stderr" "$ERR" \
    "unknown subcommand ''"
  assert_eq "xh ${pair%%:*} blank subcommand calls docker not at all" \
    "" "$(cat "$DOCKER_MARKER")"
done

# An *absent* subcommand still means start, on both paths: this narrowed the
# blank word and nothing else.
for entry in "luci-shim.sh" "identity-panel.sh"; do
  reset_docker_marker
  run "$sb/scripts/$entry"
  assert_eq "$entry with no subcommand still exit 0" 0 "$ST"
  if docker_up_called; then
    pass "$entry with no subcommand still composes up"
  else
    fail "$entry with no subcommand should still compose up"
  fi
done
for sub in luci identity; do
  reset_docker_marker
  run "$sb/scripts/xh" "$sub"
  assert_eq "xh $sub with no subcommand still exit 0" 0 "$ST"
  if docker_up_called; then
    pass "xh $sub with no subcommand still composes up"
  else
    fail "xh $sub with no subcommand should still compose up"
  fi
done
# And a real subcommand still reaches the script through the dispatcher.
reset_docker_marker
run "$sb/scripts/xh" luci stop
assert_eq "xh luci stop still exit 0" 0 "$ST"
assert_contains "xh luci stop still stops the shim" "$(cat "$DOCKER_MARKER")" \
  "compose stop sidecar"
rm -rf "$sb"

# ===========================================================================
echo "== identity-panel.sh hardening (python3/docker absent, loopback pinning) =="

sb="$(make_sandbox false)"

# Fake docker succeeds: start prints only the loopback URL and composes up.
reset_docker_marker
run "$sb/scripts/identity-panel.sh" start
assert_eq "panel start exit 0 with fake docker" 0 "$ST"
assert_contains "panel start prints the loopback identity URL" "$OUT" "http://127.0.0.1:18088/identity"
if docker_up_called; then pass "panel start composes up"; else fail "panel start should compose up"; fi

# No-arg default is start.
reset_docker_marker
run "$sb/scripts/identity-panel.sh"
assert_eq "panel no-arg defaults to start exit 0" 0 "$ST"
assert_contains "panel no-arg prints the loopback identity URL" "$OUT" "http://127.0.0.1:18088/identity"
if docker_up_called; then pass "panel no-arg composes up"; else fail "panel no-arg should compose up"; fi

run "$sb/scripts/identity-panel.sh" stop
assert_eq "panel stop exit 0" 0 "$ST"
assert_contains "panel stop reports stopped" "$OUT" "stopped"

# Unknown subcommand: named error + usage on stderr, exit 2, stdout stays
# empty and nothing is composed up.
reset_docker_marker
run_split "$sb/scripts/identity-panel.sh" totally-bogus
assert_eq "panel unknown subcommand exit 2" 2 "$ST"
assert_contains "panel unknown subcommand named on stderr" "$ERR" "unknown subcommand 'totally-bogus'"
assert_contains "panel unknown subcommand prints usage on stderr" "$ERR" "usage:"
assert_eq "panel unknown subcommand keeps stdout empty" "" "$OUT"
if docker_up_called; then fail "panel unknown subcommand must not compose up"; else pass "panel unknown subcommand did not compose up"; fi

# -h/--help/help: usage on stdout, exit 0, stderr stays empty, and nothing
# is composed up (help must never fall through to the start default).
reset_docker_marker
for arg in -h --help help; do
  run_split "$sb/scripts/identity-panel.sh" "$arg"
  assert_eq "panel $arg exit 0" 0 "$ST"
  assert_contains "panel $arg prints usage on stdout" "$OUT" "usage:"
  assert_contains "panel $arg usage names the subcommands" "$OUT" "start|stop"
  assert_eq "panel $arg keeps stderr empty" "" "$ERR"
done
if docker_up_called; then
  fail "panel help must not compose up"
else
  pass "panel help did not compose up"
fi

# Daemon down (every docker call fails): start explains itself instead of
# set -e aborting mid-compose; stop stays an idempotent success.
FAILING_BIN="$(mktemp -d)"
cat >"$FAILING_BIN/docker" <<'EOF'
#!/bin/sh
echo "Cannot connect to the Docker daemon" >&2
exit 1
EOF
chmod +x "$FAILING_BIN/docker"
run env PATH="$FAILING_BIN:$PATH" "$sb/scripts/identity-panel.sh" start
assert_eq "panel start exit 1 when docker fails" 1 "$ST"
assert_contains "panel start explains the failed compose" "$OUT" "not started"
run env PATH="$FAILING_BIN:$PATH" "$sb/scripts/identity-panel.sh" stop
assert_eq "panel stop exit 0 when docker fails" 0 "$ST"
assert_contains "panel stop stays idempotent when docker fails" "$OUT" "stopped"
rm -rf "$FAILING_BIN"

# docker absent from PATH entirely: start refuses with a clear 127, stop is a
# clean no-op, and the unknown-subcommand path keeps its exit code.
NODOCKER_BIN="$(mktemp -d)"
for t in python3 dirname; do
  p="$(command -v "$t" 2>/dev/null)" && [ -n "$p" ] && ln -s "$p" "$NODOCKER_BIN/$t"
done
run env PATH="$NODOCKER_BIN" "$sb/scripts/identity-panel.sh" start
assert_eq "panel start exits 127 without docker" 127 "$ST"
assert_contains "panel start names missing docker" "$OUT" "docker: not installed"
run env PATH="$NODOCKER_BIN" "$sb/scripts/identity-panel.sh" stop
assert_eq "panel stop exits 0 without docker" 0 "$ST"
assert_contains "panel stop explains nothing to stop" "$OUT" "nothing to stop"
assert_not_contains "panel stop without docker does not claim stopped" "$OUT" "stopped"
run env PATH="$NODOCKER_BIN" "$sb/scripts/identity-panel.sh" totally-bogus
assert_eq "panel unknown subcommand still exit 2 without docker" 2 "$ST"
run env PATH="$NODOCKER_BIN" "$sb/scripts/identity-panel.sh" --help
assert_eq "panel --help still exit 0 without docker" 0 "$ST"
rm -rf "$NODOCKER_BIN"

# python3 absent: start/stop keep working on the default loopback port.
NOPY_BIN="$(mktemp -d)"
p="$(command -v dirname)" && ln -s "$p" "$NOPY_BIN/dirname"
ln -s "$FAKE_BIN/docker" "$NOPY_BIN/docker"
run env PATH="$NOPY_BIN" "$sb/scripts/identity-panel.sh" start
assert_eq "panel start exits 0 without python3" 0 "$ST"
assert_contains "panel start (no python3) falls back to the default loopback port" "$OUT" "http://127.0.0.1:18088/identity"
run env PATH="$NOPY_BIN" "$sb/scripts/identity-panel.sh" stop
assert_eq "panel stop exits 0 without python3" 0 "$ST"
assert_contains "panel stop (no python3) reports stopped" "$OUT" "stopped"
# Help stays plain shell: same exit code and usage without python3.
run env PATH="$NOPY_BIN" "$sb/scripts/identity-panel.sh" --help
assert_eq "panel --help still exit 0 without python3" 0 "$ST"
assert_contains "panel --help (no python3) prints usage" "$OUT" "usage:"
rm -rf "$NOPY_BIN"

# A malformed luci_port must never move the URL off loopback (userinfo trick:
# "1@evil.com" would otherwise become http://127.0.0.1:1@evil.com/identity).
sed 's/luci_port: 18088/luci_port: "1@evil.com"/' "$sb/hub.yaml" >"$sb/hub.yaml.tmp" \
  && mv "$sb/hub.yaml.tmp" "$sb/hub.yaml"
run "$sb/scripts/identity-panel.sh" start
assert_eq "panel start exit 0 with malformed luci_port" 0 "$ST"
assert_contains "panel malformed port falls back to loopback default" "$OUT" "http://127.0.0.1:18088/identity"
assert_not_contains "panel malformed port never leaks the injected host" "$OUT" "evil.com"
rm -rf "$sb"

# A poisoned local.identity URL in hub.yaml must be ignored outright: the
# panel builds its URL from 127.0.0.1 + the sanitized port, never from config.
sb="$(make_sandbox false)"
sed 's|identity_dir: identity/current|identity: "http://evil.com/identity"\n  identity_dir: identity/current|' \
  "$sb/hub.yaml" >"$sb/hub.yaml.tmp" && mv "$sb/hub.yaml.tmp" "$sb/hub.yaml"
run "$sb/scripts/identity-panel.sh" start
assert_eq "panel start exit 0 with poisoned local.identity" 0 "$ST"
assert_contains "panel poisoned local.identity still prints loopback" "$OUT" "http://127.0.0.1:18088/identity"
assert_not_contains "panel poisoned local.identity never leaks the injected URL" "$OUT" "evil.com"
rm -rf "$sb"

# ===========================================================================
echo "== ingest-identity.sh (production refusal + arg handling) =="

sb="$(make_sandbox false)"
run "$sb/scripts/ingest-identity.sh"
assert_eq "ingest without --host exit 2" 2 "$ST"

run "$sb/scripts/ingest-identity.sh" --host 192.168.1.202
assert_eq "ingest of production host refused exit 3" 3 "$ST"
assert_contains "ingest names the production host" "$OUT" "192.168.1.202"

# Non-production host but no SSHPASS -> credential error exit 4 (still offline).
# SSHPASS is cleared for the whole run by scripts/test-env.sh; this used to
# save and restore it here, which is the per-site version of the same idea and
# was only ever as good as the sites that remembered it.
run "$sb/scripts/ingest-identity.sh" --host 192.168.1.55
assert_eq "ingest without SSHPASS exit 4" 4 "$ST"

# Alias spellings of the production host are refused too, and refused here —
# before SSH. This guard is what stops the script logging in to the live hub
# at all; the python guard further down only refuses the identity afterwards.
for alias_host in "192.168.001.202" "0xc0.0xa8.0x1.0xca" "3232235978" \
                  "192.168.1.202." "0300.0250.01.0312"; do
  run "$sb/scripts/ingest-identity.sh" --host "$alias_host"
  assert_eq "ingest refuses aliased production host '$alias_host'" 3 "$ST"
  assert_contains "ingest names production for '$alias_host'" "$OUT" "192.168.1.202"
done

# A near miss is still ingestable: it reaches the SSHPASS check (exit 4),
# which proves the normalization did not swallow a real host.
run "$sb/scripts/ingest-identity.sh" --host 192.168.1.203
assert_eq "ingest of a near-miss host is not refused as production" 4 "$ST"

run "$sb/scripts/ingest-identity.sh" --bogus-flag
assert_eq "ingest bad flag exit 2" 2 "$ST"

# A flag with no value: usage error, not a bare exit 1 from a failed `shift 2`.
for flag in --host --user; do
  run_split "$sb/scripts/ingest-identity.sh" "$flag"
  assert_eq "ingest trailing $flag exit 2" 2 "$ST"
  assert_contains "ingest trailing $flag names the flag" "$ERR" "$flag needs a value"
  run_split "$sb/scripts/ingest-identity.sh" "$flag=" --host 192.168.1.55
  assert_eq "ingest $flag= empty value exit 2" 2 "$ST"
done
# Swallowing the next flag is worse here than elsewhere: --host would take
# "--allow-production-hub" as its value and drop the flag, and --user would
# take a hostname and leave --host empty.
run_split "$sb/scripts/ingest-identity.sh" --host --allow-production-hub
assert_eq "ingest --host does not swallow --allow-production-hub" 2 "$ST"

# --host is interpolated into "${SSH_USER}@${HOST}" and an scp source, so only
# a bare hostname or address is accepted. Each of these must stop at the usage
# check, well before the SSHPASS check (exit 4) and any network attempt.
saved_sshpass="${SSHPASS:-}"
export SSHPASS=dummy
for bad_host in "192.168.1.55 -oProxyCommand=touch /tmp/x" "root@192.168.1.55" \
                "192.168.1.55/../x" "http://192.168.1.55" "192.168.1.55;id" \
                "fe80::1" "[not-an-ipv6]"; do
  run_split "$sb/scripts/ingest-identity.sh" --host "$bad_host"
  assert_eq "ingest refuses a non-bare --host [$bad_host]" 2 "$ST"
  assert_contains "ingest names the bad --host [$bad_host]" "$ERR" "--host"
done
run_split "$sb/scripts/ingest-identity.sh" --host 192.168.1.55 --user "root;id"
assert_eq "ingest refuses a non-plain --user" 2 "$ST"

# --user is interpolated into "${SSH_USER}@${HOST}", which is ssh's first
# non-option argument, so a leading "-" is not a login name — it is an option,
# and the remote command string behind it becomes ssh's destination.
# `--user -lroot` was already caught by the "value looks like the next flag"
# check in the parser, but `--user=-lroot` only ever went through the charset
# guard, and "-" is inside XH_HOSTCHARS because it is legal inside a name.
# --host has refused a leading dash in both spellings all along.
#
# SSHPASS is set for these so a refusal cannot be the SSHPASS check (exit 4),
# and the fake sshpass on PATH exits 97 loudly if any of them reaches it.
export SSHPASS=dummy
for bad_user in "-lroot" "-oProxyCommand" "-F" "--"; do
  for shell_bin in sh bash; do
    run_split "$shell_bin" "$sb/scripts/ingest-identity.sh" \
      --host=192.168.1.55 "--user=$bad_user"
    assert_eq "ingest ($shell_bin) refuses --user=$bad_user" 2 "$ST"
    assert_contains "ingest ($shell_bin) names the --user it refused [$bad_user]" \
      "$ERR" "--user"
    assert_not_contains "ingest ($shell_bin) never reached sshpass for --user=$bad_user" \
      "$ERR" "sshpass invoked"
    # The separated spelling is a usage error too, on the older check.
    run_split "$shell_bin" "$sb/scripts/ingest-identity.sh" \
      --host 192.168.1.55 --user "$bad_user"
    assert_eq "ingest ($shell_bin) refuses --user $bad_user (separated)" 2 "$ST"
  done
done
# A login name that merely contains a dash is still a login name.
unset SSHPASS
for ok_user in admin ro-ot user_1 root.adm; do
  run "$sb/scripts/ingest-identity.sh" --host=192.168.1.55 "--user=$ok_user"
  assert_eq "ingest still accepts --user=$ok_user" 4 "$ST"
done
export SSHPASS=dummy

# The same guards, run under bash. These scripts say `#!/bin/sh`, and on macOS
# — the box this sidecar runs on — /bin/sh *is* bash, where `[A-Za-z0-9._-]`
# is a collation range that glibc sorts the fullwidth letters and digits
# inside: `case "$HOST" in *[!A-Za-z0-9._-]*)` did not match "１９２.168.1.55"
# and the name went to ssh. dash compares bytes and refused it, so the hole
# only opened on the platform the script was written for. Invoked as
# `bash <script>` so the case is exercised wherever this suite runs.
export SSHPASS=dummy
for bad_nonascii in "１９２.168.1.55" "ｒｏｕｔｅｒ.lan" "[１::１]"; do
  run_split bash "$sb/scripts/ingest-identity.sh" --host "$bad_nonascii"
  assert_eq "ingest (bash) refuses a non-ascii --host [$bad_nonascii]" 2 "$ST"
  assert_contains "ingest (bash) names the non-ascii --host" "$ERR" "--host"
done
run_split bash "$sb/scripts/ingest-identity.sh" --host 192.168.1.55 --user "ａｄｍｉｎ"
assert_eq "ingest (bash) refuses a non-ascii --user" 2 "$ST"
assert_contains "ingest (bash) names the non-ascii --user" "$ERR" "--user"
# The ascii forms still pass under bash: the fix must not narrow the grammar.
unset SSHPASS
for ok_host in 192.168.1.55 router.lan "[fe80::1]"; do
  run bash "$sb/scripts/ingest-identity.sh" --host "$ok_host" --user admin
  assert_eq "ingest (bash) still accepts --host [$ok_host]" 4 "$ST"
done
export SSHPASS=dummy
# The forms that must keep working get past the usage check. SSHPASS is unset
# for these so they stop at exit 4 rather than reaching the sshpass tripwire.
unset SSHPASS
for ok_host in 192.168.1.55 router.lan "[fe80::1]"; do
  run "$sb/scripts/ingest-identity.sh" --host "$ok_host" --user admin
  assert_eq "ingest accepts --host [$ok_host]" 4 "$ST"
done
run "$sb/scripts/ingest-identity.sh" --host=192.168.1.55 --user=admin
assert_eq "ingest accepts --host=value" 4 "$ST"
if [ -n "$saved_sshpass" ]; then export SSHPASS="$saved_sshpass"; fi

run "$sb/scripts/ingest-identity.sh" --help
assert_eq "ingest --help exit 0" 0 "$ST"
rm -rf "$sb"

# ===========================================================================
echo "== ingest-identity.sh dependency preflight (missing ssh/sshpass/python3) =="
# Each case builds a minimal PATH that truly lacks exactly the named tool(s),
# targets a NON-production host, and exports SSHPASS — proving the preflight
# exits 127 before the SSHPASS check (exit 4) and before any network attempt.
# The script only needs dirname (for ROOT) ahead of the preflight; everything
# else is a shell builtin.

# ingest_deps_path <tool-to-omit|none> -> echoes a PATH dir with the rest
ingest_deps_path() {
  d="$(mktemp -d)"
  for t in dirname python3 ssh scp; do
    [ "$t" = "$1" ] && continue
    p="$(command -v "$t" 2>/dev/null)" && [ -n "$p" ] && ln -s "$p" "$d/$t"
  done
  [ "$1" = "sshpass" ] || ln -s "$FAKE_BIN/sshpass" "$d/sshpass"
  echo "$d"
}

sb="$(make_sandbox false)"

# The first stderr line lists exactly the missing tools; the second is a
# fixed install hint that names every package, so single-tool cases assert
# the first line verbatim rather than "does not mention X".
MISSING_LINE_PREFIX="ingest-identity.sh: required tool(s) not found on PATH:"

# python3 missing: exit 127, the missing list names python3 only, and the
# message explicitly says nothing was ingested (the production guard needs
# python3, so not running at all is the only safe behaviour).
DEPS_BIN="$(ingest_deps_path python3)"
run env SSHPASS=dummy PATH="$DEPS_BIN" "$sb/scripts/ingest-identity.sh" --host 192.168.1.55
assert_eq "ingest without python3 exit 127" 127 "$ST"
assert_eq "ingest missing list names only python3" \
  "$MISSING_LINE_PREFIX python3" "$(printf '%s\n' "$OUT" | head -1)"
assert_contains "ingest (no python3) says nothing was ingested" "$OUT" "nothing was ingested"
rm -rf "$DEPS_BIN"

# sshpass missing: exit 127 even though SSHPASS is set (preflight beats the
# exit-4 credential check).
DEPS_BIN="$(ingest_deps_path sshpass)"
run env SSHPASS=dummy PATH="$DEPS_BIN" "$sb/scripts/ingest-identity.sh" --host 192.168.1.55
assert_eq "ingest without sshpass exit 127" 127 "$ST"
assert_eq "ingest missing list names only sshpass" \
  "$MISSING_LINE_PREFIX sshpass" "$(printf '%s\n' "$OUT" | head -1)"
rm -rf "$DEPS_BIN"

# ssh missing (sshpass present): exit 127 naming exactly ssh.
DEPS_BIN="$(ingest_deps_path ssh)"
run env SSHPASS=dummy PATH="$DEPS_BIN" "$sb/scripts/ingest-identity.sh" --host 192.168.1.55
assert_eq "ingest without ssh exit 127" 127 "$ST"
assert_eq "ingest missing list names only ssh" \
  "$MISSING_LINE_PREFIX ssh" "$(printf '%s\n' "$OUT" | head -1)"
rm -rf "$DEPS_BIN"

# Bare box (only dirname): one message listing every missing tool.
BARE_BIN="$(mktemp -d)"
p="$(command -v dirname)" && ln -s "$p" "$BARE_BIN/dirname"
run env SSHPASS=dummy PATH="$BARE_BIN" "$sb/scripts/ingest-identity.sh" --host 192.168.1.55
assert_eq "ingest on bare box exit 127" 127 "$ST"
for t in python3 ssh scp sshpass; do
  assert_contains "ingest bare box lists $t" "$OUT" "$t"
done

# Help and usage errors stay plain shell: same exit codes on the bare box.
run env PATH="$BARE_BIN" "$sb/scripts/ingest-identity.sh" --help
assert_eq "ingest --help still exit 0 on bare box" 0 "$ST"
run env PATH="$BARE_BIN" "$sb/scripts/ingest-identity.sh"
assert_eq "ingest without --host still exit 2 on bare box" 2 "$ST"
rm -rf "$BARE_BIN"

# The preflight never touches identity/: incoming and current stay pristine.
listing="$(ls -A "$sb/identity" | sort | tr '\n' ' ')"
assert_eq "ingest preflight left identity/ untouched" "current incoming " "$listing"

# With all tools present the production guard still fires (exit 3) — the
# preflight must not weaken the refusal path.
run "$sb/scripts/ingest-identity.sh" --host 192.168.1.202
assert_eq "ingest prod refusal still exit 3 with deps present" 3 "$ST"
assert_contains "ingest prod refusal still names the host" "$OUT" "192.168.1.202"
rm -rf "$sb"

# ===========================================================================
echo "== ingest-identity.sh: the reader the production refusal is built on =="
# The preflight above covers the interpreter and the three ssh tools.
# lib/hubconf.py is what python3 is then asked to run, and the two reads of it
# were plain assignments whose helpers preserve the reader's status — so under
# `set -e` a module that cannot answer ended the run there with python's own
# code: 2 for an absent file, which the header of this file documents as "usage
# error", and 1 for a syntax error, documented as "the validated identity could
# not be moved into place (previous one restored where possible)". The second is
# the worse of the two: it tells the operator a promote failed and was rolled
# back, at a point where nothing has been staged and the router has not been
# contacted.
#
# It is a refusal and not a warning because hub.yaml is where a *different*
# production hub is named. identity_store falls back to 192.168.1.202 /
# 100000001 when it cannot read the key either, so continuing would have let an
# ingest log in to the host hub.yaml calls production while the refusal compared
# against an address nobody configured. The fake sshpass on PATH exits 97 and
# says so, which is what proves nothing was dialled.
for hubconf_state in missing broken; do
  sb_ing="$(make_sandbox false)"
  case "$hubconf_state" in
    missing) rm -f "$sb_ing/lib/hubconf.py" ;;
    broken) printf 'def broken(:\n' >"$sb_ing/lib/hubconf.py" ;;
  esac
  run_split env SSHPASS=dummy "$sb_ing/scripts/ingest-identity.sh" --host 192.168.1.55
  assert_eq "ingest with a [$hubconf_state] lib/hubconf.py exits 3" 3 "$ST"
  assert_contains "ingest with a [$hubconf_state] lib/hubconf.py names the module" \
    "$ERR" "lib/hubconf.py could not answer"
  assert_contains "ingest with a [$hubconf_state] lib/hubconf.py says nothing was read" \
    "$ERR" "nothing was read from the router"
  assert_not_contains "ingest with a [$hubconf_state] lib/hubconf.py reaches no sshpass" \
    "$ERR" "sshpass invoked"
  assert_not_contains "ingest with a [$hubconf_state] lib/hubconf.py never says preflight" \
    "$OUT" "preflight"
  # And identity/ is untouched, which is what "nothing was ingested" has to mean.
  assert_eq "ingest with a [$hubconf_state] lib/hubconf.py left identity/ alone" \
    "current incoming " "$(ls -A "$sb_ing/identity" | sort | tr '\n' ' ')"
  rm -rf "$sb_ing"
done

# The refusal is about the reader, not about hub.yaml — the same line
# scripts/status.sh draws. hubconf answers 0 with the caller default for a
# hub.yaml that is absent, malformed, binary or a directory, so those four are
# ordinary runs that reach the SSHPASS check (exit 4), not refusals.
for broken_hub in absent tabs binary dir; do
  sb_ing="$(make_sandbox false)"
  rm -rf "$sb_ing/hub.yaml"
  case "$broken_hub" in
    absent) ;;
    tabs) printf 'production:\n\t- host\n' >"$sb_ing/hub.yaml" ;;
    binary) head -c 200 /dev/urandom >"$sb_ing/hub.yaml" ;;
    dir) mkdir "$sb_ing/hub.yaml" ;;
  esac
  run_split env -u SSHPASS "$sb_ing/scripts/ingest-identity.sh" --host 192.168.1.55
  assert_eq "ingest with a [$broken_hub] hub.yaml still reaches the SSHPASS check" \
    4 "$ST"
  assert_not_contains "ingest with a [$broken_hub] hub.yaml does not blame hubconf" \
    "$ERR" "lib/hubconf.py could not answer"
  rm -rf "$sb_ing"
done

# ===========================================================================
echo "== ingest-identity.sh validation block (fake router, no network) =="
# The python block that validates what the router returned had no coverage at
# all, because reaching it needs a successful SSH login. A fake ssh/scp/sshpass
# on PATH answers the read-only queries from environment variables, so the whole
# path runs offline: nothing resolves a name and nothing opens a socket.

FAKE_ROUTER="$(mktemp -d)"
cat >"$FAKE_ROUTER/sshpass" <<'EOS'
#!/bin/sh
# `sshpass -e <cmd> ...` -> just run <cmd>; the password is never used.
[ "${1:-}" = "-e" ] && shift
exec "$@"
EOS
cat >"$FAKE_ROUTER/ssh" <<'EOS'
#!/bin/sh
# Answer the read-only queries ingest-identity.sh makes. The command is the
# last argument; every branch writes to stdout and exits 0.
for a in "$@"; do cmd="$a"; done
case "$cmd" in
  *openwrt_release*)          printf ready ;;
  *get_miot_did.sh*)          printf '%s' "${XH_FAKE_DID-111222333}" ;;
  *HARDWARE*)                 printf '%s' "${XH_FAKE_HW-RD08}" ;;
  *getmac*)                   printf '%s' "${XH_FAKE_MAC-aa:bb:cc:dd:ee:ff}" ;;
  *miio_ot.ot.bound*)         printf false ;;
  *"bdata get miot_key"*)     printf '%s' "${XH_FAKE_KEY-fakekey0123456789}" ;;
  *miio_ot.ot.token*)         printf 'faketoken0123456' ;;
  *miio_ot.ot.bind_key*)      printf '' ;;
  *miio_ot.ot.country*)       printf CN ;;
  *) printf '' ;;
esac
exit 0
EOS
# Nothing to copy: every RSCP in the script is `|| true`.
printf '#!/bin/sh\nexit 1\n' >"$FAKE_ROUTER/scp"
chmod +x "$FAKE_ROUTER/sshpass" "$FAKE_ROUTER/ssh" "$FAKE_ROUTER/scp"

# ingest_run <name=value>... -- runs against $sb with the fake router on PATH.
ingest_run() {
  run env PATH="$FAKE_ROUTER:$PATH" SSHPASS=dummy "$@" \
    "$sb/scripts/ingest-identity.sh" --host 192.168.1.55
}

sb="$(make_sandbox false)"
ingest_run
assert_eq "ingest happy path exit 0" 0 "$ST"
assert_contains "ingest reports the incoming identity" "$OUT" "incoming ready"
assert_not_contains "ingest happy path has no traceback" "$OUT" "Traceback"
got_did="$(XH_P="$sb/identity/incoming/dinfo.json" python3 - <<'PY'
import json, os
print(json.load(open(os.environ["XH_P"])).get("did", ""))
PY
)"
assert_eq "ingest stored the DID the router reported" "111222333" "$got_did"
# Secrets land owner-only, and the public file never carries the key.
mode="$(stat -c '%a' "$sb/identity/incoming/secrets.json" 2>/dev/null \
  || stat -f '%Lp' "$sb/identity/incoming/secrets.json" 2>/dev/null)"
assert_eq "ingest writes secrets.json 0600" "600" "$mode"
assert_not_contains "ingest never prints the miot_key" "$OUT" "fakekey0123456789"
if grep -q 'fakekey0123456789' "$sb/identity/incoming/dinfo.json"; then
  fail "the miot_key must not reach dinfo.json"
else
  pass "dinfo.json carries no secret"
fi
rm -rf "$sb"

# A production DID reported by a non-production address is the bypass the
# python guard exists for. It used to exit 1 (bare `raise SystemExit("...")`)
# while the shell guard for the same refusal exited 3.
for prod_did in "100000001" "0100000001" " 100000001 "; do
  sb="$(make_sandbox false)"
  ingest_run XH_FAKE_DID="$prod_did"
  assert_eq "ingest refuses production DID '$prod_did' with exit 3" 3 "$ST"
  assert_contains "ingest names the production DID for '$prod_did'" "$OUT" "100000001"
  if [ -e "$sb/identity/incoming/dinfo.json" ]; then
    fail "a refused ingest must leave identity/incoming empty"
  else
    pass "refused ingest of '$prod_did' wrote nothing"
  fi
  rm -rf "$sb"
done

# --allow-production-hub is the documented override and still works.
sb="$(make_sandbox false)"
run env PATH="$FAKE_ROUTER:$PATH" SSHPASS=dummy XH_FAKE_DID=100000001 \
  "$sb/scripts/ingest-identity.sh" --host 192.168.1.55 --allow-production-hub
assert_eq "ingest --allow-production-hub overrides the DID refusal" 0 "$ST"
rm -rf "$sb"

# Production LAN MAC with a spare DID is still 202's identity. The python
# guard used to check only DID and --host, so getmac wan of 202's br-lan
# landed in identity/incoming from a non-202 --host.
for prod_mac in "02:00:00:00:02:02" "02-00-00-00-02-02" "020000000202" " 02:00:00:00:02:02 "; do
  sb="$(make_sandbox false)"
  ingest_run XH_FAKE_MAC="$prod_mac"
  assert_eq "ingest refuses production MAC '$prod_mac' with exit 3" 3 "$ST"
  assert_contains "ingest names the production MAC for '$prod_mac'" "$OUT" "02:00:00:00:02:02"
  if [ -e "$sb/identity/incoming/dinfo.json" ]; then
    fail "a refused ingest must leave identity/incoming empty"
  else
    pass "refused ingest of MAC '$prod_mac' wrote nothing"
  fi
  rm -rf "$sb"
done

# --allow-production-hub is the documented override for MAC too.
sb="$(make_sandbox false)"
run env PATH="$FAKE_ROUTER:$PATH" SSHPASS=dummy XH_FAKE_MAC=02:00:00:00:02:02 \
  "$sb/scripts/ingest-identity.sh" --host 192.168.1.55 --allow-production-hub
assert_eq "ingest --allow-production-hub overrides the MAC refusal" 0 "$ST"
rm -rf "$sb"

# Everything the router can get wrong is exit 6 — one code for "the identity
# is unusable", distinct from 3 ("it is production") and 5 ("login failed").
for bad in "XH_FAKE_DID=notadid" "XH_FAKE_DID=" "XH_FAKE_DID=0" \
           "XH_FAKE_HW=" "XH_FAKE_MAC=zz:zz" "XH_FAKE_KEY="; do
  sb="$(make_sandbox false)"
  ingest_run "$bad"
  assert_eq "ingest rejects $bad with exit 6" 6 "$ST"
  assert_not_contains "ingest rejection of $bad has no traceback" "$OUT" "Traceback"
  if [ -e "$sb/identity/incoming/dinfo.json" ]; then
    fail "a rejected ingest ($bad) must leave identity/incoming empty"
  else
    pass "rejected ingest ($bad) wrote nothing"
  fi
  rm -rf "$sb"
done

# A DID str.isdigit() accepts but int() does not is the same "invalid identity"
# — exit 6 — and not a traceback. The check was `not did.isdigit() or
# int(did) <= 0`, and isdigit() is true for superscripts and circled digits that
# int() refuses outright, so the ValueError came out of the heredoc and `set -e`
# made it exit 1: the code this script documents as "the validated identity
# could not be moved into place (previous one restored where possible)", which
# is the opposite of what happened, since nothing had been staged yet.
#
# int() also refuses a run of more than 4300 digits, and past MAX_DID the store
# will not hold the field and is_production_did() compares it as a string rather
# than folding it, so a very long spelling is refused here instead.
#
# Named the way the values are unprintable: the loop carries a label and a
# python expression that builds the DID.
ingest_bad_did() {  # <label> <python expression yielding the DID>
  sb="$(make_sandbox false)"
  bad_did="$(python3 -c "import sys; sys.stdout.buffer.write(($2).encode('utf-8'))")"
  ingest_run XH_FAKE_DID="$bad_did"
  assert_eq "ingest rejects a $1 DID with exit 6" 6 "$ST"
  assert_not_contains "the $1 DID refusal is not a traceback" "$OUT" "Traceback"
  assert_contains "the $1 DID refusal names the field" "$OUT" "invalid/empty DID"
  if [ -e "$sb/identity/incoming/dinfo.json" ]; then
    fail "a rejected $1 DID must leave identity/incoming empty"
  else
    pass "rejected $1 DID staged nothing"
  fi
  rm -rf "$sb"
}
ingest_bad_did "superscript-digit" '"\u00b2"'
ingest_bad_did "circled-digit" '"\u2460\u2461\u2462"'
ingest_bad_did "over-4300-digit" '"1" * 5000'
ingest_bad_did "over-MAX_DID" '"1" * 257'
ingest_bad_did "mixed ascii and circled" '"864676" + "\u2460" + "799"'
unset bad_did

# The boundary the other way: MAX_DID digits is long, but it is a number the
# store can hold and is_production_did() can fold, so it is not this script's
# place to refuse it.
sb="$(make_sandbox false)"
long_did="$(python3 -c 'print("9" * 256, end="")')"
ingest_run XH_FAKE_DID="$long_did"
assert_eq "ingest accepts a 256-digit DID" 0 "$ST"
unset long_did
rm -rf "$sb"

# An empty MAC is allowed through (the field is optional).
sb="$(make_sandbox false)"
ingest_run XH_FAKE_MAC=
assert_eq "ingest accepts an empty MAC" 0 "$ST"
rm -rf "$sb"

# The closing summary runs after identity/incoming has already been replaced
# and after the EXIT trap is cleared, so nothing in it may change the exit
# status. Two things could.
#
# The router supplies HARDWARE verbatim and it becomes
# "xiaomi.router.<hw>" in dinfo.json. print() encodes through sys.stdout with
# the locale's codec, so a non-ascii character in it raised UnicodeEncodeError
# under LC_ALL=C and `set -e` turned that into exit 1 — which this script
# documents as "the validated identity could not be moved into place (previous
# one restored where possible)". The ingest had in fact succeeded, so the
# operator was told the exact opposite of what happened.
# The values the router returns reach python through the environment, and
# os.environ decodes that with the filesystem encoding — ascii+surrogateescape
# under LC_ALL=C. So the same router answer produced a different identity, and
# a different exit code, depending only on the locale the operator happened to
# run under. Both halves are asserted under both locales, and the results have
# to match.
NON_ASCII_HW="$(python3 -c 'import sys; sys.stdout.buffer.write("rd08-\u5ba2\u5385".encode("utf-8"))')"
# 100000001 written in Arabic-Indic digits. int() folds those, so this *is* the
# production DID by the time miio sees it, and is_production_did() catches it —
# but only while it is still those digits.
ARABIC_PROD_DID="$(python3 -c 'import sys; sys.stdout.buffer.write("\u0661\u0660\u0660\u0660\u0660\u0660\u0660\u0660\u0661".encode("utf-8"))')"

for loc in "utf8" "ascii"; do
  [ "$loc" = ascii ] && LOCENV="$ASCII_LOCALE" || LOCENV=""

  # 1. A non-ascii HARDWARE is stored as itself, not as surrogate mojibake,
  #    and printing the summary does not fail the run.
  sb="$(make_sandbox false)"
  # shellcheck disable=SC2086
  ingest_run $LOCENV XH_FAKE_HW="$NON_ASCII_HW"
  assert_eq "ingest with a non-ascii HARDWARE exits 0 ($loc)" 0 "$ST"
  assert_not_contains "ingest non-ascii HARDWARE has no traceback ($loc)" "$OUT" "Traceback"
  assert_contains "ingest still prints the summary ($loc)" "$OUT" "incoming ready"
  assert_contains "ingest still says it did not activate ($loc)" "$OUT" "not activated"
  # The stored model must be the router's string. json.dumps escapes it, so
  # compare against the escaped form — that is what a correct file contains,
  # and "\udce5" (a lone surrogate) is what a broken one contained.
  if grep -q 'xiaomi.router.rd08-\\u5ba2\\u5385' "$sb/identity/incoming/dinfo.json"; then
    pass "ingest stored the router's model verbatim ($loc)"
  else
    fail "ingest mangled the model ($loc): $(grep -o '"model":[^,]*' "$sb/identity/incoming/dinfo.json" 2>/dev/null)"
  fi
  if grep -q 'udc' "$sb/identity/incoming/dinfo.json"; then
    fail "dinfo.json carries lone surrogates ($loc)"
  else
    pass "dinfo.json carries no surrogate escapes ($loc)"
  fi

  # 2. The production DID in non-ascii digits is refused with the production
  #    code, not with "the identity is unusable". It used to be exit 3 under a
  #    utf-8 locale and exit 6 under LC_ALL=C — one input, one danger, two
  #    answers.
  rm -rf "$sb"
  sb="$(make_sandbox false)"
  # shellcheck disable=SC2086
  ingest_run $LOCENV XH_FAKE_DID="$ARABIC_PROD_DID"
  assert_eq "a production DID in non-ascii digits is exit 3 ($loc)" 3 "$ST"
  assert_contains "and names the production DID it refused ($loc)" \
    "$OUT" "refusing production DID 100000001"
  if [ -e "$sb/identity/incoming/dinfo.json" ]; then
    fail "a refused non-ascii production DID must stage nothing ($loc)"
  else
    pass "refused non-ascii production DID staged nothing ($loc)"
  fi
  rm -rf "$sb"
done
unset LOCENV ARABIC_PROD_DID

# The other half: the summary reads back two files it just wrote. If that read
# fails for any reason the ingest is still done, so it must report and exit 0
# rather than claim the move failed. Simulated by making dinfo.json unreadable
# between the write and the summary — a chmod on the file the script re-opens.
sb="$(make_sandbox false)"
ingest_run
assert_eq "ingest baseline for the unreadable-summary case" 0 "$ST"
rm -f "$sb/identity/incoming/dinfo.json"
run env PATH="$FAKE_ROUTER:$PATH" SSHPASS=dummy sh -c '
  cd "$1" || exit 1
  # Re-run only the summary block the script ends with, against a directory
  # whose dinfo.json is missing.
  sed -n "/^python3 - \"\$DEST\" <<.PY./,/^PY$/p" scripts/ingest-identity.sh \
    | sed "1s#.*#python3 - \"$1/identity/incoming\" <<PYEOF#; \$s/^PY$/PYEOF/" >/tmp/xh_sum.$$.sh
  sh /tmp/xh_sum.$$.sh
  rc=$?
  rm -f /tmp/xh_sum.$$.sh
  exit $rc
' _ "$sb"
assert_eq "the ingest summary survives an unreadable dinfo.json" 0 "$ST"
assert_not_contains "the unreadable summary is not a traceback" "$OUT" "Traceback"
assert_contains "the unreadable summary still says incoming was replaced" \
  "$OUT" "incoming replaced"
rm -rf "$sb"

# A login that fails is exit 5, before any local identity directory is touched.
sb="$(make_sandbox false)"
printf '#!/bin/sh\nexit 255\n' >"$FAKE_ROUTER/ssh"
ingest_run
assert_eq "ingest with a failed login exits 5" 5 "$ST"
assert_contains "ingest says incoming is untouched" "$OUT" "incoming left untouched"
listing="$(ls -A "$sb/identity" | sort | tr '\n' ' ')"
assert_eq "a failed login staged nothing" "current incoming " "$listing"
rm -rf "$sb" "$FAKE_ROUTER"
unset got_did NON_ASCII_HW

# ===========================================================================
echo "== ingest-identity.sh: ^C during the pull was reported as a failed promote =="
# A trap on a signal does not end a script: the handler runs and execution
# resumes at the next command. So the single `trap 'rm -rf "$STAGE"' EXIT HUP
# INT TERM` this file used to carry meant a ^C during the pull deleted the
# staging directory and then carried straight on using it — every scp after it
# failing into its `|| true`, and the validation block ending in a
# FileNotFoundError writing dinfo.json. That is a traceback and exit 1, which
# the header of ingest-identity.sh documents as "the validated identity could
# not be moved into place (previous one restored where possible)": the operator
# interrupted a read-only pull and was told a promote had failed and been rolled
# back. Nothing had been promoted, and there was nothing to roll back.
#
# It is the ordinary way to stop this command — the ssh preflight and six scp
# calls against a router take seconds each — so all three signals are checked.

SIG_ROUTER="$(mktemp -d)"
cat >"$SIG_ROUTER/sshpass" <<'EOS'
#!/bin/sh
[ "${1:-}" = "-e" ] && shift
exec "$@"
EOS
# Answers every query, so a run that wrongly continues past the signal gets all
# the way to the validation block rather than stalling somewhere earlier: the
# exit-1-and-traceback above is the thing being asserted against.
cat >"$SIG_ROUTER/ssh" <<'EOS'
#!/bin/sh
for a in "$@"; do cmd="$a"; done
case "$cmd" in
  *openwrt_release*)      printf ready ;;
  *get_miot_did.sh*)      printf 111222333 ;;
  *HARDWARE*)             printf rd08 ;;
  *getmac*)               printf 'aa:bb:cc:dd:ee:ff' ;;
  *miio_ot.ot.bound*)     printf false ;;
  *"bdata get miot_key"*) printf fakekey0123456789 ;;
  *miio_ot.ot.token*)     printf faketoken0123456 ;;
  *miio_ot.ot.country*)   printf CN ;;
  *) printf '' ;;
esac
exit 0
EOS
# Blocks once and once only: the first copy after mktemp -d, which is the window
# the signal has to land in. Later calls return at once, so a run that carries
# on reaches its (wrong) end in the same second rather than sitting through one
# sleep per scp. Nothing here opens a socket.
cat >"$SIG_ROUTER/scp" <<EOS
#!/bin/sh
if [ ! -e "$SIG_ROUTER/blocked" ]; then
  : >"$SIG_ROUTER/blocked"
  sleep 30
fi
exit 1
EOS
chmod +x "$SIG_ROUTER/sshpass" "$SIG_ROUTER/ssh" "$SIG_ROUTER/scp"

SIG_PGROUP_PY="$(command -v python3 2>/dev/null || true)"
SIG_PGROUP_EXEC="$SIG_ROUTER/own_pgroup_exec.py"
cat >"$SIG_PGROUP_EXEC" <<'PY'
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

_sig_own_pgroup_leader() {
  if [ -n "$SIG_PGROUP_PY" ]; then
    "$SIG_PGROUP_PY" -c 'import os, sys; p = int(sys.argv[1]); sys.exit(0 if os.getpgid(p) == p else 1)' "$1" 2>/dev/null
    return $?
  fi
  _pg="$(ps -o pgid= -p "$1" 2>/dev/null | tr -d ' ')"
  [ -n "$_pg" ] && [ "$_pg" = "$1" ]
}

# ingest_signal_run <sandbox> <signal> -- echoes the exit status, or "nostage"
# if the staging directory never appeared (which would make the case vacuous).
#
# Uses own_pgroup_exec.py (matching scripts/test-init.sh) rather than `set -m`
# inside `$(...)`: `set -m` is unreliable in subshells, inherits ignored SIGHUP
# under non-interactive runners, and without `</dev/null` + a wait watchdog can
# stop on SIGTTIN/SIGTTOU and hang `wait` indefinitely.
ingest_signal_run() {
  if [ -n "$SIG_PGROUP_PY" ]; then
    "$SIG_PGROUP_PY" "$SIG_PGROUP_EXEC" env PATH="$SIG_ROUTER:$PATH" SSHPASS=dummy \
      "$1/scripts/ingest-identity.sh" --host 192.168.1.55 >"$1/signal.log" 2>&1 </dev/null &
    _sigpid=$!
  else
    set -m
    env PATH="$SIG_ROUTER:$PATH" SSHPASS=dummy \
      "$1/scripts/ingest-identity.sh" --host 192.168.1.55 >"$1/signal.log" 2>&1 </dev/null &
    _sigpid=$!
    set +m
  fi
  # Wait for fake scp to touch $SIG_ROUTER/blocked (which happens after
  # ingest-identity.sh installs its signal traps) AND for .incoming.* to exist.
  _stage=""
  _spins=0
  while [ "$_spins" -lt 300 ]; do
    if [ -e "$SIG_ROUTER/blocked" ]; then
      for _d in "$1"/identity/.incoming.*; do
        [ -d "$_d" ] && _stage="$_d"
      done
      [ -n "$_stage" ] && break
    fi
    sleep 0.05
    _spins=$((_spins + 1))
  done
  if [ -z "$_stage" ]; then
    kill -KILL -- "-$_sigpid" 2>/dev/null || kill -KILL "$_sigpid" 2>/dev/null || true
    wait "$_sigpid" 2>/dev/null || true
    echo nostage
    return
  fi
  if ! _sig_own_pgroup_leader "$_sigpid"; then
    kill -KILL -- "-$_sigpid" 2>/dev/null || kill -KILL "$_sigpid" 2>/dev/null || true
    wait "$_sigpid" 2>/dev/null || true
    echo nogroup
    return
  fi
  # The whole process group, which is what a terminal delivers on ^C.
  # `--` so macOS kill does not read the negative pid as a signal name.
  kill -s "$2" -- "-$_sigpid" 2>/dev/null
  (
    sleep 10
    kill -KILL -- "-$_sigpid" 2>/dev/null || true
  ) </dev/null >/dev/null 2>&1 &
  _wdog=$!
  _rc=0
  wait "$_sigpid" 2>/dev/null || _rc=$?
  kill "$_wdog" 2>/dev/null || true
  wait "$_wdog" 2>/dev/null || true
  echo "$_rc"
}

# 128 + the signal number: the status a shell reports for a process the signal
# killed, so a caller that tests for an interrupt still sees one.
for sigcase in "INT 130" "TERM 143" "HUP 129"; do
  # shellcheck disable=SC2086
  set -- $sigcase
  signame="$1"
  sigwant="$2"
  rm -f "$SIG_ROUTER/blocked"
  sb="$(make_sandbox false)"
  sigst="$(ingest_signal_run "$sb" "$signame" 2>/dev/null)"
  assert_eq "ingest interrupted by SIG$signame exits $sigwant" "$sigwant" "$sigst"
  siglog="$(cat "$sb/signal.log" 2>/dev/null)"
  # The two lies the old spelling told, in the operator's own output.
  assert_not_contains "SIG$signame is not reported as a traceback" "$siglog" "Traceback"
  assert_not_contains "SIG$signame does not claim the replace failed" \
    "$siglog" "could not replace"
  assert_not_contains "SIG$signame does not claim a restore happened" \
    "$siglog" "restore the previous identity"
  # And it did not get far enough to claim success either.
  assert_not_contains "SIG$signame does not report an incoming identity" \
    "$siglog" "incoming ready"
  # The staging directory is still cleaned up, and identity/incoming is left as
  # the sandbox made it: an interrupted read-only pull promotes nothing.
  sigleft=""
  for d in "$sb"/identity/.incoming.*; do
    [ -e "$d" ] && sigleft="$sigleft $d"
  done
  assert_eq "SIG$signame leaves no staging directory behind" "" "$sigleft"
  if [ -e "$sb/identity/incoming/dinfo.json" ]; then
    fail "an ingest interrupted by SIG$signame must promote nothing"
  else
    pass "an ingest interrupted by SIG$signame promoted nothing"
  fi
  rm -rf "$sb"
done
unset sigcase signame sigwant sigst siglog sigleft

# The promote this script ends with is two renames and cannot be one atomic
# step, so the handlers above must not run *inside* it. Handling the signals
# without saying so made both of its windows worse than the resume-and-carry-on
# they replaced:
#
#   * between the two renames, identity/incoming is at .incoming.old.$$ and the
#     destination does not exist. Deleting the stage and exiting there leaves no
#     incoming at all, with the previous identity orphaned under a name nothing
#     on that path prints — and the block below the renames already recovers
#     from a failed second one, so a handler that returned would have been put
#     right;
#   * after the second rename succeeds but before the old copy is removed, the
#     promote is already done: `rm -rf "$STAGE"` is a no-op by then, so exiting
#     130 reports an interrupt for an ingest that completed and leaves the
#     previous identity behind too.
#
# So the three signals are ignored for the length of the promote, which is what
# this checks: the interrupt lands in the first window and the promote finishes
# anyway. Without it this case exits 130 with identity/incoming *gone*.
#
# The window is opened by a fake `mv` that does the real rename and then pauses,
# once, on its first call — the renames are `mv` and nothing else here is, so
# this is the gap between them and no other. Nothing touches the network.
PROMOTE_ROUTER="$(mktemp -d)"
cp "$SIG_ROUTER/sshpass" "$SIG_ROUTER/ssh" "$PROMOTE_ROUTER/"
printf '#!/bin/sh\nexit 1\n' >"$PROMOTE_ROUTER/scp"
# The real mv is resolved here, not inside the fake: the fake is first on PATH,
# so a `command -v mv` in there would find itself.
cat >"$PROMOTE_ROUTER/mv" <<EOS
#!/bin/sh
"$(command -v mv)" "\$@" || exit \$?
if [ ! -e "$PROMOTE_ROUTER/moved" ]; then
  : >"$PROMOTE_ROUTER/moved"
  sleep 4
fi
exit 0
EOS
chmod +x "$PROMOTE_ROUTER/sshpass" "$PROMOTE_ROUTER/ssh" "$PROMOTE_ROUTER/scp" \
  "$PROMOTE_ROUTER/mv"

sb="$(make_sandbox false)"
# A previous identity, so the first rename has something to move aside and
# "the promote finished" is distinguishable from "nothing happened".
printf '{"did":"999888777"}\n' >"$sb/identity/incoming/dinfo.json"
promote_st="$(
  exec 2>/dev/null
  if [ -n "$SIG_PGROUP_PY" ]; then
    "$SIG_PGROUP_PY" "$SIG_PGROUP_EXEC" env PATH="$PROMOTE_ROUTER:$PATH" SSHPASS=dummy \
      "$sb/scripts/ingest-identity.sh" --host 192.168.1.55 >"$sb/promote.log" 2>&1 </dev/null &
    _pp=$!
  else
    set -m
    env PATH="$PROMOTE_ROUTER:$PATH" SSHPASS=dummy \
      "$sb/scripts/ingest-identity.sh" --host 192.168.1.55 >"$sb/promote.log" 2>&1 </dev/null &
    _pp=$!
    set +m
  fi
  _spins=0
  while [ ! -e "$PROMOTE_ROUTER/moved" ] && [ "$_spins" -lt 300 ]; do
    sleep 0.05
    _spins=$((_spins + 1))
  done
  [ -e "$PROMOTE_ROUTER/moved" ] || echo nowindow
  kill -s INT -- "-$_pp" 2>/dev/null
  (
    sleep 15
    kill -KILL -- "-$_pp" 2>/dev/null || true
  ) </dev/null >/dev/null 2>&1 &
  _wdog=$!
  _prc=0
  wait "$_pp" 2>/dev/null || _prc=$?
  kill "$_wdog" 2>/dev/null || true
  wait "$_wdog" 2>/dev/null || true
  echo "$_prc"
)"
assert_eq "an interrupt inside the promote does not abandon it" 0 "$promote_st"
promote_did="$(XH_P="$sb/identity/incoming/dinfo.json" python3 - <<'PY'
import json, os
try:
    print(json.load(open(os.environ["XH_P"])).get("did", ""))
except OSError:
    print("MISSING")
PY
)"
assert_eq "the promote replaced identity/incoming despite the interrupt" \
  "111222333" "$promote_did"
# Neither leftover: not the stage, and not the moved-aside previous identity.
promote_left=""
for d in "$sb"/identity/.incoming.*; do
  [ -e "$d" ] && promote_left="$promote_left $d"
done
assert_eq "the interrupted promote leaves no .incoming.* behind" "" "$promote_left"
promote_log="$(cat "$sb/promote.log" 2>/dev/null)"
assert_contains "the interrupted promote still reports the identity" \
  "$promote_log" "incoming ready"
assert_not_contains "the interrupted promote does not claim a failed replace" \
  "$promote_log" "could not replace"
rm -rf "$sb" "$PROMOTE_ROUTER"
unset promote_st promote_did promote_left promote_log
rm -rf "$SIG_ROUTER"

# ===========================================================================
echo "== activate-identity.sh (production DID guard) =="

sb="$(make_sandbox false)"
run "$sb/scripts/activate-identity.sh"
assert_eq "activate with no incoming exit 2" 2 "$ST"
assert_contains "activate names the missing dinfo.json" "$OUT" "dinfo.json"
assert_contains "activate points at ingest-identity.sh" "$OUT" "ingest-identity.sh"

# The incoming directory itself may be absent (fresh clone): same clear exit.
reset_docker_marker
rm -rf "$sb/identity/incoming"
run "$sb/scripts/activate-identity.sh"
assert_eq "activate with no incoming dir exit 2" 2 "$ST"
assert_contains "activate names the missing incoming dir" "$OUT" "does not exist"
assert_contains "activate (no incoming dir) says nothing was activated" "$OUT" "nothing was activated"
if docker_up_called; then
  fail "activate must not compose up without an incoming identity"
else
  pass "activate did not compose up without an incoming identity"
fi

write_dinfo "$sb/identity/incoming" 100000001
run "$sb/scripts/activate-identity.sh"
assert_eq "activate refuses production DID exit 3" 3 "$ST"
assert_contains "activate names the production DID" "$OUT" "100000001"

# Also refuse a production source_host even with a non-prod DID.
write_dinfo "$sb/identity/incoming" 111222333 192.168.1.202
run "$sb/scripts/activate-identity.sh"
assert_eq "activate refuses production source_host exit 3" 3 "$ST"

# Production LAN MAC with a spare DID is still 202's identity.
write_dinfo "$sb/identity/incoming" 111222333 192.168.1.55 02:00:00:00:02:02
run "$sb/scripts/activate-identity.sh"
assert_eq "activate refuses production MAC exit 3" 3 "$ST"
assert_contains "activate names the production MAC" "$OUT" "02:00:00:00:02:02"

# XiaoQiang as displayName is 202's mDNS hostname.
write_dinfo "$sb/identity/incoming" 111222333 192.168.1.55
python3 -c 'import json,sys; p=sys.argv[1]; d=json.load(open(p)); d["displayName"]="XiaoQiang"; json.dump(d, open(p,"w"))'   "$sb/identity/incoming/dinfo.json"
run "$sb/scripts/activate-identity.sh"
assert_eq "activate refuses XiaoQiang displayName exit 3" 3 "$ST"
assert_contains "activate names the production hostname" "$OUT" "XiaoQiang"
rm -rf "$sb"

# python3 absent: the production guard cannot read hub.yaml, so activate must
# refuse to run at all (exit 127) — before touching identity/current and
# before any docker call — even with a perfectly valid non-prod incoming.
# activate-identity.sh only needs dirname (for ROOT) ahead of the preflight.
reset_docker_marker
sb="$(make_sandbox false)"
write_dinfo "$sb/identity/incoming" 111222333 192.168.1.55
NOPY_BIN="$(mktemp -d)"
p="$(command -v dirname)" && ln -s "$p" "$NOPY_BIN/dirname"
ln -s "$FAKE_BIN/docker" "$NOPY_BIN/docker"
run env PATH="$NOPY_BIN" "$sb/scripts/activate-identity.sh"
assert_eq "activate exits 127 without python3" 127 "$ST"
assert_contains "activate names missing python3" "$OUT" "python3 not found"
assert_contains "activate (no python3) says nothing was activated" "$OUT" "nothing was activated"
if [ -e "$sb/identity/current/dinfo.json" ]; then
  fail "activate without python3 must not populate identity/current"
else
  pass "activate without python3 left identity/current untouched"
fi
if docker_up_called; then
  fail "activate without python3 must not compose up"
else
  pass "activate without python3 did not compose up"
fi

# Help and usage errors stay plain shell: same exit codes without python3.
run env PATH="$NOPY_BIN" "$sb/scripts/activate-identity.sh" --help
assert_eq "activate --help still exit 0 without python3" 0 "$ST"
run env PATH="$NOPY_BIN" "$sb/scripts/activate-identity.sh" --bogus-flag
assert_eq "activate bad flag still exit 2 without python3" 2 "$ST"
rm -rf "$NOPY_BIN"

# With python3 back on PATH the same sandbox still refuses production input:
# the preflight must not weaken the DID/host guard.
write_dinfo "$sb/identity/incoming" 100000001 192.168.1.55
run "$sb/scripts/activate-identity.sh"
assert_eq "activate prod refusal still exit 3 with python3 present" 3 "$ST"
rm -rf "$sb"

# Non-production identity promotes (docker recreate is faked).
reset_docker_marker
sb="$(make_sandbox false)"
write_dinfo "$sb/identity/incoming" 111222333 192.168.1.55
run "$sb/scripts/activate-identity.sh"
assert_eq "activate promotes non-prod identity exit 0" 0 "$ST"
assert_contains "activate reports the recreate on the happy path" "$OUT" "sidecar recreated"
if [ -f "$sb/identity/current/dinfo.json" ]; then
  pass "activate populated identity/current"
else
  fail "activate should have populated identity/current"
fi
rm -rf "$sb"

# --- the recreate is after the promote, so it cannot report the promote ------
# The last line of this script was a bare `docker compose up -d
# --force-recreate ot_host` under `set -e`, run once identity/current had
# already been replaced and the lock released. docker missing from PATH
# therefore aborted with 127 — documented at the top of the file as "python3
# is not on PATH", i.e. nothing was activated — and a stopped daemon aborted
# with 1, documented as "the copy failed partway (identity/current may be half
# updated)". The copy had finished in both cases, and the line that says so
# never printed, so the operator was told to re-run a promote that was done.
#
# It is not a success either: ot_host serves the old identity until it
# restarts. So both are exit 5, both say the identity is live, and both name
# the command that is left.
reset_docker_marker
sb="$(make_sandbox false)"
write_dinfo "$sb/identity/incoming" 111222333 192.168.1.55
NODOCKER_BIN="$(mktemp -d)"
for tool in dirname python3; do
  p="$(command -v "$tool")" && ln -s "$p" "$NODOCKER_BIN/$tool"
done
run env PATH="$NODOCKER_BIN" "$sb/scripts/activate-identity.sh"
assert_eq "activate without docker exits 5, not 127" 5 "$ST"
assert_contains "activate (no docker) says the identity is activated" "$OUT" "identity activated"
assert_contains "activate (no docker) names the missing docker" "$OUT" "docker not installed"
assert_contains "activate (no docker) names the command left to run" "$OUT" "--force-recreate sidecar"
assert_not_contains "activate (no docker) never claims the recreate happened" "$OUT" "sidecar recreated"
if [ -f "$sb/identity/current/dinfo.json" ]; then
  pass "activate without docker still promoted identity/current"
else
  fail "activate without docker should still have promoted identity/current"
fi
rm -rf "$NODOCKER_BIN"

# Daemon down: every docker call fails. Same shape, same exit code, and the
# message has to say "unreachable" rather than "not installed".
FAILDOCKER_BIN="$(mktemp -d)"
cat >"$FAILDOCKER_BIN/docker" <<'EOF'
#!/bin/sh
echo "Cannot connect to the Docker daemon" >&2
exit 1
EOF
chmod +x "$FAILDOCKER_BIN/docker"
rm -rf "$sb/identity/current"
write_dinfo "$sb/identity/incoming" 111222333 192.168.1.55
run env PATH="$FAILDOCKER_BIN:$PATH" "$sb/scripts/activate-identity.sh"
assert_eq "activate with a down daemon exits 5, not 1" 5 "$ST"
assert_contains "activate (daemon down) says the identity is activated" "$OUT" "identity activated"
assert_contains "activate (daemon down) names the unreachable daemon" "$OUT" "docker unreachable"
assert_not_contains "activate (daemon down) never claims the recreate happened" "$OUT" "sidecar recreated"
assert_not_contains "activate (daemon down) never claims a half-written slot" "$OUT" "partly updated"
if [ -f "$sb/identity/current/dinfo.json" ]; then
  pass "activate with a down daemon still promoted identity/current"
else
  fail "activate with a down daemon should still have promoted identity/current"
fi
rm -rf "$FAILDOCKER_BIN" "$sb"

# --- the promote runs under the lock IdentityStore takes ----------------------
# identity.lock lives inside identity/current, so the old `rm -rf "$DST"`
# deleted it: a daemon holding the flock kept an unlinked inode while the next
# process locked a brand-new file at the same path, and neither excluded the
# other. The lock file has to come out of a promote with the same inode.
reset_docker_marker
sb="$(make_sandbox false)"
write_dinfo "$sb/identity/incoming" 111222333 192.168.1.55
mkdir -p "$sb/identity/current"
: >"$sb/identity/current/identity.lock"
lock_ino_before="$(stat -c '%i' "$sb/identity/current/identity.lock" 2>/dev/null \
  || stat -f '%i' "$sb/identity/current/identity.lock" 2>/dev/null)"
run "$sb/scripts/activate-identity.sh"
assert_eq "activate with an existing lock file exit 0" 0 "$ST"
lock_ino_after="$(stat -c '%i' "$sb/identity/current/identity.lock" 2>/dev/null \
  || stat -f '%i' "$sb/identity/current/identity.lock" 2>/dev/null)"
assert_eq "activate keeps the identity.lock inode" "$lock_ino_before" "$lock_ino_after"

# Stale files still go, so a promote is a replace and not a merge.
: >"$sb/identity/current/leftover.json"
run "$sb/scripts/activate-identity.sh"
assert_eq "activate over a populated current exit 0" 0 "$ST"
if [ -e "$sb/identity/current/leftover.json" ]; then
  fail "activate must drop files that are not in incoming"
else
  pass "activate dropped a stale file from current"
fi

# Secrets land 0600 without a world-readable window (the mode is set on the
# temp file before any byte is written, then renamed into place).
printf '{"miot_key":"x"}' >"$sb/identity/incoming/secrets.json"
chmod 644 "$sb/identity/incoming/secrets.json"
run "$sb/scripts/activate-identity.sh"
assert_eq "activate with secrets exit 0" 0 "$ST"
mode="$(stat -c '%a' "$sb/identity/current/secrets.json" 2>/dev/null \
  || stat -f '%Lp' "$sb/identity/current/secrets.json" 2>/dev/null)"
assert_eq "activate writes secrets.json 0600" "600" "$mode"

# The router binaries under bin/ stay runnable, the way cp -a left them.
mkdir -p "$sb/identity/incoming/bin"
printf '#!/bin/sh\n' >"$sb/identity/incoming/bin/miio_client"
chmod 755 "$sb/identity/incoming/bin/miio_client"
run "$sb/scripts/activate-identity.sh"
assert_eq "activate with a bin/ dir exit 0" 0 "$ST"
if [ -x "$sb/identity/current/bin/miio_client" ]; then
  pass "activate kept the owner execute bit on bin/"
else
  fail "activate must keep bin/ binaries executable"
fi
rm -rf "$sb/identity/incoming/bin"

# A symlink in incoming is skipped, never written through: incoming is built
# from scp output, and following one would write outside identity/.
ln -sf "$sb/outside-target" "$sb/identity/incoming/sneaky.json"
run "$sb/scripts/activate-identity.sh"
assert_eq "activate with a symlink in incoming exit 0" 0 "$ST"
assert_contains "activate says it skipped the symlink" "$OUT" "skipping symlink"
if [ -e "$sb/outside-target" ]; then
  fail "activate must not write through a symlink in incoming"
else
  pass "activate did not follow the symlink"
fi
rm -f "$sb/identity/incoming/sneaky.json"

# --- the lock file itself is not followed and not accepted as anything else ---
# identity.lock is a fixed leaf name in a writable directory, and it is the one
# path on this promote that used to be opened without O_NOFOLLOW. Two things
# followed the link: O_CREAT through a dangling one created the target (a fresh
# 0600 file wherever it pointed, which is the same escape the `incoming` symlink
# case above refuses), and flock() landed on that inode instead of on the
# store's lock — success, and no mutual exclusion with the write cycles
# IdentityStore runs. lib/identity_store.py has raised on all of this since its
# own lock open was hardened; both halves of one protocol have to agree.
cp "$sb/identity/current/dinfo.json" "$sb/lock-guard-before.json"
lock_path="$sb/identity/current/identity.lock"

# 1. A dangling symlink: refuse, and create nothing at the far end.
rm -f "$lock_path" "$sb/lock-escape"
ln -sf "$sb/lock-escape" "$lock_path"
run "$sb/scripts/activate-identity.sh"
assert_eq "activate refuses a symlinked identity.lock (exit 4)" 4 "$ST"
assert_contains "activate says the lock is a symlink" "$OUT" "is a symlink"
assert_contains "activate says nothing was activated (symlink lock)" "$OUT" "nothing was activated"
assert_not_contains "the symlinked-lock refusal is not a traceback" "$OUT" "Traceback"
if [ -e "$sb/lock-escape" ]; then
  fail "activate must not create a file through a symlinked identity.lock"
else
  pass "activate created nothing outside the store"
fi

# 2. A symlink onto an existing file: same refusal, and that file is not locked
#    or modified on the way past.
rm -f "$lock_path"
printf 'not the store to touch\n' >"$sb/lock-victim"
ln -sf "$sb/lock-victim" "$lock_path"
run "$sb/scripts/activate-identity.sh"
assert_eq "activate refuses a symlink onto an existing file (exit 4)" 4 "$ST"
assert_eq "the symlink target is untouched" "not the store to touch" \
  "$(cat "$sb/lock-victim")"

# 3. A fifo at the path: O_NONBLOCK means the open does not park, and S_ISREG
#    refuses it — flock on a fifo is not the exclusion the promote was promised.
rm -f "$lock_path"
if mkfifo "$lock_path" 2>/dev/null; then
  run "$sb/scripts/activate-identity.sh"
  assert_eq "activate refuses a fifo identity.lock (exit 4)" 4 "$ST"
  assert_contains "activate says the lock is not a regular file" \
    "$OUT" "is not a regular file"
  assert_not_contains "the fifo-lock refusal is not a traceback" "$OUT" "Traceback"
else
  pass "activate fifo identity.lock case (skipped: mkfifo unavailable)"
fi
rm -f "$lock_path"

# None of the three refusals may have promoted anything.
if cmp -s "$sb/lock-guard-before.json" "$sb/identity/current/dinfo.json"; then
  pass "a refused lock open left identity/current untouched"
else
  fail "activate must not modify identity/current when the lock path is wrong"
fi

# A plain lock file (the normal case, and a pre-existing one) still works.
: >"$lock_path"
run "$sb/scripts/activate-identity.sh"
assert_eq "activate still promotes with a plain identity.lock" 0 "$ST"
unset lock_path

# --- a held lock stops the promote instead of interleaving with it ------------
# Exit 4, a message naming the lock, and identity/current untouched.
cp "$sb/identity/current/dinfo.json" "$sb/before-dinfo.json"
write_dinfo "$sb/identity/incoming" 999888777 192.168.1.55
XH_LOCK="$sb/identity/current/identity.lock" python3 - <<'PY' &
import fcntl, os, time
fd = os.open(os.environ["XH_LOCK"], os.O_RDWR | os.O_CREAT, 0o600)
fcntl.flock(fd, fcntl.LOCK_EX)
time.sleep(30)
PY
holder=$!
# Wait for the child to actually hold it; otherwise this races the promote.
held=0
for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
  if XH_LOCK="$sb/identity/current/identity.lock" python3 - <<'PY'
import fcntl, os, sys
fd = os.open(os.environ["XH_LOCK"], os.O_RDWR | os.O_CREAT, 0o600)
try:
    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
except BlockingIOError:
    sys.exit(0)   # someone else holds it: what we are waiting for
sys.exit(1)
PY
  then held=1; break; fi
  sleep 0.1
done
if [ "$held" = 1 ]; then
  # 10s lock timeout in the script, so this run is expected to take that long.
  run "$sb/scripts/activate-identity.sh"
  assert_eq "activate refuses while the identity lock is held (exit 4)" 4 "$ST"
  assert_contains "activate names the held lock" "$OUT" "identity lock still held"
  assert_contains "activate says nothing was activated" "$OUT" "nothing was activated"
  if cmp -s "$sb/before-dinfo.json" "$sb/identity/current/dinfo.json"; then
    pass "activate left identity/current untouched while locked"
  else
    fail "activate must not modify identity/current when it cannot take the lock"
  fi
else
  pass "activate held-lock case (skipped: could not confirm the holder)"
fi
kill "$holder" 2>/dev/null || true
wait "$holder" 2>/dev/null || true
rm -rf "$sb"

# ===========================================================================
echo "== miio_bind_local.sh (arg handling + injection resistance) =="

sb="$(make_sandbox false)"
run "$sb/scripts/miio_bind_local.sh"
assert_eq "bind with no args exit 2" 2 "$ST"

# -h/--help/help: plain-shell usage on stdout, exit 0, stderr stays empty,
# and nothing is persisted.
for arg in -h --help help; do
  run_split "$sb/scripts/miio_bind_local.sh" "$arg"
  assert_eq "bind $arg exit 0" 0 "$ST"
  assert_contains "bind $arg prints usage on stdout" "$OUT" "usage:"
  assert_contains "bind $arg usage names --bind-key" "$OUT" "--bind-key"
  assert_eq "bind $arg keeps stderr empty" "" "$ERR"
done
if [ -e "$sb/identity/current/secrets.json" ]; then
  fail "bind help must not write secrets.json"
else
  pass "bind help persisted nothing"
fi

# Unknown arguments fail clearly: named on stderr plus usage, exit 2, and
# stdout stays empty (nothing half-runs).
run_split "$sb/scripts/miio_bind_local.sh" --bogus-flag
assert_eq "bind unknown argument exit 2" 2 "$ST"
assert_contains "bind unknown argument named on stderr" "$ERR" "unknown argument '--bogus-flag'"
assert_contains "bind unknown argument prints usage on stderr" "$ERR" "usage:"
assert_eq "bind unknown argument keeps stdout empty" "" "$OUT"

# An unknown argument mixed into otherwise-valid ones is refused the same way.
run_split "$sb/scripts/miio_bind_local.sh" --uid u1 --bind-key k1 --bogus-flag
assert_eq "bind unknown argument among valid ones exit 2" 2 "$ST"
assert_contains "bind mixed unknown argument named on stderr" "$ERR" "unknown argument '--bogus-flag'"

# A flag with no value is a usage error, not a bare exit 1. `shift 2` on a
# trailing "--bind-key" fails in every shell, so under set -e this aborted
# silently with 1 — indistinguishable from a failed bind.
for flag in --uid --bind-key; do
  run_split "$sb/scripts/miio_bind_local.sh" "$flag"
  assert_eq "bind trailing $flag exit 2" 2 "$ST"
  assert_contains "bind trailing $flag names the flag" "$ERR" "$flag needs a value"
  assert_eq "bind trailing $flag keeps stdout empty" "" "$OUT"
  run_split "$sb/scripts/miio_bind_local.sh" --uid u1 "$flag"
  assert_eq "bind $flag with no value after a good flag exit 2" 2 "$ST"
  run_split "$sb/scripts/miio_bind_local.sh" "$flag=" --uid u1
  assert_eq "bind $flag= empty value exit 2" 2 "$ST"
  assert_contains "bind $flag= names the flag" "$ERR" "$flag needs a value"
  # A forgotten value would otherwise swallow the next flag: binding with
  # "--allow-production" as the bind_key writes that string into secrets.json
  # and reports success.
  run_split "$sb/scripts/miio_bind_local.sh" "$flag" --allow-production
  assert_eq "bind $flag does not swallow the next flag" 2 "$ST"
done

# The =value spelling works, so the stricter parser did not remove a form.
write_dinfo "$sb/identity/current" 111222333
run "$sb/scripts/miio_bind_local.sh" --uid=partner9 --bind-key=abcDEF9
assert_eq "bind accepts --flag=value" 0 "$ST"
rm -f "$sb/identity/current/secrets.json" "$sb/identity/current/dinfo.json"
mkdir -p "$sb/identity/current"

run "$sb/scripts/miio_bind_local.sh" --uid u1 --bind-key k1
assert_eq "bind with empty identity exit 3" 3 "$ST"

write_dinfo "$sb/identity/current" 100000001
run "$sb/scripts/miio_bind_local.sh" --uid u1 --bind-key k1
assert_eq "bind refuses production DID exit 3" 3 "$ST"

# The important one: a malicious --bind-key must never execute. Since the
# identity_store hardening, keys with unsupported characters are rejected
# outright (non-zero exit, nothing persisted) instead of stored literally.
write_dinfo "$sb/identity/current" 111222333
PWNED="$sb/PWNED"
payload='x"""+__import__("os").system("touch '"$PWNED"'")+"""'
run "$sb/scripts/miio_bind_local.sh" --uid partner1 --bind-key "$payload"
if [ "$ST" -ne 0 ]; then
  pass "bind rejects injection payload (non-zero exit)"
else
  fail "bind rejects injection payload (expected non-zero exit, got 0)"
fi
if [ -e "$PWNED" ]; then
  fail "injection executed: PWNED file was created"
else
  pass "injection payload did not execute"
fi
if [ -f "$sb/identity/current/secrets.json" ]; then
  fail "rejected bind key must not be persisted to secrets.json"
else
  pass "rejected bind key was not persisted"
fi

# A refused value is a usage error, and it has to say so. The grammar lives in
# identity_store (token and bind_key are single-quoted into uci-miio_ot, so a
# quote, a space or a control character is refused there rather than escaping
# the quoting), and this caller never propagated the refusal: the ValueError
# came out as a traceback and exit 1 — a status the usage block above does not
# list, and the same one a genuinely failed write produces, so a typo in a flag
# read as a broken store.
#
# assert_contains on the message and not just the code, because "which
# argument" is the part that was missing: the store names the *field*
# (bind_key, partner_id) and the operator typed a *flag*.
#
# The uci file is left over from the accepted bind further up, so clear it
# first: the assertion below is about what a *refused* run writes.
rm -f "$sb/identity/current/uci-miio_ot"
for bad in 'ab cd' "ab'cd" 'ab"cd' 'ab$(id)cd'; do
  run_split "$sb/scripts/miio_bind_local.sh" --uid partner1 --bind-key "$bad"
  assert_eq "bind refuses an unstorable --bind-key with exit 2" 2 "$ST"
  assert_contains "bind names --bind-key in the refusal" "$ERR" "invalid --bind-key"
  assert_contains "bind says nothing was bound" "$ERR" "nothing was bound"
  case "$ERR" in
    *Traceback*) fail "bind refusal must not be a traceback" ;;
    *) pass "bind refusal is a message, not a traceback" ;;
  esac
done
# The uid is stored too, so the same refusal reaches it — under its own flag.
run_split "$sb/scripts/miio_bind_local.sh" --uid "$(printf 'a\tb')" --bind-key abcDEF9
assert_eq "bind refuses an unstorable --uid with exit 2" 2 "$ST"
assert_contains "bind names --uid in the refusal" "$ERR" "invalid --uid"
# Neither refusal may leave a partial store behind: save_public validates the
# whole body before it takes the lock, which is what makes "nothing was bound"
# true rather than merely reassuring.
for leftover in secrets.json uci-miio_ot; do
  if [ -e "$sb/identity/current/$leftover" ]; then
    fail "a refused bind must not write $leftover"
  else
    pass "a refused bind wrote no $leftover"
  fi
done

# A well-formed key still persists, verbatim.
goodkey="abcDEF0123456789"
run "$sb/scripts/miio_bind_local.sh" --uid partner1 --bind-key "$goodkey"
assert_eq "bind with valid key exits 0" 0 "$ST"
if [ -f "$sb/identity/current/secrets.json" ]; then
  saved="$(XH_SB="$sb" python3 - <<'PY'
import json, os
p = os.path.join(os.environ["XH_SB"], "identity", "current", "secrets.json")
print(json.load(open(p)).get("bind_key", ""))
PY
)"
  assert_eq "bind stored the valid key verbatim" "$goodkey" "$saved"
else
  fail "bind should have written secrets.json for a valid key"
fi
rm -rf "$sb"

# python3 absent: the production DID guard and the persist step both run
# through python3, so bind must refuse to run at all (exit 127) — before
# touching identity/ — even with well-formed arguments. The script only needs
# dirname (for ROOT) ahead of the preflight.
sb="$(make_sandbox false)"
write_dinfo "$sb/identity/current" 111222333
NOPY_BIN="$(mktemp -d)"
p="$(command -v dirname)" && ln -s "$p" "$NOPY_BIN/dirname"
run env PATH="$NOPY_BIN" "$sb/scripts/miio_bind_local.sh" --uid u1 --bind-key abc123
assert_eq "bind exits 127 without python3" 127 "$ST"
assert_contains "bind names missing python3" "$OUT" "python3 not found"
assert_contains "bind (no python3) says nothing was bound" "$OUT" "nothing was bound"
if [ -e "$sb/identity/current/secrets.json" ]; then
  fail "bind without python3 must not write secrets.json"
else
  pass "bind without python3 left identity/ untouched"
fi

# A production DID gets the same refusal-to-run: without python3 the guard
# cannot read hub.yaml, so not running at all is the only safe answer.
write_dinfo "$sb/identity/current" 100000001
run env PATH="$NOPY_BIN" "$sb/scripts/miio_bind_local.sh" --uid u1 --bind-key abc123
assert_eq "bind on prod DID still exits 127 without python3" 127 "$ST"
if [ -e "$sb/identity/current/secrets.json" ]; then
  fail "bind on prod DID without python3 must not write secrets.json"
else
  pass "bind on prod DID without python3 persisted nothing"
fi

# Help and usage errors stay plain shell: same exit codes without python3.
run env PATH="$NOPY_BIN" "$sb/scripts/miio_bind_local.sh" --help
assert_eq "bind --help still exit 0 without python3" 0 "$ST"
run env PATH="$NOPY_BIN" "$sb/scripts/miio_bind_local.sh"
assert_eq "bind without args still exit 2 without python3" 2 "$ST"
run env PATH="$NOPY_BIN" "$sb/scripts/miio_bind_local.sh" --bogus-flag
assert_eq "bind unknown argument still exit 2 without python3" 2 "$ST"
rm -rf "$NOPY_BIN"

# With python3 back on PATH the same sandbox still refuses the production DID
# (exit 3) — the preflight must not weaken the guard or the injection defence.
run "$sb/scripts/miio_bind_local.sh" --uid u1 --bind-key abc123
assert_eq "bind prod refusal still exit 3 with python3 present" 3 "$ST"
rm -rf "$sb"

# ===========================================================================
echo "== lib.sh xh_offline (shared spelling of the offline floor) =="

sb="$(make_sandbox false)"
ROOT="$sb"
# shellcheck disable=SC1091
. "$sb/scripts/lib.sh"
unset XH_OFFLINE XH_STATUS_OFFLINE
if xh_offline; then fail "xh_offline with nothing set"; else pass "xh_offline with nothing set"; fi
for val in 1 true TRUE yes on On; do
  XH_OFFLINE="$val"
  if xh_offline; then pass "xh_offline honours XH_OFFLINE=$val"; else fail "xh_offline honours XH_OFFLINE=$val"; fi
done
for val in 0 false no off "" " " maybe; do
  XH_OFFLINE="$val"
  if xh_offline; then fail "xh_offline ignores XH_OFFLINE=$val"; else pass "xh_offline ignores XH_OFFLINE=$val"; fi
done
# Padded spellings. The python readers all do .strip().lower(), so " 1" is
# offline to lib/device_list.py, lib/mesh_view.py and scripts/peers.py; this
# side compared the value as written and read the same variable as online,
# leaving the production probe in scripts/status.sh the one thing the switch
# did not stop. The names are the same variable, so they have to agree.
for val in " 1" "1 " "  true  " "$(printf '1\t')" "$(printf '\tON ')"; do
  XH_OFFLINE="$val"
  if xh_offline; then
    pass "xh_offline trims XH_OFFLINE=[$val] the way .strip() does"
  else
    fail "xh_offline trims XH_OFFLINE=[$val] the way .strip() does"
  fi
done
# Only the ends: an interior space is not a truthy word to python either.
for val in "tr ue" "1 1" "on off"; do
  XH_OFFLINE="$val"
  if xh_offline; then
    fail "xh_offline trims only the ends of XH_OFFLINE=[$val]"
  else
    pass "xh_offline trims only the ends of XH_OFFLINE=[$val]"
  fi
done
unset XH_OFFLINE
# A caller-scoped name only counts when the caller names it.
XH_STATUS_OFFLINE=1
if xh_offline; then fail "xh_offline ignores an unnamed scoped var"; else pass "xh_offline ignores an unnamed scoped var"; fi
if xh_offline XH_STATUS_OFFLINE; then pass "xh_offline honours a named scoped var"; else fail "xh_offline honours a named scoped var"; fi
unset XH_STATUS_OFFLINE

# The case fold needs no external binary. The comment on this helper promises
# "plain shell on purpose — a status command must be able to say 'skipped
# (offline)' on a box with no python3", but it folded the value with
# `printf | tr`, and `tr` is a binary like any other: on a PATH that does not
# hold one the command substitution failed, the shell's own "tr: not found"
# landed in whatever the caller was reporting, and the `case` matched nothing —
# which is *online*. A floor that fails open is the one direction this switch
# must never fail in.
#
# It is reachable, not theoretical: these scripts are exercised on a PATH
# holding nothing but dirname (see scripts/test-init.sh), and they run out of
# init sequences with a hand-built PATH.
#
# Asserted through a probe script run by absolute path with an empty directory
# as its whole PATH — the same shape as the NOPY_BIN blocks above, and the
# shebang is what supplies the interpreter — so nothing here can be answered by
# the harness shell's own hash table.
NOTR_BIN="$(mktemp -d)"
NOTR_PROBE="$sb/xh_offline_probe.sh"
cat >"$NOTR_PROBE" <<'PROBE'
#!/bin/sh
. "$ROOT/scripts/lib.sh"
if xh_offline; then echo OFFLINE; else echo ONLINE; fi
PROBE
chmod +x "$NOTR_PROBE"
for val in 1 true ON " 1"; do
  OUT="$(env -i PATH="$NOTR_BIN" ROOT="$sb" XH_OFFLINE="$val" "$NOTR_PROBE" 2>&1)"
  assert_eq "xh_offline honours XH_OFFLINE=[$val] with no tr on PATH" "OFFLINE" "$OUT"
done
for val in 0 off "" maybe; do
  OUT="$(env -i PATH="$NOTR_BIN" ROOT="$sb" XH_OFFLINE="$val" "$NOTR_PROBE" 2>&1)"
  assert_eq "xh_offline ignores XH_OFFLINE=[$val] with no tr on PATH" "ONLINE" "$OUT"
done
# The old spelling also printed the shell's own "tr: not found" into whatever
# the caller was reporting — for scripts/status.sh, the section that says
# whether the production probe was skipped.
# `2>&1 >/dev/null` in that order: stderr is duplicated onto the substitution's
# pipe first, then stdout is sent to /dev/null, so this captures stderr alone.
OUT="$(env -i PATH="$NOTR_BIN" ROOT="$sb" XH_OFFLINE=1 "$NOTR_PROBE" 2>&1 >/dev/null)"
assert_eq "xh_offline says nothing on stderr with no tr on PATH" "" "$OUT"
rm -rf "$NOTR_BIN" "$sb"

# ===========================================================================
echo "== lib.sh xh_trim (the characters .strip() removes, not a class) =="
#
# xh_trim is the one function in lib.sh whose whole purpose is "one value means
# one thing on both sides of the interface", and it asked `[[:space:]]` — a
# *locale* class, the same trap the header of that file spells $XH_DIGITS out to
# avoid for `[0-9]`. So one value got three answers. Measured under
# LC_ALL=C.UTF-8 on the twenty-nine characters python's str.strip() removes:
# \034..\037, U+0085 and U+00A0 were stripped by python and by neither shell,
# and U+1680, U+2000..U+200A, U+2028, U+2029, U+202F, U+205F and U+3000 were
# stripped by python and by bash but not by dash — so the two shells disagreed
# with each other as well, which is what the comment on that function used to
# deny in so many words.
#
# The list is read out of python rather than written here, so the set in lib.sh
# and the set str.strip() acts on cannot drift apart.
sb="$(make_sandbox false)"
# One `U+XXXX:\ooo\ooo` token per character, space separated. A token holds no
# whitespace of its own, so the loops below can be plain `for` loops -- a
# `while read` on the far side of a pipe runs in a subshell, and every pass and
# fail it recorded would be discarded with it.
SPACE_LIST="$(python3 -c '
import sys
out = []
for c in (chr(i) for i in range(0x110000)):
    if c.isspace():
        out.append("U+%04X:%s" % (ord(c), "".join("\\%03o" % b for b in c.encode())))
sys.stdout.write(" ".join(out))
')"
SPACE_COUNT=0
for _tok in $SPACE_LIST; do SPACE_COUNT=$((SPACE_COUNT + 1)); done
assert_eq "python str.strip() removes 29 characters (the set lib.sh spells out)" \
  29 "$SPACE_COUNT"

# `printf -v` and never `$(printf ...)`: command substitution strips trailing
# newlines, so U+000A -- one of the twenty-nine -- would arrive here as the empty
# string and every case about it would assert nothing. This runner is bash by
# the time it gets here (see the re-exec at the top), so the builtin is
# available; the shells under test are still invoked as `sh` and `bash` below.
_space_char() {  # $1 = destination var name, $2 = \ooo escapes
  printf -v "$1" '%b' "$2"
}

# The set itself, byte for byte. Built with one printf when lib.sh is sourced,
# so this also asserts that POSIX `\ooo` reads the same in both shells.
SPACE_WANT=""
for _tok in $SPACE_LIST; do
  _space_char _c "${_tok#*:}"
  SPACE_WANT="$SPACE_WANT$_c,"
done
for shell in sh bash; do
  run env ROOT="$sb" "$shell" -c '. "$ROOT/scripts/lib.sh"; printf %s "$XH_SPACE"'
  assert_eq "XH_SPACE ($shell) is exactly the set str.strip() removes" \
    "$SPACE_WANT" "$OUT"
done

# Each character, from each end, under each shell. The value is a truthy offline
# word because that is the switch this helper gates: the `curl` in
# scripts/status.sh that leaves the box for production.host. Nine of these were
# offline to scripts/peers.py, lib/device_list.py and lib/mesh_view.py and
# online here, so the operator set the floor, watched `xh devices` and
# `xh peers` honour it, and `xh status` dialled the live gateway anyway.
for _tok in $SPACE_LIST; do
  cp="${_tok%%:*}"
  _space_char c "${_tok#*:}"
  for shell in sh bash; do
    for side in lead trail; do
      if [ "$side" = lead ]; then
        pad="${c}1"
        addr="${c}192.168.1.206"
      else
        pad="1${c}"
        addr="192.168.1.206${c}"
      fi
      run env ROOT="$sb" XH_OFFLINE="$pad" "$shell" -c \
        '. "$ROOT/scripts/lib.sh"; if xh_offline; then echo OFFLINE; else echo ONLINE; fi'
      assert_eq "xh_offline ($shell) honours a $side $cp the way .strip() does" \
        OFFLINE "$OUT"
      # And the address guards, which is the other half of the same split:
      # lan/mdns_advertise.py publishes the A record and lan/miio_lan.py binds
      # the address for a local.host padded this way, while xh_ipv4 refused it,
      # so scripts/lan-ip.sh would not manage the alias and `xh status` reported
      # "not on this Mac" about an address this box was answering on.
      run env ROOT="$sb" "$shell" -c \
        '. "$ROOT/scripts/lib.sh"; xh_ipv4 "$1" ""' "$shell" "$addr"
      assert_eq "xh_ipv4 ($shell) accepts an address padded with a $side $cp" \
        192.168.1.206 "$OUT"
    done
  done
done

# Only the ends, exactly as .strip() leaves an interior space for the python
# guards to reject. U+3000 is the one an IME in fullwidth mode produces, which
# is the operator $XH_DIGITS is spelled out for.
_space_char IDEO '\343\200\200'
_space_char NBSP '\302\240'
for shell in sh bash; do
  run env ROOT="$sb" "$shell" -c \
    '. "$ROOT/scripts/lib.sh"; xh_ipv4 "$1" "FELL-BACK"' "$shell" \
    "192.168.${IDEO}1.206"
  assert_eq "xh_ipv4 ($shell) still refuses an interior U+3000" "FELL-BACK" "$OUT"
  run env ROOT="$sb" XH_OFFLINE="o${NBSP}n" "$shell" -c \
    '. "$ROOT/scripts/lib.sh"; if xh_offline; then echo OFFLINE; else echo ONLINE; fi'
  assert_eq "xh_offline ($shell) still ignores an interior U+00A0" ONLINE "$OUT"
done

# A run of mixed spaces comes off whatever order they are in, and a value that
# is nothing but spaces trims to empty rather than looping.
_space_char MIXED_L '\343\200\200\040\302\240\011'
_space_char MIXED_R '\037\342\200\250\012 '
_space_char ALLSPACE '\343\200\200\302\240\040\011\037\012'
for shell in sh bash; do
  run env ROOT="$sb" "$shell" -c \
    '. "$ROOT/scripts/lib.sh"; xh_trim "$1"; printf "[%s]" "$xh_trimmed"' "$shell" \
    "${MIXED_L}192.168.1.206${MIXED_R}"
  assert_eq "xh_trim ($shell) strips a mixed run from both ends" \
    "[192.168.1.206]" "$OUT"
  run env ROOT="$sb" "$shell" -c \
    '. "$ROOT/scripts/lib.sh"; xh_trim "$1"; printf "[%s]" "$xh_trimmed"' "$shell" \
    "$ALLSPACE"
  assert_eq "xh_trim ($shell) trims an all-space value to empty" "[]" "$OUT"
done

# Whole characters, never a bracket expression over their bytes. dash matches
# bytes, so `[$XH_SPACE]` there would take the \302 off a value that legitimately
# begins with one of the many characters sharing that lead byte — and hub.yaml
# carries non-ascii values (mdns_instance, the 客厅 model) on purpose. Each of
# these shares a byte with a character in the set and none of them is in it.
for shell in sh bash; do
  for spec in 'U+00B1:\302\261' 'U+3001:\343\200\201' 'U+2013:\342\200\223' \
              '客厅:\345\256\242\345\216\205'; do
    name="${spec%%:*}"
    _space_char val "${spec#*:}"
    run env ROOT="$sb" "$shell" -c \
      '. "$ROOT/scripts/lib.sh"; xh_trim "$1"; printf "%s" "$xh_trimmed"' "$shell" "$val"
    assert_eq "xh_trim ($shell) leaves $name whole (it shares a byte with the set)" \
      "$val" "$OUT"
  done
done
rm -rf "$sb"

# ===========================================================================
echo "== lib.sh xh_port (the grammar the URLs are built from) =="
#
# Three scripts print a URL built from a hub.yaml port, and each had its own
# `case "$PORT" in *[!0-9]*|'')`. Digits-only is not the grammar: it let
# "70000" through, which luci/luci_shim.py falls back to 18088 for, so the URL
# an operator was told to open named a port nothing could ever hold. And
# status.sh had no check at all on the two ports it interpolates.
sb="$(make_sandbox false)"
LIBPORT_OUT="$(
  ROOT="$sb"
  # shellcheck disable=SC1091
  . "$sb/scripts/lib.sh"
  set -eu
  for pair in "18088=18088" "80=80" "1=1" "65535=65535" "00080=80" \
              "1@evil.com=D" "=D" " =D" "abc=D" "0=D" "-1=D" "70000=D" \
              "65536=D" "018088=D" "+18088=D" "1_8088=D" "１８０８８=D" \
              "999999999999=D"; do
    raw="${pair%=*}"
    want="${pair##*=}"
    [ "$want" = D ] && want=18088
    got="$(xh_port "$raw" 18088 || true)"
    if [ "$got" = "$want" ]; then
      echo "OK $raw"
    else
      echo "BAD $raw -> $got (wanted $want)"
    fi
  done
  # An empty fallback means "there is no port here", which is how status.sh
  # tells a skipped probe from a probe of the default.
  [ -z "$(xh_port "1@evil.com" '' || true)" ] && echo "OK empty-fallback"
  [ "$(xh_port 8086 '' || true)" = 8086 ] && echo "OK empty-fallback-good"
)"
assert_not_contains "xh_port accepts and refuses the documented set" "$LIBPORT_OUT" "BAD "
assert_contains "xh_port reports no port when there is no fallback" "$LIBPORT_OUT" "OK empty-fallback"
assert_contains "xh_port still passes a good port with no fallback" "$LIBPORT_OUT" "OK empty-fallback-good"
# A five-thousand-digit value must not hang or crash the helper either.
LONG_PORT="$(python3 -c "print('9'*5000)")"
LIBPORT_LONG="$( ROOT="$sb"; . "$sb/scripts/lib.sh"; xh_port "$LONG_PORT" 18088 || true )"
assert_eq "xh_port refuses a 5000-digit run" "18088" "$LIBPORT_LONG"
rm -rf "$sb"

# ===========================================================================
echo "== lib.sh xh_priority_cmp (the shell twin of peers.py _rank/_election) =="
# `role.sh gw` and `xh peers` print the same two numbers one screen apart, and
# the sentence about which side the election prefers has to be derived on both
# sides or the two halves of one command disagree. The shell reader is the one
# that was written out as a literal, so it is checked against the python one
# value by value rather than against a hand-written table.
#
# The interesting entries are the ones a tuple compare and a naive
# field-by-field compare answer differently ("192" against "192.0.0"), the ones
# the grammar refuses rather than folds ("999999" is six digits; "16０.0.0"
# holds a fullwidth digit int() would fold onto 160), and the leading zero that
# is a number and not an octal reading.
sb="$(make_sandbox false)"
for prio in "160.0.0" "200.0.0" "192.0.0" "192" "192.0" "192.0.0.1" "192.0.0.0" \
            "0160.0.0" "00000.0.0" "65535.65535.65535.65535" "bogus" "999999" \
            "" " " "1.2.3.4.5" "160.0.0." ".160" "160..0" "-160.0.0" "+160.0.0" \
            "$(printf '\xef\xbc\x91\xef\xbc\x96\xef\xbc\x90').0.0"; do
  for shell in sh bash; do
    run env ROOT="$sb" "$shell" -c \
      '. "$ROOT/scripts/lib.sh"; xh_priority_cmp "$1" "$XH_PRIMARY_PRIORITY"' "$shell" "$prio"
    SHELL_ANSWER="$OUT"
    run env XH_OFFLINE=1 python3 -c '
import importlib.util, sys
spec = importlib.util.spec_from_file_location("peers", sys.argv[1] + "/scripts/peers.py")
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
mine, theirs = m._rank(sys.argv[2]), m._rank(m.PRIMARY_PRIORITY)
if mine is None or theirs is None:
    print("unknown")
else:
    print("lower" if mine < theirs else "equal" if mine == theirs else "higher")
' "$sb" "$prio"
    assert_eq "xh_priority_cmp ($shell) agrees with peers.py _rank for [$prio]" \
      "$OUT" "$SHELL_ANSWER"
  done
done
# "unknown" is also a non-zero status, so a caller can branch on either.
run env ROOT="$sb" sh -c '. "$ROOT/scripts/lib.sh"; xh_priority_cmp bogus 192.0.0'
assert_eq "xh_priority_cmp returns non-zero for a value it will not rank" 1 "$ST"
run env ROOT="$sb" sh -c '. "$ROOT/scripts/lib.sh"; xh_priority_cmp 160.0.0 192.0.0'
assert_eq "xh_priority_cmp returns 0 for a pair it ranked" 0 "$ST"
# The primary number this compares against is a fact about a box this repo does
# not configure, so the two files that name it must name the same one.
run env ROOT="$sb" sh -c '. "$ROOT/scripts/lib.sh"; printf %s "$XH_PRIMARY_PRIORITY"'
assert_eq "XH_PRIMARY_PRIORITY matches peers.py PRIMARY_PRIORITY" \
  "$(sed -n 's/^PRIMARY_PRIORITY = "\(.*\)"$/\1/p' "$sb/scripts/peers.py")" "$OUT"
rm -rf "$sb"

# ===========================================================================
echo "== lib.sh xh_ipv4 (the grammar for a value that IS an address) =="
#
# hub.yaml local.host / local.mac_host are not URL halves like the values
# xh_host covers — they are assigned to a NIC under sudo, handed to ping and
# arp as a target, and compared against the address ifconfig prints. So the
# grammar is stricter: a canonical unicast dotted quad, the same rule
# advertisable() in lan/mdns_advertise.py and _bindable() in lan/miio_lan.py
# apply to the values that reach inet_aton().
#
# Canonical matters as much as well-formed, because two of those uses are
# comparisons: inet_aton() reads "192.168.001.206" as a different host than an
# operator meant, and "0xc0.0xa8.0x1.0xce", "3232235982" and "192.168.1.206."
# as the same one, so one spelling per address is what makes a compare a claim
# about the host.
sb="$(make_sandbox false)"
# Under bash as well as the default sh: XH_DIGITS is spelled out one character
# at a time because `[0-9]` is a collation range that glibc sorts the fullwidth
# digits inside, so `case "$v" in *[!0-9.]*)` accepts "１９２.168.1.206" here.
for shell in sh bash; do
  for good in "192.168.1.206" "1.2.3.4" "10.0.0.1" "127.0.0.1" "223.255.255.255"; do
    run env ROOT="$sb" "$shell" -c '. "$ROOT/scripts/lib.sh"; xh_ipv4 "$1" FALLBACK' sh "$good"
    assert_eq "xh_ipv4 ($shell) accepts [$good]" "$good" "$OUT"
  done
  # Every one of these is a value that used to reach ping, arp or a root
  # ifconfig/ip out of scripts/lan-ip.sh.
  for bad in "evil.example" "-f" "192.168.1.206 evil" "192.168.1.206@evil.example" \
             "192.168.001.206" "01.2.3.4" "1.02.3.4" "1.2.3.04" \
             "192.168.1.206." ".192.168.1.206" "192.168..1" "192.168.1" \
             "1.2.3.4.5" "256.1.1.1" "999.1.1.1" "0.0.0.0" "0.1.2.3" \
             "224.0.0.251" "255.255.255.255" "3232235982" "0xc0.0xa8.0x1.0xce" \
             "" "$(printf '\xef\xbc\x91\xef\xbc\x99\xef\xbc\x92.168.1.206')"; do
    run env ROOT="$sb" "$shell" -c '. "$ROOT/scripts/lib.sh"; xh_ipv4 "$1" FALLBACK || true' sh "$bad"
    assert_eq "xh_ipv4 ($shell) refuses [$(printf '%s' "$bad" | cut -c1-26)]" "FALLBACK" "$OUT"
  done
done
# The empty fallback is how the callers spell "there is no usable address", and
# the refusal has to show up in the exit status too.
run env ROOT="$sb" sh -c '. "$ROOT/scripts/lib.sh"; xh_ipv4 "evil.example" ""'
assert_eq "xh_ipv4 returns 1 for a refused address" 1 "$ST"
assert_eq "xh_ipv4 prints the empty fallback" "" "$OUT"
# A long run of digits must not hang the helper or reach strtol, the way
# xh_port's five-thousand-nines case must not.
LONG_IP="$(python3 -c "print('9'*5000)")"
LIBIP_LONG="$( ROOT="$sb"; . "$sb/scripts/lib.sh"; xh_ipv4 "$LONG_IP" FALLBACK || true )"
assert_eq "xh_ipv4 refuses a 5000-digit run" "FALLBACK" "$LIBIP_LONG"
LIBIP_LONG_OCT="$( ROOT="$sb"; . "$sb/scripts/lib.sh"; xh_ipv4 "1.2.3.$LONG_IP" FALLBACK || true )"
assert_eq "xh_ipv4 refuses a 5000-digit final octet" "FALLBACK" "$LIBIP_LONG_OCT"

# The shell guard and the python one have to answer identically: xh_ipv4 is the
# shell twin of advertisable(), and lan/mdns_advertise.py publishes an A record
# for the same local.host that scripts/lan-ip.sh aliases.
IPV4_AGREE="$(
  ROOT="$sb"
  # shellcheck disable=SC1091
  . "$sb/scripts/lib.sh"
  # The padded spellings are in this list because they are what hub.yaml can
  # actually hold: hubconf strips a bare value but unwraps a quoted one after
  # stripping, so `host: " 192.168.1.206"` reaches both readers with its space.
  # advertisable() strips and publishes the A record; xh_ipv4 did not and
  # refused, so scripts/lan-ip.sh would not manage the alias for an address
  # this box was already answering on.
  for v in "192.168.1.206" "1.2.3.4" "223.255.255.255" "127.0.0.1" "0.0.0.0" \
           "192.168.001.206" "192.168.1.206." "192.168.1" "1.2.3.4.5" \
           "256.1.1.1" "224.0.0.251" "255.255.255.255" "0.1.2.3" \
           "0xc0.0xa8.0x1.0xce" "3232235982" "01.2.3.4" "evil.example" \
           " 192.168.1.206" "192.168.1.206 " "  1.2.3.4  " \
           " 224.0.0.251 " "192.168.1.206 evil"; do
    printf '%s\t%s\n' "$v" "$(xh_ipv4 "$v" '' || true)"
  done
)"
IPV4_DIFF="$(printf '%s\n' "$IPV4_AGREE" | python3 -c '
import ipaddress, sys

def advertisable(value):
    try:
        addr = ipaddress.IPv4Address(value.strip())
    except ValueError:
        return ""
    first = addr.packed[0]
    return "" if first == 0 or first >= 224 else str(addr)

for line in sys.stdin.read().splitlines():
    if not line:
        continue
    raw, shell = (line.split("\t", 1) + [""])[:2]
    want = advertisable(raw)
    if shell != want:
        print(f"DIFF {raw!r} shell={shell!r} advertisable()={want!r}")
')"
assert_eq "xh_ipv4 agrees with mdns_advertise.advertisable() on every case" "" "$IPV4_DIFF"
rm -rf "$sb"

# ===========================================================================
echo "== xh_ot_ports is the shell twin of mock_ot._resolve_ports() =="
# scripts/up.sh prints the first of these ports and scripts/status.sh probes
# all of them inside miot_central's netns, so both are claims about what
# ot/mock_ot.py bound. Two readings of one hub.yaml key is how the pairs above
# came apart — xh_port vs luci_shim._port(), xh_ipv4 vs advertisable() — so
# this one is asserted against the module rather than against a list of
# expected answers written out by hand here.
#
# mock_ot resolves the ports at *import*, so `mod.PORTS` is the answer with no
# socket opened and nothing bound. It is loaded against the sandbox's lib/, so
# the hubconf it imports is the one whose ROOT is the sandbox and the hub.yaml
# it reads is the one written below. MOCK_OT_PORTS is cleared: that variable is
# an operator naming ports for one run and it is not what these two reporters
# are about.
sb="$(make_sandbox false)"
cp "$sb/hub.yaml" "$sb/hub.pristine.yaml"
OT_DIFF=""
# The probe is a file, not a heredoc inside $(...). macOS bash 3.2 scans a
# heredoc body for the closing ) of a command substitution, so a ) in the
# python (print(), mod.PORTS) closed the substitution early and the rest of
# this script was no longer shell. Same probe, run by path.
OT_PROBE="$sb/ot_ports_probe.py"
cat >"$OT_PROBE" <<'PY'
import importlib.util, os, sys, tempfile
sb, repo = os.environ["XH_OT_SB"], os.environ["XH_OT_REPO"]
sys.path.insert(0, os.path.join(sb, "lib"))
os.environ.pop("MOCK_OT_PORTS", None)
tmp = tempfile.mkdtemp()
os.environ["IDENTITY_DIR"] = os.path.join(tmp, "identity")
os.environ["EXTERNAL_DIR"] = os.path.join(tmp, "external")
os.environ["XIAOMIHUB_LIB"] = os.path.join(sb, "lib")
spec = importlib.util.spec_from_file_location(
    "mock_ot_ports_probe", os.path.join(repo, "ot", "mock_ot.py"))
mod = importlib.util.module_from_spec(spec)
# fd 1 is pointed at /dev/null for the import, not sys.stdout: mock_ot.log()
# is the one logger in this repo that writes to *stdout* (scripts/status.sh
# reads it back with `docker logs ... 2>/dev/null`), it writes through the
# byte layer rather than print(), and the refusals it emits for the bad
# spellings below would otherwise land in the middle of this probe's answer.
saved = os.dup(1)
null = os.open(os.devnull, os.O_WRONLY)
os.dup2(null, 1)
os.close(null)
try:
    spec.loader.exec_module(mod)
    ports = " ".join(str(p) for p in mod.PORTS)
finally:
    os.dup2(saved, 1)
    os.close(saved)
sys.stdout.write(ports + "\n")
PY
# One spelling per line, read through the loop's own stdin so the body runs in
# this shell and $OT_DIFF survives it. Blank lines are cases: `ot_ports:` with
# no value is what a hand edit that removed the value leaves behind, and it is
# the spelling _ports_spec() singles out ("a set-but-blank value is not the
# default, it is no ports at all").
while IFS= read -r otspec; do
  awk -v line="  ot_ports: \"$otspec\"" \
    '{ print } $0 == "local:" { print line }' \
    "$sb/hub.pristine.yaml" >"$sb/hub.yaml"
  shell_ports="$( ROOT="$sb"; . "$sb/scripts/lib.sh"; xh_ot_ports )"
  py_ports="$(XH_OT_SB="$sb" XH_OT_REPO="$REPO" python3 "$OT_PROBE" 2>/dev/null)"
  if [ "$shell_ports" != "$py_ports" ]; then
    OT_DIFF="$OT_DIFF
DIFF [$otspec] shell=[$shell_ports] mock_ot=[$py_ports]"
  fi
done <<'OTSPECS'
54322,54323
54422, 54423
 54500 , 54500 ,54501
54322,54322
x,y

0,54600
99999,54601
018088,54700
65535
65536
54702 54703
-1,54704
+54705,54706
54707,,54708
,
54709,
OTSPECS
cp "$sb/hub.pristine.yaml" "$sb/hub.yaml"
assert_eq "xh_ot_ports agrees with mock_ot on every local.ot_ports spelling" \
  "" "$OT_DIFF"

# An absent key is the third case — not a blank value and not a bad one — and
# both sides fall back to the documented pair for it.
OT_ABSENT="$( ROOT="$sb"; . "$sb/scripts/lib.sh"; xh_ot_ports )"
assert_eq "xh_ot_ports falls back when hub.yaml names no ot_ports" \
  "54322 54323" "$OT_ABSENT"
OT_DEFAULT_CONST="$( ROOT="$sb"; . "$sb/scripts/lib.sh"; printf '%s' "$XH_DEFAULT_OT_PORTS" )"
assert_eq "the documented pair is the one mock_ot compiles in" \
  "54322 54323" "$OT_DEFAULT_CONST"
rm -rf "$sb"

# ===========================================================================
echo "== lib.sh value guards: a quoted hub.yaml value keeps its padding =="
#
# hubconf strips a bare value and then unwraps a quoted one, in that order, so
# `luci_port: " 18099"` arrives at every reader as ` 18099`. Every python
# reader of these keys strips before applying its grammar -- luci_shim _port(),
# mock_ot _parse_ports(), peers _port()/_local_priority(), and safe_host() in
# peers/device_list/xiaomi_cab -- and the four guards in lib.sh did not, so one
# space in one quoted value split each pair of readers of that key. The worst
# of them is the port: the shim binds 18099 and all three scripts that print
# its URL said 18088.
#
# Asserted through hub.yaml rather than by calling the helpers with a padded
# literal, because "can hub.yaml even hold this?" is half the bug.
sb="$(make_sandbox false)"
cat >"$sb/hub.yaml" <<'PADDED'
lan_plane:
  enabled: false
production:
  host: " 192.168.1.202"
  did: "100000001"
  geek_ui_port: " 8086"
local:
  host: " 192.168.1.206"
  mac_host: "192.168.1.206 "
  luci_port: " 18099"
  priority: " 160.0.0"
PADDED
PADDED_OUT="$(
  ROOT="$sb"
  # shellcheck disable=SC1091
  . "$sb/scripts/lib.sh"
  echo "port=$(xh_port "$(xh_py local.luci_port 18088)" 18088 || true)"
  echo "host=$(xh_host "$(xh_py production.host 192.168.1.202)" '' || true)"
  echo "ipv4=$(xh_ipv4 "$(xh_py local.host '')" '' || true)"
  echo "mac=$(xh_ipv4 "$(xh_py local.mac_host '')" '' || true)"
  echo "geek=$(xh_port "$(xh_py production.geek_ui_port '')" '' || true)"
  echo "prio=$(xh_priority_fields "$(xh_py local.priority '')" || echo REFUSED)"
)"
assert_contains "a padded local.luci_port is the port the shim binds" \
  "$PADDED_OUT" "port=18099"
assert_contains "a padded production.host is the host the probes dial" \
  "$PADDED_OUT" "host=192.168.1.202"
assert_contains "a padded local.host is the address the advertiser publishes" \
  "$PADDED_OUT" "ipv4=192.168.1.206"
assert_contains "a padded local.mac_host is read the same way" \
  "$PADDED_OUT" "mac=192.168.1.206"
assert_contains "a padded production.geek_ui_port is a port" \
  "$PADDED_OUT" "geek=8086"
assert_contains "a padded local.priority ranks" "$PADDED_OUT" "prio=160 0 0"
# The listener and the URL now name one port. luci-shim.sh builds BASE out of
# xh_port, so this is the line an operator is told to open.
run env ROOT="$sb" sh -c 'cd "$ROOT" && ./scripts/luci-shim.sh --help'
assert_contains "luci-shim.sh help still answers with a padded port in hub.yaml" \
  "$OUT" "usage:"
LUCI_URL="$(
  ROOT="$sb"
  # shellcheck disable=SC1091
  . "$sb/scripts/lib.sh"
  printf 'http://127.0.0.1:%s/cgi-bin/luci' \
    "$(xh_port "$(xh_py local.luci_port 18088)" 18088 || true)"
)"
assert_eq "the URL the shell prints names the port luci_shim binds" \
  "http://127.0.0.1:18099/cgi-bin/luci" "$LUCI_URL"
# And an interior space is still not padding: it is the "192.168.1.202 evil"
# case every one of these guards exists for, and .strip() leaves it in place
# for the python readers to refuse too.
INTERIOR="$(
  ROOT="$sb"
  # shellcheck disable=SC1091
  . "$sb/scripts/lib.sh"
  echo "host=$(xh_host "192.168.1.202 evil" FALLBACK || true)"
  echo "ipv4=$(xh_ipv4 "192.168.1.206 evil" FALLBACK || true)"
  echo "port=$(xh_port "180 88" FALLBACK || true)"
  echo "prio=$(xh_priority_fields "160 .0.0" || echo REFUSED)"
)"
assert_contains "an interior space is still not a host" "$INTERIOR" "host=FALLBACK"
assert_contains "an interior space is still not an address" "$INTERIOR" "ipv4=FALLBACK"
assert_contains "an interior space is still not a port" "$INTERIOR" "port=FALLBACK"
assert_contains "an interior space is still not a priority" "$INTERIOR" "prio=REFUSED"
rm -rf "$sb"

# ===========================================================================
echo "== lib.sh helpers (sourced) =="

sb="$(make_sandbox false)"
# shellcheck disable=SC1091
( ROOT="$sb"; . "$sb/scripts/lib.sh"
  [ "$(xh_prod_did)" = "100000001" ] && echo P1
  [ "$(xh_prod_host)" = "192.168.1.202" ] && echo P2
  write_prod() { :; }
  # xh_refuse_production returns 3 on prod DID, 0 otherwise
  if xh_refuse_production 100000001 "" 0; then echo BADREFUSE; else echo P3; fi
  if xh_refuse_production 100000001 "" 1; then echo P4; fi   # allow override
  if xh_refuse_production 111 "" 0; then echo P5; fi          # non-prod passes
  # xh_lan_enabled reflects hub.yaml (closed here)
  if xh_lan_enabled; then echo BADGATE; else echo P6; fi
) >"$FAKE_BIN/lib.out" 2>&1
LIBOUT="$(cat "$FAKE_BIN/lib.out")"
for tag in P1 P2 P3 P4 P5 P6; do
  assert_contains "lib helper check $tag" "$LIBOUT" "$tag"
done
assert_not_contains "lib refuse did not misfire" "$LIBOUT" "BADREFUSE"
assert_not_contains "lib gate closed correctly" "$LIBOUT" "BADGATE"

# dinfo helpers read the did/source_host safely.
write_dinfo "$sb/identity/current" 555666 10.0.0.9
did="$( ROOT="$sb"; . "$sb/scripts/lib.sh"; xh_dinfo_did "$sb/identity/current/dinfo.json" )"
host="$( ROOT="$sb"; . "$sb/scripts/lib.sh"; xh_dinfo_source_host "$sb/identity/current/dinfo.json" )"
assert_eq "xh_dinfo_did reads did" "555666" "$did"
assert_eq "xh_dinfo_source_host reads host" "10.0.0.9" "$host"
rm -rf "$sb"

# ===========================================================================
echo "== the production guard under an ascii locale (LC_ALL=C) =="
#
# int() folds non-ascii decimal digits, so a dinfo.json whose did is written
# in Arabic-Indic digits reaches miio as exactly the production DID
# 100000001 — and identity_store.is_production_did() knows that. The value
# only has to survive the trip from the file to the check.
#
# It did not. xh_dinfo_did print()ed it, and print() encodes through stdout
# with the locale's codec; xh_refuse_production then read it back out of the
# environment, which os.environ decodes with the filesystem encoding. Under
# LC_ALL=C both are ascii, so the value was first lost and then mangled, and
# a lost DID is an empty DID, which is not production, which is an approval.
#
# ASCII_LOCALE (defined with the assertion helpers at the top) is what makes
# the ascii codec actually appear; LC_ALL=C alone is not enough on a modern
# interpreter.
#
# The DID as \u escapes so this test file itself stays ascii.
ARABIC_DID="$(python3 -c 'import sys; sys.stdout.buffer.write("\u0661\u0660\u0660\u0660\u0660\u0660\u0660\u0660\u0661".encode("utf-8"))')"

for loc in "utf8" "ascii"; do
  sb="$(make_sandbox false)"
  python3 - "$sb" <<'PY'
import json, sys, pathlib
did = "\u0661\u0660\u0660\u0660\u0660\u0660\u0660\u0660\u0661"  # 100000001 in Arabic-Indic digits
cur = pathlib.Path(sys.argv[1]) / "identity" / "current"
cur.mkdir(parents=True, exist_ok=True)
(cur / "dinfo.json").write_text(
    json.dumps({"did": did, "source_host": "10.0.0.9"}), encoding="utf-8"
)
PY
  cat >"$sb/probe.sh" <<'EOF'
. "$ROOT/scripts/lib.sh"
d="$(xh_dinfo_did "$ROOT/identity/current/dinfo.json")"
xh_refuse_production "$d" "" 0
echo "rc=$?"
EOF
  if [ "$loc" = ascii ]; then
    run env $ASCII_LOCALE ROOT="$sb" sh "$sb/probe.sh"
  else
    run env ROOT="$sb" sh "$sb/probe.sh"
  fi
  assert_contains "production did in non-ascii digits is refused ($loc)" "$OUT" "rc=3"
  assert_contains "and says which identity it refused ($loc)" "$OUT" "refusing production DID 100000001"
  rm -rf "$sb"
done

# The same value handed straight to the guard, with no file in the way: this
# is the environment-decoding half on its own.
sb="$(make_sandbox false)"
run env $ASCII_LOCALE ROOT="$sb" XH_ARABIC="$ARABIC_DID" sh -c \
  '. "$ROOT/scripts/lib.sh"; xh_refuse_production "$XH_ARABIC" "" 0'
assert_eq "a non-ascii production did is refused through the environment" 3 "$ST"

# A production host alias still refuses under the same locale.
run env $ASCII_LOCALE ROOT="$sb" sh -c \
  '. "$ROOT/scripts/lib.sh"; xh_refuse_production "" "0xc0.0xa8.0x1.0xca" 0'
assert_eq "a production host alias is refused under LC_ALL=C" 3 "$ST"

# ...and a genuinely local identity is still allowed, so the guard did not
# simply become "refuse everything under this locale".
run env $ASCII_LOCALE ROOT="$sb" sh -c \
  '. "$ROOT/scripts/lib.sh"; xh_refuse_production "1990000423" "10.0.0.9" 0'
assert_eq "a local identity is still allowed under LC_ALL=C" 0 "$ST"
rm -rf "$sb"

# activate-identity.sh is where this mattered: it is the only guard between a
# hand-edited identity/incoming and an identity/current that answers as 202.
sb="$(make_sandbox false)"
python3 - "$sb" <<'PY'
import json, sys, pathlib
did = "\u0661\u0660\u0660\u0660\u0660\u0660\u0660\u0660\u0661"
inc = pathlib.Path(sys.argv[1]) / "identity" / "incoming"
inc.mkdir(parents=True, exist_ok=True)
(inc / "dinfo.json").write_text(json.dumps({"did": did}), encoding="utf-8")
(inc / "secrets.json").write_text(json.dumps({"miot_key": "k" * 16}), encoding="utf-8")
PY
run env $ASCII_LOCALE PATH="$FAKE_BIN:$PATH" "$sb/scripts/activate-identity.sh"
assert_eq "activate refuses a non-ascii production did under LC_ALL=C" 3 "$ST"
assert_contains "activate says why" "$OUT" "refusing production DID 100000001"
if [ -f "$sb/identity/current/dinfo.json" ]; then
  fail "activate MUST NOT have promoted the refused identity"
else
  pass "activate promoted nothing"
fi
rm -rf "$sb"

# A DID the reader cannot deliver at all must also be a refusal, not an
# empty string that sails through the check.
sb="$(make_sandbox false)"
mkdir -p "$sb/identity/incoming"
write_dinfo "$sb/identity/incoming" 1990000423 10.0.0.9
printf '{"miot_key":"kkkkkkkkkkkkkkkk"}' >"$sb/identity/incoming/secrets.json"
cat >"$FAKE_BIN/python3" <<'EOF'
#!/bin/sh
# A python3 that reads its heredoc and then writes nothing: stands in for a
# reader that failed after parsing.
cat >/dev/null
exit 1
EOF
chmod +x "$FAKE_BIN/python3"
run env PATH="$FAKE_BIN:$PATH" ROOT="$sb" "$sb/scripts/activate-identity.sh"
assert_eq "activate refuses when the DID cannot be read (exit 3)" 3 "$ST"
assert_contains "activate says the read failed" "$OUT" "cannot read the incoming DID"
rm -f "$FAKE_BIN/python3"
rm -rf "$sb"

# ===========================================================================
echo "== lib.sh xh_py defaults + missing hub.yaml fallbacks =="

# xh_py resolves keys from the sandbox hub.yaml and honours the caller default.
sb="$(make_sandbox false)"
got="$( ROOT="$sb"; . "$sb/scripts/lib.sh"; xh_py local.luci_port )"
assert_eq "xh_py reads a hub.yaml key" "18088" "$got"
got="$( ROOT="$sb"; . "$sb/scripts/lib.sh"; xh_py nonexistent.key fallback-value )"
assert_eq "xh_py returns the caller default for a missing key" "fallback-value" "$got"

# hub.yaml gone entirely: the prod helpers fall back to their built-in
# defaults and both gates read closed (the safe default).
rm -f "$sb/hub.yaml"
( ROOT="$sb"; . "$sb/scripts/lib.sh"
  [ "$(xh_prod_host)" = "192.168.1.202" ] && echo D1
  [ "$(xh_prod_did)" = "100000001" ] && echo D2
  if xh_lan_enabled; then echo BADGATE; else echo D3; fi
  if xh_gate_open miio_udp_54321; then echo BADFEATURE; else echo D4; fi
) >"$FAKE_BIN/lib.out" 2>&1
LIBOUT="$(cat "$FAKE_BIN/lib.out")"
for tag in D1 D2 D3 D4; do
  assert_contains "lib no-hub.yaml check $tag" "$LIBOUT" "$tag"
done
assert_not_contains "lib no-hub.yaml master gate stays closed" "$LIBOUT" "BADGATE"
assert_not_contains "lib no-hub.yaml feature gate stays closed" "$LIBOUT" "BADFEATURE"
rm -rf "$sb"

# ===========================================================================
echo "== lib.sh xh_prod_did / xh_prod_host: blank is the default, not 'none' =="

# hubconf.get() honours the caller default only for an *absent* key, so these
# two helpers used to answer the empty string for `production.did:` /
# `production.host:` written with no value — a hand edit that removed the
# number and left the key. Empty is not the documented default; it is "there is
# no production identity", and for these two keys that is the one answer that
# must never be inferred. lib/identity_store._hub_get, scripts/up.sh
# refuse_target() and load_policy() in scripts/gw_runlevel.local all fall back
# for exactly that reading, so one blank line made these helpers disagree with
# every guard that acts on the value.
#
# blank_production <sandbox> : rewrite the two keys with nothing after the colon
blank_production() {
  sed -e 's/^  host: .*/  host:/' -e 's/^  did: .*/  did:/' "$1/hub.yaml" \
    >"$1/hub.yaml.tmp" && mv "$1/hub.yaml.tmp" "$1/hub.yaml"
}

sb="$(make_sandbox false)"
blank_production "$sb"
got="$( ROOT="$sb"; . "$sb/scripts/lib.sh"; xh_prod_did )"
assert_eq "xh_prod_did falls back for a blank production.did" "100000001" "$got"
got="$( ROOT="$sb"; . "$sb/scripts/lib.sh"; xh_prod_host )"
assert_eq "xh_prod_host falls back for a blank production.host" "192.168.1.202" "$got"
# The raw key is still empty: the fallback is the helper's, not hubconf's.
got="$( ROOT="$sb"; . "$sb/scripts/lib.sh"; xh_py production.did )"
assert_eq "the blank key itself still reads empty" "" "$got"

# And the pair the helpers name is the pair identity_store refuses — the whole
# point of the helpers, since xh_refuse_production reaches the answer through
# identity_store while the report beside it used these.
for spelling in blank absent custom; do
  psb="$(make_sandbox false)"
  case "$spelling" in
    blank) blank_production "$psb" ;;
    absent)
      sed -e '/^  host: /d' -e '/^  did: /d' "$psb/hub.yaml" >"$psb/hub.yaml.tmp" \
        && mv "$psb/hub.yaml.tmp" "$psb/hub.yaml"
      ;;
    custom)
      sed -e 's/^  host: .*/  host: 10.0.0.7/' -e 's/^  did: .*/  did: "555000111"/' \
        "$psb/hub.yaml" >"$psb/hub.yaml.tmp" && mv "$psb/hub.yaml.tmp" "$psb/hub.yaml"
      ;;
  esac
  got="$( ROOT="$psb"; . "$psb/scripts/lib.sh"; xh_prod_did; xh_prod_host )"
  want="$(cd "$psb" && PYTHONPATH=lib python3 -c 'import identity_store as s
print(s.production_did()); print(s.production_host())')"
  assert_eq "the shell helpers read production like identity_store [$spelling]" \
    "$want" "$got"
  # A refusal the helpers cannot name is a refusal the report cannot explain.
  run env ROOT="$psb" sh -c '. "$ROOT/scripts/lib.sh"; xh_refuse_production "$(xh_prod_did)" "" 0'
  assert_eq "the DID the helper names is refused [$spelling]" 3 "$ST"
  run env ROOT="$psb" sh -c '. "$ROOT/scripts/lib.sh"; xh_refuse_production "" "$(xh_prod_host)" 0'
  assert_eq "the host the helper names is refused [$spelling]" 3 "$ST"
  rm -rf "$psb"
done

# A read that could not answer is still non-zero, so a caller under `set -e`
# aborts rather than quietly taking the built-in value — and where the status is
# ignored the value is the default rather than the empty string that used to
# read as "nothing to refuse".
rm -f "$sb/lib/hubconf.py"
run_split env ROOT="$sb" sh -c '. "$ROOT/scripts/lib.sh"; xh_prod_did'
if [ "$ST" -ne 0 ]; then
  pass "xh_prod_did keeps a failed read non-zero"
else
  fail "xh_prod_did keeps a failed read non-zero (got 0)"
fi
assert_eq "xh_prod_did still prints the built-in DID on a failed read" \
  "100000001" "$OUT"
run env ROOT="$sb" sh -c 'set -eu; . "$ROOT/scripts/lib.sh"; D="$(xh_prod_did)"; echo "reached:$D"'
assert_not_contains "a set -e caller aborts on a failed production read" \
  "$OUT" "reached:"
rm -rf "$sb"

# `role.sh gw` is the report that used to print `production:  did ` while the
# `state:` line below it — which goes through xh_refuse_production, and so
# through identity_store — went on refusing 100000001.
gwsb="$(make_sandbox false)"
blank_production "$gwsb"
write_dinfo "$gwsb/identity/current" 1990000423
run env XH_OFFLINE=1 "$gwsb/scripts/role.sh" gw
assert_eq "role gw exits 0 with a blank production pair" 0 "$ST"
assert_contains "role gw names the production pair the guard refuses" "$OUT" \
  "production: 192.168.1.202 did 100000001"
write_dinfo "$gwsb/identity/current" 100000001
run env XH_OFFLINE=1 "$gwsb/scripts/role.sh" gw
assert_contains "role gw still refuses the production DID it now names" "$OUT" \
  "state: blocked"
rm -rf "$gwsb"

# ===========================================================================
echo "== local.priority: the number the report claimed and the one advertised =="

# `xh role gw` opened with "intended: secondary (priority 160 < production
# 192)" and scripts/peers.py put "priority_local": "160.0.0" plus that same
# sentence in its JSON — both as literals. 160.0.0 is hub.yaml local.priority,
# and lan/mdns_advertise.py txt_rdata() publishes it as bytes 18..20 of the
# profile= vendor blob (160.0.0 -> a0 00 00), which is the number the App
# and the live CAP compare. ASCII version=/did=/model=/bound= is not the
# vendor record and is not emitted. So one edit had the report assert this
# box loses an election its own advertisement would win. Same shape as the
# mdns_instance section below: a report naming a value the thing it describes
# is not using.
#
# `role.sh gw` is the one command that prints both halves, so it is where they
# are checked together.
# `role.sh gw` kept half of that literal after the key was read: the number in
# its first line became the configured one, and the word "secondary" beside it
# stayed written out — so `local.priority: 200.0.0` had that line assert this
# box loses an election one screen above a peers.py `election` sentence, derived
# from the same two numbers, saying the opposite. It is derived on both sides
# now, through xh_priority_cmp / _rank, which the section below checks against
# each other value by value.
set_local_priority() {  # $1 = sandbox, $2 = value (may be empty for a blank key)
  sed "s|^  mips_port: .*|&\\n  priority: $2|" "$1/hub.yaml" >"$1/hub.yaml.tmp" \
    && mv "$1/hub.yaml.tmp" "$1/hub.yaml"
}

prisb="$(make_sandbox false)"
write_dinfo "$prisb/identity/current" 1990000423
# Absent, which is what the checked-in tree's readers fall back to.
run env XH_OFFLINE=1 "$prisb/scripts/role.sh" gw
assert_contains "role gw reports the documented priority for an absent key" \
  "$OUT" "intended: secondary (priority 160.0.0 < production 192.0.0)"
assert_contains "peers reports the documented priority for an absent key" \
  "$OUT" '"priority_local": "160.0.0"'
assert_contains "peers still calls the local box backup at 160.0.0" "$OUT" \
  "stays backup"

# The advertiser publishes this, so the report has to name it.
set_local_priority "$prisb" "200.0.0"
run env XH_OFFLINE=1 "$prisb/scripts/role.sh" gw
assert_eq "role gw exits 0 with a raised local.priority" 0 "$ST"
assert_contains "role gw names the configured local.priority" "$OUT" \
  "priority 200.0.0 outranks production 192.0.0"
assert_contains "role gw names the gate that keeps the box out" "$OUT" \
  "lan_plane.allow_primary"
assert_contains "peers names the configured local.priority" "$OUT" \
  '"priority_local": "200.0.0"'
assert_not_contains "neither half still claims the local box stays backup" \
  "$OUT" "stays backup"
# The word beside the number, not just the number: the whole disagreement was
# that this line said "secondary (priority 200.0.0 < ...)" while the JSON below
# it said the local box would outrank the primary.
assert_not_contains "role gw does not call a raised priority lower" "$OUT" \
  "priority 200.0.0 < production"
# And the value really is what lan/mdns_advertise.py would put on the wire:
# decode the single profile= base64 string and read the three priority octets
# (offset 17, the same bytes the family election compares). 200.0.0 -> c8 00 00.
run env XH_OFFLINE=1 python3 -c 'import sys, base64
sys.path.insert(0, sys.argv[1] + "/lib"); sys.path.insert(0, sys.argv[1] + "/lan")
import mdns_advertise
rdata = mdns_advertise.txt_rdata()
n = rdata[0]
raw = rdata[1:1 + n]
key, sep, value = raw.partition(b"=")
if key != b"profile" or not sep:
    sys.stdout.write("missing profile=\n")
    raise SystemExit(0)
blob = base64.b64decode(value)
if len(blob) != 23:
    sys.stdout.write("blob len %d\n" % len(blob))
    raise SystemExit(0)
sys.stdout.write("priority_octets=%d.%d.%d" % tuple(blob[17:20]))' "$prisb"
assert_contains "the advertiser publishes the same local.priority" "$OUT" \
  "priority_octets=200.0.0"

# A key present with no value is the documented default, which is how the
# advertiser reads it (`... or DEFAULT_VERSION`) and what xh_hub_named is for.
prisb2="$(make_sandbox false)"
write_dinfo "$prisb2/identity/current" 1990000423
set_local_priority "$prisb2" ""
run env XH_OFFLINE=1 "$prisb2/scripts/role.sh" gw
assert_contains "role gw falls back for a blank local.priority" "$OUT" \
  "intended: secondary (priority 160.0.0 < production 192.0.0)"
assert_contains "peers falls back for a blank local.priority" "$OUT" \
  '"priority_local": "160.0.0"'
rm -rf "$prisb" "$prisb2"

# The two remaining answers the pair can give, end to end, so `role.sh gw` and
# the JSON under it are read together rather than each on its own. A fresh
# sandbox per value: set_local_priority inserts a line rather than replacing
# one, and hub.yaml's last spelling of a key is the one that wins.
prisb3="$(make_sandbox false)"
write_dinfo "$prisb3/identity/current" 1990000423
set_local_priority "$prisb3" "192.0.0"
run env XH_OFFLINE=1 "$prisb3/scripts/role.sh" gw
assert_contains "role gw reports a tie as a tie" "$OUT" \
  "priority 192.0.0 ties production 192.0.0"
assert_contains "peers reports the same tie" "$OUT" "local ties the primary"
rm -rf "$prisb3"

# A value that is not a priority: named as one this command will not rank,
# rather than folded onto a number nobody wrote or printed back out of a
# hand-edited hub.yaml. peers.py answers the same key the same way.
prisb4="$(make_sandbox false)"
write_dinfo "$prisb4/identity/current" 1990000423
set_local_priority "$prisb4" "not-a-priority"
run env XH_OFFLINE=1 "$prisb4/scripts/role.sh" gw
assert_eq "role gw exits 0 for an unrankable local.priority" 0 "$ST"
assert_contains "role gw refuses to rank an unrankable local.priority" "$OUT" \
  "is not a numeric priority"
assert_contains "peers refuses to rank it either" "$OUT" \
  "is not a numeric priority"
assert_not_contains "role gw does not invent a comparison" "$OUT" \
  "< production"
rm -rf "$prisb4"

# The other half of the decision: a *target* keeps refusing a blank
# production.host. scripts/status.sh reads the key itself (like
# scripts/lan-ip.sh) rather than through xh_prod_host, because probing
# 192.168.1.202 because hub.yaml named nothing is the substitution that block
# refuses for every other unusable spelling.
PRODCURL_BIN="$(mktemp -d)"
PRODCURL_MARKER="$PRODCURL_BIN/curl.calls"
cat >"$PRODCURL_BIN/curl" <<EOF
#!/bin/sh
echo "\$*" >>"$PRODCURL_MARKER"
exit 0
EOF
chmod +x "$PRODCURL_BIN/curl"
sb="$(make_sandbox false)"
blank_production "$sb"
: >"$PRODCURL_MARKER"
run env PATH="$PRODCURL_BIN:$PATH" "$sb/scripts/status.sh"
assert_eq "status exits 0 with a blank production.host" 0 "$ST"
assert_contains "status refuses a blank production.host as a target" "$OUT" \
  "production.host is not a hostname or IP address"
assert_eq "status opens no curl for a blank production.host" "" \
  "$(cat "$PRODCURL_MARKER")"
# The key written out still reaches curl: the refusal above is about the blank
# value, not about status.sh having stopped reading the key.
sed -e 's/^  host:$/  host: 192.168.1.202/' "$sb/hub.yaml" >"$sb/hub.yaml.tmp" \
  && mv "$sb/hub.yaml.tmp" "$sb/hub.yaml"
: >"$PRODCURL_MARKER"
run env PATH="$PRODCURL_BIN:$PATH" "$sb/scripts/status.sh"
assert_contains "status still probes the configured production.host" \
  "$(cat "$PRODCURL_MARKER")" "http://192.168.1.202:8086/"
rm -rf "$sb" "$PRODCURL_BIN"

# ===========================================================================
echo "== mdns_instance: the name the report gave and the one the guard refused =="

# The last section of `xh status` exists to show that this sidecar's
# _miot-central instance differs from the live CAP's. Both halves of that line
# came out of `xh_py <key> <default>`, and hubconf.get() honours the default
# only for an *absent* key — so `mdns_instance:` written with no value printed
# nothing at all, in a report whose entire content is a name.
#
# The reader that acts on the value falls back: lan/mdns_advertise.py
# production_instance() reads production.mdns_instance as the documented
# xiaomi-gateway-hub1-0001 (a blank key there would disable the guard that
# refuses to publish it), and instance_name() falls through to
# DEFAULT_INSTANCE for a blank lan_plane.mdns_instance. So one blank line had
# `xh status` say "must not add a second _miot-central._tcp" and name neither
# hub, while the advertiser knew both names.
#
# Report-only, like xh_prod_did / xh_prod_host: nothing dials either of these.
# The local half is now read back from the advertiser rather than from the key
# — see the section below — so the two halves of the line can no longer name a
# hub the guard does not.
blank_mdns() {  # <sandbox> <section-line-to-blank>
  sed "s/^  mdns_instance: .*/  mdns_instance:/" "$1/hub.yaml" >"$1/hub.yaml.tmp" \
    && mv "$1/hub.yaml.tmp" "$1/hub.yaml"
}

sb="$(make_sandbox false)"
blank_mdns "$sb"
named="$( ROOT="$sb"; . "$sb/scripts/lib.sh"; xh_prod_mdns_instance )"
assert_eq "xh_prod_mdns_instance falls back for a blank key" \
  "xiaomi-gateway-hub1-0001" "$named"
# The raw key is still empty: the fallback is the helper's, not hubconf's.
got="$( ROOT="$sb"; . "$sb/scripts/lib.sh"; xh_py production.mdns_instance )"
assert_eq "the blank mdns_instance key itself still reads empty" "" "$got"
# And it is the value lan/mdns_advertise.py refuses to publish. The module
# comes from the repo (make_sandbox copies scripts/ and lib/, not lan/), but
# XIAOMIHUB_ROOT and PYTHONPATH point it at the sandbox's hub.yaml.
mdns_reads() {  # <sandbox> <function name>
  ( cd "$1" && XIAOMIHUB_ROOT="$1" PYTHONPATH="$1/lib" XH_MDNS_FN="$2" \
      XH_MDNS_SRC="$REPO/lan/mdns_advertise.py" MDNS_INSTANCE= python3 -c '
import importlib.util, os
spec = importlib.util.spec_from_file_location("m", os.environ["XH_MDNS_SRC"])
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
print(getattr(m, os.environ["XH_MDNS_FN"])())' )
}
want="$(mdns_reads "$sb" production_instance)"
assert_eq "the shell helper names the instance the advertiser refuses" \
  "$want" "$named"

run env XH_OFFLINE=1 "$sb/scripts/status.sh"
assert_eq "status exits 0 with a blank production.mdns_instance" 0 "$ST"
assert_contains "status names the production instance for a blank key" "$OUT" \
  "xiaomi-gateway-hub1-0001  (local sidecar must not add a second"
rm -rf "$sb"

# An absent key reads the same way, and a configured one is reported verbatim.
sb="$(make_sandbox false)"
sed '/^  mdns_instance: /d' "$sb/hub.yaml" >"$sb/hub.yaml.tmp" \
  && mv "$sb/hub.yaml.tmp" "$sb/hub.yaml"
got="$( ROOT="$sb"; . "$sb/scripts/lib.sh"; xh_prod_mdns_instance )"
assert_eq "xh_prod_mdns_instance falls back for an absent key" \
  "xiaomi-gateway-hub1-0001" "$got"
rm -rf "$sb"

sb="$(make_sandbox false)"
sed 's/^  mdns_instance: .*/  mdns_instance: other-hub-1/' "$sb/hub.yaml" \
  >"$sb/hub.yaml.tmp" && mv "$sb/hub.yaml.tmp" "$sb/hub.yaml"
got="$( ROOT="$sb"; . "$sb/scripts/lib.sh"; xh_prod_mdns_instance )"
assert_eq "xh_prod_mdns_instance reports a configured value verbatim" \
  "other-hub-1" "$got"
rm -rf "$sb"

# The local half of the same line, with the gate open so the branch runs. The
# key is inserted with awk rather than a sed newline escape, which is not
# portable between GNU and BSD sed.
sb="$(make_sandbox true)"
sed 's/^  mdns_miot_central: false/  mdns_miot_central: true/' "$sb/hub.yaml" \
  | awk '{ print } /^lan_plane:$/ { print "  mdns_instance:" }' \
  >"$sb/hub.yaml.tmp" && mv "$sb/hub.yaml.tmp" "$sb/hub.yaml"
named="$( ROOT="$sb"; . "$sb/scripts/lib.sh"; xh_local_mdns_instance )"
assert_eq "xh_local_mdns_instance falls back for a blank key" \
  "xiaomihub-local" "$named"
# The advertiser's own fallback for the same key, so the two cannot drift.
want="$(mdns_reads "$sb" instance_name)"
assert_eq "the shell helper names the instance the advertiser would publish" \
  "$want" "$named"
run env XH_OFFLINE=1 "$sb/scripts/status.sh"
assert_eq "status exits 0 with a blank lan_plane.mdns_instance" 0 "$ST"
assert_contains "status names both instances for a blank local key" "$OUT" \
  "local xiaomihub-local  production xiaomi-gateway-hub1-0001"
rm -rf "$sb"

# ---------------------------------------------------------------------------
# Every *other* spelling that folds onto the production instance. The block
# further down pins xh_local_mdns_instance against instance_name() for one
# colliding value ("xiaomi-gateway-hub1-0001.local"); the fold that guard
# performs is wider than a dropped .local, and each of the rules below was
# reachable only through a value nothing asserted:
#
#   xiaomi-gateway-hub1-0001     the bare instance, no sanitizing needed
#   xiaomi.gateway.hub1.0001     dots become dashes
#   XIAOMI-GATEWAY-HUB1-0001     the compare is case-insensitive
#   xiaomi-gateway-hub1-0001.    a trailing dot is a root label, not a name
#
# Each has to reach the same place: the advertiser refuses the candidate,
# falls through to xiaomihub-local, and `xh status` names *that* rather than
# the spelling in hub.yaml — which is the live CAP's own instance, i.e. the
# collision the line exists to disprove.
#
# The sandbox already carries lan/ (make_sandbox copies it), so the helper can
# reach the module; nothing here advertises, because instance_name() reads
# hub.yaml and opens no socket.
mdns_sandbox() {  # <local spelling> [production instance] -> sandbox root
  _ms="$(make_sandbox true)"
  sed -e 's/^  mdns_miot_central: false/  mdns_miot_central: true/' \
      -e "s/^  mdns_instance: .*/  mdns_instance: ${2:-xiaomi-gateway-hub1-0001}/" \
      "$_ms/hub.yaml" \
    | awk -v v="$1" '{ print } /^lan_plane:$/ { print "  mdns_instance: " v }' \
    >"$_ms/hub.yaml.tmp" && mv "$_ms/hub.yaml.tmp" "$_ms/hub.yaml"
  echo "$_ms"
}

for shadow in "xiaomi-gateway-hub1-0001" "xiaomi.gateway.hub1.0001" \
              "XIAOMI-GATEWAY-HUB1-0001" "xiaomi-gateway-hub1-0001."; do
  sb="$(mdns_sandbox "$shadow")"
  got="$( ROOT="$sb"; . "$sb/scripts/lib.sh"; xh_local_mdns_instance )"
  assert_eq "xh_local_mdns_instance publishes the fallback for '$shadow'" \
    "xiaomihub-local" "$got"
  # The module's own answer, so the helper and the advertiser cannot drift.
  assert_eq "the advertiser agrees about '$shadow'" \
    "$(mdns_reads "$sb" instance_name)" "$got"
  run env XH_OFFLINE=1 "$sb/scripts/status.sh"
  assert_eq "status exits 0 for a shadowing '$shadow'" 0 "$ST"
  assert_contains "status names the published instance for '$shadow'" "$OUT" \
    "local xiaomihub-local  production xiaomi-gateway-hub1-0001"
  # The reproduction, named: the report must not present the live CAP's own
  # instance as this box's.
  assert_not_contains "status does not name production as local for '$shadow'" \
    "$OUT" "local $shadow "
  rm -rf "$sb"
done

# A usable, non-colliding name is reported verbatim: the helper is not a
# refusal machine, and the collision guard is not a rename.
sb="$(mdns_sandbox "livingroom-hub")"
run env XH_OFFLINE=1 "$sb/scripts/status.sh"
assert_contains "status reports a usable local instance verbatim" "$OUT" \
  "local livingroom-hub  production xiaomi-gateway-hub1-0001"
rm -rf "$sb"

# The gate-closed branch is untouched: it never named a local instance.
sb="$(mdns_sandbox "xiaomi-gateway-hub1-0001.local")"
sed 's/^  mdns_miot_central: true/  mdns_miot_central: false/' "$sb/hub.yaml" \
  >"$sb/hub.yaml.tmp" && mv "$sb/hub.yaml.tmp" "$sb/hub.yaml"
run env XH_OFFLINE=1 "$sb/scripts/status.sh"
assert_contains "a closed mdns gate still reports production only" "$OUT" \
  "xiaomi-gateway-hub1-0001  (local sidecar must not add a second"
rm -rf "$sb"

# ===========================================================================
echo "== mdns_instance: the label the report named and the one published =="

# The local half of that line was `xh_hub_named lan_plane.mdns_instance
# xiaomihub-local` — the raw value out of hub.yaml. The advertiser publishes
# something else: instance_name() prefers $MDNS_INSTANCE, folds the value to a
# single DNS label (dots to dashes, a trailing .local dropped, the charset
# clamped) and withholds the records entirely when the result would collide
# with production.mdns_instance.
#
# So `lan_plane.mdns_instance: xiaomi-gateway-hub1-0001.local` was reported as
# this box's instance while the collision guard had already refused it and
# published xiaomihub-local: a report naming the one record that guard exists
# to withhold, which is the disagreement xh_prod_mdns_instance was fixed for in
# the other direction. The wire was never wrong; the report was.
#
# The grammar is not reimplemented here or in shell: the helper asks
# lan/mdns_advertise.py, and every case below pins it against instance_name()
# so the two cannot drift again.
local_mdns_sandbox() {  # <lan_plane.mdns_instance value> -> sandbox path
  _lms="$(make_sandbox true)"
  sed 's/^  mdns_miot_central: false/  mdns_miot_central: true/' "$_lms/hub.yaml" \
    | awk -v v="$1" '{ print } /^lan_plane:$/ { print "  mdns_instance: " v }' \
    >"$_lms/hub.yaml.tmp" && mv "$_lms/hub.yaml.tmp" "$_lms/hub.yaml"
  echo "$_lms"
}

# The reproduction: a value that folds onto the live CAP's instance.
sb="$(local_mdns_sandbox xiaomi-gateway-hub1-0001.local)"
named="$( ROOT="$sb"; . "$sb/scripts/lib.sh"; xh_local_mdns_instance )"
assert_eq "xh_local_mdns_instance reports the label the guard published" \
  "xiaomihub-local" "$named"
want="$(mdns_reads "$sb" instance_name)"
assert_eq "the helper and the advertiser agree on the refused value" "$want" "$named"
run env XH_OFFLINE=1 "$sb/scripts/status.sh"
assert_eq "status exits 0 for a colliding lan_plane.mdns_instance" 0 "$ST"
assert_contains "status names the published label, not the configured one" "$OUT" \
  "local xiaomihub-local  production xiaomi-gateway-hub1-0001"
assert_not_contains "status must not report the CAP's instance as this box's" \
  "$OUT" "local xiaomi-gateway-hub1-0001.local"
rm -rf "$sb"

# A value the advertiser sanitizes rather than refuses: the report follows it
# there too, because the published label is the answer to this line.
sb="$(local_mdns_sandbox '"my.box  v2!"')"
named="$( ROOT="$sb"; . "$sb/scripts/lib.sh"; xh_local_mdns_instance )"
assert_eq "xh_local_mdns_instance reports the sanitized label" "my-box v2" "$named"
assert_eq "the helper and the advertiser agree on a sanitized value" \
  "$(mdns_reads "$sb" instance_name)" "$named"
rm -rf "$sb"

# $MDNS_INSTANCE wins in the advertiser, so it wins in the report.
sb="$(local_mdns_sandbox from-hub-yaml)"
named="$( ROOT="$sb"; . "$sb/scripts/lib.sh"; MDNS_INSTANCE=from-env xh_local_mdns_instance )"
assert_eq "xh_local_mdns_instance honours MDNS_INSTANCE like the advertiser" \
  "from-env" "$named"
rm -rf "$sb"

# Nothing is advertised at all when even DEFAULT_INSTANCE collides. Empty is
# an answer here, and the report says so instead of printing a bare "local".
sb="$(local_mdns_sandbox '""')"
sed 's/^  mdns_instance: xiaomi-gateway-hub1-0001/  mdns_instance: xiaomihub-local/' \
  "$sb/hub.yaml" >"$sb/hub.yaml.tmp" && mv "$sb/hub.yaml.tmp" "$sb/hub.yaml"
named="$( ROOT="$sb"; . "$sb/scripts/lib.sh"; xh_local_mdns_instance )"
assert_eq "xh_local_mdns_instance is empty where nothing is published" "" "$named"
assert_eq "the helper and the advertiser agree that nothing is published" \
  "$(mdns_reads "$sb" instance_name)" "$named"
run env XH_OFFLINE=1 "$sb/scripts/status.sh"
assert_eq "status exits 0 when no _miot-central records would be published" 0 "$ST"
assert_contains "status says no records rather than naming one" "$OUT" \
  "local none: every candidate folds onto production xiaomihub-local"
rm -rf "$sb"

# A tree that cannot answer is reported as unknown, not as a name and not as
# the end of the run: the sections after this one are the point of `xh status`
# on a broken checkout. Same treatment as the lan_plane gates section.
sb="$(local_mdns_sandbox local-box)"
rm -f "$sb/lan/mdns_advertise.py"
run env ROOT="$sb" sh -c '. "$ROOT/scripts/lib.sh"; xh_local_mdns_instance'
if [ "$ST" -ne 0 ]; then
  pass "xh_local_mdns_instance exits non-zero when the module is missing"
else
  fail "xh_local_mdns_instance exits non-zero when the module is missing (got 0)"
fi
run env XH_OFFLINE=1 "$sb/scripts/status.sh"
assert_eq "status still exits 0 without lan/mdns_advertise.py" 0 "$ST"
assert_contains "status reports the local instance as unknown" "$OUT" \
  "local unknown: lan/mdns_advertise.py could not answer"
rm -rf "$sb"

# ===========================================================================
echo "== miwifi_hostname: the name the report told you to resolve =="

# The sibling of the section above, one report over. `xh lan status` closed its
# MiWiFi-{HW}-srv paragraph with
#
#   verify: dns-sd -G v4 MiWiFi-RD08-srv.local  (expect local.host)
#
# as a literal, and that name is not this script's to state: lan/mdns_advertise.py
# miwifi_hostname() is the thing that publishes the A record, and it takes
# $MIWIFI_HOSTNAME first, then hub.yaml lan_plane.miwifi_hostname, then the
# hardware token of the identity model (xiaomi.router.rp03 -> MiWiFi-RP03-srv).
# So `lan_plane.miwifi_hostname: MiWiFi-LIVINGROOM-srv` — the key hub.yaml
# documents as "override" one line under the gate this paragraph tells you to
# flip — had the one command that names the record hand the operator a dns-sd
# query for a name this box does not answer for. The advertiser's own idle line
# already logs the label it would publish; only the report disagreed with it,
# and a verification command that resolves nothing while the gate is armed
# reads as the gate having failed.
#
# The label grammar is not reimplemented here or in shell: the helper asks
# lan/mdns_advertise.py, and the cases below pin it against miwifi_hostname()
# so the two cannot drift.
miwifi_sandbox() {  # [lan_plane.miwifi_hostname value] -> sandbox path
  _mws="$(make_sandbox true)"
  sed 's/^  miwifi_discovery: false/  miwifi_discovery: true/' "$_mws/hub.yaml" \
    | awk -v v="$1" '{ print } /^lan_plane:$/ { print "  miwifi_hostname: " v }' \
    >"$_mws/hub.yaml.tmp" && mv "$_mws/hub.yaml.tmp" "$_mws/hub.yaml"
  echo "$_mws"
}

# The reproduction: the override key hub.yaml documents, set to anything else.
sb="$(miwifi_sandbox MiWiFi-LIVINGROOM-srv)"
named="$( ROOT="$sb"; . "$sb/scripts/lib.sh"; xh_local_miwifi_hostname )"
assert_eq "xh_local_miwifi_hostname reports the configured override" \
  "MiWiFi-LIVINGROOM-srv" "$named"
assert_eq "the helper and the advertiser agree on the override" \
  "$(mdns_reads "$sb" miwifi_hostname)" "$named"
run "$sb/scripts/lan.sh" status
assert_eq "lan status exits 0 with a configured miwifi_hostname" 0 "$ST"
assert_contains "lan status names the record this box would answer for" "$OUT" \
  "verify: dns-sd -G v4 MiWiFi-LIVINGROOM-srv.local"
assert_not_contains "lan status must not name a record nothing publishes" \
  "$OUT" "MiWiFi-RD08-srv.local"
rm -rf "$sb"

# A value the advertiser sanitizes rather than takes verbatim — dots become
# dashes so an override cannot graft extra labels on, spaces go, and a trailing
# .local is stripped. The report follows it there, because the published label
# is the answer to this line.
sb="$(miwifi_sandbox '"MiWiFi.LIVING room-srv!.local"')"
named="$( ROOT="$sb"; . "$sb/scripts/lib.sh"; xh_local_miwifi_hostname )"
assert_eq "xh_local_miwifi_hostname reports the sanitized label" \
  "MiWiFi-LIVINGroom-srv" "$named"
assert_eq "the helper and the advertiser agree on a sanitized value" \
  "$(mdns_reads "$sb" miwifi_hostname)" "$named"
rm -rf "$sb"

# Absent and blank both fall through to the identity model, which is the other
# input that moves this name without touching the key: a router that is not an
# RD08 is advertised under its own hardware token.
for spelling in absent blank; do
  sb="$(miwifi_sandbox '')"
  if [ "$spelling" = absent ]; then
    sed '/^  miwifi_hostname:/d' "$sb/hub.yaml" >"$sb/hub.yaml.tmp" \
      && mv "$sb/hub.yaml.tmp" "$sb/hub.yaml"
  fi
  printf '{"did": "1990000423", "model": "xiaomi.router.rp03"}\n' \
    >"$sb/identity/current/dinfo.json"
  named="$( ROOT="$sb"; . "$sb/scripts/lib.sh"; xh_local_miwifi_hostname )"
  assert_eq "xh_local_miwifi_hostname follows the identity model ($spelling key)" \
    "MiWiFi-RP03-srv" "$named"
  assert_eq "the helper and the advertiser agree on the model ($spelling key)" \
    "$(mdns_reads "$sb" miwifi_hostname)" "$named"
  run "$sb/scripts/lan.sh" status
  assert_contains "lan status names the model's record ($spelling key)" "$OUT" \
    "verify: dns-sd -G v4 MiWiFi-RP03-srv.local"
  rm -rf "$sb"
done

# No key and no identity at all is the checked-in tree's answer, and the
# documented RD08 name is correct *there* — the defect was stating it
# unconditionally, not stating it.
sb="$(miwifi_sandbox '')"
sed '/^  miwifi_hostname:/d' "$sb/hub.yaml" >"$sb/hub.yaml.tmp" \
  && mv "$sb/hub.yaml.tmp" "$sb/hub.yaml"
named="$( ROOT="$sb"; . "$sb/scripts/lib.sh"; xh_local_miwifi_hostname )"
assert_eq "xh_local_miwifi_hostname keeps the documented default" \
  "MiWiFi-RD08-srv" "$named"
assert_eq "the helper and the advertiser agree on the default" \
  "$(mdns_reads "$sb" miwifi_hostname)" "$named"
# $MIWIFI_HOSTNAME wins in the advertiser, so it wins in the report.
named="$( ROOT="$sb"; . "$sb/scripts/lib.sh"; MIWIFI_HOSTNAME=MiWiFi-ENV-srv \
  xh_local_miwifi_hostname )"
assert_eq "xh_local_miwifi_hostname honours MIWIFI_HOSTNAME like the advertiser" \
  "MiWiFi-ENV-srv" "$named"
rm -rf "$sb"

# A tree that cannot answer is reported as unknown, not as a name and not as
# the end of the run: the docker and listener sections below this paragraph are
# most of what `xh lan status` is for. Same treatment as the mDNS instance
# section of `xh status` above.
sb="$(miwifi_sandbox MiWiFi-LIVINGROOM-srv)"
rm -f "$sb/lan/mdns_advertise.py"
run env ROOT="$sb" sh -c '. "$ROOT/scripts/lib.sh"; xh_local_miwifi_hostname'
if [ "$ST" -ne 0 ]; then
  pass "xh_local_miwifi_hostname exits non-zero when the module is missing"
else
  fail "xh_local_miwifi_hostname exits non-zero when the module is missing (got 0)"
fi
run "$sb/scripts/lan.sh" status
assert_eq "lan status still exits 0 without lan/mdns_advertise.py" 0 "$ST"
assert_contains "lan status reports the miwifi name as unknown" "$OUT" \
  "verify: name unknown: lan/mdns_advertise.py could not answer"
assert_contains "lan status still reaches its listener section" "$OUT" \
  "udp 54321 / 5353 on this Mac"
rm -rf "$sb"

# ===========================================================================
echo "== lib.sh gates (xh_lan_enabled / xh_gate_open combinations) =="

# Master open, every feature key false: enabled reads true but no feature
# gate opens (the master gate alone is never enough).
sb="$(make_sandbox true)"
( ROOT="$sb"; . "$sb/scripts/lib.sh"
  if xh_lan_enabled; then echo G1; fi
  if xh_gate_open miio_udp_54321; then echo BADFEATURE; else echo G2; fi
) >"$FAKE_BIN/lib.out" 2>&1
LIBOUT="$(cat "$FAKE_BIN/lib.out")"
assert_contains "lib master gate reads open" "$LIBOUT" "G1"
assert_contains "lib feature gate stays closed under open master" "$LIBOUT" "G2"
assert_not_contains "lib feature gate must not open on master alone" "$LIBOUT" "BADFEATURE"

# Master open AND the feature key true: the gate finally opens; a sibling
# gate whose key is still false stays closed.
sed 's/miio_udp_54321: false/miio_udp_54321: true/' "$sb/hub.yaml" >"$sb/hub.yaml.tmp" \
  && mv "$sb/hub.yaml.tmp" "$sb/hub.yaml"
run env ROOT="$sb" sh -c '. "$ROOT/scripts/lib.sh"; xh_gate_open miio_udp_54321'
assert_eq "lib gate opens when master and feature are both true" 0 "$ST"
run env ROOT="$sb" sh -c '. "$ROOT/scripts/lib.sh"; xh_gate_open mdns_miot_central'
assert_eq "lib sibling gate stays closed (exit 1)" 1 "$ST"
rm -rf "$sb"

# Master closed with the feature key true: still closed.
sb="$(make_sandbox false)"
sed 's/miio_udp_54321: false/miio_udp_54321: true/' "$sb/hub.yaml" >"$sb/hub.yaml.tmp" \
  && mv "$sb/hub.yaml.tmp" "$sb/hub.yaml"
run env ROOT="$sb" sh -c '. "$ROOT/scripts/lib.sh"; xh_gate_open miio_udp_54321'
assert_eq "lib closed master overrides a true feature key" 1 "$ST"

# No gate name: the ${1:?} guard aborts non-zero and names the problem.
run env ROOT="$sb" sh -c '. "$ROOT/scripts/lib.sh"; xh_gate_open'
if [ "$ST" -ne 0 ]; then
  pass "lib gate without a name aborts non-zero"
else
  fail "lib gate without a name aborts non-zero (expected non-zero, got 0)"
fi
assert_contains "lib gate-name guard says why" "$OUT" "gate name required"
rm -rf "$sb"

# ---- "closed" and "could not be read" are different statuses ----------------
# Both used to be 1. A closed gate exits 1 because lanplane.enabled() answered
# False; an ImportError leaves python at exit 1 as well, byte for byte, so the
# callers in scripts/lan.sh could not tell them apart and printed the hub.yaml
# sentence for both — a specific claim about a file they had not read. Right by
# coincidence in this checkout, where the key really is false, and wrong in the
# case that matters: an operator who has already set it to true is sent to edit
# a line that already says what the message asks for.
sb="$(make_sandbox false)"
run env ROOT="$sb" sh -c '. "$ROOT/scripts/lib.sh"; xh_lan_enabled'
assert_eq "xh_lan_enabled exits 1 for a gate it read as closed" 1 "$ST"
run env ROOT="$sb" sh -c '. "$ROOT/scripts/lib.sh"; xh_gate_open miio_udp_54321'
assert_eq "xh_gate_open exits 1 for a gate it read as closed" 1 "$ST"
rm -rf "$sb"

sb="$(make_sandbox true)"
run env ROOT="$sb" sh -c '. "$ROOT/scripts/lib.sh"; xh_lan_enabled'
assert_eq "xh_lan_enabled exits 0 for a gate it read as open" 0 "$ST"
rm -rf "$sb"

# lib/lanplane.py gone: 2, and never 1. A tree that cannot answer must not look
# like a tree that answered "false".
sb="$(make_sandbox true)"
rm -f "$sb/lib/lanplane.py"
run_split env ROOT="$sb" sh -c '. "$ROOT/scripts/lib.sh"; xh_lan_enabled'
assert_eq "xh_lan_enabled exits 2 without lib/lanplane.py" 2 "$ST"
run_split env ROOT="$sb" sh -c '. "$ROOT/scripts/lib.sh"; xh_gate_open miio_udp_54321'
assert_eq "xh_gate_open exits 2 without lib/lanplane.py" 2 "$ST"
# And it says nothing at all: the traceback that used to come out of the
# heredoc named a python frame in the middle of whatever the caller was
# printing, and the caller's own line is the one an operator can act on.
assert_eq "xh_gate_open stays silent when it cannot answer" "" "$ERR"
rm -rf "$sb"

# No python3 on PATH: 2 as well, and without the shell's own
# `lib.sh: NNN: python3: not found` — a line number and a binary, saying
# nothing about which gate was withheld.
sb="$(make_sandbox true)"
NOPY_BIN="$(mktemp -d)"
for t in sh cat env; do
  p="$(command -v "$t" 2>/dev/null)" && [ -n "$p" ] && ln -s "$p" "$NOPY_BIN/$t"
done
run_split env ROOT="$sb" PATH="$NOPY_BIN" "$NOPY_BIN/sh" -c \
  '. "$ROOT/scripts/lib.sh"; xh_lan_enabled'
assert_eq "xh_lan_enabled exits 2 without python3" 2 "$ST"
assert_eq "xh_lan_enabled says nothing without python3" "" "$ERR"
run_split env ROOT="$sb" PATH="$NOPY_BIN" "$NOPY_BIN/sh" -c \
  '. "$ROOT/scripts/lib.sh"; xh_local_mdns_instance'
assert_eq "xh_local_mdns_instance fails non-zero without python3" 1 "$ST"
assert_eq "xh_local_mdns_instance says nothing without python3" "" "$ERR"
run_split env ROOT="$sb" PATH="$NOPY_BIN" "$NOPY_BIN/sh" -c \
  '. "$ROOT/scripts/lib.sh"; xh_local_miwifi_hostname'
assert_eq "xh_local_miwifi_hostname fails non-zero without python3" 1 "$ST"
assert_eq "xh_local_miwifi_hostname says nothing without python3" "" "$ERR"

# The reason clause the three call sites in scripts/lan.sh print, so there is
# one copy of the wording and it is keyed on the status rather than assumed.
run env ROOT="$sb" sh -c '. "$ROOT/scripts/lib.sh"; xh_lan_gate_reason 1'
assert_eq "gate reason for 1 names hub.yaml" \
  "lan_plane.enabled is false in hub.yaml" "$OUT"
for st in 2 127 "" bogus; do
  run env ROOT="$sb" sh -c '. "$ROOT/scripts/lib.sh"; xh_lan_gate_reason "$1"' sh "$st"
  assert_contains "gate reason for [$st] does not claim hub.yaml says false" \
    "$OUT" "could not be read"
done
rm -rf "$NOPY_BIN" "$sb"

# ---- and the sentence xh lan actually prints --------------------------------
# The three refusals are exit 3 either way; what changes is which reason they
# give. A closed gate still names hub.yaml, and a gate that was not read says so
# instead of naming a key it never looked at.
sb="$(make_sandbox false)"
for sub in start discover; do
  run_split env ROOT="$sb" XH_OFFLINE=1 sh "$sb/scripts/lan.sh" "$sub"
  assert_eq "lan $sub refuses a closed gate with exit 3" 3 "$ST"
  assert_contains "lan $sub names hub.yaml for a gate it read" "$ERR" \
    "lan_plane.enabled is false in hub.yaml"
done
run_split env ROOT="$sb" XH_OFFLINE=1 sh "$sb/scripts/lan.sh" probe 192.168.1.9
assert_eq "lan probe refuses a closed gate with exit 3" 3 "$ST"
assert_contains "lan probe names hub.yaml for a gate it read" "$ERR" \
  "lan_plane.enabled is false in hub.yaml"

rm -f "$sb/lib/lanplane.py"
for sub in start discover; do
  run_split env ROOT="$sb" XH_OFFLINE=1 sh "$sb/scripts/lan.sh" "$sub"
  assert_eq "lan $sub still refuses with exit 3 when the gate is unreadable" 3 "$ST"
  assert_contains "lan $sub says the gate could not be read" "$ERR" "could not be read"
  assert_not_contains "lan $sub does not claim hub.yaml says false" "$ERR" \
    "is false in hub.yaml"
done
run_split env ROOT="$sb" XH_OFFLINE=1 sh "$sb/scripts/lan.sh" probe 192.168.1.9
assert_eq "lan probe still refuses with exit 3 when the gate is unreadable" 3 "$ST"
assert_contains "lan probe says the gate could not be read" "$ERR" "could not be read"
assert_not_contains "lan probe does not claim hub.yaml says false" "$ERR" \
  "is false in hub.yaml"
rm -rf "$sb"

# ===========================================================================
echo "== lib.sh xh_refuse_production (host leg + stderr discipline) =="

sb="$(make_sandbox false)"

# Production host: refused with exit 3; the reason goes to stderr only.
run_split env ROOT="$sb" sh -c '. "$ROOT/scripts/lib.sh"; xh_refuse_production "" 192.168.1.202 0'
assert_eq "refuse prod host exit 3" 3 "$ST"
assert_contains "refuse prod host names it on stderr" "$ERR" "refusing production host 192.168.1.202"
assert_eq "refuse prod host keeps stdout empty" "" "$OUT"

# The DID leg keeps the same stderr discipline.
run_split env ROOT="$sb" sh -c '. "$ROOT/scripts/lib.sh"; xh_refuse_production 100000001 "" 0'
assert_eq "refuse prod DID exit 3" 3 "$ST"
assert_contains "refuse prod DID names it on stderr" "$ERR" "refusing production DID 100000001"
assert_eq "refuse prod DID keeps stdout empty" "" "$OUT"

# allow=1 overrides the host leg too, silently.
run_split env ROOT="$sb" sh -c '. "$ROOT/scripts/lib.sh"; xh_refuse_production "" 192.168.1.202 1'
assert_eq "refuse prod host allow=1 passes" 0 "$ST"
assert_eq "refuse prod host allow=1 stays silent" "" "$ERR"

# A non-production host and the all-empty call both pass.
run env ROOT="$sb" sh -c '. "$ROOT/scripts/lib.sh"; xh_refuse_production "" 10.0.0.5 0'
assert_eq "refuse non-prod host passes" 0 "$ST"
run env ROOT="$sb" sh -c '. "$ROOT/scripts/lib.sh"; xh_refuse_production "" "" 0'
assert_eq "refuse with empty did+host passes" 0 "$ST"

run_split env ROOT="$sb" sh -c '. "$ROOT/scripts/lib.sh"; xh_refuse_production "" "" 0 02:00:00:00:02:02'
assert_eq "refuse prod MAC exit 3" 3 "$ST"
assert_contains "refuse prod MAC names it on stderr" "$ERR" "refusing production MAC 02:00:00:00:02:02"
assert_eq "refuse prod MAC keeps stdout empty" "" "$OUT"
for alias_mac in "02-00-00-00-02-02" "020000000202" " 02:00:00:00:02:02 "; do
  run env ROOT="$sb" sh -c     '. "$ROOT/scripts/lib.sh"; xh_refuse_production "" "" 0 "$1"' _ "$alias_mac"
  assert_eq "refuse aliased prod MAC '$alias_mac'" 3 "$ST"
done
run env ROOT="$sb" sh -c '. "$ROOT/scripts/lib.sh"; xh_refuse_production "" "" 0 aa:bb:cc:dd:ee:ff'
assert_eq "refuse non-prod MAC passes" 0 "$ST"
run_split env ROOT="$sb" sh -c '. "$ROOT/scripts/lib.sh"; xh_refuse_production "" "" 0 "" XiaoQiang'
assert_eq "refuse XiaoQiang displayName exit 3" 3 "$ST"
assert_contains "refuse XiaoQiang names it on stderr" "$ERR" "refusing production hostname XiaoQiang"
run env ROOT="$sb" sh -c '. "$ROOT/scripts/lib.sh"; xh_refuse_production "" "" 0 "" XiaomiHub_Local'
assert_eq "refuse non-prod displayName passes" 0 "$ST"

# Alias spellings. activate-identity.sh promotes identity/incoming with
# `cp -a`, never through IdentityStore, so this helper is the only guard on
# that path — and a string compare let every one of these through even
# though response_dinfo()/inet_aton() resolve them to production.
for alias_did in "+100000001" "0100000001" "100_000_001" " 100000001 "; do
  run env ROOT="$sb" sh -c \
    '. "$ROOT/scripts/lib.sh"; xh_refuse_production "$1" "" 0' _ "$alias_did"
  assert_eq "refuse aliased prod DID '$alias_did'" 3 "$ST"
done
for alias_host in "192.168.001.202" "0xc0.0xa8.0x1.0xca" "0300.0250.01.0312" \
                  "3232235978" "192.168.1.202." "192.168.1.202:80" "[192.168.1.202]"; do
  run env ROOT="$sb" sh -c \
    '. "$ROOT/scripts/lib.sh"; xh_refuse_production "" "$1" 0' _ "$alias_host"
  assert_eq "refuse aliased prod host '$alias_host'" 3 "$ST"
done

# Near misses still pass: the normalization must not swallow real identities.
for other_did in 100000002 1000000010 111; do
  run env ROOT="$sb" sh -c \
    '. "$ROOT/scripts/lib.sh"; xh_refuse_production "$1" "" 0' _ "$other_did"
  assert_eq "non-prod DID '$other_did' passes" 0 "$ST"
done
for other_host in 192.168.1.203 192.168.2.202 10.0.0.5; do
  run env ROOT="$sb" sh -c \
    '. "$ROOT/scripts/lib.sh"; xh_refuse_production "" "$1" 0' _ "$other_host"
  assert_eq "non-prod host '$other_host' passes" 0 "$ST"
done

# Fails closed. Without python3 the old helper compared against an empty
# production DID and passed everything; now it refuses and says why.
NOPY_BIN="$(mktemp -d)"
for t in sh cat env; do
  p="$(command -v "$t" 2>/dev/null)" && [ -n "$p" ] && ln -s "$p" "$NOPY_BIN/$t"
done
run_split env ROOT="$sb" PATH="$NOPY_BIN" "$NOPY_BIN/sh" -c \
  '. "$ROOT/scripts/lib.sh"; xh_refuse_production 111 "" 0'
assert_eq "refuse fails closed without python3" 3 "$ST"
assert_contains "refuse says why it could not check" "$ERR" "refusing"

# Same when lib/ cannot answer at all.
brk="$(mktemp -d)"; mkdir -p "$brk/lib"
run_split env ROOT="$brk" sh -c '. '"$sb"'/scripts/lib.sh; xh_refuse_production 111 "" 0'
assert_eq "refuse fails closed without lib/identity_store.py" 3 "$ST"
assert_contains "refuse names the check it could not run" "$ERR" \
  "cannot check the identity against production"
rm -rf "$NOPY_BIN" "$brk"

# --allow-production still overrides, and stays silent doing it.
run_split env ROOT="$sb" sh -c '. "$ROOT/scripts/lib.sh"; xh_refuse_production "+100000001" "" 1'
assert_eq "allow=1 overrides an aliased prod DID" 0 "$ST"
assert_eq "allow=1 stays silent for an alias" "" "$ERR"
rm -rf "$sb"

# ===========================================================================
echo "== lib.sh dinfo helpers (missing/garbage/odd-path inputs) =="

sb="$(make_sandbox false)"

# Missing file and empty path: print nothing, exit 0 (callers rely on this
# to mean "no identity" rather than a crash).
run env ROOT="$sb" sh -c '. "$ROOT/scripts/lib.sh"; xh_dinfo_did "$ROOT/identity/current/dinfo.json"'
assert_eq "dinfo_did missing file exit 0" 0 "$ST"
assert_eq "dinfo_did missing file prints nothing" "" "$OUT"
run env ROOT="$sb" sh -c '. "$ROOT/scripts/lib.sh"; xh_dinfo_did ""'
assert_eq "dinfo_did empty path exit 0" 0 "$ST"
assert_eq "dinfo_did empty path prints nothing" "" "$OUT"
run env ROOT="$sb" sh -c '. "$ROOT/scripts/lib.sh"; xh_dinfo_source_host ""'
assert_eq "dinfo_source_host empty path exit 0" 0 "$ST"

# Garbage JSON: swallowed, nothing printed, exit 0.
printf 'not json at all {{{' >"$sb/identity/current/dinfo.json"
run env ROOT="$sb" sh -c '. "$ROOT/scripts/lib.sh"; xh_dinfo_did "$ROOT/identity/current/dinfo.json"'
assert_eq "dinfo_did garbage JSON exit 0" 0 "$ST"
assert_eq "dinfo_did garbage JSON prints nothing" "" "$OUT"
run env ROOT="$sb" sh -c '. "$ROOT/scripts/lib.sh"; xh_dinfo_source_host "$ROOT/identity/current/dinfo.json"'
assert_eq "dinfo_source_host garbage JSON exit 0" 0 "$ST"
assert_eq "dinfo_source_host garbage JSON prints nothing" "" "$OUT"

# Field absent or JSON null: empty output either way.
printf '{"model": "xiaomi.router.rd08"}' >"$sb/identity/current/dinfo.json"
run env ROOT="$sb" sh -c '. "$ROOT/scripts/lib.sh"; xh_dinfo_did "$ROOT/identity/current/dinfo.json"'
assert_eq "dinfo_did absent field prints nothing" "" "$OUT"
printf '{"did": null, "source_host": null}' >"$sb/identity/current/dinfo.json"
run env ROOT="$sb" sh -c '. "$ROOT/scripts/lib.sh"; xh_dinfo_did "$ROOT/identity/current/dinfo.json"'
assert_eq "dinfo_did null field prints nothing" "" "$OUT"
run env ROOT="$sb" sh -c '. "$ROOT/scripts/lib.sh"; xh_dinfo_source_host "$ROOT/identity/current/dinfo.json"'
assert_eq "dinfo_source_host null field prints nothing" "" "$OUT"

# Numeric did (real dumps carry did as a number): printed as-is.
printf '{"did": 998877}' >"$sb/identity/current/dinfo.json"
run env ROOT="$sb" sh -c '. "$ROOT/scripts/lib.sh"; xh_dinfo_did "$ROOT/identity/current/dinfo.json"'
assert_eq "dinfo_did numeric did prints the number" "998877" "$OUT"

# A path with spaces and a literal $: handed over via the environment, so it
# is never shell-interpolated into python code.
odd="$sb/id dir with \$paces"
write_dinfo "$odd" 424242 10.9.8.7
run env ROOT="$sb" ODD="$odd" sh -c '. "$ROOT/scripts/lib.sh"; xh_dinfo_did "$ODD/dinfo.json"'
assert_eq "dinfo_did odd path reads did" "424242" "$OUT"
run env ROOT="$sb" ODD="$odd" sh -c '. "$ROOT/scripts/lib.sh"; xh_dinfo_source_host "$ODD/dinfo.json"'
assert_eq "dinfo_source_host odd path reads host" "10.9.8.7" "$OUT"
rm -rf "$sb"

# ===========================================================================
echo "== lib.sh xh_stop_lan (idempotent teardown, never composes up) =="

sb="$(make_sandbox false)"

# Happy path (fake docker): exit 0, silent, drops the arm flag, SIGUSR1s
# sidecar, force-rms leftover names, never docker-stops luci, never `up`.
mkdir -p "$sb/data/local"
touch "$sb/data/local/lan-armed"
reset_docker_marker
run env ROOT="$sb" sh -c '. "$ROOT/scripts/lib.sh"; xh_stop_lan'
assert_eq "stop_lan exit 0" 0 "$ST"
assert_eq "stop_lan is silent" "" "$OUT"
CALLS="$(cat "$DOCKER_MARKER")"
assert_contains "stop_lan SIGUSR1s sidecar" "$CALLS" "kill -s USR1 xiaomihub_sidecar"
assert_contains "stop_lan force-removes leftover container names" "$CALLS" \
  "rm -f xiaomihub_lan xiaomihub_miio_lan xiaomihub_mdns"
assert_not_contains "stop_lan never docker-stops sidecar" "$CALLS" "stop sidecar"
assert_not_contains "stop_lan never docker-stops the luci container" "$CALLS" \
  "stop xiaomihub_sidecar"
assert_not_contains "stop_lan never uses profile lan" "$CALLS" "--profile lan"
if [ -f "$sb/data/local/lan-armed" ]; then
  fail "stop_lan should remove data/local/lan-armed"
else
  pass "stop_lan removes the arm flag"
fi
if docker_up_called; then
  fail "stop_lan must never compose up"
else
  pass "stop_lan never composed up"
fi

# Every docker call fails (containers gone / daemon down): still a silent 0.
FAILING_BIN="$(mktemp -d)"
cat >"$FAILING_BIN/docker" <<'EOF'
#!/bin/sh
echo "Cannot connect to the Docker daemon" >&2
exit 1
EOF
chmod +x "$FAILING_BIN/docker"
run env PATH="$FAILING_BIN:$PATH" ROOT="$sb" sh -c '. "$ROOT/scripts/lib.sh"; xh_stop_lan'
assert_eq "stop_lan exit 0 when docker fails" 0 "$ST"
assert_eq "stop_lan stays silent when docker fails" "" "$OUT"
rm -rf "$FAILING_BIN"

# docker absent from PATH entirely: still a silent, idempotent 0.
NODOCKER_BIN="$(mktemp -d)"
p="$(command -v sh)" && ln -s "$p" "$NODOCKER_BIN/sh"
run env PATH="$NODOCKER_BIN" ROOT="$sb" sh -c '. "$ROOT/scripts/lib.sh"; xh_stop_lan'
assert_eq "stop_lan exit 0 without docker" 0 "$ST"
assert_eq "stop_lan stays silent without docker" "" "$OUT"
rm -rf "$NODOCKER_BIN" "$sb"

# ===========================================================================
echo "== xh dispatcher =="

sb="$(make_sandbox false)"
run "$sb/scripts/xh"
assert_eq "xh with no args prints usage exit 0" 0 "$ST"
assert_contains "xh usage mentions lan" "$OUT" "lan"

run "$sb/scripts/xh" --help
assert_eq "xh --help exit 0" 0 "$ST"

# help and -h are the same plain-shell path: usage on stdout, exit 0.
for arg in help -h; do
  run_split "$sb/scripts/xh" "$arg"
  assert_eq "xh $arg exit 0" 0 "$ST"
  assert_contains "xh $arg prints usage on stdout" "$OUT" "usage: xh"
  assert_contains "xh $arg usage mentions mesh" "$OUT" "mesh"
  assert_eq "xh $arg keeps stderr empty" "" "$ERR"
done

# Unknown command: usage goes to stderr only, exit 2, stdout stays empty,
# and nothing is dispatched (no compose up).
reset_docker_marker
run_split "$sb/scripts/xh" totally-bogus
assert_eq "xh bad command exit 2" 2 "$ST"
assert_contains "xh bad command prints usage on stderr" "$ERR" "usage: xh"
assert_eq "xh bad command keeps stdout empty" "" "$OUT"
if docker_up_called; then
  fail "xh bad command must not compose up"
else
  pass "xh bad command did not compose up"
fi

# xh mesh help (-h/--help/help): plain-shell usage on stdout, exit 0, and
# never reaches python (mesh.meshctl / mesh_role would fail loudly offline).
for arg in help -h --help; do
  run_split "$sb/scripts/xh" mesh "$arg"
  assert_eq "xh mesh $arg exit 0" 0 "$ST"
  assert_contains "xh mesh $arg prints the mesh usage" "$OUT" "usage: xh mesh [detect|join|serve|up|stop|observe|mqtt]"
  assert_contains "xh mesh $arg describes mesh RE vs standalone hub" "$OUT" "Standalone hub"
  assert_eq "xh mesh $arg keeps stderr empty" "" "$ERR"
done

# xh bind -h/--help/help forwards to miio_bind_local.sh's plain-shell usage:
# stdout, exit 0, stderr empty, and nothing is persisted or composed up.
reset_docker_marker
for arg in -h --help help; do
  run_split "$sb/scripts/xh" bind "$arg"
  assert_eq "xh bind $arg exit 0" 0 "$ST"
  assert_contains "xh bind $arg prints the bind usage" "$OUT" "usage:"
  assert_contains "xh bind $arg usage names --bind-key" "$OUT" "--bind-key"
  assert_eq "xh bind $arg keeps stderr empty" "" "$ERR"
done
if [ -e "$sb/identity/current/secrets.json" ]; then
  fail "xh bind help must not write secrets.json"
else
  pass "xh bind help persisted nothing"
fi
if docker_up_called; then
  fail "xh bind help must not compose up"
else
  pass "xh bind help did not compose up"
fi

# xh bind-cloud -h/--help/help: plain-shell usage, exit 0, no persist, no compose.
reset_docker_marker
for arg in -h --help help; do
  run_split "$sb/scripts/xh" bind-cloud "$arg"
  assert_eq "xh bind-cloud $arg exit 0" 0 "$ST"
  assert_contains "xh bind-cloud $arg prints the bind usage" "$OUT" "usage:"
  assert_contains "xh bind-cloud $arg usage names --bind-key" "$OUT" "--bind-key"
  assert_eq "xh bind-cloud $arg keeps stderr empty" "" "$ERR"
done
if [ -e "$sb/identity/current/secrets.json" ]; then
  fail "xh bind-cloud help must not write secrets.json"
else
  pass "xh bind-cloud help persisted nothing"
fi
if docker_up_called; then
  fail "xh bind-cloud help must not compose up"
else
  pass "xh bind-cloud help did not compose up"
fi
run_split "$sb/scripts/xh" bind-cloud --bogus-flag
assert_eq "xh bind-cloud unknown argument exit 2" 2 "$ST"
assert_contains "xh bind-cloud unknown argument named on stderr" "$ERR" "unknown argument '--bogus-flag'"
assert_eq "xh bind-cloud unknown argument keeps stdout empty" "" "$OUT"

# xh luci / xh identity -h/--help/help forward to the scripts' plain-shell
# usage: stdout, exit 0, stderr empty, and the start default (compose up)
# is never reached.
reset_docker_marker
for cmdname in luci identity; do
  for arg in -h --help help; do
    run_split "$sb/scripts/xh" "$cmdname" "$arg"
    assert_eq "xh $cmdname $arg exit 0" 0 "$ST"
    assert_contains "xh $cmdname $arg prints usage on stdout" "$OUT" "usage:"
    assert_eq "xh $cmdname $arg keeps stderr empty" "" "$ERR"
  done
done
if docker_up_called; then
  fail "xh luci/identity help must not compose up"
else
  pass "xh luci/identity help did not compose up"
fi

# xh ip -h/--help/help forwards to lan-ip.sh's plain-shell usage: stdout,
# exit 0, stderr empty, and nothing is dispatched (no compose up, no NIC
# preflight — the help path must not even require python3 or ifconfig/ip).
reset_docker_marker
for arg in -h --help help; do
  run_split "$sb/scripts/xh" ip "$arg"
  assert_eq "xh ip $arg exit 0" 0 "$ST"
  assert_contains "xh ip $arg prints the lan-ip usage" "$OUT" "up|down|status"
  assert_eq "xh ip $arg keeps stderr empty" "" "$ERR"
done
if docker_up_called; then
  fail "xh ip help must not compose up"
else
  pass "xh ip help did not compose up"
fi

# xh mesh with an unknown subcommand: usage on stderr only, exit 2, stdout
# stays empty and nothing is composed up.
reset_docker_marker
run_split "$sb/scripts/xh" mesh totally-bogus
assert_eq "xh mesh bad subcommand exit 2" 2 "$ST"
assert_contains "xh mesh bad subcommand prints usage on stderr" "$ERR" "usage: xh mesh [detect|join|serve|up|stop|observe|mqtt]"
assert_eq "xh mesh bad subcommand keeps stdout empty" "" "$OUT"
if docker_up_called; then
  fail "xh mesh bad subcommand must not compose up"
else
  pass "xh mesh bad subcommand did not compose up"
fi

# xh lan -h/--help/help forwards to lan.sh's plain-shell usage: stdout,
# exit 0, stderr empty, and nothing is composed up.
reset_docker_marker
for arg in -h --help help; do
  run_split "$sb/scripts/xh" lan "$arg"
  assert_eq "xh lan $arg exit 0" 0 "$ST"
  assert_contains "xh lan $arg prints the lan usage" "$OUT" "usage: xh lan"
  assert_eq "xh lan $arg keeps stderr empty" "" "$ERR"
done
if docker_up_called; then
  fail "xh lan help must not compose up"
else
  pass "xh lan help did not compose up"
fi

# xh role / xh status -h/--help/help forward to the scripts' plain-shell
# usage: stdout, exit 0, stderr empty, and nothing is composed up (status
# help must never fall through to the full status run, role help must never
# dispatch a real subcommand into python).
reset_docker_marker
for arg in -h --help help; do
  run_split "$sb/scripts/xh" role "$arg"
  assert_eq "xh role $arg exit 0" 0 "$ST"
  assert_contains "xh role $arg prints usage on stdout" "$OUT" "usage:"
  assert_contains "xh role $arg documents exit codes" "$OUT" "exit codes"
  assert_eq "xh role $arg keeps stderr empty" "" "$ERR"

  run_split "$sb/scripts/xh" status "$arg"
  assert_eq "xh status $arg exit 0" 0 "$ST"
  assert_contains "xh status $arg prints usage on stdout" "$OUT" "usage: xh status"
  assert_not_contains "xh status $arg never runs the full status" "$OUT" "== compose"
  assert_eq "xh status $arg keeps stderr empty" "" "$ERR"
done
if docker_up_called; then
  fail "xh role/status help must not compose up"
else
  pass "xh role/status help did not compose up"
fi

# xh role/status help stays plain shell through the dispatcher too: it must
# answer without python3 or docker on PATH (xh + role.sh/status.sh only need
# dirname and cat ahead of their help paths).
NOPY_BIN="$(mktemp -d)"
for t in dirname cat; do
  p="$(command -v "$t" 2>/dev/null)" && [ -n "$p" ] && ln -s "$p" "$NOPY_BIN/$t"
done
run env PATH="$NOPY_BIN" "$sb/scripts/xh" role -h
assert_eq "xh role -h still exit 0 without python3/docker" 0 "$ST"
run env PATH="$NOPY_BIN" "$sb/scripts/xh" status -h
assert_eq "xh status -h still exit 0 without python3/docker" 0 "$ST"
assert_contains "xh status -h (bare PATH) still prints usage" "$OUT" "usage: xh status"
rm -rf "$NOPY_BIN"

# xh detect / devices / peers -h/--help/help: the three python-backed commands.
# These are the ones that used to leave the host to answer a help request:
# `xh devices help` fell through lan.sh to lib/device_list.py, which ignores
# words it does not know and probed production.host over HTTP before printing an
# empty device list. Help must now be plain-shell usage on stdout, exit 0.
reset_docker_marker
for arg in -h --help help; do
  run_split "$sb/scripts/xh" detect "$arg"
  assert_eq "xh detect $arg exit 0" 0 "$ST"
  assert_contains "xh detect $arg prints the detect usage" "$OUT" "usage: xh detect"
  assert_contains "xh detect $arg documents exit codes" "$OUT" "exit codes"
  assert_eq "xh detect $arg keeps stderr empty" "" "$ERR"

  run_split "$sb/scripts/xh" devices "$arg"
  assert_eq "xh devices $arg exit 0" 0 "$ST"
  assert_contains "xh devices $arg prints the devices usage" "$OUT" "usage: xh devices"
  assert_contains "xh devices $arg usage names --scan" "$OUT" "--scan"
  assert_eq "xh devices $arg keeps stderr empty" "" "$ERR"
  # The tell that help reached device_list.py: it prints a JSON device list.
  assert_not_contains "xh devices $arg never prints a device list" "$OUT" "\"devices\""

  run_split "$sb/scripts/xh" peers "$arg"
  assert_eq "xh peers $arg exit 0" 0 "$ST"
  assert_contains "xh peers $arg prints the peers usage" "$OUT" "usage: xh peers"
  assert_contains "xh peers $arg documents exit codes" "$OUT" "exit codes"
  assert_eq "xh peers $arg keeps stderr empty" "" "$ERR"
  # The tell that help reached peers.py's probe: a "checks" object.
  assert_not_contains "xh peers $arg never prints probe checks" "$OUT" "\"checks\""
done
if docker_up_called; then
  fail "xh detect/devices/peers help must not compose up"
else
  pass "xh detect/devices/peers help did not compose up"
fi

# ... and they must not even start python. A python3 that records its argv and
# exits 90 proves the help path is answered entirely in shell: nothing can
# probe a host, read hub.yaml, or import a module that is not there.
PYSPY_BIN="$(mktemp -d)"
PYSPY_CALLS="$PYSPY_BIN/python3.calls"
: >"$PYSPY_CALLS"
cat >"$PYSPY_BIN/python3" <<EOF
#!/bin/sh
echo "\$*" >>"$PYSPY_CALLS"
exit 90
EOF
chmod +x "$PYSPY_BIN/python3"
for cmdname in detect devices peers; do
  for arg in -h --help help; do
    run_split env PATH="$PYSPY_BIN:$PATH" "$sb/scripts/xh" "$cmdname" "$arg"
    assert_eq "xh $cmdname $arg exit 0 with python3 booby-trapped" 0 "$ST"
    assert_contains "xh $cmdname $arg still prints usage" "$OUT" "usage: xh $cmdname"
  done
done
if [ -s "$PYSPY_CALLS" ]; then
  fail "xh detect/devices/peers help must not invoke python3 (got: $(cat "$PYSPY_CALLS"))"
else
  pass "xh detect/devices/peers help never invoked python3"
fi
# The same three still dispatch into python for a real (non-help) run, so the
# interception above is help-only and did not disable the commands.
for cmdname in detect devices peers; do
  run env PATH="$PYSPY_BIN:$PATH" "$sb/scripts/xh" "$cmdname"
  assert_eq "xh $cmdname (no args) still dispatches to python3" 90 "$ST"
done
rm -rf "$PYSPY_BIN"

# Help for all three also survives a bare PATH: xh needs only dirname + cat
# ahead of its usage blocks, so a machine without python3 can still read them.
NOPY_BIN="$(mktemp -d)"
for t in dirname cat; do
  p="$(command -v "$t" 2>/dev/null)" && [ -n "$p" ] && ln -s "$p" "$NOPY_BIN/$t"
done
for cmdname in detect devices peers; do
  run env PATH="$NOPY_BIN" "$sb/scripts/xh" "$cmdname" -h
  assert_eq "xh $cmdname -h exit 0 without python3/docker" 0 "$ST"
  assert_contains "xh $cmdname -h (bare PATH) prints usage" "$OUT" "usage: xh $cmdname"
done

# A *real* run of the same commands on that PATH is where the shell used to
# answer for the script. `xh peers` printed
#
#     scripts/xh: 187: exec: python3: not found
#
# and `xh mesh join` the same thing with a different line number — a line and a
# binary, naming neither the command nor whether anything left the box. These
# four dial production.host or mutate the live WHC mesh, so "did it run?" is the
# only question a failed run has to answer, and the shell's message is the one
# form of it an operator cannot act on.
#
# Every other entry point already answers by name: scripts/status.sh ("nothing
# was probed"), scripts/role.sh ("'$sub' needs it"), scripts/lan-ip.sh
# ("nothing was changed"), scripts/luci-shim.sh login, miio_bind_local.sh,
# activate-identity.sh. 127 is the status all of them use, which is also what
# the shell happened to return here — so the status is pinned as unchanged and
# the message is what this checks.
for spec in \
  "peers:no check was run" \
  "detect:nothing was probed" \
  "devices:nothing was queried"
do
  cmdname="${spec%%:*}"
  said="${spec#*:}"
  run_split env PATH="$NOPY_BIN" "$sb/scripts/xh" "$cmdname"
  assert_eq "xh $cmdname without python3 is exit 127" 127 "$ST"
  assert_contains "xh $cmdname names itself and python3" "$ERR" \
    "python3 not found on PATH"
  assert_contains "xh $cmdname says what did not happen" "$ERR" "$said"
  assert_not_contains "xh $cmdname does not leak the shell's own error" "$ERR" \
    "python3: not found"
  assert_eq "xh $cmdname keeps stdout empty when it refuses" "" "$OUT"
done

# `xh mesh detect` and `xh mesh join` reach python through the mesh subcommand
# rather than the top-level dispatch, so they are their own two call sites.
# join is the one command in scripts/xh that mutates the live WHC mesh:
# lib/mesh_role.py spells its own refusals "join was not attempted" precisely so
# a caller knows, and the shell's "not found" replaced that with silence.
run_split env PATH="$NOPY_BIN" "$sb/scripts/xh" mesh detect
assert_eq "xh mesh detect without python3 is exit 127" 127 "$ST"
assert_contains "xh mesh detect says nothing was probed" "$ERR" "nothing was probed"
assert_not_contains "xh mesh detect does not leak the shell's own error" "$ERR" \
  "python3: not found"

run_split env PATH="$NOPY_BIN" "$sb/scripts/xh" mesh join
assert_eq "xh mesh join without python3 is exit 127" 127 "$ST"
assert_contains "xh mesh join says the join was not attempted" "$ERR" \
  "join was not attempted"
assert_contains "xh mesh join says no state was written" "$ERR" \
  "no state was written"
assert_not_contains "xh mesh join does not leak the shell's own error" "$ERR" \
  "python3: not found"
assert_eq "xh mesh join keeps stdout empty when it refuses" "" "$OUT"

# The two lan.sh subcommands that reach python are the same gap one file down.
# `probe` matters most: its three loopback spellings skip the gate entirely
# (xh_probe_loopback / the literal set in lan.sh), so the preflight beside the
# call is the only thing between them and the shell's message — and a probe has
# to say whether a hello went out.
run_split env PATH="$NOPY_BIN" "$sb/scripts/xh" lan probe 127.0.0.1
assert_eq "xh lan probe 127.0.0.1 without python3 is exit 127" 127 "$ST"
assert_contains "lan probe says no hello was sent" "$ERR" "no hello was sent"
assert_contains "lan probe names the target it did not send to" "$ERR" "127.0.0.1"
assert_not_contains "lan probe does not leak the shell's own error" "$ERR" \
  "python3: not found"
assert_eq "lan probe keeps stdout empty when it refuses" "" "$OUT"

# A LAN target is still the gate's refusal and still exit 3: the preflight sits
# after the gate for the reason `lan start` puts its docker check there, so a
# closed (or unreadable) gate outranks a missing interpreter.
run_split env PATH="$NOPY_BIN" "$sb/scripts/xh" lan probe 10.0.0.5
assert_eq "a LAN probe target without python3 stays the gate's exit 3" 3 "$ST"
assert_contains "and stays the gate's refusal" "$ERR" "refusing miio probe of 10.0.0.5"

# `xh lan devices` is the same command as `xh devices`, so it refuses with the
# same words from the same place.
run_split env PATH="$NOPY_BIN" "$sb/scripts/xh" lan devices --offline
assert_eq "xh lan devices without python3 is exit 127" 127 "$ST"
assert_contains "xh lan devices says nothing was queried" "$ERR" "nothing was queried"

# ...and a usage error is still a usage error, decided before the preflight:
# a typo must not be reported as a missing interpreter (the ordering
# scripts/lan.sh `start` documents for its own two checks).
run_split env PATH="$NOPY_BIN" "$sb/scripts/xh" devices --bogus
assert_eq "a devices typo without python3 is still exit 2" 2 "$ST"
assert_contains "and is still named as an unknown argument" "$ERR" "unknown argument"
assert_not_contains "a devices typo is not blamed on python3" "$ERR" \
  "python3 not found"
rm -rf "$NOPY_BIN"

# The preflight must not become a second way to skip the work: with python3 on
# PATH all six still dispatch. A python3 that records its argv and exits 90
# shows the call happened and shows which script was handed over.
PYSPY_BIN="$(mktemp -d)"
PYSPY_CALLS="$PYSPY_BIN/python3.calls"
: >"$PYSPY_CALLS"
cat >"$PYSPY_BIN/python3" <<EOF
#!/bin/sh
echo "\$*" >>"$PYSPY_CALLS"
exit 90
EOF
chmod +x "$PYSPY_BIN/python3"
for spec in "peers:peers.py" "detect:mesh.meshctl" "devices:device_list.py" \
            "mesh detect:mesh.meshctl" "mesh join:mesh_role.py" \
            "lan probe 127.0.0.1:miio_probe.py"
do
  cmdname="${spec%:*}"
  wanted="${spec##*:}"
  : >"$PYSPY_CALLS"
  # shellcheck disable=SC2086  # cmdname is a deliberate multi-word command
  run env PATH="$PYSPY_BIN:$PATH" "$sb/scripts/xh" $cmdname
  assert_eq "xh $cmdname still reaches python3 when it is present" 90 "$ST"
  assert_contains "xh $cmdname handed $wanted to python3" \
    "$(cat "$PYSPY_CALLS")" "$wanted"
done
rm -rf "$PYSPY_BIN"

# xh devices with an argument it does not know: a usage error that reaches no
# host. `xh devices --bogus` used to fall through lan.sh into
# lib/device_list.py, which ignored the word and probed production.host over
# HTTP before printing an empty list. Only help was ever answered in shell, so
# the check has to live in device_list.py's own argument parsing.
#
# Zero-HTTP is asserted with a tripwire rather than inferred: a sitecustomize.py
# on PYTHONPATH replaces urllib.request.urlopen with one that appends the URL to
# a file and raises, so a probe is recorded and no packet leaves the machine.
# The sandbox also pins production.host to loopback, so a tripwire that failed
# to load could still only reach this host.
TRIP_BIN="$(mktemp -d)"
TRIP_CALLS="$TRIP_BIN/http.calls"
cat >"$TRIP_BIN/sitecustomize.py" <<'EOF'
import os
import urllib.error
import urllib.request

_log = os.environ["XH_HTTP_TRIPWIRE"]


def _blocked(req, *_a, **_k):
    with open(_log, "a", encoding="utf-8") as fh:
        fh.write(getattr(req, "full_url", str(req)) + "\n")
    raise urllib.error.URLError("blocked by the offline test tripwire")


urllib.request.urlopen = _blocked
EOF

sb_dev="$(make_sandbox false 127.0.0.1)"
# run_devices <args...>: run through the dispatcher with the tripwire armed.
run_devices() {
  : >"$TRIP_CALLS"
  run_split env PYTHONPATH="$TRIP_BIN" XH_HTTP_TRIPWIRE="$TRIP_CALLS" XQ_STOK= \
    "$sb_dev/scripts/xh" devices "$@"
}
http_attempted() { [ -s "$TRIP_CALLS" ]; }

# Control: a real run still queries the configured host, and the tripwire sees
# it. Without this, "no HTTP" below could just mean the tripwire never loaded.
run_devices
assert_eq "xh devices (no args) exit 0" 0 "$ST"
assert_contains "xh devices (no args) prints a device list" "$OUT" "\"devices\""
if http_attempted; then
  pass "xh devices (no args) queried the configured host (tripwire is live)"
else
  fail "xh devices (no args) should query production.host — tripwire not loaded?"
fi
assert_contains "xh devices queried only the sandbox loopback host" \
  "$(cat "$TRIP_CALLS")" "http://127.0.0.1/"

# Unknown flags, stray words, a flag missing its value, and abbreviations are
# all usage errors: exit 2, usage on stderr, empty stdout, and zero HTTP.
for arg in --bogus -x totally-bogus --host --stok --hos --sca; do
  run_devices "$arg"
  assert_eq "xh devices $arg exit 2" 2 "$ST"
  assert_eq "xh devices $arg keeps stdout empty" "" "$OUT"
  assert_contains "xh devices $arg prints usage on stderr" "$ERR" "usage: xh devices"
  assert_not_contains "xh devices $arg has no traceback" "$ERR" "Traceback"
  if http_attempted; then
    fail "xh devices $arg must not query any host (got: $(cat "$TRIP_CALLS"))"
  else
    pass "xh devices $arg queried no host"
  fi
done

# An unknown flag mixed into otherwise-valid ones is refused the same way.
run_devices --scan --host 127.0.0.1 --bogus
assert_eq "xh devices unknown flag among valid ones exit 2" 2 "$ST"
assert_contains "xh devices mixed unknown flag prints usage" "$ERR" "usage: xh devices"
if http_attempted; then
  fail "xh devices with a mixed unknown flag must not query any host"
else
  pass "xh devices with a mixed unknown flag queried no host"
fi

# The same guard applies to the longer spelling that skips the xh devices case.
: >"$TRIP_CALLS"
run_split env PYTHONPATH="$TRIP_BIN" XH_HTTP_TRIPWIRE="$TRIP_CALLS" XQ_STOK= \
  "$sb_dev/scripts/xh" lan devices --bogus
assert_eq "xh lan devices --bogus exit 2" 2 "$ST"
assert_contains "xh lan devices --bogus prints usage on stderr" "$ERR" "usage: xh devices"
if http_attempted; then
  fail "xh lan devices --bogus must not query any host"
else
  pass "xh lan devices --bogus queried no host"
fi

# Help keeps its plain-shell exit 0 and stays HTTP-free with the tripwire armed.
for arg in -h --help help; do
  run_devices "$arg"
  assert_eq "xh devices $arg still exit 0 with the tripwire armed" 0 "$ST"
  assert_contains "xh devices $arg still prints usage" "$OUT" "usage: xh devices"
  if http_attempted; then
    fail "xh devices $arg must not query any host"
  else
    pass "xh devices $arg queried no host"
  fi
done

# device_list.py answers its own help too (nothing reaches the dispatcher here),
# so `python3 lib/device_list.py --help` cannot probe either.
for arg in -h --help help; do
  : >"$TRIP_CALLS"
  run_split env PYTHONPATH="$TRIP_BIN" XH_HTTP_TRIPWIRE="$TRIP_CALLS" XQ_STOK= \
    python3 "$sb_dev/lib/device_list.py" "$arg"
  assert_eq "device_list.py $arg exit 0" 0 "$ST"
  assert_contains "device_list.py $arg prints usage on stdout" "$OUT" "usage: xh devices"
  assert_eq "device_list.py $arg keeps stderr empty" "" "$ERR"
  assert_not_contains "device_list.py $arg never prints a device list" "$OUT" "\"devices\""
  if http_attempted; then
    fail "device_list.py $arg must not query any host"
  else
    pass "device_list.py $arg queried no host"
  fi
done

# The default target is a hub.yaml value, and it was the one this command
# still answered quietly. --host went through an argparse type that exits 2;
# production.host went through the same _safe_host() by way of _production_host(),
# which refuses by returning "" — so fetch_topo skipped the GET, the CAP
# devicelist skipped its own, and `xh devices` printed an empty list and exited
# 0. This file's epilog reads 0 as "a device list was built (it may be empty
# when the LAN is unreachable)", so a gateway nobody asked was reported as a
# gateway with nothing on it. Every other reader of the same key answers for it
# by name: peers.py and meshctl exit 2, status.sh and lan-ip.sh print "skipped",
# miio_scan prints "not probing production.host", mesh_role records
# bad_host_not_probed.
echo "== xh devices: production.host is the target it never checked =="
for bad_prod in \
  "127.0.0.1@evil.example" \
  "http://127.0.0.1/" \
  "127.0.0.1/api" \
  "127.0.0.1:70000"
do
  sb_prod="$(make_sandbox false "$bad_prod")"
  : >"$TRIP_CALLS"
  run_split env PYTHONPATH="$TRIP_BIN" XH_HTTP_TRIPWIRE="$TRIP_CALLS" XQ_STOK= \
    "$sb_prod/scripts/xh" devices
  assert_eq "xh devices with production.host '$bad_prod' exit 2" 2 "$ST"
  assert_eq "xh devices with production.host '$bad_prod' keeps stdout empty" "" "$OUT"
  assert_contains "xh devices with production.host '$bad_prod' names the key" \
    "$ERR" "production.host in hub.yaml"
  assert_contains "xh devices with production.host '$bad_prod' says nothing ran" \
    "$ERR" "nothing was queried"
  assert_not_contains "xh devices with production.host '$bad_prod' has no traceback" \
    "$ERR" "Traceback"
  if http_attempted; then
    fail "xh devices must not query a refused production.host (got: $(cat "$TRIP_CALLS"))"
  else
    pass "xh devices with production.host '$bad_prod' queried no host"
  fi

  # --host is the documented way past it, and still queries what was typed.
  : >"$TRIP_CALLS"
  run_split env PYTHONPATH="$TRIP_BIN" XH_HTTP_TRIPWIRE="$TRIP_CALLS" XQ_STOK= \
    "$sb_prod/scripts/xh" devices --host 127.0.0.1
  assert_eq "xh devices --host past a refused production.host exit 0" 0 "$ST"
  assert_contains "xh devices --host past a refused production.host prints a list" \
    "$OUT" "\"devices\""
  assert_contains "xh devices --host past a refused production.host queried it" \
    "$(cat "$TRIP_CALLS")" "http://127.0.0.1/"

  # --offline never resolves a host, so hub.yaml has nothing to refuse there:
  # an inventory-only list is exactly what that flag promises.
  : >"$TRIP_CALLS"
  run_split env PYTHONPATH="$TRIP_BIN" XH_HTTP_TRIPWIRE="$TRIP_CALLS" XQ_STOK= \
    "$sb_prod/scripts/xh" devices --offline
  assert_eq "xh devices --offline with a refused production.host exit 0" 0 "$ST"
  assert_contains "xh devices --offline with a refused production.host is offline" \
    "$OUT" "\"offline\""
  assert_not_contains "xh devices --offline does not blame production.host" \
    "$ERR" "production.host in hub.yaml"
  if http_attempted; then
    fail "xh devices --offline must not query any host"
  else
    pass "xh devices --offline with a refused production.host queried no host"
  fi
  rm -rf "$sb_prod"
done

# Help still answers ahead of hub.yaml, so a file this command refuses cannot
# stop it from saying what the command does.
sb_prod="$(make_sandbox false "127.0.0.1@evil.example")"
for arg in -h --help help; do
  : >"$TRIP_CALLS"
  run_split env PYTHONPATH="$TRIP_BIN" XH_HTTP_TRIPWIRE="$TRIP_CALLS" XQ_STOK= \
    "$sb_prod/scripts/xh" devices "$arg"
  assert_eq "xh devices $arg exit 0 with a refused production.host" 0 "$ST"
  assert_contains "xh devices $arg still prints usage" "$OUT" "usage: xh devices"
done
rm -rf "$sb_prod"

rm -rf "$sb_dev" "$TRIP_BIN"

# xh luci / xh identity forward a single subcommand, so a trailing word used to
# be dropped in silence and the start default composed up instead of the
# command the caller actually typed.
reset_docker_marker
for cmdname in luci identity; do
  run_split "$sb/scripts/xh" "$cmdname" start extra
  assert_eq "xh $cmdname with an extra argument exit 2" 2 "$ST"
  assert_eq "xh $cmdname extra argument keeps stdout empty" "" "$OUT"
  assert_contains "xh $cmdname extra argument named on stderr" "$ERR" "unexpected argument 'extra'"
  assert_contains "xh $cmdname extra argument prints usage on stderr" "$ERR" "usage: xh"
done
if docker_up_called; then
  fail "xh luci/identity with an extra argument must not compose up"
else
  pass "xh luci/identity with an extra argument did not compose up"
fi

# xh mesh join takes no arguments, but mesh_role.py reads only its first word:
# `xh mesh join --help` used to ask for a real (gated) join instead of help.
# A python3 that records its argv and exits 90 proves neither spelling starts it.
JOINSPY_BIN="$(mktemp -d)"
JOINSPY_CALLS="$JOINSPY_BIN/python3.calls"
: >"$JOINSPY_CALLS"
cat >"$JOINSPY_BIN/python3" <<EOF
#!/bin/sh
echo "\$*" >>"$JOINSPY_CALLS"
exit 90
EOF
chmod +x "$JOINSPY_BIN/python3"
for arg in -h --help help; do
  : >"$JOINSPY_CALLS"
  run_split env PATH="$JOINSPY_BIN:$PATH" "$sb/scripts/xh" mesh join "$arg"
  assert_eq "xh mesh join $arg exit 0" 0 "$ST"
  assert_contains "xh mesh join $arg prints usage on stdout" "$OUT" "usage: xh mesh join"
  assert_contains "xh mesh join $arg names the gate" "$OUT" "lan_plane.cab_meshd_join"
  assert_eq "xh mesh join $arg keeps stderr empty" "" "$ERR"
  if [ -s "$JOINSPY_CALLS" ]; then
    fail "xh mesh join $arg must not invoke python3 (got: $(cat "$JOINSPY_CALLS"))"
  else
    pass "xh mesh join $arg never invoked python3"
  fi
done
: >"$JOINSPY_CALLS"
run_split env PATH="$JOINSPY_BIN:$PATH" "$sb/scripts/xh" mesh join totally-bogus
assert_eq "xh mesh join with a stray word exit 2" 2 "$ST"
assert_eq "xh mesh join stray word keeps stdout empty" "" "$OUT"
assert_contains "xh mesh join stray word named on stderr" "$ERR" "unexpected argument 'totally-bogus'"
if [ -s "$JOINSPY_CALLS" ]; then
  fail "xh mesh join with a stray word must not invoke python3"
else
  pass "xh mesh join with a stray word never invoked python3"
fi
# A bare `xh mesh join` still dispatches, so the gate (not this check) stays
# the thing that refuses it.
: >"$JOINSPY_CALLS"
run env PATH="$JOINSPY_BIN:$PATH" "$sb/scripts/xh" mesh join
assert_eq "xh mesh join still dispatches to python3" 90 "$ST"
assert_contains "xh mesh join dispatches mesh_role.py join" "$(cat "$JOINSPY_CALLS")" \
  "lib/mesh_role.py join"
rm -rf "$JOINSPY_BIN"

# The real (ungated) refusal is unchanged: cab_meshd_join is false, so a bare
# join is turned away by hub.yaml rather than by argument checking.
run "$sb/scripts/xh" mesh join
assert_eq "xh mesh join refused by the closed gate (exit 2)" 2 "$ST"
assert_contains "xh mesh join names the refusal" "$OUT" "join refused"
assert_contains "xh mesh join reports the closed join gate" "$OUT" "join_gate: false"

# xh lan start must inherit the gate refusal.
reset_docker_marker
run "$sb/scripts/xh" lan start
assert_eq "xh lan start refused (gate closed) exit 3" 3 "$ST"
if docker_up_called; then fail "xh lan start must not compose up"; else pass "xh lan start did not compose up"; fi
rm -rf "$sb"

# ===========================================================================
echo "== devices argument checking (xh devices == xh lan devices) =="
# lib/device_list.py ignores words it does not recognise and drops a trailing
# --host that has no value, then queries production.host over HTTP regardless:
# a typo used to be indistinguishable from an intentional probe. Both spellings
# of the command must refuse a bad command line in shell, before python starts.
# A python3 that records its argv and exits 90 is the proof — anything that
# reached it would show up in the call log.

sb="$(make_sandbox false)"
PYSPY_BIN="$(mktemp -d)"
PYSPY_CALLS="$PYSPY_BIN/python3.calls"
: >"$PYSPY_CALLS"
cat >"$PYSPY_BIN/python3" <<EOF
#!/bin/sh
echo "\$*" >>"$PYSPY_CALLS"
exit 90
EOF
chmod +x "$PYSPY_BIN/python3"

# assert_devices_rejects <args...>: both spellings refuse the same command line
# with exit 2, an empty stdout, the devices usage on stderr, and no python3.
assert_devices_rejects() {
  for _entry in devices "lan devices"; do
    : >"$PYSPY_CALLS"
    # shellcheck disable=SC2086  # $_entry is a command word list on purpose
    run_split env PATH="$PYSPY_BIN:$PATH" "$sb/scripts/xh" $_entry "$@"
    assert_eq "xh $_entry $* exit 2" 2 "$ST"
    assert_eq "xh $_entry $* keeps stdout empty" "" "$OUT"
    assert_contains "xh $_entry $* prints the devices usage on stderr" "$ERR" "usage: xh devices"
    if [ -s "$PYSPY_CALLS" ]; then
      fail "xh $_entry $* must not reach python3 (got: $(cat "$PYSPY_CALLS"))"
    else
      pass "xh $_entry $* never reached python3"
    fi
  done
}

assert_devices_rejects --bogus
assert_devices_rejects totally-bogus
assert_devices_rejects --scan --bogus
# "help" only means help in first position; anywhere else it is a stray word,
# not something to hand to device_list.py.
assert_devices_rejects --scan help
# A flag with no value: device_list.py drops it and falls back to the default
# production.host, which is exactly the accident this is here to stop.
assert_devices_rejects --host
assert_devices_rejects --stok
assert_devices_rejects --host --scan
assert_devices_rejects --host=
assert_devices_rejects --stok=
assert_devices_rejects --timeout
assert_devices_rejects --timeout=

# -h/--help/help answer with the same usage under both spellings, on stdout,
# without starting python3.
for arg in -h --help help; do
  for entry in devices "lan devices"; do
    : >"$PYSPY_CALLS"
    # shellcheck disable=SC2086  # $entry is a command word list on purpose
    run_split env PATH="$PYSPY_BIN:$PATH" "$sb/scripts/xh" $entry "$arg"
    assert_eq "xh $entry $arg exit 0" 0 "$ST"
    assert_contains "xh $entry $arg prints the devices usage on stdout" "$OUT" "usage: xh devices"
    assert_contains "xh $entry $arg usage names --scan" "$OUT" "--scan"
    assert_eq "xh $entry $arg keeps stderr empty" "" "$ERR"
    assert_not_contains "xh $entry $arg never prints a device list" "$OUT" "\"devices\""
    if [ -s "$PYSPY_CALLS" ]; then
      fail "xh $entry $arg must not invoke python3 (got: $(cat "$PYSPY_CALLS"))"
    else
      pass "xh $entry $arg never invoked python3"
    fi
  done
done

# A well-formed command line still reaches device_list.py, argv unchanged, in
# both spellings — the checking above is a filter, not a new gate.
: >"$PYSPY_CALLS"
run env PATH="$PYSPY_BIN:$PATH" "$sb/scripts/xh" devices --scan --host 10.0.0.7 --stok abc123
assert_eq "xh devices with valid args still dispatches to python3" 90 "$ST"
assert_contains "xh devices forwards its argv unchanged" "$(cat "$PYSPY_CALLS")" \
  "lib/device_list.py --scan --host 10.0.0.7 --stok abc123"
: >"$PYSPY_CALLS"
run env PATH="$PYSPY_BIN:$PATH" "$sb/scripts/lan.sh" devices --host=10.0.0.7 --stok=abc123
assert_eq "lan devices with valid = args still dispatches to python3" 90 "$ST"
assert_contains "lan devices forwards the = spellings unchanged" "$(cat "$PYSPY_CALLS")" \
  "lib/device_list.py --host=10.0.0.7 --stok=abc123"
: >"$PYSPY_CALLS"
run env PATH="$PYSPY_BIN:$PATH" "$sb/scripts/xh" devices --offline
assert_eq "xh devices --offline still dispatches to python3" 90 "$ST"
assert_contains "xh devices --offline forwards the flag" "$(cat "$PYSPY_CALLS")" \
  "lib/device_list.py --offline"
: >"$PYSPY_CALLS"
run env PATH="$PYSPY_BIN:$PATH" "$sb/scripts/lan.sh" devices
assert_eq "lan devices with no args still dispatches to python3" 90 "$ST"

# ===========================================================================
echo "== lan.sh subcommand argument checking (no stray words) =="
# status/start/stop take no arguments, but used to run anyway on the strength
# of a word nobody parsed: `xh lan stop --help` tore the LAN plane down and
# `xh lan status extra` printed the whole status.

reset_docker_marker
for sub in status start stop; do
  for arg in -h --help help; do
    run_split "$sb/scripts/lan.sh" "$sub" "$arg"
    assert_eq "lan $sub $arg exit 0" 0 "$ST"
    assert_contains "lan $sub $arg prints the lan usage on stdout" "$OUT" "usage: xh lan"
    assert_eq "lan $sub $arg keeps stderr empty" "" "$ERR"
  done
  run_split "$sb/scripts/lan.sh" "$sub" totally-bogus
  assert_eq "lan $sub totally-bogus exit 2" 2 "$ST"
  assert_eq "lan $sub totally-bogus keeps stdout empty" "" "$OUT"
  assert_contains "lan $sub totally-bogus named on stderr" "$ERR" "unexpected argument 'totally-bogus'"
  assert_contains "lan $sub totally-bogus prints usage on stderr" "$ERR" "usage: xh lan"
  # A blank word is a word. `argless` tested `${1:-}`, which reads one as an
  # absent argument, so `xh lan stop ""` still tore the LAN plane down — the
  # exact case this guard was added for, in the one spelling it could not see.
  # `xh lan devices ""` in the same file already answers "unknown argument ''",
  # and scripts/lan-ip.sh counts its arguments and refuses it.
  run_split "$sb/scripts/lan.sh" "$sub" ""
  assert_eq "lan $sub with a blank word exit 2" 2 "$ST"
  assert_eq "lan $sub with a blank word keeps stdout empty" "" "$OUT"
  assert_contains "lan $sub blank word named on stderr" "$ERR" "unexpected argument ''"
done
if [ -s "$DOCKER_MARKER" ]; then
  fail "lan status/start/stop with a stray word must not call docker (got: $(cat "$DOCKER_MARKER"))"
else
  pass "lan status/start/stop with a stray word called no docker at all"
fi

# probe takes one ip. An option used to become the target: `xh lan probe
# --help` was refused as if "--help" were a LAN host, and with the gate open it
# reached miio_probe.py and tried to resolve it.
for arg in -h --help help; do
  run_split "$sb/scripts/lan.sh" probe "$arg"
  assert_eq "lan probe $arg exit 0" 0 "$ST"
  assert_contains "lan probe $arg prints the lan usage on stdout" "$OUT" "usage: xh lan"
  assert_eq "lan probe $arg keeps stderr empty" "" "$ERR"
done
run_split "$sb/scripts/lan.sh" probe -x
assert_eq "lan probe -x exit 2" 2 "$ST"
assert_eq "lan probe -x keeps stdout empty" "" "$OUT"
assert_contains "lan probe -x names the unknown option" "$ERR" "unknown option '-x'"
run_split "$sb/scripts/lan.sh" probe 127.0.0.1 54321
assert_eq "lan probe with a second argument exit 2" 2 "$ST"
assert_contains "lan probe names the extra argument" "$ERR" "unexpected argument '54321'"

# A blank target is a usage error, not the default target. `target=${1:-127.0.0.1}`
# read a blank word as an absent argument, so `xh lan probe ""` put a hello on
# loopback and reported the reply under a target nobody typed — while
# `python3 lan/miio_probe.py ""` is "bad host ''" and exit 2, and that module's
# docstring says this script "refuses the same targets one layer earlier".
: >"$PYSPY_CALLS"
run_split env PATH="$PYSPY_BIN:$PATH" "$sb/scripts/lan.sh" probe ""
assert_eq "lan probe with a blank target exit 2" 2 "$ST"
assert_eq "lan probe with a blank target keeps stdout empty" "" "$OUT"
assert_contains "lan probe names the empty target" "$ERR" "empty target"
if [ -s "$PYSPY_CALLS" ]; then
  fail "lan probe \"\" must not reach python3 (got: $(cat "$PYSPY_CALLS"))"
else
  pass "lan probe \"\" never reached python3"
fi

# The other half of that agreement: the module this script hands the target to
# refuses the same blank word for itself, before any socket.
run_split python3 "$sb/lan/miio_probe.py" ""
assert_eq "miio_probe.py with a blank target exit 2" 2 "$ST"
assert_contains "miio_probe.py names the bad host" "$ERR" "bad host ''"

# No argument at all still means 127.0.0.1: the default is what an absent
# target means, and this check narrowed nothing else.
: >"$PYSPY_CALLS"
run env PATH="$PYSPY_BIN:$PATH" "$sb/scripts/lan.sh" probe
assert_contains "lan probe with no argument still probes loopback" \
  "$(cat "$PYSPY_CALLS")" "lan/miio_probe.py 127.0.0.1"

# discover answers help ahead of the gate: reading it needs neither hub.yaml
# nor python3, and help must never be the thing that arms a scan.
for arg in -h --help help; do
  : >"$PYSPY_CALLS"
  run_split env PATH="$PYSPY_BIN:$PATH" "$sb/scripts/lan.sh" discover "$arg"
  assert_eq "lan discover $arg exit 0 with the gate closed" 0 "$ST"
  assert_contains "lan discover $arg prints the lan usage on stdout" "$OUT" "usage: xh lan"
  assert_eq "lan discover $arg keeps stderr empty" "" "$ERR"
  if [ -s "$PYSPY_CALLS" ]; then
    fail "lan discover $arg must not invoke python3 (got: $(cat "$PYSPY_CALLS"))"
  else
    pass "lan discover $arg never invoked python3"
  fi
done
rm -rf "$PYSPY_BIN" "$sb"

# The sharp case: with the master gate OPEN, `xh lan start --help` used to
# compose the LAN plane up, and `xh lan stop --help` used to tear it down.
reset_docker_marker
sb="$(make_sandbox true)"
run_split "$sb/scripts/lan.sh" start --help
assert_eq "lan start --help exit 0 with the gate open" 0 "$ST"
assert_contains "lan start --help prints usage with the gate open" "$OUT" "usage: xh lan"
if docker_up_called; then
  fail "lan start --help must not compose up even with the gate open"
else
  pass "lan start --help did not compose up with the gate open"
fi
reset_docker_marker
run_split "$sb/scripts/lan.sh" stop --help
assert_eq "lan stop --help exit 0 with the gate open" 0 "$ST"
if [ -s "$DOCKER_MARKER" ]; then
  fail "lan stop --help must not call docker (got: $(cat "$DOCKER_MARKER"))"
else
  pass "lan stop --help called no docker"
fi
# A real start with the gate open still arms the plane: help handling did not
# turn into a new gate.
reset_docker_marker
run "$sb/scripts/lan.sh" start
assert_eq "lan start still exit 0 with the gate open" 0 "$ST"
if docker_up_called; then
  pass "lan start still composes up with the gate open"
else
  fail "lan start should still compose up with the gate open"
fi
assert_not_contains "lan start (gate open) never uses profile lan" \
  "$(cat "$DOCKER_MARKER")" "--profile lan"
if [ -f "$sb/data/local/lan-armed" ]; then
  pass "lan start (gate open) writes the arm flag"
else
  fail "lan start (gate open) should write data/local/lan-armed"
fi
rm -rf "$sb"

# ===========================================================================
echo "== the last three subcommand slots that read a blank word as no word =="
# `${1:-default}` cannot tell a blank word from an absent argument, and three
# slots still spelled the default that way after the wave that fixed
# scripts/luci-shim.sh, scripts/identity-panel.sh, scripts/role.sh and
# gw_runlevel's `-s` operand. All three ran the default subcommand for the one
# spelling of "the value I meant to pass is missing":
#
#   * `xh mesh ""` ran a real `python3 -m mesh.meshctl detect` — the cab_meshd
#     TLS probe of production.host, the only thing in that branch that leaves
#     the box;
#   * `xh mesh join ""` reached the join path, which mutates the live WHC mesh
#     when lan_plane.cab_meshd_join is on, while `python3 lib/mesh_role.py join
#     ""` refuses that exact argv by name;
#   * `xh lan ""` ran the whole lan status, and `xh ip ""` ran lan-ip's status,
#     which hands local.host to ping and arp;
#   * `xh ""` answered the no-command usage on stdout with exit 0 — the reply
#     to "you did not say what to do", for an argv that did.
#
# A python3 that records its argv and exits 90 is the tripwire: a blank word
# that still reaches a probe shows up as a recorded call, not as an exit code.
sb="$(make_sandbox false)"
PYSPY_BIN="$(mktemp -d)"
PYSPY_CALLS="$PYSPY_BIN/python3.calls"
cat >"$PYSPY_BIN/python3" <<EOF
#!/bin/sh
echo "\$*" >>"$PYSPY_CALLS"
exit 90
EOF
chmod +x "$PYSPY_BIN/python3"

reset_docker_marker
: >"$PYSPY_CALLS"
run_split env PATH="$PYSPY_BIN:$PATH" "$sb/scripts/xh" mesh ""
assert_eq "xh mesh with a blank subcommand exit 2" 2 "$ST"
assert_eq "xh mesh blank subcommand keeps stdout empty" "" "$OUT"
assert_contains "xh mesh names the blank subcommand" "$ERR" "unknown subcommand ''"
assert_contains "xh mesh blank subcommand prints usage on stderr" "$ERR" \
  "usage: xh mesh [detect|join|serve|up|stop|observe|mqtt]"
assert_eq "xh mesh blank subcommand starts no python3" "" "$(cat "$PYSPY_CALLS")"

: >"$PYSPY_CALLS"
run_split env PATH="$PYSPY_BIN:$PATH" "$sb/scripts/xh" mesh join ""
assert_eq "xh mesh join with a blank word exit 2" 2 "$ST"
assert_eq "xh mesh join blank word keeps stdout empty" "" "$OUT"
assert_contains "xh mesh join names the blank word" "$ERR" "unexpected argument ''"
assert_eq "xh mesh join blank word starts no python3" "" "$(cat "$PYSPY_CALLS")"

: >"$PYSPY_CALLS"
run_split env PATH="$PYSPY_BIN:$PATH" "$sb/scripts/lan.sh" ""
assert_eq "lan with a blank subcommand exit 2" 2 "$ST"
assert_eq "lan blank subcommand keeps stdout empty" "" "$OUT"
assert_contains "lan names the blank subcommand" "$ERR" "unknown subcommand ''"
assert_contains "lan blank subcommand prints usage on stderr" "$ERR" "usage: xh lan"
assert_eq "lan blank subcommand starts no python3" "" "$(cat "$PYSPY_CALLS")"

: >"$PYSPY_CALLS"
run_split env PATH="$PYSPY_BIN:$PATH" "$sb/scripts/xh" lan ""
assert_eq "xh lan with a blank subcommand exit 2" 2 "$ST"
assert_contains "xh lan names the blank subcommand" "$ERR" "unknown subcommand ''"
assert_eq "xh lan blank subcommand starts no python3" "" "$(cat "$PYSPY_CALLS")"

: >"$PYSPY_CALLS"
run_split env PATH="$PYSPY_BIN:$PATH" "$sb/scripts/lan-ip.sh" ""
assert_eq "lan-ip with a blank subcommand exit 2" 2 "$ST"
assert_eq "lan-ip blank subcommand keeps stdout empty" "" "$OUT"
assert_contains "lan-ip names the blank subcommand" "$ERR" "unknown subcommand ''"
assert_contains "lan-ip blank subcommand prints usage on stderr" "$ERR" "up|down|status"
assert_eq "lan-ip blank subcommand starts no python3" "" "$(cat "$PYSPY_CALLS")"

: >"$PYSPY_CALLS"
run_split env PATH="$PYSPY_BIN:$PATH" "$sb/scripts/xh" ip ""
assert_eq "xh ip with a blank subcommand exit 2" 2 "$ST"
assert_contains "xh ip names the blank subcommand" "$ERR" "unknown subcommand ''"
assert_eq "xh ip blank subcommand starts no python3" "" "$(cat "$PYSPY_CALLS")"

: >"$PYSPY_CALLS"
run_split env PATH="$PYSPY_BIN:$PATH" "$sb/scripts/xh" ""
assert_eq "xh with a blank command exit 2" 2 "$ST"
assert_eq "xh blank command keeps stdout empty" "" "$OUT"
assert_contains "xh names the blank command" "$ERR" "unknown command ''"
assert_contains "xh blank command prints usage on stderr" "$ERR" "usage: xh"
assert_eq "xh blank command starts no python3" "" "$(cat "$PYSPY_CALLS")"

if [ -s "$DOCKER_MARKER" ]; then
  fail "a blank subcommand must call no docker (got: $(cat "$DOCKER_MARKER"))"
else
  pass "no blank subcommand called docker at all"
fi

# An *absent* subcommand still means the documented default: this narrowed the
# blank word and nothing else. The python spy is the tell that the default was
# reached (exit 90 out of the dispatch), and for `xh lan` / `xh ip` — whose
# defaults are read-only status runs — that the gates/hub.yaml read happened.
: >"$PYSPY_CALLS"
run env PATH="$PYSPY_BIN:$PATH" "$sb/scripts/xh" mesh
assert_eq "xh mesh with no subcommand still dispatches to python3" 90 "$ST"
assert_contains "xh mesh with no subcommand still means detect" \
  "$(cat "$PYSPY_CALLS")" "mesh.meshctl detect"
: >"$PYSPY_CALLS"
run env PATH="$PYSPY_BIN:$PATH" "$sb/scripts/lan.sh"
if [ -s "$PYSPY_CALLS" ]; then
  pass "lan with no subcommand still runs the status (gates were read)"
else
  fail "lan with no subcommand should still run the status"
fi
: >"$PYSPY_CALLS"
run env PATH="$PYSPY_BIN:$PATH" "$sb/scripts/lan-ip.sh"
# lib/hubconf.py by name and not the key, because this spy exits 90 for every
# call: the hubconf preflight in lan-ip.sh sees that as "the reader cannot
# answer" and refuses with exit 4 before the three real reads, which is the
# preflight working. What this assertion is about is unchanged — an absent
# subcommand still means the status, and the status still goes to hub.yaml
# through that module.
assert_contains "lan-ip with no subcommand still reads hub.yaml for status" \
  "$(cat "$PYSPY_CALLS")" "hubconf.py"
assert_eq "lan-ip with no subcommand refuses the spy reader with exit 4" 4 "$ST"
run "$sb/scripts/xh"
assert_eq "xh with no command still exits 0" 0 "$ST"
assert_contains "xh with no command still prints usage on stdout" "$OUT" "usage: xh"
rm -rf "$PYSPY_BIN" "$sb"

# ===========================================================================
echo "== xh detect argument checking (unknown args never probe) =="
# xh detect forwards straight to `python3 -m mesh.meshctl detect`, so the
# checking lives in meshctl's argparse: it rejects what it does not know before
# a socket is opened. This runs against the real repo because the sandboxes
# copy scripts/ and lib/ only, and meshctl lives in mesh/. Nothing here can
# leave the host — argparse exits first — and the tell that a probe ran is the
# {"nodes": ...} JSON detect prints on stdout.
for arg in --bogus -x totally-bogus --backend=nope --host; do
  run_split "$REPO/scripts/xh" detect "$arg"
  assert_eq "xh detect $arg exit 2" 2 "$ST"
  assert_eq "xh detect $arg keeps stdout empty" "" "$OUT"
  assert_contains "xh detect $arg prints usage on stderr" "$ERR" "usage: meshctl"
  assert_not_contains "xh detect $arg never probed" "$OUT" "\"nodes\""
  assert_not_contains "xh detect $arg has no traceback" "$ERR" "Traceback"
done

# meshctl's --host/--port are global options that come before the subcommand,
# so spelling them after `detect` is a usage error rather than a probe of the
# host that was typed. usage_detect says so; this proves it.
run_split "$REPO/scripts/xh" detect --host 10.0.0.7
assert_eq "xh detect --host 10.0.0.7 exit 2" 2 "$ST"
assert_eq "xh detect --host 10.0.0.7 keeps stdout empty" "" "$OUT"
assert_not_contains "xh detect --host 10.0.0.7 never probed" "$OUT" "\"nodes\""
assert_contains "xh detect help points at the meshctl spelling" \
  "$("$REPO/scripts/xh" detect --help)" "python3 -m mesh.meshctl --host"

# ===========================================================================
echo "== role.sh hardening (usage / python3 / hub.yaml prerequisites) =="

sb="$(make_sandbox false)"

# help exits 0 and documents the exit codes.
run "$sb/scripts/role.sh" --help
assert_eq "role --help exit 0" 0 "$ST"
assert_contains "role help prints usage" "$OUT" "usage:"
assert_contains "role help documents exit codes" "$OUT" "exit codes"
for arg in -h help; do
  run "$sb/scripts/role.sh" "$arg"
  assert_eq "role $arg exit 0" 0 "$ST"
done

# unknown subcommand: named error + usage on stderr, exit 2, stdout stays empty.
run_split "$sb/scripts/role.sh" totally-bogus
assert_eq "role unknown subcommand exit 2" 2 "$ST"
assert_contains "role unknown subcommand named on stderr" "$ERR" "unknown subcommand 'totally-bogus'"
assert_contains "role unknown subcommand prints usage on stderr" "$ERR" "usage:"
assert_eq "role unknown subcommand keeps stdout empty" "" "$OUT"

# show (also the no-arg default) works offline with the gate closed and
# never dispatches join.
run "$sb/scripts/role.sh" show
assert_eq "role show exit 0" 0 "$ST"
assert_contains "role show reports the closed join gate" "$OUT" "join_gate: false"
run "$sb/scripts/role.sh"
assert_eq "role no-arg defaults to show exit 0" 0 "$ST"
assert_contains "role no-arg prints role" "$OUT" "role:"

# join stays refused while cab_meshd_join is false: exit 2, never reaches re.
run "$sb/scripts/role.sh" join
assert_eq "role join refused when gate closed (exit 2)" 2 "$ST"
assert_contains "role join names the refusal" "$OUT" "refused"
assert_not_contains "role join never reaches re" "$OUT" "role: re"

# python3 absent: real subcommands exit 127 with a clear message. help and
# the unknown-subcommand path are plain shell and keep their exit codes.
# role.sh itself only needs dirname + cat before the python3 check.
NOPY_BIN="$(mktemp -d)"
for t in dirname cat; do
  p="$(command -v "$t" 2>/dev/null)" && [ -n "$p" ] && ln -s "$p" "$NOPY_BIN/$t"
done
run env PATH="$NOPY_BIN" "$sb/scripts/role.sh" show
assert_eq "role show exits 127 without python3" 127 "$ST"
assert_contains "role names missing python3" "$OUT" "python3 not found"
run env PATH="$NOPY_BIN" "$sb/scripts/role.sh" sync
assert_eq "role sync exits 127 without python3" 127 "$ST"
run env PATH="$NOPY_BIN" "$sb/scripts/role.sh" --help
assert_eq "role --help still exits 0 without python3" 0 "$ST"
run env PATH="$NOPY_BIN" "$sb/scripts/role.sh" totally-bogus
assert_eq "role unknown subcommand still exit 2 without python3" 2 "$ST"
rm -rf "$NOPY_BIN"

# `role.sh gw` must agree with the gates about what "production" means. It
# used to compare the stored did to PROD_DID as a string, so a dinfo.json
# spelled "0100000001" was reported as a usable local identity while
# gw_runlevel and identity_store were both refusing it.
gwsb="$(make_sandbox false 127.0.0.1)"
for spelling in 100000001 0100000001 +100000001 100_000_001; do
  printf '{"did": "%s", "model": "xiaomi.router.rd08"}\n' "$spelling" \
    >"$gwsb/identity/current/dinfo.json"
  run env XH_OFFLINE=1 "$gwsb/scripts/role.sh" gw
  assert_contains "role gw refuses production did [$spelling]" "$OUT" \
    "state: blocked"
done
printf '{"did": "1990000423", "model": "xiaomi.router.rd08"}\n' \
  >"$gwsb/identity/current/dinfo.json"
run env XH_OFFLINE=1 "$gwsb/scripts/role.sh" gw
assert_contains "role gw accepts a local did" "$OUT" "state: identity present"
assert_not_contains "role gw does not call a local did blocked" "$OUT" "blocked"
# A did that only shares a prefix is a different device.
printf '{"did": "1000000010", "model": "xiaomi.router.rd08"}\n' \
  >"$gwsb/identity/current/dinfo.json"
run env XH_OFFLINE=1 "$gwsb/scripts/role.sh" gw
assert_contains "role gw does not over-refuse a longer did" "$OUT" \
  "state: identity present"
: >"$gwsb/identity/current/dinfo.json"
run env XH_OFFLINE=1 "$gwsb/scripts/role.sh" gw
assert_contains "role gw with no identity stays unbind" "$OUT" "state: unbind"
# The refusal reason belongs on stdout with the rest of the report; the
# helper's own stderr line would otherwise be printed twice over.
run_split env XH_OFFLINE=1 "$gwsb/scripts/role.sh" gw
assert_not_contains "role gw keeps the helper's stderr quiet" "$ERR" \
  "refusing production"
rm -rf "$gwsb"

# ---- container_role was one word for five different states ------------------
# `${ROLE:-unknown}` collapsed docker-not-installed, a down daemon, a container
# that is not running, a container with no readable /data/local/gw_role and a
# gw_role that is there and empty into a single "unknown", while
# scripts/status.sh — the command that prints this report — already splits the
# first two in its own compose section. They send an operator somewhere
# different, and "unknown" sent them to look at the wrong one.
#
# A fake docker driven by the environment, so each state is reached without a
# daemon: `info` decides reachable, `inspect` decides running, `exec` decides
# whether gw_role can be read and what it holds.
ROLE_BIN="$(mktemp -d)"
cat >"$ROLE_BIN/docker" <<'EOF'
#!/bin/sh
case "${1:-}" in
  info)
    [ "${FAKE_DAEMON:-up}" = up ] || exit 1
    ;;
  inspect)
    [ "${FAKE_RUNNING:-true}" = missing ] && exit 1
    printf '%s\n' "${FAKE_RUNNING:-true}"
    ;;
  exec)
    [ "${FAKE_ROLE_READABLE:-1}" = 1 ] || exit 1
    printf '%s' "${FAKE_ROLE_FILE:-}"
    ;;
esac
exit 0
EOF
chmod +x "$ROLE_BIN/docker"
# `command -v docker` has to fail for the first state, so that one gets a PATH
# with only the tools role.sh needs before its own docker check.
ROLE_NODOCKER_BIN="$(mktemp -d)"
for t in dirname cat python3 sed grep env; do
  p="$(command -v "$t" 2>/dev/null)" && [ -n "$p" ] && ln -s "$p" "$ROLE_NODOCKER_BIN/$t"
done

gwsb="$(make_sandbox false 127.0.0.1)"
write_dinfo "$gwsb/identity/current" 1990000423

role_gw_line() {  # extra env assignments... -> the container_role line
  OUT="$(env XH_OFFLINE=1 PATH="$ROLE_BIN:$PATH" "$@" \
    "$gwsb/scripts/role.sh" gw 2>/dev/null)"
  ST=$?
  printf '%s\n' "$OUT" | sed -n 's/^container_role: //p'
}

LINE="$(env XH_OFFLINE=1 PATH="$ROLE_NODOCKER_BIN" "$gwsb/scripts/role.sh" gw \
  2>/dev/null | sed -n 's/^container_role: //p')"
assert_contains "role gw names a missing docker" "$LINE" "docker is not installed"

LINE="$(role_gw_line FAKE_DAEMON=down)"
assert_eq "role gw exits 0 with the daemon down" 0 "$ST"
assert_contains "role gw names an unreachable daemon" "$LINE" "docker is unreachable"
assert_not_contains "role gw does not blame a missing docker for a down daemon" \
  "$LINE" "not installed"

for state in false missing; do
  LINE="$(role_gw_line FAKE_RUNNING="$state")"
  assert_contains "role gw names a stopped miot_central [$state]" "$LINE" \
    "miot_central is not running"
  assert_not_contains "role gw does not blame docker for a stopped container [$state]" \
    "$LINE" "docker is"
done

LINE="$(role_gw_line FAKE_ROLE_READABLE=0)"
assert_contains "role gw names an unreadable gw_role" "$LINE" \
  "no readable /data/local/gw_role"

LINE="$(role_gw_line FAKE_ROLE_FILE="")"
assert_contains "role gw names an empty gw_role" "$LINE" "empty"
assert_contains "role gw says an empty gw_role has recorded no level" "$LINE" \
  "has not recorded a level"
assert_not_contains "role gw does not call an empty gw_role unknown" "$LINE" "unknown"

# The whole point of the split: the five states above must not answer alike.
for level in unbind bind secondary primary none; do
  LINE="$(role_gw_line FAKE_ROLE_FILE="$level
")"
  assert_eq "role gw reports the recorded level [$level]" "$level" "$LINE"
done

# /data/local is a bind mount of the host's data/local, so gw_role is
# hand-editable — and this report is read through `sed -n '1,6p'` in
# scripts/status.sh, where an extra line silently pushes a real one off the
# end. A value that is not one of the five levels is named, never echoed back.
LINE="$(role_gw_line FAKE_ROLE_FILE="primary
state: identity present")"
assert_contains "role gw refuses a multi-line gw_role" "$LINE" "unrecognised"
OUT="$(env XH_OFFLINE=1 PATH="$ROLE_BIN:$PATH" \
  FAKE_ROLE_FILE="primary
state: identity present" "$gwsb/scripts/role.sh" gw 2>/dev/null)"
assert_eq "role gw prints exactly one state line for a multi-line gw_role" \
  1 "$(printf '%s\n' "$OUT" | grep -c '^state: ')"
LINE="$(role_gw_line FAKE_ROLE_FILE="re")"
assert_contains "role gw names an unrecognised level" "$LINE" "unrecognised"
assert_not_contains "role gw does not echo an unrecognised level back" "$LINE" "re)"
rm -rf "$ROLE_BIN" "$ROLE_NODOCKER_BIN" "$gwsb"

# ---- the hub.yaml reader failing used to take the whole report with it ------
# PROD / PROD_DID / LOCAL_PRI are `$(...)` whose helpers preserve the reader's
# exit status, so under `set -e` a lib/hubconf.py that cannot answer aborted
# cmd_gw before its first echo and the whole report vanished — the same failure
# the DID read three lines further down was fixed for. The python3 and hub.yaml
# preflights cannot see it: the interpreter is there and the file is there, and
# it is the reader in between that is broken.
gwsb="$(make_sandbox false 127.0.0.1)"
write_dinfo "$gwsb/identity/current" 1990000423
printf 'this is not python(\n' >"$gwsb/lib/hubconf.py"
run env XH_OFFLINE=1 "$gwsb/scripts/role.sh" gw
assert_eq "role gw exits 0 with an unreadable hubconf" 0 "$ST"
assert_contains "role gw says the config reader could not answer" "$OUT" \
  "lib/hubconf.py could not answer"
assert_contains "role gw still prints the priority line" "$OUT" "intended: secondary"
assert_contains "role gw still prints the production pair" "$OUT" "production:"
# The values it names are the built-in defaults every guard falls back to, so
# the report still agrees with them.
assert_contains "role gw names the built-in production pair" "$OUT" \
  "production: 192.168.1.202 did 100000001"
assert_contains "role gw still prints a state line" "$OUT" "state:"
rm -rf "$gwsb"

# `gw` is a report, and its exit status is role.sh's, not peers.py's.
#
# cmd_gw ended with a bare `python3 scripts/peers.py`, so the peer probe's
# verdict about the live hub became the script's exit code. peers.py exits 1
# for "a check failed", which is the ordinary answer on any box that is not
# sharing a segment with the production gateway — and role.sh documents 1 as
# "join ran but did not reach re". `gw` never joins: it printed its whole
# report and then reported a failed join.
#
# A live probe is not a test: mqtt:18883 now dials the resolved 中枢, and
# 127.0.0.1:8086 is the sidecar on this operator's box, so "nothing listening
# on 8086/18883/19553" is no longer true here. role.sh only looks at
# peers.py's exit status, so a sandbox copy that prints the payload and
# exits 1 is the same branch as an unreachable hub, without depending on
# whether the router is up.
gwsb="$(make_sandbox false 127.0.0.1)"
printf '{"did": "1990000423", "model": "xiaomi.router.rd08"}\n' \
  >"$gwsb/identity/current/dinfo.json"
cat >"$gwsb/scripts/peers.py" <<'EOF'
#!/usr/bin/env python3
import json, sys
json.dump({"read_only": True}, sys.stdout, indent=2)
sys.stdout.write("\n")
raise SystemExit(1)
EOF
run env -u XH_OFFLINE XH_ALLOW_DEFAULT_PEER=1 "$gwsb/scripts/role.sh" gw
assert_eq "role gw exits 0 when the peer checks fail" 0 "$ST"
assert_contains "role gw still prints its report" "$OUT" "state: identity present"
assert_contains "role gw still prints the peers payload" "$OUT" '"read_only": true'
assert_contains "role gw says the peer checks did not pass" "$OUT" \
  "did not pass"

# The other branch of the same PEERS_RC test: peers.py exit 0 must not print
# "did not pass". Restore the real module and pin XH_OFFLINE=1 — skipped
# checks are still exit 0 — so this cannot pass by leaving the stub in place.
cp "$REPO/scripts/peers.py" "$gwsb/scripts/peers.py"
run env XH_OFFLINE=1 "$gwsb/scripts/role.sh" gw
assert_eq "role gw exits 0 when the peer checks pass" 0 "$ST"
assert_contains "role gw still prints its report when the peer checks pass" \
  "$OUT" "state: identity present"
assert_contains "role gw still prints the peers payload when the peer checks pass" \
  "$OUT" '"read_only": true'
assert_not_contains "role gw does not say the peer checks failed when they passed" \
  "$OUT" "did not pass"

# The same when peers.py refuses hub.yaml outright rather than probing: under
# `set -e` that aborted cmd_gw with the same misreported 1.
sed 's/^  host: 127.0.0.1/  host: "127.0.0.1 evil"/' "$gwsb/hub.yaml" \
  >"$gwsb/hub.yaml.tmp" && mv "$gwsb/hub.yaml.tmp" "$gwsb/hub.yaml"
run env XH_OFFLINE=1 "$gwsb/scripts/role.sh" gw
assert_eq "role gw exits 0 when peers.py refuses production.host" 0 "$ST"
assert_contains "role gw still prints its report with a refused host" "$OUT" \
  "state: identity present"
assert_contains "role gw reports the peers refusal" "$OUT" "peers.py exit 2"
rm -rf "$gwsb"

# Every subcommand takes one word. The dispatch forwards only "$sub", so a
# trailing word was dropped in silence and the subcommand ran anyway —
# lib/mesh_role.py refuses one and `xh mesh join` refuses one, but neither
# guard can see a word role.sh already stripped off argv.
argsb="$(make_sandbox false 127.0.0.1)"
for sub in show status sync reset join gw; do
  run_split env XH_OFFLINE=1 "$argsb/scripts/role.sh" "$sub" totally-bogus
  assert_eq "role $sub with a trailing word exits 2" 2 "$ST"
  assert_contains "role $sub names the unexpected argument" "$ERR" \
    "unexpected argument 'totally-bogus' after '$sub'"
  assert_contains "role $sub prints usage on stderr" "$ERR" "usage:"
  assert_eq "role $sub keeps stdout empty on a usage error" "" "$OUT"
  # A blank word is a word. The guard tested `${1:-}`, which reads one as an
  # absent argument, so every case above still ran for the one spelling of "the
  # value I meant to pass is missing": `role.sh sync ""` ran a real sync (a
  # cab_meshd probe of production.host plus a rewrite of the persisted role),
  # `role.sh gw ""` put traffic on the wire and `role.sh join ""` reached the
  # join path — while lib/mesh_role.py refuses that exact argv by name (see
  # assert_role_py_refuses "join ''" further down).
  run_split env XH_OFFLINE=1 "$argsb/scripts/role.sh" "$sub" ""
  assert_eq "role $sub with a blank word exits 2" 2 "$ST"
  assert_contains "role $sub names the blank argument" "$ERR" \
    "unexpected argument '' after '$sub'"
  assert_eq "role $sub keeps stdout empty for a blank word" "" "$OUT"
done

# The subcommand slot itself: `${1:-show}` read a blank word as no word, so
# `role.sh ""` ran show while `python3 lib/mesh_role.py ""` — the parser this
# script forwards $sub to, which has a branch for exactly this — exits 2.
run_split env XH_OFFLINE=1 "$argsb/scripts/role.sh" ""
assert_eq "role with a blank subcommand exits 2" 2 "$ST"
assert_contains "role names the blank subcommand" "$ERR" "unknown subcommand ''"
assert_eq "role keeps stdout empty for a blank subcommand" "" "$OUT"

# Help after a subcommand is help, not the subcommand. `role.sh gw --help`
# ended in a peers.py probe of production.host, so help left the box; `sync
# --dry-run` ran a real cab_meshd probe and rewrote the persisted role; `join
# --help` reached the join path.
for sub in show status sync reset join gw; do
  for arg in -h --help help; do
    run env XH_OFFLINE=1 "$argsb/scripts/role.sh" "$sub" "$arg"
    assert_eq "role $sub $arg exits 0" 0 "$ST"
    assert_contains "role $sub $arg prints usage" "$OUT" "usage: role.sh"
    assert_not_contains "role $sub $arg runs no report" "$OUT" "intended:"
    assert_not_contains "role $sub $arg prints no role state" "$OUT" "join_gate:"
  done
done

# Nothing was written on either path: `sync`/`reset` persist the role, so a
# refused argv has to leave the state file alone.
assert_eq "role usage errors never write the role state" \
  "" "$(ls "$argsb/data/local" 2>/dev/null || true)"

# Still plain shell: a typo must not be reported as a missing interpreter.
NOPY_ARG_BIN="$(mktemp -d)"
for t in dirname cat; do
  p="$(command -v "$t" 2>/dev/null)" && [ -n "$p" ] && ln -s "$p" "$NOPY_ARG_BIN/$t"
done
run env PATH="$NOPY_ARG_BIN" "$argsb/scripts/role.sh" sync totally-bogus
assert_eq "role trailing word still exit 2 without python3" 2 "$ST"
run env PATH="$NOPY_ARG_BIN" "$argsb/scripts/role.sh" gw --help
assert_eq "role gw --help still exit 0 without python3" 0 "$ST"
rm -rf "$NOPY_ARG_BIN"

# The subcommands themselves still work with no argument after them, and no
# subcommand at all is still show.
for sub in show status gw; do
  run env XH_OFFLINE=1 "$argsb/scripts/role.sh" "$sub"
  assert_eq "role $sub alone exits 0" 0 "$ST"
done
run env XH_OFFLINE=1 "$argsb/scripts/role.sh"
assert_eq "role with no argument at all exits 0" 0 "$ST"
assert_contains "role with no argument at all is show" "$OUT" "role:"
rm -rf "$argsb"

# hub.yaml missing: exit 4 naming the file, before any python/gate decision.
rm -f "$sb/hub.yaml"
run "$sb/scripts/role.sh" show
assert_eq "role show exits 4 without hub.yaml" 4 "$ST"
assert_contains "role names the missing hub.yaml" "$OUT" "hub.yaml is missing"
run "$sb/scripts/role.sh" sync
assert_eq "role sync exits 4 without hub.yaml" 4 "$ST"
run "$sb/scripts/role.sh" gw
assert_eq "role gw exits 4 without hub.yaml" 4 "$ST"
run "$sb/scripts/role.sh" --help
assert_eq "role --help still exits 0 without hub.yaml" 0 "$ST"
run "$sb/scripts/role.sh" totally-bogus
assert_eq "role unknown subcommand still exit 2 without hub.yaml" 2 "$ST"
rm -rf "$sb"

# ===========================================================================
echo "== lan-ip.sh dependency preflight (no ifconfig/ip, no python3) =="
# lan-ip.sh must fail with a single clear 127 on every real subcommand when
# the tools it needs are absent, instead of a misleading "cannot find parent
# iface". Help/usage stay plain shell with their usual exit codes.

sb="$(make_sandbox false)"

# PATH with python3+awk+dirname but neither ifconfig nor ip.
NONET_BIN="$(mktemp -d)"
for t in python3 awk dirname; do
  p="$(command -v "$t" 2>/dev/null)" && [ -n "$p" ] && ln -s "$p" "$NONET_BIN/$t"
done
for sub in status up down; do
  run env PATH="$NONET_BIN" "$sb/scripts/lan-ip.sh" "$sub"
  assert_eq "lan-ip $sub exits 127 without ifconfig/ip" 127 "$ST"
  assert_contains "lan-ip $sub names the missing net tool" "$OUT" "ifconfig/ip"
  assert_contains "lan-ip $sub says nothing was changed" "$OUT" "nothing was changed"
done
run env PATH="$NONET_BIN" "$sb/scripts/lan-ip.sh"
assert_eq "lan-ip no-arg (status) exits 127 without ifconfig/ip" 127 "$ST"
for arg in -h --help help; do
  run env PATH="$NONET_BIN" "$sb/scripts/lan-ip.sh" "$arg"
  assert_eq "lan-ip $arg still exit 0 without net tools" 0 "$ST"
  assert_contains "lan-ip $arg prints usage" "$OUT" "up|down|status"
done
run env PATH="$NONET_BIN" "$sb/scripts/lan-ip.sh" bogus
assert_eq "lan-ip bad subcommand still exit 2 without net tools" 2 "$ST"
rm -rf "$NONET_BIN"

# python3 missing (a fake ifconfig is present): 127 naming python3.
NOPY_NET_BIN="$(mktemp -d)"
for t in awk dirname; do
  p="$(command -v "$t" 2>/dev/null)" && [ -n "$p" ] && ln -s "$p" "$NOPY_NET_BIN/$t"
done
printf '#!/bin/sh\nexit 0\n' >"$NOPY_NET_BIN/ifconfig"
chmod +x "$NOPY_NET_BIN/ifconfig"
run env PATH="$NOPY_NET_BIN" "$sb/scripts/lan-ip.sh" status
assert_eq "lan-ip status exits 127 without python3" 127 "$ST"
assert_contains "lan-ip names missing python3" "$OUT" "python3"
rm -rf "$NOPY_NET_BIN"
rm -rf "$sb"

# The interpreter is one half; lib/hubconf.py is what it is asked to run, and
# the three hub.yaml reads are plain assignments — so under `set -e` a module
# that cannot answer ended the command there with python's own status: 2 for an
# absent file, which in this script means a usage error or `sudo -n` with no
# cached credentials, and 1 for a syntax error, which means a refusal that names
# a key. Neither said the thing a mutating path has to say, and which every
# other refusal here does say: nothing was changed. Exit 4 is what
# scripts/status.sh answers the same case with.
for hubconf_state in missing broken; do
  sb_ip="$(make_sandbox false)"
  case "$hubconf_state" in
    missing) rm -f "$sb_ip/lib/hubconf.py" ;;
    broken) printf 'def broken(:\n' >"$sb_ip/lib/hubconf.py" ;;
  esac
  for sub in status up down; do
    run_split env XH_OFFLINE=1 "$sb_ip/scripts/lan-ip.sh" "$sub"
    assert_eq "lan-ip $sub with a [$hubconf_state] hubconf exits 4" 4 "$ST"
    assert_contains "lan-ip $sub with a [$hubconf_state] hubconf names the module" \
      "$ERR" "lib/hubconf.py could not answer"
    assert_contains "lan-ip $sub with a [$hubconf_state] hubconf says nothing was changed" \
      "$ERR" "nothing was changed"
    assert_eq "lan-ip $sub with a [$hubconf_state] hubconf keeps stdout empty" "" "$OUT"
  done
  # Help and usage errors are decided above the preflight and keep their codes.
  run env XH_OFFLINE=1 "$sb_ip/scripts/lan-ip.sh" --help
  assert_eq "lan-ip --help with a [$hubconf_state] hubconf still exits 0" 0 "$ST"
  run env XH_OFFLINE=1 "$sb_ip/scripts/lan-ip.sh" bogus
  assert_eq "lan-ip bogus with a [$hubconf_state] hubconf still exits 2" 2 "$ST"
  rm -rf "$sb_ip"
done

# The refusal is about the reader and not about hub.yaml: hubconf answers 0 with
# the caller default for a hub.yaml that is absent or unparseable, and
# "local.host missing in hub.yaml" (exit 1) is this script's own answer for the
# value being unusable.
sb_ip="$(make_sandbox false)"
rm -f "$sb_ip/hub.yaml"
run_split env XH_OFFLINE=1 "$sb_ip/scripts/lan-ip.sh" status
assert_eq "lan-ip without hub.yaml is not the hubconf refusal" 1 "$ST"
assert_contains "lan-ip without hub.yaml names local.host" "$ERR" "local.host missing"
assert_not_contains "lan-ip without hub.yaml does not blame hubconf" "$ERR" \
  "lib/hubconf.py could not answer"
rm -rf "$sb_ip"

# ===========================================================================
echo "== lan-ip.sh alias behaviour (fake ifconfig/sudo; only explicit up mutates) =="
# A stateful fake ifconfig tracks which inet addrs sit on en0 and records
# every call, so we can assert that read paths never issue an alias command.

# local.host (.204) differs from mac_host (.206) so the alias path is live.
sb="$(make_sandbox false)"
sed 's/^  host: "192.168.1.206"/  host: "192.168.1.204"/' "$sb/hub.yaml" >"$sb/hub.yaml.tmp" \
  && mv "$sb/hub.yaml.tmp" "$sb/hub.yaml"

NET_BIN="$(mktemp -d)"
NET_STATE="$NET_BIN/inet.state"
NET_CALLS="$NET_BIN/net.calls"
printf '192.168.1.206\n' >"$NET_STATE"
: >"$NET_CALLS"

cat >"$NET_BIN/ifconfig" <<EOF
#!/bin/sh
STATE="$NET_STATE"
CALLS="$NET_CALLS"
EOF
cat >>"$NET_BIN/ifconfig" <<'EOF'
echo "ifconfig $*" >>"$CALLS"
emit_en0() {
  printf 'en0: flags=8863<UP,BROADCAST,SMART,RUNNING> mtu 1500\n'
  printf '\tether aa:bb:cc:dd:ee:01\n'
  while read -r addr; do
    [ -n "$addr" ] && printf '\tinet %s netmask 0xffffff00 broadcast 192.168.1.255\n' "$addr"
  done <"$STATE"
}
case "$*" in
  -a | en0) emit_en0 ;;
  en7)
    echo "ifconfig: interface en7 does not exist" >&2
    exit 1
    ;;
  "en0 inet "*" -alias")
    grep -vx "$3" "$STATE" >"$STATE.tmp" || true
    mv "$STATE.tmp" "$STATE"
    ;;
  "en0 inet "*" alias")
    grep -qx "$3" "$STATE" || echo "$3" >>"$STATE"
    ;;
  *) exit 1 ;;
esac
EOF

cat >"$NET_BIN/route" <<'EOF'
#!/bin/sh
printf '   route to: %s\n' "$3"
printf '  interface: en0\n'
EOF
cat >"$NET_BIN/ping" <<'EOF'
#!/bin/sh
exit 1
EOF
cat >"$NET_BIN/arp" <<'EOF'
#!/bin/sh
echo "? ($2) at (incomplete) on en0 ifscope [ethernet]"
EOF
cat >"$NET_BIN/sudo" <<'EOF'
#!/bin/sh
[ "$1" = "-n" ] && shift
[ "$1" = "true" ] && exit 0
exec "$@"
EOF
chmod +x "$NET_BIN/ifconfig" "$NET_BIN/route" "$NET_BIN/ping" "$NET_BIN/arp" "$NET_BIN/sudo"

# sudo variant whose -n probe always fails (no cached credentials).
SUDOFAIL_BIN="$(mktemp -d)"
printf '#!/bin/sh\nexit 1\n' >"$SUDOFAIL_BIN/sudo"
chmod +x "$SUDOFAIL_BIN/sudo"

# No-arg default is read-only status: exit 0, alias=down, no alias call.
run env PATH="$NET_BIN:$PATH" "$sb/scripts/lan-ip.sh"
assert_eq "lan-ip no-arg exit 0" 0 "$ST"
assert_contains "lan-ip no-arg reports alias=down" "$OUT" "alias=down"
assert_contains "lan-ip no-arg detected en0" "$OUT" "iface=en0"
if grep -q "alias" "$NET_CALLS"; then
  fail "lan-ip no-arg must never issue an alias command"
else
  pass "lan-ip no-arg issued no alias command"
fi

# Explicit status is equally read-only.
run env PATH="$NET_BIN:$PATH" "$sb/scripts/lan-ip.sh" status
assert_eq "lan-ip status exit 0" 0 "$ST"
assert_contains "lan-ip status reports alias=down" "$OUT" "alias=down"
if grep -q "alias" "$NET_CALLS"; then
  fail "lan-ip status must never issue an alias command"
else
  pass "lan-ip status issued no alias command"
fi

# up without passwordless sudo: exit 2, print the exact command, mutate nothing.
run env PATH="$SUDOFAIL_BIN:$NET_BIN:$PATH" "$sb/scripts/lan-ip.sh" up
assert_eq "lan-ip up without sudo -n exit 2" 2 "$ST"
assert_contains "lan-ip up prints the exact sudo command" "$OUT" \
  "sudo ifconfig en0 inet 192.168.1.204 netmask 255.255.255.0 alias"
if grep -qx 192.168.1.204 "$NET_STATE"; then
  fail "lan-ip up without sudo must not add the alias"
else
  pass "lan-ip up without sudo left the NIC alone"
fi

# Explicit up adds the alias; a second up is idempotent.
run env PATH="$NET_BIN:$PATH" "$sb/scripts/lan-ip.sh" up
assert_eq "lan-ip up exit 0" 0 "$ST"
assert_contains "lan-ip up reports the alias" "$OUT" "ok: 192.168.1.204 on en0"
if grep -qx 192.168.1.204 "$NET_STATE"; then
  pass "lan-ip up added the alias to the fake NIC"
else
  fail "lan-ip up should have added the alias to the fake NIC"
fi
run env PATH="$NET_BIN:$PATH" "$sb/scripts/lan-ip.sh" up
assert_eq "lan-ip up again exit 0" 0 "$ST"
assert_contains "lan-ip up again reports already on" "$OUT" "already on en0"

run env PATH="$NET_BIN:$PATH" "$sb/scripts/lan-ip.sh" status
assert_contains "lan-ip status sees the alias up" "$OUT" "alias=up"

# down removes it; a second down is an idempotent success.
run env PATH="$NET_BIN:$PATH" "$sb/scripts/lan-ip.sh" down
assert_eq "lan-ip down exit 0" 0 "$ST"
assert_contains "lan-ip down reports the removal" "$OUT" "ok: removed 192.168.1.204 from en0"
if grep -qx 192.168.1.204 "$NET_STATE"; then
  fail "lan-ip down should have removed the alias"
else
  pass "lan-ip down removed the alias"
fi
run env PATH="$NET_BIN:$PATH" "$sb/scripts/lan-ip.sh" down
assert_eq "lan-ip down again exit 0" 0 "$ST"
assert_contains "lan-ip down again reports not on" "$OUT" "not on en0"

# ---- the offline floor did not reach the one thing here that leaves the box --
# cmd_status is the no-argument default and the header of this file documents it
# as a read path, but it ends in `ping -c1` of local.host — so `XH_OFFLINE=1 xh
# ip` put ICMP on the LAN out of the command an operator runs to see what is
# configured. Same hole scripts/status.sh's curl had, and README calls this
# switch a floor: an operator who has just watched `xh peers` and `xh devices`
# honour it has no reason to expect this one not to.
#
# The fake ping records its argv, so "no packet" is asserted on the call and not
# only on the printed line.
PINGREC_BIN="$(mktemp -d)"
PINGREC_CALLS="$PINGREC_BIN/ping.calls"
: >"$PINGREC_CALLS"
cat >"$PINGREC_BIN/ping" <<EOF
#!/bin/sh
echo "ping \$*" >>"$PINGREC_CALLS"
exit 0
EOF
chmod +x "$PINGREC_BIN/ping"

# Online first, so the assertions below are about the switch and not about a
# ping that was never going to run.
: >"$PINGREC_CALLS"
run_online PATH="$PINGREC_BIN:$NET_BIN:$PATH" "$sb/scripts/lan-ip.sh" status
assert_eq "lan-ip status online exit 0" 0 "$ST"
assert_contains "lan-ip status online reports a measured ping" "$OUT" "ping=ok"
if [ -s "$PINGREC_CALLS" ]; then
  pass "lan-ip status online pinged local.host"
else
  fail "lan-ip status online should have pinged local.host"
fi
assert_contains "lan-ip status online pinged the configured address" \
  "$(cat "$PINGREC_CALLS")" "192.168.1.204"

for var in XH_OFFLINE XH_LAN_IP_OFFLINE; do
  : >"$PINGREC_CALLS"
  run env PATH="$PINGREC_BIN:$NET_BIN:$PATH" "$var=1" \
    "$sb/scripts/lan-ip.sh" status
  assert_eq "lan-ip status exit 0 under $var" 0 "$ST"
  assert_contains "lan-ip status says skipped under $var" "$OUT" "ping=skipped (offline)"
  assert_eq "lan-ip status opens no ping under $var" "" "$(cat "$PINGREC_CALLS")"
  # The rest of the report is unchanged: this is a floor on the wire, not a
  # reason to stop reporting what is configured.
  assert_contains "lan-ip status still reports the iface under $var" "$OUT" "iface=en0"
  assert_contains "lan-ip status still reports the alias state under $var" "$OUT" "alias="
  # The neighbour-table read sends nothing and stays.
  assert_contains "lan-ip status still reads arp under $var" "$OUT" "arp:"
done

# The no-argument default is the same command, and it is the one an operator
# reaches for.
: >"$PINGREC_CALLS"
run env PATH="$PINGREC_BIN:$NET_BIN:$PATH" XH_OFFLINE=1 "$sb/scripts/lan-ip.sh"
assert_eq "lan-ip no-arg exit 0 under XH_OFFLINE" 0 "$ST"
assert_contains "lan-ip no-arg says skipped under XH_OFFLINE" "$OUT" "ping=skipped (offline)"
assert_eq "lan-ip no-arg opens no ping under XH_OFFLINE" "" "$(cat "$PINGREC_CALLS")"

# A floor, not a default: the padded spelling the python readers strip is
# offline here too (xh_offline does the stripping).
: >"$PINGREC_CALLS"
run env PATH="$PINGREC_BIN:$NET_BIN:$PATH" XH_OFFLINE=" 1" "$sb/scripts/lan-ip.sh" status
assert_contains "lan-ip status honours a padded XH_OFFLINE" "$OUT" "ping=skipped (offline)"
assert_eq "lan-ip status opens no ping for a padded XH_OFFLINE" "" "$(cat "$PINGREC_CALLS")"

# `up` is an explicit mutation the operator asked for by name, so the alias is
# still added — what stops is the reachability claim in its success line.
: >"$PINGREC_CALLS"
run env PATH="$PINGREC_BIN:$NET_BIN:$PATH" XH_OFFLINE=1 "$sb/scripts/lan-ip.sh" up
assert_eq "lan-ip up exit 0 under XH_OFFLINE" 0 "$ST"
assert_contains "lan-ip up still reports the alias under XH_OFFLINE" "$OUT" \
  "ok: 192.168.1.204 on en0"
assert_contains "lan-ip up claims no reachability under XH_OFFLINE" "$OUT" \
  "ping=skipped (offline)"
assert_eq "lan-ip up opens no ping under XH_OFFLINE" "" "$(cat "$PINGREC_CALLS")"
if grep -qx 192.168.1.204 "$NET_STATE"; then
  pass "lan-ip up still added the alias under XH_OFFLINE"
else
  fail "lan-ip up should still add the alias under XH_OFFLINE"
fi
run env PATH="$PINGREC_BIN:$NET_BIN:$PATH" XH_OFFLINE=1 "$sb/scripts/lan-ip.sh" down
assert_eq "lan-ip down exit 0 under XH_OFFLINE" 0 "$ST"
if grep -qx 192.168.1.204 "$NET_STATE"; then
  fail "lan-ip down should still remove the alias under XH_OFFLINE"
else
  pass "lan-ip down still removed the alias under XH_OFFLINE"
fi
rm -rf "$PINGREC_BIN"

echo "== lan-ip.sh: the neighbour-table read must not resolve a name =="
# arp displays addresses symbolically unless told `-n`, so a call without it is
# a reverse DNS lookup — egress, from `xh ip` with no subcommand, which this
# script documents as a read path and which XH_OFFLINE does not gate because the
# read was believed to send nothing. The old fallback was `arp -n "$HUB_IP" ||
# arp "$HUB_IP"`, and BSD arp — the macOS one en0/en7 is written for — exits 1
# when the address has no entry, which is the ordinary state of local.host
# before `up` runs. So the common case of the default subcommand resolved a
# name, and the fake arp above never showed it: it exits 0 and records nothing.
#
# This arp is the BSD one: it records its whole argv and fails on a miss.
BSDARP_BIN="$(mktemp -d)"
BSDARP_CALLS="$BSDARP_BIN/arp.calls"
: >"$BSDARP_CALLS"
cat >"$BSDARP_BIN/arp" <<EOF
#!/bin/sh
echo "\$*" >>"$BSDARP_CALLS"
for a in "\$@"; do
  case "\$a" in -n) ;; -*) ;; *) target="\$a" ;;
  esac
done
echo "\$target (\$target) -- no entry"
exit 1
EOF
chmod +x "$BSDARP_BIN/arp"
run env PATH="$BSDARP_BIN:$NET_BIN:$PATH" "$sb/scripts/lan-ip.sh" status
assert_eq "lan-ip status exit 0 with a BSD arp that misses" 0 "$ST"
assert_contains "lan-ip status still prints an arp line" "$OUT" "arp:"
assert_contains "lan-ip status asked arp for the numeric form" \
  "$(cat "$BSDARP_CALLS")" "-n 192.168.1.204"
# The whole point: exactly one call, and it carried -n.
assert_eq "lan-ip status calls arp once" 1 "$(wc -l <"$BSDARP_CALLS" | tr -d ' ')"
while read -r _call; do
  case "$_call" in
    *-n*) pass "lan-ip status arp call is numeric [$_call]" ;;
    *) fail "lan-ip status resolved a name: arp $_call" ;;
  esac
done <"$BSDARP_CALLS"
# And under the offline floor, where a lookup is the one thing forbidden.
: >"$BSDARP_CALLS"
run env PATH="$BSDARP_BIN:$NET_BIN:$PATH" XH_OFFLINE=1 "$sb/scripts/lan-ip.sh"
assert_eq "lan-ip no-arg exit 0 under XH_OFFLINE with a BSD arp" 0 "$ST"
# Still read — the neighbour table is local and this is not a floor on reading
# it — but read numerically, which under the offline switch is the whole point.
assert_eq "lan-ip no-arg calls arp once under XH_OFFLINE" 1 \
  "$(wc -l <"$BSDARP_CALLS" | tr -d ' ')"
while read -r _call; do
  case "$_call" in
    *-n*) pass "lan-ip no-arg arp call is numeric under XH_OFFLINE [$_call]" ;;
    *) fail "lan-ip no-arg resolved a name under XH_OFFLINE: arp $_call" ;;
  esac
done <"$BSDARP_CALLS"
# A missing entry reads as "none" rather than as a resolved answer, and the
# report keeps its shape: one `arp:` line.
assert_contains "lan-ip reports an absent neighbour entry" "$OUT" "arp: "
assert_eq "lan-ip prints exactly one arp line" 1 \
  "$(printf '%s\n' "$OUT" | grep -c '^arp: ')"
# An arp that prints pages, or bytes with a newline in them, must not turn one
# report line into many: the value comes from a tool, and its length is not
# this script's to assume.
cat >"$BSDARP_BIN/arp" <<'EOF'
#!/bin/sh
i=0
while [ "$i" -lt 5 ]; do
  echo "line $i $(printf 'x%.0s' $(seq 1 400))"
  i=$((i + 1))
done
EOF
chmod +x "$BSDARP_BIN/arp"
run env PATH="$BSDARP_BIN:$NET_BIN:$PATH" "$sb/scripts/lan-ip.sh" status
assert_eq "lan-ip status exit 0 with a chatty arp" 0 "$ST"
assert_eq "lan-ip keeps one arp line for a chatty arp" 1 \
  "$(printf '%s\n' "$OUT" | grep -c '^arp: ')"
if [ "$(printf '%s\n' "$OUT" | grep '^arp: ' | wc -c | tr -d ' ')" -le 220 ]; then
  pass "lan-ip bounds the arp line"
else
  fail "lan-ip left the arp line unbounded"
fi
rm -rf "$BSDARP_BIN"

echo "== lan-ip.sh: a trailing word was dropped and the subcommand ran as root =="
# Only $1 was read, so every word after it vanished and the command that ran
# was not the command on the line. Two of the three subcommands act as root:
# `down --dry-run` issued `sudo ifconfig en0 inet 192.168.1.204 -alias`, took
# the address off the NIC and exited 0, which is also what a real dry run would
# have looked like. The NIC state below is the assertion; the exit code alone
# would have passed before the fix.
: >"$NET_CALLS"
for bad_arg in 192.168.1.250 --dry-run -n extra; do
  run env PATH="$NET_BIN:$PATH" "$sb/scripts/lan-ip.sh" up "$bad_arg"
  assert_eq "lan-ip up '$bad_arg' exit 2" 2 "$ST"
  assert_contains "lan-ip up '$bad_arg' names the argument" "$OUT" \
    "unexpected argument '$bad_arg'"
  assert_contains "lan-ip up '$bad_arg' prints usage" "$OUT" "up|down|status"
  if grep -qx 192.168.1.204 "$NET_STATE"; then
    fail "lan-ip up '$bad_arg' must not alias local.host"
  else
    pass "lan-ip up '$bad_arg' left the NIC alone"
  fi
done
if grep -q "alias" "$NET_CALLS"; then
  fail "lan-ip up with a trailing word must issue no alias command"
else
  pass "lan-ip up with a trailing word issued no alias command"
fi

# down is the dangerous half: the alias is up, so a dropped word used to mean a
# removal. Refusing has to leave it exactly where it was.
run env PATH="$NET_BIN:$PATH" "$sb/scripts/lan-ip.sh" up
assert_eq "lan-ip up (setup for the down guard) exit 0" 0 "$ST"
: >"$NET_CALLS"
for bad_arg in --dry-run -n 192.168.1.204; do
  run env PATH="$NET_BIN:$PATH" "$sb/scripts/lan-ip.sh" down "$bad_arg"
  assert_eq "lan-ip down '$bad_arg' exit 2" 2 "$ST"
  assert_contains "lan-ip down '$bad_arg' names the argument" "$OUT" \
    "unexpected argument '$bad_arg'"
  if grep -qx 192.168.1.204 "$NET_STATE"; then
    pass "lan-ip down '$bad_arg' left the alias in place"
  else
    fail "lan-ip down '$bad_arg' removed the alias"
  fi
done
if grep -q -- "-alias" "$NET_CALLS"; then
  fail "lan-ip down with a trailing word must issue no removal"
else
  pass "lan-ip down with a trailing word issued no removal"
fi

# status is read-only, but a word nobody parsed is still a usage error, and it
# answers before hub.yaml or the NIC is read at all.
run env PATH="$NET_BIN:$PATH" "$sb/scripts/lan-ip.sh" status extra
assert_eq "lan-ip status with a trailing word exit 2" 2 "$ST"
assert_not_contains "lan-ip status with a trailing word reports nothing" "$OUT" "iface="

# `xh ip` and `xh lan ip` both exec this script with "$@"; neither layer
# checked, so the guard has to hold through both spellings.
run env PATH="$NET_BIN:$PATH" "$sb/scripts/xh" ip down --dry-run
assert_eq "xh ip down --dry-run exit 2" 2 "$ST"
run env PATH="$NET_BIN:$PATH" "$sb/scripts/xh" lan ip down --dry-run
assert_eq "xh lan ip down --dry-run exit 2" 2 "$ST"
if grep -qx 192.168.1.204 "$NET_STATE"; then
  pass "xh ip / xh lan ip down --dry-run left the alias in place"
else
  fail "xh ip / xh lan ip down --dry-run removed the alias"
fi
run env PATH="$NET_BIN:$PATH" "$sb/scripts/lan-ip.sh" down
assert_eq "lan-ip down (cleanup) exit 0" 0 "$ST"

# The guard is above the python3 / ifconfig preflight, so a bare box gets the
# usage error rather than the 127 that preflight reports — the same place the
# bad-subcommand and help branches already answer from.
BARE_BIN="$(mktemp -d)"
for t in awk dirname; do
  p="$(command -v "$t" 2>/dev/null)" && [ -n "$p" ] && ln -s "$p" "$BARE_BIN/$t"
done
run env PATH="$BARE_BIN" "$sb/scripts/lan-ip.sh" down --dry-run
assert_eq "lan-ip down --dry-run exit 2 without python3 or net tools" 2 "$ST"
assert_contains "lan-ip down --dry-run names the argument on a bare box" "$OUT" \
  "unexpected argument '--dry-run'"
assert_not_contains "lan-ip down --dry-run stops before the preflight" "$OUT" \
  "nothing was changed"
rm -rf "$BARE_BIN"
rm -rf "$sb"

# mac_host guard: local.host == mac_host (the sandbox default) means the
# advertise is the Mac primary — up never aliases it, down never removes it.
sb="$(make_sandbox false)"
printf '192.168.1.206\n' >"$NET_STATE"
: >"$NET_CALLS"

run env PATH="$NET_BIN:$PATH" "$sb/scripts/lan-ip.sh" up
assert_eq "lan-ip up on mac_host exit 0" 0 "$ST"
assert_contains "lan-ip up on mac_host says alias not required" "$OUT" "alias not required"
if grep -q "alias" "$NET_CALLS"; then
  fail "lan-ip up must not alias the Mac primary"
else
  pass "lan-ip up did not alias the Mac primary"
fi

run env PATH="$NET_BIN:$PATH" "$sb/scripts/lan-ip.sh" down
assert_eq "lan-ip down on mac_host exit 1" 1 "$ST"
assert_contains "lan-ip down refuses the mac_host" "$OUT" "refusing to remove mac_host"
if grep -qx 192.168.1.206 "$NET_STATE"; then
  pass "lan-ip down left the mac_host address in place"
else
  fail "lan-ip down must never remove the mac_host address"
fi

run env PATH="$NET_BIN:$PATH" "$sb/scripts/lan-ip.sh" status
assert_contains "lan-ip status reports not-required" "$OUT" "alias=not-required"
assert_contains "lan-ip status sees the primary up" "$OUT" "primary=up"

# Primary down (NIC lost .206): up still refuses to fake it with an alias.
printf '192.168.1.99\n' >"$NET_STATE"
: >"$NET_CALLS"
run env PATH="$NET_BIN:$PATH" "$sb/scripts/lan-ip.sh" up
assert_eq "lan-ip up with primary down exit 1" 1 "$ST"
assert_contains "lan-ip up refuses to alias the Mac primary" "$OUT" \
  "refusing to alias the Mac primary"
if grep -q "alias" "$NET_CALLS"; then
  fail "lan-ip up must not alias a downed Mac primary"
else
  pass "lan-ip up issued no alias command for the downed primary"
fi
rm -rf "$sb" "$NET_BIN" "$SUDOFAIL_BIN"

# ===========================================================================
echo "== lan-ip.sh iproute2 fallback (fake ip, no ifconfig on PATH) =="
# On a box with iproute2 but no ifconfig the same subcommands work through
# `ip addr add/del`; the PATH here truly lacks ifconfig.

sb="$(make_sandbox false)"
sed 's/^  host: "192.168.1.206"/  host: "192.168.1.204"/' "$sb/hub.yaml" >"$sb/hub.yaml.tmp" \
  && mv "$sb/hub.yaml.tmp" "$sb/hub.yaml"

IPT_BIN="$(mktemp -d)"
for t in python3 awk dirname grep mv; do
  p="$(command -v "$t" 2>/dev/null)" && [ -n "$p" ] && ln -s "$p" "$IPT_BIN/$t"
done
IPT_STATE="$IPT_BIN/inet.state"
IPT_CALLS="$IPT_BIN/net.calls"
printf '192.168.1.206\n' >"$IPT_STATE"
: >"$IPT_CALLS"

cat >"$IPT_BIN/ip" <<EOF
#!/bin/sh
STATE="$IPT_STATE"
CALLS="$IPT_CALLS"
EOF
cat >>"$IPT_BIN/ip" <<'EOF'
echo "ip $*" >>"$CALLS"
emit_addrs() {
  while read -r addr; do
    [ -n "$addr" ] && printf '2: en0    inet %s/24 brd 192.168.1.255 scope global en0\n' "$addr"
  done <"$STATE"
}
case "$*" in
  "-4 -o addr show" | "-4 -o addr show dev en0") emit_addrs ;;
  "route get "*)
    echo "192.168.1.202 via 192.168.1.1 dev en0 src 192.168.1.206 uid 501"
    ;;
  "link show en0")
    printf '2: en0: <BROADCAST,MULTICAST,UP> mtu 1500\n'
    printf '    link/ether aa:bb:cc:dd:ee:01 brd ff:ff:ff:ff:ff:ff\n'
    ;;
  "neigh show to "*) : ;;
  "addr add "*" dev en0")
    a="${3%/*}"
    grep -qx "$a" "$STATE" || echo "$a" >>"$STATE"
    ;;
  "addr del "*" dev en0")
    a="${3%/*}"
    grep -vx "$a" "$STATE" >"$STATE.tmp" || true
    mv "$STATE.tmp" "$STATE"
    ;;
  *) exit 1 ;;
esac
EOF
cat >"$IPT_BIN/sudo" <<'EOF'
#!/bin/sh
[ "$1" = "-n" ] && shift
[ "$1" = "true" ] && exit 0
exec "$@"
EOF
chmod +x "$IPT_BIN/ip" "$IPT_BIN/sudo"

# status works read-only via ip (no ifconfig anywhere on this PATH); with no
# ping binary the ping line says so instead of pretending the host is down.
#
# The offline switches are cleared explicitly, for the reason lib/test_peers.py
# gives: this suite must assert the same things under `XH_OFFLINE=1 bash
# scripts/test-shell.sh` as under a bare run, and "skipped (offline)" is
# answered ahead of "ping not on PATH" — which is the whole point of a floor.
run_online PATH="$IPT_BIN" "$sb/scripts/lan-ip.sh" status
assert_eq "lan-ip status via ip exit 0" 0 "$ST"
assert_contains "lan-ip status via ip detected en0" "$OUT" "iface=en0"
assert_contains "lan-ip status via ip reports alias=down" "$OUT" "alias=down"
assert_contains "lan-ip status via ip reads the ether" "$OUT" "ether=aa:bb:cc:dd:ee:01"
assert_contains "lan-ip status via ip marks ping unavailable" "$OUT" "ping=unavailable"
if grep -q "addr add" "$IPT_CALLS"; then
  fail "lan-ip status via ip must not add an address"
else
  pass "lan-ip status via ip added no address"
fi

# up/down go through `ip addr add/del` with the /24 prefix.
run env PATH="$IPT_BIN" "$sb/scripts/lan-ip.sh" up
assert_eq "lan-ip up via ip exit 0" 0 "$ST"
assert_contains "lan-ip up via ip reports the alias" "$OUT" "ok: 192.168.1.204 on en0"
assert_contains "lan-ip up via ip used addr add /24" "$(cat "$IPT_CALLS")" \
  "addr add 192.168.1.204/24 dev en0"

run env PATH="$IPT_BIN" "$sb/scripts/lan-ip.sh" down
assert_eq "lan-ip down via ip exit 0" 0 "$ST"
assert_contains "lan-ip down via ip reports the removal" "$OUT" "ok: removed 192.168.1.204 from en0"
assert_contains "lan-ip down via ip used addr del /24" "$(cat "$IPT_CALLS")" \
  "addr del 192.168.1.204/24 dev en0"
rm -rf "$sb" "$IPT_BIN"

# ===========================================================================
echo "== lan-ip.sh: production.host reaches the routing table =="
# detect_iface asks which interface would carry traffic to production.host when
# mac_host is not on any NIC, and `ip route get` / `route -n get` resolve a name
# before answering. So a hub.yaml value that is not a host is a DNS lookup out
# of a read path documented as touching nothing but the NIC, and a leading "-"
# is an option to route rather than a target. Same grammar scripts/peers.py and
# scripts/status.sh apply to this key.

make_route_bin() {  # echoes a dir holding a fake `ip` that records every call
  _rb="$(mktemp -d)"
  for _t in python3 awk dirname grep mv; do
    _p="$(command -v "$_t" 2>/dev/null)" && [ -n "$_p" ] && ln -s "$_p" "$_rb/$_t"
  done
  # Only the Mac's own .204 is up: mac_host (.206) is absent, so detect_iface
  # falls through to the route hint, which is the call under test.
  printf '192.168.1.204\n' >"$_rb/inet.state"
  : >"$_rb/net.calls"
  cat >"$_rb/ip" <<EOF
#!/bin/sh
STATE="$_rb/inet.state"
CALLS="$_rb/net.calls"
EOF
  cat >>"$_rb/ip" <<'EOF'
echo "ip $*" >>"$CALLS"
case "$*" in
  "-4 -o addr show" | "-4 -o addr show dev en0")
    while read -r addr; do
      [ -n "$addr" ] && printf '2: en0    inet %s/24 brd 192.168.1.255 scope global en0\n' "$addr"
    done <"$STATE"
    ;;
  "route get "*) echo "192.168.1.202 via 192.168.1.1 dev en0 src 192.168.1.204 uid 501" ;;
  "link show en0")
    printf '2: en0: <BROADCAST,MULTICAST,UP> mtu 1500\n'
    printf '    link/ether aa:bb:cc:dd:ee:01 brd ff:ff:ff:ff:ff:ff\n'
    ;;
  "neigh show to "*) : ;;
  *) exit 1 ;;
esac
EOF
  chmod +x "$_rb/ip"
  echo "$_rb"
}

for bad_route_host in "192.168.1.202@evil.example" "http://evil.example/" "-f" \
                      "192.168.1.202 evil" "$(printf '\xef\xbc\x91\xef\xbc\x99\xef\xbc\x92')"; do
  sb="$(make_sandbox false)"
  sed -i.bak 's|^  host: "192.168.1.206"|  host: "192.168.1.204"|' "$sb/hub.yaml"
  sed -i.bak "s|^  host: 192.168.1.202\$|  host: \"$bad_route_host\"|" "$sb/hub.yaml"
  RT_BIN="$(make_route_bin)"
  run env PATH="$RT_BIN" "$sb/scripts/lan-ip.sh" status
  assert_eq "lan-ip refuses to route to a bad production.host [$bad_route_host]" 1 "$ST"
  assert_contains "lan-ip says why the route hint was skipped" "$OUT" \
    "the route hint was skipped"
  if grep -q "route get" "$RT_BIN/net.calls"; then
    fail "lan-ip must not hand a malformed production.host to the routing table [$bad_route_host]"
  else
    pass "lan-ip issued no route lookup for [$bad_route_host]"
  fi
  rm -rf "$sb" "$RT_BIN"
done

# A host the grammar accepts is still handed to the routing table, unchanged,
# and still resolves the parent interface.
sb="$(make_sandbox false)"
sed -i.bak 's|^  host: "192.168.1.206"|  host: "192.168.1.204"|' "$sb/hub.yaml"
RT_BIN="$(make_route_bin)"
run env PATH="$RT_BIN" "$sb/scripts/lan-ip.sh" status
assert_eq "lan-ip status via the route hint exit 0" 0 "$ST"
assert_contains "lan-ip found en0 through the route hint" "$OUT" "iface=en0"
assert_contains "lan-ip asked the routing table for production.host" \
  "$(cat "$RT_BIN/net.calls")" "route get 192.168.1.202"
rm -rf "$sb" "$RT_BIN"

# ===========================================================================
echo "== lan-ip.sh: local.host is the value that reaches sudo =="
# production.host was not the only unchecked key in this script, and it was the
# less dangerous one. local.host reaches:
#
#   * `sudo ifconfig <iface> inet $HUB_IP netmask 255.255.255.0 alias` and
#     `sudo ip addr add $HUB_IP/24 dev <iface>` — as root, and echoed verbatim
#     for the operator to paste when `sudo -n` has nothing cached;
#   * `ping -c1 -W <n> $HUB_IP` and `arp -n $HUB_IP` in cmd_status, the no-arg
#     default, documented as touching nothing but the NIC. A name there is a DNS
#     lookup and a leading "-" is an option to ping and arp, not a target.

# A fake NIC that records every call, plus a sudo that records what it was asked
# to run rather than running it. LAN_BIN is used by both blocks below.
make_lanip_bin() {  # echoes a dir; $dir/net.calls holds every call
  _lb="$(mktemp -d)"
  for _t in python3 awk dirname grep sed cat tr; do
    _p="$(command -v "$_t" 2>/dev/null)" && [ -n "$_p" ] && ln -s "$_p" "$_lb/$_t"
  done
  : >"$_lb/net.calls"
  printf '%s\n' "$1" >"$_lb/inet.state"
  cat >"$_lb/ifconfig" <<EOF
#!/bin/sh
STATE="$_lb/inet.state"
CALLS="$_lb/net.calls"
EOF
  cat >>"$_lb/ifconfig" <<'EOF'
echo "ifconfig $*" >>"$CALLS"
case "$*" in
  -a | en0)
    printf 'en0: flags=8863<UP,BROADCAST,SMART,RUNNING> mtu 1500\n'
    printf '\tether aa:bb:cc:dd:ee:01\n'
    while read -r addr; do
      [ -n "$addr" ] && printf '\tinet %s netmask 0xffffff00\n' "$addr"
    done <"$STATE"
    ;;
  # Stateful, so "the Mac primary is still on the NIC" is a fact about the
  # fake NIC rather than about a call that was merely not recorded.
  "en0 inet "*" -alias")
    grep -vx "$3" "$STATE" >"$STATE.tmp" || true
    mv "$STATE.tmp" "$STATE"
    ;;
  "en0 inet "*" alias")
    grep -qx "$3" "$STATE" || echo "$3" >>"$STATE"
    ;;
  *) exit 1 ;;
esac
EOF
  for _cmd in route ping arp; do
    cat >"$_lb/$_cmd" <<EOF
#!/bin/sh
echo "$_cmd \$*" >>"$_lb/net.calls"
EOF
  done
  # route has to answer, or detect_iface falls through past the case under test.
  printf '%s\n' 'printf "  interface: en0\n"' >>"$_lb/route"
  printf '%s\n' 'exit 1' >>"$_lb/ping"
  # Records what it was asked to run and then runs it, so a privileged call
  # both trips the assertion and actually changes the fake NIC.
  cat >"$_lb/sudo" <<EOF
#!/bin/sh
[ "\$1" = "-n" ] && shift
[ "\$1" = "true" ] && exit 0
echo "PRIVILEGED \$*" >>"$_lb/net.calls"
exec "\$@"
EOF
  chmod +x "$_lb/ifconfig" "$_lb/route" "$_lb/ping" "$_lb/arp" "$_lb/sudo"
  echo "$_lb"
}

# A name is egress out of a read path; "-f" is a flag to ping and arp; the
# uncanonical spellings are addresses inet_aton() reads as a host other than the
# one written, which is not one this script may hand to ifconfig either.
for bad_local in "evil.example" "-f" "192.168.1.206 evil" \
                 "192.168.1.206@evil.example" "192.168.001.206" "3232235982" \
                 "0xc0.0xa8.0x1.0xce" "192.168.1.206." "0.0.0.0" "224.0.0.251" \
                 "$(printf '\xef\xbc\x92\xef\xbc\x90\xef\xbc\x96')"; do
  sb="$(make_sandbox false)"
  sed -i.bak "s|^  host: \"192.168.1.206\"|  host: \"$bad_local\"|" "$sb/hub.yaml"
  sed -i.bak "s|^  mac_host: \"192.168.1.206\"|  mac_host: \"192.168.1.207\"|" "$sb/hub.yaml"
  LAN_BIN="$(make_lanip_bin 192.168.1.204)"
  for sub in status up down; do
    : >"$LAN_BIN/net.calls"
    run env PATH="$LAN_BIN" "$sb/scripts/lan-ip.sh" "$sub"
    assert_eq "lan-ip $sub refuses a bad local.host [$bad_local]" 1 "$ST"
    assert_contains "lan-ip $sub names local.host [$bad_local]" "$OUT" \
      "local.host is not a canonical unicast IPv4 address"
    if grep -qE '^(ping|arp|route|PRIVILEGED) ' "$LAN_BIN/net.calls"; then
      fail "lan-ip $sub must not hand a bad local.host to ping/arp/route/sudo [$bad_local]"
    else
      pass "lan-ip $sub opened nothing for a bad local.host [$bad_local]"
    fi
  done
  # The refusal is on stderr and bounded, so a hand-edited hub.yaml cannot
  # paste itself back at the operator.
  run_split env PATH="$LAN_BIN" "$sb/scripts/lan-ip.sh" status
  assert_eq "lan-ip keeps stdout empty for a bad local.host [$bad_local]" "" "$OUT"
  rm -rf "$sb" "$LAN_BIN"
done

# A 4 KiB local.host is reported bounded rather than echoed whole.
sb="$(make_sandbox false)"
LONG_LOCAL="$(python3 -c "print('9' * 4096)")"
sed -i.bak "s|^  host: \"192.168.1.206\"|  host: \"$LONG_LOCAL\"|" "$sb/hub.yaml"
LAN_BIN="$(make_lanip_bin 192.168.1.204)"
run env PATH="$LAN_BIN" "$sb/scripts/lan-ip.sh" status
assert_eq "lan-ip refuses a 4096-character local.host" 1 "$ST"
if [ "${#OUT}" -gt 400 ]; then
  fail "lan-ip must not echo a 4096-character local.host back (got ${#OUT} chars)"
else
  pass "lan-ip bounded the refused local.host in its message"
fi
rm -rf "$sb" "$LAN_BIN"

# The addresses the grammar keeps: a canonical unicast quad still reaches
# ifconfig, ping and arp exactly as before.
sb="$(make_sandbox false)"
sed -i.bak "s|^  host: \"192.168.1.206\"|  host: \"192.168.1.204\"|" "$sb/hub.yaml"
LAN_BIN="$(make_lanip_bin 192.168.1.204)"
run env PATH="$LAN_BIN" "$sb/scripts/lan-ip.sh" status
assert_eq "lan-ip status exit 0 for a canonical local.host" 0 "$ST"
assert_contains "lan-ip status reports the alias up" "$OUT" "alias=up"
assert_contains "lan-ip still pings a canonical local.host" \
  "$(cat "$LAN_BIN/net.calls")" "ping -c1 -W 1000 192.168.1.204"
assert_contains "lan-ip still arps a canonical local.host" \
  "$(cat "$LAN_BIN/net.calls")" "arp -n 192.168.1.204"
rm -rf "$sb" "$LAN_BIN"

# ===========================================================================
echo "== lan-ip.sh: mac_host guarded the Mac primary with a string compare =="
# The header of lan-ip.sh says it never removes mac_host, and cmd_down has an
# explicit branch for it — but the branch was `[ "$HUB_IP" = "$MAC_HOST" ]`.
# Every alternate spelling of the same address compares unequal to a canonical
# local.host, so `down` walked past "refusing to remove mac_host" and issued
# `sudo ifconfig en0 inet 192.168.1.206 -alias` against the Mac's own primary
# LAN address, and `up` aliased it. This is the compare identity_store already
# folds for a DID and a host rather than matching text.
for alias_spelling in "192.168.001.206" "192.168.1.206." "0xc0.0xa8.0x1.0xce" \
                      "3232235982" "192.168.1.0206" "0300.0250.01.0316"; do
  sb="$(make_sandbox false)"
  sed -i.bak "s|^  mac_host: \"192.168.1.206\"|  mac_host: \"$alias_spelling\"|" "$sb/hub.yaml"
  # .206 is up on the NIC and is the Mac primary: local.host is the sandbox
  # default 192.168.1.206, written canonically.
  LAN_BIN="$(make_lanip_bin 192.168.1.206)"
  for sub in down up; do
    : >"$LAN_BIN/net.calls"
    run env PATH="$LAN_BIN" "$sb/scripts/lan-ip.sh" "$sub"
    assert_eq "lan-ip $sub refuses an aliased mac_host [$alias_spelling]" 1 "$ST"
    assert_contains "lan-ip $sub names local.mac_host [$alias_spelling]" "$OUT" \
      "local.mac_host is not a canonical unicast IPv4 address"
    if grep -q PRIVILEGED "$LAN_BIN/net.calls"; then
      fail "lan-ip $sub must not touch the Mac primary via an aliased mac_host [$alias_spelling]"
    else
      pass "lan-ip $sub issued no privileged command for [$alias_spelling]"
    fi
  done
  if grep -qx 192.168.1.206 "$LAN_BIN/inet.state"; then
    pass "lan-ip left the Mac primary on the NIC for [$alias_spelling]"
  else
    fail "lan-ip removed the Mac primary for [$alias_spelling]"
  fi
  rm -rf "$sb" "$LAN_BIN"
done

# The two configurations either side of the guard still behave as documented:
# mac_host written the same way as local.host is protected, and a mac_host that
# is a genuinely different address leaves the alias path alone.
sb="$(make_sandbox false)"
LAN_BIN="$(make_lanip_bin 192.168.1.206)"
run env PATH="$LAN_BIN" "$sb/scripts/lan-ip.sh" down
assert_eq "lan-ip down still refuses a canonical mac_host" 1 "$ST"
assert_contains "lan-ip down still names the refusal" "$OUT" "refusing to remove mac_host"
if grep -q PRIVILEGED "$LAN_BIN/net.calls"; then
  fail "lan-ip down must not touch a canonical mac_host"
else
  pass "lan-ip down left a canonical mac_host alone"
fi
rm -rf "$sb" "$LAN_BIN"

sb="$(make_sandbox false)"
sed -i.bak "s|^  mac_host: \"192.168.1.206\"|  mac_host: \"192.168.1.207\"|" "$sb/hub.yaml"
LAN_BIN="$(make_lanip_bin 192.168.1.206)"
run env PATH="$LAN_BIN" "$sb/scripts/lan-ip.sh" down
assert_contains "lan-ip down still removes an ordinary alias" \
  "$(cat "$LAN_BIN/net.calls")" "PRIVILEGED ifconfig en0 inet 192.168.1.206 -alias"
rm -rf "$sb" "$LAN_BIN"

# An unset mac_host stays what hub.yaml documents it as — optional. "No Mac
# primary to protect" is a legitimate configuration and must not become a
# refusal.
sb="$(make_sandbox false)"
sed -i.bak "/^  mac_host: /d" "$sb/hub.yaml"
LAN_BIN="$(make_lanip_bin 192.168.1.206)"
run env PATH="$LAN_BIN" "$sb/scripts/lan-ip.sh" status
assert_eq "lan-ip status exit 0 with no mac_host at all" 0 "$ST"
assert_contains "lan-ip status reports mac_host unset" "$OUT" "mac_host=unset"
assert_contains "lan-ip status still resolves the alias" "$OUT" "alias=up"
rm -rf "$sb" "$LAN_BIN"

# ===========================================================================
echo "== status.sh advertise section (same two keys, same compare) =="
# This section and lan-ip.sh answer the same question — is an alias required —
# from the same string compare, so they disagreed on the same inputs: an
# uncanonical mac_host read here as "not on this Mac", which is what a genuinely
# absent alias reads as, while lan-ip.sh went on to alias or remove the primary.
sb="$(make_sandbox false)"
STIP_BIN="$(mktemp -d)"
for t in python3 awk dirname grep sed cat tr head; do
  p="$(command -v "$t" 2>/dev/null)" && [ -n "$p" ] && ln -s "$p" "$STIP_BIN/$t"
done
printf '#!/bin/sh\nprintf "en0: flags=8863\\n\\tinet 192.168.1.206 netmask 0xffffff00\\n"\n' \
  >"$STIP_BIN/ifconfig"
chmod +x "$STIP_BIN/ifconfig"

run env PATH="$STIP_BIN:$PATH" "$sb/scripts/status.sh"
assert_contains "status reports the Mac primary for canonical keys" "$OUT" \
  "advertise 192.168.1.206 (Mac primary, alias not required)"

sed -i.bak "s|^  mac_host: \"192.168.1.206\"|  mac_host: \"192.168.001.206\"|" "$sb/hub.yaml"
run env PATH="$STIP_BIN:$PATH" "$sb/scripts/status.sh"
assert_eq "status still exits 0 with an uncanonical mac_host" 0 "$ST"
assert_contains "status says it cannot tell for an uncanonical mac_host" "$OUT" \
  "local.mac_host is not a canonical unicast IPv4 address"
assert_not_contains "status does not read an uncanonical mac_host as absent" "$OUT" \
  "not on this Mac"

sed -i.bak "s|^  host: \"192.168.1.206\"|  host: \"evil.example\"|" "$sb/hub.yaml"
run env PATH="$STIP_BIN:$PATH" "$sb/scripts/status.sh"
assert_eq "status still exits 0 with an unusable local.host" 0 "$ST"
assert_contains "status names an unusable local.host" "$OUT" \
  "local.host is not a canonical unicast IPv4 address"
assert_contains "status (bad local.host) reaches its last section" "$OUT" \
  "mDNS instance expected"
rm -rf "$sb" "$STIP_BIN"

# ===========================================================================
echo "== the NIC read behind that section, and the command that writes it =="
# Folding both keys through xh_ipv4 made the *comparison* one decision. The
# read was still two: scripts/lan-ip.sh takes BSD ifconfig or Linux iproute2
# and preflights both (127, "nothing was changed"), while this section ran a
# bare `ifconfig` piped into awk and knew nothing else. On a box with `ip` and
# no net-tools — every current Linux distribution, and the container these
# tests run in — ifconfig is not found, awk gets no input and exits 1, and the
# section announced
#
#   advertise 192.168.1.204 not on this Mac (alias not required for .206 primary)
#
# in the same words a genuinely absent alias gets, about a NIC nothing had
# looked at. `xh ip status` on that same box, at that same moment, read the
# same NIC through `ip -4 -o addr show` and printed `alias=up` — for the alias
# it had added itself.
#
# So the two commands are run against one fake NIC here and asserted to agree.
# local.host is .204 and mac_host .206, which is the configuration the alias
# exists for: .204 is an alias lan-ip.sh adds, not the Mac primary.
advsb="$(make_sandbox false)"
sed -i.bak 's|^  host: "192.168.1.206"|  host: "192.168.1.204"|' "$advsb/hub.yaml"

# make_adv_bin <tool> : a PATH holding python3 + the text tools, plus exactly
# one of the two address tools, reporting .206 and .204 both up on en0.
# `route`/`ip route get` answer as well so lan-ip.sh resolves the same iface on
# either path and the two commands are comparable.
make_adv_bin() {
  _ab="$(mktemp -d)"
  for _t in python3 awk dirname grep sed cat tr head sh sort ls rm; do
    _p="$(command -v "$_t" 2>/dev/null)" && [ -n "$_p" ] && ln -s "$_p" "$_ab/$_t"
  done
  case "$1" in
    ifconfig)
      cat >"$_ab/ifconfig" <<'EOS'
#!/bin/sh
printf 'en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n'
printf '\tether aa:bb:cc:dd:ee:ff\n'
printf '\tinet 192.168.1.206 netmask 0xffffff00 broadcast 192.168.1.255\n'
printf '\tinet 192.168.1.204 netmask 0xffffff00 broadcast 192.168.1.255\n'
exit 0
EOS
      printf '#!/bin/sh\necho "   interface: en0"\nexit 0\n' >"$_ab/route"
      chmod +x "$_ab/ifconfig" "$_ab/route"
      ;;
    ip)
      cat >"$_ab/ip" <<'EOS'
#!/bin/sh
case "$*" in
  *"route get"*) echo "192.168.1.202 dev en0 src 192.168.1.206 uid 0" ;;
  *"-4 -o addr show"*)
    echo "2: en0    inet 192.168.1.206/24 brd 192.168.1.255 scope global en0\\       valid_lft forever"
    echo "2: en0    inet 192.168.1.204/24 brd 192.168.1.255 scope global secondary en0\\       valid_lft forever"
    ;;
  "link show en0") echo "2: en0: <BROADCAST> mtu 1500" ; echo "    link/ether aa:bb:cc:dd:ee:ff brd ff:ff:ff:ff:ff:ff" ;;
esac
exit 0
EOS
      chmod +x "$_ab/ip"
      ;;
  esac
  echo "$_ab"
}

for advtool in ifconfig ip; do
  ADV_BIN="$(make_adv_bin "$advtool")"
  # The command that adds and removes the alias: this is the answer the box is
  # actually in.
  run env -i PATH="$ADV_BIN" XH_OFFLINE=1 "$advsb/scripts/lan-ip.sh" status
  assert_eq "lan-ip status exits 0 with only $advtool on PATH" 0 "$ST"
  assert_contains "lan-ip sees the .204 alias with only $advtool on PATH" \
    "$OUT" "alias=up"
  # And the command that reports it. Without the fix the `ip` pass printed
  # "not on this Mac", flatly contradicting the line above it.
  run env -i PATH="$ADV_BIN" XH_OFFLINE=1 "$advsb/scripts/status.sh"
  assert_eq "status exits 0 with only $advtool on PATH" 0 "$ST"
  assert_contains "status sees the .204 alias with only $advtool on PATH" \
    "$OUT" "advertise 192.168.1.204 up"
  assert_not_contains "status does not call a live alias absent ($advtool)" \
    "$OUT" "not on this Mac"
  rm -rf "$ADV_BIN"
done

# The same box with the alias genuinely gone still reads as gone through either
# tool, so the branch above is a read and not a rewording of it.
for advtool in ifconfig ip; do
  ADV_BIN="$(make_adv_bin "$advtool")"
  case "$advtool" in
    ifconfig) sed -i.bak '/192.168.1.204/d' "$ADV_BIN/ifconfig" ;;
    ip) sed -i.bak '/192.168.1.204\/24/d' "$ADV_BIN/ip" ;;
  esac
  run env -i PATH="$ADV_BIN" XH_OFFLINE=1 "$advsb/scripts/lan-ip.sh" status
  assert_contains "lan-ip reports the removed alias down ($advtool)" "$OUT" "alias=down"
  run env -i PATH="$ADV_BIN" XH_OFFLINE=1 "$advsb/scripts/status.sh"
  assert_contains "status reports the removed alias absent ($advtool)" "$OUT" \
    "advertise 192.168.1.204 not on this Mac"
  rm -rf "$ADV_BIN"
done

# Neither tool on PATH is a third answer and not either verdict. lan-ip.sh has
# always said so (127, "nothing was changed"); this section resolved it to
# "not on this Mac", which is the one thing it cannot know.
NONET_BIN="$(mktemp -d)"
for t in python3 awk dirname grep sed cat tr head sh sort ls rm; do
  p="$(command -v "$t" 2>/dev/null)" && [ -n "$p" ] && ln -s "$p" "$NONET_BIN/$t"
done
run env -i PATH="$NONET_BIN" XH_OFFLINE=1 "$advsb/scripts/lan-ip.sh" status
assert_eq "lan-ip still exits 127 with neither ifconfig nor ip" 127 "$ST"
run env -i PATH="$NONET_BIN" XH_OFFLINE=1 "$advsb/scripts/status.sh"
assert_eq "status still exits 0 with neither ifconfig nor ip" 0 "$ST"
assert_contains "status says the NIC was not read" "$OUT" \
  "advertise 192.168.1.204 unknown (neither ifconfig nor ip is on PATH"
assert_not_contains "status does not guess at an unread NIC" "$OUT" \
  "not on this Mac"
# And it is a missing paragraph, not the end of the run: the sections after
# this one are what `xh status` is for on a box in that state.
assert_contains "status (no net tool) reaches its last section" "$OUT" \
  "mDNS instance expected"
rm -rf "$NONET_BIN"

# net-tools lists only interfaces that are UP without -a, which is the same
# disagreement one flag further on: lan-ip.sh has always passed -a, this
# section never did. A down interface holding the alias was "not on this Mac"
# here and `alias=up` there.
DOWNIF_BIN="$(make_adv_bin ifconfig)"
cat >"$DOWNIF_BIN/ifconfig" <<'EOS'
#!/bin/sh
# net-tools: en0 is DOWN, so the *listing* form shows it only under -a. Asked
# for by name it is printed either way, which is how lan-ip.sh's ip_on_iface
# still sees the address while the bare listing status.sh used does not.
case "${1:-}" in
  -a | en0) ;;
  *) exit 0 ;;
esac
printf 'en0: flags=8802<BROADCAST,SMART,SIMPLEX,MULTICAST> mtu 1500\n'
printf '\tether aa:bb:cc:dd:ee:ff\n'
printf '\tinet 192.168.1.206 netmask 0xffffff00 broadcast 192.168.1.255\n'
printf '\tinet 192.168.1.204 netmask 0xffffff00 broadcast 192.168.1.255\n'
exit 0
EOS
chmod +x "$DOWNIF_BIN/ifconfig"
run env -i PATH="$DOWNIF_BIN" XH_OFFLINE=1 "$advsb/scripts/lan-ip.sh" status
assert_contains "lan-ip sees an alias on a down interface" "$OUT" "alias=up"
run env -i PATH="$DOWNIF_BIN" XH_OFFLINE=1 "$advsb/scripts/status.sh"
assert_contains "status sees an alias on a down interface too" "$OUT" \
  "advertise 192.168.1.204 up"
rm -rf "$DOWNIF_BIN"
rm -rf "$advsb"
unset advtool ADV_BIN

# The helper itself, asked directly, so the parse is pinned rather than only
# its effect on one report line. xh_iface_holding names the interface, and says
# nothing at all — rather than "no" — when there is no tool to ask.
IFH_BIN="$(make_adv_bin ip)"
IFH_SB="$(make_sandbox false)"
run env -i PATH="$IFH_BIN" ROOT="$IFH_SB" sh -c \
  '. "$ROOT/scripts/lib.sh"; xh_iface_holding 192.168.1.204'
assert_eq "xh_iface_holding names the interface holding the address" "en0" "$OUT"
run env -i PATH="$IFH_BIN" ROOT="$IFH_SB" sh -c \
  '. "$ROOT/scripts/lib.sh"; xh_iface_holding 192.168.1.99'
assert_eq "xh_iface_holding prints nothing for an address nothing holds" "" "$OUT"
run env -i PATH="$IFH_BIN" ROOT="$IFH_SB" sh -c \
  '. "$ROOT/scripts/lib.sh"; xh_net_tool'
assert_eq "xh_net_tool names iproute2 when that is all there is" "ip" "$OUT"
rm -rf "$IFH_BIN"
NONET_BIN="$(mktemp -d)"
for t in python3 awk dirname grep sed cat tr head sh; do
  p="$(command -v "$t" 2>/dev/null)" && [ -n "$p" ] && ln -s "$p" "$NONET_BIN/$t"
done
run env -i PATH="$NONET_BIN" ROOT="$IFH_SB" sh -c \
  '. "$ROOT/scripts/lib.sh"; xh_net_tool'
assert_eq "xh_net_tool exits 1 when there is neither" 1 "$ST"
run env -i PATH="$NONET_BIN" ROOT="$IFH_SB" sh -c \
  '. "$ROOT/scripts/lib.sh"; xh_iface_holding 192.168.1.204'
assert_eq "xh_iface_holding exits 1 when there is no tool to ask" 1 "$ST"
assert_eq "xh_iface_holding says nothing when there is no tool to ask" "" "$OUT"
rm -rf "$NONET_BIN" "$IFH_SB"

# ===========================================================================
echo "== peers.py (read-only, offline) =="

sb="$(make_sandbox false)"
run python3 "$sb/scripts/peers.py" --help
assert_eq "peers --help exit 0" 0 "$ST"

# Help is usage on stdout under every spelling, including the bare "help" word
# the rest of the CLI uses (xh mesh help, xh lan help). It must never fall
# through to a probe, and prog must read as the command users actually type.
for arg in -h --help help; do
  run_split python3 "$sb/scripts/peers.py" "$arg"
  assert_eq "peers.py $arg exit 0" 0 "$ST"
  assert_contains "peers.py $arg prints usage on stdout" "$OUT" "usage: xh peers"
  assert_contains "peers.py $arg documents exit codes" "$OUT" "exit codes"
  assert_contains "peers.py $arg documents XH_OFFLINE" "$OUT" "XH_OFFLINE=1"
  assert_eq "peers.py $arg keeps stderr empty" "" "$ERR"
  assert_not_contains "peers.py $arg never probes" "$OUT" "\"checks\""
done

# Unknown flags and stray words are a usage error, not a silent probe: exit 2,
# usage + a pointer to --help on stderr, stdout empty, and no traceback.
for arg in --bogus -x totally-bogus; do
  run_split python3 "$sb/scripts/peers.py" "$arg"
  assert_eq "peers.py $arg exit 2" 2 "$ST"
  assert_eq "peers.py $arg keeps stdout empty" "" "$OUT"
  assert_contains "peers.py $arg prints usage on stderr" "$ERR" "usage: xh peers"
  assert_contains "peers.py $arg points at --help" "$ERR" "xh peers --help"
  assert_not_contains "peers.py $arg has no traceback" "$ERR" "Traceback"
done

# "help" is only the help word in first position, so it can never be mistaken
# for the value of a preceding flag: --host help is a host named "help".
run_split env -u XH_ALLOW_DEFAULT_PEER XH_OFFLINE=1 \
  python3 "$sb/scripts/peers.py" --host help </dev/null
assert_eq "peers.py --host help exit 0" 0 "$ST"
assert_contains "peers.py --host help treats help as the host" "$OUT" "\"primary\": \"help\""
assert_not_contains "peers.py --host help did not print usage" "$OUT" "usage: xh peers"

# Offline mode: prints target/policy, never touches the network, exit 0.
run python3 "$sb/scripts/peers.py" --offline
assert_eq "peers --offline exit 0" 0 "$ST"
assert_contains "peers offline marks read_only" "$OUT" "\"read_only\": true"
assert_contains "peers offline skips checks" "$OUT" "skipped (offline)"

# peers must not write any file (offline run).
before="$(ls -a "$sb" | sort)"
python3 "$sb/scripts/peers.py" --offline >/dev/null 2>&1
after="$(ls -a "$sb" | sort)"
assert_eq "peers wrote no files" "$before" "$after"
rm -rf "$sb"

# Incomplete checkout (no lib/hubconf.py): the hubconf import used to run at
# module scope, so even --help died with a ModuleNotFoundError traceback. Help
# reads no config, so it must still answer; a real run must fail with one
# readable line naming the missing module, never a traceback.
sb="$(make_sandbox false 127.0.0.1)"
rm -f "$sb/lib/hubconf.py"
rm -rf "$sb/lib/__pycache__"
for arg in -h --help help; do
  run_split python3 "$sb/scripts/peers.py" "$arg"
  assert_eq "peers.py $arg exit 0 without lib/hubconf.py" 0 "$ST"
  assert_contains "peers.py $arg prints usage without lib/hubconf.py" "$OUT" "usage: xh peers"
  assert_not_contains "peers.py $arg has no traceback without lib/hubconf.py" "$ERR" "Traceback"
done
run env -u XH_ALLOW_DEFAULT_PEER XH_OFFLINE=1 python3 "$sb/scripts/peers.py"
assert_eq "peers.py run without lib/hubconf.py exits 1" 1 "$ST"
assert_contains "peers.py names the missing hubconf" "$OUT" "cannot import hubconf"
assert_contains "peers.py points at the lib dir" "$OUT" "$sb/lib"
assert_contains "peers.py says --help still works" "$OUT" "--help"
assert_not_contains "peers.py missing hubconf has no traceback" "$OUT" "Traceback"

# xh peers help stays plain shell, so the dispatcher answers it even here.
run "$sb/scripts/xh" peers -h
assert_eq "xh peers -h exit 0 without lib/hubconf.py" 0 "$ST"
assert_contains "xh peers -h prints usage without lib/hubconf.py" "$OUT" "usage: xh peers"
rm -rf "$sb"

# ===========================================================================
echo "== peers.py default-host warning (headless callers) =="
# Sandbox pins production.host to 127.0.0.1 so the probe path can run for real
# while never leaving loopback (ports are closed; connect is refused locally).

sb="$(make_sandbox false 127.0.0.1)"

# Headless (stdin not a TTY), no --host, no XH_ALLOW_DEFAULT_PEER: warn on
# stderr, but still probe with unchanged stdout JSON.
run_split env -u XH_ALLOW_DEFAULT_PEER -u XH_OFFLINE \
  python3 "$sb/scripts/peers.py" </dev/null
assert_contains "peers headless default-host warns on stderr" "$ERR" "warning: no --host given"
assert_contains "peers warning names the default host" "$ERR" "127.0.0.1"
assert_contains "peers warning mentions XH_ALLOW_DEFAULT_PEER" "$ERR" "XH_ALLOW_DEFAULT_PEER=1"
assert_not_contains "peers stdout JSON stays warning-free" "$OUT" "warning"
assert_contains "peers still probes despite the warning" "$OUT" "\"checks\""
assert_contains "peers probed the configured primary" "$OUT" "\"primary\": \"127.0.0.1\""

# XH_ALLOW_DEFAULT_PEER=1 acknowledges the default target: no warning.
run_split env -u XH_OFFLINE XH_ALLOW_DEFAULT_PEER=1 \
  python3 "$sb/scripts/peers.py" </dev/null
assert_not_contains "peers XH_ALLOW_DEFAULT_PEER=1 silences warning" "$ERR" "warning"
assert_contains "peers XH_ALLOW_DEFAULT_PEER=1 still probes" "$OUT" "\"checks\""

# Explicit --host means the caller chose the target: no warning.
run_split env -u XH_ALLOW_DEFAULT_PEER -u XH_OFFLINE \
  python3 "$sb/scripts/peers.py" --host 127.0.0.1 </dev/null
assert_not_contains "peers explicit --host has no warning" "$ERR" "warning"

# Offline never touches the network, so there is nothing to warn about.
run_split env -u XH_ALLOW_DEFAULT_PEER -u XH_OFFLINE \
  python3 "$sb/scripts/peers.py" --offline </dev/null
assert_eq "peers headless --offline exit 0" 0 "$ST"
assert_not_contains "peers headless --offline has no warning" "$ERR" "warning"

# XH_OFFLINE=1 (the documented env override) also stays warning-free.
run_split env -u XH_ALLOW_DEFAULT_PEER XH_OFFLINE=1 \
  python3 "$sb/scripts/peers.py" </dev/null
assert_eq "peers headless XH_OFFLINE=1 exit 0" 0 "$ST"
assert_not_contains "peers headless XH_OFFLINE=1 has no warning" "$ERR" "warning"
rm -rf "$sb"

# ===========================================================================
echo "== xh peers argv hardening (usage errors open no socket) =="
# `xh peers` with no --host probes production.host, so an argument it does not
# understand has to fail before any connect — the same posture `xh devices`
# already has. Zero-socket is asserted with a tripwire rather than inferred: a
# sitecustomize.py on PYTHONPATH replaces socket.socket.connect with one that
# appends the peer address to a file and raises, so an attempt is recorded and
# no packet leaves the machine. It sits under connect, so it catches the raw
# TCP checks (mqtt / cab_meshd) and the HTTP one (geek UI) alike. The sandbox
# also pins production.host to loopback, so a tripwire that failed to load
# could still only reach this host.

PTRIP_BIN="$(mktemp -d)"
PTRIP_CALLS="$PTRIP_BIN/socket.calls"
cat >"$PTRIP_BIN/sitecustomize.py" <<'EOF'
import os
import socket

_log = os.environ["XH_SOCKET_TRIPWIRE"]


def _blocked(self, address, *_a, **_k):
    with open(_log, "a", encoding="utf-8") as fh:
        fh.write(repr(address) + "\n")
    raise OSError("blocked by the offline test tripwire")


socket.socket.connect = _blocked
EOF

sb_peers="$(make_sandbox false 127.0.0.1)"
# run_peers <args...>: run through the dispatcher with the tripwire armed and
# both offline switches unset, so only the argument under test decides.
run_peers() {
  : >"$PTRIP_CALLS"
  run_split env -u XH_OFFLINE -u XH_PEERS_OFFLINE \
    PYTHONPATH="$PTRIP_BIN" XH_SOCKET_TRIPWIRE="$PTRIP_CALLS" \
    XH_ALLOW_DEFAULT_PEER=1 \
    "$sb_peers/scripts/xh" peers "$@" </dev/null
}
socket_attempted() { [ -s "$PTRIP_CALLS" ]; }

# Control: a real run still probes the configured primary, and the tripwire
# sees it. Without this, "no socket" below could just mean the tripwire never
# loaded. Every port is refused here, so the run reports a failed check (1).
run_peers
assert_eq "xh peers (no args) exit 1 with every port refused" 1 "$ST"
assert_contains "xh peers (no args) prints probe checks" "$OUT" "\"checks\""
if socket_attempted; then
  pass "xh peers (no args) probed the configured host (tripwire is live)"
else
  fail "xh peers (no args) should probe production.host — tripwire not loaded?"
fi
assert_contains "xh peers probed only the sandbox loopback host" \
  "$(cat "$PTRIP_CALLS")" "'127.0.0.1'"

# Unknown flags, stray words, a flag missing its value, and abbreviations are
# all usage errors: exit 2, usage on stderr, empty stdout, and zero sockets.
for arg in --bogus -x totally-bogus --host --hos --ho --off --offlin; do
  run_peers "$arg"
  assert_eq "xh peers $arg exit 2" 2 "$ST"
  assert_eq "xh peers $arg keeps stdout empty" "" "$OUT"
  assert_contains "xh peers $arg prints usage on stderr" "$ERR" "usage: xh peers"
  assert_contains "xh peers $arg points at --help" "$ERR" "xh peers --help"
  assert_not_contains "xh peers $arg has no traceback" "$ERR" "Traceback"
  if socket_attempted; then
    fail "xh peers $arg must not probe any host (got: $(cat "$PTRIP_CALLS"))"
  else
    pass "xh peers $arg probed no host"
  fi
done

# An unknown flag mixed into otherwise-valid ones is refused the same way.
run_peers --host 127.0.0.1 --bogus
assert_eq "xh peers unknown flag among valid ones exit 2" 2 "$ST"
assert_contains "xh peers mixed unknown flag points at --help" "$ERR" "xh peers --help"
if socket_attempted; then
  fail "xh peers with a mixed unknown flag must not probe any host"
else
  pass "xh peers with a mixed unknown flag probed no host"
fi

# A --host that is not a bare hostname/IP is refused too: the value goes
# straight into http://{host}:{port}/, so "1@evil.com" would otherwise point a
# "read-only LAN probe" at someone else's server.
for bad in "1@evil.com" "127.0.0.1:8086" "evil.com/?a=b" ""; do
  run_peers --host "$bad"
  assert_eq "xh peers --host [$bad] exit 2" 2 "$ST"
  assert_eq "xh peers --host [$bad] keeps stdout empty" "" "$OUT"
  assert_contains "xh peers --host [$bad] names the rule" "$ERR" "bare hostname or IP"
  if socket_attempted; then
    fail "xh peers --host [$bad] must not probe any host (got: $(cat "$PTRIP_CALLS"))"
  else
    pass "xh peers --host [$bad] probed no host"
  fi
done

# Help keeps its exit 0 and stays socket-free with the tripwire armed.
for arg in -h --help help; do
  run_peers "$arg"
  assert_eq "xh peers $arg still exit 0 with the tripwire armed" 0 "$ST"
  assert_contains "xh peers $arg still prints usage" "$OUT" "usage: xh peers"
  if socket_attempted; then
    fail "xh peers $arg must not probe any host"
  else
    pass "xh peers $arg probed no host"
  fi
done

# peers.py answers its own argv the same way (nothing reaches the dispatcher
# here), so `python3 scripts/peers.py --bogus` cannot probe either.
run_peers_py() {
  : >"$PTRIP_CALLS"
  run_split env -u XH_OFFLINE -u XH_PEERS_OFFLINE \
    PYTHONPATH="$PTRIP_BIN" XH_SOCKET_TRIPWIRE="$PTRIP_CALLS" \
    XH_ALLOW_DEFAULT_PEER=1 \
    python3 "$sb_peers/scripts/peers.py" "$@" </dev/null
}
for arg in --bogus totally-bogus --hos --off; do
  run_peers_py "$arg"
  assert_eq "peers.py $arg exit 2" 2 "$ST"
  assert_eq "peers.py $arg keeps stdout empty" "" "$OUT"
  assert_contains "peers.py $arg prints usage on stderr" "$ERR" "usage: xh peers"
  if socket_attempted; then
    fail "peers.py $arg must not probe any host (got: $(cat "$PTRIP_CALLS"))"
  else
    pass "peers.py $arg probed no host"
  fi
done
for arg in -h --help help; do
  run_peers_py "$arg"
  assert_eq "peers.py $arg exit 0 with the tripwire armed" 0 "$ST"
  assert_contains "peers.py $arg prints usage on stdout" "$OUT" "usage: xh peers"
  if socket_attempted; then
    fail "peers.py $arg must not probe any host"
  else
    pass "peers.py $arg probed no host"
  fi
done

# An inherited http_proxy must not turn this LAN reachability check into
# egress. The tripwire records the address connect() was actually given, so a
# proxied request would show the proxy here instead of the configured host.
# 198.51.100.0/24 is TEST-NET-2: unroutable, so even a failure to honour this
# cannot reach a real server.
: >"$PTRIP_CALLS"
run_split env -u XH_OFFLINE -u XH_PEERS_OFFLINE \
  PYTHONPATH="$PTRIP_BIN" XH_SOCKET_TRIPWIRE="$PTRIP_CALLS" \
  XH_ALLOW_DEFAULT_PEER=1 \
  http_proxy="http://198.51.100.1:3128" HTTP_PROXY="http://198.51.100.1:3128" \
  ALL_PROXY="http://198.51.100.1:3128" \
  python3 "$sb_peers/scripts/peers.py" --host 127.0.0.1 </dev/null
assert_contains "peers.py still probes the host with http_proxy set" "$OUT" "\"checks\""
assert_contains "peers.py connected to the configured host, not the proxy" \
  "$(cat "$PTRIP_CALLS")" "'127.0.0.1'"
assert_not_contains "peers.py never connected to the proxy" \
  "$(cat "$PTRIP_CALLS")" "198.51.100.1"

# ---- the TCP probe could only ever reach IPv4, and reported that as "closed" --
# probe_tcp() opened `socket.socket()`, which is AF_INET. safe_host()/_HOST_RE
# accept a bracketed IPv6 literal, so that is a spelling this CLI advertises and
# could not probe: the brackets went to connect() as part of the address, and a
# bare `::1` or an AAAA-only hostname got a gaierror out of the AF_INET socket.
# Either way the answer was OSError, which probe_tcp reads as "the port is
# closed".
#
# probe_http() beside it goes through urllib and has no such limit, so for one
# live IPv6 host the report came back `geek: 200` next to `mqtt: false` — and
# checks_ok() wants both, so `xh peers` exited 1, which this module documents as
# "a check failed": a verdict about the live hub, from a probe that never
# reached it.
#
# Asserted against real ephemeral listeners rather than a mocked socket, since
# the bug was in which family got opened. IPv4 is checked in the same run so the
# fix cannot pass by having become family-blind, and the closed-port and
# offline answers are checked so it cannot pass by returning True.
# Written beside the sandbox, not as a heredoc inside $(...). macOS bash 3.2
# treats a ) in that heredoc as the end of the substitution.
PROBE_PY="$sb_peers/probe_tcp_families.py"
cat >"$PROBE_PY" <<'PY'
import importlib.util, os, socket, sys

spec = importlib.util.spec_from_file_location("peers", sys.argv[1] + "/scripts/peers.py")
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


def listener(family, addr):
    s = socket.socket(family)
    s.bind((addr, 0))
    s.listen(1)
    return s, s.getsockname()[1]


try:
    v6, p6 = listener(socket.AF_INET6, "::1")
except OSError:
    print("v6 unavailable")
else:
    with v6:
        # listen(1) queues one completed handshake. probe_tcp's create_connection
        # fills that slot and returns without this test accepting, so the second
        # spelling hits an exhausted backlog (and reversing the order just fails
        # the other spelling). Drain each connection before the next probe so
        # both are measured independently.
        v6.settimeout(2)
        for spelling in ("[::1]", "::1"):
            ok = m.probe_tcp(spelling, p6, timeout=2)
            try:
                conn, _ = v6.accept()
                conn.close()
            except OSError:
                pass
            print("v6 %s %s" % (spelling, ok))
        # A closed port on the same family, so "True" cannot come from the
        # probe having stopped looking at the port.
        v6.close()
        print("v6 closed %s" % m.probe_tcp("[::1]", p6, timeout=0.5))

v4, p4 = listener(socket.AF_INET, "127.0.0.1")
with v4:
    print("v4 127.0.0.1 %s" % m.probe_tcp("127.0.0.1", p4, timeout=2))
    os.environ["XH_OFFLINE"] = "1"
    print("v4 offline %s" % m.probe_tcp("127.0.0.1", p4, timeout=2))
    del os.environ["XH_OFFLINE"]
# An out-of-range port is a ValueError out of getaddrinfo, not an OSError, and
# "nothing answered" is the honest answer rather than a traceback.
print("badport %s" % m.probe_tcp("127.0.0.1", 999999, timeout=0.5))
PY
PROBE_OUT="$(env -u XH_OFFLINE -u XH_PEERS_OFFLINE python3 "$PROBE_PY" "$sb_peers")"
assert_not_contains "peers.py probe_tcp raised no traceback" "$PROBE_OUT" "Traceback"
case "$PROBE_OUT" in
  *"v6 unavailable"*)
    pass "peers.py probe_tcp IPv6 cases (skipped: no IPv6 loopback on this host)" ;;
  *)
    assert_contains "peers.py probes a bracketed IPv6 literal" "$PROBE_OUT" \
      "v6 [::1] True"
    assert_contains "peers.py probes a bare IPv6 address" "$PROBE_OUT" "v6 ::1 True"
    assert_contains "peers.py still calls a closed IPv6 port closed" "$PROBE_OUT" \
      "v6 closed False" ;;
esac
assert_contains "peers.py still probes IPv4" "$PROBE_OUT" "v4 127.0.0.1 True"
assert_contains "peers.py probe_tcp still honours XH_OFFLINE" "$PROBE_OUT" \
  "v4 offline False"
assert_contains "peers.py probe_tcp survives an out-of-range port" "$PROBE_OUT" \
  "badport False"

# ===========================================================================
echo "== xh peers offline switches (env is a floor, zero sockets) =="
# XH_OFFLINE=1 / XH_PEERS_OFFLINE=1 must mean no socket at all, and no flag may
# undo them — same rule lib/device_list.py and lib/mesh_view.py follow.

for var in XH_OFFLINE XH_PEERS_OFFLINE; do
  for extra in "" "--host 127.0.0.1" "--offline"; do
    : >"$PTRIP_CALLS"
    # shellcheck disable=SC2086
    run_split env -u XH_OFFLINE -u XH_PEERS_OFFLINE -u XH_ALLOW_DEFAULT_PEER \
      PYTHONPATH="$PTRIP_BIN" XH_SOCKET_TRIPWIRE="$PTRIP_CALLS" "$var=1" \
      "$sb_peers/scripts/xh" peers $extra </dev/null
    assert_eq "xh peers $var=1 [$extra] exit 0" 0 "$ST"
    assert_contains "xh peers $var=1 [$extra] skips the checks" "$OUT" "skipped (offline)"
    assert_eq "xh peers $var=1 [$extra] keeps stderr empty" "" "$ERR"
    if socket_attempted; then
      fail "xh peers $var=1 [$extra] must open no socket (got: $(cat "$PTRIP_CALLS"))"
    else
      pass "xh peers $var=1 [$extra] opened no socket"
    fi
  done
done

# The help text says so, so an operator can find the switch without the source.
# argparse (and the epilog's own line breaks) wrap this paragraph to the
# terminal width, so "cannot be overridden from the command" straddles a
# newline after the resolved-中枢 sentence was added. Collapse runs of
# whitespace so the next wrap does not re-break these needles.
run_split python3 "$sb_peers/scripts/peers.py" --help
HELP_FLAT="$(printf '%s' "$OUT" | tr -s '[:space:]' ' ')"
assert_contains "peers.py --help documents XH_PEERS_OFFLINE" "$HELP_FLAT" \
  "XH_PEERS_OFFLINE=1"
assert_contains "peers.py --help says the env cannot be overridden" "$HELP_FLAT" \
  "cannot be overridden from the command"
rm -rf "$sb_peers" "$PTRIP_BIN"

# ===========================================================================
echo "== decrypt-unqlite-ot.py (input validation) =="
# Everything here runs against the checked-in script with throwaway fixtures
# under $work. No case supplies a real device key, so nothing is ever actually
# decrypted; these exercise the input-validation, size-guard, and report-write
# paths only. A traceback in any run counts as a failure (the tool must exit
# with a clear one-line error instead).

DEC="$REPO/scripts/decrypt-unqlite-ot.py"
work="$(mktemp -d)"

run python3 "$DEC"
assert_eq "decrypt with no db arg errors (argparse exit 2)" 2 "$ST"

run python3 "$DEC" "$work/does-not-exist.db"
assert_eq "decrypt missing file exit non-zero" 1 "$ST"
assert_contains "decrypt missing file clear error" "$OUT" "no such file"
assert_not_contains "decrypt missing file has no traceback" "$OUT" "Traceback"

# --- bad magic: a non-empty blob whose first bytes are not "unqlite" -----------
printf 'not-a-db' >"$work/bad.bin"
run python3 "$DEC" "$work/bad.bin"
assert_eq "decrypt non-unqlite exit non-zero" 1 "$ST"
assert_contains "decrypt non-unqlite clear error" "$OUT" "not an UnQLite database"
assert_contains "decrypt non-unqlite names bad magic" "$OUT" "bad magic"
assert_contains "decrypt non-unqlite points at ingest-identity.sh" "$OUT" "ingest-identity.sh"
assert_not_contains "decrypt non-unqlite has no traceback" "$OUT" "Traceback"

# A blob that is only a truncated prefix of the magic is still rejected.
printf 'unql' >"$work/short-magic.bin"
run python3 "$DEC" "$work/short-magic.bin"
assert_eq "decrypt truncated-magic exit non-zero" 1 "$ST"
assert_contains "decrypt truncated-magic rejected as bad magic" "$OUT" "not an UnQLite database"

# --- empty file: zero bytes is rejected before the magic check -----------------
: >"$work/empty.db"
run python3 "$DEC" "$work/empty.db"
assert_eq "decrypt empty file exit non-zero" 1 "$ST"
assert_contains "decrypt empty file clear error" "$OUT" "empty file"
assert_not_contains "decrypt empty file does not reach the magic check" "$OUT" "bad magic"
assert_not_contains "decrypt empty file has no traceback" "$OUT" "Traceback"

# --- oversized: the 64 MiB guard fires on stat(), before any read or magic ----
# A sparse file keeps this cheap: only its size matters, so truncate to one byte
# past the cap. The all-zero content also has bad magic, proving the size guard
# wins first. Skip only if truncate cannot make the sparse file at all.
if truncate -s $((64 * 1024 * 1024 + 1)) "$work/oversized.db" 2>/dev/null; then
  run python3 "$DEC" "$work/oversized.db"
  assert_eq "decrypt oversized file exit non-zero" 1 "$ST"
  assert_contains "decrypt oversized names the refusal" "$OUT" "refusing oversized input"
  assert_contains "decrypt oversized prints the byte count" "$OUT" "67108865 bytes"
  assert_not_contains "decrypt oversized never reached the magic check" "$OUT" "bad magic"
  assert_not_contains "decrypt oversized has no traceback" "$OUT" "Traceback"
  # A file exactly at the cap is allowed through to the magic check (all zeros
  # here, so it fails on magic rather than on size) — the boundary is inclusive.
  truncate -s $((64 * 1024 * 1024)) "$work/atcap.db"
  run python3 "$DEC" "$work/atcap.db"
  assert_eq "decrypt at-cap file exit non-zero (bad magic, not size)" 1 "$ST"
  assert_contains "decrypt at-cap passes the size guard" "$OUT" "not an UnQLite database"
  assert_not_contains "decrypt at-cap is not refused as oversized" "$OUT" "oversized"
  rm -f "$work/oversized.db" "$work/atcap.db"
else
  pass "decrypt oversized guard (skipped: truncate cannot make a sparse file)"
fi

# --- no key: a minimal valid-magic blob with no records and no candidate keys --
# Clean run, decrypt_ok=false, and the report is written under a nested --out dir
# we ask it to create.
printf 'unqlite\0\0\0\0nothing-useful-here' >"$work/mini.db"
out="$work/nested/report.json"
run python3 "$DEC" "$work/mini.db" --keys-json "$work/no-keys.json" --out "$out"
assert_eq "decrypt mini blob exit 0" 0 "$ST"
assert_contains "decrypt reports no candidate keys" "$OUT" "no candidate keys"
assert_contains "decrypt no-key run reports decrypt_ok= false" "$OUT" "decrypt_ok= False"
assert_not_contains "decrypt no-key run has no traceback" "$OUT" "Traceback"
if [ -f "$out" ]; then
  pass "decrypt created nested --out report"
  ok="$(XH_OUT="$out" python3 -c 'import json,os; print(json.load(open(os.environ["XH_OUT"])).get("decrypt_ok"))')"
  assert_eq "decrypt_ok false with no keys" "False" "$ok"
  # The report is written 0600 (it may echo a redacted secret in other runs).
  mode="$(stat -c '%a' "$out" 2>/dev/null || stat -f '%Lp' "$out" 2>/dev/null)"
  assert_eq "decrypt report is written 0600" "600" "$mode"
else
  fail "decrypt should create the --out report file"
fi

# --- --out is a directory: refuse with a clear error, never a traceback --------
# The report path must be a file. Pointing --out at an existing directory used
# to raise IsADirectoryError; it must now exit non-zero with a one-line reason
# and leave that directory empty.
mkdir -p "$work/outdir"
run python3 "$DEC" "$work/mini.db" --keys-json "$work/no-keys.json" --out "$work/outdir"
assert_eq "decrypt --out directory exit non-zero" 1 "$ST"
assert_contains "decrypt --out directory names the problem" "$OUT" "--out is a directory"
assert_not_contains "decrypt --out directory has no traceback" "$OUT" "Traceback"
if [ -n "$(ls -A "$work/outdir")" ]; then
  fail "decrypt --out directory must not write anything inside it"
else
  pass "decrypt --out directory left it empty"
fi

# --out whose parent is a regular file: same clean refusal, no traceback.
printf 'x' >"$work/afile"
run python3 "$DEC" "$work/mini.db" --keys-json "$work/no-keys.json" --out "$work/afile/report.json"
assert_eq "decrypt --out under a file exit non-zero" 1 "$ST"
assert_contains "decrypt --out under a file explains the write failure" "$OUT" "cannot write report"
assert_not_contains "decrypt --out under a file has no traceback" "$OUT" "Traceback"

# --- --out is a symlink: refuse rather than write through it -------------------
# The default --out lives under /tmp, so the report path is guessable and its
# directory is world-writable. Writing through a planted symlink would put a
# 0600 file wherever it points, under this user's identity.
ln -sf "$work/victim" "$work/link.json"
run python3 "$DEC" "$work/mini.db" --keys-json "$work/no-keys.json" --out "$work/link.json"
assert_eq "decrypt --out symlink exit non-zero" 1 "$ST"
assert_contains "decrypt --out symlink says it is a symlink" "$OUT" "--out is a symlink"
assert_not_contains "decrypt --out symlink has no traceback" "$OUT" "Traceback"
if [ -e "$work/victim" ]; then
  fail "decrypt must not create the symlink target"
else
  pass "decrypt left the symlink target alone"
fi

# --- the *directory* the report lands in was resolved by following a symlink --
# O_NOFOLLOW covers the last component only. The default --out is
# /tmp/xh_cfg_decrypt/decrypt_report.json: a fixed, guessable name whose parent
# sits directly in world-writable /tmp, and mkdir(exist_ok=True) will follow a
# symlink planted at that name into a directory of someone else's choosing. So
# the 0600 the case above checks was applied to a file inside their directory —
# holding the mac, model and did in clear plus a three-character prefix of the
# token and the bind_key, which is the whole reason that mode is asserted.
mkdir -p "$work/attacker"
ln -sfn "$work/attacker" "$work/parentlink"
run python3 "$DEC" "$work/mini.db" --keys-json "$work/no-keys.json" \
  --out "$work/parentlink/report.json"
assert_eq "decrypt --out through a symlinked directory exit non-zero" 1 "$ST"
assert_contains "decrypt names the symlinked directory" "$OUT" \
  "--out's directory is a symlink"
assert_not_contains "decrypt symlinked directory has no traceback" "$OUT" "Traceback"
if [ -n "$(ls -A "$work/attacker")" ]; then
  fail "decrypt wrote the report into the symlinked directory"
else
  pass "decrypt wrote nothing into the symlinked directory"
fi

# A dangling symlink at the parent is refused too, rather than having the
# directory created behind it.
ln -sfn "$work/nowhere" "$work/danglingparent"
run python3 "$DEC" "$work/mini.db" --keys-json "$work/no-keys.json" \
  --out "$work/danglingparent/report.json"
assert_eq "decrypt --out under a dangling symlink exit non-zero" 1 "$ST"
assert_not_contains "decrypt dangling parent has no traceback" "$OUT" "Traceback"
if [ -e "$work/nowhere" ]; then
  fail "decrypt must not create the dangling symlink's directory"
else
  pass "decrypt did not create the dangling symlink's directory"
fi

# The guard is about a symlink *at* the parent, not anywhere above it: /tmp is
# itself a symlink to /private/tmp on the Mac this repo is driven from, so a
# blanket refusal would refuse the default --out on the host it defaults for.
# A nested real directory under a symlinked *grandparent* must still be created.
mkdir -p "$work/realgrandparent"
ln -sfn "$work/realgrandparent" "$work/gplink"
run python3 "$DEC" "$work/mini.db" --keys-json "$work/no-keys.json" \
  --out "$work/gplink/sub/report.json"
assert_eq "decrypt --out below a symlinked grandparent exits 0" 0 "$ST"
if [ -f "$work/realgrandparent/sub/report.json" ]; then
  pass "decrypt still writes below a symlinked grandparent"
else
  fail "decrypt should still write below a symlinked grandparent"
fi

# --- a blank path was the current directory, and every guard reported on "." --
# `Path("")` is `Path(".")`, so a blank option value became the cwd and the
# guard downstream then talked about a path the caller never typed. A blank word
# is a word, and it is the one spelling of "the path I meant to pass is
# missing" — `--extra-key-file "$KEYFILE"` out of a shell whose variable never
# got set. The worst of the four was exactly that one: it printed
# "not found, skipped: ." and carried on at exit 0 with no key at all, so the
# run looked like "the key was wrong", which is the confusion that note was
# added to prevent.
#
# argparse answers with usage and exit 2, which is what it already does for a
# missing db operand and what every shell entrypoint here uses for a usage
# error.
for blankopt in --keys-json --out --extra-key-file; do
  run python3 "$DEC" "$work/mini.db" "$blankopt" ""
  assert_eq "decrypt [$blankopt blank] exit 2" 2 "$ST"
  assert_contains "decrypt [$blankopt blank] names the empty value" "$OUT" \
    "expected a path, got an empty string"
  assert_contains "decrypt [$blankopt blank] names the option" "$OUT" "$blankopt"
  assert_not_contains "decrypt [$blankopt blank] never mentions '.'" "$OUT" \
    "skipped: ."
  assert_not_contains "decrypt [$blankopt blank] has no traceback" "$OUT" "Traceback"
done

run python3 "$DEC" ""
assert_eq "decrypt [blank db] exit 2" 2 "$ST"
assert_contains "decrypt [blank db] names the empty value" "$OUT" \
  "expected a path, got an empty string"
assert_not_contains "decrypt [blank db] does not report on the cwd" "$OUT" \
  "not a regular file: ."
assert_not_contains "decrypt [blank db] has no traceback" "$OUT" "Traceback"

# The refusal is about the blank word only: a blank second --extra-key-file must
# not be excused by a usable first one.
run python3 "$DEC" "$work/mini.db" --keys-json "$work/no-keys.json" \
  --extra-key-file "$work/no-such-key" --extra-key-file "" --out "$work/r0.json"
assert_eq "decrypt [second --extra-key-file blank] exit 2" 2 "$ST"
assert_contains "decrypt [second --extra-key-file blank] names the empty value" \
  "$OUT" "expected a path, got an empty string"

# --- an existing wide-open report is narrowed, not left at its old mode --------
# open(..., 0o600) only applies the mode when it creates the file, so a report
# left behind at 0644 by an older run would stay readable.
: >"$work/wide.json"
chmod 644 "$work/wide.json"
run python3 "$DEC" "$work/mini.db" --keys-json "$work/no-keys.json" --out "$work/wide.json"
assert_eq "decrypt over an existing report exits 0" 0 "$ST"
mode="$(stat -c '%a' "$work/wide.json" 2>/dev/null || stat -f '%Lp' "$work/wide.json" 2>/dev/null)"
assert_eq "decrypt narrows an existing 0644 report to 0600" "600" "$mode"

# --- --keys-json that is not a list of records: clean error, no traceback ------
# The file is scraped output from ingest-identity.sh, so malformed is a normal
# condition. It used to raise JSONDecodeError / KeyError / TypeError straight
# through argparse's caller.
printf 'not json at all' >"$work/bad-keys.json"
run python3 "$DEC" "$work/mini.db" --keys-json "$work/bad-keys.json" --out "$work/r1.json"
assert_eq "decrypt bad --keys-json exit non-zero" 1 "$ST"
assert_contains "decrypt bad --keys-json says it is not JSON" "$OUT" "not valid JSON"
assert_not_contains "decrypt bad --keys-json has no traceback" "$OUT" "Traceback"

printf '{"value": "abc"}' >"$work/dict-keys.json"
run python3 "$DEC" "$work/mini.db" --keys-json "$work/dict-keys.json" --out "$work/r2.json"
assert_eq "decrypt dict --keys-json exit non-zero" 1 "$ST"
assert_contains "decrypt dict --keys-json names the expected shape" "$OUT" "must be a JSON list"
assert_not_contains "decrypt dict --keys-json has no traceback" "$OUT" "Traceback"

# A record with no usable value is skipped, and the other records still load.
printf '[{"src":"a","field":"f"},{"src":"b","field":"g","value":"abcdef01"}]' \
  >"$work/mixed-keys.json"
run python3 "$DEC" "$work/mini.db" --keys-json "$work/mixed-keys.json" --out "$work/r3.json"
assert_eq "decrypt --keys-json with one junk record exits 0" 0 "$ST"
assert_not_contains "decrypt junk record does not abort the run" "$OUT" "no candidate keys"
assert_not_contains "decrypt junk record has no traceback" "$OUT" "Traceback"
assert_contains "decrypt still tried the usable record" "$OUT" "b:g:"

# --- a named --extra-key-file that is absent is reported, not silently zero ----
run python3 "$DEC" "$work/mini.db" --keys-json "$work/no-keys.json" \
  --extra-key-file "$work/no-such-key" --out "$work/r4.json"
assert_eq "decrypt missing --extra-key-file exits 0" 0 "$ST"
assert_contains "decrypt says the extra key file was skipped" "$OUT" "not found, skipped"
assert_not_contains "decrypt missing --extra-key-file has no traceback" "$OUT" "Traceback"

# --- an oversized --keys-json is refused on stat(), never parsed --------------
if truncate -s $((4 * 1024 * 1024 + 1)) "$work/huge-keys.json" 2>/dev/null; then
  run python3 "$DEC" "$work/mini.db" --keys-json "$work/huge-keys.json" --out "$work/r5.json"
  assert_eq "decrypt oversized --keys-json exit non-zero" 1 "$ST"
  assert_contains "decrypt oversized --keys-json is refused" "$OUT" "refusing oversized --keys-json"
  assert_not_contains "decrypt oversized --keys-json has no traceback" "$OUT" "Traceback"
  rm -f "$work/huge-keys.json"
else
  pass "decrypt oversized --keys-json guard (skipped: truncate unavailable)"
fi

# --- the secret prefix belongs in the 0600 report, not on stdout --------------
# write_report() creates the report 0600, fchmod()s one that already existed and
# refuses a symlink at the file or its immediate parent — all of it because, as
# its own docstring says, "a redaction still names which fields exist and leaks
# a short prefix, and the default --out lives in /tmp". The progress lines
# carried that same three-character prefix to stdout, which has none of those
# guards and far more readers: terminal scrollback, a CI job's captured log,
# `tee`, `script`. Three characters is a third of a 16-character device token,
# and this tool is pointed at a real config.db by definition.
#
# Fixture: short printable values, so try_key() takes the plaintext branch and
# decrypt() is never called — the case runs identically with or without
# pycryptodome, like every other decrypt case here.
python3 - <<'PY'
db = (b"unqlite\x00"
      + b"ot_config_token" + b"SEKRET99" + b"\x00" * 8
      + b"ot_config_bind_key" + b"BKPREFIX" + b"\x00" * 8
      + b"ot_config_model" + b"xiaomi.rd08" + b"\x00" * 8)
open("SECRET_DB", "wb").write(db)
PY
mv SECRET_DB "$work/secretish.db"
printf '[{"src":"t","field":"k","value":"0011223344556677"}]' >"$work/one-key.json"
run python3 "$DEC" "$work/secretish.db" --keys-json "$work/one-key.json" \
  --out "$work/secretish.json"
assert_eq "decrypt secretish fixture exits 0" 0 "$ST"
assert_not_contains "decrypt secretish run has no traceback" "$OUT" "Traceback"
# stdout names the fields and their lengths (that is the diagnostic), and
# neither secret's prefix.
assert_contains "decrypt stdout still names the token field" "$OUT" "ot_config_token"
assert_contains "decrypt stdout still gives the token length" "$OUT" "PRESENT len=8"
assert_contains "decrypt stdout says where the prefix is" "$OUT" "prefix in the report only"
assert_not_contains "decrypt stdout leaks no token prefix" "$OUT" "SEK"
assert_not_contains "decrypt stdout leaks no bind_key prefix" "$OUT" "BKP"
assert_not_contains "decrypt stdout prints no prefix= at all" "$OUT" "prefix=SEK"
# A field that is not a secret is untouched: this is a redaction rule, not a
# blanket silencing.
assert_contains "decrypt stdout still prints a non-secret value" "$OUT" "xiaomi.rd08"
# And the report — the sink with the guards — still carries the prefixes.
REP="$(cat "$work/secretish.json")"
assert_contains "decrypt report keeps the token prefix" "$REP" "prefix=SEK"
assert_contains "decrypt report keeps the bind_key prefix" "$REP" "prefix=BKP"
assert_contains "decrypt report keeps the non-secret value" "$REP" "xiaomi.rd08"
mode="$(stat -c '%a' "$work/secretish.json" 2>/dev/null \
        || stat -f '%Lp' "$work/secretish.json" 2>/dev/null)"
assert_eq "decrypt report holding a prefix is 0600" "600" "$mode"

# --- stdout closed under the writer must not cost the report ------------------
# `decrypt-unqlite-ot.py db | head -1` is an ordinary way to look at the first
# line, and it closes stdout. Every progress line was a bare print(), so the
# next one raised BrokenPipeError — from inside the attempts loop, *before*
# write_report. The pipe therefore did not cost some trailing chatter, it cost
# the report: the only place the full result exists, and the whole output of
# the tool. The same command without the pipe wrote it.
#
# stdout here is progress and --out is the API, which is why this differs from
# lib/jsonout.py (where stdout *is* the document and a closed pipe is a
# non-zero exit). Enough candidate keys to push stdout past the 64 KiB pipe
# buffer, so `head -1` really does close it mid-run rather than after.
python3 - >"$work/many-keys.json" <<'PY'
import json
print(json.dumps([{"src": "s%05d" % i, "field": "f", "value": "aa" * 8}
                  for i in range(4000)]))
PY
rm -f "$work/piped.json"
PIPE_ERR="$work/piped.err"
PIPE_ST="$(
  python3 "$DEC" "$work/mini.db" --keys-json "$work/many-keys.json" \
    --out "$work/piped.json" 2>"$PIPE_ERR" | head -1 >/dev/null
  echo "${PIPESTATUS[0]}"
)"
assert_eq "decrypt piped to head exits 0" 0 "$PIPE_ST"
assert_not_contains "decrypt piped to head has no traceback" \
  "$(cat "$PIPE_ERR")" "Traceback"
assert_not_contains "decrypt piped to head has no BrokenPipeError" \
  "$(cat "$PIPE_ERR")" "BrokenPipeError"
# The interpreter's own final flush must be quiet too.
assert_not_contains "decrypt piped to head does not print an ignored exception" \
  "$(cat "$PIPE_ERR")" "Exception ignored"
attempts_count() {
  XH_OUT="$1" python3 - <<'PY'
import json, os
print(json.load(open(os.environ["XH_OUT"]))["attempts_count"])
PY
}

# The unpiped run of the same command is the control: it always worked, so it
# says what a complete run looks like without this test having to predict the
# number. (It is not 4000: _key_candidates yields up to three spellings per
# record — ascii, hex and base64 — and "aa"*8 is all three.)
run python3 "$DEC" "$work/mini.db" --keys-json "$work/many-keys.json" \
  --out "$work/unpiped.json"
assert_eq "decrypt unpiped with the same keys exits 0" 0 "$ST"
assert_not_contains "decrypt unpiped has no traceback" "$OUT" "Traceback"

if [ -f "$work/piped.json" ] && [ -f "$work/unpiped.json" ]; then
  pass "decrypt piped to head still wrote the report"
  mode="$(stat -c '%a' "$work/piped.json" 2>/dev/null \
          || stat -f '%Lp' "$work/piped.json" 2>/dev/null)"
  assert_eq "decrypt piped to head still wrote it 0600" "600" "$mode"
  PIPED_N="$(attempts_count "$work/piped.json")"
  UNPIPED_N="$(attempts_count "$work/unpiped.json")"
  assert_eq "decrypt piped to head finished every attempt" "$UNPIPED_N" "$PIPED_N"
  # And the control really did produce more output than one pipe buffer's
  # worth of lines, or the case above would not have closed stdout mid-run.
  if [ "$UNPIPED_N" -gt 4000 ]; then
    pass "decrypt control run is long enough to fill the pipe buffer"
  else
    fail "decrypt control run too short ($UNPIPED_N attempts) to close the pipe"
  fi
else
  fail "decrypt piped to head must still write the report"
fi

rm -rf "$work"

# ===========================================================================
echo "== meshctl argv hardening (usage errors and help open no socket) =="
# `xh detect` forwards straight to `python3 -m mesh.meshctl detect`, and that
# CLI's --host lands in socket.create_connection((host, port)) plus TLS SNI, so
# anything it does not accept has to fail before the first connect — including
# before getaddrinfo, since resolving "1@evil.com" is itself a query about
# someone else's domain. Zero-socket is asserted with a tripwire rather than
# inferred: a sitecustomize.py on PYTHONPATH replaces socket.socket.connect
# with one that appends the peer address to a file and raises, so an attempt is
# recorded and no packet leaves the machine. It sits under create_connection
# and ssl alike. These runs use the real repo (the sandboxes copy scripts/ and
# lib/ only, and meshctl lives in mesh/), so every case that can reach a
# connect passes --host 127.0.0.1: a tripwire that failed to load could still
# only reach this host, never production.host from hub.yaml.

MTRIP_BIN="$(mktemp -d)"
MTRIP_CALLS="$MTRIP_BIN/socket.calls"
cat >"$MTRIP_BIN/sitecustomize.py" <<'EOF'
import os
import socket

_log = os.environ["XH_SOCKET_TRIPWIRE"]


def _blocked(self, address, *_a, **_k):
    with open(_log, "a", encoding="utf-8") as fh:
        fh.write(repr(address) + "\n")
    raise OSError("blocked by the offline test tripwire")


socket.socket.connect = _blocked
EOF

# $REPO on PYTHONPATH so `-m mesh.meshctl` resolves without changing directory.
run_meshctl() {
  : >"$MTRIP_CALLS"
  run_split env PYTHONPATH="$MTRIP_BIN:$REPO" XH_SOCKET_TRIPWIRE="$MTRIP_CALLS" \
    python3 -m mesh.meshctl "$@" </dev/null
}
run_xh_detect() {
  : >"$MTRIP_CALLS"
  run_split env PYTHONPATH="$MTRIP_BIN" XH_SOCKET_TRIPWIRE="$MTRIP_CALLS" \
    "$REPO/scripts/xh" detect "$@" </dev/null
}
meshctl_socket_attempted() { [ -s "$MTRIP_CALLS" ]; }

# Control: a real detect does reach a connect, and the tripwire sees it.
# Without this, "no socket" below could just mean the tripwire never loaded.
# Loopback refuses the port, so detect reports no controller (1).
run_meshctl --host 127.0.0.1 --port 19553 detect --backend xiaomi_cab
assert_eq "meshctl detect on loopback exit 1 (nothing listening)" 1 "$ST"
assert_contains "meshctl detect prints the nodes payload" "$OUT" "\"nodes\""
if meshctl_socket_attempted; then
  pass "meshctl detect reached a connect (tripwire is live)"
else
  fail "meshctl detect should reach a connect — tripwire not loaded?"
fi
assert_contains "meshctl detect connected only to loopback" \
  "$(cat "$MTRIP_CALLS")" "'127.0.0.1'"

# A bracketed IPv6 literal is accepted and handed to connect() bare: [::1] is
# how the rest of the repo (and every URL) spells it, but create_connection
# wants ::1 and used to fail the whole probe in getaddrinfo.
run_meshctl --host "[::1]" --port 19553 detect --backend xiaomi_cab
assert_eq "meshctl detect --host [::1] exit 1 (nothing listening)" 1 "$ST"
assert_contains "meshctl unbracketed the IPv6 literal for connect" \
  "$(cat "$MTRIP_CALLS")" "'::1'"
assert_not_contains "meshctl did not pass the brackets to connect" \
  "$(cat "$MTRIP_CALLS")" "'[::1]'"

# A --host carrying userinfo, a glued port, a scheme, a path or a space is a
# usage error: exit 2, usage on stderr, empty stdout, and zero sockets — no
# connect and no name lookup.
for bad in "1@evil.com" "user:pass@evil.com" "127.0.0.1:8086" "[::1]:19553" \
           "http://127.0.0.1" "127.0.0.1/../x" "evil.com/?a=b" "host with space" \
           "..." "-" "a..b"; do
  run_meshctl --host "$bad" detect
  assert_eq "meshctl --host [$bad] exit 2" 2 "$ST"
  assert_eq "meshctl --host [$bad] keeps stdout empty" "" "$OUT"
  assert_contains "meshctl --host [$bad] names the rule" "$ERR" "bare hostname or IP"
  assert_not_contains "meshctl --host [$bad] never probed" "$OUT" "\"nodes\""
  assert_not_contains "meshctl --host [$bad] has no traceback" "$ERR" "Traceback"
  if meshctl_socket_attempted; then
    fail "meshctl --host [$bad] must not connect anywhere (got: $(cat "$MTRIP_CALLS"))"
  else
    pass "meshctl --host [$bad] opened no socket"
  fi
done

# An empty (or whitespace-only) --host is refused for every subcommand, so it
# can never fall back to production.host in silence.
for sub in "detect" "backends" "join --backend xiaomi_cab"; do
  for blank in "" "   "; do
    # shellcheck disable=SC2086
    run_meshctl --host "$blank" $sub
    assert_eq "meshctl --host [$blank] $sub exit 2" 2 "$ST"
    assert_eq "meshctl --host [$blank] $sub keeps stdout empty" "" "$OUT"
    assert_contains "meshctl --host [$blank] $sub names the empty host" \
      "$ERR" "--host must not be empty"
    if meshctl_socket_attempted; then
      fail "meshctl --host [$blank] $sub must not connect anywhere"
    else
      pass "meshctl --host [$blank] $sub opened no socket"
    fi
  done
done

# A bad host is refused before the join gate is even consulted, so a typo
# cannot be mistaken for a gate refusal (both exit 2).
run_meshctl --host "1@evil.com" join --backend xiaomi_cab
assert_eq "meshctl bad host + join exit 2" 2 "$ST"
assert_contains "meshctl bad host + join names the host rule" "$ERR" "bare hostname or IP"
assert_not_contains "meshctl bad host + join is not reported as a gate refusal" \
  "$ERR" "join refused"

# --host/--port are global options: after the subcommand they are a usage error
# rather than a probe of whatever was typed, and the error says where they go.
for argv in "detect --host 10.0.0.7" "detect --host=10.0.0.7" "detect --port 19553" \
            "detect --backend xiaomi_cab --host 10.0.0.7" "detect --host" \
            "backends --port 19553" "join --backend xiaomi_cab --host 10.0.0.7"; do
  # shellcheck disable=SC2086
  run_meshctl $argv
  assert_eq "meshctl $argv exit 2" 2 "$ST"
  assert_eq "meshctl $argv keeps stdout empty" "" "$OUT"
  assert_not_contains "meshctl $argv never probed" "$OUT" "\"nodes\""
  assert_not_contains "meshctl $argv has no traceback" "$ERR" "Traceback"
  if meshctl_socket_attempted; then
    fail "meshctl $argv must not connect anywhere (got: $(cat "$MTRIP_CALLS"))"
  else
    pass "meshctl $argv opened no socket"
  fi
done
run_meshctl detect --host 10.0.0.7
assert_contains "meshctl detect --host says the option is global" "$ERR" "global options"
assert_contains "meshctl detect --host says it comes first" "$ERR" "before the subcommand"
# The hint belongs to misplaced options only; other usage errors stay plain.
run_meshctl detect --bogus
assert_not_contains "meshctl detect --bogus keeps the hint out" "$ERR" "global options"

# Unknown argv and a missing subcommand: exit 2, no socket, no traceback.
for argv in "" "--bogus detect" "detect --bogus" "detect --backend=nope" \
            "totally-bogus" "detect extra-word" "--port 0 detect" "--port abc detect"; do
  # shellcheck disable=SC2086
  run_meshctl $argv
  assert_eq "meshctl [$argv] exit 2" 2 "$ST"
  assert_eq "meshctl [$argv] keeps stdout empty" "" "$OUT"
  assert_contains "meshctl [$argv] prints usage on stderr" "$ERR" "usage: meshctl"
  assert_not_contains "meshctl [$argv] has no traceback" "$ERR" "Traceback"
  if meshctl_socket_attempted; then
    fail "meshctl [$argv] must not connect anywhere (got: $(cat "$MTRIP_CALLS"))"
  else
    pass "meshctl [$argv] opened no socket"
  fi
done

# Help, at every level, exits 0 on stdout with zero sockets.
for argv in "-h" "--help" "backends --help" "detect -h" "detect --help" "join --help"; do
  # shellcheck disable=SC2086
  run_meshctl $argv
  assert_eq "meshctl $argv exit 0 with the tripwire armed" 0 "$ST"
  assert_contains "meshctl $argv prints usage on stdout" "$OUT" "usage: meshctl"
  assert_eq "meshctl $argv keeps stderr empty" "" "$ERR"
  assert_not_contains "meshctl $argv never probed" "$OUT" "\"nodes\""
  if meshctl_socket_attempted; then
    fail "meshctl $argv must not connect anywhere"
  else
    pass "meshctl $argv opened no socket"
  fi
done
run_meshctl detect --help
assert_contains "meshctl detect --help documents the global option order" \
  "$OUT" "--host/--port belong to meshctl itself"
run_meshctl join --help
assert_contains "meshctl join --help documents the global option order" \
  "$OUT" "come first"

# The dispatcher inherits all of it: `xh detect` is that CLI, and `xh detect
# --host ...` must not become a probe of the host that was typed.
for argv in "--host 10.0.0.7" "--port 19553" "--host 1@evil.com" "--bogus"; do
  # shellcheck disable=SC2086
  run_xh_detect $argv
  assert_eq "xh detect $argv exit 2" 2 "$ST"
  assert_eq "xh detect $argv keeps stdout empty" "" "$OUT"
  assert_contains "xh detect $argv prints usage on stderr" "$ERR" "usage: meshctl"
  if meshctl_socket_attempted; then
    fail "xh detect $argv must not connect anywhere (got: $(cat "$MTRIP_CALLS"))"
  else
    pass "xh detect $argv opened no socket"
  fi
done
for argv in "-h" "--help" "help"; do
  run_xh_detect "$argv"
  assert_eq "xh detect $argv exit 0 with the tripwire armed" 0 "$ST"
  assert_contains "xh detect $argv prints the detect usage" "$OUT" "usage: xh detect"
  if meshctl_socket_attempted; then
    fail "xh detect $argv must not connect anywhere"
  else
    pass "xh detect $argv opened no socket"
  fi
done
# `xh mesh detect` is the same forward, so it refuses the same way.
: >"$MTRIP_CALLS"
run_split env PYTHONPATH="$MTRIP_BIN" XH_SOCKET_TRIPWIRE="$MTRIP_CALLS" \
  "$REPO/scripts/xh" mesh detect --host 10.0.0.7 </dev/null
assert_eq "xh mesh detect --host 10.0.0.7 exit 2" 2 "$ST"
assert_eq "xh mesh detect --host 10.0.0.7 keeps stdout empty" "" "$OUT"
if meshctl_socket_attempted; then
  fail "xh mesh detect --host 10.0.0.7 must not connect anywhere"
else
  pass "xh mesh detect --host 10.0.0.7 opened no socket"
fi

# ---------------------------------------------------------------------------
# XH_OFFLINE / XH_MESH_OFFLINE: the cab_meshd probe was the last network entry
# point in the repo that ignored the repo-wide switch. `xh detect` and
# `xh mesh sync` both reach it, so both must go quiet — and say so, rather
# than looking like a LAN where nothing answered. Same socket tripwire, and
# every case passes --host 127.0.0.1 so a tripwire that failed to load could
# still only reach this host.

run_meshctl_env() {
  _envvar="$1"
  shift
  : >"$MTRIP_CALLS"
  run_split env PYTHONPATH="$MTRIP_BIN:$REPO" XH_SOCKET_TRIPWIRE="$MTRIP_CALLS" \
    "$_envvar=1" python3 -m mesh.meshctl "$@" </dev/null
}

for envvar in XH_OFFLINE XH_MESH_OFFLINE; do
  run_meshctl_env "$envvar" --host 127.0.0.1 detect
  # Exit 1, not 0: nothing was found because nothing was probed.
  assert_eq "meshctl detect with $envvar=1 exit 1" 1 "$ST"
  assert_contains "meshctl detect with $envvar=1 reports offline in the payload" \
    "$OUT" "\"offline\": true"
  assert_contains "meshctl detect with $envvar=1 names the switch" "$OUT" "$envvar"
  assert_contains "meshctl detect with $envvar=1 says so on stderr" "$ERR" "not detecting"
  assert_not_contains "meshctl detect with $envvar=1 has no traceback" "$ERR" "Traceback"
  if meshctl_socket_attempted; then
    fail "meshctl detect with $envvar=1 must not connect (got: $(cat "$MTRIP_CALLS"))"
  else
    pass "meshctl detect with $envvar=1 opened no socket"
  fi

  run_meshctl_env "$envvar" --host 127.0.0.1 join --backend xiaomi_cab
  assert_eq "meshctl join with $envvar=1 exit 2" 2 "$ST"
  assert_eq "meshctl join with $envvar=1 keeps stdout empty" "" "$OUT"
  assert_contains "meshctl join with $envvar=1 names the refusal" "$ERR" "join refused"
  assert_contains "meshctl join with $envvar=1 names the switch" "$ERR" "$envvar"
  if meshctl_socket_attempted; then
    fail "meshctl join with $envvar=1 must not connect anywhere"
  else
    pass "meshctl join with $envvar=1 opened no socket"
  fi
done

# The switch is a floor, not a default: a value that is not a switch leaves
# the probe exactly as it was (the tripwire proves it still reaches connect).
for value in 0 off "" no; do
  : >"$MTRIP_CALLS"
  run_split env PYTHONPATH="$MTRIP_BIN:$REPO" XH_SOCKET_TRIPWIRE="$MTRIP_CALLS" \
    XH_OFFLINE="$value" python3 -m mesh.meshctl --host 127.0.0.1 detect \
    --backend xiaomi_cab </dev/null
  assert_eq "meshctl detect with XH_OFFLINE=[$value] still probes (exit 1)" 1 "$ST"
  assert_not_contains "meshctl detect with XH_OFFLINE=[$value] is not offline" \
    "$OUT" "\"offline\": true"
  if meshctl_socket_attempted; then
    pass "meshctl detect with XH_OFFLINE=[$value] reached a connect"
  else
    fail "meshctl detect with XH_OFFLINE=[$value] should still probe"
  fi
done

# `xh detect` inherits it, and role.sh sync (mesh_role.py) records a reason
# that does not read as "the LAN has no CAP".
: >"$MTRIP_CALLS"
run_split env PYTHONPATH="$MTRIP_BIN" XH_SOCKET_TRIPWIRE="$MTRIP_CALLS" \
  XH_OFFLINE=1 "$REPO/scripts/xh" detect </dev/null
assert_eq "xh detect with XH_OFFLINE=1 exit 1" 1 "$ST"
assert_contains "xh detect with XH_OFFLINE=1 reports offline" "$OUT" "\"offline\": true"
if meshctl_socket_attempted; then
  fail "xh detect with XH_OFFLINE=1 must not connect anywhere (got: $(cat "$MTRIP_CALLS"))"
else
  pass "xh detect with XH_OFFLINE=1 opened no socket"
fi

sb_off="$(make_sandbox false 127.0.0.1)"
: >"$MTRIP_CALLS"
run_split env PYTHONPATH="$MTRIP_BIN:$REPO" XH_SOCKET_TRIPWIRE="$MTRIP_CALLS" \
  XH_OFFLINE=1 XIAOMIHUB_ROOT="$sb_off" \
  MESH_ROLE_PATH="$sb_off/data/local/mesh_role.json" \
  python3 "$sb_off/lib/mesh_role.py" sync </dev/null
assert_eq "mesh_role.py sync with XH_OFFLINE=1 exit 0" 0 "$ST"
assert_contains "mesh_role.py sync with XH_OFFLINE=1 records offline_not_probed" \
  "$OUT" "reason: offline_not_probed"
assert_not_contains "mesh_role.py sync with XH_OFFLINE=1 does not claim no_cap" \
  "$OUT" "reason: no_cap"
if meshctl_socket_attempted; then
  fail "mesh_role.py sync with XH_OFFLINE=1 must not connect (got: $(cat "$MTRIP_CALLS"))"
else
  pass "mesh_role.py sync with XH_OFFLINE=1 opened no socket"
fi
rm -rf "$sb_off" "$MTRIP_BIN"

# ===========================================================================
echo "== mesh_role.py: production.host is the value its probe dials =="
# `role.sh sync` / `xh role sync` runs the cab_meshd probe on a timer, and the
# host it probes is production.host straight out of hub.yaml. meshctl refuses a
# value that is not a bare hostname or IP as a usage error before any lookup
# (the cases above), but this reader handed it to the backend as written — so
# `xh detect` refused "192.168.1.202@evil.example" while `xh role sync`
# resolved it, which is a DNS query for someone else's domain out of a probe
# documented as read-only and LAN-local.
#
# The tripwire here traps socket.getaddrinfo as well as connect(), because on
# this path the lookup is the egress: create_connection resolves the name
# before it opens anything, so a name that does not resolve never reaches
# connect() and a connect-only tripwire would see nothing either way.

HTRIP_BIN="$(mktemp -d)"
HTRIP_CALLS="$HTRIP_BIN/lookups"
cat >"$HTRIP_BIN/sitecustomize.py" <<'EOF'
import os
import socket

_log = os.environ["XH_LOOKUP_TRIPWIRE"]


def _record(what, value):
    with open(_log, "a", encoding="utf-8") as fh:
        fh.write(f"{what} {value!r}\n")


def _getaddrinfo(host, port, *_a, **_k):
    _record("getaddrinfo", (host, port))
    raise OSError("blocked by the offline test tripwire")


def _connect(self, address, *_a, **_k):
    _record("connect", address)
    raise OSError("blocked by the offline test tripwire")


socket.getaddrinfo = _getaddrinfo
socket.socket.connect = _connect
EOF

# run_role_sync <production.host> [subcommand]: a throwaway sandbox naming that
# host, the real mesh/ backend on PYTHONPATH (the sandbox copies only scripts/
# and lib/), and a fresh tripwire log. Leaves $ROLE_SYNC_SB for the caller to
# inspect and remove.
run_role_sync() {
  ROLE_SYNC_SB="$(make_sandbox false "$1")"
  : >"$HTRIP_CALLS"
  run_split env PYTHONPATH="$HTRIP_BIN:$REPO" XH_LOOKUP_TRIPWIRE="$HTRIP_CALLS" \
    XIAOMIHUB_ROOT="$ROLE_SYNC_SB" \
    MESH_ROLE_PATH="$ROLE_SYNC_SB/data/local/mesh_role.json" \
    python3 "$ROLE_SYNC_SB/lib/mesh_role.py" "${2:-sync}" </dev/null
}
role_lookup_attempted() { [ -s "$HTRIP_CALLS" ]; }

for bad_prod in "192.168.1.202@evil.example" "192.168.1.202:19553" \
                "http://192.168.1.202/" "-Fevil" "192.168.1.202 evil.example"; do
  run_role_sync "$bad_prod"
  assert_eq "mesh_role.py sync with a bad production.host [$bad_prod] exit 0" 0 "$ST"
  assert_contains "mesh_role.py sync names the refusal [$bad_prod]" \
    "$OUT" "reason: bad_host_not_probed"
  # "no_cap" is a claim about the LAN, and this run never looked at the LAN.
  assert_not_contains "mesh_role.py sync does not claim no_cap [$bad_prod]" \
    "$OUT" "reason: no_cap"
  assert_not_contains "mesh_role.py sync has no traceback [$bad_prod]" "$ERR" "Traceback"
  # Nothing was dialled, so there is no address to report: the state file
  # names the key rather than carrying a value this box refused.
  assert_contains "mesh_role.py sync reports no cap_address [$bad_prod]" \
    "$OUT" "cap_address: "
  if role_lookup_attempted; then
    fail "mesh_role.py sync looked up a bad production.host [$bad_prod] (got: $(cat "$HTRIP_CALLS"))"
  else
    pass "mesh_role.py sync issued no lookup for [$bad_prod]"
  fi
  rm -rf "$ROLE_SYNC_SB"
done

# The guard refuses more, not everything: a usable host is still probed, and
# the reason recorded for an unanswered probe is still the plain no_cap.
run_role_sync 127.0.0.1
assert_eq "mesh_role.py sync with a usable production.host exit 0" 0 "$ST"
assert_contains "mesh_role.py sync still reports no_cap for a silent LAN" \
  "$OUT" "reason: no_cap"
assert_contains "mesh_role.py sync reports the address it probed" \
  "$OUT" "cap_address: 127.0.0.1:19553"
if role_lookup_attempted; then
  pass "mesh_role.py sync still probes a usable production.host"
else
  fail "mesh_role.py sync should have probed 127.0.0.1"
fi
rm -rf "$ROLE_SYNC_SB"

# ---------------------------------------------------------------------------
# And join dials the same pair. `XiaomiCabBackend()` with no arguments takes
# the dataclass defaults — 192.168.1.202:19553, the live gateway — so an
# operator who pointed production.host at their own spare router had sync()
# probe that router and `xh role join` mutate the production CAP's WHC mesh.
# The sandbox flips cab_meshd_join on (it is the throwaway hub.yaml, never the
# checked-in one) and names 127.0.0.1, so a tripwire that failed to load could
# still only reach this host.
sb_join="$(make_sandbox false 127.0.0.1)"
sed -e 's/cab_meshd_join: false/cab_meshd_join: true/' \
    -e 's/^  enabled: false/  enabled: true/' \
    -e 's/cab_meshd_port: 19553/cab_meshd_port: 29553/' \
    "$sb_join/hub.yaml" >"$sb_join/hub.yaml.new" && mv "$sb_join/hub.yaml.new" "$sb_join/hub.yaml"
# join() loads the handshake profile before opening a socket. Without one
# the backend raises and the tripwire never sees the host/port this case
# exists to check. Dummy owner-only profile: not a secret, not production.
JOIN_HS="$sb_join/handshake.json"
printf '%s\n' '{"version":1,"hmac_seed":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","expected_cap_id_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","re_mac":"aa:bb:cc:dd:ee:ff"}' >"$JOIN_HS"
chmod 600 "$JOIN_HS"
: >"$HTRIP_CALLS"
run_split env PYTHONPATH="$HTRIP_BIN:$REPO" XH_LOOKUP_TRIPWIRE="$HTRIP_CALLS" \
  XIAOMIHUB_ROOT="$sb_join" MESH_ROLE_PATH="$sb_join/data/local/mesh_role.json" \
  XH_CAB_HANDSHAKE_FILE="$JOIN_HS" \
  python3 "$sb_join/lib/mesh_role.py" join </dev/null
assert_eq "mesh_role.py join reaches the backend and fails there (exit 1)" 1 "$ST"
assert_contains "mesh_role.py join dialled the configured host and port" \
  "$(cat "$HTRIP_CALLS")" "('127.0.0.1', 29553)"
assert_not_contains "mesh_role.py join did not dial the production gateway" \
  "$(cat "$HTRIP_CALLS")" "192.168.1.202"
assert_not_contains "mesh_role.py join did not dial the compiled-in port" \
  "$(cat "$HTRIP_CALLS")" "19553)"
rm -rf "$sb_join"

# A join whose host hub.yaml spells unusably is refused before the backend and
# before any state is written, the way the offline switch already is.
sb_join="$(make_sandbox false "10.0.0.7@evil.example")"
sed -e 's/cab_meshd_join: false/cab_meshd_join: true/' \
    -e 's/^  enabled: false/  enabled: true/' \
    "$sb_join/hub.yaml" >"$sb_join/hub.yaml.new" && mv "$sb_join/hub.yaml.new" "$sb_join/hub.yaml"
: >"$HTRIP_CALLS"
run_split env PYTHONPATH="$HTRIP_BIN:$REPO" XH_LOOKUP_TRIPWIRE="$HTRIP_CALLS" \
  XIAOMIHUB_ROOT="$sb_join" MESH_ROLE_PATH="$sb_join/data/local/mesh_role.json" \
  python3 "$sb_join/lib/mesh_role.py" join </dev/null
assert_eq "mesh_role.py join with a bad production.host exit 2" 2 "$ST"
assert_contains "mesh_role.py join names the refusal" "$ERR" "join refused"
assert_contains "mesh_role.py join names the key" "$ERR" "production.host"
assert_not_contains "mesh_role.py join has no traceback" "$ERR" "Traceback"
if role_lookup_attempted; then
  fail "mesh_role.py join looked up a bad production.host (got: $(cat "$HTRIP_CALLS"))"
else
  pass "mesh_role.py join issued no lookup for a bad production.host"
fi
if [ -f "$sb_join/data/local/mesh_role.json" ]; then
  fail "mesh_role.py join wrote role state for a host it refused to dial"
else
  pass "mesh_role.py join wrote no role state for a host it refused to dial"
fi
rm -rf "$sb_join" "$HTRIP_BIN"

# ===========================================================================
echo "== production.cab_meshd_port: the port half of the same target =="
# meshctl refuses a --port it will not dial (exit 2, above) and `xh peers`
# refuses the same key out of hub.yaml with "invalid port for
# production.cab_meshd_port". The copy meshctl and mesh_role.py read from
# hub.yaml answered with 19553 instead: detect opened a socket on a port
# nobody wrote and came back exit 1 — "detect found no controller", which the
# epilog reads as a fact about the LAN — and `xh role sync` recorded no_cap
# plus a cap_address on that same invented port.
#
# The sandbox needs mesh/ as well as scripts/ and lib/, because hubconf
# resolves hub.yaml from the tree meshctl is imported out of.

PTRIP_BIN="$(mktemp -d)"
PTRIP_CALLS="$PTRIP_BIN/socket.calls"
cat >"$PTRIP_BIN/sitecustomize.py" <<'EOF'
import os
import socket

_log = os.environ["XH_SOCKET_TRIPWIRE"]


def _record(what, value):
    with open(_log, "a", encoding="utf-8") as fh:
        fh.write(f"{what} {value!r}\n")


def _getaddrinfo(host, port, *_a, **_k):
    _record("getaddrinfo", (host, port))
    raise OSError("blocked by the offline test tripwire")


def _connect(self, address, *_a, **_k):
    _record("connect", address)
    raise OSError("blocked by the offline test tripwire")


socket.getaddrinfo = _getaddrinfo
socket.socket.connect = _connect
EOF

# make_port_sandbox <cab_meshd_port>: a sandbox naming 127.0.0.1 as
# production.host and that port, with the real mesh/ copied in.
make_port_sandbox() {
  _psb="$(make_sandbox false 127.0.0.1)"
  cp -a "$REPO/mesh" "$_psb/mesh"
  sed "s/^  cab_meshd_port: .*/  cab_meshd_port: \"$1\"/" \
    "$_psb/hub.yaml" >"$_psb/hub.yaml.new" && mv "$_psb/hub.yaml.new" "$_psb/hub.yaml"
  echo "$_psb"
}
port_socket_attempted() { [ -s "$PTRIP_CALLS" ]; }

for bad_port in "19553 evil" "70000" "abc" "+19553" "1_9553" "$(printf '\xef\xbc\x99\xef\xbc\x95\xef\xbc\x95\xef\xbc\x93')"; do
  psb="$(make_port_sandbox "$bad_port")"

  : >"$PTRIP_CALLS"
  run_split env PYTHONPATH="$PTRIP_BIN:$psb" XH_SOCKET_TRIPWIRE="$PTRIP_CALLS" \
    "$psb/scripts/xh" detect </dev/null
  assert_eq "xh detect with cab_meshd_port [$bad_port] exit 2" 2 "$ST"
  assert_eq "xh detect with cab_meshd_port [$bad_port] keeps stdout empty" "" "$OUT"
  assert_contains "xh detect with cab_meshd_port [$bad_port] names the key" \
    "$ERR" "production.cab_meshd_port in hub.yaml"
  assert_not_contains "xh detect with cab_meshd_port [$bad_port] never probed" \
    "$OUT" "\"nodes\""
  assert_not_contains "xh detect with cab_meshd_port [$bad_port] has no traceback" \
    "$ERR" "Traceback"
  if port_socket_attempted; then
    fail "xh detect must not dial a refused cab_meshd_port [$bad_port] (got: $(cat "$PTRIP_CALLS"))"
  else
    pass "xh detect with cab_meshd_port [$bad_port] opened no socket"
  fi

  # `xh peers` has always answered for this key by name; the two commands
  # reading one line of hub.yaml now give one answer.
  : >"$PTRIP_CALLS"
  run_split env PYTHONPATH="$PTRIP_BIN" XH_SOCKET_TRIPWIRE="$PTRIP_CALLS" \
    "$psb/scripts/xh" peers --host 127.0.0.1 </dev/null
  assert_eq "xh peers with cab_meshd_port [$bad_port] exit 2" 2 "$ST"
  assert_contains "xh peers with cab_meshd_port [$bad_port] names the key" \
    "$ERR" "production.cab_meshd_port"

  # role.sh sync runs the same probe on a timer: a reason, not a claim about
  # the LAN, and no address built from a port hub.yaml does not name.
  : >"$PTRIP_CALLS"
  run_split env PYTHONPATH="$PTRIP_BIN:$psb" XH_SOCKET_TRIPWIRE="$PTRIP_CALLS" \
    XIAOMIHUB_ROOT="$psb" MESH_ROLE_PATH="$psb/data/local/mesh_role.json" \
    python3 "$psb/lib/mesh_role.py" sync </dev/null
  assert_eq "mesh_role.py sync with cab_meshd_port [$bad_port] exit 0" 0 "$ST"
  assert_contains "mesh_role.py sync names the port refusal [$bad_port]" \
    "$OUT" "reason: bad_port_not_probed"
  assert_not_contains "mesh_role.py sync does not claim no_cap [$bad_port]" \
    "$OUT" "reason: no_cap"
  assert_contains "mesh_role.py sync reports no cap_address [$bad_port]" \
    "$OUT" "cap_address: "
  assert_not_contains "mesh_role.py sync has no traceback [$bad_port]" "$ERR" "Traceback"
  if port_socket_attempted; then
    fail "mesh_role.py sync must not dial a refused cab_meshd_port [$bad_port] (got: $(cat "$PTRIP_CALLS"))"
  else
    pass "mesh_role.py sync issued no lookup for cab_meshd_port [$bad_port]"
  fi

  rm -rf "$psb"
done

# --port is the documented way past it, and still dials what was typed.
psb="$(make_port_sandbox "70000")"
: >"$PTRIP_CALLS"
run_split env PYTHONPATH="$PTRIP_BIN:$psb" XH_SOCKET_TRIPWIRE="$PTRIP_CALLS" \
  python3 -m mesh.meshctl --host 127.0.0.1 --port 19553 detect \
  --backend xiaomi_cab </dev/null
assert_eq "meshctl --port past a refused cab_meshd_port exit 1" 1 "$ST"
assert_contains "meshctl --port past a refused cab_meshd_port probed" "$OUT" "\"nodes\""
assert_contains "meshctl --port past a refused cab_meshd_port dialled it" \
  "$(cat "$PTRIP_CALLS")" "('127.0.0.1', 19553)"

# Help answers ahead of hub.yaml: the port used to be resolved while the
# parser was being built, so a file this CLI refuses was read before -h was.
for arg in -h --help; do
  : >"$PTRIP_CALLS"
  run_split env PYTHONPATH="$PTRIP_BIN:$psb" XH_SOCKET_TRIPWIRE="$PTRIP_CALLS" \
    python3 -m mesh.meshctl "$arg" </dev/null
  assert_eq "meshctl $arg exit 0 with a refused cab_meshd_port" 0 "$ST"
  assert_contains "meshctl $arg still prints usage" "$OUT" "usage: meshctl"
done
: >"$PTRIP_CALLS"
run_split env PYTHONPATH="$PTRIP_BIN" XH_SOCKET_TRIPWIRE="$PTRIP_CALLS" \
  "$psb/scripts/xh" detect --help </dev/null
assert_eq "xh detect --help exit 0 with a refused cab_meshd_port" 0 "$ST"
assert_contains "xh detect --help names the key in its exit codes" \
  "$OUT" "production.cab_meshd_port"
rm -rf "$psb"

# The guard refuses more, not everything: a port hub.yaml names is dialled,
# and a key written with no value at all is still the documented 19553 — the
# reading scripts/peers.py already gives it.
psb="$(make_port_sandbox "29553")"
: >"$PTRIP_CALLS"
run_split env PYTHONPATH="$PTRIP_BIN:$psb" XH_SOCKET_TRIPWIRE="$PTRIP_CALLS" \
  XIAOMIHUB_ROOT="$psb" MESH_ROLE_PATH="$psb/data/local/mesh_role.json" \
  python3 "$psb/lib/mesh_role.py" sync </dev/null
assert_eq "mesh_role.py sync with a usable cab_meshd_port exit 0" 0 "$ST"
assert_contains "mesh_role.py sync still reports no_cap for a silent LAN" \
  "$OUT" "reason: no_cap"
assert_contains "mesh_role.py sync reports the port it probed" \
  "$OUT" "cap_address: 127.0.0.1:29553"
rm -rf "$psb"

psb="$(make_sandbox false 127.0.0.1)"
cp -a "$REPO/mesh" "$psb/mesh"
sed 's/^  cab_meshd_port: .*/  cab_meshd_port:/' \
  "$psb/hub.yaml" >"$psb/hub.yaml.new" && mv "$psb/hub.yaml.new" "$psb/hub.yaml"
: >"$PTRIP_CALLS"
run_split env PYTHONPATH="$PTRIP_BIN:$psb" XH_SOCKET_TRIPWIRE="$PTRIP_CALLS" \
  XIAOMIHUB_ROOT="$psb" MESH_ROLE_PATH="$psb/data/local/mesh_role.json" \
  python3 "$psb/lib/mesh_role.py" sync </dev/null
assert_contains "mesh_role.py sync falls back to 19553 for a blank cab_meshd_port" \
  "$OUT" "cap_address: 127.0.0.1:19553"
: >"$PTRIP_CALLS"
run_split env PYTHONPATH="$PTRIP_BIN:$psb" XH_SOCKET_TRIPWIRE="$PTRIP_CALLS" \
  "$psb/scripts/xh" detect </dev/null
assert_eq "xh detect with a blank cab_meshd_port still probes (exit 1)" 1 "$ST"
assert_contains "xh detect with a blank cab_meshd_port dialled 19553" \
  "$(cat "$PTRIP_CALLS")" "('127.0.0.1', 19553)"
rm -rf "$psb" "$PTRIP_BIN"

# ===========================================================================
echo "== mesh_role.py argument checking (the join entry, run directly) =="
# `xh mesh join <anything>` is refused in shell above, but lib/mesh_role.py is
# runnable on its own and used to read only its first word: `mesh_role.py join
# --help` asked for a real (gated) join instead of help, and a typo rode along
# into one. Every junk spelling must now stop at the parser: exit 2, nothing on
# stdout, no socket, and no role state written. A socket tripwire under
# connect() records anything that tries to reach a controller.

RTRIP_BIN="$(mktemp -d)"
RTRIP_CALLS="$RTRIP_BIN/socket.calls"
cat >"$RTRIP_BIN/sitecustomize.py" <<'EOF'
import os
import socket

_log = os.environ["XH_SOCKET_TRIPWIRE"]


def _blocked(self, address, *_a, **_k):
    with open(_log, "a", encoding="utf-8") as fh:
        fh.write(repr(address) + "\n")
    raise OSError("blocked by the offline test tripwire")


socket.socket.connect = _blocked
EOF

sb_role="$(make_sandbox false)"   # this hub.yaml keeps cab_meshd_join false
ROLE_STATE="$sb_role/data/local/mesh_role.json"

# run_role_py <args...>: fresh state path and tripwire log per case.
run_role_py() {
  : >"$RTRIP_CALLS"
  rm -f "$ROLE_STATE"
  run_split env PYTHONPATH="$RTRIP_BIN" XH_SOCKET_TRIPWIRE="$RTRIP_CALLS" \
    MESH_ROLE_PATH="$ROLE_STATE" python3 "$sb_role/lib/mesh_role.py" "$@" </dev/null
}
role_socket_attempted() { [ -s "$RTRIP_CALLS" ]; }

# assert_role_py_refuses <label> <args...>
assert_role_py_refuses() {
  _label="$1"
  shift
  run_role_py "$@"
  assert_eq "mesh_role.py [$_label] exit 2" 2 "$ST"
  assert_eq "mesh_role.py [$_label] keeps stdout empty" "" "$OUT"
  assert_contains "mesh_role.py [$_label] prints usage on stderr" "$ERR" "usage: mesh_role.py"
  assert_not_contains "mesh_role.py [$_label] has no traceback" "$ERR" "Traceback"
  assert_not_contains "mesh_role.py [$_label] is not reported as a gate refusal" \
    "$ERR" "join refused:"
  if [ -f "$ROLE_STATE" ]; then
    fail "mesh_role.py [$_label] must not write role state"
  else
    pass "mesh_role.py [$_label] wrote no role state"
  fi
  if role_socket_attempted; then
    fail "mesh_role.py [$_label] must not connect anywhere (got: $(cat "$RTRIP_CALLS"))"
  else
    pass "mesh_role.py [$_label] opened no socket"
  fi
}

for argv in "join --help" "join -h" "join help" "join totally-bogus" "join join" \
            "join --force" "--help join" "help join" "show join" "sync join" \
            "reset join" "JOIN" "Join" "--join" "join=1" "totally-bogus" \
            "show extra" "sync --now" "reset --hard"; do
  # shellcheck disable=SC2086  # argv is a word list on purpose
  assert_role_py_refuses "$argv" $argv
done
# Spellings the loop above cannot carry: an empty word, padding, a lone blank.
assert_role_py_refuses "join ''" join ""
assert_role_py_refuses "' join'" " join"
assert_role_py_refuses "''" ""
assert_role_py_refuses "'   '" "   "

run_role_py join --help
assert_contains "mesh_role.py join --help names the stray argument" \
  "$ERR" "unexpected argument '--help'"
assert_contains "mesh_role.py join --help says join did not run" "$ERR" "join was not attempted"

# Help and the read-only commands are unaffected.
for argv in "-h" "--help" "help"; do
  run_role_py "$argv"
  assert_eq "mesh_role.py $argv exit 0" 0 "$ST"
  assert_contains "mesh_role.py $argv prints usage on stdout" "$OUT" "usage: mesh_role.py"
  assert_contains "mesh_role.py $argv names the gate" "$OUT" "cab_meshd_join"
  assert_eq "mesh_role.py $argv keeps stderr empty" "" "$ERR"
  if role_socket_attempted; then
    fail "mesh_role.py $argv must not connect anywhere"
  else
    pass "mesh_role.py $argv opened no socket"
  fi
done
run_role_py show
assert_eq "mesh_role.py show exit 0" 0 "$ST"
assert_contains "mesh_role.py show prints the role" "$OUT" "role: alone"
assert_contains "mesh_role.py show reports the closed join gate" "$OUT" "join_gate: false"

# A clean `join` still reaches the gate, so argument checking has not become
# the reason join is refused — hub.yaml still is, and no socket is opened.
run_role_py join
assert_eq "mesh_role.py join refused by the closed gate (exit 2)" 2 "$ST"
assert_contains "mesh_role.py join names the refusal" "$ERR" "join refused"
assert_contains "mesh_role.py join names the gate in hub.yaml" "$ERR" "lan_plane"
assert_contains "mesh_role.py join reports the closed join gate" "$OUT" "join_gate: false"
assert_not_contains "mesh_role.py join never reaches re" "$OUT" "role: re"
if role_socket_attempted; then
  fail "mesh_role.py join must not connect anywhere (got: $(cat "$RTRIP_CALLS"))"
else
  pass "mesh_role.py join opened no socket"
fi
rm -rf "$RTRIP_BIN" "$sb_role"

# ===========================================================================
# Must stay the last line: the truncation guard at the top of this file looks
# for it, and a cut anywhere above here removes it.
_runner_complete
