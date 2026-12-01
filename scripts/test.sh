#!/bin/sh
set -eu
ROOT="$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)"

usage() {
  cat <<'EOF_USAGE'
usage: sh scripts/test.sh [-j N | --jobs N] [--check-live-store]

Runs the python unit suite: every unittest discover root, one process per
test module, N modules at a time. Every root runs even when an earlier one
fails; the exit status is the first non-zero one.

  -j N, -jN, --jobs N   modules to run at once (default: half the cores, at
                        most 6, at least 1). -j 1 runs each root as one
                        plain `unittest discover`, the way this script used
                        to.
  --check-live-store    fail a root whose run created, changed or removed
                        anything under data/, identity/ or logs/ of this
                        checkout, naming each path. Off by default: in the main
                        tree those directories are the live store and the
                        running services write them, so a guard that was on
                        there would fail for writes that are not the tests'.
                        Use it where nothing else does (CI, a fresh clone).
                        It runs every root through scripts/test-parallel.py,
                        so with -j 1 each module is its own process rather
                        than one plain `unittest discover`.
  -h, --help            this text
EOF_USAGE
}

# Parsed before test-env.sh is sourced, so help answers on a box that cannot
# run the suite, and with no side effect. A bad value is usage on stderr and
# exit 2, the way every other script here refuses a word it does not know.
jobs=""
guard=""
while [ "$#" -gt 0 ]; do
  case "$1" in
    -h|--help) usage; exit 0 ;;
    --check-live-store) guard="--check-live-store"; shift ;;
    -j|--jobs)
      if [ "$#" -lt 2 ]; then
        echo "test.sh: $1 needs a number" >&2; usage >&2; exit 2
      fi
      jobs="$2"; shift 2 ;;
    -j?*) jobs="${1#-j}"; shift ;;
    --jobs=*) jobs="${1#--jobs=}"; shift ;;
    *) echo "test.sh: unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
done
if [ -n "$jobs" ]; then
  case "$jobs" in
    *[!0-9]*) echo "test.sh: -j wants a positive whole number, got '$jobs'" >&2
              usage >&2; exit 2 ;;
  esac
  if [ "${#jobs}" -gt 3 ] || [ "$jobs" -lt 1 ]; then
    echo "test.sh: -j wants a number from 1 to 999, got '$jobs'" >&2
    usage >&2; exit 2
  fi
else
  # Half the cores, not all of them: many cases hang on 0.05-1.0 s windows
  # (the luci shim's timing cases, mock_ot's 0.2 s handshake), and an
  # oversubscribed box is what makes those flake. At most 6 because the
  # biggest module bounds the wall time well before that. One core, or two,
  # is today's serial behaviour.
  cpus="$(python3 -c 'import os;print(os.cpu_count() or 1)' 2>/dev/null)" ||
    cpus=1
  case "$cpus" in ''|*[!0-9]*) cpus=1 ;; esac
  jobs=$((cpus / 2))
  [ "$jobs" -le 6 ] || jobs=6
  [ "$jobs" -ge 1 ] || jobs=1
fi

# The cases below load the modules under test into this process, so a value the
# caller exported is a value the module reads at import. `LUCI_BIND=0.0.0.0 sh
# scripts/test.sh` failed test_default_bind_is_loopback, which asserts the
# documented default against a module that had taken the caller's value --
# a red line about a tree with nothing wrong with it. Cleared for the same
# reason PYTHONPATH is set rather than appended to.
# shellcheck source=test-env.sh
. "$ROOT/scripts/test-env.sh"

export PYTHONPATH="$ROOT/lib:$ROOT"

# Floors on how many cases each suite is allowed to have run. The other two
# runners carry one (MIN_ASSERTIONS in scripts/test-shell.sh and
# scripts/test-init.sh) and this one -- the largest of the three, and the one
# every module in lib/, lan/, luci/, ot/ and scripts/ is tested from -- did not.
#
# `unittest discover` answers a suite that lost a third of its files exactly the
# way it answers a whole one: it collects what is there, runs it and exits 0.
# The zero case is covered for free on python >= 3.12 ("NO TESTS RAN", exit 5),
# and nothing between zero and everything was covered at all. Measured on this
# tree with lib/test_luci_shim.py, lib/test_luci_shim_security.py and
# lib/test_device_list.py deleted -- 679 of 2296 cases gone, including every
# case there is about the HTTP shim's request handling and its security posture
# -- the runner printed "Ran 1617 tests", then "OK", and exited 0.
#
# A test module deleted, renamed past the glob, or left unreadable is the same
# shape, and SuiteReachabilityTests in lib/test_checked_in_config.py cannot see
# any of them: it checks that every *tracked* test module is under a discover
# root, and a file that is gone is not tracked.
#
# Set below the real count with room for ordinary churn; raise them when the
# suites grow, and never lower one to make a deletion pass.
# SuiteReachabilityTests holds each one between half of its root's real case
# count and that count, so a floor cannot go stale far below the suite, and a
# floor left above a suite that lost a module fails the run it is in.
MIN_LIB_TESTS=2100
MIN_MESH_TESTS=350
# The three roots below were not discovered at all until they were added here:
# 165 tracked cases about miio_pass, prod_splice, mac_run, cloud_bind,
# helper_client, ota_apply, centralctl_peer, mock_ot and patch-mosq-plugin sat
# in the tree, passed when run by hand, and were never run by this script or by
# CI. SuiteReachabilityTests is what said so -- it reads these very lines, so
# adding a root widens that scan and dropping one narrows it.
MIN_LAN_TESTS=125
MIN_OT_TESTS=220
MIN_SCRIPTS_TESTS=50

# unittest writes its summary to stderr, so the run is captured whole and
# printed back rather than streamed. Nothing is lost by that: -q is verbosity 0,
# which prints no progress at all, so there was nothing to watch before the
# summary either.
#
# Bare `mktemp`, the way every other temporary in this tree spells it, rather
# than a template under a temp directory this script reads for itself: mktemp
# already honours the caller's, and a runner that reads an environment variable
# is a runner that has to clear it. RunnerEnvironmentTests in
# lib/test_checked_in_config.py refuses exactly that, and it caught the first
# spelling of this line.
SUITE_LOG="$(mktemp)"
# One handler per signal that also exits, beside the EXIT trap and not folded
# into it, for both of the reasons scripts/up.sh spells out: dash runs no EXIT
# trap for a shell a signal killed, and a trap that only cleans up does not end
# the script. ^C is the ordinary way to stop a run this long.
#
# Each root runs as a background job that `wait` is parked on, because dash
# holds a trapped signal until its foreground child exits and a run this long
# would otherwise ignore ^C for minutes. $hp is that job (run_root exec's, so
# it is the runner itself and not a shell around it); the traps hand it the
# signal and wait for it to take its workers down before the script goes.
hp=""
stop_job() {
  if [ -n "$hp" ]; then
    kill -TERM "$hp" 2>/dev/null || :
    wait "$hp" 2>/dev/null || :
    hp=""
  fi
}
trap 'rm -f "$SUITE_LOG"; stop_job; exit 129' HUP
trap 'rm -f "$SUITE_LOG"; stop_job; exit 130' INT
trap 'rm -f "$SUITE_LOG"; stop_job; exit 131' QUIT
trap 'rm -f "$SUITE_LOG"; stop_job; exit 143' TERM
trap 'rm -f "$SUITE_LOG"; stop_job' EXIT

# How many cases the run in $SUITE_LOG reports, against the floor for it.
#
# The count comes from unittest's own "Ran N tests in ..." line rather than
# being tallied here, because that line is the only thing that knows how many
# cases the loader actually produced. A run with no such line is a refusal, not
# a zero: it means the summary this check reads did not appear, and a floor that
# reads a missing number as "nothing ran" would be a floor that fails whenever
# unittest changes its wording, while one that reads it as "fine" would be no
# floor at all.
suite_floor() {  # $1 = label, $2 = floor
  _sf_ran="$(sed -n 's/^Ran \([0-9]\{1,\}\) tests\{0,1\} in .*$/\1/p' \
               "$SUITE_LOG" | tail -n 1)"
  if [ -z "$_sf_ran" ]; then
    echo "test.sh: $1 printed no 'Ran N tests' summary; refusing to report a" \
         "status for a run whose size is unknown" >&2
    return 1
  fi
  if [ "$_sf_ran" -lt "$2" ]; then
    echo "test.sh: $1 ran only $_sf_ran cases, expected at least $2 --" \
         "test modules have gone missing" >&2
    return 1
  fi
  echo "$1: $_sf_ran cases"
}

# Starts one root as a background job: -j 1 is the plain discover command it
# was handed, anything more is that command run a module at a time by
# test-parallel.py. --check-live-store is a test-parallel.py option, so with it
# set every root goes through that runner, -j 1 included. Called only as
# `run_root ... &`; the exec is what makes the job's pid the runner's, so a
# signal sent to it reaches the runner.
run_root() {  # $1 = jobs, then the unittest discover command
  _rr_jobs="$1"; shift
  if [ "$_rr_jobs" -le 1 ] && [ -z "$guard" ]; then
    # A background job of a non-interactive shell starts with SIGINT and
    # SIGQUIT set to SIG_IGN (POSIX), and exec keeps an ignored signal ignored.
    # python3 then installs no KeyboardInterrupt handler, so every ^C case in
    # the suite passed without testing anything. The wrapper puts both back to
    # the default and then runs the discover command unchanged. -j N does not
    # need it: test-parallel.py installs handlers of its own, and a caught
    # signal is reset to the default by exec.
    exec python3 -c 'import os, signal, sys
signal.signal(signal.SIGINT, signal.SIG_DFL)
signal.signal(signal.SIGQUIT, signal.SIG_DFL)
os.execvp(sys.argv[1], sys.argv[1:])' "$@"
  fi
  exec python3 "$ROOT/scripts/test-parallel.py" -j "$_rr_jobs" \
    ${guard:+"$guard"} -- "$@"
}

# Prints the root's output and folds its status into the script's. Every root
# runs whatever an earlier one did; the first non-zero status is the one
# reported, and a root's floor is read only when its own run passed, because
# a failed run's summary says nothing about whether modules went missing.
status=0
settle() {  # $1 = label, $2 = floor, $3 = the root's own status
  cat "$SUITE_LOG"
  if [ "$3" -ne 0 ]; then
    [ "$status" -ne 0 ] || status="$3"
    return 0
  fi
  suite_floor "$1" "$2" || { [ "$status" -ne 0 ] || status=1; }
}

echo "==> lib test suite"
LIB_RC=0
run_root "$jobs" python3 -m unittest discover -s "$ROOT/lib" -p 'test_*.py' -q \
  >"$SUITE_LOG" 2>&1 &
hp=$!
wait "$hp" || LIB_RC=$?
hp=""
settle "lib test suite" "$MIN_LIB_TESTS" "$LIB_RC"

echo "==> mesh test suite"
MESH_RC=0
run_root "$jobs" python3 -m unittest discover -s "$ROOT/mesh" -p 'test_*.py' -q \
  >"$SUITE_LOG" 2>&1 &
hp=$!
wait "$hp" || MESH_RC=$?
hp=""
settle "mesh test suite" "$MIN_MESH_TESTS" "$MESH_RC"

# Each of the three below is spelled out rather than folded into a loop over
# directories, for the reason the block above gives: SuiteReachabilityTests
# reads the `-s "$ROOT/<dir>"` literal out of this file to learn which roots
# exist, and a loop variable is a root it cannot see. The directories are
# literal here and the discover line is the same shape five times over.

echo "==> lan test suite"
LAN_RC=0
run_root "$jobs" python3 -m unittest discover -s "$ROOT/lan" -p 'test_*.py' -q \
  >"$SUITE_LOG" 2>&1 &
hp=$!
wait "$hp" || LAN_RC=$?
hp=""
settle "lan test suite" "$MIN_LAN_TESTS" "$LAN_RC"

echo "==> ot test suite"
OT_RC=0
run_root "$jobs" python3 -m unittest discover -s "$ROOT/ot" -p 'test_*.py' -q \
  >"$SUITE_LOG" 2>&1 &
hp=$!
wait "$hp" || OT_RC=$?
hp=""
settle "ot test suite" "$MIN_OT_TESTS" "$OT_RC"

echo "==> scripts test suite"
SCRIPTS_RC=0
run_root "$jobs" python3 -m unittest discover -s "$ROOT/scripts" -p 'test_*.py' -q \
  >"$SUITE_LOG" 2>&1 &
hp=$!
wait "$hp" || SCRIPTS_RC=$?
hp=""
settle "scripts test suite" "$MIN_SCRIPTS_TESTS" "$SCRIPTS_RC"

exit "$status"
