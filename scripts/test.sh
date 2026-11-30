#!/bin/sh
set -eu
ROOT="$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)"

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
MIN_LIB_TESTS=2100
MIN_MESH_TESTS=190
# The three roots below were not discovered at all until they were added here:
# 165 tracked cases about miio_pass, prod_splice, mac_run, cloud_bind,
# helper_client, ota_apply, centralctl_peer, mock_ot and patch-mosq-plugin sat
# in the tree, passed when run by hand, and were never run by this script or by
# CI. SuiteReachabilityTests is what said so -- it reads these very lines, so
# adding a root widens that scan and dropping one narrows it.
MIN_LAN_TESTS=30
MIN_OT_TESTS=120
MIN_SCRIPTS_TESTS=5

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
trap 'rm -f "$SUITE_LOG"; exit 129' HUP
trap 'rm -f "$SUITE_LOG"; exit 130' INT
trap 'rm -f "$SUITE_LOG"; exit 131' QUIT
trap 'rm -f "$SUITE_LOG"; exit 143' TERM
trap 'rm -f "$SUITE_LOG"' EXIT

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

echo "==> lib test suite"
LIB_RC=0
python3 -m unittest discover -s "$ROOT/lib" -p 'test_*.py' -q \
  >"$SUITE_LOG" 2>&1 || LIB_RC=$?
cat "$SUITE_LOG"
[ "$LIB_RC" -eq 0 ] || exit "$LIB_RC"
suite_floor "lib test suite" "$MIN_LIB_TESTS"

echo "==> mesh test suite"
MESH_RC=0
python3 -m unittest discover -s "$ROOT/mesh" -p 'test_*.py' -q \
  >"$SUITE_LOG" 2>&1 || MESH_RC=$?
cat "$SUITE_LOG"
[ "$MESH_RC" -eq 0 ] || exit "$MESH_RC"
suite_floor "mesh test suite" "$MIN_MESH_TESTS"

# Each of the three below is spelled out rather than folded into a loop over
# directories, for the reason the block above gives: SuiteReachabilityTests
# reads the `-s "$ROOT/<dir>"` literal out of this file to learn which roots
# exist, and a loop variable is a root it cannot see. The directories are
# literal here and the discover line is the same shape five times over.

echo "==> lan test suite"
LAN_RC=0
python3 -m unittest discover -s "$ROOT/lan" -p 'test_*.py' -q \
  >"$SUITE_LOG" 2>&1 || LAN_RC=$?
cat "$SUITE_LOG"
[ "$LAN_RC" -eq 0 ] || exit "$LAN_RC"
suite_floor "lan test suite" "$MIN_LAN_TESTS"

echo "==> ot test suite"
OT_RC=0
python3 -m unittest discover -s "$ROOT/ot" -p 'test_*.py' -q \
  >"$SUITE_LOG" 2>&1 || OT_RC=$?
cat "$SUITE_LOG"
[ "$OT_RC" -eq 0 ] || exit "$OT_RC"
suite_floor "ot test suite" "$MIN_OT_TESTS"

echo "==> scripts test suite"
SCRIPTS_RC=0
python3 -m unittest discover -s "$ROOT/scripts" -p 'test_*.py' -q \
  >"$SUITE_LOG" 2>&1 || SCRIPTS_RC=$?
cat "$SUITE_LOG"
[ "$SCRIPTS_RC" -eq 0 ] || exit "$SCRIPTS_RC"
suite_floor "scripts test suite" "$MIN_SCRIPTS_TESTS"
