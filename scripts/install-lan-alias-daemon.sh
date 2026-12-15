#!/bin/sh
# Install the .204 alias keeper as a system LaunchDaemon.
#
# Usage (needs root):
#   sudo sh scripts/install-lan-alias-daemon.sh
#
# Installs scripts/com.xiaomihub.lan-alias.plist to /Library/LaunchDaemons
# and loads it, so scripts/ensure-lan-alias.sh runs at boot and every 30s
# afterwards. Re-running is safe: it replaces the plist and reloads.
set -eu

ROOT="$(CDPATH= cd -- "$(dirname "$0")/.." && pwd)"
LABEL="com.xiaomihub.lan-alias"
PLIST_SRC="$ROOT/scripts/$LABEL.plist"
PLIST_DST="/Library/LaunchDaemons/$LABEL.plist"

if [ "$(id -u)" -ne 0 ]; then
  echo "run as root: sudo sh scripts/install-lan-alias-daemon.sh" >&2
  exit 2
fi
[ -f "$PLIST_SRC" ] || { echo "missing $PLIST_SRC" >&2; exit 1; }

chmod +x "$ROOT/scripts/ensure-lan-alias.sh"
sed "s|__XIAOMIHUB_ROOT__|$ROOT|g" "$PLIST_SRC" >"$PLIST_DST"
# bootout tolerates "not loaded"; bootstrap then owns the fresh plist.
launchctl bootout "system/$LABEL" 2>/dev/null || true
launchctl bootstrap system "$PLIST_DST"
echo "installed: $PLIST_DST (label $LABEL)"

# One visible run so the operator sees the current state immediately.
if sh "$ROOT/scripts/ensure-lan-alias.sh"; then
  echo "ok: keeper ran once; alias state checked"
else
  echo "warning: keeper run reported a failure; see data/log/lan-alias.log" >&2
fi
