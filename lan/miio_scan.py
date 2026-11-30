#!/usr/bin/env python3
"""Read-only LAN miio hello scan. Prints JSON on stdout; one-liners on stderr.

A scan broadcasts a miio hello to 255.255.255.255, to the local /24 and to
`production.host`, so it only runs while hub.yaml lan_plane.enabled is true:
with the master gate closed the scan is refused (exit 3) without opening a
socket, which is what scripts/lan.sh already does one layer earlier. XH_OFFLINE=1
/ XH_MIIO_DISCOVER_OFFLINE=1 are the operator's own quiet switch and are not an
error: the payload comes back with `"offline": true` and count 0, so a CI job or
a laptop off the LAN can run this command unchanged.

Either way the JSON on stdout keeps its shape, with a `reason` naming the switch
or the gate that kept the scan off the wire.

`--timeout` is the whole scan, name lookups included: miio_discover resolves
every destination before it arms the socket and collects replies with what is
left. A `production.host` or a `--target` written as a name used to be looked up
inside sendto(), on the resolver's schedule rather than this command's — see
miio_discover.resolve(). `--luci` is the one phase outside it, with a budget of
its own (LUCI_BUDGET_S).

exit codes:
  0  a scan ran (it may have found nothing), or offline mode was honoured
  2  usage error — nothing is sent
  3  refused: lan_plane.enabled is false in hub.yaml
"""
from __future__ import annotations

import argparse
import math
import os
import sys
import time
from pathlib import Path

def _env_dir(name: str) -> str:
    """One path-valued environment variable, or "" when it names nothing.

    `.get(name, default)` does not fall back for a set-but-blank value and
    Path("") is Path("."), so `XIAOMIHUB_ROOT=` made ROOT/lib a relative
    "lib" and this CLI a traceback, and where the import survived it read
    inventory.json out of the cwd. See luci/luci_shim.py _env_dir().
    """
    return (os.environ.get(name) or "").strip()


ROOT = Path(_env_dir("XIAOMIHUB_ROOT") or Path(__file__).resolve().parents[1])
# XIAOMIHUB_LIB wins when set, with ROOT/lib behind it, so a stale value in the
# environment is not a bare ImportError.
for _lib in (ROOT / "lib", _env_dir("XIAOMIHUB_LIB")):
    if _lib and str(_lib) not in sys.path:
        sys.path.insert(0, str(_lib))

import jsonout  # noqa: E402
import lanplane  # noqa: E402
from miio_discover import (  # noqa: E402
    OFFLINE_ENV_VARS,
    _default_targets,
    discover,
    enrich,
    luci_init_info,
    offline_mode,
    production_target,
    safe_target,
)

GATE_EXIT = 3

# Longest scan this CLI will ask for. The scan holds one UDP socket open for
# the whole timeout and nothing else bounds it, so the ceiling is the same one
# lib/device_list.py puts on its own --timeout (MAX_TIMEOUT).
MAX_TIMEOUT_S = 30.0

# How many extra --target hosts one scan may name. --timeout bounds the phase
# that collects replies, and nothing bounded the phase before it: every target
# is one more hello on the wire, sent from the same thread, so a repeated flag
# stretched the command past the length it was asked for and put a burst of
# datagrams on the LAN that no gate and no timeout described. The length half
# of that is now the budget's — miio_discover charges each lookup to --timeout
# — and this cap is what still bounds the datagrams. Two dozen is already far
# more than the two hosts a default scan names.
MAX_TARGETS = 24

# Wall clock the whole --luci phase may spend, across every device it visits.
# That phase is one HTTP GET per reply, run one at a time on this thread after
# the scan has finished, and --timeout has nothing to say about it: it bounds
# the UDP collection only. miio_discover caps a scan at 512 devices and gives
# each luci_init_info a 1s default, so a segment that answers in numbers turned
# a `--timeout 2` into eight minutes of probing — and every second of it is one
# more request this command puts on hosts it has only just learned about. Ten
# seconds covers the handful of routers a real scan finds; past it the rows
# still come back, without the `luci` key and with a line on stderr saying so.
LUCI_BUDGET_S = 10.0

# Per-device ceiling, the same number miio_discover.luci_init_info defaults to.
# Passed explicitly so the last device before the deadline cannot overrun the
# budget by a whole request. It is the ceiling for that device's whole lookup,
# ports included — a reply from one of this box's own addresses is tried on 80
# and on the shim's port, and that used to be two of these apiece.
LUCI_TIMEOUT_S = 1.0


def _port(raw: str) -> int:
    """argparse type: the port the hello goes to, in ascii decimal digits.

    int() is not the grammar, for the reason lan/miio_lan.py _port() gives
    about the same number on the other side of the socket: it accepts a
    leading "+", PEP 515 underscores and non-ascii decimal digits, so
    `--port ８０` broadcast a miio hello to port 80 — a port the operator did
    not type — and `--port 54_321` looked like a typo that worked. At most
    five digits, because isdigit() bounds the alphabet and python refuses to
    convert a digit run longer than sys.int_info.str_digits_check_threshold.
    """
    text = raw.strip() if isinstance(raw, str) else ""
    if not (text.isascii() and text.isdigit()) or len(text) > 5:
        raise argparse.ArgumentTypeError(
            f"invalid port {raw!r} (expected decimal digits, at most five)"
        )
    port = int(text)
    if not 1 <= port <= 65535:
        raise argparse.ArgumentTypeError(f"port out of range: {port}")
    return port


def _timeout(raw: str) -> float:
    """argparse type: how long the whole scan may take, in seconds.

    Every destination is resolved out of this budget before the socket is
    armed, so `--timeout 0` is a scan that sends nothing at all rather than
    one that sends hellos it could never hear the answer to — the same
    answer `lan/miio_probe.py` gives a zero budget. See
    miio_discover.resolve().

    `float()` is not the grammar either, for the same reason `int()` is not the
    grammar for a port. It accepts "inf", "-inf", "nan" and any literal that
    overflows to one of them ("1e400"), and `val < 0` is false for all of
    them, so all four were taken as timeouts. Both halves of the command then
    broke on the value:

      * the number is echoed back as `timeout_s`, and json.dumps spells a
        non-finite float `Infinity` / `NaN`. That is not JSON, out of a
        command whose contract is a JSON document on stdout — and it is the
        *gate-closed* path, so the checked-in hub.yaml reaches it;
      * with the master gate open it reaches socket.settimeout() inside
        miio_discover._collect, which refuses both: OverflowError for inf,
        ValueError for NaN. Neither is an OSError or a TimeoutError, so it
        left `discover()` — documented as returning a list of rows — as a
        traceback.

    lib/device_list.py _clamp_timeout() already rejects NaN and clamps the
    other end for the --timeout of `xh devices`; this is the same key on the
    UDP side and it never got the check. Out of range is a usage error rather
    than a clamp, the way _port() above treats a port outside 1-65535: the
    value was typed, so a silent substitution would scan for a length nobody
    asked for.
    """
    val = float(raw)
    if not math.isfinite(val):
        raise argparse.ArgumentTypeError(
            f"timeout must be a finite number of seconds: {raw!r}"
        )
    if val < 0:
        raise argparse.ArgumentTypeError(f"timeout must be >= 0: {val}")
    if val > MAX_TIMEOUT_S:
        raise argparse.ArgumentTypeError(
            f"timeout must be <= {MAX_TIMEOUT_S:g}s (the scan holds a socket "
            f"open for it): {val}"
        )
    return val


def _target(raw: str) -> str:
    """One extra scan target: an IP literal or a plain DNS name.

    The grammar is miio_discover.safe_target(), which is where the sendto()
    it protects lives. It used to be spelled out here instead, so the
    hub.yaml-supplied default target — the one on every scan — never went
    through it; see safe_target for what that cost. Refusing here as well
    keeps a typo on argv a usage error before any socket is opened, rather
    than a target silently dropped from the list.
    """
    target = safe_target(raw)
    if not target:
        raise argparse.ArgumentTypeError(f"not a host: {raw!r}")
    return target


def wire_status() -> tuple[str, str]:
    """("scan" | "offline" | "refused", reason). Only "scan" sends a hello.

    Offline first: it is the switch the operator set on this run, and honouring
    it is a success. A closed master gate is a refusal — nothing asked for a
    quiet scan, the LAN plane is simply off.
    """
    if offline_mode():
        return "offline", f"offline mode is pinned ({' / '.join(OFFLINE_ENV_VARS)})"
    if not lanplane.enabled():
        return "refused", "lan_plane.enabled is false in hub.yaml"
    return "scan", ""


def _enrich_luci(devices: list[dict], now=time.monotonic) -> int:
    """Add `luci` to each row until LUCI_BUDGET_S is spent. Returns the skips.

    Sequential on purpose — this is a read of hosts the scan has just found,
    and running the GETs in parallel would turn one command into a burst
    against a whole segment. The budget is what makes sequential safe: the
    phase costs a bounded amount of wall clock however many replies came
    back, instead of _MAX_DEVICES times the per-device timeout.

    A skipped row has no `luci` key at all, rather than a null: null is
    already what luci_init_info returns for a host that answered nothing,
    and "we did not ask" is a different fact.
    """
    deadline = now() + LUCI_BUDGET_S
    skipped = 0
    for dev in devices:
        left = deadline - now()
        if left <= 0:
            skipped += 1
            continue
        dev["luci"] = luci_init_info(dev["ip"], timeout=min(LUCI_TIMEOUT_S, left))
    return skipped


def _emit(payload: dict) -> int:
    """One JSON line on stdout, as utf-8 whatever the locale says.

    A closed pipe (`| head`) is not a traceback, and neither is a device
    named in Chinese under LC_ALL=C. See lib/jsonout.py.
    """
    return jsonout.emit(payload)


def _note(text: str) -> None:
    """One diagnostic line on stderr. A sink that has gone is not a status.

    _emit() has owned this reading for stdout since this module was written,
    and every line on the other sink was a bare `sys.stderr.write()`. Two
    failures came of that, and neither is in the exit table above:

      * a stderr of None, which is what fd 2 closed before exec gives.
        `python3 lan/miio_scan.py 2>&-` with the master gate closed is a
        documented exit 3, and the AttributeError out of `not scanning: ...`
        made it exit 1 with a traceback -- so the one status that says "the
        gate refused this, nothing was sent" was replaced by the one that
        says nothing at all;
      * a reader that goes away mid-run. This CLI writes one stderr row per
        device found, so the row count is the LAN's rather than this module's
        -- the exact shape lib/test_device_list.py ClosedSinkTests measured on
        a 600-row inventory, where `2>&1 | head -2` cost the JSON document.
        Here it would cost the document *and* the exit 3.

    jsonout.note_text() answers both, latches after the first failure and
    points the fd at /dev/null so the interpreter's last flush stays quiet.
    Same helper lib/device_list.py, mesh/meshctl.py and lib/mesh_role.py use
    for the same sink.
    """
    jsonout.note_text(text)


class _Parser(argparse.ArgumentParser):
    """argparse's own writes, through the guards _emit()/_note() already are.

    Two substitutions of argparse's own making, both of which cost this CLI a
    documented status:

    `error()` calls `print_usage(sys.stderr)`, and print_usage is
    `_print_message(..., file)` behind `if file is None: file = _sys.stdout`.
    sys.stderr *is* None when fd 2 was closed before exec, so the usage block
    went to the stream this module promises is a JSON document —
    `python3 lan/miio_scan.py --nope 2>&-` printed usage on stdout. The
    substitution is there to make a bare `print_usage()` default to stdout; it
    has nothing to say about a stderr that is missing.

    `_print_message` itself is a bare `file.write(message)`, so on a closed sink
    it raises out of argparse and the exit 2 this class exists to produce is
    lost by the code printing the reason for it. Both streams, because argparse
    uses both: usage and errors on stderr, --help on stdout.

    lib/device_list.py _Parser is this class, for these reasons.
    """

    def error(self, message):
        self._print_message(self.format_usage(), sys.stderr)
        _note(f"{self.prog}: error: {message}\n")
        raise SystemExit(2)

    def _print_message(self, message, file=None):
        if not message:
            return
        if file is sys.stdout:
            jsonout.write(message)
            return
        jsonout.note_text(message)


def main(argv: list[str] | None = None) -> int:
    p = _Parser(prog="miio_scan.py")
    p.add_argument("--timeout", type=_timeout, default=2.0)
    p.add_argument("--port", type=_port, default=54321)
    p.add_argument("--luci", action="store_true")
    p.add_argument("--json", action="store_true", help="JSON is always printed to stdout")
    p.add_argument("--target", action="append", type=_target, default=[], metavar="IP")
    args = p.parse_args(argv)
    if len(args.target) > MAX_TARGETS:
        p.error(f"at most {MAX_TARGETS} --target hosts, got {len(args.target)}")

    mode, why = wire_status()
    devices: list[dict] = []
    if mode == "scan":
        targets = _default_targets()
        # The default target is hub.yaml's, so a value this scan will not send
        # to has to be said out loud: without it the run looks like an
        # ordinary scan that happened to find nothing at production.host.
        _prod, why_prod = production_target()
        if why_prod:
            _note(f"not probing production.host: {why_prod}\n")
        seen = set(targets)
        for ip in args.target:
            if ip not in seen:
                seen.add(ip)
                targets.append(ip)
        # The other ways a destination drops out of a scan, after a refused
        # --target (argparse) and a refused production.host (above): its name
        # did not resolve, its turn came after the budget was gone, or the
        # sendto() failed. Each has to be said out loud, because a host that
        # got no hello looks exactly like a host that answered nothing.
        def dropped(host, why):
            _note(f"not probing {host}: {why}\n")

        devices = discover(timeout=args.timeout, port=args.port,
                           targets=targets, on_drop=dropped)

        inv = ROOT / "inventory.json"
        if inv.is_file():
            devices = enrich(devices, inv)

        if args.luci:
            skipped = _enrich_luci(devices)
            if skipped:
                _note(
                    f"luci lookup budget ({LUCI_BUDGET_S:g}s) spent; "
                    f"{skipped} of {len(devices)} devices left without one\n"
                )
    else:
        _note(f"not scanning: {why}\n")

    for dev in devices:
        token = "present" if dev.get("token_present") else "withheld"
        _note(f"{dev.get('ip')} did={dev.get('did')} token={token}\n")

    payload = {
        "ok": mode != "refused",
        "timeout_s": args.timeout,
        "count": len(devices),
        "offline": mode != "scan",
        "devices": devices,
    }
    if why:
        payload["reason"] = why
    rc = _emit(payload)
    if mode == "refused":
        return GATE_EXIT
    return rc


def cli(argv: list[str] | None = None) -> int:
    """main()'s status, settled before the interpreter can substitute its own.

    _note() and _emit() keep a write from ending the run; this keeps a
    *deferred* write from ending it. A pipe makes stdout block-buffered, so a
    document short enough to fit the buffer never reaches the fd at all and
    CPython's flush at shutdown is the first thing to fail -- "Exception ignored
    in: <_io.TextIOWrapper name='<stdout>'>" and exit **120**, which is in
    neither this file's exit table nor scripts/lan.sh's reading of it.

    Measured on the tree before this, every documented status behind
    `2>&1 | head -0`:

        miio_scan.py --help   ->  120, documented 0
        miio_scan.py          ->  120, documented 3 (the master gate refused it)
        miio_scan.py --nope   ->  120, documented 2

    The middle one is the one that matters: 3 is how scripts/lan.sh and
    scripts/status.sh learn the LAN plane is off, and `xh lan discover | head -1`
    is an ordinary way to read a JSON document. lib/device_list.py cli() and
    lib/mesh_role.py cli() are this wrapper, for this reason.
    """
    try:
        try:
            return main(argv)
        except SystemExit as exc:
            # Not int(exc.code or 0): argparse raises SystemExit(2) here, but a
            # SystemExit carrying a message would make that coercion a
            # ValueError traceback. The helper reports the message through the
            # guarded sink and answers 1, as the interpreter would.
            return jsonout.exit_status(exc)
    finally:
        jsonout.settle()


if __name__ == "__main__":
    raise SystemExit(cli())
