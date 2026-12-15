#!/usr/bin/env python3
"""Read-only LAN miio hello scan. Prints JSON on stdout; diagnostics on stderr.

Broadcasts a miio hello only while hub.yaml lan_plane.enabled is true; when
closed, exits 3 without opening a socket. XH_OFFLINE / XH_MIIO_DISCOVER_OFFLINE
returns `"offline": true` with count 0 and exit 0. `--timeout` bounds both name
resolution and reply collection; `--luci` uses a separate LUCI_BUDGET_S budget.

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
    return (os.environ.get(name) or "").strip()


ROOT = Path(_env_dir("XIAOMIHUB_ROOT") or Path(__file__).resolve().parents[1])
# Keep ROOT/lib behind XIAOMIHUB_LIB as a fallback for stale env overrides.
for _lib in (ROOT / "lib", _env_dir("XIAOMIHUB_LIB")):
    if _lib and str(_lib) not in sys.path:
        sys.path.insert(0, str(_lib))

import jsonout
import lanplane
from miio_discover import (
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
MAX_TIMEOUT_S = 30.0
MAX_TARGETS = 24
LUCI_BUDGET_S = 10.0
LUCI_TIMEOUT_S = 1.0


def _port(raw: str) -> int:
    """argparse type: ASCII decimal port in 1..65535 (at most 5 digits)."""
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
    """argparse type: finite scan timeout in 0..MAX_TIMEOUT_S seconds."""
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
    """argparse type: IP literal or DNS host validated via safe_target()."""
    target = safe_target(raw)
    if not target:
        raise argparse.ArgumentTypeError(f"not a host: {raw!r}")
    return target


def wire_status() -> tuple[str, str]:
    """Return ('scan' | 'offline' | 'refused', reason). Only 'scan' sends packets."""
    if offline_mode():
        return "offline", f"offline mode is pinned ({' / '.join(OFFLINE_ENV_VARS)})"
    if not lanplane.enabled():
        return "refused", "lan_plane.enabled is false in hub.yaml"
    return "scan", ""


def _enrich_luci(devices: list[dict], now=time.monotonic) -> int:
    """Sequentially enrich discovered rows with `luci` within LUCI_BUDGET_S; return skipped count."""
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
    """Emit compact UTF-8 JSON to stdout, handling broken pipes."""
    return jsonout.emit(payload)


def _note(text: str) -> None:
    """Write a diagnostic line to stderr (never falls back to stdout)."""
    jsonout.note_text(text)


class _Parser(argparse.ArgumentParser):
    """ArgumentParser routing usage/errors to guarded stderr and --help to guarded stdout."""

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
        _prod, why_prod = production_target()
        if why_prod:
            _note(f"not probing production.host: {why_prod}\n")
        seen = set(targets)
        for ip in args.target:
            if ip not in seen:
                seen.add(ip)
                targets.append(ip)

        def dropped(host, drop_why):
            _note(f"not probing {host}: {drop_why}\n")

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
    """Run main() and settle stdout/stderr before interpreter shutdown."""
    try:
        try:
            return main(argv)
        except SystemExit as exc:
            return jsonout.exit_status(exc)
    finally:
        jsonout.settle()


if __name__ == "__main__":
    raise SystemExit(cli())
