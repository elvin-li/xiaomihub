#!/usr/bin/env python3
"""Mesh manager CLI. Default: detect only.

  python3 -m mesh.meshctl detect
  python3 -m mesh.meshctl backends
  python3 -m mesh.meshctl join --backend xiaomi_cab
    refused while lan_plane.cab_meshd_join is false (does not call the backend).
    Flip that key in hub.yaml by hand; --i-know does not edit the file.
    A non-raising join writes AUTH_REQ/AUTH_REPLY/SYNC_REPLY and reports
    stage=sync_reply_sent with topology_verified=false — not CAP registration.
    Run `xh mesh serve` in parallel so CAP tbus netapi init can list this box.
  python3 -m mesh.meshctl serve
    ubus-over-TCP netapi on XH_TBUS_BIND:XH_TBUS_PORT (default 127.0.0.1:784).
    Non-loopback bind requires lan_plane.cab_meshd_join and is off while
    XH_OFFLINE=1. --host/--port are the cab_meshd CAP and are not the bind.
  python3 -m mesh.meshctl up
    same gate as join: tbus listener in a thread, WHC MQTT :8883 if creds
    exist, then serve until SIGTERM. Does not edit hub.yaml. Does not join
    unless --join: 206 is already a wired RE, and a handshake on `up` was
    the path that disturbed live WHC satellites. --no-join is kept as a
    no-op alias so `xh mesh up` / mac_run argv stay valid. Explicit re-join
    is `python3 -m mesh.meshctl join` or `up --join`. Offline / closed
    cab_meshd_join still exit 2 with no listen.
  python3 -m mesh.meshctl mqtt
    WHC MQTT 3.1.1 TLS client (production.host:8883). Creds from env or
    handshake mqtt_username/mqtt_secret. Missing creds: exit 2, no socket.
  python3 -m mesh.meshctl cap
    cab_meshd CAP TLS listen (one RE session). Gated by lan_plane.cab_meshd_cap.
    Bind is XH_CAB_CAP_BIND:XH_CAB_CAP_PORT (default 127.0.0.1:19553), not
    --host/--port. Certs from XH_CAB_CAP_CERT / XH_CAB_CAP_KEY (owner-only).
    Offline / closed gate: exit 2, no listen. Not tbus CAP, not radio-apply.

--host/--port are global: they come before the subcommand. Spelling them
after it is a usage error, not a probe of the host that was typed.

XH_OFFLINE=1 / XH_MESH_OFFLINE=1 pin this CLI offline: detect opens no
socket and reports no controller (exit 1) with "offline": true and a
reason naming the switch, and join is refused (exit 2) before the backend
is reached. Exit 1 rather than 0 on purpose — "nobody answered" is a fact
about the network, and we did not look, so claiming a controller was
found would be a lie a caller could act on.

Exit codes:
  0  success (detect: at least one controller reachable; join: frames
     written without exception — not proof the node is on CAP topo)
  1  detect found no controller (including: offline, so it did not look)
  2  usage error, a production.host / production.cab_meshd_port in hub.yaml
     this CLI will not dial, or join/cap refused by lan_plane.cab_meshd_join
     / cab_meshd_cap or by the offline switch
  3  join/cap reached the backend and the backend failed / is not implemented
"""
from __future__ import annotations

import argparse
import json
import sys
import threading
from dataclasses import asdict
from pathlib import Path

# Both bootstrap lines run before any import that needs them, which is the whole
# of the fix here. The lib/ one was already below the `mesh.` block; the repo
# root was not there at all, so `python3 mesh/meshctl.py --help` — the spelling
# every other entrypoint in this tree accepts, and the one lib/device_list.py's
# own help text advertises as "Same as: python3 lib/device_list.py" — put
# mesh/ on sys.path instead of the root and died on
#
#   ModuleNotFoundError: No module named 'mesh'
#
# at line 35, as a traceback, out of `--help`. The package it cannot find is the
# directory the file is sitting in. `python3 -m mesh.meshctl` (what scripts/xh,
# scripts/status.sh and this docstring all use) was unaffected, because -m puts
# the cwd on the path itself.
#
# insert(0) for the root and not append: a checkout is not the only thing that
# can be called `mesh` on sys.path, and the modules this file imports absolutely
# have to be this checkout's.
_ROOT = Path(__file__).resolve().parents[1]
for _p in (str(_ROOT), str(_ROOT / "lib")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from mesh.backends.openwrt_11s import OpenWrt11sBackend  # noqa: E402
from mesh.backends.xiaomi_cab import (  # noqa: E402
    OFFLINE_ENV_VARS,
    CapJoinOutcome,
    JoinOutcome,
    XiaomiCabBackend,
    offline_mode,
    offline_reason,
    port_digits as _numeric_port,
    safe_host,
    safe_port,
    shown_host,
)
from hubconf import get as _hub_get  # noqa: E402
import jsonout  # noqa: E402
import lanplane  # noqa: E402

BACKENDS = {
    XiaomiCabBackend.name: XiaomiCabBackend,
    OpenWrt11sBackend.name: OpenWrt11sBackend,
}

DEFAULT_HOST = "192.168.1.202"
DEFAULT_CAB_PORT = 19553

# safe_host, safe_port and _numeric_port are re-exported from the backend on
# purpose: it is the module that hands both values to
# socket.create_connection (and the host to TLS SNI), and lib/mesh_role.py
# reads the same production.host / production.cab_meshd_port for the same
# probe without coming through this CLI. Keeping the grammar next to the
# socket is what makes it a guard on the value rather than on one entry
# point. This module still applies it early, so a bad host or port is a usage
# error (exit 2) before any dispatch.
#
# _numeric_port is the parse without the range check, because --port wants to
# tell "not a number" from "out of range" in its message; safe_port is the
# whole question, which is what config_port below and the socket both ask.

_EPILOG = """\
--host/--port are global: put them before the subcommand.
  python3 -m mesh.meshctl --host 10.0.0.7 --port 19553 detect

XH_OFFLINE=1 or XH_MESH_OFFLINE=1 keep this off the wire and cannot be
overridden from the command line: detect opens no socket and reports no
controller (exit 1) with "offline": true, join is refused (exit 2).

exit codes:
  0  success (detect: at least one controller reachable; join: frames
     written without exception, not CAP registration)
  1  detect found no controller (including: offline, so it did not look)
  2  usage error, a production.host / production.cab_meshd_port in hub.yaml
     this CLI will not dial, or join/cap refused by lan_plane.cab_meshd_join
     / cab_meshd_cap or by the offline switch
  3  join/cap reached the backend and the backend failed / is not implemented

join never edits hub.yaml; set lan_plane.cab_meshd_join: true by hand.
cap never edits hub.yaml; set lan_plane.cab_meshd_cap: true by hand.
cap bind is XH_CAB_CAP_BIND:XH_CAB_CAP_PORT (default 127.0.0.1:19553);
--host/--port stay the upstream CAP for detect/join.
join does not start the tbus netapi listener; run `xh mesh serve` in parallel
(or XH_MESH_SERVE=1 to keep tbus+MQTT in this process after frames are written).

Two operator modes (neither flips hub.yaml):
  1. Mesh RE of 202 — spare identity DID (never the production DID). Set
     lan_plane.cab_meshd_join; `xh mesh up` (--no-join: 206 is already a
     wired RE). Optional MQTT creds in the handshake profile
     (mqtt_username / mqtt_secret) or XH_MQTT_USER / XH_MQTT_SECRET.
     Explicit re-join: python3 -m mesh.meshctl join. Check 202 topo for
     192.168.1.206.
  2. Standalone hub (no other Xiaomi device) — same spare DID + factory
     token; set lan_plane.miio_udp_54321 and lan_plane.mdns_miot_central;
     `xh lan start`. App local bind via UDP 54321. Do not set
     allow_production_identity. Do not enable mosquitto_18883 while 202 is
     the family hub (HA already uses 202:18883). Local mosquitto is only
     when this box is the hub.
"""

# Repeated in the subcommand help because that is where someone lands after
# `detect --host ...` failed, and argparse would otherwise only tell them the
# argument was unrecognized.
_SUB_EPILOG = """\
--host/--port belong to meshctl itself, so they come first:
  python3 -m mesh.meshctl --host HOST --port PORT %s
Spelling them after the subcommand is a usage error (exit 2) and probes nothing.
"""


def _port_arg(value: str) -> int:
    """argparse type: TCP port in 1-65535 with a readable error."""
    port = _numeric_port(value)
    if port is None:
        raise argparse.ArgumentTypeError(
            f"invalid port {value!r} (expected decimal digits, at most five)"
        )
    if not 1 <= port <= 65535:
        raise argparse.ArgumentTypeError(f"port {port} out of range 1-65535")
    return port


def _config_host() -> str:
    """production.host from hub.yaml, exactly as written (unvalidated)."""
    return str(_hub_get("production.host", DEFAULT_HOST) or "").strip()


def config_port() -> tuple[int, str]:
    """(production.cab_meshd_port as a port to dial, why it was refused).

    Exactly one of the two is set. An absent key, or one written with no
    value at all, is the documented default — that is how scripts/peers.py
    _port() reads the same key, and hub.yaml carries 19553 in the file for a
    reader to find. Anything else that is not a port is a refusal that names
    the key, because there is no safer default: dialling 19553 because
    hub.yaml said "19553 evil" is a probe of a port nobody wrote.

    `_numeric_port` has guarded this value since the fold it documents, but
    on the default path it guarded by falling back: `production.cab_meshd_port:
    70000` came back as 19553, `detect` opened a socket there, and the run
    reported exit 1 — "detect found no controller", which this CLI's epilog
    reads as a fact about the LAN. Nothing hub.yaml named was asked, so there
    is no controller to report as absent.

    `--port` closed exactly this for the same value out of argv (_port_arg
    exits 2); the copy that comes from hub.yaml is the one it did not reach.
    scripts/peers.py already answers for this key by name — `xh peers` exits
    2 with "invalid port for production.cab_meshd_port" — and _resolve_host
    below does it for the host half of the same target.
    """
    default = str(DEFAULT_CAB_PORT)
    raw = str(_hub_get("production.cab_meshd_port", default) or default).strip()
    port = safe_port(raw)
    if port:
        return port, ""
    # Bounded, for the reason _numeric_port gives about its length check:
    # hub.yaml is hand-edited and the values this branch exists for include
    # the very long ones.
    shown = ascii(raw[:64]) + ("..." if len(raw) > 64 else "")
    return 0, (
        f"production.cab_meshd_port in hub.yaml is not a TCP port in 1-65535: "
        f"{shown}; pass --port explicitly"
    )


def _backend(name: str, host: str, port: int):
    cls = BACKENDS[name]
    if name == XiaomiCabBackend.name:
        return cls(host=host, port=port)
    return cls()


def _emit(payload: dict) -> None:
    """One JSON document on stdout, the way every other CLI here writes one.

    `print(json.dumps(...))` was the last stdout in this repo that the
    interpreter's final flush could still speak for. `xh mesh detect | head -1`
    and `xh mesh backends | grep -q xiaomi_cab` are ordinary ways to read this
    — `scripts/xh` execs straight into this module — and both close stdout
    under the writer. stdout to a pipe is block-buffered, so print() returns
    happily and the write that fails is the one python does on the way out:
    the caller got "Exception ignored in: <_io.TextIOWrapper name='<stdout>'>
    BrokenPipeError" on stderr and exit **120**, which is not one of the four
    statuses this module's docstring, its epilog and scripts/status.sh all
    document. 120 is what CPython uses for a failed flush at exit, so nothing
    downstream could tell it from a status this CLI chose.

    The status is deliberately not the write's: it stays the answer to the
    question that was asked — for `detect`, whether a controller answered.
    scripts/peers.py takes exactly this line with the same helper ("`xh peers |
    head -1` ... are ordinary ways to read this"), and for the same reason:
    exit 1 here already means "found no controller", so borrowing it for "the
    reader hung up" would be a fact about the LAN that nothing measured.

    jsonout also puts the bytes out as utf-8 rather than through the locale
    codec. That half is latent here — json.dumps escapes non-ASCII by default
    — but a `detail` dict on a MeshNode comes from whatever answered, so it is
    the same value class lib/jsonout.py was written for.
    """
    jsonout.emit(payload, indent=2)


def _note(*parts) -> None:
    """One line on stderr, guarded the way _emit() guards stdout.

    _emit() exists because stdout is this CLI's API and `| head -1` closes it.
    The notes on stderr stayed bare print()s, which reopened the same hole one
    redirection away: with `2>&1` both sinks are the same pipe, stderr is not
    block-buffered, and cmd_detect() writes its "not detecting" note *before*
    _emit(). So `python3 -m mesh.meshctl detect 2>&1 | head -1` under
    XH_OFFLINE=1 raised BrokenPipeError out of cmd_detect() and out of main()
    with no payload written at all — the note took the document.

    cmd_join()'s refusals are the same shape for the status rather than the
    document: they are this CLI's documented exit 2 and exit 3, and a note that
    raises leaves the interpreter to answer 120 instead.

    lib/jsonout.py note() is this helper; it lives there because that module
    already owns the closed-pipe reading for the other sink and every CLI here
    that emits a document imports it.
    """
    jsonout.note(*parts)


def cmd_backends(_: argparse.Namespace) -> int:
    """The registry, as a name -> one-line description table.

    Built from BACKENDS rather than written out again. The two names and their
    two lines were a literal here, next to a BACKENDS dict that `--backend`
    validates against and that `detect` iterates when no backend is named: a
    third backend added to the registry was dialled by `detect`, accepted by
    `--backend` on both subcommands, and missing from the one command whose job
    is to say what `--backend` takes. The listing has to be derived from the
    thing it lists, or it is a second copy that only drifts one way — towards
    telling an operator that a backend their `detect` just probed does not
    exist.
    """
    _emit({name: cls.description for name, cls in BACKENDS.items()})
    return 0


def cmd_detect(args: argparse.Namespace) -> int:
    """Read-only probe. Offline is reported, not silently indistinguishable.

    The backends already refuse to open a socket while the switch is set, so
    the extra check here is not what keeps the probe off the wire — it is
    what keeps the payload honest: without it an offline run looks exactly
    like a LAN where nothing answered.
    """
    offline = offline_mode()
    names = [args.backend] if args.backend else list(BACKENDS)
    found = []
    errors = []
    if not offline:
        for name in names:
            try:
                found.extend(_backend(name, args.host, args.port).detect())
            except Exception as exc:
                errors.append({"backend": name, "error": f"{type(exc).__name__}: {exc}"})
    payload = {"nodes": [asdict(n) for n in found], "errors": errors}
    if offline:
        payload["offline"] = True
        payload["reason"] = offline_reason()
        # _note(), not print(): this line is written *before* the payload, so a
        # closed stderr used to take the document with it. See _note().
        _note(f"not detecting: {payload['reason']}")
    _emit(payload)
    return 0 if found else 1


def cmd_join(args: argparse.Namespace) -> int:
    why_offline = offline_reason()
    if why_offline:
        # Before the gate check: an offline run must not have to reason about
        # hub.yaml at all, and the message names the switch the caller set
        # rather than a key they did not touch.
        _note(f"join refused: {why_offline}")
        _note(
            f"Unset {' / '.join(OFFLINE_ENV_VARS)} to allow this process on the wire."
        )
        return 2
    if not lanplane.open_gate("cab_meshd_join"):
        why = lanplane.why_closed("cab_meshd_join") or (
            "lan_plane.cab_meshd_join is false in hub.yaml"
        )
        _note(f"join refused: {why}")
        _note(
            "Enable: set lan_plane.cab_meshd_join: true in hub.yaml "
            "(--i-know does not flip the file)."
        )
        return 2
    try:
        outcome = _backend(args.backend, args.host, args.port).join()
    except NotImplementedError as exc:
        _note(f"join failed: {exc}")
        return 3
    except (RuntimeError, OSError) as exc:
        _note(f"join failed: {type(exc).__name__}: {exc}")
        return 3
    payload = _join_payload(outcome)
    print(json.dumps(payload, indent=2))
    if not payload.get("topology_verified"):
        print(
            "join: frames written; CAP topology is unverified "
            "(this is not proof the node is on the CAP)",
            file=sys.stderr,
        )
    from mesh.tbus_netapi import serve_after_join

    if serve_after_join():
        from mesh.mqtt_whc import start_mqtt_thread

        print(
            "join: starting tbus netapi serve (XH_MESH_SERVE=1). "
            "Ctrl-C stops the listener.",
            file=sys.stderr,
        )
        mqtt_stop = threading.Event()
        start_mqtt_thread(mqtt_stop)
        try:
            return cmd_serve(args)
        finally:
            mqtt_stop.set()
    print(
        "join: run `xh mesh serve` in parallel for CAP tbus netapi init.",
        file=sys.stderr,
    )
    return 0


def cmd_serve(_: argparse.Namespace) -> int:
    """Bind ubus-over-TCP netapi. Bind address is XH_TBUS_BIND, not --host."""
    from mesh.tbus_netapi import main as serve_main

    return serve_main([])


def cmd_mqtt(_: argparse.Namespace) -> int:
    """WHC MQTT TLS :8883. Bind/dial is mqtt_whc, not --host cab_meshd."""
    from mesh.mqtt_whc import main as mqtt_main

    return mqtt_main([])


def cmd_cap(_: argparse.Namespace) -> int:
    """CAP cab_meshd TLS listen. Bind is XH_CAB_CAP_BIND, not --host."""
    why_offline = offline_reason()
    if why_offline:
        print(f"cap refused: {why_offline}", file=sys.stderr)
        print(
            f"Unset {' / '.join(OFFLINE_ENV_VARS)} to allow this process on the wire.",
            file=sys.stderr,
        )
        return 2
    if not lanplane.open_gate("cab_meshd_cap"):
        why = lanplane.why_closed("cab_meshd_cap") or (
            "lan_plane.cab_meshd_cap is false in hub.yaml"
        )
        print(f"cap refused: {why}", file=sys.stderr)
        print(
            "Enable: set lan_plane.cab_meshd_cap: true in hub.yaml "
            "(does not flip the file from this command).",
            file=sys.stderr,
        )
        return 2
    try:
        outcome = XiaomiCabBackend().serve()
    except NotImplementedError as exc:
        print(f"cap failed: {exc}", file=sys.stderr)
        return 3
    except (RuntimeError, OSError) as exc:
        print(f"cap failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 3
    print(json.dumps(_cap_payload(outcome), indent=2))
    return 0


def _serve_after_up(stop: threading.Event, server) -> int:
    """Block until SIGTERM/SIGINT, then close the tbus listener."""
    try:
        while not stop.is_set():
            stop.wait(0.5)
    except KeyboardInterrupt:
        stop.set()
    finally:
        if server is not None:
            server.close()
    return 0


def cmd_up(args: argparse.Namespace) -> int:
    """tbus + optional WHC MQTT, then serve until SIGTERM. Join only with --join."""
    why_offline = offline_reason()
    if why_offline:
        print(f"up refused: {why_offline}", file=sys.stderr)
        print(
            f"Unset {' / '.join(OFFLINE_ENV_VARS)} to allow this process on the wire.",
            file=sys.stderr,
        )
        return 2
    if not lanplane.open_gate("cab_meshd_join"):
        why = lanplane.why_closed("cab_meshd_join") or (
            "lan_plane.cab_meshd_join is false in hub.yaml"
        )
        print(f"up refused: {why}", file=sys.stderr)
        print(
            "Enable: set lan_plane.cab_meshd_join: true in hub.yaml "
            "(does not flip the file from this command).",
            file=sys.stderr,
        )
        return 2

    from mesh.mqtt_whc import install_signal_handlers, start_mqtt_thread
    from mesh.tbus_apinfo import start_apinfo_thread
    from mesh.tbus_netapi import NetapiServer, load_identity

    stop = threading.Event()
    install_signal_handlers(stop)
    server = None
    try:
        server = NetapiServer(identity=load_identity())
    except RuntimeError as exc:
        print(f"up failed: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"up failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2

    tbus_thread = threading.Thread(
        target=server.serve_forever,
        args=(stop,),
        daemon=True,
        name="tbus-netapi",
    )
    tbus_thread.start()
    print(
        f"up: tbus netapi on {server.bind_host}:{server.port}",
        file=sys.stderr,
    )
    start_mqtt_thread(stop)
    start_apinfo_thread(stop)

    # Join is opt-in. `xh mesh up` / mac_run pass --no-join, but a bare
    # `python3 -m mesh.meshctl up` used to handshake anyway, which is a
    # cab_meshd AUTH/SYNC against the live CAP from a box that is already a
    # wired RE. --no-join stays as a documented alias of the default.
    if not getattr(args, "join", False):
        if getattr(args, "no_join", False):
            why = "--no-join; cab_meshd handshake skipped"
        else:
            why = "cab_meshd handshake skipped (pass --join to handshake)"
        print(
            f"up: {why}. "
            "Serving until SIGTERM/SIGINT. Does not edit hub.yaml.",
            file=sys.stderr,
        )
        return _serve_after_up(stop, server)

    backend_name = getattr(args, "backend", None) or XiaomiCabBackend.name
    try:
        outcome = _backend(backend_name, args.host, args.port).join()
    except NotImplementedError as exc:
        stop.set()
        server.close()
        print(f"join failed: {exc}", file=sys.stderr)
        return 3
    except (RuntimeError, OSError) as exc:
        stop.set()
        server.close()
        print(f"join failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 3
    payload = _join_payload(outcome)
    print(json.dumps(payload, indent=2))
    if not payload.get("topology_verified"):
        print(
            "join: frames written; CAP topology is unverified "
            "(this is not proof the node is on the CAP)",
            file=sys.stderr,
        )
    print("up: serving until SIGTERM/SIGINT. Does not edit hub.yaml.", file=sys.stderr)
    return _serve_after_up(stop, server)


def _join_payload(outcome: object) -> dict:
    """Stdout object for a non-raising join. Never claims CAP registration."""
    if isinstance(outcome, JoinOutcome):
        return {
            "stage": outcome.stage,
            "topology_verified": bool(outcome.topology_verified),
        }
    return {"stage": "sync_reply_sent", "topology_verified": False}


def _cap_payload(outcome: object) -> dict:
    """Stdout object for a non-raising CAP session. Not tbus/MQTT/topo."""
    if isinstance(outcome, CapJoinOutcome):
        return {"stage": outcome.stage, "re_mac": outcome.re_mac}
    return {"stage": "sync_reply_received"}


class _Parser(argparse.ArgumentParser):
    """Adds the global-option hint to `unrecognized arguments` errors.

    argparse reports `detect --host 10.0.0.7` as an unrecognized argument,
    which is correct but reads like --host does not exist. It does — before
    the subcommand — so say where to put it. Still exit 2, still before any
    socket is opened.
    """

    def error(self, message):
        if message.startswith("unrecognized arguments") and (
            "--host" in message or "--port" in message
        ):
            message += (
                "; --host/--port are global options and come before the "
                "subcommand: meshctl --host HOST --port PORT <subcommand>"
            )
        # argparse's error() opens with `print_usage(_sys.stderr)`, and
        # print_usage substitutes stdout for a `file` of None -- which is what
        # sys.stderr is when fd 2 was closed before exec. So the usage block
        # went onto the stream this CLI's document is on, and
        # `meshctl --nope 2>&-` printed usage on stdout at exit 2. Same call
        # without the substitution, which only exists to give `print_usage()`
        # its stdout default. See jsonout._usable().
        self._print_message(self.format_usage(), sys.stderr)
        self.exit(2, f"{self.prog}: error: {message}\n")

    def _print_message(self, message, file=None):
        """argparse's own writes, guarded the way _note() guards this CLI's.

        Every usage block, error line and --help page argparse produces goes
        through this one method, and its default is a bare `file.write(message)`.
        On a closed sink that raises out of argparse itself, so the exit-2 usage
        path this module documents came out as exit 120 with a BrokenPipeError —
        the status was lost by the code printing the reason for it.

        Both sinks, because argparse uses both: errors and usage on stderr,
        --help on stdout. jsonout owns each of them for the same reason.
        """
        if not message:
            return
        if file is sys.stdout:
            jsonout.write(message)
            return
        jsonout.note_text(message)


# The subcommands that dial. `backends` prints a static table of names and
# opens no socket, so it is the one that reads neither production.host nor
# production.cab_meshd_port. Named here rather than tested inline so a
# subcommand added later has to decide which it is — and anything not in this
# tuple reads nothing, which is the safe way round.
_DIALS = ("detect", "join", "up")


def _resolve_host(
    p: argparse.ArgumentParser, given: str | None, dials: bool = True
) -> str:
    """Validated host from argv (or hub.yaml), or exit 2 without a socket.

    `dials` is False for a subcommand that opens no socket, and then hub.yaml
    is not read at all. It was read for all three, so `meshctl backends` — the
    static list of backend names, the one subcommand here that dials nothing —
    exited 2 with "production.host in hub.yaml is not a bare hostname or IP:
    ...; pass --host explicitly" on any box whose hub.yaml this CLI would
    refuse. The one command that could tell an operator what to pass
    `--backend` was the one they could not run, and the fix it named was for a
    probe they had not asked for. Same ordering `_resolve_port` keeps -h/--help
    answerable in.

    A `--host` that *was* typed is still checked for every subcommand,
    `backends` included: that value is the caller's own and a typo in it is
    worth reporting, unlike a key this run never reads.

    The refused value goes through `shown_host` rather than into `{...!r}`
    directly. `safe_host` refuses anything over 253 characters, so the values
    this branch exists for include the arbitrarily long ones, and hub.yaml is
    capped at 1 MiB: a `production.host` of two hundred thousand characters was
    two hundred thousand characters of stderr, ahead of the usage the operator
    is meant to read. Every other reader of this key already bounds it —
    `config_port` below for the port half of the same target, lib/mesh_role.py
    `_cab_host` for the same key and the same probe, scripts/status.sh and
    scripts/peers.py — at the same 64 characters, so the message reads alike
    wherever it comes from. `shown_host` reprs what is left, which is what
    keeps a control character in a hand-edited value from reaching a terminal
    as one.
    """
    if given is None and not dials:
        # "" is not a host anything can dial — safe_host refuses it — so a
        # subcommand left out of _DIALS by mistake is a refusal at the socket
        # rather than a connect to somewhere nobody named.
        return ""
    raw = given if given is not None else _config_host()
    host = safe_host(raw)
    if host:
        return host
    shown = shown_host(raw)
    if given is None:
        p.error(
            f"production.host in hub.yaml is not a bare hostname or IP: "
            f"{shown}; pass --host explicitly"
        )
    if not str("" if raw is None else raw).strip():
        p.error("--host must not be empty")
    p.error(f"--host must be a bare hostname or IP, got {shown}")
    raise AssertionError("unreachable: p.error exits")  # pragma: no cover


def _resolve_port(
    p: argparse.ArgumentParser, given: int | None, dials: bool = True
) -> int:
    """Validated port from argv (or hub.yaml), or exit 2 without a socket.

    _port_arg has already answered for a --port on the command line, so this
    only has hub.yaml left to read. Resolved here rather than as the
    parser's `default=` so that -h/--help still answers in a tree whose
    hub.yaml this command would refuse — the same order every entry point in
    this repo keeps, and `dials` is that same argument for the subcommand that
    reads this key no more often than -h does. See `_resolve_host`.
    """
    if given is not None:
        return given
    if not dials:
        # 0, for the reason _resolve_host answers "": safe_port refuses it.
        return 0
    port, why = config_port()
    if why:
        p.error(why)
    return port


def main(argv: list[str] | None = None) -> int:
    p = _Parser(
        prog="meshctl",
        description="Mesh manager CLI. Default action is read-only detection; "
        "join/up are gated by lan_plane.cab_meshd_join in hub.yaml; "
        "cap is gated by lan_plane.cab_meshd_cap.",
        epilog=_EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument(
        "--host",
        default=None,
        help="controller host: bare hostname, IPv4, or IPv6 literal "
        "(default: production.host from hub.yaml)",
    )
    p.add_argument(
        "--port",
        type=_port_arg,
        default=None,
        help="controller TCP port, 1-65535 (default: production.cab_meshd_port)",
    )
    sub = p.add_subparsers(dest="cmd", required=True, parser_class=_Parser)

    sub.add_parser("backends", help="list management backends")

    d = sub.add_parser(
        "detect",
        help="read-only: is a controller up? (never joins)",
        epilog=_SUB_EPILOG % "detect",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    d.add_argument("--backend", choices=sorted(BACKENDS))

    j = sub.add_parser(
        "join",
        help="write cab_meshd join frames (gated; does not prove CAP registration)",
        epilog=_SUB_EPILOG % "join --backend xiaomi_cab",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    j.add_argument("--backend", required=True, choices=sorted(BACKENDS))
    j.add_argument(
        "--i-know",
        action="store_true",
        help="acknowledge risk; does not flip hub.yaml — set cab_meshd_join: true yourself",
    )

    sub.add_parser(
        "serve",
        help="ubus-over-TCP netapi for CAP tbus init/whc_quire (loopback default)",
        description=(
            "ubus-over-TCP netapi for CAP tbus call netapi init / whc_quire."
        ),
        epilog=(
            "Bind is XH_TBUS_BIND:XH_TBUS_PORT (default 127.0.0.1:784), not "
            "--host/--port. Non-loopback bind needs lan_plane.cab_meshd_join "
            "and is refused while XH_OFFLINE=1 / XH_MESH_OFFLINE=1. "
            "Run next to `join`; join does not start this listener unless "
            "XH_MESH_SERVE=1."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )

    u = sub.add_parser(
        "up",
        help="tbus netapi + optional WHC MQTT; cab join only with --join; serve until SIGTERM",
        description=(
            "Start tbus netapi (and WHC MQTT TLS :8883 if creds exist), then "
            "keep serving until SIGTERM. Same gate as join. Does not join "
            "unless --join (206 is already a wired RE). --no-join is a no-op "
            "alias of that default. Does not edit hub.yaml."
        ),
        epilog=(
            "tbus bind is XH_TBUS_BIND:XH_TBUS_PORT (default 127.0.0.1:784). "
            "WHC MQTT is production.host:8883, not 18883. Creds from "
            "XH_MQTT_USER / XH_MQTT_SECRET or handshake mqtt_username / "
            "mqtt_secret; missing creds stays tbus-only (CAP topo may omit "
            "this box). Offline / closed cab_meshd_join: exit 2, no thread, "
            "no listen (including --join / --no-join).\n\n"
            "Two operator modes (neither flips hub.yaml):\n"
            "  1. Mesh RE of 202 — spare DID (never the production DID); set "
            "cab_meshd_join; xh mesh up (--no-join: 206 is already a wired "
            "RE). Optional MQTT creds. Explicit re-join: "
            "python3 -m mesh.meshctl join. Check 202 topo for 192.168.1.206.\n"
            "  2. Standalone hub — same spare DID+factory token; set "
            "miio_udp_54321 and mdns_miot_central; xh lan start. Do not set "
            "allow_production_identity. Do not enable mosquitto_18883 while "
            "202 is the family hub."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    u.add_argument(
        "--backend",
        default=XiaomiCabBackend.name,
        choices=sorted(BACKENDS),
        help="join backend (default: xiaomi_cab)",
    )
    join_flags = u.add_mutually_exclusive_group()
    join_flags.add_argument(
        "--join",
        action="store_true",
        help="run the cab_meshd TLS handshake after tbus/MQTT/apinfo start",
    )
    join_flags.add_argument(
        "--no-join",
        action="store_true",
        help="skip cab_meshd TLS handshake (default); keep tbus + WHC MQTT + apinfo",
    )

    sub.add_parser(
        "cap",
        help="cab_meshd CAP TLS listen (gated; loopback default; one RE session)",
        description=(
            "Listen as cab_meshd CAP for one RE join session. Inverts the "
            "join handshake. Does not start tbus CAP, WHC MQTT as CAP, or "
            "apply SYNC_REQ to radio/uci."
        ),
        epilog=(
            "Bind is XH_CAB_CAP_BIND:XH_CAB_CAP_PORT (default 127.0.0.1:19553), "
            "not --host/--port (those remain the upstream CAP for detect/join). "
            "Non-loopback bind needs lan_plane.cab_meshd_cap and is refused "
            "while XH_OFFLINE=1 / XH_MESH_OFFLINE=1. TLS cert/key from "
            "XH_CAB_CAP_CERT / XH_CAB_CAP_KEY (owner-only files). Missing "
            "certs: refuse, no bind. Closed lan_plane.cab_meshd_cap in hub.yaml "
            "or offline: exit 2, no listen."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )

    sub.add_parser(
        "mqtt",
        help="WHC MQTT 3.1.1 TLS client (production.host:8883)",
        description=(
            "WHC MQTT 3.1.1 TLS client. Port 8883, not cab_meshd and not "
            "central-hub 18883. TLS is CERT_NONE/@SECLEVEL=0 like cab_meshd."
        ),
        epilog=(
            "Creds: XH_MQTT_USER / XH_MQTT_SECRET or handshake profile "
            "mqtt_username / mqtt_secret. Missing creds: exit 2, no socket. "
            "CONNACK 1-5: exit 3 (prints the return code, never the password). "
            "CONNACK 6 is accepted like 0 (Xiaomi WHC 8883). "
            "Non-loopback connect needs lan_plane.cab_meshd_join and is "
            "refused while XH_OFFLINE=1 / XH_MESH_OFFLINE=1."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )

    args = p.parse_args(argv)
    # Before any dispatch, so a bad host or port is a usage error rather than
    # a DNS lookup or a connect — and so `join` with one never reaches the
    # gate or a backend. hub.yaml is consulted only for the subcommands that
    # dial; see _DIALS and `_resolve_host`.
    dials = args.cmd in _DIALS
    args.host = _resolve_host(p, args.host, dials)
    args.port = _resolve_port(p, args.port, dials)
    if args.cmd == "backends":
        return cmd_backends(args)
    if args.cmd == "detect":
        return cmd_detect(args)
    if args.cmd == "join":
        return cmd_join(args)
    if args.cmd == "serve":
        return cmd_serve(args)
    if args.cmd == "up":
        return cmd_up(args)
    if args.cmd == "mqtt":
        return cmd_mqtt(args)
    if args.cmd == "cap":
        return cmd_cap(args)
    return 2


def cli(argv: list[str] | None = None) -> int:
    """main()'s status, settled before the interpreter can substitute its own.

    Everything above keeps a write from ending the run; this keeps a *deferred*
    write from ending it. stdout to a pipe is block-buffered, so a run whose
    whole output fits in that buffer never writes to the fd, and the first thing
    to fail is CPython's flush at shutdown — which is exit 120, not one of the
    four statuses this module's docstring, its epilog and scripts/status.sh
    document. `python3 -m mesh.meshctl backends | grep -q xiaomi_cab` is that
    shape: grep -q exits on the first match.

    In a finally, so the refusal paths get the same flush a clean run does, and
    jsonout.exit_status() for a SystemExit carrying a message, which the
    interpreter would otherwise print where the failure cannot be absorbed.
    """
    try:
        try:
            return main(argv)
        except SystemExit as exc:
            return jsonout.exit_status(exc)
    finally:
        jsonout.settle()


if __name__ == "__main__":
    raise SystemExit(cli())
