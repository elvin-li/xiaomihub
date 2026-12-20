#!/usr/bin/env python3
"""Mesh manager CLI. Default action is read-only detection."""
from __future__ import annotations

import argparse
import sys
import threading
from dataclasses import asdict
from pathlib import Path

_ROOT = Path(__file__).resolve().parents[1]
for _p in (str(_ROOT), str(_ROOT / "lib")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from hubconf import get as _hub_get
import jsonout
import lanplane
from net import wake_loop
from mesh.backends.openwrt_11s import OpenWrt11sBackend
from mesh.backends.xiaomi_cab import (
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

BACKENDS = {
    XiaomiCabBackend.name: XiaomiCabBackend,
    OpenWrt11sBackend.name: OpenWrt11sBackend,
}

DEFAULT_HOST = "192.168.1.202"
DEFAULT_CAB_PORT = 19553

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

_SUB_EPILOG = """\
--host/--port belong to meshctl itself, so they come first:
  python3 -m mesh.meshctl --host HOST --port PORT %s
Spelling them after the subcommand is a usage error (exit 2) and probes nothing.
"""

_DIALS = ("detect", "join", "up")


def _shown_port_value(value: object) -> str:
    text = "" if value is None else str(value).strip()
    return ascii(text[:64]) + ("..." if len(text) > 64 else "")


def _port_arg(value: str) -> int:
    """Parse `--port` CLI argument as a TCP port in 1..65535."""
    port = _numeric_port(value)
    if port is None:
        raise argparse.ArgumentTypeError(
            f"invalid port {_shown_port_value(value)} (expected decimal digits, at most five)"
        )
    if not 1 <= port <= 65535:
        raise argparse.ArgumentTypeError(f"port {port} out of range 1-65535")
    return port


def _config_host() -> str:
    return str(_hub_get("production.host", DEFAULT_HOST) or "").strip()


def config_port() -> tuple[int, str]:
    """Return `(port, '')` from `production.cab_meshd_port`, or `(0, reason)`."""
    default = str(DEFAULT_CAB_PORT)
    raw = str(_hub_get("production.cab_meshd_port", default) or default).strip()
    port = safe_port(raw)
    if port:
        return port, ""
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
    jsonout.emit(payload, indent=2)


def _note(*parts) -> None:
    jsonout.note(*parts)


def _stderr_print(msg: str) -> None:
    stream = sys.stderr
    if not hasattr(stream, "write"):
        return
    try:
        stream.write(f"{msg}\n")
        stream.flush()
    except (BrokenPipeError, OSError, ValueError):
        pass


def _refuse_if_blocked(
    action: str, gate: str, enable_hint: str, *, err_fn=_note
) -> bool:
    why_offline = offline_reason()
    if why_offline:
        err_fn(f"{action} refused: {why_offline}")
        err_fn(
            f"Unset {' / '.join(OFFLINE_ENV_VARS)} to allow this process on the wire."
        )
        return True
    if not lanplane.open_gate(gate):
        why = lanplane.why_closed(gate) or f"lan_plane.{gate} is false in hub.yaml"
        err_fn(f"{action} refused: {why}")
        err_fn(enable_hint)
        return True
    return False


def _emit_join_outcome(outcome: object) -> None:
    payload = _join_payload(outcome)
    _emit(payload)
    if not payload.get("topology_verified"):
        _stderr_print(
            "join: frames written; CAP topology is unverified "
            "(this is not proof the node is on the CAP)"
        )


def _detect_backend(
    name: str, host: str, port: int
) -> tuple[list, dict | None]:
    try:
        return _backend(name, host, port).detect(), None
    except Exception as exc:
        return [], {"backend": name, "error": f"{type(exc).__name__}: {exc}"}


def cmd_backends(_: argparse.Namespace) -> int:
    """Emit `{name: description}` for all registered backends."""
    _emit({name: cls.description for name, cls in BACKENDS.items()})
    return 0


def cmd_detect(args: argparse.Namespace) -> int:
    """Run read-only controller detection unless offline mode is pinned."""
    offline = offline_mode()
    names = [args.backend] if args.backend else list(BACKENDS)
    found = []
    errors = []
    if not offline:
        for name in names:
            nodes, err = _detect_backend(name, args.host, args.port)
            found.extend(nodes)
            if err is not None:
                errors.append(err)
    payload = {"nodes": [asdict(n) for n in found], "errors": errors}
    if offline:
        payload["offline"] = True
        payload["reason"] = offline_reason()
        _note(f"not detecting: {payload['reason']}")
    _emit(payload)
    return 0 if found else 1


def cmd_join(args: argparse.Namespace) -> int:
    if _refuse_if_blocked(
        "join",
        "cab_meshd_join",
        "Enable: set lan_plane.cab_meshd_join: true in hub.yaml "
        "(--i-know does not flip the file).",
    ):
        return 2
    try:
        outcome = _backend(args.backend, args.host, args.port).join()
    except NotImplementedError as exc:
        _note(f"join failed: {exc}")
        return 3
    except (RuntimeError, OSError) as exc:
        _note(f"join failed: {type(exc).__name__}: {exc}")
        return 3
    _emit_join_outcome(outcome)
    from mesh.tbus_netapi import serve_after_join

    if serve_after_join():
        from mesh.mqtt_whc import start_mqtt_thread

        _stderr_print(
            "join: starting tbus netapi serve (XH_MESH_SERVE=1). "
            "Ctrl-C stops the listener."
        )
        mqtt_stop = wake_loop.WakeableEvent()
        mqtt_thread = start_mqtt_thread(mqtt_stop, host=args.host)
        try:
            return cmd_serve(args)
        finally:
            mqtt_stop.set()
            _join_threads(mqtt_thread)
    _stderr_print("join: run `xh mesh serve` in parallel for CAP tbus netapi init.")
    return 0


def cmd_serve(_: argparse.Namespace) -> int:
    """Bind ubus-over-TCP netapi on `XH_TBUS_BIND:XH_TBUS_PORT`."""
    from mesh.tbus_netapi import main as serve_main

    return serve_main([])


def cmd_mqtt(args: argparse.Namespace) -> int:
    """Run WHC MQTT 3.1.1 TLS client with resolved `--host` / `--port`."""
    from mesh.mqtt_whc import main as mqtt_main

    mqtt_argv: list[str] = []
    host = getattr(args, "host", "")
    port = getattr(args, "port", 0)
    if host:
        mqtt_argv.extend(["--host", str(host)])
    if port:
        mqtt_argv.extend(["--port", str(port)])
    return mqtt_main(mqtt_argv)


def cmd_cap(_: argparse.Namespace) -> int:
    """Listen as cab_meshd CAP on `XH_CAB_CAP_BIND:XH_CAB_CAP_PORT`."""
    if _refuse_if_blocked(
        "cap",
        "cab_meshd_cap",
        "Enable: set lan_plane.cab_meshd_cap: true in hub.yaml "
        "(does not flip the file from this command).",
        err_fn=_stderr_print,
    ):
        return 2
    try:
        outcome = XiaomiCabBackend().serve()
    except NotImplementedError as exc:
        _stderr_print(f"cap failed: {exc}")
        return 3
    except (RuntimeError, OSError) as exc:
        _stderr_print(f"cap failed: {type(exc).__name__}: {exc}")
        return 3
    _emit(_cap_payload(outcome))
    return 0


def _join_threads(*threads: threading.Thread | None) -> None:
    for t in threads:
        if t is not None:
            t.join(timeout=2.0)


def _serve_after_up(
    stop: threading.Event,
    server,
    *threads: threading.Thread | None,
) -> int:
    try:
        stop.wait()
    except KeyboardInterrupt:
        stop.set()
    finally:
        stop.set()
        if server is not None:
            server.close()
        _join_threads(*threads)
    return 0


def cmd_up(args: argparse.Namespace) -> int:
    """Start tbus netapi, optional WHC MQTT, and apinfo, then serve until SIGTERM."""
    if _refuse_if_blocked(
        "up",
        "cab_meshd_join",
        "Enable: set lan_plane.cab_meshd_join: true in hub.yaml "
        "(does not flip the file from this command).",
        err_fn=_stderr_print,
    ):
        return 2

    from mesh.mqtt_whc import install_signal_handlers, start_mqtt_thread
    from mesh.tbus_apinfo import start_apinfo_thread
    from mesh.tbus_netapi import NetapiServer, load_identity

    stop = wake_loop.WakeableEvent()
    install_signal_handlers(stop)
    server = None
    try:
        server = NetapiServer(identity=load_identity())
    except RuntimeError as exc:
        _stderr_print(f"up failed: {exc}")
        return 2
    except OSError as exc:
        _stderr_print(f"up failed: {type(exc).__name__}: {exc}")
        return 2

    tbus_thread = threading.Thread(
        target=server.serve_forever,
        args=(stop,),
        daemon=True,
        name="tbus-netapi",
    )
    tbus_thread.start()
    _stderr_print(f"up: tbus netapi on {server.bind_host}:{server.port}")
    mqtt_thread = start_mqtt_thread(stop, host=args.host)
    apinfo_thread = start_apinfo_thread(stop, host=args.host)
    threads = (tbus_thread, mqtt_thread, apinfo_thread)

    if not getattr(args, "join", False):
        if getattr(args, "no_join", False):
            why = "--no-join; cab_meshd handshake skipped"
        else:
            why = "cab_meshd handshake skipped (pass --join to handshake)"
        _stderr_print(
            f"up: {why}. "
            "Serving until SIGTERM/SIGINT. Does not edit hub.yaml."
        )
        return _serve_after_up(stop, server, *threads)

    backend_name = getattr(args, "backend", None) or XiaomiCabBackend.name
    try:
        outcome = _backend(backend_name, args.host, args.port).join()
    except NotImplementedError as exc:
        stop.set()
        server.close()
        _join_threads(*threads)
        _stderr_print(f"join failed: {exc}")
        return 3
    except (RuntimeError, OSError) as exc:
        stop.set()
        server.close()
        _join_threads(*threads)
        _stderr_print(f"join failed: {type(exc).__name__}: {exc}")
        return 3
    _emit_join_outcome(outcome)
    _stderr_print("up: serving until SIGTERM/SIGINT. Does not edit hub.yaml.")
    return _serve_after_up(stop, server, *threads)


def _join_payload(outcome: object) -> dict:
    if isinstance(outcome, JoinOutcome):
        return {
            "stage": outcome.stage,
            "topology_verified": bool(outcome.topology_verified),
        }
    return {"stage": "sync_reply_sent", "topology_verified": False}


def _cap_payload(outcome: object) -> dict:
    if isinstance(outcome, CapJoinOutcome):
        return {"stage": outcome.stage, "re_mac": outcome.re_mac}
    return {"stage": "sync_reply_received"}


class _Parser(argparse.ArgumentParser):
    """ArgumentParser that routes output through `jsonout` and hints global option placement."""

    def error(self, message):
        if message.startswith("unrecognized arguments") and (
            "--host" in message or "--port" in message
        ):
            message += (
                "; --host/--port are global options and come before the "
                "subcommand: meshctl --host HOST --port PORT <subcommand>"
            )
        self._print_message(self.format_usage(), sys.stderr)
        self.exit(2, f"{self.prog}: error: {message}\n")

    def _print_message(self, message, file=None):
        if not message:
            return
        if file is sys.stdout:
            jsonout.write(message)
            return
        jsonout.note_text(message)


def _resolve_host(
    p: argparse.ArgumentParser, given: str | None, dials: bool = True
) -> str:
    if given is None and not dials:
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
    if given is not None:
        return given
    if not dials:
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
            "central-hub 18883. TLS verifies cert and hostname by default "
            "(custom CA via XH_MQTT_CA_FILE; insecure opt-in via XH_MQTT_TLS_INSECURE=1)."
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
    if args.cmd == "mqtt":
        args.host = _resolve_host(p, args.host, True)
        if args.port is None:
            from mesh.mqtt_whc import WHC_MQTT_PORT

            args.port = WHC_MQTT_PORT
    else:
        dials = args.cmd in _DIALS
        args.host = _resolve_host(p, args.host, dials)
        args.port = _resolve_port(p, args.port, dials)
    handlers = {
        "backends": cmd_backends,
        "detect": cmd_detect,
        "join": cmd_join,
        "serve": cmd_serve,
        "up": cmd_up,
        "mqtt": cmd_mqtt,
        "cap": cmd_cap,
    }
    handler = handlers.get(args.cmd)
    return handler(args) if handler is not None else 2


def cli(argv: list[str] | None = None) -> int:
    """Run `main(argv)`, normalizing SystemExit and settling stdout/stderr."""
    try:
        try:
            return main(argv)
        except SystemExit as exc:
            return jsonout.exit_status(exc)
    finally:
        jsonout.settle()


if __name__ == "__main__":
    raise SystemExit(cli())
