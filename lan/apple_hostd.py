#!/usr/bin/env python3
"""Unified event-driven macOS host daemon for xiaomihub on Apple `container`.

Replaces three separate host processes (scripts/apple-mdns.sh + periodic
python3/dns-sd fork storms, standalone lan/apple_bridge.py, and standalone
ot/apple_ota_apply.py) with one lightweight Python process:

1. Event-driven mDNS auto-negotiator:
   - Keeps one persistent `/usr/bin/dns-sd -B _miot-central._tcp local.` stream
     (zero 20s polling fork storms).
   - Decodes every peer's 23-byte Xiaomi `profile=` TXT blob (role byte 0x14
     primary vs 0x04 backup, DID u32be, 8-byte family mid, 3-byte priority).
   - Auto-selects the highest-priority primary in our family (`mid` match,
     0x14 > 0x04, higher priority tuple, higher DID; never self or loopback).
   - Atomically writes `data/local/live-primary.json` and `live-primary.ip` on
     changes and refreshes `data/local/production-central.seen` in-process via
     `mdns_advertise._write_production_seen` without spawning subprocesses.
   - Publishes `_miwifi._tcp` for `MiWiFi-RD08-0206.local.` only (never
     `XiaoQiang.local.`, never `xiaomi-gateway-hub1-0001`, and never a
     competing `_miot-central._tcp` while `allow_primary` is closed).
   - Cleans up every child `dns-sd` process deterministically on exit.
2. In-process LAN bridge (`apple_bridge.UdpBridge` for `local.host:54321/udp`,
   and `TcpBridge` for `:18883/tcp` only when `allow_primary` is open).
3. In-process Apple container OTA watcher (`apple_ota_apply.process_once`)
   unless `XH_OTA_APPLY=0`.
"""
from __future__ import annotations

import base64
import gc
import ipaddress
import json
import os
import pty
import re
import select
import signal
import struct
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for _p in (ROOT / "lib", ROOT / "lan", ROOT / "ot", ROOT):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import apple_bridge  # noqa: E402
import hubconf  # noqa: E402
import lanplane  # noqa: E402
import mdns_advertise  # noqa: E402

USAGE = """usage: apple_hostd.py   (takes no arguments)
Unified event-driven macOS host daemon (mDNS auto-negotiator + LAN bridge + OTA applier)."""
_HELP_WORDS = ("-h", "--help", "help")
_TRUE_FLAGS = frozenset({"1", "true", "yes", "on"})
_OFFLINE_ENVS = ("XH_OFFLINE", "XH_MDNS_ADVERTISE_OFFLINE")

_DNSSD = "/usr/bin/dns-sd"
_SEEN_REFRESH_S = 20.0
_LOOKUP_TIMEOUT_S = 2.0
_OTA_POLL_S = 2.0
_OTA_FAIL_BACKOFF_S = 15.0
_MAX_LINE_BYTES = 4096
_SRV_RE = re.compile(r"can be reached at\s+([A-Za-z0-9._-]+):(\d+)")
_PROFILE_RE = re.compile(r"\bprofile=([A-Za-z0-9+/=]+)")
_GV4_RE = re.compile(r"\bAdd\b\s+\S+\s+\S+\s+\S+\s+(\d+\.\d+\.\d+\.\d+)\b")

_STOP = threading.Event()


def _write_line(stream, text: str) -> None:
    if stream is None:
        return
    try:
        stream.write(text)
        stream.flush()
    except (OSError, ValueError):
        pass


def log(msg: str) -> None:
    _write_line(sys.stderr, f"[apple-hostd] {msg}\n")


def _offline_env() -> str | None:
    for name in _OFFLINE_ENVS:
        val = (os.environ.get(name) or "").strip().lower()
        if val in _TRUE_FLAGS:
            return name
    return None


def _repo_root() -> Path:
    raw = (os.environ.get("XIAOMIHUB_ROOT") or "").strip()
    if raw:
        return Path(raw).resolve()
    return ROOT


@dataclass(frozen=True)
class PeerHub:
    instance: str
    host: str
    ip: str
    port: int
    role_byte: int
    did: int
    mid: bytes
    priority: tuple[int, int, int]

    @property
    def priority_str(self) -> str:
        return f"{self.priority[0]}.{self.priority[1]}.{self.priority[2]}"

    @property
    def role_name(self) -> str:
        return "primary" if self.role_byte == 0x14 else "backup"

    def to_json_dict(self) -> dict:
        return {
            "ip": self.ip,
            "port": self.port,
            "did": self.did,
            "priority": self.priority_str,
            "role": self.role_name,
            "role_byte": self.role_byte,
            "instance": self.instance,
            "host": self.host,
            "mid": self.mid.hex(),
        }


def parse_profile_blob(profile_b64: str) -> tuple[int, int, bytes, tuple[int, int, int]] | None:
    """Decode 23-byte Xiaomi `_miot-central._tcp` profile TXT blob.

    Layout: prefix(5) | did_u32be(4) | mid(8) | priority(3) | tail(3).
    Returns `(role_byte, did, mid, (p0, p1, p2))` or None if malformed.
    """
    text = (profile_b64 or "").strip()
    if not text or len(text) > 128:
        return None
    try:
        raw = base64.b64decode(text, validate=True)
    except Exception:
        return None
    if len(raw) < 20:
        return None
    role_byte = raw[0]
    did = struct.unpack(">I", raw[5:9])[0]
    mid = raw[9:17]
    priority = (raw[17], raw[18], raw[19])
    return role_byte, did, mid, priority


def _valid_lan_ip(ip: str, self_ip: str) -> bool:
    try:
        addr = ipaddress.IPv4Address(ip)
    except ValueError:
        return False
    if addr.is_loopback or addr.is_unspecified or addr.is_multicast:
        return False
    if self_ip and ip == self_ip:
        return False
    return True


def select_primary(
    peers: dict[str, PeerHub],
    own_mid: bytes,
    own_inst: str,
    self_ip: str,
) -> PeerHub | None:
    """Auto-negotiate the best primary hub following Xiaomi election rules."""
    candidates: list[PeerHub] = []
    for inst, peer in peers.items():
        if inst == own_inst:
            continue
        if not _valid_lan_ip(peer.ip, self_ip):
            continue
        candidates.append(peer)
    if not candidates:
        return None

    def _rank(p: PeerHub) -> tuple[int, int, tuple[int, int, int], int]:
        same_family = 1 if (own_mid and p.mid == own_mid) else 0
        is_primary = 1 if p.role_byte == 0x14 else 0
        return (same_family, is_primary, p.priority, p.did)

    candidates.sort(key=_rank, reverse=True)
    return candidates[0]


def _atomic_write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix="." + path.name + ".", dir=str(path.parent))
    try:
        data = text.encode("utf-8")
        view = memoryview(data)
        while view:
            n = os.write(fd, view)
            if n <= 0:
                raise OSError("short write")
            view = view[n:]
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp, path)


def _run_dnssd_brief(
    args: list[str],
    *,
    timeout: float = _LOOKUP_TIMEOUT_S,
    stop_pattern: re.Pattern | None = None,
) -> str:
    """Run a brief dns-sd lookup/resolve over a PTY so output flushes immediately."""
    master_fd, slave_fd = pty.openpty()
    proc: subprocess.Popen | None = None
    chunks: list[bytes] = []
    try:
        try:
            proc = subprocess.Popen(
                args,
                stdin=subprocess.DEVNULL,
                stdout=slave_fd,
                stderr=slave_fd,
                close_fds=True,
            )
        finally:
            os.close(slave_fd)

        deadline = time.monotonic() + timeout
        total = 0
        while time.monotonic() < deadline and total < _MAX_LINE_BYTES * 8:
            wait = max(0.05, min(0.2, deadline - time.monotonic()))
            ready, _, _ = select.select([master_fd], [], [], wait)
            if not ready:
                if proc.poll() is not None:
                    break
                continue
            try:
                data = os.read(master_fd, _MAX_LINE_BYTES)
            except OSError:
                break
            if not data:
                break
            chunks.append(data)
            total += len(data)
            if stop_pattern is not None:
                text_so_far = b"".join(chunks).decode("utf-8", "replace")
                if stop_pattern.search(text_so_far):
                    break
    finally:
        try:
            os.close(master_fd)
        except OSError:
            pass
        _terminate_proc(proc)
    return b"".join(chunks).decode("utf-8", "replace")


def resolve_peer(inst: str, self_ip: str) -> PeerHub | None:
    """Resolve one `_miot-central._tcp` instance's SRV, TXT profile, and IPv4."""
    lookup = _run_dnssd_brief(
        [_DNSSD, "-L", inst, "_miot-central._tcp", "local."],
        stop_pattern=_PROFILE_RE,
    )
    srv_m = _SRV_RE.search(lookup)
    if not srv_m:
        return None
    host = srv_m.group(1)
    port = int(srv_m.group(2))
    if not (1 <= port <= 65535):
        return None

    role_byte, did, mid, priority = 0x04, 0, b"", (0, 0, 0)
    prof_m = _PROFILE_RE.search(lookup)
    if prof_m:
        parsed = parse_profile_blob(prof_m.group(1))
        if parsed is not None:
            role_byte, did, mid, priority = parsed

    gv4 = _run_dnssd_brief(
        [_DNSSD, "-G", "v4", host],
        stop_pattern=_GV4_RE,
    )
    ip = ""
    for line in gv4.splitlines():
        m = _GV4_RE.search(line)
        if m and _valid_lan_ip(m.group(1), self_ip):
            ip = m.group(1)
            break
    if not ip:
        return None

    return PeerHub(
        instance=inst,
        host=host,
        ip=ip,
        port=port,
        role_byte=role_byte,
        did=did,
        mid=mid,
        priority=priority,
    )


def _write_negotiated(root: Path, winner: PeerHub, prod_host: str) -> None:
    local_dir = root / "data" / "local"
    _atomic_write_text(local_dir / "live-primary.ip", f"{winner.ip}\n")
    _atomic_write_text(
        local_dir / "live-primary.json",
        json.dumps(winner.to_json_dict(), separators=(",", ":"), sort_keys=True) + "\n",
    )
    mdns_advertise._write_production_seen(prod_host)


def _terminate_proc(proc: subprocess.Popen | None) -> None:
    if proc is None or proc.poll() is not None:
        return
    try:
        proc.terminate()
        proc.wait(timeout=1.5)
    except Exception:
        try:
            proc.kill()
            proc.wait(timeout=1.0)
        except Exception:
            pass


def _mdns_negotiator_loop(
    root: Path,
    self_ip: str,
    prod_host: str,
    own_inst: str,
    own_mid: bytes,
    miwifi_host: str,
    want_miwifi: bool,
    want_sec: bool,
    stop: threading.Event,
) -> None:
    """Persistent event-driven mDNS negotiator + MiWiFi publisher."""
    pub_proc: subprocess.Popen | None = None
    browse_proc: subprocess.Popen | None = None
    peers: dict[str, PeerHub] = {}
    last_winner_key: tuple | None = None
    last_seen_ts = 0.0

    try:
        if want_miwifi:
            pub_proc = subprocess.Popen(
                [_DNSSD, "-P", miwifi_host, "_miwifi._tcp", "local.", "80", f"{miwifi_host}.local.", self_ip],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            log(f"registered {miwifi_host}.local. -> {self_ip} (_miwifi._tcp)")

        if not want_sec:
            log("allow_secondary closed; mDNS observer idle")
            stop.wait()
            return

        log("backup auto-negotiator started (event-driven dns-sd -B; no _miot-central._tcp advertised)")
        while not stop.is_set():
            # macOS /usr/bin/dns-sd block-buffers stdout on pipes; give it a PTY
            # so Add/Rmv events flush line-by-line immediately (<5ms latency).
            master_fd, slave_fd = pty.openpty()
            try:
                browse_proc = subprocess.Popen(
                    [_DNSSD, "-B", "_miot-central._tcp", "local."],
                    stdin=subprocess.DEVNULL,
                    stdout=slave_fd,
                    stderr=slave_fd,
                    close_fds=True,
                )
            finally:
                os.close(slave_fd)

            buf = bytearray()
            try:
                while not stop.is_set():
                    now = time.monotonic()
                    if peers and (now - last_seen_ts >= _SEEN_REFRESH_S):
                        try:
                            mdns_advertise._write_production_seen(prod_host)
                            last_seen_ts = now
                        except OSError:
                            pass

                    ready, _, _ = select.select([master_fd], [], [], 1.0)
                    if not ready:
                        if browse_proc.poll() is not None:
                            break
                        continue

                    try:
                        chunk = os.read(master_fd, _MAX_LINE_BYTES)
                    except OSError:
                        break
                    if not chunk:
                        break
                    buf.extend(chunk)
                    if len(buf) > _MAX_LINE_BYTES * 8:
                        del buf[:-_MAX_LINE_BYTES]

                    while b"\n" in buf:
                        nl = buf.index(b"\n")
                        raw_line = bytes(buf[:nl])
                        del buf[: nl + 1]
                        line = raw_line.decode("utf-8", "replace").strip()
                        if "_miot-central._tcp." not in line:
                            continue
                        parts = line.split()
                        if len(parts) < 6:
                            continue
                        action = parts[1]
                        inst = parts[-1]
                        if not inst or inst == own_inst:
                            continue

                        changed = False
                        if action == "Add":
                            peer = resolve_peer(inst, self_ip)
                            if peer is not None and peers.get(inst) != peer:
                                peers[inst] = peer
                                changed = True
                        elif action == "Rmv":
                            if inst in peers:
                                del peers[inst]
                                changed = True

                        if changed:
                            winner = select_primary(peers, own_mid, own_inst, self_ip)
                            if winner is not None:
                                wkey = (winner.ip, winner.port, winner.did, winner.priority, winner.role_byte)
                                if wkey != last_winner_key:
                                    _write_negotiated(root, winner, prod_host)
                                    last_winner_key = wkey
                                    last_seen_ts = time.monotonic()
                                    log(
                                        f"negotiated primary={winner.ip}:{winner.port} "
                                        f"inst={winner.instance} did={winner.did} "
                                        f"priority={winner.priority_str} role={winner.role_name}"
                                    )
                            else:
                                last_winner_key = None
            finally:
                try:
                    os.close(master_fd)
                except OSError:
                    pass

            _terminate_proc(browse_proc)
            browse_proc = None
            if not stop.is_set():
                stop.wait(2.0)
    finally:
        _terminate_proc(browse_proc)
        _terminate_proc(pub_proc)


def _ota_watcher_loop(root: Path, stop: threading.Event) -> None:
    req = root / "external" / "ota-apply.request"
    log(f"watching {req}")
    while not stop.is_set():
        status = "none"
        if req.exists() or req.is_symlink():
            import apple_ota_apply  # noqa: E402

            status = apple_ota_apply.process_once(root)
        stop.wait(_OTA_FAIL_BACKOFF_S if status == "failed" else _OTA_POLL_S)


def _handle_signal(_signum, _frame) -> None:
    _STOP.set()


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else list(argv)
    if args:
        if len(args) == 1 and args[0] in _HELP_WORDS:
            _write_line(sys.stdout, USAGE + "\n")
            return 0
        _write_line(sys.stderr, f"apple_hostd.py: unexpected argument '{args[0]}'\n")
        _write_line(sys.stderr, USAGE + "\n")
        return 2

    offline = _offline_env()
    if offline:
        log(f"offline mode is pinned ({offline}); exiting")
        return 0

    try:
        bind_ip = apple_bridge.resolve_bind_ip()
    except ValueError as exc:
        log(str(exc))
        return 2

    try:
        signal.signal(signal.SIGTERM, _handle_signal)
        signal.signal(signal.SIGINT, _handle_signal)
    except ValueError:
        pass

    root = _repo_root()
    prod_host = str(hubconf.get("production.host", "192.168.1.202") or "192.168.1.202").strip()
    miwifi_host = str(hubconf.get("lan_plane.miwifi_hostname", "MiWiFi-RD08-0206") or "MiWiFi-RD08-0206").strip()
    if miwifi_host.lower().startswith("xiaoqiang"):
        miwifi_host = "MiWiFi-RD08-0206"
    own_inst = mdns_advertise.instance_name()
    own_mid = mdns_advertise.profile_mid()

    want_udp = lanplane.open_gate("miio_udp_54321")
    want_mqtt_tcp = not lanplane.flag("mosquitto_18883")
    want_miwifi = lanplane.open_gate("miwifi_discovery")
    want_sec = lanplane.open_gate("allow_secondary")
    want_ble = lanplane.open_gate("ble_mesh")
    want_ota = (os.environ.get("XH_OTA_APPLY") or "1").strip().lower() in _TRUE_FLAGS

    def _cfg_port(key: str, default: int) -> int:
        raw = str(hubconf.get(key, default) or default).strip()
        return int(raw) if raw.isascii() and raw.isdigit() and 1 <= int(raw) <= 65535 else default

    geek_port = _cfg_port("local.geek_ui_port", 18086)
    luci_port = _cfg_port("local.luci_port", 18088)
    mqtt_port = _cfg_port("local.mqtt_lan_port", apple_bridge.MQTT_PORT)

    closables: list[object] = []
    threads: list[threading.Thread] = []

    try:
        if want_udp:
            ub = apple_bridge.UdpBridge(bind_ip, apple_bridge.MIIO_PORT, apple_bridge.MIIO_TARGET_PORT)
            closables.append(ub)
            log(f"udp {bind_ip}:{ub.port} <-> {apple_bridge.LOOPBACK}:{apple_bridge.MIIO_TARGET_PORT}")
            threads.append(threading.Thread(target=ub.serve, args=(_STOP,), daemon=True, name="hostd-udp"))

        tcp_forwards: list[tuple[str, int, int]] = [
            ("geek-ui", geek_port, geek_port),
            ("luci", luci_port, luci_port),
        ]
        if want_mqtt_tcp:
            tcp_forwards.append(("central-tls", mqtt_port, apple_bridge.MQTT_TARGET_PORT))

        for label, lan_port, target_port in tcp_forwards:
            tb = apple_bridge.TcpBridge(bind_ip, lan_port, target_port)
            closables.append(tb)
            log(f"tcp[{label}] {bind_ip}:{tb.port} <-> {apple_bridge.LOOPBACK}:{target_port}")
            threads.append(threading.Thread(target=tb.serve, args=(_STOP,), daemon=True, name=f"hostd-{label}"))

        threads.append(
            threading.Thread(
                target=_mdns_negotiator_loop,
                args=(root, bind_ip, prod_host, own_inst, own_mid, miwifi_host, want_miwifi, want_sec, _STOP),
                daemon=True,
                name="hostd-mdns",
            )
        )

        if want_ble:
            import importlib.util  # noqa: E402

            if importlib.util.find_spec("bleak") is not None:
                import ble_scanner  # noqa: E402

                threads.append(
                    threading.Thread(
                        target=ble_scanner.serve_forever,
                        args=(_STOP,),
                        daemon=True,
                        name="hostd-ble",
                    )
                )
                log("CoreBluetooth MiBeacon scanner enabled (forwarding -> 127.0.0.1:15433)")
            else:
                log("ble_mesh gate open, but bleak is not installed on host; skipping BLE scan")

        if want_ota:
            threads.append(
                threading.Thread(
                    target=_ota_watcher_loop,
                    args=(root, _STOP),
                    daemon=True,
                    name="hostd-ota",
                )
            )

        for t in threads:
            t.start()
        gc.collect()

        while not _STOP.wait(0.5):
            if any(not t.is_alive() for t in threads):
                log("a hostd worker exited unexpectedly; stopping")
                _STOP.set()
                return 1
    except KeyboardInterrupt:
        _STOP.set()
    finally:
        _STOP.set()
        for obj in closables:
            try:
                obj.close()
            except Exception:
                pass
        for t in threads:
            t.join(timeout=3.0)
        apple_bridge.flush_all()
        log("stopped")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
