#!/usr/bin/env python3
"""De-shelled (`去壳`) official `central_software_pack` runtime supervisor.

Manages `central_software_pack` Secondary sync and Primary failover daemons
directly in Python driven by `/data/local/gw_role`, using in-process
`mips_http_service.MipsHttpService`, native `/usr/bin/stunnel` + on-demand
`/usr/bin/rsync`, and native `/sbin/syslogd` alongside the vendor chroot.
"""
from __future__ import annotations

import base64
import contextlib
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import socket
import stat
import subprocess
import sys
import threading
import time

ROOT = Path((os.environ.get("XIAOMIHUB_ROOT") or "").strip() or Path(__file__).resolve().parents[2])
for _p in (ROOT / "lib", ROOT / "lan", ROOT / "ot", ROOT):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

import ble_config
from central_certs import ensure_offline_certs
import hubconf
import lanplane
from loglimit import KeyedRateLimiter, write_line
from net import wake_loop
import runtime
import safeio

_LIVE_PRIMARY_CACHE: tuple[tuple[int, int, int] | None, str] = (None, "")
_OFFLINE_FLAGS_CACHE: tuple[tuple[str, int, int], int, tuple[bool, bool]] | None = None
_SAFE_IDENT_RE = re.compile(r"[^A-Za-z0-9._-]")


def __getattr__(name: str):
    if name == "central_secondary":
        import central_secondary

        globals()["central_secondary"] = central_secondary
        return central_secondary
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def _write_if_changed(path: Path, data: bytes, mode: int = 0o644) -> None:
    try:
        st = os.lstat(path)
        if not stat.S_ISLNK(st.st_mode) and stat.S_ISREG(st.st_mode) and st.st_size == len(data):
            if _read_bytes_nofollow(path, len(data) + 1) == data:
                return
    except OSError:
        pass
    _atomic_write_bytes(path, data, mode)

USAGE = """usage: central_pack_runtime.py   (takes no arguments)
Supervises official central_software_pack Secondary sync and Primary failover."""
_CTRL_RE = runtime.CTRL_RE
_IPV4_RE = runtime.IPV4_RE
_PRIO_RE = re.compile(r"^\d{1,3}\.\d{1,3}\.\d{1,3}$")

STUNNEL_PORT = 18873
RSYNC_PORT = 1873
MIPS_PORT = 8884
MQTT_PORT = 18883

_UNBIND_SVCS: tuple[str, ...] = ()
_BIND_SVCS: tuple[str, ...] = (
    "central_service",
)
RUNLEVEL_SERVICES: dict[str, tuple[str, ...]] = {
    "none": (),
    "unbind": _UNBIND_SVCS,
    "bind": _BIND_SVCS,
    "secondary": _BIND_SVCS + (
        "stunnel_server",
        "hotdatasync_secondary",
    ),
    "primary": _BIND_SVCS + (
        "bridge_service",
        "proxy_service",
        "mosquitto",
        "devinfo_service",
        "lan_service",
        "appmsg_service",
        "hotdatasync_primary",
        "filesync_primary",
        "automation_service",
        "lightgroup_service",
        "autolocal_service",
        "autowebconfig_service",
        "fds_backup_service",
    ),
}


def _mips_http_service():
    """Import native MIPS http service lazily so `is_available()` keeps RSS minimal."""
    import mips_http_service

    return mips_http_service


def _mips_glue_services():
    """Import native MIPS glue service lazily so `is_available()` keeps RSS minimal."""
    import mips_glue_services

    return mips_glue_services


def _mips_property_service():
    """Import native MIPS property service lazily so `is_available()` keeps RSS minimal."""
    import mips_property_service

    return mips_property_service


def _mips_hotdatasync():
    """Import native `hotDataSync` handler lazily so `is_available()` keeps RSS minimal."""
    import mips_hotdatasync

    return mips_hotdatasync


def _mips_central_service():
    """Import native `central_service` lazily so `is_available()` keeps RSS minimal."""
    import mips_central_service

    return mips_central_service


def _mips_broker():
    """Import in-process local MIPS MQTT broker lazily."""
    from ot.mips import broker as mips_broker

    return mips_broker


def native_central_available(rootfs: Path | None = None, data_dir: Path | None = None) -> bool:
    """Return True when native ``MipsCentralService`` handles central hub logic without chroot."""
    rfs = rootfs if rootfs is not None else _rootfs_dir()
    ddir = data_dir if data_dir is not None else safeio.data_dir(ROOT)
    try:
        ok, _spec, _reason = _mips_central_service().probe_central_service_compat(rfs, ddir)
        return bool(ok)
    except Exception:
        return False


def log(msg: str) -> None:
    clean = _CTRL_RE.sub(".", msg)
    write_line(sys.stderr, f"[central-pack] {clean}\n")


_LOG_EVERY_S = 30.0
_log_rl = KeyedRateLimiter(lambda msg: log(msg), max_keys=256)


def log_limited(key: str, msg: str, every: float = _LOG_EVERY_S) -> None:
    """`log()` at most once per `every` seconds for each `key`."""
    _log_rl(key, msg, every)


class RestartBackoff:
    """Per-key restart gate: delay `first`, doubling to `cap`, reset after `healthy` s up."""

    __slots__ = ("first", "cap", "healthy", "_delay", "_next", "_since")

    def __init__(self, first: float = 2.0, cap: float = 300.0, healthy: float = 600.0) -> None:
        self.first = first
        self.cap = cap
        self.healthy = healthy
        self._delay: dict[str, float] = {}
        self._next: dict[str, float] = {}
        self._since: dict[str, float] = {}

    def started(self, key: str, now: float, gate: float = 0.0) -> None:
        """Record a start that is not a retry; a restart is not due for `gate` s."""
        self._since[key] = now
        self._next[key] = now + gate

    def due(self, key: str, now: float) -> bool:
        return now >= self._next.get(key, 0.0)

    def note_alive(self, key: str, now: float) -> None:
        since = self._since.get(key)
        if since is not None and now - since >= self.healthy:
            self._delay.pop(key, None)

    def restarted(self, key: str, now: float) -> float:
        """Call on every restart attempt (even a failed one); returns the gate set."""
        self.note_alive(key, now)
        delay = self._delay.get(key, self.first)
        self._next[key] = now + delay
        self._delay[key] = min(delay * 2.0, self.cap)
        self._since[key] = now
        return delay

    def forget(self, key: str) -> None:
        self._delay.pop(key, None)
        self._next.pop(key, None)
        self._since.pop(key, None)


def _rootfs_dir() -> Path:
    raw = (os.environ.get("XH_MIOT_ROOTFS") or "").strip()
    return Path(raw) if raw else Path("/opt/miot_rootfs")


def _read_bytes_nofollow(path: Path, limit: int = 65536) -> bytes:
    return safeio.read_bytes_capped(path, limit) or b""


def _atomic_write_bytes(path: Path, data: bytes, mode: int = 0o644) -> None:
    safeio.atomic_write_bytes(path, data, mode=mode, sync=False)


def _confined_rootfs_write(rootfs: Path, rel_parts: tuple[str, ...], data: bytes, mode: int = 0o644) -> Path:
    return safeio.confined_write_bytes(rootfs, rel_parts, data, mode=mode, sync=False)


def _confined_rootfs_mkdir(rootfs: Path, rel_parts: tuple[str, ...], mode: int = 0o755) -> Path:
    return safeio.confined_mkdir(rootfs, *rel_parts, mode=mode)


def _confined_rootfs_write_if_changed(rootfs: Path, rel_parts: tuple[str, ...], data: bytes, mode: int = 0o644) -> None:
    target = safeio.confined_path(rootfs, *rel_parts)
    if target is None:
        raise OSError(f"refusing symlinked rootfs path: {'/'.join(rel_parts)}")
    try:
        st = os.lstat(target)
        if not stat.S_ISLNK(st.st_mode) and stat.S_ISREG(st.st_mode) and st.st_size == len(data):
            if _read_bytes_nofollow(target, len(data) + 1) == data:
                return
    except OSError:
        pass
    _confined_rootfs_write(rootfs, rel_parts, data, mode)


def _is_exec_regular(rootfs: Path, *parts: str) -> bool:
    p = safeio.confined_path(rootfs, *parts)
    if p is None:
        return False
    try:
        st = p.lstat()
    except OSError:
        return False
    return stat.S_ISREG(st.st_mode) and bool(st.st_mode & 0o111)


def is_available(
    rootfs: Path | None = None,
    root: Path | None = None,
    *,
    allow_offline_primary: bool = False,
    role: str | None = None,
) -> bool:
    """Return True when full `central_software_pack` runtime should run."""
    if not safeio.env_flag("XH_ENABLE_CENTRAL_PACK", default=True) or safeio.is_offline_env():
        return False
    if not allow_offline_primary and not lanplane.open_gate("allow_secondary"):
        return False
    rfs = rootfs if rootfs is not None else _rootfs_dir()
    base = root if root is not None else ROOT
    eff_role = (role or "").strip().lower()
    if not eff_role:
        if allow_offline_primary:
            eff_role = "primary"
        else:
            raw_role = _read_bytes_nofollow(base / "data" / "local" / "gw_role", 64)
            eff_role = raw_role.decode("utf-8", "ignore").strip().lower() if raw_role else "secondary"
    required: tuple[tuple[str, ...], ...] = (
        ("usr", "bin", "central_service"),
        ("usr", "bin", "property_service"),
    )
    if eff_role == "primary":
        required += (
            ("usr", "bin", "bridge_service"),
            ("usr", "bin", "proxy_service"),
            ("usr", "sbin", "mosquitto"),
        )
    for rel in required:
        if not _is_exec_regular(rfs, *rel):
            return False
    cs = globals().get("central_secondary") or __getattr__("central_secondary")
    did = cs.resolve_did(base)
    if not did and not allow_offline_primary:
        return False
    if allow_offline_primary:
        return True
    ca_crt, dev_crt, dev_key = cs.cert_paths(base)
    return ca_crt.is_file() and dev_crt.is_file() and dev_key.is_file()


def _detect_lan_ifname() -> str:
    raw = _read_bytes_nofollow(Path("/proc/net/route"), 8192)
    if raw:
        for line in raw.decode("utf-8", "replace").splitlines()[1:]:
            cols = line.split()
            if len(cols) >= 2 and cols[1] == "00000000" and cols[0] != "lo":
                clean = _SAFE_IDENT_RE.sub("", cols[0])
                if clean:
                    return clean
    return "eth0"


def build_platform_conf(
    lan_ip: str,
    priority: str = "160.0.0",
    model: str = "xiaomi.router.rd08",
    ifname: str | None = None,
) -> bytes:
    safe_ip = lan_ip if _IPV4_RE.fullmatch(lan_ip) else "192.168.1.206"
    safe_prio = priority if _PRIO_RE.fullmatch(priority) else "160.0.0"
    safe_model = _SAFE_IDENT_RE.sub("", model) or "xiaomi.router.rd08"
    nic = _SAFE_IDENT_RE.sub("", ifname or _detect_lan_ifname()) or "eth0"
    lines = [
        "ro.sys.name=XiaomiHub local",
        f"ro.sys.model={safe_model}",
        "ro.sys.vendor=xiaomi",
        f"ro.sys.priority={safe_prio}",
        f"ro.sys.rsyncport={RSYNC_PORT}",
        f"ro.sys.mipsport={MIPS_PORT}",
        "ro.sys.webcfgport=18086",
        f"ro.sys.mqttport={MQTT_PORT}",
        "ro.sys.veventsiid=7",
        f'ro.sys.phylist=[{{"name":"{nic}","type":"ethernet"}}]',
        "ro.sys.loopback=[]",
        f"ro.sys.lanip={safe_ip}",
        "ro.hdsync.write_delay=180000",
    ]
    return ("\n".join(lines) + "\n").encode("utf-8")


def patch_stunnel_conf(rootfs: Path, stunnel_port: int = STUNNEL_PORT) -> None:
    """Pin `accept = 0.0.0.0:18873` and bounded `TIMEOUTidle` in `/etc/file_sync/stunnel_server.conf`."""
    conf = safeio.confined_path(rootfs, "etc", "file_sync", "stunnel_server.conf")
    if conf is None:
        return
    raw = _read_bytes_nofollow(conf, 4096)
    if not raw:
        return
    text = raw.decode("utf-8", "replace")
    updated = re.sub(r"(?m)^accept\s*=\s*.*$", f"accept = 0.0.0.0:{stunnel_port}", text)
    if not re.search(r"(?im)^TIMEOUTidle\s*=", updated):
        updated = re.sub(r"(?m)^(?=\[)", "TIMEOUTidle = 300\n\n", updated, count=1)
    if not updated.endswith("\n"):
        updated += "\n"
    if updated != text:
        _confined_rootfs_write(rootfs, ("etc", "file_sync", "stunnel_server.conf"), updated.encode("utf-8"), 0o644)


def install_netstat_shim(rootfs: Path) -> None:
    """Ensure chroot `netstat -nltp` reports real daemon names for any `qemu-arm` process (e.g. `file_sync_primary`)."""
    if not (rootfs / "bin" / "busybox").exists():
        return
    shim = (
        "#!/bin/sh\n"
        "# Rewrite /proc/$pid/cmdline qemu-arm entries in a single busybox awk pass.\n"
        '/bin/busybox netstat "$@" | /bin/busybox awk \'\n'
        "/\\/qemu-arm/ {\n"
        "  n = split($0, a, /\\/qemu-arm/)\n"
        "  if (n >= 2) {\n"
        "    m = split(a[1], b, \" \")\n"
        "    pid = b[m]\n"
        "    if (pid ~ /^[0-9]+$/) {\n"
        "      cmd = \"/bin/busybox tr \\\\000 \\\\n < /proc/\" pid \"/cmdline 2>/dev/null\"\n"
        "      prog = \"\"\n"
        "      while ((cmd | getline line) > 0) {\n"
        "        if (line ~ /^\\//) {\n"
        "          k = split(line, p, \"/\")\n"
        "          prog = p[k]\n"
        "        }\n"
        "      }\n"
        "      close(cmd)\n"
        "      if (prog != \"\" && prog != \"qemu-arm\") {\n"
        "        sub(pid \"/qemu-arm\", pid \"/\" prog)\n"
        "      }\n"
        "    }\n"
        "  }\n"
        "}\n"
        "{ print }\n"
        "'\n"
    ).encode("utf-8")
    for rel_parts in (("bin", "netstat"), ("usr", "bin", "netstat")):
        parent = safeio.confined_path(rootfs, *rel_parts[:-1])
        if parent is None or not parent.is_dir() or parent.is_symlink():
            continue
        target = parent / rel_parts[-1]
        if target.is_symlink():
            try:
                target.unlink()
            except OSError:
                continue
        _confined_rootfs_write_if_changed(rootfs, rel_parts, shim, 0o755)


def build_deshelled_gw_runlevel() -> str:
    """Build zero-`perp` `/usr/bin/gw_runlevel` writing target level to `/data/local/gw_role`."""
    return (
        "#!/bin/sh\n"
        "start_level() {\n"
        '    case "$1" in\n'
        "        unbind|bind|primary|secondary|none)\n"
        "            mkdir -p /data/local\n"
        '            /bin/logger "gw_runlevel -> $1" 2>/dev/null || true\n'
        '            printf "%s\\n" "$1" > "/data/local/.gw_role.$$" && mv "/data/local/.gw_role.$$" /data/local/gw_role\n'
        "            ;;\n"
        "        *)\n"
        '            /bin/echo "unknow gw_runlevel"\n'
        "            ;;\n"
        "    esac\n"
        "}\n"
        "help() {\n"
        '    /bin/echo "use like this:"\n'
        '    /bin/echo "	gw_runlevel [-s runlevel]"\n'
        '    /bin/echo "	runlevel can be unbind bind primary secondary none"\n'
        "}\n"
        "while getopts 's:h' OPT; do\n"
        '    case "$OPT" in\n'
        '        s) start_level "$OPTARG" ;;\n'
        "        *) help ;;\n"
        "    esac\n"
        "done\n"
        "exit 0\n"
    )


def prepare_native_filesync(
    rootfs: Path,
    data_dir: Path,
    did: str,
    stunnel_port: int = STUNNEL_PORT,
) -> tuple[Path, Path]:
    """Generate PSK + on-demand `exec = /usr/bin/rsync` config for native `stunnel`."""
    psk_b64 = base64.b64encode(os.urandom(32)).decode("ascii")
    psk_file = _confined_rootfs_write(
        rootfs,
        ("tmp", "stunnel", "PSK", "serverpsk.txt"),
        f"{did}:{psk_b64}\n".encode("utf-8"),
        0o600,
    )

    _confined_rootfs_mkdir(rootfs, ("tmp", "file_sync"))
    share_root = (data_dir / "share").resolve()
    rsync_text = (
        "uid = root\n"
        "gid = root\n"
        "use chroot = no\n"
        "max connections = 5\n"
        "timeout = 600\n"
        "pid file = /tmp/xh_rsyncd.pid\n"
        "lock file = /tmp/xh_rsync.lock\n"
        "ignore errors = true\n"
        "read only = false\n\n"
        "[fileSyncRoot]\n"
        f"path = {share_root}/\n"
        "comment = fileSyncRootPath\n\n"
        "[fileSyncDefault]\n"
        f"path = {share_root / 'default'}/\n"
        "comment = deprecated\n\n"
        "[fileSyncCustom]\n"
        f"path = {share_root / 'custom'}/\n"
        "comment = deprecated\n"
    )
    rsync_conf = _confined_rootfs_write(
        rootfs,
        ("tmp", "file_sync", "native_rsyncd.conf"),
        rsync_text.encode("utf-8"),
        0o644,
    )

    stunnel_text = (
        "foreground = yes\n"
        "[StunnelRsyncServer]\n"
        f"accept = 0.0.0.0:{stunnel_port}\n"
        "exec = /usr/bin/rsync\n"
        f"execArgs = rsync --daemon --config={rsync_conf}\n"
        # Exclude DHE-PSK so stunnel 5.x skips 2048-bit DH prime generation (saves ~76s CPU on boot & daily);
        # ECDHE-PSK (X25519/P-256), TLS 1.3 PSK, and standard PSK-AES-* ciphers remain enabled.
        "ciphers = PSK:!kDHEPSK:!eNULL\n"
        f"PSKsecrets = {psk_file}\n"
    )
    stunnel_conf = _confined_rootfs_write(
        rootfs,
        ("tmp", "file_sync", "native_stunnel_server.conf"),
        stunnel_text.encode("utf-8"),
        0o600,
    )
    return stunnel_conf, rsync_conf


def prepare_primary_mosquitto_conf(rootfs: Path, mqtt_port: int = MQTT_PORT) -> Path:
    """Prepare `/tmp/mqtt_server_service/mosquitto.conf` inside `rootfs` for Primary `:18883`."""
    orig = safeio.confined_path(rootfs, "etc", "mqtt_server_service", "mosquitto.conf")
    raw = _read_bytes_nofollow(orig, 16384) if orig is not None else b""
    text = raw.decode("utf-8", "replace") if raw else ""
    updated = re.sub(r"(?m)^listener\b.*$", f"listener {mqtt_port} 0.0.0.0", text)
    updated = re.sub(r"(?m)^(?:log_dest|log_type|sys_interval|persistence)\b.*$\n?", "", updated)
    if not updated.endswith("\n"):
        updated += "\n"
    updated += "persistence false\nsys_interval 0\nlog_type none\n"
    return _confined_rootfs_write(
        rootfs,
        ("tmp", "mqtt_server_service", "mosquitto.conf"),
        updated.encode("utf-8"),
        0o600,
    )


def _patch_mosq_plugin_if_present(rootfs: Path, data_dir: Path) -> None:
    so_path = safeio.confined_path(rootfs, "usr", "lib", "libmosq_central_plugin.so")
    if so_path is None or not (so_path.is_file() and not so_path.is_symlink()):
        return
    # Keep official plugin untouched when issued a real Xiaomi Mijia Root / MIOT CENTRAL GATEWAY cert
    ca_raw = _read_bytes_nofollow(data_dir / "local" / "central_service" / "ca.crt", 8192)
    if ca_raw:
        try:
            import ssl

            der = ssl.PEM_cert_to_DER_cert(ca_raw.decode("ascii", "ignore"))
            if b"Mijia Root" in der:
                return
        except Exception:
            if b"Mijia Root" in ca_raw:
                return
    patcher_path = ROOT / "scripts" / "patch-mosq-plugin.py"
    if not patcher_path.is_file():
        log("WARNING: scripts/patch-mosq-plugin.py missing; keeping unmodified libmosq_central_plugin.so (strict cert/ACL enforcement)")
        return
    if not safeio.env_flag("XH_ALLOW_UNSAFE_MOSQ_PLUGIN_PATCH"):
        log("libmosq_central_plugin.so left unmodified (set XH_ALLOW_UNSAFE_MOSQ_PLUGIN_PATCH=1 only for isolated lab CN-only mode; ACL fail-closed is always preserved)")
        return
    try:
        spec = importlib.util.spec_from_file_location("_xh_patch_mosq", str(patcher_path))
        if spec is None or spec.loader is None:
            log("ERROR: failed to load scripts/patch-mosq-plugin.py spec")
            return
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        rc = mod.main(["patch-mosq-plugin.py", "--unsafe-cn-only", str(so_path), str(so_path)])
        if rc == 0:
            log("applied CN-only lab patch to libmosq_central_plugin.so (auth_device_block and ACL fail-closed retained)")
        else:
            log(f"ERROR: libmosq_central_plugin patch exited {rc}")
    except Exception as exc:
        log(f"ERROR: libmosq_central_plugin patch failed: {type(exc).__name__}")


def _ensure_model_in_acl(dst_acl: Path, model: str) -> None:
    """Ensure `model` has `{"role": 2, "acl": [1, 2, 3, 7]}` in `acl.json`."""
    safe_model = _SAFE_IDENT_RE.sub("", model) or "xiaomi.router.rd08"
    raw = _read_bytes_nofollow(dst_acl, 65536)
    if not raw:
        return
    try:
        acl_obj = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeError):
        return
    if not isinstance(acl_obj, dict):
        return
    models = acl_obj.get("model")
    if not isinstance(models, dict) or safe_model in models:
        return
    models[safe_model] = {"role": 2, "acl": [1, 2, 3, 7]}
    _write_if_changed(
        dst_acl,
        (json.dumps(acl_obj, separators=(",", ":")) + "\n").encode("utf-8"),
        0o600,
    )


def prepare_rootfs(rootfs: Path, data_dir: Path, lan_ip: str) -> None:
    """Prepare `/opt/miot_rootfs` configs, directories, and de-shelled `gw_runlevel`."""
    import linux_ota_apply

    for sub in (
        data_dir / "local" / "miio_prop",
        data_dir / "local" / "central_service",
        data_dir / "local" / "hotdatasync",
        data_dir / "local" / "autoLocal" / "log",
        data_dir / "local" / "autoWebConfig",
        data_dir / "share" / "custom",
        data_dir / "share" / "default",
        rootfs / "tmp" / "miot_central",
        rootfs / "run" / "lock",
    ):
        if not sub.is_symlink():
            sub.mkdir(parents=True, exist_ok=True)

    prio = str(hubconf.get("local.priority", "160.0.0") or "160.0.0").strip()
    model = str(hubconf.get("production.model", "xiaomi.router.rd08") or "xiaomi.router.rd08").strip()

    dst_acl = data_dir / "local" / "central_service" / "acl.json"
    src_acl = rootfs / "etc" / "central_service" / "acl.json"
    if not dst_acl.exists() and src_acl.is_file():
        raw_acl = _read_bytes_nofollow(src_acl, 65536)
        if raw_acl:
            _atomic_write_bytes(dst_acl, raw_acl, 0o600)
    if dst_acl.is_file() and not dst_acl.is_symlink():
        _ensure_model_in_acl(dst_acl, model)

    _confined_rootfs_write_if_changed(rootfs, ("etc", "platform.conf"), build_platform_conf(lan_ip, prio, model), 0o644)

    patch_stunnel_conf(rootfs, STUNNEL_PORT)
    install_netstat_shim(rootfs)
    linux_ota_apply.patch_miot_rootfs_bugs(rootfs)

    gw_parent = safeio.confined_path(rootfs, "usr", "bin")
    if gw_parent is not None and gw_parent.is_dir() and not gw_parent.is_symlink():
        _confined_rootfs_write_if_changed(rootfs, ("usr", "bin", "gw_runlevel"), build_deshelled_gw_runlevel().encode("utf-8"), 0o755)

    off_mode, off_pri = ble_config.load_offline_flags()
    if off_mode and off_pri:
        cs = globals().get("central_secondary") or __getattr__("central_secondary")
        ensure_offline_certs(data_dir, cs.resolve_did(ROOT) or "800000001")
    _patch_mosq_plugin_if_present(rootfs, data_dir)

    # Clean up any leftover OTA archive on /data to reclaim disk
    stale_ota = data_dir / "ota_package.tar.xz"
    if stale_ota.is_file() and not stale_ota.is_symlink():
        req_file = data_dir / "external" / "ota-apply.request"
        if not req_file.exists():
            try:
                stale_ota.unlink()
                log("removed leftover /data/ota_package.tar.xz")
            except OSError:
                pass

    _write_if_changed(data_dir / "local" / "gw_role", b"secondary\n", 0o644)


def _terminate(proc: subprocess.Popen | None) -> None:
    if proc is None or proc.poll() is not None:
        return
    try:
        proc.terminate()
        proc.wait(timeout=2.0)
    except Exception:
        try:
            proc.kill()
            proc.wait(timeout=1.0)
        except Exception:
            pass


def _start_mosquitto_subprocess(rootfs: Path) -> subprocess.Popen:
    """Run native host-arch `/usr/sbin/mosquitto` for `/tmp/mosquitto.sock` + `127.0.0.1:8884`."""
    sock_path = safeio.confined_path(rootfs, "tmp", "mosquitto.sock")
    if sock_path is None:
        raise OSError("refusing symlinked rootfs tmp/mosquitto.sock")
    try:
        sock_path.unlink(missing_ok=True)
    except OSError:
        pass
    conf_text = (
        "user root\n"
        "per_listener_settings true\n"
        "persistence false\n"
        "sys_interval 0\n"
        f"listener 0 {sock_path}\n"
        "allow_anonymous true\n"
        f"listener {MIPS_PORT} 127.0.0.1\n"
        "allow_anonymous true\n"
        "log_type none\n"
    )
    conf_path = _confined_rootfs_write(rootfs, ("tmp", "mips", "native_mosquitto.conf"), conf_text.encode("utf-8"), 0o600)
    mosq_env = dict(os.environ)
    mosq_env.setdefault("MALLOC_ARENA_MAX", "1")
    mosq_env.setdefault("MALLOC_TRIM_THRESHOLD_", "65536")
    return subprocess.Popen(
        ["/usr/sbin/mosquitto", "-c", str(conf_path)],
        env=mosq_env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def _start_native_mips_broker(rootfs: Path):
    """Start in-process ``LocalMipsBroker`` when enabled, else ``/usr/sbin/mosquitto``."""
    if safeio.env_flag("XH_NATIVE_MIPS_BROKER", default=True):
        try:
            return _mips_broker().start_inprocess_mips_broker(rootfs, tcp_port=MIPS_PORT)
        except Exception as exc:
            log(f"in-process mips_broker failed ({type(exc).__name__}); falling back to mosquitto")
    return _start_mosquitto_subprocess(rootfs)


def _start_native_syslogd(rootfs: Path, chroot_env: dict[str, str]) -> subprocess.Popen:
    """Run host native `/sbin/syslogd` sharing `/dev/log` with chroot (`~0.18 MiB` vs `3.4 MiB`)."""
    host_syslogd = Path("/sbin/syslogd")
    if host_syslogd.exists():
        dev_log = Path("/dev/log")
        if dev_log.is_symlink():
            try:
                dev_log.unlink()
            except OSError:
                pass
        return subprocess.Popen(
            ["/sbin/syslogd", "-n", "-C", "-l", "5", "-S", "-t"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    return subprocess.Popen(
        _chroot_cmd(rootfs, "/sbin/syslogd", "-n", "-C", "-l", "5", "-S", "-t"),
        env=chroot_env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def _chroot_cmd(rootfs: Path, *args: str) -> list[str]:
    return ["chroot", str(rootfs), *args]


def _wait_tcp_listen(port: int, stop: threading.Event, timeout_s: float = 2.5) -> None:
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline and not stop.is_set():
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(0.2)
        try:
            s.connect(("127.0.0.1", port))
            return
        except OSError:
            pass
        finally:
            try:
                s.close()
            except OSError:
                pass
        stop.wait(0.08)


_SIMPLE_CHROOT_CMDS: dict[str, tuple[str, ...]] = {
    "bridge_service": ("/usr/bin/bridge_service", "-l", "/tmp/external/bridge_service.sock"),
    "proxy_service": ("/usr/bin/proxy_service",),
    "devinfo_service": ("/usr/bin/devinfo_service",),
    "lan_service": ("/usr/bin/lan_service",),
    "appmsg_service": ("/usr/bin/appMsg_service", "--defaultDB", "/etc/appMsgDictionary.db"),
    "automation_service": ("/usr/bin/automation_service",),
    "lightgroup_service": ("/usr/bin/lightGroup_service",),
    "autowebconfig_service": ("/usr/bin/autoWebConfig_service",),
}


class RunlevelSupervisor:
    """Direct process-group manager replacing `perpd` + `sissylog`."""

    def __init__(
        self,
        rootfs: Path,
        data_dir: Path,
        did: str,
        chroot_env: dict[str, str],
        *,
        native_services: set[str] | frozenset[str] = (),
    ) -> None:
        self.rootfs = rootfs
        self.data_dir = data_dir
        self.did = did
        self.chroot_env = dict(chroot_env)
        self.current_level = "none"
        self.procs: dict[str, subprocess.Popen] = {}
        self.backoff = RestartBackoff()
        self._present_cache: dict[str, bool] = {}
        self.native_services: set[str] = set(native_services)

    def _spawn_service(self, name: str, stop: threading.Event) -> subprocess.Popen | None:
        rfs = self.rootfs
        simple = _SIMPLE_CHROOT_CMDS.get(name)
        if simple is not None:
            cmd = _chroot_cmd(rfs, *simple)
        elif name == "central_service":
            (self.data_dir / "local" / "central_service").mkdir(parents=True, exist_ok=True)
            cmd = _chroot_cmd(rfs, "/usr/bin/central_service", "-p", str(MQTT_PORT))
        elif name == "stunnel_server":
            (self.data_dir / "share" / "custom").mkdir(parents=True, exist_ok=True)
            (self.data_dir / "share" / "default").mkdir(parents=True, exist_ok=True)
            stunnel_conf, _ = prepare_native_filesync(rfs, self.data_dir, self.did, STUNNEL_PORT)
            if Path("/usr/bin/stunnel").is_file() and Path("/usr/bin/rsync").is_file():
                proc = subprocess.Popen(
                    ["/usr/bin/stunnel", str(stunnel_conf)],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
            else:
                # Fallback if native stunnel/rsync packages are absent
                proc = subprocess.Popen(
                    _chroot_cmd(rfs, "/usr/bin/stunnel", "/etc/file_sync/stunnel_server.conf"),
                    env=self.chroot_env,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
            _wait_tcp_listen(STUNNEL_PORT, stop, 2.5)
            return proc
        elif name == "filesync_primary":
            (self.data_dir / "share" / "custom").mkdir(parents=True, exist_ok=True)
            (self.data_dir / "share" / "default").mkdir(parents=True, exist_ok=True)
            cmd = _chroot_cmd(rfs, "/usr/bin/file_sync_primary")
        elif name in ("hotdatasync_secondary", "hotdatasync_primary"):
            shutil.rmtree(self.data_dir / "local" / "hot_data", ignore_errors=True)
            (self.data_dir / "local" / "hotdatasync").mkdir(parents=True, exist_ok=True)
            bin_name = "hotdatasync_secondary" if name == "hotdatasync_secondary" else "hotdatasync_primary"
            cmd = _chroot_cmd(rfs, f"/usr/bin/{bin_name}", "-d", "/data/local/hotdatasync")
        elif name == "mosquitto":
            prepare_primary_mosquitto_conf(rfs, MQTT_PORT)
            cmd = _chroot_cmd(rfs, "/usr/sbin/mosquitto", "-c", "/tmp/mqtt_server_service/mosquitto.conf")
        elif name == "autolocal_service":
            try:
                subprocess.run(
                    _chroot_cmd(rfs, "/usr/bin/autolocal_upgrader.sh"),
                    env=self.chroot_env,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    timeout=15.0,
                    check=False,
                )
            except (subprocess.TimeoutExpired, OSError) as exc:
                log_limited("autolocal-upgrader", f"autolocal_upgrader.sh did not finish: {exc!r}; starting autoLocal_service anyway")
            _confined_rootfs_mkdir(rfs, ("tmp", "autoLocal", "log"))
            cmd = _chroot_cmd(rfs, "/usr/bin/autoLocal_service", "--logPath", "/tmp/autoLocal/log")
        elif name == "fds_backup_service":
            if not (rfs / "usr" / "bin" / "fds_backup_service").is_file():
                return None
            cmd = _chroot_cmd(rfs, "/usr/bin/fds_backup_service")
        else:
            return None

        return subprocess.Popen(
            cmd,
            env=self.chroot_env,
            preexec_fn=_chroot_preexec if sys.platform.startswith("linux") else None,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

    def _service_present(self, name: str) -> bool:
        if name == "fds_backup_service":
            off_mode, _ = ble_config.load_offline_flags()
            if off_mode:
                return False
        cached = self._present_cache.get(name)
        if cached is not None:
            return cached
        present = True
        if name == "fds_backup_service":
            present = (self.rootfs / "usr" / "bin" / "fds_backup_service").is_file()
        self._present_cache[name] = present
        return present

    def _spawn_guarded(self, name: str, stop: threading.Event) -> subprocess.Popen | None:
        """`_spawn_service` that never raises: a failed start is logged and retried with backoff."""
        try:
            return self._spawn_service(name, stop)
        except Exception as exc:
            log_limited(f"spawn:{name}", f"starting {name} failed: {exc!r}")
            return None

    def apply_level(self, level: str, stop: threading.Event) -> None:
        if level not in RUNLEVEL_SERVICES:
            return
        target = RUNLEVEL_SERVICES[level]
        target_set = set(target)

        # Stop services no longer in target level (reverse launch order)
        for name in reversed(list(self.procs.keys())):
            if name not in target_set:
                _terminate(self.procs.pop(name, None))
                self.backoff.forget(name)

        # Start newly required services while keeping shared daemons untouched
        for name in target:
            if stop.is_set():
                break
            if name in self.native_services or not self._service_present(name):
                continue
            existing = self.procs.get(name)
            if existing is not None and existing.poll() is None:
                continue
            proc = self._spawn_guarded(name, stop)
            if proc is not None:
                self.procs[name] = proc
                self.backoff.started(name, time.monotonic(), 1.5)
            else:
                # a failed start is retried by reap_and_restart, behind the backoff
                self.backoff.started(name, time.monotonic(), 0.0)

        self.current_level = level

    def reap_and_restart(self, stop: threading.Event) -> None:
        target = RUNLEVEL_SERVICES.get(self.current_level, ())
        now = time.monotonic()
        for name in target:
            if stop.is_set():
                break
            if name in self.native_services or not self._service_present(name):
                continue
            proc = self.procs.get(name)
            if proc is not None and proc.poll() is None:
                self.backoff.note_alive(name, now)
                continue
            if not self.backoff.due(name, now):
                continue
            delay = self.backoff.restarted(name, now)
            log(f"restarting exited service {name} (level={self.current_level}, next retry gate {delay:g}s)")
            new_proc = self._spawn_guarded(name, stop)
            if new_proc is not None:
                self.procs[name] = new_proc

    def shutdown(self) -> None:
        for name in reversed(list(self.procs.keys())):
            _terminate(self.procs.pop(name, None))
        self.current_level = "none"


_START_BACKOFF_FIRST_S = 1.0
_START_BACKOFF_CAP_S = 60.0


def _chroot_preexec() -> None:
    """Bound guest thread stack to 512 KiB inside chroot daemons (0 vendor ELFs override stacksize)."""
    try:
        import resource

        resource.setrlimit(resource.RLIMIT_STACK, (524288, 524288))
    except Exception:
        pass


def _spawn_chroot_property_service(rootfs: Path, chroot_env: dict[str, str]) -> subprocess.Popen:
    return subprocess.Popen(
        _chroot_cmd(rootfs, "/usr/bin/property_service", "-l", "/etc/platform.conf", "-d", "/data/local/miio_prop/"),
        env=chroot_env,
        preexec_fn=_chroot_preexec if sys.platform.startswith("linux") else None,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def _want_offline_primary(data_dir: Path, lan_ip: str) -> bool:
    """True when offline standalone primary promotion should run without external hubs."""
    global _LIVE_PRIMARY_CACHE, _OFFLINE_FLAGS_CACHE
    cpath = ble_config.config_path()
    try:
        cst = os.lstat(cpath)
        cfg_sig: tuple[str, int, int] | None = (
            (str(cpath), int(cst.st_mtime_ns), int(cst.st_size))
            if not stat.S_ISLNK(cst.st_mode) and stat.S_ISREG(cst.st_mode)
            else None
        )
    except OSError:
        cfg_sig = None
    fn_id = id(ble_config.load_offline_flags)
    if (
        cfg_sig is not None
        and _OFFLINE_FLAGS_CACHE is not None
        and _OFFLINE_FLAGS_CACHE[0] == cfg_sig
        and _OFFLINE_FLAGS_CACHE[1] == fn_id
    ):
        off_mode, off_pri = _OFFLINE_FLAGS_CACHE[2]
    else:
        off_mode, off_pri = ble_config.load_offline_flags()
        _OFFLINE_FLAGS_CACHE = (cfg_sig, fn_id, (off_mode, off_pri)) if cfg_sig is not None else None
    if not (off_mode and off_pri):
        return False
    lp_file = data_dir / "local" / "live-primary.ip"
    try:
        st = os.lstat(lp_file)
        sig: tuple[int, int, int] | None = (
            (int(st.st_ino), int(st.st_mtime_ns), int(st.st_size))
            if not stat.S_ISLNK(st.st_mode) and stat.S_ISREG(st.st_mode)
            else None
        )
    except OSError:
        sig = None
    if sig is None:
        _LIVE_PRIMARY_CACHE = (None, "")
        peer_ip = ""
    elif sig == _LIVE_PRIMARY_CACHE[0]:
        peer_ip = _LIVE_PRIMARY_CACHE[1]
    else:
        peer_ip = _read_bytes_nofollow(lp_file, 128).decode("utf-8", "replace").strip()
        _LIVE_PRIMARY_CACHE = (sig, peer_ip)
    return (not peer_ip) or (peer_ip == lan_ip)


def _run_pack(evt: threading.Event, rootfs: Path, data_dir: Path, did: str, lan_ip: str) -> None:
    """One start-to-stop life of the pack. Raises when it cannot start; returns on `evt`.

    The rootfs is prepared by serve_forever, once: prepare_rootfs() ends by writing
    gw_role, and a retried start must not rewrite it on every attempt.
    """
    mips_proc: subprocess.Popen | None = None
    syslog_proc: subprocess.Popen | None = None
    prop_proc: subprocess.Popen | None = None
    prop_svc = None
    prop_thread: threading.Thread | None = None
    central_svc = None
    central_thread: threading.Thread | None = None
    dnssd_mod = None
    dnssd_thread: threading.Thread | None = None
    http_stop = threading.Event()
    http_thread: threading.Thread | None = None
    glue_thread: threading.Thread | None = None
    role_wake = threading.Event()
    unbind_role_wake = wake_loop.bind_stop_wake(evt, role_wake.set, name="xh-pack-role-stop")

    chroot_env = {
        "PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
        "HOME": "/root",
        "TZ": "Asia/Shanghai",
        "MALLOC_ARENA_MAX": "1",
        "MALLOC_TRIM_THRESHOLD_": "65536",
        "MALLOC_TOP_PAD_": "0",
        "MALLOC_MMAP_THRESHOLD_": "65536",
        "QEMU_STACK_SIZE": "524288",
    }

    hdsync_native = False
    hdsync_spec = None
    hdsync_reason = "unavailable"
    try:
        hdsync_native, hdsync_spec, hdsync_reason = _mips_hotdatasync().probe_hotdatasync_compat(rootfs, data_dir)
    except Exception as exc:
        hdsync_reason = f"{type(exc).__name__}"

    central_native = False
    central_spec = None
    central_reason = "unavailable"
    try:
        central_native, central_spec, central_reason = _mips_central_service().probe_central_service_compat(
            rootfs, data_dir
        )
    except Exception as exc:
        central_reason = f"{type(exc).__name__}"

    native_svcs: set[str] = set()
    if hdsync_native:
        native_svcs.add("hotdatasync_secondary")
    if central_native:
        native_svcs.add("central_service")
    sup = RunlevelSupervisor(rootfs, data_dir, did, chroot_env, native_services=native_svcs)
    # The broker, syslogd and property_service are what every vendor service
    # needs, and restarting them has none of the side effects (rmtree, a new
    # PSK, the upgrader) that the 300 s cap of the per-service gate is for.
    gate = RestartBackoff(cap=30.0)

    def _chmod_mips_sock(sock_file: Path) -> None:
        deadline = time.monotonic() + 5.0
        while not sock_file.exists() and time.monotonic() < deadline and not evt.is_set():
            evt.wait(0.05)
        try:
            os.chmod(sock_file, 0o777)
        except OSError:
            pass

    try:
        mips_proc = _start_native_mips_broker(rootfs)
        sock_file = rootfs / "tmp" / "mosquitto.sock"
        _chmod_mips_sock(sock_file)

        syslog_proc = _start_native_syslogd(rootfs, chroot_env)
        prop_reason = "unavailable"
        try:
            prop_svc, prop_thread, prop_reason = _mips_property_service().create_and_verify_native_property_service(
                rootfs,
                data_dir,
                chroot_env,
                evt,
            )
        except Exception as exc:
            prop_svc = None
            prop_thread = None
            prop_reason = f"{type(exc).__name__}"

        t0 = time.monotonic()
        gate.started("mips_broker", t0)
        gate.started("syslogd", t0)
        if prop_svc is None:
            log(f"using chroot property_service ({prop_reason})")
            prop_proc = _spawn_chroot_property_service(rootfs, chroot_env)
            gate.started("property_service", t0)

            # Wait for chroot property_service readiness before starting native http & runlevels
            ready_deadline = time.monotonic() + 10.0
            while time.monotonic() < ready_deadline and not evt.is_set():
                try:
                    r1 = subprocess.run(
                        _chroot_cmd(rootfs, "/usr/bin/mgetprop", "ro.sys.model"),
                        env=chroot_env,
                        stdout=subprocess.PIPE,
                        stderr=subprocess.DEVNULL,
                        timeout=3.0,
                        check=False,
                    )
                except (subprocess.TimeoutExpired, OSError) as exc:
                    log_limited("mgetprop", f"mgetprop ro.sys.model failed: {exc!r}")
                    evt.wait(0.2)
                    continue
                if r1.returncode == 0 and r1.stdout.strip():
                    break
                evt.wait(0.2)

        role_file = data_dir / "local" / "gw_role"

        def _on_role_change(level: str) -> None:
            if level not in RUNLEVEL_SERVICES:
                return
            if level == "bind" and sup.current_level != "unbind":
                return
            _atomic_write_bytes(role_file, f"{level}\n".encode("utf-8"), 0o644)
            role_wake.set()

        http_kw: dict[str, object] = {"rootfs": rootfs, "data_dir": data_dir}
        glue_kw: dict[str, object] = {
            "rootfs": rootfs,
            "data_dir": data_dir,
            "did": did,
            "lan_ip": lan_ip,
            "chroot_env": chroot_env,
            "on_role_change": _on_role_change,
        }
        if prop_svc is not None:
            http_kw["prop_svc"] = prop_svc
            glue_kw["prop_svc"] = prop_svc
        if hdsync_native and hdsync_spec is not None:
            glue_kw["hotdatasync_compat"] = hdsync_spec
        http_svc = _mips_http_service().MipsHttpService(**http_kw)  # type: ignore[arg-type]
        glue_svc = _mips_glue_services().MipsGlueService(**glue_kw)  # type: ignore[arg-type]
        attach_fn = getattr(http_svc, "attach", None)
        shared_bus = getattr(glue_svc, "bus", None)
        if callable(attach_fn) and shared_bus is not None:
            attach_fn(shared_bus, http_stop)
        else:
            http_target = getattr(http_svc, "_serve_close_woken", http_svc.serve_forever)
            http_thread = threading.Thread(
                target=http_target,
                args=(http_stop,),
                name="xh-mips-http",
                daemon=True,
            )
            http_thread.start()

        glue_thread = threading.Thread(
            target=glue_svc.serve_forever,
            args=(http_stop,),
            kwargs={"wake_via_close": True},
            name="xh-mips-bus",
            daemon=True,
        )
        glue_thread.start()

        def _ensure_dnssd_bridge() -> None:
            nonlocal dnssd_mod, dnssd_thread
            if evt.is_set() or http_stop.is_set() or dnssd_thread is not None:
                return
            if not (rootfs / "usr" / "bin" / "central_service").is_file():
                return
            try:
                import dnssd_bridge

                if dnssd_bridge.is_running():
                    return
                dnssd_mod = dnssd_bridge
                dnssd_thread = threading.Thread(
                    target=dnssd_bridge.serve_forever,
                    args=(http_stop,),
                    name="xh-dnssd-bridge",
                    daemon=True,
                )
                dnssd_thread.start()
                log("started on-demand dnssd_bridge for chroot central_service")
            except Exception as exc:
                log_limited("dnssd-bridge", f"starting dnssd_bridge failed: {exc!r}")

        if central_native and central_spec is not None:
            try:
                central_svc = _mips_central_service().MipsCentralService(
                    rootfs=rootfs,
                    data_dir=data_dir,
                    mqtt_port=MQTT_PORT,
                    lan_ip=lan_ip,
                    did=did,
                    compat=central_spec,
                    prop_svc=prop_svc,
                )
                central_thread = threading.Thread(
                    target=central_svc.serve_forever,
                    args=(http_stop,),
                    name="xh-mips-central",
                    daemon=True,
                )
                central_thread.start()
            except Exception as exc:
                log(f"native central_service failed to start ({type(exc).__name__}); falling back to chroot")
                central_svc = None
                central_thread = None
                sup.native_services.discard("central_service")
                central_reason = type(exc).__name__
        if central_svc is None:
            _ensure_dnssd_bridge()

        def _apply_role(level: str) -> None:
            set_hdsync = getattr(glue_svc, "set_hotdatasync_secondary", None)
            if level != "secondary":
                glue_svc.set_filesync_secondary(False)
                if hdsync_native and callable(set_hdsync):
                    set_hdsync(False)
            if central_svc is not None and level not in ("bind", "secondary", "primary"):
                central_svc.set_enabled(False)
            sup.apply_level(level, evt)
            if central_svc is not None and level in ("bind", "secondary", "primary"):
                central_svc.set_enabled(True, offline_primary=(level == "primary" and offline_promoted))
            if level == "secondary":
                glue_svc.set_filesync_secondary(True, did=did, port=STUNNEL_PORT)
                if hdsync_native and callable(set_hdsync):
                    set_hdsync(True)

        offline_promoted = False
        if not evt.is_set():
            init_role = "primary" if _want_offline_primary(data_dir, lan_ip) else "unbind"
            offline_promoted = init_role == "primary"
            _atomic_write_bytes(role_file, f"{init_role}\n".encode("utf-8"), 0o644)
            _apply_role(init_role)
            log(
                f"started de-shelled central_software_pack (lan_ip={lan_ip}, role={init_role}, "
                f"native_broker={getattr(mips_proc, 'backend', 'mosquitto')}, "
                f"native_bus=on (http,ot,baseGw,centralCtl,othook,fileSync), "
                f"native_prop={'on' if prop_svc is not None else f'chroot({prop_reason})'}, "
                f"native_hdsync={'on' if hdsync_native else f'chroot({hdsync_reason})'}, "
                f"native_central={'on' if central_svc is not None else f'chroot({central_reason})'}, "
                f"native_stunnel=:{STUNNEL_PORT}, idle_rsync=0)"
            )

        def restart_if_dead(key: str, proc: subprocess.Popen | None, label: str, start) -> subprocess.Popen | None:
            now = time.monotonic()
            if proc is not None and proc.poll() is None:
                gate.note_alive(key, now)
                return proc
            if not gate.due(key, now):
                return proc
            delay = gate.restarted(key, now)
            log(f"{label} exited; restarting (next retry gate {delay:g}s)")
            try:
                return start()
            except Exception as exc:
                log_limited(f"restart:{key}", f"restarting {label} failed: {exc!r}")
                return proc

        def start_mips() -> subprocess.Popen:
            new = _start_native_mips_broker(rootfs)
            _chmod_mips_sock(sock_file)
            return new

        def _prune_autolocal_logs() -> None:
            log_dir = rootfs / "tmp" / "autoLocal" / "log"
            if not log_dir.is_dir() or log_dir.is_symlink():
                return
            with contextlib.suppress(OSError):
                with os.scandir(log_dir) as it:
                    for ent in it:
                        with contextlib.suppress(OSError):
                            if ent.is_file(follow_symlinks=False) and ent.stat(follow_symlinks=False).st_size > 262144:
                                os.unlink(ent.path)

        last_role_sig: tuple[int, int, int] | None = None

        def _tick_pack() -> None:
            nonlocal offline_promoted, last_role_sig, mips_proc, syslog_proc
            nonlocal prop_proc, prop_svc, prop_thread, central_svc, central_thread
            try:
                want_off_pri = _want_offline_primary(data_dir, lan_ip)
                if want_off_pri and sup.current_level != "primary":
                    offline_promoted = True
                    _atomic_write_bytes(role_file, b"primary\n", 0o644)
                elif not want_off_pri and offline_promoted and sup.current_level == "primary":
                    offline_promoted = False
                    _atomic_write_bytes(role_file, b"secondary\n", 0o644)
                try:
                    rst = role_file.stat()
                    role_sig: tuple[int, int, int] | None = (rst.st_ino, rst.st_mtime_ns, rst.st_size)
                except OSError:
                    role_sig = None
                if role_sig != last_role_sig:
                    last_role_sig = role_sig
                    role_raw = _read_bytes_nofollow(role_file, 64).decode("utf-8", "replace").strip()
                    if role_raw in RUNLEVEL_SERVICES and role_raw != sup.current_level:
                        log(f"active gw_role -> {role_raw}")
                        _apply_role(role_raw)

                if mips_proc is not None and mips_proc.poll() is None and not sock_file.exists():
                    _terminate(mips_proc)
                    mips_proc = None
                mips_proc = restart_if_dead("mips_broker", mips_proc, "native mips_broker", start_mips)
                syslog_proc = restart_if_dead(
                    "syslogd", syslog_proc, "syslogd", lambda: _start_native_syslogd(rootfs, chroot_env)
                )
                if prop_svc is not None:
                    if prop_thread is not None and not prop_thread.is_alive():
                        log("native property service stopped unexpectedly; falling back to chroot property_service")
                        with contextlib.suppress(Exception):
                            prop_svc.close()
                        prop_svc = None
                        prop_thread = None
                if prop_svc is None:
                    prop_proc = restart_if_dead(
                        "property_service",
                        prop_proc,
                        "property_service",
                        lambda: _spawn_chroot_property_service(rootfs, chroot_env),
                    )
                if central_svc is not None:
                    if central_thread is not None and not central_thread.is_alive():
                        log("native central_service stopped unexpectedly; falling back to chroot central_service")
                        with contextlib.suppress(Exception):
                            central_svc.close()
                        central_svc = None
                        central_thread = None
                        sup.native_services.discard("central_service")
                        _ensure_dnssd_bridge()
                sup.reap_and_restart(evt)
                if int(time.monotonic()) % 120 < 3:
                    _prune_autolocal_logs()
            except Exception as exc:
                log_limited("pack-loop", f"pack loop iteration failed: {exc!r}")

        while not evt.is_set():
            role_wake.wait(3.0)
            role_wake.clear()
            if evt.is_set():
                break
            _tick_pack()
    finally:
        unbind_role_wake()
        http_stop.set()
        if "http_svc" in locals() and http_svc is not None:
            close_http = getattr(http_svc, "close", None)
            if callable(close_http):
                close_http()
        if "glue_svc" in locals() and glue_svc is not None:
            close_glue = getattr(glue_svc, "close", None)
            if callable(close_glue):
                close_glue()
        sup.shutdown()
        if prop_svc is not None:
            with contextlib.suppress(Exception):
                prop_svc.close()
        if central_svc is not None:
            with contextlib.suppress(Exception):
                central_svc.close()
        if dnssd_mod is not None:
            with contextlib.suppress(Exception):
                dnssd_mod.close()
        if prop_thread is not None:
            prop_thread.join(timeout=2.0)
        if central_thread is not None:
            central_thread.join(timeout=2.0)
        if dnssd_thread is not None:
            dnssd_thread.join(timeout=2.0)
        if http_thread is not None:
            http_thread.join(timeout=2.0)
        if glue_thread is not None:
            glue_thread.join(timeout=2.0)
        for p in (prop_proc, syslog_proc, mips_proc):
            _terminate(p)
        log("stopped")


def serve_forever(stop: threading.Event | None = None) -> int:
    evt = stop if stop is not None else threading.Event()
    rootfs = _rootfs_dir()
    data_dir = safeio.data_dir(ROOT)
    off_mode, off_pri = ble_config.load_offline_flags()
    allow_off_pri = bool(off_mode and off_pri)
    if not is_available(rootfs, ROOT, allow_offline_primary=allow_off_pri):
        log("central_software_pack unavailable or disabled; skipping")
        return 0

    cs = globals().get("central_secondary") or __getattr__("central_secondary")
    did = cs.resolve_did(ROOT) or ("800000001" if allow_off_pri else "")
    lan_ip = (
        os.environ.get("SIDECAR_LAN_IP")
        or str(hubconf.get("local.host", "192.168.1.206") or "192.168.1.206")
    ).strip()

    delay = _START_BACKOFF_FIRST_S
    prepared = False
    while not evt.is_set():
        began = time.monotonic()
        try:
            if not prepared:
                prepare_rootfs(rootfs, data_dir, lan_ip)
                prepared = True
            _run_pack(evt, rootfs, data_dir, did, lan_ip)
            break
        except Exception as exc:
            if time.monotonic() - began >= _START_BACKOFF_CAP_S:
                delay = _START_BACKOFF_FIRST_S
            log_limited("pack-start", f"central pack failed: {exc!r}; restarting in {delay:g}s")
            if evt.wait(delay):
                break
            delay = min(delay * 2.0, _START_BACKOFF_CAP_S)
    return 0


def main(argv: list[str] | None = None) -> int:
    rc = runtime.argless(argv, "central_pack_runtime.py", USAGE)
    if rc is not None:
        return rc
    return serve_forever()


if __name__ == "__main__":
    raise SystemExit(main())
