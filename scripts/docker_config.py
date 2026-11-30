#!/usr/bin/env python3
"""Generate & validate `/data/hub.yaml` for HAOS Add-on and generic ARM/x86 Docker.

Reads either:
  1. Home Assistant OS Add-on options (`/data/options.json`, when present), or
  2. Generic Docker environment variables (`XH_*`), preserving any existing
     user-authored `/data/hub.yaml` unless `XH_REGEN_CONFIG=1`.

Auto-detects the host LAN IPv4 address when `lan_ip` / `XH_LAN_IP` is blank,
and optionally copies user-supplied binaries/images from `/share/xiaomihub`
(HAOS Samba share) into `/data/tools/miio` and `/data/image`.

Safety invariants:
- `allow_primary`, `allow_production_identity`, and `mosquitto_18883` always
  default to `false` so a fresh deployment never hijacks an existing primary hub.
- Strictly validates all IPs, ports, hostnames, and DIDs before writing YAML.
- Bounded `O_NOFOLLOW` file reads only; never logs tokens or keys.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import shutil
import socket
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "lib") not in sys.path:
    sys.path.insert(0, str(ROOT / "lib"))

from loglimit import write_line  # noqa: E402

USAGE = """usage: docker_config.py   (takes no arguments)
Generate /data/hub.yaml from HAOS options.json or Docker XH_* environment."""
_HELP_WORDS = ("-h", "--help", "help")
_TRUE_FLAGS = frozenset({"1", "true", "yes", "on"})
_MAX_OPTIONS_BYTES = 64 * 1024
_HOST_LABEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{0,62}$")
_DID_RE = re.compile(r"^[0-9]{4,16}$")


def log(msg: str) -> None:
    write_line(sys.stderr, f"[xh-config] {msg}\n")


def _read_json_capped(path: Path, max_bytes: int = _MAX_OPTIONS_BYTES) -> dict | None:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError:
        return None
    try:
        raw = os.read(fd, max_bytes + 1)
    except OSError:
        return None
    finally:
        try:
            os.close(fd)
        except OSError:
            pass
    if not raw or len(raw) > max_bytes:
        return None
    try:
        obj = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    return obj if isinstance(obj, dict) else None


def detect_lan_ip() -> str:
    """Detect primary host LAN IPv4 without sending packets."""
    for target in ("223.5.5.5", "8.8.8.8", "192.168.1.1"):
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.connect((target, 80))
            ip = sock.getsockname()[0]
            addr = ipaddress.IPv4Address(ip)
            if not (addr.is_loopback or addr.is_unspecified or addr.is_multicast):
                return ip
        except (OSError, ValueError):
            continue
        finally:
            sock.close()
    return "127.0.0.1"


def _valid_ip(raw: object, fallback: str = "") -> str:
    text = str(raw or "").strip()
    if not text:
        return fallback
    try:
        addr = ipaddress.IPv4Address(text)
    except ValueError:
        return fallback
    if addr.is_unspecified or addr.is_multicast:
        return fallback
    return str(addr)


def _valid_port(raw: object, default: int, *, allow_zero: bool = False) -> int:
    try:
        val = int(str(raw).strip())
    except (TypeError, ValueError):
        return default
    if allow_zero and val == 0:
        return 0
    if 1 <= val <= 65535:
        return val
    return default


def _valid_bool(raw: object, default: bool) -> bool:
    if isinstance(raw, bool):
        return raw
    if raw is None:
        return default
    text = str(raw).strip().lower()
    if not text:
        return default
    if text in _TRUE_FLAGS:
        return True
    if text in ("0", "false", "no", "off"):
        return False
    return default


def _valid_hostname(raw: object, default: str = "MiWiFi-RD08-0000") -> str:
    text = str(raw or "").strip()
    if not text or text.lower().startswith("xiaoqiang"):
        return default
    if _HOST_LABEL_RE.fullmatch(text):
        return text
    return default


def _valid_did(raw: object, default: str = "0") -> str:
    text = str(raw or "").strip()
    if _DID_RE.fullmatch(text):
        return text
    return default


def _atomic_write(path: Path, text: str) -> None:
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


def build_config_dict(
    options: dict | None = None,
    env: dict[str, str] | None = None,
    detected_ip: str | None = None,
) -> dict[str, object]:
    """Resolve effective settings from HAOS `options.json` or Docker env."""
    opts = options or {}
    e = env if env is not None else os.environ

    def pick(opt_key: str, env_key: str, default: object) -> object:
        if opt_key in opts and opts[opt_key] is not None and str(opts[opt_key]).strip() != "":
            return opts[opt_key]
        val = e.get(env_key)
        if val is not None and str(val).strip() != "":
            return val
        return default

    auto_ip = detected_ip if detected_ip is not None else detect_lan_ip()
    lan_ip = _valid_ip(pick("lan_ip", "XH_LAN_IP", ""), auto_ip)
    prod_host = _valid_ip(pick("production_host", "XH_PRODUCTION_HOST", ""), "192.168.1.1")
    prod_did = _valid_did(pick("production_did", "XH_PRODUCTION_DID", ""), "0")
    miwifi_host = _valid_hostname(pick("miwifi_hostname", "XH_MIWIFI_HOSTNAME", "MiWiFi-RD08-0000"))

    geek_port = _valid_port(pick("geek_ui_port", "XH_GEEK_PORT", 18086), 18086, allow_zero=True)
    luci_port = _valid_port(pick("luci_port", "XH_LUCI_PORT", 18088), 18088)
    mqtt_port = _valid_port(pick("mqtt_lan_port", "XH_MQTT_PORT", 18883), 18883, allow_zero=True)

    enable_secondary = _valid_bool(pick("enable_secondary", "XH_ENABLE_SECONDARY", True), True)
    enable_mdns = _valid_bool(pick("enable_mdns_auto_negotiate", "XH_ENABLE_MDNS", True), True)
    enable_miwifi = _valid_bool(pick("enable_miwifi_mdns", "XH_ENABLE_MIWIFI_MDNS", True), True)
    enable_miio_udp = _valid_bool(pick("enable_miio_udp", "XH_ENABLE_MIIO_UDP", True), True)
    enable_mqtt_splice = _valid_bool(pick("enable_mqtt_splice", "XH_ENABLE_MQTT_SPLICE", True), True)
    enable_mesh_re = _valid_bool(pick("enable_mesh_re", "XH_ENABLE_MESH_RE", False), False)
    enable_cloud_ot = _valid_bool(pick("enable_cloud_ot", "XH_ENABLE_CLOUD_OT", False), False)
    enable_ble_gateway = _valid_bool(pick("enable_ble_gateway", "XH_ENABLE_BLE_GATEWAY", False), False)

    return {
        "lan_ip": lan_ip,
        "production_host": prod_host,
        "production_did": prod_did,
        "miwifi_hostname": miwifi_host,
        "geek_ui_port": geek_port,
        "luci_port": luci_port,
        "mqtt_lan_port": mqtt_port if enable_mqtt_splice else 0,
        "enable_secondary": enable_secondary,
        "enable_mdns": enable_mdns,
        "enable_miwifi": enable_miwifi,
        "enable_miio_udp": enable_miio_udp,
        "enable_mesh_re": enable_mesh_re,
        "enable_cloud_ot": enable_cloud_ot,
        "enable_ble_gateway": enable_ble_gateway,
    }


def _bool_yaml(v: object) -> str:
    return "true" if v else "false"


def render_hub_yaml(cfg: dict[str, object]) -> str:
    """Render a clean two-level scalar `hub.yaml` compatible with `lib/hubconf.py`."""
    lan_ip = cfg["lan_ip"]
    prod_host = cfg["production_host"]
    prod_did = cfg["production_did"]
    miwifi_host = cfg["miwifi_hostname"]
    geek_port = cfg["geek_ui_port"]
    luci_port = cfg["luci_port"]
    mqtt_port = cfg["mqtt_lan_port"]
    prod_inst = f"xiaomi-gateway-hub1-{str(prod_did)[-4:]}" if str(prod_did) != "0" else "xiaomi-gateway-hub1-0000"

    return (
        "# Auto-generated by docker_config.py for Linux Docker / HAOS Add-on.\n"
        "lan_plane:\n"
        "  enabled: true\n"
        f"  miio_udp_54321: {_bool_yaml(cfg['enable_miio_udp'])}\n"
        f'  miio_bind: "{lan_ip}"\n'
        f"  mdns_miot_central: {_bool_yaml(cfg['enable_mdns'])}\n"
        "  mdns_instance: xiaomihub-local\n"
        f"  miwifi_discovery: {_bool_yaml(cfg['enable_miwifi'])}\n"
        f"  miwifi_hostname: {miwifi_host}\n"
        f"  allow_secondary: {_bool_yaml(cfg['enable_secondary'])}\n"
        "  allow_primary: false\n"
        "  allow_production_identity: false\n"
        "  mosquitto_18883: false\n"
        f"  cab_meshd_join: {_bool_yaml(cfg['enable_mesh_re'])}\n"
        f"  ble_mesh: {_bool_yaml(cfg.get('enable_ble_gateway', False))}\n"
        f"  cloud_ot: {_bool_yaml(cfg['enable_cloud_ot'])}\n"
        "  cab_meshd_cap: false\n"
        "\n"
        "production:\n"
        f"  host: {prod_host}\n"
        f"  did: {prod_did}\n"
        f"  mdns_instance: {prod_inst}\n"
        "  mdns_host: XiaoQiang\n"
        "  priority: 192.0.0\n"
        "  role: primary\n"
        "  luci_port: 80\n"
        "  geek_ui_port: 8086\n"
        "  mqtt_lan_port: 18883\n"
        "\n"
        "local:\n"
        f"  host: {lan_ip}\n"
        f"  mac_host: {lan_ip}\n"
        "  identity_dir: identity/current\n"
        "  role: secondary\n"
        "  priority: 160.0.0\n"
        f"  luci_port: {luci_port}\n"
        f"  geek_ui_port: {geek_port}\n"
        f"  mqtt_lan_port: {mqtt_port}\n"
        "  ot_ports: 54322,54323\n"
        "  central_link_port: 18765\n"
        "\n"
        "identity:\n"
        "  incoming: identity/incoming\n"
        "  current: identity/current\n"
        "\n"
        "mesh:\n"
        "  survey: mesh/overview.yaml\n"
        "  production_stack: mesh/202-stack.yaml\n"
        "\n"
        "radio:\n"
        "  owner: production\n"
        "  note: mesh/bluetooth.yaml\n"
    )


def sync_share_assets(share_dir: Path, data_dir: Path) -> None:
    """Optionally copy user-placed `miio_client` / `armv7_image.tar` from `/share/xiaomihub`."""
    if not share_dir.is_dir():
        return
    src_miio = share_dir / "miio_client"
    dst_miio = data_dir / "tools" / "miio" / "miio_client"
    if src_miio.is_file() and not src_miio.is_symlink() and not dst_miio.exists():
        dst_miio.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src_miio, dst_miio)
        os.chmod(dst_miio, 0o755)
        log("imported miio_client from /share/xiaomihub")

    src_img = share_dir / "armv7_image.tar"
    dst_img = data_dir / "image" / "armv7_image.tar"
    if src_img.is_file() and not src_img.is_symlink() and not dst_img.exists():
        dst_img.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src_img, dst_img)
        log("imported armv7_image.tar from /share/xiaomihub")


def ensure_runtime_config(
    data_dir: Path,
    share_dir: Path | None = None,
    env: dict[str, str] | None = None,
) -> dict[str, object]:
    """Create directories, optionally sync `/share/xiaomihub`, and write `/data/hub.yaml`."""
    e = env if env is not None else os.environ
    for sub in ("identity/current", "identity/incoming", "local", "external", "log", "tools/miio", "image"):
        (data_dir / sub).mkdir(parents=True, exist_ok=True)

    if share_dir is not None:
        sync_share_assets(share_dir, data_dir)

    opts_path = data_dir / "options.json"
    hub_path = data_dir / "hub.yaml"
    opts = _read_json_capped(opts_path)
    regen = (e.get("XH_REGEN_CONFIG") or "").strip().lower() in _TRUE_FLAGS
    cfg = build_config_dict(options=opts, env=e)

    # HAOS options.json always owns /data/hub.yaml; generic Docker preserves a
    # hand-crafted /data/hub.yaml unless missing or XH_REGEN_CONFIG=1.
    if opts is not None or not hub_path.exists() or regen:
        _atomic_write(hub_path, render_hub_yaml(cfg))
        source = "HAOS options.json" if opts is not None else "environment/defaults"
        log(f"wrote {hub_path} from {source} (lan_ip={cfg['lan_ip']})")
    else:
        log(f"keeping existing {hub_path}")
    return cfg


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else list(argv)
    if args:
        if len(args) == 1 and args[0] in _HELP_WORDS:
            write_line(sys.stdout, USAGE + "\n")
            return 0
        write_line(sys.stderr, f"docker_config.py: unexpected argument '{args[0]}'\n")
        write_line(sys.stderr, USAGE + "\n")
        return 2

    data_dir = Path((os.environ.get("XH_DATA_DIR") or "/data").strip() or "/data")
    share_dir = Path((os.environ.get("XH_SHARE_DIR") or "/share/xiaomihub").strip() or "/share/xiaomihub")
    cfg = ensure_runtime_config(data_dir, share_dir)
    import hubconf  # noqa: E402

    os.environ["XIAOMIHUB_CONFIG"] = str(data_dir / "hub.yaml")
    hubconf.invalidate_cache()
    lan_ip = _valid_ip(hubconf.get("local.host", ""), str(cfg["lan_ip"]))
    prod_host = _valid_ip(hubconf.get("production.host", ""), str(cfg["production_host"]))
    geek_port = _valid_port(hubconf.get("local.geek_ui_port", ""), int(cfg["geek_ui_port"]), allow_zero=True)
    luci_port = _valid_port(hubconf.get("local.luci_port", ""), int(cfg["luci_port"]))
    mqtt_port = _valid_port(hubconf.get("local.mqtt_lan_port", ""), int(cfg["mqtt_lan_port"]), allow_zero=True)
    cloud_ot = _valid_bool(hubconf.get("lan_plane.cloud_ot", ""), bool(cfg["enable_cloud_ot"]))
    # Emit shell-safe key=value summary for docker-entrypoint.sh
    write_line(
        sys.stdout,
        f"LAN_IP={lan_ip}\n"
        f"PROD_HOST={prod_host}\n"
        f"GEEK_PORT={geek_port}\n"
        f"LUCI_PORT={luci_port}\n"
        f"MQTT_PORT={mqtt_port}\n"
        f"CLOUD_OT={'1' if cloud_ot else '0'}\n",
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
