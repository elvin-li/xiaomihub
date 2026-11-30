#!/usr/bin/env python3
"""bind_v2 JSON-RPC to local miio_client (TCP 127.0.0.1:54322).

Mirrors 202 /usr/bin/miio_bind.sh for a WHC RE: uid + bindkey from the
account, token as hex of the ASCII token bytes, partner_id = this device's
DEVICE_ID (UUID), mesh_id = CAP DEVICE_ID.
Does not talk to Xiaomi cloud itself; miio_client does, over TLS.

Send path is miio_send_line: one JSON line, no `_internal.hello`. When
miio_client is cloud-connected, `_sync.device_bind` is an ots up-report.
A helper-hello on this port is `_internal.hello` and times out.

Never logs token, bind_key, miot_key, uid, partner_id, or bind payloads.
Never enables mosquitto_18883. Production DID is refused (store unchanged).
A transport/timeout failure does not set bound.
"""
from __future__ import annotations

import json
import os
import re
import socket
import sys
import time
import uuid
from pathlib import Path

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 54322
DEFAULT_NAME = "XiaomiHub_LAN"
DEFAULT_MODEL = "xiaomi.router.rd08"
DEFAULT_RPC_TIMEOUT = 15.0
_MAX_LINE = 64 * 1024
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")
_REDACTED = "<redacted>"
_MIN_SECRET_LEN = 6
_SECRET_KEYS = ("token", "miot_key", "bind_key", "bindkey", "partner_id")
_ENV_SECRET = ("XH_BIND_KEY", "XH_BIND_UID", "XH_MESH_ID", "XH_PARTNER_ID")
_TRUE_FLAGS = frozenset({"1", "true", "yes", "on"})
_FORCE_ENV = "XH_BIND_FORCE"
_UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    re.IGNORECASE,
)
# Live CAP messaging.deviceInfo.DEVICE_ID. Never this box's partner_id.
_PROD_CAP_DEVICE_ID = "00000000-0000-4000-8000-000000000202"


def _ensure_lib() -> None:
    def _env_dir(name: str) -> str:
        return (os.environ.get(name) or "").strip()

    root = Path(__file__).resolve().parents[1]
    if str(root) not in sys.path:
        sys.path.insert(0, str(root))
    candidates = (
        _env_dir("XIAOMIHUB_LIB"),
        "/work/lib",
        str(root / "lib"),
    )
    for cand in candidates:
        if cand and (Path(cand) / "identity_store.py").is_file():
            if cand not in sys.path:
                sys.path.insert(0, cand)
            return
    sys.path.insert(0, candidates[-1])


_ensure_lib()

from identity_store import (  # noqa: E402
    IdentityStore,
    is_production_did,
    is_production_host,
    production_did,
    read_json,
    usable_root,
)
from miio_info import DEFAULT_FW_VER, firmware_ver  # noqa: E402

_BIND_HW_VER = "Linux"
_BIND_SSID = "Wireless"


class BindUsageError(ValueError):
    """Missing uid/bind_key/token or an identity that cannot be bound."""


class BindRefused(ValueError):
    """Production DID — store must stay unchanged."""


def _env(name: str) -> str:
    return (os.environ.get(name) or "").strip()


def _env_flag(name: str) -> bool:
    return _env(name).lower() in _TRUE_FLAGS


def _safe(value, limit: int = 64) -> str:
    if isinstance(value, str):
        text = value
    elif isinstance(value, int) and not isinstance(value, bool):
        text = str(value)
    else:
        text = type(value).__name__
    text = _CTRL_RE.sub(".", text)
    if len(text) > limit:
        text = text[:limit] + "..."
    return text or "?"


def _secret_values(store: IdentityStore | None) -> tuple[str, ...]:
    found: set[str] = set()
    if store is not None:
        try:
            sec = store.secrets()
        except Exception:
            sec = {}
        if isinstance(sec, dict):
            for name in _SECRET_KEYS:
                val = sec.get(name)
                if isinstance(val, str) and len(val.strip()) >= _MIN_SECRET_LEN:
                    found.add(val.strip())
    for name in _ENV_SECRET:
        val = _env(name)
        if len(val) >= _MIN_SECRET_LEN:
            found.add(val)
    return tuple(sorted(found, key=len, reverse=True))


def _redact(text: str, store: IdentityStore | None = None) -> str:
    try:
        for val in _secret_values(store):
            if val and val in text:
                text = text.replace(val, _REDACTED)
        return text
    except Exception:
        return _REDACTED


def log(msg: str, store: IdentityStore | None = None) -> None:
    line = f"[cloud_bind] {_redact(str(msg), store)}\n"
    stream = sys.stdout
    buffer = getattr(stream, "buffer", None)
    try:
        if buffer is None:
            stream.write(line)
            stream.flush()
        else:
            stream.flush()
            buffer.write(line.encode("utf-8", "backslashreplace"))
            buffer.flush()
    except (OSError, ValueError):
        pass


def token_ascii_hex(token: str) -> str:
    """Hex encoding of the ASCII token bytes (not 'token is already hex').

    Matches 202: `xargs printf | hexdump -ve '1/1 "%.2x"'` on uci token.
    """
    if not isinstance(token, str) or not token:
        raise BindUsageError("missing token")
    try:
        return token.encode("ascii").hex()
    except UnicodeEncodeError as exc:
        raise BindUsageError("token is not ASCII") from exc


def _uid_int(raw) -> int:
    if isinstance(raw, int) and not isinstance(raw, bool):
        if raw < 0:
            raise BindUsageError("need uid")
        return raw
    if not isinstance(raw, str):
        raise BindUsageError("need uid")
    text = raw.strip()
    if not text or not text.isascii() or not text.isdigit():
        raise BindUsageError("need uid")
    if len(text) > 32:
        raise BindUsageError("need uid")
    return int(text)


def _port(raw, default: int = DEFAULT_PORT) -> int:
    text = str(raw or "").strip()
    if not text:
        return default
    if not (text.isascii() and text.isdigit()) or len(text) > 5:
        return default
    port = int(text)
    if not 1 <= port <= 65535:
        return default
    return port


def _client_addr() -> tuple[str, int]:
    host = _env("MIIO_CLIENT_HOST") or DEFAULT_HOST
    if is_production_host(host):
        raise BindRefused(f"refusing production host {host}")
    return host, _port(_env("MIIO_CLIENT_PORT"), DEFAULT_PORT)


def _mesh_id() -> str:
    """CAP DEVICE_ID (UUID). Garbage XH_MESH_ID used to win over hub.yaml.

    vendor miio_bind.sh mesh_id is the live CAP's DEVICE_ID. A non-UUID
    env value was returned as-is and never fell through to
    production.mesh_device_id, so bind_v2 joined an invented mesh.
    """
    env = _as_uuid(_env("XH_MESH_ID"))
    if env:
        return env
    try:
        from hubconf import get

        val = _as_uuid(str(get("production.mesh_device_id", "") or "").strip())
        if val:
            return val
    except Exception:
        pass
    return ""


def _first_text(*candidates) -> str:
    for raw in candidates:
        if raw is None:
            continue
        if isinstance(raw, int) and not isinstance(raw, bool):
            return str(raw)
        if isinstance(raw, str) and raw.strip():
            return raw.strip()
    return ""


def resolve_credentials(
    store: IdentityStore,
    uid=None,
    bind_key: str | None = None,
) -> tuple[int, str]:
    """uid (int) and bind_key from args, env, then identity secrets."""
    sec = store.secrets()
    uid_text = _first_text(uid, _env("XH_BIND_UID"), sec.get("partner_id"))
    key_text = _first_text(bind_key, _env("XH_BIND_KEY"), sec.get("bind_key"))
    if not uid_text or not key_text:
        raise BindUsageError("need uid and bind_key")
    return _uid_int(uid_text), key_text


def _router_name(store: IdentityStore, info: dict) -> str:
    for candidate in (info.get("routername"),):
        if isinstance(candidate, str) and candidate.strip():
            name = _CTRL_RE.sub("", candidate.strip())
            if name:
                return name[:256]
    # luci_profile.json is beside the store; not a secret.
    data = _read_json_object(store.root / "luci_profile.json")
    name = data.get("routername")
    if isinstance(name, str) and name.strip():
        return _CTRL_RE.sub("", name.strip())[:256]
    return DEFAULT_NAME


def _as_uuid(raw) -> str:
    if not isinstance(raw, str):
        return ""
    text = raw.strip()
    if not text or not _UUID_RE.fullmatch(text):
        return ""
    try:
        return str(uuid.UUID(text))
    except (ValueError, AttributeError):
        return ""


def _production_cap_device_id() -> str:
    try:
        from hubconf import get

        parsed = _as_uuid(str(get("production.mesh_device_id", "") or "").strip())
        if parsed:
            return parsed
    except Exception:
        pass
    return _PROD_CAP_DEVICE_ID


def _usable_device_uuid(raw) -> str:
    text = _as_uuid(raw)
    if not text or text == _production_cap_device_id():
        return ""
    return text


def _read_json_object(path: Path) -> dict:
    try:
        data = read_json(path)
    except (OSError, TypeError, ValueError, RecursionError):
        return {}
    return data if isinstance(data, dict) else {}


def _device_id_from_mac(raw) -> str:
    """Same UUID as mesh.tbus_netapi.devid_from_mac. Empty if MAC is unusable."""
    if not isinstance(raw, str) or not raw.strip():
        return ""
    try:
        from mesh.backends.xiaomi_cab import canonicalize_mac
        from mesh.tbus_netapi import devid_from_mac
    except Exception:
        return ""
    key = canonicalize_mac(raw)
    if not key:
        return ""
    try:
        return str(devid_from_mac(key))
    except Exception:
        return ""


def _unicast_ipv4(value) -> str:
    """Dotted unicast IPv4, or "". Rejects unspecified and multicast."""
    if not isinstance(value, str):
        return ""
    parts = value.strip().split(".")
    if len(parts) != 4:
        return ""
    octets: list[int] = []
    for part in parts:
        if not (1 <= len(part) <= 3) or not part.isascii() or not part.isdigit():
            return ""
        num = int(part)
        if num > 255:
            return ""
        octets.append(num)
    if octets[0] == 0 or octets[0] >= 224:
        return ""
    return ".".join(str(num) for num in octets)


def _bind_fw_ver() -> str:
    ver = firmware_ver()
    if not ver or ver == "local-sidecar":
        return DEFAULT_FW_VER
    return ver


def _bind_sn(store: IdentityStore) -> str:
    extra = _read_json_object(store.dinfo_path)
    sn = extra.get("sn")
    if not isinstance(sn, str):
        return ""
    sn = sn.strip()
    if not sn or _CTRL_RE.search(sn):
        return ""
    return sn[:256]


def _bind_country(sec: dict) -> str:
    raw = sec.get("country") if isinstance(sec, dict) else None
    if isinstance(raw, str) and raw.strip():
        return raw.strip()
    return "cn"


def _bind_ip() -> str:
    """local.host as unicast IPv4. Never the live CAP 192.168.1.202."""
    try:
        from hubconf import get

        ip = _unicast_ipv4(get("local.host"))
    except Exception:
        return ""
    if not ip or is_production_host(ip):
        return ""
    return ip


def _rpc_partner_id(store: IdentityStore, info: dict) -> str:
    """This box's DEVICE_ID. Never the numeric DID, never the CAP's UUID."""
    picked = _usable_device_uuid(_env("XH_PARTNER_ID"))
    if picked:
        return picked
    profile = _read_json_object(store.root / "luci_profile.json")
    picked = _usable_device_uuid(profile.get("routerId"))
    if picked:
        return picked
    # store.dinfo() only returns PUBLIC keys; mac_lan lives on the file.
    extra = _read_json_object(store.dinfo_path)
    for raw in (extra.get("mac_lan"), extra.get("mac"), info.get("mac")):
        picked = _usable_device_uuid(_device_id_from_mac(raw))
        if picked:
            return picked
    raise BindUsageError("need partner_id uuid")


def build_payload(
    store: IdentityStore,
    uid=None,
    bind_key: str | None = None,
    mesh_id: str | None = None,
    now: int | None = None,
) -> dict:
    """JSON-RPC object for `_sync.device_bind`. Never logs secrets."""
    info = store.dinfo()
    did = info.get("did") if isinstance(info.get("did"), str) else ""
    did = (did or "").strip()
    if not did:
        raise BindUsageError("empty identity")
    if is_production_did(did):
        raise BindRefused(f"refusing production DID {production_did()}")
    uid_int, key = resolve_credentials(store, uid=uid, bind_key=bind_key)
    IdentityStore._check_secret_value("bind_key", key)
    IdentityStore._check_secret_value("partner_id", str(uid_int))
    sec = store.secrets()
    token = sec.get("token") if isinstance(sec.get("token"), str) else ""
    token_hex = token_ascii_hex(token)
    model = info.get("model") if isinstance(info.get("model"), str) else ""
    model = (model or "").strip() or DEFAULT_MODEL
    mac = info.get("mac") if isinstance(info.get("mac"), str) else ""
    mac = (mac or "").strip()
    if isinstance(mesh_id, str):
        # Explicit empty stays empty (tests / skip). Non-empty must be a
        # UUID; garbage used to go on the wire as mesh_id.
        mid = mesh_id.strip()
        if mid:
            mid = _as_uuid(mid)
    else:
        mid = _mesh_id()
    params = {
        "uid": uid_int,
        "did": did,
        "model": model,
        "name": _router_name(store, info),
        "bindkey": key,
        "token": token_hex,
        "mac": mac,
        "time": int(time.time() if now is None else now),
        "partner_id": _rpc_partner_id(store, info),
        "mesh_id": mid,
    }
    extras = {
        "fw_ver": _bind_fw_ver(),
        "hw_ver": _BIND_HW_VER,
        "ssid": _BIND_SSID,
        "sn": _bind_sn(store),
        "country": _bind_country(sec),
        "ip": _bind_ip(),
    }
    for key_name, val in extras.items():
        if isinstance(val, str) and val:
            params[key_name] = val
    return {"id": 1, "method": "_sync.device_bind", "params": params}


def rpc_ok(reply: dict | None) -> bool:
    """True for result ok / 0 / [0] / {code:0}. Any other result.code fails."""
    if not isinstance(reply, dict):
        return False
    if reply.get("error"):
        return False
    if "result" not in reply:
        return False
    result = reply.get("result")
    if result == "ok":
        return True
    if type(result) is int and result == 0:
        return True
    if result == [0]:
        return True
    if isinstance(result, dict):
        code = result.get("code")
        return type(code) is int and code == 0
    return False


def persist_bound(store: IdentityStore, bind_key: str, uid: int) -> None:
    """bound=true plus bind_key and partner_id (account uid). One write cycle."""
    store.save_public({
        "bind_key": bind_key,
        "partner_id": str(uid),
        "bound": True,
    })


def _recv_rpc(sock: socket.socket, timeout: float, req_id) -> dict:
    deadline = time.monotonic() + timeout
    buf = b""
    while time.monotonic() < deadline:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        try:
            sock.settimeout(remaining)
            chunk = sock.recv(4096)
        except (socket.timeout, TimeoutError, OSError) as exc:
            if isinstance(exc, (socket.timeout, TimeoutError)):
                break
            raise
        if not chunk:
            break
        buf += chunk
        if len(buf) > _MAX_LINE and b"\n" not in buf:
            raise TimeoutError("bind rpc line too long")
        while b"\n" in buf:
            raw, buf = buf.split(b"\n", 1)
            raw = raw.strip()
            if not raw:
                continue
            try:
                msg = json.loads(raw.decode("utf-8", "replace"))
            except (ValueError, RecursionError):
                continue
            if not isinstance(msg, dict):
                continue
            method = msg.get("method")
            if method in ("_internal.hello", "_internal.helper_ready"):
                continue
            if msg.get("id") == req_id or "result" in msg or "error" in msg:
                return msg
    raise TimeoutError("bind rpc timed out")


def send_bind_rpc(
    payload: dict,
    host: str,
    port: int,
    timeout: float,
    wait_reply: bool = True,
) -> dict:
    """send_line: one JSON line, no `_internal.hello`.

    `wait_reply=False` matches vendor miio_send_line / `ubus send miio_proxy`:
    write and close. miio_client does not answer bind on the helper socket.
    """
    line = json.dumps(payload, separators=(",", ":"), allow_nan=False) + "\n"
    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.sendall(line.encode("utf-8"))
        if not wait_reply:
            return {"id": payload.get("id"), "result": "ok"}
        return _recv_rpc(sock, timeout, payload.get("id"))


def try_bind(
    store: IdentityStore,
    uid=None,
    bind_key: str | None = None,
    mesh_id: str | None = None,
    host: str | None = None,
    port: int | None = None,
    timeout: float = DEFAULT_RPC_TIMEOUT,
    now: int | None = None,
    force: bool = False,
) -> bool:
    """Send bind_v2. Persist bound only on RPC ok. False on transport failure.

    Raises BindUsageError / BindRefused; those leave the store unbound.
    Local bound=true skips unless `force` or env XH_BIND_FORCE: a prior
    rd08/中枢 bind must be rewritten as rp02 RE (mesh_id=CAP DEVICE_ID)
    or App keeps a 盲网关 and the family mesh list stays empty.
    """
    info = store.dinfo()
    did = info.get("did") if isinstance(info.get("did"), str) else ""
    if is_production_did(did or ""):
        log("refusing production DID; store unchanged")
        raise BindRefused(f"refusing production DID {production_did()}")
    force = bool(force) or _env_flag(_FORCE_ENV)
    if info.get("bound") and not force:
        log("already bound; skip")
        return True
    payload = build_payload(
        store, uid=uid, bind_key=bind_key, mesh_id=mesh_id, now=now
    )
    params = payload["params"]
    key = params["bindkey"]
    uid_int = params["uid"]
    if host is None or port is None:
        default_host, default_port = _client_addr()
        host = default_host if host is None else host
        port = default_port if port is None else port
    if is_production_host(host):
        raise BindRefused("refusing production host")
    try:
        # Official RE bind is ubus send / miio_send_line: write one JSON
        # line and close. Waiting on 54322 hangs in helper-hello. Force
        # rebind (rewrite 中枢 → WHC RE) uses that send_line path.
        reply = send_bind_rpc(
            payload, host, int(port), float(timeout), wait_reply=not force
        )
    except (OSError, TimeoutError, ValueError, socket.timeout) as exc:
        log(f"bind rpc failed: {type(exc).__name__}; bound not set")
        return False
    if not rpc_ok(reply):
        log("bind rpc not ok; bound not set")
        return False
    persist_bound(store, key, uid_int)
    log("bound persisted")
    return True


def _store_from_env() -> IdentityStore:
    default = Path("/work/identity/current")
    checkout = Path(__file__).resolve().parents[1] / "identity" / "current"
    raw = _env("IDENTITY_DIR")
    if raw:
        root = usable_root(raw)
        if root is not None:
            return IdentityStore(root)
        log(f"IDENTITY_DIR is not a usable identity store root; using {default}")
    if checkout.is_dir():
        return IdentityStore(checkout)
    return IdentityStore(default)


_HELP_WORDS = ("-h", "--help", "help")
USAGE = """usage: cloud_bind.py   (takes no arguments)
Send bind_v2 JSON-RPC (_sync.device_bind) to local miio_client (127.0.0.1:54322).
Credentials come from XH_BIND_UID / XH_BIND_KEY or identity/current secrets."""


def main(argv: list[str] | None = None) -> int:
    if argv:
        if len(argv) == 1 and argv[0] in _HELP_WORDS:
            try:
                sys.stdout.write(USAGE + "\n")
                sys.stdout.flush()
            except (OSError, ValueError):
                pass
            return 0
        try:
            sys.stderr.write(
                f"cloud_bind.py: unexpected argument {str(argv[0])!r} (this takes none)\n{USAGE}\n"
            )
            sys.stderr.flush()
        except (OSError, ValueError):
            pass
        return 2
    store = _store_from_env()
    try:
        ok = try_bind(store)
    except BindRefused as exc:
        log(str(exc))
        return 3
    except BindUsageError as exc:
        log(str(exc))
        return 2
    except ValueError as exc:
        # identity_store names the field, never the value.
        log(str(exc))
        return 2
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
