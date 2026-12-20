"""Local MIPS IPC helper to retrieve the live Geek UI 6-digit passcode."""
from __future__ import annotations

import contextlib
import json
import os
import re
import secrets
import socket
import stat
import sys
import time
from pathlib import Path

_FILE_ROOT = Path(__file__).resolve().parents[2]
_LIB = Path(__file__).resolve().parents[1]
for _p in (_FILE_ROOT, _LIB):
    if str(_p) not in sys.path:
        sys.path.insert(0, str(_p))

from wire import mqtt as mqtt_wire
from wire.mips import pack_mips_message, unpack_mips_message

_PASSCODE_RE = re.compile(r"^\d{6}$")
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")
_NOT_READY_MSG = "极客版服务未就绪（需加载官方中枢包并处于主中枢角色）"


def _is_real_path(path: Path) -> bool:
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return not stat.S_ISLNK(st.st_mode)


def _resolve_mosquitto_sock(rootfs: Path | str | None) -> Path | None:
    cands: list[Path] = []
    if rootfs is not None:
        cands.append(Path(rootfs) / "tmp" / "mosquitto.sock")
    env_r = (os.environ.get("XH_MIOT_ROOTFS") or "").strip()
    if env_r:
        cands.append(Path(env_r) / "tmp" / "mosquitto.sock")
    cands.append(Path("/opt/miot_rootfs/tmp/mosquitto.sock"))
    for p in cands:
        if _is_real_path(p):
            return p
    return None


def _connect_broker(rootfs: Path | str | None, tcp_endpoint: tuple[str, int] | None, timeout: float):
    sock_path = _resolve_mosquitto_sock(rootfs)
    if sock_path is not None and hasattr(socket, "AF_UNIX"):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(timeout)
        s.connect(str(sock_path))
        return s
    if tcp_endpoint is None:
        raise OSError("mosquitto socket unavailable")
    return socket.create_connection(tcp_endpoint, timeout=timeout)


def _extract_passcode_payload(raw_payload: bytes) -> tuple[str, str] | None:
    try:
        doc = json.loads(raw_payload.decode("utf-8", "replace"))
    except ValueError:
        return None
    if not isinstance(doc, dict):
        return None
    target = doc.get("result") if isinstance(doc.get("result"), dict) else doc
    if not isinstance(target, dict):
        return None
    code = str(target.get("passcode") or "").strip()
    if not _PASSCODE_RE.fullmatch(code):
        return None
    url = _CTRL_RE.sub("", str(target.get("url") or "")).strip()[:256]
    return code, url


def request_geek_passcode(
    *,
    rootfs: Path | None = None,
    tcp_endpoint: tuple[str, int] | None = ("127.0.0.1", 8884),
    timeout: float = 2.5,
) -> dict:
    """Query local ``autoWebConfig_service`` via MIPS for the 6-digit Geek UI passcode."""
    reply_nonce = secrets.token_hex(16)
    reply_topic = f"local/xh_passcode_{reply_nonce}/rpcReply"
    cid = f"xh_geek_{os.getpid()}_{secrets.token_hex(3)}"
    req1 = int(time.monotonic() * 1000) & 0x7FFFFFFF or 1001
    req2 = (req1 + 1) & 0x7FFFFFFF or 1002
    sock = None
    to = max(0.3, float(timeout))
    try:
        sock = _connect_broker(rootfs, tcp_endpoint, to)
        sock.sendall(mqtt_wire.build_connect(cid, keepalive=15))

        buf = bytearray()
        # 1) Wait for CONNACK (pkt_type == 2)
        pkt = mqtt_wire.read_packet_buffered(sock, buf, timeout=timeout)
        if not pkt or ((pkt[0] >> 4) & 0x0F) != 2 or len(pkt) < 4 or pkt[3] != 0:
            return {"code": 503, "error": _NOT_READY_MSG}

        # 2) SUBSCRIBE to unique reply_topic and wait for SUBACK (pkt_type == 9)
        sock.sendall(mqtt_wire.build_subscribe(1, reply_topic, qos=0))
        deadline = time.monotonic() + to
        while time.monotonic() < deadline:
            rem = max(0.1, deadline - time.monotonic())
            sock.settimeout(rem)
            pkt = mqtt_wire.read_packet_buffered(sock, buf, timeout=rem)
            if pkt and ((pkt[0] >> 4) & 0x0F) == 9:
                if len(pkt) != 5 or pkt[1] != 3 or int.from_bytes(pkt[2:4], "big") != 1 or pkt[4] not in (0x00, 0x01):
                    return {"code": 503, "error": _NOT_READY_MSG}
                break
        else:
            return {"code": 503, "error": _NOT_READY_MSG}

        # 3) Query native autoWebConfig local topic + fallback OT rpcDown topic
        sock.sendall(
            mqtt_wire.build_publish(
                "local/autoWebConfig/getCentralLinkInfo",
                pack_mips_message(req1, "{}", reply_topic=reply_topic),
            )
        )
        sock.sendall(
            mqtt_wire.build_publish(
                "local/ot/rpcDown/miIO.get_central_link_passcode",
                pack_mips_message(
                    req2,
                    json.dumps({"id": req2, "method": "miIO.get_central_link_passcode", "params": {}}),
                    reply_topic=reply_topic,
                ),
            )
        )

        # 4) Await matching PUBLISH reply
        while time.monotonic() < deadline:
            rem = max(0.05, deadline - time.monotonic())
            sock.settimeout(rem)
            pkt = mqtt_wire.read_packet_buffered(sock, buf, timeout=rem)
            if not pkt or ((pkt[0] >> 4) & 0x0F) != 3:
                continue
            topic, payload = mqtt_wire.parse_publish(pkt)
            if topic != reply_topic:
                continue
            msg = unpack_mips_message(payload)
            if msg is None or msg.msg_id not in (req1, req2):
                continue
            parsed = _extract_passcode_payload(msg.payload)
            if parsed is not None:
                passcode, url = parsed
                return {"code": 0, "passcode": passcode, "url": url}
        return {"code": 503, "error": _NOT_READY_MSG}
    except (OSError, TimeoutError, ValueError, ConnectionError):
        return {"code": 503, "error": _NOT_READY_MSG}
    finally:
        if sock is not None:
            with contextlib.suppress(OSError):
                sock.sendall(mqtt_wire.encode_disconnect())
            with contextlib.suppress(OSError):
                sock.close()
