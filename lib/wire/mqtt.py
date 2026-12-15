"""Shared MQTT v3.1.1 wire codec and O(N) packet buffer helpers.

Stdlib-only; preserves caller-specific exception semantics via wrappers.
"""
from __future__ import annotations

import socket
import struct
import time

CONNECT = 0x10
CONNACK = 0x20
PUBLISH = 0x30
PUBACK = 0x40
SUBSCRIBE = 0x82
SUBACK = 0x90
UNSUBSCRIBE = 0xA2
UNSUBACK = 0xB0
PINGREQ = 0xC0
PINGRESP = 0xD0
DISCONNECT = 0xE0

DEFAULT_MAX_PACKET = 1024 * 1024
_U16 = struct.Struct("!H")
_PUBACK_HDR = struct.Struct("!BBH")
_U8_U16 = struct.Struct("!BH")
_SINGLE_BYTES = tuple(bytes((i,)) for i in range(256))
_PINGREQ_PKT = bytes((PINGREQ, 0x00))
_PINGRESP_PKT = bytes((PINGRESP, 0x00))
_DISCONNECT_PKT = bytes((DISCONNECT, 0x00))


def encode_remaining_length(length: int, *, max_len: int | None = 268435455) -> bytes:
    """Encode an MQTT variable-length integer (1..4 bytes)."""
    if length < 0 or (max_len is not None and length > max_len):
        raise ValueError("MQTT remaining length out of range")
    if length < 128:
        return _SINGLE_BYTES[length]
    out = bytearray()
    x = length
    while x:
        digit = x & 0x7F
        x >>= 7
        if x:
            digit |= 0x80
        out.append(digit)
    return bytes(out)


def decode_remaining_length(
    buf: bytes | bytearray,
    start: int = 1,
    *,
    max_packet: int | None = None,
    raise_truncated: bool = False,
) -> tuple[int, int] | None:
    """Decode MQTT remaining length; returns ``(value, next_offset)`` or ``None`` if incomplete."""
    end = len(buf)
    if start < end:
        b0 = buf[start]
        if b0 < 0x80:
            if max_packet is not None and b0 > max_packet:
                raise ValueError("MQTT packet too large")
            return b0, start + 1
        if start + 1 < end:
            b1 = buf[start + 1]
            if b1 < 0x80:
                val = (b0 & 0x7F) | ((b1 & 0x7F) << 7)
                if max_packet is not None and val > max_packet:
                    raise ValueError("MQTT packet too large")
                return val, start + 2
    mult = 1
    val = 0
    idx = start
    while True:
        if idx >= end:
            if raise_truncated:
                raise ValueError("truncated MQTT remaining length")
            return None
        b = buf[idx]
        idx += 1
        val += (b & 0x7F) * mult
        if (b & 0x80) == 0:
            if max_packet is not None and val > max_packet:
                raise ValueError("MQTT packet too large")
            return val, idx
        mult *= 128
        if (idx - start) >= 4:
            raise ValueError("malformed MQTT remaining length")


def encode_utf8(text: str) -> bytes:
    """Encode a 2-byte big-endian length-prefixed UTF-8 MQTT string."""
    raw = text.encode("utf-8")
    if len(raw) > 65535:
        raise ValueError("MQTT string exceeds 65535 bytes")
    return _U16.pack(len(raw)) + raw


def build_connect(
    client_id: str,
    *,
    username: str = "",
    password: str = "",
    will_topic: str = "",
    will_payload: bytes = b"offline",
    keepalive: int = 60,
) -> bytes:
    """Build an MQTT v3.1.1 CONNECT packet (CleanSession=1)."""
    if keepalive < 0 or keepalive > 65535:
        raise ValueError("MQTT keepalive out of range")
    flags = 0x02
    payload = bytearray(encode_utf8(client_id))
    if will_topic:
        flags |= 0x04 | 0x20
        payload.extend(encode_utf8(will_topic))
        payload.extend(_U16.pack(len(will_payload)))
        payload.extend(will_payload)
    if username:
        flags |= 0x80
        payload.extend(encode_utf8(username))
    if password:
        flags |= 0x40
        pw_bytes = password.encode("utf-8")
        if len(pw_bytes) > 65535:
            raise ValueError("MQTT password exceeds 65535 bytes")
        payload.extend(_U16.pack(len(pw_bytes)))
        payload.extend(pw_bytes)
    var_hdr = b"\x00\x04MQTT\x04" + _U8_U16.pack(flags, keepalive)
    return b"".join((
        _SINGLE_BYTES[CONNECT],
        encode_remaining_length(len(var_hdr) + len(payload)),
        var_hdr,
        payload,
    ))


def build_publish(topic: str, payload: bytes | bytearray, *, retain: bool = False) -> bytes:
    """Build a QoS-0 MQTT PUBLISH packet."""
    hdr = PUBLISH | (0x01 if retain else 0x00)
    topic_raw = topic.encode("utf-8")
    tlen = len(topic_raw)
    if tlen > 65535:
        raise ValueError("MQTT string exceeds 65535 bytes")
    pay_b = payload if isinstance(payload, (bytes, bytearray)) else bytes(payload)
    rem_b = encode_remaining_length(2 + tlen + len(pay_b))
    return b"".join((_SINGLE_BYTES[hdr], rem_b, _U16.pack(tlen), topic_raw, pay_b))


def build_publish_qos1(
    topic: str,
    packet_id: int,
    payload: bytes | bytearray,
    *,
    retain: bool = False,
    dup: bool = False,
) -> bytes:
    """Build a QoS-1 MQTT PUBLISH packet."""
    hdr = PUBLISH | 0x02 | (0x08 if dup else 0x00) | (0x01 if retain else 0x00)
    topic_raw = topic.encode("utf-8")
    tlen = len(topic_raw)
    if tlen > 65535:
        raise ValueError("MQTT string exceeds 65535 bytes")
    pay_b = payload if isinstance(payload, (bytes, bytearray)) else bytes(payload)
    rem_b = encode_remaining_length(4 + tlen + len(pay_b))
    return b"".join((_SINGLE_BYTES[hdr], rem_b, _U16.pack(tlen), topic_raw, _U16.pack(packet_id & 0xFFFF), pay_b))


def build_connack(return_code: int = 0, session_present: bool = False) -> bytes:
    """Build an MQTT v3.1.1 CONNACK packet."""
    return bytes((CONNACK, 0x02, 0x01 if session_present else 0x00, return_code & 0xFF))


def build_suback(packet_id: int, return_codes: list[int] | tuple[int, ...]) -> bytes:
    """Build an MQTT SUBACK packet."""
    body = _U16.pack(packet_id & 0xFFFF) + bytes(rc & 0xFF for rc in return_codes)
    return b"".join((_SINGLE_BYTES[SUBACK], encode_remaining_length(len(body)), body))


def build_unsuback(packet_id: int) -> bytes:
    """Build an MQTT UNSUBACK packet."""
    return _PUBACK_HDR.pack(UNSUBACK, 0x02, packet_id & 0xFFFF)


def topic_matches(topic_filter: str, topic: str) -> bool:
    """Return True when ``topic`` matches MQTT v3.1.1 subscription ``topic_filter``."""
    if not topic_filter or not topic:
        return False
    if topic_filter == topic:
        return True
    if topic.startswith("$") and topic_filter[0] in ("+", "#"):
        return False
    fparts = topic_filter.split("/")
    tparts = topic.split("/")
    flen = len(fparts)
    tlen = len(tparts)
    for idx, fseg in enumerate(fparts):
        if fseg == "#":
            return idx == flen - 1
        if idx >= tlen:
            return False
        if fseg != "+" and fseg != tparts[idx]:
            return False
    return flen == tlen


def build_subscribe(packet_id: int, topics: str | list[str] | tuple[str, ...], qos: int = 0) -> bytes:
    """Build an MQTT SUBSCRIBE packet for one or more topic filters."""
    topic_list = (topics,) if isinstance(topics, str) else topics
    body = bytearray(_U16.pack(packet_id & 0xFFFF))
    qbyte = qos & 0x03
    for topic in topic_list:
        body.extend(encode_utf8(topic))
        body.append(qbyte)
    return b"".join((_SINGLE_BYTES[SUBSCRIBE], encode_remaining_length(len(body)), body))


def build_unsubscribe(packet_id: int, topics: str | list[str] | tuple[str, ...]) -> bytes:
    """Build an MQTT UNSUBSCRIBE packet for one or more topic filters."""
    topic_list = (topics,) if isinstance(topics, str) else topics
    body = bytearray(_U16.pack(packet_id & 0xFFFF))
    for topic in topic_list:
        body.extend(encode_utf8(topic))
    return b"".join((_SINGLE_BYTES[UNSUBSCRIBE], encode_remaining_length(len(body)), body))


def build_puback(packet_id: int) -> bytes:
    """Build an MQTT PUBACK packet."""
    return _PUBACK_HDR.pack(PUBACK, 0x02, packet_id & 0xFFFF)


def encode_pingreq() -> bytes:
    return _PINGREQ_PKT


def encode_pingresp() -> bytes:
    return _PINGRESP_PKT


def encode_disconnect() -> bytes:
    return _DISCONNECT_PKT


def parse_publish(packet: bytes, *, max_packet: int | None = None) -> tuple[str, bytes]:
    """Decode ``(topic, payload)`` from a full MQTT PUBLISH packet."""
    if not packet or (packet[0] & 0xF0) != PUBLISH:
        raise ValueError("not a PUBLISH packet")
    qos = (packet[0] >> 1) & 0x03
    res = decode_remaining_length(packet, 1, max_packet=max_packet, raise_truncated=True)
    assert res is not None
    remaining, hlen = res
    end = min(len(packet), hlen + remaining)
    if end - hlen < 2:
        raise ValueError("short PUBLISH")
    tlen = _U16.unpack_from(packet, hlen)[0]
    i = hlen + 2 + tlen
    if i > end:
        raise ValueError("short PUBLISH topic")
    topic = packet[hlen + 2 : i].decode("utf-8")
    if qos > 0:
        if i + 2 > end:
            raise ValueError("short PUBLISH packet id")
        i += 2
    return topic, packet[i:end]


def parse_publish_body(header: int, body: bytes) -> tuple[str, int | None, bytes] | None:
    """Decode ``(topic, packet_id, payload)`` from ``(header_byte, body)``."""
    qos = (header >> 1) & 0x03
    if len(body) < 2:
        return None
    topic_len = _U16.unpack_from(body, 0)[0]
    idx = 2 + topic_len
    if idx > len(body):
        return None
    try:
        topic = body[2:idx].decode("utf-8", "replace")
    except Exception:
        return None
    pkt_id: int | None = None
    if qos > 0:
        if len(body) < idx + 2:
            return None
        pkt_id = _U16.unpack_from(body, idx)[0]
        idx += 2
    return topic, pkt_id, body[idx:]


def parse_publish_packet_id(header: int, body: bytes) -> int | None:
    """Return QoS > 0 packet id from a PUBLISH body, or ``None``."""
    qos = (header >> 1) & 0x03
    if qos == 0 or len(body) < 2:
        return None
    topic_len = _U16.unpack_from(body, 0)[0]
    idx = 2 + topic_len
    if len(body) < idx + 2:
        return None
    return _U16.unpack_from(body, idx)[0]


def drain_packets(
    buf: bytearray,
    *,
    max_packet: int = DEFAULT_MAX_PACKET,
    clear_on_error: bool = True,
) -> list[tuple[int, int, bytes]]:
    """Extract all complete ``(pkt_type, flags, body)`` frames from ``buf`` in O(N)."""
    frames: list[tuple[int, int, bytes]] = []
    pos = 0
    end = len(buf)
    while end - pos >= 2:
        first = buf[pos]
        b1 = buf[pos + 1]
        if b1 < 0x80:
            if max_packet is not None and b1 > max_packet:
                if clear_on_error:
                    buf.clear()
                elif pos:
                    del buf[:pos]
                return frames
            rem_len = b1
            hdr_end = pos + 2
        else:
            try:
                res = decode_remaining_length(buf, pos + 1, max_packet=max_packet)
            except ValueError:
                if clear_on_error:
                    buf.clear()
                elif pos:
                    del buf[:pos]
                return frames
            if res is None:
                break
            rem_len, hdr_end = res
        total = hdr_end + rem_len
        if end < total:
            break
        frames.append(((first >> 4) & 0x0F, first & 0x0F, bytes(buf[hdr_end:total])))
        pos = total
    if pos:
        if pos == end:
            buf.clear()
        else:
            del buf[:pos]
    return frames


def pop_buffered_packet(
    buf: bytearray,
    *,
    max_packet: int = DEFAULT_MAX_PACKET,
) -> bytes | None:
    """Pop one full raw MQTT packet from ``buf`` if available."""
    n = len(buf)
    if n < 2:
        return None
    res = decode_remaining_length(buf, 1, max_packet=max_packet)
    if res is None:
        return None
    rem_len, hdr_end = res
    total = hdr_end + rem_len
    if n < total:
        return None
    pkt = bytes(buf[:total])
    if total == n:
        buf.clear()
    else:
        del buf[:total]
    return pkt


def read_packet_buffered(
    sock,
    buf: bytearray,
    *,
    idle: bool = False,
    timeout: float = 15.0,
    stream_timeout: float | None = None,
    max_packet: int = DEFAULT_MAX_PACKET,
    recv_chunk: int = 8192,
) -> bytes | None:
    """Read one full raw MQTT packet using ``buf`` to avoid 1-byte ``recv`` syscalls."""
    pkt = pop_buffered_packet(buf, max_packet=max_packet)
    if pkt is not None:
        return pkt

    switched = False
    prev_timeout = None
    get_to = getattr(sock, "gettimeout", None)
    deadline: float | None = None
    try:
        while True:
            if deadline is not None and time.monotonic() > deadline:
                raise TimeoutError("mqtt: packet deadline exceeded")
            try:
                chunk = sock.recv(recv_chunk)
            except (socket.timeout, TimeoutError):
                if idle and not buf:
                    return None
                raise
            if not chunk:
                raise ConnectionError("EOF" if not buf else "mqtt: truncated packet")
            buf.extend(chunk)
            if deadline is None:
                deadline = time.monotonic() + max(1.0, float(stream_timeout or timeout))
                if stream_timeout is not None:
                    prev_timeout = get_to() if callable(get_to) else None
                    if prev_timeout is not None and prev_timeout < stream_timeout:
                        sock.settimeout(stream_timeout)
                        switched = True
            pkt = pop_buffered_packet(buf, max_packet=max_packet)
            if pkt is not None:
                return pkt
    finally:
        if switched:
            try:
                sock.settimeout(prev_timeout)
            except OSError:
                pass


def _recv_exact(sock, n: int) -> bytes:
    out = bytearray()
    while len(out) < n:
        chunk = sock.recv(n - len(out))
        if not chunk:
            raise ConnectionError("EOF")
        out.extend(chunk)
    return bytes(out)


def read_packet_parts_unbuffered(
    sock,
    *,
    idle: bool = False,
    timeout: float = 15.0,
    stream_timeout: float | None = None,
    max_packet: int = DEFAULT_MAX_PACKET,
) -> tuple[int, bytes]:
    """Read one MQTT packet without lookahead buffering; returns ``(first_byte, body)``."""
    first, _rl, body = _read_packet_raw_unbuffered(
        sock,
        idle=idle,
        timeout=timeout,
        stream_timeout=stream_timeout,
        max_packet=max_packet,
    )
    return first, body


def read_packet_unbuffered(
    sock,
    *,
    idle: bool = False,
    timeout: float = 15.0,
    stream_timeout: float | None = None,
    max_packet: int = DEFAULT_MAX_PACKET,
) -> bytes | None:
    """Read one raw MQTT packet without lookahead buffering; ``idle=True`` returns ``None`` on timeout before byte 1."""
    try:
        first, rl, body = _read_packet_raw_unbuffered(
            sock,
            idle=idle,
            timeout=timeout,
            stream_timeout=stream_timeout,
            max_packet=max_packet,
            return_none_on_idle=idle,
        )
    except _IdleTimeout:
        return None
    return bytes([first]) + rl + body


class _IdleTimeout(Exception):
    pass


def _read_packet_raw_unbuffered(
    sock,
    *,
    idle: bool = False,
    timeout: float = 15.0,
    stream_timeout: float | None = None,
    max_packet: int = DEFAULT_MAX_PACKET,
    return_none_on_idle: bool = False,
) -> tuple[int, bytes, bytes]:
    try:
        first_b = _recv_exact(sock, 1)
    except (socket.timeout, TimeoutError):
        if return_none_on_idle:
            raise _IdleTimeout from None
        raise
    first = first_b[0]
    get_to = getattr(sock, "gettimeout", None)
    prev_timeout = get_to() if callable(get_to) else None
    switched = stream_timeout is not None and prev_timeout is not None and prev_timeout < stream_timeout
    deadline = time.monotonic() + max(1.0, float(timeout))
    try:
        if switched:
            sock.settimeout(stream_timeout)
        multiplier = 1
        remaining = 0
        rl = bytearray()
        for _ in range(4):
            if time.monotonic() > deadline:
                raise TimeoutError("mqtt: packet header deadline exceeded")
            encoded = _recv_exact(sock, 1)[0]
            rl.append(encoded)
            remaining += (encoded & 0x7F) * multiplier
            if (encoded & 0x80) == 0:
                break
            multiplier *= 128
        else:
            raise ValueError("malformed MQTT remaining length")
        if remaining > max_packet:
            raise ValueError(f"MQTT packet too large ({remaining} bytes)")
        body = bytearray()
        while len(body) < remaining:
            if time.monotonic() > deadline:
                raise TimeoutError("mqtt: packet body deadline exceeded")
            chunk = sock.recv(remaining - len(body))
            if not chunk:
                raise ConnectionError("EOF")
            body.extend(chunk)
        return first, bytes(rl), bytes(body)
    finally:
        if switched:
            try:
                sock.settimeout(prev_timeout)
            except OSError:
                pass
