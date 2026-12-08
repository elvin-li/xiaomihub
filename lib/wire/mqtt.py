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
PINGREQ = 0xC0
PINGRESP = 0xD0
DISCONNECT = 0xE0

DEFAULT_MAX_PACKET = 1024 * 1024
_U16 = struct.Struct("!H")


def encode_remaining_length(length: int, *, max_len: int | None = 268435455) -> bytes:
    """Encode an MQTT variable-length integer (1..4 bytes)."""
    if length < 0 or (max_len is not None and length > max_len):
        raise ValueError("MQTT remaining length out of range")
    out = bytearray()
    x = length
    while True:
        digit = x % 128
        x //= 128
        if x > 0:
            digit |= 0x80
        out.append(digit)
        if x == 0:
            break
    return bytes(out)


def decode_remaining_length(
    buf: bytes | bytearray,
    start: int = 1,
    *,
    max_packet: int | None = None,
    raise_truncated: bool = False,
) -> tuple[int, int] | None:
    """Decode MQTT remaining length; returns ``(value, next_offset)`` or ``None`` if incomplete."""
    mult = 1
    val = 0
    idx = start
    end = len(buf)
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
        payload.extend(struct.pack("!H", len(will_payload)) + will_payload)
    if username:
        flags |= 0x80
        payload.extend(encode_utf8(username))
    if password:
        flags |= 0x40
        pw_bytes = password.encode("utf-8")
        if len(pw_bytes) > 65535:
            raise ValueError("MQTT password exceeds 65535 bytes")
        payload.extend(struct.pack("!H", len(pw_bytes)) + pw_bytes)
    var_hdr = b"\x00\x04MQTT\x04" + bytes([flags]) + struct.pack("!H", keepalive)
    body = var_hdr + bytes(payload)
    return bytes([CONNECT]) + encode_remaining_length(len(body)) + body


def build_publish(topic: str, payload: bytes | bytearray, *, retain: bool = False) -> bytes:
    """Build a QoS-0 MQTT PUBLISH packet."""
    hdr = PUBLISH | (0x01 if retain else 0x00)
    topic_b = encode_utf8(topic)
    pay_b = payload if isinstance(payload, bytes) else bytes(payload)
    rem_b = encode_remaining_length(len(topic_b) + len(pay_b))
    return b"".join((bytes((hdr,)), rem_b, topic_b, pay_b))


def build_subscribe(packet_id: int, topics: str | list[str] | tuple[str, ...], qos: int = 0) -> bytes:
    """Build an MQTT SUBSCRIBE packet for one or more topic filters."""
    topic_list = [topics] if isinstance(topics, str) else list(topics)
    body = bytearray(struct.pack("!H", packet_id & 0xFFFF))
    qbyte = qos & 0x03
    for topic in topic_list:
        body.extend(encode_utf8(topic))
        body.append(qbyte)
    return bytes([SUBSCRIBE]) + encode_remaining_length(len(body)) + bytes(body)


def build_puback(packet_id: int) -> bytes:
    """Build an MQTT PUBACK packet."""
    return bytes([PUBACK, 0x02]) + struct.pack("!H", packet_id & 0xFFFF)


def encode_pingreq() -> bytes:
    return bytes([PINGREQ, 0x00])


def encode_disconnect() -> bytes:
    return bytes([DISCONNECT, 0x00])


def parse_publish(packet: bytes, *, max_packet: int | None = None) -> tuple[str, bytes]:
    """Decode ``(topic, payload)`` from a full MQTT PUBLISH packet."""
    if not packet or (packet[0] & 0xF0) != PUBLISH:
        raise ValueError("not a PUBLISH packet")
    qos = (packet[0] >> 1) & 0x03
    res = decode_remaining_length(packet, 1, max_packet=max_packet, raise_truncated=True)
    assert res is not None
    remaining, hlen = res
    buf = packet[hlen : hlen + remaining]
    if len(buf) < 2:
        raise ValueError("short PUBLISH")
    tlen = struct.unpack("!H", buf[:2])[0]
    if 2 + tlen > len(buf):
        raise ValueError("short PUBLISH topic")
    topic = buf[2 : 2 + tlen].decode("utf-8")
    i = 2 + tlen
    if qos > 0:
        if i + 2 > len(buf):
            raise ValueError("short PUBLISH packet id")
        i += 2
    return topic, buf[i:]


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
    topic_len = struct.unpack("!H", body[:2])[0]
    idx = 2 + topic_len
    if len(body) < idx + 2:
        return None
    return struct.unpack("!H", body[idx : idx + 2])[0]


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
        del buf[:pos]
    return frames


def pop_buffered_packet(
    buf: bytearray,
    *,
    max_packet: int = DEFAULT_MAX_PACKET,
) -> bytes | None:
    """Pop one full raw MQTT packet from ``buf`` if available."""
    if len(buf) < 2:
        return None
    res = decode_remaining_length(buf, 1, max_packet=max_packet)
    if res is None:
        return None
    rem_len, hdr_end = res
    total = hdr_end + rem_len
    if len(buf) < total:
        return None
    pkt = bytes(buf[:total])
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
