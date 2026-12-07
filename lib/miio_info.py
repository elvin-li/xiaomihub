"""Pure miIO.info payload. No UDP bind; tests can import this without 54321.

Everything here is App-visible: advertise_ip() is fed straight to
socket.inet_aton() for the mDNS A record, and info_result() is the miIO.info
body. Both are therefore strict about what they accept from the environment
and from the identity store: a hand-edited hub.yaml or a stray env var must
degrade to a safe default instead of crashing the responder or publishing a
malformed record. The device token is never part of the reply.
"""
from __future__ import annotations

import math
import os
import re
import socket

from hubconf import _sections as _hubconf_sections, get

_HUBCONF_GET = get

DEFAULT_FW_VER = "1.1.96"
DEFAULT_GW = "192.168.1.202"
# "this box has no default route to report", the one gw value that names no
# host. info_result() keeps it verbatim (see the _ipv4 note there), so it is
# what production_gateway() answers when hub.yaml names no gateway.
NO_GATEWAY = "0.0.0.0"
# Last-resort LAN address if env and hub.yaml local.host are both unset.
# Advertise on the Mac primary; an extra alias is not required.
DEFAULT_ADVERTISE_IP = "192.168.1.206"
# OrbStack Linux VM address on 192.168.139.0/24. App/CAP-visible replies must
# never carry it; treat like 0.0.0.0 (skip, do not publish).
ORBSTACK_VM_IP = "192.168.139.2"

# fw_ver is echoed into the miIO.info JSON and into the mDNS TXT record; keep
# it to a charset that cannot break out of either. Matched with fullmatch():
# Python's `$` also matches just before a newline that ends the string, so
# `.match()` read "1.1.96\n" as a legal version. Both callers happen to strip
# first, which is why nothing shipped broken here, but a charset that exists to
# exclude whitespace must not be checked in a way that admits one character of
# it — lib/identity_store.py _uci_safe() is where this did ship broken.
_FW_VER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+\-]{0,31}$")
# Every character that ends a line for python, not only the C0 block: these
# fields reach a log line as well as the App-visible reply, and \x85, \u2028
# and \u2029 break one the same way \n does. The rest of C1 goes with them;
# nothing legitimate in a did/model/mac is in \x80-\x9f. Same set as
# luci/luci_shim.py _LOG_CTRL_RE and lan/miio_lan.py _CTRL_RE.
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")
# did / model / mac are short identifiers; identity_store already caps public
# values at 256 chars, so this only bounds a hand-edited dinfo.json.
_MAX_FIELD = 128
# The same bound on the one reply field that comes from the packet rather than
# from config: a correlation id. See message_id() for why the length and not
# only the type has to be checked.
MAX_ID_CHARS = _MAX_FIELD


def firmware_ver() -> str:
    """RD08 ROM version. Never hub.yaml local.priority (mesh election)."""
    val = (os.environ.get("MIIO_FW_VER") or "").strip()
    return val if _FW_VER_RE.fullmatch(val) else DEFAULT_FW_VER


def _ipv4(value) -> str:
    """Canonical dotted-quad for `value`, or "" when it is not one.

    Leading zeros are normalized rather than trusted: inet_aton() reads
    "010.1.1.1" as octal, so "192.168.001.206" must not become a second,
    different address. Only ASCII digits count — str.isdigit() is also true
    for non-ASCII digits that int() happily parses.
    """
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
    return ".".join(str(num) for num in octets)


def _advertisable(value) -> str:
    """Canonical unicast IPv4 the App could dial back, or "".

    Rejects 0.0.0.0/8 (unspecified), everything from 224.0.0.0 up
    (multicast, reserved, 255.255.255.255), the OrbStack VM address,
    and the live CAP 192.168.1.202: none of those is an address this
    sidecar may publish as its own. DID 0002 claiming 202 is 主.
    """
    ip = _ipv4(value)
    if not ip or ip == ORBSTACK_VM_IP or ip == DEFAULT_GW:
        return ""
    first = int(ip.split(".", 1)[0])
    if first == 0 or first >= 224:
        return ""
    try:
        from identity_store import is_production_host

        if is_production_host(ip):
            return ""
    except Exception:
        pass
    return ip


def _probe_ip() -> str:
    """Source address the kernel would pick for a LAN send.

    Connecting a UDP socket only sets the default peer; no packet leaves the
    host, so this stays usable on an offline box.
    """
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    except OSError:
        return ""
    try:
        sock.connect(("192.0.2.1", 1))
        return str(sock.getsockname()[0] or "")
    except (OSError, IndexError, TypeError):
        return ""
    finally:
        sock.close()


def advertise_ip() -> str:
    """LAN address the App should use. Always a canonical unicast dotted-quad.

    Env MIIO_ADVERTISE_IP / MDNS_IP win when set; otherwise hub.yaml
    local.host (Mac primary .206). An extra alias is not required. Any source
    that is not a usable unicast IPv4 is skipped, so a typo in one of them
    falls through to the next instead of reaching inet_aton().
    """
    for key in ("MIIO_ADVERTISE_IP", "MDNS_IP"):
        ip = _advertisable(os.environ.get(key))
        if ip:
            return ip
    ip = _advertisable(get("local.host"))
    if ip:
        return ip
    # Never publish _probe_ip(). This runs per miio hello and on the shim's
    # unauthenticated topo route; the kernel source address is whatever NIC
    # has a default route — Docker 172.x, OrbStack 192.168.139.2, a VPN —
    # not the Mac LAN the App can dial. DEFAULT_ADVERTISE_IP is the pin.
    # Written as `for candidate in (get("local.host"), _probe_ip())` it was
    # also a tuple literal, so the probe ran on every call even though
    # hub.yaml had already answered.
    return DEFAULT_ADVERTISE_IP


def _gw_from_raw(raw: object) -> str:
    text = raw.strip() if isinstance(raw, str) else ""
    if not text:
        return NO_GATEWAY
    return _ipv4(text) or NO_GATEWAY


def production_gateway() -> str:
    """netif.gw for miIO.info: production.host, or 0.0.0.0 for no gateway.

    `get("production.host") or DEFAULT_GW` in lan/miio_lan.py passed no
    default to get(), so `production.host:` written with no value read exactly
    like a hub.yaml that never mentioned the key — and this responder put
    192.168.1.202, the live CAP, into an App-visible reply as the LAN gateway
    out of a config that had stopped naming one. That is the publishing half
    of what lib/device_list.py _production_host() and lib/miio_discover.py
    production_target() were fixed for on the dialling side: every reader that
    acts on this key refuses a blank one, and this is the reader that hands it
    to the App.

    An absent key still resolves to the documented default, here as everywhere
    else: a hub.yaml with no production section is a broken install, not a
    declaration that there is no gateway.

    Anything present that is not a dotted quad is NO_GATEWAY too, not
    DEFAULT_GW. netif.gw is an IPv4 field, so a hostname (legal for the probe
    targets that read this key) has no rendering here — and answering with the
    CAP's address because hub.yaml named something else is the same address
    nobody wrote, which is why lib/miio_discover.py drops a refused host
    rather than substituting for it. info_result() still applies DEFAULT_GW to
    a `gw` from anywhere else; this function never hands it one to fold.
    """
    return _gw_from_raw(get("production.host", DEFAULT_GW))


def info_config() -> tuple[str, str, str]:
    """Return `(firmware_ver, advertise_ip, production_gateway)` with at most one hub.yaml read."""
    fw = firmware_ver()
    if get is not _HUBCONF_GET:
        return fw, advertise_ip(), production_gateway()
    adv = ""
    for key in ("MIIO_ADVERTISE_IP", "MDNS_IP"):
        adv = _advertisable(os.environ.get(key))
        if adv:
            break
    sections = _hubconf_sections()
    if not adv:
        local_sec = sections.get("local")
        local_host = local_sec.get("host", "") if isinstance(local_sec, dict) else ""
        adv = _advertisable(local_host) or DEFAULT_ADVERTISE_IP
    prod_sec = sections.get("production")
    if isinstance(prod_sec, dict) and "host" in prod_sec:
        raw_gw = prod_sec["host"]
    else:
        raw_gw = DEFAULT_GW
    return fw, adv, _gw_from_raw(raw_gw)


def _field(value) -> str:
    """One-line printable identifier for the App-visible reply, or "".

    Control characters are dropped rather than escaped so a hand-edited
    dinfo.json cannot inject a newline into anything that later formats the
    reply; non-scalar values become "".
    """
    if isinstance(value, str):
        text = value
    elif isinstance(value, int) and not isinstance(value, bool):
        text = str(value)
    else:
        return ""
    return _CTRL_RE.sub("", text).strip()[:_MAX_FIELD]


def message_id(mid):
    """`mid` when it can be echoed as standard JSON, else the documented 1.

    Every other field of the reply below is checked before it goes out — did,
    model and mac through _field(), fw_ver against _FW_VER_RE, localIp through
    _advertisable(), gw through _ipv4(). `mid` was the exception, and it is the
    only one of them that does not come from hub.yaml or the identity store:
    lan/miio_lan.py takes it straight off the request with `req.get("id", 1)`.

    json.loads accepts `Infinity`, `-Infinity` and `NaN` as extensions (RFC
    8259 §6 has no such literals), so a request whose id is one of them was
    echoed into the reply and json.dumps wrote the same token back out. The
    body the responder then encrypted was not JSON at all, so the App could not
    read *any* of it — not the field it asked for, not the netif block — where a
    reply carrying the default id would have been answered. This is the same
    "a value JSON can carry that the thing downstream cannot" case as the
    surrogate lib/jsonout.py _encode() and lib/device_list.py _dump_snapshot()
    handle, one layer up.

    A container is refused for the same reason and one more: `{"id":[Infinity]}`
    hides the same token a level down, and a correlation id is a scalar — there
    is nothing for a caller to correlate a list against.

    A str is kept because the id is echoed, not interpreted, and a client that
    labels its requests with one gets its own label back — but only up to
    MAX_ID_CHARS of it, because length is the other thing about this field that
    the sentence at the top of this docstring was not true of.

    Every bounded field above is bounded to keep the reply small, and this one
    was not bounded at all, on the one path where the reply's size is chosen by
    whoever sent the request and the reply's *destination* is a UDP source
    address that costs nothing to forge. lan/miio_lan.py reads a datagram with
    `recvfrom(4096)`, so the request is capped — but json.dumps re-encodes a
    non-ascii character as `\\uXXXX`, and an astral one as a 12-byte surrogate
    pair, so 4052 request bytes of U+1F600 came back as 12343 bytes: 3.01x the
    datagram, aimed wherever the sender said it came from. Bounding the field
    puts the reply back at its ~186-byte baseline whatever the request says.

    Reachable by any peer on the segment rather than only by a bound App:
    hello_checksum() hands the token to anyone who sends a 32-byte hello while
    the store holds an unbound identity ("factory devices leak the token here"),
    and the token is the whole of what the encrypted path checks.

    An over-long id falls back to the documented 1 rather than being truncated,
    for the reason the paragraph above gives about `Infinity`: a prefix of a
    correlation id correlates no better than the default does, and this
    function's contract is already "the id, or the documented 1".

    Public, because miIO.info is not the only reply that echoes this field.
    handle_command() in lan/miio_lan.py answers get_properties, miIO.ota,
    miIO.config_router, set_properties and every method it does not know with
    `{"id": mid, ...}` built by hand, so the guard only covered one of five
    reply paths out of one `req.get("id", 1)`: a request whose id was
    `Infinity` still came back as `{"id":Infinity,"result":["ok"]}`, which is
    the line ot/mock_ot.py encodes with allow_nan=False to avoid — there, too,
    because the id is the peer's. Applying it once where the id is read is what
    makes the invariant the reply builder's rather than each branch's.
    Idempotent, so info_result() re-applying it changes nothing.
    """
    if isinstance(mid, str):
        return mid if len(mid) <= MAX_ID_CHARS else 1
    if isinstance(mid, int):  # bool included: `true` is valid JSON to echo.
        return mid
    if isinstance(mid, float) and math.isfinite(mid):
        return mid
    return 1


def info_result(info: dict, fw_ver: str, local_ip: str, gw: str, mid=1) -> dict:
    """Encrypted miIO.info body. Does not include the device token."""
    src = info if isinstance(info, dict) else {}
    ip = _advertisable(local_ip) or advertise_ip()
    # gw 0.0.0.0 is a legitimate "no default route" marker, so _ipv4 not
    # _advertisable; anything that is not a dotted-quad falls back.
    gateway = _ipv4(gw) or DEFAULT_GW
    ver = fw_ver if isinstance(fw_ver, str) and _FW_VER_RE.fullmatch(fw_ver.strip()) else DEFAULT_FW_VER
    return {
        "id": message_id(mid),
        "result": {
            "did": _field(src.get("did")),
            "model": _field(src.get("model")) or "xiaomi.router.rd08",
            "mac": _field(src.get("mac")),
            # Always empty: the token is the bind secret and stays in the store.
            "token": "",
            "fw_ver": ver.strip(),
            "hw_ver": "Linux",
            "life": 0,
            "netif": {
                "localIp": ip,
                "mask": "255.255.255.0",
                "gw": gateway,
            },
        },
    }
