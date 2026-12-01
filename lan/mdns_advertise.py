#!/usr/bin/env python3
"""Advertise this box over mDNS (stdlib only).

Gated by hub.yaml lan_plane.{enabled,mdns_miot_central,miwifi_discovery}.
While every relevant gate is closed the process answers nothing and joins no
multicast group: it prints why and idles, so the unit can stay in compose
without touching the LAN.

_miot-central (lan_plane.mdns_miot_central; mesh RE does not suppress this):
  PTR  _miot-central._tcp.local        -> <instance>._miot-central._tcp.local
  SRV  <instance>._miot-central._tcp   -> live 中枢 hostname : mqtt_lan_port
                                         (备: production.mdns_host / XiaoQiang;
                                          主 only if lan_plane.allow_primary)
  TXT  one RFC 6763 string profile=<std base64 of a 23-byte vendor blob>
  A    xiaomihub-local.local           -> advertise IP
  never A for production.mdns_host (XiaoQiang): that A belongs to the 中枢;
  publishing A XiaoQiang.local -> this box stole family MQTT.

The instance is the vendor spelling xiaomi-gateway-hub1-<last 4 DID digits>
from identity/current (spare 200000002 -> xiaomi-gateway-hub1-0002). Env
MDNS_INSTANCE still wins when it is a legal label that is not production's.
hub.yaml lan_plane.mdns_instance and xiaomihub-local are fallbacks for a
box with no publishable DID. Production DID 100000001 / instance
xiaomi-gateway-hub1-0001 are never published.

MiWiFi hostname (lan_plane.miwifi_discovery; not XiaoQiang.local):
  A    MiWiFi-{HW}-srv.local           -> advertise IP
  HW token is the last dotted segment of the identity model
  (xiaomi.router.rd08 -> RD08). Override: env MIWIFI_HOSTNAME or
  lan_plane.miwifi_hostname. Local DID/MAC only — never production 202.

The collision guard covers the instance label and not the host names, and
that is a limit rather than a decision worth copying. instance_name() can
refuse a candidate that folds onto the live CAP's _miot-central instance
because hub.yaml names that instance (production.mdns_instance, with
DEFAULT_PRODUCTION_INSTANCE behind it), so there is a value to compare
against. There is no equivalent for a *host*: the three A-record owners here
— host_name() from MDNS_HOST, miwifi_hostname() from MIWIFI_HOSTNAME or
lan_plane.miwifi_hostname, and the MiWiFi-{HW}-srv default derived from the
identity model — are compared against nothing, and hub.yaml holds no
production hostname to compare them with (production.host is an address).

So an operator who points MDNS_HOST or lan_plane.miwifi_hostname at a name
the gateway already answers for publishes a second A record for it, and a
client that resolves it gets whichever answer arrives first. That is the same
shadowing instance_name() refuses, on a record type where this module cannot
tell that it is happening. Writing the guard would mean inventing the
production hostname in this repo — a value nobody here has measured — and a
wrong one either refuses a legal name or blesses a colliding one, so it is
recorded here instead of guessed at. MdnsCollisionGuardScopeTests in
lib/test_mdns_advertise.py pins which of the two is guarded.

Everything published here comes from the environment, hub.yaml or
identity/current — all three are hand-editable — and lands either in a wire
record or in socket.inet_aton(). So each input is validated at the point it is
read instead of trusted: an address is a canonical unicast dotted quad or it is
not published (no octal-ambiguous "192.168.001.206", which inet_aton() reads as
a different host), a name is one sanitized DNS label, a port fits u16, and a TXT
string is bounded and control-character free. A bad value degrades to the safe
default and is logged; it never raises out of the advertiser.

XH_OFFLINE=1 / XH_MDNS_ADVERTISE_OFFLINE=1 pin the process quiet the same way
the gates do: no multicast join, no announcement, no answer.

Answers are rate-limited per record (RFC 6762 §6, see RecordRateLimit) and
the per-query log lines go through a bounded logger. Everything arriving on
224.0.0.251 is unauthenticated, and an answer goes to the group rather than
to the querier, so without the limit one peer looping queries costs every
listener on the segment a packet each time — and costs this container a log
line each time.

The record table is built once, but the TXT record is not: the profile blob
embeds DID and LAN MAC from identity/current, which changes under a running
process — the identity panel writes a new DID. refresh_txt() re-reads it
when the store's stat() moves and announces the change (RFC 6762 §8.4).
"""
from __future__ import annotations

import base64
import fcntl
import ipaddress
import os
import re
import signal
import socket
import stat
import struct
import sys
import threading
import time
from pathlib import Path

def _env_dir(name: str) -> str:
    """One path-valued environment variable, or "" when it names nothing.

    `.get(name, default)` does not fall back for a set-but-blank value, and
    Path("") is Path("."), so `XIAOMIHUB_ROOT=` made ROOT/lib a relative
    "lib" and this worker unimportable from any directory but the checkout.
    lan/run.py imports both LAN workers in one try block, so that was the
    whole LAN plane exiting 1 in a crash loop. See luci/luci_shim.py
    _env_dir() for the rest, and lib/mesh_role.py repo_root() for the reading
    this matches.
    """
    return (os.environ.get(name) or "").strip()


def emit(write, stream=None):
    """Stand-in for loglimit.emit(), replaced by the real one below.

    This module has to be able to log before it can import anything: log() is
    what the sys.path block underneath reports a bad XIAOMIHUB_LIB with, and
    loglimit lives on the path that block is still assembling. So the name is
    bound to a passthrough first and rebound by the `from loglimit import`
    once there is a path to import it from.

    Same signature and the same absorption as the real one, both directions:
    the one line this version exists to carry is a startup failure being
    reported, which is the worst possible line to lose to a second failure.
    It differs only in the part that cannot matter yet -- nothing running
    before that import is on a daemon thread, so there is no finalisation race
    to serialise against, and no stream to silence for a flush that is a whole
    startup away.
    """
    if stream is not None and not hasattr(stream, "write"):
        return False
    try:
        write()
    except (OSError, ValueError):
        return False
    return True


def log(msg: str) -> None:
    # Through emit(), for both of the things this write can do to the process
    # it does not own: a daemon thread inside it when the interpreter finalises
    # is a SIGABRT rather than an exit status (lan/run.py runs this worker's
    # main() as one), and a sink whose reader has gone away is a
    # BrokenPipeError out of a log line, which used to end the worker -- and
    # with it, through _supervise(), the whole LAN plane. sys.stderr is passed
    # so a failed write can take it out of the interpreter's final flush.
    # See loglimit.emit().
    def _write() -> None:
        sys.stderr.write(f"[mdns] {msg}\n")
        sys.stderr.flush()

    emit(_write, sys.stderr)


ROOT = Path(_env_dir("XIAOMIHUB_ROOT") or Path(__file__).resolve().parents[1])
# XIAOMIHUB_LIB wins when set, with ROOT/lib behind it, so a stale value in the
# environment is not a bare ImportError. The other three workers in this
# directory already read it this way; this one and luci/luci_shim.py did not,
# and both are entrypoints where an import-time traceback is a crash loop.
for _lib in (ROOT / "lib", _env_dir("XIAOMIHUB_LIB")):
    if _lib and str(_lib) not in sys.path:
        sys.path.insert(0, str(_lib))
import lanplane  # noqa: E402
from hubconf import get  # noqa: E402
from central_host import (  # noqa: E402
    is_self as central_is_self,
    seen_fresh,
)
from identity_store import (  # noqa: E402
    IdentityStore,
    is_production_did,
    usable_root,
)
# F811 as well as E402: this rebinds the emit() passthrough defined above, and
# the docstring there is why the module carries one at all.
from loglimit import RateLimitedLog, emit, flush_all, write_line  # noqa: E402,F811
from miio_info import _advertisable, advertise_ip  # noqa: E402

GATE = "mdns_miot_central"
MIWIFI_GATE = "miwifi_discovery"
GROUP = "224.0.0.251"
MPORT = 5353
TTL = 120
SERVICE = "_miot-central._tcp.local"
DEFAULT_MODEL = "xiaomi.router.rd08"
DEFAULT_TOKEN = "RD08"
DEFAULT_INSTANCE = "xiaomihub-local"
DEFAULT_HOSTNAME = "xiaomihub-local"
# Vendor instance: last four decimal digits of the DID, zero-padded. Live 202
# is xiaomi-gateway-hub1-0001 (DID 100000001); this box must never publish
# that label. Spare 200000002 -> xiaomi-gateway-hub1-0002.
VENDOR_INSTANCE_FMT = "xiaomi-gateway-hub1-%04d"
# The live CAP's _miot-central instance, in the spelling hub.yaml documents.
# Read through production_instance() and never through get() directly: this is
# the value instance_name() refuses to publish, so losing it is a fail-open.
DEFAULT_PRODUCTION_INSTANCE = "xiaomi-gateway-hub1-0001"
OBSERVER_ENV = "XH_MDNS_OBSERVER_ONLY"
PRODUCTION_SEEN_ENV = "XH_PRODUCTION_SEEN_FILE"
PRODUCTION_SEEN_NAME = "production-central.seen"
ADVERTISE_PID_ENV = "XH_MDNS_ADVERTISE_PIDFILE"
OBSERVER_PID_ENV = "XH_MDNS_OBSERVER_PIDFILE"
ROLE_LEASE_TTL_S = 8.0
ROLE_LEASE_REFRESH_S = 2.0
PRODUCTION_QUERY_INTERVAL = 5.0
PRODUCTION_HEARTBEAT_INTERVAL = 2.0
DEFAULT_SRV_PORT = 18883
DEFAULT_VERSION = "160.0.0"
# Live 中枢 TXT (RP02 …0003) is one string profile=<std base64 of 23 bytes>:
#   04 00 00 00 00 | DID u32be | 8-byte mid | priority 3 | 10 00 02
# Official 备 uses prefix 04, the same mid as 主, and SRV to the live
# central hostname (XiaoQiang.local:18883) — not this box. Prefix 14 with
# SRV to this box is competing 主; the family election never accepts it.
_PROFILE_PREFIX_PRIMARY = b"\x14\x00\x00\x00\x00"
_PROFILE_PREFIX_BACKUP = b"\x04\x00\x00\x00\x00"
_PROFILE_TAIL = b"\x10\x00\x02"
DEFAULT_SRV_TARGET = "XiaoQiang"
DEFAULT_PROFILE_MID = bytes.fromhex("0102030405060708")
_PROFILE_BLOB_LEN = 23
DEFAULT_PRIORITY_OCTETS = bytes((160, 0, 0))
# Only reachable on this box, but it is a real address and never a second host:
# what a client gets when no advertisable address can be resolved at all.
FALLBACK_IP = "127.0.0.1"


def _identity_root(default: Path) -> Path:
    """$IDENTITY_DIR, or `default` when the store refuses to open it.

    Same guard, same reason and same fallback as luci/luci_shim.py
    _identity_root(). This worker is the one lan/run.py's docstring already
    names: it imports mdns_advertise and miio_lan in one try, so a store root
    IdentityStore refused here was the whole LAN plane exiting 1 — the same
    "the worker without the guard took down the worker with it" the
    XIAOMIHUB_LIB chain above exists to prevent.
    """
    raw = _env_dir("IDENTITY_DIR")
    if not raw:
        return default
    root = usable_root(raw)
    if root is not None:
        return root
    shown = ascii(raw[:64]) + ("..." if len(raw) > 64 else "")
    log(f"IDENTITY_DIR is not a usable identity store root: {shown}; using {default}")
    return default


CURRENT = _identity_root(ROOT / "identity" / "current")
STORE = IdentityStore(CURRENT)

TYPE_A, TYPE_PTR, TYPE_TXT, TYPE_SRV, TYPE_ANY = 1, 12, 16, 33, 255
CLASS_IN = 1
CACHE_FLUSH = 0x8000

# Env switches that pin this module offline. Shared spelling with
# lib/device_list.py, lib/miio_discover.py and scripts/peers.py (XH_OFFLINE)
# plus a module-scoped one for callers that only want the mDNS records to stop.
OFFLINE_ENV_VARS = ("XH_OFFLINE", "XH_MDNS_ADVERTISE_OFFLINE")
_TRUE_FLAGS = frozenset({"1", "true", "yes", "on"})

# Wire limits. Exceeding one of the first three is not a malformed record but a
# raise: bytes([n]) rejects n > 255 and struct.pack(">H", n) rejects n > 65535.
_MAX_LABEL = 63          # RFC 1035 label
_MAX_NAME = 255          # RFC 1035 name
_MAX_TXT_STRING = 255    # one TXT character-string
_MAX_RDATA = 0xFFFF      # the rdlength field is u16
# Whole TXT rdata: one short profile= string, with room to spare, so the
# announcement stays in one datagram no matter what identity/current holds.
_MAX_TXT_RDATA = 1024
_MAX_TXT_VALUE = 128     # per value, matching miio_info._MAX_FIELD
_MAX_TOKEN = 32          # MiWiFi-{HW}-srv hardware token
# Every file this module reads is one short line: a role word out of gw_role, a
# pid, a "<ts> <pid>" lease. The bound goes on the read rather than on what
# stat() reported, because st_size is not the length of every regular file and a
# file rewritten in place can be statted short and read long.
_MAX_STATE_LINE = 64

# Every character that ends a line for python, not only the C0 block: a TXT
# value reaches a log line as well as the wire, and \x85, \u2028 and \u2029
# break one the same way \n does. Same set as luci/luci_shim.py
# _LOG_CTRL_RE and lan/miio_lan.py _CTRL_RE.
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")
# A label is published as-is and compared against the production instance, so
# keep it to a charset that cannot add structure: no dots (extra labels), no
# quoting or shell metacharacters, nothing non-ASCII.
_LABEL_DROP_RE = re.compile(r"[^A-Za-z0-9 _-]")
_TOKEN_DROP_RE = re.compile(r"[^A-Za-z0-9]")
_SPACE_RE = re.compile(r"[ ]+")


# Only for lines a received query can trigger. Everything on 224.0.0.251 is
# unauthenticated and every Bonjour/Avahi speaker on the segment is a
# source, so one line per answered query made the log size somebody else's
# decision. Startup, shutdown and gate messages keep the plain log().
query_log = RateLimitedLog(log)

# RFC 6762 §6: a responder must not multicast a given record on an
# interface more than once per second. It is also what keeps one peer
# looping queries from turning this box into a flood source — an mDNS
# answer goes to the group, not to the querier, so every listener on the
# segment pays for it.
RECORD_MIN_INTERVAL = 1.0
# After the _miot-central records are withdrawn they stay off for a hold-down
# window before they may be announced again: HOLDDOWN_MIN_S after the first
# withdrawal, doubling on each further one up to HOLDDOWN_MAX_S. Without it a
# gate that flips both ways (heartbeat lost for 45 s, then back) would
# re-announce within a second, and if the backup record is what upsets the
# primary the box would flap on a cycle of about a minute. A record that
# stayed published for HOLDDOWN_RESET_S counts as stable and clears the count.
HOLDDOWN_MIN_S = 300.0
HOLDDOWN_MAX_S = 3600.0
HOLDDOWN_RESET_S = 3600.0
# RFC 6762 §8.3: announce at least twice, one second apart.
REANNOUNCE_COUNT = 2


def _mono() -> float:
    return time.monotonic()


class RecordRateLimit:
    """Per-record multicast budget.

    Keys come from the answer table, which is built once at startup and is
    a handful of entries, so this cannot grow with traffic. Lock-guarded:
    the receive loop and the startup announcements both mark records, and
    run.py drives close() from another thread.
    """

    def __init__(self, interval: float = RECORD_MIN_INTERVAL, time_fn=time.monotonic):
        self.interval = float(interval)
        self._time = time_fn
        self._lock = threading.Lock()
        self._sent: dict[tuple[str, int], float] = {}

    @staticmethod
    def _key(key) -> tuple[str, int]:
        # Names in the table keep the case they are published with; a query
        # is matched case-insensitively, so the budget has to be too, or
        # asking for MIWIFI-RD08-SRV would buy a second answer.
        name, rtype = key
        return str(name).lower(), rtype

    def allow(self, key) -> bool:
        """True (and charge it) when this record may go out again now."""
        key = self._key(key)
        now = self._time()
        with self._lock:
            last = self._sent.get(key)
            if last is not None and now - last < self.interval:
                return False
            self._sent[key] = now
            return True

    def mark(self, keys) -> None:
        """Charge records we just multicast for another reason (announcements)."""
        now = self._time()
        with self._lock:
            for key in keys:
                self._sent[self._key(key)] = now

    def reset(self) -> None:
        with self._lock:
            self._sent.clear()


# Shutdown plumbing for run.py: close() flips _CLOSED (wakes the gated idle
# loops) and releases the live multicast socket registered by main().
_CLOSED = threading.Event()
_ACTIVE_LOCK = threading.Lock()
_ACTIVE_SOCK: socket.socket | None = None
_ROLE_LOCK: object | None = None
_ROLE_LEASE: Path | None = None
_ROLE_LEASE_AT = 0.0


def _register(sock: socket.socket | None) -> None:
    global _ACTIVE_SOCK
    with _ACTIVE_LOCK:
        _ACTIVE_SOCK = sock


def _take() -> socket.socket | None:
    """Hand out the registered socket exactly once (close() is idempotent).

    Same shape as lan/miio_lan.py's. close() used to read the slot without
    clearing it, so two stop signals — run.py escalates on the second one —
    each closed the socket and each sent a poke datagram, the second of them
    at an address read back off an already closed fd. It also left this
    module holding the dead socket for the life of the process.
    """
    global _ACTIVE_SOCK
    with _ACTIVE_LOCK:
        sock, _ACTIVE_SOCK = _ACTIVE_SOCK, None
    return sock


def _poke(host: str, port: int) -> None:
    """Send one empty datagram so a recvfrom() blocked on the (just closed but
    still kernel-referenced) socket returns instead of waiting for a query."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.sendto(b"", (host, port))
    except OSError:
        pass


def close() -> None:
    """Shut down the advertiser from another thread (run.py stop path)."""
    _CLOSED.set()
    _release_role()
    _close_reflect()
    sock = _take()
    if sock is None:
        return
    send_goodbye(sock)
    try:
        host, port = sock.getsockname()[:2]
    except OSError:
        host, port = "", 0
    try:
        sock.close()
    except OSError:
        pass
    if port:
        _poke("127.0.0.1" if host in ("", "0.0.0.0") else host, port)


def _env_flag(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in _TRUE_FLAGS


def offline_mode() -> bool:
    """True when this process must not join the multicast group.

    `XH_OFFLINE=1` (the repo-wide switch `xh devices` and `xh peers` honour) or
    the narrower `XH_MDNS_ADVERTISE_OFFLINE=1` sets it. It is a floor, not a
    default: it can only silence the advertiser, never arm it — hub.yaml still
    decides that — so a CI job or a laptop off the LAN can pin the process
    without editing gates.
    """
    return any(_env_flag(name) for name in OFFLINE_ENV_VARS)


def _clamp_utf8(text: str, limit: int) -> bytes:
    """`text` as at most `limit` bytes of UTF-8, never a split character."""
    raw = str(text).encode("utf-8", "replace")[:limit]
    return raw.decode("utf-8", "ignore").encode("utf-8")


def _strip_local(value) -> str:
    """Drop a trailing "." / ".local" so either spelling may be configured."""
    text = value.strip() if isinstance(value, str) else ""
    text = text.rstrip(".")
    if text.lower().endswith(".local"):
        text = text[:-6]
    return text.strip()


def _label(value, *, spaces: bool = False) -> str:
    """One DNS label from operator input, or "" when nothing usable is left.

    Dots become "-": a name is joined into `<instance>._miot-central._tcp.local`
    and into `<host>.local`, so a dot in the configured value would graft extra
    labels onto the published name instead of naming this box. Everything
    outside the label charset is dropped and the result is clamped to 63 bytes,
    which is also what keeps `bytes([len(raw)])` in encode_name() from raising.
    """
    if not isinstance(value, str):
        return ""
    text = _LABEL_DROP_RE.sub("", value.replace(".", "-"))
    text = _SPACE_RE.sub(" ", text) if spaces else text.replace(" ", "")
    return text.strip(" -")[:_MAX_LABEL]


def _port(value) -> int:
    """TCP port in 1..65535, or 0. struct.pack(">H", …) must not see junk."""
    if not isinstance(value, str):
        return 0
    text = value.strip()
    if not (1 <= len(text) <= 5) or not text.isascii() or not text.isdigit():
        return 0
    num = int(text)
    return num if 1 <= num <= 65535 else 0


def advertisable(value) -> str:
    """Canonical unicast dotted quad `value` denotes, or "".

    The same rule miio_info._advertisable applies, re-checked here because this
    is the string that reaches socket.inet_aton(): ipaddress rejects the
    octal-ambiguous "192.168.001.206" shape (inet_aton() would read it as
    192.168.1.206's neighbour, not as the host an operator typed). 0.0.0.0/8,
    everything from 224.0.0.0 up, and the OrbStack VM address are not an
    address a client on the Mac LAN could dial back.
    """
    if not isinstance(value, str):
        return ""
    try:
        addr = ipaddress.IPv4Address(value.strip())
    except ValueError:  # AddressValueError is a subclass
        return ""
    return _advertisable(str(addr))


_REFLECT_LOCK = threading.Lock()
_REFLECT_SOCK: socket.socket | None = None
_REFLECT_SOCK_DEST = ""


def _unicast_ip(raw: str) -> str:
    """IPv4 for reflector bind/dest. OrbStack 192.168.139.x is allowed here."""
    text = (raw or "").strip()
    try:
        addr = ipaddress.IPv4Address(text)
    except ValueError:
        return ""
    if addr.is_unspecified or addr.is_multicast or addr.is_reserved:
        return ""
    first = int(str(addr).split(".", 1)[0])
    if first == 0 or first >= 224:
        return ""
    return str(addr)


def _reflect_port() -> int:
    """UDP dest port for VM inject. 5353 is filtered by OrbStack; 15353 + socat."""
    raw = (_env_dir("MDNS_REFLECT_PORT") or "").strip()
    if not (raw.isascii() and raw.isdigit()) or len(raw) > 5:
        return MPORT
    port = int(raw)
    if port <= 0 or port > 65535 or port == 8086:
        return MPORT
    return port


def _reflect_dest() -> str:
    """Unicast mDNS inject target (hub netns). Empty = official LAN election.

    Linux host-net leaves this unset. Docker-on-Mac sets MDNS_REFLECT_TO to
    the VM address so vendor mdnsd sees _miot-central peers. Not published
    to the App, so the OrbStack VM address is allowed here.
    """
    return _unicast_ip(_env_dir("MDNS_REFLECT_TO"))


def _reflect_bind_ip(dest: str) -> str:
    """Local address that routes to dest, or MDNS_REFLECT_BIND.

    The LAN :5353 socket is bound to 0.0.0.0 on en7 (192.168.1.206). sendto
    192.168.139.2 from that fd can keep src=206, and Apple mdnsd then
    rejects the packet (interface mismatch vs eth0 139.2/24). A dedicated
    socket bound on the OrbStack bridge (192.168.139.3) is accepted.
    """
    pinned = _unicast_ip(_env_dir("MDNS_REFLECT_BIND"))
    if pinned:
        return pinned
    try:
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            probe.connect((dest, MPORT))
            return _unicast_ip(probe.getsockname()[0])
        finally:
            probe.close()
    except OSError:
        return ""


def _reflect_socket(dest: str) -> socket.socket | None:
    global _REFLECT_SOCK, _REFLECT_SOCK_DEST
    with _REFLECT_LOCK:
        if _REFLECT_SOCK is not None and _REFLECT_SOCK_DEST == dest:
            return _REFLECT_SOCK
        bind_ip = _reflect_bind_ip(dest)
        if not bind_ip:
            return None
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.bind((bind_ip, 0))
        except OSError:
            sock.close()
            return None
        old, _REFLECT_SOCK = _REFLECT_SOCK, sock
        _REFLECT_SOCK_DEST = dest
    if old is not None:
        try:
            old.close()
        except OSError:
            pass
    return sock


def _close_reflect() -> None:
    global _REFLECT_SOCK, _REFLECT_SOCK_DEST
    with _REFLECT_LOCK:
        sock, _REFLECT_SOCK = _REFLECT_SOCK, None
        _REFLECT_SOCK_DEST = ""
    if sock is None:
        return
    try:
        sock.close()
    except OSError:
        pass


def _maybe_reflect(data: bytes, peer, _sock: socket.socket, *, force: bool = False) -> None:
    dest = _reflect_dest()
    # Observer mode parses compressed DNS names and passes force=True only for
    # a response from production.host. The advertiser keeps its cheaper legacy
    # substring filter for unrelated traffic.
    if not dest or not data or (not force and b"_miot-central" not in data):
        return
    peer_ip = ""
    if isinstance(peer, tuple) and peer:
        peer_ip = str(peer[0])
    if peer_ip in (dest, "") or peer_ip.startswith("127."):
        return
    rsock = _reflect_socket(dest)
    if rsock is None:
        query_log(f"production reflect has no socket for {dest}")
        return
    try:
        rsock.sendto(data, (dest, _reflect_port()))
    except OSError as exc:
        query_log(f"production reflect to {dest} failed: {exc}")
        return


def local_ip() -> str:
    """Same source as miio: env MDNS_IP / MIIO_ADVERTISE_IP, then hub.yaml local.host."""
    return advertisable(advertise_ip()) or FALLBACK_IP


def production_host() -> str:
    """production.mdns_host (XiaoQiang). Never publish an A for this name."""
    value = get("production.mdns_host", DEFAULT_SRV_TARGET)
    name = _label(_strip_local(value if isinstance(value, str) else ""))
    return name or DEFAULT_SRV_TARGET


def production_instance() -> str:
    """production.mdns_instance, falling back to the documented default.

    `get("production.mdns_instance")` was not that: hubconf.get() honours the
    caller default only for an *absent* key, and it was called with no default
    at all — so both `production:` without the key and `mdns_instance:` written
    with no value arrived as the empty string. Empty is not "the live CAP has no
    instance name"; it is the one answer that must never be inferred here,
    because the only thing this value is used for is refusing to publish it.
    With it blank, instance_name() compared every candidate against "" and
    accepted them all, so `lan_plane.mdns_instance: xiaomi-gateway-hub1-0001`
    published the live CAP's own instance from this box — the exact record the
    guard exists to withhold.

    Same reading, and for the same reason, as identity_store._hub_get for
    production.did/host ("an unset value here would disable
    refuse_if_production") and lib/mesh_role.py for production.cab_meshd_port.
    """
    value = get("production.mdns_instance", DEFAULT_PRODUCTION_INSTANCE)
    return (value.strip() if isinstance(value, str) else "") or DEFAULT_PRODUCTION_INSTANCE


def _vendor_instance(did: int) -> str:
    """xiaomi-gateway-hub1-%04llu: last four decimal digits of `did`."""
    return VENDOR_INSTANCE_FMT % (did % 10000)


def instance_name() -> str:
    """Instance label for _miot-central.

    Env MDNS_INSTANCE wins when it is a legal non-production label. Otherwise
    the vendor spelling from the spare identity DID, then hub.yaml
    lan_plane.mdns_instance, then DEFAULT_INSTANCE.

    Never production.mdns_instance, in any spelling that sanitizes to it
    (case, dots for dashes, a trailing .local): a second hub advertising the
    live CAP's own instance name stops being a second choice for the App and
    starts shadowing it. A DID whose last four digits fold onto that label is
    skipped the same way. Returns "" — no _miot-central records at all — when
    even the default would collide.
    """
    production = _label(_strip_local(production_instance()), spaces=True).lower()
    did = _publishable_did(_dinfo())
    for candidate in (
        os.environ.get("MDNS_INSTANCE"),
        _vendor_instance(did) if did is not None else "",
        get("lan_plane.mdns_instance"),
        DEFAULT_INSTANCE,
    ):
        name = _label(_strip_local(candidate), spaces=True)
        if name and name.lower() != production:
            return name
    return ""


def host_name() -> str:
    """Local A owner, without the .local suffix. Env MDNS_HOST."""
    return _label(_strip_local(os.environ.get("MDNS_HOST"))) or DEFAULT_HOSTNAME


def srv_target() -> str:
    """SRV hostname without .local.

    Official 备 SRV names the live 中枢 (production.mdns_host / XiaoQiang
    today). That box's IPv4 is what central_host.resolve() finds; the SRV
    label is the hostname, not the IP and not this box. Homemade 206:18883
    plus A XiaoQiang=206 stole family MQTT. answers() must not publish an
    A for that hostname. 主 (only while lan_plane.allow_primary) and env
    MDNS_SRV_TARGET still use this box's hostname.
    """
    env_name = _label(_strip_local(os.environ.get("MDNS_SRV_TARGET")))
    if env_name:
        return env_name
    if profile_prefix() == _PROFILE_PREFIX_BACKUP:
        return production_host()
    return host_name() or DEFAULT_HOSTNAME


def _gw_role_path() -> Path:
    raw = _env_dir("GW_ROLEFILE")
    if raw:
        return Path(raw)
    return ROOT / "data" / "local" / "gw_role"


def _first_line(path: Path, *, encoding: str = "utf-8") -> str:
    """`path`'s first line stripped, or "" when there is no readable short one.

    Reads _MAX_STATE_LINE + 1 rather than _MAX_STATE_LINE so that a file at
    exactly the bound is still handed to the caller and refused on its own
    terms -- len(line) > 20 for a pid, a two-field split for a lease -- while
    one past it is simply too long to be state at all.

    Opened with O_NOFOLLOW | O_NONBLOCK and verified S_ISREG so a symlink or
    FIFO planted at a state path can neither redirect reads nor block the loop.
    errors="replace" is deliberate: a byte that is not text becomes U+FFFD and
    the caller's isascii() check is what refuses it, rather than a
    UnicodeDecodeError escaping a function whose contract is "a line, or ''".
    """
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    try:
        fd = os.open(path, flags)
    except OSError:
        return ""
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return ""
        chunks: list[bytes] = []
        remaining = _MAX_STATE_LINE + 1
        while remaining > 0:
            chunk = os.read(fd, remaining)
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
            if b"\n" in chunk or b"\r" in chunk:
                break
        raw = b"".join(chunks)
    except OSError:
        return ""
    finally:
        try:
            os.close(fd)
        except OSError:
            pass
    if not raw:
        return ""
    line = raw.decode(encoding, errors="replace")
    return line.splitlines()[0].strip() if line else ""


def _gw_role() -> str:
    """Live gw_role file from vendor election, or ""."""
    return _first_line(_gw_role_path()).lower()


def profile_prefix() -> bytes:
    """0x14 主, 0x04 备. Official RP02 0003 uses 04 while 0001 uses 14.

    hub.yaml lan_plane.allow_primary is authoritative. MDNS_PROFILE_ROLE
    and the gw_role file may only demote to 备; they must not promote to
    主 while the gate is closed. That published competing 主 (prefix 0x14,
    SRV this box) which the family election never accepts. blocked-primary
    is not 主 — that mapping was the 盲网关 path. The fuse writes
    blocked-primary when primary election is refused; opening allow_primary
    later must not turn that fuse into prefix 0x14. unbind / none are the
    other non-主 roles gw_runlevel writes. With the gate open the prefix is
    0x14 only when the role is exactly `primary`.
    """
    if not lanplane.open_gate("allow_primary"):
        return _PROFILE_PREFIX_BACKUP
    role = (_env_dir("MDNS_PROFILE_ROLE") or "").strip().lower() or _gw_role()
    # 0x14 only at the primary level, the way the factory script publishes it;
    # an empty, unknown or `bind` role is not a reason to claim 主.
    if role == "primary":
        return _PROFILE_PREFIX_PRIMARY
    return _PROFILE_PREFIX_BACKUP
def profile_mid() -> bytes:
    """8-byte field shared with 主 TXT. Official 0003 copies 0001's mid.

    Last night 0002 became 中枢 with this shared mid + 主 prefix + own SRV.
    A unique mid made App treat 0002 as a hub with no family (盲).
    """
    raw = get("production.mdns_profile_mid", "")
    text = raw.strip() if isinstance(raw, str) else ""
    compact = "".join(ch for ch in text.lower() if ch in "0123456789abcdef")
    if len(compact) == 16:
        try:
            blob = bytes.fromhex(compact)
        except ValueError:
            blob = b""
        if len(blob) == 8:
            return blob
    return DEFAULT_PROFILE_MID


def srv_port() -> int:
    """SRV port: env MDNS_SRV_PORT, then hub.yaml local.mqtt_lan_port."""
    for candidate in (os.environ.get("MDNS_SRV_PORT"), get("local.mqtt_lan_port")):
        port = _port(candidate)
        if port:
            return port
    return DEFAULT_SRV_PORT


def encode_name(name: str) -> bytes:
    """Wire form of `name`, always a name a resolver can parse.

    Labels are clamped to 63 bytes and the whole name to 255; empty labels are
    dropped ("a..b" is "a.b"). Without the clamps a long MDNS_INSTANCE would
    raise in bytes([len(raw)]) rather than publish anything.
    """
    out = b""
    for label in str(name).rstrip(".").split("."):
        raw = _clamp_utf8(label, _MAX_LABEL)
        if not raw:
            continue
        if len(out) + 1 + len(raw) + 1 > _MAX_NAME:
            break
        out += bytes([len(raw)]) + raw
    return out + b"\x00"


_MAX_NAME_JUMPS = 16  # bound compression-pointer chases (loop -> DoS otherwise)
_MAX_NAME_LABELS = 128


def decode_name(data: bytes, off: int) -> tuple[str, int]:
    """One name out of a received packet. Never longer than a DNS name is.

    The label count and the pointer chases were bounded; the total length
    was not, so 128 labels of 63 bytes decoded to an 8 KiB string — and
    reply_for() walks up to 64 questions per datagram, lower()s each name
    and looks it up. encode_name() already clamps what we publish to
    _MAX_NAME; a name arriving longer than that is not one this responder
    holds, so stopping there costs no answer.
    """
    labels: list[str] = []
    size = 0
    jumped = False
    jumps = 0
    end = off
    while len(labels) < _MAX_NAME_LABELS and size <= _MAX_NAME:
        if off >= len(data):
            break
        n = data[off]
        if n == 0:
            off += 1
            if not jumped:
                end = off
            break
        if n & 0xC0 == 0xC0:
            if off + 2 > len(data):
                break
            jumps += 1
            if jumps > _MAX_NAME_JUMPS:
                break
            ptr = struct.unpack(">H", data[off:off + 2])[0] & 0x3FFF
            if not jumped:
                end = off + 2
            off = ptr
            jumped = True
            continue
        labels.append(data[off + 1:off + 1 + n].decode("utf-8", "replace"))
        size += 1 + n
        off += 1 + n
        if not jumped:
            end = off
    return ".".join(labels), end


def packet_names(data: bytes) -> set[str]:
    """Decode bounded owner/target names from a DNS packet.

    Looking for a raw ``b"_miot-central"`` misses responses that use DNS
    compression pointers. This parser follows the packet's section counts and
    reuses decode_name(), including PTR and SRV targets, without trusting an
    unbounded count or rdlength.
    """
    if len(data) < 12:
        return set()
    try:
        qd, an, ns, ar = struct.unpack(">HHHH", data[4:12])
    except struct.error:
        return set()
    names: set[str] = set()
    off = 12
    for _ in range(min(qd, 64)):
        name, end = decode_name(data, off)
        if end <= off or end + 4 > len(data):
            return names
        if name:
            names.add(name.lower().rstrip("."))
        off = end + 4
    for _ in range(min(an + ns + ar, 256)):
        name, end = decode_name(data, off)
        if end <= off or end + 10 > len(data):
            return names
        if name:
            names.add(name.lower().rstrip("."))
        try:
            rtype, _rclass, _ttl, rdlen = struct.unpack(">HHIH", data[end:end + 10])
        except struct.error:
            return names
        start = end + 10
        finish = start + rdlen
        if finish > len(data):
            return names
        target_off = start if rtype == TYPE_PTR else start + 6 if rtype == TYPE_SRV and rdlen >= 6 else -1
        if target_off >= 0:
            target, _target_end = decode_name(data, target_off)
            if target:
                names.add(target.lower().rstrip("."))
        off = finish
    return names


def txt_profiles(data: bytes) -> list[bytes]:
    """Decoded ``profile=`` values of TXT records owned by ``*.SERVICE``.
    Same section bounds as packet_names(). A value that is not strict base64
    is skipped, so garbage and truncated records yield nothing rather than a
    partial blob. At most 16 values, each at most _MAX_TXT_VALUE bytes decoded
    input, are returned from one packet.
    """
    if len(data) < 12:
        return []
    try:
        qd, an, ns, ar = struct.unpack(">HHHH", data[4:12])
    except struct.error:
        return []
    suffix = "." + SERVICE.lower()
    out: list[bytes] = []
    off = 12
    for _ in range(min(qd, 64)):
        _name, end = decode_name(data, off)
        if end <= off or end + 4 > len(data):
            return out
        off = end + 4
    for _ in range(min(an + ns + ar, 256)):
        name, end = decode_name(data, off)
        if end <= off or end + 10 > len(data):
            return out
        try:
            rtype, _rclass, _ttl, rdlen = struct.unpack(">HHIH", data[end:end + 10])
        except struct.error:
            return out
        start = end + 10
        finish = start + rdlen
        if finish > len(data):
            return out
        owner = name.lower().rstrip(".")
        if rtype == TYPE_TXT and owner.endswith(suffix) and rdlen <= _MAX_TXT_RDATA:
            pos = start
            while pos < finish:
                size = data[pos]
                piece = data[pos + 1:pos + 1 + size]
                pos += 1 + size
                if pos > finish:
                    break
                if not piece.startswith(b"profile=") or len(piece) > _MAX_TXT_STRING:
                    continue
                try:
                    blob = base64.b64decode(piece[len(b"profile="):], validate=True)
                except ValueError:
                    continue
                if len(out) < 16:
                    out.append(blob)
        off = finish
    return out
def production_did() -> int | None:
    """hub.yaml production.did as a u32, or None when it is not one."""
    raw = get("production.did", "100000001")
    text = str(raw if raw is not None else "").strip()
    if not text or not (text.isascii() and text.isdigit()) or len(text) > 10:
        return None
    n = int(text)
    return n if n <= 0xFFFFFFFF else None
def production_ip() -> str:
    return _unicast_ip(str(get("production.host", "192.168.1.202") or ""))


def role_pidfile(observer: bool) -> Path:
    env = OBSERVER_PID_ENV if observer else ADVERTISE_PID_ENV
    raw = _env_dir(env)
    if raw:
        return Path(raw)
    name = "mdns-observer.pid" if observer else "mdns-advertise.pid"
    return ROOT / "data" / "local" / name


def _pid_live(pid: int) -> bool:
    # 1 is init/launchd in the other pid namespace: a leftover container
    # pidfile of "1" must not look like a live sibling on the Mac host.
    # The lease is what detects a live compose observer.
    if pid <= 1 or pid == os.getpid():
        return False
    try:
        os.kill(pid, 0)
    except OSError:
        return False
    return True


def _read_pidfile(path: Path) -> int:
    try:
        if path.is_symlink() or not path.is_file():
            return 0
    except OSError:
        return 0
    line = _first_line(path, encoding="ascii")
    if not line or not line.isascii() or not line.isdigit() or len(line) > 20:
        return 0
    return int(line)


def _lease_path(pidfile: Path) -> Path:
    return pidfile.with_name(pidfile.name + ".lease")


def _lease_held_by_other(path: Path) -> bool:
    """True when a sibling (possibly another pid namespace) refreshed recently.

    kill -0 cannot see the compose observer from a Mac host process, so a
    fresh lease is what stops the container and a host observer both running.
    """
    try:
        if path.is_symlink() or not path.is_file():
            return False
    except OSError:
        return False
    line = _first_line(path, encoding="ascii")
    parts = line.split(" ")
    if len(parts) != 2:
        return False
    ts_s, pid_s = parts
    if (
        not ts_s.isascii()
        or not ts_s.isdigit()
        or not pid_s.isascii()
        or not pid_s.isdigit()
        or len(ts_s) > 10
        or len(pid_s) > 20
    ):
        return False
    age = time.time() - int(ts_s)
    if age < 0 or age > ROLE_LEASE_TTL_S:
        return False
    return int(pid_s) != os.getpid()


def refresh_role_lease() -> None:
    global _ROLE_LEASE_AT
    path = _ROLE_LEASE
    if path is None:
        return
    now = time.monotonic()
    if now - _ROLE_LEASE_AT < ROLE_LEASE_REFRESH_S:
        return
    _ROLE_LEASE_AT = now
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
        fd = os.open(tmp, flags, 0o644)
        try:
            os.write(fd, f"{int(time.time())} {os.getpid()}\n".encode("ascii"))
        finally:
            os.close(fd)
        os.replace(tmp, path)
    except OSError:
        try:
            tmp.unlink()
        except OSError:
            pass


def _release_role() -> None:
    global _ROLE_LOCK, _ROLE_LEASE
    lock, _ROLE_LOCK = _ROLE_LOCK, None
    lease, _ROLE_LEASE = _ROLE_LEASE, None
    if lock is not None:
        try:
            fcntl.flock(lock.fileno(), fcntl.LOCK_UN)
        except OSError:
            pass
        try:
            lock.close()
        except OSError:
            pass
    if lease is not None:
        try:
            lease.unlink()
        except OSError:
            pass


def claim_pidfile(path: Path, *, role: str, what: str = "") -> str:
    """Empty on success. Non-empty message: this pidfile is already live.

    A live pidfile in the same pid namespace, a held flock, or a fresh lease
    from the other namespace (compose vs host) all refuse. One implementation
    so mac_run and the advertiser cannot disagree about what "already running"
    means. `what` is the refuse-message verb (the process a second copy is).
    """
    global _ROLE_LOCK, _ROLE_LEASE, _ROLE_LEASE_AT
    refuse = what or f"a second {role}"
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        return f"cannot create {path.parent}: {exc}"
    existing = _read_pidfile(path)
    if existing and _pid_live(existing):
        return (
            f"{role} already running (pid {existing} in {path}); "
            f"refusing {refuse}"
        )
    lease = _lease_path(path)
    if _lease_held_by_other(lease):
        return (
            f"{role} already running (lease {lease} is fresh); "
            f"container and host must not both run"
        )
    flags = (
        os.O_RDWR
        | os.O_CREAT
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    try:
        fd = os.open(path, flags, 0o644)
    except OSError as exc:
        return f"cannot open {path}: {exc}"
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            os.close(fd)
            return f"refusing non-regular pidfile {path}"
        fh = os.fdopen(fd, "r+b")  # noqa: SIM115 - held until close()
    except OSError as exc:
        try:
            os.close(fd)
        except OSError:
            pass
        return f"cannot open {path}: {exc}"
    try:
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        fh.close()
        return (
            f"{role} already running ({path} is locked); "
            f"refusing {refuse}"
        )
    try:
        fh.seek(0)
        fh.truncate()
        fh.write(f"{os.getpid()}\n".encode("ascii"))
        fh.flush()
    except OSError as exc:
        try:
            fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
        except OSError:
            pass
        fh.close()
        return f"cannot write {path}: {exc}"
    _ROLE_LOCK = fh
    _ROLE_LEASE = lease
    _ROLE_LEASE_AT = 0.0
    refresh_role_lease()
    return ""


def claim_role(observer: bool) -> str:
    """Empty on success. Non-empty message: this role is already running.

    A live pidfile in the same pid namespace, a held flock, or a fresh lease
    from the other namespace (compose observer vs host observer) all refuse.
    Does not idle: the caller exits non-zero when invoked as __main__.
    """
    path = role_pidfile(observer)
    role = "observer" if observer else "advertiser"
    return claim_pidfile(
        path, role=role, what="a second python -m lan.mdns_advertise"
    )


def production_seen_path() -> Path:
    raw = _env_dir(PRODUCTION_SEEN_ENV)
    if raw:
        return Path(raw)
    return ROOT / "data" / "local" / PRODUCTION_SEEN_NAME


def _clear_production_seen() -> None:
    path = production_seen_path()
    try:
        path.unlink(missing_ok=True)
    except OSError as exc:
        log(f"cannot clear production heartbeat {path}: {exc}")


# A refused heartbeat repeats for as long as the same peer keeps announcing
# (every few seconds), so the refusal is logged once per distinct (peer,
# production.host) pair per hour. The refusal itself is not rate limited.
_IGNORED_LOG_S = 3600.0
_IGNORED_LOG_MAX = 64
_ignored_logged: dict[tuple[str, str], float] = {}
_ignored_lock = threading.Lock()


def _log_ignored_heartbeat(peer: str, prod: str, msg: str, now: float | None = None) -> None:
    now = time.monotonic() if now is None else now
    key = (peer, prod)
    with _ignored_lock:
        last = _ignored_logged.get(key)
        if last is not None and 0.0 <= now - last < _IGNORED_LOG_S:
            return
        if key not in _ignored_logged and len(_ignored_logged) >= _IGNORED_LOG_MAX:
            # Bounded: peers are LAN-supplied. Drop the entry logged longest ago.
            del _ignored_logged[min(_ignored_logged, key=_ignored_logged.__getitem__)]
        _ignored_logged[key] = now
    log(msg)


def _write_production_seen(peer_ip: str) -> None:
    ip = _unicast_ip(peer_ip)
    if not ip or central_is_self(ip):
        _log_ignored_heartbeat(str(peer_ip)[:64], "self", f"ignoring production heartbeat from this box ({peer_ip})")
        return
    prod = production_ip()
    if ip != prod:
        _log_ignored_heartbeat(ip, prod, f"ignoring production heartbeat from {ip}: only production.host "
                               f"({prod or 'unset'}) may write it")
        return
    path = production_seen_path()
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp.write_text(f"{int(time.time())} {ip}\n", encoding="ascii")
        os.replace(tmp, path)
    except OSError as exc:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        log(f"cannot write production heartbeat {path}: {exc}")


def is_production_response(data: bytes, peer) -> bool:
    """True only for production.host's own primary-profile response.
    All of these must hold: the QR bit is set; the sender is production.host
    (and not this box); a TXT record owned by ``*._miot-central._tcp.local``
    carries a ``profile=`` that decodes strictly to 23 bytes; byte 0 is 0x14
    (primary), bytes 5-8 are production.did and bytes 9-16 are the family
    mid. The instance label is not compared: a backup (0x04) or another
    router that names the same instance proves nothing about who owns the
    central role.
    """
    if len(data) < 12 or not (struct.unpack(">H", data[2:4])[0] & 0x8000):
        return False
    peer_ip = str(peer[0]) if isinstance(peer, tuple) and peer else ""
    ip = _unicast_ip(peer_ip)
    if not ip or central_is_self(ip) or ip != production_ip():
        return False
    did = production_did()
    if did is None:
        return False
    mid = profile_mid()
    for blob in txt_profiles(data):
        if (
            len(blob) == _PROFILE_BLOB_LEN
            and blob[0] == _PROFILE_PREFIX_PRIMARY[0]
            and struct.unpack(">I", blob[5:9])[0] == did
            and blob[9:17] == mid
        ):
            return True
    return False
def production_query() -> bytes:
    """PTR of the service plus a direct TXT question for the production
    instance, so production.host's reply carries the profile."""
    return (struct.pack(">HHHHHH", 0, 0, 2, 0, 0, 0)
            + encode_name(SERVICE) + struct.pack(">HH", TYPE_PTR, CLASS_IN)
            + encode_name(f"{production_instance()}.{SERVICE}")
            + struct.pack(">HH", TYPE_TXT, CLASS_IN))
def observer_mode() -> bool:
    """Whether this process only observes the production central.

    Observer mode never builds or publishes local records. It is a separate
    host-network Compose service so discovery continues while the LAN
    advertiser is intentionally disabled.
    """
    return _env_flag(OBSERVER_ENV)


def observer_enabled() -> bool:
    """The observer may touch mDNS only for an explicitly enabled backup."""
    return not offline_mode() and lanplane.open_gate("allow_secondary")


def _wait_for_bind_ip(target: str, timeout: float = 30.0) -> str:
    """Wait until `target` is a local address, or return "" on timeout.

    OrbStack's S99local-overrides adds 192.168.1.206 to eth0 after boot.
    The observer container starts in parallel, so the address may not
    exist yet.  Poll with a probe socket instead of parsing ip-addr so
    this works regardless of whether `ip` is installed.
    """
    if not target:
        return ""
    deadline = time.monotonic() + timeout
    while not _CLOSED.is_set():
        try:
            probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                probe.bind((target, 0))
                probe.close()
                return target
            except OSError:
                probe.close()
        except OSError:
            pass
        if time.monotonic() >= deadline:
            return ""
        if _CLOSED.wait(1.0):
            return ""


def observe_production() -> None:
    """Maintain a fail-closed production heartbeat and reflect its replies.

    The vendor container lives in OrbStack's host netns and cannot reliably
    see LAN multicast. This host-network listener asks for the production
    instance, validates both the DNS names and source IP, records a short-lived
    heartbeat, then unicasts that exact response into the vendor netns. It
    never answers queries and never publishes this box.
    """
    # Do NOT clear the seen file here.  The 45-second TTL in
    # gw_runlevel's production_seen() handles staleness.  Clearing on
    # every restart created a window where the watcher saw "production
    # not visible" and reverted to bind, even though the observer would
    # find 202 again within seconds.
    if not observer_enabled():
        why = "offline switch is set" if offline_mode() else "allow_secondary gate is closed"
        log(f"production observer idle: {why}")
        _park()
        return
    if _CLOSED.is_set():
        log("production observer stop requested before bind")
        return

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    _register(sock)
    try:
        if _CLOSED.is_set():
            log("production observer stop requested during bind")
            return
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if hasattr(socket, "SO_REUSEPORT"):
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        try:
            # Do not bind :5353: on macOS mDNSResponder owns that port and
            # swallows unicast replies. Official 202's mdnsd answers unicast
            # to the querier's ephemeral port (verified from en7).
            lan = local_ip()
            # Wait for the LAN IP to become available on a local interface.
            # S99local-overrides adds 192.168.1.206 to eth0 in parallel;
            # without the wait the bind fails and the process exits.
            if lan:
                ready = _wait_for_bind_ip(lan)
                if not ready:
                    log(f"production observer: {lan} not local after 30s; falling back to 0.0.0.0")
                    lan = ""
            sock.bind((lan or "0.0.0.0", 0))
            membership = lan or "0.0.0.0"
            try:
                sock.setsockopt(
                    socket.IPPROTO_IP,
                    socket.IP_ADD_MEMBERSHIP,
                    socket.inet_aton(GROUP) + socket.inet_aton(membership),
                )
            except OSError as exc:
                log(f"production observer multicast join {membership} failed: {exc}")
                log("production observer continuing with unicast queries only")
        except OSError as exc:
            log(f"production observer cannot listen on mDNS: {exc}")
            raise SystemExit(1) from exc
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 255)
        sock.settimeout(0.5)
        log(
            f"observing {production_ip() or 'production.host'} "
            f"({production_instance()}.{SERVICE}, primary profile 0x14); "
            f"publishing nothing; heartbeat only from production.host"
        )

        next_query = 0.0
        last_heartbeat = 0.0
        while not _CLOSED.is_set():
            refresh_role_lease()
            if not observer_enabled():
                _clear_production_seen()
                log("production observer gate closed; stopping mDNS observation")
                return
            now = time.monotonic()
            if now >= next_query:
                query = production_query()
                dests = [(GROUP, MPORT)]
                ip = production_ip()
                if ip and not central_is_self(ip):
                    dests.append((ip, MPORT))
                for dest in dests:
                    try:
                        sock.sendto(query, dest)
                    except OSError as exc:
                        if sock.fileno() < 0 or _CLOSED.is_set():
                            break
                        query_log(f"production query {dest[0]} failed: {exc}")
                next_query = now + PRODUCTION_QUERY_INTERVAL
            try:
                data, peer = sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError as exc:
                if sock.fileno() < 0 or _CLOSED.is_set():
                    break
                log(f"production observer recv failed: {exc}")
                continue
            if not is_production_response(data, peer):
                continue
            now = time.monotonic()
            if now - last_heartbeat >= PRODUCTION_HEARTBEAT_INTERVAL:
                _write_production_seen(str(peer[0]))
                last_heartbeat = now
                query_log(f"production heartbeat from {peer[0]}")
            _maybe_reflect(data, peer, sock, force=True)
    except KeyboardInterrupt:
        log("production observer interrupted; shutting down")
    finally:
        _register(None)
        _close_reflect()
        # Keep the seen file: the 45-second TTL in gw_runlevel handles
        # staleness, and clearing here caused the watcher to revert to
        # bind during observer restarts.
        sock.close()


def record(name: str, rtype: int, rdata: bytes, flush: bool = True) -> bytes:
    rclass = CLASS_IN | (CACHE_FLUSH if flush else 0)
    blob = bytes(rdata)[:_MAX_RDATA]  # rdlength is u16
    return encode_name(name) + struct.pack(">HHIH", rtype, rclass, TTL, len(blob)) + blob


def _dinfo() -> dict:
    """identity/current dinfo, or {} — an unreadable store is not fatal here.

    IdentityStore.dinfo() only returns PUBLIC fields (did/model/vendor/mac).
    The vendor profile blob needs the LAN MAC, which lives on disk as
    mac_lan and is dropped by that filter, so overlay it from the same file.
    """
    try:
        info = STORE.dinfo()
    except Exception as exc:  # noqa: BLE001 - any store error must not stop the advertiser
        log(f"identity read failed ({exc}); advertising without did/model")
        return {}
    if not isinstance(info, dict):
        return {}
    return dict(info)


def _txt_value(value) -> str:
    """One-line printable TXT value; non-scalars and control characters go.

    Mirrors miio_info._field: did/model reach the App through miIO.info as well,
    so a newline must not be legal in one reply and stripped from the other.
    """
    if isinstance(value, str):
        text = value
    elif isinstance(value, int) and not isinstance(value, bool):
        text = str(value)
    else:
        return ""
    return _CTRL_RE.sub("", text).strip()[:_MAX_TXT_VALUE]


def _did_u32(value) -> int | None:
    """`value` as a u32 DID, or None if it is not one."""
    text = _txt_value(value)
    if not text:
        return None
    try:
        n = int(text)
    except ValueError:
        return None
    if n < 0 or n > 0xFFFFFFFF:
        return None
    return n


def _publishable_did(info: dict, *, log_refuse: bool = False) -> int | None:
    """The DID to embed: never production's while its gate is closed.

    identity_store refuses to *write* the production DID; publishing one that
    was planted by hand would advertise the live CAP's identity from this box.

    The comparison is identity_store's, not `lstrip("0")`: this DID is also
    what miio_lan puts on the wire through response_dinfo(), which sends it as
    int(str(did)). "+100000001" and "100_000_001" are both exactly the
    production DID by the time the App sees them, and stripping zeros catches
    neither. A planted dinfo.json is the whole threat here, so the spelling is
    the attacker's to choose.
    """
    if not isinstance(info, dict):
        return None
    raw = info.get("did")
    n = _did_u32(raw)
    if n is None:
        return None
    if lanplane.open_gate("allow_production_identity"):
        return n
    if is_production_did(raw) or is_production_did(n):
        if log_refuse:
            log("not publishing production did in TXT "
                "(lan_plane.allow_production_identity is closed)")
        return None
    return n


def _parse_priority(text: str) -> bytes:
    """Three dotted octets, or b'' if `text` is not a priority."""
    parts = text.split(".")
    if len(parts) != 3:
        return b""
    out: list[int] = []
    for part in parts:
        if not part.isascii() or not part.isdigit() or not (1 <= len(part) <= 3):
            return b""
        n = int(part)
        if n > 255:
            return b""
        out.append(n)
    return bytes(out)


def _priority_octets() -> bytes:
    """local.priority as 3 bytes (160.0.0 -> a0 00 00), or the default."""
    raw = _txt_value(get("local.priority", DEFAULT_VERSION)) or DEFAULT_VERSION
    return _parse_priority(raw) or _parse_priority(DEFAULT_VERSION) or DEFAULT_PRIORITY_OCTETS


def profile_blob(info: dict | None = None) -> bytes:
    """23-byte vendor profile: prefix, DID u32be, mid, priority, tail.

    Layout is prefix(5) | DID u32be(4) | mid(8) | priority(3) | tail(3)
    with tail 10 00 02. DID 0 when identity has nothing publishable. Never
    the production DID: _publishable_did withholds it, so offset 5 cannot
    be 100000001 as big-endian.
    """
    if info is None:
        info = _dinfo()
    did = _publishable_did(info, log_refuse=True) or 0
    blob = (
        profile_prefix()
        + struct.pack(">I", did)
        + profile_mid()
        + _priority_octets()
        + _PROFILE_TAIL
    )
    return blob[:_PROFILE_BLOB_LEN]


def txt_rdata() -> bytes:
    """TXT rdata for the service instance: one profile=<std base64> string.

    Live 202 publishes that shape (dns-sd shows profile=FAAAAAA…). ASCII
    version=/did=/model=/bound= is not the vendor record and is not emitted.
    The base64 is standard (not urlsafe) with padding, matching 202.
    """
    raw = _clamp_utf8(
        "profile=" + base64.b64encode(profile_blob()).decode("ascii"),
        _MAX_TXT_STRING,
    )
    if len(raw) + 1 > _MAX_TXT_RDATA:
        raw = raw[: _MAX_TXT_RDATA - 1]
    return bytes([len(raw)]) + raw


# stat() fingerprint of the identity the TXT record was built from, so the
# receive loop can notice a change without reading the store per query.
# Guarded because run.py drives close() from another thread.
_TXT_LOCK = threading.Lock()
_TXT_KEY: tuple | None = None


def _identity_key() -> tuple | None:
    """(mtime_ns, size, inode) of both store files, or None when unknowable.

    Same shape lan/miio_lan.py uses for the responder's own cache. None
    means "cannot fingerprint" (a stand-in store without paths, in tests),
    and the caller then rebuilds every time rather than going stale.
    """
    try:
        paths = (STORE.dinfo_path, STORE.secrets_path, _gw_role_path())
    except AttributeError:
        return None
    key = []
    for path in paths:
        try:
            st = os.stat(path)
        except OSError:
            key.append(None)  # absent is a state too, and a stable one
        else:
            key.append((st.st_mtime_ns, st.st_size, st.st_ino))
    return tuple(key)


def reset_txt_tracking() -> None:
    """Forget which identity the TXT record was built from (tests)."""
    global _TXT_KEY
    with _TXT_LOCK:
        _TXT_KEY = None


def refresh_txt(table: dict[tuple[str, int], bytes]) -> bool:
    """Rebuild the TXT record if the identity changed. True when it did.

    The answer table is built once at startup, but DID and LAN MAC in the
    profile blob come from identity/current/dinfo.json, which changes while
    this process runs: the identity panel writes a new DID. The advertiser
    used to publish whatever was on disk at boot until the container
    restarted.

    Cheap on the hot path: two stat() calls per query, and the store is
    only read when the fingerprint moved. A store that cannot be
    fingerprinted is rebuilt every call, which is correct but not free;
    that is the test/stand-in case, not the deployed one.
    """
    global _TXT_KEY
    key = _identity_key()
    with _TXT_LOCK:
        if key is not None and key == _TXT_KEY:
            return False
    txt_keys = [k for k in table if k[1] == TYPE_TXT]
    if not txt_keys:
        # Nothing identity-derived is published (miwifi-only, or the
        # instance name was refused). Remember the fingerprint anyway so we
        # do not re-stat the store for an answer we will never rebuild.
        with _TXT_LOCK:
            _TXT_KEY = key
        return False
    name = txt_keys[0][0]
    try:
        fresh = record(name, TYPE_TXT, txt_rdata())
    except Exception as exc:  # noqa: BLE001 - a store error must not end the loop
        log(f"txt refresh failed ({exc}); keeping the published record")
        return False
    changed = fresh != table.get((name, TYPE_TXT))
    if changed:
        table[(name, TYPE_TXT)] = fresh
    with _TXT_LOCK:
        _TXT_KEY = key
    return changed


def hardware_token(model: str = "") -> str:
    """xiaomi.router.rd08 -> RD08. Last dotted segment, uppercased.

    Non-alphanumerics are dropped: the token is spliced into a hostname label.
    """
    raw = model.strip() if isinstance(model, str) else ""
    token = _TOKEN_DROP_RE.sub("", (raw or DEFAULT_MODEL).rsplit(".", 1)[-1])
    return token[:_MAX_TOKEN].upper() or DEFAULT_TOKEN


def miwifi_hostname(*, model: str = "", override: str | None = None) -> str:
    """MiWiFi-{HW}-srv. Env MIWIFI_HOSTNAME, then lan_plane.miwifi_hostname, else model.

    Always a single sanitized label, so an override carrying dots, spaces or
    control characters cannot publish a name other than this box's own.
    """
    if override is None:
        override = os.environ.get("MIWIFI_HOSTNAME") or get("lan_plane.miwifi_hostname", "")
    name = _label(_strip_local(override))
    if name:
        return name
    src = model if isinstance(model, str) and model.strip() else _dinfo().get("model")
    return _label(f"MiWiFi-{hardware_token(_txt_value(src) or DEFAULT_MODEL)}-srv")


def active_flags() -> tuple[bool, bool]:
    """(_miot-central records, MiWiFi-{HW}-srv A). (False, False) = idle, no multicast.

    miot follows lan_plane.mdns_miot_central and the offline floor only.
    Mesh RE must not suppress a second hub instance.
    """
    if offline_mode():
        return False, False
    miot = lanplane.open_gate(GATE)
    miwifi = lanplane.open_gate(MIWIFI_GATE)
    return miot, miwifi


def answers(
    ip: str,
    *,
    include_miot: bool = False,
    include_miwifi: bool = False,
    miwifi_host: str | None = None,
) -> dict[tuple[str, int], bytes]:
    """Record table for the selected advertisements. Both flags false => empty (idle).

    `ip` is validated rather than trusted: an address inet_aton() would reject,
    or would read as a host other than the one configured, is replaced by the
    checked advertise address, and an A record is omitted altogether when no
    usable address exists. Names and the SRV port are resolved through the
    sanitizers here, so the table can only ever hold publishable records.
    """
    table: dict[tuple[str, int], bytes] = {}
    addr = advertisable(ip)
    if not addr and (include_miot or include_miwifi):
        addr = advertisable(local_ip())
        log(f"advertise ip {ip!r} is not a usable unicast address; "
            f"using {addr or 'none — publishing no A record'}")
    rdata = socket.inet_aton(addr) if addr else b""
    if include_miot:
        instance = instance_name()
        if not instance:
            log(f"not advertising {SERVICE}: no instance name that differs from "
                f"production {production_instance()!r}")
        else:
            inst = f"{instance}.{SERVICE}"
            target_host = srv_target()
            target = f"{target_host}.local"
            srv = struct.pack(">HHH", 0, 0, srv_port()) + encode_name(target)
            table[(SERVICE, TYPE_PTR)] = record(SERVICE, TYPE_PTR, encode_name(inst), flush=False)
            table[(inst, TYPE_SRV)] = record(inst, TYPE_SRV, srv)
            table[(inst, TYPE_TXT)] = record(inst, TYPE_TXT, txt_rdata())
            # Own A is this box. Never A the live 中枢 hostname
            # (production.mdns_host / XiaoQiang; its IP is
            # central_host.resolve()): A XiaoQiang.local -> 206 stole
            # family MQTT. 备 SRV names that hostname; 主 SRV names this
            # box, so the own A is also the SRV target.
            own_host = host_name() or DEFAULT_HOSTNAME
            central_label = production_host()
            if rdata and own_host.lower() != central_label.lower():
                own = f"{own_host}.local"
                table[(own, TYPE_A)] = record(own, TYPE_A, rdata, flush=True)
            if (
                rdata
                and target_host.lower() != central_label.lower()
                and target_host.lower() != own_host.lower()
            ):
                table[(target, TYPE_A)] = record(target, TYPE_A, rdata, flush=True)
    if include_miwifi and rdata:
        name = f"{miwifi_hostname(override=miwifi_host)}.local"
        table[(name, TYPE_A)] = record(name, TYPE_A, rdata)
    return table


def reply_for(query: bytes, table: dict[tuple[str, int], bytes],
              limiter: "RecordRateLimit | None" = None) -> bytes:
    """The answer to one query, or b"" when we have nothing new to say.

    `limiter` applies RFC 6762 §6 per record: a record already multicast
    within the last second is left out, and a reply with nothing left in
    it is not sent at all. Without one (the historical shape, still used
    where the caller does its own accounting) every match is answered.
    """
    if len(query) < 12 or not table:
        return b""
    # Bound the questions we walk; a 4 KiB datagram cannot hold more anyway.
    qdcount = min(struct.unpack(">H", query[4:6])[0], 64)
    flags = struct.unpack(">H", query[2:4])[0]
    if flags & 0x8000:  # a response, not a question
        return b""
    lookup = {(n.lower(), t): rec for (n, t), rec in table.items()}
    body = b""
    count = 0
    off = 12
    answered: set[tuple[str, int]] = set()
    for _ in range(qdcount):
        name, off = decode_name(query, off)
        if off + 4 > len(query):
            break
        qtype, _qclass = struct.unpack(">HH", query[off:off + 4])
        off += 4
        wants = [qtype] if qtype != TYPE_ANY else [TYPE_PTR, TYPE_SRV, TYPE_TXT, TYPE_A]
        for want in wants:
            key = (name.lower(), want)
            rec = lookup.get(key)
            # A repeated question inside one datagram is answered once.
            if not rec or key in answered:
                continue
            if limiter is not None and not limiter.allow(key):
                continue
            answered.add(key)
            body += rec
            count += 1
    extra = b""
    extra_n = 0
    if count:
        miot_hit = any(
            typ in (TYPE_PTR, TYPE_SRV, TYPE_TXT) and "_miot-central" in name
            for name, typ in answered
        )
        if miot_hit:
            for key, rec in lookup.items():
                _n, typ = key
                if key in answered or typ not in (TYPE_SRV, TYPE_TXT, TYPE_A):
                    continue
                if limiter is not None and not limiter.allow(key):
                    continue
                answered.add(key)
                extra += rec
                extra_n += 1
    if not count:
        return b""
    return struct.pack(">HHHHHH", 0, 0x8400, 0, count, 0, extra_n) + body + extra


GATE_ROLE_MAX_AGE_S = 45.0
def central_gate_why() -> str:
    """Why the _miot-central records must not be served now, or "" when they may.
    The factory publishes the service only from a level that runs the central
    plane, and a backup stands down when it is not one. Here that means all of:
      * a fresh heartbeat (the observer's 45 s file) from production.host, so a
        primary is visible;
      * the gw_role file reads exactly `secondary`, so gw_runlevel auto has
        accepted this box as a backup (unbind, bind, none and blocked-primary
        all withhold the records);
      * that file was written within GATE_ROLE_MAX_AGE_S. gw_runlevel rewrites
        it on every 15 s auto tick, so a stopped container closes the gate.
    """
    ip = seen_fresh(production_seen_path())
    want = production_ip()
    if not ip or not want or ip != want:
        return "no fresh production heartbeat from production.host"
    path = _gw_role_path()
    try:
        st = os.lstat(path)
    except OSError:
        return "gw_role is missing"
    if not stat.S_ISREG(st.st_mode):
        return "gw_role is not a regular file"
    age = time.time() - st.st_mtime
    if age < 0 or age > GATE_ROLE_MAX_AGE_S:
        return "gw_role is stale (gw_runlevel is not running)"
    role = _gw_role()
    if role != "secondary":
        return f"gw_role is {role or 'empty'!r}, not 'secondary'"
    return ""
def central_gate_open() -> bool:
    return not central_gate_why()
def miot_keys(table: dict[tuple[str, int], bytes]) -> frozenset:
    """Keys of `table` that belong to _miot-central: everything but the MiWiFi A."""
    wifi = f"{miwifi_hostname()}.local".lower()
    return frozenset(k for k in table if k[1] != TYPE_A or k[0].lower() != wifi)
def _with_ttl(rec: bytes, ttl: int) -> bytes:
    """`rec` (an encoded resource record) with its TTL field replaced."""
    _name, off = decode_name(rec, 0)
    if off + 10 > len(rec):
        return rec
    return rec[:off + 4] + struct.pack(">I", ttl) + rec[off + 8:]
def goodbye(table: dict[tuple[str, int], bytes]) -> bytes:
    """RFC 6762 §10.1 goodbye: the same records announced with TTL 0."""
    return announcement({k: _with_ttl(v, 0) for k, v in table.items()})
_GOODBYE = b""
_GOODBYE_LOCK = threading.Lock()
def _arm_goodbye(payload: bytes) -> None:
    global _GOODBYE
    with _GOODBYE_LOCK:
        _GOODBYE = payload
def send_goodbye(sock) -> bool:
    """Multicast the armed goodbye once. True when it went out.
    Armed while the _miot-central records are being served, so every way out
    (the gate closing, close() from run.py, the loop ending) withdraws them
    instead of leaving caches to keep the record for TTL seconds.
    """
    global _GOODBYE
    with _GOODBYE_LOCK:
        payload, _GOODBYE = _GOODBYE, b""
    if not payload or sock is None:
        return False
    try:
        sock.sendto(payload, (GROUP, MPORT))
    except (OSError, ValueError) as exc:
        log(f"goodbye not sent: {exc}")
        return False
    return True
def holddown_s(flaps: int) -> float:
    """Hold-down after the `flaps`-th withdrawal: 5 min, doubling, capped at 1 h."""
    return min(HOLDDOWN_MIN_S * (2 ** max(0, flaps - 1)), HOLDDOWN_MAX_S)


def announcement(table: dict[tuple[str, int], bytes]) -> bytes:
    recs = list(table.values())
    if not recs:
        return b""
    return struct.pack(">HHHHHH", 0, 0x8400, 0, len(recs), 0, 0) + b"".join(recs)


def _announce_txt(sock, table: dict[tuple[str, int], bytes],
                  limiter: "RecordRateLimit") -> bool:
    """Multicast the current TXT record on its own. True when it went out.

    Only the TXT record: the SRV, PTR and A records did not change, and
    re-sending them would spend their budget for nothing. Returns False
    when the per-record budget is not there yet — the record is already
    updated in `table`, so the next query answers with it regardless.
    """
    keys = [k for k in table if k[1] == TYPE_TXT]
    if not keys or not limiter.allow(keys[0]):
        return False
    try:
        sock.sendto(announcement({keys[0]: table[keys[0]]}), (GROUP, MPORT))
    except OSError as exc:
        if sock.fileno() < 0:
            return False
        log(f"txt re-announce failed: {exc}")
        return False
    return True


def _idle_why() -> str:
    if offline_mode():
        pinned = "/".join(name for name in OFFLINE_ENV_VARS if _env_flag(name))
        return f"{pinned} is set"
    seen: list[str] = []
    for name in (GATE, MIWIFI_GATE):
        why = lanplane.why_closed(name)
        if why and why not in seen:
            seen.append(why)
    return "; ".join(seen) or "gate closed"


def _park() -> None:
    """Idle until close(): no socket, no multicast membership, no answers."""
    while not _CLOSED.wait(ROLE_LEASE_REFRESH_S):
        refresh_role_lease()


_HELP_WORDS = ("-h", "--help", "help")

USAGE = """usage: mdns_advertise.py   (takes no arguments)
  Advertises _miot-central._tcp and MiWiFi-{HW}-srv.local A on 224.0.0.251.
  Gated by lan_plane.enabled plus lan_plane.mdns_miot_central /
  lan_plane.miwifi_discovery in hub.yaml, and never edits that file. While a
  gate is closed, or XH_OFFLINE=1 is set, it prints why and idles: no socket,
  no multicast membership, no answers.
  Normally started by lan/run.py inside the sidecar container; `xh lan start`
  arms it (hub.yaml gates plus the arm flag). There is no compose profile for
  the LAN plane."""


def argless(argv, prog: str, usage: str):
    """None to go on running, or the exit status for an argv we will not run.

    These two workers took no arguments and read none either, so every word on
    the command line was dropped and `main()` ran anyway. That is worse here
    than in the scripts the same guard was added to, because what "ran anyway"
    means is a socket:

      * `python3 lan/miio_lan.py --help` bound udp/54321 and served the miio
        responder until it was killed, and
      * `python3 lan/mdns_advertise.py --help` printed the gate refusal and
        then parked forever in _park().

    Neither ever answered the question that was asked, and the first one is
    the case scripts/xh's help comment is about: help must never dispatch.
    A typo behaves identically, and both of these are operator-facing entry
    points — scripts/lan.sh and lan/run.py are not the only ways in, which is
    the same reason lan/miio_probe.py re-checks a gate scripts/lan.sh has
    already checked.

    argv is None for the two callers that legitimately pass nothing: the
    thread target in lan/run.py and the tests. Only the `__main__` block hands
    over sys.argv, so a test runner's own flags cannot be read as ours.

    Repeated in lan/miio_lan.py rather than shared: these two are sibling
    workers that run.py imports independently, and coupling one's argument
    check to the other's importability would make a broken env var read by one
    module's body into a usage error from the other.
    """
    if argv is None:
        return None
    try:
        args = [str(word) for word in argv]
    except TypeError:
        args = []
    if not args:
        return None
    # write_line(), not a bare write: these are the last thing this process
    # does before returning a status it documents, and a sink that has gone
    # replaced that status with a traceback and a 1. See loglimit.write_line().
    if len(args) == 1 and args[0] in _HELP_WORDS:
        write_line(sys.stdout, usage + "\n")
        return 0
    write_line(
        sys.stderr,
        f"{prog}: unexpected argument {args[0]!r} (this takes none)\n{usage}\n"
    )
    return 2


def idle_closed() -> None:
    log(f"not advertising: {_idle_why()}")
    log(f"would publish {instance_name() or '(no instance)'}.{SERVICE} on "
        f":{srv_port()} and {miwifi_hostname()}.local A; "
        f"production instance is {production_instance()}")
    _park()


def main(argv: list[str] | None = None) -> int:
    status = argless(argv, "mdns_advertise.py", USAGE)
    if status is not None:
        return status
    # Claimed before anything is bound, and before the gates are even read: a
    # second advertiser publishing the same profile mid is not a duplicate
    # record, it is the family's gateways going blind. claim_role() is the one
    # answer for both pid namespaces (a host process and the compose observer
    # cannot see each other's pids, which is what the lease is for), so the
    # check has to be here rather than in whichever caller remembered it.
    why = claim_role(observer_mode())
    if why:
        log(why)
        if __name__ == "__main__":
            raise SystemExit(1)
        # Imported, so the caller is lan/run.py's supervisor thread: parking
        # keeps the worker alive and quiet until close() rather than returning
        # into a restart loop for a role another process already holds.
        _park()
        return 1
    try:
        return _main_claimed()
    finally:
        _release_role()


def _main_claimed() -> int:
    if observer_mode():
        # Observing the live 中枢 and building local advertisements are mutually
        # exclusive; the observer path never reaches answers().
        observe_production()
        return 0
    miot, miwifi = active_flags()
    if not miot and not miwifi:
        idle_closed()
        return 0
    ip = local_ip()
    table = answers(ip, include_miot=miot, include_miwifi=miwifi)
    if not table:
        # Every requested record was refused by validation (see the log above);
        # binding :5353 to answer nothing would be worse than staying idle.
        log("nothing publishable after validating instance/host/ip; not joining multicast")
        _park()
        return 0
    # The _miot-central records follow the factory lifecycle (central_gate_why):
    # they are served only while production.host is a visible primary and this
    # box is an accepted `secondary`. The MiWiFi A is not part of that.
    miot_set = miot_keys(table)
    def served() -> dict[tuple[str, int], bytes]:
        if not miot_set or gate_open:
            return table
        return {k: v for k, v in table.items() if k not in miot_set}
    gate_open = False
    if miot_set:
        why_closed = central_gate_why()
        gate_open = not why_closed
        if why_closed:
            log(f"_miot-central withheld: {why_closed}")
    published = {name for (name, _rtype) in table}
    parts: list[str] = []
    if miot and instance_name():
        parts.append(
            f"{instance_name()}.{SERVICE} SRV {srv_target()}.local:{srv_port()} "
            f"(A {ip} only if not 主 hostname) — {lanplane.risk(GATE)}"
        )
    if miwifi and f"{miwifi_hostname()}.local" in published:
        parts.append(f"{miwifi_hostname()}.local A -> {ip} — {lanplane.risk(MIWIFI_GATE)}")
    log("advertising " + "; ".join(parts))
    if _CLOSED.is_set():
        # A stop signal that arrives while this worker is still starting must
        # not leave :5353 bound with a multicast membership and nobody left to
        # serve it. close() only releases the socket it was handed, so one
        # registered *after* it ran is one it never saw: run.py's join then
        # waited out its whole timeout on a worker parked in recvfrom, and the
        # container held the group membership until SIGKILL. lan/miio_lan.py
        # main() has had this check; this worker did not.
        log("stop requested before bind; no socket opened")
        return 0
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    _register(sock)
    try:
        if _CLOSED.is_set():
            # And close() can land in the window between that check and the
            # register, which is the same miss one instruction later.
            log("stop requested during bind; releasing the socket")
            return 0
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if hasattr(socket, "SO_REUSEPORT"):
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
        try:
            sock.bind(("", MPORT))
        except OSError as exc:
            log(f"bind :{MPORT} failed: {exc}")
            raise SystemExit(1) from exc
        # Join on the advertise IP when it is bound; otherwise INADDR_ANY.
        # The A record still publishes local.host (.206), not the membership address.
        membership = ip
        try:
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP,
                            socket.inet_aton(GROUP) + socket.inet_aton(membership))
        except OSError as exc:
            membership = "0.0.0.0"
            log(f"multicast join {ip} failed ({exc}); joining {membership}")
            try:
                sock.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP,
                                socket.inet_aton(GROUP) + socket.inet_aton(membership))
            except OSError as fallback_exc:
                log(f"multicast join {membership} failed: {fallback_exc}")
                raise SystemExit(1) from fallback_exc
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 255)
        # A 1 s receive timeout so the gate is re-read on a quiet LAN too.
        sock.settimeout(1.0)
        limiter = RecordRateLimit()
        if gate_open:
            _arm_goodbye(goodbye({k: v for k, v in table.items() if k in miot_set}))
        for _ in range(3):  # standard startup announcements
            announce = announcement(served())
            if announce:
                try:
                    sock.sendto(announce, (GROUP, MPORT))
                except OSError as exc:
                    if sock.fileno() < 0:  # close() raced the startup window
                        log("socket closed; exiting")
                        return 0
                    log(f"announce failed: {exc}")
                else:
                    # These went to the group too, so they count against the
                    # per-record budget a query would otherwise spend now.
                    limiter.mark(served())
            if _CLOSED.wait(1):
                log("socket closed; exiting")
                return 0
        errors = 0
        txt_checked_at = 0.0
        gate_checked_at = _mono()
        # Hold-down state (see HOLDDOWN_MIN_S). published_at is when the
        # records last went out, None while they are withheld.
        flaps = 0
        holddown_until = 0.0
        held_logged = False
        published_at = _mono() if gate_open else None
        # Not `while True`: close() sets _CLOSED and pokes the socket, and a
        # poke that lands between the recvfrom() returning and the fd being
        # closed used to be answered as an ordinary (empty) query and looped
        # on. Same condition lan/miio_lan.py serve() runs under.
        while not _CLOSED.is_set():
            refresh_role_lease()
            try:
                data, peer = sock.recvfrom(4096)
                errors = 0
            except socket.timeout:
                data, peer = None, None
                errors = 0
            except OSError as exc:
                if sock.fileno() < 0 or _CLOSED.is_set():
                    log("socket closed; exiting")
                    break
                errors += 1
                log(f"recv failed: {exc}")
                if errors >= 5:
                    log("too many consecutive recv errors; exiting")
                    raise SystemExit(1) from exc
                # Waited on the stop event rather than slept: a stop that
                # lands inside the backoff is otherwise dead time on the way
                # out, with the container's grace period already running.
                if _CLOSED.wait(0.2):
                    break
                continue
            # Re-read the gate at most once per RECORD_MIN_INTERVAL, on timeouts
            # as well as datagrams. open -> closed withdraws the records with a
            # TTL 0 goodbye; closed -> open announces them again.
            now = _mono()
            if miot_set and now - gate_checked_at >= RECORD_MIN_INTERVAL:
                gate_checked_at = now
                why_closed = central_gate_why()
                if gate_open and why_closed:
                    gate_open = False
                    send_goodbye(sock)
                    limiter.reset()
                    if published_at is not None and now - published_at >= HOLDDOWN_RESET_S:
                        flaps = 0
                    published_at = None
                    flaps += 1
                    hold = holddown_s(flaps)
                    holddown_until = now + hold
                    held_logged = False
                    log(f"_miot-central withdrawn: {why_closed}; flap #{flaps}, "
                        f"held down for {hold:.0f} s")
                elif not gate_open and not why_closed:
                    if now < holddown_until:
                        if not held_logged:
                            held_logged = True
                            log(f"_miot-central stays withheld: held down for "
                                f"{holddown_until - now:.0f} s more after flap #{flaps}")
                    else:
                        gate_open = True
                        published_at = now
                        announce = announcement({k: v for k, v in table.items() if k in miot_set})
                        gone = False
                        for n in range(REANNOUNCE_COUNT):
                            try:
                                sock.sendto(announce, (GROUP, MPORT))
                            except OSError as exc:
                                if sock.fileno() < 0:
                                    gone = True
                                    break
                                log(f"announce failed: {exc}")
                            else:
                                limiter.mark(miot_set)
                            if n + 1 < REANNOUNCE_COUNT and _CLOSED.wait(1):
                                gone = True
                                break
                        if gone:
                            log("socket closed; exiting")
                            break
                        log("_miot-central published: production.host is a visible primary and this box is secondary")
                if gate_open:
                    _arm_goodbye(goodbye({k: v for k, v in table.items() if k in miot_set}))
            if data is None:
                continue
            # RFC 6762 §8.4: a record that changed has to be announced, not
            # just served on the next query — a resolver holds the old TXT
            # for up to TTL seconds. The limiter still applies, so a
            # flapping dinfo.json cannot turn into a multicast flood.
            #
            # Checked at most once per RECORD_MIN_INTERVAL because this loop
            # wakes for every datagram 224.0.0.251 carries — other hosts'
            # announcements, queries for names we do not hold, a peer looping
            # requests — and refresh_txt() stats both store files each time.
            # That made the syscall rate against identity/current the
            # segment's to choose rather than ours. Nothing is published any
            # later for it: the re-announcement it feeds already waits on the
            # same per-record budget.
            now = time.monotonic()
            if now - txt_checked_at >= RECORD_MIN_INTERVAL:
                txt_checked_at = now
                if refresh_txt(table) and gate_open and _announce_txt(sock, table, limiter):
                    query_log("identity changed; re-announced TXT")
            _maybe_reflect(data, peer, sock)
            out = reply_for(data, served(), limiter)
            if not out:
                continue
            try:
                sock.sendto(out, (GROUP, MPORT))
            except OSError as exc:
                # One failed answer (interface down, EMSGSIZE) must not end the
                # loop for every other querier.
                if sock.fileno() < 0:
                    log("socket closed; exiting")
                    break
                query_log(f"answer to {peer[0]} failed: {exc}")
                continue
            query_log(f"answered query from {peer[0]}")
    except KeyboardInterrupt:
        log("interrupted; shutting down")
    finally:
        _register(None)
        _close_reflect()
        # Withdraw whatever is still being served before the socket goes (a
        # close() from run.py has already sent it and cleared the payload).
        send_goodbye(sock)
        sock.close()
        # After the socket is down so the count is final: query_log logs a line
        # per query off the multicast group, whose volume is decided by whatever
        # else is on the LAN, and the last window's count is the only record of
        # how loud it got.
        flush_all()
    # The one path out of this function that had no return, and the only one
    # that gets here having actually advertised: the receive loop ends when
    # close() sets _CLOSED, when the fd goes away under it, or on a
    # KeyboardInterrupt caught above. All three are an orderly stop, so 0 —
    # the same answer the five early returns above give, and the same one
    # lan/miio_lan.py main() gives after its own serve() returns.
    #
    # `-> int` was therefore false for the deployed path. It survived because
    # of two accidents: lan/run.py uses this as a thread target and discards
    # the value, and SystemExit(None) happens to exit 0, so the `__main__`
    # block below reported the right status for the wrong reason. Neither
    # covers a caller that reads the number — scripts/status.sh already runs
    # this module's siblings for their exit codes — and a stop path whose
    # success depends on None and 0 being interchangeable is one instruction
    # away from reporting a clean shutdown as a failure.
    return 0


def _term(_signum, _frame):
    raise KeyboardInterrupt


def run_as_script(argv: list[str] | None) -> int:
    """main() for `python -m lan.mdns_advertise`, with SIGTERM = a clean stop.

    lan/mac_run.py stops this child with killpg(SIGTERM). With the default
    disposition that kills the process outright, so neither close() nor the
    `finally` in main() could send the TTL 0 goodbye and the 0x04 record sat in
    LAN caches for TTL seconds. Raising KeyboardInterrupt (which main() already
    turns into an orderly stop) takes no lock inside the handler, unlike
    close(), which could deadlock against the lock the interrupted frame holds.
    The sidecar copy runs as a thread and is stopped by close() instead.
    """
    old = {}
    if threading.current_thread() is threading.main_thread():
        for sig in (signal.SIGTERM, signal.SIGINT):
            try:
                old[sig] = signal.signal(sig, _term)
            except (OSError, ValueError):
                pass
    try:
        return main(argv)
    except KeyboardInterrupt:
        log("interrupted; shutting down")
        return 0
    finally:
        for sig, handler in old.items():
            try:
                signal.signal(sig, handler)
            except (OSError, ValueError, TypeError):
                pass


if __name__ == "__main__":
    raise SystemExit(run_as_script(sys.argv[1:]))
