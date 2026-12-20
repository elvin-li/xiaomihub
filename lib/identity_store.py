"""Local sidecar identity store (equivalent of Xiaoqiang ``miio_client_helper_nomqtt.sh``).

Manages ``dinfo.json``, ``secrets.json``, and ``uci-miio_ot`` under a pinned root:
  - Production DID, host, MAC, and hostname are refused unless ``allow_production=True``
    or ``lanplane.open_gate("allow_production_identity")`` is open.
  - Tokens and stored values are never logged or embedded in exception messages.
  - Writes are atomic ``0600`` files with data + parent directory ``fsync`` and stale
    temp cleanup; corrupt store files are quarantined to ``*.corrupt`` (``0600``).
  - Reads/writes are serialized via ``threading.RLock`` + ``fcntl.flock`` on an
    ``O_NOFOLLOW`` regular lock file (``LOCK_SH`` for reads without ``O_CREAT``,
    ``LOCK_EX`` for read-modify-write cycles).
"""
from __future__ import annotations

import errno
import fcntl
import ipaddress
import json
import math
import os
import re
import stat
import threading
import time
import unicodedata
from contextlib import contextmanager, suppress
from pathlib import Path

try:
    import safeio
except ImportError:
    from lib import safeio  # type: ignore[no-redef]

PUBLIC = ("did", "model", "vendor", "mac", "source_host", "displayName", "routername")
SECRET_KEYS = ("miot_key", "token", "bind_key", "partner_id", "country")

# Cap public fields early so oversized inputs cannot burn CPU in numeric normalizers.
MAX_PUBLIC = 256
MAX_SECRET = 1024

MAX_STORE_BYTES = 1 << 20
# Bounded below json.dumps(indent=2) recursion limit so accepted documents remain writable.
MAX_JSON_DEPTH = 64

# Allowed characters for single-quoted UCI values (matched via fullmatch()).
_UCI_SAFE_RE = re.compile(r"^[A-Za-z0-9+/=:_.\-]{1,256}$")
# C0, DEL, C1, and Unicode line/paragraph separators (matches luci_shim and miio_lan).
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")

_STALE_TMP_AGE = 3600.0

LOCK_FILE = "identity.lock"
DEFAULT_LOCK_TIMEOUT = 5.0
MAX_LOCK_TIMEOUT = 300.0
_LOCK_POLL = 0.01


def _safe_lock_timeout(value: object) -> float:
    """Clamp ``value`` to ``[0, MAX_LOCK_TIMEOUT]``, returning ``DEFAULT_LOCK_TIMEOUT`` otherwise."""
    try:
        seconds = float(value)
    except (TypeError, ValueError, OverflowError):
        return DEFAULT_LOCK_TIMEOUT
    if not math.isfinite(seconds) or seconds < 0.0:
        return DEFAULT_LOCK_TIMEOUT
    return min(seconds, MAX_LOCK_TIMEOUT)


def _encodable(val: str) -> bool:
    """Return True when ``val`` encodes cleanly as UTF-8 (rejects lone surrogates)."""
    try:
        val.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def _uci_safe(val: str) -> bool:
    """Return True when ``val`` is safe as a single-quoted UCI option value."""
    return bool(isinstance(val, str) and _UCI_SAFE_RE.fullmatch(val))


def _hub_get(dotted: str, default: str = "") -> str:
    try:
        from hubconf import get
    except ImportError:
        return default
    try:
        value = get(dotted, default)
    except Exception:
        return default
    # Missing, blank, or non-scalar hub.yaml values fall back to built-in production defaults.
    return str(value) if isinstance(value, (str, int)) and str(value).strip() else default


def production_did() -> str:
    return _hub_get("production.did", "100000001")


def production_host() -> str:
    return _hub_get("production.host", "192.168.1.202")


def production_mac() -> str:
    return _hub_get("production.lan_mac", "02:00:00:00:02:02")


def production_hostname() -> str:
    return _hub_get("production.mdns_host", "XiaoQiang")


def _gate_allows_production() -> bool:
    """Return True only when ``allow_production_identity`` is explicitly open in ``hub.yaml``."""
    try:
        import lanplane

        return bool(lanplane.open_gate("allow_production_identity"))
    except Exception:
        return False


def _norm_did(did: str) -> str:
    """Normalize DID identically to ``response_dinfo()`` so int()-parseable spellings match."""
    did = str(did or "").strip()
    if not did or len(did) > MAX_PUBLIC:
        return did
    try:
        return str(int(did))
    except ValueError:
        return did


def _octet(part: str, base_hint: bool = True) -> int | None:
    """Parse one ASCII ``inet_aton``-style numeric field (decimal, 0-octal, or 0x-hex)."""
    if not part or not part.isascii():
        return None
    digits, base = part, 10
    if base_hint and len(part) > 2 and part[:2] == "0x":
        digits, base = part[2:], 16
    elif base_hint and len(part) > 1 and part[0] == "0":
        digits, base = part[1:], 8
    allowed = "0123456789abcdef"[:base]
    if not digits or any(c not in allowed for c in digits):
        return None
    return int(digits, base)


def _dotted_quad(host: str) -> str:
    """Return canonical ``a.b.c.d`` for any ``inet_aton`` IPv4 spelling, else ``""``.

    Examples for 192.168.1.202: "0xc0.0xa8.0x1.0xca", "0300.0250.01.0312",
    "192.168.458", and "3232235978".
    """
    parts = host.split(".")
    if not 1 <= len(parts) <= 4:
        return ""
    values = []
    for part in parts:
        value = _octet(part)
        if value is None:
            return ""
        values.append(value)
    *head, tail = values
    if any(v > 0xFF for v in head) or tail >= 1 << (8 * (4 - len(head))):
        return ""
    packed = tail
    for i, value in enumerate(head):
        packed |= value << (8 * (3 - i))
    return ".".join(str((packed >> shift) & 0xFF) for shift in (24, 16, 8, 0))


def _embedded_ipv4(addr: ipaddress.IPv6Address) -> str:
    """Return the underlying IPv4 address for IPv4-mapped or IPv4-compatible IPv6 literals."""
    mapped = addr.ipv4_mapped
    if mapped is not None:
        return str(mapped)
    packed = addr.packed
    if packed[:12] == b"\x00" * 12 and packed[12] != 0:
        return str(ipaddress.IPv4Address(packed[12:]))
    return ""


# IDNA label separators beyond ASCII "." (RFC 3490 §3.1, UTS #46 §4.1).
_IDNA_DOTS = str.maketrans({"\u3002": ".", "\uff0e": ".", "\uff61": "."})


def _resolver_fold(host: str) -> str:
    """Apply C-string NUL truncation and IDNA/NFKC dot folding matching ``getaddrinfo``."""
    text = str(host or "")
    nul = text.find("\x00")
    if nul >= 0:
        text = text[:nul]
    try:
        text = unicodedata.normalize("NFKC", text)
    except (TypeError, ValueError):
        pass
    return text.translate(_IDNA_DOTS)


def _norm_host(host: str) -> str:
    """Normalize host/IP literal (brackets, ``:port``, trailing dots, ``inet_aton``, IPv6)."""
    host = _resolver_fold(host).strip().lower()
    if host.startswith("[") and "]" in host:
        host = host[1:host.index("]")]
    elif host.count(":") == 1:
        host = host.split(":", 1)[0]
    host = host.rstrip(".")
    if not host or len(host) > MAX_PUBLIC:
        return host
    quad = _dotted_quad(host)
    if quad:
        return quad
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        return host
    if isinstance(addr, ipaddress.IPv6Address):
        return _embedded_ipv4(addr) or str(addr)
    return str(addr)


def is_production_did(did) -> bool:
    """Return True when ``did`` matches ``production_did()`` in any ``int()`` spelling."""
    did = _norm_did(_text(did) if not isinstance(did, str) else did)
    return bool(did) and did == _norm_did(production_did())


def _prod_host_norm() -> str:
    return _norm_host(production_host())


def matches_production_ip(addr) -> bool:
    """Return True when IP address literal ``addr`` matches ``production_host()``."""
    norm = _norm_host(_text(addr) if not isinstance(addr, str) else addr)
    return bool(norm) and norm == _prod_host_norm()


def resolve_host_is_production(
    host,
    port: int = 0,
    *,
    timeout: float = 2.0,
) -> bool:
    """Resolve ``host`` within ``timeout`` seconds and check all IPs against ``production_host()``.

    Returns True if the literal itself or any resolved IP matches the
    configured production host (including IPv4-mapped IPv6 addresses).
    Raises ``TimeoutError`` if DNS resolution exceeds ``timeout``.
    """
    raw = _text(host) if not isinstance(host, str) else host
    norm = _norm_host(raw)
    if not norm:
        return False
    target = _prod_host_norm()
    if norm == target:
        return True
    try:
        ipaddress.ip_address(norm)
        return False
    except ValueError:
        pass
    import socket
    import threading

    done = threading.Event()
    result: dict = {}

    def _lookup() -> None:
        try:
            result["infos"] = socket.getaddrinfo(norm, port, 0, socket.SOCK_STREAM)
        except BaseException as exc:
            result["err"] = exc
        finally:
            done.set()

    t = threading.Thread(target=_lookup, daemon=True)
    t.start()
    if not done.wait(max(0.01, float(timeout))):
        raise TimeoutError(f"DNS lookup timed out while checking {norm!r}")
    if "err" in result:
        err = result["err"]
        if isinstance(err, OSError):
            raise err
        raise RuntimeError(f"DNS lookup failed while checking {norm!r}") from err
    for info in result.get("infos") or ():
        sockaddr = info[4] if len(info) >= 5 else None
        if not sockaddr:
            continue
        if _norm_host(sockaddr[0]) == target:
            return True
    return False


def is_production_host(host, *, resolve: bool = False, timeout: float = 2.0) -> bool:
    """Return True when ``host`` matches ``production_host()``.

    By default compares canonicalized literals/spellings without DNS traffic.
    Pass ``resolve=True`` to also resolve hostnames (bounded by ``timeout``)
    and check every returned address against ``production_host()``.
    """
    norm = _norm_host(_text(host) if not isinstance(host, str) else host)
    if not norm:
        return False
    if norm == _prod_host_norm():
        return True
    if resolve:
        return resolve_host_is_production(norm, timeout=timeout)
    return False


def _norm_mac(mac: str) -> str:
    """Normalize a 6-octet MAC address to lowercase ``xx:xx:xx:xx:xx:xx``."""
    text = str(mac or "").strip()
    if not text or len(text) > MAX_PUBLIC:
        return ""
    try:
        text = unicodedata.normalize("NFKC", text)
    except (TypeError, ValueError):
        return ""
    compact = "".join(ch for ch in text.lower() if ch in "0123456789abcdef")
    if len(compact) != 12:
        return ""
    return ":".join(compact[i : i + 2] for i in range(0, 12, 2))


def is_production_mac(mac) -> bool:
    """Return True when ``mac`` matches ``production_mac()`` in any 6-octet spelling."""
    mac = _norm_mac(_text(mac) if not isinstance(mac, str) else mac)
    return bool(mac) and mac == _norm_mac(production_mac())


def _norm_hostname(name: str) -> str:
    """Normalize display/router name via NFKC + casefold."""
    text = str(name or "").strip()
    if not text or len(text) > MAX_PUBLIC:
        return ""
    try:
        text = unicodedata.normalize("NFKC", text)
    except (TypeError, ValueError):
        return ""
    return text.casefold()


def is_production_hostname(name) -> bool:
    """Return True when ``name`` matches ``production_hostname()`` case-insensitively."""
    name = _norm_hostname(_text(name) if not isinstance(name, str) else name)
    return bool(name) and name == _norm_hostname(production_hostname())


def empty_dinfo() -> dict:
    return {
        "did": "",
        "model": "xiaomi.router.rd08",
        "vendor": "xiaomi",
        "mac": "",
        "has_key": False,
        "bound": False,
        "source_host": "",
    }


def read_json(path: Path) -> dict:
    """Read a bounded UTF-8 JSON object up to ``MAX_STORE_BYTES`` and ``MAX_JSON_DEPTH``, else ``{}``."""
    data = safeio.read_json_capped(Path(path), MAX_STORE_BYTES, follow_symlinks=True)
    if not isinstance(data, dict) or _json_too_deep(data):
        return {}
    return data


_CORRUPT = object()


def _load_store_json(path: Path, *, raise_io: bool = False):
    """Read a store file with ``O_NOFOLLOW | O_NONBLOCK``: ``dict``, ``None`` (absent), or ``_CORRUPT``."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENXIO):
            return _CORRUPT
        if exc.errno == errno.ENOENT:
            return None
        if raise_io:
            raise
        return None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_STORE_BYTES:
            return _CORRUPT
        chunks: list[bytes] = []
        total = 0
        limit = MAX_STORE_BYTES + 1
        while total < limit:
            chunk = os.read(fd, min(65536, limit - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
    except OSError:
        if raise_io:
            raise
        return None
    finally:
        os.close(fd)
    raw = b"".join(chunks)
    if len(raw) > MAX_STORE_BYTES:
        return _CORRUPT
    try:
        data = json.loads(raw.decode("utf-8"))
    except (json.JSONDecodeError, UnicodeError, RecursionError):
        return _CORRUPT
    if not isinstance(data, dict) or _json_too_deep(data):
        return _CORRUPT
    return data


def _json_too_deep(data: object, max_depth: int = MAX_JSON_DEPTH) -> bool:
    """Iteratively return True when ``data`` nests more than ``max_depth`` containers deep."""
    stack: list[tuple[object, int]] = [(data, 0)]
    while stack:
        cur, depth = stack.pop()
        if isinstance(cur, dict):
            nxt = cur.values()
        elif isinstance(cur, (list, tuple)):
            nxt = cur
        else:
            continue
        if depth >= max_depth:
            return True
        deeper = depth + 1
        stack.extend((value, deeper) for value in nxt)
    return False


def _read_store(path: Path) -> dict:
    """Read a store file without modifying or quarantining on disk."""
    data = _load_store_json(path)
    return data if isinstance(data, dict) else {}


def write_private(path: Path, text: str) -> None:
    """Atomically write UTF-8 text with ``0600`` mode, data fsync, and parent dir fsync."""
    path = Path(path)
    safeio.sweep_stale_tmp(path.parent, f".{path.name}.", max_age_s=_STALE_TMP_AGE)
    safeio.atomic_write_text(
        path,
        text,
        mode=0o600,
        sync=True,
        fsync_parent=True,
        refuse_symlink=False,
    )


def _dump_json(data: dict) -> str:
    """Serialize ``data`` as UTF-8 JSON with ASCII fallback for lone surrogates."""
    return safeio.dump_json_utf8(data, indent=2)


def write_json(path: Path, data: dict) -> None:
    write_private(path, _dump_json(data))


def _quarantine_corrupt(path: Path) -> None:
    """Rename a corrupt store file to ``*.corrupt`` and enforce ``0600`` mode."""
    corrupt = path.with_name(path.name + ".corrupt")
    try:
        os.replace(path, corrupt)
    except OSError:
        return
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(corrupt, flags)
    except OSError:
        return
    try:
        if stat.S_ISREG(os.fstat(fd).st_mode):
            os.fchmod(fd, 0o600)
    except OSError:
        pass
    finally:
        with suppress(OSError):
            os.close(fd)


def _read_for_update(path: Path) -> dict:
    """Read a store file for mutation, quarantining corrupt content and propagating I/O errors."""
    data = _load_store_json(path, raise_io=True)
    if data is _CORRUPT:
        _quarantine_corrupt(path)
        return {}
    return data if isinstance(data, dict) else {}


def _text(value) -> str:
    """Convert scalar string/int values to ``str``, returning ``""`` for booleans/containers."""
    if isinstance(value, str):
        return value
    if isinstance(value, int) and not isinstance(value, bool):
        return str(value)
    return ""


def _as_bound(value) -> bool:
    """Normalize JSON/form ``bound`` using canonical truthy flags."""
    return bool(safeio.parse_bool(value))


def _uid_from_partner_id(raw) -> int | None:
    """Return ASCII digit ``partner_id`` as an int, or ``None``."""
    text = _text(raw).strip()
    if not text or not text.isascii() or not text.isdigit() or len(text) > 32:
        return None
    return int(text)


def normalize_root(root) -> Path:
    """Return absolute normalized store root, refusing empty, NUL, or ``..`` paths."""
    try:
        text = os.fspath(root)
    except TypeError:
        raise ValueError("identity store root must be a path") from None
    if isinstance(text, bytes):
        text = text.decode("utf-8", "surrogateescape")
    if not text or not text.strip():
        raise ValueError("identity store root must not be empty")
    if "\x00" in text:
        raise ValueError("identity store root must not contain NUL")
    resolved = Path(os.path.normpath(os.path.abspath(text)))
    if os.pardir in Path(text).parts or os.pardir in resolved.parts:
        raise ValueError("identity store root must not contain '..'")
    return resolved


def usable_root(root) -> Path | None:
    """Return ``normalize_root(root)``, or ``None`` when ``root`` is refused."""
    try:
        return normalize_root(root)
    except (TypeError, ValueError):
        return None


class IdentityStore:
    FILES = ("dinfo.json", "secrets.json", "uci-miio_ot")

    def __init__(self, root: Path, lock_timeout: float = DEFAULT_LOCK_TIMEOUT):
        self.root = normalize_root(root)
        self.dinfo_path = self._child("dinfo.json")
        self.secrets_path = self._child("secrets.json")
        self.uci_path = self._child("uci-miio_ot")
        self.lock_path = self.root / LOCK_FILE
        self.lock_timeout = _safe_lock_timeout(lock_timeout)
        self._lock = threading.RLock()
        self._flock_fd = -1
        self._flock_depth = 0
        self._flock_shared = False

    def _child(self, name: str) -> Path:
        if name not in self.FILES or os.sep in name or "/" in name:
            raise ValueError(f"identity store file {name!r} not allowed")
        child = self.root / name
        if child.parent != self.root:
            raise ValueError(f"identity store file {name!r} not allowed")
        return child

    def _open_lock_file(self, *, shared: bool = False) -> int:
        """Open ``identity.lock`` with ``O_NOFOLLOW | O_NONBLOCK`` and verify regular file.

        Shared readers open ``O_RDONLY`` without ``O_CREAT`` (raising ``ENOENT`` if absent);
        exclusive writers create with ``O_RDWR | O_CREAT`` and enforce ``0600``.
        """
        flags = os.O_NOFOLLOW | os.O_NONBLOCK
        if shared:
            fd = os.open(self.lock_path, flags | os.O_RDONLY)
        else:
            self.root.mkdir(parents=True, exist_ok=True)
            fd = os.open(self.lock_path, flags | os.O_RDWR | os.O_CREAT, 0o600)
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise ValueError(f"identity store lock file is not a regular file: {LOCK_FILE}")
            if not shared:
                with suppress(OSError):
                    os.fchmod(fd, 0o600)
        except BaseException:
            os.close(fd)
            raise
        return fd

    @staticmethod
    def _try_flock(fd: int, op: int) -> bool:
        try:
            fcntl.flock(fd, op | fcntl.LOCK_NB)
            return True
        except (BlockingIOError, InterruptedError, PermissionError):
            return False

    def _flock_with_deadline(self, fd: int, deadline: float, op: int = fcntl.LOCK_EX) -> None:
        sleep_s = _LOCK_POLL
        while not self._try_flock(fd, op):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(
                    f"identity store lock timeout after {self.lock_timeout:.1f}s"
                    f" waiting on {self.lock_path.name} (held by another process)"
                ) from None
            time.sleep(min(sleep_s, remaining))
            sleep_s = min(0.05, sleep_s * 1.5)

    @contextmanager
    def _locked(self, timeout: float | None = None, shared: bool = False):
        """Acquire thread RLock and cross-process ``flock`` (shared or exclusive, re-entrant)."""
        timeout = self.lock_timeout if timeout is None else _safe_lock_timeout(timeout)
        deadline = time.monotonic() + timeout
        if not self._lock.acquire(timeout=timeout):
            raise TimeoutError(
                f"identity store lock timeout after {timeout:.1f}s waiting on in-process writers"
            )
        try:
            if self._flock_depth == 0:
                fd = None
                try:
                    fd = self._open_lock_file(shared=shared)
                except OSError as exc:
                    if not (shared and exc.errno == errno.ENOENT):
                        raise
                if fd is not None:
                    try:
                        self._flock_with_deadline(
                            fd, deadline, fcntl.LOCK_SH if shared else fcntl.LOCK_EX
                        )
                    except BaseException:
                        os.close(fd)
                        raise
                    self._flock_fd = fd
                else:
                    self._flock_fd = -1
                self._flock_shared = shared
            elif self._flock_shared and not shared:
                raise RuntimeError("identity store lock: cannot upgrade shared read lock to exclusive")
            self._flock_depth += 1
            try:
                yield
            finally:
                self._flock_depth -= 1
                if self._flock_depth == 0:
                    fd, self._flock_fd = self._flock_fd, -1
                    self._flock_shared = False
                    if fd >= 0:
                        try:
                            fcntl.flock(fd, fcntl.LOCK_UN)
                        finally:
                            os.close(fd)
        finally:
            self._lock.release()

    @staticmethod
    def _format_dinfo(stored: dict, sec: dict) -> dict:
        info = empty_dinfo()
        for key in PUBLIC:
            if key in stored:
                info[key] = _text(stored[key])[:MAX_PUBLIC]
        info["has_key"] = bool(stored.get("has_key") or _text(sec.get("miot_key")))
        info["has_token"] = bool(_text(sec.get("token")))
        info["bound"] = _as_bound(stored.get("bound"))
        return info

    @staticmethod
    def _format_secrets(sec: dict) -> dict:
        out = {}
        for key, value in sec.items():
            text = _text(value)[:MAX_SECRET]
            if isinstance(key, str) and text:
                out[key] = text
        return out

    def _read_pair_consistent(self) -> tuple[dict, dict]:
        """Read ``dinfo.json`` and ``secrets.json`` under shared flock, retrying if a writer just initialized ``identity.lock``."""
        with self._locked(shared=True):
            stored = _read_store(self.dinfo_path)
            sec = _read_store(self.secrets_path)
            if self._flock_fd >= 0 or not self.lock_path.exists():
                return stored, sec
        with self._locked(shared=True):
            return _read_store(self.dinfo_path), _read_store(self.secrets_path)

    def dinfo(self) -> dict:
        stored, sec = self._read_pair_consistent()
        return self._format_dinfo(stored, sec)

    def secrets(self) -> dict:
        _stored, sec = self._read_pair_consistent()
        return self._format_secrets(sec)

    def refuse_if_production(
        self,
        did: str = "",
        source_host: str = "",
        allow: bool = False,
        mac: str = "",
        display_name: str = "",
        routername: str = "",
        partner_id: str = "",
    ) -> None:
        if allow or _gate_allows_production():
            return
        if is_production_did(did) or is_production_did(partner_id):
            raise ValueError(f"refusing production DID {production_did()}")
        if is_production_host(source_host):
            raise ValueError(f"refusing production host {production_host()}")
        if is_production_mac(mac):
            raise ValueError(f"refusing production MAC {production_mac()}")
        if is_production_hostname(display_name) or is_production_hostname(routername):
            raise ValueError(f"refusing production hostname {production_hostname()}")

    @staticmethod
    def _incoming(key: str, value) -> str:
        """Convert incoming scalar field to stripped text; reject containers/booleans."""
        if value is None:
            return ""
        if isinstance(value, str):
            return value.strip()
        if isinstance(value, int) and not isinstance(value, bool):
            return str(value)
        raise ValueError(f"invalid {key}: expected a string")

    @staticmethod
    def _check_value(key: str, val: str, max_len: int) -> str:
        if _CTRL_RE.search(val):
            raise ValueError(f"invalid {key}: control characters not allowed")
        if not _encodable(val):
            raise ValueError(f"invalid {key}: not encodable as utf-8")
        if len(val) > max_len:
            raise ValueError(f"invalid {key}: too long")
        return val

    @classmethod
    def _check_public_value(cls, key: str, val: str) -> str:
        return cls._check_value(key, val, MAX_PUBLIC)

    @classmethod
    def _check_secret_value(cls, key: str, val: str) -> str:
        cls._check_value(key, val, MAX_SECRET)
        if key in ("token", "bind_key") and not _uci_safe(val):
            raise ValueError(f"invalid {key}: unsupported characters")
        return val

    def save_public(self, body: dict, allow_production: bool = False) -> dict:
        if not isinstance(body, dict):
            raise ValueError("identity body must be an object")
        # Validate all fields before acquiring the lock or modifying disk.
        public = {
            key: self._check_public_value(key, self._incoming(key, body.get(key)))
            for key in PUBLIC
            if key in body
        }
        partner_id = (
            self._incoming("partner_id", body.get("partner_id"))
            if "partner_id" in body
            else ""
        )
        self.refuse_if_production(
            public.get("did", ""),
            public.get("source_host", ""),
            allow_production,
            mac=public.get("mac", ""),
            display_name=public.get("displayName", ""),
            routername=public.get("routername", ""),
            partner_id=partner_id,
        )
        secret = {}
        for key in SECRET_KEYS:
            val = self._incoming(key, body.get(key))
            if val:
                secret[key] = self._check_secret_value(key, val)
        with self._locked():
            raw_info = _read_for_update(self.dinfo_path)
            info = dict(raw_info)
            info.update(public)
            info["vendor"] = _text(info.get("vendor")) or "xiaomi"
            info["model"] = _text(info.get("model")) or "xiaomi.router.rd08"
            if "bound" in body:
                info["bound"] = _as_bound(body.get("bound"))
            raw_sec = _read_for_update(self.secrets_path)
            sec = dict(raw_sec)
            sec.update(secret)
            info["has_key"] = bool(_text(sec.get("miot_key")))
            info_changed = (info != raw_info) or not self.dinfo_path.is_file()
            sec_changed = bool(sec) and ((sec != raw_sec) or not self.secrets_path.is_file())
            if info_changed:
                write_json(self.dinfo_path, info)
            if sec_changed:
                write_json(self.secrets_path, sec)
            if info_changed or sec_changed:
                self._write_uci(info, sec)
            return self._format_dinfo(info, sec)

    def _accept_ntoken_locked(self, ntoken: str, overwrite: bool = False) -> tuple[str, dict]:
        token = _text(ntoken).strip()
        if token and not _uci_safe(token):
            token = ""
        sec = _read_for_update(self.secrets_path)
        current = _text(sec.get("token")).strip()
        if (overwrite or not current) and token and token != current:
            sec["token"] = token
            write_json(self.secrets_path, sec)
            self._write_uci(_read_for_update(self.dinfo_path), sec)
            current = token
        return current, sec

    def accept_ntoken(self, ntoken: str, overwrite: bool = False) -> str:
        """Store ``ntoken`` when empty (``overwrite=False``) or unconditionally (``True``)."""
        with self._locked():
            current, _sec = self._accept_ntoken_locked(ntoken, overwrite=overwrite)
            return current

    def set_bound(self, bound: bool = True) -> None:
        with self._locked():
            raw_info = _read_for_update(self.dinfo_path)
            if raw_info and bool(raw_info.get("bound")) is bool(bound) and self.dinfo_path.is_file():
                return
            info = raw_info or empty_dinfo()
            info["bound"] = bool(bound)
            write_json(self.dinfo_path, info)
            self._write_uci(info, _read_for_update(self.secrets_path))

    def response_dinfo(self) -> dict:
        stored, sec_raw = self._read_pair_consistent()
        info = self._format_dinfo(stored, sec_raw)
        sec = self._format_secrets(sec_raw)
        params: dict = {
            "vendor": info.get("vendor") or "xiaomi",
            "model": info.get("model") or "xiaomi.router.rd08",
            "sc_type": [1],
        }
        did = _text(info.get("did"))
        if did:
            try:
                params["did"] = int(did)
            except ValueError:
                params["did"] = did
        mac = _text(info.get("mac"))
        if mac:
            params["mac"] = mac
        key = _text(sec.get("miot_key"))
        if key:
            params["key"] = key
        return {"method": "_internal.response_dinfo", "params": params}

    def res_ot_config(self, ntoken: str = "") -> dict:
        with self._locked():
            token, sec_raw = self._accept_ntoken_locked(ntoken, overwrite=False)
        sec = self._format_secrets(sec_raw)
        params: dict = {}
        if token:
            params["token"] = token
        uid = _uid_from_partner_id(sec.get("partner_id"))
        if uid is not None:
            params["uid"] = uid
        country = _text(sec.get("country")).strip()
        if country:
            params["country"] = country
        elif uid is not None:
            params["country"] = "cn"
        return {"method": "_internal.res_ot_config", "params": params}

    def token_updated(self, ntoken: str) -> dict:
        token = self.accept_ntoken(ntoken, overwrite=True)
        return {"method": "_internal.token_updated", "params": token}

    def _write_uci(self, info: dict, sec: dict) -> None:
        bound = "1" if _as_bound(info.get("bound")) else "0"
        lines = [
            "package miio_ot",
            "",
            "config ot 'ot'",
            "\toption ver '2'",
            f"\toption bound '{bound}'",
            "\toption unbind '0'",
        ]
        for key in ("token", "bind_key"):
            val = _text(sec.get(key))
            if val and _uci_safe(val):
                lines.append(f"\toption {key} '{val}'")
        write_private(self.uci_path, "\n".join(lines) + "\n")
