"""WHC auto-role: alone | cap | joining | re.

Persists data/local/mesh_role.json. sync() decides only — it never sends
cab_meshd join payloads. Join stays behind lan_plane.cab_meshd_join.

sync() is the one function here that can reach the LAN, through the
cab_meshd detect probe against production.host. `XH_OFFLINE=1` /
`XH_MESH_OFFLINE=1` turn it off: no socket, and the persisted reason is
`offline_not_probed` rather than `no_cap`, so a state file written on a
pinned box does not read as "the LAN has no CAP". join is refused with the
same switch, before any state is written.

`no_cap` is a verdict on the LAN and only a probe that ran may reach it. Every
way of not having looked has its own `*_not_probed` reason: the switch above,
a host or port hub.yaml named that we would not dial, and — the one that used
to be invisible — no importable cab_meshd backend to dial with at all
(`no_backend_not_probed`; see `_detect_cap`).

`try_join` answers the same three the other way round, as a refusal raised
before the state file is touched rather than a reason written into it: a join
that was never attempted must not leave `join_failed:` behind, because that is
a claim about a CAP nobody asked.

production.host and production.cab_meshd_port are read here, and both
readers go through the grammar the backend applies at the socket
(`safe_host`) and the one mesh/meshctl.py applies to the same port key. A
value that fails either is a refusal naming the key, not a probe: `no_cap`
is a claim about the LAN, and neither a host nor a port we would not dial is
evidence about the LAN. join dials that same pair, so `xh role join` targets
what hub.yaml names rather than a compiled-in address.
"""
from __future__ import annotations

import json
import os
import re
import sys
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

_FILE_ROOT = Path(__file__).resolve().parents[1]
_LIB = Path(__file__).resolve().parent
for _p in (_FILE_ROOT, _LIB):
    _s = str(_p)
    if _s not in sys.path:
        sys.path.insert(0, _s)

from hubconf import get  # noqa: E402
import jsonout  # noqa: E402
import lanplane  # noqa: E402


def _note(*parts) -> None:
    """One line on stderr, guarded the way _print_state() guards stdout.

    _print_state() goes through jsonout.write() so that `xh role show | head -1`
    is a quiet non-zero rather than an "Exception ignored in:" from the
    interpreter's last flush. The stderr side was left to bare print()s, which
    put the same failure one redirection away — and here it costs the *display*
    as well as the status, because the join path writes its refusal and then the
    state:

        except RuntimeError as exc:
            print(exc, file=sys.stderr)     # raised on a closed stderr
            _print_state(load())            # so this never ran

    So `xh role join 2>&1 | head -1` lost the state readout and returned 120
    instead of the documented 2. This file's usage and scripts/role.sh both
    publish an exit table — 0 ok, 1 join ran but did not reach re, 2 usage error
    or join refused, 3 the role state could not be written — and 120 is not in
    it. _unwritable() exists precisely because reporting a write failure under
    someone else's code confuses `role.sh sync` on a timer; a failed flush at
    interpreter shutdown does the same thing to all four at once.

    lib/jsonout.py note() is this helper. See its docstring for the sink.
    """
    jsonout.note(*parts)


ROLES = ("alone", "cap", "joining", "re")
JOIN_GATE = "cab_meshd_join"
DEFAULT_CAB_PORT = 19553


def repo_root() -> Path:
    env = (os.environ.get("XIAOMIHUB_ROOT") or "").strip()
    if env:
        return Path(env)
    return _FILE_ROOT


def state_path() -> Path:
    override = (os.environ.get("MESH_ROLE_PATH") or "").strip()
    if override:
        return Path(override)
    return repo_root() / "data" / "local" / "mesh_role.json"


def join_gate_open() -> bool:
    return lanplane.open_gate(JOIN_GATE)


def join_gate_why_closed() -> str:
    return lanplane.why_closed(JOIN_GATE) or f"lan_plane.{JOIN_GATE} is false in hub.yaml"


def _now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def default_state() -> dict:
    return {
        "role": "alone",
        "reason": "unset",
        "updated_at": "",
        "cap_detected": False,
        "cap_address": "",
    }


# Longest text field the state keeps. lib/miio_info.py _MAX_FIELD and
# lib/device_list.py _MAX_LABEL are the same bound for the same kind of value.
_MAX_FIELD = 128
# Every character that ends a line for python, not only the C0 block:
# str.splitlines() also splits on \x85 NEL, \u2028 LINE SEPARATOR and \u2029
# PARAGRAPH SEPARATOR, and `xh role show` prints the state as one line per
# field — so the forged `join_gate: true` line _line() below exists to refuse
# could still be forged through the three characters `[\x00-\x1f\x7f]` let
# past. The rest of C1 goes with them; nothing legitimate in a reason, a
# timestamp or an address is in \x80-\x9f. Same set as lib/miio_info.py
# _CTRL_RE, lib/device_list.py _LABEL_CTRL_RE and lib/identity_store.py —
# the readers _line() already claimed the same charset as.
_FIELD_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")


def _line(value: Any) -> str:
    """`value` as one bounded line of the state. Never raises.

    format_state() renders the state as `key: value` lines and `xh role show`
    prints them, so a text field holding a newline forged a line — and the
    field it is easiest to forge is the one that matters most:

        {"role": "cap", "reason": "no_cap\\njoin_gate: true"}

    printed `join_gate: true` *above* the real `join_gate: false`. The join
    gate is the switch that keeps this module off the live WHC, `xh role show`
    is how an operator checks it, and a reader taking the first match (a
    `grep '^join_gate:' | head -1` in a wrapper, or an eye going down the
    list) got the forged answer. `cap_detected` can be forged the same way.

    Reachable without a hostile writer: this is what a hand-edited
    mesh_role.json, a file restored from a backup, or a half-written state
    from another tool does — and sync() carries `cur["reason"]` forward for a
    router already in `re`, so a value that lands there persists across every
    later sync. `reason` is also the one field of the state that is not this
    module's own text: save() takes a caller's dict straight through.

    Bounded for the same reason lib/device_list.py _label() is: a status line
    is a line, and 64 KiB of one field is not a status. This is that function
    and lib/miio_info.py _field(), the same charset and the same bound, in the
    module whose own output is a table of lines.
    """
    if isinstance(value, (dict, list, tuple, set, frozenset)):
        return ""
    text = "" if value is None else str(value)
    return _FIELD_CTRL_RE.sub("", text).strip()[:_MAX_FIELD]


def _normalize(raw: Any) -> dict:
    out = default_state()
    if not isinstance(raw, dict):
        return out
    role = str(raw.get("role") or "alone").strip()
    out["role"] = role if role in ROLES else "alone"
    # _line, not str(): every one of these is printed as a `key: value` line.
    out["reason"] = _line(raw.get("reason"))
    out["updated_at"] = _line(raw.get("updated_at"))
    out["cap_detected"] = bool(raw.get("cap_detected"))
    out["cap_address"] = _line(raw.get("cap_address"))
    return out


# The state is five short scalars. Anything larger is a corrupt or
# hand-edited file, and reading it in full only to normalize it away is work
# a reader on a request thread should not do.
MAX_STATE_BYTES = 64 * 1024


def load(path: Path | None = None) -> dict:
    """The persisted state, or the default for anything unusable. Never raises.

    The cap goes on the read. `src.stat().st_size > MAX_STATE_BYTES` followed by
    read_text() bounded a number rather than what enters memory: st_size is not
    the length of every regular file (a procfs entry is S_ISREG, reports 0 and
    yields content), and a file being rewritten in place can be statted short
    and read long. lib/identity_store.py read_json() and lib/device_list.py
    _read_json_file() read cap + 1 bytes and refuse a longer document; this is
    that bound, in the third reader of this kind.

    is_file() stays in front of it, and is doing more than it looks: it is
    S_ISREG, so a FIFO left where the state file belongs reads as a missing
    state file instead of blocking the open with no timeout — the hazard
    lib/mesh_view.py _stat_key() names for inventory.json.

    The Path() coercion is the rest of that hazard, and it has to come before
    the open(): a `str` was an AttributeError off `.is_file()` rather than the
    default this promises, and an int is a *file descriptor* to open(), so
    `load(1)` would have read this process's stdout and closed it. Path(1) is a
    TypeError, which is caught. lib/device_list.py load() and
    _load_inventory() carry the same coercion for the same two reasons.
    """
    try:
        src = path if isinstance(path, Path) else Path(path or state_path())
    except (TypeError, ValueError):
        return default_state()
    try:
        if not src.is_file():
            return default_state()
        with open(src, "rb") as handle:
            raw = handle.read(MAX_STATE_BYTES + 1)
    except (OSError, ValueError, UnicodeError):
        # NUL and a lone surrogate are the non-OSError spellings.
        return default_state()
    if len(raw) > MAX_STATE_BYTES:
        return default_state()
    try:
        data = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeError, RecursionError):
        return default_state()
    return _normalize(data)


# Temp files from a writer that did not get to its os.replace. The prefix is
# dot-led on purpose (see save()); the age is the one lib/identity_store.py
# uses for the same sweep, and it is long enough that no live writer's temp
# file can be caught by it.
_TMP_PREFIX = ".mesh_role."
_STALE_TMP_AGE = 3600.0


def _sweep_stale_tmp(parent: Path, max_age: float = _STALE_TMP_AGE) -> None:
    """Remove temp files a writer that died mid-write left behind.

    save() is called on a timer (`role.sh sync`, the mDNS advertiser), and a
    SIGKILL or a power loss between mkstemp and os.replace leaves the temp file
    forever. reset() deliberately does not sweep these — it must not delete
    what a concurrent writer is part-way through — and nothing else did either,
    so a container crash-looping on this path grew data/local without bound.
    lib/identity_store.py _sweep_stale_tmp() is the same sweep for the same
    reason; an age bound is what makes it safe to run from a live writer.
    """
    now = time.time()
    try:
        entries = list(parent.iterdir())
    except OSError:
        return
    for entry in entries:
        if not entry.name.startswith(_TMP_PREFIX) or not entry.name.endswith(".tmp"):
            continue
        try:
            if entry.is_file() and now - entry.stat().st_mtime > max_age:
                entry.unlink()
        except OSError:
            pass


def _dump_state(out: dict) -> str:
    """The state as a JSON document that is always encodable as utf-8.

    `reason` is not this module's text: sync() fills it from a probe result and
    a caller can pass one straight through, and JSON carries lone surrogates —
    the escape `"\\ud800"` decodes to a one-character str that utf-8 cannot
    encode, so `open(..., encoding="utf-8")` below raised UnicodeEncodeError
    and the role was never recorded. A role this module could not write down is
    a router that keeps reading as `alone`.

    ensure_ascii=True as the fallback, not a replace-errors handler, so the
    file stays valid utf-8 and load() reads back exactly what was stored;
    lib/device_list.py _dump_snapshot() and lib/identity_store.py _dump_json()
    do the same for the same reason. Only the fallback escapes non-ASCII.
    """
    text = json.dumps(out, indent=2, ensure_ascii=False) + "\n"
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        return json.dumps(out, indent=2, ensure_ascii=True) + "\n"
    return text


def _fsync_dir(path: Path) -> None:
    """Persist a rename so the new name cannot survive without its data.

    The fsync in save() below covers the temp file's *contents*; the directory
    entry that gives them their final name is a separate write, and os.replace
    does not order the two. A power loss just after the rename could therefore
    leave mesh_role.json still holding the previous role while the bytes for the
    new one sat on disk under the temp name — which _sweep_stale_tmp() removes
    an hour later. That is the failure save() already describes ("the panel
    reported `alone` for a router that was an RE"), reached through the crash
    the fsync was added for.

    lib/identity_store.py _fsync_dir() is this function, for this reason;
    duplicated rather than imported because lib/ modules here are importable one
    at a time. Every failure is ignored: a directory we cannot fsync has already
    taken the write, and raising now would lose it for certain.
    """
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


def save(state: dict, path: Path | None = None) -> dict:
    """Replace the state file atomically.

    write_text() truncates in place, and this file is read concurrently from
    other threads and processes: luci_shim answers /api/state from a request
    thread while `xh mesh sync` or `xh mesh reset` writes from the CLI. A
    reader landing mid-write got a truncated file, load() turned that
    JSONDecodeError into default_state(), and the panel reported `alone` for
    a router that was an RE. A crash or a full disk in the same window left
    it saying that permanently.

    tmp + os.replace means a reader sees either the whole old state or the
    whole new one, and the fsync means the bytes reach disk before the
    rename does.
    """
    dest = path or state_path()
    out = _normalize(state)
    if not out.get("updated_at"):
        out["updated_at"] = _now()
    dest.parent.mkdir(parents=True, exist_ok=True)
    _sweep_stale_tmp(dest.parent)
    text = _dump_state(out)
    # Dot-prefixed and not *.json: reset() sweeps mesh_*.json out of this
    # directory, and it must not delete a temp file another writer is
    # part-way through.
    fd, tmp = tempfile.mkstemp(prefix=_TMP_PREFIX, suffix=".tmp", dir=str(dest.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, dest)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    # The other half of the ordering above: see _fsync_dir().
    _fsync_dir(dest.parent)
    return out


def reset(path: Path | None = None) -> dict:
    """Clear WHC role (+ mesh_*.json cache). Does not wipe identity/DID."""
    dest = path or state_path()
    parent = dest.parent
    if parent.is_dir():
        for extra in parent.glob("mesh_*.json"):
            try:
                if extra.resolve() == dest.resolve():
                    continue
            except OSError:
                continue
            try:
                extra.unlink()
            except OSError:
                pass
    return save(
        {
            "role": "alone",
            "reason": "reset",
            "updated_at": _now(),
            "cap_detected": False,
            "cap_address": "",
        },
        path=dest,
    )


# The offline switches, spelled here as well as in
# mesh/backends/xiaomi_cab.py OFFLINE_ENV_VARS, and read the same way (a
# value, not a bare presence, so XH_OFFLINE=0 does not pin a process that
# asked not to be pinned). Duplicated for the reason `_address_text` is:
# this module has to keep answering in a tree that has no mesh/. See
# `_offline_reason`.
_OFFLINE_ENV_VARS = ("XH_OFFLINE", "XH_MESH_OFFLINE")
_OFFLINE_TRUE = frozenset({"1", "true", "yes", "on"})


def _offline_reason() -> str:
    """Which offline switch pinned this process, or "".

    The backend owns the spelling while it can be imported, and the import is
    lazy and defensive because mesh_role is importable from a tree where mesh/
    is absent (lib/ alone is on sys.path in a few callers) and the backend also
    imports `ssl`, which OpenWrt's python3-light does not ship. A missing
    backend must not turn `role.sh show` into an ImportError.

    What it must not do either is answer "nothing is pinned", which is what
    returning "" from that except meant. This is a *floor*, and two callers ask
    it about somebody else's transport: `_cap_from_detect` before running an
    injected `detect`, and `try_join` before calling an injected `join_fn`.
    Both are there because `XH_OFFLINE` means "this process does not go on the
    wire" and not "this process does not open its own socket" — so in the tree
    with no backend the switch stopped the one probe that needed the missing
    backend to run at all, and stopped nothing else. A switch that only holds
    where it is redundant is not a floor.

    Reading the env here also lets `_detect_cap` ask this before the backend
    import rather than after, which is the order the module docstring lists
    these in: the operator's decision not to look outranks not having anything
    to look with, and it is knowable with no mesh/ at all.
    """
    try:
        from mesh.backends.xiaomi_cab import offline_reason

        return offline_reason()
    except Exception:
        pinned = [
            name
            for name in _OFFLINE_ENV_VARS
            if (os.environ.get(name) or "").strip().lower() in _OFFLINE_TRUE
        ]
        if not pinned:
            return ""
        return f"offline mode is pinned ({' / '.join(pinned)})"


def _cab_host() -> tuple[str, str]:
    """(host, why_refused) for the cab_meshd probe. Exactly one is set.

    production.host reaches socket.create_connection and TLS SNI through the
    backend, and this reader used to hand it over exactly as hub.yaml spelled
    it. mesh/meshctl.py — the same key, the same probe, the other entry point
    — has always refused a value that is not a bare hostname or IP as a usage
    error before any lookup, so `xh detect` said "not a hostname or IP" while
    `xh role sync`, which runs the probe on a timer, resolved and dialled it.

    There is no safer default (probing 192.168.1.202 because hub.yaml named
    something else is not one), so an unusable value is a refusal that names
    the key, like the refused host in scripts/status.sh and scripts/lan-ip.sh.

    The grammar itself is the backend's, next to the connect() and the SNI
    that consume it, and is imported the same lazy defensive way
    `_offline_reason` imports from there: lib/ is importable from a tree with
    no mesh/, and a missing backend must not turn `role.sh sync` into an
    ImportError — nor into a refusal blamed on the host, since with nothing
    to dial with the grammar was never consulted. That tree keeps the answer
    it always had: _detect_cap reports the import failure it hits.
    """
    raw = str(get("production.host", "192.168.1.202") or "").strip()
    try:
        from mesh.backends.xiaomi_cab import safe_host
    except Exception:
        return raw, ""
    host = safe_host(raw)
    if host:
        return host, ""
    shown = repr(raw[:64] + "..." if len(raw) > 64 else raw)
    return "", f"production.host in hub.yaml is not a bare hostname or IP: {shown}"


def _cab_port() -> tuple[int, str]:
    """(port, why_refused) for the cab_meshd probe. Exactly one is set.

    int() on a hand-edited value used to raise straight out of sync(), which
    is the one call `role.sh sync` and the mDNS advertiser make on a timer.

    int() is not the grammar either, which is the half the try/except could
    never catch: it accepts a leading "+", PEP 515 underscores and non-ascii
    decimal digits, so "+19553", "1_9553" and fullwidth "９５５３" were read
    as ports — 9553 for the last one, which is not a number anybody wrote in
    hub.yaml, recorded in the role state file as the address a CAP was looked
    for at. Same grammar as mesh/meshctl.py _numeric_port(), which reads this
    key for the same probe: ascii decimal digits, at most five.

    Refusing the value was the half that was still missing. This reader
    answered a port it would not dial with 19553 — so `production.cab_meshd_port:
    70000` had sync() probe 19553, record `cap_address: 192.168.1.202:19553`
    and persist `no_cap`, which is a claim about the LAN drawn from a port
    nobody configured. That is exactly what _cab_host() above stopped doing
    for the other half of the same target, and what mesh/meshctl.py
    config_port() and scripts/peers.py _port() (exit 2) already do for this
    key. An absent value, or a key written with no value, stays the
    documented default: peers.py reads it that way and hub.yaml carries 19553
    in the file.
    """
    default = str(DEFAULT_CAB_PORT)
    raw = str(get("production.cab_meshd_port", default) or default).strip()
    if (raw.isascii() and raw.isdigit()) and len(raw) <= 5 and 1 <= int(raw) <= 65535:
        return int(raw), ""
    shown = repr(raw[:64] + "..." if len(raw) > 64 else raw)
    return 0, (
        f"production.cab_meshd_port in hub.yaml is not a TCP port in "
        f"1-65535: {shown}"
    )


def _address_text(host: str, port: int) -> str:
    """`host:port` for the state file, with an IPv6 literal bracketed.

    The host arrives bare because that is what create_connection wants, so
    `f"{host}:{port}"` recorded `cap_address: fd00::1:19553` — an address
    whose port cannot be told from its host. Same rule and same reason as
    mesh/backends/xiaomi_cab.py `address_text`, spelled here rather than
    imported because this runs before the import of that module and has to
    keep answering in a tree that has no mesh/ (see `_cab_host`).
    """
    return f"[{host}]:{port}" if ":" in str(host) else f"{host}:{port}"


def _detect_cap() -> dict:
    host, why_host = _cab_host()
    port, why_port = _cab_port()
    if why_host:
        # No address: nothing was dialled, and the value we refused is not
        # something to copy into the state file — scripts/status.sh names the
        # key for the same reason.
        return {"present": False, "address": "", "error": why_host, "bad_host": True}
    if why_port:
        # Same answer for the other half of the same address, and for the
        # same reason: half an address is not one to record either.
        return {"present": False, "address": "", "error": why_port, "bad_port": True}
    address = _address_text(host, port)
    # The backend refuses the socket on its own while the switch is set;
    # asking first is what lets the persisted state say "offline" instead of
    # recording an indistinguishable "no CAP on the LAN". Before the import,
    # because the switch is the operator's decision not to look and it
    # outranks not having anything to look with — the order the module
    # docstring lists these in. It used to be asked after the import for one
    # reason only: `_offline_reason` could not read the switch without that
    # module, and now it can.
    why = _offline_reason()
    if why:
        return {"present": False, "address": address, "error": why, "offline": True}
    try:
        from mesh.backends.xiaomi_cab import XiaomiCabBackend
    except Exception as exc:
        # The third way not to have looked, and it used to be the one that
        # went unrecorded: this import failing was folded in with a probe that
        # ran and found nothing, so sync() persisted `no_cap` — "the LAN has
        # no CAP" — for a process that had nothing to dial with. The error was
        # reported here and then dropped, exactly as `bad_host` was before it.
        #
        # Not hypothetical. lib/ is importable from a tree with no mesh/ (see
        # `_cab_host`, which is written for that tree), and the backend also
        # imports `ssl` at module scope, which OpenWrt's python3-light does
        # not ship — so a router running the light interpreter recorded a
        # verdict about its own LAN from a probe that never opened a socket.
        return {
            "present": False,
            "address": address,
            "error": f"cab_meshd backend unavailable: {type(exc).__name__}: {exc}",
            "no_backend": True,
        }
    try:
        nodes = XiaomiCabBackend(host=host, port=port, timeout=1.5).detect()
    except Exception as exc:
        # A probe that ran and failed *is* evidence about the LAN — nothing
        # answered TLS on that address — so this one stays `no_cap`.
        return {
            "present": False,
            "address": address,
            "error": f"{type(exc).__name__}: {exc}",
        }
    return {"present": bool(nodes), "address": address, "error": ""}


def _cap_from_detect(detect: Callable | None) -> dict:
    """Normalize a probe result. The offline floor covers an injected one too.

    `_detect_cap` consults the switch itself, but an injected `detect` used to
    be called regardless, so `XH_OFFLINE=1` stopped the probe this module runs
    and not the one a caller handed it. A caller's callable is still a probe
    of the LAN — the same reading `try_join` already applies to an injected
    `join_fn`, and mesh/backends/xiaomi_cab.py `join` to an injected
    reader/writer: the switch says this process does not go on the wire, not
    merely that it does not open its own socket.

    No address is reported for that case, unlike the one below: the target of
    somebody else's probe is not ours to name.
    """
    raw: Any
    if detect is None:
        raw = _detect_cap()
    else:
        why = _offline_reason()
        if why:
            return {
                "present": False,
                "address": "",
                "error": why,
                "offline": True,
                "bad_host": False,
                "bad_port": False,
                "no_backend": False,
            }
        raw = detect()
    if isinstance(raw, bool):
        return {"present": raw, "address": "", "error": "", "offline": False}
    if isinstance(raw, dict):
        present = bool(raw.get("present") or raw.get("nodes"))
        return {
            "present": present,
            "address": str(raw.get("address") or ""),
            "error": str(raw.get("error") or ""),
            "offline": bool(raw.get("offline")),
            "bad_host": bool(raw.get("bad_host")),
            "bad_port": bool(raw.get("bad_port")),
            "no_backend": bool(raw.get("no_backend")),
        }
    if isinstance(raw, (list, tuple)):
        return {"present": bool(raw), "address": "", "error": "", "offline": False}
    return {"present": bool(raw), "address": "", "error": "", "offline": False}


def sync(*, detect: Callable | None = None, path: Path | None = None) -> dict:
    """Record the next role. Never calls join / never mutates WHC."""
    dest = path or state_path()
    cur = load(dest)
    cap = _cap_from_detect(detect)
    present = bool(cap.get("present"))
    address = str(cap.get("address") or "")
    role = cur.get("role") or "alone"
    stamp = _now()

    def persist(next_role: str, reason: str) -> dict:
        return save(
            {
                "role": next_role,
                "reason": reason,
                "updated_at": stamp,
                "cap_detected": present,
                "cap_address": address,
            },
            path=dest,
        )

    if role == "re":
        return persist("re", cur.get("reason") or "already_re")

    if not present:
        # Same role transition as an unreachable CAP — we cannot claim to be
        # an RE for a CAP we never saw — but the reason records when nobody
        # looked, so `role.sh show` does not read as "the LAN has no CAP".
        # A host we refused to dial is the second way not to have looked, and
        # having no cab_meshd backend to dial *with* is the third.
        if cap.get("offline"):
            return persist("cap", "offline_not_probed")
        if cap.get("no_backend"):
            return persist("cap", "no_backend_not_probed")
        if cap.get("bad_host"):
            return persist("cap", "bad_host_not_probed")
        if cap.get("bad_port"):
            return persist("cap", "bad_port_not_probed")
        return persist("cap", "no_cap")

    if not join_gate_open():
        if role == "joining":
            return persist("cap", "join_gated")
        keep = role if role in ("alone", "cap") else "cap"
        return persist(keep, "cap_detected_join_gated")

    return persist("joining", "cap_detected")


def _join_backend_missing() -> str:
    """Why there is no cab_meshd backend to join with, or "".

    The same import `_default_join` makes, and the same trees `_detect_cap`
    answers `no_backend_not_probed` for: lib/ alone on sys.path, a mesh/ that
    is not there, and OpenWrt's python3-light, which ships no `ssl` for the
    backend to import.

    Reached through `fn()` instead, the ImportError came out on try_join's "the
    join was attempted and raised" path: the state file was left at `role: cap`
    with `reason: join_failed:ModuleNotFoundError` after a transient `joining`,
    and `mesh_role.py join` exited 1 — the code this file's usage and
    scripts/role.sh both document as "join ran but did not reach re". No join
    ran. Nothing was dialled, no socket was opened and the CAP was never asked,
    which is exactly what `_detect_cap` stopped folding into `no_cap` for the
    read-only half of the same probe.
    """
    try:
        from mesh.backends.xiaomi_cab import XiaomiCabBackend  # noqa: F401
    except Exception as exc:
        return f"cab_meshd backend unavailable: {type(exc).__name__}: {exc}"
    return ""


def _default_join() -> None:
    """Join the CAP hub.yaml names, on the port hub.yaml names.

    `XiaomiCabBackend()` with no arguments takes the dataclass defaults —
    192.168.1.202:19553, the live gateway — so with `production.host:
    10.0.0.7` in hub.yaml, sync() probed 10.0.0.7 and this dialled the
    production CAP anyway. That is the one thing flipping cab_meshd_join is
    documented as risking, arriving on an operator who had pointed the file
    at their own spare router. meshctl's join reads the same two keys, so the
    two join entry points disagreed about which box they were joining.
    """
    from mesh.backends.xiaomi_cab import XiaomiCabBackend

    host, why_host = _cab_host()
    if why_host:
        raise RuntimeError(why_host)
    port, why_port = _cab_port()
    if why_port:
        raise RuntimeError(why_port)
    XiaomiCabBackend(host=host, port=port).join()


def try_join(*, join_fn: Callable | None = None, path: Path | None = None) -> dict:
    """Explicit join attempt. Refuses when cab_meshd_join is false.

    A non-raising join_fn is `sync_reply_sent`, not `re` / `join_ok`:
    writing frames is not CAP registration. `mesh_role.py join` therefore
    exits 1. An existing `role: re` on disk is returned unchanged.
    """
    dest = path or state_path()
    if not join_gate_open():
        raise RuntimeError(f"join refused: {join_gate_why_closed()}")
    why_offline = _offline_reason()
    if why_offline:
        # Before the "joining" state is written: the backend would refuse
        # anyway, but going through the failure path would leave the reason
        # as join_failed:RuntimeError and hide which switch stopped it.
        raise RuntimeError(f"join refused: {why_offline}")
    if join_fn is None:
        # Same place and for the same reason: the backend refuses an unusable
        # host at the socket, but reaching it through the failure path would
        # record join_failed:RuntimeError and leave the state file claiming a
        # join was attempted against a host we never dialled. An injected
        # join_fn is the caller's own transport, so this does not speak for it.
        #
        # Having no backend to dial *with* is the same shape of answer and was
        # the one still going through that path — see `_join_backend_missing`.
        # First of the three, because with nothing to import the host grammar
        # was never consulted either (`_cab_host` returns the value unjudged in
        # that tree), so a refusal blamed on hub.yaml here would be one nothing
        # decided.
        why_backend = _join_backend_missing()
        if why_backend:
            raise RuntimeError(f"join refused: {why_backend}")
        _, why_host = _cab_host()
        if why_host:
            raise RuntimeError(f"join refused: {why_host}")
        _, why_port = _cab_port()
        if why_port:
            raise RuntimeError(f"join refused: {why_port}")
    fn = _default_join if join_fn is None else join_fn
    if not callable(fn):
        raise TypeError(f"join_fn must be callable, got {type(fn).__name__}")
    cur = load(dest)
    if cur.get("role") == "re":
        return cur
    save(
        {
            **cur,
            "role": "joining",
            "reason": "cap_detected",
            "updated_at": _now(),
        },
        path=dest,
    )
    if not join_gate_open():
        # hub.yaml is re-read on every gate check, so it can close between the
        # first one and here. Fall back to cap rather than call the backend.
        save(
            {
                **load(dest),
                "role": "cap",
                "reason": "join_gated",
                "updated_at": _now(),
            },
            path=dest,
        )
        raise RuntimeError(f"join refused: {join_gate_why_closed()}")
    try:
        fn()
    except Exception as exc:
        return save(
            {
                **load(dest),
                "role": "cap",
                "reason": f"join_failed:{type(exc).__name__}",
                "updated_at": _now(),
            },
            path=dest,
        )
    # SYNC_REPLY written (or join_fn returned) is not CAP registration.
    # Stay at joining so mDNS does not advertise as an RE, and so
    # `mesh_role.py join` exits 1 ("join ran but did not reach re").
    # Historical `role: re` / `reason: join_ok` already on disk is
    # returned above and left alone by sync().
    return save(
        {
            **load(dest),
            "role": "joining",
            "reason": "sync_reply_sent",
            "updated_at": _now(),
        },
        path=dest,
    )


def advertise_as_cap() -> bool:
    """False in ReMode so mDNS does not publish a second _miot-central."""
    return load().get("role") != "re"


def format_state(state: dict | None = None) -> str:
    st = state if isinstance(state, dict) else load()
    gate = "true" if join_gate_open() else "false"
    detected = "true" if st.get("cap_detected") else "false"
    return "\n".join(
        [
            f"role: {st.get('role') or 'alone'}",
            f"reason: {st.get('reason') or ''}",
            f"updated_at: {st.get('updated_at') or ''}",
            f"cap_detected: {detected}",
            f"cap_address: {st.get('cap_address') or ''}",
            f"join_gate: {gate}",
        ]
    )


_USAGE = """\
usage: mesh_role.py [show|sync|reset|join]

  show   print the persisted role state (read-only)
  sync   re-evaluate the role; never joins, never mutates the WHC
  reset  clear the local role cache (identity/DID is untouched)
  join   explicit join attempt; refused while lan_plane.cab_meshd_join
         is false in hub.yaml

One lower-case command word and nothing after it. Trailing words are a usage
error, not something to ignore: `join --help` and `join anything` are refused
here and never reach the join path.

XH_OFFLINE=1 / XH_MESH_OFFLINE=1 keep sync off the wire (it records
offline_not_probed instead of probing the CAP) and refuse join outright.

exit codes: 0 ok; 1 join ran but did not reach re; 2 usage error or join
refused; 3 the role state could not be written\
"""

_HELP_WORDS = ("-h", "--help", "help")
_COMMANDS = ("show", "status", "sync", "reset", "join")


def parse_argv(argv: list[str] | None = None) -> tuple[str, str]:
    """Resolve argv to one command word, or say why it is junk.

    Returns (command, error); exactly one of the two is set. Everything that
    is not an exact command word — extra words, an option glued to a command,
    odd spelling or padding — comes back as an error, so argv junk cannot
    reach join even if lan_plane.cab_meshd_join is later opened.
    """
    raw = sys.argv[1:] if argv is None else argv
    if isinstance(raw, (str, bytes)):
        return "", f"arguments must be a list of words, got {type(raw).__name__}"
    try:
        args = list(raw)
    except TypeError:
        return "", f"arguments must be a list of words, got {type(raw).__name__}"
    for arg in args:
        if not isinstance(arg, str):
            return "", f"arguments must be text, got {arg!r}"
    if not args:
        return "show", ""
    head = args[0]
    if len(args) > 1:
        tail = "; join was not attempted" if head == "join" else ""
        return "", f"unexpected argument {args[1]!r} after {head!r} (commands take none){tail}"
    if head in _HELP_WORDS:
        return "help", ""
    if head in _COMMANDS:
        return head, ""
    if not head.strip():
        return "", "empty command (expected show, sync, reset or join)"
    return "", f"unknown command {head!r}"


def _print_state(state: dict | None = None) -> int:
    """format_state(state) on stdout, whatever codec stdout has. 0 ok, 1 not.

    Not print(): sys.stdout takes its codec from the process locale and encodes
    strictly, so under an ascii stdout — a bare container, a cron job, BusyBox
    init, anywhere the C.UTF-8 coercion is off — a state field holding
    non-ascii raised UnicodeEncodeError out of main().

    Two of the six lines this renders can hold it. `reason` is the field save()
    takes from a caller's dict straight through, and _line() bounds and
    de-controls it but does not fold it to ascii (deliberately: it is the same
    charset lib/device_list.py _label() keeps). sync() then carries
    `cur["reason"]` forward for a router already in `re`, so a value that lands
    there persists across every later sync. `cap_address` is hub.yaml's
    production.host, and an operator writing an IDN host there is ordinary in a
    config this repo already fills with Chinese.

    The cost was not only the traceback. main() ended in SystemExit(1), and 1
    is the code this file's usage and scripts/role.sh both document as "join
    ran but did not reach re" — so `role.sh sync` on a timer reported a join
    outcome for a display problem it never attempted a join for. Same
    confusion _unwritable() below exists to keep out of that code.

    lib/jsonout.py write() is the byte-layer write lib/device_list.py _cli()
    and lan/miio_scan.py already end in, and it turns `xh role show | head -1`
    into a quiet non-zero rather than an "Exception ignored in:" from the
    interpreter's last flush.
    """
    return jsonout.write(format_state(state) + "\n")


def _unwritable(exc: OSError) -> int:
    """Report a state file this command could not write, under its own code.

    Every write goes through save(): mkstemp in data/local, fsync, os.replace.
    A read-only rootfs, a full flash, a directory this user cannot write — all
    ordinary on the box this targets — raise an OSError out of sync(), reset()
    and the last step of a join, and it came out of main() as a traceback and
    SystemExit(1).

    1 is the code this file's usage and scripts/role.sh both document as "join
    ran but did not reach re", so a router that could not record its role
    reported a join outcome instead, out of the `role.sh sync` that runs on a
    timer. Same confusion role.sh fixed one layer up when peers.py's exit
    status was becoming its own. luci/luci_shim.py mesh_reset() already answers
    this for the panel ("mesh role could not be reset: ..."); this is the CLI's
    half of it.

    Not 2: a full disk is neither a usage error nor a refusal, and 2 is the
    code that comes with "join refused" on stderr.
    """
    _note(f"mesh_role.py: the role state could not be written: {exc}")
    return 3


def main(argv: list[str] | None = None) -> int:
    cmd, err = parse_argv(argv)
    if err:
        _note(f"mesh_role.py: {err}")
        jsonout.note_text(_USAGE + "\n")
        return 2
    if cmd == "help":
        return jsonout.write(_USAGE + "\n")
    if cmd in ("show", "status"):
        # load() never raises, so this one has nothing to report.
        return _print_state(load())
    if cmd in ("sync", "reset"):
        try:
            st = sync() if cmd == "sync" else reset()
        except OSError as exc:
            return _unwritable(exc)
        return _print_state(st)
    if cmd != "join":  # pragma: no cover - parse_argv admits nothing else
        _note(f"mesh_role.py: unknown command {cmd!r}")
        jsonout.note_text(_USAGE + "\n")
        return 2
    try:
        st = try_join()
    except RuntimeError as exc:
        _note(exc)
        _print_state(load())
        return 2
    except OSError as exc:
        # try_join folds everything `fn()` raises into `join_failed:`, so an
        # OSError arriving here is one of its own save() calls, not the join.
        return _unwritable(exc)
    # The join verdict, not the write's. 0 and 1 here mean "reached re" and
    # "did not", the join has already happened and the state is already
    # persisted, and a display that could not be written is not evidence about
    # either -- the same separation _unwritable() keeps by not using 1.
    _print_state(st)
    return 0 if st.get("role") == "re" else 1


def cli(argv: list[str] | None = None) -> int:
    """main()'s status, settled before the interpreter can substitute its own.

    _note() keeps a write from ending the run; this keeps a *deferred* write from
    ending it. stdout to a pipe is block-buffered, so the six lines
    format_state() renders never reach the fd, and CPython's flush at shutdown is
    the first thing to fail — exit 120, for a `role.sh sync` that recorded the
    role correctly. `xh role show | grep -q re` is that shape. See
    lib/jsonout.py settle().
    """
    try:
        try:
            return main(argv)
        except SystemExit as exc:
            return jsonout.exit_status(exc)
    finally:
        jsonout.settle()


if __name__ == "__main__":
    raise SystemExit(cli())
