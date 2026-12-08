"""WHC auto-role: alone | cap | joining | re.

Persists ``data/local/mesh_role.json``. ``sync()`` decides only and never sends
``cab_meshd`` join payloads; joining stays gated behind ``lan_plane.cab_meshd_join``.

``XH_OFFLINE=1`` / ``XH_MESH_OFFLINE=1`` keep ``sync()`` off the wire
(persisting ``offline_not_probed`` instead of ``no_cap``) and refuse ``join``.
Every unprobed state records its own ``*_not_probed`` reason
(``offline_not_probed``, ``no_backend_not_probed``, ``bad_host_not_probed``,
``bad_port_not_probed``) so ``no_cap`` strictly reflects a completed probe.
``production.host`` and ``production.cab_meshd_port`` are validated with the
same grammar the backend uses at the socket before probing or joining.
"""
from __future__ import annotations

import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

_FILE_ROOT = Path(__file__).resolve().parents[1]
_LIB = Path(__file__).resolve().parent
for _p in (_FILE_ROOT, _LIB):
    _s = str(_p)
    if _s not in sys.path:
        sys.path.insert(0, _s)

from hubconf import get
import jsonout
import lanplane
import safeio


def _note(*parts) -> None:
    """Write one line to stderr via jsonout without raising on broken pipes."""
    jsonout.note(*parts)


ROLES = ("alone", "cap", "joining", "re")
JOIN_GATE = "cab_meshd_join"
DEFAULT_CAB_PORT = 19553


def repo_root() -> Path:
    """Resolve repository root from ``XIAOMIHUB_ROOT`` or fall back to ``_FILE_ROOT``."""
    return safeio.repo_root(_FILE_ROOT)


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


_MAX_FIELD = 128
# Strip C0, DEL, C1 (including \x85 NEL), and Unicode line/paragraph separators
# so a state field cannot inject extra `key: value` lines in format_state().
_FIELD_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")


def _line(value: Any) -> str:
    """Coerce ``value`` to a single bounded status line, returning '' for containers."""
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
    out["reason"] = _line(raw.get("reason"))
    out["updated_at"] = _line(raw.get("updated_at"))
    out["cap_detected"] = bool(raw.get("cap_detected"))
    out["cap_address"] = _line(raw.get("cap_address"))
    return out


MAX_STATE_BYTES = 64 * 1024


def load(path: Path | None = None) -> dict:
    """Return persisted role state, or ``default_state()`` if missing or invalid."""
    try:
        src = path if isinstance(path, Path) else Path(path or state_path())
    except (TypeError, ValueError):
        return default_state()
    data = safeio.read_json_capped(
        src, MAX_STATE_BYTES, expect_dict=True, follow_symlinks=True, nonblock=True
    )
    return _normalize(data)


_TMP_PREFIX = ".mesh_role."
_STALE_TMP_AGE = 3600.0


def _sweep_stale_tmp(parent: Path, max_age: float = _STALE_TMP_AGE) -> None:
    """Remove leftover temporary writer files older than ``max_age`` seconds."""
    safeio.sweep_stale_tmp(parent, _TMP_PREFIX, suffix=".tmp", max_age_s=max_age)


def _dump_state(out: dict) -> str:
    """Serialize state as UTF-8 JSON with ASCII fallback for lone surrogates."""
    return safeio.dump_json_utf8(out, indent=2)


def save(state: dict, path: Path | None = None) -> dict:
    """Atomically replace the state file via sibling temp file, fsync, and os.replace."""
    dest = path or state_path()
    out = _normalize(state)
    if not out.get("updated_at"):
        out["updated_at"] = _now()
    dest.parent.mkdir(parents=True, exist_ok=True)
    _sweep_stale_tmp(dest.parent)
    text = _dump_state(out)
    safeio.atomic_write_text(
        dest,
        text,
        sync=True,
        fsync_parent=True,
        refuse_symlink=False,
        tmp_prefix=_TMP_PREFIX,
        tmp_suffix=".tmp",
    )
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


_OFFLINE_ENV_VARS = ("XH_OFFLINE", "XH_MESH_OFFLINE")
_OFFLINE_TRUE = frozenset({"1", "true", "yes", "on"})


def _offline_reason() -> str:
    """Return the active offline switch name message, or '' when online.

    Checks env vars directly before importing the optional ``mesh`` backend so
    the offline floor still holds in trees without ``mesh/`` or ``ssl``.
    """
    pinned = [
        name
        for name in _OFFLINE_ENV_VARS
        if (os.environ.get(name) or "").strip().lower() in _OFFLINE_TRUE
    ]
    if pinned:
        return f"offline mode is pinned ({' / '.join(pinned)})"
    try:
        from mesh.backends.xiaomi_cab import offline_reason

        return offline_reason()
    except Exception:
        return ""


def _cab_host() -> tuple[str, str]:
    """Return ``(host, why_refused)`` for the cab_meshd probe using ``safe_host``."""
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
    """Return ``(port, why_refused)`` for cab_meshd: ASCII decimal digits in 1..65535."""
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
    """Format ``host:port`` for ``cap_address``, bracketing bare IPv6 literals."""
    return f"[{host}]:{port}" if ":" in str(host) else f"{host}:{port}"


def _detect_cap() -> dict:
    host, why_host = _cab_host()
    port, why_port = _cab_port()
    if why_host:
        return {"present": False, "address": "", "error": why_host, "bad_host": True}
    if why_port:
        return {"present": False, "address": "", "error": why_port, "bad_port": True}
    address = _address_text(host, port)
    why = _offline_reason()
    if why:
        return {"present": False, "address": address, "error": why, "offline": True}
    try:
        from mesh.backends.xiaomi_cab import XiaomiCabBackend
    except Exception as exc:
        return {
            "present": False,
            "address": address,
            "error": f"cab_meshd backend unavailable: {type(exc).__name__}: {exc}",
            "no_backend": True,
        }
    try:
        nodes = XiaomiCabBackend(host=host, port=port, timeout=1.5).detect()
    except Exception as exc:
        return {
            "present": False,
            "address": address,
            "error": f"{type(exc).__name__}: {exc}",
        }
    return {"present": bool(nodes), "address": address, "error": ""}


def _cap_from_detect(detect: Callable | None) -> dict:
    """Normalize a probe result; offline switches also suppress injected probes."""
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
        if (
            (cur.get("role") or "") == next_role
            and (cur.get("reason") or "") == reason
            and bool(cur.get("cap_detected")) is present
            and (cur.get("cap_address") or "") == address
            and (cur.get("updated_at") or "")
            and dest.is_file()
        ):
            return cur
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
        for flag, reason in (
            ("offline", "offline_not_probed"),
            ("no_backend", "no_backend_not_probed"),
            ("bad_host", "bad_host_not_probed"),
            ("bad_port", "bad_port_not_probed"),
        ):
            if cap.get(flag):
                return persist("cap", reason)
        return persist("cap", "no_cap")

    if not join_gate_open():
        if role == "joining":
            return persist("cap", "join_gated")
        keep = role if role in ("alone", "cap") else "cap"
        return persist(keep, "cap_detected_join_gated")

    return persist("joining", "cap_detected")


def _join_backend_missing() -> str:
    """Return an error reason when ``XiaomiCabBackend`` cannot be imported, else ''."""
    try:
        from mesh.backends.xiaomi_cab import XiaomiCabBackend  # noqa: F401
    except Exception as exc:
        return f"cab_meshd backend unavailable: {type(exc).__name__}: {exc}"
    return ""


def _default_join() -> None:
    """Join the CAP named by ``production.host`` and ``production.cab_meshd_port``."""
    from mesh.backends.xiaomi_cab import XiaomiCabBackend

    host, why_host = _cab_host()
    if why_host:
        raise RuntimeError(why_host)
    port, why_port = _cab_port()
    if why_port:
        raise RuntimeError(why_port)
    XiaomiCabBackend(host=host, port=port).join()


def try_join(*, join_fn: Callable | None = None, path: Path | None = None) -> dict:
    """Explicit join attempt. Refuses when ``cab_meshd_join`` is false or offline.

    A non-raising ``join_fn`` records ``joining`` / ``sync_reply_sent`` rather
    than ``re`` because writing frames is not CAP registration. Existing
    ``role: re`` on disk is returned unchanged.
    """
    dest = path or state_path()
    if not join_gate_open():
        raise RuntimeError(f"join refused: {join_gate_why_closed()}")
    why_offline = _offline_reason()
    if why_offline:
        raise RuntimeError(f"join refused: {why_offline}")
    if join_fn is None:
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

    def _record(role: str, reason: str, base: dict | None = None) -> dict:
        return save(
            {
                **(load(dest) if base is None else base),
                "role": role,
                "reason": reason,
                "updated_at": _now(),
            },
            path=dest,
        )

    _record("joining", "cap_detected", cur)
    if not join_gate_open():
        _record("cap", "join_gated")
        raise RuntimeError(f"join refused: {join_gate_why_closed()}")
    try:
        fn()
    except Exception as exc:
        return _record("cap", f"join_failed:{type(exc).__name__}")
    # Stay at joining so mDNS does not advertise as an RE and CLI exits 1.
    return _record("joining", "sync_reply_sent")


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
    """Resolve argv to ``(command, error)``, rejecting trailing or non-text args."""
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
    """Write ``format_state(state)`` to stdout via ``jsonout.write`` (0 ok, 1 error)."""
    return jsonout.write(format_state(state) + "\n")


def _unwritable(exc: OSError) -> int:
    """Report a state-file write failure under exit code 3."""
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
        return _unwritable(exc)
    _print_state(st)
    return 0 if st.get("role") == "re" else 1


def cli(argv: list[str] | None = None) -> int:
    """Run ``main(argv)`` and flush stdout via ``jsonout.settle()`` before exit."""
    try:
        try:
            return main(argv)
        except SystemExit as exc:
            return jsonout.exit_status(exc)
    finally:
        jsonout.settle()


if __name__ == "__main__":
    raise SystemExit(cli())
