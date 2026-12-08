#!/usr/bin/env python3
"""Decrypt Xiaomi miio UnQLite ot_config_* values (user KDF).

aes_key = MD5(device_key)
aes_iv  = MD5(aes_key || device_key)
AES-128-CBC + PKCS#7

UnQLite value framing (observed):
  <keyname><value><crc32-ish 4 bytes><uint32 BE next_key_len>...
"""
from __future__ import annotations
import argparse, base64, contextlib, errno, functools, hashlib, json, os, re, stat, struct, sys
from pathlib import Path


_stdout_lost = False
_stderr_lost = False


def _usable(stream, method: str = "write") -> bool:
    """True when `stream` supports `method` (guards closed-fd `None` streams)."""
    return hasattr(stream, method)


def _silence(stream) -> None:
    """Redirect `stream`'s fd to /dev/null so interpreter shutdown flush stays quiet."""
    try:
        fd = os.open(os.devnull, os.O_WRONLY)
    except OSError:
        return
    with contextlib.suppress(OSError, ValueError, AttributeError):
        os.dup2(fd, stream.fileno())
    os.close(fd)


def _silence_stdout() -> None:
    """Redirect stdout fd to /dev/null."""
    _silence(sys.stdout)


def _say(*parts) -> None:
    """Print progress line to stdout; absorb broken pipes so `--out` still writes."""
    global _stdout_lost
    if _stdout_lost:
        return
    if not _usable(sys.stdout):
        _stdout_lost = True
        return
    try:
        print(*parts)
    except (BrokenPipeError, OSError, ValueError):
        _stdout_lost = True
        _silence_stdout()


def _warn(*parts) -> None:
    """Print diagnostic note to stderr; absorb broken pipes and guard None stream."""
    global _stderr_lost
    if _stderr_lost:
        return
    if not _usable(sys.stderr):
        _stderr_lost = True
        return
    try:
        print(*parts, file=sys.stderr)
    except (BrokenPipeError, OSError, ValueError):
        _stderr_lost = True
        _silence(sys.stderr)


def _settle() -> None:
    """Flush stdout and stderr before exit, silencing closed pipes."""
    global _stdout_lost, _stderr_lost
    for stream, name in ((sys.stdout, "stdout"), (sys.stderr, "stderr")):
        if not _usable(stream, "flush"):
            if name == "stdout":
                _stdout_lost = True
            else:
                _stderr_lost = True
            continue
        try:
            stream.flush()
        except (BrokenPipeError, OSError, ValueError):
            if name == "stdout":
                _stdout_lost = True
            else:
                _stderr_lost = True
            _silence(stream)


AES_MISSING_NOTE = "pycryptodome is required to decrypt (pip install pycryptodome)"


class AesUnavailable(RuntimeError):
    """pycryptodome is not installed, so no ciphertext can be tried."""


def _load_aes():
    """Import AES lazily so validation and plaintext inspection work without pycryptodome."""
    try:
        from Crypto.Cipher import AES
    except ImportError as exc:
        raise AesUnavailable(AES_MISSING_NOTE) from exc
    return AES


def aes_available() -> bool:
    """Return True if pycryptodome AES can be imported."""
    try:
        _load_aes()
    except AesUnavailable:
        return False
    return True

KNOWN = [
    "ot_config_miio_client_ver",
    "ot_config_mac",
    "ot_config_vendor",
    "ot_config_model",
    "ot_config_token",
    "ot_config_app_auto_ota_ability",
    "ot_config_offline_info",
    "ot_config_uid",
    "ot_config_country",
    "ot_config_bind_key",
    "ot_config_did",
]
_KNOWN_LENS = frozenset(len(x) for x in KNOWN)
_KNOWN_ENCODED = tuple((name, name.encode()) for name in KNOWN)
_BE_U32 = struct.Struct(">I")
_MAC_BYTES_RE = re.compile(rb"(?i)([0-9a-f]{2}[:\-]){5}[0-9a-f]{2}")
_HEX_MAC_BYTES = frozenset(b"0123456789abcdefABCDEF:-")
_HEX_RE = re.compile(r"[0-9a-fA-F]+")
SECRETISH = re.compile(r"token|key|psk|secret|bind|uid", re.I)

# Control chars (C0, DEL, C1, Unicode line/paragraph separators).
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")
MAX_SHOWN_CHARS = 96


def _oneline(text: object) -> str:
    """Sanitize and clamp one progress-line field for safe terminal logging."""
    out = _CTRL_RE.sub("", str(text))
    if len(out) > MAX_SHOWN_CHARS:
        return out[:MAX_SHOWN_CHARS] + "..."
    return out


@functools.lru_cache(maxsize=16)
def derive(device_key: bytes) -> tuple[bytes, bytes]:
    aes_key = hashlib.md5(device_key).digest()
    return aes_key, hashlib.md5(aes_key + device_key).digest()


def pkcs7_unpad(data: bytes) -> bytes:
    """Strip PKCS#7 padding or raise ValueError."""
    if not data:
        raise ValueError("bad pkcs7")
    n = data[-1]
    if not (1 <= n <= 16) or data[-n:] != bytes([n]) * n:
        raise ValueError("bad pkcs7")
    return data[:-n]


def decrypt(device_key: bytes, ct: bytes) -> bytes:
    AES = _load_aes()
    k, iv = derive(device_key)
    return pkcs7_unpad(AES.new(k, AES.MODE_CBC, iv).decrypt(ct))


_VALUE_WINDOW = 4096


def extract_records(db: bytes) -> dict[str, bytes]:
    out: dict[str, bytes] = {}
    view = memoryview(db)
    n_db = len(db)
    for name, kb in _KNOWN_ENCODED:
        i = db.find(kb)
        if i < 0:
            continue
        j = i + len(kb)
        # Find next_key_len marker (000000XX) matching a known key length.
        found = None
        for off in range(j, min(j + _VALUE_WINDOW, n_db - 4)):
            (nlen,) = _BE_U32.unpack_from(view, off)
            if nlen in _KNOWN_LENS or 8 <= nlen <= 40:
                val_end = off - 4
                if val_end > j and (nlen in _KNOWN_LENS or b"ot_config_" in db[off + 4 : off + 68]):
                    found = (j, val_end)
                    break
        if not found:
            # Fallback: contiguous printable ASCII run starting at j.
            run = bytearray()
            for b in db[j : j + _VALUE_WINDOW]:
                if not 32 <= b < 127:
                    break
                run.append(b)
            if run:
                out[name] = bytes(run)
            continue
        start, end = found
        out[name] = db[start:end]
    return out


def is_secretish(name: str) -> bool:
    """True for a field whose plaintext must not reach an unprotected sink."""
    return bool(SECRETISH.search(name))


def redact(name: str, pt: bytes) -> str:
    """Format `pt` for the `--out` report, keeping only a short prefix for secretish fields."""
    if is_secretish(name):
        try:
            s = pt.decode("ascii")
            return f"PRESENT len={len(s)} prefix={s[:3]}…"
        except Exception:
            return f"PRESENT bin_len={len(pt)} hex_prefix={pt[:3].hex()}…"
    try:
        return pt.decode("utf-8")
    except Exception:
        return f"bin_len={len(pt)} hex={pt[:8].hex()}…"


def terse(name: str, info: dict) -> str:
    """Format a field for stdout progress output without secret prefixes."""
    if not is_secretish(name):
        return _oneline(info.get("value", ""))
    length = info.get("pt_len")
    shown = "?" if not isinstance(length, int) else str(length)
    return f"PRESENT len={shown} (prefix in the report only)"


def plausible(name: str, pt: bytes) -> bool:
    if not pt:
        return False
    if name.endswith("_mac"):
        return bool(_MAC_BYTES_RE.search(pt)) or (
            len(pt) in (12, 17) and all(c in _HEX_MAC_BYTES for c in pt)
        )
    if name.endswith("_vendor"):
        return b"xiaomi" in pt.lower()
    if name.endswith("_model"):
        return b"router" in pt.lower() or b"xiaomi." in pt.lower()
    if name.endswith("_token") or "key" in name:
        try:
            s = pt.decode("ascii")
        except Exception:
            return False
        return 8 <= len(s) <= 64
    return sum(1 for b in pt if 32 <= b < 127) / len(pt) >= 0.9


def printable(val: bytes) -> bool:
    """True for non-empty printable ASCII bytes."""
    return bool(val) and all(32 <= b < 127 for b in val)


NO_KEY_LABEL = "(no candidate key: plaintext fields only)"


def try_key(label: str, device_key: bytes, records: dict[str, bytes],
            *, cipher: bool = True) -> dict:
    """Classify records against `device_key` (or plaintext-only when `cipher=False`)."""
    fields = {}
    score = 0
    for name, val in records.items():
        if len(val) < 16 and printable(val):
            fields[name] = {"kind": "plaintext", "value": redact(name, val),
                            "pt_len": len(val)}
            continue
        hit = None
        if cipher:
            for pref in range(16):
                ct = val[pref:]
                ct = ct[: len(ct) - (len(ct) % 16)]
                if len(ct) < 16:
                    continue
                try:
                    pt = decrypt(device_key, ct)
                except Exception:
                    continue
                if plausible(name, pt):
                    hit = (pref, pt)
                    break
        if hit:
            pref, pt = hit
            fields[name] = {"kind": "decrypted", "off": pref, "value": redact(name, pt), "pt_len": len(pt)}
            if name.endswith(("_mac", "_vendor", "_model")):
                score += 5
            elif "token" in name:
                score += 2
            else:
                score += 1
        elif printable(val) and plausible(name, val):
            fields[name] = {"kind": "plaintext", "value": redact(name, val),
                            "pt_len": len(val)}
        else:
            info = {"kind": "ciphertext", "len": len(val)}
            if not (is_secretish(name) and printable(val)):
                info["hex_prefix"] = val[:4].hex()
            fields[name] = info
    return {"label": label, "key_len": len(device_key), "score": score, "fields": fields}


DECRYPT_OK_SCORE = 5


def report_note(records: dict, keys: list, have_aes: bool,
                best: dict | None) -> str:
    """Return summary note consistent with `decrypt_ok` and `aes_available`."""
    if not records:
        return ("no ot_config_* records found; is this really a miio ot "
                "config.db?")
    if best is not None and best.get("score", 0) >= DECRYPT_OK_SCORE:
        return ("a candidate key decrypted the fields that identify the "
                "device; per-field detail is under best.fields, and the "
                "prefixes of the secretish ones are in this file only")
    if not keys:
        return ("no candidate device keys were supplied, so no decryption was "
                "attempted: fields already stored in clear are reported and "
                "the rest stay ciphertext. Supply the device_key (the miot_key "
                "for this database's own DID) with --keys-json or "
                "--extra-key-file.")
    if not have_aes:
        return AES_MISSING_NOTE
    return (f"none of the {len(keys)} candidate device key(s) produced "
            f"plausible plaintext, so the matching device_key (the miot_key "
            f"for this database's own DID) was not among them")


MAX_KEYS_JSON_BYTES = 4 * 1024 * 1024
MAX_KEY_FILE_BYTES = 64 * 1024


def _read_capped(path: Path, cap: int, what: str) -> bytes | None:
    """Read at most `cap` bytes from `path` (bounded on both stat and read), or None if absent."""
    try:
        if not path.is_file():
            return None
        size = path.stat().st_size
    except OSError as exc:
        raise SystemExit(f"error: cannot stat {what} {path}: {exc}") from exc
    if size > cap:
        raise SystemExit(f"error: refusing oversized {what} ({size} bytes > {cap}): {path}")
    try:
        with open(path, "rb") as handle:
            raw = handle.read(cap + 1)
    except OSError as exc:
        raise SystemExit(f"error: cannot read {what} {path}: {exc}") from exc
    if len(raw) > cap:
        raise SystemExit(
            f"error: refusing oversized {what} (over {cap} bytes on read, "
            f"whatever stat said): {path}"
        )
    return raw


def _key_candidates(entry) -> list[tuple[str, bytes]]:
    """Expand one `{src, field, value}` record into ASCII/hex/base64 key candidates."""
    if not isinstance(entry, dict):
        return []
    value = entry.get("value")
    if isinstance(value, (bytes, bytearray)):
        raw = bytes(value)
    elif isinstance(value, str):
        raw = value.encode()
    else:
        return []
    if not raw:
        return []
    tag = f"{entry.get('src')}:{entry.get('field')}"
    out = [(f"{tag}:ascii", raw)]
    if isinstance(value, str):
        if _HEX_RE.fullmatch(value) and len(value) % 2 == 0:
            out.append((f"{tag}:hex", bytes.fromhex(value)))
        try:
            decoded = base64.b64decode(value + "===")
        except Exception:
            decoded = b""
        if 8 <= len(decoded) <= 64:
            out.append((f"{tag}:b64", decoded))
    return out


def load_keys(path: Path, extras: list[str]) -> list[tuple[str, bytes]]:
    raw = _read_capped(path, MAX_KEYS_JSON_BYTES, "--keys-json")
    out: list[tuple[str, bytes]] = []
    if raw is not None:
        try:
            records = json.loads(raw.decode("utf-8", errors="replace"))
        except (ValueError, RecursionError) as exc:
            raise SystemExit(f"error: --keys-json is not valid JSON ({exc}): {path}") from exc
        if not isinstance(records, list):
            raise SystemExit(
                f"error: --keys-json must be a JSON list of "
                f"{{src, field, value}} records, got {type(records).__name__}: {path}"
            )
        for entry in records:
            out.extend(_key_candidates(entry))
    for f in extras:
        p = Path(f)
        blob = _read_capped(p, MAX_KEY_FILE_BYTES, "--extra-key-file")
        if blob is None:
            _warn(f"note: --extra-key-file not found, skipped: {p}")
            continue
        blob = blob.strip()
        if blob:
            out.append((str(p), blob))
    return out


MAX_DB_BYTES = 64 * 1024 * 1024


def read_db(path_str: str) -> bytes:
    """Read and validate the UnQLite blob with bounded read and clean error exits."""
    path = Path(path_str)
    try:
        st = path.stat()
    except (FileNotFoundError, NotADirectoryError):
        raise SystemExit(f"error: no such file: {path}") from None
    except (OSError, ValueError) as exc:
        raise SystemExit(f"error: cannot stat {path}: {exc}") from exc
    if not stat.S_ISREG(st.st_mode):
        raise SystemExit(f"error: not a regular file: {path}")
    size = st.st_size
    if size > MAX_DB_BYTES:
        raise SystemExit(f"error: refusing oversized input ({size} bytes > {MAX_DB_BYTES}): {path}")
    try:
        with open(path, "rb") as handle:
            db = handle.read(MAX_DB_BYTES + 1)
    except OSError as exc:
        raise SystemExit(f"error: cannot read {path}: {exc}") from exc
    if not db:
        raise SystemExit(f"error: empty file: {path}")
    if len(db) > MAX_DB_BYTES:
        raise SystemExit(
            f"error: refusing oversized input (over {MAX_DB_BYTES} bytes on "
            f"read, whatever stat said): {path}"
        )
    if not db.startswith(b"unqlite"):
        raise SystemExit(
            f"error: not an UnQLite database (bad magic): {path}\n"
            "  expected a miio ot config.db captured via scripts/ingest-identity.sh"
        )
    return db


def _open_report(out_path: Path) -> int:
    """Open 0600 report fd, refusing symlinks at the target or its immediate parent."""
    parent = out_path.parent
    try:
        parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise SystemExit(f"error: cannot write report to {out_path}: {exc}") from exc
    file_flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW
    if os.open not in os.supports_dir_fd:
        if parent.is_symlink():
            raise SystemExit(
                f"error: --out's directory is a symlink, refusing to write through it: {parent}"
            )
        return _open_nofollow(out_path, out_path, file_flags)
    try:
        dir_fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR) and parent.is_symlink():
            raise SystemExit(
                f"error: --out's directory is a symlink, refusing to write through it: {parent}"
            ) from exc
        raise SystemExit(f"error: cannot write report to {out_path}: {exc}") from exc
    try:
        return _open_nofollow(out_path.name, out_path, file_flags, dir_fd=dir_fd)
    finally:
        with contextlib.suppress(OSError):
            os.close(dir_fd)


def _open_nofollow(target, out_path: Path, flags: int, dir_fd: int | None = None) -> int:
    try:
        return os.open(target, flags, 0o600, dir_fd=dir_fd)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise SystemExit(
                f"error: --out is a symlink, refusing to write through it: {out_path}"
            ) from exc
        raise SystemExit(f"error: cannot write report to {out_path}: {exc}") from exc


def write_report(report: dict, out_path: Path) -> None:
    """Write the JSON report atomically with 0600 permissions and no symlink traversal."""
    try:
        out_is_dir = out_path.is_dir()
    except (OSError, ValueError):
        out_is_dir = False
    if out_is_dir:
        raise SystemExit(f"error: --out is a directory, not a file: {out_path}")
    text = json.dumps(report, indent=2)
    fd = _open_report(out_path)
    failure = None
    try:
        os.fchmod(fd, 0o600)
        data = text.encode("utf-8")
        while data:
            written = os.write(fd, data)
            if written <= 0:
                raise OSError("short write")
            data = data[written:]
    except OSError as exc:
        failure = exc
    finally:
        with contextlib.suppress(OSError):
            os.close(fd)
    if failure is not None:
        raise SystemExit(f"error: cannot write report to {out_path}: {failure}")


def _path_arg(value: str) -> str:
    """Reject empty path strings so unset shell variables fail at argument parsing."""
    if value == "":
        raise argparse.ArgumentTypeError("expected a path, got an empty string")
    return value


def _say_fields(r: dict) -> None:
    """Print redacted/plaintext field summaries via `terse()`."""
    for name, info in r["fields"].items():
        if info["kind"] in ("decrypted", "plaintext"):
            _say(f"  {name}: {terse(name, info)}")


def main() -> None:
    ap = argparse.ArgumentParser(
        description="Decrypt Xiaomi miio UnQLite ot_config_* values (offline; secrets stay redacted).",
    )
    ap.add_argument("db", type=_path_arg,
                    help="path to a real miio ot config.db (UnQLite); required, no default")
    ap.add_argument("--keys-json", type=_path_arg, default="/tmp/xh_cfg_decrypt/all_cands.json",
                    help="JSON list of candidate device-key records")
    ap.add_argument("--extra-key-file", action="append", type=_path_arg, default=[],
                    help="raw file(s) whose bytes are tried as a device key")
    ap.add_argument("--out", type=_path_arg, default="/tmp/xh_cfg_decrypt/decrypt_report.json",
                    help="where to write the (redacted) JSON report")
    args = ap.parse_args()

    db = read_db(args.db)
    records = extract_records(db)
    _say("extracted:", {k: len(v) for k, v in records.items()})
    if not records:
        _say("note: no ot_config_* records found; is this really a miio ot config.db?")

    keys = load_keys(Path(args.keys_json), args.extra_key_file)
    if not keys:
        _say(f"note: no candidate keys (looked in --keys-json {args.keys_json} "
             f"and --extra-key-file {args.extra_key_file or '[]'})")
        _say("  supply the device_key (miot_key for that DID) to actually decrypt")

    have_aes = aes_available()
    if keys and not have_aes:
        _warn(f"note: {AES_MISSING_NOTE}")
        _say(f"note: {AES_MISSING_NOTE}")
        _say("  plaintext fields are still reported; encrypted ones stay ciphertext")

    attempts = []
    best = None
    if not keys:
        best = try_key(NO_KEY_LABEL, b"", records, cipher=False)
        _say(f"read {NO_KEY_LABEL}")
        _say_fields(best)
    for label, key in keys:
        r = try_key(label, key, records)
        attempts.append(r)
        _say(f"try {_oneline(label)} key_len={r['key_len']} score={r['score']}")
        _say_fields(r)
        if best is None or r["score"] > best["score"]:
            best = r

    report = {
        "db": args.db,
        "records_found": len(records),
        "decrypt_ok": bool(best and best["score"] >= DECRYPT_OK_SCORE),
        "best": best,
        "attempts_count": len(attempts),
        "aes_available": have_aes,
        "note": report_note(records, keys, have_aes, best),
    }
    out_path = Path(args.out)
    write_report(report, out_path)
    _say("decrypt_ok=", report["decrypt_ok"], "best_score=", best["score"] if best else None)
    _say("wrote", out_path)


def _cli() -> int:
    """Run `main()`, reporting string `SystemExit` via `_warn()` and settling streams."""
    status = 0
    try:
        main()
    except SystemExit as exc:
        code = exc.code
        if code is None:
            status = 0
        elif isinstance(code, int):
            status = code
        else:
            _warn(code)
            status = 1
    finally:
        _settle()
    return status


if __name__ == "__main__":
    sys.exit(_cli())
