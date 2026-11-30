#!/usr/bin/env python3
"""Decrypt Xiaomi miio UnQLite ot_config_* values (user KDF).

aes_key = MD5(device_key)
aes_iv  = MD5(aes_key || device_key)
AES-128-CBC + PKCS#7

UnQLite value framing (observed):
  <keyname><value><crc32-ish 4 bytes><uint32 BE next_key_len>...
"""
from __future__ import annotations
import argparse, base64, errno, hashlib, json, os, re, stat, struct, sys
from pathlib import Path


_stdout_lost = False
_stderr_lost = False


def _usable(stream, method: str = "write") -> bool:
    """True when `stream` can take the call the caller is about to make.

    sys.stdout and sys.stderr are *None*, not a closed file, when their fd was
    closed before the interpreter started -- `decrypt-unqlite-ot.py db 2>&-`,
    an init script or a supervisor that discards a stream. The guards below
    were written for a reader that went away, so they catch BrokenPipeError,
    OSError and ValueError; None is neither of those, and it broke both of them
    in a different way each:

      * `print(*parts, file=sys.stderr)` with sys.stderr None is
        `print(*parts, file=None)`, and print() reads that as "use sys.stdout".
        So every note _warn() exists to keep off the report's path went onto
        *stdout* instead -- including the `error: ...` message _cli() routes
        through it, so `decrypt-unqlite-ot.py /nope.db 2>&-` printed
        `error: no such file: /nope.db` on stdout at exit 1. stdout here is the
        progress stream a caller pipes; a refusal is not a progress line;
      * `stream.flush()` in _settle() is an AttributeError, raised out of the
        `finally` in _cli() that exists to make the status the tool's own. So a
        run that extracted the records, wrote the 0600 report and had nothing
        to say came out as exit **1** with a traceback. Measured: a clean run
        with `2>&-` wrote /tmp/xh_cfg_decrypt/decrypt_report.json and reported
        failure.

    Asked about the method rather than about the type, so `_settle()` — whose
    whole call is `flush()` — keeps working for a stand-in that has one and no
    `write`, which is what the suites hand it. Same test and the same reasoning
    as lib/jsonout.py _usable(), lib/hubconf.py _usable() and lib/loglimit.py
    emit().
    """
    return hasattr(stream, method)


def _silence(stream) -> None:
    """Point `stream`'s fd at /dev/null so the interpreter's last flush is quiet.

    Same helper, and the same reason, as lib/jsonout.py `_silence_stdout`:
    without it python prints "Exception ignored in: <_io.TextIOWrapper ...>"
    from the final flush, after the run has already finished.

    Takes the stream rather than reaching for sys.stdout, because both of this
    module's sinks need it and both need it for the same reason. See _warn().
    """
    try:
        fd = os.open(os.devnull, os.O_WRONLY)
    except OSError:
        return
    try:
        os.dup2(fd, stream.fileno())
    except (OSError, ValueError, AttributeError):
        pass
    finally:
        os.close(fd)


def _silence_stdout() -> None:
    """_silence() for stdout. Kept as a name because _say() reads better for it."""
    _silence(sys.stdout)


def _say(*parts) -> None:
    """One progress line on stdout. A closed stdout must not end the run.

    `decrypt-unqlite-ot.py db | head -1` is an ordinary way to look at the
    first line, and it closes stdout under the writer. Every line here was a
    bare print(), so the next one raised BrokenPipeError — and it raised from
    inside the attempts loop, *before* `write_report`. So the pipe did not cost
    the caller some trailing chatter: it cost the report, which is this tool's
    actual output and the only place the full result exists. The same command
    without the pipe wrote it. That is the whole bug — `| head -1` silently
    turned a successful decrypt into no output at all and exit 1.

    stdout here is progress, not the API. lib/jsonout.py answers a closed pipe
    with a non-zero exit because *there* stdout is the document; here the
    document is --out, so the run carries on and finishes writing it, and the
    exit status still reflects whether the report was written. Once stdout has
    gone the rest of the lines are dropped rather than retried, and stdout is
    pointed at /dev/null so the interpreter's own final flush stays quiet.
    """
    global _stdout_lost
    if _stdout_lost:
        return
    if not _usable(sys.stdout):
        # print() answers a stdout of None by returning quietly, so this sink
        # never raised -- but it also never stops asking. Latched, like the
        # failure below. See _usable().
        _stdout_lost = True
        return
    try:
        print(*parts)
    except (BrokenPipeError, OSError, ValueError):
        _stdout_lost = True
        _silence_stdout()


def _warn(*parts) -> None:
    """One note on stderr. _say() for the other sink, and for the same reason.

    _say() absorbs a closed stdout because losing the pipe must not cost the
    report. The two notes on stderr — an absent --extra-key-file, and a missing
    pycryptodome — stayed bare print()s, and both are written *before*
    write_report(). That left the fixed bug reachable through one redirection:

        decrypt-unqlite-ot.py config.db --extra-key-file "$K" 2>&1 | head -1

    `2>&1` puts both sinks on the same pipe, and stderr is not block-buffered,
    so a note reaches the fd as soon as it is written. head prints the first
    one and exits; the next note raises BrokenPipeError out of load_keys(), out
    of main(), and the report is never written. Reproduced with 200 absent
    --extra-key-file arguments: exit 2 from the pipeline, no report, and the
    same run without `2>&1` wrote it. `2>&1 | head`, `2>&1 | grep -q`, and a
    supervisor that merges both streams and stops reading are all this shape.

    Dropping the rest rather than retrying, and silencing the stream, matches
    _say() exactly: stderr here is a note about the run, never its result.
    """
    global _stderr_lost
    if _stderr_lost:
        return
    if not _usable(sys.stderr):
        # Before the print(), because `file=None` is not "no sink" to print():
        # it is sys.stdout, which is the one place a note about the run must
        # never appear. See _usable().
        _stderr_lost = True
        return
    try:
        print(*parts, file=sys.stderr)
    except (BrokenPipeError, OSError, ValueError):
        _stderr_lost = True
        _silence(sys.stderr)


def _settle() -> None:
    """Flush both sinks here, where a failed flush can still be absorbed.

    _say() only learns the pipe is gone if one of its writes reaches the fd,
    and a pipe makes stdout block-buffered: a run whose whole progress output
    fits in that buffer never writes to the fd at all, so every _say()
    succeeded and the *interpreter's* shutdown flush was the first thing to
    fail. CPython answers that with "Exception ignored in: <_io.TextIOWrapper
    name='<stdout>'>" and exit **120**, which this tool never chose:

      * `decrypt-unqlite-ot.py db | grep -q extracted:` — grep -q exits on the
        first match, so the reader is gone within a line, while everything this
        tool prints is still sitting in the buffer. The report was written and
        the run reported 120;
      * worse for the error paths, because 120 replaces the status rather than
        adding to it. `--keys-json` holding invalid JSON is a documented exit 1
        raised after the first _say(), and `not an UnQLite database (bad magic)`
        is the exit 1 test_a_db_that_is_not_unqlite_exits_one_without_a_traceback
        pins. Behind a closed pipe both came out as 120.

    So the flush has to happen while this module is still running. mesh/meshctl.py
    _emit() and lib/jsonout.py write() take the same line for the same reason —
    "this is the last thing a CLI does, so a write that cannot happen has to be
    an exit status" — and here that status is "the report was written", which is
    a fact about --out and not about the pipe.

    In a finally, so it covers the SystemExit paths as well as a clean return.
    Silencing rather than dropping the buffer: the bytes that failed stay in the
    wrapper, and the shutdown flush retries them against /dev/null.
    """
    global _stdout_lost, _stderr_lost
    for stream, name in ((sys.stdout, "stdout"), (sys.stderr, "stderr")):
        if not _usable(stream, "flush"):
            # A sink of None has no buffer to flush and no fd to silence, and
            # being in a `finally` is what made asking about it matter: the
            # AttributeError raised *through* here replaced the status _cli()
            # had already decided on, on every path at once. See _usable().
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
    """Import AES lazily so input validation / error paths work without the
    optional pycryptodome dependency. Only decryption itself needs it.

    Raised, not exited. This used to be a SystemExit from four frames inside
    try_key()'s per-value loop, which is a BaseException and so went straight
    past that loop's `except Exception` and out of main() — after the records
    had been extracted and before write_report() was reached. So a missing
    optional dependency cost the report, which is this tool's actual output:
    the same failure shape as the closed stdout that _say() exists to absorb,
    for the same reason (the thing that ended the run was not the thing the run
    was for).

    And it cost it in the case that needs the dependency least. try_key() reads
    a value it recognises as plaintext without any cipher at all, so a config.db
    whose mac and model are stored in clear was fully readable — but the first
    record that reached the decrypt attempt ended the process. main() reports
    the missing library once, up front, and finishes the run.
    """
    try:
        from Crypto.Cipher import AES
    except ImportError:
        raise AesUnavailable(AES_MISSING_NOTE)
    return AES


def aes_available() -> bool:
    """Whether decryption can be attempted at all, asked once by main()."""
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
SECRETISH = re.compile(r"token|key|psk|secret|bind|uid", re.I)

# Every character that ends a line for python, not only the C0 block. Same set,
# and the same reason, as lib/identity_store.py _CTRL_RE, lib/miio_info.py,
# lib/lanplane.py and luci/luci_shim.py _LOG_CTRL_RE. See _oneline().
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")

# Longest a progress line spends on one value that came out of the database or
# out of --keys-json. A mac is 17 characters and a model like
# xiaomi.router.rd03 is 18, so nothing this tool reports legitimately is
# anywhere near it. See _oneline().
MAX_SHOWN_CHARS = 96


def _oneline(text: object) -> str:
    """One field of a progress line: on one line, printable, bounded.

    The progress lines carry two things this process did not write — the value
    a record decrypted or read as, and the `label` of the candidate key that
    produced it — and neither was bounded or sanitised on the way to stdout.
    That is the sink terse() exists because of: "terminal scrollback, a CI
    job's captured log, `tee`, `script`, a build system that archives stdout",
    none of which is the 0600 O_NOFOLLOW report.

      * a control character. `ot_config_offline_info` is JSON out of a real
        device, `ot_config_vendor`/`_model` are matched by a substring test
        (`b"xiaomi" in pt.lower()`), and the general plausible() rule only
        wants 90% of the bytes printable — so a decrypted value of
        `\\x1b[2Jxiaomi` is plausible, and redact() hands it back verbatim
        because it decodes as utf-8. The progress line then clears the
        operator's screen and redraws the rest of the run's output. The
        report is unaffected: json.dumps escapes the whole C0 block.
        lib/lanplane.py risk() strips exactly this class before printing a
        hub.yaml note for the same reason;
      * any length. A value is bounded only by _VALUE_WINDOW, so one field
        was up to 4096 characters of one progress line; a `src`/`field` pair
        out of --keys-json is bounded only by MAX_KEYS_JSON_BYTES, so one
        `try ...` line was up to four megabytes. Both are scraped input.

    Stripped and clamped rather than refused, because the diagnostic is the
    point: the operator is reading these lines to decide whether a candidate
    key worked. The ellipsis marks a clamped value as clamped, the way
    lib/lanplane.py risk() and luci/luci_shim.py _shown() do.
    """
    out = _CTRL_RE.sub("", str(text))
    if len(out) > MAX_SHOWN_CHARS:
        return out[:MAX_SHOWN_CHARS] + "..."
    return out


def derive(device_key: bytes) -> tuple[bytes, bytes]:
    aes_key = hashlib.md5(device_key).digest()
    return aes_key, hashlib.md5(aes_key + device_key).digest()


def pkcs7_unpad(data: bytes) -> bytes:
    """Strip PKCS#7 padding, or ValueError. Empty input is a bad pad, not a bug.

    `data[-1]` on b"" is an IndexError, which is the one way out of here that
    is not the documented one. try_key() only ever calls this through decrypt()
    with a whole number of blocks, so the empty case never came up there — but
    decrypt() is the module's entry point for a caller with its own ciphertext,
    and "the padding is wrong" is exactly what an empty block is.
    """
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
"""How far past a key name extract_records() will look for that key's value.

This was 128 for the next-key-marker search and 32 for the printable-run
fallback, and both were too small for ot_config_offline_info, which is JSON.
Widening the marker search cannot change any record it already resolved: the
scan takes the *first* offset that matches, so a larger window only adds
candidates after the one a smaller window would have stopped at. It can only
turn "no marker found" — the case that fell through to the truncating fallback
— into a marker found at its real offset.

It also cannot introduce a false marker inside a printable value, which is the
kind this matters for. A marker is a big-endian uint32 in 8..40, and any four
printable bytes are at least 0x20202020, so a value that is readable text has
no offset that could be mistaken for one.

4096 is a backstop, not a size anyone expects to reach: the largest of these
fields is a short JSON document. A value that runs past it is still cut, but
the cut is now far outside the range real values occupy.
"""


def extract_records(db: bytes) -> dict[str, bytes]:
    out: dict[str, bytes] = {}
    for name in KNOWN:
        kb = name.encode()
        i = db.find(kb)
        if i < 0:
            continue
        j = i + len(kb)
        # find next_key_len marker: 000000XX matching a known key length
        found = None
        for off in range(j, min(j + _VALUE_WINDOW, len(db) - 4)):
            (nlen,) = struct.unpack(">I", db[off : off + 4])
            if nlen in {len(x) for x in KNOWN} or 8 <= nlen <= 40:
                # sometimes extra zeros between crc and next key
                # value ends 4 bytes before this length field (crc)
                val_end = off - 4
                if val_end > j:
                    # verify next bytes look like ot_config or zeros then ot_config
                    tail = db[off + 4 : off + 4 + 64]
                    if b"ot_config_" in tail or nlen in {len(x) for x in KNOWN}:
                        found = (j, val_end)
                        break
        if not found:
            # No next-key marker inside the window, so fall back to the printable
            # run that starts at the value.
            #
            # This is a heuristic and stays one: it reads the value's own bytes
            # rather than the framing that delimits it, so it can carry a byte
            # or two of the following crc when those happen to be printable.
            # It used to stop after 32 bytes and stop silently, so a longer
            # value was reported as its own first 32 characters with nothing
            # saying it had been cut. _VALUE_WINDOW covers both bounds now, and
            # the run's terminator does most of the work: the value is followed
            # by a 4-byte crc and then the big-endian next-key length, whose top
            # three bytes are zero for every length UnQLite can hold here, so
            # the scan stops within a few bytes of the value's end regardless of
            # the cap.
            #
            # The run has to *start* at the value, which is what this loop said
            # and did not do: a leading non-printable byte left `run` empty, and
            # an empty run did not break, so the scan skipped the value entirely
            # and returned the first printable run it found anywhere in the next
            # 4 KiB. For a value that is real ciphertext -- bytes with no
            # printable prefix, which is the normal case for the encrypted
            # fields -- that run is whatever follows it: the crc, the next
            # record's key name, another record's value, a page of the file.
            #
            # Those bytes were then reported as this field's, and the reading
            # they produce is a false one rather than a vague one. Measured, on
            # an ot_config_token holding 32 bytes of 0xff followed by readable
            # text: `kind: plaintext`, `pt_len: 17`, `prefix=PLA…`. So the
            # report claims a token that is encrypted is stored in clear, and
            # leaks three characters of something else as if they were the
            # secret's -- the one field redact() spends its docstring
            # justifying, spent on bytes that are not the value. try_key()'s
            # `elif printable(val) and plausible(...)` branch is what promotes
            # it, and plausible() waves through any 8..64 ascii run for a
            # `_token`, so the misattribution is likelier than not to survive.
            #
            # Breaking immediately makes the fallback answer only about the
            # bytes where the value actually is. When those are not readable it
            # yields nothing and the record is dropped, which is what "this
            # heuristic cannot read it" should look like: absent, the way
            # `test_a_missing_key_name_is_absent_rather_than_empty` wants a
            # record nothing was found for.
            run = bytearray()
            for b in db[j : j + _VALUE_WINDOW]:
                if not 32 <= b < 127:
                    break
                run.append(b)
            if run:
                out[name] = bytes(run)
            continue
        start, end = found
        val = db[start:end]
        out[name] = val
    return out


def is_secretish(name: str) -> bool:
    """True for a field whose plaintext must not reach an unprotected sink."""
    return bool(SECRETISH.search(name))


def redact(name: str, pt: bytes) -> str:
    """One reportable rendering of `pt`. Only ever for the --out report.

    A secretish field keeps a three-character prefix, which is what makes the
    report worth the trouble write_report() goes to: 0600 at creation, fchmod
    for a file that already existed, and O_NOFOLLOW on the file *and* its
    immediate parent. Use terse() for anything that is not that file.
    """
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
    """The same field as redact(), for a sink with none of the report's guards.

    write_report() creates the report 0600, fchmod()s one that already existed,
    and refuses a symlink at the file or at its immediate parent — all of it
    because, as its own docstring says, "a redaction still names which fields
    exist and leaks a short prefix, and the default --out lives in /tmp".

    The progress lines carried that same prefix to stdout, which has none of
    those guards and several more readers: terminal scrollback, a CI job's
    captured log, `tee`, `script`, a build system that archives stdout. Three
    characters of a real device token is a third of a 16-character one, and the
    tool is pointed at a real config.db by definition — there is no test-data
    mode. So the one sink the prefix was protected in was the one sink it did
    not need protecting in.

    The diagnostic value stays: `plausible()` has already decided the plaintext
    looks like the field it claims to be, and the length corroborates it, which
    together are what tell an operator the candidate key worked. Neither is a
    fragment of the secret. The report is unchanged — that is the file designed
    to hold this, and the place to look when the prefix is genuinely wanted.

    A non-secret field goes through _oneline() for the other half of the same
    reading: the value is bytes out of the database, so its alphabet and its
    length are the file's rather than this tool's, and stdout is the sink with
    none of the report's guards.
    """
    if not is_secretish(name):
        return _oneline(info.get("value", ""))
    length = info.get("pt_len")
    shown = "?" if not isinstance(length, int) else str(length)
    return f"PRESENT len={shown} (prefix in the report only)"


def plausible(name: str, pt: bytes) -> bool:
    if not pt:
        return False
    if name.endswith("_mac"):
        return bool(re.search(rb"(?i)([0-9a-f]{2}[:\-]){5}[0-9a-f]{2}", pt)) or (
            len(pt) in (12, 17) and all(c in b"0123456789abcdefABCDEF:-" for c in pt)
        )
    if name.endswith("_vendor"):
        return b"xiaomi" in pt.lower() or b"Xiaomi" in pt
    if name.endswith("_model"):
        return b"router" in pt.lower() or b"xiaomi." in pt.lower()
    if name.endswith("_token") or "key" in name:
        # token often 16 ascii or 32 hex
        try:
            s = pt.decode("ascii")
        except Exception:
            return False
        return 8 <= len(s) <= 64
    # general printable
    return sum(1 for b in pt if 32 <= b < 127) / len(pt) >= 0.9


def printable(val: bytes) -> bool:
    """True for a non-empty value that is printable ASCII the whole way through."""
    return bool(val) and all(32 <= b < 127 for b in val)


NO_KEY_LABEL = "(no candidate key: plaintext fields only)"
"""best.label for the pass main() makes when no candidate key was supplied.

Spelled out rather than left as an empty string, because `best` is where a
reader looks for per-field detail and this is the one pass where `key_len: 0`
and `score: 0` are the whole truth rather than a failure.
"""


def try_key(label: str, device_key: bytes, records: dict[str, bytes],
            *, cipher: bool = True) -> dict:
    """Classify every record against one candidate `device_key`.

    `cipher=False` skips the decrypt attempts and reports only what is readable
    without a key at all. That is not a way of saying "pycryptodome is
    missing" — a missing library is already handled, by _load_aes() raising
    something this function's `except Exception` absorbs per value. It is for
    main()'s no-candidates pass, where attempting a decryption would mean
    attempting one with `b""`, and an empty key that happened to survive
    pkcs7_unpad() and plausible() would be reported as `kind: decrypted` with a
    score. Rare, but the report would then claim a decryption that never
    happened, which is worse than the gap it closes.
    """
    fields = {}
    score = 0
    for name, val in records.items():
        # already plaintext?
        if len(val) < 16 and printable(val):
            # pt_len on this branch as well as the decrypted one: terse()
            # reports the length in place of the prefix, and a plaintext
            # secretish field is exactly as much of a secret as a decrypted one.
            fields[name] = {"kind": "plaintext", "value": redact(name, val),
                            "pt_len": len(val)}
            continue
        # ciphertext must be multiple of 16; try trim prefix 0..15
        hit = None
        if cipher:
            for pref in range(0, 16):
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
            # Plaintext that the branch above was too narrow to see. Its test is
            # `len(val) < 16` — one AES block, on the reasoning that nothing
            # shorter than a block can be ciphertext. True, but the converse
            # does not hold, and the fields most worth reading are on the far
            # side of it: a mac in the usual colon form is 17 bytes, a model
            # like xiaomi.router.rd03 is 18, and plausible() says a token is
            # "often 16 ascii or 32 hex" — 16 is not < 16. So the three fields
            # that score, and the token, were the ones the threshold excluded.
            #
            # Each was then reported `kind: ciphertext`, which is a claim, not
            # an absence of one: it tells the operator to go find the device_key
            # for a value that was never encrypted and that `strings` would have
            # shown them. Decryption is still attempted first, above, so a value
            # that really is ciphertext is unaffected — this only names what is
            # left when the attempt fails and the bytes are readable text that
            # looks like the field it claims to be. No score: score answers
            # "did this candidate key work", and reading plaintext is not that.
            fields[name] = {"kind": "plaintext", "value": redact(name, val),
                            "pt_len": len(val)}
        else:
            info = {"kind": "ciphertext", "len": len(val)}
            # hex_prefix is a handle on opaque bytes, for telling two records
            # apart and for spotting framing. When the value is readable text it
            # is not opaque, and for a secretish field those four bytes are four
            # characters of the secret in hex — one more than the three
            # redact() spends its docstring justifying, and under a key that
            # reads as "this is still encrypted". The branch above catches the
            # plausible case; this covers a printable value that is not
            # plausible, where the leak is the same but the reading is not.
            if not (is_secretish(name) and printable(val)):
                info["hex_prefix"] = val[:4].hex()
            fields[name] = info
    return {"label": label, "key_len": len(device_key), "score": score, "fields": fields}


DECRYPT_OK_SCORE = 5
"""What `decrypt_ok` means: one candidate scored at least this much.

Named because report_note() and main() both have to mean the same thing by it,
and a note that disagreed with the flag three lines above it is the bug that
function exists to fix.
"""


def report_note(records: dict, keys: list, have_aes: bool,
                best: dict | None) -> str:
    """What this run actually found, in the one report field written for a human.

    It used to be one hard-coded sentence, written into every report whatever
    happened: "Needs matching device_key (miot_key/HMAC key for that DID).
    Gifted DID <a real 10-digit DID> key was not found on disk." Two things
    wrong with it, and the first is why this is a function.

    It contradicted the report it was in. A run where a candidate key worked
    got `decrypt_ok: true` and, four lines down, a note saying the key was not
    found. A run against a config.db whose fields are stored in clear, which
    needs no key at all, got the same sentence. A run that supplied no
    candidates got it too, as did one where pycryptodome was missing so nothing
    was attempted — four different outcomes, one answer. And `note` is the
    field most likely to be believed over the machine-readable ones beside it,
    because it is the one in prose.

    It also named a real device's DID — in the tree, and in every report this
    tool wrote — for a device with no connection to the database being read.
    Whatever DID is relevant is in the records that were just extracted.
    """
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
        # The reason nothing was tried, rather than a verdict on keys that
        # never reached a cipher. Same sentence main() already put on stdout.
        return AES_MISSING_NOTE
    return (f"none of the {len(keys)} candidate device key(s) produced "
            f"plausible plaintext, so the matching device_key (the miot_key "
            f"for this database's own DID) was not among them")


MAX_KEYS_JSON_BYTES = 4 * 1024 * 1024
MAX_KEY_FILE_BYTES = 64 * 1024


def _read_capped(path: Path, cap: int, what: str) -> bytes | None:
    """At most `cap` bytes of `path`, or None when it is absent.

    Clean exit on anything else. Same contract as read_db: no traceback ever
    reaches the user. `--keys-json` has a default, so an unreadable or oversized
    one is an ordinary condition, not a bug in the tool.

    The cap goes on the read and not only on what stat said before it. This
    function is named for a bound it did not apply: `st_size > cap` followed by
    read_bytes() bounds the number stat reported rather than what enters memory,
    and for two kinds of regular file that number is not the length — a procfs
    entry is S_ISREG, reports 0 and yields content, and a file being rewritten
    in place can be statted short and read long. Neither is exotic here: the
    keys JSON is scraped output from another tool, so whether it is replaced
    atomically is not this script's choice.

    Reading cap + 1 and refusing a longer document is how the same bound is
    expressed in lib/device_list.py _read_json_file(), lib/mesh_role.py load(),
    lib/mesh_view.py _read_inventory() and lib/miio_discover.py, each of which
    records the same reason. The stat check stays ahead of it because it saves
    opening a file already known to be too big, and because it is the branch
    that can name the size in the refusal.
    """
    try:
        if not path.is_file():
            return None
        size = path.stat().st_size
    except OSError as exc:
        raise SystemExit(f"error: cannot stat {what} {path}: {exc}")
    if size > cap:
        raise SystemExit(f"error: refusing oversized {what} ({size} bytes > {cap}): {path}")
    try:
        with open(path, "rb") as handle:
            raw = handle.read(cap + 1)
    except OSError as exc:
        raise SystemExit(f"error: cannot read {what} {path}: {exc}")
    if len(raw) > cap:
        raise SystemExit(
            f"error: refusing oversized {what} (over {cap} bytes on read, "
            f"whatever stat said): {path}"
        )
    return raw


def _key_candidates(entry) -> list[tuple[str, bytes]]:
    """Every device-key spelling one candidate record implies.

    A record is {src, field, value}; value may be an ASCII string, and when it
    looks like hex or base64 those decodings are tried too, since the same key
    turns up written all three ways across the files we harvest from. Anything
    that is not a usable record yields nothing rather than raising: the JSON is
    scraped output, so one odd row must not lose the other candidates.
    """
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
        if re.fullmatch(r"[0-9a-fA-F]+", value) and len(value) % 2 == 0:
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
            raise SystemExit(f"error: --keys-json is not valid JSON ({exc}): {path}")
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
            # Named but absent: say so, because silently trying zero keys
            # looks exactly like "the key was wrong". Through _warn() because
            # this note is written before write_report() and a closed stderr
            # must not cost the report either — see _warn().
            _warn(f"note: --extra-key-file not found, skipped: {p}")
            continue
        blob = blob.strip()
        if blob:
            out.append((str(p), blob))
    return out


MAX_DB_BYTES = 64 * 1024 * 1024  # a miio ot config.db is tiny; guard against huge inputs


def read_db(path_str: str) -> bytes:
    """Read and sanity-check the UnQLite blob, with clear errors (no traceback).

    The DB path is a required positional argument; there is deliberately no
    default, so this tool never reads a production path on its own.

    Bounded on the read as well as on the stat, for the reason _read_capped()
    gives: st_size is not the length of every regular file, so `size >
    MAX_DB_BYTES` followed by read_bytes() capped a number and not what enters
    memory. "Empty" is likewise decided by what was read — a procfs entry
    reports st_size 0 and then yields content, so the old check answered "empty
    file" for something that had bytes to give, and would have gone on to read
    all of them had it not.

    One stat, in a try, rather than exists() then is_file() then stat(). Those
    two predicates only swallow ENOENT, ENOTDIR, EBADF and ELOOP; every other
    stat error comes back out of them, and this function's whole contract — and
    _cli()'s, which turns each `raise SystemExit(f"error: ...")` into the
    documented exit 1 — is that no traceback ever reaches the user. The two
    that come up are ordinary for an operand a human types:

      * EACCES, for a config.db under a directory this uid cannot search. The
        databases this tool reads are copied off a router by
        scripts/ingest-identity.sh or out of a `docker cp`, so the mode of the
        directory holding one belongs to whoever put it there;
      * ENAMETOOLONG, for a path from a shell whose variable expanded to
        something longer than the operand it was meant to be.

    Measured: `decrypt-unqlite-ot.py /nosearch/config.db` was a PermissionError
    traceback out of `path.exists()` on line one of the run, and the overlong
    path was an OSError traceback from the same call. lib/identity_store.py
    read_json() records the same fix on the same two errno values, and names the
    same reason for keeping the check inside the try.

    ENOTDIR keeps reading as "no such file", which is what exists() answered
    for it: a component of the path is not a directory, so the file is not
    there. ELOOP no longer does — a symlink loop is now named as the stat error
    it is, because "no such file" for a name that does exist sends the reader
    looking in the wrong place.
    """
    path = Path(path_str)
    try:
        st = path.stat()
    except (FileNotFoundError, NotADirectoryError):
        raise SystemExit(f"error: no such file: {path}")
    except (OSError, ValueError) as exc:
        # ValueError with OSError for the reason identity_store.read_json()
        # catches both: a NUL byte or a lone surrogate in the path is the
        # non-OSError spelling of "this is not a file", and it must not be a
        # traceback either.
        raise SystemExit(f"error: cannot stat {path}: {exc}")
    if not stat.S_ISREG(st.st_mode):
        raise SystemExit(f"error: not a regular file: {path}")
    size = st.st_size
    if size > MAX_DB_BYTES:
        raise SystemExit(f"error: refusing oversized input ({size} bytes > {MAX_DB_BYTES}): {path}")
    try:
        with open(path, "rb") as handle:
            db = handle.read(MAX_DB_BYTES + 1)
    except OSError as exc:
        raise SystemExit(f"error: cannot read {path}: {exc}")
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
    """0600 fd for the report, refusing a symlink at *or above* the file.

    O_NOFOLLOW covers the last component only, so the directory the report
    lands in was still resolved by following whatever was at that name. The
    default --out is `/tmp/xh_cfg_decrypt/decrypt_report.json`: a fixed,
    guessable name whose parent sits directly in world-writable /tmp, and
    mkdir(exist_ok=True) is happy to follow a symlink planted there into a
    directory of someone else's choosing. So the 0600 write_report() argues
    for was applied to a file in their directory — with the mac, model and did
    in clear and a three-character prefix of the token and bind_key.

    Opening the parent with O_DIRECTORY|O_NOFOLLOW and then the file relative
    to that fd refuses exactly the planted component and no more. It has to be
    the immediate parent and not every ancestor: /tmp itself is a symlink to
    /private/tmp on the Mac this repo is driven from, so refusing any symlink
    on the way would refuse the default --out on the host it defaults for.
    That component is root-owned and not the one another user can create.
    """
    parent = out_path.parent
    try:
        parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise SystemExit(f"error: cannot write report to {out_path}: {exc}")
    file_flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW
    if os.open not in os.supports_dir_fd:
        # No openat: the lstat is a check-then-open window rather than one
        # atomic refusal, which is still the plant it is here to catch.
        if parent.is_symlink():
            raise SystemExit(
                f"error: --out's directory is a symlink, refusing to write through it: {parent}"
            )
        return _open_nofollow(out_path, out_path, file_flags)
    try:
        dir_fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError as exc:
        # O_DIRECTORY with O_NOFOLLOW on a symlink is ELOOP on the BSDs (and so
        # on the Mac) but ENOTDIR on Linux: the component is a symlink, which is
        # not a directory. mkdir() above has already refused a parent that is a
        # regular file or a dangling symlink, so at this point either errno can
        # only be the plant — confirmed with lstat so the message is about what
        # is actually there.
        if exc.errno in (errno.ELOOP, errno.ENOTDIR) and parent.is_symlink():
            raise SystemExit(
                f"error: --out's directory is a symlink, refusing to write through it: {parent}"
            )
        raise SystemExit(f"error: cannot write report to {out_path}: {exc}")
    try:
        return _open_nofollow(out_path.name, out_path, file_flags, dir_fd=dir_fd)
    finally:
        try:
            os.close(dir_fd)
        except OSError:
            pass


def _open_nofollow(target, out_path: Path, flags: int, dir_fd: int | None = None) -> int:
    try:
        return os.open(target, flags, 0o600, dir_fd=dir_fd)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            # What O_NOFOLLOW reports, and "too many levels of symbolic links"
            # for a path with exactly one is a confusing way to hear it.
            raise SystemExit(
                f"error: --out is a symlink, refusing to write through it: {out_path}"
            )
        raise SystemExit(f"error: cannot write report to {out_path}: {exc}")


def write_report(report: dict, out_path: Path) -> None:
    """Write the report so it is never readable by anyone else, not even briefly.

    The values are redacted, but a redaction still names which fields exist and
    leaks a short prefix, and the default --out lives in /tmp. The old order was
    write_text() then chmod(0600), which meant the report existed at the
    umask's mode first, and chmod() on a path follows a symlink someone else
    planted there. O_NOFOLLOW plus a 0600 creation mode closes both; fchmod
    covers the case where the file already existed with wider permissions.
    _open_report extends the same reading one component up, to the directory.

    The is_dir() is in a try for the reason read_db() gives about its own stat:
    the predicate re-raises everything but ENOENT/ENOTDIR/EBADF/ELOOP, so an
    --out under a directory this uid cannot search was a PermissionError
    traceback here — and it is the worst place in the run for one, because it
    happens *after* the database has been read, the records extracted and every
    candidate key tried. The whole run's work was thrown away with a traceback
    where `error: cannot write report to ...` was already the answer. A stat
    that cannot be taken is not a directory, so the open below is what decides,
    and _open_report()/_open_nofollow() already turn its errno into that
    refusal.
    """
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
        # The mode above only applies when open() created the file; an
        # existing 0644 report would otherwise keep its permissions.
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
        try:
            os.close(fd)
        except OSError:
            pass
    if failure is not None:
        raise SystemExit(f"error: cannot write report to {out_path}: {failure}")


def _path_arg(value: str) -> str:
    """Refuse a blank path, which argparse is otherwise happy to accept.

    `Path("")` is `Path(".")`, so every blank value became the current
    directory and each guard downstream then reported on a path the caller
    never typed:

      * `--extra-key-file ""` printed "not found, skipped: ." and carried on
        at exit 0, so `--extra-key-file "$KEYFILE"` out of a shell whose
        variable never got set supplied no key at all and the run looked
        exactly like "the key was wrong" — which is the confusion that note
        exists to prevent;
      * `--keys-json ""` loaded no candidates and said so with an empty path
        in the message;
      * `--out ""` ran the whole decrypt and then died on "--out is a
        directory, not a file: .";
      * a blank db operand answered "not a regular file: .".

    A blank word is a word, and it is the one spelling of "the path I meant to
    pass is missing" — the same reading scripts/gw_runlevel.local applies to
    `-s ""` and every shell entrypoint here applies to a blank subcommand.
    Exactly empty, not stripped: " " is a legal relative path and is not what
    an unset variable expands to. Raised as an ArgumentTypeError so argparse
    answers with usage and exit 2, which is what it already does for a missing
    db operand and what the shell entrypoints use for a usage error.
    """
    if value == "":
        raise argparse.ArgumentTypeError("expected a path, got an empty string")
    return value


def _say_fields(r: dict) -> None:
    """The per-field progress lines for one pass over the records.

    terse(), not info["value"]: stdout has none of the guards write_report()
    puts on the report, and for a secretish field info["value"] carries the
    three-character prefix those guards are there for. See terse().
    """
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

    # Asked once, before the loop, rather than discovered inside it. Without
    # pycryptodome every ciphertext attempt fails, which is worth one line up
    # front instead of a silent report full of `kind: ciphertext` — but it is
    # not worth losing the report over, since try_key() reads a plaintext field
    # without a cipher and those are the fields a plaintext config.db has.
    #
    # Asked unconditionally, because the answer is written into the report as
    # `aes_available` and that field is a statement about this box. It used to be
    # `aes_available() if keys else True`, so a run with no candidate keys
    # reported `aes_available: true` on a machine where `import Crypto` fails —
    # which is every machine this repo's own container runs on. The reasoning
    # behind the short-circuit was sound for the *note* ("nothing was going to
    # be decrypted anyway, so there is nothing to warn about") and wrong for the
    # field, because a reader cannot tell "we did not need to ask" from "we
    # asked and the answer was yes". Beside a `decrypt_ok: false`, `true` says
    # the cipher was there and the fields must simply be plaintext or the key
    # wrong; the truth was that nothing on the box could have decrypted
    # anything. That is the same confusion report_note() exists to fix — four
    # outcomes sharing one answer — in the machine-readable field next to it.
    have_aes = aes_available()
    # The note stays keyed on whether the cipher was actually wanted: with no
    # candidates the advice is "supply the device_key", and report_note() says
    # so ahead of its own have_aes branch. Warning about a missing library that
    # nothing was going to use would bury it.
    if keys and not have_aes:
        _warn(f"note: {AES_MISSING_NOTE}")
        _say(f"note: {AES_MISSING_NOTE}")
        _say("  plaintext fields are still reported; encrypted ones stay ciphertext")

    attempts = []
    best = None
    # A pass with no key at all, when no key was supplied. try_key() reads a
    # value it recognises as plaintext without any cipher — the have_aes note
    # above says so, and it is the reason a missing pycryptodome no longer
    # costs the report — but that only ever ran from inside this loop, so with
    # zero candidates the loop did not run and the report came out with
    # `best: null` and no field information whatsoever. Beside a
    # `records_found: 4` saying four records were sitting right there.
    #
    # Which is the same bug as the `elif printable(val)` branch one level down,
    # at the same cost: the operator is told to go find a device_key for values
    # that were never encrypted and that `strings` would have shown them.
    #
    # Not an attempt, so it stays out of `attempts` and `attempts_count` is
    # still 0; cipher=False so nothing scores and `decrypt_ok` is still false.
    # It only fills in the reading.
    if not keys:
        best = try_key(NO_KEY_LABEL, b"", records, cipher=False)
        _say(f"read {NO_KEY_LABEL}")
        _say_fields(best)
    for label, key in keys:
        r = try_key(label, key, records)
        attempts.append(r)
        # _oneline(), not label: the label is built out of --keys-json's own
        # `src`/`field` strings (or an --extra-key-file path), so it is scraped
        # input on a progress line. The report keeps it exact — two candidates
        # must stay tellable apart there. See _oneline().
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
    """main()'s exit status, decided here rather than by the interpreter.

    _settle() alone does not finish the job on the error paths, because the one
    thing that still writes after it is CPython's own SystemExit handling: a
    SystemExit carrying a string is printed to stderr by the interpreter, on the
    way out, where a failed write cannot be absorbed and becomes exit 120. Every
    refusal in this module is `raise SystemExit(f"error: ...")`, so behind a
    closed stderr the documented exit 1 for `bad magic`, an oversized input, an
    unreadable --keys-json or an unwritable report all came out as 120 — the
    status mesh/meshctl.py records as "not one of the four statuses this
    module's docstring ... document", for the same reason.

    Printing the message through _warn() and returning 1 is exactly what the
    interpreter would have done, minus the part that cannot fail safely. An int
    code (argparse's 2, for usage) is passed through untouched, and sys.exit()
    is then handed an int, which has no message to print.
    """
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
        # Before the interpreter's own flush, which cannot be absorbed.
        _settle()
    return status


if __name__ == "__main__":
    sys.exit(_cli())
