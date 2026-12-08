"""One-shot Xiaomi Cloud QR login + BLE/Mesh offline key extractor.

Stdlib-only implementation matching Xiaomi's ``ENCRYPT-RC4`` (RC4-drop1024)
protocol across ``account.xiaomi.com``, ``sts.api.io.mi.com``, and
``api.io.mi.com/app``:
  1. Requests a Xiaomi login QR PNG from ``account.xiaomi.com`` and decodes it
     in pure stdlib PNG -> bitmatrix rows for local ``<canvas>`` rendering.
  2. Polls login status once per UI request and completes the ephemeral STS
     exchange without ever persisting cloud ``ssecurity`` / ``serviceToken`` to
     disk (all temporary credentials are cleared immediately in ``finally``).
  3. Pulls ``beaconkey`` (``/v2/device/blt_get_beaconkey``), Mesh control keys
     & format rules (``/v2/blemesh/ctl_info``, ``/v2/blemesh/query_dev``,
     ``/v2/blemesh/query_model``, ``/v2/blemesh/format_rules``), and multi-home
     device/room names into ``<data_dir>/local/offline-keys.json``.
"""
from __future__ import annotations

import base64
import hashlib
import http.cookiejar
import ipaddress
import json
import os
import re
import secrets
import socket
import ssl
import string
import struct
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zlib
from pathlib import Path

_LIB = Path(__file__).resolve().parents[1]
if str(_LIB) not in sys.path:
    sys.path.insert(0, str(_LIB))

from offline import store
import safeio

_REGION_PREFIX = {
    "cn": "",
    "de": "de.",
    "us": "us.",
    "ru": "ru.",
    "sg": "sg.",
    "in": "i2.",
    "tw": "tw.",
    "i2": "i2.",
}
_ALLOWED_CLOUD_HOSTS = frozenset(
    {
        "account.xiaomi.com",
        "lp.account.xiaomi.com",
        "c.id.mi.com",
        "sts.api.io.mi.com",
        "api.io.mi.com",
        "de.api.io.mi.com",
        "us.api.io.mi.com",
        "ru.api.io.mi.com",
        "sg.api.io.mi.com",
        "tw.api.io.mi.com",
        "i2.api.io.mi.com",
    }
)
_PNG_SIG = b"\x89PNG\r\n\x1a\n"
_MAX_PNG_BYTES = 1024 * 1024
_MAX_RAW_IMAGE_BYTES = 4 * 1024 * 1024
_MAX_QR_DIM = 1024
_MAX_SESSIONS = 8
_SESSION_TTL_S = 180.0
_MAX_DEVICES_QUERY = 200
_GRAY8_TRANS = b"1" * 128 + b"0" * 128
_DID_CLEAN_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_SPLIT_DID_RE = re.compile(r"^(.+)\.s(\d+)$")
_SET_COOKIE_TOKEN_RE = re.compile(r"(?:^|[,;\s])(serviceToken|yetAnotherServiceToken)=([^;,\s]+)")
_UA_LOWER = string.ascii_lowercase
_UA_UPPER = string.ascii_uppercase

_SESSION_LOCK = threading.Lock()
_QR_SESSIONS: dict[str, dict[str, object]] = {}
_SHARED_TLS_CTX: ssl.SSLContext | None = None


def _shared_tls_context() -> ssl.SSLContext:
    global _SHARED_TLS_CTX
    ctx = _SHARED_TLS_CTX
    if ctx is None:
        ctx = ssl.create_default_context()
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        _SHARED_TLS_CTX = ctx
    return ctx


def _is_env_offline() -> bool:
    return safeio.is_offline_env()


def _epoch_minutes() -> int:
    # Wall-clock minute count required by Xiaomi Cloud MIoT API nonce generation.
    return int(time.time() // 60)


def normalize_region(region: object) -> str:
    reg = str(region or "cn").strip().lower()
    if reg not in _REGION_PREFIX:
        raise ValueError(f"unsupported region: {reg}")
    return reg


def validate_cloud_url(raw_url: str) -> str:
    """Enforce HTTPS and strict Xiaomi Cloud host allowlist before opening sockets."""
    if not isinstance(raw_url, str) or len(raw_url) > 2048:
        raise ValueError("invalid cloud URL")
    parsed = urllib.parse.urlsplit(raw_url.strip())
    if parsed.scheme.lower() != "https":
        raise ValueError(f"blocked non-HTTPS cloud scheme: {parsed.scheme}")
    if parsed.username or parsed.password:
        raise ValueError("blocked credentials in cloud URL")
    host = (parsed.hostname or "").strip().lower()
    if not host or host not in _ALLOWED_CLOUD_HOSTS:
        raise ValueError(f"blocked untrusted cloud host: {host or '<empty>'}")
    try:
        ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        pass
    else:
        raise ValueError("blocked raw IP cloud host")
    if parsed.port not in (None, 443):
        raise ValueError(f"blocked non-443 cloud port: {parsed.port}")
    return urllib.parse.urlunsplit(("https", host, parsed.path or "/", parsed.query, ""))


class RC4:
    """Stateful RC4 stream cipher compatible with Xiaomi MIoT ``ENCRYPT-RC4``."""

    __slots__ = ("_s", "_i", "_j")

    def __init__(self, key: bytes) -> None:
        if not key:
            raise ValueError("empty RC4 key")
        s = list(range(256))
        j = 0
        klen = len(key)
        k = key if klen >= 256 else key * (256 // klen + 1)
        for i in range(256):
            si = s[i]
            j = (j + si + k[i]) & 0xFF
            s[i] = s[j]
            s[j] = si
        self._s = s
        self._i = 0
        self._j = 0

    def clone(self) -> "RC4":
        r = RC4.__new__(RC4)
        r._s = self._s.copy()
        r._i = self._i
        r._j = self._j
        return r

    def drop(self, n: int = 1024) -> None:
        s = self._s
        i = self._i
        j = self._j
        for _ in range(n):
            i = (i + 1) & 0xFF
            si = s[i]
            j = (j + si) & 0xFF
            s[i] = s[j]
            s[j] = si
        self._i = i
        self._j = j

    def crypt(self, data: bytes) -> bytes:
        if not data:
            return b""
        s = self._s
        i = self._i
        j = self._j
        out = bytearray(len(data))
        for idx, b in enumerate(data):
            i = (i + 1) & 0xFF
            si = s[i]
            j = (j + si) & 0xFF
            sj = s[j]
            s[i] = sj
            s[j] = si
            out[idx] = b ^ s[(si + sj) & 0xFF]
        self._i = i
        self._j = j
        return bytes(out)


def rc4(key: bytes, data: bytes) -> bytes:
    """Pure-Python standard RC4 one-shot cipher."""
    return RC4(key).crypt(data)


def _rc4_stream(signed_nonce_b64: str) -> RC4:
    """Instantiate Xiaomi MIoT RC4-drop1024 stream from base64 signed_nonce."""
    r = RC4(base64.b64decode(signed_nonce_b64))
    r.drop(1024)
    return r


def _paeth(a: int, b: int, c: int) -> int:
    p = a + b - c
    pa = abs(p - a)
    pb = abs(p - b)
    pc = abs(p - c)
    if pa <= pb and pa <= pc:
        return a
    if pb <= pc:
        return b
    return c


def decode_png_to_qr_rows(png_bytes: bytes, max_dim: int = 80) -> list[str]:
    """Decode a PNG QR image via stdlib zlib into compact ``'0'/'1'`` rows for canvas."""
    if not isinstance(png_bytes, (bytes, bytearray)) or len(png_bytes) < 33 or len(png_bytes) > _MAX_PNG_BYTES:
        raise ValueError("invalid PNG length")
    data = bytes(png_bytes)
    if data[:8] != _PNG_SIG:
        raise ValueError("invalid PNG signature")

    pos = 8
    width = 0
    height = 0
    bit_depth = 0
    color_type = -1
    palette: bytes = b""
    idat_parts: list[memoryview] = []
    idat_total = 0
    mv = memoryview(data)

    while pos + 12 <= len(data):
        clen, ctype = struct.unpack_from("!I4s", mv, pos)
        pos += 8
        if clen > _MAX_PNG_BYTES or pos + clen + 4 > len(data):
            raise ValueError("truncated PNG chunk")
        if ctype == b"IHDR":
            if clen != 13:
                raise ValueError("invalid IHDR")
            width, height, bit_depth, color_type, comp, filt, interlace = struct.unpack_from("!IIBBBBB", mv, pos)
            if not (1 <= width <= _MAX_QR_DIM and 1 <= height <= _MAX_QR_DIM):
                raise ValueError("PNG dimensions out of range")
            if comp != 0 or filt != 0 or interlace != 0:
                raise ValueError("unsupported PNG compression/interlace")
            if bit_depth not in (1, 8) or color_type not in (0, 2, 3, 4, 6):
                raise ValueError(f"unsupported PNG format depth={bit_depth} type={color_type}")
            if bit_depth == 1 and color_type not in (0, 3):
                raise ValueError("1-bit PNG requires color_type 0 or 3")
        elif ctype == b"PLTE":
            palette = data[pos : pos + clen]
        elif ctype == b"IDAT":
            idat_total += clen
            if idat_total > _MAX_PNG_BYTES:
                raise ValueError("IDAT exceeds limit")
            idat_parts.append(mv[pos : pos + clen])
        elif ctype == b"IEND":
            break
        pos += clen + 4

    if width <= 0 or height <= 0 or not idat_parts:
        raise ValueError("missing PNG image data")

    bpp_bits = {0: bit_depth, 2: 3 * bit_depth, 3: bit_depth, 4: 2 * bit_depth, 6: 4 * bit_depth}[color_type]
    stride = (width * bpp_bits + 7) // 8
    filter_bpp = max(1, (bpp_bits + 7) // 8)
    expected = height * (stride + 1)
    if expected > _MAX_RAW_IMAGE_BYTES:
        raise ValueError("decoded PNG exceeds memory limit")

    dec = zlib.decompressobj()
    raw = dec.decompress(b"".join(idat_parts), _MAX_RAW_IMAGE_BYTES + 1)
    if len(raw) < expected or len(raw) > _MAX_RAW_IMAGE_BYTES:
        raise ValueError("unexpected PNG scanline size")

    if bit_depth == 1:
        if color_type == 3:
            c0 = "1" if (len(palette) < 3 or 77 * palette[0] + 150 * palette[1] + 29 * palette[2] < 32768) else "0"
            c1 = "1" if (len(palette) >= 6 and 77 * palette[3] + 150 * palette[4] + 29 * palette[5] < 32768) else "0"
        else:
            c0, c1 = "1", "0"
        bit1_lut = ["".join(c1 if (b >> sh) & 1 else c0 for sh in range(7, -1, -1)) for b in range(256)]
    elif color_type == 3:
        plen = len(palette)
        pal_trans = bytes(
            49
            if (
                (i * 3 + 3 <= plen and 77 * palette[i * 3] + 150 * palette[i * 3 + 1] + 29 * palette[i * 3 + 2] < 32768)
                or (i * 3 + 3 > plen and i == 0)
            )
            else 48
            for i in range(256)
        )

    grid: list[str] = []
    prev_row: bytes | bytearray = bytearray(stride)
    off = 0
    w2 = width * 2
    w3 = width * 3
    w4 = width * 4
    for _y in range(height):
        ftype = raw[off]
        off += 1
        if ftype == 0:
            row: bytes | bytearray = raw[off : off + stride]
        else:
            row = bytearray(raw[off : off + stride])
            if ftype == 1:
                for i in range(filter_bpp, stride):
                    row[i] = (row[i] + row[i - filter_bpp]) & 0xFF
            elif ftype == 2:
                for i in range(stride):
                    row[i] = (row[i] + prev_row[i]) & 0xFF
            elif ftype == 3:
                for i in range(stride):
                    a = row[i - filter_bpp] if i >= filter_bpp else 0
                    row[i] = (row[i] + ((a + prev_row[i]) >> 1)) & 0xFF
            elif ftype == 4:
                for i in range(stride):
                    a = row[i - filter_bpp] if i >= filter_bpp else 0
                    b = prev_row[i]
                    c = prev_row[i - filter_bpp] if i >= filter_bpp else 0
                    row[i] = (row[i] + _paeth(a, b, c)) & 0xFF
            else:
                raise ValueError(f"unsupported PNG filter type {ftype}")
        off += stride
        prev_row = row

        if bit_depth == 1:
            line = "".join(bit1_lut[b] for b in row)[:width]
        elif color_type == 0:
            line = row.translate(_GRAY8_TRANS).decode("ascii")
        elif color_type == 3:
            line = row.translate(pal_trans).decode("ascii")
        elif color_type == 2:
            line = "".join(
                "1" if 77 * row[p] + 150 * row[p + 1] + 29 * row[p + 2] < 32768 else "0"
                for p in range(0, w3, 3)
            )
        elif color_type == 4:
            line = "".join(
                "1" if row[p + 1] >= 64 and row[p] < 128 else "0"
                for p in range(0, w2, 2)
            )
        else:
            line = "".join(
                "1" if row[p + 3] >= 64 and 77 * row[p] + 150 * row[p + 1] + 29 * row[p + 2] < 32768 else "0"
                for p in range(0, w4, 4)
            )
        grid.append(line)

    y0 = -1
    y1 = -1
    x0 = width
    x1 = -1
    for y, line in enumerate(grid):
        first = line.find("1")
        if first != -1:
            if y0 < 0:
                y0 = y
            y1 = y
            if first < x0:
                x0 = first
            last = line.rfind("1")
            if last > x1:
                x1 = last
    if y0 < 0:
        raise ValueError("empty QR image")
    cropped = [line[x0 : x1 + 1] for line in grid[y0 : y1 + 1]]
    cw = len(cropped[0])
    ch = len(cropped)
    if cw <= max_dim and ch <= max_dim:
        return cropped

    first_row = cropped[0]
    run = 0
    while run < cw and first_row[run] == "1":
        run += 1
    pitch = max(1, round(run / 7)) if run >= 7 else 1
    dim = max(21, min(max_dim, round(cw / pitch)))
    xs = [min(cw - 1, int((mx + 0.5) * cw / dim)) for mx in range(dim)]
    out_rows: list[str] = []
    for my in range(dim):
        src = cropped[min(ch - 1, int((my + 0.5) * ch / dim))]
        out_rows.append("".join(src[sx] for sx in xs))
    return out_rows


def _extract_set_cookie_token(hdrs) -> str:
    raw_items: list[str] = []
    if hasattr(hdrs, "get_all"):
        raw_items.extend(hdrs.get_all("Set-Cookie") or [])
    if not raw_items and isinstance(hdrs, dict):
        v = hdrs.get("set-cookie") or hdrs.get("Set-Cookie")
        if v:
            raw_items.append(str(v))
    for hdr in raw_items:
        m = _SET_COOKIE_TOKEN_RE.search(hdr)
        if m:
            return m.group(2)
    return ""


class _CloudOpener:
    """Stdlib HTTPS opener capturing redirect cookies while validating every Xiaomi hop."""

    def __init__(self) -> None:
        self._jar = http.cookiejar.CookieJar()
        self._captured_tokens: list[str] = []
        ctx = _shared_tls_context()
        captured = self._captured_tokens

        class _SafeRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg, headers, newurl):
                tok = _extract_set_cookie_token(headers)
                if tok:
                    captured.append(tok)
                abs_url = urllib.parse.urljoin(req.full_url, newurl)
                validate_cloud_url(abs_url)
                return super().redirect_request(req, fp, code, msg, headers, abs_url)

        self._opener = urllib.request.build_opener(
            urllib.request.HTTPSHandler(context=ctx),
            urllib.request.HTTPCookieProcessor(self._jar),
            _SafeRedirect(),
        )

    def fetch(
        self,
        url: str,
        *,
        data: bytes | None = None,
        headers: dict[str, str] | None = None,
        timeout: float = 10.0,
    ) -> tuple[int, dict[str, str], bytes, dict[str, str]]:
        safe_url = validate_cloud_url(url)
        req = urllib.request.Request(safe_url, data=data, headers=dict(headers or {}))
        try:
            with self._opener.open(req, timeout=timeout) as resp:
                body = resp.read(_MAX_PNG_BYTES)
                tok = _extract_set_cookie_token(resp.headers)
                if tok:
                    self._captured_tokens.append(tok)
                resp_hdrs = {k.lower(): v for k, v in resp.headers.items()}
                cookies = {c.name: c.value for c in self._jar}
                if "serviceToken" not in cookies and self._captured_tokens:
                    cookies["serviceToken"] = self._captured_tokens[-1]
                return int(resp.status), resp_hdrs, body, cookies
        except urllib.error.HTTPError as exc:
            tok = _extract_set_cookie_token(exc.headers)
            if tok:
                self._captured_tokens.append(tok)
            if exc.code in (301, 302, 303, 307, 308) and self._captured_tokens:
                return int(exc.code), {}, b"", {"serviceToken": self._captured_tokens[-1]}
            raise


def _mihome_ua() -> str:
    rand_text = "".join(_UA_LOWER[b % 26] for b in secrets.token_bytes(12))
    agent_id = "".join(_UA_UPPER[b % 5] for b in secrets.token_bytes(13))
    return f"{rand_text}-{agent_id} APP/com.xiaomi.mihome APPV/10.5.201"


def _strip_xssi(body: bytes) -> dict:
    text = body.decode("utf-8", "replace").strip()
    if text.startswith("&&&START&&&"):
        text = text[len("&&&START&&&") :].strip()
    doc = json.loads(text)
    if not isinstance(doc, dict):
        raise ValueError("unexpected Xiaomi account JSON")
    return doc


def _prune_sessions_locked(now: float) -> None:
    expired = [k for k, v in _QR_SESSIONS.items() if now - float(v["created_mono"]) > _SESSION_TTL_S]
    for k in expired:
        _QR_SESSIONS.pop(k, None)
    while len(_QR_SESSIONS) >= _MAX_SESSIONS:
        oldest = min(_QR_SESSIONS, key=lambda k: float(_QR_SESSIONS[k]["created_mono"]))
        _QR_SESSIONS.pop(oldest, None)


def start_qr_login(region: str = "cn", *, opener=None) -> dict:
    """Start Xiaomi Cloud QR login session and return decoded QR bitmatrix rows."""
    if _is_env_offline():
        raise ValueError("当前环境已开启 XH_OFFLINE 断网保护，请在有网设备上扫码后粘贴密钥导入")
    reg = normalize_region(region)
    cli = opener if opener is not None else _CloudOpener()
    ua = _mihome_ua()
    dc = int(time.monotonic() * 1000) & 0xFFFFFFFF
    query = urllib.parse.urlencode(
        {
            "_qrsize": "240",
            "qs": "%3Fsid%3Dxiaomiio%26_json%3Dtrue",
            "callback": "https://sts.api.io.mi.com/sts",
            "_hasLogo": "false",
            "sid": "xiaomiio",
            "serviceParam": "",
            "_locale": "zh_CN",
            "_dc": str(dc),
        }
    )
    login_url = f"https://account.xiaomi.com/longPolling/loginUrl?{query}"
    _status, _hdrs, raw, _cookies = cli.fetch(login_url, headers={"User-Agent": ua}, timeout=12.0)
    info = _strip_xssi(raw)
    qr_url = str(info.get("qr") or "").strip()
    lp_url = str(info.get("lp") or "").strip()
    if not qr_url or not lp_url:
        raise ValueError(f"xiaomi loginUrl missing qr/lp: code={info.get('code')}")
    validate_cloud_url(qr_url)
    validate_cloud_url(lp_url)

    _qstat, _qhdrs, png_bytes, _qcookies = cli.fetch(qr_url, headers={"User-Agent": ua}, timeout=10.0)
    rows = decode_png_to_qr_rows(png_bytes)

    sid = os.urandom(16).hex()
    now = time.monotonic()
    with _SESSION_LOCK:
        _prune_sessions_locked(now)
        _QR_SESSIONS[sid] = {
            "lp_url": lp_url,
            "region": reg,
            "created_mono": now,
            "ua": ua,
            "opener": cli,
        }
    return {
        "code": 0,
        "session_id": sid,
        "qr_rows": rows,
        "expires_in": int(_SESSION_TTL_S),
    }


def _signed_nonce(ssecurity: str, nonce_b64: str) -> str:
    sec_raw = base64.b64decode(ssecurity)
    nonce_raw = base64.b64decode(nonce_b64)
    return base64.b64encode(hashlib.sha256(sec_raw + nonce_raw).digest()).decode("ascii")


def _gen_nonce_b64() -> str:
    raw = os.urandom(8) + struct.pack(">Q", _epoch_minutes())[-4:]
    return base64.b64encode(raw).decode("ascii")


def _rc4_params_signature(method: str, uri: str, params: dict[str, str], signed_nonce: str) -> str:
    parts = [method.upper(), uri]
    for k, v in params.items():
        parts.append(f"{k}={v}")
    parts.append(signed_nonce)
    raw = "&".join(parts).encode("utf-8")
    return base64.b64encode(hashlib.sha1(raw).digest()).decode("ascii")


def _rc4_signed_post(
    cli,
    *,
    region: str,
    uri: str,
    payload_obj: dict,
    user_id: str,
    ssecurity: str,
    service_token: str,
    ua: str = "XiaomiHub-OfflineExtractor/1.0",
) -> dict:
    prefix = _REGION_PREFIX[normalize_region(region)]
    url = f"https://{prefix}api.io.mi.com/app{uri}"
    nonce = _gen_nonce_b64()
    snonce = _signed_nonce(ssecurity, nonce)

    data_json = json.dumps(payload_obj, separators=(",", ":"), ensure_ascii=False)
    params = {"data": data_json}
    params["rc4_hash__"] = _rc4_params_signature("POST", uri, params, snonce)
    base_rc4 = _rc4_stream(snonce)
    enc_params: dict[str, str] = {
        k: base64.b64encode(base_rc4.clone().crypt(v.encode("utf-8"))).decode("ascii")
        for k, v in params.items()
    }
    enc_params["signature"] = _rc4_params_signature("POST", uri, enc_params, snonce)
    enc_params["ssecurity"] = ssecurity
    enc_params["_nonce"] = nonce

    body = urllib.parse.urlencode(enc_params).encode("utf-8")
    cookie_hdr = "; ".join(
        (
            f"userId={user_id}",
            f"yetAnotherServiceToken={service_token}",
            f"serviceToken={service_token}",
            "locale=zh_CN",
            "timezone=GMT+08:00",
            "channel=MI_APP_STORE",
        )
    )
    headers = {
        "Content-Type": "application/x-www-form-urlencoded",
        "Accept-Encoding": "identity",
        "User-Agent": ua,
        "x-xiaomi-protocal-flag-cli": "PROTOCAL-HTTP2",
        "MIOT-ENCRYPT-ALGORITHM": "ENCRYPT-RC4",
        "Cookie": cookie_hdr,
    }
    _st, _hdrs, resp_bytes, _cookies = cli.fetch(url, data=body, headers=headers, timeout=12.0)
    resp_text = resp_bytes.decode("utf-8", "replace").strip()
    if resp_text.startswith("&&&START&&&"):
        resp_text = resp_text[len("&&&START&&&") :].strip()
    if resp_text.startswith("{"):
        return json.loads(resp_text)
    return _strip_xssi(base_rc4.crypt(base64.b64decode(resp_text)))


def sync_account_keys(
    user_id: str,
    ssecurity: str,
    service_token: str,
    region: str = "cn",
    *,
    opener=None,
    bundle_path: Path | None = None,
    user_agent: str | None = None,
) -> dict:
    """Pull BLE beaconkeys, Mesh CTL keys/unicast addrs/format rules & multi-home rooms."""
    if _is_env_offline():
        raise ValueError("当前环境已开启 XH_OFFLINE 断网保护，拒绝云端请求")
    reg = normalize_region(region)
    cli = opener if opener is not None else _CloudOpener()
    ua = user_agent or _mihome_ua()

    def _call(uri: str, params: dict) -> dict:
        return _rc4_signed_post(
            cli,
            region=reg,
            uri=uri,
            payload_obj=params,
            user_id=user_id,
            ssecurity=ssecurity,
            service_token=service_token,
            ua=ua,
        )

    raw_rows: list[dict] = []
    seen_dids: set[str] = set()

    def _append_rows(items: object) -> None:
        if not isinstance(items, list):
            return
        for row in items:
            if not isinstance(row, dict):
                continue
            d = str(row.get("did") or "").strip()
            if d and d in seen_dids:
                continue
            if d:
                seen_dids.add(d)
            raw_rows.append(row)

    room_by_did: dict[str, str] = {}
    try:
        homes = _call(
            "/v2/homeroom/gethome",
            {"fg": True, "fetch_share": True, "fetch_share_dev": True, "limit": 300, "app_ver": 7},
        )
        home_list = (homes.get("result") or {}).get("homelist") or []
        for home in home_list[:8]:
            if not isinstance(home, dict):
                continue
            for room in home.get("roomlist") or []:
                rname = str(room.get("name") or "").strip()
                for did in room.get("dids") or []:
                    if isinstance(did, str) and did and rname:
                        room_by_did[did] = rname
            hid = home.get("id")
            owner = home.get("uid")
            if hid and owner:
                try:
                    hdevs = _call(
                        "/v2/home/home_device_list",
                        {
                            "home_owner": int(owner),
                            "home_id": int(hid),
                            "limit": 200,
                            "get_split_device": True,
                            "support_smart_home": True,
                        },
                    )
                    _append_rows((hdevs.get("result") or {}).get("list"))
                except Exception:
                    pass
    except Exception:
        pass

    dev_resp = _call(
        "/home/device_list",
        {"getVirtualModel": True, "getHuamiDevices": 1, "get_split_device": True, "support_smart_home": True},
    )
    _append_rows((dev_resp.get("result") or {}).get("list"))

    split_nums: dict[str, set[int]] = {}
    real_rows: list[dict] = []
    for item in raw_rows:
        did = str(item.get("did") or "").strip()
        if not did or did.startswith("miwifi."):
            continue
        m_split = _SPLIT_DID_RE.fullmatch(did)
        if m_split:
            split_nums.setdefault(m_split.group(1), set()).add(int(m_split.group(2)))
            continue
        real_rows.append(item)

    mesh_ctl: dict = {}
    try:
        ctl_resp = _call("/v2/blemesh/ctl_info", {})
        res = ctl_resp.get("result")
        if isinstance(res, dict) and res.get("primary_netkey") and res.get("ctl_appkey"):
            mesh_ctl = res
    except Exception:
        pass

    imported_devs: list[dict] = []
    mesh_rules: list[dict] = []
    seen_pdids: set[int] = set()
    queried = 0

    for item in real_rows:
        did = str(item.get("did") or "").strip()
        if not _DID_CLEAN_RE.fullmatch(did):
            continue
        mac = str(item.get("mac") or "").strip()
        raw_pdid = item.get("pdid")
        pdid = int(raw_pdid) if isinstance(raw_pdid, int) and not isinstance(raw_pdid, bool) else 0
        pid = item.get("pid")
        model = str(item.get("model") or "").strip()
        name = str(item.get("name") or "").strip()
        entry: dict[str, object] = {
            "did": did,
            "mac": mac,
            "pdid": pdid,
            "name": name,
            "room": room_by_did.get(did, ""),
            "model": model,
        }
        extra = item.get("extra")
        if isinstance(extra, dict):
            if "pri_address" in extra:
                entry["pri_address"] = extra["pri_address"]
            if "ele_num" in extra:
                entry["ele_num"] = extra["ele_num"]
            if "pdid" in extra and not entry["pdid"]:
                entry["pdid"] = extra["pdid"]
        if did in split_nums and not entry.get("ele_num"):
            entry["ele_num"] = max(split_nums[did])

        is_ble = did.startswith("blt.") or pid in (6, 16, "6", "16") or bool(mac)
        if is_ble and queried < _MAX_DEVICES_QUERY:
            queried += 1
            try:
                bk_resp = _call("/v2/device/blt_get_beaconkey", {"did": did, "pdid": 1})
                bk_res = bk_resp.get("result") or {}
                bkey = bk_res.get("beaconkey")
                if isinstance(bkey, str) and bkey.strip():
                    entry["beaconkey"] = bkey.strip()
            except Exception:
                pass
            if pid in (16, "16") or "mesh" in model.lower():
                try:
                    m_resp = _call("/v2/blemesh/query_dev", {"did": did})
                    m_res = m_resp.get("result")
                    if isinstance(m_res, dict):
                        for mk in ("pri_address", "ele_num", "mesh_type", "pdid", "mac"):
                            if mk in m_res and m_res[mk]:
                                entry[mk] = m_res[mk]
                except Exception:
                    pass
                eff_pdid = entry.get("pdid")
                if isinstance(eff_pdid, int) and eff_pdid > 0 and eff_pdid not in seen_pdids and len(seen_pdids) < 64:
                    seen_pdids.add(eff_pdid)
                    if not entry.get("ele_num"):
                        try:
                            qm = _call("/v2/blemesh/query_model", {"pdid": eff_pdid})
                            elems = (qm.get("result") or {}).get("elements")
                            if isinstance(elems, list) and 1 <= len(elems) <= 8:
                                entry["ele_num"] = len(elems)
                        except Exception:
                            pass
                    try:
                        rf = _call("/v2/blemesh/format_rules", {"pdid": eff_pdid})
                        r_res = rf.get("result")
                        if isinstance(r_res, dict):
                            mesh_rules.append({"pdid": eff_pdid, **r_res})
                    except Exception:
                        pass
        imported_devs.append(entry)

    payload: dict[str, object] = {"devices": imported_devs}
    if mesh_ctl:
        payload["mesh_ctl"] = mesh_ctl
    if mesh_rules:
        payload["mesh_rules"] = mesh_rules
    stats = store.import_key_payload(payload, path=bundle_path, merge=True)
    return {"code": 0, "status": "synced", **stats}


def poll_qr_and_sync(
    session_id: str,
    *,
    opener=None,
    bundle_path: Path | None = None,
) -> dict:
    """Poll long-polling login status once; on scan confirm, extract & persist keys."""
    if _is_env_offline():
        return {"code": 403, "status": "error", "error": "当前环境已开启 XH_OFFLINE 断网保护"}
    sid = str(session_id or "").strip()
    now = time.monotonic()
    with _SESSION_LOCK:
        _prune_sessions_locked(now)
        sess = _QR_SESSIONS.get(sid)
    if sess is None:
        return {"code": 404, "status": "expired", "error": "二维码会话不存在或已过期，请重新生成"}

    cli = opener if opener is not None else sess.get("opener") or _CloudOpener()
    lp_url = str(sess["lp_url"])
    region = str(sess["region"])
    ua = str(sess.get("ua") or _mihome_ua())
    try:
        _st, _hdrs, raw, _cookies = cli.fetch(lp_url, headers={"User-Agent": ua}, timeout=8.0)
    except (TimeoutError, socket.timeout):
        return {"code": 0, "status": "waiting"}
    except urllib.error.URLError as exc:
        if isinstance(exc.reason, (TimeoutError, socket.timeout)):
            return {"code": 0, "status": "waiting"}
        return {"code": 502, "status": "error", "error": f"轮询扫码状态失败: {type(exc).__name__}"}
    except OSError as exc:
        return {"code": 502, "status": "error", "error": f"网络异常: {type(exc).__name__}"}

    try:
        doc = _strip_xssi(raw)
    except ValueError:
        return {"code": 502, "status": "error", "error": "小米账号返回格式异常"}

    notif = str(doc.get("notificationUrl") or "").strip()
    if notif:
        with _SESSION_LOCK:
            _QR_SESSIONS.pop(sid, None)
        return {"code": 403, "status": "error", "error": "小米账号触发安全验证，请先确认账号风控状态后重试"}

    code = doc.get("code", 0)
    if code not in (0, None):
        desc = str(doc.get("desc") or doc.get("description") or "").strip()
        if code in (70016, 87001, 10002) or "expired" in desc.lower() or "timeout" in desc.lower():
            with _SESSION_LOCK:
                _QR_SESSIONS.pop(sid, None)
            return {"code": 404, "status": "expired", "error": "二维码已过期，请重新生成"}
        return {"code": 0, "status": "waiting"}

    ssecurity = str(doc.get("ssecurity") or "")
    location = str(doc.get("location") or "")
    user_id = str(doc.get("userId") or "")
    if not ssecurity or not location or not user_id:
        return {"code": 0, "status": "waiting"}

    with _SESSION_LOCK:
        removed = _QR_SESSIONS.pop(sid, None)
    if isinstance(removed, dict):
        removed.pop("opener", None)

    service_token = ""
    try:
        _lst, lhdrs, _lbody, cookies = cli.fetch(location, headers={"User-Agent": ua}, timeout=12.0)
        service_token = str(cookies.get("serviceToken") or cookies.get("yetAnotherServiceToken") or "")
        if not service_token:
            service_token = _extract_set_cookie_token(lhdrs)
        if not service_token:
            return {"code": 502, "status": "error", "error": "未能获取 serviceToken"}
        return sync_account_keys(
            user_id,
            ssecurity,
            service_token,
            region,
            opener=cli,
            bundle_path=bundle_path,
            user_agent=ua,
        )
    except Exception as exc:
        return {"code": 502, "status": "error", "error": f"拉取设备密钥失败: {exc}"}
    finally:
        ssecurity = ""
        service_token = ""
        user_id = ""
