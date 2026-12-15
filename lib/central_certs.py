"""Shared central mTLS certificate validation, CSR generation, and offline CA helpers.

Certificate pair validation uses Python's stdlib ``ssl`` extension directly,
deferring ``cryptography`` imports strictly to CSR or self-signed keypair
generation so steady-state runtime avoids loading ``_rust.so``.
"""
from __future__ import annotations

import base64
import contextlib
import datetime
from pathlib import Path
import re
import shutil
import ssl
import subprocess
import tempfile

import safeio

CERT_MAX_BYTES = 32 * 1024
_SAFE_IDENT_RE = re.compile(r"[^A-Za-z0-9._-]")

DEFAULT_CA_PEM = (
    "-----BEGIN CERTIFICATE-----\n"
    "MIIBjzCCATWgAwIBAgIBATAKBggqhkjOPQQDAjAiMRMwEQYDVQQKEwpNaWppYSBS\n"
    "b290MQswCQYDVQQGEwJDTjAgFw0yMjA2MDkxNDE0MThaGA8yMDcyMDUyNzE0MTQx\n"
    "OFowLDELMAkGA1UEBhMCQ04xHTAbBgNVBAoMFE1JT1QgQ0VOVFJBTCBHQVRFV0FZ\n"
    "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEdYrzbnp/0x/cZLZnuEDXTFf8mhj4\n"
    "CVpZPwgj9e9Ve5r3K7zvu8Jjj7JF1JjQYvEC6yhp1SzBgglnK4L8xQzdiqNQME4w\n"
    "HQYDVR0OBBYEFCf9+YBU7pXDs6K6CAQPRhlGJ+cuMB8GA1UdIwQYMBaAFJa3onw5\n"
    "sblmM6n40QmyAGDI5sURMAwGA1UdEwQFMAMBAf8wCgYIKoZIzj0EAwIDSAAwRQIh\n"
    "AKUv+c8v98vypkGMTzMwckGjjVqTef8xodsy6PhcSCq+AiA/n9mDs62hAo5zXyJy\n"
    "Bs1s7mqXPf1XgieoxIvs1MqyiA==\n"
    "-----END CERTIFICATE-----\n"
    "-----BEGIN CERTIFICATE-----\n"
    "MIIBazCCAQ+gAwIBAgIEA/UKYDAMBggqhkjOPQQDAgUAMCIxEzARBgNVBAoTCk1p\n"
    "amlhIFJvb3QxCzAJBgNVBAYTAkNOMCAXDTE2MTEyMzAxMzk0NVoYDzIwNjYxMTEx\n"
    "MDEzOTQ1WjAiMRMwEQYDVQQKEwpNaWppYSBSb290MQswCQYDVQQGEwJDTjBZMBMG\n"
    "ByqGSM49AgEGCCqGSM49AwEHA0IABL71iwLa4//4VBqgRI+6xE23xpovqPCxtv96\n"
    "2VHbZij61/Ag6jmi7oZ/3Xg/3C+whglcwoUEE6KALGJ9vccV9PmjLzAtMAwGA1Ud\n"
    "EwQFMAMBAf8wHQYDVR0OBBYEFJa3onw5sblmM6n40QmyAGDI5sURMAwGCCqGSM49\n"
    "BAMCBQADSAAwRQIgchciK9h6tZmfrP8Ka6KziQ4Lv3hKfrHtAZXMHPda4IYCIQCG\n"
    "az93ggFcbrG9u2wixjx1HKW4DUA5NXZG0wWQTpJTbQ==\n"
    "-----END CERTIFICATE-----\n"
)


def extract_peer_cn(peercert: dict | None) -> str:
    """Return ``commonName`` from a decoded ``ssl.SSLSocket.getpeercert()`` dict."""
    if not isinstance(peercert, dict):
        return ""
    for rdn in peercert.get("subject") or ():
        for k, v in rdn:
            if k == "commonName":
                return str(v)
    return ""


def _decode_cert_stdlib(crt_path: Path) -> dict | None:
    decoder = getattr(getattr(ssl, "_ssl", None), "_test_decode_cert", None)
    if not callable(decoder):
        return None
    try:
        info = decoder(str(crt_path))
        return info if isinstance(info, dict) else None
    except Exception:
        return None


def validate_cert_pair(
    ca_path: Path,
    crt_path: Path,
    key_path: Path,
    expected_cn: str = "",
    min_days_remaining: int = 30,
) -> bool:
    """Verify device cert matches private key, validates against CA, and optionally matches CN."""
    for p in (ca_path, crt_path, key_path):
        raw = safeio.read_bytes_capped(p, CERT_MAX_BYTES, follow_symlinks=False)
        if not raw:
            return False
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.load_verify_locations(cafile=str(ca_path))
        ctx.load_cert_chain(certfile=str(crt_path), keyfile=str(key_path))
    except Exception:
        return False

    info = _decode_cert_stdlib(crt_path)
    if info is not None:
        not_after = info.get("notAfter")
        if isinstance(not_after, str) and not_after:
            try:
                not_after_ts = ssl.cert_time_to_seconds(not_after)
            except Exception:
                return False
            now_ts = datetime.datetime.now(datetime.timezone.utc).timestamp()
            if not_after_ts - now_ts < min_days_remaining * 86400:
                return False
        elif min_days_remaining > 0:
            return False
        if expected_cn and extract_peer_cn(info) != expected_cn:
            return False
        return True

    with contextlib.suppress(ImportError):
        from cryptography import x509  # type: ignore[import-not-found]
        from cryptography.x509.oid import NameOID  # type: ignore[import-not-found]

        raw_crt = safeio.read_bytes_capped(crt_path, CERT_MAX_BYTES, follow_symlinks=False) or b""
        try:
            cert = x509.load_pem_x509_certificate(raw_crt)
            now = datetime.datetime.now(datetime.timezone.utc)
            not_after_dt = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after.replace(
                tzinfo=datetime.timezone.utc
            )
            if not_after_dt - now < datetime.timedelta(days=min_days_remaining):
                return False
            if expected_cn:
                attrs = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
                if not attrs or str(attrs[0].value) != expected_cn:
                    return False
        except Exception:
            return False
    return True


def generate_ec_key_and_csr(cn: str) -> tuple[bytes, str] | None:
    """Generate ECDSA P-256 PEM private key and base64-encoded PEM CSR for ``cn``."""
    try:
        from cryptography import x509  # type: ignore[import-not-found]
        from cryptography.hazmat.primitives import hashes, serialization  # type: ignore[import-not-found]
        from cryptography.hazmat.primitives.asymmetric import ec  # type: ignore[import-not-found]
        from cryptography.x509.oid import NameOID  # type: ignore[import-not-found]

        key = ec.generate_private_key(ec.SECP256R1())
        key_pem = key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
        csr = (
            x509.CertificateSigningRequestBuilder()
            .subject_name(
                x509.Name(
                    [
                        x509.NameAttribute(NameOID.COUNTRY_NAME, "CN"),
                        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Mijia Device"),
                        x509.NameAttribute(NameOID.COMMON_NAME, cn),
                    ]
                )
            )
            .sign(key, hashes.SHA256())
        )
        csr_pem = csr.public_bytes(serialization.Encoding.PEM)
        return key_pem, base64.b64encode(csr_pem).decode("ascii")
    except ImportError:
        pass

    openssl_bin = shutil.which("openssl")
    if not openssl_bin:
        return None
    with tempfile.TemporaryDirectory(prefix="xh-central-csr-") as td:
        key_p = Path(td) / "device.key"
        csr_p = Path(td) / "device.csr"
        r1 = subprocess.run(
            [openssl_bin, "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(key_p)],
            capture_output=True,
            check=False,
        )
        if r1.returncode != 0 or not key_p.is_file():
            return None
        r2 = subprocess.run(
            [openssl_bin, "req", "-new", "-key", str(key_p), "-subj", f"/C=CN/O=Mijia Device/CN={cn}", "-out", str(csr_p)],
            capture_output=True,
            check=False,
        )
        if r2.returncode != 0 or not csr_p.is_file():
            return None
        key_pem = safeio.read_bytes_capped(key_p, CERT_MAX_BYTES, follow_symlinks=False)
        csr_pem = safeio.read_bytes_capped(csr_p, CERT_MAX_BYTES, follow_symlinks=False)
        if not key_pem or not csr_pem:
            return None
        return key_pem, base64.b64encode(csr_pem).decode("ascii")


def ensure_offline_certs(data_dir: Path, did: str = "800000001") -> bool:
    """Generate self-signed P-256 CA + device mTLS certs when operating cloud-free."""
    cert_dir = data_dir / "local" / "central_service"
    ca_crt = cert_dir / "ca.crt"
    dev_crt = cert_dir / "device.crt"
    dev_key = cert_dir / "device.key"
    if ca_crt.is_file() and dev_crt.is_file() and dev_key.is_file():
        return True
    cert_dir.mkdir(parents=True, exist_ok=True)
    ca_key = cert_dir / "ca.key"
    clean_did = _SAFE_IDENT_RE.sub("", did) or "800000001"
    cn = f"mips.{clean_did}.0000000000000000000000000000000000000000.2"
    try:
        from cryptography import x509  # type: ignore[import-not-found]
        from cryptography.hazmat.primitives import hashes, serialization  # type: ignore[import-not-found]
        from cryptography.hazmat.primitives.asymmetric import ec  # type: ignore[import-not-found]
        from cryptography.x509.oid import NameOID  # type: ignore[import-not-found]

        now_utc = datetime.datetime.now(datetime.timezone.utc)
        not_before = now_utc - datetime.timedelta(days=1)
        not_after = now_utc + datetime.timedelta(days=3650)

        ca_priv = ec.generate_private_key(ec.SECP256R1())
        ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "XiaomiHub Offline Root CA")])
        ca_cert = (
            x509.CertificateBuilder()
            .subject_name(ca_name)
            .issuer_name(ca_name)
            .public_key(ca_priv.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(not_before)
            .not_valid_after(not_after)
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(ca_priv, hashes.SHA256())
        )

        dev_priv = ec.generate_private_key(ec.SECP256R1())
        dev_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
        dev_cert = (
            x509.CertificateBuilder()
            .subject_name(dev_name)
            .issuer_name(ca_name)
            .public_key(dev_priv.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(not_before)
            .not_valid_after(not_after)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .sign(ca_priv, hashes.SHA256())
        )

        safeio.atomic_write_bytes(
            ca_key,
            ca_priv.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.TraditionalOpenSSL,
                serialization.NoEncryption(),
            ),
            mode=0o600,
            sync=False,
        )
        safeio.atomic_write_bytes(
            ca_crt,
            ca_cert.public_bytes(serialization.Encoding.PEM),
            mode=0o644,
            sync=False,
        )
        safeio.atomic_write_bytes(
            dev_key,
            dev_priv.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.TraditionalOpenSSL,
                serialization.NoEncryption(),
            ),
            mode=0o644,
            sync=False,
        )
        safeio.atomic_write_bytes(
            dev_crt,
            dev_cert.public_bytes(serialization.Encoding.PEM),
            mode=0o644,
            sync=False,
        )
        return ca_crt.is_file() and dev_crt.is_file() and dev_key.is_file()
    except Exception:
        pass

    openssl = shutil.which("openssl")
    if not openssl:
        return False
    csr = cert_dir / "device.csr"
    try:
        for cmd in (
            [openssl, "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(ca_key)],
            [openssl, "req", "-new", "-x509", "-days", "3650", "-key", str(ca_key), "-out", str(ca_crt), "-subj", "/CN=XiaomiHub Offline Root CA"],
            [openssl, "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", str(dev_key)],
            [openssl, "req", "-new", "-key", str(dev_key), "-out", str(csr), "-subj", f"/CN={cn}"],
            [openssl, "x509", "-req", "-days", "3650", "-in", str(csr), "-CA", str(ca_crt), "-CAkey", str(ca_key), "-CAcreateserial", "-out", str(dev_crt)],
        ):
            r = subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10.0, check=False)
            if r.returncode != 0:
                return False
        with contextlib.suppress(OSError):
            import os

            os.chmod(ca_key, 0o600)
            os.chmod(dev_key, 0o644)
        return ca_crt.is_file() and dev_crt.is_file() and dev_key.is_file()
    except (OSError, subprocess.SubprocessError):
        return False
    finally:
        with contextlib.suppress(OSError):
            csr.unlink(missing_ok=True)
            (cert_dir / "ca.srl").unlink(missing_ok=True)
