//! Pure-Rust ECDSA P-256 Xiaomi central CA / device certificate verification, loading & generation.

use crate::config::atomic_write_bytes;
use anyhow::{bail, Context, Result};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName as RcgenDn, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose,
};
use ring::signature::{UnparsedPublicKey, ECDSA_P256_SHA256_ASN1};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, CryptoProvider};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::{ClientConfig, DigitallySignedStruct, DistinguishedName, ServerConfig, SignatureScheme};
use sha1::{Digest, Sha1};
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock};

fn crypto_provider() -> Arc<CryptoProvider> {
    static PROVIDER: OnceLock<Arc<CryptoProvider>> = OnceLock::new();
    Arc::clone(PROVIDER.get_or_init(|| {
        #[allow(deprecated)]
        Arc::new(rustls::crypto::ring::default_provider())
    }))
}

/// Compute Xiaomi 8-byte little-endian `mid` (`SHA1("{uid}central_service{homeid}")[:8][::-1]`).
pub fn compute_mid(uid: &str, homeid: &str) -> [u8; 8] {
    let u = uid.trim();
    let h = homeid.trim();
    if u.is_empty() || h.is_empty() {
        return [0u8; 8];
    }
    let mut hasher = Sha1::new();
    hasher.update(format!("{u}central_service{h}").as_bytes());
    let digest = hasher.finalize();
    let mut mid = [0u8; 8];
    for (i, b) in digest[..8].iter().rev().enumerate() {
        mid[i] = *b;
    }
    mid
}

/// Extract leaf X.509 certificate Subject Common Name (`CN`) from DER bytes.
pub fn extract_leaf_cn_der(der: &[u8]) -> Option<String> {
    parse_x509_der(der).ok().map(|p| p.subject_cn)
}

/// Verify that a peer client certificate CN (`mips.<uid>.<sha1(did)>.<type>`) belongs to `expected_uid` when configured.
/// Fails closed when `expected_uid` is non-empty and the CN is empty, lacks the `mips.` prefix, or is malformed.
/// Logs a one-time security warning if `expected_uid` is unconfigured while verifying a non-empty peer CN.
pub fn verify_peer_cert_uid(cert_cn: &str, expected_uid: &str) -> bool {
    static WARNED_EMPTY_UID: std::sync::atomic::AtomicBool =
        std::sync::atomic::AtomicBool::new(false);
    let exp = expected_uid.trim();
    if exp.is_empty() {
        if !cert_cn.trim().is_empty()
            && !WARNED_EMPTY_UID.swap(true, std::sync::atomic::Ordering::Relaxed)
        {
            tracing::warn!(
                cert_cn = %cert_cn.trim(),
                "identity.uid is empty during peer mTLS CN check; configure identity.uid for strict tenant isolation"
            );
        }
        return true;
    }
    verify_peer_cert_uid_strict(cert_cn, exp)
}

/// Strict variant of [`verify_peer_cert_uid`] that fails closed even when `expected_uid` is empty.
pub fn verify_peer_cert_uid_strict(cert_cn: &str, expected_uid: &str) -> bool {
    let exp = expected_uid.trim();
    if exp.is_empty() {
        return false;
    }
    let cn = cert_cn.trim();
    let Some(rest) = cn.strip_prefix("mips.") else {
        return false;
    };
    let Some((cert_uid, tail)) = rest.split_once('.') else {
        return false;
    };
    !cert_uid.is_empty() && !tail.is_empty() && cert_uid == exp
}

/// Strict mTLS peer identity check binding the leaf certificate CN (`mips.<uid>.<sha1(did)>.<type>`)
/// to both `expected_uid` and the MQTT `CONNECT` `claimed_did`. Fails closed on empty or malformed inputs.
pub fn verify_peer_cert_did_strict(cert_cn: &str, expected_uid: &str, claimed_did: &str) -> bool {
    let exp_uid = expected_uid.trim();
    let did = claimed_did.trim();
    if exp_uid.is_empty() || did.is_empty() {
        return false;
    }
    let mut parts = cert_cn.trim().split('.');
    let Some(prefix) = parts.next() else {
        return false;
    };
    let Some(cert_uid) = parts.next() else {
        return false;
    };
    let Some(cert_did_hash) = parts.next() else {
        return false;
    };
    let Some(cert_type) = parts.next() else {
        return false;
    };
    if parts.next().is_some()
        || prefix != "mips"
        || cert_uid != exp_uid
        || cert_type.is_empty()
        || !cert_type
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return false;
    }
    let mut hasher = Sha1::new();
    hasher.update(did.as_bytes());
    let expected_hash = hex::encode(hasher.finalize());
    cert_did_hash.eq_ignore_ascii_case(&expected_hash)
}

/// Format Xiaomi central mTLS certificate Common Name (`mips.<uid>.<sha1(did)>.<device_type>`).
pub fn compute_cert_cn(uid: &str, did: &str, device_type: u32) -> String {
    let mut hasher = Sha1::new();
    hasher.update(did.trim().as_bytes());
    let did_hash = hex::encode(hasher.finalize());
    format!("mips.{}.{did_hash}.{device_type}", uid.trim())
}

#[cfg(test)]
pub(crate) fn issue_device_cert_from_ca_dir(
    ca_dir: &Path,
    out_dir: &Path,
    uid: &str,
    did: &str,
) -> Result<(Vec<u8>, Vec<u8>, Vec<u8>)> {
    let ca_pem = std::fs::read(ca_dir.join("ca.crt"))?;
    let ca_key_pem = std::fs::read_to_string(ca_dir.join("ca.key"))?;
    let ca_key = KeyPair::from_pem(&ca_key_pem)?;
    let now = std::time::SystemTime::now();
    let not_before = now
        .checked_sub(std::time::Duration::from_secs(86_400))
        .unwrap_or(now);
    let ca_not_after = now + std::time::Duration::from_secs(10 * 365 * 86_400);
    let dev_not_after = now + std::time::Duration::from_secs(3 * 365 * 86_400);

    let mut ca_params = CertificateParams::default();
    ca_params.not_before = not_before.into();
    ca_params.not_after = ca_not_after.into();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let mut ca_dn = RcgenDn::new();
    ca_dn.push(DnType::CommonName, "XiaomiHub-Central-CA");
    ca_params.distinguished_name = ca_dn;
    let ca_cert = ca_params.self_signed(&ca_key)?;

    let cn = compute_cert_cn(uid, did, 14);
    let dev_key = KeyPair::generate()?;
    let mut dev_params = CertificateParams::new(vec![cn.clone(), "localhost".into()])?;
    dev_params.not_before = not_before.into();
    dev_params.not_after = dev_not_after.into();
    dev_params.is_ca = IsCa::ExplicitNoCa;
    dev_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    dev_params.extended_key_usages = vec![
        ExtendedKeyUsagePurpose::ServerAuth,
        ExtendedKeyUsagePurpose::ClientAuth,
    ];
    let mut dev_dn = RcgenDn::new();
    dev_dn.push(DnType::CommonName, cn);
    dev_params.distinguished_name = dev_dn;
    let dev_cert = dev_params.signed_by(&dev_key, &ca_cert, &ca_key)?;

    let dev_pem = dev_cert.pem().into_bytes();
    let dev_key_pem = dev_key.serialize_pem().into_bytes();
    atomic_write_bytes(&out_dir.join("device.key"), &dev_key_pem, 0o600)?;
    atomic_write_bytes(&out_dir.join("ca.crt"), &ca_pem, 0o644)?;
    atomic_write_bytes(&out_dir.join("device.crt"), &dev_pem, 0o644)?;
    Ok((ca_pem, dev_pem, dev_key_pem))
}

/// Prefer existing Xiaomi-provisioned certificates under `<data_dir>/local/central_service`,
/// falling back to `<identity_dir>/central_service` or self-signed EC P-256 generation.
pub fn load_or_generate_central_certs(
    data_dir: &Path,
    identity_dir: &Path,
    uid: &str,
    did: &str,
) -> Result<(Vec<u8>, Vec<u8>, Vec<u8>)> {
    let data_cdir = data_dir.join("local/central_service");
    if let Some(bundle) = read_cert_bundle_if_present(&data_cdir) {
        return Ok(bundle);
    }
    let id_cdir = identity_dir.join("central_service");
    let mid = compute_mid(uid, did);
    ensure_central_certs_with_uid(&id_cdir, uid, did, &hex::encode(mid))
}

#[cfg(unix)]
fn tighten_key_permissions(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    if let Ok(meta) = std::fs::metadata(path) {
        if meta.is_file() && (meta.permissions().mode() & 0o777) != 0o600 {
            if let Err(e) = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)) {
                tracing::warn!(path = %path.display(), error = %e, "failed to tighten private key permissions to 0600");
            }
        }
    }
}

#[cfg(not(unix))]
fn tighten_key_permissions(_path: &Path) {}

fn read_cert_bundle_if_present(cdir: &Path) -> Option<(Vec<u8>, Vec<u8>, Vec<u8>)> {
    let ca_p = cdir.join("ca.crt");
    let crt_p = cdir.join("device.crt");
    let key_p = cdir.join("device.key");
    if ca_p.is_file() && crt_p.is_file() && key_p.is_file() {
        tighten_key_permissions(&cdir.join("ca.key"));
        tighten_key_permissions(&key_p);
        let ca = std::fs::read(&ca_p).ok()?;
        let crt = std::fs::read(&crt_p).ok()?;
        let key = std::fs::read(&key_p).ok()?;
        if !ca.is_empty() && !crt.is_empty() && !key.is_empty() {
            return Some((ca, crt, key));
        }
    }
    None
}

/// Ensure CA + device ECDSA P-256 certificate bundle exists on disk (`0600` private key).
pub fn ensure_central_certs(
    cert_dir: &Path,
    did: &str,
    mid: &str,
) -> Result<(Vec<u8>, Vec<u8>, Vec<u8>)> {
    ensure_central_certs_with_uid(cert_dir, "", did, mid)
}

fn ensure_central_certs_with_uid(
    cert_dir: &Path,
    uid: &str,
    did: &str,
    mid: &str,
) -> Result<(Vec<u8>, Vec<u8>, Vec<u8>)> {
    static GEN_LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    let _guard = GEN_LOCK
        .get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if let Some(bundle) = read_cert_bundle_if_present(cert_dir) {
        return Ok(bundle);
    }

    let now = std::time::SystemTime::now();
    let not_before = now
        .checked_sub(std::time::Duration::from_secs(86_400))
        .unwrap_or(now);
    let ca_not_after = now + std::time::Duration::from_secs(10 * 365 * 86_400);
    let dev_not_after = now + std::time::Duration::from_secs(3 * 365 * 86_400);

    let ca_key = KeyPair::generate()?;
    let mut ca_params = CertificateParams::default();
    ca_params.not_before = not_before.into();
    ca_params.not_after = ca_not_after.into();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let mut ca_dn = RcgenDn::new();
    ca_dn.push(DnType::CommonName, "XiaomiHub-Central-CA");
    ca_params.distinguished_name = ca_dn;
    let ca_cert = ca_params.self_signed(&ca_key)?;

    let cn = if !uid.trim().is_empty() {
        compute_cert_cn(uid, if did.is_empty() { "0" } else { did }, 14)
    } else {
        format!("{}-{}", if did.is_empty() { "0" } else { did.trim() }, mid.trim())
    };
    let dev_key = KeyPair::generate()?;
    let mut dev_params = CertificateParams::new(vec![cn.clone(), "localhost".into()])?;
    dev_params.not_before = not_before.into();
    dev_params.not_after = dev_not_after.into();
    dev_params.is_ca = IsCa::ExplicitNoCa;
    dev_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    dev_params.extended_key_usages = vec![
        ExtendedKeyUsagePurpose::ServerAuth,
        ExtendedKeyUsagePurpose::ClientAuth,
    ];
    let mut dev_dn = RcgenDn::new();
    dev_dn.push(DnType::CommonName, cn);
    dev_params.distinguished_name = dev_dn;
    let dev_cert = dev_params.signed_by(&dev_key, &ca_cert, &ca_key)?;

    let ca_pem = ca_cert.pem().into_bytes();
    let ca_key_pem = ca_key.serialize_pem().into_bytes();
    let dev_pem = dev_cert.pem().into_bytes();
    let dev_key_pem = dev_key.serialize_pem().into_bytes();

    // Persist private keys (0600) before public certs so readers never observe certs without matching keys.
    atomic_write_bytes(&cert_dir.join("ca.key"), &ca_key_pem, 0o600)?;
    atomic_write_bytes(&cert_dir.join("device.key"), &dev_key_pem, 0o600)?;
    atomic_write_bytes(&cert_dir.join("ca.crt"), &ca_pem, 0o644)?;
    atomic_write_bytes(&cert_dir.join("device.crt"), &dev_pem, 0o644)?;

    Ok((ca_pem, dev_pem, dev_key_pem))
}

/// Build `rustls::ClientConfig` for Secondary mTLS `:18883` verifying Primary signature against `ca.crt` + optional `expected_cn`.
pub fn build_mtls_client_config_with_cn(
    ca_pem: &[u8],
    dev_crt_pem: &[u8],
    dev_key_pem: &[u8],
    expected_cn: &str,
) -> Result<Arc<ClientConfig>> {
    let certs = parse_certs(dev_crt_pem)?;
    let key = parse_private_key(dev_key_pem)?;
    let verifier = Arc::new(XiaomiMtlsVerifier::from_ca_pem(ca_pem, expected_cn)?);
    let cfg = ClientConfig::builder_with_provider(crypto_provider())
        .with_safe_default_protocol_versions()?
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_client_auth_cert(certs, key)?;
    Ok(Arc::new(cfg))
}

pub fn build_mtls_client_config(
    ca_pem: &[u8],
    dev_crt_pem: &[u8],
    dev_key_pem: &[u8],
) -> Result<Arc<ClientConfig>> {
    build_mtls_client_config_with_cn(ca_pem, dev_crt_pem, dev_key_pem, "")
}

/// Build `rustls::ServerConfig` for Primary mTLS `:18883` verifying client certificates signed by `ca.crt`.
pub fn build_mtls_server_config(
    ca_pem: &[u8],
    dev_crt_pem: &[u8],
    dev_key_pem: &[u8],
) -> Result<Arc<ServerConfig>> {
    let certs = parse_certs(dev_crt_pem)?;
    let key = parse_private_key(dev_key_pem)?;
    let verifier = Arc::new(XiaomiMtlsVerifier::from_ca_pem(ca_pem, "")?);

    let cfg = ServerConfig::builder_with_provider(crypto_provider())
        .with_safe_default_protocol_versions()?
        .with_client_cert_verifier(verifier)
        .with_single_cert(certs, key)?;
    Ok(Arc::new(cfg))
}

/// Minimal DER TLV cursor for X.509 ECDSA P-256 signature, Validity & CN verification.
struct X509Parsed<'a> {
    tbs_full: &'a [u8],
    subject_full: &'a [u8],
    subject_cn: String,
    spki_pubkey: &'a [u8],
    signature_der: &'a [u8],
    not_before_unix: u64,
    not_after_unix: u64,
}

type DerTlv<'a> = (u8, &'a [u8], &'a [u8], &'a [u8]);

fn next_tlv(buf: &[u8]) -> Result<DerTlv<'_>> {
    if buf.len() < 2 {
        bail!("truncated DER TLV");
    }
    let tag = buf[0];
    let b1 = buf[1];
    let (len, hdr_len) = if b1 < 0x80 {
        (b1 as usize, 2usize)
    } else {
        let count = (b1 & 0x7f) as usize;
        if count == 0 || count > 4 || buf.len() < 2 + count {
            bail!("invalid DER length octets");
        }
        let mut l = 0usize;
        for &byte in &buf[2..2 + count] {
            l = (l << 8) | (byte as usize);
        }
        (l, 2 + count)
    };
    let end = hdr_len.checked_add(len).context("DER length overflow")?;
    if end > buf.len() {
        bail!("truncated DER value");
    }
    Ok((tag, &buf[..end], &buf[hdr_len..end], &buf[end..]))
}

fn extract_cn_from_subject(subject_val: &[u8]) -> String {
    let mut cur = subject_val;
    while !cur.is_empty() {
        let Ok((tag, _, rdn_val, rest)) = next_tlv(cur) else {
            break;
        };
        cur = rest;
        if tag != 0x31 {
            continue;
        }
        let mut set_cur = rdn_val;
        while !set_cur.is_empty() {
            let Ok((stag, _, atv_val, srest)) = next_tlv(set_cur) else {
                break;
            };
            set_cur = srest;
            if stag != 0x30 {
                continue;
            }
            if let Ok((oid_tag, _, oid_bytes, after_oid)) = next_tlv(atv_val) {
                // OID 2.5.4.3 (commonName) = 55 04 03
                if oid_tag == 0x06 && oid_bytes == [0x55, 0x04, 0x03] {
                    if let Ok((_, _, cn_bytes, _)) = next_tlv(after_oid) {
                        return String::from_utf8_lossy(cn_bytes).into_owned();
                    }
                }
            }
        }
    }
    String::new()
}

fn parse_x509_der(der: &[u8]) -> Result<X509Parsed<'_>> {
    let (top_tag, _, top_val, _) = next_tlv(der)?;
    if top_tag != 0x30 {
        bail!("certificate is not SEQUENCE");
    }
    let (tbs_tag, tbs_full, tbs_val, after_tbs) = next_tlv(top_val)?;
    if tbs_tag != 0x30 {
        bail!("tbsCertificate is not SEQUENCE");
    }
    let (_alg_tag, _, _, after_alg) = next_tlv(after_tbs)?;
    let (sig_tag, _, sig_bs, _) = next_tlv(after_alg)?;
    if sig_tag != 0x03 || sig_bs.is_empty() || sig_bs[0] != 0 {
        bail!("invalid signatureValue BIT STRING");
    }
    let signature_der = &sig_bs[1..];

    let mut cursor = tbs_val;
    let (t0, _, _, r0) = next_tlv(cursor)?;
    if (t0 & 0xE0) == 0xA0 {
        // Explicit [0] version; advance to serialNumber
        let (_, _, _, r_ser) = next_tlv(r0)?;
        cursor = r_ser;
    } else {
        cursor = r0;
    }
    // signature AlgId, issuer, validity
    let (_, _, _, r_sig) = next_tlv(cursor)?;
    let (_, _, _, r_iss) = next_tlv(r_sig)?;
    let (val_tag, _, val_inner, r_val) = next_tlv(r_iss)?;
    if val_tag != 0x30 {
        bail!("validity is not SEQUENCE");
    }
    let (not_before_unix, not_after_unix) = parse_x509_validity(val_inner)?;
    let (subj_tag, subject_full, subj_val, r_subj) = next_tlv(r_val)?;
    if subj_tag != 0x30 {
        bail!("subject is not SEQUENCE");
    }
    let subject_cn = extract_cn_from_subject(subj_val);
    let (spki_tag, _, spki_val, _) = next_tlv(r_subj)?;
    if spki_tag != 0x30 {
        bail!("subjectPublicKeyInfo is not SEQUENCE");
    }
    let (_, _, _, r_spki_alg) = next_tlv(spki_val)?;
    let (pk_tag, _, pk_bs, _) = next_tlv(r_spki_alg)?;
    if pk_tag != 0x03 || pk_bs.is_empty() || pk_bs[0] != 0 {
        bail!("invalid subjectPublicKey BIT STRING");
    }
    Ok(X509Parsed {
        tbs_full,
        subject_full,
        subject_cn,
        spki_pubkey: &pk_bs[1..],
        signature_der,
        not_before_unix,
        not_after_unix,
    })
}

fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = year - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let m = month as i64;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + (day as i64) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

fn parse_two_digits(b: &[u8]) -> Result<u32> {
    if b.len() < 2 || !b[0].is_ascii_digit() || !b[1].is_ascii_digit() {
        bail!("invalid ASN.1 time digits");
    }
    Ok(u32::from(b[0] - b'0') * 10 + u32::from(b[1] - b'0'))
}

fn parse_asn1_time(tag: u8, val: &[u8]) -> Result<u64> {
    let (year, rest) = match tag {
        // UTCTime: YYMMDDHHMMSSZ
        0x17 => {
            if val.len() != 13 || val[12] != b'Z' {
                bail!("unsupported UTCTime format");
            }
            let yy = parse_two_digits(&val[0..2])?;
            let yr = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            (yr as i64, &val[2..12])
        }
        // GeneralizedTime: YYYYMMDDHHMMSSZ
        0x18 => {
            if val.len() != 15 || val[14] != b'Z' {
                bail!("unsupported GeneralizedTime format");
            }
            let hi = parse_two_digits(&val[0..2])?;
            let lo = parse_two_digits(&val[2..4])?;
            ((hi * 100 + lo) as i64, &val[4..14])
        }
        _ => bail!("invalid X.509 time tag 0x{tag:02x}"),
    };
    let month = parse_two_digits(&rest[0..2])?;
    let day = parse_two_digits(&rest[2..4])?;
    let hour = parse_two_digits(&rest[4..6])?;
    let min = parse_two_digits(&rest[6..8])?;
    let sec = parse_two_digits(&rest[8..10])?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || min > 59 || sec > 59 {
        bail!("out-of-range ASN.1 time component");
    }
    let days = days_from_civil(year, month, day);
    let secs = days * 86400 + i64::from(hour) * 3600 + i64::from(min) * 60 + i64::from(sec);
    Ok(secs.max(0) as u64)
}

fn parse_x509_validity(val_inner: &[u8]) -> Result<(u64, u64)> {
    let (nb_tag, _, nb_val, rest) = next_tlv(val_inner)?;
    let (na_tag, _, na_val, _) = next_tlv(rest)?;
    let nb = parse_asn1_time(nb_tag, nb_val)?;
    let na = parse_asn1_time(na_tag, na_val)?;
    Ok((nb, na))
}

#[derive(Debug)]
struct CaAnchor {
    spki_pubkey: Vec<u8>,
    not_before_unix: u64,
    not_after_unix: u64,
}

/// Cryptographic X.509 verifier for Xiaomi Central mTLS certs (no SAN required; validates ECDSA-P256-SHA256 against `ca.crt`, Validity window, + optional CN).
#[derive(Debug)]
pub struct XiaomiMtlsVerifier {
    ca_anchors: Vec<CaAnchor>,
    ca_subjects: Vec<DistinguishedName>,
    expected_cn: String,
    provider: Arc<CryptoProvider>,
}

impl XiaomiMtlsVerifier {
    pub fn from_ca_pem(ca_pem: &[u8], expected_cn: &str) -> Result<Self> {
        let ca_certs = parse_certs(ca_pem)?;
        let mut ca_anchors = Vec::with_capacity(ca_certs.len());
        let mut ca_subjects = Vec::with_capacity(ca_certs.len());
        for cert in &ca_certs {
            let parsed = parse_x509_der(cert.as_ref())?;
            ca_anchors.push(CaAnchor {
                spki_pubkey: parsed.spki_pubkey.to_vec(),
                not_before_unix: parsed.not_before_unix,
                not_after_unix: parsed.not_after_unix,
            });
            ca_subjects.push(DistinguishedName::from(parsed.subject_full.to_vec()));
        }
        Ok(Self {
            ca_anchors,
            ca_subjects,
            expected_cn: expected_cn.trim().to_string(),
            provider: crypto_provider(),
        })
    }

    pub fn verify_leaf_der(&self, end_entity: &[u8]) -> std::result::Result<String, rustls::Error> {
        self.verify_leaf_der_at(end_entity, UnixTime::now())
    }

    pub fn verify_leaf_der_at(
        &self,
        end_entity: &[u8],
        now: UnixTime,
    ) -> std::result::Result<String, rustls::Error> {
        let parsed = parse_x509_der(end_entity)
            .map_err(|_| rustls::Error::InvalidCertificate(rustls::CertificateError::BadEncoding))?;
        let now_secs = now.as_secs();
        if now_secs < parsed.not_before_unix {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::NotValidYet,
            ));
        }
        if now_secs > parsed.not_after_unix {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::Expired,
            ));
        }
        let matching_ca = self.ca_anchors.iter().find(|ca| {
            UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, &ca.spki_pubkey)
                .verify(parsed.tbs_full, parsed.signature_der)
                .is_ok()
        });
        let Some(ca) = matching_ca else {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::BadSignature,
            ));
        };
        if now_secs < ca.not_before_unix {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::NotValidYet,
            ));
        }
        if now_secs > ca.not_after_unix {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::Expired,
            ));
        }
        if !self.expected_cn.is_empty() && parsed.subject_cn != self.expected_cn {
            return Err(rustls::Error::InvalidCertificate(
                rustls::CertificateError::NotValidForName,
            ));
        }
        Ok(parsed.subject_cn)
    }
}

impl ServerCertVerifier for XiaomiMtlsVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        self.verify_leaf_der_at(end_entity.as_ref(), now)?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

impl ClientCertVerifier for XiaomiMtlsVerifier {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &self.ca_subjects
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> std::result::Result<ClientCertVerified, rustls::Error> {
        self.verify_leaf_der_at(end_entity.as_ref(), now)?;
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

pub fn parse_certs(pem: &[u8]) -> Result<Vec<CertificateDer<'static>>> {
    let mut out = Vec::new();
    let text = std::str::from_utf8(pem).context("invalid UTF-8 in certificate PEM")?;
    for block in text.split("-----BEGIN CERTIFICATE-----").skip(1) {
        if let Some((body, _)) = block.split_once("-----END CERTIFICATE-----") {
            let cleaned: String = body.chars().filter(|c| !c.is_whitespace()).collect();
            let der = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, cleaned)?;
            out.push(CertificateDer::from(der));
        }
    }
    if out.is_empty() {
        bail!("no PEM certificates found");
    }
    Ok(out)
}

fn parse_private_key(pem: &[u8]) -> Result<PrivateKeyDer<'static>> {
    let text = std::str::from_utf8(pem).context("invalid UTF-8 in private key PEM")?;
    for (hdr, ftr, kind) in [
        ("-----BEGIN PRIVATE KEY-----", "-----END PRIVATE KEY-----", "pkcs8"),
        ("-----BEGIN EC PRIVATE KEY-----", "-----END EC PRIVATE KEY-----", "sec1"),
        ("-----BEGIN RSA PRIVATE KEY-----", "-----END RSA PRIVATE KEY-----", "pkcs1"),
    ] {
        if let Some((_, rest)) = text.split_once(hdr) {
            if let Some((body, _)) = rest.split_once(ftr) {
                let cleaned: String = body.chars().filter(|c| !c.is_whitespace()).collect();
                let der = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, cleaned)?;
                return Ok(match kind {
                    "pkcs8" => PrivateKeyDer::Pkcs8(der.into()),
                    "sec1" => PrivateKeyDer::Sec1(der.into()),
                    _ => PrivateKeyDer::Pkcs1(der.into()),
                });
            }
        }
    }
    bail!("no supported PEM private key found");
}

#[cfg(test)]
mod tests {
    use std::time::Duration;
    use super::*;

    #[test]
    fn mid_and_cn_match_xiaomi_central_service() {
        let mid = compute_mid("1000000001", "200000000001");
        assert_eq!(hex::encode(mid), "98884de7ec5a902e");
        assert_eq!(
            compute_cert_cn("1000000001", "200000001", 14),
            "mips.1000000001.f37b9aee83a183b11c033812059eb07680359f1a.14"
        );
    }

    #[test]
    fn cert_gen_verifier_signature_and_cn_checks() {
        let dir = std::env::temp_dir().join(format!("xh_certs_{}", std::process::id()));
        let mid = hex::encode(compute_mid("1000000001", "200000000001"));
        let (ca, crt, key) = ensure_central_certs_with_uid(&dir, "1000000001", "200000002", &mid).unwrap();
        let expected_cn = compute_cert_cn("1000000001", "200000002", 14);

        let verifier = XiaomiMtlsVerifier::from_ca_pem(&ca, &expected_cn).unwrap();
        let leaf = &parse_certs(&crt).unwrap()[0];
        assert_eq!(verifier.verify_leaf_der(leaf.as_ref()).unwrap(), expected_cn);

        let wrong_cn = XiaomiMtlsVerifier::from_ca_pem(&ca, "mips.wrong.cn.14").unwrap();
        assert!(wrong_cn.verify_leaf_der(leaf.as_ref()).is_err());

        // Tamper signature byte
        let mut bad_der = leaf.as_ref().to_vec();
        let last = bad_der.len() - 2;
        bad_der[last] ^= 0xff;
        assert!(verifier.verify_leaf_der(&bad_der).is_err());

        assert!(build_mtls_client_config_with_cn(&ca, &crt, &key, &expected_cn).is_ok());
        assert!(build_mtls_server_config(&ca, &crt, &key).is_ok());

        // Bounded validity windows and X.509 constraints check.
        let now_secs = crate::util::unix_now_secs();
        let ca_der = &parse_certs(&ca).unwrap()[0];
        let ca_parsed = parse_x509_der(ca_der.as_ref()).unwrap();
        let ca_span = ca_parsed.not_after_unix.saturating_sub(ca_parsed.not_before_unix);
        assert!(ca_span > 9 * 365 * 86_400 && ca_span < 11 * 365 * 86_400, "unexpected CA span: {ca_span}");
        assert!(ca_parsed.not_before_unix <= now_secs && ca_parsed.not_before_unix + 2 * 86_400 >= now_secs);
        assert!(ca_der.as_ref().windows(8).any(|w| w == [0x30, 0x06, 0x01, 0x01, 0xff, 0x02, 0x01, 0x00]));

        let parsed = parse_x509_der(leaf.as_ref()).unwrap();
        let leaf_span = parsed.not_after_unix.saturating_sub(parsed.not_before_unix);
        assert!(leaf_span > 2 * 365 * 86_400 && leaf_span < 4 * 365 * 86_400, "unexpected leaf span: {leaf_span}");
        assert!(leaf.as_ref().windows(3).any(|w| w == [0x55, 0x1d, 0x0f])); // KeyUsage
        assert!(leaf.as_ref().windows(8).any(|w| w == [0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01])); // ServerAuth
        assert!(leaf.as_ref().windows(8).any(|w| w == [0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02])); // ClientAuth
        assert!(matches!(
            verifier.verify_leaf_der_at(leaf.as_ref(), UnixTime::since_unix_epoch(Duration::from_secs(parsed.not_before_unix.saturating_sub(1)))),
            Err(rustls::Error::InvalidCertificate(rustls::CertificateError::NotValidYet))
        ));
        assert!(matches!(
            verifier.verify_leaf_der_at(leaf.as_ref(), UnixTime::since_unix_epoch(Duration::from_secs(parsed.not_after_unix.saturating_add(1)))),
            Err(rustls::Error::InvalidCertificate(rustls::CertificateError::Expired))
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn verify_peer_cert_uid_fails_closed() {
        assert!(verify_peer_cert_uid("anything", ""));
        assert!(verify_peer_cert_uid("", ""));
        assert!(verify_peer_cert_uid("mips.1000000001.deadbeef.14", "1000000001"));
        assert!(!verify_peer_cert_uid("mips.9999999999.deadbeef.14", "1000000001"));
        assert!(!verify_peer_cert_uid("", "1000000001"));
        assert!(!verify_peer_cert_uid("   ", "1000000001"));
        assert!(!verify_peer_cert_uid("legacy-cn-without-prefix", "1000000001"));
        assert!(!verify_peer_cert_uid("mips.1000000001", "1000000001"));
        assert!(!verify_peer_cert_uid("mips.1000000001.", "1000000001"));
        assert!(!verify_peer_cert_uid("mips..deadbeef.14", "1000000001"));
        assert!(!verify_peer_cert_uid_strict("mips.1000000001.deadbeef.14", ""));
        assert!(!verify_peer_cert_uid_strict("", ""));
        assert!(verify_peer_cert_uid_strict("mips.1000000001.deadbeef.14", "1000000001"));

        let cn_a = compute_cert_cn("1000000001", "987654321", 14);
        assert!(verify_peer_cert_did_strict(&cn_a, "1000000001", "987654321"));
        assert!(!verify_peer_cert_did_strict(&cn_a, "1000000001", "111111111"));
        assert!(!verify_peer_cert_did_strict(&cn_a, "9999999999", "987654321"));
        assert!(!verify_peer_cert_did_strict(&cn_a, "", "987654321"));
        assert!(!verify_peer_cert_did_strict(&cn_a, "1000000001", ""));
        assert!(!verify_peer_cert_did_strict("legacy-cn", "1000000001", "987654321"));
        assert!(!verify_peer_cert_did_strict("mips.1000000001.deadbeef.14.extra", "1000000001", "987654321"));
    }

    #[test]
    fn concurrent_cert_gen_produces_single_consistent_bundle_and_tightens_keys() {
        let dir = std::env::temp_dir().join(format!("xh_certs_race_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mid = hex::encode(compute_mid("1000000001", "200000000001"));
        let mut handles = Vec::new();
        for _ in 0..8 {
            let d = dir.clone();
            let m = mid.clone();
            handles.push(std::thread::spawn(move || {
                ensure_central_certs_with_uid(&d, "1000000001", "200000002", &m).unwrap()
            }));
        }
        let first = handles.remove(0).join().unwrap();
        for h in handles {
            assert_eq!(h.join().unwrap(), first);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for name in ["ca.key", "device.key"] {
                let p = dir.join(name);
                let mode = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
                assert_eq!(mode, 0o600, "{name} should be 0600");
                std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
            }
            assert!(read_cert_bundle_if_present(&dir).is_some());
            for name in ["ca.key", "device.key"] {
                let mode = std::fs::metadata(dir.join(name)).unwrap().permissions().mode() & 0o777;
                assert_eq!(mode, 0o600, "{name} should be tightened to 0600 on load");
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
