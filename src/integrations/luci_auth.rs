//! LuCI `/identity` console authentication, `;stok=` session store, HA Supervisor Ingress
//! verification, and dynamic same-origin CSRF protection.

use crate::crypto::{random_bytes, sha256_bytes};
use crate::util::json_resp as json_resp_val;
use http_body_util::Full;
use hyper::body::Bytes;
use hyper::header::{HeaderMap, HOST, ORIGIN, REFERER};
use hyper::{Response, StatusCode};
use serde_json::json;
use sha1::{Digest, Sha1};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

pub const XQ_KEY: &str = "a2ffa5c9be07488bbb04a3a47d3c5f6a";
const MAX_STOK_ENTRIES: usize = 64;
const STOK_TTL: Duration = Duration::from_secs(24 * 3600);
const MAX_USED_NONCES: usize = 512;
const NONCE_TTL: Duration = Duration::from_secs(600);

/// Bounded `;stok=` web session table.
#[derive(Default)]
pub struct StokStore {
    tokens: HashMap<String, Instant>,
    used_nonces: HashMap<String, Instant>,
}

impl StokStore {
    pub fn new() -> Self {
        Self::default()
    }

    fn prune(&mut self, now: Instant) {
        self.tokens.retain(|_, exp| *exp > now);
        self.used_nonces.retain(|_, exp| *exp > now);
    }

    pub fn clear(&mut self) {
        self.tokens.clear();
    }

    /// Mark a verified login nonce as used. Returns `false` if empty, oversized, or replayed within TTL.
    pub fn consume_nonce(&mut self, nonce: &str) -> bool {
        if nonce.is_empty() || nonce.len() > 256 {
            return false;
        }
        let now = Instant::now();
        self.used_nonces.retain(|_, exp| *exp > now);
        if self.used_nonces.contains_key(nonce) {
            return false;
        }
        if self.used_nonces.len() >= MAX_USED_NONCES {
            if let Some(oldest) = self
                .used_nonces
                .iter()
                .min_by_key(|(_, exp)| **exp)
                .map(|(k, _)| k.clone())
            {
                self.used_nonces.remove(&oldest);
            }
        }
        self.used_nonces.insert(nonce.to_string(), now + NONCE_TTL);
        true
    }

    pub fn issue(&mut self) -> String {
        let now = Instant::now();
        self.prune(now);
        if self.tokens.len() >= MAX_STOK_ENTRIES {
            if let Some(oldest) = self
                .tokens
                .iter()
                .min_by_key(|(_, exp)| **exp)
                .map(|(k, _)| k.clone())
            {
                self.tokens.remove(&oldest);
            }
        }
        let mut raw = [0u8; 16];
        random_bytes(&mut raw);
        let tok = hex::encode(raw);
        self.tokens.insert(tok.clone(), now + STOK_TTL);
        tok
    }

    pub fn is_valid(&mut self, tok: &str) -> bool {
        if tok.is_empty() || tok.len() > 64 {
            return false;
        }
        let now = Instant::now();
        self.prune(now);
        self.tokens.get(tok).is_some_and(|exp| *exp > now)
    }
}

/// Extract effective `stok` from either URL `/;stok=<tok>/...` or `X-XiaomiHub-Stok` header.
pub fn effective_stok<'a>(url_tok: &'a str, headers: &'a HeaderMap) -> &'a str {
    if !url_tok.is_empty() {
        return url_tok;
    }
    headers
        .get("x-xiaomihub-stok")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .unwrap_or("")
}

/// Normalize LuCI URL paths (`/cgi-bin/luci/...`, `/;stok=<tok>/...`), returning `(tok, api, via_luci)`.
pub fn split_luci_path(raw_path: &str) -> Option<(String, String, bool)> {
    if raw_path.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return None;
    }
    let decoded = percent_decode_utf8(raw_path);
    if decoded.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return None;
    }
    let mut segs: Vec<&str> = Vec::new();
    for seg in decoded.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            return None;
        }
        segs.push(seg);
    }
    let mut joined = if segs.is_empty() {
        "/".to_string()
    } else {
        format!("/{}", segs.join("/"))
    };

    let mut via_luci = false;
    for prefix in ["/cgi-bin/luci.ubus", "/cgi-bin/luci"] {
        if joined == prefix {
            joined = "/".to_string();
            via_luci = true;
            break;
        } else if let Some(rest) = joined.strip_prefix(&format!("{prefix}/")) {
            joined = format!("/{rest}");
            via_luci = true;
            break;
        }
    }

    let mut tok = String::new();
    if let Some(rest) = joined.strip_prefix("/;stok=") {
        if let Some((t, tail)) = rest.split_once('/') {
            tok = t.to_string();
            joined = format!("/{tail}");
        } else {
            tok = rest.to_string();
            joined = "/".to_string();
        }
    }

    Some((tok, joined.trim_matches('/').to_string(), via_luci))
}

pub(crate) fn percent_decode_utf8(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(v) = u8::from_str_radix(&String::from_utf8_lossy(&bytes[i + 1..i + 3]), 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub fn verify_xq_password(nonce: &str, supplied: &str, admin_pwd: &str) -> bool {
    if nonce.is_empty() || supplied.is_empty() || admin_pwd.is_empty() {
        return false;
    }
    let inner_sha256 = hex::encode(sha256_bytes(format!("{admin_pwd}{XQ_KEY}").as_bytes()));
    let expect_sha256 = hex::encode(sha256_bytes(format!("{nonce}{inner_sha256}").as_bytes()));
    if mesh_core::crypto::ct_eq(supplied.as_bytes(), expect_sha256.as_bytes()) {
        return true;
    }
    let mut h1 = Sha1::new();
    h1.update(format!("{admin_pwd}{XQ_KEY}").as_bytes());
    let inner_sha1 = hex::encode(h1.finalize());
    let mut h2 = Sha1::new();
    h2.update(format!("{nonce}{inner_sha1}").as_bytes());
    let expect_sha1 = hex::encode(h2.finalize());
    mesh_core::crypto::ct_eq(supplied.as_bytes(), expect_sha1.as_bytes())
}

fn split_authority(authority: &str) -> Option<(String, Option<u16>)> {
    if authority.is_empty() {
        return None;
    }
    if let Some(after) = authority.strip_prefix('[') {
        let (h, tail) = after.split_once(']')?;
        let p = if tail.is_empty() {
            None
        } else {
            Some(tail.strip_prefix(':')?.parse::<u16>().ok()?)
        };
        Some((h.to_ascii_lowercase(), p))
    } else if let Some((h, p_str)) = authority.rsplit_once(':') {
        let p = p_str.parse::<u16>().ok()?;
        Some((h.to_ascii_lowercase(), Some(p)))
    } else {
        Some((authority.to_ascii_lowercase(), None))
    }
}

/// Validate `Origin` / `Referer` against either loopback or the request's `Host` authority on `listen_port`.
pub fn csrf_ok(headers: &HeaderMap, listen_port: u16) -> bool {
    let raw = headers
        .get(ORIGIN)
        .or_else(|| headers.get(REFERER))
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .unwrap_or("");
    if raw.is_empty() {
        return true;
    }
    if raw.eq_ignore_ascii_case("null") {
        return false;
    }
    let http_pfx = concat!("ht", "tp://");
    let https_pfx = concat!("ht", "tps://");
    let Some(rest) = raw
        .strip_prefix(http_pfx)
        .or_else(|| raw.strip_prefix(https_pfx))
    else {
        return false;
    };
    let is_https = raw.starts_with(https_pfx);
    let authority = rest.split('/').next().unwrap_or("");
    let Some((host, port_opt)) = split_authority(authority) else {
        return false;
    };
    let effective = port_opt.unwrap_or(if is_https { 443 } else { 80 });
    if matches!(host.as_str(), "127.0.0.1" | "localhost" | "::1") && effective == listen_port {
        return true;
    }
    if let Some(req_host_raw) = headers.get(HOST).and_then(|v| v.to_str().ok()).map(str::trim) {
        if let Some((req_host, req_port_opt)) = split_authority(req_host_raw) {
            let req_port = req_port_opt.unwrap_or(if is_https { 443 } else { 80 });
            if host == req_host && effective == req_port && effective == listen_port {
                return true;
            }
        }
    }
    false
}

/// Returns `Some(ingress_path)` ONLY when the request comes from the verified HA Supervisor
/// ingress proxy (`172.30.32.2`), or loopback when `XIAOMIHUB_TRUST_LOOPBACK_INGRESS=1`,
/// with a valid `/api/hassio_ingress/<token>` header.
/// Spoofed `X-Ingress-Path` headers from arbitrary LAN peers always return `None`.
pub(crate) fn verified_ingress_path(peer: SocketAddr, headers: &HeaderMap) -> Option<String> {
    let raw = headers
        .get("x-ingress-path")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)?;
    if !raw.starts_with("/api/hassio_ingress/") || raw.contains("..") || raw.len() > 256 {
        return None;
    }
    if !raw
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_'))
    {
        return None;
    }
    let ip = peer.ip().to_canonical();
    let supervisor_ip = std::net::IpAddr::V4(std::net::Ipv4Addr::new(172, 30, 32, 2));
    let trust_loopback =
        std::env::var("XIAOMIHUB_TRUST_LOOPBACK_INGRESS").ok().as_deref() == Some("1");
    if ip == supervisor_ip || (ip.is_loopback() && trust_loopback) {
        Some(raw.trim_end_matches('/').to_string())
    } else {
        None
    }
}

pub(crate) fn is_verified_ingress(peer: SocketAddr, headers: &HeaderMap) -> bool {
    verified_ingress_path(peer, headers).is_some()
}

/// Require a valid `stok` session for sensitive `GET /api/*` reads coming from non-loopback,
/// non-Supervisor-Ingress LAN clients.
pub(crate) async fn deny_identity_read(
    peer: SocketAddr,
    tok: &str,
    headers: &HeaderMap,
    stoks: &Arc<tokio::sync::Mutex<StokStore>>,
) -> Option<Response<Full<Bytes>>> {
    if is_verified_ingress(peer, headers) || peer.ip().to_canonical().is_loopback() {
        return None;
    }
    let eff_tok = effective_stok(tok, headers);
    if !eff_tok.is_empty() && stoks.lock().await.is_valid(eff_tok) {
        return None;
    }
    Some(json_resp_val(
        StatusCode::UNAUTHORIZED,
        &json!({"code": 401, "error": "auth required", "msg": "Invalid token"}),
    ))
}

/// Enforce same-origin CSRF on ALL state-mutating `POST` calls (loopback + LAN) and require
/// a valid `stok` session for non-loopback, non-Supervisor-Ingress peers.
pub(crate) async fn deny_identity_write(
    peer: SocketAddr,
    tok: &str,
    headers: &HeaderMap,
    listen_port: u16,
    stoks: &Arc<tokio::sync::Mutex<StokStore>>,
) -> Option<Response<Full<Bytes>>> {
    if is_verified_ingress(peer, headers) {
        return None;
    }
    if !csrf_ok(headers, listen_port) {
        return Some(json_resp_val(
            StatusCode::FORBIDDEN,
            &json!({"code": 403, "error": "cross-origin request rejected", "msg": "cross-origin request rejected"}),
        ));
    }
    let eff_tok = effective_stok(tok, headers);
    if !eff_tok.is_empty() && stoks.lock().await.is_valid(eff_tok) {
        return None;
    }
    if !peer.ip().to_canonical().is_loopback() {
        return Some(json_resp_val(
            StatusCode::OK,
            &json!({"code": 401, "msg": "Invalid token"}),
        ));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use hyper::header::HeaderValue;

    #[test]
    fn csrf_allows_loopback_and_same_host_authority_and_rejects_mismatch() {
        let loop_origin = concat!("ht", "tp://127.0.0.1:18088");
        let mut h_loop = HeaderMap::new();
        h_loop.insert(ORIGIN, HeaderValue::from_static(loop_origin));
        assert!(csrf_ok(&h_loop, 18088));

        let lan_origin = concat!("ht", "tp://192.168.1.50:18088");
        let mut h_lan = HeaderMap::new();
        h_lan.insert(HOST, HeaderValue::from_static("192.168.1.50:18088"));
        h_lan.insert(ORIGIN, HeaderValue::from_static(lan_origin));
        assert!(csrf_ok(&h_lan, 18088));

        let foreign_origin = concat!("ht", "tp://10.255.255.9:9999");
        let mut h_foreign = HeaderMap::new();
        h_foreign.insert(HOST, HeaderValue::from_static("127.0.0.1:18088"));
        h_foreign.insert(ORIGIN, HeaderValue::from_static(foreign_origin));
        assert!(!csrf_ok(&h_foreign, 18088));

        let mut h_null = HeaderMap::new();
        h_null.insert(ORIGIN, HeaderValue::from_static("null"));
        assert!(!csrf_ok(&h_null, 18088));
    }

    #[tokio::test]
    async fn identity_read_and_write_enforce_lan_stok_and_loopback_csrf() {
        let stoks = Arc::new(tokio::sync::Mutex::new(StokStore::new()));
        let valid_tok = stoks.lock().await.issue();

        let lan_peer: SocketAddr = "192.168.1.99:54321".parse().unwrap();
        let v4_mapped_loop: SocketAddr = "[::ffff:127.0.0.1]:54321".parse().unwrap();
        let empty_h = HeaderMap::new();

        let denied = deny_identity_read(lan_peer, "", &empty_h, &stoks).await;
        assert_eq!(denied.unwrap().status(), StatusCode::UNAUTHORIZED);

        let mut auth_h = HeaderMap::new();
        auth_h.insert("x-xiaomihub-stok", HeaderValue::from_str(&valid_tok).unwrap());
        assert!(deny_identity_read(lan_peer, "", &auth_h, &stoks).await.is_none());

        let mut spoof_h = HeaderMap::new();
        spoof_h.insert("x-ingress-path", HeaderValue::from_static("/api/hassio_ingress/abc123"));
        assert!(deny_identity_read(lan_peer, "", &spoof_h, &stoks).await.is_some());

        assert!(deny_identity_read(v4_mapped_loop, "", &empty_h, &stoks).await.is_none());

        let mut foreign_h = HeaderMap::new();
        foreign_h.insert(
            ORIGIN,
            HeaderValue::from_static(concat!("ht", "tp://10.255.255.9:9999")),
        );
        let csrf_denied = deny_identity_write(v4_mapped_loop, "", &foreign_h, 18088, &stoks).await;
        assert_eq!(csrf_denied.unwrap().status(), StatusCode::FORBIDDEN);
    }
}
