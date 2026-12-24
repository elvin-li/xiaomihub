//! Geek Web UI (:18086) Secondary notice, Primary FDS CDN proxy + RAM/Disk cache,
//! auto-login passcode injection (`/__xh_geek_passcode`), and `/centrallinkws/` WebSocket bridge.
#![allow(unused_imports)]

use crate::ble::mesh_proxy::{MeshCommandBus, MeshOp};
use crate::bus::MipsBus;
use crate::config::{atomic_write_bytes, atomic_write_bytes_nosync, NativeConfig};
use crate::crypto::random_bytes;
use crate::http_client::{send_http_sync, HttpRequest};
use crate::integrations::unihome_link::UniHomeLinkHub;
use crate::secondary::{HubRoleState, ROLE_PRIMARY};
use crate::store::HubStore;
use crate::util::{http_response, unix_now_secs};
use anyhow::Result;
use base64::Engine;
use bytes::BytesMut;
use flate2::{write::GzEncoder, Compression};
use http_body_util::Full;
use hyper::body::{Bytes, Incoming};
use hyper::header::HeaderValue;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use serde_json::{json, Value};
use sha1::{Digest, Sha1};
use sha2::Sha256;
use std::collections::{HashMap, VecDeque};
use std::io::Write;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{copy_bidirectional, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream, UnixStream};
use tokio_util::sync::CancellationToken;

const MAX_RAM_CACHE_BYTES: usize = 512 * 1024;
const MAX_RAM_CACHE_ENTRIES: usize = 256;
const MAX_DISK_CACHE_BYTES: usize = 8 * 1024 * 1024;
const MAX_SINGLE_ASSET_BYTES: usize = 2 * 1024 * 1024;
const MAX_WS_FRAME_BYTES: usize = 1024 * 1024;
const FDS_ASSET_TTL: Duration = Duration::from_secs(300);
const UPSTREAM_HOST: &str = "cnbj1.fds.api.xiaomi.com";
const UPSTREAM_PREFIX: &str = "/mijia-tob/prod/ai-config/ai-config-v5";

pub const GEEK_SECONDARY_HTML: &str = r#"<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1.0">
<title>提示界面</title>
<style>
  body{margin:0;min-height:100vh;display:grid;place-items:center;padding:24px;background:#f6f7f9;color:#1b1f23;font-family:system-ui,-apple-system,sans-serif}
  main{max-width:34rem;background:#fff;border:1px solid #d0d7de;border-radius:12px;padding:24px}
  h1{margin:0 0 16px;font-size:1.25rem}
  a{display:inline-flex;align-items:center;min-height:44px;padding:10px 18px;border-radius:8px;background:#0550ae;color:#fff;text-decoration:none;font-weight:600}
</style>
</head>
<body>
<main>
  <h1>当前中枢为备中枢，请前往主中枢使用家庭自动化功能</h1>
  <p><a id="lnk" href="http://127.0.0.1:18088/identity">前往本机控制台 (:18088/identity)</a></p>
</main>
<script>(function(){var a=document.getElementById("lnk");if(a&&location.hostname){a.href=location.protocol+"//"+location.hostname+":18088/identity";}})();</script>
</body>
</html>"#;

const PRIMARY_OFFLINE_HTML: &str = r#"<!DOCTYPE html>
<html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>XiaomiHub 极客版自动化</title>
<style>body{margin:0;min-height:100vh;display:grid;place-items:center;padding:24px;background:#f4f6f9;color:#1b1f23;font-family:system-ui,sans-serif}main{max-width:34rem;background:#fff;border:1px solid #d0d7de;border-radius:12px;padding:24px}h1{margin:0 0 12px;font-size:1.2rem}a{display:inline-block;margin-top:12px;padding:9px 16px;border-radius:8px;background:#1457c8;color:#fff;text-decoration:none;font-weight:600}</style>
</head><body><main>
<h1>XiaomiHub 主中枢极客自动化面板就绪</h1>
<p>当前未连接小米 FDS CDN（或处于离线模式），静态资源将在联网访问后自动缓存到本地。</p>
<a href="/identity" id="con">前往控制台 (:18088/identity)</a>
</main><script>(function(){var c=document.getElementById("con");if(c){c.href=location.protocol+"//"+location.hostname+":18088/identity";}})();</script></body></html>"#;

const AUTO_LOGIN_SNIPPET: &str = r#"<script>(function(){if(window.__xhGeekAutoLogin)return;window.__xhGeekAutoLogin=1;var htok="";try{var sp=new URLSearchParams(location.search);htok=sp.get("xh_handoff")||"";if(htok&&history.replaceState){sp.delete("xh_handoff");var q=sp.toString();history.replaceState(null,"",location.pathname+(q?"?"+q:"")+location.hash);}}catch(_){}function mountBar(){if(document.getElementById("xh-geek-pill")||!document.body)return;var bar=document.createElement("div");bar.id="xh-geek-pill";bar.style.cssText="position:fixed;right:12px;bottom:12px;z-index:99999;display:inline-flex;align-items:center;gap:8px;padding:5px 11px;border-radius:999px;background:rgba(15,23,42,.82);color:#f8fafc;font:600 12px/1.3 -apple-system,BlinkMacSystemFont,sans-serif;backdrop-filter:blur(8px);box-shadow:0 4px 14px rgba(0,0,0,.22);border:1px solid rgba(148,163,184,.28)";var dot=document.createElement("span");dot.style.cssText="width:7px;height:7px;border-radius:50%;background:#34d399;flex:none";var lbl=document.createElement("span");lbl.textContent="XiaomiHub 主中枢本地代理";var lnk=document.createElement("a");lnk.href=location.protocol+"//"+location.hostname+":18088/identity";lnk.target="_blank";lnk.rel="noopener";lnk.textContent="管理台";lnk.style.cssText="color:#93c5fd;text-decoration:none;padding-left:6px;border-left:1px solid rgba(148,163,184,.3)";var cls=document.createElement("button");cls.type="button";cls.textContent="×";cls.setAttribute("aria-label","隐藏状态栏");cls.style.cssText="border:0;background:none;color:#94a3b8;cursor:pointer;padding:0 0 0 4px;font:700 14px/1 sans-serif";cls.onclick=function(){bar.remove();};bar.appendChild(dot);bar.appendChild(lbl);bar.appendChild(lnk);bar.appendChild(cls);document.body.appendChild(bar);}if(document.readyState==="loading"){document.addEventListener("DOMContentLoaded",mountBar,{once:true});}else{mountBar();}var busy=0,tries=0,obs=null;function fill(){if(busy||tries>=5)return;var pw=document.querySelector('input[type="password"],input[maxlength="6"],input[name*="pass" i]');if(!pw&&location.pathname==="/"){}busy=1;tries++;var hdrs={};if(htok){hdrs["X-XH-Geek-Handoff"]=htok;htok="";}fetch("/__xh_geek_passcode",{cache:"no-store",headers:hdrs}).then(function(r){return r.json();}).then(function(d){if(!d||d.code!==0||!d.passcode)return;var c=d.passcode;for(var i=0;i<6;i++){var n=48+c.charCodeAt(i)-48;document.dispatchEvent(new KeyboardEvent("keydown",{keyCode:n,which:n,key:c[i],bubbles:true}));}if(obs){obs.disconnect();obs=null;}}).catch(function(){}).finally(function(){busy=0;});}if(typeof MutationObserver!=="undefined"){obs=new MutationObserver(fill);obs.observe(document.documentElement||document,{childList:true,subtree:true});}fill();})();</script>"#;

#[derive(Clone)]
pub(crate) struct CachedAsset {
    content_type: String,
    etag: String,
    body: Bytes,
    fetched_at: Instant,
}

#[derive(Default)]
struct RamAssetCache {
    total_bytes: usize,
    seq: u64,
    order: VecDeque<(String, u64)>,
    entries: HashMap<String, (CachedAsset, u64)>,
}

const MAX_GEEK_CONNS: usize = 64;
const MAX_FDS_FETCHES: usize = 4;
const MAX_HANDOFF_TOKENS: usize = 32;
const HANDOFF_TTL: Duration = Duration::from_secs(60);

/// Shared Geek Web UI runtime state (`passcode`, single-use handoff tokens, and RAM/Disk FDS asset cache).
pub struct GeekUiState {
    passcode: RwLock<String>,
    handoffs: RwLock<HashMap<String, Instant>>,
    disk_cache_dir: PathBuf,
    disk_write_lock: std::sync::Mutex<()>,
    disk_index: std::sync::Mutex<HashMap<String, (usize, u64)>>,
    ram_cache: tokio::sync::Mutex<RamAssetCache>,
    fds_sem: Arc<tokio::sync::Semaphore>,
    ws_throttle: tokio::sync::Mutex<crate::integrations::LoginThrottle>,
    pub cached_count: AtomicUsize,
}

struct PrefixedIo<S> {
    prefix: Vec<u8>,
    pos: usize,
    inner: S,
}

impl RamAssetCache {
    fn get(&self, path: &str) -> Option<CachedAsset> {
        self.entries.get(path).map(|(a, _)| a.clone())
    }

    fn insert(&mut self, path: String, asset: CachedAsset) {
        if asset.body.len() > MAX_RAM_CACHE_BYTES / 2 {
            return;
        }
        self.seq = self.seq.wrapping_add(1);
        let gen = self.seq;
        if let Some((old, _)) = self.entries.remove(&path) {
            self.total_bytes = self.total_bytes.saturating_sub(old.body.len());
        }
        while self.total_bytes + asset.body.len() > MAX_RAM_CACHE_BYTES
            || self.entries.len() >= MAX_RAM_CACHE_ENTRIES
        {
            let Some((evict_k, evict_gen)) = self.order.pop_front() else {
                break;
            };
            if self.entries.get(&evict_k).is_some_and(|(_, g)| *g == evict_gen) {
                if let Some((ev, _)) = self.entries.remove(&evict_k) {
                    self.total_bytes = self.total_bytes.saturating_sub(ev.body.len());
                }
            }
        }
        if self.order.len() > MAX_RAM_CACHE_ENTRIES * 4 {
            self.order
                .retain(|(k, g)| self.entries.get(k).is_some_and(|(_, cur_g)| *cur_g == *g));
        }
        self.total_bytes += asset.body.len();
        self.order.push_back((path.clone(), gen));
        self.entries.insert(path, (asset, gen));
    }
}

impl GeekUiState {
    pub fn new(data_dir: &Path) -> Arc<Self> {
        let local_dir = data_dir.join("local");
        let _ = std::fs::create_dir_all(&local_dir);
        let pass_path = local_dir.join("geek_passcode");
        let passcode = std::fs::read_to_string(&pass_path)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| s.len() == 6 && s.bytes().all(|b| b.is_ascii_digit()))
            .unwrap_or_else(|| {
                let mut rb = [0u8; 4];
                random_bytes(&mut rb);
                let num = u32::from_le_bytes(rb) % 1_000_000;
                let code = format!("{num:06}");
                let _ = atomic_write_bytes(&pass_path, code.as_bytes(), 0o600);
                code
            });

        let cache_dir = local_dir.join("geek_ui_cache");
        let _ = std::fs::create_dir_all(&cache_dir);
        let mut init_idx: HashMap<String, (usize, u64)> = HashMap::new();
        if let Ok(entries) = std::fs::read_dir(&cache_dir) {
            for ent in entries.flatten() {
                let p = ent.path();
                if p.extension().and_then(|e| e.to_str()) == Some("bin") {
                    if let (Some(stem), Ok(md)) = (p.file_stem().and_then(|s| s.to_str()), ent.metadata()) {
                        let ts = md
                            .modified()
                            .ok()
                            .and_then(|t| t.duration_since(std::time::SystemTime::UNIX_EPOCH).ok())
                            .map(|d| d.as_secs())
                            .unwrap_or(0);
                        init_idx.insert(stem.to_string(), (md.len() as usize, ts));
                    }
                }
            }
        }
        let init_cnt = init_idx.len();

        Arc::new(Self {
            passcode: RwLock::new(passcode),
            handoffs: RwLock::new(HashMap::new()),
            disk_cache_dir: cache_dir,
            disk_write_lock: std::sync::Mutex::new(()),
            disk_index: std::sync::Mutex::new(init_idx),
            ram_cache: tokio::sync::Mutex::new(RamAssetCache::default()),
            fds_sem: Arc::new(tokio::sync::Semaphore::new(MAX_FDS_FETCHES)),
            ws_throttle: tokio::sync::Mutex::new(crate::integrations::LoginThrottle::new()),
            cached_count: AtomicUsize::new(init_cnt),
        })
    }

    pub fn passcode(&self) -> String {
        self.passcode.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Issue a short-lived single-use handoff token (60s TTL) for authenticated LuCI -> Geek UI auto-login.
    pub fn issue_handoff(&self) -> String {
        let now = Instant::now();
        let mut g = self.handoffs.write().unwrap_or_else(|e| e.into_inner());
        g.retain(|_, exp| *exp > now);
        if g.len() >= MAX_HANDOFF_TOKENS {
            if let Some(oldest) = g
                .iter()
                .min_by_key(|(_, exp)| **exp)
                .map(|(k, _)| k.clone())
            {
                g.remove(&oldest);
            }
        }
        let mut raw = [0u8; 24];
        random_bytes(&mut raw);
        let tok = hex::encode(raw);
        g.insert(tok.clone(), now + HANDOFF_TTL);
        tok
    }

    /// Consume a single-use handoff token in constant time (always removes on match or expiry).
    pub fn consume_handoff(&self, supplied: &str) -> bool {
        if supplied.len() != 48 || !supplied.bytes().all(|b| b.is_ascii_hexdigit()) {
            return false;
        }
        let now = Instant::now();
        let mut g = self.handoffs.write().unwrap_or_else(|e| e.into_inner());
        g.retain(|_, exp| *exp > now);
        let matched = g
            .keys()
            .find(|k| mesh_core::crypto::ct_eq(k.as_bytes(), supplied.as_bytes()))
            .cloned();
        if let Some(k) = matched {
            g.remove(&k);
            true
        } else {
            false
        }
    }

    fn cache_stem(path: &str) -> String {
        let mut h = Sha256::new();
        h.update(path.as_bytes());
        hex::encode(h.finalize())
    }

    fn disk_get_sync(disk_cache_dir: &Path, path: &str) -> Option<CachedAsset> {
        let stem = Self::cache_stem(path);
        let meta_raw = std::fs::read_to_string(disk_cache_dir.join(format!("{stem}.json"))).ok()?;
        let meta: Value = serde_json::from_str(&meta_raw).ok()?;
        let body = std::fs::read(disk_cache_dir.join(format!("{stem}.bin"))).ok()?;
        if body.len() > MAX_SINGLE_ASSET_BYTES {
            return None;
        }
        let now_s = unix_now_secs();
        let age_s = meta
            .get("ts")
            .and_then(|v| v.as_u64())
            .map(|ts| now_s.saturating_sub(ts))
            .unwrap_or(FDS_ASSET_TTL.as_secs() + 1);
        let fetched_at = Instant::now()
            .checked_sub(Duration::from_secs(age_s))
            .unwrap_or_else(Instant::now);
        Some(CachedAsset {
            content_type: meta
                .get("ctype")
                .and_then(|v| v.as_str())
                .unwrap_or("application/octet-stream")
                .to_string(),
            etag: meta
                .get("etag")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string(),
            body: Bytes::from(body),
            fetched_at,
        })
    }

    fn disk_put_sync(
        &self,
        path: &str,
        asset: &CachedAsset,
    ) -> Option<usize> {
        if asset.body.len() > MAX_SINGLE_ASSET_BYTES {
            return None;
        }
        let _write_guard = self.disk_write_lock.lock().unwrap_or_else(|e| e.into_inner());
        let stem = Self::cache_stem(path);
        let bin_path = self.disk_cache_dir.join(format!("{stem}.bin"));
        let meta_path = self.disk_cache_dir.join(format!("{stem}.json"));
        let now_s = unix_now_secs();
        let meta = serde_json::to_vec(&json!({
            "ctype": asset.content_type,
            "etag": asset.etag,
            "path": path,
            "ts": now_s,
        }))
        .ok()?;

        // Serialized O(1) in-memory quota accounting without per-write read_dir() scans or race windows
        let evict_stems: Vec<String> = {
            let mut idx = self.disk_index.lock().unwrap_or_else(|e| e.into_inner());
            idx.remove(&stem);
            let mut total: usize = idx.values().map(|(sz, _)| *sz).sum();
            let mut victims = Vec::new();
            if total + asset.body.len() > MAX_DISK_CACHE_BYTES {
                let mut ordered: Vec<(String, usize, u64)> = idx
                    .iter()
                    .map(|(k, (sz, ts))| (k.clone(), *sz, *ts))
                    .collect();
                ordered.sort_by_key(|(_, _, ts)| *ts);
                for (v_stem, sz, _) in ordered {
                    if total + asset.body.len() <= MAX_DISK_CACHE_BYTES {
                        break;
                    }
                    idx.remove(&v_stem);
                    total = total.saturating_sub(sz);
                    victims.push(v_stem);
                }
            }
            victims
        };

        for v_stem in evict_stems {
            let _ = std::fs::remove_file(self.disk_cache_dir.join(format!("{v_stem}.bin")));
            let _ = std::fs::remove_file(self.disk_cache_dir.join(format!("{v_stem}.json")));
        }

        if atomic_write_bytes_nosync(&bin_path, &asset.body, 0o644).is_err()
            || atomic_write_bytes_nosync(&meta_path, &meta, 0o644).is_err()
        {
            let _ = std::fs::remove_file(&bin_path);
            let _ = std::fs::remove_file(&meta_path);
            return None;
        }
        let mut idx = self.disk_index.lock().unwrap_or_else(|e| e.into_inner());
        idx.insert(stem, (asset.body.len(), now_s));
        Some(idx.len())
    }

    pub(crate) async fn cache_put(
        self: &Arc<Self>,
        path: &str,
        ctype: &str,
        etag: &str,
        body: impl Into<Bytes>,
    ) -> CachedAsset {
        let asset = CachedAsset {
            content_type: ctype.to_string(),
            etag: etag.to_string(),
            body: body.into(),
            fetched_at: Instant::now(),
        };
        let st = Arc::clone(self);
        let p = path.to_string();
        let a_c = asset.clone();
        if let Ok(Some(cnt)) = tokio::task::spawn_blocking(move || st.disk_put_sync(&p, &a_c)).await {
            self.cached_count.store(cnt, Ordering::Relaxed);
        }
        self.ram_cache.lock().await.insert(path.to_string(), asset.clone());
        asset
    }

    async fn touch_revalidated(&self, path: &str, asset: &mut CachedAsset) {
        asset.fetched_at = Instant::now();
        self.ram_cache.lock().await.insert(path.to_string(), asset.clone());
    }

    async fn lookup_cache(&self, path: &str) -> Option<CachedAsset> {
        if let Some(a) = self.ram_cache.lock().await.get(path) {
            return Some(a);
        }
        let dir = self.disk_cache_dir.clone();
        let p = path.to_string();
        if let Ok(Some(a)) = tokio::task::spawn_blocking(move || Self::disk_get_sync(&dir, &p)).await {
            self.ram_cache.lock().await.insert(path.to_string(), a.clone());
            return Some(a);
        }
        None
    }
}

pub fn inject_auto_login(html: &[u8]) -> Vec<u8> {
    if let Some(pos) = html
        .windows(7)
        .rposition(|w| w.eq_ignore_ascii_case(b"</body>"))
    {
        let mut out = Vec::with_capacity(html.len() + AUTO_LOGIN_SNIPPET.len());
        out.extend_from_slice(&html[..pos]);
        out.extend_from_slice(AUTO_LOGIN_SNIPPET.as_bytes());
        out.extend_from_slice(&html[pos..]);
        out
    } else {
        let mut out = Vec::with_capacity(html.len() + AUTO_LOGIN_SNIPPET.len());
        out.extend_from_slice(html);
        out.extend_from_slice(AUTO_LOGIN_SNIPPET.as_bytes());
        out
    }
}

fn geek_auto_login_enabled(data_dir: &Path) -> bool {
    std::fs::read_to_string(data_dir.join("local/ble-gateway.json"))
        .ok()
        .and_then(|s| serde_json::from_str::<Value>(&s).ok())
        .and_then(|v| v.get("geek_auto_login").and_then(|b| b.as_bool()))
        .unwrap_or(false)
}

fn is_allowed_asset_ext(seg: &str) -> bool {
    let Some((_, ext)) = seg.rsplit_once('.') else {
        return false;
    };
    let lower = ext.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "html"
            | "htm"
            | "js"
            | "mjs"
            | "cjs"
            | "css"
            | "json"
            | "map"
            | "svg"
            | "png"
            | "jpg"
            | "jpeg"
            | "gif"
            | "webp"
            | "ico"
            | "woff"
            | "woff2"
            | "ttf"
            | "eot"
            | "otf"
            | "wasm"
            | "xml"
            | "txt"
            | "mp3"
            | "wav"
    )
}

fn sanitize_asset_path(raw: &str) -> Option<String> {
    let clean_raw = raw.split('?').next().unwrap_or("/");
    if clean_raw.is_empty() || clean_raw == "/" {
        return Some("/index.html".to_string());
    }
    if clean_raw.len() > 256
        || clean_raw.contains("..")
        || clean_raw.contains('\\')
        || clean_raw.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return None;
    }
    let lower_raw = clean_raw.to_ascii_lowercase();
    if lower_raw.contains("%2f") || lower_raw.contains("%5c") || lower_raw.contains("%00") {
        return None;
    }
    let raw_bytes = clean_raw.as_bytes();
    let mut i = 0usize;
    while i < raw_bytes.len() {
        if raw_bytes[i] == b'%' {
            if i + 2 >= raw_bytes.len()
                || !raw_bytes[i + 1].is_ascii_hexdigit()
                || !raw_bytes[i + 2].is_ascii_hexdigit()
            {
                return None;
            }
            i += 3;
        } else {
            i += 1;
        }
    }
    let decoded = crate::integrations::luci_auth::percent_decode_utf8(clean_raw);
    if decoded.is_empty() || decoded == "/" {
        return Some("/index.html".to_string());
    }
    if decoded.len() > 256
        || decoded.contains('%')
        || decoded.contains('\\')
        || decoded.contains("//")
        || decoded.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return None;
    }
    let normalized = if decoded.starts_with('/') {
        decoded
    } else {
        format!("/{decoded}")
    };
    let mut last_seg = "";
    for seg in normalized[1..].split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return None;
        }
        if !seg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return None;
        }
        last_seg = seg;
    }
    if last_seg.is_empty() || !is_allowed_asset_ext(last_seg) {
        return None;
    }
    Some(normalized)
}

fn guess_content_type(path: &str) -> &'static str {
    if path.ends_with(".html") {
        "text/html; charset=utf-8"
    } else if path.ends_with(".js") || path.ends_with(".mjs") {
        "application/javascript; charset=utf-8"
    } else if path.ends_with(".css") {
        "text/css; charset=utf-8"
    } else if path.ends_with(".json") {
        "application/json; charset=utf-8"
    } else if path.ends_with(".svg") {
        "image/svg+xml"
    } else if path.ends_with(".png") {
        "image/png"
    } else {
        "application/octet-stream"
    }
}

impl<S> PrefixedIo<S> {
    fn new(prefix: Vec<u8>, inner: S) -> Self {
        Self { prefix, pos: 0, inner }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedIo<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.pos < self.prefix.len() {
            let n = (self.prefix.len() - self.pos).min(buf.remaining());
            buf.put_slice(&self.prefix[self.pos..self.pos + n]);
            self.pos += n;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedIo<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

async fn read_http_head(tcp: &mut TcpStream, timeout_dur: Duration, max_bytes: usize) -> Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 2048];
    let deadline = tokio::time::Instant::now() + timeout_dur;
    loop {
        if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.len() >= max_bytes {
            break;
        }
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            anyhow::bail!("HTTP header read timeout");
        }
        let n = tokio::time::timeout(rem, tcp.read(&mut tmp)).await??;
        if n == 0 {
            break;
        }
        let take = n.min(max_bytes - buf.len());
        buf.extend_from_slice(&tmp[..take]);
    }
    Ok(buf)
}

fn is_centrallink_ws_path(req_target: &str) -> bool {
    let raw_path = req_target.split('?').next().unwrap_or("");
    if raw_path.contains("..")
        || raw_path.contains('\\')
        || raw_path.bytes().any(|b| b < 0x20 || b == 0x7f)
    {
        return false;
    }
    let lower = raw_path.to_ascii_lowercase();
    if lower.contains("%2e") || lower.contains("%2f") || lower.contains("%5c") || lower.contains("%00") {
        return false;
    }
    raw_path == "/centrallinkws" || raw_path.starts_with("/centrallinkws/")
}

fn is_ws_upgrade_head(head: &[u8]) -> bool {
    let text = String::from_utf8_lossy(head);
    let mut lines = text.lines();
    let Some(req_line) = lines.next() else {
        return false;
    };
    let Some(req_target) = req_line.split_whitespace().nth(1) else {
        return false;
    };
    if !is_centrallink_ws_path(req_target) {
        return false;
    }
    lines.any(|line| {
        if let Some((k, v)) = line.split_once(':') {
            k.trim().eq_ignore_ascii_case("upgrade")
                && v.to_ascii_lowercase().contains("websocket")
        } else {
            false
        }
    })
}

/// Run Geek Web UI (`:18086`) supporting Secondary notice, Primary FDS proxy, and `/centrallinkws/` WS.
#[allow(clippy::too_many_arguments)]
pub async fn run_geek_ui_server(
    cfg: Arc<RwLock<NativeConfig>>,
    bus: Arc<MipsBus>,
    store: Arc<HubStore>,
    role_state: Arc<HubRoleState>,
    link_hub: Arc<UniHomeLinkHub>,
    mesh_cmd_bus: Arc<MeshCommandBus>,
    geek_state: Arc<GeekUiState>,
    cancel: CancellationToken,
) -> Result<()> {
    let port = cfg.read().unwrap_or_else(|e| e.into_inner()).ports.geek_ui;
    if port == 0 {
        cancel.cancelled().await;
        return Ok(());
    }
    let listener =
        TcpListener::bind(SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port))).await?;
    tracing::info!(port, cached = geek_state.cached_count.load(Ordering::Relaxed), "Geek Web UI listening");
    let conn_sem = Arc::new(tokio::sync::Semaphore::new(MAX_GEEK_CONNS));

    loop {
        tokio::select! {
            _ = cancel.cancelled() => break,
            accept_res = listener.accept() => {
                let (mut tcp, peer) = match accept_res {
                    Ok(pair) => pair,
                    Err(e) => {
                        tracing::warn!(error = %e, "Geek Web UI listener accept error; backing off");
                        tokio::time::sleep(Duration::from_millis(50)).await;
                        continue;
                    }
                };
                let Ok(permit) = Arc::clone(&conn_sem).try_acquire_owned() else {
                    tracing::warn!("Geek Web UI connection cap ({MAX_GEEK_CONNS}) reached; dropping connection");
                    drop(tcp);
                    continue;
                };
                let c = Arc::clone(&cfg);
                let b = Arc::clone(&bus);
                let st = Arc::clone(&store);
                let rs = Arc::clone(&role_state);
                let lh = Arc::clone(&link_hub);
                let mcb = Arc::clone(&mesh_cmd_bus);
                let gs = Arc::clone(&geek_state);
                let tok = cancel.child_token();
                tokio::spawn(async move {
                    let _permit = permit;
                    let Ok(hdr_buf) = read_http_head(&mut tcp, Duration::from_secs(5), 8192).await else {
                        return;
                    };
                    if hdr_buf.is_empty() {
                        return;
                    }
                    if is_ws_upgrade_head(&hdr_buf) {
                        let _ = handle_ws_connection(tcp, peer, hdr_buf, c, b, st, rs, lh, mcb, gs, tok).await;
                        return;
                    }
                    let io = TokioIo::new(PrefixedIo::new(hdr_buf, tcp));
                    let svc = service_fn(move |req| {
                        handle_geek_http(req, peer, port, Arc::clone(&c), Arc::clone(&rs), Arc::clone(&gs))
                    });
                    let conn = http1::Builder::new()
                        .timer(TokioTimer::new())
                        .header_read_timeout(Duration::from_secs(10))
                        .serve_connection(io, svc);
                    tokio::pin!(conn);
                    tokio::select! {
                        _ = tok.cancelled() => {
                            conn.as_mut().graceful_shutdown();
                            let _ = tokio::time::timeout(Duration::from_millis(500), conn).await;
                        }
                        _ = tokio::time::timeout(Duration::from_secs(120), &mut conn) => {}
                    }
                });
            }
        }
    }
    Ok(())
}

fn geek_resp(status: StatusCode, content_type: &str, body: impl Into<Bytes>, extra: &[(&str, &str)]) -> Response<Full<Bytes>> {
    let mut hdrs = Vec::with_capacity(1 + extra.len());
    hdrs.push(("x-mijia-geek-version", "2.0.0"));
    hdrs.extend_from_slice(extra);
    http_response(status, content_type, body, &hdrs)
}

mod part_1;
#[allow(unused_imports)]
use self::part_1::geek_same_origin_ok;
#[allow(unused_imports)]
use self::part_1::extract_query_param;
#[allow(unused_imports)]
use self::part_1::handle_geek_http;
#[allow(unused_imports)]
use self::part_1::handle_ws_connection;
#[allow(unused_imports)]
use self::part_1::ws_write_frame;
#[allow(unused_imports)]
use self::part_1::try_parse_ws_frame;
#[cfg(test)]
#[allow(unused_imports)]
use self::part_1::ws_read_frame;
#[cfg(test)]
#[allow(unused_imports)]
use self::part_1::parse_ws_headers;
#[cfg(test)]
#[allow(unused_imports)]
use self::part_1::is_trusted_ws_unix_socket;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod fuzz_tests;
