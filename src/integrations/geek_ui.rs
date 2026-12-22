//! Geek Web UI (:18086) Secondary notice, Primary FDS CDN proxy + RAM/Disk cache,
//! auto-login passcode injection (`/__xh_geek_passcode`), and `/centrallinkws/` WebSocket bridge.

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
struct CachedAsset {
    content_type: String,
    etag: String,
    body: Bytes,
    fetched_at: Instant,
}

#[derive(Default)]
struct RamAssetCache {
    total_bytes: usize,
    order: VecDeque<String>,
    entries: HashMap<String, CachedAsset>,
}

impl RamAssetCache {
    fn get(&self, path: &str) -> Option<CachedAsset> {
        self.entries.get(path).cloned()
    }

    fn insert(&mut self, path: String, asset: CachedAsset) {
        if asset.body.len() > MAX_RAM_CACHE_BYTES / 2 {
            return;
        }
        if let Some(old) = self.entries.remove(&path) {
            self.total_bytes = self.total_bytes.saturating_sub(old.body.len());
            self.order.retain(|k| k != &path);
        }
        while self.total_bytes + asset.body.len() > MAX_RAM_CACHE_BYTES
            || self.entries.len() >= MAX_RAM_CACHE_ENTRIES
        {
            let Some(evict_k) = self.order.pop_front() else {
                break;
            };
            if let Some(ev) = self.entries.remove(&evict_k) {
                self.total_bytes = self.total_bytes.saturating_sub(ev.body.len());
            }
        }
        self.total_bytes += asset.body.len();
        self.order.push_back(path.clone());
        self.entries.insert(path, asset);
    }
}

const MAX_GEEK_CONNS: usize = 64;
const MAX_HANDOFF_TOKENS: usize = 32;
const HANDOFF_TTL: Duration = Duration::from_secs(60);

/// Shared Geek Web UI runtime state (`passcode`, single-use handoff tokens, and RAM/Disk FDS asset cache).
pub struct GeekUiState {
    passcode: RwLock<String>,
    handoffs: RwLock<HashMap<String, Instant>>,
    disk_cache_dir: PathBuf,
    disk_index: std::sync::Mutex<HashMap<String, (usize, u64)>>,
    ram_cache: tokio::sync::Mutex<RamAssetCache>,
    ws_throttle: tokio::sync::Mutex<crate::integrations::LoginThrottle>,
    pub cached_count: AtomicUsize,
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
            disk_index: std::sync::Mutex::new(init_idx),
            ram_cache: tokio::sync::Mutex::new(RamAssetCache::default()),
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

        // O(1) in-memory quota accounting without per-write read_dir() filesystem scans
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
            return None;
        }
        let mut idx = self.disk_index.lock().unwrap_or_else(|e| e.into_inner());
        idx.insert(stem, (asset.body.len(), now_s));
        Some(idx.len())
    }

    pub async fn cache_put(self: &Arc<Self>, path: &str, ctype: &str, etag: &str, body: Vec<u8>) {
        let asset = CachedAsset {
            content_type: ctype.to_string(),
            etag: etag.to_string(),
            body: Bytes::from(body),
            fetched_at: Instant::now(),
        };
        let st = Arc::clone(self);
        let p = path.to_string();
        let a_c = asset.clone();
        if let Ok(Some(cnt)) = tokio::task::spawn_blocking(move || st.disk_put_sync(&p, &a_c)).await {
            self.cached_count.store(cnt, Ordering::Relaxed);
        }
        self.ram_cache.lock().await.insert(path.to_string(), asset);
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

fn sanitize_asset_path(raw: &str) -> Option<String> {
    if raw.contains("..") || raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return None;
    }
    let clean = raw.split('?').next().unwrap_or("/");
    if clean == "/" || clean.is_empty() {
        Some("/index.html".to_string())
    } else if clean.starts_with('/') {
        Some(clean.to_string())
    } else {
        Some(format!("/{clean}"))
    }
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

struct PrefixedIo<S> {
    prefix: Vec<u8>,
    pos: usize,
    inner: S,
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

fn is_ws_upgrade_head(head: &[u8]) -> bool {
    let text = String::from_utf8_lossy(head);
    text.lines().any(|line| {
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

fn geek_same_origin_ok(headers: &hyper::HeaderMap, listen_port: u16) -> bool {
    let raw = headers
        .get(hyper::header::ORIGIN)
        .or_else(|| headers.get(hyper::header::REFERER))
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .unwrap_or("");
    if raw.is_empty() {
        return true;
    }
    if raw.eq_ignore_ascii_case("null") {
        return false;
    }
    let Some(rest) = raw
        .strip_prefix("http://")
        .or_else(|| raw.strip_prefix("https://"))
    else {
        return false;
    };
    let is_https = raw.starts_with("https://");
    let authority = rest.split('/').next().unwrap_or("");
    let (host, port_opt) = if let Some(after) = authority.strip_prefix('[') {
        let Some((h, tail)) = after.split_once(']') else {
            return false;
        };
        let p = tail.strip_prefix(':').and_then(|s| s.parse::<u16>().ok());
        (h, p)
    } else if let Some((h, p_str)) = authority.rsplit_once(':') {
        let Ok(p) = p_str.parse::<u16>() else {
            return false;
        };
        (h, Some(p))
    } else {
        (authority, None)
    };
    let effective = port_opt.unwrap_or(if is_https { 443 } else { 80 });
    if let Some(host_hdr) = headers.get(hyper::header::HOST).and_then(|v| v.to_str().ok()) {
        if authority.eq_ignore_ascii_case(host_hdr.trim()) {
            return true;
        }
    }
    let hl = host.to_ascii_lowercase();
    matches!(hl.as_str(), "127.0.0.1" | "localhost" | "::1") && effective == listen_port
}

fn extract_query_param<'a>(query: &'a str, name: &str) -> Option<&'a str> {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == name && !v.is_empty() {
                return Some(v);
            }
        }
    }
    None
}

async fn handle_geek_http(
    req: Request<Incoming>,
    peer: SocketAddr,
    listen_port: u16,
    cfg: Arc<RwLock<NativeConfig>>,
    role_state: Arc<HubRoleState>,
    geek_state: Arc<GeekUiState>,
) -> std::result::Result<Response<Full<Bytes>>, hyper::Error> {
    if !matches!(*req.method(), Method::GET | Method::HEAD) {
        return Ok(geek_resp(
            StatusCode::METHOD_NOT_ALLOWED,
            "text/plain; charset=utf-8",
            Bytes::from_static(b"method not allowed"),
            &[],
        ));
    }

    if role_state.get() != ROLE_PRIMARY {
        return Ok(geek_resp(
            StatusCode::OK,
            "text/html; charset=utf-8",
            Bytes::from_static(GEEK_SECONDARY_HTML.as_bytes()),
            &[],
        ));
    }

    let req_path = req.uri().path();
    let req_query = req.uri().query().unwrap_or("");
    let wants_gzip = req
        .headers()
        .get("accept-encoding")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_ascii_lowercase().contains("gzip"))
        .unwrap_or(false);

    if req_path == "/__xh_geek_passcode" {
        if !geek_same_origin_ok(req.headers(), listen_port) {
            return Ok(geek_resp(
                StatusCode::FORBIDDEN,
                "application/json; charset=utf-8",
                Bytes::from_static(br#"{"code":403,"error":"cross-origin request rejected"}"#),
                &[("cache-control", "no-store")],
            ));
        }
        let handoff_tok = req
            .headers()
            .get("x-xh-geek-handoff")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| extract_query_param(req_query, "handoff"));
        let valid_handoff = handoff_tok.is_some_and(|t| geek_state.consume_handoff(t));
        if !valid_handoff && !peer.ip().to_canonical().is_loopback() {
            return Ok(geek_resp(
                StatusCode::UNAUTHORIZED,
                "application/json; charset=utf-8",
                Bytes::from_static(br#"{"code":401,"error":"authenticated handoff token required"}"#),
                &[("cache-control", "no-store")],
            ));
        }
        let (data_dir, lan_ip, geek_port) = {
            let g = cfg.read().unwrap_or_else(|e| e.into_inner());
            (
                g.core.data_dir.clone(),
                g.effective_lan_ip().to_string(),
                g.ports.geek_ui,
            )
        };
        if !valid_handoff {
            let auto_on = tokio::task::spawn_blocking(move || geek_auto_login_enabled(&data_dir))
                .await
                .unwrap_or(false);
            if !auto_on {
                return Ok(geek_resp(
                    StatusCode::FORBIDDEN,
                    "application/json; charset=utf-8",
                    Bytes::from_static(br#"{"code":403,"error":"geek auto login disabled"}"#),
                    &[("cache-control", "no-store")],
                ));
            }
        }
        let body = serde_json::to_vec(&json!({
            "code": 0,
            "passcode": geek_state.passcode(),
            "url": format!("http://{lan_ip}:{geek_port}/"),
        }))
        .unwrap_or_default();
        return Ok(geek_resp(
            StatusCode::OK,
            "application/json; charset=utf-8",
            body,
            &[("cache-control", "no-store")],
        ));
    }

    let (data_dir, offline) = {
        let g = cfg.read().unwrap_or_else(|e| e.into_inner());
        (g.core.data_dir.clone(), g.offline_barrier())
    };

    let Some(asset_path) = sanitize_asset_path(req_path) else {
        return Ok(geek_resp(
            StatusCode::BAD_REQUEST,
            "text/plain; charset=utf-8",
            Bytes::from_static(b"invalid path"),
            &[],
        ));
    };

    let mut chosen = geek_state.lookup_cache(&asset_path).await;
    let is_fresh = chosen
        .as_ref()
        .is_some_and(|c| c.fetched_at.elapsed() < FDS_ASSET_TTL);

    if !offline && !is_fresh {
        let upstream_url = format!("https://{UPSTREAM_HOST}{UPSTREAM_PREFIX}{asset_path}");
        let mut hdrs = vec![("User-Agent".into(), "XiaomiHub-Native/0.9.0".into())];
        if let Some(ref c) = chosen {
            if !c.etag.is_empty() {
                hdrs.push(("If-None-Match".into(), c.etag.clone()));
            }
        }
        let fetch_res = tokio::task::spawn_blocking(move || {
            send_http_sync(HttpRequest {
                method: "GET",
                url: &upstream_url,
                headers: hdrs,
                timeout: Duration::from_secs(10),
                max_body: MAX_SINGLE_ASSET_BYTES,
                allow_hosts: Some(&[UPSTREAM_HOST]),
                follow_redirects: 0,
                ..Default::default()
            })
        })
        .await;
        if let Ok(Ok(resp)) = fetch_res {
            if resp.status == 200 {
                let ctype = resp
                    .header("content-type")
                    .filter(|s| HeaderValue::from_str(s).is_ok())
                    .unwrap_or_else(|| guess_content_type(&asset_path))
                    .to_string();
                let etag = resp.header("etag").unwrap_or("").to_string();
                geek_state
                    .cache_put(&asset_path, &ctype, &etag, resp.body.clone())
                    .await;
                chosen = Some(CachedAsset {
                    content_type: ctype,
                    etag,
                    body: Bytes::from(resp.body),
                    fetched_at: Instant::now(),
                });
            } else if resp.status == 304 {
                if let Some(ref mut c) = chosen {
                    geek_state.touch_revalidated(&asset_path, c).await;
                }
            }
        }
    }

    let asset = chosen.unwrap_or_else(|| CachedAsset {
        content_type: "text/html; charset=utf-8".into(),
        etag: String::new(),
        body: Bytes::from_static(PRIMARY_OFFLINE_HTML.as_bytes()),
        fetched_at: Instant::now(),
    });

    let is_html = asset.content_type.to_ascii_lowercase().starts_with("text/html");
    let final_body = if is_html {
        let dd = data_dir.clone();
        let auto_on = tokio::task::spawn_blocking(move || geek_auto_login_enabled(&dd))
            .await
            .unwrap_or(false);
        if auto_on {
            Bytes::from(inject_auto_login(&asset.body))
        } else {
            asset.body
        }
    } else {
        asset.body
    };

    let ctype_hdr = HeaderValue::from_str(&asset.content_type)
        .unwrap_or_else(|_| HeaderValue::from_static(guess_content_type(&asset_path)));
    let mut builder = Response::builder()
        .status(StatusCode::OK)
        .header("content-type", ctype_hdr)
        .header("x-mijia-geek-version", "2.0.0")
        .header("cache-control", "no-store");

    let wire_bytes = if *req.method() == Method::HEAD {
        Bytes::new()
    } else if wants_gzip && final_body.len() > 256 {
        let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
        if enc.write_all(&final_body).is_ok() {
            if let Ok(gz) = enc.finish() {
                builder = builder.header("content-encoding", "gzip");
                Bytes::from(gz)
            } else {
                final_body
            }
        } else {
            final_body
        }
    } else {
        final_body
    };

    Ok(builder
        .body(Full::new(wire_bytes))
        .unwrap_or_else(|_| Response::new(Full::new(Bytes::new()))))
}

// ---------------------------------------------------------------------------
// Minimal Pure-Rust RFC 6455 WebSocket Handler (`/centrallinkws/`)
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
async fn handle_ws_connection(
    mut tcp: TcpStream,
    peer: SocketAddr,
    hdr_buf: Vec<u8>,
    cfg: Arc<RwLock<NativeConfig>>,
    bus: Arc<MipsBus>,
    store: Arc<HubStore>,
    role_state: Arc<HubRoleState>,
    link_hub: Arc<UniHomeLinkHub>,
    mesh_cmd_bus: Arc<MeshCommandBus>,
    geek_state: Arc<GeekUiState>,
    cancel: CancellationToken,
) -> Result<()> {
    let data_dir = cfg.read().unwrap_or_else(|e| e.into_inner()).core.data_dir.clone();

    // Proxy to local UNIX socket if native Xiaomi geek backend exists
    let sock_candidates = [
        data_dir.join("local/centrallinkws.sock"),
        PathBuf::from("/tmp/centrallinkws.sock"),
    ];
    for sp in sock_candidates {
        if sp.exists() {
            if let Ok(Ok(mut unix)) = tokio::time::timeout(Duration::from_secs(5), UnixStream::connect(&sp)).await {
                if tokio::time::timeout(Duration::from_secs(5), unix.write_all(&hdr_buf)).await.is_ok() {
                    tokio::select! {
                        _ = cancel.cancelled() => {}
                        _ = tokio::time::timeout(Duration::from_secs(600), copy_bidirectional(&mut tcp, &mut unix)) => {}
                    }
                }
                return Ok(());
            }
        }
    }

    let head_end = hdr_buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| p + 4)
        .unwrap_or(hdr_buf.len());
    let req_head = String::from_utf8_lossy(&hdr_buf[..head_end]);

    let ws_key = req_head
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.trim().eq_ignore_ascii_case("sec-websocket-key").then(|| v.trim())
        })
        .unwrap_or("");
    if ws_key.is_empty() {
        return Ok(());
    }

    let mut sha1 = Sha1::new();
    sha1.update(ws_key.as_bytes());
    sha1.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    let accept = base64::engine::general_purpose::STANDARD.encode(sha1.finalize());
    let resp = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
    );
    tokio::time::timeout(Duration::from_secs(5), tcp.write_all(resp.as_bytes())).await??;

    let dd_auth = data_dir.clone();
    let auto_on = tokio::task::spawn_blocking(move || geek_auto_login_enabled(&dd_auth))
        .await
        .unwrap_or(false);
    let mut authed = role_state.get() == ROLE_PRIMARY && auto_on;
    let expected_code = geek_state.passcode();
    let mut bus_rx = authed.then(|| bus.subscribe("local/appMsg/#"));

    let hello_msg = json!({
        "type": "welcome",
        "role": role_state.role_name(),
        "auth_required": !authed,
        "devices": link_hub.device_count(),
    })
    .to_string();
    ws_write_frame(&mut tcp, 0x1, hello_msg.as_bytes()).await?;

    let mut rx_buf = BytesMut::with_capacity(4096);
    if head_end < hdr_buf.len() {
        rx_buf.extend_from_slice(&hdr_buf[head_end..]);
    }
    let auth_deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    let mut last_rx = tokio::time::Instant::now();

    loop {
        while let Some((opcode, payload)) = try_parse_ws_frame(&mut rx_buf)? {
            match opcode {
                0x8 => {
                    let _ = ws_write_frame(&mut tcp, 0x8, &[]).await;
                    return Ok(());
                }
                0x9 => ws_write_frame(&mut tcp, 0xA, &payload).await?,
                0x1 | 0x2 => {
                    if let Ok(req_v) = serde_json::from_slice::<Value>(&payload) {
                        let cmd = req_v.get("type").or_else(|| req_v.get("method")).and_then(|x| x.as_str()).unwrap_or("");
                        if !authed && cmd == "auth" {
                            let given = req_v.get("passcode").and_then(|x| x.as_str()).unwrap_or("");
                            let peer_ip = peer.ip();
                            let mut thr = geek_state.ws_throttle.lock().await;
                            if thr.check(peer_ip) {
                                drop(thr);
                                ws_write_frame(&mut tcp, 0x1, br#"{"type":"auth","code":429,"error":"too many failed attempts"}"#).await?;
                            } else if !expected_code.is_empty() && mesh_core::crypto::ct_eq(given.as_bytes(), expected_code.as_bytes()) {
                                thr.reset(peer_ip);
                                drop(thr);
                                authed = true;
                                if bus_rx.is_none() {
                                    bus_rx = Some(bus.subscribe("local/appMsg/#"));
                                }
                                ws_write_frame(&mut tcp, 0x1, br#"{"type":"auth","code":0}"#).await?;
                            } else {
                                thr.record_fail(peer_ip);
                                drop(thr);
                                ws_write_frame(&mut tcp, 0x1, br#"{"type":"auth","code":401}"#).await?;
                            }
                        } else if !authed {
                            ws_write_frame(&mut tcp, 0x1, br#"{"code":401,"error":"passcode required"}"#).await?;
                        } else if matches!(cmd, "list_devices" | "devices") {
                            let devs = link_hub.snapshot_devices_json();
                            let out = json!({"type":"devices","devices":devs}).to_string();
                            ws_write_frame(&mut tcp, 0x1, out.as_bytes()).await?;
                        } else if cmd == "list_automations" {
                            let st_c = Arc::clone(&store);
                            let rules = tokio::task::spawn_blocking(move || st_c.hot_dump("automation").unwrap_or_default())
                                .await
                                .unwrap_or_default();
                            let out = json!({"type":"automations","count":rules.len()}).to_string();
                            ws_write_frame(&mut tcp, 0x1, out.as_bytes()).await?;
                        } else if cmd == "set_property" {
                            let did = req_v.get("did").and_then(|x| x.as_str()).unwrap_or("").to_string();
                            let siid = req_v.get("siid").and_then(|x| x.as_u64()).unwrap_or(2) as u8;
                            let piid = req_v.get("piid").and_then(|x| x.as_u64()).unwrap_or(1) as u8;
                            let value = req_v.get("value").cloned().unwrap_or(Value::Null);
                            let ok = mesh_cmd_bus.dispatch(MeshOp::Set { did, siid, piid, value, ack: true }).await.is_ok();
                            let out = json!({"type":"set_result","code": if ok {0} else {-4001}}).to_string();
                            ws_write_frame(&mut tcp, 0x1, out.as_bytes()).await?;
                        }
                    }
                }
                _ => {}
            }
        }
        if rx_buf.is_empty() && rx_buf.capacity() > 16384 {
            rx_buf = BytesMut::with_capacity(4096);
        }

        let idle_deadline = if authed {
            last_rx + Duration::from_secs(300)
        } else {
            auth_deadline
        };
        tokio::select! {
            _ = cancel.cancelled() => {
                let _ = ws_write_frame(&mut tcp, 0x8, &[]).await;
                break;
            }
            _ = tokio::time::sleep_until(idle_deadline) => {
                tracing::debug!(authed, "Geek WS auth/idle timeout");
                let _ = ws_write_frame(&mut tcp, 0x8, &[]).await;
                break;
            }
            Some(msg) = async {
                match bus_rx.as_mut() {
                    Some(rx) => rx.recv().await,
                    None => std::future::pending().await,
                }
            } => {
                if authed {
                    if let Ok(ev_bytes) = serde_json::to_vec(&json!({"type": "event", "topic": &*msg.topic, "data": String::from_utf8_lossy(&msg.payload)})) {
                        ws_write_frame(&mut tcp, 0x1, &ev_bytes).await?;
                    }
                }
            }
            r = tcp.read_buf(&mut rx_buf) => {
                let n = r?;
                if n == 0 {
                    break;
                }
                last_rx = tokio::time::Instant::now();
                if rx_buf.len() > MAX_WS_FRAME_BYTES + 16 {
                    anyhow::bail!("WebSocket rx buffer exceeded 1 MiB bound");
                }
            }
        }
    }
    Ok(())
}

async fn ws_write_frame(tcp: &mut TcpStream, opcode: u8, payload: &[u8]) -> Result<()> {
    let mut hdr = [0u8; 10];
    hdr[0] = 0x80 | (opcode & 0x0F);
    let hdr_len = if payload.len() < 126 {
        hdr[1] = payload.len() as u8;
        2
    } else if payload.len() <= u16::MAX as usize {
        hdr[1] = 126;
        hdr[2..4].copy_from_slice(&(payload.len() as u16).to_be_bytes());
        4
    } else {
        hdr[1] = 127;
        hdr[2..10].copy_from_slice(&(payload.len() as u64).to_be_bytes());
        10
    };
    tokio::time::timeout(Duration::from_secs(5), async {
        tcp.write_all(&hdr[..hdr_len]).await?;
        if !payload.is_empty() {
            tcp.write_all(payload).await?;
        }
        Ok::<(), std::io::Error>(())
    })
    .await
    .map_err(|_| anyhow::anyhow!("Geek WS write timeout"))??;
    Ok(())
}

fn try_parse_ws_frame(buf: &mut BytesMut) -> Result<Option<(u8, Vec<u8>)>> {
    if buf.len() < 2 {
        return Ok(None);
    }
    let b0 = buf[0];
    let b1 = buf[1];
    let opcode = b0 & 0x0F;
    let masked = (b1 & 0x80) != 0;
    let len0 = (b1 & 0x7F) as usize;
    let mut off = 2usize;

    let len: usize = if len0 < 126 {
        len0
    } else if len0 == 126 {
        if buf.len() < off + 2 {
            return Ok(None);
        }
        let v = u16::from_be_bytes([buf[off], buf[off + 1]]) as usize;
        off += 2;
        v
    } else {
        if buf.len() < off + 8 {
            return Ok(None);
        }
        let v64 = u64::from_be_bytes([
            buf[off],
            buf[off + 1],
            buf[off + 2],
            buf[off + 3],
            buf[off + 4],
            buf[off + 5],
            buf[off + 6],
            buf[off + 7],
        ]);
        off += 8;
        if v64 > MAX_WS_FRAME_BYTES as u64 {
            anyhow::bail!("WebSocket frame length {v64} exceeds {MAX_WS_FRAME_BYTES}");
        }
        v64 as usize
    };
    if len > MAX_WS_FRAME_BYTES {
        anyhow::bail!("WebSocket frame length {len} exceeds {MAX_WS_FRAME_BYTES}");
    }

    let mask_len = if masked { 4 } else { 0 };
    let total = off + mask_len + len;
    if buf.len() < total {
        return Ok(None);
    }

    let mut mask = [0u8; 4];
    if masked {
        mask.copy_from_slice(&buf[off..off + 4]);
    }
    let mut payload = buf[off + mask_len..total].to_vec();
    if masked {
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= mask[i % 4];
        }
    }
    let _ = buf.split_to(total);
    Ok(Some((opcode, payload)))
}

#[cfg(test)]
async fn ws_read_frame(tcp: &mut TcpStream) -> Result<Option<(u8, Vec<u8>)>> {
    let mut buf = BytesMut::with_capacity(256);
    loop {
        if let Some(frame) = try_parse_ws_frame(&mut buf)? {
            return Ok(Some(frame));
        }
        if tcp.read_buf(&mut buf).await? == 0 {
            return Ok(None);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http_client::send_http;
    use crate::secondary::ROLE_SECONDARY;

    #[tokio::test]
    async fn geek_ui_passcode_cache_injection_and_websocket_roundtrip() {
        let root = std::env::temp_dir().join(format!("xh_geek_{}", std::process::id()));
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        drop(l);

        let mut cfg = NativeConfig::default();
        cfg.core.data_dir = root.clone();
        cfg.core.offline_floor = true;
        cfg.ports.geek_ui = port;
        let cfg_rw = Arc::new(RwLock::new(cfg));
        let bus = Arc::new(MipsBus::new());
        let store = Arc::new(HubStore::open(&root).unwrap());
        let role = Arc::new(HubRoleState::new(ROLE_PRIMARY));
        let link_hub = UniHomeLinkHub::new();
        let mesh_bus = MeshCommandBus::new();
        let geek_state = GeekUiState::new(&root);
        let tok = CancellationToken::new();

        geek_state
            .cache_put("/index.html", "text/html; charset=utf-8", "\"e1\"", b"<html><body><h1>CachedGeek</h1></body></html>".to_vec())
            .await;
        assert_eq!(geek_state.cached_count.load(Ordering::Relaxed), 1);

        let h = tokio::spawn({
            let c = Arc::clone(&cfg_rw);
            let b = Arc::clone(&bus);
            let s = Arc::clone(&store);
            let r = Arc::clone(&role);
            let lh = Arc::clone(&link_hub);
            let mb = Arc::clone(&mesh_bus);
            let gs = Arc::clone(&geek_state);
            let t = tok.clone();
            async move {
                let _ = run_geek_ui_server(c, b, s, r, lh, mb, gs, t).await;
            }
        });
        tokio::time::sleep(Duration::from_millis(120)).await;

        // 1. Disabled auto-login -> /__xh_geek_passcode returns 403
        let r403 = send_http(HttpRequest {
            url: &format!("http://127.0.0.1:{port}/__xh_geek_passcode"),
            ..Default::default()
        })
        .await
        .unwrap();
        assert_eq!(r403.status, 403);

        // 2. Enable geek_auto_login -> 200 passcode + injected <script> in cached HTML
        atomic_write_bytes(
            &root.join("local/ble-gateway.json"),
            br#"{"geek_auto_login":true}"#,
            0o600,
        )
        .unwrap();
        let r200 = send_http(HttpRequest {
            url: &format!("http://127.0.0.1:{port}/__xh_geek_passcode"),
            ..Default::default()
        })
        .await
        .unwrap();
        assert_eq!(r200.status, 200);
        let pv: Value = serde_json::from_slice(&r200.body).unwrap();
        assert_eq!(pv["passcode"], geek_state.passcode());

        let rhtml = send_http(HttpRequest {
            url: &format!("http://127.0.0.1:{port}/"),
            ..Default::default()
        })
        .await
        .unwrap();
        assert_eq!(rhtml.status, 200);
        assert_eq!(rhtml.header("x-mijia-geek-version"), Some("2.0.0"));
        let txt = String::from_utf8_lossy(&rhtml.body);
        assert!(txt.contains("CachedGeek"));
        assert!(txt.contains("__xh_geek_passcode"));

        // 3. RFC 6455 /centrallinkws/ WebSocket handshake + list_devices exchange
        let mut ws = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let ws_req = format!(
            "GET /centrallinkws/ HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
        );
        ws.write_all(ws_req.as_bytes()).await.unwrap();
        let mut buf = [0u8; 512];
        let n = ws.read(&mut buf).await.unwrap();
        assert!(String::from_utf8_lossy(&buf[..n]).contains("101 Switching Protocols"));

        // Send masked client text frame {"type":"list_devices"}
        let msg = br#"{"type":"list_devices"}"#;
        let mask = [0x12u8, 0x34, 0x56, 0x78];
        let mut cframe = vec![0x81, 0x80 | (msg.len() as u8)];
        cframe.extend_from_slice(&mask);
        for (i, b) in msg.iter().enumerate() {
            cframe.push(b ^ mask[i % 4]);
        }
        ws.write_all(&cframe).await.unwrap();
        let mut got_devs = false;
        for _ in 0..4 {
            if let Ok(Some((_, pl))) = ws_read_frame(&mut ws).await {
                if String::from_utf8_lossy(&pl).contains("devices") {
                    got_devs = true;
                    break;
                }
            }
        }
        assert!(got_devs);

        // 4. Secondary role serves notice HTML
        role.set(ROLE_SECONDARY);
        let rsec = send_http(HttpRequest {
            url: &format!("http://127.0.0.1:{port}/"),
            ..Default::default()
        })
        .await
        .unwrap();
        assert!(String::from_utf8_lossy(&rsec.body).contains("18088/identity"));

        tok.cancel();
        let _ = h.await;
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn ws_frame_parser_rejects_oversized_and_survives_split_with_bus_events() {
        // 1. Oversized 64-bit length frame (> 1 MiB) must be rejected instead of clamped.
        let mut bad = BytesMut::from(&[0x81u8, 0x7F][..]);
        bad.extend_from_slice(&(2u64 * 1024 * 1024).to_be_bytes());
        assert!(try_parse_ws_frame(&mut bad).is_err());

        // 2. Fragmented Upgrade HTTP head + split WS frame interleaved with MipsBus broadcast
        let root = std::env::temp_dir().join(format!("xh_geek_ws_cs_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        drop(l);

        let mut cfg = NativeConfig::default();
        cfg.core.data_dir = root.clone();
        cfg.core.offline_floor = true;
        cfg.ports.geek_ui = port;
        atomic_write_bytes(&root.join("local/ble-gateway.json"), br#"{"geek_auto_login":true}"#, 0o600).unwrap();

        let cfg_rw = Arc::new(RwLock::new(cfg));
        let bus = Arc::new(MipsBus::new());
        let store = Arc::new(HubStore::open(&root).unwrap());
        let role = Arc::new(HubRoleState::new(ROLE_PRIMARY));
        let link_hub = UniHomeLinkHub::new();
        let mesh_bus = MeshCommandBus::new();
        let geek_state = GeekUiState::new(&root);
        // Seed cache with invalid header value Content-Type to verify no panic on HeaderValue::from_str.
        geek_state.cache_put("/bad.js", "bad\r\nctype", "\"e2\"", b"console.log(1);".to_vec()).await;

        let tok = CancellationToken::new();
        let h = tokio::spawn({
            let c = Arc::clone(&cfg_rw);
            let b = Arc::clone(&bus);
            let s = Arc::clone(&store);
            let r = Arc::clone(&role);
            let lh = Arc::clone(&link_hub);
            let mb = Arc::clone(&mesh_bus);
            let gs = Arc::clone(&geek_state);
            let t = tok.clone();
            async move { let _ = run_geek_ui_server(c, b, s, r, lh, mb, gs, t).await; }
        });
        tokio::time::sleep(Duration::from_millis(80)).await;

        let r_bad_hdr = send_http(HttpRequest {
            url: &format!("http://127.0.0.1:{port}/bad.js"),
            ..Default::default()
        }).await.unwrap();
        assert_eq!(r_bad_hdr.status, 200);
        assert_eq!(r_bad_hdr.header("content-type"), Some("application/javascript; charset=utf-8"));

        let mut ws = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        ws.write_all(format!("GET /centrallinkws/ HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n").as_bytes()).await.unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        ws.write_all(b"Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n").await.unwrap();
        let mut tmp = [0u8; 512];
        let n = ws.read(&mut tmp).await.unwrap();
        assert!(String::from_utf8_lossy(&tmp[..n]).contains("101 Switching Protocols"));
        // Drain welcome frame
        let _ = ws_read_frame(&mut ws).await;

        // Send first half of a masked WS frame, trigger bus event while server select! wakes, then send second half.
        let msg = br#"{"type":"list_devices"}"#;
        let mask = [0x11u8, 0x22, 0x33, 0x44];
        let mut cframe = vec![0x81, 0x80 | (msg.len() as u8)];
        cframe.extend_from_slice(&mask);
        for (i, b) in msg.iter().enumerate() {
            cframe.push(b ^ mask[i % 4]);
        }
        let mid = cframe.len() / 2;
        ws.write_all(&cframe[..mid]).await.unwrap();
        tokio::time::sleep(Duration::from_millis(20)).await;
        bus.publish("local/appMsg/notify/iot/d1", br#"{"did":"d1"}"#.to_vec());
        tokio::time::sleep(Duration::from_millis(20)).await;
        ws.write_all(&cframe[mid..]).await.unwrap();

        let mut saw_event = false;
        let mut saw_devs = false;
        for _ in 0..6 {
            if let Ok(Some((_, pl))) = tokio::time::timeout(Duration::from_secs(2), ws_read_frame(&mut ws)).await.unwrap() {
                let s = String::from_utf8_lossy(&pl);
                if s.contains("\"event\"") { saw_event = true; }
                if s.contains("\"devices\"") { saw_devs = true; }
                if saw_event && saw_devs { break; }
            }
        }
        assert!(saw_event && saw_devs, "split WS frame corrupted after bus wakeup: event={saw_event} devs={saw_devs}");

        tok.cancel();
        let _ = h.await;
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn ws_requires_auth_before_bus_subscription_and_locks_out_brute_force() {
        let root = std::env::temp_dir().join(format!("xh_geek_ws_lock_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        drop(l);

        let mut cfg = NativeConfig::default();
        cfg.core.data_dir = root.clone();
        cfg.core.offline_floor = true;
        cfg.ports.geek_ui = port;
        let cfg_rw = Arc::new(RwLock::new(cfg));
        let bus = Arc::new(MipsBus::new());
        let store = Arc::new(HubStore::open(&root).unwrap());
        let role = Arc::new(HubRoleState::new(ROLE_PRIMARY));
        let link_hub = UniHomeLinkHub::new();
        let mesh_bus = MeshCommandBus::new();
        let geek_state = GeekUiState::new(&root);
        let tok = CancellationToken::new();
        let h = tokio::spawn({
            let c = Arc::clone(&cfg_rw);
            let b = Arc::clone(&bus);
            let s = Arc::clone(&store);
            let r = Arc::clone(&role);
            let lh = Arc::clone(&link_hub);
            let mb = Arc::clone(&mesh_bus);
            let gs = Arc::clone(&geek_state);
            let t = tok.clone();
            async move { let _ = run_geek_ui_server(c, b, s, r, lh, mb, gs, t).await; }
        });
        tokio::time::sleep(Duration::from_millis(80)).await;

        let mut ws = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        ws.write_all(format!("GET /centrallinkws/ HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n").as_bytes()).await.unwrap();
        let mut tmp = [0u8; 512];
        let _ = ws.read(&mut tmp).await.unwrap();
        let _ = ws_read_frame(&mut ws).await; // welcome

        // Before auth, WS must NOT have subscribed to local/appMsg/#
        assert!(!bus.has_subscribers("local/appMsg/notify/iot/d1"));

        let send_masked = |ws_msg: &[u8]| {
            let mask = [0x11u8, 0x22, 0x33, 0x44];
            let mut f = vec![0x81, 0x80 | (ws_msg.len() as u8)];
            f.extend_from_slice(&mask);
            for (i, b) in ws_msg.iter().enumerate() {
                f.push(b ^ mask[i % 4]);
            }
            f
        };

        for _ in 0..5 {
            ws.write_all(&send_masked(br#"{"type":"auth","passcode":"000000"}"#)).await.unwrap();
            let (_, pl) = ws_read_frame(&mut ws).await.unwrap().unwrap();
            assert!(String::from_utf8_lossy(&pl).contains("401"));
        }
        // 6th attempt even with real passcode is locked out (429)
        let real = format!(r#"{{"type":"auth","passcode":"{}"}}"#, geek_state.passcode());
        ws.write_all(&send_masked(real.as_bytes())).await.unwrap();
        let (_, pl) = ws_read_frame(&mut ws).await.unwrap().unwrap();
        assert!(String::from_utf8_lossy(&pl).contains("429"));

        tok.cancel();
        let _ = h.await;
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn geek_passcode_blocks_cross_origin_and_uses_single_use_handoff() {
        let root = std::env::temp_dir().join(format!("xh_geek_lan05_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        drop(l);

        let mut cfg = NativeConfig::default();
        cfg.core.data_dir = root.clone();
        cfg.core.offline_floor = true;
        cfg.ports.geek_ui = port;
        atomic_write_bytes(&root.join("local/ble-gateway.json"), br#"{"geek_auto_login":true}"#, 0o600).unwrap();

        let cfg_rw = Arc::new(RwLock::new(cfg));
        let bus = Arc::new(MipsBus::new());
        let store = Arc::new(HubStore::open(&root).unwrap());
        let role = Arc::new(HubRoleState::new(ROLE_PRIMARY));
        let link_hub = UniHomeLinkHub::new();
        let mesh_bus = MeshCommandBus::new();
        let geek_state = GeekUiState::new(&root);

        // Single-use handoff token verification
        let htok = geek_state.issue_handoff();
        assert!(geek_state.consume_handoff(&htok));
        assert!(!geek_state.consume_handoff(&htok), "handoff token must be single-use");

        let tok = CancellationToken::new();
        let h = tokio::spawn({
            let c = Arc::clone(&cfg_rw);
            let b = Arc::clone(&bus);
            let s = Arc::clone(&store);
            let r = Arc::clone(&role);
            let lh = Arc::clone(&link_hub);
            let mb = Arc::clone(&mesh_bus);
            let gs = Arc::clone(&geek_state);
            let t = tok.clone();
            async move { let _ = run_geek_ui_server(c, b, s, r, lh, mb, gs, t).await; }
        });
        tokio::time::sleep(Duration::from_millis(80)).await;

        // Cross-origin request to /__xh_geek_passcode must be rejected with 403
        let r_cross = send_http(HttpRequest {
            url: &format!("http://127.0.0.1:{port}/__xh_geek_passcode"),
            headers: vec![("Origin".into(), "https://evil.example".into())],
            ..Default::default()
        })
        .await
        .unwrap();
        assert_eq!(r_cross.status, 403);

        // Same-origin header with single-use handoff works once
        let htok2 = geek_state.issue_handoff();
        let r_ok = send_http(HttpRequest {
            url: &format!("http://127.0.0.1:{port}/__xh_geek_passcode"),
            headers: vec![("X-XH-Geek-Handoff".into(), htok2.clone())],
            ..Default::default()
        })
        .await
        .unwrap();
        assert_eq!(r_ok.status, 200);
        // Same-origin check passes for matching Host
        let mut hdrs = hyper::HeaderMap::new();
        hdrs.insert(hyper::header::HOST, HeaderValue::from_str(&format!("192.168.1.10:{port}")).unwrap());
        hdrs.insert(hyper::header::ORIGIN, HeaderValue::from_str(&format!("http://192.168.1.10:{port}")).unwrap());
        assert!(geek_same_origin_ok(&hdrs, port));
        hdrs.insert(hyper::header::ORIGIN, HeaderValue::from_static("https://evil.example"));
        assert!(!geek_same_origin_ok(&hdrs, port));

        tok.cancel();
        let _ = h.await;
        let _ = std::fs::remove_dir_all(&root);
    }
}
