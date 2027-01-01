//! Geek Web UI (:18086) Secondary notice, Primary FDS CDN proxy + RAM/Disk cache,
//! auto-login passcode injection (`/__xh_geek_passcode`), and `/centrallinkws/` WebSocket bridge
//! (official ECJPAKE central-link protocol in [`central_link`], legacy JSON protocol inline).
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
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream, UnixStream};
use tokio_util::sync::CancellationToken;

const MAX_RAM_CACHE_BYTES: usize = 512 * 1024;
const MAX_RAM_CACHE_ENTRIES: usize = 256;
const MAX_DISK_CACHE_BYTES: usize = 8 * 1024 * 1024;
const MAX_SINGLE_ASSET_BYTES: usize = 2 * 1024 * 1024;
const MAX_WS_FRAME_BYTES: usize = 1024 * 1024;
/// Largest reassembled message: a 4 MiB compressed graph plus cipher/compression framing.
const MAX_WS_MESSAGE_BYTES: usize = crate::primary::automation::MAX_JSONZ_BYTES + 1024;
/// How long a new `/centrallinkws/` socket waits for the official client's first binary frame.
const CENTRAL_LINK_SNIFF: Duration = Duration::from_millis(1500);
/// Sniff window for upgrades without `Origin` (non-browser clients).
const CENTRAL_LINK_SNIFF_NO_ORIGIN: Duration = Duration::from_millis(300);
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

const HANDOFF_STRIP_SNIPPET: &str = r#"<script>(function(){try{var sp=new URLSearchParams(location.search);var t=sp.get("xh_handoff")||"";if(t){window.__xhGeekHandoff=t;if(history.replaceState){sp.delete("xh_handoff");var q=sp.toString();history.replaceState(null,"",location.pathname+(q?"?"+q:"")+location.hash);}}}catch(_){}})();</script>"#;

const AUTO_LOGIN_SNIPPET: &str = r#"<script>(function(){if(window.__xhGeekAutoLogin)return;window.__xhGeekAutoLogin=1;var htok="";try{htok=window.__xhGeekHandoff||"";delete window.__xhGeekHandoff;if(!htok){var sp=new URLSearchParams(location.search);htok=sp.get("xh_handoff")||"";if(htok&&history.replaceState){sp.delete("xh_handoff");var q=sp.toString();history.replaceState(null,"",location.pathname+(q?"?"+q:"")+location.hash);}}}catch(_){}function mountBar(){if(document.getElementById("xh-geek-pill")||!document.body)return;var bar=document.createElement("div");bar.id="xh-geek-pill";bar.style.cssText="position:fixed;right:12px;bottom:12px;z-index:99999;display:inline-flex;align-items:center;gap:8px;padding:5px 11px;border-radius:999px;background:rgba(15,23,42,.82);color:#f8fafc;font:600 12px/1.3 -apple-system,BlinkMacSystemFont,sans-serif;backdrop-filter:blur(8px);box-shadow:0 4px 14px rgba(0,0,0,.22);border:1px solid rgba(148,163,184,.28)";var dot=document.createElement("span");dot.style.cssText="width:7px;height:7px;border-radius:50%;background:#34d399;flex:none";var lbl=document.createElement("span");lbl.textContent="XiaomiHub 主中枢本地代理";var lnk=document.createElement("a");lnk.href=location.protocol+"//"+location.hostname+":18088/identity";lnk.target="_blank";lnk.rel="noopener";lnk.textContent="管理台";lnk.style.cssText="color:#93c5fd;text-decoration:none;padding-left:6px;border-left:1px solid rgba(148,163,184,.3)";var cls=document.createElement("button");cls.type="button";cls.textContent="×";cls.setAttribute("aria-label","隐藏状态栏");cls.style.cssText="border:0;background:none;color:#94a3b8;cursor:pointer;padding:0 0 0 4px;font:700 14px/1 sans-serif";cls.onclick=function(){bar.remove();};bar.appendChild(dot);bar.appendChild(lbl);bar.appendChild(lnk);bar.appendChild(cls);document.body.appendChild(bar);}if(document.readyState==="loading"){document.addEventListener("DOMContentLoaded",mountBar,{once:true});}else{mountBar();}var busy=0,tries=0,done=0,obs=null;function pad(){return document.querySelector('.pin-code-with-keyboard,input.pin-code-input');}function put(el,v){var d=Object.getOwnPropertyDescriptor(HTMLInputElement.prototype,"value");if(d&&d.set){d.set.call(el,v);}else{el.value=v;}el.dispatchEvent(new Event("input",{bubbles:true}));}function type(c){var el=pad();if(el&&el.tagName==="INPUT"){try{el.focus();}catch(_){}put(el,c);return;}for(var i=0;i<c.length;i++){var k=c.charCodeAt(i);document.dispatchEvent(new KeyboardEvent("keydown",{keyCode:k,which:k,key:c[i],code:"Digit"+c[i],bubbles:true}));}}function fill(){if(busy||done||tries>=5)return;var el=pad();if(!el||el.disabled)return;busy=1;tries++;var hdrs={};if(htok){hdrs["X-XH-Geek-Handoff"]=htok;}fetch("/__xh_geek_passcode",{cache:"no-store",headers:hdrs}).then(function(r){return r.json();}).then(function(d){if(!d||d.code!==0||!/^[0-9]{6}$/.test(String(d.passcode)))return;htok="";done=1;if(obs){obs.disconnect();obs=null;}setTimeout(function(){type(String(d.passcode));},60);}).catch(function(){}).finally(function(){busy=0;});}if(typeof MutationObserver!=="undefined"){obs=new MutationObserver(fill);obs.observe(document.documentElement||document,{childList:true,subtree:true,attributes:true,attributeFilter:["disabled"]});}fill();})();</script>"#;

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
    /// Unauthenticated `/centrallinkws/` central-link handshakes in flight per IP.
    preauth: std::sync::Mutex<HashMap<std::net::IpAddr, usize>>,
    /// All unauthenticated Geek WebSocket handshakes in flight.
    preauth_total: AtomicUsize,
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
            preauth: std::sync::Mutex::new(HashMap::new()),
            preauth_total: AtomicUsize::new(0),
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
    // Strip `xh_handoff` from the URL before any `<head>` subresource loads.
    let with_early = if let Some(hpos) = html.windows(5).position(|w| w.eq_ignore_ascii_case(b"<head")) {
        if let Some(gt_rel) = html[hpos..].iter().position(|&b| b == b'>') {
            let insert_at = hpos + gt_rel + 1;
            let mut tmp = Vec::with_capacity(html.len() + HANDOFF_STRIP_SNIPPET.len());
            tmp.extend_from_slice(&html[..insert_at]);
            tmp.extend_from_slice(HANDOFF_STRIP_SNIPPET.as_bytes());
            tmp.extend_from_slice(&html[insert_at..]);
            tmp
        } else {
            let mut tmp = Vec::with_capacity(html.len() + HANDOFF_STRIP_SNIPPET.len());
            tmp.extend_from_slice(HANDOFF_STRIP_SNIPPET.as_bytes());
            tmp.extend_from_slice(html);
            tmp
        }
    } else {
        let mut tmp = Vec::with_capacity(html.len() + HANDOFF_STRIP_SNIPPET.len());
        tmp.extend_from_slice(HANDOFF_STRIP_SNIPPET.as_bytes());
        tmp.extend_from_slice(html);
        tmp
    };
    if let Some(pos) = with_early
        .windows(7)
        .rposition(|w| w.eq_ignore_ascii_case(b"</body>"))
    {
        let mut out = Vec::with_capacity(with_early.len() + AUTO_LOGIN_SNIPPET.len());
        out.extend_from_slice(&with_early[..pos]);
        out.extend_from_slice(AUTO_LOGIN_SNIPPET.as_bytes());
        out.extend_from_slice(&with_early[pos..]);
        out
    } else {
        let mut out = Vec::with_capacity(with_early.len() + AUTO_LOGIN_SNIPPET.len());
        out.extend_from_slice(&with_early);
        out.extend_from_slice(AUTO_LOGIN_SNIPPET.as_bytes());
        out
    }
}

fn has_handoff_query(req_query: &str) -> bool {
    extract_query_param(req_query, "xh_handoff").is_some_and(|token| !token.trim().is_empty())
}

fn should_inject_auto_login(auto_on: bool, req_query: &str) -> bool {
    auto_on || has_handoff_query(req_query)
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
    let now = tokio::time::Instant::now();
    let deadline = now
        .checked_add(timeout_dur.min(Duration::from_secs(3600)))
        .unwrap_or(now);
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
        let p = if tail.is_empty() {
            None
        } else if let Some(ps) = tail.strip_prefix(':') {
            let Ok(parsed) = ps.parse::<u16>() else {
                return false;
            };
            Some(parsed)
        } else {
            return false;
        };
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
        if authority.eq_ignore_ascii_case(host_hdr.trim()) && effective == listen_port {
            return true;
        }
    }
    let hl = host.to_ascii_lowercase();
    matches!(hl.as_str(), "127.0.0.1" | "localhost" | "::1") && effective == listen_port
}

fn extract_query_param<'a>(query: &'a str, name: &str) -> Option<&'a str> {
    let q = query.split('#').next().unwrap_or(query);
    for pair in q.split('&') {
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
    let has_handoff = has_handoff_query(req_query);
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
            .filter(|s| !s.is_empty());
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
        if let Ok(fds_permit) = Arc::clone(&geek_state.fds_sem).try_acquire_owned() {
            let upstream_url = format!("https://{UPSTREAM_HOST}{UPSTREAM_PREFIX}{asset_path}");
            let mut hdrs = vec![("User-Agent".into(), "XiaomiHub-Native/0.9.0".into())];
            if let Some(ref c) = chosen {
                if !c.etag.is_empty() {
                    hdrs.push(("If-None-Match".into(), c.etag.clone()));
                }
            }
            let fetch_res = tokio::task::spawn_blocking(move || {
                let _permit = fds_permit;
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
                    let cached = geek_state
                        .cache_put(&asset_path, &ctype, &etag, resp.body)
                        .await;
                    chosen = Some(cached);
                } else if resp.status == 304 {
                    if let Some(ref mut c) = chosen {
                        geek_state.touch_revalidated(&asset_path, c).await;
                    }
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
        // An authenticated handoff must always get its one-shot consumer, even
        // when persistent auto-login is disabled. The script removes the token
        // from history before fetching any subresource.
        if should_inject_auto_login(auto_on, req_query) {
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
    if has_handoff {
        builder = builder.header("referrer-policy", "no-referrer");
    }

    let wire_bytes = if *req.method() == Method::HEAD {
        Bytes::new()
    } else if wants_gzip && final_body.len() > 256 {
        let body_c = final_body.clone();
        let gz_opt = tokio::task::spawn_blocking(move || {
            let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
            enc.write_all(&body_c).ok()?;
            enc.finish().ok()
        })
        .await
        .ok()
        .flatten();
        if let Some(gz) = gz_opt {
            builder = builder.header("content-encoding", "gzip");
            Bytes::from(gz)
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

fn is_trusted_ws_unix_socket(path: &Path) -> bool {
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::{FileTypeExt, MetadataExt};
        if !meta.file_type().is_socket() {
            return false;
        }
        extern "C" {
            fn geteuid() -> u32;
        }
        let euid = unsafe { geteuid() };
        let owner = meta.uid();
        owner == euid || owner == 0
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        false
    }
}

async fn pump_ws_dir<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    mut r: R,
    mut w: W,
    idle: Duration,
) {
    let mut buf = [0u8; 8192];
    loop {
        match tokio::time::timeout(idle, r.read(&mut buf)).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
            Ok(Ok(n)) => {
                if tokio::time::timeout(Duration::from_secs(5), w.write_all(&buf[..n]))
                    .await
                    .is_err()
                {
                    break;
                }
            }
        }
    }
    let _ = tokio::time::timeout(Duration::from_secs(1), w.shutdown()).await;
}

async fn copy_ws_bidi_with_idle(
    tcp: TcpStream,
    unix: UnixStream,
    idle: Duration,
    max_total: Duration,
    cancel: &CancellationToken,
) {
    let (tcp_r, tcp_w) = tokio::io::split(tcp);
    let (unix_r, unix_w) = tokio::io::split(unix);
    let up = pump_ws_dir(tcp_r, unix_w, idle);
    let down = pump_ws_dir(unix_r, tcp_w, idle);
    tokio::select! {
        _ = cancel.cancelled() => {}
        _ = tokio::time::sleep(max_total) => {}
        _ = async { tokio::join!(up, down); } => {}
    }
}

fn parse_ws_headers(head_lines: std::str::Lines<'_>) -> std::result::Result<(hyper::HeaderMap, String, Option<String>), ()> {
    let mut ws_headers = hyper::HeaderMap::new();
    let mut ws_key = String::new();
    let mut handoff_hdr: Option<String> = None;
    for line in head_lines {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let kt = k.trim();
        let vt = v.trim();
        if kt.eq_ignore_ascii_case("sec-websocket-key") {
            if !ws_key.is_empty() {
                return Err(());
            }
            ws_key = vt.to_string();
        } else if kt.eq_ignore_ascii_case("origin") {
            if ws_headers.contains_key(hyper::header::ORIGIN) {
                return Err(());
            }
            let hv = HeaderValue::from_str(vt).map_err(|_| ())?;
            ws_headers.insert(hyper::header::ORIGIN, hv);
        } else if kt.eq_ignore_ascii_case("referer") {
            if ws_headers.contains_key(hyper::header::REFERER) {
                return Err(());
            }
            let hv = HeaderValue::from_str(vt).map_err(|_| ())?;
            ws_headers.insert(hyper::header::REFERER, hv);
        } else if kt.eq_ignore_ascii_case("host") {
            if ws_headers.contains_key(hyper::header::HOST) {
                return Err(());
            }
            let hv = HeaderValue::from_str(vt).map_err(|_| ())?;
            ws_headers.insert(hyper::header::HOST, hv);
        } else if kt.eq_ignore_ascii_case("x-xh-geek-handoff") && !vt.is_empty() {
            if handoff_hdr.is_some() {
                return Err(());
            }
            handoff_hdr = Some(vt.to_string());
        }
    }
    Ok((ws_headers, ws_key, handoff_hdr))
}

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
    let (data_dir, listen_port) = {
        let g = cfg.read().unwrap_or_else(|e| e.into_inner());
        (g.core.data_dir.clone(), g.ports.geek_ui)
    };

    let head_end = hdr_buf
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| p + 4)
        .unwrap_or(hdr_buf.len());
    let req_head = String::from_utf8_lossy(&hdr_buf[..head_end]);
    let mut head_lines = req_head.lines();
    let req_line = head_lines.next().unwrap_or("");
    let req_target = req_line.split_whitespace().nth(1).unwrap_or("/");
    if !is_centrallink_ws_path(req_target) {
        let _ = tokio::time::timeout(
            Duration::from_secs(2),
            tcp.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"),
        )
        .await;
        return Ok(());
    }
    let req_query = req_target.split_once('?').map(|(_, q)| q).unwrap_or("");

    let Ok((ws_headers, ws_key, handoff_hdr)) = parse_ws_headers(head_lines) else {
        let _ = tokio::time::timeout(
            Duration::from_secs(2),
            tcp.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"),
        )
        .await;
        return Ok(());
    };
    if !geek_same_origin_ok(&ws_headers, listen_port) {
        let _ = tokio::time::timeout(
            Duration::from_secs(2),
            tcp.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"),
        )
        .await;
        return Ok(());
    }

    let handoff_tok = handoff_hdr.as_deref().or_else(|| extract_query_param(req_query, "handoff"));
    let valid_handoff = handoff_tok.is_some_and(|t| geek_state.consume_handoff(t));
    let is_loopback = peer.ip().to_canonical().is_loopback();
    let auto_on = if is_loopback && !valid_handoff {
        let dd_auth = data_dir.clone();
        tokio::task::spawn_blocking(move || geek_auto_login_enabled(&dd_auth))
            .await
            .unwrap_or(false)
    } else {
        false
    };
    let mut authed = role_state.get() == ROLE_PRIMARY && (valid_handoff || (is_loopback && auto_on));
    let mut preauth = if authed {
        None
    } else if let Some(slot) = central_link::GlobalPreauthSlot::take(&geek_state) {
        Some(slot)
    } else {
        let _ = tokio::time::timeout(
            Duration::from_secs(2),
            tcp.write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"),
        )
        .await;
        return Ok(());
    };

    // Proxy to local UNIX socket ONLY when Primary and authenticated, verifying socket type & ownership.
    if authed {
        let sp = data_dir.join("local/centrallinkws.sock");
        let sp_chk = sp.clone();
        let trusted = tokio::task::spawn_blocking(move || is_trusted_ws_unix_socket(&sp_chk))
            .await
            .unwrap_or(false);
        if trusted {
            if let Ok(Ok(mut unix)) = tokio::time::timeout(Duration::from_secs(5), UnixStream::connect(&sp)).await {
                if tokio::time::timeout(Duration::from_secs(5), unix.write_all(&hdr_buf)).await.is_ok() {
                    copy_ws_bidi_with_idle(
                        tcp,
                        unix,
                        Duration::from_secs(300),
                        Duration::from_secs(600),
                        &cancel,
                    )
                    .await;
                }
                return Ok(());
            }
        }
    }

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

    let mut rx_buf = BytesMut::with_capacity(4096);
    if head_end < hdr_buf.len() {
        rx_buf.extend_from_slice(&hdr_buf[head_end..]);
    }

    // The official Geek UI speaks first with a binary PROTOCOL_LIST frame and rejects any text
    // frame, so hold the legacy JSON welcome until the client has had a chance to identify itself.
    // Browsers always send `Origin`, so they get the full window. Non-browser clients (scripts,
    // Node's WebSocket) may speak either protocol and send no `Origin`: they get a short window,
    // which the official client's immediate PROTOCOL_LIST easily meets on a LAN. A PROTOCOL_LIST
    // that still arrives late is rerouted from the legacy loop below.
    let mut pending: Option<(u8, Vec<u8>)> = None;
    let sniff = if ws_headers.contains_key(hyper::header::ORIGIN) {
        CENTRAL_LINK_SNIFF
    } else {
        CENTRAL_LINK_SNIFF_NO_ORIGIN
    };
    let mut asm = WsAssembler::default();
    let sniff_until = tokio::time::Instant::now() + sniff;
    loop {
        if let Some(f) = asm.next(&mut rx_buf)? {
            if f.0 == 0x9 {
                ws_write_frame(&mut tcp, 0xA, &f.1).await?;
                continue;
            }
            pending = Some(f);
            break;
        }
        tokio::select! {
            _ = cancel.cancelled() => return Ok(()),
            _ = tokio::time::sleep_until(sniff_until) => break,
            r = tcp.read_buf(&mut rx_buf) => {
                if r? == 0 {
                    return Ok(());
                }
                if rx_buf.len() > MAX_WS_FRAME_BYTES + 16 {
                    anyhow::bail!("WebSocket rx buffer exceeded 1 MiB bound");
                }
            }
        }
    }
    if let Some((op, payload)) = pending.take() {
        if central_link::is_protocol_list(op, &payload) {
            let ctx = central_link::LinkCtx {
                data_dir,
                peer,
                store,
                bus,
                role_state,
                link_hub,
                geek_state,
            };
            return central_link::serve(&mut tcp, rx_buf, asm, payload, ctx, preauth.take(), &cancel).await;
        }
        pending = Some((op, payload));
    }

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

    let auth_deadline = tokio::time::Instant::now() + Duration::from_secs(15);
    let mut last_rx = tokio::time::Instant::now();

    loop {
        loop {
            let frame = match pending.take() {
                Some(f) => Some(f),
                None => asm.next(&mut rx_buf)?,
            };
            let Some((opcode, payload)) = frame else {
                break;
            };
            match opcode {
                0x8 => {
                    let _ = ws_write_frame(&mut tcp, 0x8, &[]).await;
                    return Ok(());
                }
                0x9 => ws_write_frame(&mut tcp, 0xA, &payload).await?,
                // An official client whose PROTOCOL_LIST arrived after the sniff window: its
                // `message` handler threw on our welcome but the socket is still usable.
                0x2 if !authed && central_link::is_protocol_list(0x2, &payload) => {
                    let ctx = central_link::LinkCtx {
                        data_dir: data_dir.clone(),
                        peer,
                        store: Arc::clone(&store),
                        bus: Arc::clone(&bus),
                        role_state: Arc::clone(&role_state),
                        link_hub: Arc::clone(&link_hub),
                        geek_state: Arc::clone(&geek_state),
                    };
                    let rx = std::mem::take(&mut rx_buf);
                    return central_link::serve(&mut tcp, rx, std::mem::take(&mut asm), payload, ctx, preauth.take(), &cancel).await;
                }
                0x1 | 0x2 => {
                    if let Ok(req_v) = serde_json::from_slice::<Value>(&payload) {
                        let cmd = req_v.get("type").or_else(|| req_v.get("method")).and_then(|x| x.as_str()).unwrap_or("");
                        if !authed && cmd == "auth" {
                            if role_state.get() != ROLE_PRIMARY {
                                ws_write_frame(&mut tcp, 0x1, br#"{"type":"auth","code":403,"error":"secondary role"}"#).await?;
                                continue;
                            }
                            let given = req_v.get("passcode").and_then(|x| x.as_str()).unwrap_or("");
                            let peer_ip = peer.ip().to_canonical();
                            let mut thr = geek_state.ws_throttle.lock().await;
                            if thr.check(peer_ip) {
                                drop(thr);
                                ws_write_frame(&mut tcp, 0x1, br#"{"type":"auth","code":429,"error":"too many failed attempts"}"#).await?;
                            } else if !expected_code.is_empty() && mesh_core::crypto::ct_eq(given.as_bytes(), expected_code.as_bytes()) {
                                thr.reset(peer_ip);
                                drop(thr);
                                authed = true;
                                drop(preauth.take());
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
                            if role_state.get() != ROLE_PRIMARY {
                                ws_write_frame(&mut tcp, 0x1, br#"{"type":"set_result","code":-4003,"error":"secondary role"}"#).await?;
                                continue;
                            }
                            let did = req_v.get("did").and_then(|x| x.as_str()).unwrap_or("").trim().to_string();
                            let siid_opt = match req_v.get("siid") {
                                None => Some(2u8),
                                Some(x) => x.as_u64().and_then(|n| u8::try_from(n).ok()).filter(|&n| n >= 1),
                            };
                            let piid_opt = match req_v.get("piid") {
                                None => Some(1u8),
                                Some(x) => x.as_u64().and_then(|n| u8::try_from(n).ok()).filter(|&n| n >= 1),
                            };
                            let (Some(siid), Some(piid)) = (siid_opt, piid_opt) else {
                                ws_write_frame(&mut tcp, 0x1, br#"{"type":"set_result","code":-4001}"#).await?;
                                continue;
                            };
                            if did.is_empty() {
                                ws_write_frame(&mut tcp, 0x1, br#"{"type":"set_result","code":-4001}"#).await?;
                                continue;
                            }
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

#[cfg(test)]
fn try_parse_ws_frame(buf: &mut BytesMut) -> Result<Option<(u8, Vec<u8>)>> {
    Ok(try_parse_ws_frame_fin(buf)?.map(|(op, _, p)| (op, p)))
}

/// Reassembles fragmented data messages (RFC 6455 §5.4). Browsers split large `send()` calls
/// into a FIN=0 binary/text frame followed by continuation frames; control frames may interleave.
#[derive(Default)]
struct WsAssembler {
    op: Option<u8>,
    buf: Vec<u8>,
}

impl WsAssembler {
    /// Feed one frame; returns a complete `(opcode, payload)` for control frames and finished
    /// data messages, `None` while a fragmented message is still incomplete.
    fn push(&mut self, op: u8, fin: bool, payload: Vec<u8>) -> Result<Option<(u8, Vec<u8>)>> {
        match op {
            0x8..=0xF => {
                anyhow::ensure!(fin, "fragmented WebSocket control frame");
                Ok(Some((op, payload)))
            }
            0x0 => {
                let Some(first) = self.op else {
                    anyhow::bail!("WebSocket continuation without a started message");
                };
                anyhow::ensure!(
                    self.buf.len() + payload.len() <= MAX_WS_MESSAGE_BYTES,
                    "fragmented WebSocket message exceeds {MAX_WS_MESSAGE_BYTES}"
                );
                self.buf.extend_from_slice(&payload);
                if fin {
                    self.op = None;
                    return Ok(Some((first, std::mem::take(&mut self.buf))));
                }
                Ok(None)
            }
            _ => {
                anyhow::ensure!(self.op.is_none(), "new WebSocket message before previous one finished");
                if fin {
                    return Ok(Some((op, payload)));
                }
                self.op = Some(op);
                self.buf = payload;
                Ok(None)
            }
        }
    }

    /// Next complete message from `rx`, or `None` when more bytes are needed.
    fn next(&mut self, rx: &mut BytesMut) -> Result<Option<(u8, Vec<u8>)>> {
        while let Some((op, fin, payload)) = try_parse_ws_frame_fin(rx)? {
            if let Some(m) = self.push(op, fin, payload)? {
                return Ok(Some(m));
            }
        }
        Ok(None)
    }
}

fn try_parse_ws_frame_fin(buf: &mut BytesMut) -> Result<Option<(u8, bool, Vec<u8>)>> {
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
    Ok(Some((opcode, b0 & 0x80 != 0, payload)))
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

mod central_link;
mod ecjpake;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod fuzz_tests;
#[cfg(test)]
mod central_link_tests;
#[cfg(test)]
mod central_link_bench;
