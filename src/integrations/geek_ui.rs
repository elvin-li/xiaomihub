//! Geek Web UI (:18086) Secondary notice, Primary FDS CDN proxy + RAM/Disk cache,
//! auto-login passcode injection (`/__xh_geek_passcode`), and `/centrallinkws/` WebSocket bridge.

use crate::ble::mesh_proxy::{MeshCommandBus, MeshOp};
use crate::bus::MipsBus;
use crate::config::{atomic_write_bytes, NativeConfig};
use crate::crypto::random_bytes;
use crate::http_client::{send_http, HttpRequest};
use crate::integrations::unihome_link::UniHomeLinkHub;
use crate::secondary::{HubRoleState, ROLE_PRIMARY};
use crate::store::HubStore;
use anyhow::Result;
use base64::Engine;
use flate2::{write::GzEncoder, Compression};
use http_body_util::Full;
use hyper::body::{Bytes, Incoming};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use serde_json::{json, Value};
use sha1::{Digest, Sha1};
use sha2::Sha256;
use std::collections::{HashMap, VecDeque};
use std::io::Write;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio::io::{copy_bidirectional, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UnixStream};
use tokio_util::sync::CancellationToken;

const MAX_RAM_CACHE_BYTES: usize = 512 * 1024;
const MAX_DISK_CACHE_BYTES: usize = 8 * 1024 * 1024;
const MAX_SINGLE_ASSET_BYTES: usize = 2 * 1024 * 1024;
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

const AUTO_LOGIN_SNIPPET: &[u8] = br#"<script>(function(){if(window.__xhGeekAutoLogin)return;window.__xhGeekAutoLogin=1;var busy=0,tries=0,obs=null;function fill(){if(busy||tries>=5)return;var pw=document.querySelector('input[type="password"],input[maxlength="6"],input[name*="pass" i]');if(!pw&&location.pathname==="/"){}busy=1;tries++;fetch("/__xh_geek_passcode",{cache:"no-store"}).then(function(r){return r.json();}).then(function(d){if(!d||d.code!==0||!d.passcode)return;var c=d.passcode;for(var i=0;i<6;i++){var n=48+c.charCodeAt(i)-48;document.dispatchEvent(new KeyboardEvent("keydown",{keyCode:n,which:n,key:c[i],bubbles:true}));}if(obs){obs.disconnect();obs=null;}}).catch(function(){}).finally(function(){busy=0;});}if(typeof MutationObserver!=="undefined"){obs=new MutationObserver(fill);obs.observe(document.documentElement||document,{childList:true,subtree:true});}fill();})();</script>"#;

#[derive(Clone)]
struct CachedAsset {
    content_type: String,
    etag: String,
    body: Bytes,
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
        while self.total_bytes + asset.body.len() > MAX_RAM_CACHE_BYTES {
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

/// Shared Geek Web UI runtime state (`passcode` + RAM/Disk FDS asset cache).
pub struct GeekUiState {
    passcode: RwLock<String>,
    disk_cache_dir: PathBuf,
    ram_cache: tokio::sync::Mutex<RamAssetCache>,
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
        let init_cnt = std::fs::read_dir(&cache_dir)
            .ok()
            .into_iter()
            .flatten()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().ends_with(".json"))
            .count();

        Arc::new(Self {
            passcode: RwLock::new(passcode),
            disk_cache_dir: cache_dir,
            ram_cache: tokio::sync::Mutex::new(RamAssetCache::default()),
            cached_count: AtomicUsize::new(init_cnt),
        })
    }

    pub fn passcode(&self) -> String {
        self.passcode.read().unwrap_or_else(|e| e.into_inner()).clone()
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
        })
    }

    fn disk_put_sync(disk_cache_dir: &Path, path: &str, asset: &CachedAsset) -> Option<usize> {
        if asset.body.len() > MAX_SINGLE_ASSET_BYTES {
            return None;
        }
        let stem = Self::cache_stem(path);
        let bin_path = disk_cache_dir.join(format!("{stem}.bin"));
        let meta_path = disk_cache_dir.join(format!("{stem}.json"));
        let meta = serde_json::to_vec(&json!({"ctype": asset.content_type, "etag": asset.etag, "path": path})).ok()?;

        // Enforce 8 MiB total disk cache cap
        if let Ok(entries) = std::fs::read_dir(disk_cache_dir) {
            let mut total: usize = 0;
            let mut bins: Vec<(PathBuf, usize, std::time::SystemTime)> = Vec::new();
            for ent in entries.flatten() {
                let p = ent.path();
                if p.extension().and_then(|e| e.to_str()) == Some("bin") {
                    if let Ok(md) = ent.metadata() {
                        total += md.len() as usize;
                        let mt = md.modified().unwrap_or(std::time::SystemTime::UNIX_EPOCH);
                        bins.push((p, md.len() as usize, mt));
                    }
                }
            }
            if total + asset.body.len() > MAX_DISK_CACHE_BYTES {
                bins.sort_by_key(|(_, _, mt)| *mt);
                for (bp, sz, _) in bins {
                    if total + asset.body.len() <= MAX_DISK_CACHE_BYTES {
                        break;
                    }
                    let _ = std::fs::remove_file(&bp);
                    let _ = std::fs::remove_file(bp.with_extension("json"));
                    total = total.saturating_sub(sz);
                }
            }
        }

        let _ = atomic_write_bytes(&bin_path, &asset.body, 0o644);
        let _ = atomic_write_bytes(&meta_path, &meta, 0o644);
        std::fs::read_dir(disk_cache_dir).ok().map(|rd| {
            rd.flatten()
                .filter(|e| e.file_name().to_string_lossy().ends_with(".json"))
                .count()
        })
    }

    pub async fn cache_put(&self, path: &str, ctype: &str, etag: &str, body: Vec<u8>) {
        let asset = CachedAsset {
            content_type: ctype.to_string(),
            etag: etag.to_string(),
            body: Bytes::from(body),
        };
        let dir = self.disk_cache_dir.clone();
        let p = path.to_string();
        let a_c = asset.clone();
        if let Ok(Some(cnt)) = tokio::task::spawn_blocking(move || Self::disk_put_sync(&dir, &p, &a_c)).await {
            self.cached_count.store(cnt, Ordering::Relaxed);
        }
        self.ram_cache.lock().await.insert(path.to_string(), asset);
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
        out.extend_from_slice(AUTO_LOGIN_SNIPPET);
        out.extend_from_slice(&html[pos..]);
        out
    } else {
        let mut out = Vec::with_capacity(html.len() + AUTO_LOGIN_SNIPPET.len());
        out.extend_from_slice(html);
        out.extend_from_slice(AUTO_LOGIN_SNIPPET);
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

    loop {
        tokio::select! {
            _ = cancel.cancelled() => break,
            accept_res = listener.accept() => {
                let (tcp, _) = accept_res?;
                let c = Arc::clone(&cfg);
                let b = Arc::clone(&bus);
                let st = Arc::clone(&store);
                let rs = Arc::clone(&role_state);
                let lh = Arc::clone(&link_hub);
                let mcb = Arc::clone(&mesh_cmd_bus);
                let gs = Arc::clone(&geek_state);
                let tok = cancel.child_token();
                tokio::spawn(async move {
                    let mut peek = [0u8; 1024];
                    if let Ok(n) = tcp.peek(&mut peek).await {
                        let head = String::from_utf8_lossy(&peek[..n]);
                        if head.to_ascii_lowercase().contains("upgrade: websocket") {
                            let _ = handle_ws_connection(tcp, c, b, st, rs, lh, mcb, gs, tok).await;
                            return;
                        }
                    }
                    let io = TokioIo::new(tcp);
                    let svc = service_fn(move |req| {
                        handle_geek_http(req, Arc::clone(&c), Arc::clone(&rs), Arc::clone(&gs))
                    });
                    let _ = http1::Builder::new().serve_connection(io, svc).await;
                });
            }
        }
    }
    Ok(())
}

async fn handle_geek_http(
    req: Request<Incoming>,
    cfg: Arc<RwLock<NativeConfig>>,
    role_state: Arc<HubRoleState>,
    geek_state: Arc<GeekUiState>,
) -> std::result::Result<Response<Full<Bytes>>, hyper::Error> {
    if !matches!(*req.method(), Method::GET | Method::HEAD) {
        return Ok(Response::builder()
            .status(StatusCode::METHOD_NOT_ALLOWED)
            .header("x-mijia-geek-version", "2.0.0")
            .body(Full::new(Bytes::from_static(b"method not allowed")))
            .unwrap());
    }

    if role_state.get() != ROLE_PRIMARY {
        return Ok(Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "text/html; charset=utf-8")
            .header("x-mijia-geek-version", "2.0.0")
            .body(Full::new(Bytes::from_static(GEEK_SECONDARY_HTML.as_bytes())))
            .unwrap());
    }

    let req_path = req.uri().path();
    let wants_gzip = req
        .headers()
        .get("accept-encoding")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_ascii_lowercase().contains("gzip"))
        .unwrap_or(false);

    if req_path == "/__xh_geek_passcode" {
        let (data_dir, lan_ip, geek_port) = {
            let g = cfg.read().unwrap_or_else(|e| e.into_inner());
            (
                g.core.data_dir.clone(),
                g.effective_lan_ip().to_string(),
                g.ports.geek_ui,
            )
        };
        if !geek_auto_login_enabled(&data_dir) {
            return Ok(Response::builder()
                .status(StatusCode::FORBIDDEN)
                .header("content-type", "application/json; charset=utf-8")
                .header("cache-control", "no-store")
                .header("x-mijia-geek-version", "2.0.0")
                .body(Full::new(Bytes::from_static(
                    br#"{"code":403,"error":"geek auto login disabled"}"#,
                )))
                .unwrap());
        }
        let body = serde_json::to_vec(&json!({
            "code": 0,
            "passcode": geek_state.passcode(),
            "url": format!("http://{lan_ip}:{geek_port}/"),
        }))
        .unwrap_or_default();
        return Ok(Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "application/json; charset=utf-8")
            .header("cache-control", "no-store")
            .header("x-mijia-geek-version", "2.0.0")
            .body(Full::new(Bytes::from(body)))
            .unwrap());
    }

    let (data_dir, offline) = {
        let g = cfg.read().unwrap_or_else(|e| e.into_inner());
        (g.core.data_dir.clone(), g.offline_barrier())
    };

    let Some(asset_path) = sanitize_asset_path(req_path) else {
        return Ok(Response::builder()
            .status(StatusCode::BAD_REQUEST)
            .header("x-mijia-geek-version", "2.0.0")
            .body(Full::new(Bytes::from_static(b"invalid path")))
            .unwrap());
    };

    let mut chosen = geek_state.lookup_cache(&asset_path).await;

    if !offline {
        let upstream_url = format!("https://{UPSTREAM_HOST}{UPSTREAM_PREFIX}{asset_path}");
        let mut hdrs = vec![("User-Agent".into(), "XiaomiHub-Native/0.9.0".into())];
        if let Some(ref c) = chosen {
            if !c.etag.is_empty() {
                hdrs.push(("If-None-Match".into(), c.etag.clone()));
            }
        }
        if let Ok(resp) = send_http(HttpRequest {
            method: "GET",
            url: &upstream_url,
            headers: hdrs,
            timeout: Duration::from_secs(10),
            max_body: MAX_SINGLE_ASSET_BYTES,
            allow_hosts: Some(&[UPSTREAM_HOST]),
            follow_redirects: 0,
            ..Default::default()
        })
        .await
        {
            if resp.status == 200 {
                let ctype = resp
                    .header("content-type")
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
                });
            }
        }
    }

    let asset = chosen.unwrap_or_else(|| CachedAsset {
        content_type: "text/html; charset=utf-8".into(),
        etag: String::new(),
        body: Bytes::from_static(PRIMARY_OFFLINE_HTML.as_bytes()),
    });

    let is_html = asset.content_type.to_ascii_lowercase().starts_with("text/html");
    let final_body = if is_html && geek_auto_login_enabled(&data_dir) {
        Bytes::from(inject_auto_login(&asset.body))
    } else {
        asset.body
    };

    let mut builder = Response::builder()
        .status(StatusCode::OK)
        .header("content-type", asset.content_type)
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

    Ok(builder.body(Full::new(wire_bytes)).unwrap())
}

// ---------------------------------------------------------------------------
// Minimal Pure-Rust RFC 6455 WebSocket Handler (`/centrallinkws/`)
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
async fn handle_ws_connection(
    mut tcp: TcpStream,
    cfg: Arc<RwLock<NativeConfig>>,
    bus: Arc<MipsBus>,
    store: Arc<HubStore>,
    role_state: Arc<HubRoleState>,
    link_hub: Arc<UniHomeLinkHub>,
    mesh_cmd_bus: Arc<MeshCommandBus>,
    geek_state: Arc<GeekUiState>,
    cancel: CancellationToken,
) -> Result<()> {
    let mut hdr_buf = Vec::with_capacity(2048);
    let mut byte = [0u8; 1];
    while hdr_buf.len() < 8192 {
        let n = tokio::time::timeout(Duration::from_secs(5), tcp.read(&mut byte)).await??;
        if n == 0 {
            return Ok(());
        }
        hdr_buf.push(byte[0]);
        if hdr_buf.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    let req_head = String::from_utf8_lossy(&hdr_buf);
    let data_dir = cfg.read().unwrap_or_else(|e| e.into_inner()).core.data_dir.clone();

    // Proxy to local UNIX socket if native Xiaomi geek backend exists
    let sock_candidates = [
        data_dir.join("local/centrallinkws.sock"),
        PathBuf::from("/tmp/centrallinkws.sock"),
    ];
    for sp in sock_candidates {
        if sp.exists() {
            if let Ok(mut unix) = UnixStream::connect(&sp).await {
                unix.write_all(&hdr_buf).await?;
                let _ = copy_bidirectional(&mut tcp, &mut unix).await;
                return Ok(());
            }
        }
    }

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
    tcp.write_all(resp.as_bytes()).await?;

    let mut authed = role_state.get() == ROLE_PRIMARY && geek_auto_login_enabled(&data_dir);
    let expected_code = geek_state.passcode();
    let mut bus_rx = bus.subscribe("local/appMsg/#");

    let hello_msg = json!({
        "type": "welcome",
        "role": role_state.role_name(),
        "auth_required": !authed,
        "devices": link_hub.device_count(),
    })
    .to_string();
    ws_write_frame(&mut tcp, 0x1, hello_msg.as_bytes()).await?;

    loop {
        tokio::select! {
            _ = cancel.cancelled() => {
                let _ = ws_write_frame(&mut tcp, 0x8, &[]).await;
                break;
            }
            Some(msg) = bus_rx.recv() => {
                if authed {
                    if let Ok(ev_bytes) = serde_json::to_vec(&json!({"type": "event", "topic": &*msg.topic, "data": String::from_utf8_lossy(&msg.payload)})) {
                        ws_write_frame(&mut tcp, 0x1, &ev_bytes).await?;
                    }
                }
            }
            frame_res = ws_read_frame(&mut tcp) => {
                let Some((opcode, payload)) = frame_res? else { break };
                match opcode {
                    0x8 => {
                        let _ = ws_write_frame(&mut tcp, 0x8, &[]).await;
                        break;
                    }
                    0x9 => ws_write_frame(&mut tcp, 0xA, &payload).await?,
                    0x1 | 0x2 => {
                        if let Ok(req_v) = serde_json::from_slice::<Value>(&payload) {
                            let cmd = req_v.get("type").or_else(|| req_v.get("method")).and_then(|x| x.as_str()).unwrap_or("");
                            if !authed && cmd == "auth" {
                                let given = req_v.get("passcode").and_then(|x| x.as_str()).unwrap_or("");
                                if given == expected_code {
                                    authed = true;
                                    ws_write_frame(&mut tcp, 0x1, br#"{"type":"auth","code":0}"#).await?;
                                } else {
                                    ws_write_frame(&mut tcp, 0x1, br#"{"type":"auth","code":401}"#).await?;
                                }
                            } else if !authed {
                                ws_write_frame(&mut tcp, 0x1, br#"{"code":401,"error":"passcode required"}"#).await?;
                            } else if matches!(cmd, "list_devices" | "devices") {
                                let devs = link_hub.snapshot_devices_json();
                                let out = json!({"type":"devices","devices":devs}).to_string();
                                ws_write_frame(&mut tcp, 0x1, out.as_bytes()).await?;
                            } else if cmd == "list_automations" {
                                let rules = store.hot_dump("automation").unwrap_or_default();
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
    tcp.write_all(&hdr[..hdr_len]).await?;
    if !payload.is_empty() {
        tcp.write_all(payload).await?;
    }
    Ok(())
}

async fn ws_read_frame(tcp: &mut TcpStream) -> Result<Option<(u8, Vec<u8>)>> {
    let mut b2 = [0u8; 2];
    match tcp.read_exact(&mut b2).await {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e.into()),
    }
    let opcode = b2[0] & 0x0F;
    let masked = (b2[1] & 0x80) != 0;
    let len0 = (b2[1] & 0x7F) as usize;
    let len = if len0 < 126 {
        len0
    } else if len0 == 126 {
        let mut ext = [0u8; 2];
        tcp.read_exact(&mut ext).await?;
        u16::from_be_bytes(ext) as usize
    } else {
        let mut ext = [0u8; 8];
        tcp.read_exact(&mut ext).await?;
        (u64::from_be_bytes(ext) as usize).min(1024 * 1024)
    };
    if len > 1024 * 1024 {
        return Ok(None);
    }
    let mut mask = [0u8; 4];
    if masked {
        tcp.read_exact(&mut mask).await?;
    }
    let mut payload = vec![0u8; len];
    if len > 0 {
        tcp.read_exact(&mut payload).await?;
    }
    if masked {
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= mask[i % 4];
        }
    }
    Ok(Some((opcode, payload)))
}

#[cfg(test)]
mod tests {
    use super::*;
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
}
