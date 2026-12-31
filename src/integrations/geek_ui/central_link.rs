//! Official Geek UI `/centrallinkws/` binary protocol (`gateway.js` class `Rr`).
//!
//! Frame = `type(1) || body`. Handshake for the `passcode` cipher:
//! `PROTOCOL_LIST(1)` -> `SELECTED_PROTOCOL(2)` -> `ECJPAKE_ROUND_ONE(32)` x2 ->
//! `ECJPAKE_ROUND_TWO(33)` x2 -> `SESSION_KEY_EXCHANGE(3)` x2, then `DATA(5)` frames carrying
//! AES-128-GCM sealed, raw-DEFLATE compressed JSON-RPC 2.0 (`/api/<name>`).

use super::ecjpake::EcjpakeServer;
use super::{ws_write_frame, GeekUiState, WsAssembler, MAX_WS_FRAME_BYTES};
use crate::bus::MipsBus;
use crate::integrations::unihome_link::UniHomeLinkHub;
use crate::primary::automation::MAX_JSONZ_BYTES;
use crate::primary::geek::{self, backup, GeekEngine, HomeInfo};
use crate::secondary::{HubRoleState, ROLE_PRIMARY};
use crate::store::HubStore;
use anyhow::{anyhow, bail, ensure, Result};
use bytes::BytesMut;
use flate2::read::DeflateDecoder;
use flate2::write::DeflateEncoder;
use flate2::Compression;
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_128_GCM};
use ring::rand::{SecureRandom, SystemRandom};
use serde_json::{json, Map, Value};
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;
use tokio_util::sync::CancellationToken;

pub(super) const T_PROTOCOL_LIST: u8 = 1;
pub(super) const T_SELECTED_PROTOCOL: u8 = 2;
pub(super) const T_SESSION_KEY_EXCHANGE: u8 = 3;
pub(super) const T_ERROR: u8 = 4;
pub(super) const T_DATA: u8 = 5;
pub(super) const T_ECJPAKE_ROUND_ONE: u8 = 32;
pub(super) const T_ECJPAKE_ROUND_TWO: u8 = 33;

/// The official client waits 60 s for the passcode and 5 s for each later step.
const PASSCODE_STEP_TIMEOUT: Duration = Duration::from_secs(65);
const HANDSHAKE_STEP_TIMEOUT: Duration = Duration::from_secs(10);
const SESSION_IDLE_TIMEOUT: Duration = Duration::from_secs(30 * 60);

/// Unauthenticated central-link handshakes allowed at once from one IP.
const MAX_PREAUTH_PER_IP: usize = 4;
/// Unauthenticated Geek WebSocket handshakes allowed across every IP.
pub(super) const MAX_PREAUTH_TOTAL: usize = 32;

const LOG_CHUNK: usize = 1900;
pub(super) const LOG_CALL_CHARS: usize = 8 * 1024;
pub(super) const LOG_SESSION_CHARS: usize = 64 * 1024;

const RPC_INVALID_PARAMS: i64 = -32602;
const RPC_METHOD_NOT_FOUND: i64 = -32601;
const RPC_INTERNAL: i64 = -32603;

// ---------------------------------------------------------------------------
// Cipher (`gateway.js` class `p`) and compression (`Nr`)
// ---------------------------------------------------------------------------

/// AES-128-GCM with nonce `salt(8) || u32le(counter)`; wire `u32le(counter) || ct || tag(16)`.
pub(super) struct LinkCipher {
    key: LessSafeKey,
    salt: [u8; 8],
    send_ctr: u64,
    recv_last: u32,
}

impl LinkCipher {
    pub(super) fn new(material: &[u8]) -> Result<Self> {
        ensure!(material.len() >= 24, "link key material shorter than 24 bytes");
        let key = UnboundKey::new(&AES_128_GCM, &material[..16]).map_err(|_| anyhow!("bad AES key"))?;
        let mut salt = [0u8; 8];
        salt.copy_from_slice(&material[16..24]);
        Ok(Self { key: LessSafeKey::new(key), salt, send_ctr: 1, recv_last: 0 })
    }

    /// Start sending at `ctr` (the peer accepts any counter above the last one it saw).
    pub(super) fn skip_send_counter_to(&mut self, ctr: u64) {
        self.send_ctr = self.send_ctr.max(ctr);
    }

    fn nonce(&self, ctr: u32) -> Nonce {
        let mut n = [0u8; 12];
        n[..8].copy_from_slice(&self.salt);
        n[8..].copy_from_slice(&ctr.to_le_bytes());
        Nonce::assume_unique_for_key(n)
    }

    pub(super) fn encrypt(&mut self, pt: &[u8]) -> Result<Vec<u8>> {
        ensure!(self.send_ctr <= u32::MAX as u64, "link send counter exhausted");
        let ctr = self.send_ctr as u32;
        self.send_ctr += 1;
        let mut buf = Vec::with_capacity(4 + pt.len() + 16);
        buf.extend_from_slice(&ctr.to_le_bytes());
        let mut body = pt.to_vec();
        self.key
            .seal_in_place_append_tag(self.nonce(ctr), Aad::empty(), &mut body)
            .map_err(|_| anyhow!("AES-GCM seal failed"))?;
        buf.extend_from_slice(&body);
        Ok(buf)
    }

    pub(super) fn decrypt(&mut self, wire: &[u8]) -> Result<Vec<u8>> {
        ensure!(wire.len() >= 4 + 16, "link frame shorter than counter + tag");
        let ctr = u32::from_le_bytes([wire[0], wire[1], wire[2], wire[3]]);
        ensure!(ctr > self.recv_last, "link frame replayed");
        let mut body = wire[4..].to_vec();
        let pt_len = self
            .key
            .open_in_place(self.nonce(ctr), Aad::empty(), &mut body)
            .map_err(|_| anyhow!("authentication or decryption failed"))?
            .len();
        self.recv_last = ctr;
        body.truncate(pt_len);
        Ok(body)
    }
}

pub(super) fn compress(plain: &[u8]) -> Result<Vec<u8>> {
    let mut enc = DeflateEncoder::new(Vec::with_capacity(plain.len() / 2 + 16), Compression::fast());
    enc.write_all(plain)?;
    let z = enc.finish()?;
    let mut out = Vec::with_capacity(4 + z.len());
    out.extend_from_slice(&(plain.len() as u32).to_le_bytes());
    out.extend_from_slice(&z);
    Ok(out)
}

pub(super) fn decompress(raw: &[u8]) -> Result<Vec<u8>> {
    ensure!(raw.len() >= 4, "compressed frame shorter than length prefix");
    let dec = DeflateDecoder::new(&raw[4..]);
    let mut out = Vec::new();
    dec.take(MAX_JSONZ_BYTES as u64 + 1).read_to_end(&mut out)?;
    ensure!(out.len() <= MAX_JSONZ_BYTES, "decompressed frame exceeds 4 MiB");
    Ok(out)
}

// ---------------------------------------------------------------------------
// Session
// ---------------------------------------------------------------------------

pub(super) struct LinkCtx {
    /// Keys the per-test engine pin; production resolves the engine through `geek::current()`.
    #[cfg_attr(not(test), allow(dead_code))]
    pub data_dir: PathBuf,
    pub peer: SocketAddr,
    pub store: Arc<HubStore>,
    /// Unused since graphs moved into the engine (they used to publish `local/automation/reload`).
    #[allow(dead_code)]
    pub bus: Arc<MipsBus>,
    pub role_state: Arc<HubRoleState>,
    pub link_hub: Arc<UniHomeLinkHub>,
    pub geek_state: Arc<GeekUiState>,
}

/// `true` when the first client frame is the official binary `PROTOCOL_LIST`.
pub(super) fn is_protocol_list(opcode: u8, payload: &[u8]) -> bool {
    opcode == 0x2 && payload.first() == Some(&T_PROTOCOL_LIST)
}

/// Counts one unauthenticated handshake for an IP; released on drop or once the session is up.
pub(super) struct PreauthSlot(Arc<GeekUiState>, std::net::IpAddr);

impl PreauthSlot {
    pub(super) fn take(state: &Arc<GeekUiState>, ip: std::net::IpAddr) -> Option<Self> {
        let mut g = state.preauth.lock().unwrap_or_else(|e| e.into_inner());
        let n = g.entry(ip).or_insert(0);
        if *n >= MAX_PREAUTH_PER_IP {
            return None;
        }
        *n += 1;
        Some(Self(Arc::clone(state), ip))
    }
}

impl Drop for PreauthSlot {
    fn drop(&mut self) {
        let mut g = self.0.preauth.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(n) = g.get_mut(&self.1) {
            *n -= 1;
            if *n == 0 {
                g.remove(&self.1);
            }
        }
    }
}

/// Keeps authenticated sessions and normal HTTP work outside the WebSocket pre-auth cap.
pub(super) struct GlobalPreauthSlot(Arc<GeekUiState>);

impl GlobalPreauthSlot {
    pub(super) fn take(state: &Arc<GeekUiState>) -> Option<Self> {
        state
            .preauth_total
            .try_update(std::sync::atomic::Ordering::AcqRel, std::sync::atomic::Ordering::Acquire, |n| {
                (n < MAX_PREAUTH_TOTAL).then_some(n + 1)
            })
            .ok()?;
        Some(Self(Arc::clone(state)))
    }
}

impl Drop for GlobalPreauthSlot {
    fn drop(&mut self) {
        self.0.preauth_total.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
    }
}

async fn send(tcp: &mut TcpStream, kind: u8, body: &[u8]) -> Result<()> {
    let mut f = Vec::with_capacity(1 + body.len());
    f.push(kind);
    f.extend_from_slice(body);
    ws_write_frame(tcp, 0x2, &f).await
}

/// Read the next binary message, answering pings; `None` on close/EOF/timeout/cancel.
async fn next_msg(
    tcp: &mut TcpStream,
    rx: &mut BytesMut,
    asm: &mut WsAssembler,
    wait: Duration,
    cancel: &CancellationToken,
) -> Result<Option<Vec<u8>>> {
    let deadline = tokio::time::Instant::now() + wait;
    loop {
        while let Some((op, payload)) = asm.next(rx)? {
            match op {
                0x8 => {
                    let _ = ws_write_frame(tcp, 0x8, &[]).await;
                    return Ok(None);
                }
                0x9 => ws_write_frame(tcp, 0xA, &payload).await?,
                0x2 if !payload.is_empty() => return Ok(Some(payload)),
                // Text frames are a protocol violation for the official client; ignore them.
                _ => {}
            }
        }
        tokio::select! {
            _ = cancel.cancelled() => {
                let _ = ws_write_frame(tcp, 0x8, &[]).await;
                return Ok(None);
            }
            _ = tokio::time::sleep_until(deadline) => {
                let _ = ws_write_frame(tcp, 0x8, &[]).await;
                return Ok(None);
            }
            r = tcp.read_buf(rx) => {
                if r? == 0 {
                    return Ok(None);
                }
                if rx.len() > MAX_WS_FRAME_BYTES + 16 {
                    bail!("WebSocket rx buffer exceeded 1 MiB bound");
                }
            }
        }
    }
}

async fn fail(tcp: &mut TcpStream) -> Result<()> {
    let _ = send(tcp, T_ERROR, &[]).await;
    let _ = ws_write_frame(tcp, 0x8, &[]).await;
    Ok(())
}

fn offered_protocols(body: &[u8]) -> Vec<String> {
    let v: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
    let arr = v.as_array().cloned().or_else(|| v.get("protocols").and_then(|p| p.as_array()).cloned());
    arr.unwrap_or_default()
        .iter()
        .filter_map(|x| x.as_str().map(str::to_string))
        .collect()
}

/// Serve one official central-link session; `first` is the already-read `PROTOCOL_LIST` payload.
pub(super) async fn serve(
    tcp: &mut TcpStream,
    mut rx: BytesMut,
    mut asm: WsAssembler,
    first: Vec<u8>,
    ctx: LinkCtx,
    mut global_preauth: Option<GlobalPreauthSlot>,
    cancel: &CancellationToken,
) -> Result<()> {
    let peer_ip = ctx.peer.ip().to_canonical();
    let Some(preauth) = PreauthSlot::take(&ctx.geek_state, peer_ip) else {
        return fail(tcp).await;
    };
    if ctx.role_state.get() != ROLE_PRIMARY || !offered_protocols(&first[1..]).iter().any(|p| p == "passcode") {
        return fail(tcp).await;
    }
    let passcode = ctx.geek_state.passcode();
    if passcode.is_empty() || ctx.geek_state.ws_throttle.lock().await.check(peer_ip) {
        return fail(tcp).await;
    }
    send(tcp, T_SELECTED_PROTOCOL, br#"{"protocol":"passcode"}"#).await?;

    let mut pake = EcjpakeServer::new(&passcode)?;
    let Some(m) = next_msg(tcp, &mut rx, &mut asm, PASSCODE_STEP_TIMEOUT, cancel).await? else {
        return Ok(());
    };
    if m[0] != T_ECJPAKE_ROUND_ONE {
        return fail(tcp).await;
    }
    // Count the guess before any key material is exchanged, atomically with the lockout check,
    // so parallel connections cannot each get a free try; success clears it below.
    {
        let mut thr = ctx.geek_state.ws_throttle.lock().await;
        if thr.check(peer_ip) {
            drop(thr);
            return fail(tcp).await;
        }
        thr.record_fail(peer_ip);
    }
    let Ok(r1) = pake.read_client_round_one(&m[1..]) else {
        return fail(tcp).await;
    };
    send(tcp, T_ECJPAKE_ROUND_ONE, &r1).await?;

    let Some(m) = next_msg(tcp, &mut rx, &mut asm, HANDSHAKE_STEP_TIMEOUT, cancel).await? else {
        return Ok(());
    };
    if m[0] != T_ECJPAKE_ROUND_TWO {
        return fail(tcp).await;
    }
    let Ok(r2) = pake.read_client_round_two(&m[1..]) else {
        return fail(tcp).await;
    };
    let Some(shared) = pake.session_key() else {
        return fail(tcp).await;
    };
    send(tcp, T_ECJPAKE_ROUND_TWO, &r2).await?;

    let Some(m) = next_msg(tcp, &mut rx, &mut asm, HANDSHAKE_STEP_TIMEOUT, cancel).await? else {
        return Ok(());
    };
    if m[0] != T_SESSION_KEY_EXCHANGE {
        return fail(tcp).await;
    }
    let mut kex = LinkCipher::new(&shared)?;
    // A wrong passcode yields a different shared key, so the GCM tag check is the passcode check.
    let client_keys = match kex.decrypt(&m[1..]) {
        Ok(k) if k.len() == 24 => k,
        _ => {
            tracing::info!(peer = %peer_ip, "Geek central link: passcode rejected");
            return fail(tcp).await;
        }
    };
    ctx.geek_state.ws_throttle.lock().await.reset(peer_ip);
    let recv = LinkCipher::new(&client_keys)?;
    let mut own = [0u8; 24];
    SystemRandom::new().fill(&mut own).map_err(|_| anyhow!("system RNG failure"))?;
    let send_c = LinkCipher::new(&own)?;
    // The client sealed its keys under this key with counter 1; never reuse that nonce.
    kex.skip_send_counter_to(2);
    let sealed = kex.encrypt(&own)?;
    send(tcp, T_SESSION_KEY_EXCHANGE, &sealed).await?;
    drop(preauth);
    drop(global_preauth.take());
    tracing::info!(peer = %peer_ip, "Geek central link: secure session established");

    let res = data_loop(tcp, rx, asm, &ctx, recv, send_c, cancel).await;
    // Official `onSecureSessionClosed`: auto backup only while this hub still owns the role.
    if ctx.role_state.get() == ROLE_PRIMARY {
        let (store, engine) = (backup::store_for(&ctx.data_dir), engine_for(&ctx));
        tokio::spawn(async move { backup::auto_backup_on_session_close(&store, engine).await });
    }
    res
}

/// The encrypted request/response loop of an established session.
async fn data_loop(
    tcp: &mut TcpStream,
    mut rx: BytesMut,
    mut asm: WsAssembler,
    ctx: &LinkCtx,
    mut recv: LinkCipher,
    mut send_c: LinkCipher,
    cancel: &CancellationToken,
) -> Result<()> {
    let mut log_budget = LOG_SESSION_CHARS;
    loop {
        let Some(m) = next_msg(tcp, &mut rx, &mut asm, SESSION_IDLE_TIMEOUT, cancel).await? else {
            return Ok(());
        };
        if m[0] != T_DATA {
            continue;
        }
        let Ok(plain) = recv.decrypt(&m[1..]) else {
            return fail(tcp).await;
        };
        let req: Value = match decompress(&plain).and_then(|j| Ok(serde_json::from_slice(&j)?)) {
            Ok(v) => v,
            Err(_) => continue,
        };
        // Replies to server-initiated calls carry no `method`; we never issue any.
        let (Some(id), Some(method)) = (req.get("id").cloned(), req.get("method").and_then(|m| m.as_str())) else {
            continue;
        };
        let Some(name) = method.strip_prefix("/api/") else {
            continue;
        };
        let params = req.get("params").cloned().unwrap_or(Value::Null);
        if ctx.role_state.get() != ROLE_PRIMARY {
            return fail(tcp).await;
        }
        let mut resp = json!({"jsonrpc": "2.0", "id": id});
        match dispatch(ctx, name, &params, &mut log_budget).await {
            // Official `result = handlerReturn ?? {}`.
            Ok(result) => resp["result"] = if result.is_null() { json!({}) } else { result },
            Err(ApiError(code, message)) => resp["error"] = json!({"code": code, "message": message}),
        }
        let out = compress(&serde_json::to_vec(&resp)?)?;
        let sealed = send_c.encrypt(&out)?;
        send(tcp, T_DATA, &sealed).await?;
    }
}

// ---------------------------------------------------------------------------
// JSON-RPC API: the autoWebConfig front end over the native geek engine
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub(super) struct ApiError(pub(super) i64, pub(super) String);

/// autoWebConfig `jsonrpcError(msg, INVALID_PARAMS)`.
fn bad(msg: &str) -> ApiError {
    ApiError(RPC_INVALID_PARAMS, msg.to_string())
}

/// A plain `Error` inside autoWebConfig (`code ?? -32603`).
fn internal(e: impl std::fmt::Display) -> ApiError {
    ApiError(RPC_INTERNAL, e.to_string())
}

impl From<geek::ApiError> for ApiError {
    fn from(e: geek::ApiError) -> Self {
        Self(e.code, e.message)
    }
}

/// Official kvstore limits (autoWebConfig `kvWrite`).
const KV_LIMIT: usize = 1000;
/// Hot-data table holding the UI key/value store (official sub-table `kvstore`).
pub(super) const KV_TABLE: &str = "autoWebConfig_kvstore";
/// The only backup provider the official UI uses.
const BACKUP_FROM: &str = "fds";

/// JS `string.length` (UTF-16 code units).
fn js_len(s: &str) -> usize {
    s.encode_utf16().count()
}

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> Result<T, ApiError> + Send + 'static) -> Result<T, ApiError> {
    tokio::task::spawn_blocking(f).await.map_err(internal)?
}

/// `typeof p !== "object" || p === null` -> `Invalid msg` (a JS array passes, as it does there).
fn need_msg(p: &Value) -> Result<(), ApiError> {
    if p.is_object() || p.is_array() {
        Ok(())
    } else {
        Err(bad("Invalid msg"))
    }
}

/// `getGraph`/`deleteGraph` wrapper: `id` must be a string without `/`.
fn need_graph_id(p: &Value) -> Result<(), ApiError> {
    need_msg(p)?;
    match p.get("id").and_then(Value::as_str) {
        Some(id) if !id.contains('/') => Ok(()),
        _ => Err(bad("Invalid id")),
    }
}

fn need_key(p: &Value) -> Result<String, ApiError> {
    need_msg(p)?;
    p.get("key").and_then(Value::as_str).map(str::to_string).ok_or_else(|| bad("Invalid key"))
}

/// The engine, or the error a caller sees while autoLocal is not serving.
fn ready(engine: Option<Arc<GeekEngine>>) -> Result<Arc<GeekEngine>, ApiError> {
    engine.ok_or_else(|| internal("autoLocal service not ready"))
}

/// Known-issue table of the official `AllowAndBlockList` (models with a documented quirk).
fn known_issue(model: &str) -> Option<Value> {
    matches!(model, "chuangmi.plug.m3" | "viomi.vacuum.v6" | "dmaker.airfresh.t2017")
        .then(|| json!([{"code": 1, "info": "离线时功能异常"}]))
}

/// Engines tests pin per data dir (`Some(None)` = "autoLocal not running"), so parallel tests
/// never share the process-wide slot.
#[cfg(test)]
pub(super) static TEST_ENGINES: std::sync::Mutex<Vec<(PathBuf, Option<Arc<GeekEngine>>)>> = std::sync::Mutex::new(Vec::new());

/// The engine serving this hub, if the geek engine is running (primary with the feature on).
fn engine_for(#[cfg_attr(not(test), allow(unused_variables))] ctx: &LinkCtx) -> Option<Arc<GeekEngine>> {
    #[cfg(test)]
    if let Some((_, e)) = TEST_ENGINES.lock().unwrap_or_else(|e| e.into_inner()).iter().find(|(d, _)| *d == ctx.data_dir) {
        return e.clone();
    }
    geek::current()
}

pub(super) fn take_log_chars(info: &str, budget: &mut usize) -> Vec<char> {
    let limit = LOG_CALL_CHARS.min(*budget);
    let chars: Vec<char> = info.chars().take(limit).collect();
    *budget = budget.saturating_sub(chars.len());
    chars
}

pub(super) async fn dispatch(
    ctx: &LinkCtx,
    name: &str,
    p: &Value,
    log_budget: &mut usize,
) -> Result<Value, ApiError> {
    let engine = engine_for(ctx);
    match name {
        "getDevList" => dev_list(ctx).await,
        "getHomeLocation" => {
            let dir = ctx.data_dir.clone();
            blocking(move || Ok(HomeInfo::read(&dir).location_json())).await
        }
        // ---- autoLocal graph APIs
        "getGraphList" => Ok(ready(engine)?.get_graph_list().await?),
        "getNodeVersion" => Ok(ready(engine)?.get_node_version().await?),
        "getGraph" => {
            need_graph_id(p)?;
            Ok(ready(engine)?.get_graph(p.clone()).await?)
        }
        "deleteGraph" => {
            need_graph_id(p)?;
            mark_dirty(ctx);
            Ok(ready(engine)?.delete_graph(p.clone()).await?)
        }
        "setGraph" => {
            need_msg(p)?;
            mark_dirty(ctx);
            Ok(ready(engine)?.set_graph(p.clone()).await?)
        }
        "changeGraphConfig" => {
            need_msg(p)?;
            mark_dirty(ctx);
            Ok(ready(engine)?.change_graph_config(p.clone()).await?)
        }
        "getLog" => {
            need_msg(p)?;
            if !p.get("num").is_some_and(Value::is_number) {
                return Err(bad("Invalid num"));
            }
            Ok(ready(engine)?.get_log(p.clone()).await?)
        }
        // ---- autoLocal variable APIs (every one needs an object, even getVarScopeList)
        "getVarScopeList" | "getVarList" | "createVar" | "deleteVar" | "setVarConfig" | "getVarConfig"
        | "setVarValue" | "getVarValue" => {
            need_msg(p)?;
            if matches!(name, "createVar" | "deleteVar") {
                mark_dirty(ctx);
            }
            let g = ready(engine)?;
            let p = p.clone();
            Ok(match name {
                "getVarScopeList" => g.get_var_scope_list().await?,
                "getVarList" => g.get_var_list(p).await?,
                "createVar" => g.create_var(p).await?,
                "deleteVar" => g.delete_var(p).await?,
                "setVarConfig" => g.set_var_config(p).await?,
                "getVarConfig" => g.get_var_config(p).await?,
                "setVarValue" => g.set_var_value(p).await?,
                _ => g.get_var_value(p).await?,
            })
        }
        // ---- autoWebConfig key/value store and logging
        "kvList" | "kvRead" | "kvWrite" | "kvDelete" => kv_api(ctx, name, p).await,
        "log" => {
            need_msg(p)?;
            let Some(info) = p.get("info").and_then(Value::as_str) else {
                return Err(bad("Invalid key"));
            };
            let chars = take_log_chars(info, log_budget);
            for chunk in chars.chunks(LOG_CHUNK) {
                tracing::info!(target: "geek_ui_log", "{}", chunk.iter().collect::<String>());
            }
            Ok(json!({}))
        }
        // ---- backup page: local store behind the FDS-shaped API (see `geek::backup`)
        "getBackupList" | "createBackup" | "downloadBackup" | "generateBackup" | "loadBackup" | "deleteBackup"
        | "getBackupProgress" | "setBackupConfig" | "getBackupConfig" => backup_api(ctx, engine, name, p).await,
        _ => Err(ApiError(RPC_METHOD_NOT_FOUND, format!("/api/{name} not found"))),
    }
}

/// Official `#e = true`: the UI changed rules or variables (arms the auto backup).
fn mark_dirty(ctx: &LinkCtx) {
    backup::store_for(&ctx.data_dir).mark_dirty();
}

/// Official parameter checks of the backup wrappers, then the provider check, then the local store.
async fn backup_api(ctx: &LinkCtx, engine: Option<Arc<GeekEngine>>, name: &str, p: &Value) -> Result<Value, ApiError> {
    let obj = |v: Option<&Value>| v.is_some_and(Value::is_object);
    let strs = |keys: &[&str]| keys.iter().all(|k| p.get("params").and_then(|x| x.get(k)).is_some_and(Value::is_string));
    if matches!(name, "setBackupConfig" | "getBackupConfig") {
        need_msg(p)?;
    }
    let params = p.get("params");
    match name {
        "createBackup" => {
            if !obj(params) {
                return Err(bad("Invalid params"));
            }
            if !strs(&["fileName"]) {
                return Err(bad("Invalid fileName"));
            }
        }
        "downloadBackup" | "generateBackup" | "loadBackup" | "deleteBackup" => {
            if !obj(params) {
                return Err(bad("Invalid params"));
            }
            if !strs(&["did", "fileName", "ts"]) {
                return Err(bad("Invalid params item"));
            }
        }
        "getBackupProgress" => {
            if !obj(params) {
                return Err(bad("Invalid params"));
            }
            if !params.and_then(|x| x.get("progress_id")).is_some_and(Value::is_number) {
                return Err(bad("Invalid params item"));
            }
        }
        "setBackupConfig" if !obj(params) => return Err(bad("Invalid params")),
        _ => {}
    }
    if p.get("from").and_then(Value::as_str) != Some(BACKUP_FROM) {
        return Err(internal("Not supported from"));
    }
    let store = backup::store_for(&ctx.data_dir);
    let field = |k: &str| params.and_then(|x| x.get(k)).and_then(Value::as_str).unwrap_or_default();
    Ok(match name {
        "getBackupList" => backup::api_list(&store).await?,
        "createBackup" => backup::api_create(&store, &ready(engine)?, field("fileName")).await?,
        "downloadBackup" => backup::api_download(&store, field("did"), field("ts"), field("fileName")).await?,
        "generateBackup" => backup::api_generate(&store, field("did"), field("ts"), field("fileName")).await?,
        "loadBackup" => backup::api_load(&store, &ready(engine)?, field("did"), field("ts"), field("fileName")).await?,
        "deleteBackup" => backup::api_delete(&store, params.unwrap_or(&Value::Null)).await?,
        "getBackupProgress" => {
            let id = params.and_then(|x| x.get("progress_id")).and_then(Value::as_f64).unwrap_or(f64::NAN);
            backup::api_progress(&store, id as i64)?
        }
        "setBackupConfig" => {
            let (s, cfg) = (Arc::clone(&store), params.cloned().unwrap_or(Value::Null));
            blocking(move || s.set_config(&cfg).map_err(ApiError::from)).await?;
            Value::Null
        }
        _ => store.config(),
    })
}

async fn dev_list(ctx: &LinkCtx) -> Result<Value, ApiError> {
    let store = Arc::clone(&ctx.store);
    let live = ctx.link_hub.online_by_did();
    blocking(move || {
        let display = store.device_display_fields().map_err(internal)?;
        let mut list = Map::new();
        for d in store.list_devices().map_err(internal)? {
            if d.did.is_empty() {
                continue;
            }
            let online = live.get(&d.did).copied().unwrap_or(matches!(d.online.as_str(), "1" | "true"));
            let (icon, model_name) = display.get(&d.did).cloned().unwrap_or_default();
            let spec = d.urn.split(':').nth(1).unwrap_or("");
            let mut o = json!({
                "specV2Access": spec == "miot-spec-v2",
                "specV3Access": spec == "aiot-spec-v3",
                "online": online,
                "pushAvailable": true,
                "name": d.dev_name,
                "model": d.model,
                "modelName": if model_name.is_empty() { d.model.clone() } else { model_name },
                "urn": d.urn,
                "roomId": d.roomid,
                "roomName": d.room_name,
                "icon": icon,
            });
            if let Some(k) = known_issue(&d.model) {
                o["knownIssue"] = k;
            }
            list.insert(d.did.clone(), o);
        }
        Ok(json!({"devList": list}))
    })
    .await
}

fn kv_decode(raw: &str) -> Value {
    serde_json::from_str(raw).unwrap_or_else(|_| Value::String(raw.to_string()))
}

/// `KVStore` (hot table [`KV_TABLE`]; the value column holds the JSON text).
async fn kv_api(ctx: &LinkCtx, name: &str, p: &Value) -> Result<Value, ApiError> {
    let store = Arc::clone(&ctx.store);
    match name {
        "kvList" => blocking(move || {
            store.hot_ensure_table(KV_TABLE).map_err(internal)?;
            Ok(Value::Array(store.hot_dump(KV_TABLE).map_err(internal)?.into_keys().map(Value::String).collect()))
        })
        .await,
        "kvRead" => {
            let key = need_key(p)?;
            blocking(move || {
                store.hot_ensure_table(KV_TABLE).map_err(internal)?;
                match store.hot_get(KV_TABLE, &key).map_err(internal)? {
                    Some(raw) => Ok(kv_decode(&raw)),
                    None => Err(internal("Key not found")),
                }
            })
            .await
        }
        "kvWrite" => {
            let key = need_key(p)?;
            let Some(value) = p.get("value").cloned() else {
                return Err(bad("Invalid value"));
            };
            if js_len(&key) > KV_LIMIT {
                return Err(bad("Key too long (>1000)"));
            }
            let text = geek::js::json_stringify(&value);
            blocking(move || {
                store.hot_ensure_table(KV_TABLE).map_err(internal)?;
                // Official order: key length, key count (before the new key counts), value length.
                if store.hot_dump(KV_TABLE).map_err(internal)?.len() > KV_LIMIT {
                    return Err(bad("Too many keys (>1000)"));
                }
                if js_len(&text) > KV_LIMIT {
                    return Err(bad("Value too long (>1000)"));
                }
                store.hot_set(KV_TABLE, &key, &text).map_err(internal)?;
                Ok(json!({}))
            })
            .await
        }
        _ => {
            let key = need_key(p)?;
            blocking(move || {
                store.hot_ensure_table(KV_TABLE).map_err(internal)?;
                store.hot_delete_keys(KV_TABLE, &[key]).map_err(internal)?;
                Ok(json!({}))
            })
            .await
        }
    }
}
