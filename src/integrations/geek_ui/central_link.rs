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
use crate::primary::automation::{decode_jsonz, MAX_JSONZ_BYTES};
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
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};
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

pub(super) const MAX_GRAPHS: usize = 512;
const MAX_VARS_PER_SCOPE: usize = 1024;
const MAX_SCOPES: usize = 1024;
const MAX_ID_LEN: usize = 128;
const GLOBAL_SCOPE: &str = "global";
/// Whole variable store on disk; every change rewrites it, so keep it small.
const MAX_VARS_FILE_BYTES: usize = 1024 * 1024;
/// One variable's string value or `userData`, serialized.
const MAX_VAR_FIELD_BYTES: usize = 4096;
/// Unauthenticated central-link handshakes allowed at once from one IP.
const MAX_PREAUTH_PER_IP: usize = 4;

const RPC_INVALID_PARAMS: i64 = -32602;
const RPC_METHOD_NOT_FOUND: i64 = -32601;
const RPC_INTERNAL: i64 = -32603;

static WRITE_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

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
    pub data_dir: PathBuf,
    pub peer: SocketAddr,
    pub store: Arc<HubStore>,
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
struct PreauthSlot(Arc<GeekUiState>, std::net::IpAddr);

impl PreauthSlot {
    fn take(state: &Arc<GeekUiState>, ip: std::net::IpAddr) -> Option<Self> {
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
    cancel: &CancellationToken,
) -> Result<()> {
    let peer_ip = ctx.peer.ip().to_canonical();
    let Some(_preauth) = PreauthSlot::take(&ctx.geek_state, peer_ip) else {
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
    let mut recv = LinkCipher::new(&client_keys)?;
    let mut own = [0u8; 24];
    SystemRandom::new().fill(&mut own).map_err(|_| anyhow!("system RNG failure"))?;
    let mut send_c = LinkCipher::new(&own)?;
    // The client sealed its keys under this key with counter 1; never reuse that nonce.
    kex.skip_send_counter_to(2);
    let sealed = kex.encrypt(&own)?;
    send(tcp, T_SESSION_KEY_EXCHANGE, &sealed).await?;
    drop(_preauth);
    tracing::info!(peer = %peer_ip, "Geek central link: secure session established");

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
        let mut resp = json!({"jsonrpc": "2.0", "id": id});
        match dispatch(&ctx, name, &params).await {
            Ok(result) => resp["result"] = result,
            Err(ApiError(code, message)) => resp["error"] = json!({"code": code, "message": message}),
        }
        let out = compress(&serde_json::to_vec(&resp)?)?;
        let sealed = send_c.encrypt(&out)?;
        send(tcp, T_DATA, &sealed).await?;
    }
}

// ---------------------------------------------------------------------------
// JSON-RPC API backed by native data
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub(super) struct ApiError(i64, String);

fn bad(msg: &str) -> ApiError {
    ApiError(RPC_INVALID_PARAMS, msg.to_string())
}

fn internal(e: impl std::fmt::Display) -> ApiError {
    ApiError(RPC_INTERNAL, e.to_string())
}

fn valid_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_ID_LEN
        && !s.starts_with('.')
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

fn str_param<'a>(p: &'a Value, key: &str) -> Result<&'a str, ApiError> {
    p.get(key).and_then(|v| v.as_str()).ok_or_else(|| bad(&format!("Invalid params.{key}")))
}

fn require_primary(ctx: &LinkCtx) -> Result<(), ApiError> {
    if ctx.role_state.get() == ROLE_PRIMARY {
        Ok(())
    } else {
        Err(ApiError(-4003, "secondary role".into()))
    }
}

pub(super) fn graphs_dir(data_dir: &Path) -> PathBuf {
    data_dir.join("share/custom/autoLocal/graphs")
}

pub(super) fn vars_path(data_dir: &Path) -> PathBuf {
    data_dir.join("share/custom/autoLocal/geek_vars.json")
}

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> Result<T, ApiError> + Send + 'static) -> Result<T, ApiError> {
    tokio::task::spawn_blocking(f).await.map_err(internal)?
}

pub(super) async fn dispatch(ctx: &LinkCtx, name: &str, p: &Value) -> Result<Value, ApiError> {
    let dd = ctx.data_dir.clone();
    match name {
        "getDevList" => {
            let store = Arc::clone(&ctx.store);
            let live = ctx.link_hub.online_by_did();
            blocking(move || {
                let mut list = Map::new();
                for d in store.list_devices().map_err(internal)? {
                    if d.did.is_empty() || d.urn.is_empty() {
                        continue;
                    }
                    let online = live.get(&d.did).copied().unwrap_or(matches!(d.online.as_str(), "1" | "true"));
                    list.insert(
                        d.did.clone(),
                        json!({
                            "online": online,
                            "pushAvailable": true,
                            "specV2Access": true,
                            "model": d.model,
                            "modelName": d.model,
                            "urn": d.urn,
                            "roomId": d.roomid,
                            "roomName": d.room_name,
                            "name": d.dev_name,
                        }),
                    );
                }
                Ok(json!({"devList": list}))
            })
            .await
        }
        "getGraphList" => blocking(move || Ok(Value::Array(list_graph_cfgs(&graphs_dir(&dd))?))).await,
        "getGraph" => {
            let id = str_param(p, "id")?.to_string();
            if !valid_id(&id) {
                return Err(bad("Invalid params.id"));
            }
            blocking(move || {
                let g = read_graph(&graphs_dir(&dd), &id)?.ok_or_else(|| bad("graph not found"))?;
                Ok(json!({"nodes": g.get("nodes").cloned().unwrap_or_else(|| json!([]))}))
            })
            .await
        }
        "setGraph" => {
            require_primary(ctx)?;
            let id = str_param(p, "id")?.to_string();
            let cfg = p.get("cfg").cloned().ok_or_else(|| bad("Invalid params.cfg"))?;
            let nodes = p.get("nodes").cloned().ok_or_else(|| bad("Invalid params.nodes"))?;
            check_cfg(&id, &cfg)?;
            if !nodes.is_array() {
                return Err(bad("Invalid params.nodes"));
            }
            // A graph the engine cannot parse would make every later reload fail.
            let graph = json!({"id": id, "nodes": nodes, "cfg": cfg});
            if let Err(e) = serde_json::from_value::<crate::primary::automation::AutomationGraph>(graph.clone()) {
                return Err(bad(&format!("Invalid nodes: {e}")));
            }
            let _g = WRITE_LOCK.lock().await;
            blocking(move || {
                let dir = graphs_dir(&dd);
                if read_graph(&dir, &id)?.is_none() && count_graphs(&dir) >= MAX_GRAPHS {
                    return Err(bad("too many graphs"));
                }
                write_graph(&dir, &id, &graph)
            })
            .await?;
            ctx.bus.publish("local/automation/reload", b"{}".to_vec());
            Ok(json!({}))
        }
        "changeGraphConfig" => {
            require_primary(ctx)?;
            let id = str_param(p, "id")?.to_string();
            check_cfg(&id, p)?;
            let cfg = p.clone();
            let _g = WRITE_LOCK.lock().await;
            blocking(move || {
                let dir = graphs_dir(&dd);
                let mut g = read_graph(&dir, &id)?.ok_or_else(|| bad("graph not found"))?;
                g["cfg"] = cfg;
                write_graph(&dir, &id, &g)
            })
            .await?;
            ctx.bus.publish("local/automation/reload", b"{}".to_vec());
            Ok(json!({}))
        }
        "deleteGraph" => {
            require_primary(ctx)?;
            let id = str_param(p, "id")?.to_string();
            if !valid_id(&id) {
                return Err(bad("Invalid params.id"));
            }
            let _g = WRITE_LOCK.lock().await;
            blocking(move || {
                let dir = graphs_dir(&dd);
                for ext in ["jsonz", "json"] {
                    match std::fs::remove_file(dir.join(format!("{id}.{ext}"))) {
                        Ok(()) => {}
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                        Err(e) => return Err(internal(e)),
                    }
                }
                let mut vars = load_vars(&dd)?;
                if vars.remove(&format!("R{id}")).is_some() {
                    save_vars(&dd, &vars)?;
                }
                Ok(())
            })
            .await?;
            ctx.bus.publish("local/automation/reload", b"{}".to_vec());
            Ok(json!({}))
        }
        "getVarScopeList" => blocking(move || {
            let vars = load_vars(&dd)?;
            let mut scopes = vec![GLOBAL_SCOPE.to_string()];
            scopes.extend(vars.keys().filter(|k| k.as_str() != GLOBAL_SCOPE).cloned());
            Ok(json!({"scopes": scopes}))
        })
        .await,
        "getVarList" => {
            let scope = str_param(p, "scope")?.to_string();
            blocking(move || Ok(Value::Object(load_vars(&dd)?.remove(&scope).unwrap_or_default()))).await
        }
        "getVarConfig" | "getVarValue" => {
            let scope = str_param(p, "scope")?.to_string();
            let id = str_param(p, "id")?.to_string();
            let want_value = name == "getVarValue";
            blocking(move || {
                let vars = load_vars(&dd)?;
                let v = vars.get(&scope).and_then(|s| s.get(&id)).ok_or_else(|| bad("variable not found"))?;
                Ok(if want_value {
                    json!({"value": v.get("value").cloned().unwrap_or(Value::Null)})
                } else {
                    json!({"type": v.get("type"), "userData": v.get("userData").cloned().unwrap_or(Value::Null)})
                })
            })
            .await
        }
        "createVar" | "setVarConfig" | "setVarValue" | "deleteVar" => {
            require_primary(ctx)?;
            let scope = str_param(p, "scope")?.to_string();
            if !(scope == GLOBAL_SCOPE || scope.strip_prefix('R').is_some_and(valid_id)) {
                return Err(bad("Invalid params.scope"));
            }
            let p = p.clone();
            let op = name.to_string();
            let _g = WRITE_LOCK.lock().await;
            blocking(move || {
                let mut vars = load_vars(&dd)?;
                mutate_vars(&mut vars, &op, &scope, &p)?;
                save_vars(&dd, &vars)
            })
            .await?;
            Ok(json!({}))
        }
        "getLog" => Ok(json!("")),
        "getBackupList" | "createBackup" | "downloadBackup" | "generateBackup" | "loadBackup" | "deleteBackup"
        | "getBackupProgress" | "setBackupConfig" | "getBackupConfig" => {
            Err(ApiError(RPC_INTERNAL, "cloud backup is not available on XiaomiHub; use local export".into()))
        }
        _ => Err(ApiError(RPC_METHOD_NOT_FOUND, format!("/api/{name} not found"))),
    }
}

fn check_cfg(id: &str, cfg: &Value) -> Result<(), ApiError> {
    if !valid_id(id) {
        return Err(bad("Invalid params.id"));
    }
    if cfg.get("id").and_then(|v| v.as_str()) != Some(id) {
        return Err(bad("cfg.id and id not matching"));
    }
    if !cfg.get("enable").is_some_and(Value::is_boolean) {
        return Err(bad("Invalid cfg.enable"));
    }
    Ok(())
}

fn count_graphs(dir: &Path) -> usize {
    std::fs::read_dir(dir)
        .map(|rd| {
            rd.flatten()
                .filter(|e| e.path().extension().is_some_and(|x| x == "jsonz" || x == "json"))
                .count()
        })
        .unwrap_or(0)
}

fn read_graph(dir: &Path, id: &str) -> Result<Option<Value>, ApiError> {
    for ext in ["jsonz", "json"] {
        let path = dir.join(format!("{id}.{ext}"));
        let meta = match std::fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(internal(e)),
        };
        if !meta.file_type().is_file() || meta.len() > MAX_JSONZ_BYTES as u64 {
            return Err(internal("graph file is not a regular file within 4 MiB"));
        }
        let raw = read_nofollow(&path)?;
        let plain = if ext == "jsonz" { decode_jsonz(&raw).map_err(internal)? } else { raw };
        return serde_json::from_slice(&plain).map(Some).map_err(internal);
    }
    Ok(None)
}

/// Read a regular file without following symlinks, bounded to the 4 MiB graph limit.
fn read_nofollow(path: &Path) -> Result<Vec<u8>, ApiError> {
    let (file, meta) = crate::secondary::open_nofollow_read(path).map_err(internal)?;
    let mut raw = Vec::with_capacity((meta.len() as usize).min(64 * 1024));
    file.take(MAX_JSONZ_BYTES as u64 + 1).read_to_end(&mut raw).map_err(internal)?;
    if raw.len() > MAX_JSONZ_BYTES {
        return Err(internal("file exceeds 4 MiB"));
    }
    Ok(raw)
}

pub(super) fn write_graph(dir: &Path, id: &str, graph: &Value) -> Result<(), ApiError> {
    let plain = serde_json::to_vec(graph).map_err(internal)?;
    if plain.len() > MAX_JSONZ_BYTES {
        return Err(bad("graph exceeds 4 MiB"));
    }
    std::fs::create_dir_all(dir).map_err(internal)?;
    let z = compress(&plain).map_err(internal)?;
    crate::config::atomic_write_bytes(&dir.join(format!("{id}.jsonz")), &z, 0o600).map_err(internal)?;
    // A stale plain-JSON twin would load as a duplicate rule.
    let _ = std::fs::remove_file(dir.join(format!("{id}.json")));
    Ok(())
}

/// Identity of a file's content as far as `stat` can tell: length, mtime and (unix) inode.
/// Atomic writes rename a new inode into place, so they always change the signature.
#[derive(Clone, Copy, PartialEq, Eq)]
struct FileSig {
    len: u64,
    mtime: Option<SystemTime>,
    #[cfg(unix)]
    ino: u64,
}

impl FileSig {
    fn of(meta: &std::fs::Metadata) -> Self {
        #[cfg(unix)]
        use std::os::unix::fs::MetadataExt;
        Self {
            len: meta.len(),
            mtime: meta.modified().ok(),
            #[cfg(unix)]
            ino: meta.ino(),
        }
    }

    /// A same-length in-place edit inside the filesystem's mtime tick is invisible to the
    /// signature, so a file touched within the last second is never trusted for caching.
    fn settled(&self) -> bool {
        self.mtime
            .and_then(|m| SystemTime::now().duration_since(m).ok())
            .is_some_and(|age| age >= Duration::from_secs(1))
    }
}

/// Parsed `cfg` per graph file path, validated by [`FileSig`].
static GRAPH_CFG_CACHE: Mutex<Option<HashMap<PathBuf, (FileSig, Value)>>> = Mutex::new(None);
/// Parsed variable store per `geek_vars.json` path, validated by [`FileSig`].
static VARS_CACHE: Mutex<Option<HashMap<PathBuf, (FileSig, VarStore)>>> = Mutex::new(None);
const MAX_VARS_CACHE_FILES: usize = 8;

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

#[cfg(test)]
pub(super) fn graph_cache_paths(dir: &Path) -> Vec<PathBuf> {
    lock(&GRAPH_CFG_CACHE).as_ref().map_or_else(Vec::new, |m| m.keys().filter(|p| p.parent() == Some(dir)).cloned().collect())
}

#[cfg(test)]
pub(super) fn vars_cached(path: &Path) -> bool {
    lock(&VARS_CACHE).as_ref().is_some_and(|m| m.contains_key(path))
}

/// Cached equivalent of `read_graph(dir, id)` + cfg extraction. `None` = missing or unreadable.
fn graph_cfg_cached(dir: &Path, id: &str) -> Option<Value> {
    for ext in ["jsonz", "json"] {
        let path = dir.join(format!("{id}.{ext}"));
        let meta = match std::fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(_) => return None,
        };
        let sig = FileSig::of(&meta);
        if let Some((s, cfg)) = lock(&GRAPH_CFG_CACHE).as_ref().and_then(|m| m.get(&path)) {
            if *s == sig {
                return Some(cfg.clone());
            }
        }
        // Parse outside the lock. A jsonz file that fails to load hides its .json twin, as in read_graph.
        let g = read_graph(dir, id).ok().flatten()?;
        let cfg = match g.get("cfg") {
            Some(c) if c.is_object() => c.clone(),
            _ => json!({"id": id, "enable": true, "userData": {"name": id}}),
        };
        if sig.settled() {
            let mut guard = lock(&GRAPH_CFG_CACHE);
            let map = guard.get_or_insert_with(HashMap::new);
            if map.len() >= MAX_GRAPHS && !map.contains_key(&path) {
                map.clear();
            }
            map.insert(path, (sig, cfg.clone()));
        }
        return Some(cfg);
    }
    None
}

pub(super) fn list_graph_cfgs(dir: &Path) -> Result<Vec<Value>, ApiError> {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return Ok(Vec::new());
    };
    let mut ids: Vec<String> = rd
        .flatten()
        .filter_map(|e| {
            let p = e.path();
            let ext = p.extension()?.to_str()?;
            if !matches!(ext, "jsonz" | "json") {
                return None;
            }
            let stem = p.file_stem()?.to_str()?.to_string();
            valid_id(&stem).then_some(stem)
        })
        .collect();
    ids.sort();
    ids.dedup();
    let mut out = Vec::with_capacity(ids.len());
    for id in ids.iter().take(MAX_GRAPHS) {
        if let Some(cfg) = graph_cfg_cached(dir, id) {
            out.push(cfg);
        }
    }
    // Drop entries of this directory whose file vanished or fell outside the listing.
    let live: std::collections::HashSet<&str> = ids.iter().take(MAX_GRAPHS).map(String::as_str).collect();
    if let Some(map) = lock(&GRAPH_CFG_CACHE).as_mut() {
        map.retain(|path, _| path.parent() != Some(dir) || path.file_stem().and_then(|s| s.to_str()).is_some_and(|stem| live.contains(stem)));
    }
    Ok(out)
}

pub(super) type VarStore = BTreeMap<String, Map<String, Value>>;

pub(super) fn load_vars(dd: &Path) -> Result<VarStore, ApiError> {
    let path = vars_path(dd);
    let meta = match std::fs::metadata(&path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            if let Some(map) = lock(&VARS_CACHE).as_mut() {
                map.remove(&path);
            }
            return Ok(VarStore::new());
        }
        Err(e) => return Err(internal(e)),
    };
    let sig = FileSig::of(&meta);
    if let Some((s, vars)) = lock(&VARS_CACHE).as_ref().and_then(|m| m.get(&path)) {
        if *s == sig {
            return Ok(vars.clone());
        }
    }
    let raw = read_nofollow(&path)?;
    let vars: VarStore = serde_json::from_slice(&raw).map_err(internal)?;
    if sig.settled() {
        cache_vars(path, sig, &vars);
    }
    Ok(vars)
}

fn cache_vars(path: PathBuf, sig: FileSig, vars: &VarStore) {
    let mut guard = lock(&VARS_CACHE);
    let map = guard.get_or_insert_with(HashMap::new);
    if map.len() >= MAX_VARS_CACHE_FILES && !map.contains_key(&path) {
        map.clear();
    }
    map.insert(path, (sig, vars.clone()));
}

pub(super) fn save_vars(dd: &Path, vars: &VarStore) -> Result<(), ApiError> {
    let path = vars_path(dd);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(internal)?;
    }
    let raw = serde_json::to_vec(vars).map_err(internal)?;
    if raw.len() > MAX_VARS_FILE_BYTES {
        return Err(bad("variable store exceeds 1 MiB"));
    }
    crate::config::atomic_write_bytes(&path, &raw, 0o600).map_err(internal)?;
    // The rename put a fresh inode in place, so the new signature is unambiguous.
    match std::fs::metadata(&path) {
        Ok(meta) => cache_vars(path, FileSig::of(&meta), vars),
        Err(_) => {
            if let Some(map) = lock(&VARS_CACHE).as_mut() {
                map.remove(&path);
            }
        }
    }
    Ok(())
}

fn check_field_size(v: &Value) -> Result<(), ApiError> {
    if serde_json::to_vec(v).map_err(internal)?.len() > MAX_VAR_FIELD_BYTES {
        return Err(bad("variable value or userData exceeds 4 KiB"));
    }
    Ok(())
}

fn value_matches(ty: &str, v: &Value) -> bool {
    match ty {
        "number" => v.as_f64().is_some_and(f64::is_finite),
        "string" => v.is_string(),
        _ => false,
    }
}

pub(super) fn mutate_vars(vars: &mut VarStore, op: &str, scope: &str, p: &Value) -> Result<(), ApiError> {
    if op == "deleteVar" && p.get("all").and_then(Value::as_bool) == Some(true) {
        vars.remove(scope);
        return Ok(());
    }
    let id = str_param(p, "id")?;
    if !valid_id(id) {
        return Err(bad("Invalid params.id"));
    }
    match op {
        "createVar" => {
            let ty = str_param(p, "type")?;
            if !matches!(ty, "number" | "string") {
                return Err(bad("Invalid params.type"));
            }
            let value = match p.get("value") {
                None | Some(Value::Null) => if ty == "number" { json!(0) } else { json!("") },
                Some(v) if value_matches(ty, v) => v.clone(),
                Some(_) => return Err(bad("Invalid params.value")),
            };
            if !vars.contains_key(scope) && vars.len() >= MAX_SCOPES {
                return Err(bad("too many variable scopes"));
            }
            let s = vars.entry(scope.to_string()).or_default();
            if !s.contains_key(id) && s.len() >= MAX_VARS_PER_SCOPE {
                return Err(bad("too many variables"));
            }
            let user = p.get("userData").cloned().unwrap_or_else(|| json!({}));
            check_field_size(&value)?;
            check_field_size(&user)?;
            s.insert(id.to_string(), json!({"type": ty, "value": value, "userData": user}));
        }
        "setVarConfig" => {
            let user = p.get("userData").cloned().ok_or_else(|| bad("No change provided"))?;
            check_field_size(&user)?;
            let v = vars.get_mut(scope).and_then(|s| s.get_mut(id)).ok_or_else(|| bad("variable not found"))?;
            v["userData"] = user;
        }
        "setVarValue" => {
            let value = p.get("value").cloned().ok_or_else(|| bad("Invalid value type"))?;
            check_field_size(&value)?;
            let v = vars.get_mut(scope).and_then(|s| s.get_mut(id)).ok_or_else(|| bad("variable not found"))?;
            let ty = v.get("type").and_then(Value::as_str).unwrap_or("").to_string();
            if !value_matches(&ty, &value) {
                return Err(bad("Invalid value type"));
            }
            v["value"] = value;
        }
        "deleteVar" => {
            if let Some(s) = vars.get_mut(scope) {
                s.remove(id);
                if s.is_empty() {
                    vars.remove(scope);
                }
            }
        }
        _ => return Err(ApiError(RPC_METHOD_NOT_FOUND, op.to_string())),
    }
    Ok(())
}
