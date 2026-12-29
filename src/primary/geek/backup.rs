//! Backups of rules and variables for the UI's 恢复与备份 page (official `backupClient.js`).
//!
//! # Official path vs this module
//!
//! Official autoWebConfig keeps backups in Xiaomi's FDS object store, but it never talks to FDS
//! itself: every operation is a MIPS call to a separate `fdsBackup` service
//! (`local/fdsBackup/{fileList,backup,restore,delete,getProgress}`) that owns the cloud
//! credentials and the transfer. That service is not part of the cloud OT channel the hub has
//! (OT carries RPC for the hub's own DID only), and its upload protocol is not documented, so the
//! FDS path cannot be implemented or verified without the real cloud. This module therefore
//! answers the same UI API from a **local store**:
//!
//! * file `<data_dir>/share/custom/autoLocal/backups/<ts>.<did>.<hex(fileName)>.bak`, official
//!   JSONZ of `{version:2, rules:[{id,cfg,nodes}], variables:{scope:{id:{type,value,userData}}}}`
//!   (exactly what official `FdsBackupClient.#r` serialises and `loadBackup` accepts);
//! * `ts` is the creation time in milliseconds as a string (the UI renders `new Date(Number(ts))`);
//! * transfers are instantaneous: `downloadBackup` answers `0` ("file already present", which the
//!   UI treats as 100 %), `createBackup` returns a progress id that already reads 100;
//! * 25 manual backups; auto backups (`📄自动备份_<date>.bak`) up to `autoBackupLimit` (default 25).
//!
//! Request-supplied `did`/`ts`/`fileName` never build a path: files are found by listing the
//! directory and comparing the parsed names, and a file name is stored hex-encoded.
//!
//! Deviations from official, all in favour of keeping rules safe: the content is generated
//! before the oldest backup is pruned; `loadBackup` validates the whole backup before it deletes
//! anything and puts the previous rules and variables back when applying fails midway.

use super::api::{ApiError, ApiResult};
use super::clock::{local_civil, Clock, SystemClock};
use super::jsonz;
use super::runtime::{GeekEngine, HomeInfo};
use serde_json::{json, Map, Value};
use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

/// Name prefix of automatic backups (official).
pub const AUTO_PREFIX: &str = "📄自动备份_";
/// Manual backups kept (official).
pub const MANUAL_LIMIT: usize = 25;
/// Default `autoBackupLimit` (official).
pub const DEFAULT_AUTO_LIMIT: usize = 25;
/// Largest `autoBackupLimit` honoured (disk bound; the UI promises 25).
pub const MAX_AUTO_LIMIT: usize = 100;
/// Longest accepted file name in UTF-8 bytes (it is hex-encoded into a file name).
pub const MAX_FILE_NAME_BYTES: usize = 100;
/// Backup directory below the autoLocal storage root.
pub const BACKUP_DIR: &str = "share/custom/autoLocal/backups";
const CONFIG_FILE: &str = "config.json";
const EXT: &str = ".bak";
/// Progress records remembered.
const PROGRESS_KEEP: usize = 64;
/// Device name / model shown for this hub in the backup list.
const HUB_DEVICE_NAME: &str = "XiaomiHub";
const HUB_MODEL_NAME: &str = "小米中枢网关";

/// autoWebConfig `INVALID_PARAMS`.
fn web_invalid(msg: &str) -> ApiError {
    ApiError { code: -32602, message: msg.to_string() }
}

/// A plain `Error` inside autoWebConfig (`code ?? -32603`).
fn plain(msg: impl std::fmt::Display) -> ApiError {
    ApiError { code: -32603, message: msg.to_string() }
}

/// One backup file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackupEntry {
    /// Creation time, ms since the epoch, decimal string.
    pub ts: String,
    /// Device id the backup belongs to.
    pub did: String,
    /// Display name (`<name>.bak`).
    pub file_name: String,
    /// Bytes on disk.
    pub size: u64,
}

impl BackupEntry {
    fn ts_num(&self) -> i64 {
        self.ts.parse().unwrap_or(0)
    }

    /// Is this an automatic backup?
    pub fn is_auto(&self) -> bool {
        self.file_name.starts_with(AUTO_PREFIX)
    }
}

#[derive(Default)]
struct Progress {
    next: u32,
    done: VecDeque<(u32, u64)>,
}

/// Local backup directory plus the small amount of state the official client keeps in memory.
pub struct BackupStore {
    data_dir: PathBuf,
    dir: PathBuf,
    /// Serialises list/prune/write sequences.
    op: Mutex<i64>,
    progress: Mutex<Progress>,
    /// Rules or variables changed through the UI since the last backup.
    dirty: AtomicBool,
}

static STORES: Mutex<Vec<(PathBuf, Arc<BackupStore>)>> = Mutex::new(Vec::new());

/// The store of `data_dir` (one shared instance per data dir, so every session sees the same
/// dirty flag and progress ids).
pub fn store_for(data_dir: &Path) -> Arc<BackupStore> {
    let mut g = STORES.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((_, s)) = g.iter().find(|(d, _)| d == data_dir) {
        return Arc::clone(s);
    }
    let s = Arc::new(BackupStore::new(data_dir));
    g.push((data_dir.to_path_buf(), Arc::clone(&s)));
    s
}

fn hex_name(s: &str) -> String {
    hex::encode(s.as_bytes())
}

fn clean_did(did: &str) -> String {
    let d: String = did.chars().map(|c| if c.is_ascii_alphanumeric() || c == '-' { c } else { '_' }).collect();
    if d.is_empty() {
        "0".into()
    } else {
        d
    }
}

/// `<ts>.<did>.<hex>.bak` → `(ts, did, fileName)`.
fn parse_file_name(name: &str) -> Option<(String, String, String)> {
    let stem = name.strip_suffix(EXT)?;
    let mut it = stem.split('.');
    let (ts, did, enc) = (it.next()?, it.next()?, it.next()?);
    if it.next().is_some() || ts.is_empty() || !ts.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let file_name = String::from_utf8(hex::decode(enc).ok()?).ok()?;
    Some((ts.to_string(), did.to_string(), file_name))
}

impl BackupStore {
    /// Store below `<data_dir>/share/custom/autoLocal/backups`.
    pub fn new(data_dir: &Path) -> Self {
        Self {
            data_dir: data_dir.to_path_buf(),
            dir: data_dir.join(BACKUP_DIR),
            op: Mutex::new(0),
            progress: Mutex::new(Progress::default()),
            dirty: AtomicBool::new(false),
        }
    }

    /// Directory holding the backup files.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Record that the UI changed rules or variables.
    pub fn mark_dirty(&self) {
        self.dirty.store(true, Ordering::SeqCst);
    }

    /// Has anything changed since the last backup?
    pub fn is_dirty(&self) -> bool {
        self.dirty.load(Ordering::SeqCst)
    }

    /// Forget the pending change (a backup was made).
    pub fn clear_dirty(&self) {
        self.dirty.store(false, Ordering::SeqCst);
    }

    /// The hub's did used in new backups (`0` while unknown).
    pub fn hub_did(&self) -> String {
        clean_did(&HomeInfo::read(&self.data_dir).did)
    }

    /// Every backup with the on-disk path, oldest first.
    fn entries(&self) -> Vec<(BackupEntry, PathBuf)> {
        let Ok(rd) = std::fs::read_dir(&self.dir) else { return Vec::new() };
        let mut v: Vec<(BackupEntry, PathBuf)> = rd
            .filter_map(|e| {
                let e = e.ok()?;
                let name = e.file_name().to_string_lossy().into_owned();
                let (ts, did, file_name) = parse_file_name(&name)?;
                let meta = e.metadata().ok().filter(std::fs::Metadata::is_file)?;
                Some((BackupEntry { ts, did, file_name, size: meta.len() }, e.path()))
            })
            .collect();
        v.sort_by(|a, b| (a.0.ts_num(), &a.0.file_name).cmp(&(b.0.ts_num(), &b.0.file_name)));
        v
    }

    /// Every backup, oldest first.
    pub fn list(&self) -> Vec<BackupEntry> {
        self.entries().into_iter().map(|(e, _)| e).collect()
    }

    fn find(&self, did: &str, ts: &str, file_name: &str) -> Option<(BackupEntry, PathBuf)> {
        self.entries().into_iter().find(|(e, _)| e.did == did && e.ts == ts && e.file_name == file_name)
    }

    fn lock_op(&self) -> std::sync::MutexGuard<'_, i64> {
        self.op.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn register_progress(&self, size: u64) -> u32 {
        let mut p = self.progress.lock().unwrap_or_else(|e| e.into_inner());
        p.next += 1;
        let id = p.next;
        p.done.push_back((id, size));
        while p.done.len() > PROGRESS_KEEP {
            p.done.pop_front();
        }
        id
    }

    /// Official `getProgress` result for `id` (every transfer is complete at once).
    pub fn progress(&self, id: i64) -> Option<Value> {
        let p = self.progress.lock().unwrap_or_else(|e| e.into_inner());
        let (_, size) = p.done.iter().find(|(i, _)| i64::from(*i) == id)?;
        Some(json!({"progress": 100, "speed": 0, "fileSize": size}))
    }

    /// Write a backup of `content` named `file_name`, then prune with `prune(existing)` first
    /// (it returns the entries to delete). Returns the progress id.
    fn write(
        &self,
        file_name: &str,
        content: &Value,
        prune: impl FnOnce(&[BackupEntry]) -> Vec<BackupEntry>,
    ) -> Result<u32, ApiError> {
        let mut last_ts = self.lock_op();
        std::fs::create_dir_all(&self.dir).map_err(|e| plain(format!("create backup failed, {e}")))?;
        for old in prune(&self.list()) {
            self.remove_entry(&old);
        }
        let now = SystemClock::default().now_ms();
        let ts = now.max(*last_ts + 1);
        *last_ts = ts;
        let did = self.hub_did();
        let name = format!("{ts}.{did}.{}{EXT}", hex_name(file_name));
        let path = self.dir.join(&name);
        let tmp = self.dir.join(format!("{name}.tmp"));
        jsonz::save(&tmp, content).map_err(|e| plain(format!("create backup failed, {e}")))?;
        std::fs::rename(&tmp, &path).map_err(|e| {
            let _ = std::fs::remove_file(&tmp);
            plain(format!("create backup failed, {e}"))
        })?;
        let size = std::fs::metadata(&path).map_or(0, |m| m.len());
        Ok(self.register_progress(size))
    }

    fn remove_entry(&self, e: &BackupEntry) {
        if let Some((_, path)) = self.find(&e.did, &e.ts, &e.file_name) {
            let _ = std::fs::remove_file(path);
        }
    }

    /// Official `loadBackup`/`generateBackup` file read: the stored `{version, rules, variables}`.
    pub fn read(&self, did: &str, ts: &str, file_name: &str) -> Result<Value, ApiError> {
        let Some((_, path)) = self.find(did, ts, file_name) else {
            return Err(plain("backup file not exist, stat: undefined, err: -2"));
        };
        jsonz::load(&path, "backup").map_err(plain)
    }

    /// Official `deleteBackup({fileList})`: invalid items are skipped, missing files are fine.
    pub fn delete_items(&self, items: &[Value]) -> Result<(), ApiError> {
        let _g = self.lock_op();
        for it in items {
            let field = |k: &str| it.get(k).and_then(Value::as_str).filter(|s| !s.is_empty());
            let (Some(did), Some(name), Some(ts)) = (field("did"), field("fileName"), field("ts")) else {
                tracing::debug!("geek backup: skipping invalid delete item");
                continue;
            };
            if let Some((_, path)) = self.find(did, ts, name) {
                std::fs::remove_file(path).map_err(|e| plain(format!("delete backup failed, {e}")))?;
            }
        }
        Ok(())
    }

    /// `getBackupConfig`: the stored object, or `{autoBackup:false, autoBackupLimit:25}`.
    pub fn config(&self) -> Value {
        std::fs::read(self.dir.join(CONFIG_FILE))
            .ok()
            .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
            .filter(Value::is_object)
            .unwrap_or_else(|| json!({"autoBackup": false, "autoBackupLimit": DEFAULT_AUTO_LIMIT}))
    }

    /// `setBackupConfig`: store the object as given.
    pub fn set_config(&self, cfg: &Value) -> Result<(), ApiError> {
        let bytes = serde_json::to_vec(cfg).map_err(plain)?;
        if bytes.len() > 4096 {
            return Err(web_invalid("Invalid params"));
        }
        let _g = self.lock_op();
        std::fs::create_dir_all(&self.dir).map_err(plain)?;
        let tmp = self.dir.join("config.json.tmp");
        std::fs::write(&tmp, bytes).map_err(plain)?;
        std::fs::rename(&tmp, self.dir.join(CONFIG_FILE)).map_err(plain)
    }
}

// ---------------------------------------------------------------------- engine side

/// Official `FdsBackupClient.#r`: `{version:2, rules, variables}` from the live engine.
pub async fn generate_content(g: &Arc<GeekEngine>) -> ApiResult {
    let mut rules = Vec::new();
    let list = g.get_graph_list().await?;
    for cfg in list.as_array().into_iter().flatten() {
        let id = cfg.get("id").cloned().unwrap_or(Value::Null);
        let content = g.get_graph(json!({"id": id})).await?;
        rules.push(json!({"id": id, "cfg": cfg, "nodes": content.get("nodes").cloned().unwrap_or(Value::Null)}));
    }
    let mut variables = Map::new();
    let scopes = g.get_var_scope_list().await?;
    for scope in scopes["scopes"].as_array().into_iter().flatten() {
        let vars = g.get_var_list(json!({"scope": scope})).await?;
        variables.insert(scope.as_str().unwrap_or_default().to_string(), vars);
    }
    Ok(json!({"version": 2, "rules": rules, "variables": variables}))
}

/// The rules and variables of a backup (a bare array is the old rules-only format).
fn split_content(content: &Value) -> (Vec<Value>, Option<&Value>) {
    match content {
        Value::Array(a) => (a.clone(), None),
        _ => (
            content.get("rules").and_then(Value::as_array).cloned().unwrap_or_default(),
            content.get("variables"),
        ),
    }
}

/// Official `loadBackup` content checks, plus a shape check of every rule so that a bad backup
/// is refused before anything is deleted.
pub fn validate_content(content: &Value) -> Result<(), ApiError> {
    if !content.is_object() {
        return Err(plain("invalid restore file"));
    }
    if ["version", "rules", "variables"].iter().any(|k| content.get(k).is_none()) {
        return Err(plain("invalid restore content"));
    }
    let (rules, vars) = split_content(content);
    let bad = |what: &str| plain(format!("invalid restore content: {what}"));
    if !content["rules"].is_array() {
        return Err(bad("rules"));
    }
    for r in &rules {
        let ok = r.get("cfg").is_some_and(|c| c.get("id").is_some_and(Value::is_string)) && r.get("nodes").is_some_and(Value::is_array);
        if !ok {
            return Err(bad("rule"));
        }
    }
    if let Some(v) = vars {
        if !v.is_null() && !v.is_object() {
            return Err(bad("variables"));
        }
    }
    Ok(())
}

/// Official `FdsBackupClient.#n`: replace every rule and variable by the backup's.
async fn apply_content(g: &Arc<GeekEngine>, content: &Value) -> Result<(), ApiError> {
    let (rules, vars) = split_content(content);
    for cfg in g.get_graph_list().await?.as_array().into_iter().flatten() {
        g.delete_graph(json!({"id": cfg.get("id")})).await?;
    }
    for scope in g.get_var_scope_list().await?["scopes"].as_array().into_iter().flatten() {
        let _ = g.delete_var(json!({"scope": scope, "all": true})).await;
    }
    for (scope, ids) in vars.and_then(Value::as_object).into_iter().flatten() {
        for (id, spec) in ids.as_object().into_iter().flatten() {
            let mut p = spec.as_object().cloned().unwrap_or_default();
            p.insert("scope".into(), json!(scope));
            p.insert("id".into(), json!(id));
            // Official ignores a variable that cannot be created or set.
            if g.create_var(Value::Object(p)).await.is_ok() {
                if let Some(value) = spec.get("value") {
                    let _ = g.set_var_value(json!({"scope": scope, "id": id, "value": value})).await;
                }
            }
        }
    }
    for r in &rules {
        let cfg = &r["cfg"];
        g.set_graph(json!({"id": cfg["id"], "nodes": r["nodes"], "cfg": cfg})).await?;
    }
    Ok(())
}

/// Replace the engine's rules and variables by `content`; on failure the previous ones are put
/// back (best effort) and the error is returned.
pub async fn restore_content(g: &Arc<GeekEngine>, content: &Value) -> Result<(), ApiError> {
    validate_content(content)?;
    let previous = generate_content(g).await?;
    if let Err(e) = apply_content(g, content).await {
        tracing::warn!(error = %e, "geek backup: restore failed, putting the previous rules back");
        let _ = apply_content(g, &previous).await;
        return Err(e);
    }
    Ok(())
}

// ---------------------------------------------------------------------- API surface

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> Result<T, ApiError> + Send + 'static) -> Result<T, ApiError> {
    tokio::task::spawn_blocking(f).await.map_err(plain)?
}

/// `YYYY-MM-DD_HH_MM_SS` of the local time (official auto-backup name stamp).
fn name_stamp() -> String {
    let c = SystemClock::default();
    let d = local_civil(&c, c.now_ms());
    let (h, m, s) = (d.sec_of_day / 3600, d.sec_of_day / 60 % 60, d.sec_of_day % 60);
    format!("{:04}-{:02}-{:02}_{h:02}_{m:02}_{s:02}", d.year, d.month, d.day)
}

/// `getBackupList` rows (official `autoWebConfig.getBackupList` shape).
pub async fn api_list(store: &Arc<BackupStore>) -> Result<Value, ApiError> {
    let s = Arc::clone(store);
    blocking(move || {
        let me = s.hub_did();
        Ok(Value::Array(
            s.list()
                .into_iter()
                .map(|e| {
                    let own = e.did == me;
                    json!({
                        "ts": e.ts, "did": e.did, "fileName": e.file_name,
                        "deviceName": if own { json!(HUB_DEVICE_NAME) } else { Value::Null },
                        "modelName": if own { json!(HUB_MODEL_NAME) } else { Value::Null },
                        "self": own,
                    })
                })
                .collect(),
        ))
    })
    .await
}

/// Write the backup for the current engine state; returns the progress id.
async fn create(
    store: &Arc<BackupStore>,
    g: &Arc<GeekEngine>,
    file_name: String,
    limit: impl FnOnce(&[BackupEntry]) -> Vec<BackupEntry> + Send + 'static,
) -> Result<u32, ApiError> {
    if file_name.len() > MAX_FILE_NAME_BYTES {
        return Err(web_invalid("Invalid fileName"));
    }
    // Generate first: a failure here must not cost the oldest backup.
    let content = generate_content(g).await?;
    let s = Arc::clone(store);
    blocking(move || s.write(&file_name, &content, limit)).await
}

/// `createBackup {fileName}`: at most [`MANUAL_LIMIT`] manual backups are kept. Returns the progress id.
pub async fn api_create(store: &Arc<BackupStore>, g: &Arc<GeekEngine>, file_name: &str) -> Result<Value, ApiError> {
    let id = create(store, g, format!("{file_name}{EXT}"), |all| {
        let manual: Vec<&BackupEntry> = all.iter().filter(|e| !e.is_auto()).collect();
        let excess = (manual.len() + 1).saturating_sub(MANUAL_LIMIT);
        manual.into_iter().take(excess).cloned().collect()
    })
    .await?;
    store.clear_dirty();
    Ok(json!(id))
}

/// Auto backup after a UI session closed (official `onSecureSessionClosed`): only when
/// `autoBackup === true` and the UI changed rules or variables since the last backup.
pub async fn auto_backup_on_session_close(store: &Arc<BackupStore>, g: Option<Arc<GeekEngine>>) {
    let cfg = store.config();
    if cfg.get("autoBackup") != Some(&Value::Bool(true)) || !store.is_dirty() {
        return;
    }
    let Some(g) = g else { return };
    let limit = cfg
        .get("autoBackupLimit")
        .and_then(Value::as_f64)
        .map_or(DEFAULT_AUTO_LIMIT, |n| n.clamp(1.0, MAX_AUTO_LIMIT as f64) as usize);
    let name = format!("{AUTO_PREFIX}{}{EXT}", name_stamp());
    let res = create(store, &g, name, move |all| {
        let auto: Vec<&BackupEntry> = all.iter().filter(|e| e.is_auto()).collect();
        let excess = (auto.len() + 1).saturating_sub(limit);
        auto.into_iter().take(excess).cloned().collect()
    })
    .await;
    match res {
        Ok(id) => {
            store.clear_dirty();
            tracing::info!(id, "geek backup: auto backup written");
        }
        Err(e) => tracing::warn!(error = %e, "geek backup: auto backup failed"),
    }
}

/// `downloadBackup`: nothing to fetch locally, so a present backup answers `0` (UI: done).
pub async fn api_download(store: &Arc<BackupStore>, did: &str, ts: &str, name: &str) -> Result<Value, ApiError> {
    let (s, did, ts, name) = (Arc::clone(store), did.to_string(), ts.to_string(), name.to_string());
    blocking(move || s.find(&did, &ts, &name).map(|_| json!(0)).ok_or_else(|| plain("backup file not exist, stat: undefined, err: -2")))
        .await
}

/// `generateBackup`: the stored content (the UI compresses and checksums it for download).
pub async fn api_generate(store: &Arc<BackupStore>, did: &str, ts: &str, name: &str) -> Result<Value, ApiError> {
    let (s, did, ts, name) = (Arc::clone(store), did.to_string(), ts.to_string(), name.to_string());
    blocking(move || s.read(&did, &ts, &name)).await
}

/// `loadBackup`: apply the stored backup to the engine.
pub async fn api_load(store: &Arc<BackupStore>, g: &Arc<GeekEngine>, did: &str, ts: &str, name: &str) -> Result<Value, ApiError> {
    let (s, did, ts, name) = (Arc::clone(store), did.to_string(), ts.to_string(), name.to_string());
    let content = blocking(move || s.read(&did, &ts, &name)).await?;
    restore_content(g, &content).await?;
    Ok(Value::Null)
}

/// `deleteBackup`: official result is `true`.
pub async fn api_delete(store: &Arc<BackupStore>, item: &Value) -> Result<Value, ApiError> {
    let (s, item) = (Arc::clone(store), item.clone());
    blocking(move || s.delete_items(std::slice::from_ref(&item))).await?;
    Ok(json!(true))
}

/// `getBackupProgress {progress_id}`.
pub fn api_progress(store: &BackupStore, id: i64) -> Result<Value, ApiError> {
    store
        .progress(id)
        .ok_or_else(|| plain(format!("get progress failed, {}", json!({"code": -1, "message": "progress not found"}))))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::primary::geek::clock::FixedClock;
    use crate::primary::geek::device::MockDeviceIo;
    use crate::primary::geek::engine::{Engine, EngineParts};
    use crate::primary::geek::harness::node;
    use crate::primary::geek::hotkv::{HotKv, MemKv};
    use crate::primary::geek::logger::RuleLogger;
    use crate::primary::geek::storage::Storage;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("geek-backup-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    async fn engine(dir: &Path) -> Arc<GeekEngine> {
        let e = GeekEngine::new(
            Engine::new(EngineParts {
                clock: FixedClock::new(1_767_196_800_000, 8 * 3_600_000) as Arc<dyn Clock>,
                storage: Storage::for_data_dir(dir),
                kv: Some(MemKv::shared() as Arc<dyn HotKv>),
                logger: RuleLogger::open(&dir.join("log")),
            }),
            MockDeviceIo::shared(),
        );
        e.startup(String::new()).await;
        e
    }

    fn graph(id: &str, enable: bool) -> Value {
        json!({"id": id, "cfg": {"id": id, "enable": enable, "uiType": "t", "userData": {"name": id}},
               "nodes": [node("a", "nop", json!({}), json!({"input": null}), json!({}))]})
    }

    #[test]
    fn file_names_round_trip_and_never_leak_request_text_into_paths() {
        let hostile = "../../etc/passwd\u{0}.😀";
        let enc = format!("1767196800000.123.{}{EXT}", hex_name(hostile));
        assert!(!enc.contains('/') && !enc.contains(".."));
        assert_eq!(parse_file_name(&enc), Some(("1767196800000".into(), "123".into(), hostile.into())));
        for bad in ["x.bak", "1.2.zz.bak", "a.2.00.bak", "1.2.00.3.bak", "1.2.00", "1.2.ff.bak"] {
            assert_eq!(parse_file_name(bad), None, "{bad}");
        }
        assert_eq!(clean_did("../1/2"), "___1_2");
        assert_eq!(clean_did(""), "0");

        let dir = tmp("paths");
        let s = BackupStore::new(&dir);
        s.write(hostile, &json!({"version": 2, "rules": [], "variables": {}}), |_| vec![]).unwrap();
        let list = s.list();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].file_name, hostile);
        // A request naming another file by traversal finds nothing.
        assert!(s.read(&list[0].did, &list[0].ts, "../../x").is_err());
        assert!(s.read("..", &list[0].ts, hostile).is_err());
        assert!(s.read(&list[0].did, &list[0].ts, hostile).is_ok());
        s.delete_items(&[json!({"did": "../..", "ts": list[0].ts, "fileName": hostile})]).unwrap();
        assert_eq!(s.list().len(), 1);
        s.delete_items(&[json!({"did": list[0].did, "ts": list[0].ts, "fileName": hostile})]).unwrap();
        assert!(s.list().is_empty());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn timestamps_are_strictly_increasing_and_progress_is_remembered() {
        let dir = tmp("ts");
        let s = BackupStore::new(&dir);
        let c = json!({"version": 2, "rules": [], "variables": {}});
        let mut ids = Vec::new();
        for _ in 0..5 {
            ids.push(s.write("same.bak", &c, |_| vec![]).unwrap());
        }
        let ts: Vec<i64> = s.list().iter().map(BackupEntry::ts_num).collect();
        assert!(ts.windows(2).all(|w| w[0] < w[1]), "{ts:?}");
        assert_eq!(ids, vec![1, 2, 3, 4, 5]);
        let p = s.progress(3).unwrap();
        assert_eq!((p["progress"].clone(), p["speed"].clone()), (json!(100), json!(0)));
        assert!(p["fileSize"].as_u64().unwrap() > 8);
        assert!(s.progress(99).is_none());
        for _ in 0..PROGRESS_KEEP + 1 {
            s.write("x.bak", &c, |_| vec![]).unwrap();
        }
        assert!(s.progress(1).is_none(), "old progress records are dropped");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn config_defaults_round_trip_and_is_bounded() {
        let dir = tmp("cfg");
        let s = BackupStore::new(&dir);
        assert_eq!(s.config(), json!({"autoBackup": false, "autoBackupLimit": 25}));
        s.set_config(&json!({"autoBackup": true, "autoBackupLimit": 3})).unwrap();
        assert_eq!(s.config(), json!({"autoBackup": true, "autoBackupLimit": 3}));
        assert!(s.set_config(&json!({"x": "y".repeat(5000)})).is_err());
        // The config file does not show up as a backup.
        assert!(s.list().is_empty());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn generate_and_restore_round_trip_with_rollback() {
        let dir = tmp("restore");
        let g = engine(&dir).await;
        g.set_graph(graph("g1", true)).await.unwrap();
        g.set_graph(graph("g2", false)).await.unwrap();
        g.create_var(json!({"scope": "global", "id": "n", "type": "number", "value": 4, "userData": {"name": "N"}})).await.unwrap();
        g.create_var(json!({"scope": "room", "id": "s", "type": "string", "value": "hi"})).await.unwrap();
        let backup = generate_content(&g).await.unwrap();
        assert_eq!(backup["version"], 2);
        assert_eq!(backup["rules"].as_array().unwrap().len(), 2);
        assert_eq!(backup["variables"]["global"]["n"]["value"], 4);
        assert_eq!(backup["variables"]["room"]["s"]["value"], "hi");
        validate_content(&backup).unwrap();

        // Change everything, then restore.
        g.delete_graph(json!({"id": "g1"})).await.unwrap();
        g.set_graph(graph("g3", true)).await.unwrap();
        g.set_var_value(json!({"scope": "global", "id": "n", "value": 9})).await.unwrap();
        g.delete_var(json!({"scope": "room", "all": true})).await.unwrap();
        restore_content(&g, &backup).await.unwrap();
        assert_eq!(generate_content(&g).await.unwrap(), backup);
        assert!(g.with(|e| e.has_graph("g1")) && !g.with(|e| e.has_graph("g2")) && !g.with(|e| e.has_graph("g3")));

        // A rule that fails to apply puts the previous state back.
        let mut broken = backup.clone();
        broken["rules"][0]["nodes"] = json!([{"id": "x", "type": "noSuchNode", "props": {}, "inputs": {}, "outputs": {}}]);
        g.set_var_value(json!({"scope": "global", "id": "n", "value": 5})).await.unwrap();
        let before = generate_content(&g).await.unwrap();
        let err = restore_content(&g, &broken).await.unwrap_err();
        assert_eq!(err.code, -10002, "{err}");
        assert_eq!(generate_content(&g).await.unwrap(), before);

        // Shape errors are refused before anything is touched.
        for bad in [json!([1]), json!({"version": 2}), json!({"version": 2, "rules": {}, "variables": {}}), json!({"version": 2, "rules": [{"cfg": {}}], "variables": {}})] {
            assert_eq!(restore_content(&g, &bad).await.unwrap_err().code, -32603, "{bad}");
        }
        assert_eq!(generate_content(&g).await.unwrap(), before);
        // The old rules-only array format restores too.
        validate_content(&json!({"version": 1, "rules": [], "variables": {}})).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test(flavor = "current_thread")]
    async fn manual_limit_prunes_oldest_manual_only_and_auto_limit_prunes_oldest_auto() {
        let dir = tmp("limits");
        let g = engine(&dir).await;
        let s = Arc::new(BackupStore::new(&dir));
        g.set_graph(graph("g1", true)).await.unwrap();
        // One auto backup must survive any number of manual ones.
        s.set_config(&json!({"autoBackup": true, "autoBackupLimit": 2})).unwrap();
        s.mark_dirty();
        auto_backup_on_session_close(&s, Some(Arc::clone(&g))).await;
        assert_eq!(s.list().len(), 1);
        assert!(s.list()[0].is_auto() && s.list()[0].file_name.ends_with(".bak"));
        assert!(!s.is_dirty(), "a successful auto backup clears the flag");

        for i in 0..MANUAL_LIMIT + 3 {
            let id = api_create(&s, &g, &format!("m{i}")).await.unwrap();
            assert_eq!(id, json!(i + 2));
        }
        let names: Vec<String> = s.list().into_iter().filter(|e| !e.is_auto()).map(|e| e.file_name).collect();
        assert_eq!(names.len(), MANUAL_LIMIT);
        assert_eq!(names.first().unwrap(), "m3.bak");
        assert_eq!(names.last().unwrap(), &format!("m{}.bak", MANUAL_LIMIT + 2));
        assert_eq!(s.list().iter().filter(|e| e.is_auto()).count(), 1);

        // Auto limit 2: the third auto backup removes the oldest auto one.
        for _ in 0..2 {
            s.mark_dirty();
            auto_backup_on_session_close(&s, Some(Arc::clone(&g))).await;
        }
        let autos: Vec<BackupEntry> = s.list().into_iter().filter(BackupEntry::is_auto).collect();
        assert_eq!(autos.len(), 2);
        assert_eq!(s.list().len(), MANUAL_LIMIT + 2);

        // Without the flag, without autoBackup, or without an engine nothing is written.
        let n = s.list().len();
        auto_backup_on_session_close(&s, Some(Arc::clone(&g))).await;
        s.mark_dirty();
        auto_backup_on_session_close(&s, None).await;
        s.set_config(&json!({"autoBackup": false})).unwrap();
        auto_backup_on_session_close(&s, Some(Arc::clone(&g))).await;
        assert_eq!(s.list().len(), n);
        assert!(s.is_dirty());

        // A name over the byte limit is refused and costs nothing.
        let long = "x".repeat(MAX_FILE_NAME_BYTES + 1);
        assert_eq!(api_create(&s, &g, &long).await.unwrap_err().code, -32602);
        assert_eq!(s.list().len(), n);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn name_stamp_has_the_official_shape() {
        let s = name_stamp();
        let b = s.as_bytes();
        assert_eq!(s.len(), 19, "{s}");
        assert!(b[4] == b'-' && b[7] == b'-' && b[10] == b'_' && b[13] == b'_' && b[16] == b'_', "{s}");
    }
}
