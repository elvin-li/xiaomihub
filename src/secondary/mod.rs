//! Secondary Central Hub mTLS `:18883` sync, `hotDataSync v3.4` (`sync2`),
//! failover promotion, Primary recovery abdication, and `fileSync` TLS-PSK receiver.
#![allow(unused_imports)]

pub use protocols_core::mqtt_wire;

use crate::bus::{topic_matches, MipsBus};
use crate::certs::{build_mtls_client_config_with_cn, compute_cert_cn, compute_mid, load_or_generate_central_certs};
use crate::config::{atomic_write_bytes, NativeConfig};
use crate::mdns::{
    compare_profiles, parse_priority, CentralProfile, FailoverTracker, PeerDiscoveryStore,
    ProbeState,
};
use crate::mips_wire::{pack_mips_message, unpack_mips_message};
use crate::primary::automation::{decode_jsonz, AutomationGraph, MAX_JSONZ_BYTES};
use crate::props::PropertyStore;
use crate::store::{valid_sync2_table, HubStore, TablePatch};
use crate::tls_psk::PskSession;
use crate::util::{stop_task_grace, unix_now_secs, write_all_timed};
use anyhow::{bail, Result};
use base64::Engine;
use mqtt_wire::{decode_mqtt_packet, encode_mqtt_packet, MqttPacket};
use rustls::pki_types::ServerName;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, AtomicU8, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tokio_util::sync::CancellationToken;

pub use crate::mdns::{ROLE_PRIMARY, ROLE_SECONDARY, ROLE_UNKNOWN};

pub struct HubRoleState {
    pub role: AtomicU8,
    pub role_epoch: AtomicU64,
    pub master_did: RwLock<String>,
    pub master_ip: RwLock<String>,
    pub master_port: AtomicU16,
    pub master_priority: RwLock<String>,
    pub connected_to_primary: AtomicBool,
    pub cloud_connected: AtomicBool,
    pub last_sync_ts: AtomicU64,
}

const MAX_FILESYNC_TOTAL_BYTES: usize = 6 * 1024 * 1024;
const MAX_FILESYNC_WIRE_BYTES: usize = 12 * 1024 * 1024;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FileSyncOutcome {
    pub generation: u32,
    pub config_changes: usize,
    pub files_written: usize,
    pub files_deleted: usize,
}

#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileSyncFault {
    AfterPrepare,
    AfterFirstFileWrite,
    AfterAllFilesBeforeCommit,
    AfterCommitBeforeCleanup,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct FileSyncState {
    generation: u32,
    prev_generation: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct TxnWriteEntry {
    dir: String,
    name: String,
    sha256: String,
    had_prev: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct TxnDeleteEntry {
    dir: String,
    name: String,
    backed_up: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct FileSyncTxnManifest {
    generation: u32,
    prev_generation: u32,
    config_changed: bool,
    old_config: BTreeMap<String, Option<String>>,
    new_config: BTreeMap<String, Option<String>>,
    writes: Vec<TxnWriteEntry>,
    deletes: Vec<TxnDeleteEntry>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DirSpec {
    Complete(usize),
    NotProvided,
    LegacyNoPrune,
}

impl HubRoleState {
    pub fn new(initial: u8) -> Self {
        Self {
            role: AtomicU8::new(initial),
            role_epoch: AtomicU64::new(1),
            master_did: RwLock::new(String::new()),
            master_ip: RwLock::new(String::new()),
            master_port: AtomicU16::new(18883),
            master_priority: RwLock::new(String::new()),
            connected_to_primary: AtomicBool::new(false),
            cloud_connected: AtomicBool::new(false),
            last_sync_ts: AtomicU64::new(0),
        }
    }

    pub fn get(&self) -> u8 {
        self.role.load(Ordering::Relaxed)
    }

    pub fn epoch(&self) -> u64 {
        self.role_epoch.load(Ordering::Relaxed)
    }

    pub fn set(&self, next: u8) -> u8 {
        let prev = self.role.swap(next, Ordering::SeqCst);
        if prev != next {
            self.role_epoch.fetch_add(1, Ordering::SeqCst);
        }
        prev
    }

    pub fn role_name(&self) -> &'static str {
        match self.get() {
            ROLE_PRIMARY => "primary",
            ROLE_SECONDARY => "secondary",
            _ => "unknown",
        }
    }
}

/// Apply legacy `{table, items}` / `{key, value}` or `sync2` `{clear, data}` delta onto SQLite WAL `hot_data_v2.db`.
pub fn apply_hotdata_delta(store: &HubStore, obj: &Value) -> Result<usize> {
    let Some(root) = obj.as_object() else {
        bail!("Invalid hotDataSync payload");
    };
    if root.contains_key("data") || root.contains_key("clear") {
        let (clear, tables) = parse_sync2_object(obj)?;
        return store.hot_apply_sync2(clear, &tables);
    }
    let mut applied = 0usize;
    let table = match root.get("table") {
        None | Some(Value::Null) => "appMsg",
        Some(Value::String(s)) if valid_sync2_table(s) => s.as_str(),
        _ => bail!("Invalid hotDataSync table field"),
    };
    if let Some(raw_items) = root.get("items") {
        let Some(items) = raw_items.as_object() else {
            bail!("Invalid hotDataSync items field");
        };
        let batch: Vec<(&str, String)> = items
            .iter()
            .map(|(k, v)| (k.as_str(), encode_hot_value(v)))
            .collect();
        applied = store.hot_set_batch(table, &batch)?;
    } else if root.contains_key("key") || root.contains_key("value") {
        let Some(key) = root.get("key").and_then(|v| v.as_str()) else {
            bail!("Invalid hotDataSync key field");
        };
        let Some(val) = root.get("value") else {
            bail!("Invalid hotDataSync value field");
        };
        let s = encode_hot_value(val);
        store.hot_set(table, key, &s)?;
        applied += 1;
    } else {
        bail!("Invalid hotDataSync payload");
    }
    Ok(applied)
}

fn encode_hot_value(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// Validate and normalize official Xiaomi `local/hotDataSync/sync2` JSON (`{clear, data: {tbl: {replace/change/delete}}}`).
pub fn parse_sync2_object(root: &Value) -> Result<(bool, BTreeMap<String, TablePatch>)> {
    let Some(root_obj) = root.as_object() else {
        bail!("Invalid payload");
    };
    let clear = match root_obj.get("clear") {
        None => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => bail!("Invalid clear field"),
    };
    let mut tables = BTreeMap::new();
    if let Some(raw_data) = root_obj.get("data") {
        let Some(data) = raw_data.as_object() else {
            bail!("Invalid data field");
        };
        for (tbl_name, raw_tbl) in data {
            if !valid_sync2_table(tbl_name) {
                bail!("Invalid data field: invalid table {tbl_name}");
            }
            let Some(tbl_obj) = raw_tbl.as_object() else {
                bail!("Invalid data field");
            };
            let mut rep_map: Option<BTreeMap<String, String>> = None;
            if let Some(raw_rep) = tbl_obj.get("replace") {
                if !raw_rep.is_null() {
                    let Some(rep) = raw_rep.as_object() else {
                        bail!("Invalid data field");
                    };
                    if !rep.is_empty() {
                        let mut m = BTreeMap::new();
                        for (k, v) in rep {
                            m.insert(k.clone(), encode_hot_value(v));
                        }
                        rep_map = Some(m);
                    }
                }
            }
            if let Some(rep) = rep_map {
                let patch = TablePatch {
                    replace: Some(rep),
                    ..Default::default()
                };
                tables.insert(tbl_name.clone(), patch);
                continue;
            }

            let mut chg_map: BTreeMap<String, String> = BTreeMap::new();
            if let Some(raw_chg) = tbl_obj.get("change") {
                if !raw_chg.is_null() {
                    let Some(chg) = raw_chg.as_object() else {
                        bail!("Invalid data field");
                    };
                    for (k, v) in chg {
                        chg_map.insert(k.clone(), encode_hot_value(v));
                    }
                }
            }

            let mut del_vec: Vec<String> = Vec::new();
            if let Some(raw_dels) = tbl_obj.get("delete") {
                if !raw_dels.is_null() {
                    let Some(dels) = raw_dels.as_array() else {
                        bail!("Invalid data field");
                    };
                    for item in dels {
                        let Some(k) = item.as_str() else {
                            bail!("Invalid data field");
                        };
                        del_vec.push(k.to_string());
                        chg_map.remove(k);
                    }
                }
            }

            if !chg_map.is_empty() || !del_vec.is_empty() || (clear && tbl_obj.get("replace").is_some()) {
                let mut patch = TablePatch::default();
                if !chg_map.is_empty() {
                    patch.change = Some(chg_map);
                }
                if !del_vec.is_empty() {
                    patch.delete = Some(del_vec);
                }
                tables.insert(tbl_name.clone(), patch);
            }
        }
    }
    Ok((clear, tables))
}

pub(crate) fn safe_sync_filename(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('.')
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains('\0')
        && name != "."
        && name != ".."
        && (name.ends_with(".jsonz") || name.ends_with(".json") || name.ends_with(".cfg"))
}

impl FileSyncOutcome {
    pub fn total_changes(&self) -> usize {
        self.config_changes + self.files_written + self.files_deleted
    }

    pub fn rules_changed(&self) -> bool {
        self.files_written > 0 || self.files_deleted > 0
    }
}

fn live_rule_dir(data_dir: &Path, dir_tag: &str) -> Result<PathBuf> {
    match dir_tag {
        "cloudGraphs" => Ok(data_dir.join("share/custom/automation/cloudGraphs")),
        "autoLocal" => Ok(data_dir.join("share/custom/autoLocal/graphs")),
        other => bail!("invalid fileSync dir tag: {other}"),
    }
}

mod fs_safe;
#[allow(unused_imports)]
pub(crate) use self::fs_safe::{o_nofollow_flag, open_nofollow_read};
#[allow(unused_imports)]
use self::fs_safe::{
    ensure_dir_no_symlink_ancestors, ensure_private_dir, ensure_private_dir_under,
    sync_dir_best_effort, sync_write_file, sync_write_file_under, verify_no_symlink_ancestors,
};

fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<()> {
    if !src.exists() {
        return Ok(());
    }
    ensure_private_dir(dst)?;
    for ent_res in std::fs::read_dir(src)? {
        let ent = ent_res?;
        let sp = ent.path();
        let dp = dst.join(ent.file_name());
        if ent.file_type()?.is_dir() {
            copy_dir_recursive(&sp, &dp)?;
        } else {
            let (mut f, _) = open_nofollow_read(&sp)?;
            let mut bytes = Vec::new();
            std::io::Read::read_to_end(&mut f, &mut bytes)?;
            sync_write_file(&dp, &bytes, 0o600)?;
        }
    }
    sync_dir_best_effort(dst);
    Ok(())
}

fn read_filesync_state(fs_root: &Path) -> FileSyncState {
    let p = fs_root.join("state.json");
    if let Ok(raw) = std::fs::read(&p) {
        if let Ok(st) = serde_json::from_slice::<FileSyncState>(&raw) {
            return st;
        }
    }
    FileSyncState::default()
}

fn write_filesync_state(fs_root: &Path, state: &FileSyncState) -> Result<()> {
    ensure_private_dir(fs_root)?;
    let raw = serde_json::to_vec_pretty(state)?;
    sync_write_file(&fs_root.join("state.json"), &raw, 0o600)?;
    sync_dir_best_effort(fs_root);
    Ok(())
}

fn archive_prev_gen(fs_root: &Path, txn_dir: &Path, manifest_bytes: &[u8]) -> Result<()> {
    let prev_tmp = fs_root.join("prev_gen.tmp");
    let prev_dir = fs_root.join("prev_gen");
    let prev_old = fs_root.join("prev_gen.old");
    if prev_tmp.exists() {
        let _ = std::fs::remove_dir_all(&prev_tmp);
    }
    if prev_old.exists() {
        let _ = std::fs::remove_dir_all(&prev_old);
    }
    ensure_private_dir(&prev_tmp)?;
    sync_write_file(&prev_tmp.join("manifest.json"), manifest_bytes, 0o600)?;
    let txn_backup = txn_dir.join("backup");
    if txn_backup.is_dir() {
        copy_dir_recursive(&txn_backup, &prev_tmp.join("backup"))?;
    }
    sync_dir_best_effort(&prev_tmp);
    if prev_dir.exists() {
        std::fs::rename(&prev_dir, &prev_old)?;
    }
    std::fs::rename(&prev_tmp, &prev_dir)?;
    if prev_old.exists() {
        let _ = std::fs::remove_dir_all(&prev_old);
    }
    sync_dir_best_effort(fs_root);
    Ok(())
}

fn write_live_atomic(data_dir: &Path, target: &Path, bytes: &[u8], generation: u32) -> Result<()> {
    let Some(parent) = target.parent() else {
        bail!("invalid target rule path");
    };
    let Some(name) = target.file_name().and_then(|s| s.to_str()) else {
        bail!("invalid target filename");
    };
    ensure_dir_no_symlink_ancestors(data_dir, parent, None)?;
    if let Ok(meta) = std::fs::symlink_metadata(target) {
        if meta.file_type().is_symlink() {
            bail!("target rule path {name} is a symlink");
        }
        if meta.is_dir() {
            bail!("target rule path {name} is occupied by a directory");
        }
    }
    let tmp = parent.join(format!(".{name}.fsync.{generation}.tmp"));
    let res: Result<()> = (|| {
        sync_write_file_under(data_dir, &tmp, bytes, 0o600)?;
        verify_no_symlink_ancestors(data_dir, parent)?;
        std::fs::rename(&tmp, target)?;
        sync_dir_best_effort(parent);
        Ok(())
    })();
    if let Err(e) = res {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(())
}

fn rollback_live_from_txn(
    data_dir: &Path,
    txn_dir: &Path,
    manifest: &FileSyncTxnManifest,
) -> Result<()> {
    let mut touched_dirs: HashSet<PathBuf> = HashSet::new();
    for w in &manifest.writes {
        if !safe_sync_filename(&w.name) {
            bail!("invalid write filename in fileSync manifest: {}", w.name);
        }
        let dir = live_rule_dir(data_dir, &w.dir)?;
        verify_no_symlink_ancestors(data_dir, &dir)?;
        let target = dir.join(&w.name);
        let temp_file = dir.join(format!(".{}.fsync.{}.tmp", w.name, manifest.generation));
        if std::fs::symlink_metadata(&temp_file)
            .ok()
            .is_some_and(|m| m.file_type().is_file())
        {
            let _ = std::fs::remove_file(&temp_file);
        }
        if w.had_prev {
            let bak = txn_dir.join("backup").join(&w.dir).join(&w.name);
            let (mut bf, _) = open_nofollow_read(&bak)?;
            let mut bytes = Vec::new();
            std::io::Read::read_to_end(&mut bf, &mut bytes)?;
            write_live_atomic(data_dir, &target, &bytes, manifest.generation)?;
        } else if let Ok(meta) = std::fs::symlink_metadata(&target) {
            if meta.is_file() {
                std::fs::remove_file(&target)?;
            }
        }
        touched_dirs.insert(dir);
    }
    for d in &manifest.deletes {
        if !safe_sync_filename(&d.name) {
            bail!("invalid delete filename in fileSync manifest: {}", d.name);
        }
        let dir = live_rule_dir(data_dir, &d.dir)?;
        verify_no_symlink_ancestors(data_dir, &dir)?;
        let target = dir.join(&d.name);
        if d.backed_up {
            let bak = txn_dir.join("backup").join(&d.dir).join(&d.name);
            let (mut bf, _) = open_nofollow_read(&bak)?;
            let mut bytes = Vec::new();
            std::io::Read::read_to_end(&mut bf, &mut bytes)?;
            write_live_atomic(data_dir, &target, &bytes, manifest.generation)?;
        }
        touched_dirs.insert(dir);
    }
    for d in touched_dirs {
        sync_dir_best_effort(&d);
    }
    Ok(())
}

/// Recover any interrupted `fileSync` batch deterministically on startup or before a new batch.
/// Either rolls forward completely if the Commit Point was reached, or rolls back to the
/// intact previous generation if interrupted prior to commit.
pub fn recover_filesync_txn(store: &HubStore) -> Result<()> {
    let fs_root = store.data_dir.join("local/filesync");
    verify_no_symlink_ancestors(&store.data_dir, &fs_root)?;
    let txn_tmp = fs_root.join("txn.tmp");
    if std::fs::symlink_metadata(&txn_tmp).is_ok() {
        verify_no_symlink_ancestors(&store.data_dir, &txn_tmp)?;
        let _ = std::fs::remove_dir_all(&txn_tmp);
    }
    let txn_dir = fs_root.join("txn");
    if std::fs::symlink_metadata(&txn_dir).is_err() {
        return Ok(());
    }
    verify_no_symlink_ancestors(&store.data_dir, &txn_dir)?;
    let manifest_path = txn_dir.join("manifest.json");
    let manifest_raw = match open_nofollow_read(&manifest_path) {
        Ok((mut mf, _)) => {
            let mut buf = Vec::new();
            if std::io::Read::read_to_end(&mut mf, &mut buf).is_err() {
                let _ = std::fs::remove_dir_all(&txn_dir);
                return Ok(());
            }
            buf
        }
        Err(_) => {
            let _ = std::fs::remove_dir_all(&txn_dir);
            return Ok(());
        }
    };
    let manifest: FileSyncTxnManifest = serde_json::from_slice(&manifest_raw)?;
    for w in &manifest.writes {
        if !safe_sync_filename(&w.name) {
            bail!("invalid write filename in fileSync manifest: {}", w.name);
        }
    }
    for d in &manifest.deletes {
        if !safe_sync_filename(&d.name) {
            bail!("invalid delete filename in fileSync manifest: {}", d.name);
        }
    }
    let state = read_filesync_state(&fs_root);
    let db_gen = store.hot_user_version()?;
    let committed = if manifest.config_changed {
        db_gen >= manifest.generation || state.generation >= manifest.generation
    } else {
        state.generation >= manifest.generation
    };

    if committed {
        let mut touched_dirs: HashSet<PathBuf> = HashSet::new();
        for w in &manifest.writes {
            let dir = live_rule_dir(&store.data_dir, &w.dir)?;
            verify_no_symlink_ancestors(&store.data_dir, &dir)?;
            let target = dir.join(&w.name);
            let stage = txn_dir.join("stage").join(&w.dir).join(&w.name);
            let (mut sf, _) = open_nofollow_read(&stage)?;
            let mut stage_bytes = Vec::new();
            std::io::Read::read_to_end(&mut sf, &mut stage_bytes)?;
            let already_matches = open_nofollow_read(&target)
                .ok()
                .and_then(|(mut f, _)| {
                    let mut buf = Vec::new();
                    std::io::Read::read_to_end(&mut f, &mut buf).ok().map(|_| buf)
                })
                .as_deref()
                == Some(stage_bytes.as_slice());
            if !already_matches {
                write_live_atomic(&store.data_dir, &target, &stage_bytes, manifest.generation)?;
            }
            touched_dirs.insert(dir);
        }
        for d in &manifest.deletes {
            let dir = live_rule_dir(&store.data_dir, &d.dir)?;
            verify_no_symlink_ancestors(&store.data_dir, &dir)?;
            let target = dir.join(&d.name);
            match std::fs::symlink_metadata(&target) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
                Ok(_) => {
                    std::fs::remove_file(&target)?;
                    if std::fs::symlink_metadata(&target).is_ok() {
                        bail!("failed to verify deletion during fileSync redo for {}", d.name);
                    }
                }
            }
            touched_dirs.insert(dir);
        }
        for d in touched_dirs {
            sync_dir_best_effort(&d);
        }
        if manifest.config_changed && db_gen < manifest.generation {
            let mut upserts = BTreeMap::new();
            let mut deletes = Vec::new();
            for (k, val_opt) in &manifest.new_config {
                match val_opt {
                    Some(v) => {
                        upserts.insert(k.clone(), v.clone());
                    }
                    None => deletes.push(k.clone()),
                }
            }
            store.hot_apply_config_txn(&upserts, &deletes, manifest.generation)?;
        }
        if state.generation < manifest.generation {
            write_filesync_state(
                &fs_root,
                &FileSyncState {
                    generation: manifest.generation,
                    prev_generation: manifest.prev_generation,
                },
            )?;
        }
        let _ = archive_prev_gen(&fs_root, &txn_dir, &manifest_raw);
    } else {
        rollback_live_from_txn(&store.data_dir, &txn_dir, &manifest)?;
    }

    let _ = std::fs::remove_dir_all(&txn_dir);
    sync_dir_best_effort(&fs_root);
    Ok(())
}

/// Receive a `fileSync` TLS-PSK bundle transfer from Primary (`:18873`), returning total
/// changed config keys + automation files applied (`0` on no-op).
pub async fn sync_filesync_psk(
    primary_ip: &str,
    port: u16,
    psk_id: &str,
    psk: &[u8],
    store: &HubStore,
) -> Result<usize> {
    let outcome = sync_filesync_psk_detailed(primary_ip, port, psk_id, psk, store).await?;
    Ok(outcome.total_changes())
}

/// Receive a `fileSync` TLS-PSK bundle transfer from Primary (`:18873`) with explicit
/// completeness verification, diff-only zero-rewrite fast path, and crash-safe batch commit.
pub async fn sync_filesync_psk_detailed(
    primary_ip: &str,
    port: u16,
    psk_id: &str,
    psk: &[u8],
    store: &HubStore,
) -> Result<FileSyncOutcome> {
    sync_filesync_psk_internal(
        primary_ip,
        port,
        psk_id,
        psk,
        store,
        #[cfg(test)]
        None,
    )
    .await
}

#[cfg(test)]
pub async fn sync_filesync_psk_with_fault(
    primary_ip: &str,
    port: u16,
    psk_id: &str,
    psk: &[u8],
    store: &HubStore,
    fault: Option<FileSyncFault>,
) -> Result<FileSyncOutcome> {
    sync_filesync_psk_internal(primary_ip, port, psk_id, psk, store, fault).await
}


async fn sync_filesync_psk_internal(
    primary_ip: &str,
    port: u16,
    psk_id: &str,
    psk: &[u8],
    store: &HubStore,
    #[cfg(test)] fault: Option<FileSyncFault>,
) -> Result<FileSyncOutcome> {
    if psk.is_empty() {
        bail!("fileSync PSK cannot be empty");
    }
    let guard = store.filesync_lock.clone().lock_owned().await;
    let st_rec = store.clone();
    let (guard, rec_res) = tokio::task::spawn_blocking(move || {
        let r = recover_filesync_txn(&st_rec);
        (guard, r)
    })
    .await
    .map_err(|e| anyhow::anyhow!("fileSync recover task panicked: {e}"))?;
    rec_res?;

    let tcp = tokio::time::timeout(Duration::from_secs(5), TcpStream::connect((primary_ip, port))).await??;
    let mut sess = tokio::time::timeout(
        Duration::from_secs(10),
        PskSession::connect(tcp, psk_id, psk, None),
    )
    .await??;
    let resp = tokio::time::timeout(Duration::from_secs(30), async {
        // `caps:["cfg"]`: we accept geek rule `.cfg` files (a primary ignores unknown keys).
        sess.write_all_app(br#"{"cmd":"list","caps":["cfg"]}"#).await?;

        let mut resp = Vec::new();
        loop {
            let chunk = tokio::time::timeout(Duration::from_secs(5), sess.read_app_chunk(262_144)).await??;
            if chunk.is_empty() {
                break;
            }
            if resp.len() + chunk.len() > MAX_FILESYNC_WIRE_BYTES {
                sess.close().await;
                bail!("fileSync payload exceeds 12 MiB wire limit");
            }
            resp.extend_from_slice(&chunk);
        }
        sess.close().await;
        Ok::<_, anyhow::Error>(resp)
    })
    .await??;

    let st_apply = store.clone();
    tokio::task::spawn_blocking(move || {
        let _guard = guard;
        apply_filesync_payload(
            &st_apply,
            &resp,
            #[cfg(test)]
            fault,
        )
    })
    .await
    .map_err(|e| anyhow::anyhow!("fileSync apply task panicked: {e}"))?
}

fn finalize_rollback_txn_dir(txn_dir: &Path, rollback_res: Result<()>) -> bool {
    match rollback_res {
        Ok(()) => {
            let _ = std::fs::remove_dir_all(txn_dir);
            true
        }
        Err(rb_err) => {
            tracing::error!(
                error = %rb_err,
                txn_dir = %txn_dir.display(),
                "fileSync rollback failed; retaining txn journal for recovery"
            );
            false
        }
    }
}

fn apply_filesync_payload(
    store: &HubStore,
    resp: &[u8],
    #[cfg(test)] fault: Option<FileSyncFault>,
) -> Result<FileSyncOutcome> {
    let v: Value = serde_json::from_slice(resp)?;
    let Some(root_obj) = v.as_object() else {
        bail!("fileSync payload is not a JSON object");
    };

    if root_obj.get("ok").and_then(|x| x.as_bool()) == Some(false) {
        let err = root_obj
            .get("error")
            .and_then(|x| x.as_str())
            .unwrap_or("primary reported failure");
        bail!("fileSync rejected by primary: {err}");
    }
    if let Some(err_val) = root_obj.get("error") {
        if !err_val.is_null() {
            let err = err_val.as_str().unwrap_or("primary reported error");
            bail!("fileSync error from primary: {err}");
        }
    }
    if root_obj.get("complete").and_then(|x| x.as_bool()) == Some(false) {
        bail!("fileSync snapshot marked incomplete by primary");
    }

    let version = root_obj.get("version").and_then(|x| x.as_u64()).unwrap_or(1);
    // Only a primary that declares the `cfg` capability lists every `.cfg`; a payload without
    // it (0.9.27 and older never send `.cfg`) must not prune local `.cfg` files.
    let payload_has_cfg = root_obj
        .get("caps")
        .and_then(|c| c.as_array())
        .is_some_and(|arr| arr.iter().any(|x| x.as_str() == Some("cfg")));
    let has_v2_complete = version >= 2
        && root_obj.get("ok").and_then(|x| x.as_bool()) == Some(true)
        && root_obj.get("complete").and_then(|x| x.as_bool()) == Some(true);

    let mut dir_specs: BTreeMap<&'static str, DirSpec> = BTreeMap::from([
        (
            "cloudGraphs",
            if has_v2_complete { DirSpec::NotProvided } else { DirSpec::LegacyNoPrune },
        ),
        (
            "autoLocal",
            if has_v2_complete { DirSpec::NotProvided } else { DirSpec::LegacyNoPrune },
        ),
    ]);

    if let Some(raw_dirs) = root_obj.get("dirs") {
        let Some(dirs_obj) = raw_dirs.as_object() else {
            bail!("fileSync dirs field is not an object");
        };
        for dir_tag in ["cloudGraphs", "autoLocal"] {
            if let Some(info) = dirs_obj.get(dir_tag) {
                let Some(info_obj) = info.as_object() else {
                    bail!("fileSync dirs.{dir_tag} is not an object");
                };
                match info_obj.get("status").and_then(|x| x.as_str()) {
                    Some("complete") => {
                        let Some(cnt) = info_obj.get("count").and_then(|x| x.as_u64()) else {
                            bail!("fileSync dirs.{dir_tag} missing count");
                        };
                        let cnt_usize = usize::try_from(cnt)
                            .map_err(|_| anyhow::anyhow!("fileSync dirs.{dir_tag} count out of range: {cnt}"))?;
                        dir_specs.insert(dir_tag, DirSpec::Complete(cnt_usize));
                    }
                    Some("not_provided") => {
                        dir_specs.insert(dir_tag, DirSpec::NotProvided);
                    }
                    Some("error") => {
                        let msg = info_obj
                            .get("error")
                            .and_then(|x| x.as_str())
                            .unwrap_or("directory read error");
                        bail!("fileSync dirs.{dir_tag} incomplete: {msg}");
                    }
                    other => {
                        bail!("fileSync dirs.{dir_tag} invalid status: {other:?}");
                    }
                }
            } else if has_v2_complete {
                bail!("fileSync v2 payload missing dirs.{dir_tag} status");
            }
        }
    } else if has_v2_complete {
        bail!("fileSync v2 payload missing dirs manifest");
    }

    // Stage and validate every automation file BEFORE computing diff or mutating disk/DB.
    let mut staged_incoming: Vec<(&'static str, String, String, Vec<u8>)> = Vec::new();
    let mut expected_cloud: HashSet<String> = HashSet::new();
    let mut expected_local: HashSet<String> = HashSet::new();
    let mut seen_pairs: HashSet<(&'static str, String)> = HashSet::new();
    let mut total_raw_bytes = 0usize;

    if let Some(raw_files) = root_obj.get("files") {
        let Some(arr) = raw_files.as_array() else {
            bail!("fileSync files field is not an array");
        };
        for entry in arr {
            let dir_tag = match entry.get("dir").and_then(|x| x.as_str()) {
                Some("cloudGraphs") => "cloudGraphs",
                Some("autoLocal") => "autoLocal",
                _ => bail!("fileSync invalid dir tag"),
            };
            if dir_specs.get(dir_tag) == Some(&DirSpec::NotProvided) {
                bail!("fileSync received entry for directory marked not_provided: {dir_tag}");
            }
            let Some(name) = entry.get("name").and_then(|x| x.as_str()).filter(|n| safe_sync_filename(n)) else {
                bail!("fileSync invalid filename");
            };
            if !seen_pairs.insert((dir_tag, name.to_string())) {
                bail!("fileSync duplicate entry {dir_tag}/{name}");
            }
            let Some(want_sha) = entry.get("sha256").and_then(|x| x.as_str()) else {
                bail!("fileSync missing sha256 for {name}");
            };
            let Some(b64) = entry.get("data_b64").and_then(|x| x.as_str()) else {
                bail!("fileSync missing data_b64 for {name}");
            };
            let bytes = base64::engine::general_purpose::STANDARD.decode(b64)?;
            if bytes.len() > MAX_JSONZ_BYTES {
                bail!("fileSync entry {name} exceeds 4 MiB guard");
            }
            total_raw_bytes = total_raw_bytes.saturating_add(bytes.len());
            if total_raw_bytes > MAX_FILESYNC_TOTAL_BYTES {
                bail!("fileSync total rule bytes exceed 6 MiB limit");
            }
            let actual_sha = hex::encode(Sha256::digest(&bytes));
            if !actual_sha.eq_ignore_ascii_case(want_sha) {
                bail!("fileSync SHA-256 mismatch for {name}");
            }
            let is_cfg = name.ends_with(".cfg");
            if is_cfg {
                // Official geek rule config (`<id>.cfg`, JSONZ of `{id, enable, uiType, userData}`).
                let cfg: Value = serde_json::from_slice(&decode_jsonz(&bytes)?)?;
                let Some(id) = cfg.get("id").and_then(|v| v.as_str()) else {
                    bail!("fileSync rule config {name} has no id");
                };
                if name.strip_suffix(".cfg") != Some(id) {
                    bail!("fileSync rule config {name} has mismatched id {id:?}");
                }
            } else {
                let _: AutomationGraph = if name.ends_with(".jsonz") {
                    serde_json::from_slice(&decode_jsonz(&bytes)?)?
                } else {
                    serde_json::from_slice(&bytes)?
                };
            }
            if dir_tag == "cloudGraphs" {
                expected_cloud.insert(name.to_string());
            } else {
                expected_local.insert(name.to_string());
            }
            if is_cfg && dir_tag == "cloudGraphs" {
                // Counted (0.9.28-0.9.30 primaries list them) but never written: nothing reads
                // `.cfg` under cloudGraphs.
                continue;
            }
            staged_incoming.push((dir_tag, name.to_string(), actual_sha, bytes));
        }
    } else if has_v2_complete {
        bail!("fileSync v2 payload missing files array");
    }

    if dir_specs.get("cloudGraphs") == Some(&DirSpec::Complete(0)) && !expected_cloud.is_empty() {
        bail!("fileSync cloudGraphs count mismatch");
    }
    if let Some(DirSpec::Complete(want)) = dir_specs.get("cloudGraphs") {
        if expected_cloud.len() != *want {
            bail!(
                "fileSync cloudGraphs incomplete: expected {want}, received {}",
                expected_cloud.len()
            );
        }
    }
    if let Some(DirSpec::Complete(want)) = dir_specs.get("autoLocal") {
        if expected_local.len() != *want {
            bail!(
                "fileSync autoLocal incomplete: expected {want}, received {}",
                expected_local.len()
            );
        }
    }

    let mut incoming_cfg: BTreeMap<String, String> = BTreeMap::new();
    let has_cfg = root_obj.contains_key("config");
    if let Some(raw_cfg) = root_obj.get("config") {
        let Some(cfg) = raw_cfg.as_object() else {
            bail!("fileSync config field is not an object");
        };
        for (k, val) in cfg {
            let Some(s) = val.as_str() else {
                bail!("fileSync config entry {k} is not a string");
            };
            incoming_cfg.insert(k.clone(), s.to_string());
        }
    }

    // Compute diff against current on-disk state so unchanged items cause ZERO writes/inodes/DB ops.
    let config_complete = has_v2_complete
        && has_cfg
        && root_obj.get("config_complete").and_then(|x| x.as_bool()) == Some(true);
    let current_cfg = store.hot_dump("config")?;
    let mut cfg_upserts: BTreeMap<String, String> = BTreeMap::new();
    let mut cfg_deletes: Vec<String> = Vec::new();
    let mut old_cfg_snap: BTreeMap<String, Option<String>> = BTreeMap::new();
    let mut new_cfg_snap: BTreeMap<String, Option<String>> = BTreeMap::new();

    if has_cfg {
        for (k, new_val) in &incoming_cfg {
            let prev = current_cfg.get(k);
            if prev != Some(new_val) {
                old_cfg_snap.insert(k.clone(), prev.cloned());
                new_cfg_snap.insert(k.clone(), Some(new_val.clone()));
                cfg_upserts.insert(k.clone(), new_val.clone());
            }
        }
        if config_complete {
            for (k, old_val) in &current_cfg {
                if !incoming_cfg.contains_key(k) {
                    old_cfg_snap.insert(k.clone(), Some(old_val.clone()));
                    new_cfg_snap.insert(k.clone(), None);
                    cfg_deletes.push(k.clone());
                }
            }
        }
    }
    let config_changes = cfg_upserts.len() + cfg_deletes.len();
    let config_changed = config_changes > 0;

    let mut writes: Vec<(TxnWriteEntry, Vec<u8>, Option<Vec<u8>>)> = Vec::new();
    for (dir_tag, name, sha256, bytes) in staged_incoming {
        let dir = live_rule_dir(&store.data_dir, dir_tag)?;
        verify_no_symlink_ancestors(&store.data_dir, &dir)?;
        let target = dir.join(&name);
        match std::fs::symlink_metadata(&target) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                writes.push((
                    TxnWriteEntry {
                        dir: dir_tag.to_string(),
                        name,
                        sha256,
                        had_prev: false,
                    },
                    bytes,
                    None,
                ));
            }
            Err(e) => return Err(e.into()),
            Ok(meta) if meta.file_type().is_symlink() => {
                bail!("refusing to overwrite symlinked rule file {dir_tag}/{name}");
            }
            Ok(meta) if meta.is_file() => {
                let (mut f, _) = open_nofollow_read(&target)?;
                let mut existing = Vec::new();
                std::io::Read::read_to_end(&mut f, &mut existing)?;
                if existing == bytes {
                    continue;
                }
                writes.push((
                    TxnWriteEntry {
                        dir: dir_tag.to_string(),
                        name,
                        sha256,
                        had_prev: true,
                    },
                    bytes,
                    Some(existing),
                ));
            }
            Ok(_) => {
                // Non-regular file (e.g. occupied directory): include in plan so batch fails atomically.
                writes.push((
                    TxnWriteEntry {
                        dir: dir_tag.to_string(),
                        name,
                        sha256,
                        had_prev: false,
                    },
                    bytes,
                    None,
                ));
            }
        }
    }

    let mut deletes: Vec<(TxnDeleteEntry, Option<Vec<u8>>)> = Vec::new();
    for (dir_tag, keep_set) in [("cloudGraphs", &expected_cloud), ("autoLocal", &expected_local)] {
        if !matches!(dir_specs.get(dir_tag), Some(DirSpec::Complete(_))) {
            continue;
        }
        let dir = live_rule_dir(&store.data_dir, dir_tag)?;
        verify_no_symlink_ancestors(&store.data_dir, &dir)?;
        match std::fs::symlink_metadata(&dir) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e.into()),
            Ok(_) => {}
        }
        let mut names_to_delete: Vec<String> = Vec::new();
        for ent_res in std::fs::read_dir(&dir)? {
            let ent = ent_res?;
            let raw_name = ent.file_name();
            let Some(name) = raw_name.to_str() else {
                continue;
            };
            if !safe_sync_filename(name) || keep_set.contains(name) {
                continue;
            }
            if name.ends_with(".cfg") && !payload_has_cfg {
                continue;
            }
            names_to_delete.push(name.to_string());
        }
        names_to_delete.sort();
        for name in names_to_delete {
            let target = dir.join(&name);
            let meta = std::fs::symlink_metadata(&target)?;
            let prev = if meta.is_file() {
                let (mut f, _) = open_nofollow_read(&target)?;
                let mut buf = Vec::new();
                std::io::Read::read_to_end(&mut f, &mut buf)?;
                Some(buf)
            } else {
                None
            };
            deletes.push((
                TxnDeleteEntry {
                    dir: dir_tag.to_string(),
                    name,
                    backed_up: prev.is_some(),
                },
                prev,
            ));
        }
    }

    let fs_root = store.data_dir.join("local/filesync");
    verify_no_symlink_ancestors(&store.data_dir, &fs_root)?;
    let cur_state = read_filesync_state(&fs_root);
    if !config_changed && writes.is_empty() && deletes.is_empty() {
        return Ok(FileSyncOutcome {
            generation: cur_state.generation,
            config_changes: 0,
            files_written: 0,
            files_deleted: 0,
        });
    }

    let db_gen = store.hot_user_version()?;
    let next_gen = cur_state.generation.max(db_gen).saturating_add(1);
    let manifest = FileSyncTxnManifest {
        generation: next_gen,
        prev_generation: cur_state.generation,
        config_changed,
        old_config: old_cfg_snap,
        new_config: new_cfg_snap,
        writes: writes.iter().map(|(w, _, _)| w.clone()).collect(),
        deletes: deletes.iter().map(|(d, _)| d.clone()).collect(),
    };
    let manifest_bytes = serde_json::to_vec_pretty(&manifest)?;

    // Phase 0: Prepare durable staging & backup journal in txn.tmp -> txn.
    ensure_private_dir_under(&store.data_dir, &fs_root)?;
    let txn_tmp = fs_root.join("txn.tmp");
    let txn_dir = fs_root.join("txn");
    if std::fs::symlink_metadata(&txn_tmp).is_ok() {
        verify_no_symlink_ancestors(&store.data_dir, &txn_tmp)?;
        std::fs::remove_dir_all(&txn_tmp)?;
    }
    ensure_private_dir_under(&store.data_dir, &txn_tmp)?;
    for (w, new_bytes, prev_opt) in &writes {
        ensure_private_dir_under(&store.data_dir, &txn_tmp.join("stage").join(&w.dir))?;
        sync_write_file_under(&store.data_dir, &txn_tmp.join("stage").join(&w.dir).join(&w.name), new_bytes, 0o600)?;
        if let Some(prev_bytes) = prev_opt {
            ensure_private_dir_under(&store.data_dir, &txn_tmp.join("backup").join(&w.dir))?;
            sync_write_file_under(&store.data_dir, &txn_tmp.join("backup").join(&w.dir).join(&w.name), prev_bytes, 0o600)?;
        }
    }
    for (d, prev_opt) in &deletes {
        if let Some(prev_bytes) = prev_opt {
            ensure_private_dir_under(&store.data_dir, &txn_tmp.join("backup").join(&d.dir))?;
            sync_write_file_under(&store.data_dir, &txn_tmp.join("backup").join(&d.dir).join(&d.name), prev_bytes, 0o600)?;
        }
    }
    sync_write_file_under(&store.data_dir, &txn_tmp.join("manifest.json"), &manifest_bytes, 0o600)?;
    sync_dir_best_effort(&txn_tmp);
    std::fs::rename(&txn_tmp, &txn_dir)?;
    sync_dir_best_effort(&fs_root);

    #[cfg(test)]
    if fault == Some(FileSyncFault::AfterPrepare) {
        bail!("injected crash fault AfterPrepare");
    }

    // Phase A: Apply rule writes and deletions; on ANY I/O error, undo immediately.
    let apply_files_res: Result<()> = (|| {
        let mut touched_dirs: HashSet<PathBuf> = HashSet::new();
        for (idx, (w, new_bytes, _)) in writes.iter().enumerate() {
            let dir = live_rule_dir(&store.data_dir, &w.dir)?;
            verify_no_symlink_ancestors(&store.data_dir, &dir)?;
            let target = dir.join(&w.name);
            write_live_atomic(&store.data_dir, &target, new_bytes, next_gen)?;
            touched_dirs.insert(dir);
            #[cfg(test)]
            if idx == 0 && fault == Some(FileSyncFault::AfterFirstFileWrite) {
                bail!("injected crash fault AfterFirstFileWrite");
            }
            let _ = idx;
        }
        for (d, _) in &deletes {
            let dir = live_rule_dir(&store.data_dir, &d.dir)?;
            verify_no_symlink_ancestors(&store.data_dir, &dir)?;
            let target = dir.join(&d.name);
            std::fs::remove_file(&target)?;
            if std::fs::symlink_metadata(&target).is_ok() {
                bail!("failed to verify deletion of {}/{}", d.dir, d.name);
            }
            touched_dirs.insert(dir);
        }
        for d in touched_dirs {
            sync_dir_best_effort(&d);
        }
        Ok(())
    })();

    if let Err(e) = apply_files_res {
        #[cfg(test)]
        if fault == Some(FileSyncFault::AfterFirstFileWrite) {
            return Err(e);
        }
        let rb = rollback_live_from_txn(&store.data_dir, &txn_dir, &manifest);
        finalize_rollback_txn_dir(&txn_dir, rb);
        return Err(e);
    }

    #[cfg(test)]
    if fault == Some(FileSyncFault::AfterAllFilesBeforeCommit) {
        bail!("injected crash fault AfterAllFilesBeforeCommit");
    }

    // Phase B: Single Commit Point (config TXN + user_version when config_changed, else state.json).
    let commit_res: Result<()> = if config_changed {
        store
            .hot_apply_config_txn(&cfg_upserts, &cfg_deletes, next_gen)
            .map(|_| ())
    } else {
        write_filesync_state(
            &fs_root,
            &FileSyncState {
                generation: next_gen,
                prev_generation: cur_state.generation,
            },
        )
    };

    if let Err(e) = commit_res {
        let rb = rollback_live_from_txn(&store.data_dir, &txn_dir, &manifest);
        finalize_rollback_txn_dir(&txn_dir, rb);
        return Err(e);
    }

    #[cfg(test)]
    if fault == Some(FileSyncFault::AfterCommitBeforeCleanup) {
        bail!("injected crash fault AfterCommitBeforeCleanup");
    }

    // Phase C: Persist state.json (if DB commit came first), archive prev_gen, and delete txn/.
    if config_changed {
        let _ = write_filesync_state(
            &fs_root,
            &FileSyncState {
                generation: next_gen,
                prev_generation: cur_state.generation,
            },
        );
    }
    let _ = archive_prev_gen(&fs_root, &txn_dir, &manifest_bytes);
    let _ = std::fs::remove_dir_all(&txn_dir);
    sync_dir_best_effort(&fs_root);

    Ok(FileSyncOutcome {
        generation: next_gen,
        config_changes,
        files_written: writes.len(),
        files_deleted: deletes.len(),
    })
}

/// Strictly true only when `peer` outranks `self_prof` (prevents equal-priority oscillation).
pub fn peer_outranks_self(peer: &CentralProfile, self_prof: &CentralProfile) -> bool {
    compare_profiles(peer, self_prof) == std::cmp::Ordering::Greater
}

async fn tls_write_timed<S: tokio::io::AsyncWrite + Unpin>(tls: &mut S, buf: &[u8]) -> Result<()> {
    write_all_timed(tls, buf, Duration::from_secs(5), "mTLS").await
}

/// Actively probe a candidate Primary via mTLS + MQTT `CONNECT` / `CONNACK(0)` before abdicating.
pub async fn verify_primary_mtls_mqtt(
    host: &str,
    port: u16,
    client_id: &str,
    connector: &TlsConnector,
) -> Result<()> {
    let tcp = tokio::time::timeout(Duration::from_secs(2), TcpStream::connect((host, port))).await??;
    let sni_str = if host.parse::<std::net::Ipv4Addr>().is_ok() {
        "localhost".to_string()
    } else {
        host.to_string()
    };
    let sni = ServerName::try_from(sni_str)?;
    let mut tls = tokio::time::timeout(Duration::from_secs(3), connector.connect(sni, tcp)).await??;
    let connect = encode_mqtt_packet(&MqttPacket::Connect {
        client_id: client_id.to_string(),
        username: None,
        password: None,
        keepalive: 15,
    })?;
    tls_write_timed(&mut tls, &connect).await?;

    let mut rx_buf = Vec::with_capacity(512);
    let mut tmp = [0u8; 256];
    let res = tokio::time::timeout(Duration::from_secs(3), async {
        loop {
            while let Some((pkt, used)) = decode_mqtt_packet(&rx_buf)? {
                rx_buf.drain(..used);
                if let MqttPacket::ConnAck { code } = pkt {
                    if code == 0 {
                        if let Ok(disc) = encode_mqtt_packet(&MqttPacket::Disconnect) {
                            let _ = tls_write_timed(&mut tls, &disc).await;
                        }
                        return Ok(());
                    }
                    bail!("primary probe CONNACK rejected: code={code}");
                }
            }
            let n = tls.read(&mut tmp).await?;
            if n == 0 {
                bail!("primary probe EOF before CONNACK");
            }
            if rx_buf.len() + n > 4096 {
                bail!("primary probe response overflow");
            }
            rx_buf.extend_from_slice(&tmp[..n]);
        }
    })
    .await?;
    res
}

fn write_gw_role_file(data_dir: &std::path::Path, role_name: &str) {
    let p = data_dir.join("local/gw_role");
    let _ = atomic_write_bytes(&p, format!("{role_name}\n").as_bytes(), 0o644);
}

async fn persist_role_change_async(
    data_dir: &Path,
    props: &Arc<PropertyStore>,
    role_name: &'static str,
) {
    let dd = data_dir.to_path_buf();
    let pr = Arc::clone(props);
    let _ = tokio::task::spawn_blocking(move || {
        write_gw_role_file(&dd, role_name);
        let _ = pr.set("persist.central.role", role_name);
    })
    .await;
}


#[derive(Debug, Clone)]
struct PrimaryCandidate {
    ip: String,
    port: u16,
    did: String,
    prio_str: String,
    prof: CentralProfile,
}

const MAX_QUARANTINED_ENDPOINTS: usize = 64;

fn build_primary_candidates(
    peers: &PeerDiscoveryStore,
    mid: &[u8; 8],
    self_did: u64,
    lan_ip: std::net::Ipv4Addr,
    prod_host: &str,
    prod_did: &str,
    fallback_port: u16,
) -> Vec<PrimaryCandidate> {
    let prod_host_trim = prod_host.trim();
    let prod_did_trim = prod_did.trim();
    let prod_did_u64 = prod_did_trim.parse::<u64>().ok().filter(|&d| d > 0);
    let prod_ip_opt = prod_host_trim.parse::<std::net::Ipv4Addr>().ok();

    let ranked = peers.ranked_primaries_for_home(mid, self_did, lan_ip, prod_did_u64, prod_ip_opt);
    let mut preferred_discovered = Vec::new();
    let mut other_discovered = Vec::new();
    for p in ranked {
        let is_preferred = prod_did_u64.is_some_and(|d| p.profile.did == d)
            || prod_ip_opt.is_some_and(|ip| p.ip == ip);
        let cand = PrimaryCandidate {
            ip: p.ip.to_string(),
            port: p.port,
            did: p.profile.did.to_string(),
            prio_str: format!(
                "{}.{}.{}",
                p.profile.priority[0], p.profile.priority[1], p.profile.priority[2]
            ),
            prof: p.profile,
        };
        if is_preferred {
            preferred_discovered.push(cand);
        } else {
            other_discovered.push(cand);
        }
    }

    let mut out = Vec::with_capacity(preferred_discovered.len() + other_discovered.len() + 1);
    let mut seen: HashSet<(String, u16)> = HashSet::new();
    for c in preferred_discovered {
        if seen.insert((c.ip.clone(), c.port)) {
            out.push(c);
        }
    }

    if !prod_host_trim.is_empty()
        && fallback_port > 0
        && seen.insert((prod_host_trim.to_string(), fallback_port))
    {
        let fb_did = prod_did_u64.unwrap_or(0);
        let (fb_prio_arr, fb_prio_str) = if fb_did > 0 {
            ([192, 0, 0], "192.0.0".to_string())
        } else {
            ([128, 0, 0], "128.0.0".to_string())
        };
        let fb_prof = CentralProfile {
            ver: 1,
            online: 1,
            bit0: 0,
            did: fb_did,
            mid: *mid,
            priority: fb_prio_arr,
            role: ROLE_PRIMARY,
            link_type: 0,
            signed_b21: 0,
            flags_b22: 2,
        };
        out.push(PrimaryCandidate {
            ip: prod_host_trim.to_string(),
            port: fallback_port,
            did: prod_did_trim.to_string(),
            prio_str: fb_prio_str,
            prof: fb_prof,
        });
    }

    for c in other_discovered {
        if seen.insert((c.ip.clone(), c.port)) {
            out.push(c);
        }
    }
    out
}

fn prune_quarantine(quarantined: &mut HashMap<(String, u16), Instant>, now: Instant) {
    quarantined.retain(|_, exp| *exp > now);
}

fn quarantine_endpoint(
    quarantined: &mut HashMap<(String, u16), Instant>,
    ip: &str,
    port: u16,
    ttl: Duration,
) {
    let now = Instant::now();
    prune_quarantine(quarantined, now);
    if quarantined.len() >= MAX_QUARANTINED_ENDPOINTS && !quarantined.contains_key(&(ip.to_string(), port)) {
        if let Some(oldest_k) = quarantined
            .iter()
            .min_by_key(|(_, exp)| **exp)
            .map(|(k, _)| k.clone())
        {
            quarantined.remove(&oldest_k);
        }
    }
    quarantined.insert((ip.to_string(), port), now + ttl);
}

fn get_or_build_mtls_connector(
    tls_cfg_cache: &mut HashMap<String, Arc<rustls::ClientConfig>>,
    ca_pem: &[u8],
    dev_crt: &[u8],
    dev_key: &[u8],
    uid: &str,
    target_did: &str,
) -> Result<TlsConnector> {
    let expected_cn = if !uid.trim().is_empty() && !target_did.trim().is_empty() && target_did != "0" {
        compute_cert_cn(uid, target_did, 14)
    } else {
        String::new()
    };
    let tls_cfg = if let Some(cached) = tls_cfg_cache.get(&expected_cn) {
        Arc::clone(cached)
    } else {
        let built = build_mtls_client_config_with_cn(ca_pem, dev_crt, dev_key, &expected_cn)?;
        if tls_cfg_cache.len() >= 16 {
            tls_cfg_cache.clear();
        }
        tls_cfg_cache.insert(expected_cn, Arc::clone(&built));
        built
    };
    Ok(TlsConnector::from(tls_cfg))
}

/// Run Secondary Central mTLS client + role arbitrator + `local/central/*` MIPS handlers.
pub async fn run_secondary_hub(
    cfg: Arc<RwLock<NativeConfig>>,
    bus: Arc<MipsBus>,
    props: Arc<PropertyStore>,
    store: Arc<HubStore>,
    role_state: Arc<HubRoleState>,
    peers: Arc<PeerDiscoveryStore>,
    cancel: CancellationToken,
) -> Result<()> {
    struct CentralRpcGuard<'a>(&'a MipsBus);
    impl Drop for CentralRpcGuard<'_> {
        fn drop(&mut self) {
            self.0.unregister_rpc("local/central/getServiceStatus");
            self.0.unregister_rpc("local/central/getServiceReady");
            self.0.unregister_rpc("local/central/getRole");
            self.0.unregister_rpc("local/central/getMasterInfo");
        }
    }
    struct RpcTaskGuard {
        tok: CancellationToken,
        handle: Option<tokio::task::JoinHandle<()>>,
    }
    impl RpcTaskGuard {
        async fn shutdown(&mut self, grace: Duration) {
            if let Some(jh) = self.handle.take() {
                stop_task_grace(self.tok.clone(), jh, grace).await;
            } else {
                self.tok.cancel();
            }
        }
    }
    impl Drop for RpcTaskGuard {
        fn drop(&mut self) {
            self.tok.cancel();
            if let Some(h) = self.handle.take() {
                h.abort();
            }
        }
    }

    let mut rpc_status = bus.register_rpc("local/central/getServiceStatus");
    let mut rpc_ready = bus.register_rpc("local/central/getServiceReady");
    let mut rpc_role = bus.register_rpc("local/central/getRole");
    let mut rpc_master = bus.register_rpc("local/central/getMasterInfo");
    let _rpc_cleanup = CentralRpcGuard(&bus);

    let (
        did,
        uid,
        homeid,
        prod_host,
        prod_did,
        prod_port,
        port,
        fs_port,
        miot_key,
        data_dir,
        identity_dir,
        offline,
        can_failover,
        failover_secs,
        lan_ip,
        self_prio,
    ) = {
        let g = cfg.read().unwrap_or_else(|e| e.into_inner());
        (
            g.identity.did.clone(),
            g.identity.uid.clone(),
            g.identity.homeid.clone(),
            g.core.production_host.clone(),
            g.core.production_did.clone(),
            g.core.production_port,
            g.ports.central_mqtt_tls,
            g.ports.filesync_tls_psk,
            g.identity.miot_key.clone(),
            g.core.data_dir.clone(),
            g.core.identity_dir.clone(),
            g.offline_barrier(),
            g.features.primary_failover,
            g.core.failover_timeout_secs.max(1),
            g.effective_lan_ip(),
            parse_priority(&g.identity.priority),
        )
    };
    let fallback_port = if prod_port > 0 { prod_port } else { port };
    let trimmed_key = miot_key.trim();
    let (effective_fs_port, psk_secret) = if fs_port > 0 && trimmed_key.is_empty() {
        tracing::warn!("identity.miot_key is empty; disabling fileSync TLS-PSK client (fail-closed)");
        (0u16, Vec::new())
    } else {
        (fs_port, trimmed_key.as_bytes().to_vec())
    };

    let mid = compute_mid(&uid, &homeid);
    let self_did_u64: u64 = did.trim().parse().unwrap_or(0);
    let (dd_c, id_c, uid_c, did_c) = (data_dir.clone(), identity_dir.clone(), uid.clone(), did.clone());
    let (ca_pem, dev_crt, dev_key) = tokio::task::spawn_blocking(move || {
        load_or_generate_central_certs(&dd_c, &id_c, &uid_c, &did_c)
    })
    .await
    .map_err(|e| anyhow::anyhow!("secondary cert init task panicked: {e}"))??;

    let role_rpc = Arc::clone(&role_state);
    let rpc_tok = cancel.child_token();
    let rpc_tok_c = rpc_tok.clone();
    let mut rpc_task = RpcTaskGuard {
        tok: rpc_tok,
        handle: Some(tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = rpc_tok_c.cancelled() => break,
                    Some((_req, rep)) = rpc_status.recv() => {
                        let _ = rep.send(br#"{"version":"v1.1.1","resourceSynced":true}"#.to_vec());
                    }
                    Some((_req, rep)) = rpc_ready.recv() => {
                        let _ = rep.send(br#"{"result":true}"#.to_vec());
                    }
                    Some((_req, rep)) = rpc_role.recv() => {
                        let r = role_rpc.get();
                        let _ = rep.send(format!(r#"{{"result":{r}}}"#).into_bytes());
                    }
                    Some((_req, rep)) = rpc_master.recv() => {
                        let md = role_rpc.master_did.read().unwrap_or_else(|e| e.into_inner()).clone();
                        let _ = rep.send(serde_json::to_vec(&serde_json::json!({"did": md})).unwrap_or_default());
                    }
                }
            }
        })),
    };

    // Failover retry threshold
    let retry_delay = Duration::from_secs(if failover_secs <= 5 { 1 } else { 5 });
    let threshold = if failover_secs <= 5 {
        2
    } else {
        u32::try_from(failover_secs / 5).unwrap_or(u32::MAX).max(2)
    };
    let mut tracker = FailoverTracker::new(threshold);
    let mut unhealthy_since: Option<Instant> = None;
    let mut promoted_at: Option<Instant> = None;
    let abdicate_cooldown = if failover_secs <= 5 {
        Duration::ZERO
    } else {
        Duration::from_secs(180)
    };
    let abdicate_needed: u32 = if failover_secs <= 5 { 2 } else { 6 };
    let mut abdicate_streak: u32 = 0;
    let mut tls_cfg_cache: HashMap<String, Arc<rustls::ClientConfig>> = HashMap::new();
    let mut quarantined: HashMap<(String, u16), Instant> = HashMap::new();
    let quarantine_ttl = Duration::from_secs(failover_secs.max(30));

    if offline || prod_host.trim().is_empty() {
        let prev = role_state.set(ROLE_PRIMARY);
        role_state.connected_to_primary.store(false, Ordering::Relaxed);
        if prev != ROLE_PRIMARY {
            bus.publish("local/central/selfRoleChange", br#"{"role":1,"source":"offline"}"#.to_vec());
            let dd = data_dir.clone();
            let pr = Arc::clone(&props);
            tokio::spawn(async move {
                persist_role_change_async(&dd, &pr, "primary").await;
            });
        }
        cancel.cancelled().await;
    } else {
        let self_prof = CentralProfile {
            ver: 1,
            online: 1,
            bit0: 0,
            did: self_did_u64,
            mid,
            priority: self_prio,
            role: ROLE_PRIMARY,
            link_type: 0,
            signed_b21: 0,
            flags_b22: 2,
        };
        let client_id = if !did.trim().is_empty() {
            did.trim().to_string()
        } else {
            format!("{}-{}", if did.is_empty() { "0" } else { &did }, hex::encode(mid))
        };
        let lan_ip_str = lan_ip.to_string();

        while !cancel.is_cancelled() {
            let candidates = build_primary_candidates(
                &peers,
                &mid,
                self_did_u64,
                lan_ip,
                &prod_host,
                &prod_did,
                fallback_port,
            );
            prune_quarantine(&mut quarantined, Instant::now());
            let mut active_candidates: Vec<PrimaryCandidate> = candidates
                .iter()
                .filter(|c| !quarantined.contains_key(&(c.ip.clone(), c.port)))
                .cloned()
                .collect();
            if active_candidates.is_empty() {
                active_candidates = candidates.clone();
            }

            let is_self_cand = |c: &PrimaryCandidate| -> bool {
                (!did.trim().is_empty() && c.did == did.trim())
                    || ((c.ip == "127.0.0.1" || c.ip == lan_ip_str) && c.port == port)
            };

            // Asymmetric promotion/abdication hysteresis: require minimum promotion cooldown + consecutive healthy mTLS+MQTT probes
            if role_state.get() == ROLE_PRIMARY {
                let cooldown_done = promoted_at.is_none_or(|t| t.elapsed() >= abdicate_cooldown);
                let mut verified_cand: Option<PrimaryCandidate> = None;
                if cooldown_done {
                    for cand in &active_candidates {
                        if cancel.is_cancelled() {
                            break;
                        }
                        if is_self_cand(cand) || !peer_outranks_self(&cand.prof, &self_prof) {
                            continue;
                        }
                        let connector = match get_or_build_mtls_connector(
                            &mut tls_cfg_cache,
                            &ca_pem,
                            &dev_crt,
                            &dev_key,
                            &uid,
                            &cand.did,
                        ) {
                            Ok(c) => c,
                            Err(e) => {
                                tracing::debug!(host = %cand.ip, port = cand.port, error = %e, "failed to build mTLS connector for candidate");
                                continue;
                            }
                        };
                        if verify_primary_mtls_mqtt(&cand.ip, cand.port, &client_id, &connector)
                            .await
                            .is_ok()
                        {
                            quarantined.remove(&(cand.ip.clone(), cand.port));
                            verified_cand = Some(cand.clone());
                            break;
                        }
                        if candidates.len() > 1 {
                            quarantine_endpoint(&mut quarantined, &cand.ip, cand.port, quarantine_ttl);
                        }
                    }
                }
                if let Some(cand) = verified_cand {
                    abdicate_streak += 1;
                    if abdicate_streak >= abdicate_needed {
                        abdicate_streak = 0;
                        promoted_at = None;
                        role_state.set(ROLE_SECONDARY);
                        let ep = role_state.epoch();
                        tracing::info!(host = %cand.ip, port = cand.port, epoch = ep, "higher-priority Primary verified healthy via mTLS+MQTT; yielding back to Secondary");
                        bus.publish(
                            "local/central/selfRoleChange",
                            format!(r#"{{"role":2,"source":"abdicate","epoch":{ep}}}"#).into_bytes(),
                        );
                        let dd = data_dir.clone();
                        let pr = Arc::clone(&props);
                        tokio::spawn(async move {
                            persist_role_change_async(&dd, &pr, "secondary").await;
                        });
                        unhealthy_since = None;
                        tracker.record(ProbeState::Healthy);
                    } else {
                        tokio::select! {
                            _ = cancel.cancelled() => break,
                            _ = tokio::time::sleep(retry_delay) => {}
                        }
                        continue;
                    }
                } else {
                    abdicate_streak = 0;
                    tokio::select! {
                        _ = cancel.cancelled() => break,
                        _ = tokio::time::sleep(retry_delay) => {}
                    }
                    continue;
                }
            }

            let mut any_succeeded = false;
            let mut last_err: Option<(String, anyhow::Error)> = None;
            for cand in &active_candidates {
                if cancel.is_cancelled() {
                    break;
                }
                if active_candidates.len() > 1 && is_self_cand(cand) {
                    continue;
                }
                let connector = match get_or_build_mtls_connector(
                    &mut tls_cfg_cache,
                    &ca_pem,
                    &dev_crt,
                    &dev_key,
                    &uid,
                    &cand.did,
                ) {
                    Ok(c) => c,
                    Err(e) => {
                        last_err = Some((cand.ip.clone(), e));
                        continue;
                    }
                };

                let connect_res = connect_and_sync_once(
                    &cand.ip,
                    cand.port,
                    effective_fs_port,
                    &psk_secret,
                    &client_id,
                    &cand.did,
                    &cand.prio_str,
                    &connector,
                    &data_dir,
                    &bus,
                    &props,
                    &store,
                    &role_state,
                    cancel.clone(),
                )
                .await;

                role_state.connected_to_primary.store(false, Ordering::Relaxed);

                match connect_res {
                    Ok(()) => {
                        quarantined.remove(&(cand.ip.clone(), cand.port));
                        unhealthy_since = None;
                        tracker.record(ProbeState::Healthy);
                        any_succeeded = true;
                        break;
                    }
                    Err(e) => {
                        if candidates.len() > 1 {
                            quarantine_endpoint(&mut quarantined, &cand.ip, cand.port, quarantine_ttl);
                        }
                        tracing::debug!(host = %cand.ip, port = cand.port, error = %e, "secondary mTLS candidate failed; trying next if available");
                        last_err = Some((cand.ip.clone(), e));
                    }
                }
            }

            if any_succeeded && cancel.is_cancelled() {
                break;
            }
            if !any_succeeded && !cancel.is_cancelled() {
                let first_fail = *unhealthy_since.get_or_insert_with(Instant::now);
                let elapsed = first_fail.elapsed().as_secs();
                let offline_now = tracker.record(ProbeState::Failed) || elapsed >= failover_secs;
                let (failed_host, err_msg) = match last_err {
                    Some((h, e)) => (h, e.to_string()),
                    None => (prod_host.clone(), "no reachable primary candidates".to_string()),
                };
                tracing::debug!(host = %failed_host, error = %err_msg, elapsed_s = elapsed, primary_offline = offline_now, "all primary candidates failed");
                if offline_now && can_failover {
                    let prev = role_state.set(ROLE_PRIMARY);
                    if prev != ROLE_PRIMARY {
                        promoted_at = Some(Instant::now());
                        let ep = role_state.epoch();
                        tracing::warn!(host = %failed_host, elapsed_s = elapsed, epoch = ep, "primary central unreachable; promoting to PRIMARY takeover");
                        bus.publish(
                            "local/central/selfRoleChange",
                            format!(r#"{{"role":1,"source":"failover","epoch":{ep}}}"#).into_bytes(),
                        );
                        let dd = data_dir.clone();
                        let pr = Arc::clone(&props);
                        tokio::spawn(async move {
                            persist_role_change_async(&dd, &pr, "primary").await;
                        });
                    }
                }
            }

            tokio::select! {
                _ = cancel.cancelled() => break,
                _ = tokio::time::sleep(retry_delay) => {}
            }
        }
    }

    rpc_task.shutdown(Duration::from_millis(300)).await;
    Ok(())
}

fn merge_patch_into(dst: &mut TablePatch, incoming: TablePatch) {
    if let Some(rep) = incoming.replace {
        dst.replace = Some(rep);
        dst.change = None;
        dst.delete = None;
        return;
    }
    if let Some(ref mut dst_rep) = dst.replace {
        if let Some(chgs) = incoming.change {
            for (k, v) in chgs {
                dst_rep.insert(k, v);
            }
        }
        if let Some(dels) = incoming.delete {
            for k in dels {
                dst_rep.remove(&k);
            }
        }
        return;
    }
    if let Some(chgs) = incoming.change {
        if let Some(ref mut dst_del) = dst.delete {
            dst_del.retain(|dk| !chgs.contains_key(dk));
        }
        let dst_chg = dst.change.get_or_insert_with(BTreeMap::new);
        for (k, v) in chgs {
            dst_chg.insert(k, v);
        }
    }
    if let Some(dels) = incoming.delete {
        let dst_del = dst.delete.get_or_insert_with(Vec::new);
        for k in dels {
            if let Some(ref mut dst_chg) = dst.change {
                dst_chg.remove(&k);
            }
            dst_del.push(k);
        }
        dst_del.sort_unstable();
        dst_del.dedup();
    }
}

fn parse_hotdata_to_sync2(obj: &Value) -> Result<(bool, BTreeMap<String, TablePatch>)> {
    let Some(root) = obj.as_object() else {
        bail!("Invalid hotDataSync payload");
    };
    if root.contains_key("data") || root.contains_key("clear") {
        return parse_sync2_object(obj);
    }
    let table = match root.get("table") {
        None | Some(Value::Null) => "appMsg",
        Some(Value::String(s)) if valid_sync2_table(s) => s.as_str(),
        _ => bail!("Invalid hotDataSync table field"),
    };
    let mut chg = BTreeMap::new();
    if let Some(raw_items) = root.get("items") {
        let Some(items) = raw_items.as_object() else {
            bail!("Invalid hotDataSync items field");
        };
        for (k, v) in items {
            chg.insert(k.clone(), encode_hot_value(v));
        }
    } else if root.contains_key("key") || root.contains_key("value") {
        let Some(key) = root.get("key").and_then(|v| v.as_str()) else {
            bail!("Invalid hotDataSync key field");
        };
        let Some(val) = root.get("value") else {
            bail!("Invalid hotDataSync value field");
        };
        chg.insert(key.to_string(), encode_hot_value(val));
    } else {
        bail!("Invalid hotDataSync payload");
    }
    let mut tables = BTreeMap::new();
    if !chg.is_empty() {
        tables.insert(
            table.to_string(),
            TablePatch {
                change: Some(chg),
                ..Default::default()
            },
        );
    }
    Ok((false, tables))
}

fn apply_coalesced_hotdata_batch(store: &HubStore, batch: &[(String, Vec<u8>)]) -> Result<(usize, usize)> {
    let mut accum_clear = false;
    let mut accum_tables: BTreeMap<String, TablePatch> = BTreeMap::new();
    let mut valid_msgs = 0usize;

    for (topic, raw) in batch {
        let parsed = serde_json::from_slice::<Value>(raw)
            .map_err(anyhow::Error::from)
            .and_then(|v| parse_hotdata_to_sync2(&v));
        match parsed {
            Ok((clear, tables)) => {
                valid_msgs += 1;
                if clear {
                    accum_clear = true;
                    accum_tables.clear();
                }
                for (tbl, patch) in tables {
                    if let Some(existing) = accum_tables.get_mut(&tbl) {
                        merge_patch_into(existing, patch);
                    } else {
                        accum_tables.insert(tbl, patch);
                    }
                }
            }
            Err(e) => {
                tracing::warn!(topic = %topic, error = %e, "hotDataSync apply failed; preserving previous snapshot");
            }
        }
    }
    if valid_msgs == 0 {
        return Ok((0, 0));
    }
    let ops = if accum_clear || !accum_tables.is_empty() {
        store.hot_apply_sync2(accum_clear, &accum_tables)?
    } else {
        0
    };
    Ok((ops, valid_msgs))
}

async fn flush_hds_batch(
    pending: &mut Vec<(String, Vec<u8>)>,
    first_at: &mut Option<tokio::time::Instant>,
    flush_at: &mut Option<tokio::time::Instant>,
    store: &Arc<HubStore>,
    role_state: &Arc<HubRoleState>,
) {
    *first_at = None;
    *flush_at = None;
    if pending.is_empty() {
        return;
    }
    let batch = std::mem::take(pending);
    let batch_len = batch.len();
    let st_c = Arc::clone(store);
    match tokio::task::spawn_blocking(move || apply_coalesced_hotdata_batch(&st_c, &batch)).await {
        Ok(Ok((ops, valid_msgs))) => {
            if valid_msgs > 0 {
                role_state.last_sync_ts.store(unix_now_secs(), Ordering::Relaxed);
                tracing::debug!(msgs = batch_len, valid = valid_msgs, applied = ops, "applied coalesced Primary hotDataSync batch");
            }
        }
        Ok(Err(e)) => {
            tracing::warn!(error = %e, "hotDataSync batch apply failed; preserving previous snapshot");
        }
        Err(e) => {
            tracing::warn!(error = %e, "hotDataSync batch apply task panicked");
        }
    }
}


#[allow(clippy::too_many_arguments)]
async fn connect_and_sync_once(
    host: &str,
    port: u16,
    filesync_port: u16,
    psk_secret: &[u8],
    client_id: &str,
    target_did: &str,
    target_prio: &str,
    connector: &TlsConnector,
    data_dir: &std::path::Path,
    bus: &Arc<MipsBus>,
    props: &Arc<PropertyStore>,
    store: &Arc<HubStore>,
    role_state: &Arc<HubRoleState>,
    cancel: CancellationToken,
) -> Result<()> {
    let tcp = tokio::time::timeout(Duration::from_secs(5), TcpStream::connect((host, port))).await??;
    let sni_str = if host.parse::<std::net::Ipv4Addr>().is_ok() {
        "localhost".to_string()
    } else {
        host.to_string()
    };
    let sni = ServerName::try_from(sni_str)?;
    let mut tls = tokio::time::timeout(Duration::from_secs(6), connector.connect(sni, tcp)).await??;

    // Xiaomi central_service connects with client_id = DID, keepalive = 15s, no username/password
    let connect = encode_mqtt_packet(&MqttPacket::Connect {
        client_id: client_id.to_string(),
        username: None,
        password: None,
        keepalive: 15,
    })?;
    tls_write_timed(&mut tls, &connect).await?;

    struct FsRunnerGuard {
        tok: CancellationToken,
        handle: Option<tokio::task::JoinHandle<()>>,
    }
    impl FsRunnerGuard {
        async fn shutdown(&mut self, grace: Duration) {
            if let Some(jh) = self.handle.take() {
                stop_task_grace(self.tok.clone(), jh, grace).await;
            } else {
                self.tok.cancel();
            }
        }
    }
    impl Drop for FsRunnerGuard {
        fn drop(&mut self) {
            self.tok.cancel();
            if let Some(h) = self.handle.take() {
                h.abort();
            }
        }
    }

    let fs_pending = Arc::new(AtomicBool::new(false));
    let fs_notify = Arc::new(tokio::sync::Notify::new());
    let mut fs_guard = if filesync_port > 0 && !psk_secret.is_empty() {
        let fs_tok = cancel.child_token();
        let fs_tok_c = fs_tok.clone();
        let fs_host = host.to_string();
        let fs_id = format!("DID={client_id}");
        let fs_psk = psk_secret.to_vec();
        let fs_store = Arc::clone(store);
        let fs_bus = Arc::clone(bus);
        let fs_pend = Arc::clone(&fs_pending);
        let fs_not = Arc::clone(&fs_notify);
        let jh = tokio::spawn(async move {
            loop {
                if !fs_pend.swap(false, Ordering::AcqRel) {
                    tokio::select! {
                        _ = fs_tok_c.cancelled() => break,
                        _ = fs_not.notified() => continue,
                    }
                }
                let res = tokio::select! {
                    _ = fs_tok_c.cancelled() => break,
                    r = sync_filesync_psk_detailed(&fs_host, filesync_port, &fs_id, &fs_psk, &fs_store) => r,
                };
                match res {
                    Ok(out) => {
                        tracing::debug!(changes = out.total_changes(), rules_changed = out.rules_changed(), "fileSync completed");
                        if out.rules_changed() {
                            fs_bus.publish("local/automation/reload", br#"{"source":"fileSync"}"#.to_vec());
                        }
                    }
                    Err(e) => {
                        tracing::debug!(error = %e, "fileSync skipped/failed");
                    }
                }
            }
        });
        Some(FsRunnerGuard {
            tok: fs_tok,
            handle: Some(jh),
        })
    } else {
        None
    };

    let mut rx_buf = Vec::with_capacity(16384);
    let mut tmp = [0u8; 8192];
    let mut sub_sent = false;
    let mut sub_expected = 0usize;
    let mut sub_deadline: Option<tokio::time::Instant> = None;
    let mut session_ready = false;
    let mut seq = 1u32;
    let mut ping_tick = tokio::time::interval(Duration::from_secs(10));
    ping_tick.tick().await;
    let mut last_rx = Instant::now();
    let mut pending_hds: Vec<(String, Vec<u8>)> = Vec::new();
    let mut pending_hds_bytes: usize = 0;
    const MAX_PENDING_HDS_BYTES: usize = 4 * 1024 * 1024;
    let mut hds_first_at: Option<tokio::time::Instant> = None;
    let mut hds_flush_at: Option<tokio::time::Instant> = None;

    let session_res: Result<()> = loop {
        while let Some((pkt, used)) = match decode_mqtt_packet(&rx_buf) {
            Ok(v) => v,
            Err(e) => {
                flush_hds_batch(&mut pending_hds, &mut hds_first_at, &mut hds_flush_at, store, role_state).await;
                if let Some(ref mut g) = fs_guard {
                    g.shutdown(Duration::from_millis(500)).await;
                }
                return Err(e);
            }
        } {
            if used == rx_buf.len() {
                rx_buf.clear();
            } else {
                rx_buf.drain(..used);
            }
            match pkt {
                MqttPacket::ConnAck { code } => {
                    if code != 0 {
                        bail!("primary MQTT CONNACK rejected: code={code}");
                    }
                    if sub_sent {
                        bail!("duplicate primary MQTT CONNACK");
                    }
                    sub_sent = true;
                    let mut filters = vec![
                        "master/#".to_string(),
                        "remote/central/#".to_string(),
                        "remote/hotDataSync/#".to_string(),
                        "remote/fileSync/#".to_string(),
                    ];
                    if !client_id.is_empty() {
                        filters.push(format!("{client_id}/#"));
                    }
                    sub_expected = filters.len();
                    let sub = encode_mqtt_packet(&MqttPacket::Subscribe {
                        packet_id: 1,
                        filters,
                    })?;
                    tls_write_timed(&mut tls, &sub).await?;
                    sub_deadline = Some(tokio::time::Instant::now() + Duration::from_secs(8));
                }
                MqttPacket::SubAck { packet_id, codes } => {
                    if !sub_sent || session_ready {
                        bail!("unexpected primary MQTT SUBACK");
                    }
                    if packet_id != 1
                        || codes.len() != sub_expected
                        || codes.iter().any(|code| *code > 2)
                    {
                        bail!(
                            "primary MQTT SUBACK rejected: packet_id={packet_id} codes={codes:?} expected={sub_expected}"
                        );
                    }
                    sub_deadline = None;
                    session_ready = true;
                    let prev = role_state.set(ROLE_SECONDARY);
                    role_state.connected_to_primary.store(true, Ordering::Relaxed);
                    role_state.master_port.store(port, Ordering::Relaxed);
                    *role_state.master_ip.write().unwrap_or_else(|e| e.into_inner()) = host.to_string();
                    if !target_did.is_empty() && target_did != "0" {
                        *role_state.master_did.write().unwrap_or_else(|e| e.into_inner()) = target_did.to_string();
                    }
                    if !target_prio.is_empty() {
                        *role_state.master_priority.write().unwrap_or_else(|e| e.into_inner()) = target_prio.to_string();
                    }
                    if prev != ROLE_SECONDARY {
                        bus.publish("local/central/selfRoleChange", br#"{"role":2,"source":"mtls"}"#.to_vec());
                        let dd = data_dir.to_path_buf();
                        let pr = Arc::clone(props);
                        tokio::spawn(async move {
                            persist_role_change_async(&dd, &pr, "secondary").await;
                        });
                    }
                    let hds_ready = pack_mips_message(seq, br#"{"apiLevel":1}"#, None, "local");
                    seq = seq.wrapping_add(1);
                    let ready_wire = encode_mqtt_packet(&MqttPacket::Publish {
                        topic: "master/hotDataSync/secondaryReady".into(),
                        payload: hds_ready,
                        qos: 0,
                        packet_id: None,
                    })?;
                    tls_write_timed(&mut tls, &ready_wire).await?;
                    tracing::info!(primary = %host, port, master_did = %target_did, "connected to Primary mTLS broker & subscribed");
                    if filesync_port > 0 && !psk_secret.is_empty() {
                        fs_pending.store(true, Ordering::Release);
                        fs_notify.notify_one();
                    }
                }
                MqttPacket::Publish { topic, payload, qos, packet_id } => {
                    if !session_ready {
                        bail!("primary MQTT PUBLISH before successful SUBACK");
                    }
                    if qos == 1 {
                        if let Some(pid) = packet_id {
                            tls_write_timed(&mut tls, &encode_mqtt_packet(&MqttPacket::PubAck { packet_id: pid })?)
                                .await?;
                        }
                    }
                    // Unpack MIPS TLV if wrapped by official Xiaomi central_service, else raw JSON
                    let json_bytes: Vec<u8> = match unpack_mips_message(&payload) {
                        Some(msg) => msg.payload,
                        None => payload,
                    };

                    if topic.ends_with("/hotDataSync/sync2") || topic_matches("remote/hotDataSync/#", &topic) {
                        let now = tokio::time::Instant::now();
                        if pending_hds.is_empty() {
                            hds_first_at = Some(now);
                        }
                        pending_hds_bytes = pending_hds_bytes.saturating_add(topic.len() + json_bytes.len());
                        pending_hds.push((topic.clone(), json_bytes.clone()));
                        let max_dl = hds_first_at.unwrap_or(now) + Duration::from_millis(1800);
                        hds_flush_at = Some((now + Duration::from_millis(1000)).min(max_dl));
                        if pending_hds.len() >= 256 || pending_hds_bytes >= MAX_PENDING_HDS_BYTES {
                            flush_hds_batch(&mut pending_hds, &mut hds_first_at, &mut hds_flush_at, store, role_state).await;
                            pending_hds_bytes = 0;
                        }
                    } else if topic_matches("remote/fileSync/#", &topic) && filesync_port > 0 && !psk_secret.is_empty() {
                        fs_pending.store(true, Ordering::Release);
                        fs_notify.notify_one();
                    } else if json_bytes.windows(10).any(|w| w == b"master_did") {
                        if let Ok(v) = serde_json::from_slice::<Value>(&json_bytes) {
                            if let Some(md) = v.get("master_did").and_then(|x| x.as_str()) {
                                *role_state.master_did.write().unwrap_or_else(|e| e.into_inner()) = md.to_string();
                            }
                        }
                    }
                    bus.publish(&topic, json_bytes);
                }
                MqttPacket::PingResp | MqttPacket::PubAck { .. } => {}
                MqttPacket::Disconnect => {
                    flush_hds_batch(&mut pending_hds, &mut hds_first_at, &mut hds_flush_at, store, role_state).await;
                    if let Some(ref mut g) = fs_guard {
                        g.shutdown(Duration::from_millis(500)).await;
                    }
                    bail!("primary sent MQTT DISCONNECT");
                }
                _ => {}
            }
        }
        if rx_buf.is_empty() && rx_buf.capacity() > 65536 {
            rx_buf.shrink_to(16384);
        }

        if sub_deadline.is_some_and(|deadline| tokio::time::Instant::now() >= deadline) {
            break Err(anyhow::anyhow!("primary MQTT SUBACK timeout"));
        }
        if last_rx.elapsed() >= Duration::from_secs(35) {
            break Err(anyhow::anyhow!("mTLS primary keepalive rx timeout (>35s)"));
        }

        tokio::select! {
            _ = cancel.cancelled() => break Ok(()),
            _ = async {
                match sub_deadline {
                    Some(dl) => tokio::time::sleep_until(dl).await,
                    None => std::future::pending::<()>().await,
                }
            } => {
                break Err(anyhow::anyhow!("primary MQTT SUBACK timeout"));
            }
            _ = async {
                match hds_flush_at {
                    Some(dl) => tokio::time::sleep_until(dl).await,
                    None => std::future::pending::<()>().await,
                }
            } => {
                flush_hds_batch(&mut pending_hds, &mut hds_first_at, &mut hds_flush_at, store, role_state).await;
                pending_hds_bytes = 0;
            }
            n_res = tls.read(&mut tmp) => {
                match n_res {
                    Ok(0) => break Err(anyhow::anyhow!("mTLS EOF from primary")),
                    Ok(n) => {
                        last_rx = Instant::now();
                        if rx_buf.len() + n > 4 * 1024 * 1024 {
                            break Err(anyhow::anyhow!("secondary MQTT buffer overflow"));
                        }
                        rx_buf.extend_from_slice(&tmp[..n]);
                    }
                    Err(e) => break Err(e.into()),
                }
            }
            _ = ping_tick.tick() => {
                if let Err(e) = tls_write_timed(&mut tls, &encode_mqtt_packet(&MqttPacket::PingReq)?).await {
                    break Err(e);
                }
            }
        }
    };
    flush_hds_batch(&mut pending_hds, &mut hds_first_at, &mut hds_flush_at, store, role_state).await;
    if let Some(ref mut g) = fs_guard {
        g.shutdown(Duration::from_millis(500)).await;
    }
    session_res
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;

#[cfg(test)]
#[path = "tests_filesync_cfg.rs"]
mod tests_filesync_cfg;
