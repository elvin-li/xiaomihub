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
use std::io::Write;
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
        && (name.ends_with(".jsonz") || name.ends_with(".json"))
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
use self::fs_safe::{ensure_private_dir, sync_dir_best_effort, sync_write_file};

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

fn write_live_atomic(target: &Path, bytes: &[u8], generation: u32) -> Result<()> {
    let Some(parent) = target.parent() else {
        bail!("invalid target rule path");
    };
    let Some(name) = target.file_name().and_then(|s| s.to_str()) else {
        bail!("invalid target filename");
    };
    std::fs::create_dir_all(parent)?;
    if let Ok(meta) = std::fs::symlink_metadata(target) {
        if meta.is_dir() {
            bail!("target rule path {name} is occupied by a directory");
        }
    }
    let tmp = parent.join(format!(".{name}.fsync.{generation}.tmp"));
    let res: Result<()> = (|| {
        sync_write_file(&tmp, bytes, 0o600)?;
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
            write_live_atomic(&target, &bytes, manifest.generation)?;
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
        let target = dir.join(&d.name);
        if d.backed_up {
            let bak = txn_dir.join("backup").join(&d.dir).join(&d.name);
            let (mut bf, _) = open_nofollow_read(&bak)?;
            let mut bytes = Vec::new();
            std::io::Read::read_to_end(&mut bf, &mut bytes)?;
            write_live_atomic(&target, &bytes, manifest.generation)?;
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
    let txn_tmp = fs_root.join("txn.tmp");
    if txn_tmp.exists() {
        let _ = std::fs::remove_dir_all(&txn_tmp);
    }
    let txn_dir = fs_root.join("txn");
    if !txn_dir.exists() {
        return Ok(());
    }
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
            let target = dir.join(&w.name);
            let stage = txn_dir.join("stage").join(&w.dir).join(&w.name);
            let (mut sf, _) = open_nofollow_read(&stage)?;
            let mut stage_bytes = Vec::new();
            std::io::Read::read_to_end(&mut sf, &mut stage_bytes)?;
            let already_matches = std::fs::symlink_metadata(&target)
                .ok()
                .is_some_and(|m| m.is_file())
                && std::fs::read(&target).ok().as_deref() == Some(stage_bytes.as_slice());
            if !already_matches {
                write_live_atomic(&target, &stage_bytes, manifest.generation)?;
            }
            touched_dirs.insert(dir);
        }
        for d in &manifest.deletes {
            let dir = live_rule_dir(&store.data_dir, &d.dir)?;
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

#[path = "part_1.rs"]
mod part_1;
#[allow(unused_imports)]
use self::part_1::sync_filesync_psk_internal;
#[allow(unused_imports)]
use self::part_1::apply_filesync_payload;
pub use self::part_1::peer_outranks_self;
#[allow(unused_imports)]
use self::part_1::tls_write_timed;
pub use self::part_1::verify_primary_mtls_mqtt;
#[allow(unused_imports)]
use self::part_1::write_gw_role_file;
#[allow(unused_imports)]
use self::part_1::persist_role_change_async;

#[path = "part_2.rs"]
mod part_2;
pub use self::part_2::run_secondary_hub;
#[allow(unused_imports)]
use self::part_2::merge_patch_into;
#[allow(unused_imports)]
use self::part_2::parse_hotdata_to_sync2;
#[allow(unused_imports)]
use self::part_2::apply_coalesced_hotdata_batch;
#[allow(unused_imports)]
use self::part_2::flush_hds_batch;

#[path = "part_3.rs"]
mod part_3;
#[allow(unused_imports)]
use self::part_3::connect_and_sync_once;

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
