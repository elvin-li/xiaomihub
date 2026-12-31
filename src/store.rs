//! Bundled SQLite WAL stores matching official Xiaomi Central Hub schemas
//! (`devInfo.db`, `hot_data_v2.db`, and `offline-keys.json`).

use crate::config::{atomic_write_bytes, redact_secret};
use anyhow::Result;
use rusqlite::{params, Connection, OpenFlags};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct DeviceRecord {
    pub did: String,
    pub roomid: String,
    pub dev_name: String,
    pub connect_type: String,
    pub pdid: String,
    pub token: String,
    pub mac: String,
    pub room_name: String,
    pub urn: String,
    pub model: String,
    pub online: String,
    pub ip: String,
    pub homeid: String,
}

impl std::fmt::Debug for DeviceRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeviceRecord")
            .field("did", &self.did)
            .field("roomid", &self.roomid)
            .field("dev_name", &self.dev_name)
            .field("connect_type", &self.connect_type)
            .field("pdid", &self.pdid)
            .field("token", &redact_secret(&self.token))
            .field("mac", &self.mac)
            .field("room_name", &self.room_name)
            .field("urn", &self.urn)
            .field("model", &self.model)
            .field("online", &self.online)
            .field("ip", &self.ip)
            .field("homeid", &self.homeid)
            .finish()
    }
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct OfflineKeys {
    pub ble_devices: Vec<OfflineBleKey>,
    #[serde(alias = "devices")]
    pub legacy_devices: Vec<OfflineBleKey>,
    pub ble_prods: Vec<serde_json::Value>,
    pub catalog: BTreeMap<String, serde_json::Value>,
    pub mesh_ctl: BTreeMap<String, serde_json::Value>,
    pub mesh_devices: Vec<serde_json::Value>,
    pub mesh_rules: Vec<serde_json::Value>,
    pub mesh_netkey: String,
    pub mesh_appkey: String,
    pub mesh_iv_index: u32,
    #[serde(alias = "uni_address")]
    pub mesh_uni_address: u16,
}

impl std::fmt::Debug for OfflineKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OfflineKeys")
            .field("ble_devices", &self.ble_devices)
            .field("legacy_devices", &self.legacy_devices)
            .field("ble_prods", &self.ble_prods)
            .field("catalog", &self.catalog)
            .field("mesh_ctl", &self.mesh_ctl)
            .field("mesh_devices", &self.mesh_devices)
            .field("mesh_rules", &self.mesh_rules)
            .field("mesh_netkey", &redact_secret(&self.mesh_netkey))
            .field("mesh_appkey", &redact_secret(&self.mesh_appkey))
            .field("mesh_iv_index", &self.mesh_iv_index)
            .field("mesh_uni_address", &self.mesh_uni_address)
            .finish()
    }
}

impl OfflineKeys {
    pub fn all_ble_devices(&self) -> impl Iterator<Item = &OfflineBleKey> {
        self.ble_devices.iter().chain(self.legacy_devices.iter())
    }

    pub fn effective_mesh_uni_address(&self) -> u16 {
        if (1..=0x7FFF).contains(&self.mesh_uni_address) {
            self.mesh_uni_address
        } else {
            0x0001
        }
    }
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct OfflineBleKey {
    pub did: String,
    pub mac: String,
    #[serde(default, deserialize_with = "deserialize_u32_or_str")]
    pub pdid: u32,
    pub name: String,
    pub model: String,
    pub beaconkey: String,
    pub room: String,
    #[serde(default, deserialize_with = "deserialize_bool_or_int")]
    pub spec_supported: bool,
}

impl std::fmt::Debug for OfflineBleKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OfflineBleKey")
            .field("did", &self.did)
            .field("mac", &self.mac)
            .field("pdid", &self.pdid)
            .field("name", &self.name)
            .field("model", &self.model)
            .field("beaconkey", &redact_secret(&self.beaconkey))
            .field("room", &self.room)
            .field("spec_supported", &self.spec_supported)
            .finish()
    }
}

fn deserialize_bool_or_int<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<bool, D::Error> {
    let v = serde_json::Value::deserialize(d)?;
    Ok(match v {
        serde_json::Value::Bool(b) => b,
        serde_json::Value::Number(n) => n.as_i64().unwrap_or(0) != 0,
        serde_json::Value::String(s) => matches!(s.trim(), "1" | "true" | "TRUE"),
        _ => false,
    })
}

fn deserialize_u32_or_str<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<u32, D::Error> {
    let v = serde_json::Value::deserialize(d)?;
    Ok(match v {
        serde_json::Value::Number(n) => n.as_u64().and_then(|v| u32::try_from(v).ok()).unwrap_or(0),
        serde_json::Value::String(s) => s.trim().parse().unwrap_or(0),
        _ => 0,
    })
}

#[derive(Debug, Clone, Default)]
pub struct TablePatch {
    pub replace: Option<BTreeMap<String, String>>,
    pub change: Option<BTreeMap<String, String>>,
    pub delete: Option<Vec<String>>,
}

/// Centralized SQLite WAL storage backing Secondary sync and Primary takeover.
#[derive(Clone)]
pub struct HubStore {
    pub data_dir: PathBuf,
    devinfo_db: Arc<Mutex<Connection>>,
    hotdata_db: Arc<Mutex<Connection>>,
    #[cfg(test)]
    btrpc_db: Arc<Mutex<Option<Connection>>>,
    offline_keys_path: PathBuf,
    offline_keys_lock: Arc<Mutex<()>>,
    pub(crate) filesync_lock: Arc<tokio::sync::Mutex<()>>,
}

impl HubStore {
    pub fn open(data_dir: &Path) -> Result<Self> {
        let devinfo_dir = data_dir.join("share/custom/devInfo");
        let hotdata_dir = data_dir.join("local/hotdatasync");
        std::fs::create_dir_all(&devinfo_dir)?;
        std::fs::create_dir_all(&hotdata_dir)?;
        set_unix_mode(&devinfo_dir, 0o700);
        set_unix_mode(&hotdata_dir, 0o700);

        let devinfo_db = open_wal(&devinfo_dir.join("devInfo.db"))?;
        devinfo_db.execute_batch(
            "CREATE TABLE IF NOT EXISTS config(key TEXT NOT NULL PRIMARY KEY, value TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS device_v4(
               did TEXT NOT NULL PRIMARY KEY,
               roomid TEXT, dev_name TEXT, connect_type TEXT, pdid TEXT, token TEXT,
               mac TEXT, original_spec TEXT, room_name TEXT, remote_controllable TEXT,
               ip TEXT, urn TEXT, model TEXT, online TEXT, icon TEXT, fw_ver TEXT,
               model_name TEXT, homeid TEXT
             );",
        )?;

        let hotdata_db = open_wal(&hotdata_dir.join("hot_data_v2.db"))?;
        hotdata_db.execute_batch(
            r#"CREATE TABLE IF NOT EXISTS "config"(key CHAR PRIMARY KEY, value CHAR NOT NULL);
               CREATE TABLE IF NOT EXISTS "automation"(key CHAR PRIMARY KEY, value CHAR NOT NULL);
               CREATE TABLE IF NOT EXISTS "appMsg"(key CHAR PRIMARY KEY, value CHAR NOT NULL);
               CREATE TABLE IF NOT EXISTS "_automation_timers"(
                 timer_key TEXT PRIMARY KEY NOT NULL,
                 fire_at INTEGER NOT NULL,
                 payload TEXT NOT NULL
               );"#,
        )?;

        let store = Self {
            data_dir: data_dir.to_path_buf(),
            devinfo_db: Arc::new(Mutex::new(devinfo_db)),
            hotdata_db: Arc::new(Mutex::new(hotdata_db)),
            #[cfg(test)]
            btrpc_db: Arc::new(Mutex::new(None)),
            offline_keys_path: data_dir.join("local/offline-keys.json"),
            offline_keys_lock: Arc::new(Mutex::new(())),
            filesync_lock: Arc::new(tokio::sync::Mutex::new(())),
        };
        crate::secondary::recover_filesync_txn(&store)?;
        Ok(store)
    }

    pub fn upsert_device(&self, dev: &DeviceRecord) -> Result<()> {
        let conn = self.devinfo_db.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn.prepare_cached(
            "INSERT INTO device_v4 (did, roomid, dev_name, connect_type, pdid, token, mac, room_name, urn, model, online, ip, homeid)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
             ON CONFLICT(did) DO UPDATE SET
               roomid=excluded.roomid, dev_name=excluded.dev_name, connect_type=excluded.connect_type,
               pdid=excluded.pdid, token=excluded.token, mac=excluded.mac,
               room_name=excluded.room_name, urn=excluded.urn, model=excluded.model, online=excluded.online,
               ip=excluded.ip, homeid=excluded.homeid
             WHERE device_v4.roomid IS NOT excluded.roomid
                OR device_v4.dev_name IS NOT excluded.dev_name
                OR device_v4.connect_type IS NOT excluded.connect_type
                OR device_v4.pdid IS NOT excluded.pdid
                OR device_v4.token IS NOT excluded.token
                OR device_v4.mac IS NOT excluded.mac
                OR device_v4.room_name IS NOT excluded.room_name
                OR device_v4.urn IS NOT excluded.urn
                OR device_v4.model IS NOT excluded.model
                OR device_v4.online IS NOT excluded.online
                OR device_v4.ip IS NOT excluded.ip
                OR device_v4.homeid IS NOT excluded.homeid",
        )?;
        stmt.execute(params![
            dev.did,
            dev.roomid,
            dev.dev_name,
            dev.connect_type,
            dev.pdid,
            dev.token,
            dev.mac,
            dev.room_name,
            dev.urn,
            dev.model,
            dev.online,
            dev.ip,
            dev.homeid
        ])?;
        Ok(())
    }

    pub fn delete_device(&self, did: &str) -> Result<usize> {
        let conn = self.devinfo_db.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn.prepare_cached("DELETE FROM device_v4 WHERE did = ?1")?;
        let n = stmt.execute(params![did])?;
        Ok(n)
    }

    pub fn device_count(&self) -> Result<usize> {
        let conn = self.devinfo_db.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn.prepare_cached("SELECT COUNT(*) FROM device_v4")?;
        let cnt: i64 = stmt.query_row([], |r| r.get(0))?;
        Ok(cnt.max(0) as usize)
    }

    pub fn list_devices(&self) -> Result<Vec<DeviceRecord>> {
        let conn = self.devinfo_db.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn.prepare_cached(
            "SELECT did, COALESCE(roomid,''), COALESCE(dev_name,''), COALESCE(connect_type,''),
                    COALESCE(pdid,''), COALESCE(token,''), COALESCE(mac,''), COALESCE(room_name,''),
                    COALESCE(urn,''), COALESCE(model,''), COALESCE(online,''), COALESCE(ip,''), COALESCE(homeid,'')
             FROM device_v4",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(DeviceRecord {
                did: trim_q(r.get(0)?),
                roomid: trim_q(r.get(1)?),
                dev_name: trim_q(r.get(2)?),
                connect_type: trim_q(r.get(3)?),
                pdid: trim_q(r.get(4)?),
                token: trim_q(r.get(5)?),
                mac: trim_q(r.get(6)?),
                room_name: trim_q(r.get(7)?),
                urn: trim_q(r.get(8)?),
                model: trim_q(r.get(9)?),
                online: trim_q(r.get(10)?),
                ip: trim_q(r.get(11)?),
                homeid: trim_q(r.get(12)?),
            })
        })?;
        let mut out = Vec::new();
        for item in rows {
            out.push(item?);
        }
        Ok(out)
    }

    /// Display-only columns the Geek UI device list needs: `did -> (icon, model_name)`.
    pub fn device_display_fields(&self) -> Result<BTreeMap<String, (String, String)>> {
        let conn = self.devinfo_db.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn.prepare_cached(
            "SELECT did, COALESCE(icon,''), COALESCE(model_name,'') FROM device_v4",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((trim_q(r.get(0)?), (trim_q(r.get(1)?), trim_q(r.get(2)?))))
        })?;
        let mut out = BTreeMap::new();
        for item in rows {
            let (did, v) = item?;
            out.insert(did, v);
        }
        Ok(out)
    }

    pub fn hot_set(&self, table: &str, key: &str, value: &str) -> Result<()> {
        let tbl = valid_hot_table(table)?;
        let conn = self.hotdata_db.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn.prepare_cached(&format!(
            r#"INSERT INTO "{tbl}"(key, value) VALUES (?1, ?2)
               ON CONFLICT(key) DO UPDATE SET value=excluded.value
               WHERE "{tbl}".value IS NOT excluded.value"#
        ))?;
        stmt.execute(params![key, value])?;
        Ok(())
    }

    pub fn hot_set_batch(&self, table: &str, items: &[(&str, String)]) -> Result<usize> {
        let tbl = valid_hot_table(table)?;
        if items.is_empty() {
            return Ok(0);
        }
        let mut conn = self.hotdata_db.lock().unwrap_or_else(|e| e.into_inner());
        let tx = conn.transaction()?;
        let mut applied = 0usize;
        {
            let mut stmt = tx.prepare_cached(&format!(
                r#"INSERT INTO "{tbl}"(key, value) VALUES (?1, ?2)
                   ON CONFLICT(key) DO UPDATE SET value=excluded.value
                   WHERE "{tbl}".value IS NOT excluded.value"#
            ))?;
            for (k, v) in items {
                applied += stmt.execute(params![k, v])?;
            }
        }
        tx.commit()?;
        Ok(applied)
    }

    /// Create hot table `table` if it does not exist yet (`key CHAR PRIMARY KEY, value CHAR`).
    pub fn hot_ensure_table(&self, table: &str) -> Result<()> {
        let tbl = valid_hot_table(table)?;
        let conn = self.hotdata_db.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute_batch(&format!(
            r#"CREATE TABLE IF NOT EXISTS "{tbl}"(key CHAR PRIMARY KEY, value CHAR NOT NULL)"#
        ))?;
        Ok(())
    }

    /// Delete `keys` from hot table `table` in one transaction; returns rows removed.
    pub fn hot_delete_keys(&self, table: &str, keys: &[String]) -> Result<usize> {
        let tbl = valid_hot_table(table)?;
        if keys.is_empty() {
            return Ok(0);
        }
        let mut conn = self.hotdata_db.lock().unwrap_or_else(|e| e.into_inner());
        let tx = conn.transaction()?;
        let mut removed = 0usize;
        {
            let mut stmt = tx.prepare_cached(&format!(r#"DELETE FROM "{tbl}" WHERE key = ?1"#))?;
            for k in keys {
                removed += stmt.execute(params![k])?;
            }
        }
        tx.commit()?;
        Ok(removed)
    }

    pub fn hot_get(&self, table: &str, key: &str) -> Result<Option<String>> {
        let tbl = valid_hot_table(table)?;
        let conn = self.hotdata_db.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt =
            conn.prepare_cached(&format!(r#"SELECT value FROM "{tbl}" WHERE key = ?1"#))?;
        let mut rows = stmt.query(params![key])?;
        if let Some(r) = rows.next()? {
            return Ok(Some(r.get(0)?));
        }
        Ok(None)
    }

    pub fn hot_dump(&self, table: &str) -> Result<BTreeMap<String, String>> {
        let tbl = valid_hot_table(table)?;
        let conn = self.hotdata_db.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn.prepare_cached(&format!(r#"SELECT key, value FROM "{tbl}""#))?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
        let mut out = BTreeMap::new();
        for row in rows {
            let (k, v) = row?;
            out.insert(k, v);
        }
        Ok(out)
    }

    pub fn hot_dump_all_tables(&self) -> Result<BTreeMap<String, BTreeMap<String, String>>> {
        let conn = self.hotdata_db.lock().unwrap_or_else(|e| e.into_inner());
        let mut tstmt = conn.prepare_cached(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'",
        )?;
        let table_names: Vec<String> = tstmt
            .query_map([], |r| r.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<String>>>()?
            .into_iter()
            .filter(|n| valid_sync2_table(n))
            .collect();
        drop(tstmt);

        let mut out = BTreeMap::new();
        for tbl in table_names {
            let mut stmt = conn.prepare_cached(&format!(r#"SELECT key, value FROM "{tbl}""#))?;
            let rows =
                stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
            let mut map = BTreeMap::new();
            for row in rows {
                let (k, v) = row?;
                map.insert(k, v);
            }
            out.insert(tbl, map);
        }
        Ok(out)
    }

    pub fn hot_apply_sync2(
        &self,
        clear_all: bool,
        tables: &BTreeMap<String, TablePatch>,
    ) -> Result<usize> {
        for tbl in tables.keys() {
            if !valid_sync2_table(tbl) {
                anyhow::bail!("invalid sync2 table: {tbl}");
            }
        }
        let mut conn = self.hotdata_db.lock().unwrap_or_else(|e| e.into_inner());
        let tx = conn.transaction()?;
        let mut ops = 0usize;

        if clear_all {
            let existing: Vec<String> = {
                let mut s = tx.prepare_cached(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'",
                )?;
                let v: Vec<String> = s
                    .query_map([], |r| r.get::<_, String>(0))?
                    .collect::<rusqlite::Result<Vec<String>>>()?
                    .into_iter()
                    .filter(|n| valid_sync2_table(n))
                    .collect();
                v
            };
            for old_tbl in existing {
                if !tables.contains_key(&old_tbl) {
                    tx.execute(&format!(r#"DROP TABLE IF EXISTS "{old_tbl}""#), [])?;
                    ops += 1;
                }
            }
        }

        for (tbl, patch) in tables {
            tx.execute(
                &format!(r#"CREATE TABLE IF NOT EXISTS "{tbl}"(key CHAR PRIMARY KEY, value CHAR NOT NULL)"#),
                [],
            )?;
            if let Some(ref rep) = patch.replace {
                if !rep.is_empty() {
                    ops += diff_replace_table(&tx, tbl, rep)?;
                } else if clear_all {
                    ops += tx.execute(&format!(r#"DELETE FROM "{tbl}""#), [])?;
                }
            } else if clear_all {
                static EMPTY_MAP: BTreeMap<String, String> = BTreeMap::new();
                let target = patch.change.as_ref().unwrap_or(&EMPTY_MAP);
                ops += diff_replace_table(&tx, tbl, target)?;
            } else {
                if let Some(ref chgs) = patch.change {
                    let mut stmt = tx.prepare_cached(&format!(
                        r#"INSERT INTO "{tbl}" (key, value) VALUES (?1, ?2)
                           ON CONFLICT(key) DO UPDATE SET value=excluded.value
                           WHERE "{tbl}".value IS NOT excluded.value"#
                    ))?;
                    for (k, v) in chgs {
                        ops += stmt.execute(params![k, v])?;
                    }
                }
                if let Some(ref dels) = patch.delete {
                    let mut stmt =
                        tx.prepare_cached(&format!(r#"DELETE FROM "{tbl}" WHERE key = ?1"#))?;
                    for k in dels {
                        ops += stmt.execute(params![k])?;
                    }
                }
            }
        }
        tx.commit()?;
        Ok(ops)
    }

    pub fn hot_table_counts(&self) -> BTreeMap<String, usize> {
        let mut counts = BTreeMap::new();
        let conn = self.hotdata_db.lock().unwrap_or_else(|e| e.into_inner());
        let Ok(mut tstmt) = conn.prepare_cached(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'",
        ) else {
            return counts;
        };
        let table_names: Vec<String> = match tstmt.query_map([], |r| r.get(0)) {
            Ok(rows) => rows
                .filter_map(|r| r.ok())
                .filter(|n: &String| valid_sync2_table(n))
                .collect(),
            Err(_) => return counts,
        };
        drop(tstmt);
        for tbl in table_names {
            if let Ok(mut stmt) = conn.prepare_cached(&format!(r#"SELECT COUNT(*) FROM "{tbl}""#)) {
                if let Ok(cnt) = stmt.query_row([], |r| r.get::<_, i64>(0)) {
                    counts.insert(tbl, cnt.max(0) as usize);
                }
            }
        }
        counts
    }

    /// Total SQLite row modifications on `hot_data_v2.db` (for write-amplification verification).
    pub fn hot_total_changes(&self) -> u64 {
        self.hotdata_db
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .total_changes()
    }

    /// Current WAL size of `hot_data_v2.db-wal` in bytes (0 if absent).
    pub fn hot_wal_bytes(&self) -> u64 {
        std::fs::metadata(self.data_dir.join("local/hotdatasync/hot_data_v2.db-wal"))
            .map(|m| m.len())
            .unwrap_or(0)
    }

    /// Transactional generation counter stored in `PRAGMA user_version` of `hot_data_v2.db`.
    pub fn hot_user_version(&self) -> Result<u32> {
        let conn = self.hotdata_db.lock().unwrap_or_else(|e| e.into_inner());
        let uv: u32 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        Ok(uv)
    }

    /// Atomically apply diff-only `config` changes alongside `PRAGMA user_version = generation`.
    pub fn hot_apply_config_txn(
        &self,
        upserts: &BTreeMap<String, String>,
        deletes: &[String],
        generation: u32,
    ) -> Result<usize> {
        let mut conn = self.hotdata_db.lock().unwrap_or_else(|e| e.into_inner());
        let tx = conn.transaction()?;
        let mut ops = 0usize;
        if !upserts.is_empty() {
            let mut stmt = tx.prepare_cached(
                r#"INSERT INTO "config"(key, value) VALUES (?1, ?2)
                   ON CONFLICT(key) DO UPDATE SET value=excluded.value
                   WHERE "config".value IS NOT excluded.value"#,
            )?;
            for (k, v) in upserts {
                ops += stmt.execute(params![k, v])?;
            }
        }
        if !deletes.is_empty() {
            let mut stmt = tx.prepare_cached(r#"DELETE FROM "config" WHERE key = ?1"#)?;
            for k in deletes {
                stmt.execute(params![k])?;
                ops += 1;
            }
        }
        tx.pragma_update(None, "user_version", generation)?;
        tx.commit()?;
        Ok(ops)
    }

    pub fn hot_replace_all(&self, table: &str, entries: &BTreeMap<String, String>) -> Result<()> {
        let tbl = valid_hot_table(table)?;
        let mut conn = self.hotdata_db.lock().unwrap_or_else(|e| e.into_inner());
        let tx = conn.transaction()?;
        diff_replace_table(&tx, tbl, entries)?;
        tx.commit()?;
        Ok(())
    }

    /// Run non-blocking `PRAGMA wal_checkpoint(PASSIVE)` during steady-state idle maintenance.
    pub fn checkpoint_passive(&self) {
        for db in [&self.devinfo_db, &self.hotdata_db] {
            let conn = db.lock().unwrap_or_else(|e| e.into_inner());
            let _ = conn.execute_batch("PRAGMA wal_checkpoint(PASSIVE);");
        }
    }

    /// Run `PRAGMA wal_checkpoint(TRUNCATE)` on both SQLite WAL databases during clean shutdown.
    pub fn checkpoint_truncate(&self) {
        for db in [&self.devinfo_db, &self.hotdata_db] {
            let conn = db.lock().unwrap_or_else(|e| e.into_inner());
            let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
        }
    }

    pub fn upsert_automation_timer(
        &self,
        timer_key: &str,
        fire_at: i64,
        payload_json: &str,
    ) -> Result<()> {
        let conn = self.hotdata_db.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn.prepare_cached(
            r#"INSERT INTO "_automation_timers"(timer_key, fire_at, payload) VALUES (?1, ?2, ?3)
               ON CONFLICT(timer_key) DO UPDATE SET fire_at=excluded.fire_at, payload=excluded.payload
               WHERE "_automation_timers".fire_at IS NOT excluded.fire_at
                  OR "_automation_timers".payload IS NOT excluded.payload"#,
        )?;
        stmt.execute(params![timer_key, fire_at, payload_json])?;
        Ok(())
    }

    pub fn delete_automation_timers(&self, timer_keys: &[String]) -> Result<()> {
        if timer_keys.is_empty() {
            return Ok(());
        }
        let mut conn = self.hotdata_db.lock().unwrap_or_else(|e| e.into_inner());
        let tx = conn.transaction()?;
        {
            let mut stmt =
                tx.prepare_cached(r#"DELETE FROM "_automation_timers" WHERE timer_key = ?1"#)?;
            for k in timer_keys {
                stmt.execute(params![k])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub fn clear_automation_timers(&self) -> Result<()> {
        let conn = self.hotdata_db.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(r#"DELETE FROM "_automation_timers""#, [])?;
        Ok(())
    }

    pub fn load_automation_timers(&self) -> Result<Vec<(String, i64, String)>> {
        let conn = self.hotdata_db.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn.prepare_cached(
            r#"SELECT timer_key, fire_at, payload FROM "_automation_timers" ORDER BY fire_at ASC"#,
        )?;
        let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    #[cfg(test)]
    pub fn bt_rpc_upsert(&self, method: &str, req: &str, ack: &str, timeout: i64) -> Result<()> {
        let tbl = sanitize_table_ident(method);
        let mut guard = self.btrpc_db.lock().unwrap_or_else(|e| e.into_inner());
        if guard.is_none() {
            let bt_dir = self.data_dir.join("share/custom/bt_service");
            std::fs::create_dir_all(&bt_dir)?;
            let db = open_wal(&bt_dir.join("bt_service_rpc.db"))?;
            db.execute_batch(
                "CREATE TABLE IF NOT EXISTS rpc_method(method TEXT PRIMARY KEY NOT NULL);",
            )?;
            *guard = Some(db);
        }
        let conn = guard.as_mut().unwrap();
        let tx = conn.transaction()?;
        {
            let mut mstmt =
                tx.prepare_cached("INSERT OR IGNORE INTO rpc_method(method) VALUES (?1)")?;
            mstmt.execute(params![method])?;
        }
        tx.execute(
            &format!(
                "CREATE TABLE IF NOT EXISTS \"{tbl}\"(req TEXT NOT NULL, offset INTEGER NOT NULL, ack TEXT NOT NULL, timeout INTEGER NOT NULL, PRIMARY KEY (req, offset))"
            ),
            [],
        )?;
        {
            let mut rstmt = tx.prepare_cached(&format!(
                "INSERT INTO \"{tbl}\"(req, offset, ack, timeout) VALUES (?1, 0, ?2, ?3)
                 ON CONFLICT(req, offset) DO UPDATE SET ack=excluded.ack, timeout=excluded.timeout
                 WHERE \"{tbl}\".ack IS NOT excluded.ack OR \"{tbl}\".timeout IS NOT excluded.timeout"
            ))?;
            rstmt.execute(params![req, ack, timeout])?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn save_offline_keys(&self, keys: &OfflineKeys) -> Result<()> {
        let json = serde_json::to_vec_pretty(keys)?;
        atomic_write_bytes(&self.offline_keys_path, &json, 0o600)
    }

    pub fn update_offline_keys<R>(
        &self,
        f: impl FnOnce(&mut OfflineKeys) -> Result<R>,
    ) -> Result<R> {
        let _g = self
            .offline_keys_lock
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut keys = self.load_offline_keys().unwrap_or_default();
        let out = f(&mut keys)?;
        self.save_offline_keys(&keys)?;
        Ok(out)
    }

    pub fn load_offline_keys(&self) -> Result<OfflineKeys> {
        if !self.offline_keys_path.is_file() {
            return Ok(OfflineKeys::default());
        }
        let raw = std::fs::read_to_string(&self.offline_keys_path)?;
        Ok(serde_json::from_str(&raw)?)
    }
}

fn diff_replace_table(
    tx: &rusqlite::Transaction<'_>,
    tbl: &str,
    desired: &BTreeMap<String, String>,
) -> Result<usize> {
    let existing: HashMap<String, String> = {
        let mut stmt = tx.prepare_cached(&format!(r#"SELECT key, value FROM "{tbl}""#))?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
        let mut map = HashMap::new();
        for row in rows {
            let (k, v) = row?;
            map.insert(k, v);
        }
        map
    };
    let mut ops = 0usize;
    if desired.is_empty() {
        if !existing.is_empty() {
            ops += tx.execute(&format!(r#"DELETE FROM "{tbl}""#), [])?;
        }
        return Ok(ops);
    }
    {
        let mut del_stmt = None;
        for k in existing.keys() {
            if !desired.contains_key(k) {
                let stmt = match del_stmt {
                    Some(ref mut s) => s,
                    None => {
                        del_stmt = Some(
                            tx.prepare_cached(&format!(r#"DELETE FROM "{tbl}" WHERE key = ?1"#))?,
                        );
                        del_stmt.as_mut().unwrap()
                    }
                };
                ops += stmt.execute(params![k])?;
            }
        }
    }
    {
        let mut up_stmt = None;
        for (k, v) in desired {
            if existing.get(k) != Some(v) {
                let stmt = match up_stmt {
                    Some(ref mut s) => s,
                    None => {
                        up_stmt = Some(tx.prepare_cached(&format!(
                            r#"INSERT INTO "{tbl}"(key, value) VALUES (?1, ?2)
                               ON CONFLICT(key) DO UPDATE SET value=excluded.value
                               WHERE "{tbl}".value IS NOT excluded.value"#
                        ))?);
                        up_stmt.as_mut().unwrap()
                    }
                };
                ops += stmt.execute(params![k, v])?;
            }
        }
    }
    Ok(ops)
}

#[cfg(unix)]
fn set_unix_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    if let Ok(meta) = std::fs::metadata(path) {
        if (meta.permissions().mode() & 0o777) != mode {
            if let Err(e) = std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)) {
                tracing::warn!(path = %path.display(), mode = format_args!("{mode:o}"), error = %e, "failed to tighten SQLite permissions");
            }
        }
    }
}

#[cfg(not(unix))]
fn set_unix_mode(_path: &Path, _mode: u32) {}

fn sqlite_sibling(path: &Path, suffix: &str) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

fn restrict_sqlite_files(path: &Path) {
    set_unix_mode(path, 0o600);
    set_unix_mode(&sqlite_sibling(path, "-wal"), 0o600);
    set_unix_mode(&sqlite_sibling(path, "-shm"), 0o600);
}

#[cfg(unix)]
fn precreate_private_file(path: &Path) {
    use std::os::unix::fs::OpenOptionsExt;
    if !path.exists() {
        let _ = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(path);
    }
}

#[cfg(not(unix))]
fn precreate_private_file(_path: &Path) {}

fn open_wal(path: &Path) -> Result<Connection> {
    precreate_private_file(path);
    let conn = Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_CREATE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    restrict_sqlite_files(path);
    conn.busy_timeout(std::time::Duration::from_millis(5000))?;
    conn.pragma_update(None, "journal_mode", "WAL")?;
    conn.pragma_update(None, "synchronous", "NORMAL")?;
    conn.pragma_update(None, "temp_store", "MEMORY")?;
    conn.pragma_update(None, "mmap_size", 16_777_216i64)?;
    conn.pragma_update(None, "cache_size", -4000i64)?;
    conn.pragma_update(None, "wal_autocheckpoint", 400i64)?;
    conn.pragma_update(None, "journal_size_limit", 4_194_304i64)?;
    restrict_sqlite_files(path);
    Ok(conn)
}

pub fn valid_sync2_table(name: &str) -> bool {
    if name.is_empty() || name.starts_with('_') || name.to_ascii_lowercase().starts_with("sqlite_")
    {
        return false;
    }
    let mut chars = name.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphabetic() || c == '_' => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn valid_hot_table(name: &str) -> Result<&str> {
    if valid_sync2_table(name) {
        Ok(name)
    } else {
        anyhow::bail!("invalid hot_data table: {name}");
    }
}

#[cfg(test)]
fn sanitize_table_ident(method: &str) -> String {
    method
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect()
}

fn trim_q(s: String) -> String {
    s.trim_matches('"').to_string()
}

#[cfg(test)]
#[path = "store_tests.rs"]
mod tests;
