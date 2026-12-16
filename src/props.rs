//! In-memory property registry with atomic persisted `persist.*` JSON backing.
//!
//! Replaces the Android Bionic shared-memory `property_service` red-black tree
//! cleanly when chroot / `mgetprop` compatibility is no longer needed.

use crate::config::atomic_write_bytes;
use anyhow::Result;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Mutex, RwLock};

pub struct PropertyStore {
    persist_path: PathBuf,
    entries: RwLock<BTreeMap<String, String>>,
    persist_write_mu: Mutex<()>,
}

impl PropertyStore {
    pub fn new(persist_path: impl Into<PathBuf>, defaults: &[(&str, &str)]) -> Self {
        let persist_path = persist_path.into();
        let mut map = BTreeMap::new();
        for (k, v) in defaults {
            map.insert((*k).to_string(), (*v).to_string());
        }
        if let Ok(raw) = std::fs::read_to_string(&persist_path) {
            if let Ok(loaded) = serde_json::from_str::<BTreeMap<String, String>>(&raw) {
                for (k, v) in loaded {
                    map.insert(k, v);
                }
            }
        }
        Self {
            persist_path,
            entries: RwLock::new(map),
            persist_write_mu: Mutex::new(()),
        }
    }

    pub fn get(&self, key: &str) -> Option<String> {
        self.entries
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(key)
            .cloned()
    }

    pub fn set(&self, key: &str, value: &str) -> Result<bool> {
        if key.starts_with("ro.") {
            return Ok(false);
        }
        if key.starts_with("persist.") {
            let _write_guard = self.persist_write_mu.lock().unwrap_or_else(|e| e.into_inner());
            let persisted = {
                let mut guard = self.entries.write().unwrap_or_else(|e| e.into_inner());
                if guard.get(key).map(String::as_str) == Some(value) {
                    return Ok(true);
                }
                guard.insert(key.to_string(), value.to_string());
                let mut persisted = BTreeMap::new();
                for (k, v) in guard.iter() {
                    if k.starts_with("persist.") {
                        persisted.insert(k.clone(), v.clone());
                    }
                }
                persisted
            };
            let json = serde_json::to_vec_pretty(&persisted)?;
            atomic_write_bytes(&self.persist_path, &json, 0o600)?;
        } else {
            let mut guard = self.entries.write().unwrap_or_else(|e| e.into_inner());
            if guard.get(key).map(String::as_str) != Some(value) {
                guard.insert(key.to_string(), value.to_string());
            }
        }
        Ok(true)
    }

    pub fn dump(&self) -> BTreeMap<String, String> {
        self.entries
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ro_immutable_and_persist_saved() {
        let dir = std::env::temp_dir().join(format!("xh_props_{}", std::process::id()));
        let p = dir.join("persist.json");
        let ps = PropertyStore::new(&p, &[("ro.sys.model", "xiaomi.router.rd08")]);
        assert!(!ps.set("ro.sys.model", "other").unwrap());
        assert_eq!(ps.get("ro.sys.model").as_deref(), Some("xiaomi.router.rd08"));
        assert!(ps.set("persist.central.role", "secondary").unwrap());
        drop(ps);
        let ps2 = PropertyStore::new(&p, &[]);
        assert_eq!(ps2.get("persist.central.role").as_deref(), Some("secondary"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
