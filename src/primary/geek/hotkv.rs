//! Hot data persistence for variables and node backups.
//!
//! Official autoLocal keeps them in hotDataSync sub-tables `variable` and `default`. On native
//! they live in `HubStore` (`hot_data_v2.db`) tables [`TABLE_VARIABLE`] and [`TABLE_DEFAULT`];
//! the exact official table naming is unknown, so these names are our choice. Values are the
//! JSON text of the official value.

use crate::store::HubStore;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

/// Variables table (`config|<scope>|<id>`, `value|<scope>|<id>`).
pub const TABLE_VARIABLE: &str = "autoLocal_variable";
/// Node backups table (`<graphId>|<nodeId>|<key>`).
pub const TABLE_DEFAULT: &str = "autoLocal_default";

/// Key/value table storage.
pub trait HotKv: Send + Sync {
    /// All rows of `table` (missing table = empty).
    fn dump(&self, table: &str) -> anyhow::Result<BTreeMap<String, String>>;
    /// Upsert `set` and delete `del` in one batch.
    fn apply(&self, table: &str, set: &[(String, String)], del: &[String]) -> anyhow::Result<()>;
    /// Make `table` hold exactly `entries`.
    fn replace_all(&self, table: &str, entries: &BTreeMap<String, String>) -> anyhow::Result<()>;
}

impl HotKv for HubStore {
    fn dump(&self, table: &str) -> anyhow::Result<BTreeMap<String, String>> {
        self.hot_ensure_table(table)?;
        self.hot_dump(table)
    }

    fn apply(&self, table: &str, set: &[(String, String)], del: &[String]) -> anyhow::Result<()> {
        self.hot_ensure_table(table)?;
        if !set.is_empty() {
            let items: Vec<(&str, String)> = set.iter().map(|(k, v)| (k.as_str(), v.clone())).collect();
            self.hot_set_batch(table, &items)?;
        }
        if !del.is_empty() {
            self.hot_delete_keys(table, del)?;
        }
        Ok(())
    }

    fn replace_all(&self, table: &str, entries: &BTreeMap<String, String>) -> anyhow::Result<()> {
        self.hot_ensure_table(table)?;
        self.hot_replace_all(table, entries)
    }
}

/// In-memory [`HotKv`] for tests.
#[derive(Default)]
pub struct MemKv {
    tables: Mutex<BTreeMap<String, BTreeMap<String, String>>>,
    /// Number of `apply`/`replace_all` calls (write-amplification checks).
    pub writes: std::sync::atomic::AtomicU64,
}

impl MemKv {
    /// Shared empty store.
    pub fn shared() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Snapshot of a table.
    pub fn table(&self, table: &str) -> BTreeMap<String, String> {
        self.tables.lock().unwrap_or_else(|e| e.into_inner()).get(table).cloned().unwrap_or_default()
    }
}

impl HotKv for MemKv {
    fn dump(&self, table: &str) -> anyhow::Result<BTreeMap<String, String>> {
        Ok(self.table(table))
    }

    fn apply(&self, table: &str, set: &[(String, String)], del: &[String]) -> anyhow::Result<()> {
        self.writes.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mut g = self.tables.lock().unwrap_or_else(|e| e.into_inner());
        let t = g.entry(table.to_string()).or_default();
        for (k, v) in set {
            t.insert(k.clone(), v.clone());
        }
        for k in del {
            t.remove(k);
        }
        Ok(())
    }

    fn replace_all(&self, table: &str, entries: &BTreeMap<String, String>) -> anyhow::Result<()> {
        self.writes.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mut g = self.tables.lock().unwrap_or_else(|e| e.into_inner());
        g.insert(table.to_string(), entries.clone());
        Ok(())
    }
}
