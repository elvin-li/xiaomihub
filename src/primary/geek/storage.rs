//! Graph files under the autoLocal storage root (spec §1).
//!
//! Native root: `<data_dir>/share/custom/autoLocal` (fileSync from a real primary mirrors the
//! same tree). Error messages print paths as the official device would see them
//! (`/data/share/custom/autoLocal/...`), so API errors match and no local path leaks out.

use super::jsonz;
use serde_json::Value;
use std::path::{Path, PathBuf};

/// Graph directory name.
pub const GRAPH_PATH: &str = "graphs";
/// Engine config file name.
pub const CONFIG_FILE: &str = "config.jsonz";
/// Official storage root, used in error messages.
pub const OFFICIAL_ROOT: &str = "/data/share/custom/autoLocal";

/// Storage root accessor.
#[derive(Debug, Clone)]
pub struct Storage {
    root: PathBuf,
}

impl Storage {
    /// Storage at `root`.
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    /// Native storage root for a data dir.
    pub fn for_data_dir(data_dir: &Path) -> Self {
        Self::new(data_dir.join("share/custom/autoLocal"))
    }

    /// Root directory.
    pub fn root(&self) -> &Path {
        &self.root
    }

    fn full(&self, rel: &str) -> PathBuf {
        self.root.join(rel)
    }

    fn shown(rel: &str) -> String {
        format!("{OFFICIAL_ROOT}/{rel}")
    }

    /// Relative path of a graph content file.
    pub fn graph_rel(id: &str) -> String {
        format!("{GRAPH_PATH}/{id}.jsonz")
    }

    /// Relative path of a graph config file.
    pub fn cfg_rel(id: &str) -> String {
        format!("{GRAPH_PATH}/{id}.cfg")
    }

    /// `fs.loadJSONZ(getFullPath(rel))`.
    pub fn load(&self, rel: &str) -> Result<Value, String> {
        jsonz::load(&self.full(rel), &Self::shown(rel))
    }

    /// `fs.saveJSONZ(getFullPath(rel), v)` (best effort, like official).
    pub fn save(&self, rel: &str, v: &Value) {
        let p = self.full(rel);
        if let Some(parent) = p.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Err(e) = jsonz::save(&p, v) {
            tracing::warn!(file = %rel, error = %e, "geek storage: save failed");
        }
    }

    /// `fs.deleteFile` (missing is fine).
    pub fn delete(&self, rel: &str) {
        let _ = std::fs::remove_file(self.full(rel));
    }

    /// `fs.getFileSize` (stat), with the official error text.
    pub fn file_size(&self, rel: &str) -> Result<u64, String> {
        std::fs::metadata(self.full(rel))
            .map(|m| m.len())
            .map_err(|e| format!("Load file {} error: {}", Self::shown(rel), jsonz::neg_errno(&e)))
    }

    /// `mkdir -p <root>/graphs`.
    pub fn ensure_graph_dir(&self) {
        let _ = std::fs::create_dir_all(self.full(GRAPH_PATH));
    }

    /// `fs.lsTypedFile(<root>/graphs, ext)`: file names with that suffix, in readdir order.
    pub fn ls_graph_files(&self, ext: &str) -> Result<Vec<String>, String> {
        let rd = std::fs::read_dir(self.full(GRAPH_PATH)).map_err(|e| format!("Read dir error: {}", jsonz::neg_errno(&e)))?;
        Ok(rd
            .filter_map(|e| e.ok())
            .filter_map(|e| e.file_name().into_string().ok())
            .filter(|n| n.ends_with(ext))
            .collect())
    }

    /// `fs.deleteAll(root)`: remove everything below the root (the root itself stays).
    pub fn delete_all(&self) {
        let Ok(rd) = std::fs::read_dir(&self.root) else { return };
        for e in rd.filter_map(|e| e.ok()) {
            let p = e.path();
            let is_dir = e.file_type().map(|t| t.is_dir()).unwrap_or(false);
            let _ = if is_dir { std::fs::remove_dir_all(&p) } else { std::fs::remove_file(&p) };
        }
    }

    /// Step 4 of the official startup: reconcile `config.jsonz` with the current home id.
    /// Returns `true` when the storage was wiped because the home id changed.
    /// An empty `home_id` (unknown on this host) skips the check.
    pub fn reconcile_home_id(&self, home_id: &str) -> bool {
        if home_id.is_empty() {
            return false;
        }
        match self.load(CONFIG_FILE) {
            Ok(cfg) => {
                if cfg.get("homeId").and_then(Value::as_str) != Some(home_id) {
                    tracing::warn!("geek engine: homeId changed, clearing autoLocal storage");
                    let mut c = cfg.as_object().cloned().unwrap_or_default();
                    c.insert("homeId".into(), Value::String(home_id.into()));
                    self.delete_all();
                    self.save(CONFIG_FILE, &Value::Object(c));
                    return true;
                }
                false
            }
            Err(_) => {
                self.save(CONFIG_FILE, &serde_json::json!({"homeId": home_id}));
                false
            }
        }
    }

    /// `getGraphList`: every readable `graphs/*.cfg`, in readdir order.
    pub fn graph_list(&self) -> Result<Vec<Value>, String> {
        let mut out = Vec::new();
        if !self.full(GRAPH_PATH).is_dir() {
            // Official startup creates the directory; before that there is simply no graph.
            return Ok(out);
        }
        for f in self.ls_graph_files(".cfg")? {
            if let Ok(v) = self.load(&format!("{GRAPH_PATH}/{f}")) {
                out.push(v);
            }
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn tmp(tag: &str) -> Storage {
        let d = std::env::temp_dir().join(format!("geek-st-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        Storage::new(d)
    }

    #[test]
    fn home_id_reconcile_and_list() {
        let s = tmp("home");
        s.ensure_graph_dir();
        s.save(&Storage::cfg_rel("1"), &json!({"id":"1","enable":true,"uiType":"x"}));
        s.save(&Storage::graph_rel("1"), &json!({"id":"1","nodes":[]}));
        std::fs::write(s.root().join("graphs/broken.cfg"), b"nope").unwrap();
        assert_eq!(s.graph_list().unwrap(), vec![json!({"id":"1","enable":true,"uiType":"x"})]);
        assert!(!s.reconcile_home_id(""));
        assert!(!s.reconcile_home_id("h1"), "missing config is written, not wiped");
        assert_eq!(s.load(CONFIG_FILE).unwrap(), json!({"homeId":"h1"}));
        assert!(!s.reconcile_home_id("h1"));
        assert!(s.reconcile_home_id("h2"));
        assert_eq!(s.load(CONFIG_FILE).unwrap(), json!({"homeId":"h2"}));
        assert!(!s.root().join("graphs").exists());
        assert_eq!(s.file_size("graphs/x.cfg"), Err("Load file /data/share/custom/autoLocal/graphs/x.cfg error: -2".into()));
        let _ = std::fs::remove_dir_all(s.root());
    }
}
