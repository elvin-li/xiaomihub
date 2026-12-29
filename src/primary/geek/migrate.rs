//! One-time migration of data written by the pre-engine Geek UI central link.
//!
//! Before the native engine owned `/centrallinkws/`, the link stored
//! * graphs as `graphs/<id>.jsonz` = `u32le(len) ‖ rawDEFLATE({id, nodes, cfg})` (no XXH3
//!   trailer, no `.cfg` file), possibly as plain `<id>.json`;
//! * variables in `<root>/geek_vars.json` = `{scope: {id: {type, value, userData}}}`.
//!
//! [`Engine::migrate_legacy`] runs during [`Engine::startup`], before graphs are loaded. It
//! rewrites graphs in the official layout (`<id>.jsonz` = `{id, nodes}` + `<id>.cfg`), moves the
//! variables into the engine's VarDB and deletes the old files. Graphs that are already in
//! official format but lack a `.cfg` (for example mirrored by fileSync, which only carries
//! `.jsonz`) get a generated config so they keep running as they did under the old daemon.

use super::engine::Engine;
use super::jsonz;
use super::storage::{Storage, GRAPH_PATH};
use serde_json::{json, Map, Value};
use std::path::Path;

/// Legacy variable store file name below the storage root.
pub const LEGACY_VARS_FILE: &str = "geek_vars.json";
const MAX_LEGACY_BYTES: u64 = 4 * 1024 * 1024;

/// What one migration run did (for logging and tests).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct MigrationReport {
    /// Graphs rewritten from the old on-disk format.
    pub graphs_converted: usize,
    /// Official-format graphs that only needed a generated `.cfg`.
    pub cfgs_generated: usize,
    /// Variables moved into the VarDB.
    pub vars_moved: usize,
    /// Files that could not be converted and were left in place.
    pub skipped: usize,
}

fn read_regular(path: &Path) -> Option<Vec<u8>> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    if !meta.file_type().is_file() || meta.len() > MAX_LEGACY_BYTES {
        return None;
    }
    std::fs::read(path).ok()
}

/// Config for a graph that has none: enabled, as the old daemon ran it.
fn default_cfg(id: &str) -> Value {
    json!({"id": id, "enable": true, "uiType": "", "userData": {"name": id}})
}

/// Normalise an old embedded cfg into one that passes `setGraph` validation.
fn normalise_cfg(id: &str, old: Option<&Value>) -> Value {
    let mut m: Map<String, Value> = old.and_then(Value::as_object).cloned().unwrap_or_default();
    m.insert("id".into(), Value::String(id.into()));
    if !m.get("enable").is_some_and(Value::is_boolean) {
        m.insert("enable".into(), Value::Bool(true));
    }
    if !m.get("uiType").is_some_and(Value::is_string) {
        m.insert("uiType".into(), Value::String(String::new()));
    }
    if !m.contains_key("userData") {
        m.insert("userData".into(), json!({"name": id}));
    }
    Value::Object(m)
}

impl Engine {
    /// Convert old-format graphs and `geek_vars.json`; see the module docs.
    pub fn migrate_legacy(&mut self) -> MigrationReport {
        let mut rep = MigrationReport::default();
        self.migrate_graphs(&mut rep);
        self.migrate_vars(&mut rep);
        if rep != MigrationReport::default() {
            tracing::info!(?rep, "geek engine: migrated data from the previous central link");
        }
        rep
    }

    fn migrate_graphs(&mut self, rep: &mut MigrationReport) {
        let dir = self.storage.root().join(GRAPH_PATH);
        let Ok(rd) = std::fs::read_dir(&dir) else { return };
        let mut names: Vec<String> = rd
            .flatten()
            .filter_map(|e| e.file_name().into_string().ok())
            .filter(|n| !n.starts_with('.') && (n.ends_with(".jsonz") || n.ends_with(".json")))
            .collect();
        names.sort();
        for name in names {
            let (stem, legacy_plain) = match name.strip_suffix(".jsonz") {
                Some(s) => (s.to_string(), false),
                None => (name.trim_end_matches(".json").to_string(), true),
            };
            if legacy_plain && dir.join(format!("{stem}.jsonz")).exists() {
                // The old loader read `.jsonz` first and ignored a plain twin.
                let _ = std::fs::remove_file(dir.join(&name));
                continue;
            }
            self.migrate_one_graph(&dir, &stem, &name, legacy_plain, rep);
        }
    }

    fn migrate_one_graph(&mut self, dir: &Path, id: &str, file: &str, plain: bool, rep: &mut MigrationReport) {
        let Some(raw) = read_regular(&dir.join(file)) else {
            rep.skipped += 1;
            return;
        };
        let graph_rel = Storage::graph_rel(id);
        let cfg_rel = Storage::cfg_rel(id);
        let has_cfg = self.storage.file_size(&cfg_rel).is_ok();
        // Official format first: nothing to rewrite unless the config is missing.
        let (content, was_official) = if plain {
            (serde_json::from_slice::<Value>(&raw).ok(), false)
        } else if let Ok(v) = jsonz::decode(&raw) {
            (Some(v), true)
        } else {
            let old = crate::primary::automation::decode_jsonz(&raw).ok().and_then(|b| serde_json::from_slice::<Value>(&b).ok());
            (old, false)
        };
        let Some(content) = content.filter(Value::is_object) else {
            // Garbage the engine cannot read either; leave it for the operator.
            rep.skipped += 1;
            return;
        };
        if content.get("id").and_then(Value::as_str).is_some_and(|c| c != id) {
            rep.skipped += 1;
            return;
        }
        let nodes = content.get("nodes").cloned().unwrap_or_else(|| json!([]));
        if !nodes.is_array() {
            rep.skipped += 1;
            return;
        }
        let embedded = content.get("cfg");
        if was_official && embedded.is_none() {
            if !has_cfg {
                self.storage.ensure_graph_dir();
                self.storage.save(&cfg_rel, &default_cfg(id));
                rep.cfgs_generated += 1;
            }
            return;
        }
        // Old layout (or an official file that still carries an embedded cfg): rewrite.
        let cfg = if has_cfg && was_official {
            None
        } else {
            Some(normalise_cfg(id, embedded))
        };
        self.storage.ensure_graph_dir();
        let official = json!({"id": id, "nodes": nodes});
        self.storage.delete(&graph_rel);
        self.storage.save(&graph_rel, &official);
        if let Some(cfg) = cfg {
            self.storage.delete(&cfg_rel);
            self.storage.save(&cfg_rel, &cfg);
        }
        if plain {
            let _ = std::fs::remove_file(dir.join(file));
        }
        rep.graphs_converted += 1;
    }

    fn migrate_vars(&mut self, rep: &mut MigrationReport) {
        let path = self.storage.root().join(LEGACY_VARS_FILE);
        if std::fs::symlink_metadata(&path).is_err() {
            return;
        }
        let Some(raw) = read_regular(&path) else {
            tracing::warn!("geek engine: {LEGACY_VARS_FILE} unreadable; leaving it in place");
            rep.skipped += 1;
            return;
        };
        let Ok(Value::Object(scopes)) = serde_json::from_slice::<Value>(&raw) else {
            tracing::warn!("geek engine: {LEGACY_VARS_FILE} is not valid JSON; leaving it in place");
            rep.skipped += 1;
            return;
        };
        let mut retry = false;
        for (scope, vars) in &scopes {
            let Some(vars) = vars.as_object() else { continue };
            for (id, v) in vars {
                let mut e = json!({"scope": scope, "id": id, "type": v.get("type").cloned().unwrap_or(Value::Null)});
                if let Some(val) = v.get("value").filter(|x| !x.is_null()) {
                    e["value"] = val.clone();
                }
                if let Some(u) = v.get("userData").filter(|x| !x.is_null()) {
                    e["userData"] = u.clone();
                }
                match self.vars.create(&e) {
                    Ok(()) => rep.vars_moved += 1,
                    // Already present (a previous partial run, or created through the new API).
                    Err(m) if m == "This variable already exist" => {}
                    Err(m) => {
                        tracing::warn!(scope = %scope, id = %id, error = %m, "geek engine: variable not migrated");
                        rep.skipped += 1;
                        retry = true;
                    }
                }
            }
        }
        // A variable the VarDB rejects stays in the old file so nothing is lost silently.
        if !retry {
            let _ = std::fs::remove_file(&path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::harness::Harness;
    use super::*;
    use flate2::write::DeflateEncoder;
    use flate2::Compression;
    use std::io::Write;

    /// The exact bytes the previous central link wrote.
    fn old_jsonz(v: &Value) -> Vec<u8> {
        let plain = serde_json::to_vec(v).unwrap();
        let mut enc = DeflateEncoder::new(Vec::new(), Compression::fast());
        enc.write_all(&plain).unwrap();
        let z = enc.finish().unwrap();
        let mut out = (plain.len() as u32).to_le_bytes().to_vec();
        out.extend_from_slice(&z);
        out
    }

    fn put(h: &Harness, rel: &str, bytes: &[u8]) {
        let p = h.engine.storage().root().join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, bytes).unwrap();
    }

    fn old_graph(id: &str, enable: bool) -> Value {
        json!({"id": id, "nodes": [{"id":"a","type":"nop","props":{},"inputs":{},"outputs":{},"cfg":{"version":1}}],
               "cfg": {"id": id, "enable": enable, "userData": {"name": "旧规则"}}})
    }

    #[test]
    fn old_graphs_are_converted_to_official_layout() {
        let mut h = Harness::new();
        put(&h, "graphs/g1.jsonz", &old_jsonz(&old_graph("g1", true)));
        put(&h, "graphs/g2.jsonz", &old_jsonz(&old_graph("g2", false)));
        put(&h, "graphs/g3.json", &serde_json::to_vec(&old_graph("g3", true)).unwrap());
        put(&h, "graphs/junk.jsonz", b"not a graph at all");
        h.restart();
        for id in ["g1", "g2", "g3"] {
            let content = h.engine.storage().load(&Storage::graph_rel(id)).unwrap();
            assert_eq!(content, json!({"id": id, "nodes": old_graph(id, true)["nodes"]}), "{id} has no embedded cfg any more");
            let cfg = h.engine.storage().load(&Storage::cfg_rel(id)).unwrap();
            assert_eq!(cfg["id"], id);
            assert_eq!(cfg["userData"]["name"], "旧规则");
            assert_eq!(cfg["uiType"], "", "uiType is added so changeGraphConfig/setGraph checks pass");
        }
        assert_eq!(h.engine.storage().load(&Storage::cfg_rel("g2")).unwrap()["enable"], false);
        assert!(!h.engine.storage().root().join("graphs/g3.json").exists(), "plain .json twin removed");
        assert!(h.engine.has_graph("g1") && h.engine.has_graph("g3"));
        assert!(!h.engine.has_graph("g2"), "disabled graphs stay stopped");
        assert!(h.engine.storage().root().join("graphs/junk.jsonz").exists(), "unreadable files are left alone");
        // The list API now returns the official cfg objects.
        let list = h.engine.api_get_graph_list().unwrap();
        assert_eq!(list.as_array().unwrap().len(), 3);
        // Idempotent: a second start changes nothing.
        let before = std::fs::read(h.engine.storage().root().join("graphs/g1.jsonz")).unwrap();
        h.restart();
        assert_eq!(std::fs::read(h.engine.storage().root().join("graphs/g1.jsonz")).unwrap(), before);
        assert_eq!(h.engine.migrate_legacy().graphs_converted, 0);
    }

    #[test]
    fn official_graph_without_cfg_gets_one_and_existing_cfg_is_kept() {
        let mut h = Harness::new();
        h.engine.storage().ensure_graph_dir();
        h.engine.storage().save(&Storage::graph_rel("m1"), &json!({"id":"m1","nodes":[]}));
        h.engine.storage().save(&Storage::graph_rel("m2"), &json!({"id":"m2","nodes":[]}));
        h.engine.storage().save(&Storage::cfg_rel("m2"), &json!({"id":"m2","enable":false,"uiType":"x","userData":{"name":"keep"}}));
        let rep = h.engine.migrate_legacy();
        assert_eq!((rep.cfgs_generated, rep.graphs_converted), (1, 0));
        let c1 = h.engine.storage().load(&Storage::cfg_rel("m1")).unwrap();
        assert_eq!((c1["enable"].as_bool(), c1["id"].as_str()), (Some(true), Some("m1")));
        assert_eq!(h.engine.storage().load(&Storage::cfg_rel("m2")).unwrap()["userData"]["name"], "keep");
    }

    #[test]
    fn old_variable_file_moves_into_the_vardb() {
        let mut h = Harness::new();
        let old = json!({
            "global": {"count": {"type":"number","value":3,"userData":{"name":"计数"}}, "label": {"type":"string","value":"","userData":{}}},
            "R1767": {"x": {"type":"number","value":9,"userData":{"name":"x"}}}
        });
        put(&h, LEGACY_VARS_FILE, &serde_json::to_vec(&old).unwrap());
        h.restart();
        assert!(!h.engine.storage().root().join(LEGACY_VARS_FILE).exists());
        assert_eq!(h.engine.api_get_var_scope_list().unwrap(), json!({"scopes": ["R1767", "global"]}));
        assert_eq!(h.engine.api_get_var_value(&json!({"scope":"global","id":"count"})).unwrap(), json!({"value":3}));
        assert_eq!(h.engine.api_get_var_value(&json!({"scope":"R1767","id":"x"})).unwrap(), json!({"value":9}));
        assert_eq!(h.engine.api_get_var_config(&json!({"scope":"global","id":"count"})).unwrap()["userData"]["name"], "计数");
        // They are persisted through the hot store, so another restart keeps them.
        h.restart();
        assert_eq!(h.engine.api_get_var_value(&json!({"scope":"global","id":"count"})).unwrap(), json!({"value":3}));
    }

    #[test]
    fn rejected_variables_keep_the_old_file() {
        let mut h = Harness::new();
        let old = json!({"global": {"ok": {"type":"number","value":1,"userData":{}}, "bad id": {"type":"number","value":2,"userData":{}}}});
        put(&h, LEGACY_VARS_FILE, &serde_json::to_vec(&old).unwrap());
        let rep = h.engine.migrate_legacy();
        assert_eq!((rep.vars_moved, rep.skipped), (1, 1));
        assert!(h.engine.storage().root().join(LEGACY_VARS_FILE).exists());
        // Re-running does not duplicate or fail on the variable that already moved.
        assert_eq!(h.engine.migrate_legacy().vars_moved, 0);
    }
}
