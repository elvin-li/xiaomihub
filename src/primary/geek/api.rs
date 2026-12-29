//! Engine API (spec §6.2 / §6.3) with official validation and typed errors.
//!
//! These are synchronous methods on [`Engine`]; `runtime::GeekEngine` wraps them in async
//! functions. Error codes follow the official MIPS errors: `-10002` for `MipsError.invalidParams`
//! and `-10004` for any plain `Error` thrown inside a handler. `getLog` validation belongs to
//! autoWebConfig and keeps its `-32602`.
//!
//! Deliberate deviation (spec §10 item 4): graph ids that are unsafe as file names (empty,
//! containing `/`, `\`, `|`, NUL, or `.`/`..`) are rejected with `-10002 Invalid id`.

use super::engine::Engine;
use super::js;
use super::nodes::{self, ALL_NODES};
use super::storage::Storage;
use serde_json::{json, Map, Value};

/// `MipsError.CODE.invalidParams`.
pub const INVALID_PARAMS: i64 = -10002;
/// `MipsError.CODE.internalError` (any plain `Error`).
pub const INTERNAL_ERROR: i64 = -10004;
/// autoWebConfig `INVALID_PARAMS`.
pub const WEB_INVALID_PARAMS: i64 = -32602;
/// Version reported by `getNodeVersion`.
pub const ENGINE_VERSION: &str = "2.0.4";

/// Typed API error, serialised as `{"error":{"code","message"}}`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiError {
    /// Numeric error code.
    pub code: i64,
    /// Message text.
    pub message: String,
}

impl ApiError {
    /// `-10002`.
    pub fn invalid(message: impl Into<String>) -> Self {
        Self { code: INVALID_PARAMS, message: message.into() }
    }

    /// `-10004`.
    pub fn internal(message: impl Into<String>) -> Self {
        Self { code: INTERNAL_ERROR, message: message.into() }
    }

    /// Wire form of the error.
    pub fn to_json(&self) -> Value {
        json!({"error": {"code": self.code, "message": self.message}})
    }
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} ({})", self.message, self.code)
    }
}

impl std::error::Error for ApiError {}

/// API result.
pub type ApiResult = Result<Value, ApiError>;

fn internal(e: String) -> ApiError {
    ApiError::internal(e)
}

fn safe_id(id: &str) -> bool {
    !id.is_empty() && id != "." && id != ".." && !id.contains(['/', '\\', '|', '\0'])
}

fn str_field<'a>(p: &'a Value, k: &str) -> Option<&'a str> {
    p.get(k).and_then(Value::as_str)
}

/// `typeof t !== "object" || t === null` → `Invalid params` (var API prologue).
fn need_object(p: &Value) -> Result<&Map<String, Value>, ApiError> {
    p.as_object().ok_or_else(|| ApiError::internal("Invalid params"))
}

fn need_scope_id(p: &Value) -> Result<(), ApiError> {
    need_object(p)?;
    if str_field(p, "scope").is_none() {
        return Err(ApiError::internal("Invalid scope"));
    }
    if str_field(p, "id").is_none() {
        return Err(ApiError::internal("Invalid id"));
    }
    Ok(())
}

impl Engine {
    // ------------------------------------------------------------------ graphs

    /// `getGraphList`: every readable `graphs/*.cfg`.
    pub fn api_get_graph_list(&self) -> ApiResult {
        Ok(Value::Array(self.storage().graph_list().map_err(internal)?))
    }

    /// `getGraph {id}` → `{id, nodes}`.
    pub fn api_get_graph(&self, p: &Value) -> ApiResult {
        let Some(id) = str_field(p, "id") else { return Err(ApiError::invalid("Invalid params")) };
        if !safe_id(id) {
            return Err(ApiError::invalid("Invalid id"));
        }
        let content = self.storage().load(&Storage::graph_rel(id)).map_err(internal)?;
        if content.get("id").and_then(Value::as_str) != Some(id) {
            return Err(ApiError::internal(format!("Rule {id} name and content do not match")));
        }
        Ok(content)
    }

    /// `setGraph {id, cfg, nodes}`: validate, persist, then (re)start or stop the graph.
    pub fn api_set_graph(&mut self, p: &Value) -> ApiResult {
        let Some(id) = str_field(p, "id") else { return Err(ApiError::invalid("Invalid id")) };
        if !safe_id(id) {
            return Err(ApiError::invalid("Invalid id"));
        }
        let Some(cfg) = p.get("cfg").filter(|c| c.is_object()) else {
            return Err(ApiError::internal("cannot read property 'id' of undefined"));
        };
        if !cfg.get("id").is_some_and(Value::is_string) || !cfg.get("enable").is_some_and(Value::is_boolean) {
            return Err(ApiError::invalid("Invalid config"));
        }
        if !cfg.get("uiType").is_some_and(Value::is_string) {
            return Err(ApiError::invalid("Invalid config.uiType"));
        }
        if str_field(cfg, "id") != Some(id) {
            return Err(ApiError::invalid("id and config do not match"));
        }
        let Some(list) = p.get("nodes").and_then(Value::as_array) else {
            return Err(ApiError::internal("not an iterator"));
        };
        let mut seen: Vec<Option<&Value>> = Vec::new();
        for n in list {
            let nid = n.get("id");
            if seen.contains(&nid) {
                return Err(ApiError::invalid("node id duplicating"));
            }
            seen.push(nid);
            let ty = js::to_js_string(n.get("type"));
            if !nodes::is_known(&ty) {
                return Err(ApiError::invalid(format!("Unsupported node:{ty}")));
            }
            if let Err(m) = nodes::check_node(n) {
                return Err(ApiError::invalid(format!("Invalid node parameter:{},{m}", js::to_js_string(nid))));
            }
        }
        let content = json!({"id": id, "nodes": list});
        let enable = cfg.get("enable") == Some(&Value::Bool(true));
        // Official writes the files and only then constructs the graph, so a graph that passes
        // `checkParams` but fails in `init` stays on disk and is retried at every boot
        // (spec §10.1). Here an enabled graph is constructed on a throw-away engine first: a
        // failure rejects the call and leaves the files and the running graph alone.
        if enable {
            self.validate_graph(&content).map_err(internal)?;
        }
        let (graph_rel, cfg_rel) = (Storage::graph_rel(id), Storage::cfg_rel(id));
        self.storage().ensure_graph_dir();
        self.storage().delete(&graph_rel);
        self.storage().delete(&cfg_rel);
        self.storage().save(&cfg_rel, cfg);
        self.storage().save(&graph_rel, &content);
        if enable {
            self.add_graph(&content, None).map_err(internal)?;
        } else {
            self.delete_graph(id);
        }
        Ok(json!({}))
    }

    /// `deleteGraph {id}`.
    pub fn api_delete_graph(&mut self, p: &Value) -> ApiResult {
        let Some(id) = str_field(p, "id") else { return Err(ApiError::invalid("Invalid params")) };
        if !safe_id(id) {
            return Err(ApiError::invalid("Invalid id"));
        }
        self.storage().delete(&Storage::graph_rel(id));
        self.storage().delete(&Storage::cfg_rel(id));
        self.delete_graph(id);
        Ok(json!({}))
    }

    /// `changeGraphConfig {id, enable, …}`: the whole params object becomes the stored cfg.
    pub fn api_change_graph_config(&mut self, p: &Value) -> ApiResult {
        let (Some(id), Some(enable)) = (str_field(p, "id"), p.get("enable").and_then(Value::as_bool)) else {
            return Err(ApiError::invalid("Invalid params"));
        };
        if !safe_id(id) {
            return Err(ApiError::invalid("Invalid id"));
        }
        let cfg_rel = Storage::cfg_rel(id);
        self.storage().file_size(&cfg_rel).map_err(internal)?;
        // Enabling: load and construct the graph before the new config is stored, so a graph
        // that cannot start is not left marked as enabled (official stores the config first).
        let content = if enable && !self.has_graph(id) {
            let content = self.storage().load(&Storage::graph_rel(id)).map_err(internal)?;
            self.validate_graph(&content).map_err(internal)?;
            Some(content)
        } else {
            None
        };
        self.storage().delete(&cfg_rel);
        self.storage().save(&cfg_rel, p);
        if enable {
            if let Some(content) = content {
                self.add_graph(&content, None).map_err(internal)?;
            }
        } else {
            self.delete_graph(id);
        }
        Ok(json!({}))
    }

    /// `getNodeVersion` → `{version, nodes:[{name, version}]}`.
    pub fn api_get_node_version(&self) -> ApiResult {
        let list: Vec<Value> = ALL_NODES.iter().map(|s| json!({"name": s.name, "version": s.version})).collect();
        Ok(json!({"version": ENGINE_VERSION, "nodes": list}))
    }

    /// `getLogPath` → `{path}`.
    pub fn api_get_log_path(&mut self) -> ApiResult {
        Ok(json!({"path": self.logger_mut().dir().to_string_lossy()}))
    }

    /// `getLog {num}` → the raw text of log file `<num>` (`0` = current).
    pub fn api_get_log(&mut self, p: &Value) -> ApiResult {
        let Some(num) = p.get("num").filter(|n| n.is_number()) else {
            return Err(ApiError { code: WEB_INVALID_PARAMS, message: "Invalid num".into() });
        };
        Ok(Value::String(self.logger_mut().get_log(&js::to_js_string(Some(num)))))
    }

    // ------------------------------------------------------------------ variables

    /// `getVarScopeList` → `{scopes}`.
    pub fn api_get_var_scope_list(&self) -> ApiResult {
        Ok(json!({"scopes": self.vars().list_scope()}))
    }

    /// `getVarList {scope}` → `{<id>: {type, value, userData}}`.
    pub fn api_get_var_list(&self, p: &Value) -> ApiResult {
        let Some(scope) = str_field(p, "scope") else { return Err(ApiError::internal("Invalid scope")) };
        self.vars().list(scope).map_err(internal)
    }

    /// `createVar {scope, id, type, value?, userData?}`.
    pub fn api_create_var(&mut self, p: &Value) -> ApiResult {
        need_scope_id(p)?;
        let value = p.get("value");
        if str_field(p, "type") == Some("number") {
            if value.is_some() && !matches!(value, Some(Value::Number(_))) {
                return Err(ApiError::internal("Invalid value"));
            }
        } else {
            if str_field(p, "type") != Some("string") {
                return Err(ApiError::internal("Unsupported type"));
            }
            if value.is_some() && !matches!(value, Some(Value::String(_))) {
                return Err(ApiError::internal("Invalid value"));
            }
        }
        self.vars.create(p).map_err(internal)?;
        Ok(json!({"result": true}))
    }

    /// `deleteVar {scope, id}` or `{scope, all:true}`.
    pub fn api_delete_var(&mut self, p: &Value) -> ApiResult {
        need_object(p)?;
        if str_field(p, "scope").is_none() {
            return Err(ApiError::internal("Invalid scope"));
        }
        if let Some(id) = p.get("id") {
            if !id.is_string() {
                return Err(ApiError::internal("Invalid id"));
            }
        } else if p.get("all") != Some(&Value::Bool(true)) {
            return Err(ApiError::internal("Invalid params"));
        }
        self.vars.remove(p);
        Ok(json!({"result": true}))
    }

    /// `setVarConfig {scope, id, userData}`.
    pub fn api_set_var_config(&mut self, p: &Value) -> ApiResult {
        need_scope_id(p)?;
        self.vars.set_config(p).map_err(internal)?;
        Ok(json!({"result": true}))
    }

    /// `getVarConfig {scope, id}` → `{type, userData}`.
    pub fn api_get_var_config(&self, p: &Value) -> ApiResult {
        need_scope_id(p)?;
        self.vars().get_config(p).map_err(internal)
    }

    /// `setVarValue {scope, id, value}` → `{value}`; notifies listeners when it changed.
    pub fn api_set_var_value(&mut self, p: &Value) -> ApiResult {
        need_scope_id(p)?;
        if !matches!(p.get("value"), Some(Value::Number(_) | Value::String(_))) {
            return Err(ApiError::internal("Invalid value"));
        }
        let v = self.var_set_value(p).map_err(internal)?;
        Ok(json!({"value": v}))
    }

    /// `getVarValue {scope, id}` → `{value}`.
    pub fn api_get_var_value(&self, p: &Value) -> ApiResult {
        need_scope_id(p)?;
        Ok(json!({"value": self.vars().get_value(p).map_err(internal)?}))
    }
}

#[cfg(test)]
mod tests {
    use super::super::harness::{node, Harness};
    use super::*;

    fn graph(id: &str, enable: bool, nodes: Vec<Value>) -> Value {
        json!({"id": id, "cfg": {"id": id, "enable": enable, "uiType": "t", "userData": {"name": "n"}}, "nodes": nodes})
    }

    fn code(r: ApiResult) -> (i64, String) {
        let e = r.unwrap_err();
        (e.code, e.message)
    }

    #[test]
    fn set_graph_validation_errors() {
        let mut h = Harness::new();
        let e = &mut h.engine;
        assert_eq!(code(e.api_set_graph(&json!({"id": 1}))), (-10002, "Invalid id".into()));
        assert_eq!(code(e.api_set_graph(&json!({"id": "a/b"}))), (-10002, "Invalid id".into()));
        assert_eq!(code(e.api_set_graph(&json!({"id": "a"}))).0, -10004);
        let mut g = graph("a", true, vec![]);
        g["cfg"]["enable"] = json!("yes");
        assert_eq!(code(e.api_set_graph(&g)), (-10002, "Invalid config".into()));
        let mut g = graph("a", true, vec![]);
        g["cfg"].as_object_mut().unwrap().remove("uiType");
        assert_eq!(code(e.api_set_graph(&g)), (-10002, "Invalid config.uiType".into()));
        let mut g = graph("a", true, vec![]);
        g["cfg"]["id"] = json!("b");
        assert_eq!(code(e.api_set_graph(&g)), (-10002, "id and config do not match".into()));
        let n = node("x", "nop", json!({}), json!({}), json!({}));
        assert_eq!(code(e.api_set_graph(&graph("a", true, vec![n.clone(), n.clone()]))), (-10002, "node id duplicating".into()));
        let z = node("z", "zzz", json!({}), json!({}), json!({}));
        assert_eq!(code(e.api_set_graph(&graph("a", true, vec![z]))), (-10002, "Unsupported node:zzz".into()));
        let bad = node("c1", "counter", json!({"n": 0}), json!({"input":null,"zero":null}), json!({"output":[]}));
        assert_eq!(code(e.api_set_graph(&graph("a", true, vec![bad]))), (-10002, "Invalid node parameter:c1,Invalid n".into()));
        let mut bad = node("o", "onLoad", json!({}), json!({}), json!({}));
        assert_eq!(code(e.api_set_graph(&graph("a", true, vec![bad.clone()]))), (-10002, "Invalid node parameter:o,No output".into()));
        bad["type"] = json!("nop");
        bad["cfg"] = json!({});
        assert_eq!(
            code(e.api_set_graph(&graph("a", true, vec![bad]))),
            (-10002, "Invalid node parameter:o,Invalid cfg.version".into())
        );
        assert!(e.graph_ids().is_empty());
        assert_eq!(e.api_get_graph_list().unwrap(), json!([]));
    }

    #[test]
    fn set_get_list_change_delete_round_trip() {
        let mut h = Harness::new();
        let e = &mut h.engine;
        let nodes = vec![node("a", "onLoad", json!({}), json!({}), json!({"output": ["b.input"]})), node("b", "onlyNTimes", json!({"n": 1}), json!({"input":null,"zero":null}), json!({"output":[]}))];
        assert_eq!(e.api_set_graph(&graph("g1", true, nodes.clone())).unwrap(), json!({}));
        assert!(e.has_graph("g1"));
        assert_eq!(e.api_get_graph(&json!({"id":"g1"})).unwrap(), json!({"id":"g1","nodes":nodes}));
        let list = e.api_get_graph_list().unwrap();
        assert_eq!(list[0]["userData"]["name"], "n");
        // Disable via changeGraphConfig: the params object replaces the cfg wholesale.
        let cfg2 = json!({"id":"g1","enable":false,"uiType":"t","userData":{"name":"renamed"}});
        e.api_change_graph_config(&cfg2).unwrap();
        assert!(!e.has_graph("g1"));
        assert_eq!(e.api_get_graph_list().unwrap(), json!([cfg2]));
        let mut on = cfg2.clone();
        on["enable"] = json!(true);
        e.api_change_graph_config(&on).unwrap();
        assert!(e.has_graph("g1"));
        assert_eq!(code(e.api_change_graph_config(&json!({"id":"zz","enable":true}))), (-10004, "Load file /data/share/custom/autoLocal/graphs/zz.cfg error: -2".into()));
        assert_eq!(code(e.api_change_graph_config(&json!({"id":"zz"}))), (-10002, "Invalid params".into()));
        assert_eq!(code(e.api_get_graph(&json!({"id": 3}))), (-10002, "Invalid params".into()));
        assert_eq!(code(e.api_get_graph(&json!({"id":"nope"}))), (-10004, "Load file /data/share/custom/autoLocal/graphs/nope.jsonz error: -2".into()));
        e.api_delete_graph(&json!({"id":"g1"})).unwrap();
        assert!(!e.has_graph("g1"));
        assert_eq!(e.api_get_graph_list().unwrap(), json!([]));
        assert_eq!(code(e.api_delete_graph(&json!({}))), (-10002, "Invalid params".into()));
        // A disabled save does not start the graph.
        e.api_set_graph(&graph("g2", false, vec![])).unwrap();
        assert!(!e.has_graph("g2"));
    }

    /// Passes `checkParams`, fails in `init` (an empty weekday list never matches).
    fn init_failing_node() -> Value {
        let hms = json!({"hour": 8, "minute": 0, "second": 0});
        let end = json!({"hour": 18, "minute": 0, "second": 0});
        node("t", "timeRange", json!({"start": hms, "end": end, "filter": {"day": []}}), json!({}), json!({"output": []}))
    }

    #[test]
    fn set_graph_rejects_a_graph_that_fails_init_and_writes_nothing() {
        let mut h = Harness::new();
        let e = &mut h.engine;
        // Official: files are written first, `init` throws afterwards, and the broken graph is
        // retried at every boot. Here nothing is written.
        assert_eq!(code(e.api_set_graph(&graph("bad", true, vec![init_failing_node()]))), (-10004, "Can not find the next start".into()));
        assert!(!e.has_graph("bad"));
        assert_eq!(e.api_get_graph_list().unwrap(), json!([]));
        assert_eq!(code(e.api_get_graph(&json!({"id": "bad"}))).0, -10004, "no graph file");
        assert!(e.storage().file_size(&Storage::cfg_rel("bad")).is_err());
        assert!(e.storage().file_size(&Storage::graph_rel("bad")).is_err());
        // A running graph with the same id and its files stay untouched by a failing re-save.
        let good = vec![node("a", "onLoad", json!({}), json!({}), json!({"output": []}))];
        e.api_set_graph(&graph("g", true, good.clone())).unwrap();
        assert!(e.has_graph("g"));
        assert_eq!(code(e.api_set_graph(&graph("g", true, vec![init_failing_node()]))).0, -10004);
        assert!(e.has_graph("g"));
        assert_eq!(e.api_get_graph(&json!({"id": "g"})).unwrap(), json!({"id": "g", "nodes": good}));
        // Disabled graphs are not constructed, so they can still be saved.
        e.api_set_graph(&graph("off", false, vec![init_failing_node()])).unwrap();
        assert_eq!(e.api_get_graph_list().unwrap().as_array().unwrap().len(), 2);
        // Enabling it is refused before the config changes.
        let on = json!({"id": "off", "enable": true, "uiType": "t"});
        assert_eq!(code(e.api_change_graph_config(&on)), (-10004, "Can not find the next start".into()));
        assert!(!e.has_graph("off"));
        let cfgs = e.api_get_graph_list().unwrap();
        assert!(cfgs.as_array().unwrap().iter().all(|c| c["enable"] == json!(false) || c["id"] == "g"), "{cfgs}");
    }

    #[test]
    fn a_trial_construction_leaves_the_running_engine_alone() {
        let mut h = Harness::new();
        let e = &mut h.engine;
        // `onLoad` emits during `init`; the trial must not log, start timers or touch variables.
        let nodes = vec![
            node("a", "onLoad", json!({}), json!({}), json!({"output": ["d.input"]})),
            node("d", "delay", json!({"timeout": 1000}), json!({"input": null}), json!({"output": []})),
        ];
        e.validate_graph(&json!({"id": "t", "nodes": nodes})).unwrap();
        assert!(!e.has_graph("t"));
        assert_eq!(e.timer_count(), 0);
        assert!(h.take_log().is_empty());
    }

    #[test]
    fn mismatched_content_id_is_reported() {
        let mut h = Harness::new();
        let e = &mut h.engine;
        e.storage().ensure_graph_dir();
        e.storage().save(&Storage::graph_rel("x"), &json!({"id":"y","nodes":[]}));
        assert_eq!(code(e.api_get_graph(&json!({"id":"x"}))), (-10004, "Rule x name and content do not match".into()));
    }

    #[test]
    fn node_version_and_log() {
        let mut h = Harness::new();
        let v = h.engine.api_get_node_version().unwrap();
        assert_eq!(v["version"], "2.0.4");
        assert_eq!(v["nodes"].as_array().unwrap().len(), 26);
        assert_eq!(v["nodes"][0], json!({"name":"deviceInput","version":1}));
        assert_eq!(v["nodes"][25], json!({"name":"varSetString","version":1}));
        h.add_graph("g", vec![]).unwrap();
        let log = h.engine.api_get_log(&json!({"num": 0})).unwrap();
        assert!(log.as_str().unwrap().contains("|r|g|{\"enable\":true}\n"));
        assert_eq!(h.engine.api_get_log(&json!({"num": 7})).unwrap(), json!(""));
        assert_eq!(code(h.engine.api_get_log(&json!({"num": "0"}))), (-32602, "Invalid num".into()));
    }

    #[test]
    fn variable_apis() {
        let mut h = Harness::new();
        let e = &mut h.engine;
        assert_eq!(code(e.api_create_var(&json!(3))), (-10004, "Invalid params".into()));
        assert_eq!(code(e.api_create_var(&json!({"scope":1}))), (-10004, "Invalid scope".into()));
        assert_eq!(code(e.api_create_var(&json!({"scope":"global"}))), (-10004, "Invalid id".into()));
        assert_eq!(code(e.api_create_var(&json!({"scope":"global","id":"n","type":"number","value":"1"}))), (-10004, "Invalid value".into()));
        assert_eq!(code(e.api_create_var(&json!({"scope":"global","id":"n","type":"bool"}))), (-10004, "Unsupported type".into()));
        assert_eq!(code(e.api_create_var(&json!({"scope":"global","id":"n","type":"string","value":1}))), (-10004, "Invalid value".into()));
        assert_eq!(e.api_create_var(&json!({"scope":"global","id":"n","type":"number","value":1,"userData":{"name":"N"}})).unwrap(), json!({"result":true}));
        assert_eq!(code(e.api_create_var(&json!({"scope":"global","id":"n","type":"number"}))), (-10004, "This variable already exist".into()));
        e.api_create_var(&json!({"scope":"global","id":"s","type":"string"})).unwrap();
        assert_eq!(e.api_get_var_scope_list().unwrap(), json!({"scopes":["global"]}));
        assert_eq!(e.api_get_var_list(&json!({"scope":"global"})).unwrap()["n"], json!({"type":"number","value":1,"userData":{"name":"N"}}));
        assert_eq!(code(e.api_get_var_list(&json!({"scope":"x"}))), (-10004, "Scope x does not exist".into()));
        assert_eq!(code(e.api_get_var_list(&json!({}))), (-10004, "Invalid scope".into()));
        assert_eq!(e.api_set_var_value(&json!({"scope":"global","id":"n","value":5})).unwrap(), json!({"value":5}));
        assert_eq!(code(e.api_set_var_value(&json!({"scope":"global","id":"n","value":"5"}))), (-10004, "Invalid value type".into()));
        assert_eq!(code(e.api_set_var_value(&json!({"scope":"global","id":"n","value":true}))), (-10004, "Invalid value".into()));
        assert_eq!(e.api_get_var_value(&json!({"scope":"global","id":"n"})).unwrap(), json!({"value":5}));
        assert_eq!(code(e.api_get_var_value(&json!({"scope":"global","id":"s"}))), (-10004, "No valid value".into()));
        assert_eq!(code(e.api_get_var_value(&json!({"scope":"global","id":"q"}))), (-10004, "Variable does not exist".into()));
        e.api_set_var_config(&json!({"scope":"global","id":"n","userData":{"name":"M"}})).unwrap();
        assert_eq!(e.api_get_var_config(&json!({"scope":"global","id":"n"})).unwrap(), json!({"type":"number","userData":{"name":"M"}}));
        assert_eq!(code(e.api_delete_var(&json!({"scope":"global"}))), (-10004, "Invalid params".into()));
        assert_eq!(code(e.api_delete_var(&json!({"scope":"global","all":1}))), (-10004, "Invalid params".into()));
        assert_eq!(code(e.api_delete_var(&json!({"scope":"global","id":2}))), (-10004, "Invalid id".into()));
        e.api_delete_var(&json!({"scope":"global","id":"n"})).unwrap();
        e.api_delete_var(&json!({"scope":"zzz","id":"n"})).unwrap();
        e.api_delete_var(&json!({"scope":"global","all":true})).unwrap();
        assert_eq!(e.api_get_var_scope_list().unwrap(), json!({"scopes":[]}));
    }
}
