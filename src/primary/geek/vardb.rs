//! Graph variables (`VarDB`, spec §5.3).
//!
//! Persisted in hot table [`TABLE_VARIABLE`](super::hotkv::TABLE_VARIABLE):
//! `config|<scope>|<id>` → config object (JSON), `value|<scope>|<id>` → value (JSON).
//! Change notifications are returned to the caller (the engine routes them to listeners with
//! signature `[var][<scope>][<id>]`), so this type has no callbacks.

use super::hotkv::{HotKv, TABLE_VARIABLE};
use super::js;
use serde_json::{json, Map, Value};
use std::sync::Arc;

/// Maximum string variable length (UTF-16 code units, like JS `length`).
pub const MAX_STRING_LEN: usize = 512;

/// Variable type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VarType {
    Number,
    String,
}

impl VarType {
    /// Official type name.
    pub fn name(self) -> &'static str {
        match self {
            VarType::Number => "number",
            VarType::String => "string",
        }
    }
}

#[derive(Debug, Clone)]
struct Var {
    ty: VarType,
    value: Option<Value>,
    user_data: Option<Value>,
}

impl Var {
    fn config(&self) -> Value {
        let mut m = Map::new();
        m.insert("type".into(), json!(self.ty.name()));
        if let Some(u) = &self.user_data {
            m.insert("userData".into(), u.clone());
        }
        Value::Object(m)
    }

    fn content(&self) -> Value {
        let mut m = Map::new();
        m.insert("type".into(), json!(self.ty.name()));
        if let Some(v) = &self.value {
            m.insert("value".into(), v.clone());
        }
        if let Some(u) = &self.user_data {
            m.insert("userData".into(), u.clone());
        }
        Value::Object(m)
    }

    /// Value setter with the official type checks. Returns whether it changed.
    fn set_value(&mut self, v: Option<&Value>) -> Result<bool, String> {
        match self.ty {
            VarType::Number => {
                let ok = matches!(v, Some(Value::Number(n)) if n.as_f64().is_some_and(|f| !f.is_nan()));
                if !ok {
                    return Err("Invalid value type".into());
                }
            }
            VarType::String => {
                let Some(Value::String(s)) = v else {
                    return Err("Invalid value type".into());
                };
                if s.encode_utf16().count() > MAX_STRING_LEN {
                    return Err(format!("String too long (>{MAX_STRING_LEN})"));
                }
            }
        }
        let changed = !js::strict_eq(v, self.value.as_ref());
        self.value = v.cloned();
        Ok(changed)
    }
}

/// Result of a successful `setValue`.
#[derive(Debug, Clone, PartialEq)]
pub struct SetOutcome {
    /// The stored value (returned by the API as `{value}`).
    pub value: Value,
    /// `Some(signature)` when the value changed and listeners must be notified.
    pub notify: Option<String>,
}

/// Listener signature of a variable.
pub fn signature(scope: &str, id: &str) -> String {
    format!("[var][{scope}][{id}]")
}

fn key(config: bool, scope: &str, id: &str) -> String {
    if config {
        format!("config|{scope}|{id}")
    } else {
        format!("value|{scope}|{id}")
    }
}

fn field(e: &Value, k: &str) -> String {
    js::to_js_string(e.get(k))
}

fn valid_name(v: Option<&Value>) -> bool {
    matches!(v, Some(Value::String(s)) if s.chars().all(|c| c.is_ascii_alphanumeric()))
}

/// Variable database (in memory, write-through to [`HotKv`]).
#[derive(Default)]
pub struct VarDb {
    scopes: Vec<(String, Vec<(String, Var)>)>,
    kv: Option<Arc<dyn HotKv>>,
}

impl VarDb {
    /// Empty database writing through to `kv`.
    pub fn new(kv: Option<Arc<dyn HotKv>>) -> Self {
        Self { scopes: Vec::new(), kv }
    }

    /// `VarDB.init`: rebuild from the persisted `config|…` rows and matching `value|…` rows.
    pub fn load(&mut self) {
        self.scopes.clear();
        let Some(kv) = self.kv.clone() else { return };
        let rows = match kv.dump(TABLE_VARIABLE) {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!(error = %e, "geek vardb: pull failed");
                return;
            }
        };
        for (k, raw) in &rows {
            let parts: Vec<&str> = k.split('|').collect();
            if parts.len() < 3 || parts[0] != "config" {
                if parts.len() < 3 || parts[0] != "value" {
                    tracing::warn!(key = %k, "Error trying to parse key from backup");
                }
                continue;
            }
            let (scope, id) = (parts[1], parts[2]);
            let Ok(Value::Object(mut cfg)) = serde_json::from_str::<Value>(raw) else {
                tracing::warn!(key = %k, "Error trying to parse key from backup");
                continue;
            };
            cfg.insert("scope".into(), json!(scope));
            cfg.insert("id".into(), json!(id));
            cfg.remove("value");
            if let Some(v) = rows.get(&key(false, scope, id)).and_then(|s| serde_json::from_str::<Value>(s).ok()) {
                cfg.insert("value".into(), v);
            }
            if let Err(e) = self.create_inner(&Value::Object(cfg), true) {
                tracing::warn!(key = %k, error = %e, "Error trying to parse key from backup");
            }
        }
    }

    fn scope_idx(&self, scope: &str) -> Option<usize> {
        self.scopes.iter().position(|(s, _)| s == scope)
    }

    fn get(&self, e: &Value) -> Option<&Var> {
        let (s, i) = (field(e, "scope"), field(e, "id"));
        let si = self.scope_idx(&s)?;
        self.scopes[si].1.iter().find(|(k, _)| *k == i).map(|(_, v)| v)
    }

    fn get_mut(&mut self, e: &Value) -> Option<&mut Var> {
        let (s, i) = (field(e, "scope"), field(e, "id"));
        let si = self.scope_idx(&s)?;
        self.scopes[si].1.iter_mut().find(|(k, _)| *k == i).map(|(_, v)| v)
    }

    fn write(&self, set: Vec<(String, String)>, del: Vec<String>) {
        if let Some(kv) = &self.kv {
            if let Err(e) = kv.apply(TABLE_VARIABLE, &set, &del) {
                tracing::warn!(error = %e, "geek vardb: persist failed");
            }
        }
    }

    /// `listScope()`: scope names in creation order.
    pub fn list_scope(&self) -> Vec<String> {
        self.scopes.iter().map(|(s, _)| s.clone()).collect()
    }

    /// `list({scope})` → `{<id>: {type, value, userData}}`.
    pub fn list(&self, scope: &str) -> Result<Value, String> {
        let si = self.scope_idx(scope).ok_or_else(|| format!("Scope {scope} does not exist"))?;
        let mut m = Map::new();
        for (id, v) in &self.scopes[si].1 {
            m.insert(id.clone(), v.content());
        }
        Ok(Value::Object(m))
    }

    /// `create(p)` (API path: persists config and value).
    pub fn create(&mut self, e: &Value) -> Result<(), String> {
        self.create_inner(e, false)
    }

    fn create_inner(&mut self, e: &Value, from_backup: bool) -> Result<(), String> {
        if !valid_name(e.get("scope")) {
            return Err("Invalid scope format".into());
        }
        if !valid_name(e.get("id")) {
            return Err("Invalid id format".into());
        }
        if self.get(e).is_some() {
            return Err("This variable already exist".into());
        }
        let value = e.get("value");
        let ty = match e.get("type").and_then(Value::as_str) {
            Some("number") => {
                if value.is_some() && !matches!(value, Some(Value::Number(_))) {
                    return Err("Invalid value".into());
                }
                VarType::Number
            }
            Some("string") => {
                if value.is_some() && !matches!(value, Some(Value::String(_))) {
                    return Err("Invalid value".into());
                }
                // The official constructor skips the length limit that its setter enforces, so
                // a variable could be created with a value no later `setValue` would accept.
                // Rows loaded from the hot store stay lenient (they may predate this check).
                if let (Some(Value::String(v)), false) = (value, from_backup) {
                    if v.encode_utf16().count() > MAX_STRING_LEN {
                        return Err(format!("String too long (>{MAX_STRING_LEN})"));
                    }
                }
                VarType::String
            }
            _ => return Err(format!("Can not create {}", js::to_js_string(e.get("type")))),
        };
        let (scope, id) = (field(e, "scope"), field(e, "id"));
        let var = Var { ty, value: value.cloned(), user_data: e.get("userData").cloned() };
        let si = match self.scope_idx(&scope) {
            Some(i) => i,
            None => {
                self.scopes.push((scope.clone(), Vec::new()));
                self.scopes.len() - 1
            }
        };
        self.scopes[si].1.push((id.clone(), var));
        if !from_backup {
            let mut cfg = e.as_object().cloned().unwrap_or_default();
            cfg.remove("scope");
            cfg.remove("id");
            cfg.remove("value");
            let mut set = vec![(key(true, &scope, &id), js::json_stringify(&Value::Object(cfg)))];
            if let Some(v) = value {
                set.push((key(false, &scope, &id), js::json_stringify(v)));
            }
            self.write(set, Vec::new());
        }
        Ok(())
    }

    /// `remove({scope,id})` or `remove({scope, all:true})`; unknown scope/id is a no-op.
    pub fn remove(&mut self, e: &Value) {
        let scope = field(e, "scope");
        let Some(si) = self.scope_idx(&scope) else { return };
        let mut del = Vec::new();
        if e.get("id").is_some() {
            let id = field(e, "id");
            self.scopes[si].1.retain(|(k, _)| *k != id);
            del.push(key(true, &scope, &id));
            del.push(key(false, &scope, &id));
        } else {
            for (id, _) in &self.scopes[si].1 {
                del.push(key(true, &scope, id));
                del.push(key(false, &scope, id));
            }
            self.scopes[si].1.clear();
        }
        if self.scopes[si].1.is_empty() {
            self.scopes.remove(si);
        }
        self.write(Vec::new(), del);
    }

    /// `setConfig(p)`: only `userData` is updatable.
    pub fn set_config(&mut self, e: &Value) -> Result<(), String> {
        let (scope, id) = (field(e, "scope"), field(e, "id"));
        let v = self.get_mut(e).ok_or("Variable does not exist")?;
        if let Some(u) = e.get("userData") {
            v.user_data = Some(u.clone());
        }
        let cfg = v.config();
        self.write(vec![(key(true, &scope, &id), js::json_stringify(&cfg))], Vec::new());
        Ok(())
    }

    /// `getConfig(p)` → `{type, userData}`.
    pub fn get_config(&self, e: &Value) -> Result<Value, String> {
        Ok(self.get(e).ok_or("Variable does not exist")?.config())
    }

    /// Variable type of `{scope,id}`, if it exists.
    pub fn var_type(&self, e: &Value) -> Option<VarType> {
        self.get(e).map(|v| v.ty)
    }

    /// `setValue(p)`: type-checked write; `notify` is set when the value changed.
    pub fn set_value(&mut self, e: &Value) -> Result<SetOutcome, String> {
        let (scope, id) = (field(e, "scope"), field(e, "id"));
        let v = self.get_mut(e).ok_or("Variable does not exist")?;
        let changed = v.set_value(e.get("value"))?;
        let value = v.value.clone().unwrap_or(Value::Null);
        if !changed {
            return Ok(SetOutcome { value, notify: None });
        }
        self.write(vec![(key(false, &scope, &id), js::json_stringify(&value))], Vec::new());
        Ok(SetOutcome { value, notify: Some(signature(&scope, &id)) })
    }

    /// `getValue(p)`.
    pub fn get_value(&self, e: &Value) -> Result<Value, String> {
        let v = self.get(e).ok_or("Variable does not exist")?;
        v.value.clone().ok_or_else(|| "No valid value".into())
    }
}

#[cfg(test)]
mod tests {
    use super::super::hotkv::MemKv;
    use super::*;

    fn db() -> (VarDb, Arc<MemKv>) {
        let kv = MemKv::shared();
        (VarDb::new(Some(kv.clone() as Arc<dyn HotKv>)), kv)
    }

    #[test]
    fn create_errors_are_official() {
        let (mut d, _) = db();
        assert_eq!(d.create(&json!({"scope":"a-b","id":"x","type":"number"})), Err("Invalid scope format".into()));
        assert_eq!(d.create(&json!({"scope":"g","id":"x_1","type":"number"})), Err("Invalid id format".into()));
        assert_eq!(d.create(&json!({"scope":"g","id":"x","type":"bool"})), Err("Can not create bool".into()));
        assert_eq!(d.create(&json!({"scope":"g","id":"x","type":"number","value":"1"})), Err("Invalid value".into()));
        d.create(&json!({"scope":"g","id":"x","type":"number"})).unwrap();
        assert_eq!(d.create(&json!({"scope":"g","id":"x","type":"number"})), Err("This variable already exist".into()));
        assert_eq!(d.get_value(&json!({"scope":"g","id":"x"})), Err("No valid value".into()));
        assert_eq!(d.get_value(&json!({"scope":"g","id":"y"})), Err("Variable does not exist".into()));
        assert_eq!(d.list("zz"), Err("Scope zz does not exist".into()));
    }

    #[test]
    fn set_value_types_and_change_detection() {
        let (mut d, kv) = db();
        d.create(&json!({"scope":"global","id":"n","type":"number","value":1,"userData":{"name":"N"}})).unwrap();
        d.create(&json!({"scope":"global","id":"s","type":"string"})).unwrap();
        let r = d.set_value(&json!({"scope":"global","id":"n","value":1.0})).unwrap();
        assert_eq!(r.notify, None, "1 === 1.0, no change");
        let r = d.set_value(&json!({"scope":"global","id":"n","value":2})).unwrap();
        assert_eq!(r.notify.as_deref(), Some("[var][global][n]"));
        assert_eq!(d.set_value(&json!({"scope":"global","id":"n","value":"2"})), Err("Invalid value type".into()));
        let long = "x".repeat(513);
        assert_eq!(d.set_value(&json!({"scope":"global","id":"s","value":long})), Err("String too long (>512)".into()));
        d.set_value(&json!({"scope":"global","id":"s","value":"hi"})).unwrap();
        let t = kv.table(TABLE_VARIABLE);
        assert_eq!(t.get("config|global|n").unwrap(), r#"{"type":"number","userData":{"name":"N"}}"#);
        assert_eq!(t.get("value|global|n").unwrap(), "2");
        assert_eq!(t.get("value|global|s").unwrap(), r#""hi""#);
        assert_eq!(
            d.list("global").unwrap(),
            json!({"n":{"type":"number","value":2,"userData":{"name":"N"}},"s":{"type":"string","value":"hi"}})
        );
        // Reload from the persisted rows.
        let mut d2 = VarDb::new(Some(kv.clone() as Arc<dyn HotKv>));
        d2.load();
        assert_eq!(d2.get_value(&json!({"scope":"global","id":"n"})).unwrap(), json!(2));
        assert_eq!(d2.get_config(&json!({"scope":"global","id":"n"})).unwrap(), json!({"type":"number","userData":{"name":"N"}}));
    }

    #[test]
    fn remove_and_scopes() {
        let (mut d, kv) = db();
        d.create(&json!({"scope":"R1","id":"a","type":"string","value":"v"})).unwrap();
        d.create(&json!({"scope":"R1","id":"b","type":"string"})).unwrap();
        d.create(&json!({"scope":"global","id":"c","type":"number"})).unwrap();
        assert_eq!(d.list_scope(), vec!["R1", "global"]);
        d.remove(&json!({"scope":"R1","id":"a"}));
        d.remove(&json!({"scope":"nope","id":"a"}));
        assert_eq!(d.list_scope(), vec!["R1", "global"]);
        d.remove(&json!({"scope":"R1","all":true}));
        assert_eq!(d.list_scope(), vec!["global"]);
        assert!(kv.table(TABLE_VARIABLE).keys().all(|k| !k.contains("|R1|")));
        d.set_config(&json!({"scope":"global","id":"c","userData":{"x":1},"type":"string"})).unwrap();
        assert_eq!(d.get_config(&json!({"scope":"global","id":"c"})).unwrap(), json!({"type":"number","userData":{"x":1}}));
        assert_eq!(d.set_config(&json!({"scope":"global","id":"zz"})), Err("Variable does not exist".into()));
    }
    #[test]
    fn string_limit_counts_utf16_units() {
        let (mut d, _) = db();
        d.create(&json!({"scope":"g","id":"s","type":"string"})).unwrap();
        let set = |d: &mut VarDb, v: String| d.set_value(&json!({"scope":"g","id":"s","value":v}));
        assert!(set(&mut d, "x".repeat(512)).is_ok(), "512 is allowed");
        assert_eq!(set(&mut d, "x".repeat(513)), Err("String too long (>512)".into()));
        assert!(set(&mut d, "😀".repeat(256)).is_ok(), "256 emoji are 512 UTF-16 units");
        assert_eq!(set(&mut d, "😀".repeat(257)), Err("String too long (>512)".into()));
        // A rejected write keeps the stored value.
        assert_eq!(d.get_value(&json!({"scope":"g","id":"s"})).unwrap(), json!("😀".repeat(256)));
        // The official constructor does not apply the limit (only its setter does); here
        // `create` enforces it too, so no variable holds a value `setValue` would refuse.
        assert_eq!(
            d.create(&json!({"scope":"g","id":"t","type":"string","value":"y".repeat(513)})),
            Err("String too long (>512)".into())
        );
        assert!(d.get_value(&json!({"scope":"g","id":"t"})).is_err(), "nothing was created");
        d.create(&json!({"scope":"g","id":"t","type":"string","value":"y".repeat(512)})).unwrap();
    }

    #[test]
    fn set_value_returns_the_stored_value_and_only_changes_notify() {
        let (mut d, kv) = db();
        d.create(&json!({"scope":"g","id":"n","type":"number"})).unwrap();
        d.create(&json!({"scope":"g","id":"s","type":"string"})).unwrap();
        let n = |d: &mut VarDb, v: Value| d.set_value(&json!({"scope":"g","id":"n","value":v}));
        let first = n(&mut d, json!(0)).unwrap();
        assert_eq!(first, SetOutcome { value: json!(0), notify: Some("[var][g][n]".into()) }, "unset -> 0 is a change");
        assert_eq!(n(&mut d, json!(0)).unwrap().notify, None);
        assert_eq!(n(&mut d, json!(-0.0)).unwrap().notify, None, "0 === -0");
        assert_eq!(n(&mut d, json!(0.5)).unwrap().value, json!(0.5));
        let writes = kv.writes.load(std::sync::atomic::Ordering::Relaxed);
        assert_eq!(n(&mut d, json!(0.5)).unwrap().notify, None);
        assert_eq!(kv.writes.load(std::sync::atomic::Ordering::Relaxed), writes, "an unchanged value is not persisted either");
        // Failed writes notify nobody and change nothing.
        assert_eq!(d.set_value(&json!({"scope":"g","id":"n"})), Err("Invalid value type".into()));
        assert_eq!(d.set_value(&json!({"scope":"g","id":"n","value":null})), Err("Invalid value type".into()));
        assert_eq!(d.get_value(&json!({"scope":"g","id":"n"})).unwrap(), json!(0.5));
        let empty = d.set_value(&json!({"scope":"g","id":"s","value":""})).unwrap();
        assert_eq!(empty.notify.as_deref(), Some("[var][g][s]"), "unset -> empty string is a change");
        assert_eq!(d.set_value(&json!({"scope":"g","id":"zz","value":1})), Err("Variable does not exist".into()));
    }

    #[test]
    fn empty_scopes_disappear_and_rows_are_deleted() {
        let (mut d, kv) = db();
        d.create(&json!({"scope":"R1","id":"a","type":"number","value":1})).unwrap();
        d.create(&json!({"scope":"R1","id":"b","type":"number"})).unwrap();
        d.remove(&json!({"scope":"R1","id":"a"}));
        assert_eq!(d.list_scope(), vec!["R1"], "one variable left");
        assert_eq!(d.list("R1").unwrap(), json!({"b":{"type":"number"}}));
        d.remove(&json!({"scope":"R1","id":"b"}));
        assert!(d.list_scope().is_empty(), "last variable removed: the scope is gone");
        assert_eq!(d.list("R1"), Err("Scope R1 does not exist".into()));
        assert!(kv.table(TABLE_VARIABLE).is_empty());
        // The scope can be created again afterwards, and ids repeat across scopes.
        d.create(&json!({"scope":"R1","id":"a","type":"string"})).unwrap();
        d.create(&json!({"scope":"R2","id":"a","type":"string"})).unwrap();
        assert_eq!(d.list_scope(), vec!["R1", "R2"]);
    }

    #[test]
    fn load_skips_bad_rows_and_rebuilds_the_rest() {
        let kv = MemKv::shared();
        let rows = [
            ("config|g|a", r#"{"type":"number","userData":{"k":1}}"#),
            ("value|g|a", "4"),
            ("config|g|b", r#"{"type":"string"}"#),
            ("value|g|b", "7"),
            ("config|g|c", r#"{"type":"bool"}"#),
            ("config|g|d", "not json"),
            ("value|g|orphan", "1"),
            ("config|g", "{}"),
            ("other|g|e|f", "1"),
        ];
        let set: Vec<(String, String)> = rows.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        kv.apply(TABLE_VARIABLE, &set, &[]).unwrap();
        let mut d = VarDb::new(Some(kv as Arc<dyn HotKv>));
        d.load();
        assert_eq!(d.list_scope(), vec!["g"]);
        assert_eq!(d.list("g").unwrap(), json!({"a":{"type":"number","value":4,"userData":{"k":1}}}));
    }

    #[test]
    fn unset_values_stay_unset_across_a_reload() {
        let (mut d, kv) = db();
        d.create(&json!({"scope":"g","id":"n","type":"number"})).unwrap();
        let mut d2 = VarDb::new(Some(kv as Arc<dyn HotKv>));
        d2.load();
        assert_eq!(d2.get_value(&json!({"scope":"g","id":"n"})), Err("No valid value".into()));
        assert_eq!(d2.var_type(&json!({"scope":"g","id":"n"})), Some(VarType::Number));
    }
}
