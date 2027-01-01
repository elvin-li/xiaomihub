//! Synchronous engine core: graphs, signal delivery, timers, variables, backups and logs.
//!
//! The core is plain single-threaded state behind one `Mutex` (see `runtime.rs`). Nothing in
//! here awaits: device operations are queued as [`DeviceRequest`]s and completed later with
//! [`Engine::complete_device`]; timers are polled with [`Engine::fire_due`].
//!
//! Delivery rules (spec §3.1): `emit` walks the output's targets in array order, logs a link
//! line when the destination port type matches, then delivers synchronously and depth-first.
//! A node's own effects are applied in the order it requested them.

use super::clock::Clock;
use super::device::DeviceOp;
use super::graph::{Graph, GraphBackup};
use super::holiday::HolidayManager;
use super::hotkv::{HotKv, TABLE_DEFAULT};
use super::js;
use super::logger::{LogEntry, RuleLogger};
use super::node::{Effect, NodeCtx, NodeError};
use super::params::ParameterManager;
use super::signal::{PortKind, Val};
use super::storage::Storage;
use super::timers::{TimerKey, TimerQueue};
use super::vardb::VarDb;
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;

/// Deepest nested delivery before the engine cuts a feedback loop (official: QuickJS stack
/// overflow, caught by `setState` and logged as an `e` line).
pub const MAX_DELIVERY_DEPTH: usize = 128;
/// Timers fired by one [`Engine::fire_due`] call (a node re-arming a zero timer cannot spin).
pub const MAX_TIMERS_PER_POLL: usize = 1000;
/// Device operations retained from one synchronous engine turn before async dispatch.
pub const MAX_PENDING_DEVICE_REQUESTS: usize = 4096;
/// Debounce of backup writes (official `hotDataSync` commit batching).
pub const BACKUP_DEBOUNCE_MS: u64 = 1000;

/// An async device operation a node started.
#[derive(Debug, Clone, PartialEq)]
pub struct DeviceRequest {
    /// Graph id.
    pub graph: String,
    /// Graph generation at request time.
    pub gen: u64,
    /// Node id.
    pub node: String,
    /// Node-chosen token echoed back in `on_device_result`.
    pub token: u64,
    /// The operation.
    pub op: DeviceOp,
}

/// Backup rows waiting to be written.
#[derive(Debug, Default, Clone)]
pub struct PendingBackup {
    /// Rows to upsert.
    pub set: Vec<(String, String)>,
    /// Keys to delete.
    pub del: Vec<String>,
}

impl PendingBackup {
    /// Nothing to write.
    pub fn is_empty(&self) -> bool {
        self.set.is_empty() && self.del.is_empty()
    }

    /// Write into the `default` table.
    pub fn write(&self, kv: &dyn HotKv) {
        if self.is_empty() {
            return;
        }
        if let Err(e) = kv.apply(TABLE_DEFAULT, &self.set, &self.del) {
            tracing::warn!(error = %e, "geek backup: persist failed");
        }
    }
}

/// Everything the engine needs from its environment.
pub struct EngineParts {
    /// Time source.
    pub clock: Arc<dyn Clock>,
    /// Graph file storage.
    pub storage: Storage,
    /// Hot-data persistence (`None` keeps variables and backups in memory only).
    pub kv: Option<Arc<dyn HotKv>>,
    /// Rule log.
    pub logger: RuleLogger,
}

/// The engine core.
pub struct Engine {
    pub(crate) clock: Arc<dyn Clock>,
    pub(crate) storage: Storage,
    pub(crate) kv: Option<Arc<dyn HotKv>>,
    pub(crate) logger: RuleLogger,
    pub(crate) vars: VarDb,
    holiday: HolidayManager,
    params: ParameterManager,
    timers: TimerQueue,
    graphs: Vec<Graph>,
    next_gen: u64,
    pending_dev: Vec<DeviceRequest>,
    backup_set: BTreeMap<String, String>,
    backup_del: BTreeSet<String>,
    backup_dirty_since: Option<u64>,
    last_offset_ms: i64,
    /// Executions and errors seen by nodes (`logExecution` telemetry would read these).
    pub stats: EngineStats,
}

/// Counters kept for the (not wired) telemetry upload.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct EngineStats {
    /// `e` lines written.
    pub errors: u64,
    /// Link lines written.
    pub links: u64,
}

impl Engine {
    /// Build an engine; nothing is loaded yet (call [`Engine::startup`]).
    pub fn new(parts: EngineParts) -> Self {
        let now = parts.clock.now_ms();
        let last_offset_ms = parts.clock.utc_offset_ms(now);
        let vars = VarDb::new(parts.kv.clone());
        let holiday = HolidayManager::new(parts.storage.root().join("holiday").join("settings.jsonz"));
        Self {
            clock: parts.clock,
            storage: parts.storage,
            kv: parts.kv,
            logger: parts.logger,
            vars,
            holiday,
            params: ParameterManager::default(),
            timers: TimerQueue::default(),
            graphs: Vec::new(),
            next_gen: 0,
            pending_dev: Vec::new(),
            backup_set: BTreeMap::new(),
            backup_del: BTreeSet::new(),
            backup_dirty_since: None,
            last_offset_ms,
            stats: EngineStats::default(),
        }
    }

    // ------------------------------------------------------------------ accessors

    /// Storage accessor.
    pub fn storage(&self) -> &Storage {
        &self.storage
    }

    /// Variable database.
    pub fn vars(&self) -> &VarDb {
        &self.vars
    }

    /// Rule logger (tests read captured lines through it).
    pub fn logger_mut(&mut self) -> &mut RuleLogger {
        &mut self.logger
    }

    /// Whether graph `id` is running (`GraphManager.hasGraph`).
    pub fn has_graph(&self, id: &str) -> bool {
        self.graphs.iter().any(|g| g.id == id)
    }

    /// Ids of the running graphs, oldest first.
    pub fn graph_ids(&self) -> Vec<String> {
        self.graphs.iter().map(|g| g.id.clone()).collect()
    }

    /// Armed timers (tests).
    pub fn timer_count(&self) -> usize {
        self.timers.len()
    }

    /// Device parameter ids somebody listens to (`ParameterManager`).
    pub fn params(&self) -> &ParameterManager {
        &self.params
    }

    // ------------------------------------------------------------------ logging

    pub(crate) fn log(&mut self, e: LogEntry) {
        if matches!(e, LogEntry::Error { .. }) {
            self.stats.errors += 1;
        } else if matches!(e, LogEntry::Link { .. }) {
            self.stats.links += 1;
        }
        let ms = self.clock.now_ms();
        self.logger.log(&e, ms);
    }

    // ------------------------------------------------------------------ graph lifecycle

    fn find(&self, gid: &str) -> Option<usize> {
        self.graphs.iter().position(|g| g.id == gid)
    }

    /// `GraphManager.addGraph(content, backup)`: replaces a running graph with the same id.
    ///
    /// `backup` is the persisted state of this graph at service start (`None` for API calls,
    /// which also writes the `{"enable":true}` rule line). An error aborts the graph: nothing
    /// of it stays registered, effects already delivered stay delivered.
    pub fn add_graph(&mut self, content: &Value, backup: Option<&GraphBackup>) -> Result<(), String> {
        let id = match content.get("id") {
            Some(Value::String(s)) => s.clone(),
            other => js::to_js_string(other),
        };
        self.delete_graph(&id);
        if backup.is_none() {
            self.log(LogEntry::Rule { graph: id.clone(), info: r#"{"enable":true}"#.into() });
        }
        self.next_gen += 1;
        let graph = Graph::build(content, self.next_gen)?;
        self.install_graph(graph, backup)
    }

    /// Dry-run construction of `content` (`{id, nodes}`): build every node, load no backups and
    /// run every `init` on a throw-away engine, so a graph that fails here is never written to
    /// disk or started. The throw-away engine has no hot store, no log file and no device
    /// backend: whatever `init` emits goes nowhere, and the running engine is not touched.
    /// Official `setGraph` writes the files first and fails afterwards (spec §10.1).
    pub fn validate_graph(&self, content: &Value) -> Result<(), String> {
        let mut trial = Engine::new(EngineParts {
            clock: Arc::clone(&self.clock),
            storage: self.storage.clone(),
            kv: None,
            logger: RuleLogger::discard(),
        });
        trial.add_graph(content, None)
    }

    /// Next graph instance generation (for [`Graph::from_nodes`]).
    pub fn next_generation(&mut self) -> u64 {
        self.next_gen += 1;
        self.next_gen
    }

    /// Register an already built graph and run the construction phases (attach, load
    /// backups, init). Replaces nothing: call [`Engine::delete_graph`] first when needed.
    pub fn install_graph(&mut self, graph: Graph, backup: Option<&GraphBackup>) -> Result<(), String> {
        let id = graph.id.clone();
        let ids = graph.node_ids();
        self.graphs.push(graph);
        match self.construct(&id, &ids, backup) {
            Ok(()) => Ok(()),
            Err(e) => {
                self.drop_instance(&id);
                Err(e)
            }
        }
    }

    fn construct(&mut self, gid: &str, ids: &[String], backup: Option<&GraphBackup>) -> Result<(), String> {
        // Constructor phase (parameter subscriptions).
        for nid in ids {
            self.call_node(gid, nid, |n, ctx| n.attach(ctx), 0).map_err(NodeError::into_message)?;
        }
        for nid in ids {
            let rows = backup.and_then(|b| b.get(nid.as_str()));
            if let Some(gi) = self.find(gid) {
                if let Some(ni) = self.graphs[gi].node_index(nid) {
                    self.graphs[gi].nodes[ni].load_backup(rows);
                }
            }
        }
        for nid in ids {
            self.call_node(gid, nid, |n, ctx| n.init(ctx), 0).map_err(NodeError::into_message)?;
        }
        Ok(())
    }

    /// Run `f` on a node, apply its effects, and turn an `Err` into the message string.
    fn call_node(
        &mut self,
        gid: &str,
        nid: &str,
        f: impl FnOnce(&mut dyn super::node::Node, &mut NodeCtx) -> super::node::NodeResult,
        depth: usize,
    ) -> Result<(), NodeError> {
        let Some(gi) = self.find(gid) else { return Ok(()) };
        let Some(ni) = self.graphs[gi].node_index(nid) else { return Ok(()) };
        let node = &mut self.graphs[gi].nodes[ni];
        let mut ctx = NodeCtx::new(gid, nid, &*self.clock, &mut self.vars).with_holiday(&self.holiday);
        let res = f(&mut **node, &mut ctx);
        let effects = ctx.into_effects();
        self.run_effects(gid, nid, effects, depth);
        res
    }

    fn drop_instance(&mut self, gid: &str) {
        self.timers.cancel_graph(gid);
        self.params.delete_listener(gid);
        self.pending_dev.retain(|r| r.graph != gid);
        self.graphs.retain(|g| g.id != gid);
    }

    /// `GraphManager.deleteGraph(id)`: no-op for an unknown id. Clears the graph's backups.
    pub fn delete_graph(&mut self, id: &str) {
        let Some(gi) = self.find(id) else { return };
        let ids = self.graphs[gi].node_ids();
        for nid in &ids {
            let Some(ni) = self.graphs[gi].node_index(nid) else { continue };
            let node = &mut self.graphs[gi].nodes[ni];
            let mut ctx = NodeCtx::new(id, nid, &*self.clock, &mut self.vars).with_holiday(&self.holiday);
            node.on_delete(&mut ctx);
            for e in ctx.into_effects() {
                if let Effect::Backup { key, value } = e {
                    self.backup_change(id, nid, &key, value);
                }
            }
        }
        self.drop_instance(id);
        self.log(LogEntry::Rule { graph: id.to_string(), info: r#"{"enable":false}"#.into() });
    }

    // ------------------------------------------------------------------ startup

    /// Official startup (spec §1.2 steps 4–7): reconcile the home id, load variables and
    /// backups, add every enabled graph found on disk, then rewrite the backup table from
    /// live state. `home_id` may be empty when unknown (the home id check is skipped).
    pub fn startup(&mut self, home_id: &str) {
        self.storage.reconcile_home_id(home_id);
        self.vars.load();
        self.migrate_legacy();
        let backups = self.pull_backups();
        self.storage.ensure_graph_dir();
        let mut files = self.storage.ls_graph_files(".jsonz").unwrap_or_default();
        files.sort();
        for name in files {
            let id = name.trim_end_matches(".jsonz").to_string();
            if let Err(e) = self.load_disk_graph(&id, backups.get(&id)) {
                tracing::warn!(graph = %id, error = %e, "Error in loading graph");
            }
        }
        if let Some(kv) = &self.kv {
            let rows = self.generate_backup();
            if let Err(e) = kv.replace_all(TABLE_DEFAULT, &rows) {
                tracing::warn!(error = %e, "geek backup: replace failed");
            }
        }
        self.backup_set.clear();
        self.backup_del.clear();
        self.backup_dirty_since = None;
    }

    fn load_disk_graph(&mut self, id: &str, backup: Option<&GraphBackup>) -> Result<(), String> {
        let cfg = self.storage.load(&Storage::cfg_rel(id))?;
        let drop_both = |s: &Storage| {
            s.delete(&Storage::graph_rel(id));
            s.delete(&Storage::cfg_rel(id));
        };
        if cfg.get("id").and_then(Value::as_str) != Some(id) {
            drop_both(&self.storage);
            return Ok(());
        }
        if cfg.get("enable") != Some(&Value::Bool(true)) {
            return Ok(());
        }
        let content = self.storage.load(&Storage::graph_rel(id))?;
        if content.get("id").and_then(Value::as_str) != Some(id) {
            drop_both(&self.storage);
            return Ok(());
        }
        self.add_graph(&content, backup)
    }

    // ------------------------------------------------------------------ backups

    fn backup_key(gid: &str, nid: &str, key: &str) -> String {
        format!("{gid}|{nid}|{key}")
    }

    pub(crate) fn backup_change(&mut self, gid: &str, nid: &str, key: &str, value: Option<Value>) {
        if self.kv.is_none() {
            return;
        }
        let k = Self::backup_key(gid, nid, key);
        match value {
            Some(v) => {
                self.backup_del.remove(&k);
                self.backup_set.insert(k, js::json_stringify(&v));
            }
            None => {
                self.backup_set.remove(&k);
                self.backup_del.insert(k);
            }
        }
        if self.backup_dirty_since.is_none() {
            self.backup_dirty_since = Some(self.clock.mono_ms());
        }
    }

    /// `Backup.pull()`: persisted node state of every graph.
    pub fn pull_backups(&self) -> HashMap<String, GraphBackup> {
        let mut out: HashMap<String, GraphBackup> = HashMap::new();
        let Some(kv) = &self.kv else { return out };
        let rows = match kv.dump(TABLE_DEFAULT) {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!(error = %e, "geek backup: pull failed");
                return out;
            }
        };
        for (k, raw) in rows {
            let mut it = k.splitn(3, '|');
            let (Some(g), Some(n), Some(key)) = (it.next(), it.next(), it.next()) else { continue };
            let Ok(v) = serde_json::from_str::<Value>(&raw) else { continue };
            out.entry(g.to_string()).or_default().entry(n.to_string()).or_default().insert(key.to_string(), v);
        }
        out
    }

    /// `GraphManager.generateBackup()` flattened to table rows.
    pub fn generate_backup(&self) -> BTreeMap<String, String> {
        let mut rows = BTreeMap::new();
        for g in &self.graphs {
            for n in &g.nodes {
                for (k, v) in n.generate_backup() {
                    rows.insert(Self::backup_key(&g.id, &n.base().id, &k), js::json_stringify(&v));
                }
            }
        }
        rows
    }

    /// Take the backup rows queued since the last flush.
    pub fn take_pending_backup(&mut self) -> PendingBackup {
        self.backup_dirty_since = None;
        PendingBackup {
            set: std::mem::take(&mut self.backup_set).into_iter().collect(),
            del: std::mem::take(&mut self.backup_del).into_iter().collect(),
        }
    }

    /// Write queued backup rows now.
    pub fn flush_backups(&mut self) {
        let p = self.take_pending_backup();
        if let Some(kv) = self.kv.clone() {
            p.write(&*kv);
        }
    }

    /// Milliseconds until the debounced backup write is due (`None` = nothing queued).
    pub fn backup_due_in_ms(&self) -> Option<u64> {
        let since = self.backup_dirty_since?;
        let age = self.clock.mono_ms().saturating_sub(since);
        Some(BACKUP_DEBOUNCE_MS.saturating_sub(age))
    }

    // ------------------------------------------------------------------ delivery

    fn run_effects(&mut self, gid: &str, nid: &str, effects: Vec<Effect>, depth: usize) {
        for e in effects {
            match e {
                Effect::Emit { output, value } => self.emit(gid, nid, &output, value, depth),
                Effect::Info(info) => {
                    self.log(LogEntry::Info { graph: gid.into(), node: nid.into(), info });
                }
                Effect::Error(err) => {
                    self.log(LogEntry::Error { graph: gid.into(), node: nid.into(), code: err.code, msg: err.message });
                }
                Effect::Backup { key, value } => self.backup_change(gid, nid, &key, value),
                Effect::SetTimer { key, at } => {
                    if let Some(gi) = self.find(gid) {
                        let k = TimerKey { graph: gid.into(), gen: self.graphs[gi].gen, node: nid.into(), key };
                        self.timers.set(k, at, &*self.clock);
                    }
                }
                Effect::CancelTimer(key) => {
                    if let Some(gi) = self.find(gid) {
                        let k = TimerKey { graph: gid.into(), gen: self.graphs[gi].gen, node: nid.into(), key };
                        self.timers.cancel(&k);
                    }
                }
                Effect::Device { token, op } => {
                    if let Some(gi) = self.find(gid) {
                        if self.pending_dev.len() >= MAX_PENDING_DEVICE_REQUESTS {
                            self.log(LogEntry::Error {
                                graph: gid.into(),
                                node: nid.into(),
                                code: -1,
                                msg: Some("too many pending device requests".into()),
                            });
                            continue;
                        }
                        let gen = self.graphs[gi].gen;
                        self.pending_dev.push(DeviceRequest { graph: gid.into(), gen, node: nid.into(), token, op });
                    }
                }
                Effect::Subscribe(p) => self.params.add_listener(&p, gid, nid),
                Effect::VarNotify { signature, value } => {
                    self.notify_listeners(&signature, &Val::J(value), depth + 1);
                }
            }
        }
    }

    fn emit(&mut self, gid: &str, nid: &str, output: &str, value: Val, depth: usize) {
        let Some(gi) = self.find(gid) else { return };
        let Some(ni) = self.graphs[gi].node_index(nid) else { return };
        let Some((out_name, targets)) = self.graphs[gi].nodes[ni]
            .base()
            .output_targets(output)
            .map(|(n, t)| (n.to_string(), t.to_vec()))
        else {
            return;
        };
        let kind = PortKind::of(&value);
        for target in targets {
            let Some((dst, port)) = target.split_once('.') else { continue };
            let Some(dst_node) = self.graphs.get(gi).and_then(|g| g.node(dst)) else {
                tracing::debug!(graph = gid, "Node {dst} does not exist");
                continue;
            };
            if dst_node.is_valid_input_type(port, kind) {
                self.log(LogEntry::Link {
                    graph: gid.into(),
                    src: format!("{nid}.{out_name}"),
                    dst: target.clone(),
                    value: value.log_repr(),
                });
            }
            self.set_state(gid, dst, port, value.clone(), depth + 1);
        }
    }

    /// `node.setState(port, value)`.
    pub(crate) fn set_state(&mut self, gid: &str, nid: &str, port: &str, v: Val, depth: usize) {
        let Some(gi) = self.find(gid) else { return };
        let Some(ni) = self.graphs[gi].node_index(nid) else { return };
        if depth > MAX_DELIVERY_DEPTH {
            self.log(LogEntry::Error {
                graph: gid.into(),
                node: nid.into(),
                code: -1,
                msg: Some("stack overflow".into()),
            });
            return;
        }
        let node = &mut self.graphs[gi].nodes[ni];
        if !node.base_mut().store_state(port, &v) {
            return;
        }
        let mut ctx = NodeCtx::new(gid, nid, &*self.clock, &mut self.vars).with_holiday(&self.holiday);
        let res = node.eval_state(port, v.is_signal(), &mut ctx);
        let mut effects = ctx.into_effects();
        if let Err(e) = res {
            effects.push(Effect::Error(e));
        }
        self.run_effects(gid, nid, effects, depth);
    }

    /// `Graph.inject(graphId, nodeId, value)`: `setState("value", v)` on a node.
    pub fn inject(&mut self, gid: &str, nid: &str, v: Val) {
        self.set_state(gid, nid, "value", v, 0);
    }

    fn notify_listeners(&mut self, param: &str, v: &Val, depth: usize) {
        for (g, n) in self.params.listeners(param) {
            self.set_state(&g, &n, "value", v.clone(), depth);
        }
    }

    /// Parameter id of an appMsg notification payload, if it has one
    /// (`<did>-<siid>-<piid>` for properties, `<did>-<siid>-<eiid>-e` for events).
    pub fn notification_param(p: &Value) -> Option<(String, Value)> {
        let did = p.get("did").and_then(Value::as_str)?;
        let siid = p.get("siid")?;
        if let Some(piid) = p.get("piid").filter(|v| !v.is_null()) {
            let id = super::node::property_param_id(did, siid, piid);
            return Some((id, p.get("value").cloned().unwrap_or(Value::Null)));
        }
        let eiid = p.get("eiid").filter(|v| !v.is_null())?;
        let id = super::node::event_param_id(did, siid, eiid);
        let mut args = Map::new();
        if let Some(a) = p.get("arguments").and_then(Value::as_array) {
            for x in a {
                if let Some(piid) = x.get("piid") {
                    args.insert(js::to_js_string(Some(piid)), x.get("value").cloned().unwrap_or(Value::Null));
                }
            }
        }
        Some((id, Value::Object(args)))
    }

    /// Handle an appMsg notification payload (`{did,siid,piid,value}` or an event).
    /// Returns whether any graph listens to it.
    pub fn on_device_notification(&mut self, payload: &Value) -> bool {
        let Some((id, v)) = Self::notification_param(payload) else { return false };
        if !self.params.has(&id) {
            return false;
        }
        self.notify_listeners(&id, &Val::J(v), 0);
        true
    }

    // ------------------------------------------------------------------ variables

    /// `VarDB.setValue` with listener notification (the `setVarValue` API path).
    pub fn var_set_value(&mut self, p: &Value) -> Result<Value, String> {
        let out = self.vars.set_value(p)?;
        if let Some(sig) = out.notify {
            self.notify_listeners(&sig, &Val::J(out.value.clone()), 0);
        }
        Ok(out.value)
    }

    // ------------------------------------------------------------------ timers

    /// Milliseconds until the next timer is due (0 = due now); `None` when no timer is armed.
    pub fn next_timer_ms(&self) -> Option<u64> {
        self.timers.next_delay_ms(&*self.clock)
    }

    /// Milliseconds until the next timer or backup write is due; `None` when idle.
    pub fn next_wake_ms(&self) -> Option<u64> {
        let t = self.timers.next_delay_ms(&*self.clock);
        match (t, self.backup_due_in_ms()) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    /// Fire every due timer (earliest first). Returns how many fired.
    pub fn fire_due(&mut self) -> usize {
        let mut n = 0;
        while n < MAX_TIMERS_PER_POLL {
            let Some(k) = self.timers.pop_due(&*self.clock) else { break };
            n += 1;
            let live = self.find(&k.graph).is_some_and(|gi| self.graphs[gi].gen == k.gen);
            if !live {
                continue;
            }
            if let Err(e) = self.call_node(&k.graph, &k.node, |node, ctx| node.on_timer(k.key, ctx), 0) {
                tracing::debug!(graph = %k.graph, node = %k.node, error = ?e, "geek timer callback failed");
            }
        }
        n
    }

    /// Stop everything this engine scheduled (role lost): timers, requests, and loaded graphs.
    pub fn cancel_all(&mut self) {
        self.timers.clear();
        self.pending_dev.clear();
        self.params = ParameterManager::default();
        self.graphs.clear();
    }

    /// Timezone / DST watcher (official: every 10 s). When the UTC offset changed, every node
    /// with a pending wall-clock alarm gets `on_time_change`. Returns whether it changed.
    pub fn check_time_change(&mut self) -> bool {
        let now = self.clock.now_ms();
        let off = self.clock.utc_offset_ms(now);
        if off == self.last_offset_ms {
            return false;
        }
        self.last_offset_ms = off;
        for (g, gen, n) in self.timers.wall_alarm_owners() {
            let live = self.find(&g).is_some_and(|gi| self.graphs[gi].gen == gen);
            if live {
                if let Err(e) = self.call_node(&g, &n, |node, ctx| node.on_time_change(ctx), 0) {
                    tracing::debug!(graph = %g, node = %n, error = ?e, "geek time-change callback failed");
                }
            }
        }
        true
    }

    // ------------------------------------------------------------------ device operations

    /// Take the device operations nodes started since the last call.
    pub fn take_device_requests(&mut self) -> Vec<DeviceRequest> {
        std::mem::take(&mut self.pending_dev)
    }

    /// Deliver a device operation result to the node that asked for it (dropped when the
    /// graph was replaced or deleted in the meantime).
    pub fn complete_device(&mut self, req: &DeviceRequest, result: Result<Value, NodeError>) {
        let live = self.find(&req.graph).is_some_and(|gi| self.graphs[gi].gen == req.gen);
        if !live {
            return;
        }
        let token = req.token;
        let r = self.call_node(&req.graph, &req.node, move |n, ctx| n.on_device_result(token, result, ctx), 0);
        if let Err(err) = r {
            // Continuation of an async `evalState`: failures become `e` lines.
            self.log(LogEntry::Error { graph: req.graph.clone(), node: req.node.clone(), code: err.code, msg: err.message });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::device::DeviceOp;
    use super::super::graph::Graph;
    use super::super::harness::{node, Harness, UTC8_MS};
    use super::super::node::{Node, NodeBase, NodeCtx, NodeError, NodeResult};
    use super::super::signal::{PortKind, Val};
    use super::super::storage::Storage;
    use super::*;
    use serde_json::json;

    /// Test node: subscribes to the params in `props.sub`, logs what it sees, and runs
    /// scripted actions on the `go` / `timers` / `setvar` / `alarm` ports.
    struct Probe {
        base: NodeBase,
    }

    fn probe(id: &str, sub: &[&str], outputs: Value) -> Box<dyn Node> {
        let j = node(id, "probe", json!({"sub": sub}), json!({"go": null, "timers": null, "setvar": null, "alarm": null}), outputs);
        let mut base = NodeBase::from_json(&j).with_input_types(&[("go", PortKind::Signal)]);
        base.declare_extra_state("value");
        Box::new(Probe { base })
    }

    impl Node for Probe {
        fn base(&self) -> &NodeBase {
            &self.base
        }
        fn base_mut(&mut self) -> &mut NodeBase {
            &mut self.base
        }
        fn attach(&mut self, ctx: &mut NodeCtx) -> NodeResult {
            for s in self.base.prop("sub").and_then(Value::as_array).cloned().unwrap_or_default() {
                ctx.subscribe(s.as_str().unwrap_or_default());
            }
            Ok(())
        }
        fn eval_state(&mut self, port: &str, is_signal: bool, ctx: &mut NodeCtx) -> NodeResult {
            match port {
                "value" => {
                    let v = if is_signal { "signal".to_string() } else { js::json_stringify(self.base.extra("value").unwrap_or(&Value::Null)) };
                    ctx.log_info(format!("value={v}"));
                }
                "go" => ctx.device_op(7, DeviceOp::SetProperty { did: "d".into(), siid: 2, piid: 1, value: json!(true) }),
                "timers" => {
                    ctx.set_timeout(1, 1000);
                    ctx.set_alarm(2, ctx.now_ms() + 500);
                }
                "setvar" => {
                    ctx.var_set("global", "x", json!(3))?;
                    ctx.log_info("after set");
                }
                "alarm" => ctx.set_alarm(3, ctx.now_ms() + 3_600_000),
                _ => {}
            }
            Ok(())
        }
        fn on_timer(&mut self, key: u32, ctx: &mut NodeCtx) -> NodeResult {
            ctx.log_info(format!("timer {key}"));
            Ok(())
        }
        fn on_time_change(&mut self, ctx: &mut NodeCtx) -> NodeResult {
            ctx.log_info("tz");
            Ok(())
        }
        fn on_device_result(&mut self, token: u64, r: Result<Value, NodeError>, ctx: &mut NodeCtx) -> NodeResult {
            let v = r?;
            ctx.log_info(format!("dev {token} {}", js::json_stringify(&v)));
            ctx.emit_signal();
            Ok(())
        }
    }

    fn install(h: &mut Harness, gid: &str, nodes: Vec<Box<dyn Node>>) {
        let gen = h.engine.next_generation();
        h.engine.install_graph(Graph::from_nodes(gid, gen, nodes), None).unwrap();
        h.settle();
    }

    #[test]
    fn property_and_event_notifications_reach_listeners() {
        let mut h = Harness::new();
        install(&mut h, "g", vec![probe("p", &["d-2-1", "d-2-3-e"], json!({"output": []})), probe("q", &["d-2-1"], json!({"output": []}))]);
        assert!(h.notify(json!({"did":"d","siid":2,"piid":1,"value":5})));
        h.expect_log(&["|i|g|p|value=5", "|i|g|q|value=5"]);
        assert!(h.notify(json!({"did":"d","siid":2,"eiid":3,"arguments":[{"piid":1,"value":7},{"piid":2,"value":"x"}]})));
        h.expect_log(&[r#"|i|g|p|value={"1":7,"2":"x"}"#]);
        assert!(h.notify(json!({"did":"d","siid":2,"eiid":3})));
        h.expect_log(&["|i|g|p|value={}"]);
        assert!(h.notify(json!({"did":"d","siid":2,"piid":1,"value":null})));
        h.expect_log(&["|i|g|p|value=signal", "|i|g|q|value=signal"]);
        assert!(!h.notify(json!({"did":"d","siid":9,"piid":1,"value":5})), "nobody listens");
        assert!(!h.notify(json!({"nonsense": true})));
        h.engine.delete_graph("g");
        h.take_log();
        assert!(!h.notify(json!({"did":"d","siid":2,"piid":1,"value":5})), "listeners die with the graph");
    }

    #[test]
    fn device_operations_complete_asynchronously() {
        let mut h = Harness::new();
        install(&mut h, "g", vec![probe("p", &[], json!({"output": []}))]);
        h.inject_signal("g", "p", "go");
        assert_eq!(h.dev.take_calls(), vec![DeviceOp::SetProperty { did: "d".into(), siid: 2, piid: 1, value: json!(true) }]);
        h.expect_log(&[r#"|i|g|p|dev 7 {"result":[{"code":0,"did":"d","piid":1,"siid":2}]}"#]);
        // Failures keep their code in the `e` line.
        h.dev.fail_device("d", Some(NodeError::with_code(-704002023, "device offline")));
        h.inject_signal("g", "p", "go");
        h.expect_log(&["|e|g|p|-704002023|device offline"]);
        // A result for a replaced or deleted graph is dropped.
        h.dev.fail_device("d", None);
        h.engine.set_state("g", "p", "go", Val::SIGNAL, 0);
        let reqs = h.engine.take_device_requests();
        assert_eq!(reqs.len(), 1);
        h.engine.delete_graph("g");
        h.take_log();
        h.engine.complete_device(&reqs[0], Ok(json!(1)));
        h.expect_log(&[]);
    }

    #[test]
    fn pending_device_queue_is_bounded_per_engine_turn() {
        let mut h = Harness::new();
        install(&mut h, "g", vec![probe("p", &[], json!({"output": []}))]);
        h.take_log();
        for _ in 0..=MAX_PENDING_DEVICE_REQUESTS {
            h.engine.set_state("g", "p", "go", Val::SIGNAL, 0);
        }
        assert_eq!(h.engine.take_device_requests().len(), MAX_PENDING_DEVICE_REQUESTS);
        assert!(h
            .take_log()
            .iter()
            .any(|line| line.ends_with("|e|g|p|-1|too many pending device requests")));
    }

    #[test]
    fn variable_writes_notify_listeners_once_per_change() {
        let mut h = Harness::new();
        h.engine.api_create_var(&json!({"scope":"global","id":"x","type":"number","value":1})).unwrap();
        install(&mut h, "g", vec![probe("p", &[], json!({"output": []})), probe("w", &["[var][global][x]"], json!({"output": []}))]);
        h.inject_signal("g", "p", "setvar");
        h.expect_log(&["|i|g|w|value=3", "|i|g|p|after set"]);
        h.inject_signal("g", "p", "setvar");
        h.expect_log(&["|i|g|p|after set"]); // unchanged value: nobody is notified
        h.engine.api_set_var_value(&json!({"scope":"global","id":"x","value":9})).unwrap();
        h.expect_log(&["|i|g|w|value=9"]);
        assert_eq!(h.engine.api_get_var_value(&json!({"scope":"global","id":"x"})).unwrap(), json!({"value":9}));
    }

    #[test]
    fn relative_and_absolute_timers_fire_in_due_order() {
        let mut h = Harness::new();
        install(&mut h, "g", vec![probe("p", &[], json!({"output": []}))]);
        h.inject_signal("g", "p", "timers");
        assert_eq!(h.engine.timer_count(), 2);
        h.advance(499);
        h.expect_log(&[]);
        h.advance(1);
        h.expect_log(&["|i|g|p|timer 2"]);
        h.advance(500);
        h.expect_log(&["|i|g|p|timer 1"]);
        // A wall-clock jump fires absolute alarms but not relative timers.
        h.inject_signal("g", "p", "timers");
        h.set_wall(h.clock.now_ms() + 10_000);
        h.expect_log(&["|i|g|p|timer 2"]);
        assert_eq!(h.engine.timer_count(), 1);
        h.advance(1000);
        h.expect_log(&["|i|g|p|timer 1"]);
        // Replacing the graph drops its timers.
        h.inject_signal("g", "p", "timers");
        h.engine.delete_graph("g");
        assert_eq!(h.engine.timer_count(), 0);
    }

    #[test]
    fn timezone_change_notifies_wall_alarm_owners() {
        let mut h = Harness::new();
        install(&mut h, "g", vec![probe("p", &[], json!({"output": []})), probe("q", &[], json!({"output": []}))]);
        h.inject_signal("g", "p", "alarm");
        assert!(!h.engine.check_time_change());
        h.clock.set_offset(UTC8_MS + 3_600_000);
        assert!(h.engine.check_time_change());
        h.expect_log(&["|i|g|p|tz"]);
        assert!(!h.engine.check_time_change(), "reported once per change");
    }

    #[test]
    fn backups_are_batched_until_flushed() {
        let mut h = Harness::new();
        h.add_graph("g", vec![node("o", "onlyNTimes", json!({"n": 5}), json!({"input":null,"zero":null}), json!({"output":[]}))]).unwrap();
        let writes = || h.kv.writes.load(std::sync::atomic::Ordering::Relaxed);
        let before = writes();
        for _ in 0..3 {
            h.engine.set_state("g", "o", "input", Val::SIGNAL, 0);
        }
        assert_eq!(h.kv.writes.load(std::sync::atomic::Ordering::Relaxed), before, "no write per change");
        assert_eq!(h.engine.backup_due_in_ms(), Some(1000));
        h.clock.advance(1000);
        assert_eq!(h.engine.backup_due_in_ms(), Some(0));
        h.engine.flush_backups();
        assert_eq!(h.kv.writes.load(std::sync::atomic::Ordering::Relaxed), before + 1, "one batch");
        assert_eq!(h.engine.backup_due_in_ms(), None);
        assert_eq!(h.kv.table(super::TABLE_DEFAULT).get("g|o|counter").map(String::as_str), Some("3"));
    }

    // -------------------------------------------------------------- startup (spec §1.2)

    fn put(h: &Harness, id: &str, cfg: Value, content: Value) {
        let s = h.engine.storage();
        s.ensure_graph_dir();
        s.save(&Storage::cfg_rel(id), &cfg);
        s.save(&Storage::graph_rel(id), &content);
    }

    fn cfg(id: &str, enable: bool) -> Value {
        json!({"id": id, "enable": enable, "uiType": "t"})
    }

    fn on_load(id: &str) -> Value {
        json!({"id": id, "nodes": [node("a", "onLoad", json!({}), json!({}), json!({"output": []}))]})
    }

    #[test]
    fn startup_loads_enabled_graphs_and_cleans_inconsistent_files() {
        let mut h = Harness::new();
        put(&h, "1", cfg("1", true), on_load("1"));
        put(&h, "2", cfg("2", false), on_load("2"));
        put(&h, "3", cfg("other", true), on_load("3")); // cfg id mismatch: both files deleted
        put(&h, "4", cfg("4", true), on_load("zzz")); // content id mismatch: both files deleted
        put(&h, "5", cfg("5", true), json!({"id":"5","nodes":[node("a","counter",json!({"n":0}),json!({}),json!({}))]}));
        std::fs::write(h.engine.storage().root().join("graphs/6.jsonz"), b"garbage-garbage").unwrap(); // no cfg: skipped
        h.engine.startup("");
        assert_eq!(h.engine.graph_ids(), vec!["1"]);
        let s = h.engine.storage();
        for gone in ["3", "4"] {
            assert!(s.load(&Storage::graph_rel(gone)).is_err() && s.load(&Storage::cfg_rel(gone)).is_err(), "{gone}");
        }
        assert!(s.load(&Storage::graph_rel("2")).is_ok(), "disabled graphs stay on disk");
        assert!(s.load(&Storage::graph_rel("5")).is_ok(), "a graph that fails to construct stays on disk");
        // The `r` line is written before construction (no backup existed); the failed graph 5
        // never gets an `enable:false` line because it was never registered.
        assert_eq!(h.log_lines(), vec![r#"|r|1|{"enable":true}"#.to_string(), r#"|r|5|{"enable":true}"#.to_string()]);
    }

    #[test]
    fn startup_reconciles_home_id_and_rewrites_backups() {
        let mut h = Harness::new();
        put(&h, "1", cfg("1", true), on_load("1"));
        h.engine.startup("home-a");
        assert_eq!(h.engine.storage().load("config.jsonz").unwrap(), json!({"homeId":"home-a"}));
        assert!(h.engine.has_graph("1"), "a missing config is written, not wiped");
        // Stale backup rows of graphs that do not run are dropped by the startup rewrite.
        h.kv.apply(super::TABLE_DEFAULT, &[("gone|n|counter".into(), "4".into())], &[]).unwrap();
        h.engine.startup("home-a");
        assert!(!h.kv.table(super::TABLE_DEFAULT).contains_key("gone|n|counter"));
        // A different home id wipes the storage (spec §1.2 step 4).
        h.engine.startup("home-b");
        assert_eq!(h.engine.storage().load("config.jsonz").unwrap(), json!({"homeId":"home-b"}));
        assert!(h.engine.storage().load(&Storage::graph_rel("1")).is_err());
    }

    #[test]
    fn on_load_error_aborts_graph_and_leaves_nothing_registered() {
        struct Boom {
            base: NodeBase,
        }
        impl Node for Boom {
            fn base(&self) -> &NodeBase {
                &self.base
            }
            fn base_mut(&mut self) -> &mut NodeBase {
                &mut self.base
            }
            fn init(&mut self, _ctx: &mut NodeCtx) -> NodeResult {
                Err("boom".into())
            }
        }
        let mut h = Harness::new();
        let gen = h.engine.next_generation();
        let boom = Box::new(Boom { base: NodeBase::from_json(&node("b", "boom", json!({}), json!({}), json!({}))) });
        let r = h.engine.install_graph(Graph::from_nodes("g", gen, vec![probe("p", &["d-1-1"], json!({"output": []})), boom]), None);
        assert_eq!(r, Err("boom".to_string()));
        assert!(!h.engine.has_graph("g"));
        assert!(h.engine.params().is_empty(), "listeners of the failed graph are gone");
    }

    #[test]
    fn on_load_emits_while_constructing_and_logs_links() {
        let mut h = Harness::new();
        h.add_graph(
            "g1",
            vec![
                node("a", "onLoad", json!({}), json!({}), json!({"output":["b.input"]})),
                node("b", "onlyNTimes", json!({"n":1}), json!({"input":null,"zero":null}), json!({"output":["c.input"]})),
                node("c", "nop", json!({}), json!({}), json!({})),
            ],
        )
        .unwrap();
        h.expect_log(&[
            r#"|r|g1|{"enable":true}"#,
            "|l|g1|a.output|b.input|null",
            r#"|i|g1|b|{"n":1}"#,
        ]);
    }

    #[test]
    fn delete_logs_rule_and_cancels_timers() {
        let mut h = Harness::new();
        h.add_graph(
            "g1",
            vec![
                node("t", "condition", json!({}), json!({"trigger":null,"condition":null}), json!({"met":[],"unmet":[]})),
            ],
        )
        .unwrap();
        h.engine.set_state("g1", "t", "trigger", super::super::signal::Val::SIGNAL, 0);
        assert_eq!(h.engine.timer_count(), 1);
        h.engine.delete_graph("g1");
        assert_eq!(h.engine.timer_count(), 0);
        assert!(!h.engine.has_graph("g1"));
        let l = h.take_log();
        assert!(l.last().unwrap().ends_with(r#"|r|g1|{"enable":false}"#), "{l:?}");
        // Deleting an unknown graph is silent.
        h.engine.delete_graph("nope");
        assert!(h.take_log().is_empty());
    }

    #[test]
    fn feedback_loop_is_cut() {
        let mut h = Harness::new();
        h.add_graph(
            "g1",
            vec![
                node("a", "signalOr", json!({}), json!({"input1":null,"input2":null}), json!({"output":["a.input2"]})),
            ],
        )
        .unwrap();
        h.inject_signal("g1", "a", "input1");
        let l = h.take_log();
        assert!(l.iter().any(|x| x.contains("|e|g1|a|-1|stack overflow")), "{}", l.len());
    }
}
