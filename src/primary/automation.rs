//! Native 11-node reactive DAG automation engine decoding Xiaomi `.jsonz` graphs
//! (`u32_le uncompressed_len || raw DEFLATE JSON`) from `cloudGraphs/` and `autoLocal/graphs/`.
#![allow(unused_imports)]

use crate::bus::MipsBus;
use crate::store::HubStore;
use crate::util::unix_now_secs;
use anyhow::{bail, Result};
use flate2::read::DeflateDecoder;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Read;
use std::path::Path;
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio_util::sync::CancellationToken;

pub const MAX_JSONZ_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct AutomationGraph {
    pub id: String,
    #[serde(default)]
    pub nodes: Vec<GraphNode>,
    /// Geek UI rule config (`{id, enable, userData}`) saved alongside local graphs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cfg: Option<Value>,
}

impl AutomationGraph {
    /// A rule switched off in the Geek UI (`cfg.enable == false`) must not run.
    pub fn is_disabled(&self) -> bool {
        self.cfg.as_ref().and_then(|c| c.get("enable")).and_then(Value::as_bool) == Some(false)
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct GraphNode {
    pub id: String,
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(default)]
    pub props: Value,
    #[serde(default)]
    pub inputs: BTreeMap<String, Value>,
    #[serde(default)]
    pub outputs: BTreeMap<String, Value>,
}

#[derive(Debug, Default)]
pub struct GraphLoadReport {
    pub graphs: Vec<AutomationGraph>,
    pub error_count: usize,
    pub errors: Vec<String>,
}

const MAX_PROPAGATE_DEPTH: usize = 64;
const MAX_EVAL_STEPS: usize = 4096;
const MAX_WAIT_SECS: i64 = 366 * 86_400;
const MAX_PENDING_TIMERS: usize = 4096;
const MAX_BOOL_GRAPHS: usize = 1024;
const MAX_BOOL_PORTS_PER_GRAPH: usize = 256;
const MAX_ACTIONS_PER_EVAL: usize = 1024;
const RELOAD_DEBOUNCE: Duration = Duration::from_millis(300);

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PendingTimer {
    timer_key: String,
    fire_at: i64,
    graph_id: String,
    node_id: String,
    kind: String,
    out_edges: Vec<CompiledEdge>,
    val: Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct CompiledEdge {
    target_idx: Option<usize>,
    target_port: String,
    port_key: String,
    cond_key: String,
    state_key: String,
}

struct CompiledNode {
    raw: GraphNode,
    output_edges: Vec<CompiledEdge>,
    next_edges: Vec<CompiledEdge>,
    met_edges: Vec<CompiledEdge>,
    input_port_keys: Vec<(String, bool)>,
    wait_secs: i64,
}

struct IndexedGraph {
    id: String,
    nodes: Vec<CompiledNode>,
    wired_conds: HashSet<String>,
    in_time_ranges: HashMap<String, Vec<usize>>,
}

type PropTriggerMap = HashMap<String, HashMap<(u64, u64), Vec<(String, Vec<CompiledEdge>)>>>;

struct AutomationSnapshot {
    graphs_by_id: HashMap<String, IndexedGraph>,
    by_prop: PropTriggerMap,
    by_hyperlink: HashMap<String, Vec<(String, Vec<CompiledEdge>)>>,
}

/// Stateful runtime evaluating Xiaomi's 11-node automation graphs against live property/event updates.
pub struct AutomationEngine {
    snapshot: RwLock<Arc<AutomationSnapshot>>,
    pub bool_states: RwLock<HashMap<String, HashMap<String, bool>>>,
    pending_timers: RwLock<Vec<PendingTimer>>,
    timer_persist_mu: std::sync::Mutex<()>,
    store: Option<Arc<HubStore>>,
    timer_seq: std::sync::atomic::AtomicU64,
}

/// Decompress a Xiaomi `.jsonz` automation graph (`[u32_le len] + raw DEFLATE`).
pub fn decode_jsonz(raw: &[u8]) -> Result<Vec<u8>> {
    if raw.len() < 4 {
        bail!("jsonz shorter than 4-byte length prefix");
    }
    let expected = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]) as usize;
    if expected > MAX_JSONZ_BYTES {
        bail!("jsonz uncompressed length {expected} exceeds 4 MiB guard");
    }
    let dec = DeflateDecoder::new(&raw[4..]);
    let mut limited = dec.take((MAX_JSONZ_BYTES as u64) + 1);
    let mut out = Vec::with_capacity(expected.min(64 * 1024));
    limited.read_to_end(&mut out)?;
    if out.len() > MAX_JSONZ_BYTES {
        bail!("jsonz decompressed payload exceeds 4 MiB guard");
    }
    if out.len() != expected {
        bail!(
            "jsonz uncompressed length mismatch: expected={expected}, actual={}",
            out.len()
        );
    }
    Ok(out)
}

/// Load all `.jsonz` / `.json` DAG rules from a directory, strictly choosing format by extension
/// and recording any read/decompression/parse failures without silently dropping errors.
pub fn load_graphs_from_dir_report(dir: &Path) -> GraphLoadReport {
    let mut report = GraphLoadReport::default();
    let Ok(rd) = std::fs::read_dir(dir) else {
        return report;
    };
    let mut paths: Vec<std::path::PathBuf> = rd.flatten().map(|e| e.path()).collect();
    paths.sort();
    for p in paths {
        let Ok(lmeta) = std::fs::symlink_metadata(&p) else {
            continue;
        };
        if lmeta.file_type().is_symlink() || !lmeta.file_type().is_file() {
            continue;
        }
        let ext = p.extension().and_then(|s| s.to_str()).unwrap_or("");
        if !matches!(ext, "jsonz" | "json") {
            continue;
        }
        let res: Result<AutomationGraph> = (|| {
            if lmeta.len() > MAX_JSONZ_BYTES as u64 {
                bail!("automation rule exceeds 4 MiB guard");
            }
            let (file, _) = crate::secondary::open_nofollow_read(&p)?;
            let mut raw = Vec::with_capacity((lmeta.len() as usize).min(64 * 1024));
            file.take((MAX_JSONZ_BYTES as u64) + 1).read_to_end(&mut raw)?;
            if raw.len() > MAX_JSONZ_BYTES {
                bail!("automation rule exceeds 4 MiB guard");
            }
            let plain = if ext == "jsonz" {
                decode_jsonz(&raw)?
            } else {
                raw
            };
            Ok(serde_json::from_slice::<AutomationGraph>(&plain)?)
        })();
        match res {
            Ok(g) if g.is_disabled() => {}
            Ok(g) => report.graphs.push(g),
            Err(e) => {
                report.error_count += 1;
                let msg = format!("{}: {e}", p.display());
                tracing::warn!(file = %p.display(), error = %e, "failed to load automation graph");
                report.errors.push(msg);
            }
        }
    }
    report
}

/// Load all valid `.jsonz` / `.json` DAG rules from a directory.
pub fn load_graphs_from_dir(dir: &Path) -> Vec<AutomationGraph> {
    load_graphs_from_dir_report(dir).graphs
}

impl IndexedGraph {
    fn compile_edge(edge: &str, nodes_by_id: &HashMap<&str, usize>) -> CompiledEdge {
        let (target_id, target_port) = edge.split_once('.').unwrap_or((edge, "input"));
        let target_idx = nodes_by_id.get(target_id).copied();
        CompiledEdge {
            target_idx,
            target_port: target_port.to_string(),
            port_key: edge.to_string(),
            cond_key: format!("{target_id}.cond"),
            state_key: format!("{target_id}.state"),
        }
    }

    fn build(graph: AutomationGraph) -> Self {
        let mut nodes_by_id: HashMap<&str, usize> = HashMap::with_capacity(graph.nodes.len());
        let mut wired_conds = HashSet::new();
        let mut in_time_ranges: HashMap<String, Vec<usize>> = HashMap::new();
        for (idx, n) in graph.nodes.iter().enumerate() {
            nodes_by_id.insert(n.id.as_str(), idx);
            for (port_name, v) in &n.outputs {
                if let Some(arr) = v.as_array() {
                    for edge_v in arr {
                        if let Some(edge) = edge_v.as_str() {
                            if let Some((tid, tport)) = edge.split_once('.') {
                                if tport == "condition" {
                                    wired_conds.insert(tid.to_string());
                                }
                            }
                            if n.kind == "inTimeRange" && port_name == "output" {
                                in_time_ranges.entry(edge.to_string()).or_default().push(idx);
                            }
                        }
                    }
                }
            }
        }
        let mut compiled_nodes = Vec::with_capacity(graph.nodes.len());
        for n in &graph.nodes {
            let compile_port = |port: &str| -> Vec<CompiledEdge> {
                n.outputs
                    .get(port)
                    .and_then(|v| v.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|e| e.as_str().map(|s| Self::compile_edge(s, &nodes_by_id)))
                            .collect()
                    })
                    .unwrap_or_default()
            };
            let output_edges = compile_port("output");
            let next_edges = compile_port("next");
            let met_edges = compile_port("met");
            let input_port_keys = n
                .inputs
                .iter()
                .map(|(port, default_val)| {
                    (format!("{}.{port}", n.id), default_val.as_bool().unwrap_or(false))
                })
                .collect();
            let wait_secs = parse_wait_secs(&n.props);
            compiled_nodes.push(CompiledNode {
                raw: n.clone(),
                output_edges,
                next_edges,
                met_edges,
                input_port_keys,
                wait_secs,
            });
        }
        Self {
            id: graph.id,
            nodes: compiled_nodes,
            wired_conds,
            in_time_ranges,
        }
    }
}

impl AutomationSnapshot {
    fn from_graphs(graphs: Vec<AutomationGraph>) -> Self {
        let mut deduped: HashMap<String, AutomationGraph> = HashMap::with_capacity(graphs.len());
        for g in graphs {
            if deduped.contains_key(&g.id) {
                tracing::warn!(graph_id = %g.id, "duplicate automation graph id; replacing earlier definition");
            }
            deduped.insert(g.id.clone(), g);
        }

        let mut graphs_by_id = HashMap::with_capacity(deduped.len());
        let mut by_prop: PropTriggerMap = HashMap::new();
        let mut by_hyperlink: HashMap<String, Vec<(String, Vec<CompiledEdge>)>> = HashMap::new();

        for g in deduped.into_values() {
            let gid = g.id.clone();
            let ig = IndexedGraph::build(g);
            for cn in &ig.nodes {
                let node = &cn.raw;
                if node.kind == "property" {
                    if let (Some(did), Some(siid), Some(piid)) = (
                        node.props.get("did").and_then(|v| v.as_str()),
                        node.props.get("siid").and_then(|v| v.as_u64()),
                        node.props.get("piid").and_then(|v| v.as_u64()),
                    ) {
                        if !cn.output_edges.is_empty() {
                            by_prop
                                .entry(did.to_string())
                                .or_default()
                                .entry((siid, piid))
                                .or_default()
                                .push((gid.clone(), cn.output_edges.clone()));
                        }
                    }
                } else if node.kind == "hyperLinkTarget" {
                    if let Some(sig) = node.props.get("signature").and_then(|v| v.as_str()) {
                        if !cn.next_edges.is_empty() {
                            by_hyperlink
                                .entry(sig.to_string())
                                .or_default()
                                .push((gid.clone(), cn.next_edges.clone()));
                        }
                    }
                }
            }
            graphs_by_id.insert(gid, ig);
        }

        Self {
            graphs_by_id,
            by_prop,
            by_hyperlink,
        }
    }
}


impl AutomationEngine {
    pub fn new(graphs: Vec<AutomationGraph>) -> Self {
        Self::new_inner(graphs, None)
    }

    pub fn with_store(graphs: Vec<AutomationGraph>, store: Arc<HubStore>) -> Self {
        let eng = Self::new_inner(graphs, Some(store));
        eng.restore_persisted_timers();
        eng
    }

    fn new_inner(graphs: Vec<AutomationGraph>, store: Option<Arc<HubStore>>) -> Self {
        Self {
            snapshot: RwLock::new(Arc::new(AutomationSnapshot::from_graphs(graphs))),
            bool_states: RwLock::new(HashMap::new()),
            pending_timers: RwLock::new(Vec::new()),
            timer_persist_mu: std::sync::Mutex::new(()),
            store,
            timer_seq: std::sync::atomic::AtomicU64::new(1),
        }
    }

    fn rebind_timer_edges(snap: &AutomationSnapshot, t: &mut PendingTimer) -> bool {
        let Some(ig) = snap.graphs_by_id.get(&t.graph_id) else {
            return false;
        };
        let Some(cn) = ig.nodes.iter().find(|n| n.raw.id == t.node_id && n.raw.kind == t.kind) else {
            return false;
        };
        if cn.next_edges.is_empty() {
            return false;
        }
        t.out_edges = cn.next_edges.clone();
        true
    }

    fn restore_persisted_timers(&self) {
        let Some(ref st) = self.store else {
            return;
        };
        let Ok(rows) = st.load_automation_timers() else {
            return;
        };
        if rows.is_empty() {
            return;
        }
        let snap = Arc::clone(&self.snapshot.read().unwrap_or_else(|e| e.into_inner()));
        let mut stale_keys = Vec::new();
        let mut restored = Vec::new();
        for (tkey, _fire_at, raw) in rows {
            if restored.len() >= MAX_PENDING_TIMERS {
                stale_keys.push(tkey);
                continue;
            }
            match serde_json::from_str::<PendingTimer>(&raw) {
                Ok(mut t) => {
                    if Self::rebind_timer_edges(&snap, &mut t) {
                        restored.push(t);
                    } else {
                        stale_keys.push(tkey);
                    }
                }
                Err(_) => stale_keys.push(tkey),
            }
        }
        if !stale_keys.is_empty() {
            let _ = st.delete_automation_timers(&stale_keys);
        }
        if !restored.is_empty() {
            tracing::info!(count = restored.len(), "restored persisted automation timers from SQLite");
            *self.pending_timers.write().unwrap_or_else(|e| e.into_inner()) = restored;
        }
    }

    pub fn graph_count(&self) -> usize {
        self.snapshot
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .graphs_by_id
            .len()
    }

    pub fn pending_timer_count(&self) -> usize {
        self.pending_timers.read().unwrap_or_else(|e| e.into_inner()).len()
    }

    pub fn next_deadline_unix_secs(&self) -> Option<i64> {
        self.pending_timers
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .map(|t| t.fire_at)
            .min()
    }

    /// Cancel every pending `delay` / `duration` timer (called on role abdication or exit).
    pub fn cancel_all_timers(&self) {
        let _pg = self.timer_persist_mu.lock().unwrap_or_else(|e| e.into_inner());
        self.pending_timers.write().unwrap_or_else(|e| e.into_inner()).clear();
        if let Some(ref st) = self.store {
            let _ = st.clear_automation_timers();
        }
    }

    /// Reload rules atomically from `dirs`; if ANY rule file is invalid, abort and keep previous rules intact.
    /// In-flight timers whose `(graph_id, node_id)` still exist in the reloaded rules are seamlessly rebound and preserved.
    pub fn reload_from_dirs(&self, dirs: &[&Path]) -> Result<usize> {
        let mut next = Vec::new();
        let mut err_cnt = 0usize;
        for d in dirs {
            let rep = load_graphs_from_dir_report(d);
            err_cnt += rep.error_count;
            next.extend(rep.graphs);
        }
        if err_cnt > 0 {
            bail!("automation reload aborted with {err_cnt} invalid rule file(s); keeping previous rules");
        }
        let n = next.len();
        let new_snap = Arc::new(AutomationSnapshot::from_graphs(next));
        {
            let _pg = self.timer_persist_mu.lock().unwrap_or_else(|e| e.into_inner());
            let mut removed_keys = Vec::new();
            {
                let mut timers = self.pending_timers.write().unwrap_or_else(|e| e.into_inner());
                timers.retain_mut(|t| {
                    if Self::rebind_timer_edges(&new_snap, t) {
                        true
                    } else {
                        removed_keys.push(t.timer_key.clone());
                        false
                    }
                });
            }
            if let Some(ref st) = self.store {
                if !removed_keys.is_empty() {
                    let _ = st.delete_automation_timers(&removed_keys);
                }
            }
        }
        *self.snapshot.write().unwrap_or_else(|e| e.into_inner()) = new_snap;
        self.bool_states.write().unwrap_or_else(|e| e.into_inner()).clear();
        Ok(n)
    }

    /// Evaluate all armed timers whose deadline `fire_at <= now_unix_secs` and return triggered RPC payloads.
    pub fn poll_due(&self, now_unix_secs: i64) -> Vec<(String, Value)> {
        if !self
            .pending_timers
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .any(|t| t.fire_at <= now_unix_secs)
        {
            return Vec::new();
        }
        let due: Vec<PendingTimer> = {
            let _pg = self.timer_persist_mu.lock().unwrap_or_else(|e| e.into_inner());
            let ready: Vec<PendingTimer> = {
                let mut timers = self.pending_timers.write().unwrap_or_else(|e| e.into_inner());
                if !timers.iter().any(|t| t.fire_at <= now_unix_secs) {
                    return Vec::new();
                }
                let mut ready = Vec::new();
                let mut rest = Vec::with_capacity(timers.len());
                for t in timers.drain(..) {
                    if t.fire_at <= now_unix_secs {
                        ready.push(t);
                    } else {
                        rest.push(t);
                    }
                }
                *timers = rest;
                ready
            };
            if let Some(ref st) = self.store {
                if !ready.is_empty() {
                    let fired_keys: Vec<String> = ready.iter().map(|t| t.timer_key.clone()).collect();
                    let _ = st.delete_automation_timers(&fired_keys);
                }
            }
            ready
        };
        if due.is_empty() {
            return Vec::new();
        }
        let snap = Arc::clone(&self.snapshot.read().unwrap_or_else(|e| e.into_inner()));
        let mut actions = Vec::new();
        let mut steps = 0usize;
        let mut visiting = HashSet::new();
        for t in due {
            if let Some(ig) = snap.graphs_by_id.get(&t.graph_id) {
                for edge in &t.out_edges {
                    self.propagate(
                        ig,
                        edge,
                        t.val.clone(),
                        now_unix_secs,
                        &mut actions,
                        0,
                        &mut steps,
                        &mut visiting,
                    );
                }
            }
        }
        actions
    }

    /// Evaluate a property change `(did, siid, piid, value)` and return immediately triggered `legacyRPC` payloads.
    pub fn on_property_change(
        &self,
        did: &str,
        siid: u64,
        piid: u64,
        value: &Value,
        now_unix_secs: i64,
    ) -> Vec<(String, Value)> {
        let snap = Arc::clone(&self.snapshot.read().unwrap_or_else(|e| e.into_inner()));
        let Some(targets) = snap.by_prop.get(did).and_then(|m| m.get(&(siid, piid))) else {
            return Vec::new();
        };
        let mut actions = Vec::new();
        let mut steps = 0usize;
        let mut visiting = HashSet::new();
        for (gid, edges) in targets {
            if let Some(ig) = snap.graphs_by_id.get(gid) {
                for edge in edges {
                    self.propagate(
                        ig,
                        edge,
                        value.clone(),
                        now_unix_secs,
                        &mut actions,
                        0,
                        &mut steps,
                        &mut visiting,
                    );
                }
            }
        }
        actions
    }

    /// Trigger any graph containing a matching `hyperLinkTarget` signature.
    pub fn on_hyperlink(&self, signature: &str, now_unix_secs: i64) -> Vec<(String, Value)> {
        let snap = Arc::clone(&self.snapshot.read().unwrap_or_else(|e| e.into_inner()));
        let Some(targets) = snap.by_hyperlink.get(signature) else {
            return Vec::new();
        };
        let mut actions = Vec::new();
        let mut steps = 0usize;
        let mut visiting = HashSet::new();
        for (gid, edges) in targets {
            if let Some(ig) = snap.graphs_by_id.get(gid) {
                for edge in edges {
                    self.propagate(
                        ig,
                        edge,
                        Value::Bool(true),
                        now_unix_secs,
                        &mut actions,
                        0,
                        &mut steps,
                        &mut visiting,
                    );
                }
            }
        }
        actions
    }

    #[allow(clippy::too_many_arguments)]
    fn propagate(
        &self,
        ig: &IndexedGraph,
        edge: &CompiledEdge,
        val: Value,
        now_unix_secs: i64,
        actions: &mut Vec<(String, Value)>,
        depth: usize,
        steps: &mut usize,
        visiting: &mut HashSet<usize>,
    ) {
        if *steps >= MAX_EVAL_STEPS {
            tracing::warn!(graph_id = %ig.id, limit = MAX_EVAL_STEPS, "automation DAG eval step budget exceeded");
            return;
        }
        *steps += 1;
        if depth >= MAX_PROPAGATE_DEPTH {
            tracing::warn!(graph_id = %ig.id, edge = %edge.port_key, "automation DAG recursion depth guard triggered");
            return;
        }
        let Some(node_idx) = edge.target_idx else {
            return;
        };
        let Some(cn) = ig.nodes.get(node_idx) else {
            tracing::warn!(graph_id = %ig.id, node_idx, "automation DAG node index out of bounds");
            return;
        };
        if !visiting.insert(node_idx) {
            tracing::warn!(graph_id = %ig.id, node_id = %cn.raw.id, "automation DAG cycle detected; halting branch");
            return;
        }
        let node = &cn.raw;
        let graph_id = ig.id.as_str();

        match node.kind.as_str() {
            "legacyNumberLogic" => {
                let matched = eval_number_logic(&node.props, &val);
                self.set_port_bool(graph_id, &edge.state_key, matched);
                if matched {
                    for next_e in &cn.next_edges {
                        self.propagate(ig, next_e, Value::Bool(true), now_unix_secs, actions, depth + 1, steps, visiting);
                    }
                }
            }
            "logicAnd" | "logicOr" => {
                self.set_port_bool(graph_id, &edge.port_key, val.as_bool().unwrap_or(false));
                let res = self.eval_logic_gate(ig, cn, now_unix_secs);
                for next_e in &cn.output_edges {
                    self.propagate(ig, next_e, Value::Bool(res), now_unix_secs, actions, depth + 1, steps, visiting);
                }
            }
            "condition" => {
                if edge.target_port == "condition" {
                    self.set_port_bool(graph_id, &edge.cond_key, val.as_bool().unwrap_or(false));
                } else {
                    let default_cond = !ig.wired_conds.contains(node.id.as_str());
                    let cond_met = self
                        .get_port_bool(graph_id, &edge.cond_key)
                        .unwrap_or(default_cond);
                    if cond_met {
                        for next_e in &cn.met_edges {
                            self.propagate(ig, next_e, val.clone(), now_unix_secs, actions, depth + 1, steps, visiting);
                        }
                    }
                }
            }
            "duration" => {
                let active = val.as_bool().unwrap_or_else(|| val.as_i64().unwrap_or(0) != 0);
                if !active {
                    let _pg = self.timer_persist_mu.lock().unwrap_or_else(|e| e.into_inner());
                    let mut removed = Vec::new();
                    {
                        let mut timers = self.pending_timers.write().unwrap_or_else(|e| e.into_inner());
                        timers.retain(|t| {
                            let drop_it = t.graph_id == graph_id && t.node_id == node.id && t.kind == "duration";
                            if drop_it {
                                removed.push(t.timer_key.clone());
                            }
                            !drop_it
                        });
                    }
                    if let Some(ref st) = self.store {
                        if !removed.is_empty() {
                            let _ = st.delete_automation_timers(&removed);
                        }
                    }
                } else {
                    let wait_s = cn.wait_secs;
                    if wait_s <= 0 {
                        for next_e in &cn.next_edges {
                            self.propagate(ig, next_e, val.clone(), now_unix_secs, actions, depth + 1, steps, visiting);
                        }
                    } else if !cn.next_edges.is_empty() {
                        let _pg = self.timer_persist_mu.lock().unwrap_or_else(|e| e.into_inner());
                        let mut to_persist = None;
                        {
                            let mut timers = self.pending_timers.write().unwrap_or_else(|e| e.into_inner());
                            let already_armed = timers
                                .iter()
                                .any(|t| t.graph_id == graph_id && t.node_id == node.id && t.kind == "duration");
                            if !already_armed {
                                if timers.len() >= MAX_PENDING_TIMERS {
                                    tracing::warn!(limit = MAX_PENDING_TIMERS, "pending_timers cap reached; dropping duration timer");
                                } else {
                                    let tkey = format!("dur:{}:{}:{}", graph_id, node.id, now_unix_secs);
                                    let entry = PendingTimer {
                                        timer_key: tkey.clone(),
                                        fire_at: now_unix_secs.saturating_add(wait_s),
                                        graph_id: graph_id.to_string(),
                                        node_id: node.id.clone(),
                                        kind: "duration".to_string(),
                                        out_edges: cn.next_edges.clone(),
                                        val,
                                    };
                                    if self.store.is_some() {
                                        if let Ok(raw) = serde_json::to_string(&entry) {
                                            to_persist = Some((tkey, entry.fire_at, raw));
                                        }
                                    }
                                    timers.push(entry);
                                }
                            }
                        }
                        if let (Some(ref st), Some((tkey, fire_at, raw))) = (&self.store, to_persist) {
                            let _ = st.upsert_automation_timer(&tkey, fire_at, &raw);
                        }
                    }
                }
            }
            "delay" => {
                let wait_s = cn.wait_secs;
                if wait_s <= 0 {
                    for next_e in &cn.next_edges {
                        self.propagate(ig, next_e, val.clone(), now_unix_secs, actions, depth + 1, steps, visiting);
                    }
                } else if !cn.next_edges.is_empty() {
                    let _pg = self.timer_persist_mu.lock().unwrap_or_else(|e| e.into_inner());
                    let mut to_persist = None;
                    {
                        let mut timers = self.pending_timers.write().unwrap_or_else(|e| e.into_inner());
                        if timers.len() >= MAX_PENDING_TIMERS {
                            tracing::warn!(limit = MAX_PENDING_TIMERS, "pending_timers cap reached; dropping delay timer");
                        } else {
                            let seq = self.timer_seq.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            let tkey = format!("dly:{}:{}:{}:{}", graph_id, node.id, now_unix_secs, seq);
                            let entry = PendingTimer {
                                timer_key: tkey.clone(),
                                fire_at: now_unix_secs.saturating_add(wait_s),
                                graph_id: graph_id.to_string(),
                                node_id: node.id.clone(),
                                kind: "delay".to_string(),
                                out_edges: cn.next_edges.clone(),
                                val,
                            };
                            if self.store.is_some() {
                                if let Ok(raw) = serde_json::to_string(&entry) {
                                    to_persist = Some((tkey, entry.fire_at, raw));
                                }
                            }
                            timers.push(entry);
                        }
                    }
                    if let (Some(ref st), Some((tkey, fire_at, raw))) = (&self.store, to_persist) {
                        let _ = st.upsert_automation_timer(&tkey, fire_at, &raw);
                    }
                }
            }
            "legacyRPC" => {
                if actions.len() < MAX_ACTIONS_PER_EVAL {
                    actions.push((graph_id.to_string(), node.props.clone()));
                } else {
                    tracing::warn!(graph_id = %ig.id, limit = MAX_ACTIONS_PER_EVAL, "automation actions cap reached; dropping RPC");
                }
            }
            _ => {}
        }
        visiting.remove(&node_idx);
    }

    fn set_port_bool(&self, gid: &str, key: &str, val: bool) {
        let mut g = self.bool_states.write().unwrap_or_else(|e| e.into_inner());
        if let Some(m) = g.get_mut(gid) {
            if let Some(slot) = m.get_mut(key) {
                *slot = val;
            } else if m.len() < MAX_BOOL_PORTS_PER_GRAPH {
                m.insert(key.to_string(), val);
            }
        } else if g.len() < MAX_BOOL_GRAPHS {
            let mut m = HashMap::new();
            m.insert(key.to_string(), val);
            g.insert(gid.to_string(), m);
        }
    }

    fn get_port_bool(&self, gid: &str, key: &str) -> Option<bool> {
        self.bool_states
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(gid)
            .and_then(|m| m.get(key))
            .copied()
    }

    fn eval_logic_gate(
        &self,
        ig: &IndexedGraph,
        cn: &CompiledNode,
        now_unix_secs: i64,
    ) -> bool {
        if cn.input_port_keys.is_empty() {
            return false;
        }
        let gid = ig.id.as_str();
        let is_and = cn.raw.kind == "logicAnd";
        for (key, default_bool) in &cn.input_port_keys {
            let b = if let Some(cached) = self.get_port_bool(gid, key) {
                cached
            } else {
                let mut found = *default_bool;
                if let Some(up_idxs) = ig.in_time_ranges.get(key.as_str()) {
                    for &uidx in up_idxs {
                        if let Some(up_node) = ig.nodes.get(uidx) {
                            found = eval_in_time_range(&up_node.raw.props, now_unix_secs);
                        }
                    }
                }
                found
            };
            if is_and && !b {
                return false;
            }
            if !is_and && b {
                return true;
            }
        }
        is_and
    }
}

fn parse_wait_secs(props: &Value) -> i64 {
    for k in ["delay", "duration", "seconds", "second", "sec", "time", "timeout", "value"] {
        if let Some(n) = props.get(k).and_then(|v| v.as_i64()) {
            return n.clamp(0, MAX_WAIT_SECS);
        }
        if let Some(f) = props.get(k).and_then(|v| v.as_f64()) {
            if f.is_finite() && f > 0.0 {
                return f.ceil().clamp(0.0, MAX_WAIT_SECS as f64) as i64;
            }
            return 0;
        }
    }
    for k in ["ms", "milliseconds"] {
        if let Some(ms) = props.get(k).and_then(|v| v.as_i64()) {
            return if ms <= 0 {
                0
            } else {
                (ms.saturating_add(999) / 1000).min(MAX_WAIT_SECS)
            };
        }
    }
    0
}

pub fn eval_number_logic(props: &Value, val: &Value) -> bool {
    let op = props.get("operator").and_then(|v| v.as_str()).unwrap_or("bool");
    match op {
        "bool" => {
            let want = props.get("v1").and_then(|v| v.as_bool()).unwrap_or(true);
            let got = val.as_bool().unwrap_or_else(|| val.as_i64().unwrap_or(0) != 0);
            got == want
        }
        "range" => {
            let v1 = props.get("v1").and_then(|v| v.as_f64()).unwrap_or(0.0);
            let v2 = props.get("v2").and_then(|v| v.as_f64()).unwrap_or(0.0);
            let lo = v1.min(v2);
            let hi = v1.max(v2);
            val.as_f64().map(|x| x >= lo && x <= hi).unwrap_or(false)
        }
        "eq" => val
            .as_f64()
            .zip(props.get("v1").and_then(|v| v.as_f64()))
            .map(|(a, b)| a == b)
            .unwrap_or(false),
        "ne" => val
            .as_f64()
            .zip(props.get("v1").and_then(|v| v.as_f64()))
            .map(|(a, b)| a != b)
            .unwrap_or(false),
        "gt" => val.as_f64().zip(props.get("v1").and_then(|v| v.as_f64())).map(|(a, b)| a > b).unwrap_or(false),
        "lt" => val.as_f64().zip(props.get("v1").and_then(|v| v.as_f64())).map(|(a, b)| a < b).unwrap_or(false),
        _ => false,
    }
}

pub fn eval_in_time_range(props: &Value, unix_secs: i64) -> bool {
    let offset_mins = props.get("offset").and_then(|v| v.as_i64()).unwrap_or(-480);
    // Xiaomi `offset` is minutes behind UTC (e.g. -480 => UTC+8)
    let local_secs = unix_secs.saturating_sub(offset_mins.saturating_mul(60));
    let secs_of_day = local_secs.rem_euclid(86400);
    let days_since_epoch = local_secs.div_euclid(86400);
    // 1970-01-01 was Thursday (4); Sunday=0..Saturday=6 matches Xiaomi `[0..6]`
    let weekday = days_since_epoch.saturating_add(4).rem_euclid(7);
    if let Some(w_arr) = props.get("w").and_then(|v| v.as_array()) {
        if !w_arr.iter().any(|w| w.as_i64() == Some(weekday)) {
            return false;
        }
    }
    let to_secs = |obj: Option<&Value>| -> i64 {
        let h = obj.and_then(|o| o.get("h")).and_then(|v| v.as_i64()).unwrap_or(0);
        let m = obj.and_then(|o| o.get("m")).and_then(|v| v.as_i64()).unwrap_or(0);
        let s = obj.and_then(|o| o.get("s")).and_then(|v| v.as_i64()).unwrap_or(0);
        h.saturating_mul(3600)
            .saturating_add(m.saturating_mul(60))
            .saturating_add(s)
    };
    let start = to_secs(props.get("start"));
    let end = to_secs(props.get("end"));
    if start <= end {
        secs_of_day >= start && secs_of_day <= end
    } else {
        secs_of_day >= start || secs_of_day <= end
    }
}

/// Run the Primary local automation daemon when Primary failover & `primary_automation` are active.
pub async fn run_automation_daemon(
    store: Arc<HubStore>,
    bus: Arc<MipsBus>,
    cancel: CancellationToken,
) -> Result<()> {
    run_automation_daemon_fenced(store, bus, None, false, cancel).await
}

/// Rule directories this DAG daemon executes. `autoLocal/graphs` holds the Geek UI graphs; when
/// the native geek engine is on it is the only executor of that directory, so the DAG daemon
/// must not load it (a graph would otherwise run in both engines).
pub(crate) fn dag_rule_dirs(data_dir: &Path, geek_engine_on: bool) -> Vec<std::path::PathBuf> {
    let mut dirs = vec![data_dir.join("share/custom/automation/cloudGraphs")];
    if !geek_engine_on {
        dirs.push(data_dir.join("share/custom/autoLocal/graphs"));
    }
    dirs
}

pub(crate) async fn run_automation_daemon_fenced(
    store: Arc<HubStore>,
    bus: Arc<MipsBus>,
    role_fence: Option<(Arc<crate::secondary::HubRoleState>, u64)>,
    geek_engine_on: bool,
    cancel: CancellationToken,
) -> Result<()> {
    let is_fenced_primary = || match role_fence {
        Some((ref rs, ep)) => rs.get() == crate::secondary::ROLE_PRIMARY && rs.epoch() == ep,
        None => true,
    };
    let rule_dirs = dag_rule_dirs(&store.data_dir, geek_engine_on);
    let dirs_init = rule_dirs.clone();
    let graphs = tokio::task::spawn_blocking(move || dirs_init.iter().flat_map(|d| load_graphs_from_dir(d)).collect::<Vec<_>>())
    .await
    .unwrap_or_default();
    let st_timers = Arc::clone(&store);
    let engine = tokio::task::spawn_blocking(move || Arc::new(AutomationEngine::with_store(graphs, st_timers)))
        .await
        .unwrap_or_else(|_| Arc::new(AutomationEngine::new(Vec::new())));
    tracing::info!(
        graph_count = engine.graph_count(),
        restored_timers = engine.pending_timer_count(),
        "native DAG automation engine armed"
    );

    let (mut iot_rx, iot_drops) = bus.subscribe_tracked("local/appMsg/notify/iot/#", 1024);
    let (mut role_rx, role_drops) = bus.subscribe_tracked("local/central/selfRoleChange", 64);
    let (mut reload_rx, reload_drops) = bus.subscribe_tracked("local/automation/reload", 64);
    let (mut last_iot_drops, mut last_role_drops, mut last_reload_drops) = (0u64, 0u64, 0u64);
    let (mut last_iot_warn, mut pending_iot_drops) = (None::<std::time::Instant>, 0u64);
    let mut rpc_exec = bus.register_rpc("local/automation/execMijiaActionGroup");

    loop {
        if let d @ 1.. = take_drop_delta(&role_drops, &mut last_role_drops) {
            tracing::warn!(dropped = d, "automation daemon missed selfRoleChange; checking live role fence");
            if !is_fenced_primary() {
                let eng = Arc::clone(&engine);
                let _ = tokio::task::spawn_blocking(move || eng.cancel_all_timers()).await;
            }
        }
        if let d @ 1.. = take_drop_delta(&reload_drops, &mut last_reload_drops) {
            tracing::warn!(dropped = d, "automation daemon missed reload event(s); reloading DAG rules");
            reload_automation_graphs(&engine, &rule_dirs).await;
        }
        let iot_d = take_drop_delta(&iot_drops, &mut last_iot_drops);
        if let Some(total_w) = should_warn_iot_lag(iot_d, &mut last_iot_warn, &mut pending_iot_drops, std::time::Instant::now()) {
            tracing::warn!(dropped = total_w, "automation daemon lagged on IoT notifications; triggers lost");
        }
        let next_deadline = engine.next_deadline_unix_secs().and_then(|fire_at| {
            let now_dur = Duration::from_secs(unix_now_secs());
            let target_dur = Duration::from_secs(u64::try_from(fire_at).unwrap_or(0));
            let wait = target_dur
                .saturating_sub(now_dur)
                .clamp(Duration::from_millis(5), Duration::from_secs(MAX_WAIT_SECS as u64));
            tokio::time::Instant::now().checked_add(wait)
        });

        tokio::select! {
            _ = cancel.cancelled() => break,
            _ = async {
                match next_deadline {
                    Some(dl) => tokio::time::sleep_until(dl).await,
                    None => std::future::pending::<()>().await,
                }
            } => {
                if !is_fenced_primary() {
                    let eng = Arc::clone(&engine);
                    let _ = tokio::task::spawn_blocking(move || eng.cancel_all_timers()).await;
                    continue;
                }
                let now = unix_now_secs() as i64;
                let eng = Arc::clone(&engine);
                let actions = tokio::task::spawn_blocking(move || eng.poll_due(now))
                    .await
                    .unwrap_or_default();
                if is_fenced_primary() {
                    for (gid, act) in actions {
                        tracing::info!(graph_id = %gid, method = ?act.get("method"), "executing delayed/duration automation RPC");
                        if let Ok(bytes) = serde_json::to_vec(&act) {
                            bus.publish("local/appMsg/rpcReq", bytes);
                        }
                    }
                }
            }
            Some(msg) = role_rx.recv() => {
                let should_cancel = match role_fence {
                    Some((ref rs, ep)) => rs.get() != crate::secondary::ROLE_PRIMARY || rs.epoch() != ep,
                    None => serde_json::from_slice::<Value>(&msg.payload)
                        .ok()
                        .is_some_and(|v| v.get("role").and_then(|r| r.as_u64()) != Some(crate::secondary::ROLE_PRIMARY as u64)),
                };
                if should_cancel {
                    let eng = Arc::clone(&engine);
                    let _ = tokio::task::spawn_blocking(move || eng.cancel_all_timers()).await;
                }
            }
            Some(_) = reload_rx.recv() => {
                // Bulk edits (Geek UI backup restore deletes and re-saves every rule) send a burst
                // of reload events; coalesce them into one reload.
                coalesce_reload_burst(&mut reload_rx).await;
                reload_automation_graphs(&engine, &rule_dirs).await;
            }
            Some(msg) = iot_rx.recv() => {
                if !is_fenced_primary() {
                    continue;
                }
                if let Ok(v) = serde_json::from_slice::<Value>(&msg.payload) {
                    if let Some((did, siid, piid, val)) = iot_property_report(&v) {
                        let now = unix_now_secs() as i64;
                        let eng = Arc::clone(&engine);
                        let actions = tokio::task::spawn_blocking(move || eng.on_property_change(&did, siid, piid, &val, now))
                            .await
                            .unwrap_or_default();
                        if is_fenced_primary() {
                            for (gid, act) in actions {
                                tracing::info!(graph_id = %gid, method = ?act.get("method"), "executing automation RPC");
                                if let Ok(bytes) = serde_json::to_vec(&act) {
                                    bus.publish("local/appMsg/rpcReq", bytes);
                                }
                            }
                        }
                    }
                }
            }
            Some((req, reply)) = rpc_exec.recv() => {
                if !is_fenced_primary() {
                    let _ = reply.send(br#"{"code":-1,"error":"stale primary role"}"#.to_vec());
                    continue;
                }
                let now = unix_now_secs() as i64;
                if let Ok(v) = serde_json::from_slice::<Value>(&req) {
                    if let Some(sig) = v.get("signature").and_then(|x| x.as_str()).map(str::to_string) {
                        let eng = Arc::clone(&engine);
                        let actions = tokio::task::spawn_blocking(move || eng.on_hyperlink(&sig, now))
                            .await
                            .unwrap_or_default();
                        if is_fenced_primary() {
                            for (_, act) in actions {
                                if let Ok(bytes) = serde_json::to_vec(&act) {
                                    bus.publish("local/appMsg/rpcReq", bytes);
                                }
                            }
                        }
                    }
                }
                let _ = reply.send(br#"{"code":0}"#.to_vec());
            }
        }
    }
    let eng = Arc::clone(&engine);
    let _ = tokio::task::spawn_blocking(move || eng.cancel_all_timers()).await;
    bus.unregister_rpc("local/automation/execMijiaActionGroup");
    Ok(())
}

/// `(did, siid, piid, value)` of a `notify/iot` property report. Spec-native BLE messages
/// (`type: "property"`) are reports like any other and match DAG rules by their real ids; event
/// messages (`eiid`, `arguments`) have no `piid` or `value` and are not DAG triggers.
fn iot_property_report(v: &Value) -> Option<(String, u64, u64, Value)> {
    Some((
        v.get("did").and_then(|x| x.as_str())?.to_string(),
        v.get("siid").and_then(|x| x.as_u64())?,
        v.get("piid").and_then(|x| x.as_u64())?,
        v.get("value").cloned()?,
    ))
}

fn take_drop_delta(counter: &std::sync::atomic::AtomicU64, last: &mut u64) -> u64 {
    let cur = counter.load(std::sync::atomic::Ordering::Relaxed);
    let delta = cur.saturating_sub(*last);
    *last = cur;
    delta
}

fn should_warn_iot_lag(
    delta: u64,
    last_warn: &mut Option<std::time::Instant>,
    pending: &mut u64,
    now: std::time::Instant,
) -> Option<u64> {
    if delta == 0 {
        return None;
    }
    *pending = pending.saturating_add(delta);
    if last_warn.is_none_or(|t| now.saturating_duration_since(t) >= Duration::from_secs(5)) {
        *last_warn = Some(now);
        return Some(std::mem::take(pending));
    }
    None
}

async fn coalesce_reload_burst(rx: &mut tokio::sync::mpsc::Receiver<crate::bus::BusMessage>) {
    tokio::time::sleep(RELOAD_DEBOUNCE).await;
    while rx.try_recv().is_ok() {}
}

async fn reload_automation_graphs(engine: &Arc<AutomationEngine>, dirs: &[std::path::PathBuf]) {
    let (eng, dirs) = (Arc::clone(engine), dirs.to_vec());
    match tokio::task::spawn_blocking(move || {
        let refs: Vec<&Path> = dirs.iter().map(std::path::PathBuf::as_path).collect();
        eng.reload_from_dirs(&refs)
    })
    .await
    {
        Ok(Ok(cnt)) => tracing::info!(graph_count = cnt, "reloaded automation graphs"),
        Ok(Err(e)) => tracing::warn!(error = %e, "automation reload rejected"),
        Err(e) => tracing::warn!(error = %e, "automation reload task panicked"),
    }
}

#[cfg(test)]
mod tests;
