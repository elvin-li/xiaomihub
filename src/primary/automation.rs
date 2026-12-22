//! Native 11-node reactive DAG automation engine decoding Xiaomi `.jsonz` graphs
//! (`u32_le uncompressed_len || raw DEFLATE JSON`) from `cloudGraphs/` and `autoLocal/graphs/`.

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

#[derive(Debug, Default)]
pub struct GraphLoadReport {
    pub graphs: Vec<AutomationGraph>,
    pub error_count: usize,
    pub errors: Vec<String>,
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
        if !p.is_file() {
            continue;
        }
        let ext = p.extension().and_then(|s| s.to_str()).unwrap_or("");
        if !matches!(ext, "jsonz" | "json") {
            continue;
        }
        let res: Result<AutomationGraph> = (|| {
            let raw = std::fs::read(&p)?;
            let plain = if ext == "jsonz" {
                decode_jsonz(&raw)?
            } else {
                if raw.len() > MAX_JSONZ_BYTES {
                    bail!("json rule exceeds 4 MiB guard");
                }
                raw
            };
            Ok(serde_json::from_slice::<AutomationGraph>(&plain)?)
        })();
        match res {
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

const MAX_PROPAGATE_DEPTH: usize = 64;
const MAX_PENDING_TIMERS: usize = 4096;
const MAX_BOOL_GRAPHS: usize = 1024;
const MAX_BOOL_PORTS_PER_GRAPH: usize = 256;
const MAX_ACTIONS_PER_EVAL: usize = 1024;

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

type PropTriggerMap = HashMap<String, HashMap<(u64, u64), Vec<(String, Vec<CompiledEdge>)>>>;

struct AutomationSnapshot {
    graphs_by_id: HashMap<String, IndexedGraph>,
    by_prop: PropTriggerMap,
    by_hyperlink: HashMap<String, Vec<(String, Vec<CompiledEdge>)>>,
}

impl AutomationSnapshot {
    fn from_graphs(graphs: Vec<AutomationGraph>) -> Self {
        let mut graphs_by_id = HashMap::with_capacity(graphs.len());
        let mut by_prop: PropTriggerMap = HashMap::new();
        let mut by_hyperlink: HashMap<String, Vec<(String, Vec<CompiledEdge>)>> = HashMap::new();

        for g in graphs {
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

/// Stateful runtime evaluating Xiaomi's 11-node automation graphs against live property/event updates.
pub struct AutomationEngine {
    snapshot: RwLock<Arc<AutomationSnapshot>>,
    pub bool_states: RwLock<HashMap<String, HashMap<String, bool>>>,
    pending_timers: RwLock<Vec<PendingTimer>>,
    store: Option<Arc<HubStore>>,
    timer_seq: std::sync::atomic::AtomicU64,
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
        *self.snapshot.write().unwrap_or_else(|e| e.into_inner()) = new_snap;
        self.bool_states.write().unwrap_or_else(|e| e.into_inner()).clear();
        Ok(n)
    }

    /// Evaluate all armed timers whose deadline `fire_at <= now_unix_secs` and return triggered RPC payloads.
    pub fn poll_due(&self, now_unix_secs: i64) -> Vec<(String, Value)> {
        let due: Vec<PendingTimer> = {
            let mut timers = self.pending_timers.write().unwrap_or_else(|e| e.into_inner());
            if timers.is_empty() {
                return Vec::new();
            }
            let mut ready = Vec::new();
            let mut rest = Vec::new();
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
        if due.is_empty() {
            return Vec::new();
        }
        if let Some(ref st) = self.store {
            let fired_keys: Vec<String> = due.iter().map(|t| t.timer_key.clone()).collect();
            let _ = st.delete_automation_timers(&fired_keys);
        }
        let snap = Arc::clone(&self.snapshot.read().unwrap_or_else(|e| e.into_inner()));
        let mut actions = Vec::new();
        for t in due {
            if let Some(ig) = snap.graphs_by_id.get(&t.graph_id) {
                for edge in &t.out_edges {
                    self.propagate(ig, edge, t.val.clone(), now_unix_secs, &mut actions, 0);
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
        for (gid, edges) in targets {
            if let Some(ig) = snap.graphs_by_id.get(gid) {
                for edge in edges {
                    self.propagate(ig, edge, value.clone(), now_unix_secs, &mut actions, 0);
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
        for (gid, edges) in targets {
            if let Some(ig) = snap.graphs_by_id.get(gid) {
                for edge in edges {
                    self.propagate(ig, edge, Value::Bool(true), now_unix_secs, &mut actions, 0);
                }
            }
        }
        actions
    }

    fn propagate(
        &self,
        ig: &IndexedGraph,
        edge: &CompiledEdge,
        val: Value,
        now_unix_secs: i64,
        actions: &mut Vec<(String, Value)>,
        depth: usize,
    ) {
        if depth >= MAX_PROPAGATE_DEPTH {
            tracing::warn!(graph_id = %ig.id, edge = %edge.port_key, "automation DAG recursion depth guard triggered");
            return;
        }
        let Some(node_idx) = edge.target_idx else {
            return;
        };
        let cn = &ig.nodes[node_idx];
        let node = &cn.raw;
        let graph_id = ig.id.as_str();

        match node.kind.as_str() {
            "legacyNumberLogic" => {
                let matched = eval_number_logic(&node.props, &val);
                self.set_port_bool(graph_id, &edge.state_key, matched);
                if matched {
                    for next_e in &cn.next_edges {
                        self.propagate(ig, next_e, Value::Bool(true), now_unix_secs, actions, depth + 1);
                    }
                }
            }
            "logicAnd" | "logicOr" => {
                self.set_port_bool(graph_id, &edge.port_key, val.as_bool().unwrap_or(false));
                let res = self.eval_logic_gate(ig, cn, now_unix_secs);
                for next_e in &cn.output_edges {
                    self.propagate(ig, next_e, Value::Bool(res), now_unix_secs, actions, depth + 1);
                }
            }
            "condition" => {
                if edge.target_port == "condition" {
                    self.set_port_bool(graph_id, &edge.cond_key, val.as_bool().unwrap_or(false));
                    return;
                }
                let default_cond = !ig.wired_conds.contains(node.id.as_str());
                let cond_met = self
                    .get_port_bool(graph_id, &edge.cond_key)
                    .unwrap_or(default_cond);
                if cond_met {
                    for next_e in &cn.met_edges {
                        self.propagate(ig, next_e, val.clone(), now_unix_secs, actions, depth + 1);
                    }
                }
            }
            "duration" => {
                let active = val.as_bool().unwrap_or_else(|| val.as_i64().unwrap_or(0) != 0);
                if !active {
                    let mut timers = self.pending_timers.write().unwrap_or_else(|e| e.into_inner());
                    let mut removed = Vec::new();
                    timers.retain(|t| {
                        let drop_it = t.graph_id == graph_id && t.node_id == node.id && t.kind == "duration";
                        if drop_it {
                            removed.push(t.timer_key.clone());
                        }
                        !drop_it
                    });
                    if let Some(ref st) = self.store {
                        if !removed.is_empty() {
                            let _ = st.delete_automation_timers(&removed);
                        }
                    }
                    return;
                }
                let wait_s = cn.wait_secs;
                if wait_s <= 0 {
                    for next_e in &cn.next_edges {
                        self.propagate(ig, next_e, val.clone(), now_unix_secs, actions, depth + 1);
                    }
                } else if !cn.next_edges.is_empty() {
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
                            if let Some(ref st) = self.store {
                                if let Ok(raw) = serde_json::to_string(&entry) {
                                    let _ = st.upsert_automation_timer(&tkey, entry.fire_at, &raw);
                                }
                            }
                            timers.push(entry);
                        }
                    }
                }
            }
            "delay" => {
                let wait_s = cn.wait_secs;
                if wait_s <= 0 {
                    for next_e in &cn.next_edges {
                        self.propagate(ig, next_e, val.clone(), now_unix_secs, actions, depth + 1);
                    }
                } else if !cn.next_edges.is_empty() {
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
                        if let Some(ref st) = self.store {
                            if let Ok(raw) = serde_json::to_string(&entry) {
                                let _ = st.upsert_automation_timer(&tkey, entry.fire_at, &raw);
                            }
                        }
                        timers.push(entry);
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
                        found = eval_in_time_range(&ig.nodes[uidx].raw.props, now_unix_secs);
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
            return n.max(0);
        }
        if let Some(f) = props.get(k).and_then(|v| v.as_f64()) {
            if f.is_finite() && f > 0.0 {
                return f.ceil().clamp(0.0, i64::MAX as f64) as i64;
            }
            return 0;
        }
    }
    for k in ["ms", "milliseconds"] {
        if let Some(ms) = props.get(k).and_then(|v| v.as_i64()) {
            return if ms <= 0 { 0 } else { ms.saturating_add(999) / 1000 };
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
    let cloud_dir = store.data_dir.join("share/custom/automation/cloudGraphs");
    let local_dir = store.data_dir.join("share/custom/autoLocal/graphs");
    let (cd_init, ld_init) = (cloud_dir.clone(), local_dir.clone());
    let graphs = tokio::task::spawn_blocking(move || {
        let mut g = load_graphs_from_dir(&cd_init);
        g.extend(load_graphs_from_dir(&ld_init));
        g
    })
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

    let mut iot_rx = bus.subscribe("local/appMsg/notify/iot/#");
    let mut role_rx = bus.subscribe("local/central/selfRoleChange");
    let mut reload_rx = bus.subscribe("local/automation/reload");
    let mut rpc_exec = bus.register_rpc("local/automation/execMijiaActionGroup");

    loop {
        let next_deadline = engine.next_deadline_unix_secs().map(|fire_at| {
            let now_dur = Duration::from_secs(unix_now_secs());
            let target_dur = Duration::from_secs(u64::try_from(fire_at).unwrap_or(0));
            let wait = target_dur.saturating_sub(now_dur).max(Duration::from_millis(5));
            tokio::time::Instant::now() + wait
        });

        tokio::select! {
            _ = cancel.cancelled() => break,
            _ = async {
                match next_deadline {
                    Some(dl) => tokio::time::sleep_until(dl).await,
                    None => std::future::pending::<()>().await,
                }
            } => {
                let now = unix_now_secs() as i64;
                for (gid, act) in engine.poll_due(now) {
                    tracing::info!(graph_id = %gid, method = ?act.get("method"), "executing delayed/duration automation RPC");
                    if let Ok(bytes) = serde_json::to_vec(&act) {
                        bus.publish("local/appMsg/rpcReq", bytes);
                    }
                }
            }
            Some(msg) = role_rx.recv() => {
                if let Ok(v) = serde_json::from_slice::<Value>(&msg.payload) {
                    if v.get("role").and_then(|r| r.as_u64()) != Some(1) {
                        engine.cancel_all_timers();
                    }
                }
            }
            Some(_) = reload_rx.recv() => {
                let eng = Arc::clone(&engine);
                let cd = cloud_dir.clone();
                let ld = local_dir.clone();
                match tokio::task::spawn_blocking(move || eng.reload_from_dirs(&[&cd, &ld])).await {
                    Ok(Ok(cnt)) => tracing::info!(graph_count = cnt, "reloaded automation graphs"),
                    Ok(Err(e)) => tracing::warn!(error = %e, "automation reload rejected"),
                    Err(e) => tracing::warn!(error = %e, "automation reload task panicked"),
                }
            }
            Some(msg) = iot_rx.recv() => {
                if let Ok(v) = serde_json::from_slice::<Value>(&msg.payload) {
                    if let (Some(did), Some(siid), Some(piid), Some(val)) = (
                        v.get("did").and_then(|x| x.as_str()),
                        v.get("siid").and_then(|x| x.as_u64()),
                        v.get("piid").and_then(|x| x.as_u64()),
                        v.get("value"),
                    ) {
                        let now = unix_now_secs() as i64;
                        let actions = engine.on_property_change(did, siid, piid, val, now);
                        for (gid, act) in actions {
                            tracing::info!(graph_id = %gid, method = ?act.get("method"), "executing automation RPC");
                            if let Ok(bytes) = serde_json::to_vec(&act) {
                                bus.publish("local/appMsg/rpcReq", bytes);
                            }
                        }
                    }
                }
            }
            Some((req, reply)) = rpc_exec.recv() => {
                let now = unix_now_secs() as i64;
                if let Ok(v) = serde_json::from_slice::<Value>(&req) {
                    if let Some(sig) = v.get("signature").and_then(|x| x.as_str()) {
                        for (_, act) in engine.on_hyperlink(sig, now) {
                            if let Ok(bytes) = serde_json::to_vec(&act) {
                                bus.publish("local/appMsg/rpcReq", bytes);
                            }
                        }
                    }
                }
                let _ = reply.send(br#"{"code":0}"#.to_vec());
            }
        }
    }
    engine.cancel_all_timers();
    bus.unregister_rpc("local/automation/execMijiaActionGroup");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{write::DeflateEncoder, Compression};
    use serde_json::json;
    use std::io::Write;

    #[test]
    fn jsonz_decode_and_11node_dag_evaluation() {
        let raw_json = br#"{"id":"g1","nodes":[
            {"id":"4","type":"property","props":{"did":"1001","siid":2,"piid":1},"outputs":{"output":["5.input"]}},
            {"id":"5","type":"legacyNumberLogic","props":{"operator":"bool","v1":true},"outputs":{"next":["d.trigger"]}},
            {"id":"d","type":"condition","outputs":{"met":["0.trigger"]}},
            {"id":"0","type":"legacyRPC","props":{"method":"set_properties","did":"1002","params":[{"did":"1002","siid":2,"piid":1,"value":true}]}}
        ]}"#;
        let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
        enc.write_all(raw_json).unwrap();
        let defl = enc.finish().unwrap();
        let mut wire = (raw_json.len() as u32).to_le_bytes().to_vec();
        wire.extend_from_slice(&defl);

        let dec = decode_jsonz(&wire).unwrap();
        let g: AutomationGraph = serde_json::from_slice(&dec).unwrap();
        let engine = AutomationEngine::new(vec![g]);
        let acts = engine.on_property_change("1001", 2, 1, &Value::Bool(true), 1700000000);
        assert_eq!(acts.len(), 1);
        assert_eq!(acts[0].1.get("did").and_then(|v| v.as_str()), Some("1002"));
    }

    #[test]
    fn jsonz_decode_handles_0x5b_0x7b_lengths_and_rejects_bomb() {
        // Test lengths whose LE byte[0] is '[' (91, 347) or '{' (123, 379) plus neighbors.
        for len in [90usize, 91, 92, 123, 124, 347, 379] {
            let mut s = "{\"k\":\"".to_string();
            while s.len() + 2 < len {
                s.push('x');
            }
            s.push_str("\"}");
            assert_eq!(s.len(), len);
            assert!(
                (len & 0xff) != b'{' as usize && (len & 0xff) != b'[' as usize
                    || (s.len() as u32).to_le_bytes()[0] == b'['
                    || (s.len() as u32).to_le_bytes()[0] == b'{'
            );
            let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
            enc.write_all(s.as_bytes()).unwrap();
            let defl = enc.finish().unwrap();
            let mut wire = (s.len() as u32).to_le_bytes().to_vec();
            wire.extend_from_slice(&defl);
            let dec = decode_jsonz(&wire).unwrap();
            assert_eq!(dec, s.as_bytes());
        }

        // Bomb: claims 100 bytes in 4-byte LE header, actually decompresses > 4 MiB.
        let big = vec![b'A'; MAX_JSONZ_BYTES + 128];
        let mut enc = DeflateEncoder::new(Vec::new(), Compression::fast());
        enc.write_all(&big).unwrap();
        let defl = enc.finish().unwrap();
        let mut bomb = 100u32.to_le_bytes().to_vec();
        bomb.extend_from_slice(&defl);
        assert!(decode_jsonz(&bomb).is_err());
    }

    #[test]
    fn timed_automation_delay_duration_cancel_condition_and_reload() {
        let g: AutomationGraph = serde_json::from_value(json!({
            "id": "g_timed",
            "nodes": [
                {"id": "p1", "type": "property", "props": {"did": "d1", "siid": 2, "piid": 1}, "outputs": {"output": ["dly.in", "cond.trigger"]}},
                {"id": "p_dur", "type": "property", "props": {"did": "d_dur", "siid": 2, "piid": 1}, "outputs": {"output": ["dur.in"]}},
                {"id": "p_cond", "type": "property", "props": {"did": "d2", "siid": 2, "piid": 1}, "outputs": {"output": ["cond.condition"]}},
                {"id": "dly", "type": "delay", "props": {"delay": 60}, "outputs": {"next": ["rpc_dly.in"]}},
                {"id": "dur", "type": "duration", "props": {"duration": 60}, "outputs": {"next": ["rpc_dur.in"]}},
                {"id": "cond", "type": "condition", "outputs": {"met": ["rpc_cond.in"]}},
                {"id": "rpc_dly", "type": "legacyRPC", "props": {"method": "dly_fire"}},
                {"id": "rpc_dur", "type": "legacyRPC", "props": {"method": "dur_fire"}},
                {"id": "rpc_cond", "type": "legacyRPC", "props": {"method": "cond_fire"}}
            ]
        }))
        .unwrap();

        let eng = AutomationEngine::new(vec![g]);
        // At t=0: wired condition unset -> cond_fire must NOT trigger; delay & duration must NOT fire immediately.
        assert!(eng.on_property_change("d1", 2, 1, &Value::Bool(true), 1000).is_empty());
        assert!(eng.on_property_change("d_dur", 2, 1, &Value::Bool(true), 1000).is_empty());
        assert!(eng.poll_due(1059).is_empty());

        let due60 = eng.poll_due(1060);
        assert_eq!(due60.len(), 2);

        // False before deadline resets duration timer cleanly -> 0 actions at t=2060.
        assert!(eng.on_property_change("d_dur", 2, 1, &Value::Bool(true), 2000).is_empty());
        assert!(eng.on_property_change("d_dur", 2, 1, &Value::Bool(false), 2030).is_empty());
        assert_eq!(eng.pending_timer_count(), 0);
        assert!(eng.poll_due(2060).is_empty());

        // Repeated true does not extend deadline beyond original t+60.
        assert!(eng.on_property_change("d_dur", 2, 1, &Value::Bool(true), 2100).is_empty());
        assert!(eng.on_property_change("d_dur", 2, 1, &Value::Bool(true), 2120).is_empty());
        assert!(eng.poll_due(2159).is_empty());
        let dur_due = eng.poll_due(2160);
        assert_eq!(dur_due.len(), 1);
        assert_eq!(dur_due[0].1["method"], "dur_fire");

        // Cancel clears armed timers cleanly (e.g., on role abdication).
        assert!(eng.on_property_change("d1", 2, 1, &Value::Bool(true), 2200).is_empty());
        assert_eq!(eng.pending_timer_count(), 1);
        eng.cancel_all_timers();
        assert!(eng.poll_due(2300).is_empty());

        // Set wired condition true -> cond_fire triggers on next trigger.
        assert!(eng.on_property_change("d2", 2, 1, &Value::Bool(true), 3000).is_empty());
        let after_cond = eng.on_property_change("d1", 2, 1, &Value::Bool(true), 3001);
        assert_eq!(after_cond.len(), 1);
        assert_eq!(after_cond[0].1["method"], "cond_fire");
        eng.cancel_all_timers();

        // Reload failure must preserve previously loaded valid rules.
        let dir = std::env::temp_dir().join(format!("xh_auto_reload_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("broken.jsonz"), b"not-valid-deflate").unwrap();
        assert!(eng.reload_from_dirs(&[dir.as_path()]).is_err());
        assert_eq!(eng.graph_count(), 1);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn automation_indexed_snapshot_fast_unrelated_event_and_reload() {
        let mut graphs = Vec::new();
        for i in 0..1000usize {
            graphs.push(
                serde_json::from_value::<AutomationGraph>(json!({
                    "id": format!("g_{i}"),
                    "nodes": [
                        {"id": "p", "type": "property", "props": {"did": format!("dev_{i}"), "siid": 2, "piid": 1}, "outputs": {"output": ["r.in"]}},
                        {"id": "r", "type": "legacyRPC", "props": {"method": format!("m_{i}")}}
                    ]
                }))
                .unwrap(),
            );
        }
        let eng = AutomationEngine::new(graphs);
        assert_eq!(eng.graph_count(), 1000);

        let unrelated = eng.on_property_change("unmatched_did", 2, 1, &Value::Bool(true), 100);
        assert!(unrelated.is_empty());

        let matched = eng.on_property_change("dev_777", 2, 1, &Value::Bool(true), 100);
        assert_eq!(matched.len(), 1);
        assert_eq!(matched[0].1["method"], "m_777");
    }

    #[test]
    fn automation_recursion_guard_and_next_deadline() {
        let g: AutomationGraph = serde_json::from_value(json!({
            "id": "g_cycle",
            "nodes": [
                {"id": "p", "type": "property", "props": {"did": "d1", "siid": 2, "piid": 1}, "outputs": {"output": ["c1.in", "dly.in"]}},
                {"id": "c1", "type": "condition", "outputs": {"met": ["c2.in"]}},
                {"id": "c2", "type": "condition", "outputs": {"met": ["c1.in"]}},
                {"id": "dly", "type": "delay", "props": {"delay": 45}, "outputs": {"next": ["rpc.in"]}},
                {"id": "rpc", "type": "legacyRPC", "props": {"method": "done"}}
            ]
        }))
        .unwrap();
        let eng = AutomationEngine::new(vec![g]);
        assert_eq!(eng.next_deadline_unix_secs(), None);
        let acts = eng.on_property_change("d1", 2, 1, &Value::Bool(true), 5000);
        assert!(acts.is_empty());
        assert_eq!(eng.next_deadline_unix_secs(), Some(5045));
        assert!(eng.poll_due(5044).is_empty());
        let due = eng.poll_due(5045);
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].1["method"], "done");
        assert_eq!(eng.next_deadline_unix_secs(), None);
    }

    #[test]
    fn number_logic_none_eq_is_false_and_pending_timers_capped() {
        assert!(!eval_number_logic(&json!({"operator": "eq"}), &Value::Null));
        assert!(!eval_number_logic(&json!({"operator": "eq", "v1": 5}), &Value::Null));
        assert!(!eval_number_logic(&json!({"operator": "ne"}), &Value::Null));
        assert!(eval_number_logic(&json!({"operator": "eq", "v1": 5}), &json!(5)));

        let g: AutomationGraph = serde_json::from_value(json!({
            "id": "g_cap",
            "nodes": [
                {"id": "p", "type": "property", "props": {"did": "d1", "siid": 2, "piid": 1}, "outputs": {"output": ["dly.in"]}},
                {"id": "dly", "type": "delay", "props": {"delay": 60}, "outputs": {"next": ["rpc.in"]}},
                {"id": "rpc", "type": "legacyRPC", "props": {"method": "noop"}}
            ]
        }))
        .unwrap();
        let eng = AutomationEngine::new(vec![g]);
        for _ in 0..(MAX_PENDING_TIMERS + 50) {
            let _ = eng.on_property_change("d1", 2, 1, &Value::Bool(true), 100);
        }
        assert_eq!(eng.pending_timer_count(), MAX_PENDING_TIMERS);
    }

    #[test]
    fn time_range_and_wait_secs_saturate_on_extreme_integers() {
        assert_eq!(parse_wait_secs(&json!({"ms": i64::MAX})), i64::MAX / 1000);
        let extreme = json!({
            "offset": i64::MAX,
            "start": {"h": i64::MAX, "m": i64::MAX, "s": i64::MAX},
            "end": {"h": i64::MIN, "m": 0, "s": 0}
        });
        let _ = eval_in_time_range(&extreme, i64::MAX);
        let _ = eval_in_time_range(&extreme, i64::MIN);
    }

    #[test]
    fn sqlite_persisted_timers_survive_engine_restart_and_hot_reload() {
        let root = std::env::temp_dir().join(format!("xh_auto_persist_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let store = Arc::new(HubStore::open(&root).unwrap());
        let graph_val = json!({
            "id": "g_persist",
            "nodes": [
                {"id": "p", "type": "property", "props": {"did": "d1", "siid": 2, "piid": 1}, "outputs": {"output": ["dly.in"]}},
                {"id": "dly", "type": "delay", "props": {"delay": 90}, "outputs": {"next": ["rpc.in"]}},
                {"id": "rpc", "type": "legacyRPC", "props": {"method": "persisted_fire"}}
            ]
        });
        let g1: AutomationGraph = serde_json::from_value(graph_val.clone()).unwrap();
        let eng1 = AutomationEngine::with_store(vec![g1], Arc::clone(&store));
        assert!(eng1.on_property_change("d1", 2, 1, &Value::Bool(true), 10_000).is_empty());
        assert_eq!(eng1.pending_timer_count(), 1);
        drop(eng1);

        // Simulate process restart: new AutomationEngine restores in-flight timer from SQLite
        let g2: AutomationGraph = serde_json::from_value(graph_val.clone()).unwrap();
        let eng2 = AutomationEngine::with_store(vec![g2], Arc::clone(&store));
        assert_eq!(eng2.pending_timer_count(), 1);
        assert_eq!(eng2.next_deadline_unix_secs(), Some(10_090));

        // Hot-reload with same graph preserves active timer instead of wiping it
        let g_dir = root.join("graphs");
        std::fs::create_dir_all(&g_dir).unwrap();
        std::fs::write(g_dir.join("g_persist.json"), serde_json::to_vec(&graph_val).unwrap()).unwrap();
        assert_eq!(eng2.reload_from_dirs(&[g_dir.as_path()]).unwrap(), 1);
        assert_eq!(eng2.pending_timer_count(), 1);

        let due = eng2.poll_due(10_090);
        assert_eq!(due.len(), 1);
        assert_eq!(due[0].1["method"], "persisted_fire");
        assert!(store.load_automation_timers().unwrap().is_empty());
        let _ = std::fs::remove_dir_all(&root);
    }
}
