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

mod part_1;
#[allow(unused_imports)]
use self::part_1::parse_wait_secs;
pub use self::part_1::eval_number_logic;
pub use self::part_1::eval_in_time_range;
pub use self::part_1::run_automation_daemon;
pub(crate) use self::part_1::run_automation_daemon_fenced;

#[cfg(test)]
mod tests;
