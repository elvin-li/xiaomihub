//! A running graph: its nodes in array order plus an id index.
//!
//! Construction order follows the official `Graph` constructor: create every node, then
//! `loadBackup` for every node, then `init` every node, all in array order. The engine drives
//! those phases (see `Engine::add_graph`) because they produce effects.

use super::node::Node;
use super::nodes;
use serde_json::{Map, Value};
use std::collections::HashMap;

/// Per-node backup rows of one graph (`nodeId -> key -> value`).
pub type GraphBackup = HashMap<String, Map<String, Value>>;

/// Live graph.
pub struct Graph {
    /// Graph id.
    pub id: String,
    /// Instance generation (distinguishes a re-added graph from the one it replaced).
    pub gen: u64,
    /// Nodes in array order (a duplicate id replaces the earlier node in place, like a JS `Map`).
    pub nodes: Vec<Box<dyn Node>>,
    index: HashMap<String, usize>,
}

impl Graph {
    /// Create all nodes of `content` (`{id, nodes}`). Nothing is initialised yet.
    pub fn build(content: &Value, gen: u64) -> Result<Graph, String> {
        let id = match content.get("id") {
            Some(Value::String(s)) => s.clone(),
            other => super::js::to_js_string(other),
        };
        let list = content
            .get("nodes")
            .and_then(Value::as_array)
            .ok_or_else(|| "t.nodes.forEach is not a function".to_string())?;
        let mut built = Vec::with_capacity(list.len());
        for t in list {
            built.push(nodes::create_node(t)?);
        }
        Ok(Graph::from_nodes(&id, gen, built))
    }

    /// Graph from already built nodes (tests and embedders with custom node types).
    pub fn from_nodes(id: &str, gen: u64, list: Vec<Box<dyn Node>>) -> Graph {
        let mut g = Graph { id: id.to_string(), gen, nodes: Vec::with_capacity(list.len()), index: HashMap::new() };
        for node in list {
            let nid = node.base().id.clone();
            match g.index.get(&nid) {
                Some(&i) => g.nodes[i] = node,
                None => {
                    g.index.insert(nid, g.nodes.len());
                    g.nodes.push(node);
                }
            }
        }
        g
    }

    /// Position of node `id` in array order.
    pub fn node_index(&self, id: &str) -> Option<usize> {
        self.index.get(id).copied()
    }

    /// Node by id.
    pub fn node(&self, id: &str) -> Option<&dyn Node> {
        self.node_index(id).map(|i| &*self.nodes[i])
    }

    /// Node ids in array order.
    pub fn node_ids(&self) -> Vec<String> {
        self.nodes.iter().map(|n| n.base().id.clone()).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn nop(id: &str) -> Value {
        json!({"id":id,"type":"nop","props":{},"inputs":{},"outputs":{},"cfg":{"version":1}})
    }

    #[test]
    fn builds_in_order_and_dedups() {
        let g = Graph::build(&json!({"id":"g","nodes":[nop("a"),nop("b"),nop("a")]}), 1).unwrap();
        assert_eq!(g.node_ids(), vec!["a", "b"]);
        assert_eq!(g.node_index("b"), Some(1));
        assert!(g.node("zz").is_none());
        assert_eq!(Graph::build(&json!({"id":"g"}), 1).err().as_deref(), Some("t.nodes.forEach is not a function"));
        let bad = json!({"id":"g","nodes":[{"id":"a","type":"counter","props":{"n":0},"inputs":{},"outputs":{},"cfg":{"version":1}}]});
        assert_eq!(Graph::build(&bad, 1).err().as_deref(), Some("Invalid n"));
    }
}
