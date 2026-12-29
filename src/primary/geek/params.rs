//! ParameterManager (spec §5.2): parameter id → graph id → node ids, in insertion order.

/// Node ids of one graph listening to a parameter.
type GraphListeners = Vec<(String, Vec<String>)>;

/// Listener table.
#[derive(Debug, Default)]
pub struct ParameterManager {
    params: Vec<(String, GraphListeners)>,
}

impl ParameterManager {
    /// `addListener(param, graphId, nodeId)`.
    pub fn add_listener(&mut self, param: &str, graph: &str, node: &str) {
        let pi = match self.params.iter().position(|(p, _)| p == param) {
            Some(i) => i,
            None => {
                self.params.push((param.to_string(), Vec::new()));
                self.params.len() - 1
            }
        };
        let graphs = &mut self.params[pi].1;
        let gi = match graphs.iter().position(|(g, _)| g == graph) {
            Some(i) => i,
            None => {
                graphs.push((graph.to_string(), Vec::new()));
                graphs.len() - 1
            }
        };
        let nodes = &mut graphs[gi].1;
        if !nodes.iter().any(|n| n == node) {
            nodes.push(node.to_string());
        }
    }

    /// `deleteListener(graphId)`: drop a graph's listeners; empty parameters disappear.
    pub fn delete_listener(&mut self, graph: &str) {
        for (_, graphs) in self.params.iter_mut() {
            graphs.retain(|(g, _)| g != graph);
        }
        self.params.retain(|(_, g)| !g.is_empty());
    }

    /// `(graphId, nodeId)` listeners of `param`, in delivery order.
    pub fn listeners(&self, param: &str) -> Vec<(String, String)> {
        self.params
            .iter()
            .find(|(p, _)| p == param)
            .map(|(_, graphs)| {
                graphs
                    .iter()
                    .flat_map(|(g, nodes)| nodes.iter().map(move |n| (g.clone(), n.clone())))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Whether anyone listens to `param`.
    pub fn has(&self, param: &str) -> bool {
        self.params.iter().any(|(p, _)| p == param)
    }

    /// Number of distinct parameters.
    pub fn len(&self) -> usize {
        self.params.len()
    }

    /// No parameters registered.
    pub fn is_empty(&self) -> bool {
        self.params.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn add_delete_order() {
        let mut p = ParameterManager::default();
        p.add_listener("d-2-1", "g1", "a");
        p.add_listener("d-2-1", "g2", "b");
        p.add_listener("d-2-1", "g1", "c");
        p.add_listener("d-2-1", "g1", "a");
        assert_eq!(
            p.listeners("d-2-1"),
            vec![("g1".into(), "a".into()), ("g1".into(), "c".into()), ("g2".into(), "b".into())]
        );
        p.delete_listener("g1");
        assert_eq!(p.listeners("d-2-1"), vec![("g2".into(), "b".into())]);
        p.delete_listener("g2");
        assert!(!p.has("d-2-1"));
        assert!(p.is_empty());
    }
}
