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

    /// `(did, siid, piid)` of every device property somebody listens to (events and variables
    /// are left out).
    pub fn property_keys(&self) -> Vec<(String, u32, u32)> {
        self.params.iter().filter_map(|(p, _)| parse_property_id(p)).collect()
    }

    /// Devices with at least one listened property or event (the LAN subscriber's work list).
    pub fn device_ids(&self) -> Vec<String> {
        let mut out: Vec<String> = self
            .params
            .iter()
            .filter_map(|(p, _)| {
                let core = p.strip_suffix("-e").unwrap_or(p);
                let mut it = core.rsplitn(3, '-');
                it.next()?.parse::<u32>().ok()?;
                it.next()?.parse::<u32>().ok()?;
                it.next().filter(|d| !d.is_empty()).map(str::to_string)
            })
            .collect();
        out.sort();
        out.dedup();
        out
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

/// `(did, siid, piid)` of a `<did>-<siid>-<piid>` property parameter id.
fn parse_property_id(id: &str) -> Option<(String, u32, u32)> {
    let mut it = id.rsplitn(3, '-');
    let piid = it.next()?.parse().ok()?;
    let siid = it.next()?.parse().ok()?;
    let did = it.next().filter(|d| !d.is_empty())?;
    Some((did.to_string(), siid, piid))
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
        p.add_listener("d-3-1-e", "g2", "e");
        p.add_listener("[var][global][x]", "g2", "v");
        p.add_listener("blt.3.x-y-5-12", "g2", "w");
        assert_eq!(p.property_keys(), vec![("d".into(), 2, 1), ("blt.3.x-y".into(), 5, 12)]);
        p.delete_listener("g2");
        assert!(!p.has("d-2-1"));
        assert!(p.is_empty());
    }
}
