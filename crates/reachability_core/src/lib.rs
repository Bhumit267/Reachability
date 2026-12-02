use petgraph::graph::{DiGraph, NodeIndex};
use petgraph::visit::EdgeRef;
use pyo3::prelude::*;
use std::collections::{HashMap, VecDeque};

#[derive(Clone, Debug)]
pub struct NodeData {
    pub id: String,
    pub label: String,
    pub name: String,
    pub node_type: String,
    pub cvss: Option<f64>,
}

#[derive(Clone, Debug)]
pub struct EdgeData {
    pub rel_type: String,
    pub weight: f32,
}

#[pyclass]
#[derive(Clone, Debug)]
pub struct PyAttackPath {
    #[pyo3(get)]
    pub nodes: Vec<String>,
    #[pyo3(get)]
    pub node_ids: Vec<String>,
    #[pyo3(get)]
    pub edges: Vec<String>,
    #[pyo3(get)]
    pub readable: String,
    #[pyo3(get)]
    pub crown_jewel: String,
    #[pyo3(get)]
    pub hops: usize,
    #[pyo3(get)]
    pub risk_score: f64,
}

#[pymethods]
impl PyAttackPath {
    fn __repr__(&self) -> String {
        format!("<PyAttackPath hops={} cj='{}' readable='{}'>", self.hops, self.crown_jewel, self.readable)
    }
}

#[pyclass]
pub struct ReachabilityGraph {
    graph: DiGraph<NodeData, EdgeData>,
    node_indices: HashMap<String, NodeIndex>,
}

#[pymethods]
impl ReachabilityGraph {
    #[new]
    pub fn new() -> Self {
        ReachabilityGraph {
            graph: DiGraph::new(),
            node_indices: HashMap::new(),
        }
    }

    #[pyo3(signature = (id, label, name, node_type=None, cvss=None))]
    pub fn add_node(
        &mut self,
        id: String,
        label: String,
        name: String,
        node_type: Option<String>,
        cvss: Option<f64>,
    ) -> bool {
        if self.node_indices.contains_key(&id) {
            return false;
        }
        let data = NodeData {
            id: id.clone(),
            label,
            name,
            node_type: node_type.unwrap_or_else(|| "generic".to_string()),
            cvss,
        };
        let idx = self.graph.add_node(data);
        self.node_indices.insert(id, idx);
        true
    }

    #[pyo3(signature = (source_id, target_id, rel_type, weight=None))]
    pub fn add_edge(
        &mut self,
        source_id: String,
        target_id: String,
        rel_type: String,
        weight: Option<f32>,
    ) -> bool {
        let s_idx = match self.node_indices.get(&source_id) {
            Some(&idx) => idx,
            None => return false,
        };
        let t_idx = match self.node_indices.get(&target_id) {
            Some(&idx) => idx,
            None => return false,
        };

        let edge_data = EdgeData {
            rel_type,
            weight: weight.unwrap_or(1.0),
        };
        self.graph.add_edge(s_idx, t_idx, edge_data);
        true
    }

    pub fn node_count(&self) -> usize {
        self.graph.node_count()
    }

    pub fn edge_count(&self) -> usize {
        self.graph.edge_count()
    }

    /// High-performance breadth-first traversal discovering traversable attack paths to Crown Jewels.
    #[pyo3(signature = (start_id, max_hops=None))]
    pub fn find_attack_paths(&self, start_id: String, max_hops: Option<usize>) -> Vec<PyAttackPath> {
        let max_depth = max_hops.unwrap_or(6);
        let start_idx = match self.node_indices.get(&start_id) {
            Some(&idx) => idx,
            None => return Vec::new(),
        };

        let mut results = Vec::new();
        let mut queue = VecDeque::new();
        queue.push_back((start_idx, vec![start_idx], Vec::<String>::new()));

        while let Some((curr, path_nodes, path_edges)) = queue.pop_front() {
            if path_nodes.len() > max_depth + 1 {
                continue;
            }

            let curr_data = &self.graph[curr];
            if (curr_data.label == "CrownJewel" || curr_data.node_type == "crown_jewel") && path_nodes.len() > 1 {
                let hops = path_nodes.len() - 1;
                let readable_nodes: Vec<String> = path_nodes.iter().map(|&idx| self.graph[idx].name.clone()).collect();
                let node_ids: Vec<String> = path_nodes.iter().map(|&idx| self.graph[idx].id.clone()).collect();
                let readable = readable_nodes.join(" -> ");
                let effective_hops = if hops >= 2 { hops - 2 } else { 0 };
                let risk = (10.0 - (effective_hops as f64) * 1.5).max(1.0);

                results.push(PyAttackPath {
                    nodes: readable_nodes,
                    node_ids,
                    edges: path_edges.clone(),
                    readable,
                    crown_jewel: curr_data.name.clone(),
                    hops,
                    risk_score: (risk * 10.0).round() / 10.0,
                });
                continue;
            }

            for edge in self.graph.edges(curr) {
                let neighbor = edge.target();
                if !path_nodes.contains(&neighbor) {
                    let mut next_path_nodes = path_nodes.clone();
                    next_path_nodes.push(neighbor);
                    let mut next_edges = path_edges.clone();
                    next_edges.push(edge.weight().rel_type.clone());
                    queue.push_back((neighbor, next_path_nodes, next_edges));
                }
            }
        }

        results.sort_by(|a, b| {
            b.risk_score
                .partial_cmp(&a.risk_score)
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| a.hops.cmp(&b.hops))
        });
        results
    }

    pub fn calculate_risk_score(&self, hops: usize, cvss: f64) -> f64 {
        let effective_hops = if hops >= 2 { hops - 2 } else { 0 };
        let base_risk = (10.0 - (effective_hops as f64) * 1.5).max(1.0);
        let cvss_weight = (cvss / 10.0).clamp(0.0, 1.0);
        let final_score = base_risk * 0.4 + (cvss_weight * 10.0) * 0.6;
        (final_score * 10.0).round() / 10.0
    }
}

#[pymodule]
fn reachability_core(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<ReachabilityGraph>()?;
    m.add_class::<PyAttackPath>()?;
    Ok(())
}
