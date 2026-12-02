"""Reachability Core: High-performance graph traversal engine.

Imports the compiled PyO3 native Rust extension (`reachability_core`) if built,
or provides an identical pure-Python fallback when running without a compiled binary.
"""

from typing import Any, Dict, List, Optional
from collections import deque

try:
    from reachability_core import ReachabilityGraph, PyAttackPath  # type: ignore
    IS_RUST_CORE_LOADED = True
except ImportError:
    IS_RUST_CORE_LOADED = False

    class PyAttackPath:
        """Fallback Python representation of an attack path."""

        def __init__(
            self,
            nodes: List[str],
            edges: List[str],
            readable: str,
            crown_jewel: str,
            hops: int,
            risk_score: float = 0.0,
            node_ids: Optional[List[str]] = None,
        ):
            self.nodes = nodes
            self.node_ids = node_ids if node_ids is not None else list(nodes)
            self.edges = edges
            self.readable = readable
            self.crown_jewel = crown_jewel
            self.hops = hops
            self.risk_score = risk_score

        def __repr__(self) -> str:
            return f"<PyAttackPath (Python Fallback) hops={self.hops} cj='{self.crown_jewel}'>"

    class ReachabilityGraph:
        """Fallback pure-Python directed graph reachability engine."""

        def __init__(self) -> None:
            self.nodes: Dict[str, Dict[str, Any]] = {}
            self.edges: Dict[str, List[Dict[str, Any]]] = {}

        def add_node(
            self,
            id: str,
            label: str,
            name: str,
            node_type: Optional[str] = None,
            cvss: Optional[float] = None,
        ) -> bool:
            if id in self.nodes:
                return False
            self.nodes[id] = {
                "id": id,
                "label": label,
                "name": name,
                "node_type": node_type or "generic",
                "cvss": cvss,
            }
            if id not in self.edges:
                self.edges[id] = []
            return True

        def add_edge(
            self,
            source_id: str,
            target_id: str,
            rel_type: str,
            weight: Optional[float] = 1.0,
        ) -> bool:
            if source_id not in self.nodes or target_id not in self.nodes:
                return False
            self.edges[source_id].append({
                "target": target_id,
                "rel_type": rel_type,
                "weight": weight or 1.0,
            })
            return True

        def node_count(self) -> int:
            return len(self.nodes)

        def edge_count(self) -> int:
            return sum(len(el) for el in self.edges.values())

        def find_attack_paths(self, start_id: str, max_hops: Optional[int] = 6) -> List[PyAttackPath]:
            max_depth = max_hops or 6
            if start_id not in self.nodes:
                return []

            results: List[PyAttackPath] = []
            queue = deque([(start_id, [start_id], [])])

            while queue:
                curr, path_nodes, path_edges = queue.popleft()
                if len(path_nodes) > max_depth + 1:
                    continue

                curr_data = self.nodes[curr]
                if (curr_data["label"] == "CrownJewel" or curr_data["node_type"] == "crown_jewel") and len(path_nodes) > 1:
                    hops = len(path_nodes) - 1
                    readable_nodes = [self.nodes[nid]["name"] for nid in path_nodes]
                    readable = " -> ".join(readable_nodes)
                    effective_hops = max(0, hops - 2)
                    risk = max(1.0, 10.0 - effective_hops * 1.5)
                    results.append(
                        PyAttackPath(
                            nodes=readable_nodes,
                            node_ids=list(path_nodes),
                            edges=path_edges,
                            readable=readable,
                            crown_jewel=curr_data["name"],
                            hops=hops,
                            risk_score=round(risk, 1),
                        )
                    )
                    continue

                for edge in self.edges.get(curr, []):
                    neighbor = edge["target"]
                    if neighbor not in path_nodes:
                        next_nodes = list(path_nodes) + [neighbor]
                        next_edges = list(path_edges) + [edge["rel_type"]]
                        queue.append((neighbor, next_nodes, next_edges))

            results.sort(key=lambda ap: (-ap.risk_score, ap.hops))
            return results

        def calculate_risk_score(self, hops: int, cvss: float) -> float:
            effective_hops = max(0, hops - 2)
            base_risk = max(1.0, 10.0 - effective_hops * 1.5)
            cvss_weight = max(0.0, min(1.0, cvss / 10.0))
            final_score = base_risk * 0.4 + (cvss_weight * 10.0) * 0.6
            return round(final_score, 1)


def build_graph_from_topology(topology: Dict[str, Any]) -> ReachabilityGraph:
    """Utility to instantiate and populate a ReachabilityGraph from a topology dictionary."""
    g = ReachabilityGraph()
    for n in topology.get("nodes", []):
        g.add_node(
            id=n["id"],
            label=n.get("label", "Generic"),
            name=n.get("name", n["id"]),
            node_type=n.get("type"),
            cvss=n.get("cvss"),
        )
    for e in topology.get("edges", []):
        g.add_edge(
            source_id=e["source"],
            target_id=e["target"],
            rel_type=e.get("type", "CONNECTED_TO"),
        )
    return g
