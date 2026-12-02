"""Single-source-of-truth Cypher seed parser and in-memory graph contract.

Parses ``data/seed.cypher`` directly so that Neo4j and the in-memory fallback engine
share the exact same services, assets, vulnerabilities, identities, permissions,
crown jewels, code mappings, ownership, incidents, memory episodes, and provenance.
"""

import ast
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from src.provenance import (
    DEFAULT_SEED_SOURCE,
    DEFAULT_SEED_TIMESTAMP,
    ProvenanceRecord,
    props_to_provenance,
    provenance_to_props,
    seed_provenance,
)
from src.schema import parse_cypher_file

_NODE_MERGE_RE = re.compile(
    r"^MERGE\s*\(\s*[A-Za-z0-9_]+\s*:\s*([A-Za-z0-9_]+)\s*(\{.*\})\s*\)$"
)
_REL_SINGLE_RE = re.compile(
    r"^MATCH\s*\(\s*[A-Za-z0-9_]+\s*:\s*([A-Za-z0-9_]+)\s*\{\s*id\s*:\s*'([^']+)'\s*\}\s*\)\s*,\s*"
    r"\(\s*[A-Za-z0-9_]+\s*:\s*([A-Za-z0-9_]+)\s*\{\s*id\s*:\s*'([^']+)'\s*\}\s*\)\s+"
    r"MERGE\s*\(\s*[A-Za-z0-9_]+\s*\)\s*-\s*\[\s*:\s*([A-Za-z0-9_]+)\s*(\{.*\})?\s*\]->\s*\(\s*[A-Za-z0-9_]+\s*\)$"
)
_REL_BATCH_RE = re.compile(
    r"^MATCH\s*\(\s*[A-Za-z0-9_]+\s*:\s*([A-Za-z0-9_]+)\s*\{\s*id\s*:\s*'([^']+)'\s*\}\s*\)\s*,\s*"
    r"\(\s*([A-Za-z0-9_]+)\s*:\s*([A-Za-z0-9_]+)\s*\)\s+"
    r"WHERE\s+[A-Za-z0-9_]+\.id\s+IN\s+(\[[^\]]+\])\s+"
    r"MERGE\s*\(\s*[A-Za-z0-9_]+\s*\)\s*-\s*\[\s*:\s*([A-Za-z0-9_]+)\s*(\{.*\})?\s*\]->\s*\(\s*[A-Za-z0-9_]+\s*\)$"
)


def _parse_cypher_map(map_str: Optional[str]) -> Dict[str, Any]:
    """Token-aware parser converting a Cypher property map literal into a Python dict safely.

    Never alters text inside single-quoted or double-quoted string literals.
    """
    if not map_str or not map_str.strip():
        return {}

    out: List[str] = []
    i = 0
    n = len(map_str)
    while i < n:
        ch = map_str[i]
        # Preserve single- or double-quoted string literals verbatim
        if ch in ("'", '"'):
            quote = ch
            out.append(ch)
            i += 1
            while i < n:
                c = map_str[i]
                out.append(c)
                if c == "\\" and i + 1 < n:
                    i += 1
                    out.append(map_str[i])
                    i += 1
                    continue
                if c == quote:
                    i += 1
                    break
                i += 1
            continue

        # Identifier token outside strings: either map key (`key:`) or keyword (`true`/`false`/`null`)
        if ch.isalpha() or ch == "_":
            start = i
            while i < n and (map_str[i].isalnum() or map_str[i] == "_"):
                i += 1
            ident = map_str[start:i]
            j = i
            while j < n and map_str[j].isspace():
                j += 1
            if j < n and map_str[j] == ":":
                out.append(f'"{ident}"')
            elif ident == "true":
                out.append("True")
            elif ident == "false":
                out.append("False")
            elif ident == "null":
                out.append("None")
            else:
                out.append(ident)
            continue

        out.append(ch)
        i += 1

    parsed = ast.literal_eval("".join(out))
    if not isinstance(parsed, dict):
        raise ValueError(f"Expected Cypher map dict, got {type(parsed)}")
    return parsed


def _stamp_seed_provenance(props: Dict[str, Any], reference: str) -> Dict[str, Any]:
    """Ensure every seeded node/edge carries honest simulated provenance without overwriting explicit fields."""
    merged = dict(props)
    defaults = provenance_to_props(seed_provenance(reference=reference, recorded_at=DEFAULT_SEED_TIMESTAMP))
    for k, v in defaults.items():
        if k not in merged or merged[k] is None:
            merged[k] = v
    # Enforce rule: seeded data is never marked independently verified
    if merged.get("source_type") == "seed" and merged.get("evidence_type") == "verified":
        merged["evidence_type"] = "simulated"
        merged.pop("last_verified", None)
    return merged


@dataclass
class SeedNode:
    id: str
    label: str
    props: Dict[str, Any] = field(default_factory=dict)

    @property
    def name(self) -> str:
        return str(self.props.get("name") or self.props.get("path") or self.id)

    @property
    def provenance(self) -> ProvenanceRecord:
        return props_to_provenance(self.props)


@dataclass
class SeedEdge:
    source_id: str
    source_label: str
    target_id: str
    target_label: str
    rel_type: str
    props: Dict[str, Any] = field(default_factory=dict)

    @property
    def provenance(self) -> ProvenanceRecord:
        return props_to_provenance(self.props)


@dataclass
class SeedGraphData:
    """Complete structured representation parsed from data/seed.cypher."""

    source_path: str
    nodes_by_id: Dict[str, SeedNode] = field(default_factory=dict)
    nodes_by_label: Dict[str, List[SeedNode]] = field(default_factory=dict)
    edges: List[SeedEdge] = field(default_factory=list)

    def outgoing(self, node_id: str, rel_type: Optional[str] = None) -> List[SeedEdge]:
        return [
            e for e in self.edges
            if e.source_id == node_id and (rel_type is None or e.rel_type == rel_type)
        ]

    def incoming(self, node_id: str, rel_type: Optional[str] = None) -> List[SeedEdge]:
        return [
            e for e in self.edges
            if e.target_id == node_id and (rel_type is None or e.rel_type == rel_type)
        ]

    def to_topology(self) -> Dict[str, Any]:
        """Serialize topology nodes and edges with full provenance for visualization and traversal."""
        type_map = {
            "Service": "service",
            "Asset": "asset",
            "Vulnerability": "cve",
            "Identity": "identity",
            "Permission": "permission",
            "CrownJewel": "crown_jewel",
            "Owner": "owner",
            "OnCall": "oncall",
            "Repo": "repo",
            "File": "file",
            "Function": "function",
            "Incident": "incident",
            "Action": "action",
            "RunbookStep": "runbook_step",
            "MemoryEpisode": "memory_episode",
        }
        viz_labels = {"Service", "Asset", "Vulnerability", "Identity", "Permission", "CrownJewel"}
        nodes_out: List[Dict[str, Any]] = []
        included_ids = set()

        for node in self.nodes_by_id.values():
            if node.label not in viz_labels:
                continue
            included_ids.add(node.id)
            prov = node.provenance
            entry: Dict[str, Any] = {
                "id": node.id,
                "label": node.label,
                "name": node.name,
                "type": type_map.get(node.label, node.label.lower()),
                "provenance": prov.model_dump(),
                "evidence_type": prov.evidence_type,
                "source": prov.source,
                "source_type": prov.source_type,
                "last_seen": prov.last_seen,
                "last_verified": prov.last_verified,
            }
            for k in ("tier", "critical", "language", "ip", "zone", "cvss", "severity", "classification", "action", "principal_type"):
                if k in node.props:
                    entry[k] = node.props[k]
            if node.label == "Service":
                entry["status"] = "critical" if node.props.get("critical") else "nominal"
            nodes_out.append(entry)

        edges_out: List[Dict[str, Any]] = []
        for idx, edge in enumerate(self.edges):
            if edge.source_id in included_ids and edge.target_id in included_ids:
                prov = edge.provenance
                edge_entry: Dict[str, Any] = {
                    "id": f"edge-{idx}-{edge.source_id}-{edge.rel_type}-{edge.target_id}",
                    "source": edge.source_id,
                    "target": edge.target_id,
                    "type": edge.rel_type,
                    "provenance": prov.model_dump(),
                    "evidence_type": prov.evidence_type,
                    "source_origin": prov.source,
                    "source_type": prov.source_type,
                    "last_seen": prov.last_seen,
                    "last_verified": prov.last_verified,
                }
                for k in ("protocol", "port", "direct"):
                    if k in edge.props:
                        edge_entry[k] = edge.props[k]
                edges_out.append(edge_entry)

        return {"nodes": nodes_out, "edges": edges_out}


def load_seed_graph_data(seed_path: Optional[str] = None) -> SeedGraphData:
    """Parse ``data/seed.cypher`` into a validated in-memory graph structure."""
    path = Path(seed_path) if seed_path else Path(__file__).resolve().parent.parent / "data" / "seed.cypher"
    if not path.exists():
        raise FileNotFoundError(f"Seed file not found at: {path}")

    statements = parse_cypher_file(path)
    data = SeedGraphData(source_path=DEFAULT_SEED_SOURCE)

    for stmt in statements:
        m_node = _NODE_MERGE_RE.match(stmt)
        if m_node:
            label, raw_map = m_node.groups()
            props = _parse_cypher_map(raw_map)
            node_id = str(props["id"])
            stamped = _stamp_seed_provenance(props, reference=f"seed:node:{node_id}")
            node = SeedNode(id=node_id, label=label, props=stamped)
            data.nodes_by_id[node_id] = node
            data.nodes_by_label.setdefault(label, []).append(node)
            continue

        m_single = _REL_SINGLE_RE.match(stmt)
        if m_single:
            src_label, src_id, dst_label, dst_id, rel_type, raw_map = m_single.groups()
            props = _parse_cypher_map(raw_map)
            stamped = _stamp_seed_provenance(props, reference=f"seed:edge:{src_id}:{rel_type}:{dst_id}")
            data.edges.append(
                SeedEdge(
                    source_id=src_id,
                    source_label=src_label,
                    target_id=dst_id,
                    target_label=dst_label,
                    rel_type=rel_type,
                    props=stamped,
                )
            )
            continue

        m_batch = _REL_BATCH_RE.match(stmt)
        if m_batch:
            src_label, src_id, _var, dst_label, list_str, rel_type, raw_map = m_batch.groups()
            target_ids = ast.literal_eval(list_str)
            props = _parse_cypher_map(raw_map)
            for tid in target_ids:
                stamped = _stamp_seed_provenance(props, reference=f"seed:edge:{src_id}:{rel_type}:{tid}")
                data.edges.append(
                    SeedEdge(
                        source_id=src_id,
                        source_label=src_label,
                        target_id=str(tid),
                        target_label=dst_label,
                        rel_type=rel_type,
                        props=stamped,
                    )
                )
            continue

        raise ValueError(f"Unparsed Cypher seed statement in {path}: {stmt}")

    return data
