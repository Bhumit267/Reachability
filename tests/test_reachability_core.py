"""Unit tests for the ReachabilityCore graph reachability engine."""

from src.reachability_core import ReachabilityGraph, build_graph_from_topology, IS_RUST_CORE_LOADED


def test_reachability_graph_crud() -> None:
    """Verify node and edge addition and counting."""
    g = ReachabilityGraph()
    assert g.add_node("s1", "Service", "payments-api", "service") is True
    assert g.add_node("s1", "Service", "payments-api") is False  # duplicate rejected
    assert g.add_node("a1", "Asset", "node-01", "asset") is True
    assert g.add_node("cj1", "CrownJewel", "PaymentLedger", "crown_jewel") is True

    assert g.add_edge("s1", "a1", "RUNS_ON") is True
    assert g.add_edge("a1", "cj1", "REACHES") is True
    assert g.add_edge("s1", "nonexistent", "REACHES") is False

    assert g.node_count() == 3
    assert g.edge_count() == 2


def test_find_attack_paths() -> None:
    """Verify multi-hop path traversal directly to crown jewels."""
    g = ReachabilityGraph()
    g.add_node("svc-payments", "Service", "payments-api", "service")
    g.add_node("asset-k8s", "Asset", "k8s-node-01", "asset")
    g.add_node("iam-role", "Identity", "role-payments", "identity")
    g.add_node("perm-rds", "Permission", "rds-connect", "permission")
    g.add_node("cj-ledger", "CrownJewel", "PaymentLedger", "crown_jewel")

    g.add_edge("svc-payments", "asset-k8s", "RUNS_ON")
    g.add_edge("asset-k8s", "iam-role", "USES_IDENTITY")
    g.add_edge("iam-role", "perm-rds", "HAS_PERMISSION")
    g.add_edge("perm-rds", "cj-ledger", "GRANTS_ACCESS_TO")

    paths = g.find_attack_paths("svc-payments", max_hops=5)
    assert len(paths) == 1
    p = paths[0]
    assert p.crown_jewel == "PaymentLedger"
    assert p.hops == 4
    assert len(p.nodes) == 5
    assert len(p.edges) == 4
    assert "payments-api -> " in p.readable
    assert p.risk_score > 0.0


def test_risk_score_calculation() -> None:
    """Verify risk score weighting hops vs CVSS."""
    g = ReachabilityGraph()
    score_critical_short = g.calculate_risk_score(hops=2, cvss=10.0)
    score_low_long = g.calculate_risk_score(hops=6, cvss=4.0)
    assert score_critical_short > score_low_long
    assert 1.0 <= score_critical_short <= 10.0


def test_build_graph_from_topology() -> None:
    """Verify constructing graph from topology dictionary."""
    topology = {
        "nodes": [
            {"id": "s1", "label": "Service", "name": "auth-service", "type": "service"},
            {"id": "cj1", "label": "CrownJewel", "name": "AuthSecrets", "type": "crown_jewel"}
        ],
        "edges": [
            {"source": "s1", "target": "cj1", "type": "REACHES"}
        ]
    }
    g = build_graph_from_topology(topology)
    assert g.node_count() == 2
    assert g.edge_count() == 1
    paths = g.find_attack_paths("s1")
    assert len(paths) == 1
    assert paths[0].crown_jewel == "AuthSecrets"
