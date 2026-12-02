"""Phase 1.2 validation tests: specialist agent routing through ReachabilityService and fallback parity."""

import json
from typing import Any, Dict, List
from unittest.mock import patch

from src.agents.code_impact_agent import CodeImpactAgent
from src.agents.security_agent import SecurityAgent
from src.api.service_layer import ReachabilityService
from src.config import Settings
from src.in_memory_graph import InMemoryGraphBackend
from src.models import (
    AttackPath,
    CodeImpact,
    GraphPath,
    OwnerOnCall,
    ReachabilityStatus,
    ServiceCveValidation,
)
from src.seed_loader import SeedEdge, SeedGraphData, SeedNode


def _offline_settings() -> Settings:
    """Force deterministic local agent fallback so tests never contact external LLM APIs."""
    return Settings(LLM_API_KEY="")


def test_agents_use_live_neo4j_when_available() -> None:
    """When Neo4j ping succeeds and queries return live records, agents use live Neo4j without falling back."""
    svc = ReachabilityService()
    live_path = AttackPath(
        finding_id="finding-live-test",
        service="payments-api",
        asset="live-node-01",
        vulnerability="CVE-2024-3094",
        target="PaymentLedger",
        path=GraphPath(
            nodes=["payments-api", "live-node-01", "PaymentLedger"],
            node_ids=["svc-payments-api", "asset-live-01", "cj-payment-ledger"],
            edges=["RUNS_ON", "REACHES"],
            readable="payments-api -[:RUNS_ON]-> live-node-01 -[:REACHES]-> PaymentLedger",
        ),
        crown_jewel="PaymentLedger",
        hops=2,
        risk_score=7.1,
        reachability=ReachabilityStatus(graph_reachable=True, network_verified=False, exploitability_verified=False),
        freshness="fresh",
        explanation="Live Neo4j mocked trajectory",
    )
    live_impact = CodeImpact(
        service="payments-api",
        repo="live-payments-repo",
        files=["src/live_handler.py"],
        functions=["handle_live"],
        owner="Live Owner",
        on_call="Live OnCall",
        code_path=GraphPath(
            nodes=["payments-api", "live-payments-repo", "src/live_handler.py", "handle_live"],
            edges=["HAS_REPO", "CONTAINS", "DEFINES"],
            readable="payments-api -[:HAS_REPO]-> live-payments-repo -[:CONTAINS]-> src/live_handler.py -[:DEFINES]-> handle_live",
        ),
    )
    live_val = ServiceCveValidation(valid=True, service_exists=True, cve_exists=True, affected_assets=["live-node-01"])

    with (
        patch("src.api.service_layer.ping", return_value=True),
        patch("src.api.service_layer.validate_service_cve", return_value=live_val),
        patch("src.api.service_layer.queries.find_attack_paths", return_value=[live_path]),
        patch("src.api.service_layer.queries.get_code_impact", return_value=live_impact),
        patch("src.api.service_layer.queries.get_owners_and_oncall", return_value=OwnerOnCall(
            service="payments-api", owner_name="Live Owner", owner_email="live@example.com",
            team="Core", oncall_name="Live OnCall", oncall_phone="555", oncall_schedule="24x7", active=True,
        )),
    ):
        sec_agent = SecurityAgent(settings=_offline_settings(), service_client=svc)
        code_agent = CodeImpactAgent(settings=_offline_settings(), service_client=svc)

        sec_res = sec_agent.analyze("payments-api", "CVE-2024-3094")
        code_res = code_agent.analyze("payments-api", "CVE-2024-3094")

    assert sec_res.success is True
    assert sec_res.graph_path is not None
    assert "live-node-01" in sec_res.graph_path.nodes
    assert sec_res.raw["database_status"]["backend_mode"] == "live-neo4j"
    assert sec_res.raw["database_status"]["fallback_used"] is False
    assert sec_res.raw["reachability"]["network_verified"] is False
    assert sec_res.raw["reachability"]["exploitability_verified"] is False

    assert code_res.success is True
    assert "live-payments-repo" in code_res.answer
    assert code_res.raw["database_status"]["backend_mode"] == "live-neo4j"


def test_agents_use_fallback_when_neo4j_unavailable() -> None:
    """When Neo4j is offline, agents seamlessly use ReachabilityService fallback with honest simulated provenance."""
    svc = ReachabilityService()
    with patch("src.api.service_layer.ping", return_value=False):
        sec_agent = SecurityAgent(settings=_offline_settings(), service_client=svc)
        code_agent = CodeImpactAgent(settings=_offline_settings(), service_client=svc)

        sec_res = sec_agent.analyze("payments-api", "CVE-2024-3094")
        code_res = code_agent.analyze("payments-api", "CVE-2024-3094")

    assert sec_res.success is True
    assert sec_res.graph_path is not None
    assert sec_res.raw["database_status"]["neo4j_available"] is False
    assert sec_res.raw["database_status"]["fallback_used"] is True
    assert sec_res.raw["reachability"]["graph_reachable"] is True
    assert sec_res.raw["reachability"]["network_verified"] is False
    assert sec_res.raw["reachability"]["exploitability_verified"] is False
    assert sec_res.raw["freshness"] == "stale"

    assert code_res.success is True
    assert "src/payment_handler.py" in code_res.raw["code_impact"]["files"]
    assert code_res.raw["code_impact"]["owner"] == "Alice Smith"
    assert code_res.raw["database_status"]["fallback_used"] is True


def test_missing_cve_and_missing_service_fail_honestly() -> None:
    """Missing CVE, unrelated CVE, and unknown service never fabricate payments-api or dummy results."""
    svc = ReachabilityService()
    with patch("src.api.service_layer.ping", return_value=False):
        sec_agent = SecurityAgent(settings=_offline_settings(), service_client=svc)
        code_agent = CodeImpactAgent(settings=_offline_settings(), service_client=svc)

        # 1. Nonexistent CVE
        missing_cve = sec_agent.analyze("payments-api", "CVE-9999-0000")
        assert missing_cve.success is False
        assert missing_cve.graph_path is None
        assert missing_cve.raw["error"] == "CVE_NOT_FOUND"

        # 2. Existing CVE belonging to a different service (CVE-2024-6387 affects auth-service, not payments-api)
        wrong_cve = sec_agent.analyze("payments-api", "CVE-2024-6387")
        assert wrong_cve.success is False
        assert wrong_cve.graph_path is None
        assert wrong_cve.raw["error"] == "CVE_NOT_AFFECTING_SERVICE"

        # 3. Missing service
        missing_svc_sec = sec_agent.analyze("nonexistent-service", "CVE-2024-3094")
        missing_svc_code = code_agent.analyze("nonexistent-service", "CVE-2024-3094")
        assert missing_svc_sec.success is False
        assert missing_svc_sec.raw["error"] == "SERVICE_NOT_FOUND"
        assert missing_svc_code.success is False
        assert missing_svc_code.raw["error"] == "SERVICE_NOT_FOUND"


def test_live_empty_result_does_not_fall_back_to_seed() -> None:
    """When Neo4j is online and genuinely returns None/[], service_layer must NOT silently substitute fallback seed."""
    svc = ReachabilityService()
    with (
        patch("src.api.service_layer.ping", return_value=True),
        patch("src.api.service_layer.queries.get_code_impact", return_value=None),
        patch("src.api.service_layer.queries.find_attack_paths", return_value=[]),
    ):
        assert svc.get_code_impact_model("payments-api") is None
        assert svc.find_attack_paths_models("payments-api", "CVE-2024-3094") == []
        assert svc.get_backend_status()["fallback_used"] is False


def test_agent_preserves_conflicting_evidence() -> None:
    """Conflicting edge observations remain visible in SecurityAgent output."""
    seed = SeedGraphData(source_path="test")
    nodes = [
        SeedNode(id="svc-c", label="Service", props={"id": "svc-c", "name": "conflict-svc", "tier": "Tier-1", "critical": True}),
        SeedNode(id="a-c", label="Asset", props={"id": "a-c", "name": "asset-c"}),
        SeedNode(id="CVE-2024-3094", label="Vulnerability", props={"id": "CVE-2024-3094", "cve_id": "CVE-2024-3094", "severity": "CRITICAL", "cvss": 10.0}),
        SeedNode(id="cj-c", label="CrownJewel", props={"id": "cj-c", "name": "Vault", "classification": "RESTRICTED"}),
    ]
    for n in nodes:
        seed.nodes_by_id[n.id] = n
        seed.nodes_by_label.setdefault(n.label, []).append(n)
    seed.edges = [
        SeedEdge("svc-c", "Service", "a-c", "Asset", "RUNS_ON", {"source": "k8s", "source_type": "cloud_provider", "evidence_type": "observed"}),
        SeedEdge("a-c", "Asset", "CVE-2024-3094", "Vulnerability", "HAS_VULN", {"source": "scanner", "source_type": "scanner", "evidence_type": "observed"}),
        SeedEdge("a-c", "Asset", "cj-c", "CrownJewel", "REACHES", {"source": "aws-sg", "source_type": "cloud_provider", "evidence_type": "verified", "port": 5432, "present": True, "last_verified": "2026-12-02T10:00:00Z"}),
        SeedEdge("a-c", "Asset", "cj-c", "CrownJewel", "REACHES", {"source": "net-probe", "source_type": "scanner", "evidence_type": "observed", "port": 8443, "present": False, "last_seen": "2026-12-02T10:00:00Z"}),
    ]
    svc = ReachabilityService(fallback_backend=InMemoryGraphBackend(seed_data=seed))

    with patch("src.api.service_layer.ping", return_value=False):
        sec_agent = SecurityAgent(settings=_offline_settings(), service_client=svc)
        res = sec_agent.analyze("conflict-svc", "CVE-2024-3094")

    assert res.success is True
    assert len(res.raw["conflicts"]) >= 1
    assert any(c["field"] == "present" for c in res.raw["conflicts"])
    assert res.raw["reachability"]["network_verified"] is False
    assert res.raw["reachability"]["exploitability_verified"] is False


def test_agent_tool_wrappers_accept_cve_id_and_reject_ungrounded_llm() -> None:
    """Tool wrappers accept cve_id cleanly and agent rejects answers lacking graph paths."""
    svc = ReachabilityService()
    with patch("src.api.service_layer.ping", return_value=False):
        sec = SecurityAgent(settings=_offline_settings(), service_client=svc)
        code = CodeImpactAgent(settings=_offline_settings(), service_client=svc)

        paths = sec._tool_find_attack_paths(service="payments-api", cve_id="CVE-2024-3094")
        impact = code._tool_get_code_impact(service_name="payments-api", cve_id="CVE-2024-3094")
        assert len(paths) >= 2
        assert impact is not None and "src/payment_handler.py" in impact.files

        # Fabricating LLM without calling tools must be rejected cleanly
        def fake_llm(_msgs: List[Dict[str, Any]], _tools: List[Dict[str, Any]]) -> Dict[str, Any]:
            return {"role": "assistant", "content": "Everything is verified safe!"}

        ungrounded_sec = SecurityAgent(llm_client=fake_llm, service_client=svc)
        rejected = ungrounded_sec.analyze("payments-api", "CVE-2024-3094")
        assert rejected.success is False
        assert rejected.graph_path is None
        assert rejected.raw["error"] == "NO_GRAPH_PATH_JUSTIFICATION"


def test_service_investigate_unified_offline_and_online() -> None:
    """ReachabilityService.investigate executes both specialist agents uniformly in offline fallback."""
    svc = ReachabilityService()
    with patch("src.api.service_layer.ping", return_value=False):
        out = svc.investigate("payments-api", "CVE-2024-3094")

    assert out["success"] is True
    assert out["security_analysis"]["path_found"] is True
    assert out["security_analysis"]["reachability"]["network_verified"] is False
    assert out["code_impact"]["success"] is True
    assert out["database_status"]["fallback_used"] is True
