"""Phase 1 validation tests: provenance, freshness, conflicts, attack-path evidence, risk scoring, fallback parity, API, and UI transparency."""

from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List
from unittest.mock import MagicMock

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from src.api.app import app
from src.config import Settings
from src.db import QueryResult
from src.in_memory_graph import InMemoryGraphBackend
from src.path_analysis import build_enriched_attack_path
from src.provenance import (
    ProvenanceRecord,
    detect_conflicts,
    evaluate_freshness,
    is_freshly_verified,
    props_to_provenance,
    seed_provenance,
)
from src.queries import find_attack_paths
from src.risk import RiskInput, assess_risk
from src.seed_loader import load_seed_graph_data


# ---------------------------------------------------------------------------
# 1. PROVENANCE, FRESHNESS & CONFLICT DETECTION TESTS
# ---------------------------------------------------------------------------


def test_seed_provenance_never_labeled_verified() -> None:
    """Seeded records must remain simulated with null confidence and no last_verified."""
    prov = seed_provenance("seed:edge:a1:REACHES:cj1")
    assert prov.source_type == "seed"
    assert prov.evidence_type == "simulated"
    assert prov.confidence is None
    assert prov.last_verified is None
    assert is_freshly_verified(prov) is False

    # Guardrail: attempting to store verified evidence_type on a seed record is downgraded
    tampered = props_to_provenance({
        "source": "data/seed.cypher",
        "source_type": "seed",
        "evidence_type": "verified",
        "confidence": 0.99,
        "last_verified": "2026-12-02T10:00:00Z",
    })
    assert tampered.evidence_type == "simulated"
    assert tampered.last_verified is None
    assert tampered.confidence is None
    assert is_freshly_verified(tampered) is False


def test_observed_vs_simulated_vs_unknown_provenance() -> None:
    """Observed scanner records, simulated seed records, and unknown records are clearly distinct."""
    observed = props_to_provenance({
        "source": "trivy-scanner",
        "source_type": "scanner",
        "evidence_type": "observed",
        "confidence": 0.85,
        "last_seen": "2026-12-02T10:00:00Z",
        "present": True,
    })
    unknown = props_to_provenance({})

    assert observed.source_type == "scanner"
    assert observed.evidence_type == "observed"
    assert observed.confidence == 0.85
    assert observed.present is True

    assert unknown.source_type == "unknown"
    assert unknown.evidence_type == "unknown"
    assert unknown.confidence is None
    assert unknown.present is None


def test_confidence_validation_bounds() -> None:
    """Confidence values outside [0, 1] are rejected by model validation and sanitized by extractor."""
    with pytest.raises(ValidationError):
        ProvenanceRecord(source_type="scanner", evidence_type="observed", confidence=1.5)

    with pytest.raises(ValidationError):
        ProvenanceRecord(source_type="scanner", evidence_type="observed", confidence=-0.1)

    sanitized = props_to_provenance({"source_type": "scanner", "evidence_type": "observed", "confidence": 42.0})
    assert sanitized.confidence is None


def test_verified_without_timestamp_downgraded() -> None:
    """A 'verified' claim lacking last_verified is downgraded to 'declared'."""
    prov = props_to_provenance({
        "source": "cloud-probe",
        "source_type": "api",
        "evidence_type": "verified",
    })
    assert prov.evidence_type == "declared"
    assert is_freshly_verified(prov) is False


def test_freshness_thresholds_and_stale_detection() -> None:
    """Configurable freshness thresholds detect fresh, stale, expired, and unknown data without deletion."""
    now = datetime(2026, 12, 2, 12, 0, tzinfo=timezone.utc)
    cfg = Settings(
        FRESHNESS_STALE_HOURS=24.0,
        FRESHNESS_OBSERVED_TTL_HOURS=48.0,
        FRESHNESS_VERIFIED_TTL_HOURS=12.0,
    )

    fresh_ver = ProvenanceRecord(
        source="aws-inspector",
        source_type="cloud_provider",
        evidence_type="verified",
        confidence=0.95,
        last_seen=(now - timedelta(hours=2)).isoformat(),
        last_verified=(now - timedelta(hours=2)).isoformat(),
    )
    stale_ver = ProvenanceRecord(
        source="aws-inspector",
        source_type="cloud_provider",
        evidence_type="verified",
        confidence=0.95,
        last_seen=(now - timedelta(hours=24)).isoformat(),
        last_verified=(now - timedelta(hours=24)).isoformat(),
    )
    expired_obs = ProvenanceRecord(
        source="net-probe",
        source_type="api",
        evidence_type="observed",
        last_seen=(now - timedelta(hours=5)).isoformat(),
        expires_at=(now - timedelta(hours=1)).isoformat(),
    )
    unknown_prov = ProvenanceRecord()

    assert evaluate_freshness(fresh_ver, now=now, settings=cfg).status == "fresh"
    assert is_freshly_verified(fresh_ver, now=now, settings=cfg) is True

    stale_eval = evaluate_freshness(stale_ver, now=now, settings=cfg)
    assert stale_eval.status == "stale"
    assert stale_eval.is_stale is True
    assert is_freshly_verified(stale_ver, now=now, settings=cfg) is False

    exp_eval = evaluate_freshness(expired_obs, now=now, settings=cfg)
    assert exp_eval.status == "expired"
    assert exp_eval.is_stale is True

    unk_eval = evaluate_freshness(unknown_prov, now=now, settings=cfg)
    assert unk_eval.status == "unknown"
    assert unk_eval.is_stale is False


def test_conflict_detection_and_confirmed_absence() -> None:
    """Distinguish confirmed absence (present=False) from missing data and detect source conflicts."""
    absent_prov = props_to_provenance({"source": "runtime-agent", "source_type": "scanner", "evidence_type": "verified", "present": False})
    missing_prov = props_to_provenance({})
    assert absent_prov.present is False
    assert missing_prov.present is None

    conflicts = detect_conflicts(
        [
            {"source": "aws-sg", "evidence_type": "verified", "port": 5432, "present": True},
            {"source": "net-probe", "evidence_type": "simulated", "port": 8443, "present": False},
        ],
        subject_id="edge-asset-cj",
    )
    fields = {c.field for c in conflicts}
    assert "present" in fields
    assert "port" in fields
    assert "evidence_type" in fields


# ---------------------------------------------------------------------------
# 2. ATTACK PATH EVIDENCE TESTS
# ---------------------------------------------------------------------------


def test_attack_paths_direct_and_iam_evidence() -> None:
    """Verify direct network and IAM paths carry full ordered evidence and never claim fake verification."""
    backend = InMemoryGraphBackend()
    paths = backend.find_attack_paths("payments-api", cve_id="CVE-2024-3094")

    assert len(paths) >= 2
    cjs = {p.crown_jewel for p in paths}
    assert "PaymentLedger" in cjs
    assert "CustomerPIIStore" in cjs

    direct = next(p for p in paths if p.crown_jewel == "PaymentLedger" and "REACHES" in p.path.edges)
    iam = next(p for p in paths if p.crown_jewel == "CustomerPIIStore" and "USES_IDENTITY" in p.path.edges)

    assert direct.hops == 2
    assert direct.path.edges == ["RUNS_ON", "REACHES"]
    assert len(direct.evidence) == 2
    assert direct.reachability.graph_reachable is True
    assert direct.reachability.network_verified is False
    assert direct.reachability.exploitability_verified is False
    assert direct.confidence is None
    assert direct.freshness == "stale"  # seed timestamp 2024-10-01 is older than threshold
    assert any("simulated" in lim.lower() or "seeded" in lim.lower() for lim in direct.limitations)
    assert "RUNS_ON" in direct.explanation and "REACHES" in direct.explanation

    assert iam.hops == 4
    assert iam.path.edges == ["RUNS_ON", "USES_IDENTITY", "HAS_PERMISSION", "GRANTS_ACCESS_TO"]
    assert len(iam.evidence) == 4
    assert iam.reachability.graph_reachable is True
    assert iam.reachability.network_verified is False
    assert iam.reachability.exploitability_verified is False


def test_attack_paths_missing_vuln_missing_cj_and_no_path() -> None:
    """Missing CVE association, missing Crown Jewel edge, or unknown service must return empty paths."""
    backend = InMemoryGraphBackend()

    # CVE does not exist on payments-api
    assert backend.find_attack_paths("payments-api", cve_id="CVE-2024-99999") == []

    # Valid service with CVE on asset, but no path from asset to any CrownJewel
    assert backend.find_attack_paths("shipping-gateway", cve_id="CVE-2023-44487") == []

    # Non-existent service
    assert backend.find_attack_paths("non-existent-svc") == []


def test_attack_path_mixed_and_stale_evidence() -> None:
    """Mixed verified + simulated edges must NOT set network_verified=True; stale verified edges must fail verification."""
    now = datetime(2026, 12, 2, 12, 0, tzinfo=timezone.utc)
    recent_ts = (now - timedelta(hours=1)).isoformat()
    stale_ts = (now - timedelta(hours=200)).isoformat()

    nodes = [
        {"id": "s1", "name": "payments-api", "label": "Service", "props": {"tier": "Tier-1", "critical": True}},
        {"id": "a1", "name": "node-01", "label": "Asset", "props": {}},
        {"id": "cj1", "name": "PaymentLedger", "label": "CrownJewel", "props": {"classification": "RESTRICTED"}},
    ]

    # Mixed evidence: edge 1 verified & fresh, edge 2 simulated
    mixed_edges = [
        {
            "rel_type": "RUNS_ON",
            "props": {"source": "k8s-api", "source_type": "cloud_provider", "evidence_type": "verified", "confidence": 0.95, "last_seen": recent_ts, "last_verified": recent_ts},
        },
        {
            "rel_type": "REACHES",
            "props": {"source": "data/seed.cypher", "source_type": "seed", "evidence_type": "simulated", "last_seen": recent_ts},
        },
    ]
    mixed_ap = build_enriched_attack_path(
        service_name="payments-api",
        node_records=nodes,
        edge_records=mixed_edges,
        cve_id="CVE-2024-3094",
        vuln_props={"cvss": 10.0, "severity": "CRITICAL"},
        now=now,
    )
    assert mixed_ap.reachability.graph_reachable is True
    assert mixed_ap.reachability.network_verified is False
    assert mixed_ap.reachability.exploitability_verified is False
    assert mixed_ap.confidence is None

    # Stale verified edges: both verified long ago -> freshness stale, network_verified=False
    stale_edges = [
        {
            "rel_type": "RUNS_ON",
            "props": {"source": "k8s-api", "source_type": "cloud_provider", "evidence_type": "verified", "confidence": 0.9, "last_seen": stale_ts, "last_verified": stale_ts},
        },
        {
            "rel_type": "REACHES",
            "props": {"source": "vpc-flow", "source_type": "cloud_provider", "evidence_type": "verified", "confidence": 0.9, "last_seen": stale_ts, "last_verified": stale_ts},
        },
    ]
    stale_ap = build_enriched_attack_path(
        service_name="payments-api",
        node_records=nodes,
        edge_records=stale_edges,
        cve_id="CVE-2024-3094",
        vuln_props={"cvss": 10.0, "severity": "CRITICAL"},
        now=now,
    )
    assert stale_ap.freshness == "stale"
    assert stale_ap.reachability.network_verified is False

    # Fully fresh & verified edges + explicit exploitability_verified -> True
    verified_edges = [
        {
            "rel_type": "RUNS_ON",
            "props": {"source": "k8s-api", "source_type": "cloud_provider", "evidence_type": "verified", "confidence": 0.95, "last_seen": recent_ts, "last_verified": recent_ts},
        },
        {
            "rel_type": "REACHES",
            "props": {"source": "vpc-flow", "source_type": "cloud_provider", "evidence_type": "verified", "confidence": 0.9, "last_seen": recent_ts, "last_verified": recent_ts},
        },
    ]
    verified_ap = build_enriched_attack_path(
        service_name="payments-api",
        node_records=nodes,
        edge_records=verified_edges,
        cve_id="CVE-2024-3094",
        vuln_props={"cvss": 10.0, "severity": "CRITICAL", "source": "runtime-scanner", "source_type": "scanner", "evidence_type": "verified", "confidence": 0.92, "last_seen": recent_ts, "last_verified": recent_ts, "exploitability_verified": True},
        now=now,
    )
    assert verified_ap.freshness == "fresh"
    assert verified_ap.reachability.network_verified is True
    assert verified_ap.reachability.exploitability_verified is True
    assert verified_ap.confidence == 0.9


# ---------------------------------------------------------------------------
# 3. EXPLAINABLE RISK SCORING TESTS
# ---------------------------------------------------------------------------


def test_risk_scoring_dimensions() -> None:
    """Test critical vs low CVE, sensitive Crown Jewel, high-privilege IAM, unknown exploitability, low confidence, stale data."""
    base = dict(
        cvss=9.8,
        severity="CRITICAL",
        vulnerability_confirmed=True,
        network_verified=True,
        exploitability_verified=True,
        asset_criticality="Tier-1",
        crown_jewel_classification="TOP-SECRET",
        network_exposure="direct",
        iam_privilege_level="admin",
        hops=2,
        attack_path_count=1,
        confidence=0.95,
        freshness="fresh",
        evidence_types=["verified"],
    )

    crit = assess_risk(RiskInput(**base))
    low_sev = assess_risk(RiskInput(**{**base, "cvss": 2.1, "severity": "LOW"}))
    low_cj = assess_risk(RiskInput(**{**base, "crown_jewel_classification": "PUBLIC"}))
    low_priv = assess_risk(RiskInput(**{**base, "iam_privilege_level": "read"}))
    unk_exp = assess_risk(RiskInput(**{**base, "exploitability_verified": False}))
    low_conf = assess_risk(RiskInput(**{**base, "confidence": 0.2}))
    stale = assess_risk(RiskInput(**{**base, "freshness": "stale"}))
    unassessed = assess_risk(RiskInput())

    assert crit.score is not None and low_sev.score is not None
    assert crit.score > low_sev.score
    assert crit.score > low_cj.score
    assert crit.score > low_priv.score
    assert crit.score > unk_exp.score
    assert crit.score > low_conf.score
    assert crit.score > stale.score

    assert any("exploitability" in m.lower() for m in unk_exp.missing_evidence)
    assert low_conf.confidence == 0.2
    assert any("low confidence" in m.lower() for m in low_conf.missing_evidence)
    assert stale.assessment_basis == "stale_evidence"
    assert stale.confidence < crit.confidence  # type: ignore[operator]
    assert unassessed.score is None
    assert unassessed.level == "unassessed"


# ---------------------------------------------------------------------------
# 4. SINGLE SOURCE OF TRUTH & NEO4J / FALLBACK PARITY TESTS
# ---------------------------------------------------------------------------


def test_seed_loader_parity_with_seed_cypher() -> None:
    """In-memory seed loader parses every entity from data/seed.cypher cleanly."""
    data = load_seed_graph_data()
    assert len(data.nodes_by_label["Service"]) == 10
    assert len(data.nodes_by_label["CrownJewel"]) == 5
    assert len(data.nodes_by_label["Asset"]) == 15
    assert len(data.nodes_by_label["Vulnerability"]) == 13
    assert len(data.nodes_by_label["Owner"]) == 5
    assert len(data.nodes_by_label["OnCall"]) == 5
    assert len(data.nodes_by_label["Repo"]) == 5
    assert len(data.nodes_by_label["Identity"]) == 3
    assert len(data.nodes_by_label["Incident"]) == 3
    assert len(data.nodes_by_label["MemoryEpisode"]) == 3


def test_neo4j_queries_and_fallback_parity() -> None:
    """Mocked Neo4j query output and InMemoryGraphBackend yield equivalent attack paths & risk scores."""
    backend = InMemoryGraphBackend()
    fallback_paths = backend.find_attack_paths("payments-api", cve_id="CVE-2024-3094")

    seed_props = {
        "source": "data/seed.cypher",
        "source_type": "seed",
        "evidence_type": "simulated",
        "first_seen": "2024-10-01T00:00:00Z",
        "last_seen": "2024-10-01T00:00:00Z",
    }
    svc = {"id": "svc-payments-api", "name": "payments-api", "label": "Service", "props": {"tier": "Tier-1", "critical": True, **seed_props}}
    asset = {"id": "asset-payments-prod-01", "name": "k8s-node-payments-prod-01", "label": "Asset", "props": seed_props}
    cj_ledger = {"id": "cj-payment-ledger", "name": "PaymentLedger", "label": "CrownJewel", "props": {"classification": "RESTRICTED", **seed_props}}
    cj_pii = {"id": "cj-customer-pii", "name": "CustomerPIIStore", "label": "CrownJewel", "props": {"classification": "RESTRICTED", **seed_props}}
    ident = {"id": "ident-payments-sa", "name": "sa-payments-engine@fintech-gcp.iam", "label": "Identity", "props": seed_props}
    perm = {"id": "perm-pii-decrypt", "name": "kms.decrypt.pii", "label": "Permission", "props": {"action": "DECRYPT", **seed_props}}
    vuln_props = {"cve_id": "CVE-2024-3094", "cvss": 10.0, "severity": "CRITICAL", **seed_props}

    mock_rows = [
        [[svc, asset, cj_ledger], [{"rel_type": "RUNS_ON", "props": seed_props}, {"rel_type": "REACHES", "props": {"protocol": "mTLS", "port": 8443, "direct": True, **seed_props}}], "payments-api", vuln_props, seed_props],
        [[svc, asset, cj_pii], [{"rel_type": "RUNS_ON", "props": seed_props}, {"rel_type": "REACHES", "props": {"protocol": "PostgresSSL", "port": 5432, "direct": True, **seed_props}}], "payments-api", vuln_props, seed_props],
        [[svc, asset, ident, perm, cj_pii], [{"rel_type": "RUNS_ON", "props": seed_props}, {"rel_type": "USES_IDENTITY", "props": seed_props}, {"rel_type": "HAS_PERMISSION", "props": seed_props}, {"rel_type": "GRANTS_ACCESS_TO", "props": seed_props}], "payments-api", vuln_props, seed_props],
        [[svc, asset, ident, {"id": "perm-ledger-admin", "name": "ledger.transactions.write", "label": "Permission", "props": {"action": "WRITE", **seed_props}}, cj_ledger], [{"rel_type": "RUNS_ON", "props": seed_props}, {"rel_type": "USES_IDENTITY", "props": seed_props}, {"rel_type": "HAS_PERMISSION", "props": seed_props}, {"rel_type": "GRANTS_ACCESS_TO", "props": seed_props}], "payments-api", vuln_props, seed_props],
    ]

    mock_graph = MagicMock()
    mock_graph.query.return_value = QueryResult(result_set=mock_rows)
    neo4j_paths = find_attack_paths("payments-api", cve_id="CVE-2024-3094", graph=mock_graph)

    assert len(fallback_paths) == len(neo4j_paths)
    assert fallback_paths[0].finding_id == neo4j_paths[0].finding_id
    assert fallback_paths[0].reachability == neo4j_paths[0].reachability
    assert fallback_paths[0].freshness == neo4j_paths[0].freshness
    assert fallback_paths[0].confidence == neo4j_paths[0].confidence
    assert fallback_paths[0].risk.score == neo4j_paths[0].risk.score
    assert fallback_paths[0].risk.level == neo4j_paths[0].risk.level

    # Verify fallback code-impact matches seed.cypher (not old hardcoded crypto.py)
    impact = backend.get_code_impact("payments-api")
    assert impact is not None
    assert "src/payment_handler.py" in impact.files
    assert impact.owner == "Alice Smith"

    missing_repo = backend.get_code_impact("shipping-gateway")
    assert missing_repo is not None
    assert missing_repo.repo is None
    assert missing_repo.owner == "Eve Jackson"


# ---------------------------------------------------------------------------
# 5. API & FRONTEND TRANSPARENCY TESTS
# ---------------------------------------------------------------------------


def test_api_responses_and_transparency_contract() -> None:
    """Verify API endpoints expose provenance, freshness, reachability separation, and backward compatibility."""
    client = TestClient(app)

    health = client.get("/api/health").json()
    assert health["seed_parity"] is True
    assert health["simulated_actions_only"] is True
    assert "freshness_config" in health

    services = client.get("/api/services").json()
    assert len(services) == 10
    assert services[0]["provenance"]["evidence_type"] == "simulated"

    paths = client.get("/api/analysis/attack-paths?service_name=payments-api&cve_id=CVE-2024-3094").json()
    assert len(paths) >= 2
    p0 = paths[0]
    assert p0["reachability"]["graph_reachable"] is True
    assert p0["reachability"]["network_verified"] is False
    assert p0["reachability"]["exploitability_verified"] is False
    assert p0["confidence"] is None
    assert p0["freshness"] in ("stale", "unknown", "fresh", "expired")
    assert len(p0["evidence"]) == p0["hops"]
    assert p0["risk"]["score"] is not None
    assert len(p0["limitations"]) > 0

    # Code impact matches seed.cypher
    ci = client.get("/api/analysis/code-impact?service_name=payments-api").json()
    assert "src/payment_handler.py" in ci["files"]
    assert ci["owner"] == "Alice Smith"


def test_frontend_transparency_indicators_present() -> None:
    """Ensure frontend displays verification vs simulation status and removes fabricated crypto.py placeholders."""
    root = Path(__file__).resolve().parent.parent
    html = (root / "static" / "index.html").read_text(encoding="utf-8")
    js = (root / "static" / "app.js").read_text(encoding="utf-8")

    assert "src/transport/crypto.py" not in html
    assert "Verified Traversal Path" not in html
    assert "NETWORK VERIFIED" in js
    assert "EXPLOIT VERIFIED" in js
    assert "FRESHNESS" in js
    assert "Simulated" in html or "SIMULATED" in html

    streamlit_src = (root / "app" / "streamlit_app.py").read_text(encoding="utf-8")
    assert "Simulated" in streamlit_src
    assert "Network Verified" in streamlit_src
    assert "Exploit Verified" in streamlit_src
    assert "Potential Impact" in streamlit_src


# ---------------------------------------------------------------------------
# 6. PHASE 1.1 HARDENING & EDGE-CASE VALIDATION (CASES A-H, CYCLES, PARSER)
# ---------------------------------------------------------------------------


def test_risk_model_cases_a_through_h() -> None:
    """Validate risk separation (Potential Impact vs Evidence-Adjusted Risk) across Scenarios A-H."""
    # A. Critical CVSS, simulated-only evidence, unknown exploitability
    case_a = assess_risk(RiskInput(
        cvss=10.0, severity="CRITICAL", vulnerability_confirmed=None,
        network_verified=False, exploitability_verified=False,
        asset_criticality="Tier-1", crown_jewel_classification="RESTRICTED",
        network_exposure="direct", iam_privilege_level="none",
        hops=2, attack_path_count=1, confidence=None, freshness="stale",
        evidence_types=["simulated"],
    ))
    assert case_a.cvss_score == 10.0
    assert case_a.potential_impact_score is not None and case_a.potential_impact_score >= 7.5
    assert case_a.score is not None and case_a.score < case_a.potential_impact_score
    assert case_a.confidence is None
    assert case_a.assessment_basis == "stale_evidence"

    # B. Critical CVSS, independently verified network exposure, highly sensitive Crown Jewel
    case_b = assess_risk(RiskInput(
        cvss=10.0, severity="CRITICAL", vulnerability_confirmed=True,
        network_verified=True, exploitability_verified=True,
        asset_criticality="Tier-1", crown_jewel_classification="TOP-SECRET",
        network_exposure="direct", iam_privilege_level="admin",
        hops=2, attack_path_count=1, confidence=0.95, freshness="fresh",
        evidence_types=["verified"],
    ))
    assert case_b.score is not None and case_b.score > case_a.score
    assert case_b.assessment_basis == "verified"
    assert case_b.confidence == 0.95

    # C. Low CVSS, but highly privileged IAM access to a TOP-SECRET resource
    case_c = assess_risk(RiskInput(
        cvss=2.5, severity="LOW", vulnerability_confirmed=None,
        network_verified=False, exploitability_verified=False,
        asset_criticality="Tier-1", crown_jewel_classification="TOP-SECRET",
        network_exposure="iam", iam_privilege_level="admin",
        hops=4, attack_path_count=1, confidence=None, freshness="fresh",
        evidence_types=["observed"],
    ))
    assert case_c.cvss_score == 2.5
    assert case_c.potential_impact_score is not None and case_c.potential_impact_score >= 5.5
    assert case_c.score is not None and case_c.score > 3.5  # higher than low isolated CVE

    # D. High severity, vulnerability presence confirmed absent vs E. presence unknown
    case_d = assess_risk(RiskInput(
        cvss=8.5, severity="HIGH", vulnerability_confirmed=False,
        network_verified=True, exploitability_verified=False,
        asset_criticality="Tier-1", crown_jewel_classification="RESTRICTED",
        network_exposure="direct", iam_privilege_level="none",
        hops=2, attack_path_count=1, confidence=0.9, freshness="fresh",
        evidence_types=["verified"],
    ))
    case_e = assess_risk(RiskInput(
        cvss=8.5, severity="HIGH", vulnerability_confirmed=None,
        network_verified=False, exploitability_verified=False,
        asset_criticality="Tier-1", crown_jewel_classification="RESTRICTED",
        network_exposure="direct", iam_privilege_level="none",
        hops=2, attack_path_count=1, confidence=0.9, freshness="fresh",
        evidence_types=["observed"],
    ))
    assert case_d.assessment_basis == "confirmed_absent"
    assert case_d.score is not None and case_e.score is not None
    assert case_d.score < case_e.score  # unknown must NOT appear safer than confirmed absent

    # F. Stale evidence with high-risk path preserves potential impact while dampening overall risk
    case_f_fresh = assess_risk(RiskInput(
        cvss=9.5, severity="CRITICAL", vulnerability_confirmed=True,
        network_verified=True, exploitability_verified=False,
        asset_criticality="Tier-1", crown_jewel_classification="TOP-SECRET",
        network_exposure="direct", iam_privilege_level="write",
        hops=2, attack_path_count=1, confidence=0.9, freshness="fresh",
        evidence_types=["verified"],
    ))
    case_f_stale = assess_risk(RiskInput(**{**case_f_fresh.model_dump(), "cvss": 9.5, "severity": "CRITICAL", "vulnerability_confirmed": True, "network_verified": True, "exploitability_verified": False, "asset_criticality": "Tier-1", "crown_jewel_classification": "TOP-SECRET", "network_exposure": "direct", "iam_privilege_level": "write", "hops": 2, "attack_path_count": 1, "confidence": 0.9, "freshness": "stale", "evidence_types": ["verified"]}))
    assert case_f_stale.potential_impact_score == case_f_fresh.potential_impact_score
    assert case_f_stale.score < case_f_fresh.score  # type: ignore[operator]
    assert case_f_stale.assessment_basis == "stale_evidence"

    # G. Multiple attack paths increase score slightly without hops dominating
    case_g_one = assess_risk(RiskInput(
        cvss=8.0, severity="HIGH", crown_jewel_classification="RESTRICTED",
        network_exposure="direct", hops=2, attack_path_count=1, freshness="fresh", evidence_types=["observed"],
    ))
    case_g_many = assess_risk(RiskInput(
        cvss=8.0, severity="HIGH", crown_jewel_classification="RESTRICTED",
        network_exposure="direct", hops=2, attack_path_count=4, freshness="fresh", evidence_types=["observed"],
    ))
    assert case_g_many.score >= case_g_one.score  # type: ignore[operator]

    # H. Missing risk inputs -> unassessed
    case_h = assess_risk(RiskInput())
    assert case_h.score is None
    assert case_h.potential_impact_score is None
    assert case_h.level == "unassessed"


def test_invalid_timestamps_and_cycles_and_duplicate_conflicts() -> None:
    """Verify invalid timestamps sanitize safely, cycles terminate, and duplicate parallel edge conflicts surface."""
    from src.reachability_core import ReachabilityGraph
    from src.seed_loader import SeedEdge, SeedGraphData, SeedNode, _parse_cypher_map

    # 1. Invalid timestamp downgraded & sanitized
    bad_ts_prov = props_to_provenance({
        "source": "probe",
        "source_type": "api",
        "evidence_type": "verified",
        "last_verified": "not-a-timestamp",
        "last_seen": "also-invalid",
    })
    assert bad_ts_prov.evidence_type == "declared"
    assert bad_ts_prov.last_verified is None
    assert bad_ts_prov.last_seen is None

    # 2. Token-aware Cypher map parser preserves colons & boolean words inside strings
    parsed = _parse_cypher_map("{id: 'inc-1', summary: 'Error: true check: false port: 80', active: true, count: 2}")
    assert parsed["summary"] == "Error: true check: false port: 80"
    assert parsed["active"] is True
    assert parsed["count"] == 2

    # 3. Cyclic graph BFS terminates cleanly
    g = ReachabilityGraph()
    g.add_node("a1", "Asset", "node-1", "asset")
    g.add_node("a2", "Asset", "node-2", "asset")
    g.add_node("cj1", "CrownJewel", "Ledger", "crown_jewel")
    g.add_edge("a1", "a2", "REACHES")
    g.add_edge("a2", "a1", "REACHES")
    g.add_edge("a2", "cj1", "REACHES")
    cyclic_paths = g.find_attack_paths("a1", max_hops=5)
    assert len(cyclic_paths) == 1
    assert cyclic_paths[0].node_ids == ["a1", "a2", "cj1"]

    # 4. Duplicate conflicting relationships between the same nodes surface conflicts
    seed = SeedGraphData(source_path="test")
    nodes = [
        SeedNode(id="svc-1", label="Service", props={"id": "svc-1", "name": "svc-1", "tier": "Tier-1", "critical": True}),
        SeedNode(id="a-1", label="Asset", props={"id": "a-1", "name": "asset-1"}),
        SeedNode(id="cj-1", label="CrownJewel", props={"id": "cj-1", "name": "Vault", "classification": "RESTRICTED"}),
    ]
    for n in nodes:
        seed.nodes_by_id[n.id] = n
        seed.nodes_by_label.setdefault(n.label, []).append(n)
    seed.edges = [
        SeedEdge("svc-1", "Service", "a-1", "Asset", "RUNS_ON", {"source": "k8s", "source_type": "cloud_provider", "evidence_type": "observed"}),
        SeedEdge("a-1", "Asset", "cj-1", "CrownJewel", "REACHES", {"source": "aws-sg", "source_type": "cloud_provider", "evidence_type": "verified", "port": 5432, "present": True, "last_verified": "2026-12-02T10:00:00Z"}),
        SeedEdge("a-1", "Asset", "cj-1", "CrownJewel", "REACHES", {"source": "net-probe", "source_type": "scanner", "evidence_type": "observed", "port": 8443, "present": False, "last_seen": "2026-12-02T10:00:00Z"}),
    ]
    mem_backend = InMemoryGraphBackend(seed_data=seed)
    paths = mem_backend.find_attack_paths("svc-1")
    assert len(paths) == 1
    assert len(paths[0].conflicts) >= 1
    conflict_fields = {c.field for c in paths[0].conflicts}
    assert "present" in conflict_fields and "port" in conflict_fields
    # Exact ordered node_ids & relationship alignment
    for i, ev in enumerate(paths[0].evidence):
        assert ev.source_id == paths[0].path.node_ids[i]
        assert ev.target_id == paths[0].path.node_ids[i + 1]
        assert ev.relationship == paths[0].path.edges[i]


def test_complete_seed_relationship_coverage() -> None:
    """Verify seed_loader parses every node label and relationship type from data/seed.cypher."""
    data = load_seed_graph_data()
    for label in ("Service", "CrownJewel", "Asset", "Vulnerability", "Owner", "OnCall", "Repo", "File", "Function", "Identity", "Permission", "Incident", "Action", "RunbookStep", "MemoryEpisode"):
        assert len(data.nodes_by_label.get(label, [])) > 0, f"Missing seed nodes for {label}"

    rel_types = {e.rel_type for e in data.edges}
    for rel in ("HAS_VULN", "RUNS_ON", "REACHES", "OWNED_BY", "ON_CALL", "HAS_REPO", "CONTAINS", "DEFINES", "USES_IDENTITY", "HAS_PERMISSION", "GRANTS_ACCESS_TO", "AFFECTS", "HAS_ACTION", "FOLLOWS", "REMEMBERS", "SIMILAR_TO"):
        assert rel in rel_types, f"Missing relationship type {rel}"


def test_agent_tool_wrappers_accept_cve_id_and_mocked_backend() -> None:
    """Ensure SecurityAgent and CodeImpactAgent tool wrappers accept cve_id cleanly via shared service layer."""
    from unittest.mock import patch
    from src.agents.code_impact_agent import CodeImpactAgent
    from src.agents.security_agent import SecurityAgent
    from src.api.service_layer import ReachabilityService

    svc = ReachabilityService()
    with patch("src.api.service_layer.ping", return_value=False):
        sec = SecurityAgent(service_client=svc)
        code = CodeImpactAgent(service_client=svc)

        ap = sec._tool_find_attack_paths(service_name="payments-api", cve_id="CVE-2024-3094")
        ci = code._tool_get_code_impact(service_name="payments-api", cve_id="CVE-2024-3094")

    assert len(ap) >= 2
    assert ci is not None
    assert "src/payment_handler.py" in ci.files


