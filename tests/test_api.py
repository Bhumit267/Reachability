"""Tests for Reachability FastAPI backend routes and endpoints."""

from fastapi.testclient import TestClient
from src.api.app import app

client = TestClient(app)


def test_health_endpoint() -> None:
    """Verify that /api/health returns healthy operational status."""
    res = client.get("/api/health")
    assert res.status_code == 200
    data = res.json()
    assert data["status"] == "healthy"
    assert "backend_mode" in data


def test_services_endpoint() -> None:
    """Verify that /api/services returns list of protected services."""
    res = client.get("/api/services")
    assert res.status_code == 200
    services = res.json()
    assert len(services) >= 1
    assert any(s["name"] == "payments-api" for s in services)


def test_vulnerabilities_endpoint() -> None:
    """Verify that /api/services/{name}/vulnerabilities returns ranked CVEs."""
    res = client.get("/api/services/payments-api/vulnerabilities")
    assert res.status_code == 200
    vulns = res.json()
    assert len(vulns) >= 1
    assert any("CVE-" in v["cve_id"] for v in vulns)


def test_attack_paths_endpoint() -> None:
    """Verify attack path analysis returns traversable path evidence."""
    res = client.get("/api/analysis/attack-paths?service_name=payments-api&cve_id=CVE-2024-3094")
    assert res.status_code == 200
    paths = res.json()
    assert isinstance(paths, list)
    if paths:
        assert "path" in paths[0]
        assert "crown_jewel" in paths[0]


def test_code_impact_endpoint() -> None:
    """Verify code impact analysis returns repo and owner information."""
    res = client.get("/api/analysis/code-impact?service_name=payments-api")
    assert res.status_code == 200
    data = res.json()
    assert "repository" in data
    assert "owner" in data
    assert "on_call" in data


def test_topology_endpoint() -> None:
    """Verify graph topology returns nodes and links for canvas rendering."""
    res = client.get("/api/graph/topology")
    assert res.status_code == 200
    data = res.json()
    assert "nodes" in data
    assert "edges" in data
    assert len(data["nodes"]) > 0


def test_incident_response_endpoint() -> None:
    """Verify autonomous containment execution endpoint."""
    res = client.post("/api/incidents/respond", json={"service_name": "payments-api", "cve_id": "CVE-2024-3094"})
    assert res.status_code == 200
    data = res.json()
    assert "status" in data
    assert "actions" in data
    assert len(data["actions"]) > 0


def test_static_index_serving() -> None:
    """Verify root / serves the interactive single-page app HTML."""
    res = client.get("/")
    assert res.status_code == 200
    assert "REACHABILITY" in res.text
    assert "<canvas" in res.text
