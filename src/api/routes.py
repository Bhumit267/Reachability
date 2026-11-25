"""FastAPI REST routing definitions adhering to backend architect standards."""

from typing import Any, Dict, List, Optional
from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel, Field

from src.api.service_layer import service

router = APIRouter(prefix="/api", tags=["Reachability Engine"])


class IncidentRequest(BaseModel):
    service_name: str = Field(..., description="Target service identifier or name", json_schema_extra={"example": "payments-api"})
    cve_id: str = Field(..., description="Vulnerability CVE ID", json_schema_extra={"example": "CVE-2024-3094"})


@router.get("/health", tags=["Health"], summary="System health check")
def get_health() -> Dict[str, Any]:
    """Check connectivity to graph backend and retrieve operational state."""
    return service.get_health()


@router.get("/services", tags=["Services & Vulnerabilities"], summary="List protected services")
def list_services() -> List[Dict[str, Any]]:
    """Retrieve all protected production services and their operational tiers."""
    return service.list_services()


@router.get("/services/{service_name}/vulnerabilities", tags=["Services & Vulnerabilities"], summary="List CVEs for service")
def list_vulnerabilities(service_name: str) -> List[Dict[str, Any]]:
    """Rank CVEs on assets hosting the selected service by CVSS severity and reachable paths."""
    return service.list_cves_for_service(service_name)


@router.get("/analysis/attack-paths", tags=["Attack Paths & Code Impact"], summary="Get traversable attack paths")
def get_attack_paths(
    service_name: str = Query(..., description="Name of the service", examples=["payments-api"]),
    cve_id: Optional[str] = Query(None, description="Optional CVE ID to scope the path", examples=["CVE-2024-3094"])
) -> List[Dict[str, Any]]:
    """Calculate direct and IAM-based reachability paths from service assets to crown jewels."""
    return service.get_attack_paths(service_name, cve_id)


@router.get("/analysis/code-impact", tags=["Attack Paths & Code Impact"], summary="Get code impact & ownership")
def get_code_impact(service_name: str = Query(..., description="Name of the service", examples=["payments-api"])) -> Dict[str, Any]:
    """Retrieve repository, affected files, functions, service owner, and on-call contact."""
    return service.get_code_impact(service_name)


@router.get("/graph/topology", tags=["Graph Topology"], summary="Retrieve graph nodes and relationships")
def get_topology() -> Dict[str, Any]:
    """Retrieve node-link graph data for interactive canvas rendering."""
    return service.get_topology()


@router.post("/incidents/investigate", tags=["Incidents & Containment"], summary="Run multi-agent investigation")
def investigate_incident(req: IncidentRequest) -> Dict[str, Any]:
    """Trigger Security and Code-Impact specialist agents to analyze the attack radius."""
    res = service.investigate(req.service_name, req.cve_id)
    if not res.get("success", False):
        raise HTTPException(status_code=400, detail=res.get("error", "Investigation failed"))
    return res


@router.post("/incidents/respond", tags=["Incidents & Containment"], summary="Execute autonomous containment")
def execute_containment(req: IncidentRequest) -> Dict[str, Any]:
    """Execute automated incident response runbook, isolate compromised assets, and verify containment."""
    try:
        return service.respond(req.service_name, req.cve_id)
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Containment execution failed: {str(exc)}")


@router.get("/incidents/{incident_id}/timeline", tags=["Incidents & Containment"], summary="Get action timeline")
def get_timeline(incident_id: str) -> List[Dict[str, Any]]:
    """Retrieve real-time telemetry action logs for an incident response."""
    return service.get_timeline(incident_id)


@router.get("/memory/episodes", tags=["Incidents & Containment"], summary="Retrieve episodic memory")
def get_memory(service_name: str = Query("payments-api", description="Service name")) -> List[Dict[str, Any]]:
    """Retrieve historical incident episodes and successful containment strategies."""
    return service.get_memory_episodes(service_name)
