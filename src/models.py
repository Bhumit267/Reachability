"""Pydantic data models for graph queries, attack paths, provenance, and agent communication."""

from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field

from src.provenance import (
    ConflictRecord,
    FreshnessAssessment,
    FreshnessStatus,
    ProvenanceRecord,
)
from src.risk import RiskAssessment


class GraphPath(BaseModel):
    """Sequence of node and edge identifiers representing a path in the graph."""

    nodes: List[str] = Field(default_factory=list, description="Ordered list of node names or IDs")
    node_ids: List[str] = Field(default_factory=list, description="Ordered canonical node IDs when available")
    edges: List[str] = Field(default_factory=list, description="Ordered list of edge relationship types")
    readable: str = Field(..., description="Human-readable representation of the graph path")


class ReachabilityStatus(BaseModel):
    """Explicit separation between graph connectivity and independently verified real-world reachability."""

    graph_reachable: bool = Field(default=False, description="True if a path exists in the modeled graph")
    network_verified: bool = Field(
        default=False, description="True only if actual network connectivity was independently verified and fresh"
    )
    exploitability_verified: bool = Field(
        default=False, description="True only if real-world exploitability was independently verified and fresh"
    )


class RelationshipEvidence(BaseModel):
    """Evidence, provenance, and freshness metadata for a single hop in an attack path."""

    source_node: str = Field(..., description="Source node display name or ID")
    source_id: Optional[str] = Field(default=None, description="Canonical source node ID")
    source_label: str = Field(default="Node", description="Graph label of source node")
    relationship: str = Field(..., description="Relationship type connecting source to target")
    target_node: str = Field(..., description="Target node display name or ID")
    target_id: Optional[str] = Field(default=None, description="Canonical target node ID")
    target_label: str = Field(default="Node", description="Graph label of target node")
    provenance: ProvenanceRecord = Field(default_factory=ProvenanceRecord)
    freshness: FreshnessAssessment = Field(default_factory=FreshnessAssessment)
    details: Dict[str, Any] = Field(default_factory=dict, description="Domain properties on the edge (e.g. port, protocol)")


class AttackPath(BaseModel):
    """Attack trajectory from an exposed service or asset to a critical Crown Jewel."""

    finding_id: str = Field(default="finding-unidentified", description="Deterministic finding identifier")
    service: str = Field(default="", description="Starting service name")
    asset: Optional[str] = Field(default=None, description="Exposed hosting asset involved in the path")
    vulnerability: Optional[str] = Field(default=None, description="Vulnerability CVE ID scoped to the path")
    target: str = Field(default="", description="Target crown jewel asset")
    path: GraphPath = Field(..., description="Traversed graph path")
    crown_jewel: str = Field(..., description="Target crown jewel asset")
    hops: int = Field(..., ge=1, description="Number of hops in the path")
    risk_score: float = Field(default=0.0, ge=0.0, le=10.0, description="Numeric risk score (0-10) for compatibility")
    reachability: ReachabilityStatus = Field(default_factory=ReachabilityStatus)
    evidence: List[RelationshipEvidence] = Field(default_factory=list, description="Ordered per-hop provenance evidence")
    confidence: Optional[float] = Field(default=None, ge=0.0, le=1.0, description="Aggregate evidence confidence or null")
    freshness: FreshnessStatus = Field(default="unknown", description="Aggregate path freshness status")
    freshness_details: Optional[FreshnessAssessment] = Field(default=None)
    conflicts: List[ConflictRecord] = Field(default_factory=list)
    risk: RiskAssessment = Field(default_factory=RiskAssessment)
    assumptions: List[str] = Field(default_factory=list, description="Modeling assumptions behind this path")
    limitations: List[str] = Field(default_factory=list, description="Known evidence gaps and verification limitations")
    explanation: str = Field(default="", description="Plain-language explanation of why the path was returned")


class CveAssessment(BaseModel):
    """Vulnerability assessment ranked by reachability to crown jewels."""

    cve: str = Field(..., description="CVE identifier")
    cve_id: Optional[str] = Field(default=None, description="Alias of cve for frontend compatibility")
    title: str = Field(default="", description="Vulnerability title")
    severity: str = Field(..., description="Vulnerability severity level")
    cvss: Optional[float] = Field(default=None, ge=0.0, le=10.0, description="Base CVSS reference score")
    affected_assets: List[str] = Field(default_factory=list, description="Assets running the vulnerable software")
    asset_id: Optional[str] = Field(default=None, description="Primary affected asset ID or name")
    reachable_crown_jewels: List[str] = Field(
        default_factory=list, description="Crown jewels reachable from affected assets"
    )
    reachable: bool = Field(default=False, description="True if a graph path reaches a crown jewel")
    reachability: ReachabilityStatus = Field(default_factory=ReachabilityStatus)
    attack_paths_count: int = Field(default=0, ge=0)
    crown_jewels: List[str] = Field(default_factory=list, description="Alias for reachable_crown_jewels")
    rank_reason: str = Field(..., description="Explanation of why this CVE received this priority")
    summary: str = Field(default="", description="Concise vulnerability context and limitations summary")
    provenance: ProvenanceRecord = Field(default_factory=ProvenanceRecord)
    freshness: FreshnessStatus = Field(default="unknown")
    risk: Optional[RiskAssessment] = Field(default=None)

class ServiceCveValidation(BaseModel):
    """Validation outcome for a service and CVE pairing against graph topology."""

    valid: bool = Field(..., description="Whether the CVE affects an asset hosting the service")
    service_exists: bool = Field(default=False, description="Whether the service node exists")
    cve_exists: bool = Field(default=False, description="Whether the CVE exists in the vulnerability catalog")
    affected_assets: List[str] = Field(default_factory=list, description="Assets running the service affected by the CVE")
    error: Optional[str] = Field(default=None, description="Rejection reason if validation failed")

    def __bool__(self) -> bool:
        return self.valid


class CodeImpact(BaseModel):
    """Code exposure and ownership mapping for a vulnerable service."""

    service: str = Field(..., description="Name of the vulnerable service")
    repo: Optional[str] = Field(default=None, description="Repository containing service code")
    files: List[str] = Field(default_factory=list, description="Exposed code files")
    functions: List[str] = Field(default_factory=list, description="Exposed code functions")
    owner: Optional[str] = Field(default=None, description="Lead engineer or owner of the service")
    on_call: Optional[str] = Field(default=None, description="Active on-call engineer or rotation")
    code_path: Optional[GraphPath] = Field(
        default=None, description="Graph path connecting service to code repository, files, and functions"
    )
    ownership_path: Optional[GraphPath] = Field(
        default=None, description="Graph path connecting service to lead owner and on-call engineer"
    )
    path: Optional[GraphPath] = Field(
        default=None, description="Primary graph path for backwards compatibility"
    )


class MemoryEpisodeModel(BaseModel):
    """Record of a past incident response episode for agent memory recall."""

    id: str = Field(..., description="Unique episode identifier")
    summary: str = Field(..., description="Concise synopsis of the incident response")
    service: str = Field(..., description="Target service affected")
    outcome: str = Field(..., description="Resolution outcome or key takeaway")
    runbook_step: str = Field(..., description="Specific runbook step executed or failed")
    success: bool = Field(..., description="Whether the response step succeeded")
    timestamp: str = Field(..., description="ISO-8601 timestamp of the incident memory")


class ServiceModel(BaseModel):
    """Service metadata registered in the knowledge graph."""

    id: str = Field(..., description="Service node ID")
    name: str = Field(..., description="Canonical service name")
    tier: str = Field(..., description="Service criticality tier")
    critical: bool = Field(..., description="Whether the service is mission critical")
    language: str = Field(..., description="Primary programming language")
    provenance: ProvenanceRecord = Field(default_factory=ProvenanceRecord)
    freshness: FreshnessStatus = Field(default="unknown")


class OwnerOnCall(BaseModel):
    """Ownership and on-call operational contact details for a service."""

    service: str = Field(..., description="Service name")
    owner_name: str = Field(..., description="Owner full name")
    owner_email: str = Field(..., description="Owner email address")
    team: str = Field(..., description="Engineering team name")
    oncall_name: str = Field(..., description="On-call schedule or personnel name")
    oncall_phone: str = Field(..., description="On-call contact telephone number")
    oncall_schedule: str = Field(..., description="Active on-call shift schedule")
    active: bool = Field(..., description="Whether on-call rotation is currently active")


class TimelineEvent(BaseModel):
    """Individual chronological milestone in an incident lifecycle."""

    event_type: str = Field(..., description="Category: ACTION, RUNBOOK_STEP, or ALERT")
    name: str = Field(..., description="Event name or action identifier")
    status: str = Field(..., description="Execution status")
    timestamp: str = Field(..., description="Timestamp of execution")
    details: str = Field(default="", description="Detailed notes, failure reasons, or target")


class IncidentTimeline(BaseModel):
    """Aggregated timeline of actions and runbook executions for an incident."""

    incident_id: str = Field(..., description="Incident identifier")
    title: str = Field(..., description="Incident title")
    service: str = Field(..., description="Affected service")
    events: List[TimelineEvent] = Field(default_factory=list, description="Chronological incident events")


class ToolCallRecord(BaseModel):
    """Log record of an individual tool execution by an agent."""

    name: str = Field(..., description="Name of the invoked tool")
    args: dict = Field(default_factory=dict, description="Arguments passed to the tool")
    result_summary: str = Field(..., description="Summary of the tool output")
    timestamp: str = Field(..., description="ISO-8601 execution timestamp")


class AgentResult(BaseModel):
    """Structured output returned by an agent execution."""

    success: bool = Field(default=True, description="Whether execution succeeded with valid graph path")
    answer: str = Field(..., description="Final response or decision")
    graph_path: Optional[GraphPath] = Field(default=None, description="Cypher-derived graph path justifying decision")
    graph_paths: List[GraphPath] = Field(default_factory=list, description="All Cypher-derived graph paths justifying decision")
    tool_calls: List[dict] = Field(default_factory=list, description="Chronological log of tool calls")
    raw: dict = Field(default_factory=dict, description="Raw LLM payload or internal metadata")


class ActionResult(BaseModel):
    """Execution record for an automated incident action or runbook modification."""

    action_type: str = Field(..., description="Action classification, e.g. ISOLATE_HOST")
    target: str = Field(..., description="Action target entity, host, ticket, or engineer")
    status: str = Field(default="SUCCESS", description="Execution status: SUCCESS or FAILED")
    timestamp: str = Field(..., description="ISO-8601 timestamp of execution")
    log_line: str = Field(..., description="Human-readable audit log message")
    details: Dict[str, Any] = Field(default_factory=dict, description="Supplemental action parameters")


class CommanderResult(BaseModel):
    """Aggregated incident command result including timeline, paths, and memory influence."""

    incident_id: str = Field(..., description="Incident identifier")
    service: str = Field(..., description="Target service affected")
    cve: str = Field(..., description="Target CVE identifier")
    summary: str = Field(..., description="Incident command summary")
    action_timeline: List[Dict[str, Any]] = Field(default_factory=list, description="Chronological action timeline")
    graph_paths: List[GraphPath] = Field(default_factory=list, description="All graph paths justifying decisions")
    memory_influence: str = Field(..., description="Detailed explanation of memory recall influence")
    episode_id: Optional[str] = Field(default=None, description="Persisted incident memory episode identifier")
    success: bool = Field(default=True, description="Overall execution status")


class IncidentRun(BaseModel):
    """End-to-end coordinated incident investigation, remediation, and resolution run."""

    incident_id: str = Field(..., description="Unique incident identifier")
    service: str = Field(..., description="Target service affected")
    cve: str = Field(..., description="Target CVE identifier")
    blast_radius: AgentResult = Field(..., description="Blast radius security agent analysis result")
    code_impact: AgentResult = Field(..., description="Code exposure and ownership agent analysis result")
    commander_result: CommanderResult = Field(..., description="Autonomous commander remediation execution result")
    timeline: List[Dict[str, Any]] = Field(default_factory=list, description="Ordered chronological event timeline")
    status: str = Field(default="contained", description="Final incident status: contained or failed")
    memory_written: Optional[str] = Field(default=None, description="Identifier of the persisted memory episode")
    all_graph_paths: List[GraphPath] = Field(default_factory=list, description="All graph paths discovered and cited")





