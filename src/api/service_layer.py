"""Service layer handling graph operations with unified Neo4j and fallback parity."""

from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional, Tuple, TypeVar

from src.config import get_settings
from src.db import ping
from src.in_memory_graph import InMemoryGraphBackend
from src.models import (
    AttackPath,
    CodeImpact,
    CveAssessment,
    OwnerOnCall,
    ServiceCveValidation,
    ServiceModel,
)
from src.orchestrator import run_incident, validate_service_cve
import src.queries as queries
from src.reachability_core import IS_RUST_CORE_LOADED

T = TypeVar("T")


class ReachabilityService:
    """Orchestrates graph-native security analysis and containment with unified fallback parity."""

    def __init__(self, fallback_backend: Optional[InMemoryGraphBackend] = None) -> None:
        self.fallback_backend = fallback_backend or InMemoryGraphBackend()
        self.graph_engine = self.fallback_backend.graph_engine
        self._timeline_store: Dict[str, List[Dict[str, Any]]] = {}
        self.last_db_status: Dict[str, Any] = {
            "neo4j_available": False,
            "backend_mode": "in-memory-fallback",
            "fallback_used": True,
            "error": None,
        }

    def _query_with_fallback(
        self,
        live_fn: Callable[[], T],
        fallback_fn: Callable[[], T],
    ) -> Tuple[T, Dict[str, Any]]:
        """Execute a live Neo4j query when available; only fall back if Neo4j is unreachable or errors.

        Empty live Neo4j results are returned as-is rather than silently falling back to seed data.
        """
        if ping():
            try:
                result = live_fn()
                status = {
                    "neo4j_available": True,
                    "backend_mode": "live-neo4j",
                    "fallback_used": False,
                    "error": None,
                }
                self.last_db_status = status
                return result, status
            except Exception as exc:
                err_msg = str(exc)
                status = {
                    "neo4j_available": False,
                    "backend_mode": "in-memory-fallback",
                    "fallback_used": True,
                    "error": err_msg,
                }
                self.last_db_status = status
                return fallback_fn(), status

        status = {
            "neo4j_available": False,
            "backend_mode": "in-memory-fallback",
            "fallback_used": True,
            "error": "Neo4j database is unreachable",
        }
        self.last_db_status = status
        return fallback_fn(), status

    def get_backend_status(self) -> Dict[str, Any]:
        """Return the latest database availability and fallback posture."""
        return dict(self.last_db_status)

    def get_health(self) -> Dict[str, Any]:
        """Check system, database, traversal engine, and freshness configuration health."""
        online = ping()
        cfg = get_settings()
        return {
            "status": "healthy",
            "neo4j_connected": online,
            "rust_core_active": IS_RUST_CORE_LOADED,
            "graph_engine": (
                "Rust (PyO3 native extension)"
                if IS_RUST_CORE_LOADED
                else "Python Bridge (petgraph-compatible fallback)"
            ),
            "backend_mode": "live-neo4j" if online else "in-memory-fallback",
            "seed_source": self.fallback_backend.data.source_path,
            "seed_parity": True,
            "trust_model": "provenance-aware-v1",
            "simulated_actions_only": True,
            "freshness_config": {
                "stale_hours": cfg.freshness_stale_hours,
                "observed_ttl_hours": cfg.freshness_observed_ttl_hours,
                "verified_ttl_hours": cfg.freshness_verified_ttl_hours,
            },
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }

    def list_service_models(self) -> List[ServiceModel]:
        """Return typed ServiceModel records from Neo4j or fallback backend."""
        models, _ = self._query_with_fallback(
            queries.get_all_service_models,
            self.fallback_backend.get_all_services,
        )
        return models

    def list_services(self) -> List[Dict[str, Any]]:
        """List all monitored services with provenance and freshness metadata."""
        return [m.model_dump() for m in self.list_service_models()]

    def get_affected_assets(self, service_name: str) -> List[str]:
        """Return infrastructure asset names hosting the specified service."""
        assets, _ = self._query_with_fallback(
            lambda: queries.get_affected_assets(service_name),
            lambda: self.fallback_backend.get_affected_assets(service_name),
        )
        return assets

    def rank_cves_models(self, service_name: str) -> List[CveAssessment]:
        """Return typed CveAssessment records from Neo4j or fallback backend."""
        assessments, _ = self._query_with_fallback(
            lambda: queries.rank_cves_by_reachability(service_name),
            lambda: self.fallback_backend.rank_cves_by_reachability(service_name),
        )
        return assessments

    def list_cves_for_service(self, service_name: str) -> List[Dict[str, Any]]:
        """List and rank CVEs affecting a given service using identical graph logic in both modes."""
        return [a.model_dump() for a in self.rank_cves_models(service_name)]

    def find_attack_paths_models(
        self, service_name: str, cve_id: Optional[str] = None
    ) -> List[AttackPath]:
        """Return typed AttackPath records with provenance, freshness, conflicts, and risk scores."""
        paths, _ = self._query_with_fallback(
            lambda: queries.find_attack_paths(service_name, cve_id),
            lambda: self.fallback_backend.find_attack_paths(service_name, cve_id),
        )
        return paths

    def get_attack_paths(self, service_name: str, cve_id: Optional[str] = None) -> List[Dict[str, Any]]:
        """Retrieve attack paths enriched with per-hop provenance, freshness, limitations, and risk score."""
        return [p.model_dump() for p in self.find_attack_paths_models(service_name, cve_id)]

    def get_code_impact_model(self, service_name: str) -> Optional[CodeImpact]:
        """Return typed CodeImpact record from Neo4j or fallback backend."""
        impact, _ = self._query_with_fallback(
            lambda: queries.get_code_impact(service_name),
            lambda: self.fallback_backend.get_code_impact(service_name),
        )
        return impact

    def get_code_impact(self, service_name: str) -> Dict[str, Any]:
        """Retrieve repository, affected code files, functions, service owner, and on-call info."""
        impact = self.get_code_impact_model(service_name)
        if impact is None:
            return {
                "service": service_name,
                "repo": None,
                "repository": None,
                "files": [],
                "functions": [],
                "owner": None,
                "on_call": None,
                "code_path": None,
                "ownership_path": None,
            }

        dumped = impact.model_dump()
        dumped["repository"] = dumped.get("repo")
        return dumped

    def get_owners_and_oncall_model(self, service_name: str) -> Optional[OwnerOnCall]:
        """Return typed OwnerOnCall record from Neo4j or fallback backend."""
        owner, _ = self._query_with_fallback(
            lambda: queries.get_owners_and_oncall(service_name),
            lambda: self.fallback_backend.get_owners_and_oncall(service_name),
        )
        return owner

    def validate_service_cve_model(self, service_name: str, cve_id: str) -> ServiceCveValidation:
        """Validate whether a service exists and is affected by the given CVE."""
        val, _ = self._query_with_fallback(
            lambda: validate_service_cve(service_name, cve_id),
            lambda: self.fallback_backend.validate_service_cve(service_name, cve_id),
        )
        return val

    def get_topology(self) -> Dict[str, Any]:
        """Return graph nodes and links with provenance and freshness for canvas rendering."""
        topo, _ = self._query_with_fallback(
            queries.get_topology_data,
            self.fallback_backend.get_topology,
        )
        return topo

    def investigate(self, service_name: str, cve_id: str) -> Dict[str, Any]:
        """Run unified security and code-impact specialist agents using the shared service layer."""
        from src.agents.code_impact_agent import CodeImpactAgent
        from src.agents.security_agent import SecurityAgent

        val = self.validate_service_cve_model(service_name, cve_id)
        db_status = self.get_backend_status()
        if not val.valid:
            return {
                "success": False,
                "error": val.error,
                "database_status": db_status,
            }

        sec_agent = SecurityAgent(service_client=self)
        code_agent = CodeImpactAgent(service_client=self)

        sec_res = sec_agent.analyze(service_name, cve_id)
        code_res = code_agent.analyze(service_name, cve_id)

        sec_dump = sec_res.model_dump()
        sec_dump["path_found"] = bool(sec_res.graph_path is not None)
        sec_dump["reachability"] = sec_res.raw.get("reachability")

        return {
            "success": bool(sec_res.success and code_res.success),
            "service": service_name,
            "cve": cve_id,
            "security_analysis": sec_dump,
            "code_impact": code_res.model_dump(),
            "database_status": self.get_backend_status(),
            "modeled_only": True,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }

    def respond(self, service_name: str, cve_id: str) -> Dict[str, Any]:
        """Execute simulated autonomous containment runbook and store timeline results."""
        if ping():
            try:
                run = run_incident(service_name, cve_id)
                actions_out = [
                    {
                        "id": a.get("details", {}).get("action_id") or f"act-{idx}",
                        "type": a.get("action_type", "ACTION"),
                        "target": a.get("target", ""),
                        "status": a.get("status", "SUCCESS"),
                        "log": a.get("log_line", ""),
                        "executed_at": a.get("timestamp", ""),
                    }
                    for idx, a in enumerate(run.timeline)
                ]
                self._timeline_store[run.incident_id] = actions_out
                dumped = run.model_dump()
                dumped["actions"] = actions_out
                dumped["simulated_actions"] = True
                return dumped
            except Exception:
                pass

        val = self.fallback_backend.validate_service_cve(service_name, cve_id)
        if not val.valid:
            return {
                "incident_id": "uncreated",
                "status": "failed",
                "service_name": service_name,
                "cve": cve_id,
                "actions": [],
                "simulated_actions": True,
                "message": f"Validation Error: {val.error}",
            }

        paths = self.fallback_backend.find_attack_paths(service_name, cve_id)
        if not paths:
            return {
                "incident_id": "uncreated",
                "status": "failed",
                "service_name": service_name,
                "cve": cve_id,
                "actions": [],
                "simulated_actions": True,
                "message": f"Aborted: No modeled Crown Jewel attack path found for {cve_id} on {service_name}.",
            }

        inc_id = f"inc-{datetime.now(timezone.utc).strftime('%H%M%S')}"
        self.fallback_backend.create_incident(inc_id, service_name, cve_id)
        primary_asset = val.affected_assets[0]
        owner_info = self.fallback_backend.get_owners_and_oncall(service_name)
        oncall = owner_info.oncall_name if owner_info else "Unassigned"
        owner = owner_info.owner_name if owner_info else "Unassigned"
        ts = datetime.now(timezone.utc).isoformat()

        simulated_steps = [
            ("ISOLATE_HOST", primary_asset, f"[SIMULATED] Quarantined host '{primary_asset}' via security group cut."),
            ("OPEN_TICKET", f"SEC-{abs(hash(service_name + cve_id)) % 9000 + 1000}", f"[SIMULATED] Opened remediation ticket assigned to {owner}."),
            ("PAGE_ONCALL", oncall, f"[SIMULATED] Dispatched alert to '{oncall}' for service '{service_name}'."),
            ("SWITCH_RUNBOOK_STEP", "VPC Security Group Egress Lockdown", "[SIMULATED] Honored historical episode; applied subnet egress lockdown."),
        ]
        actions_out = []
        for act_type, target, log_line in simulated_steps:
            aid = self.fallback_backend.record_incident_action(inc_id, act_type, target, "SUCCESS", log_line, timestamp=ts)
            actions_out.append(
                {
                    "id": aid,
                    "type": act_type,
                    "target": target,
                    "status": "SUCCESS",
                    "log": log_line,
                    "executed_at": ts,
                    "simulated": True,
                }
            )
        self.fallback_backend.close_incident(inc_id, status="contained")
        self._timeline_store[inc_id] = actions_out
        return {
            "incident_id": inc_id,
            "status": "contained",
            "service_name": service_name,
            "cve": cve_id,
            "actions": actions_out,
            "simulated_actions": True,
            "message": f"Simulated containment runbook complete for {service_name} (no live cloud resources were modified).",
        }

    def get_timeline(self, incident_id: str) -> List[Dict[str, Any]]:
        """Get containment telemetry logs for an incident."""
        if incident_id in self._timeline_store:
            return self._timeline_store[incident_id]
        actions, _ = self._query_with_fallback(
            lambda: queries.get_incident_actions(incident_id),
            lambda: self.fallback_backend.get_incident_actions(incident_id),
        )
        return actions

    def get_memory_episodes(self, service_name: str) -> List[Dict[str, Any]]:
        """Retrieve historical incident episodes scoped strictly to the requested service."""
        episodes, _ = self._query_with_fallback(
            lambda: queries.find_similar_incidents(service_name),
            lambda: self.fallback_backend.find_similar_incidents(service_name),
        )
        return [e.model_dump() for e in episodes]


service = ReachabilityService()
