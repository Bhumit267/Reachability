"""Security blast-radius agent evaluating vulnerability reachability to crown jewels."""

from typing import Any, Callable, Dict, List, Optional

from src.agents.base import BaseAgent
from src.config import Settings
from src.models import AgentResult, AttackPath, CveAssessment

SECURITY_AGENT_SYSTEM_PROMPT = """You are SecurityBlastRadiusAgent, an autonomous security agent specializing in graph reachability analysis.
Your job is to determine whether a given CVE on a target service exposes critical Crown Jewels.

Required Procedure:
1. Call get_affected_assets(service) to find the hosting assets.
2. Call rank_cves_by_reachability(service) to evaluate severity and reachability rank.
3. Call find_attack_paths(service, cve) to discover paths from vulnerable assets to Crown Jewels.

Response Guidelines:
- Clearly distinguish modeled graph connectivity from independently verified network reachability and exploitability.
- Report data provenance, freshness, and any conflicting observations honestly.
- If no crown jewel path or CVE association exists, state that explicitly without fabricating exposure.
- Do NOT prescribe remediation actions or call other agents.
- Ground your answer completely in the returned graph path."""


class SecurityAgent(BaseAgent):
    """Agent determining blast radius and attack paths from a CVE to Crown Jewels via shared service layer."""

    def __init__(
        self,
        settings: Optional[Settings] = None,
        llm_client: Optional[Callable[[List[Dict[str, Any]], List[Dict[str, Any]]], Dict[str, Any]]] = None,
        service_client: Optional[Any] = None,
    ) -> None:
        """Initialize the SecurityAgent and register blast-radius tools routed through ReachabilityService."""
        super().__init__(
            name="SecurityBlastRadiusAgent",
            system_prompt=SECURITY_AGENT_SYSTEM_PROMPT,
            settings=settings,
            llm_client=llm_client,
        )
        self._service_client = service_client
        self._last_attack_paths: List[AttackPath] = []
        self._register_security_tools()

    def _get_service(self) -> Any:
        if self._service_client is None:
            from src.api.service_layer import service
            self._service_client = service
        return self._service_client

    def _register_security_tools(self) -> None:
        """Register reachability, asset inspection, and attack path graph tools."""
        self.register_tool(
            name="find_attack_paths",
            func=self._tool_find_attack_paths,
            description="Find traversable paths from a service's assets to crown jewels with provenance and risk",
            parameters={
                "type": "object",
                "properties": {
                    "service": {"type": "string", "description": "Canonical service name, e.g. payments-api"},
                    "cve": {"type": "string", "description": "Specific CVE ID to filter by, e.g. CVE-2024-3094"},
                },
                "required": ["service"],
            },
        )
        self.register_tool(
            name="rank_cves_by_reachability",
            func=self._tool_rank_cves,
            description="Rank all CVEs affecting a service by severity, modeled reachability, and risk",
            parameters={
                "type": "object",
                "properties": {
                    "service": {"type": "string", "description": "Canonical service name, e.g. payments-api"}
                },
                "required": ["service"],
            },
        )
        self.register_tool(
            name="get_affected_assets",
            func=self._tool_get_assets,
            description="List all host/database/queue assets running the specified service",
            parameters={
                "type": "object",
                "properties": {
                    "service": {"type": "string", "description": "Canonical service name, e.g. payments-api"}
                },
                "required": ["service"],
            },
        )

    def _tool_find_attack_paths(
        self,
        service: Optional[str] = None,
        service_name: Optional[str] = None,
        cve: Optional[str] = None,
        cve_id: Optional[str] = None,
        **_ignored: Any,
    ) -> List[AttackPath]:
        """Wrap service.find_attack_paths_models handling parameter aliases and preserving CVE scope."""
        target = (service or service_name or "").strip()
        scoped_cve = (cve or cve_id or "").strip() or None
        paths = self._get_service().find_attack_paths_models(service_name=target, cve_id=scoped_cve)
        self._last_attack_paths = list(paths)
        return paths

    def _tool_rank_cves(
        self, service: Optional[str] = None, service_name: Optional[str] = None, **_ignored: Any
    ) -> List[CveAssessment]:
        """Wrap service.rank_cves_models handling service parameter aliases."""
        target = (service or service_name or "").strip()
        return self._get_service().rank_cves_models(target)

    def _tool_get_assets(
        self, service: Optional[str] = None, service_name: Optional[str] = None, **_ignored: Any
    ) -> List[str]:
        """Wrap service.get_affected_assets handling service parameter aliases."""
        target = (service or service_name or "").strip()
        return self._get_service().get_affected_assets(target)

    def analyze(self, service: str, cve: str) -> AgentResult:
        """Execute blast-radius analysis for a specific CVE on a service via the shared service layer."""
        svc_client = self._get_service()
        self._last_attack_paths = []
        validation = svc_client.validate_service_cve_model(service, cve)
        db_status = svc_client.get_backend_status()

        if not validation.valid:
            if not validation.service_exists:
                err_code = "SERVICE_NOT_FOUND"
            elif not validation.cve_exists:
                err_code = "CVE_NOT_FOUND"
            else:
                err_code = "CVE_NOT_AFFECTING_SERVICE"

            return AgentResult(
                success=False,
                answer=f"No finding produced: {validation.error}",
                graph_path=None,
                graph_paths=[],
                tool_calls=[],
                raw={
                    "error": err_code,
                    "validation": validation.model_dump(),
                    "database_status": db_status,
                },
            )

        task = (
            f"Analyze the blast radius and reachability of {cve} on {service}.\n"
            f"Determine affected infrastructure, reachability ranking, provenance, conflicts, and shortest path to Crown Jewels."
        )
        context = {"service": service, "cve": cve}
        result = self.run(task=task, context=context)

        if not result.success:
            result.raw["database_status"] = svc_client.get_backend_status()
            return result

        # Preserve full AttackPath evidence, conflicts, freshness, and database posture
        paths = self._last_attack_paths or svc_client.find_attack_paths_models(service_name=service, cve_id=cve)
        if paths:
            top = paths[0]
            result.raw["attack_paths"] = [p.model_dump() for p in paths]
            result.raw["reachability"] = top.reachability.model_dump()
            result.raw["freshness"] = top.freshness
            result.raw["conflicts"] = [c.model_dump() for p in paths for c in p.conflicts]
            result.raw["risk"] = top.risk.model_dump()
            result.raw["limitations"] = top.limitations
            if not result.graph_paths:
                result.graph_paths = [p.path for p in paths]
            if result.graph_path is None:
                result.graph_path = top.path
            # When using deterministic fallback text, enrich summary with explicit top-path trust posture
            if "Tool output summary:" in result.answer:
                result.answer = (
                    f"{top.explanation} Freshness: {top.freshness}. "
                    f"Network verified: {top.reachability.network_verified}, "
                    f"exploitability verified: {top.reachability.exploitability_verified}."
                )
        else:
            result.success = False
            result.graph_path = None
            result.graph_paths = []
            result.raw["error"] = "NO_ATTACK_PATH_FOUND"
            result.raw["attack_paths"] = []
            result.answer = f"No modeled attack path connects {service} ({cve}) to any Crown Jewel."

        result.raw["database_status"] = svc_client.get_backend_status()
        return result
