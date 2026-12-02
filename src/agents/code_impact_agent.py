"""Code-impact agent mapping services to repositories, code files, functions, and owners."""

from typing import Any, Callable, Dict, List, Optional

from src.agents.base import BaseAgent
from src.config import Settings
from src.models import AgentResult, CodeImpact, OwnerOnCall

CODE_IMPACT_SYSTEM_PROMPT = """You are CodeImpactAgent, an autonomous security agent mapping vulnerabilities to code repositories, source files, functions, and responsible engineers.

Required Procedure:
1. Call get_code_impact(service) to map service -> repo -> files -> functions -> owner -> on-call.
2. Call get_owners_and_oncall(service) to retrieve engineer ownership and active on-call shift details.

Response Guidelines:
- Write exactly 3 to 5 concise sentences.
- Specifically state:
  a) The repository name and key exposed files and functions (or state explicitly if unmapped).
  b) The service owner and active on-call engineer/schedule (or state explicitly if unassigned).
- Do NOT fabricate repository files, owners, or remediation verification.
- Ground your answer in the returned graph path."""


class CodeImpactAgent(BaseAgent):
    """Agent determining code exposure, function entry points, and owner notification paths via shared service layer."""

    def __init__(
        self,
        settings: Optional[Settings] = None,
        llm_client: Optional[Callable[[List[Dict[str, Any]], List[Dict[str, Any]]], Dict[str, Any]]] = None,
        service_client: Optional[Any] = None,
    ) -> None:
        """Initialize CodeImpactAgent and register tools routed through ReachabilityService."""
        super().__init__(
            name="CodeImpactAgent",
            system_prompt=CODE_IMPACT_SYSTEM_PROMPT,
            settings=settings,
            llm_client=llm_client,
        )
        self._service_client = service_client
        self._last_code_impact: Optional[CodeImpact] = None
        self._register_code_tools()

    def _get_service(self) -> Any:
        if self._service_client is None:
            from src.api.service_layer import service
            self._service_client = service
        return self._service_client

    def _register_code_tools(self) -> None:
        """Register code impact and on-call directory graph tools."""
        self.register_tool(
            name="get_code_impact",
            func=self._tool_get_code_impact,
            description="Map a service to its repository, source files, declared functions, owner, and on-call",
            parameters={
                "type": "object",
                "properties": {
                    "service": {"type": "string", "description": "Canonical service name, e.g. payments-api"}
                },
                "required": ["service"],
            },
        )
        self.register_tool(
            name="get_owners_and_oncall",
            func=self._tool_get_owners_and_oncall,
            description="Look up lead owner and on-call contact details for the specified service",
            parameters={
                "type": "object",
                "properties": {
                    "service": {"type": "string", "description": "Canonical service name, e.g. payments-api"}
                },
                "required": ["service"],
            },
        )

    def _tool_get_code_impact(
        self, service: Optional[str] = None, service_name: Optional[str] = None, **_ignored: Any
    ) -> Optional[CodeImpact]:
        """Wrap service.get_code_impact_model handling service parameter aliases."""
        target = (service or service_name or "").strip()
        impact = self._get_service().get_code_impact_model(target)
        self._last_code_impact = impact
        return impact

    def _tool_get_owners_and_oncall(
        self, service: Optional[str] = None, service_name: Optional[str] = None, **_ignored: Any
    ) -> Optional[OwnerOnCall]:
        """Wrap service.get_owners_and_oncall_model handling service parameter aliases."""
        target = (service or service_name or "").strip()
        return self._get_service().get_owners_and_oncall_model(target)

    def analyze(self, service: str, cve: str) -> AgentResult:
        """Analyze repository exposure, functions, and ownership contacts for a CVE via shared service layer."""
        svc_client = self._get_service()
        self._last_code_impact = None

        # Check service & CVE validity upfront so missing services/CVEs fail honestly instead of fabricating
        validation = svc_client.validate_service_cve_model(service, cve)
        if not validation.service_exists:
            return AgentResult(
                success=False,
                answer=f"No code impact recorded: service '{service}' does not exist in graph.",
                graph_path=None,
                graph_paths=[],
                tool_calls=[],
                raw={
                    "error": "SERVICE_NOT_FOUND",
                    "validation": validation.model_dump(),
                    "database_status": svc_client.get_backend_status(),
                },
            )

        task = (
            f"Analyze the code impact and developer ownership for {cve} affecting {service}.\n"
            f"Identify the repository, exposed files/functions, service owner, on-call engineer, "
            f"and the most likely file and function to patch."
        )
        context = {"service": service, "cve": cve}
        result = self.run(task=task, context=context)

        if not result.success:
            result.raw["database_status"] = svc_client.get_backend_status()
            return result

        impact = self._last_code_impact or svc_client.get_code_impact_model(service)
        if impact is not None:
            result.raw["code_impact"] = impact.model_dump()
            if "Tool output summary:" in result.answer:
                result.answer = (
                    f"Service '{impact.service}' maps to repository '{impact.repo or 'None mapped'}' "
                    f"(files: {', '.join(impact.files) or 'none'}), owned by {impact.owner or 'Unassigned'} "
                    f"(on-call: {impact.on_call or 'Unassigned'})."
                )
        else:
            result.success = False
            result.graph_path = None
            result.graph_paths = []
            result.raw["error"] = "CODE_IMPACT_NOT_FOUND"
            result.answer = f"No repository or ownership mapping found for service '{service}'."

        result.raw["database_status"] = svc_client.get_backend_status()
        return result
