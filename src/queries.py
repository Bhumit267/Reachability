"""All named Cypher queries encapsulated as typed functions returning Pydantic models."""

import uuid
from datetime import datetime, timezone
from typing import List, Optional
from src.db import Graph, get_graph
from src.models import (
    AttackPath,
    CodeImpact,
    CveAssessment,
    GraphPath,
    IncidentTimeline,
    MemoryEpisodeModel,
    OwnerOnCall,
    ServiceCveValidation,
    ServiceModel,
    TimelineEvent,
)


def _format_path_readable(nodes: List[str], edges: List[str]) -> str:
    """Format nodes and edges into an ASCII representation of the traversal path."""
    if not nodes:
        return ""
    result = [nodes[0]]
    for i in range(len(edges)):
        next_node = nodes[i + 1] if i + 1 < len(nodes) else "?"
        result.append(f"-[:{edges[i]}]-> {next_node}")
    return " ".join(result)


def get_service(name: str, graph: Optional[Graph] = None) -> Optional[ServiceModel]:
    """Retrieve metadata for a service by canonical name or identifier."""
    if not name or not name.strip():
        return None
    g = graph or get_graph()
    cypher = "MATCH (s:Service) WHERE s.name = $name OR s.id = $name RETURN s.id, s.name, s.tier, s.critical, s.language LIMIT 1"
    res = g.query(cypher, {"name": name.strip()}).result_set
    if not res:
        return None
    r = res[0]
    return ServiceModel(id=r[0], name=r[1], tier=r[2], critical=bool(r[3]), language=r[4])


def find_attack_paths(
    service_name: str, cve_id: Optional[str] = None, graph: Optional[Graph] = None
) -> List[AttackPath]:
    """Find shortest traversable attack paths from a service's assets to crown jewels, optionally scoped to a CVE."""
    if not service_name or not service_name.strip():
        return []
    g = graph or get_graph()
    cve_match = "MATCH (a)-[:HAS_VULN]->(v:Vulnerability {cve_id: $cve}) " if cve_id else ""
    cypher = (
        f"MATCH path = (s:Service)-[:RUNS_ON]->(a:Asset)-[:REACHES]->(cj:CrownJewel) WHERE (s.name = $svc OR s.id = $svc) {cve_match}RETURN [n IN nodes(path) | coalesce(n.name, n.id)], [r IN relationships(path) | type(r)], cj.name, length(path) "
        f"UNION MATCH path = (s:Service)-[:RUNS_ON]->(a:Asset)-[:USES_IDENTITY]->(i:Identity)-[:HAS_PERMISSION]->(p:Permission)-[:GRANTS_ACCESS_TO]->(cj:CrownJewel) WHERE (s.name = $svc OR s.id = $svc) {cve_match}RETURN [n IN nodes(path) | coalesce(n.name, n.id)], [r IN relationships(path) | type(r)], cj.name, length(path)"
    )
    params = {"svc": service_name.strip()}
    if cve_id:
        params["cve"] = cve_id.strip()
    res = g.query(cypher, params).result_set
    paths, seen = [], set()
    for row in res:
        names, rels, cj, hops = row[0], row[1], row[2], int(row[3])
        sig = "->".join(names)
        if sig in seen:
            continue
        seen.add(sig)
        readable = _format_path_readable(names, rels)
        risk = round(max(1.0, 10.0 - (hops - 2) * 1.5), 1)
        paths.append(AttackPath(path=GraphPath(nodes=names, edges=rels, readable=readable), crown_jewel=cj, hops=hops, risk_score=risk))
    return sorted(paths, key=lambda ap: ap.risk_score, reverse=True)


def rank_cves_by_reachability(service_name: str, graph: Optional[Graph] = None) -> List[CveAssessment]:
    """Rank vulnerabilities on a service's assets based on CVSS severity and full direct/IAM reachability."""
    if not service_name or not service_name.strip():
        return []
    g = graph or get_graph()
    cypher = (
        "MATCH (s:Service)-[:RUNS_ON]->(a:Asset)-[:HAS_VULN]->(v:Vulnerability) WHERE s.name = $svc OR s.id = $svc "
        "OPTIONAL MATCH (a)-[:REACHES]->(cj1:CrownJewel) OPTIONAL MATCH (a)-[:USES_IDENTITY]->(:Identity)-[:HAS_PERMISSION]->(:Permission)-[:GRANTS_ACCESS_TO]->(cj2:CrownJewel) "
        "WITH v, a, collect(DISTINCT cj1.name) + collect(DISTINCT cj2.name) AS raw_cjs RETURN v.cve_id, v.severity, v.cvss, collect(DISTINCT a.name), [x IN raw_cjs WHERE x IS NOT NULL AND x <> ''] ORDER BY v.cvss DESC"
    )
    res = g.query(cypher, {"svc": service_name.strip()}).result_set
    assessments = []
    for r in res:
        cve, sev, cvss, assets = r[0], r[1], float(r[2]), [str(x) for x in r[3] if x]
        cjs = sorted(list(set(str(x) for x in r[4] if x)))
        reason = (
            f"CVSS {cvss} ({sev}) on {', '.join(assets)} reaches {len(cjs)} crown jewel(s): {', '.join(cjs)}."
            if cjs else f"CVSS {cvss} ({sev}) on {', '.join(assets)} without crown jewel path."
        )
        assessments.append(CveAssessment(cve=cve, severity=sev, affected_assets=assets, reachable_crown_jewels=cjs, rank_reason=reason))
    return assessments


def get_affected_assets(service_name: str, graph: Optional[Graph] = None) -> List[str]:
    """Return all host and database asset names hosting the specified service."""
    if not service_name or not service_name.strip():
        return []
    g = graph or get_graph()
    cypher = "MATCH (s:Service)-[:RUNS_ON]->(a:Asset) WHERE s.name = $svc OR s.id = $svc RETURN DISTINCT a.name ORDER BY a.name"
    return [str(row[0]) for row in g.query(cypher, {"svc": service_name.strip()}).result_set]


def get_code_impact(service_name: str, graph: Optional[Graph] = None) -> Optional[CodeImpact]:
    """Map a service to its repository, exposed files, functions, owner, and on-call rotation."""
    if not service_name or not service_name.strip():
        return None
    g, svc_target = graph or get_graph(), service_name.strip()
    svc_res = g.query("MATCH (s:Service) WHERE s.name = $svc OR s.id = $svc RETURN s.name LIMIT 1", {"svc": svc_target}).result_set
    if not svc_res:
        return None
    svc = str(svc_res[0][0])
    code_cypher = "MATCH (s:Service) WHERE s.name = $svc OPTIONAL MATCH (s)-[:HAS_REPO]->(r:Repo) OPTIONAL MATCH (r)-[:CONTAINS]->(f:File) OPTIONAL MATCH (f)-[:DEFINES]->(fn:Function) RETURN r.name, f.path, fn.name"
    code_rows = g.query(code_cypher, {"svc": svc}).result_set
    repo = str(code_rows[0][0]) if code_rows and code_rows[0][0] is not None else None
    files = list(dict.fromkeys(str(r[1]) for r in code_rows if r[1] is not None))
    functions = list(dict.fromkeys(str(r[2]) for r in code_rows if r[2] is not None))
    code_path: Optional[GraphPath] = None
    if repo:
        primary_pair = next(((str(r[1]), str(r[2])) for r in code_rows if r[1] and r[2]), None)
        if primary_pair:
            code_path = GraphPath(nodes=[svc, repo, primary_pair[0], primary_pair[1]], edges=["HAS_REPO", "CONTAINS", "DEFINES"], readable=f"{svc} -[:HAS_REPO]-> {repo} -[:CONTAINS]-> {primary_pair[0]} -[:DEFINES]-> {primary_pair[1]}")
        elif files:
            code_path = GraphPath(nodes=[svc, repo, files[0]], edges=["HAS_REPO", "CONTAINS"], readable=f"{svc} -[:HAS_REPO]-> {repo} -[:CONTAINS]-> {files[0]}")
        else:
            code_path = GraphPath(nodes=[svc, repo], edges=["HAS_REPO"], readable=f"{svc} -[:HAS_REPO]-> {repo}")
    owner_cypher = "MATCH (s:Service) WHERE s.name = $svc OPTIONAL MATCH (s)-[:OWNED_BY]->(o:Owner) OPTIONAL MATCH (o)-[:ON_CALL]->(oc:OnCall) RETURN o.name, oc.name LIMIT 1"
    owner_rows = g.query(owner_cypher, {"svc": svc}).result_set
    owner = str(owner_rows[0][0]) if owner_rows and owner_rows[0][0] is not None else None
    on_call = str(owner_rows[0][1]) if owner_rows and owner_rows[0][1] is not None else None
    ownership_path: Optional[GraphPath] = None
    if owner and on_call:
        ownership_path = GraphPath(nodes=[svc, owner, on_call], edges=["OWNED_BY", "ON_CALL"], readable=f"{svc} -[:OWNED_BY]-> {owner} -[:ON_CALL]-> {on_call}")
    elif owner:
        ownership_path = GraphPath(nodes=[svc, owner], edges=["OWNED_BY"], readable=f"{svc} -[:OWNED_BY]-> {owner}")
    return CodeImpact(service=svc, repo=repo, files=files, functions=functions, owner=owner, on_call=on_call, code_path=code_path, ownership_path=ownership_path, path=code_path or ownership_path)


def get_owners_and_oncall(service_name: str, graph: Optional[Graph] = None) -> Optional[OwnerOnCall]:
    """Retrieve owner details and primary on-call contact for the specified service."""
    if not service_name or not service_name.strip():
        return None
    g = graph or get_graph()
    cypher = "MATCH (s:Service)-[:OWNED_BY]->(o:Owner) WHERE s.name = $svc OR s.id = $svc OPTIONAL MATCH (o)-[:ON_CALL]->(oc:OnCall) RETURN s.name, o.name, o.email, o.team, coalesce(oc.name, 'Unassigned'), coalesce(oc.phone, ''), coalesce(oc.schedule, ''), coalesce(oc.active, false) LIMIT 1"
    res = g.query(cypher, {"svc": service_name.strip()}).result_set
    if not res:
        return None
    r = res[0]
    return OwnerOnCall(
        service=str(r[0]), owner_name=str(r[1]), owner_email=str(r[2]), team=str(r[3]),
        oncall_name=str(r[4]), oncall_phone=str(r[5]), oncall_schedule=str(r[6]), active=bool(r[7])
    )


def find_similar_incidents(
    service_name: str, limit: int = 3, graph: Optional[Graph] = None
) -> List[MemoryEpisodeModel]:
    """Retrieve historical incident memory episodes and past lessons learned for a service."""
    if not service_name or not service_name.strip():
        return []
    g = graph or get_graph()
    cypher = "MATCH (m:MemoryEpisode) WHERE m.service = $svc OR m.service = ('svc-' + $svc) OPTIONAL MATCH (inc:Incident {id: m.incident_id}) OPTIONAL MATCH (inc)-[:FOLLOWS]->(rb:RunbookStep) RETURN m.id, m.summary, m.service, coalesce(m.outcome, m.key_takeaway, m.lesson_learned, 'Resolved'), coalesce(m.runbook_step, rb.name, 'Default Runbook Mitigation'), coalesce(m.success, rb.status = 'SUCCESS', true), coalesce(m.timestamp, inc.created_at, '2024-01-01T00:00:00Z') ORDER BY m.timestamp DESC LIMIT $limit"
    res = g.query(cypher, {"svc": service_name.strip(), "limit": limit}).result_set
    episodes, seen = [], set()
    for r in res:
        ep_id, step = str(r[0]), str(r[4])
        key = f"{ep_id}-{step}"
        if key in seen:
            continue
        seen.add(key)
        episodes.append(MemoryEpisodeModel(id=ep_id, summary=str(r[1]), service=str(r[2]), outcome=str(r[3]), runbook_step=step, success=bool(r[5]), timestamp=str(r[6])))
    return episodes


def write_memory_episode(episode: MemoryEpisodeModel, graph: Optional[Graph] = None) -> MemoryEpisodeModel:
    """Store or update a memory episode node and associate it with relevant incidents."""
    g = graph or get_graph()
    cypher = "MERGE (m:MemoryEpisode {id: $id}) SET m.summary = $summary, m.service = $service, m.outcome = $outcome, m.runbook_step = $runbook_step, m.success = $success, m.timestamp = $timestamp RETURN m.id, m.summary, m.service, m.outcome, m.runbook_step, m.success, m.timestamp"
    res = g.query(cypher, episode.model_dump()).result_set[0]
    return MemoryEpisodeModel(id=str(res[0]), summary=str(res[1]), service=str(res[2]), outcome=str(res[3]), runbook_step=str(res[4]), success=bool(res[5]), timestamp=str(res[6]))


def get_incident_timeline(incident_id: str, graph: Optional[Graph] = None) -> Optional[IncidentTimeline]:
    """Construct a chronological timeline of actions and runbook executions for an incident."""
    if not incident_id or not incident_id.strip():
        return None
    g = graph or get_graph()
    cypher = "MATCH (inc:Incident) WHERE inc.id = $inc_id OPTIONAL MATCH (inc)-[:AFFECTS]->(s:Service) OPTIONAL MATCH (inc)-[:HAS_ACTION]->(act:Action) OPTIONAL MATCH (inc)-[:FOLLOWS]->(rb:RunbookStep) RETURN inc.id, coalesce(inc.title, inc.id), coalesce(s.name, 'Unknown'), collect(DISTINCT {id: act.id, type: act.type, target: act.target, status: act.status, executed_at: act.executed_at}), collect(DISTINCT {id: rb.id, name: rb.name, step_number: rb.step_number, status: rb.status, failure_reason: rb.failure_reason}) LIMIT 1"
    res = g.query(cypher, {"inc_id": incident_id.strip()}).result_set
    if not res:
        return None
    r = res[0]
    events: List[TimelineEvent] = []
    for act in (r[3] or []):
        if isinstance(act, dict) and act.get("id"):
            ts = str(act.get("executed_at") or "2024-08-21T14:35:00Z")
            events.append(TimelineEvent(event_type="ACTION", name=str(act.get("type", "ACTION")), status=str(act.get("status", "UNKNOWN")), timestamp=ts, details=f"Target: {act.get('target', 'N/A')}"))
    for step in (r[4] or []):
        if isinstance(step, dict) and step.get("id"):
            details = f"Step #{step.get('step_number', 0)}" + (f" | Reason: {step.get('failure_reason')}" if step.get("failure_reason") else "")
            events.append(TimelineEvent(event_type="RUNBOOK_STEP", name=str(step.get("name", "Step")), status=str(step.get("status", "UNKNOWN")), timestamp="2024-08-21T14:36:00Z", details=details))
    events.sort(key=lambda e: e.timestamp)
    return IncidentTimeline(incident_id=str(r[0]), title=str(r[1]), service=str(r[2]), events=events)


def link_memory_episode(episode_id: str, service_name: str, incident_id: Optional[str] = None, graph: Optional[Graph] = None) -> None:
    """Link a memory episode to its incident and similar past incidents affecting the same service."""
    g = graph or get_graph()
    if incident_id:
        g.query("MATCH (inc:Incident), (m:MemoryEpisode {id: $ep}) WHERE inc.id = $inc MERGE (inc)-[:REMEMBERS]->(m)", {"inc": incident_id, "ep": episode_id})
    g.query("MATCH (m:MemoryEpisode {id: $ep}), (past_inc:Incident) WHERE past_inc.service_id = $svc OR past_inc.service_id = ('svc-' + $svc) MERGE (m)-[:SIMILAR_TO]->(past_inc)", {"ep": episode_id, "svc": service_name})


def record_incident_action(incident_id: str, action_type: str, target: str, status: str, log_line: str, timestamp: Optional[str] = None, graph: Optional[Graph] = None) -> str:
    """Persist an Action node with executed_at timestamp and attach it to an Incident in FalkorDB."""
    g, act_id, ts = graph or get_graph(), f"act-{uuid.uuid4().hex[:8]}", timestamp or datetime.now(timezone.utc).isoformat()
    cypher = "MERGE (a:Action {id: $aid}) SET a.type = $type, a.target = $target, a.status = $status, a.log = $log, a.executed_at = $ts WITH a MATCH (i:Incident) WHERE i.id = $iid OR i.id = ('inc-' + $iid) MERGE (i)-[:HAS_ACTION]->(a)"
    g.query(cypher, {"aid": act_id, "type": action_type, "target": target, "status": status, "log": log_line, "ts": ts, "iid": incident_id})
    return act_id


def attach_incident_action(incident_id: str, action_id: str, graph: Optional[Graph] = None) -> None:
    """Attach an Action node to an Incident node via HAS_ACTION."""
    (graph or get_graph()).query("MATCH (i:Incident), (a:Action) WHERE (i.id = $iid OR i.id = ('inc-' + $iid)) AND a.id = $aid MERGE (i)-[:HAS_ACTION]->(a)", {"iid": incident_id, "aid": action_id})


def create_incident(incident_id: str, service_name: str, cve: str, graph: Optional[Graph] = None) -> None:
    """Create a new open Incident node affecting the specified service in FalkorDB."""
    (graph or get_graph()).query("MERGE (inc:Incident {id: $iid}) SET inc.service_id = $svc, inc.cve = $cve, inc.status = 'open' WITH inc MATCH (s:Service) WHERE s.name = $svc OR s.id = $svc MERGE (inc)-[:AFFECTS]->(s)", {"iid": incident_id, "svc": service_name, "cve": cve})


def close_incident(incident_id: str, status: str = "contained", graph: Optional[Graph] = None) -> None:
    """Update an Incident node status to contained or failed in FalkorDB."""
    (graph or get_graph()).query("MATCH (inc:Incident) WHERE inc.id = $iid OR inc.id = ('inc-' + $iid) SET inc.status = $status", {"iid": incident_id, "status": status})


def get_incident(incident_id: str, graph: Optional[Graph] = None) -> Optional[dict]:
    """Retrieve an incident node by id."""
    res = (graph or get_graph()).query("MATCH (inc:Incident) WHERE inc.id = $iid OR inc.id = ('inc-' + $iid) RETURN inc.id, inc.status, inc.service_id, inc.cve LIMIT 1", {"iid": incident_id}).result_set
    return {"id": res[0][0], "status": res[0][1], "service_id": res[0][2], "cve": res[0][3]} if res else None


def get_incident_actions(incident_id: str, graph: Optional[Graph] = None) -> List[dict]:
    """Retrieve all Action nodes attached to an Incident node with timestamp."""
    res = (graph or get_graph()).query("MATCH (i:Incident)-[:HAS_ACTION]->(a:Action) WHERE i.id = $iid OR i.id = ('inc-' + $iid) RETURN a.id, a.type, a.target, a.status, a.log, a.executed_at", {"iid": incident_id}).result_set
    return [{"id": r[0], "type": r[1], "target": r[2], "status": r[3], "log": r[4], "executed_at": r[5]} for r in res]


def get_all_services(graph: Optional[Graph] = None) -> List[str]:
    """Retrieve all service names from FalkorDB."""
    res = (graph or get_graph()).query("MATCH (s:Service) RETURN DISTINCT coalesce(s.name, s.id) ORDER BY s.name").result_set
    return [str(r[0]) for r in res] if res else ["payments-api"]


def get_all_cves(graph: Optional[Graph] = None) -> List[str]:
    """Retrieve all vulnerability CVE IDs from FalkorDB."""
    res = (graph or get_graph()).query("MATCH (v:Vulnerability) RETURN DISTINCT v.cve_id ORDER BY v.cve_id").result_set
    return [str(r[0]) for r in res] if res else ["CVE-2024-3094"]


def get_cves_for_service(service_name: str, graph: Optional[Graph] = None) -> List[str]:
    """Retrieve all CVE IDs directly affecting assets hosting the specified service."""
    if not service_name:
        return []
    cypher = "MATCH (s:Service)-[:RUNS_ON]->(a:Asset)-[:HAS_VULN]->(v:Vulnerability) WHERE s.name = $svc OR s.id = $svc RETURN DISTINCT v.cve_id ORDER BY v.cve_id"
    res = (graph or get_graph()).query(cypher, {"svc": service_name.strip()}).result_set
    return [str(r[0]) for r in res] if res else []


def validate_service_cve(service_name: str, cve_id: str, graph: Optional[Graph] = None) -> ServiceCveValidation:
    """Verify that a service exists and that a CVE affects an asset running that service."""
    if not service_name or not service_name.strip():
        return ServiceCveValidation(valid=False, error="Service name must not be empty.")
    if not cve_id or not cve_id.strip():
        return ServiceCveValidation(valid=False, error="CVE ID must not be empty.")
    g, svc, cve = graph or get_graph(), service_name.strip(), cve_id.strip()
    cypher = "OPTIONAL MATCH (s:Service) WHERE s.name = $svc OR s.id = $svc WITH s OPTIONAL MATCH (v_any:Vulnerability) WHERE v_any.cve_id = $cve OR v_any.id = $cve WITH s, v_any OPTIONAL MATCH (s)-[:RUNS_ON]->(a:Asset)-[:HAS_VULN]->(v:Vulnerability) WHERE (v.cve_id = $cve OR v.id = $cve) RETURN count(s) > 0, count(v_any) > 0, count(a) > 0, collect(DISTINCT a.name)"
    res = g.query(cypher, {"svc": svc, "cve": cve}).result_set
    if not res:
        return ServiceCveValidation(valid=False, error="Validation query returned no results.")
    r = res[0]
    service_exists, cve_exists, is_valid, assets = bool(r[0]), bool(r[1]), bool(r[2]), [str(x) for x in r[3] if x]
    if not service_exists:
        return ServiceCveValidation(valid=False, service_exists=False, cve_exists=cve_exists, error=f"Service '{svc}' does not exist in graph.")
    if not cve_exists:
        return ServiceCveValidation(valid=False, service_exists=True, cve_exists=False, error=f"CVE '{cve}' does not exist in graph.")
    if not is_valid or not assets:
        return ServiceCveValidation(valid=False, service_exists=True, cve_exists=True, error=f"Vulnerability '{cve}' is not associated with any asset running service '{svc}'.")
    return ServiceCveValidation(valid=True, service_exists=True, cve_exists=True, affected_assets=assets, error=None)

