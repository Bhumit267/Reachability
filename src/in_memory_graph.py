"""In-memory graph backend implementing exact parity with Neo4j Cypher queries.

Driven by ``src.seed_loader.load_seed_graph_data()`` (parsed from ``data/seed.cypher``)
and ``src.reachability_core.ReachabilityGraph`` (Rust PyO3 or Python fallback).
"""

import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from src.config import Settings
from src.models import (
    AttackPath,
    CodeImpact,
    CveAssessment,
    GraphPath,
    IncidentTimeline,
    MemoryEpisodeModel,
    OwnerOnCall,
    ReachabilityStatus,
    ServiceCveValidation,
    ServiceModel,
    TimelineEvent,
)
from src.path_analysis import build_enriched_attack_path
from src.provenance import (
    ConflictRecord,
    aggregate_freshness,
    detect_conflicts,
    evaluate_freshness,
    props_to_provenance,
)
from src.reachability_core import build_graph_from_topology
from src.risk import RiskInput, assess_risk
from src.seed_loader import SeedEdge, SeedGraphData, SeedNode, load_seed_graph_data


class InMemoryGraphBackend:
    """In-memory graph query and persistence store mirroring ``src/queries.py``."""

    def __init__(self, seed_data: Optional[SeedGraphData] = None) -> None:
        self.data: SeedGraphData = seed_data or load_seed_graph_data()
        self._edge_lookup: Dict[Tuple[str, str, str], List[SeedEdge]] = {}
        for e in self.data.edges:
            self._edge_lookup.setdefault((e.source_id, e.rel_type, e.target_id), []).append(e)
        self._observations: Dict[str, List[Dict[str, Any]]] = {}
        self._incidents: Dict[str, Dict[str, Any]] = {}
        self._actions: Dict[str, Dict[str, Any]] = {}
        self._incident_actions: Dict[str, List[str]] = {}
        self._memory_episodes: Dict[str, MemoryEpisodeModel] = {}
        self._init_from_seed()

    def _init_from_seed(self) -> None:
        """Load initial incidents, actions, and memory episodes from parsed seed data."""
        self._rebuild_traversal_engine()

        for node in self.data.nodes_by_label.get("Incident", []):
            self._incidents[node.id] = {
                "id": node.id,
                "title": node.props.get("title", node.id),
                "service_id": node.props.get("service_id", ""),
                "cve": node.props.get("cve", ""),
                "status": node.props.get("status", "RESOLVED"),
                "created_at": node.props.get("created_at", "2024-08-21T14:32:00Z"),
            }
            self._incident_actions.setdefault(node.id, [])

        for node in self.data.nodes_by_label.get("Action", []):
            self._actions[node.id] = dict(node.props)

        for edge in self.data.edges:
            if edge.rel_type == "HAS_ACTION":
                self._incident_actions.setdefault(edge.source_id, []).append(edge.target_id)

        for node in self.data.nodes_by_label.get("MemoryEpisode", []):
            inc_id = node.props.get("incident_id")
            inc_node = self.data.nodes_by_id.get(str(inc_id)) if inc_id else None
            rb_steps = [
                self.data.nodes_by_id[e.target_id]
                for e in (self.data.outgoing(str(inc_id), "FOLLOWS") if inc_id else [])
                if e.target_id in self.data.nodes_by_id
            ]
            # Preserve legacy find_similar_incidents semantics (prefer failed/last step if multiple)
            step_name = node.props.get("runbook_step")
            step_success = node.props.get("success")
            if rb_steps:
                failed = [rb for rb in rb_steps if rb.props.get("status") == "FAILED"]
                chosen_rb = failed[0] if failed else rb_steps[0]
                if not step_name:
                    step_name = chosen_rb.props.get("name")
                if step_success is None:
                    step_success = chosen_rb.props.get("status") == "SUCCESS"

            ep = MemoryEpisodeModel(
                id=node.id,
                summary=str(node.props.get("summary") or ""),
                service=str(node.props.get("service") or ""),
                outcome=str(
                    node.props.get("outcome")
                    or node.props.get("key_takeaway")
                    or node.props.get("lesson_learned")
                    or "Resolved"
                ),
                runbook_step=str(step_name or "Default Runbook Mitigation"),
                success=bool(True if step_success is None else step_success),
                timestamp=str(
                    node.props.get("timestamp")
                    or (inc_node.props.get("created_at") if inc_node else None)
                    or "2024-01-01T00:00:00Z"
                ),
            )
            self._memory_episodes[ep.id] = ep

    def _rebuild_traversal_engine(self) -> None:
        topology = self.get_topology()
        self.graph_engine = build_graph_from_topology(topology)

    def _find_service_node(self, name: str) -> Optional[SeedNode]:
        if not name or not name.strip():
            return None
        target = name.strip()
        for node in self.data.nodes_by_label.get("Service", []):
            if node.props.get("name") == target or node.id == target:
                return node
        return None

    def get_service(
        self,
        name: str,
        now: Optional[datetime] = None,
        settings: Optional[Settings] = None,
    ) -> Optional[ServiceModel]:
        node = self._find_service_node(name)
        if not node:
            return None
        prov = node.provenance
        fresh = evaluate_freshness(prov, now=now, settings=settings)
        return ServiceModel(
            id=node.id,
            name=str(node.props.get("name", node.id)),
            tier=str(node.props.get("tier", "Tier-1")),
            critical=bool(node.props.get("critical", False)),
            language=str(node.props.get("language", "unknown")),
            provenance=prov,
            freshness=fresh.status,
        )

    def get_all_services(
        self,
        now: Optional[datetime] = None,
        settings: Optional[Settings] = None,
    ) -> List[ServiceModel]:
        services: List[ServiceModel] = []
        for node in self.data.nodes_by_label.get("Service", []):
            prov = node.provenance
            fresh = evaluate_freshness(prov, now=now, settings=settings)
            services.append(
                ServiceModel(
                    id=node.id,
                    name=str(node.props.get("name", node.id)),
                    tier=str(node.props.get("tier", "Tier-1")),
                    critical=bool(node.props.get("critical", False)),
                    language=str(node.props.get("language", "unknown")),
                    provenance=prov,
                    freshness=fresh.status,
                )
            )
        services.sort(key=lambda s: s.name)
        return services

    def get_all_service_names(self) -> List[str]:
        return [s.name for s in self.get_all_services()] or ["payments-api"]

    def get_all_cves(self) -> List[str]:
        cves = sorted(
            {
                str(n.props.get("cve_id") or n.id)
                for n in self.data.nodes_by_label.get("Vulnerability", [])
            }
        )
        return cves or ["CVE-2024-3094"]

    def get_affected_assets(self, service_name: str) -> List[str]:
        svc = self._find_service_node(service_name)
        if not svc:
            return []
        asset_names = []
        for edge in self.data.outgoing(svc.id, "RUNS_ON"):
            asset = self.data.nodes_by_id.get(edge.target_id)
            if asset:
                asset_names.append(asset.name)
        return sorted(set(asset_names))

    def get_cves_for_service(self, service_name: str) -> List[str]:
        svc = self._find_service_node(service_name)
        if not svc:
            return []
        cves = set()
        for runs_on in self.data.outgoing(svc.id, "RUNS_ON"):
            for has_vuln in self.data.outgoing(runs_on.target_id, "HAS_VULN"):
                v_node = self.data.nodes_by_id.get(has_vuln.target_id)
                if v_node:
                    cves.add(str(v_node.props.get("cve_id") or v_node.id))
        return sorted(cves)

    def validate_service_cve(self, service_name: str, cve_id: str) -> ServiceCveValidation:
        if not service_name or not service_name.strip():
            return ServiceCveValidation(valid=False, error="Service name must not be empty.")
        if not cve_id or not cve_id.strip():
            return ServiceCveValidation(valid=False, error="CVE ID must not be empty.")

        svc_target = service_name.strip()
        cve_target = cve_id.strip()
        svc = self._find_service_node(svc_target)
        cve_nodes = [
            n
            for n in self.data.nodes_by_label.get("Vulnerability", [])
            if n.props.get("cve_id") == cve_target or n.id == cve_target
        ]
        if not svc:
            return ServiceCveValidation(
                valid=False,
                service_exists=False,
                cve_exists=bool(cve_nodes),
                error=f"Service '{svc_target}' does not exist in graph.",
            )
        if not cve_nodes:
            return ServiceCveValidation(
                valid=False,
                service_exists=True,
                cve_exists=False,
                error=f"CVE '{cve_target}' does not exist in graph.",
            )

        affected_assets: List[str] = []
        cve_ids = {n.id for n in cve_nodes}
        for runs_on in self.data.outgoing(svc.id, "RUNS_ON"):
            asset = self.data.nodes_by_id.get(runs_on.target_id)
            if not asset:
                continue
            for has_vuln in self.data.outgoing(asset.id, "HAS_VULN"):
                if has_vuln.target_id in cve_ids:
                    affected_assets.append(asset.name)
        affected_assets = sorted(set(affected_assets))

        if not affected_assets:
            return ServiceCveValidation(
                valid=False,
                service_exists=True,
                cve_exists=True,
                error=f"Vulnerability '{cve_target}' is not associated with any asset running service '{svc_target}'.",
            )
        return ServiceCveValidation(
            valid=True,
            service_exists=True,
            cve_exists=True,
            affected_assets=affected_assets,
            error=None,
        )

    def find_attack_paths(
        self,
        service_name: str,
        cve_id: Optional[str] = None,
        now: Optional[datetime] = None,
        settings: Optional[Settings] = None,
    ) -> List[AttackPath]:
        svc = self._find_service_node(service_name)
        if not svc:
            return []

        cve_filter = cve_id.strip() if cve_id and cve_id.strip() else None
        raw_trajectories: List[Dict[str, Any]] = []
        seen_sigs = set()

        for runs_on in self.data.outgoing(svc.id, "RUNS_ON"):
            asset = self.data.nodes_by_id.get(runs_on.target_id)
            if not asset:
                continue

            vuln_node: Optional[SeedNode] = None
            has_vuln_edge: Optional[SeedEdge] = None
            if cve_filter:
                for hv in self.data.outgoing(asset.id, "HAS_VULN"):
                    vn = self.data.nodes_by_id.get(hv.target_id)
                    if vn and (vn.props.get("cve_id") == cve_filter or vn.id == cve_filter):
                        vuln_node = vn
                        has_vuln_edge = hv
                        break
                if vuln_node is None:
                    # This asset does not carry the requested CVE
                    continue

            # Traverse from the asset using the compiled Rust (or Python fallback) BFS core
            sub_paths = self.graph_engine.find_attack_paths(asset.id, max_hops=5)
            for sp in sub_paths:
                sub_node_ids = list(getattr(sp, "node_ids", []) or [])
                if not sub_node_ids or sub_node_ids[0] != asset.id:
                    continue
                full_node_ids = [svc.id] + sub_node_ids
                full_rel_types = ["RUNS_ON"] + list(sp.edges)
                sig = "->".join(full_node_ids) + "|" + "->".join(full_rel_types)
                if sig in seen_sigs:
                    continue
                seen_sigs.add(sig)

                node_records = []
                for nid in full_node_ids:
                    n = self.data.nodes_by_id.get(nid)
                    if n:
                        node_records.append({"id": n.id, "name": n.name, "label": n.label, "props": n.props})

                edge_records = []
                path_conflicts: List[ConflictRecord] = []
                for idx, rel in enumerate(full_rel_types):
                    s_id = full_node_ids[idx]
                    t_id = full_node_ids[idx + 1]
                    edge_candidates = self._edge_lookup.get((s_id, rel, t_id), [])
                    edge_obj = edge_candidates[0] if edge_candidates else None
                    if len(edge_candidates) > 1:
                        path_conflicts.extend(
                            detect_conflicts(
                                [c.props for c in edge_candidates],
                                subject_id=f"{s_id}-[:{rel}]->{t_id}",
                            )
                        )
                    edge_records.append(
                        {"rel_type": rel, "props": edge_obj.props if edge_obj else {}}
                    )

                if len(node_records) == len(full_node_ids) and len(edge_records) == len(full_node_ids) - 1:
                    raw_trajectories.append(
                        {
                            "node_records": node_records,
                            "edge_records": edge_records,
                            "vuln_props": vuln_node.props if vuln_node else None,
                            "has_vuln_props": has_vuln_edge.props if has_vuln_edge else None,
                            "conflicts": path_conflicts,
                        }
                    )

        total_paths = len(raw_trajectories)
        enriched: List[AttackPath] = []
        for traj in raw_trajectories:
            ap = build_enriched_attack_path(
                service_name=svc.name,
                node_records=traj["node_records"],
                edge_records=traj["edge_records"],
                cve_id=cve_filter,
                vuln_props=traj["vuln_props"],
                has_vuln_props=traj["has_vuln_props"],
                all_path_count=total_paths,
                extra_conflicts=traj["conflicts"],
                now=now,
                settings=settings,
            )
            enriched.append(ap)

        enriched.sort(key=lambda ap: (-(ap.risk.score if ap.risk.score is not None else ap.risk_score), ap.hops, ap.crown_jewel))
        return enriched

    def rank_cves_by_reachability(
        self,
        service_name: str,
        now: Optional[datetime] = None,
        settings: Optional[Settings] = None,
    ) -> List[CveAssessment]:
        svc = self._find_service_node(service_name)
        if not svc:
            return []

        vuln_map: Dict[str, Dict[str, Any]] = {}
        for runs_on in self.data.outgoing(svc.id, "RUNS_ON"):
            asset = self.data.nodes_by_id.get(runs_on.target_id)
            if not asset:
                continue
            for has_vuln in self.data.outgoing(asset.id, "HAS_VULN"):
                vn = self.data.nodes_by_id.get(has_vuln.target_id)
                if not vn:
                    continue
                cve_key = str(vn.props.get("cve_id") or vn.id)
                bucket = vuln_map.setdefault(
                    cve_key,
                    {
                        "node": vn,
                        "edge_props": has_vuln.props,
                        "assets": [],
                    },
                )
                if asset.name not in bucket["assets"]:
                    bucket["assets"].append(asset.name)

        assessments: List[CveAssessment] = []
        for cve_key, info in vuln_map.items():
            vn: SeedNode = info["node"]
            assets: List[str] = sorted(info["assets"])
            paths = self.find_attack_paths(svc.name, cve_id=cve_key, now=now, settings=settings)
            cjs = sorted({p.crown_jewel for p in paths})

            cvss = float(vn.props.get("cvss", 0.0)) if vn.props.get("cvss") is not None else None
            sev = str(vn.props.get("severity", "UNKNOWN"))
            title = str(vn.props.get("title") or cve_key)

            prov = props_to_provenance({**vn.props, **info["edge_props"]})
            fresh = evaluate_freshness(prov, now=now, settings=settings)

            if paths:
                top_path = paths[0]
                net_verified = any(p.reachability.network_verified for p in paths)
                exp_verified = any(p.reachability.exploitability_verified for p in paths)
                reachability = ReachabilityStatus(
                    graph_reachable=True,
                    network_verified=net_verified,
                    exploitability_verified=exp_verified,
                )
                agg_fresh, _ = aggregate_freshness(
                    [fresh] + [p.freshness_details for p in paths if p.freshness_details]
                )
                risk_eval = top_path.risk
                reason = (
                    f"CVSS {cvss} ({sev}) on {', '.join(assets)} has {len(paths)} modeled graph path(s) "
                    f"to {len(cjs)} crown jewel(s): {', '.join(cjs)} "
                    f"(network_verified={net_verified}, exploitability_verified={exp_verified})."
                )
                summary = (
                    f"{title}. Modeled graph path reaches {', '.join(cjs)} "
                    f"({'verified' if exp_verified else 'unverified real-world exploitability'})."
                )
            else:
                reachability = ReachabilityStatus(
                    graph_reachable=False,
                    network_verified=False,
                    exploitability_verified=False,
                )
                agg_fresh = fresh.status
                risk_eval = assess_risk(
                    RiskInput(
                        cvss=cvss,
                        severity=sev,
                        vulnerability_confirmed=None,
                        network_verified=False,
                        exploitability_verified=False,
                        asset_criticality=str(svc.props.get("tier")) if svc.props.get("tier") else None,
                        asset_is_critical=bool(svc.props.get("critical")) if "critical" in svc.props else None,
                        crown_jewel_classification=None,
                        network_exposure="isolated",
                        iam_privilege_level="none",
                        attack_path_count=0,
                        confidence=prov.confidence,
                        freshness=fresh.status,
                        evidence_types=[prov.evidence_type],
                    )
                )
                reason = f"CVSS {cvss} ({sev}) on {', '.join(assets)} without modeled crown jewel path."
                summary = f"{title}. No modeled graph path to Crown Jewels detected."

            assessments.append(
                CveAssessment(
                    cve=cve_key,
                    cve_id=cve_key,
                    title=title,
                    severity=sev,
                    cvss=cvss,
                    affected_assets=assets,
                    asset_id=assets[0] if assets else None,
                    reachable_crown_jewels=cjs,
                    crown_jewels=cjs,
                    reachable=bool(paths),
                    reachability=reachability,
                    attack_paths_count=len(paths),
                    rank_reason=reason,
                    summary=summary,
                    provenance=prov,
                    freshness=agg_fresh,
                    risk=risk_eval,
                )
            )

        assessments.sort(
            key=lambda a: (
                -(a.risk.score if a.risk and a.risk.score is not None else 0.0),
                -(a.cvss or 0.0),
                a.cve,
            )
        )
        return assessments

    def get_code_impact(self, service_name: str) -> Optional[CodeImpact]:
        svc = self._find_service_node(service_name)
        if not svc:
            return None

        repo_edges = self.data.outgoing(svc.id, "HAS_REPO")
        repo_node = self.data.nodes_by_id.get(repo_edges[0].target_id) if repo_edges else None
        repo_name = repo_node.name if repo_node else None

        files: List[str] = []
        functions: List[str] = []
        primary_pair: Optional[Tuple[str, str]] = None

        if repo_node:
            for contains in self.data.outgoing(repo_node.id, "CONTAINS"):
                f_node = self.data.nodes_by_id.get(contains.target_id)
                if not f_node:
                    continue
                f_path = str(f_node.props.get("path") or f_node.name)
                if f_path not in files:
                    files.append(f_path)
                for defines in self.data.outgoing(f_node.id, "DEFINES"):
                    fn_node = self.data.nodes_by_id.get(defines.target_id)
                    if not fn_node:
                        continue
                    fn_name = str(fn_node.props.get("name") or fn_node.id)
                    if fn_name not in functions:
                        functions.append(fn_name)
                    if primary_pair is None:
                        primary_pair = (f_path, fn_name)

        code_path: Optional[GraphPath] = None
        if repo_name:
            if primary_pair:
                code_path = GraphPath(
                    nodes=[svc.name, repo_name, primary_pair[0], primary_pair[1]],
                    edges=["HAS_REPO", "CONTAINS", "DEFINES"],
                    readable=f"{svc.name} -[:HAS_REPO]-> {repo_name} -[:CONTAINS]-> {primary_pair[0]} -[:DEFINES]-> {primary_pair[1]}",
                )
            elif files:
                code_path = GraphPath(
                    nodes=[svc.name, repo_name, files[0]],
                    edges=["HAS_REPO", "CONTAINS"],
                    readable=f"{svc.name} -[:HAS_REPO]-> {repo_name} -[:CONTAINS]-> {files[0]}",
                )
            else:
                code_path = GraphPath(
                    nodes=[svc.name, repo_name],
                    edges=["HAS_REPO"],
                    readable=f"{svc.name} -[:HAS_REPO]-> {repo_name}",
                )

        owner_edges = self.data.outgoing(svc.id, "OWNED_BY")
        owner_node = self.data.nodes_by_id.get(owner_edges[0].target_id) if owner_edges else None
        owner_name = owner_node.name if owner_node else None

        oncall_edges = self.data.outgoing(owner_node.id, "ON_CALL") if owner_node else []
        oncall_node = self.data.nodes_by_id.get(oncall_edges[0].target_id) if oncall_edges else None
        oncall_name = oncall_node.name if oncall_node else None

        ownership_path: Optional[GraphPath] = None
        if owner_name and oncall_name:
            ownership_path = GraphPath(
                nodes=[svc.name, owner_name, oncall_name],
                edges=["OWNED_BY", "ON_CALL"],
                readable=f"{svc.name} -[:OWNED_BY]-> {owner_name} -[:ON_CALL]-> {oncall_name}",
            )
        elif owner_name:
            ownership_path = GraphPath(
                nodes=[svc.name, owner_name],
                edges=["OWNED_BY"],
                readable=f"{svc.name} -[:OWNED_BY]-> {owner_name}",
            )

        return CodeImpact(
            service=svc.name,
            repo=repo_name,
            files=files,
            functions=functions,
            owner=owner_name,
            on_call=oncall_name,
            code_path=code_path,
            ownership_path=ownership_path,
            path=code_path or ownership_path,
        )

    def get_owners_and_oncall(self, service_name: str) -> Optional[OwnerOnCall]:
        svc = self._find_service_node(service_name)
        if not svc:
            return None
        owner_edges = self.data.outgoing(svc.id, "OWNED_BY")
        if not owner_edges:
            return None
        owner = self.data.nodes_by_id.get(owner_edges[0].target_id)
        if not owner:
            return None
        oncall_edges = self.data.outgoing(owner.id, "ON_CALL")
        oncall = self.data.nodes_by_id.get(oncall_edges[0].target_id) if oncall_edges else None

        return OwnerOnCall(
            service=svc.name,
            owner_name=owner.name,
            owner_email=str(owner.props.get("email", "")),
            team=str(owner.props.get("team", "")),
            oncall_name=oncall.name if oncall else "Unassigned",
            oncall_phone=str(oncall.props.get("phone", "")) if oncall else "",
            oncall_schedule=str(oncall.props.get("schedule", "")) if oncall else "",
            active=bool(oncall.props.get("active", False)) if oncall else False,
        )

    def find_similar_incidents(self, service_name: str, limit: int = 3) -> List[MemoryEpisodeModel]:
        svc = service_name.strip() if service_name else ""
        if not svc:
            return []
        matches = [
            ep
            for ep in self._memory_episodes.values()
            if ep.service == svc or ep.service == f"svc-{svc}"
        ]
        matches.sort(key=lambda e: e.timestamp, reverse=True)
        return matches[:limit]

    def write_memory_episode(self, episode: MemoryEpisodeModel) -> MemoryEpisodeModel:
        self._memory_episodes[episode.id] = episode
        return episode

    def get_incident_timeline(self, incident_id: str) -> Optional[IncidentTimeline]:
        inc = self._incidents.get(incident_id.strip())
        if not inc:
            return None
        svc_node = self._find_service_node(str(inc.get("service_id", "")))
        events: List[TimelineEvent] = []
        for aid in self._incident_actions.get(inc["id"], []):
            act = self._actions.get(aid)
            if act:
                events.append(
                    TimelineEvent(
                        event_type="ACTION",
                        name=str(act.get("type", "ACTION")),
                        status=str(act.get("status", "UNKNOWN")),
                        timestamp=str(act.get("executed_at") or "2024-08-21T14:35:00Z"),
                        details=f"Target: {act.get('target', 'N/A')}",
                    )
                )
        for edge in self.data.outgoing(inc["id"], "FOLLOWS"):
            rb = self.data.nodes_by_id.get(edge.target_id)
            if rb:
                reason = rb.props.get("failure_reason")
                details = f"Step #{rb.props.get('step_number', 0)}" + (f" | Reason: {reason}" if reason else "")
                events.append(
                    TimelineEvent(
                        event_type="RUNBOOK_STEP",
                        name=str(rb.props.get("name", "Step")),
                        status=str(rb.props.get("status", "UNKNOWN")),
                        timestamp="2024-08-21T14:36:00Z",
                        details=details,
                    )
                )
        events.sort(key=lambda e: e.timestamp)
        return IncidentTimeline(
            incident_id=inc["id"],
            title=str(inc.get("title", inc["id"])),
            service=svc_node.name if svc_node else str(inc.get("service_id", "Unknown")),
            events=events,
        )

    def create_incident(self, incident_id: str, service_name: str, cve: str) -> None:
        self._incidents[incident_id] = {
            "id": incident_id,
            "service_id": service_name,
            "cve": cve,
            "status": "open",
            "created_at": datetime.now(timezone.utc).isoformat(),
        }
        self._incident_actions.setdefault(incident_id, [])

    def record_incident_action(
        self,
        incident_id: str,
        action_type: str,
        target: str,
        status: str,
        log_line: str,
        timestamp: Optional[str] = None,
    ) -> str:
        act_id = f"act-{uuid.uuid4().hex[:8]}"
        ts = timestamp or datetime.now(timezone.utc).isoformat()
        self._actions[act_id] = {
            "id": act_id,
            "type": action_type,
            "target": target,
            "status": status,
            "log": log_line,
            "executed_at": ts,
        }
        self.attach_incident_action(incident_id, act_id)
        return act_id

    def attach_incident_action(self, incident_id: str, action_id: str) -> None:
        for key in (incident_id, f"inc-{incident_id}"):
            if key in self._incidents:
                acts = self._incident_actions.setdefault(key, [])
                if action_id not in acts:
                    acts.append(action_id)
                return

    def close_incident(self, incident_id: str, status: str = "contained") -> None:
        for key in (incident_id, f"inc-{incident_id}"):
            if key in self._incidents:
                self._incidents[key]["status"] = status
                return

    def get_incident(self, incident_id: str) -> Optional[Dict[str, Any]]:
        for key in (incident_id, f"inc-{incident_id}"):
            if key in self._incidents:
                return dict(self._incidents[key])
        return None

    def get_incident_actions(self, incident_id: str) -> List[Dict[str, Any]]:
        for key in (incident_id, f"inc-{incident_id}"):
            if key in self._incident_actions:
                return [self._actions[aid] for aid in self._incident_actions[key] if aid in self._actions]
        return []

    def get_topology(
        self,
        now: Optional[datetime] = None,
        settings: Optional[Settings] = None,
    ) -> Dict[str, Any]:
        topo = self.data.to_topology()
        freshness_assessments = []
        for node in topo["nodes"]:
            prov = props_to_provenance(node)
            fresh = evaluate_freshness(prov, now=now, settings=settings)
            node["freshness"] = fresh.status
            node["is_stale"] = fresh.is_stale
            node["freshness_reason"] = fresh.reason
            freshness_assessments.append(fresh)

        for edge in topo["edges"]:
            prov = props_to_provenance(edge)
            fresh = evaluate_freshness(prov, now=now, settings=settings)
            edge["freshness"] = fresh.status
            edge["is_stale"] = fresh.is_stale
            edge["freshness_reason"] = fresh.reason
            freshness_assessments.append(fresh)

        agg_fresh, any_stale = aggregate_freshness(freshness_assessments)
        topo["metadata"] = {
            "source": self.data.source_path,
            "mode": "in-memory-fallback",
            "freshness": agg_fresh,
            "has_stale_data": any_stale,
            "trust_notice": "Topology is derived from seeded/modeled definitions; network and IAM edges are not independently verified.",
        }
        return topo
