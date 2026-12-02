"""Shared attack-path enrichment, evidence attribution, and risk assessment builder.

Used identically by both Neo4j Cypher queries (``src/queries.py``) and the in-memory
fallback backend (``src/in_memory_graph.py``) so findings never diverge in structure
or epistemic rigor.
"""

from datetime import datetime
from typing import Any, Dict, List, Optional

from src.config import Settings
from src.models import (
    AttackPath,
    GraphPath,
    ReachabilityStatus,
    RelationshipEvidence,
)
from src.provenance import (
    ConflictRecord,
    FreshnessAssessment,
    ProvenanceRecord,
    aggregate_freshness,
    detect_conflicts,
    evaluate_freshness,
    is_freshly_verified,
    props_to_provenance,
)
from src.risk import RiskAssessment, RiskInput, assess_risk

_PROVENANCE_KEYS = {
    "source",
    "source_type",
    "evidence_type",
    "confidence",
    "first_seen",
    "last_seen",
    "last_verified",
    "expires_at",
    "evidence_reference",
    "present",
}


def _strip_provenance_keys(props: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    if not props:
        return {}
    return {k: v for k, v in props.items() if k not in _PROVENANCE_KEYS}


def _format_path_readable(nodes: List[str], edges: List[str]) -> str:
    if not nodes:
        return ""
    parts = [nodes[0]]
    for idx, edge in enumerate(edges):
        next_node = nodes[idx + 1] if idx + 1 < len(nodes) else "?"
        parts.append(f"-[:{edge}]-> {next_node}")
    return " ".join(parts)


def build_enriched_attack_path(
    *,
    service_name: str,
    node_records: List[Dict[str, Any]],
    edge_records: List[Dict[str, Any]],
    cve_id: Optional[str] = None,
    vuln_props: Optional[Dict[str, Any]] = None,
    has_vuln_props: Optional[Dict[str, Any]] = None,
    all_path_count: int = 1,
    extra_conflicts: Optional[List[ConflictRecord]] = None,
    now: Optional[datetime] = None,
    settings: Optional[Settings] = None,
) -> AttackPath:
    """Build a complete, provenance-backed AttackPath from ordered node and edge records."""
    names = [str(n.get("name") or n.get("id") or "unknown") for n in node_records]
    node_ids = [str(n.get("id") or n.get("name") or "unknown") for n in node_records]
    rel_types = [str(e.get("rel_type") or "RELATED_TO") for e in edge_records]

    crown_jewel_node = node_records[-1] if node_records else {}
    crown_jewel = str(crown_jewel_node.get("name") or crown_jewel_node.get("id") or "Unknown")
    cj_props = crown_jewel_node.get("props") or {}

    service_props = (node_records[0].get("props") or {}) if node_records else {}
    asset_node = node_records[1] if len(node_records) > 1 else {}
    asset_name = str(asset_node.get("name") or asset_node.get("id") or "") or None

    hops = len(rel_types)
    readable = _format_path_readable(names, rel_types)

    evidence: List[RelationshipEvidence] = []
    freshness_checks: List[FreshnessAssessment] = []
    edge_provs: List[ProvenanceRecord] = []

    for idx, edge_rec in enumerate(edge_records):
        src = node_records[idx] if idx < len(node_records) else {}
        dst = node_records[idx + 1] if idx + 1 < len(node_records) else {}
        edge_props = edge_rec.get("props") or {}
        prov = props_to_provenance(edge_props)
        fresh = evaluate_freshness(prov, now=now, settings=settings)

        edge_provs.append(prov)
        freshness_checks.append(fresh)
        evidence.append(
            RelationshipEvidence(
                source_node=str(src.get("name") or src.get("id") or "?"),
                source_id=str(src.get("id")) if src.get("id") else None,
                source_label=str(src.get("label") or "Node"),
                relationship=rel_types[idx],
                target_node=str(dst.get("name") or dst.get("id") or "?"),
                target_id=str(dst.get("id")) if dst.get("id") else None,
                target_label=str(dst.get("label") or "Node"),
                provenance=prov,
                freshness=fresh,
                details=_strip_provenance_keys(edge_props),
            )
        )

    # Evaluate vulnerability link provenance if a CVE scopes this finding
    vuln_prov: Optional[ProvenanceRecord] = None
    vuln_freshness: Optional[FreshnessAssessment] = None
    vuln_confirmed: Optional[bool] = None

    if has_vuln_props is not None or vuln_props is not None:
        merged_vuln_prov_props = dict(vuln_props or {})
        if has_vuln_props:
            # Relationship HAS_VULN observation takes precedence over catalog node metadata
            for k, v in has_vuln_props.items():
                if v is not None:
                    merged_vuln_prov_props[k] = v
        vuln_prov = props_to_provenance(merged_vuln_prov_props)
        vuln_freshness = evaluate_freshness(vuln_prov, now=now, settings=settings)
        freshness_checks.append(vuln_freshness)

        if vuln_prov.present is False:
            vuln_confirmed = False
        elif vuln_prov.evidence_type in ("observed", "verified") and vuln_prov.source_type != "seed":
            vuln_confirmed = True if vuln_freshness.status == "fresh" else None

    # Reachability posture: never infer network or exploitability verification from edges alone
    network_verified = bool(edge_provs) and all(
        is_freshly_verified(p, now=now, settings=settings) for p in edge_provs
    )

    explicit_exploit_flag = bool(
        (has_vuln_props or {}).get("exploitability_verified") is True
        or (vuln_props or {}).get("exploitability_verified") is True
    )
    exploitability_verified = bool(
        network_verified
        and vuln_prov is not None
        and is_freshly_verified(vuln_prov, now=now, settings=settings)
        and explicit_exploit_flag
    )

    reachability = ReachabilityStatus(
        graph_reachable=True,
        network_verified=network_verified,
        exploitability_verified=exploitability_verified,
    )

    agg_freshness, _is_stale = aggregate_freshness(freshness_checks)

    # Aggregate confidence strictly from measured non-null confidence values; never fabricate
    all_provs = list(edge_provs) + ([vuln_prov] if vuln_prov is not None else [])
    if all_provs and all(p.confidence is not None for p in all_provs):
        agg_confidence: Optional[float] = round(min(float(p.confidence) for p in all_provs), 4)  # type: ignore[arg-type]
    else:
        agg_confidence = None

    # Extract risk context from nodes along the path
    iam_priv: Optional[str] = "none"
    for node_rec in node_records:
        if node_rec.get("label") == "Permission":
            p_props = node_rec.get("props") or {}
            action = p_props.get("action") or node_rec.get("name") or "unknown"
            iam_priv = str(action).lower()
            break
        if node_rec.get("label") == "Identity" and iam_priv == "none":
            iam_priv = "identity_assumed"

    network_exposure = "direct" if "REACHES" in rel_types else ("iam" if "USES_IDENTITY" in rel_types else "indirect")

    raw_cvss = (vuln_props or {}).get("cvss")
    cvss_val = float(raw_cvss) if isinstance(raw_cvss, (int, float)) else None
    sev_val = str((vuln_props or {}).get("severity")) if (vuln_props or {}).get("severity") else None

    evidence_types = [p.evidence_type for p in all_provs]

    risk: RiskAssessment = assess_risk(
        RiskInput(
            cvss=cvss_val,
            severity=sev_val,
            vulnerability_confirmed=vuln_confirmed,
            network_verified=network_verified,
            exploitability_verified=exploitability_verified,
            asset_criticality=str(service_props.get("tier")) if service_props.get("tier") else None,
            asset_is_critical=bool(service_props.get("critical")) if "critical" in service_props else None,
            crown_jewel_classification=(
                str(cj_props.get("classification")) if cj_props.get("classification") else None
            ),
            network_exposure=network_exposure,
            iam_privilege_level=iam_priv,
            hops=hops,
            attack_path_count=all_path_count,
            confidence=agg_confidence,
            freshness=agg_freshness,
            evidence_types=evidence_types,
        )
    )

    assumptions: List[str] = [
        f"Assumes service '{service_name}' runs on asset '{asset_name or 'unknown'}' with unobstructed intra-path traversal.",
    ]
    if "REACHES" in rel_types:
        assumptions.append("Assumes network controls/firewalls permit traffic over the modeled [:REACHES] edge.")
    if "USES_IDENTITY" in rel_types:
        assumptions.append("Assumes compromise of the host yields access to the modeled [:USES_IDENTITY] credentials.")
    if cve_id:
        assumptions.append(f"Assumes {cve_id} corresponds to an active, unpatched software component on the asset.")

    limitations: List[str] = []
    if any(p.source_type == "seed" or p.evidence_type == "simulated" for p in all_provs):
        limitations.append("Path includes seeded/simulated infrastructure relationships rather than live telemetry.")
    if not network_verified:
        limitations.append("Network connectivity and firewall/ACL enforcement have not been independently verified.")
    if not exploitability_verified:
        limitations.append("Vulnerability exploitability has not been verified; graph connectivity is not proof of exploitation.")
    if agg_freshness in ("stale", "expired"):
        limitations.append(f"Supporting graph evidence freshness is '{agg_freshness}'; re-verification is required.")
    elif agg_freshness == "unknown":
        limitations.append("Evidence timestamps are missing; freshness status is unknown.")
    if vuln_confirmed is False:
        limitations.append("Vulnerability observation indicates the flaw is confirmed absent on this asset.")

    for me in risk.missing_evidence:
        if me not in limitations:
            limitations.append(me)

    # Check for stale/verified contradiction inside path metadata if any raw props conflicted
    conflicts: List[ConflictRecord] = list(extra_conflicts or [])
    if agg_freshness in ("stale", "expired"):
        worst_reason = next(
            (f.reason for f in freshness_checks if f.status in ("stale", "expired")),
            "Evidence exceeds configured freshness threshold.",
        )
        freshness_detail = FreshnessAssessment(
            status=agg_freshness,
            is_stale=True,
            last_seen=next((p.last_seen for p in all_provs if p.last_seen), None),
            last_verified=next((p.last_verified for p in all_provs if p.last_verified), None),
            expires_at=next((p.expires_at for p in all_provs if p.expires_at), None),
            reason=worst_reason,
        )
    else:
        freshness_detail = FreshnessAssessment(
            status=agg_freshness,
            is_stale=False,
            last_seen=next((p.last_seen for p in all_provs if p.last_seen), None),
            last_verified=next((p.last_verified for p in all_provs if p.last_verified), None),
            expires_at=next((p.expires_at for p in all_provs if p.expires_at), None),
            reason=(
                "All path relationships verified within TTL."
                if agg_freshness == "fresh"
                else "One or more relationships lack observation/verification timestamps."
            ),
        )

    scope_desc = f" scoped to {cve_id}" if cve_id else ""
    epistemic_tag = "verified" if network_verified else "modeled"
    explanation = (
        f"Returned because {epistemic_tag} graph relationships connect '{service_name}' to "
        f"Crown Jewel '{crown_jewel}' across {hops} hops ({readable}){scope_desc}."
    )

    finding_slug = f"{service_name}-{cve_id or 'any'}-{crown_jewel}-{hops}".lower().replace(" ", "-")
    return AttackPath(
        finding_id=f"finding-{finding_slug}",
        service=service_name,
        asset=asset_name,
        vulnerability=cve_id,
        target=crown_jewel,
        path=GraphPath(nodes=names, node_ids=node_ids, edges=rel_types, readable=readable),
        crown_jewel=crown_jewel,
        hops=hops,
        risk_score=risk.score if risk.score is not None else 0.0,
        reachability=reachability,
        evidence=evidence,
        confidence=agg_confidence,
        freshness=agg_freshness,
        freshness_details=freshness_detail,
        conflicts=conflicts,
        risk=risk,
        assumptions=assumptions,
        limitations=limitations,
        explanation=explanation,
    )


def summarize_node_conflicts(observations_by_id: Dict[str, List[Dict[str, Any]]]) -> Dict[str, List[ConflictRecord]]:
    """Evaluate conflict records across multiple source observations grouped by subject ID."""
    return {
        subj: detect_conflicts(obs_list, subject_id=subj)
        for subj, obs_list in observations_by_id.items()
        if len(obs_list) > 1
    }
