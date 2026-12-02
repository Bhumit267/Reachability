"""Streamlit web dashboard for CVE incident command, provenance-aware reachability, and simulated containment."""

import sys
from pathlib import Path
from typing import List

# Ensure project root is in sys.path when running via streamlit run
_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

import streamlit as st

from src.api.service_layer import service as reachability_service
from src.db import ping
from src.models import GraphPath, IncidentRun
from src.orchestrator import run_incident
from src.queries import find_attack_paths, get_all_services, get_cves_for_service
from src.schema import reset_graph

st.set_page_config(page_title="CVE Commander · Reachability", layout="wide", initial_sidebar_state="collapsed")


def format_arrow_path(path: GraphPath) -> str:
    """Format a GraphPath into a standard readable sequence."""
    if not path or not path.nodes:
        return path.readable if path else "No path recorded"
    if "→" in path.readable or "<-" in path.readable:
        return path.readable
    elements: List[str] = []
    for i, edge in enumerate(path.edges):
        node = path.nodes[i] if i < len(path.nodes) else "?"
        elements.extend([node, edge])
    if len(path.nodes) > len(path.edges):
        elements.append(path.nodes[-1])
    return " → ".join(elements)


neo4j_online = ping()

# Top bar
top_c1, top_c2, top_c3 = st.columns([3, 2, 1])
with top_c1:
    st.title("🛡️ Reachability: CVE Commander")
with top_c2:
    mode_label = "Neo4j Live · Seeded/Modeled Data" if neo4j_online else "In-Memory Fallback · Seeded/Modeled Data"
    st.markdown(f"### `{mode_label}`")
with top_c3:
    if st.button("🔄 Reset Graph", help="Wipe and reload Neo4j seed data", disabled=not neo4j_online):
        with st.spinner("Resetting Neo4j graph..."):
            reset_graph()
            st.session_state.clear()
            st.success("Graph reset to initial seed!")
            st.rerun()

st.divider()

col_control, col_timeline, col_evidence = st.columns([1, 1.2, 1.3], gap="medium")

# Left column — Incident Control
with col_control:
    st.subheader("⚡ Simulated Incident Control")
    services = get_all_services() if neo4j_online else reachability_service.fallback_backend.get_all_service_names()
    selected_service = st.selectbox("Target Service", options=services, index=0 if services else 0)

    service_cves = (
        get_cves_for_service(selected_service)
        if neo4j_online
        else reachability_service.fallback_backend.get_cves_for_service(selected_service)
    ) if selected_service else []
    if service_cves:
        selected_cve = st.selectbox("Target Vulnerability", options=service_cves, index=0)
        can_run = True
    else:
        st.warning(f"No vulnerabilities associated with service '{selected_service}'.")
        selected_cve = st.text_input("Target Vulnerability (Manual / Test)", value="", placeholder="e.g. CVE-2024-3094")
        can_run = bool(selected_cve.strip())

    if st.button("🚀 Run Simulated Incident", type="primary", use_container_width=True, disabled=not can_run):
        with st.spinner(f"Investigating {selected_service} ({selected_cve})..."):
            if neo4j_online:
                run_result: IncidentRun = run_incident(service=selected_service, cve=selected_cve)
                st.session_state["incident_run"] = run_result
                st.session_state["fallback_run"] = None
            else:
                st.session_state["fallback_run"] = reachability_service.respond(selected_service, selected_cve)
                st.session_state["incident_run"] = None

    if st.session_state.get("incident_run") is not None:
        run: IncidentRun = st.session_state["incident_run"]
        if run.status == "contained":
            st.info(f"Simulated Containment Complete: `{run.incident_id}` (Dry-Run; no live infrastructure modified)")
        else:
            st.error(f"Incident `{run.incident_id}`: Failed / Rejected")
            if run.commander_result and run.commander_result.summary:
                st.caption(run.commander_result.summary)
        st.markdown(f"**Service:** `{run.service}` | **CVE:** `{run.cve}` | **Status:** `{run.status.upper()} (SIMULATED)`")
        if run.memory_written:
            st.markdown(f"**Persisted Memory:** `{run.memory_written}`")
    elif st.session_state.get("fallback_run") is not None:
        fb = st.session_state["fallback_run"]
        if fb.get("status") == "contained":
            st.info(f"Simulated Fallback Run `{fb.get('incident_id')}` Complete (no live infrastructure modified)")
        else:
            st.error(f"Aborted: {fb.get('message', 'Validation failed')}")

# Middle column — Timeline
with col_timeline:
    st.subheader("⏱️ Simulated Action Timeline")
    if st.session_state.get("incident_run") is not None:
        run: IncidentRun = st.session_state["incident_run"]
        for idx, act in enumerate(run.timeline, 1):
            act_type = act.get("action_type", "ACTION")
            target = act.get("target", "N/A")
            status = act.get("status", "SUCCESS")
            ts = act.get("timestamp", "")[:19].replace("T", " ")

            badge = "🟡" if status == "SUCCESS" else "🔴"
            with st.expander(f"{badge} {idx}. [SIMULATED] {act_type} → {target}", expanded=(idx in (1, 4))):
                st.caption(f"**Timestamp:** {ts} | **Status:** {status} (Simulated Dry-Run)")
                st.info(act.get("log_line", ""))
    elif st.session_state.get("fallback_run") is not None:
        fb = st.session_state["fallback_run"]
        for idx, act in enumerate(fb.get("actions", []), 1):
            with st.expander(f"🟡 {idx}. [SIMULATED] {act.get('type')} → {act.get('target')}", expanded=idx == 1):
                st.caption(f"**Timestamp:** {act.get('executed_at', '')[:19]} | **Status:** {act.get('status')} (Simulated)")
                st.info(act.get("log", ""))
    else:
        st.info("Run a simulated incident from the left column to view the chronological action timeline.")

# Right column — Modeled Graph Evidence & Trust Context
with col_evidence:
    st.subheader("🔍 Modeled Path Evidence & Trust Context")
    active_paths = (
        find_attack_paths(selected_service, cve_id=selected_cve)
        if (neo4j_online and selected_service)
        else (reachability_service.fallback_backend.find_attack_paths(selected_service, cve_id=selected_cve) if selected_service else [])
    )
    if active_paths:
        top = active_paths[0]
        st.markdown(
            f"**Graph Reachable:** `{top.reachability.graph_reachable}` | "
            f"**Network Verified:** `{top.reachability.network_verified}` | "
            f"**Exploit Verified:** `{top.reachability.exploitability_verified}` | "
            f"**Freshness:** `{top.freshness.upper()}`"
        )
        st.markdown(
            f"**Adjusted Risk:** `{top.risk.score}/10 ({top.risk.level.upper()}, basis={top.risk.assessment_basis})` | "
            f"**Potential Impact:** `{top.risk.potential_impact_score}/10` | "
            f"**CVSS Ref:** `{top.risk.cvss_score}`"
        )
        st.code(format_arrow_path(top.path), language="text")
        if top.limitations:
            st.warning("**Limitations & Unverified Assumptions:**\n" + "\n".join(f"- {l}" for l in top.limitations))
    else:
        st.info("No modeled graph path reaches Crown Jewels for the selected service/CVE.")
