/**
 * Reachability — Interactive Operations Deck & Graph Canvas
 * Renders provenance-aware graph topology, attack path evidence, freshness, and simulated containment.
 */

const API_BASE = '/api';

let currentService = 'payments-api';
let currentCve = 'CVE-2024-3094';
let currentVulns = [];
let graphData = { nodes: [], edges: [] };
let activeAttackPathNodeIds = new Set();
let activeAttackPathEdges = new Set();
let canvas, ctx;
let isDragging = false;
let selectedNode = null;
let dragNode = null;
let offset = { x: 0, y: 0 };
let scale = 1.0;
let animationTime = 0;

function escapeHtml(val) {
  return String(val ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function evidenceBadgeClass(evidenceType) {
  switch ((evidenceType || '').toLowerCase()) {
    case 'verified':
      return 'badge-contained';
    case 'observed':
      return 'badge-observed';
    case 'simulated':
      return 'badge-simulated';
    case 'declared':
    case 'inferred':
      return 'badge-amber';
    default:
      return 'badge-unknown';
  }
}

function freshnessBadgeClass(freshness) {
  switch ((freshness || '').toLowerCase()) {
    case 'fresh':
      return 'badge-contained';
    case 'stale':
    case 'expired':
      return 'badge-stale';
    default:
      return 'badge-unknown';
  }
}

// Initialize on page load
window.addEventListener('DOMContentLoaded', async () => {
  initCanvas();
  await checkHealth();
  await loadServices();
  await loadScenario(currentService, currentCve);
  requestAnimationFrame(renderLoop);
});

async function checkHealth() {
  try {
    const res = await fetch(`${API_BASE}/health`);
    const data = await res.json();
    const dot = document.getElementById('backend-status-dot');
    const text = document.getElementById('backend-status-text');
    const engineLabel = data.rust_core_active ? 'Rust BFS' : 'Python BFS';
    if (data.neo4j_connected) {
      dot.className = 'pulse-dot online';
      text.textContent = `Neo4j Live · ${engineLabel} (Seeded/Modeled)`;
    } else {
      dot.className = 'pulse-dot online';
      text.textContent = `In-Memory Fallback · ${engineLabel} (Seeded/Modeled)`;
    }
  } catch (err) {
    console.error('Health check failed', err);
  }
}

async function loadServices() {
  try {
    const res = await fetch(`${API_BASE}/services`);
    const services = await res.json();
    const sel = document.getElementById('service-select');
    sel.innerHTML = '';
    services.forEach(s => {
      const opt = document.createElement('option');
      opt.value = s.name;
      opt.textContent = `${s.name} (${s.tier || 'Tier-1'})`;
      sel.appendChild(opt);
    });
    sel.value = currentService;
  } catch (err) {
    console.error('Error loading services', err);
  }
}

async function loadScenario(serviceName, cveId) {
  currentService = serviceName;
  currentCve = cveId;
  document.getElementById('service-select').value = serviceName;
  document.getElementById('stat-target-service').textContent = serviceName;
  document.getElementById('stat-active-cve').textContent = cveId;

  logTerminal(`Target set to ${serviceName} under threat ${cveId}`, 'terminal-action');

  await Promise.all([
    loadVulnerabilities(serviceName),
    loadTopology(),
    loadAttackPaths(serviceName, cveId),
    loadCodeImpact(serviceName),
    loadMemory(serviceName)
  ]);
}

async function onServiceChanged() {
  const sel = document.getElementById('service-select');
  currentService = sel.value;
  document.getElementById('stat-target-service').textContent = currentService;
  await loadVulnerabilities(currentService);
  if (currentCve) {
    await loadAttackPaths(currentService, currentCve);
  }
  await Promise.all([loadCodeImpact(currentService), loadMemory(currentService)]);
}

async function loadVulnerabilities(serviceName) {
  try {
    const res = await fetch(`${API_BASE}/services/${serviceName}/vulnerabilities`);
    const vulns = await res.json();
    currentVulns = vulns || [];
    const container = document.getElementById('vulnerabilities-list');
    container.innerHTML = '';

    document.getElementById('vuln-count-badge').textContent = `${currentVulns.length} TRACKED`;

    currentVulns.forEach(v => {
      const cveCode = v.cve_id || v.cve;
      const isSelected = cveCode === currentCve;
      const evType = (v.provenance && v.provenance.evidence_type) || 'unknown';
      const fresh = v.freshness || 'unknown';
      const reachObj = v.reachability || {};
      const graphReachable = reachObj.graph_reachable !== undefined ? reachObj.graph_reachable : !!v.reachable;
      const netVerified = !!reachObj.network_verified;
      const expVerified = !!reachObj.exploitability_verified;

      let reachLabel = 'No Graph Path';
      if (graphReachable && expVerified) {
        reachLabel = 'Verified Exploitable Path';
      } else if (graphReachable && netVerified) {
        reachLabel = 'Network Verified (Exploit Unverified)';
      } else if (graphReachable) {
        reachLabel = 'Modeled Path Only (Unverified)';
      }

      const card = document.createElement('div');
      card.className = `p-3 rounded-lg border transition cursor-pointer ${
        isSelected
          ? 'bg-slate-900 border-red-500/80 shadow-md shadow-red-950/40'
          : 'bg-slate-950/60 border-slate-800 hover:border-slate-700'
      }`;
      card.onclick = () => selectVulnerability(cveCode);

      card.innerHTML = `
        <div class="flex items-center justify-between mb-1 gap-1">
          <span class="font-mono text-xs font-bold ${v.severity === 'CRITICAL' ? 'text-red-400' : 'text-amber-400'}">${escapeHtml(cveCode)}</span>
          <span class="badge ${v.severity === 'CRITICAL' ? 'badge-critical' : 'badge-amber'} text-[10px]">CVSS REF ${v.cvss ?? 'N/A'}</span>
        </div>
        <div class="text-[11px] text-slate-300 font-medium truncate mb-1">${escapeHtml(v.title || 'Vulnerability')}</div>
        <div class="flex flex-wrap items-center gap-1 mb-1">
          <span class="badge ${evidenceBadgeClass(evType)} text-[9px]">${escapeHtml(evType.toUpperCase())}</span>
          <span class="badge ${freshnessBadgeClass(fresh)} text-[9px]">FRESHNESS: ${escapeHtml(fresh.toUpperCase())}</span>
        </div>
        <div class="flex items-center justify-between text-[10px] text-slate-400">
          <span>${escapeHtml(reachLabel)}</span>
          <span class="font-mono">${escapeHtml(v.asset_id || '')}</span>
        </div>
      `;
      container.appendChild(card);
    });

    if (currentVulns.length > 0 && !currentVulns.some(v => (v.cve_id || v.cve) === currentCve)) {
      selectVulnerability(currentVulns[0].cve_id || currentVulns[0].cve);
    } else {
      updateActiveCveHeader();
    }
  } catch (err) {
    console.error('Failed to load vulnerabilities', err);
  }
}

function updateActiveCveHeader() {
  const match = currentVulns.find(v => (v.cve_id || v.cve) === currentCve);
  const badge = document.getElementById('badge-cve-severity');
  const sub = document.getElementById('stat-active-cve-sub');
  if (match) {
    badge.textContent = `CVSS REF ${match.cvss ?? 'N/A'}`;
    badge.className = `badge ${match.severity === 'CRITICAL' ? 'badge-critical' : 'badge-amber'} text-[10px]`;
    sub.textContent = `${match.title || currentCve} (Reference only)`;
  } else {
    badge.textContent = 'UNKNOWN CVSS';
    badge.className = 'badge badge-unknown text-[10px]';
    sub.textContent = 'No matching vulnerability metadata';
  }
}

function selectVulnerability(cveId) {
  currentCve = cveId;
  document.getElementById('stat-active-cve').textContent = cveId;
  updateActiveCveHeader();
  loadAttackPaths(currentService, cveId);
  logTerminal(`Selected vulnerability ${cveId}. Evaluating modeled reachability & evidence...`, 'terminal-action');
}

function renderEvidenceDetails(topPath) {
  const trustBadges = document.getElementById('evidence-trust-badges');
  const explanationBox = document.getElementById('path-explanation-box');
  const riskBox = document.getElementById('risk-breakdown-box');
  const hopList = document.getElementById('hop-evidence-list');
  const limList = document.getElementById('path-limitations-list');
  const assumpList = document.getElementById('path-assumptions-list');
  const epistemicBadge = document.getElementById('path-epistemic-badge');

  if (!topPath) {
    epistemicBadge.className = 'badge badge-contained text-[10px]';
    epistemicBadge.textContent = 'NO GRAPH PATH';
    trustBadges.innerHTML = '<span class="badge badge-contained text-[10px]">GRAPH REACHABLE: NO</span>';
    explanationBox.textContent = `No traversable graph path connects ${currentService} (under ${currentCve}) to any modeled Crown Jewel.`;
    riskBox.innerHTML = '<div>Risk Assessment: No Crown Jewel path detected in current topology model.</div>';
    hopList.innerHTML = '<div class="text-slate-500">No hops to display.</div>';
    limList.innerHTML = '<li>Absence of a modeled graph edge does not prove absence of undocumented connectivity.</li>';
    assumpList.innerHTML = '<li>Scoped to relationships present in the graph store.</li>';
    return;
  }

  const reach = topPath.reachability || {};
  const risk = topPath.risk || {};
  const fresh = topPath.freshness || 'unknown';
  const evList = topPath.evidence || [];
  const conflicts = topPath.conflicts || [];
  const epistemicOrder = ['unknown', 'simulated', 'inferred', 'declared', 'observed', 'verified'];
  const evTypes = evList.map(e => ((e.provenance && e.provenance.evidence_type) || 'unknown').toLowerCase());
  const primaryEv = evTypes.length
    ? evTypes.reduce((worst, cur) => (
        epistemicOrder.indexOf(cur) < epistemicOrder.indexOf(worst) ? cur : worst
      ), 'verified')
    : 'unknown';

  const hasGenuineNetEvidence = !!(
    reach.network_verified &&
    evList.length > 0 &&
    evList.every(h => h.provenance && h.provenance.evidence_type === 'verified' && h.provenance.last_verified && !h.freshness?.is_stale)
  );
  const hasGenuineExploitEvidence = !!(reach.exploitability_verified && hasGenuineNetEvidence);

  if (hasGenuineExploitEvidence) {
    epistemicBadge.className = 'badge badge-critical text-[10px]';
    epistemicBadge.textContent = 'VERIFIED EXPLOITABLE';
  } else if (hasGenuineNetEvidence) {
    epistemicBadge.className = 'badge badge-observed text-[10px]';
    epistemicBadge.textContent = 'NETWORK VERIFIED · EXPLOIT UNVERIFIED';
  } else {
    epistemicBadge.className = `badge ${evidenceBadgeClass(primaryEv)} text-[10px]`;
    epistemicBadge.textContent = `GRAPH PATH ONLY · ${primaryEv.toUpperCase()} · UNVERIFIED`;
  }

  trustBadges.innerHTML = `
    <span class="badge badge-cyan text-[10px]" title="Exists in graph model">GRAPH REACHABLE: ${reach.graph_reachable ? 'YES' : 'NO'}</span>
    <span class="badge ${hasGenuineNetEvidence ? 'badge-contained' : 'badge-unknown'} text-[10px]" title="Independent network reachability check">NETWORK VERIFIED: ${hasGenuineNetEvidence ? 'YES' : 'NO'}</span>
    <span class="badge ${hasGenuineExploitEvidence ? 'badge-critical' : 'badge-unknown'} text-[10px]" title="Independent exploitability check">EXPLOIT VERIFIED: ${hasGenuineExploitEvidence ? 'YES' : 'NO'}</span>
    <span class="badge ${freshnessBadgeClass(fresh)} text-[10px]" title="Freshness relative to TTL">FRESHNESS: ${escapeHtml(fresh.toUpperCase())}</span>
    ${conflicts.length ? `<span class="badge badge-stale text-[10px]" title="Conflicting source observations">CONFLICTS: ${conflicts.length}</span>` : ''}
  `;

  explanationBox.textContent = topPath.explanation || `Graph path connects ${currentService} to ${topPath.crown_jewel}.`;

  const confText = topPath.confidence === null || topPath.confidence === undefined
    ? 'Unmeasured (null)'
    : `${Math.round(topPath.confidence * 100)}%`;
  const scoreText = risk.score === null || risk.score === undefined ? 'Unassessed' : `${risk.score}/10`;
  const potentialText = risk.potential_impact_score === null || risk.potential_impact_score === undefined
    ? 'Unassessed'
    : `${risk.potential_impact_score}/10 (${(risk.potential_impact_level || 'unassessed').toUpperCase()})`;
  const cvssText = risk.cvss_score === null || risk.cvss_score === undefined ? 'N/A' : `${risk.cvss_score}/10`;
  riskBox.innerHTML = `
    <div class="flex flex-wrap items-center justify-between gap-2">
      <span><strong>Adjusted Risk (${escapeHtml(risk.model_version || 'reachability-risk-v1')}):</strong> <span class="text-amber-300">${escapeHtml(scoreText)}</span> (${escapeHtml((risk.level || 'unassessed').toUpperCase())} · basis: ${escapeHtml(risk.assessment_basis || 'modeled')})</span>
      <span><strong>Potential Impact:</strong> <span class="text-red-300">${escapeHtml(potentialText)}</span></span>
    </div>
    <div class="flex flex-wrap items-center justify-between gap-2 text-[10px] text-slate-400">
      <span><strong>CVSS Reference:</strong> ${escapeHtml(cvssText)} | <strong>Confidence:</strong> ${escapeHtml(confText)}</span>
    </div>
    <div class="text-slate-400 text-[10px]">${escapeHtml(risk.explanation || '')}</div>
    ${conflicts.length ? `<div class="text-amber-300 text-[10px] pt-1">⚠ Source Conflict(s): ${conflicts.map(c => escapeHtml(c.description)).join(' | ')}</div>` : ''}
  `;

  hopList.innerHTML = '';
  evList.forEach((hop, idx) => {
    const prov = hop.provenance || {};
    const f = hop.freshness || {};
    const evType = prov.evidence_type || 'unknown';
    const fStatus = f.status || 'unknown';
    const row = document.createElement('div');
    row.className = 'p-2 rounded bg-slate-950/80 border border-slate-800/90 flex flex-col gap-1';
    row.innerHTML = `
      <div class="flex flex-wrap items-center justify-between gap-1">
        <span class="text-cyan-300">${idx + 1}. ${escapeHtml(hop.source_node)} -[:${escapeHtml(hop.relationship)}]-&gt; ${escapeHtml(hop.target_node)}</span>
        <div class="flex items-center gap-1">
          <span class="badge ${evidenceBadgeClass(evType)} text-[9px]">${escapeHtml(evType.toUpperCase())}</span>
          <span class="badge ${freshnessBadgeClass(fStatus)} text-[9px]">${escapeHtml(fStatus.toUpperCase())}</span>
        </div>
      </div>
      <div class="text-[10px] text-slate-400">
        Source: ${escapeHtml(prov.source || 'unknown')} (${escapeHtml(prov.source_type || 'unknown')}) |
        Last Seen: ${escapeHtml(prov.last_seen || 'unknown')} |
        Last Verified: ${escapeHtml(prov.last_verified || 'Never')}
      </div>
    `;
    hopList.appendChild(row);
  });

  limList.innerHTML = '';
  (topPath.limitations || ['No limitations reported.']).forEach(item => {
    const li = document.createElement('li');
    li.textContent = item;
    limList.appendChild(li);
  });

  assumpList.innerHTML = '';
  (topPath.assumptions || ['No explicit assumptions recorded.']).forEach(item => {
    const li = document.createElement('li');
    li.textContent = item;
    assumpList.appendChild(li);
  });
}

async function loadAttackPaths(serviceName, cveId) {
  try {
    const res = await fetch(`${API_BASE}/analysis/attack-paths?service_name=${encodeURIComponent(serviceName)}&cve_id=${encodeURIComponent(cveId)}`);
    const paths = await res.json();

    activeAttackPathNodeIds.clear();
    activeAttackPathEdges.clear();

    if (paths && paths.length > 0) {
      const topPath = paths[0];
      const reach = topPath.reachability || {};
      const fresh = topPath.freshness || 'unknown';
      document.getElementById('stat-crown-jewel').textContent = topPath.crown_jewel || 'None';
      document.getElementById('stat-hop-count').textContent = `${topPath.hops} Hops // ${reach.network_verified ? 'Verified Net' : 'Modeled Graph Only'} · Freshness: ${fresh.toUpperCase()}`;

      if (reach.exploitability_verified) {
        document.getElementById('badge-reachability').className = 'badge badge-critical text-[10px]';
        document.getElementById('badge-reachability').textContent = 'VERIFIED REACHABLE';
      } else {
        document.getElementById('badge-reachability').className = 'badge badge-amber text-[10px]';
        document.getElementById('badge-reachability').textContent = 'GRAPH PATH (UNVERIFIED)';
      }

      document.getElementById('path-readable-text').textContent = topPath.path.readable;

      const nodeIds = topPath.path.node_ids && topPath.path.node_ids.length
        ? topPath.path.node_ids
        : (topPath.evidence || []).flatMap(e => [e.source_id, e.target_id]).filter(Boolean);

      nodeIds.forEach(id => activeAttackPathNodeIds.add(id));
      (topPath.evidence || []).forEach(e => {
        if (e.source_id && e.target_id) {
          activeAttackPathEdges.add(`${e.source_id}->${e.target_id}`);
        }
      });

      renderEvidenceDetails(topPath);
    } else {
      document.getElementById('stat-crown-jewel').textContent = 'No Path Modeled';
      document.getElementById('stat-hop-count').textContent = '0 Traversable Hops';
      document.getElementById('badge-reachability').className = 'badge badge-contained text-[10px]';
      document.getElementById('badge-reachability').textContent = 'NO GRAPH PATH';
      document.getElementById('path-readable-text').textContent = 'No modeled attack path reaches critical assets for this selection.';
      renderEvidenceDetails(null);
    }
  } catch (err) {
    console.error('Failed to load attack paths', err);
  }
}

async function loadCodeImpact(serviceName) {
  try {
    const res = await fetch(`${API_BASE}/analysis/code-impact?service_name=${encodeURIComponent(serviceName)}`);
    const data = await res.json();
    document.getElementById('code-repo').textContent = data.repository || data.repo || 'None mapped in graph';

    const filesList = document.getElementById('code-files');
    filesList.innerHTML = '';
    const files = data.files || [];
    if (files.length === 0) {
      const li = document.createElement('li');
      li.textContent = 'No source files mapped for this service';
      filesList.appendChild(li);
    } else {
      files.forEach(f => {
        const li = document.createElement('li');
        li.textContent = f;
        filesList.appendChild(li);
      });
    }

    document.getElementById('code-owner').textContent = data.owner || 'Unassigned / Unknown';
    document.getElementById('code-oncall').textContent = data.on_call || 'Unassigned / Unknown';
  } catch (err) {
    console.error('Failed to load code impact', err);
  }
}

async function loadMemory(serviceName) {
  try {
    const res = await fetch(`${API_BASE}/memory/episodes?service_name=${encodeURIComponent(serviceName)}`);
    const episodes = await res.json();
    const card = document.getElementById('memory-episode-card');
    if (episodes && episodes.length > 0) {
      const ep = episodes[0];
      card.innerHTML = `
        <div class="text-emerald-400 font-bold">${escapeHtml(ep.id || 'MEM-EP')}</div>
        <div class="text-slate-300 text-[11px]">${escapeHtml(ep.summary || 'Prior incident episode recorded.')}</div>
        <div class="text-slate-400 text-[10px]">Step: ${escapeHtml(ep.runbook_step || 'N/A')} | Outcome: ${escapeHtml(ep.outcome || 'Recorded')}</div>
      `;
    } else {
      card.innerHTML = `
        <div class="text-slate-400 font-bold">No Historical Episode</div>
        <div class="text-slate-500 text-[11px]">No prior incident memory episodes recorded for ${escapeHtml(serviceName)}.</div>
      `;
    }
  } catch (err) {
    console.error('Failed to load memory', err);
  }
}

async function loadTopology() {
  try {
    const res = await fetch(`${API_BASE}/graph/topology`);
    const data = await res.json();

    const width = canvas.width / window.devicePixelRatio;
    const height = canvas.height / window.devicePixelRatio;
    const count = (data.nodes || []).length || 1;

    (data.nodes || []).forEach((node, i) => {
      const angle = (i / count) * Math.PI * 2;
      const radius = 140 + (i % 3) * 42;
      node.x = width / 2 + Math.cos(angle) * radius;
      node.y = height / 2 + Math.sin(angle) * radius;
      node.vx = 0;
      node.vy = 0;
    });

    graphData = data;

    const freshSummary = document.getElementById('topology-freshness-summary');
    if (data.metadata) {
      const f = (data.metadata.freshness || 'unknown').toUpperCase();
      freshSummary.textContent = `Graph Freshness: ${f} (${data.metadata.mode || 'modeled'})`;
    }
  } catch (err) {
    console.error('Failed to load topology', err);
  }
}

// ----------------- Canvas Interaction & Force Rendering -----------------

function initCanvas() {
  canvas = document.getElementById('topology-canvas');
  ctx = canvas.getContext('2d');
  resizeCanvas();
  window.addEventListener('resize', resizeCanvas);

  canvas.addEventListener('mousedown', onMouseDown);
  canvas.addEventListener('mousemove', onMouseMove);
  window.addEventListener('mouseup', onMouseUp);
  canvas.addEventListener('wheel', onWheel, { passive: false });
}

function resizeCanvas() {
  const rect = canvas.getBoundingClientRect();
  canvas.width = rect.width * window.devicePixelRatio;
  canvas.height = rect.height * window.devicePixelRatio;
  ctx.setTransform(window.devicePixelRatio, 0, 0, window.devicePixelRatio, 0, 0);
}

function resetCanvasView() {
  offset = { x: 0, y: 0 };
  scale = 1.0;
  loadTopology();
}

function screenToWorld(clientX, clientY) {
  const rect = canvas.getBoundingClientRect();
  return {
    x: (clientX - rect.left - offset.x) / scale,
    y: (clientY - rect.top - offset.y) / scale,
  };
}

function onWheel(e) {
  e.preventDefault();
  const zoomFactor = e.deltaY < 0 ? 1.1 : 0.9;
  const nextScale = Math.max(0.4, Math.min(2.5, scale * zoomFactor));
  scale = nextScale;
}

function onMouseDown(e) {
  const pt = screenToWorld(e.clientX, e.clientY);

  for (const node of (graphData.nodes || [])) {
    const dist = Math.hypot(node.x - pt.x, node.y - pt.y);
    if (dist < 25) {
      dragNode = node;
      selectedNode = node;
      isDragging = true;
      inspectNode(node);
      return;
    }
  }
}

function onMouseMove(e) {
  if (isDragging && dragNode) {
    const pt = screenToWorld(e.clientX, e.clientY);
    dragNode.x = pt.x;
    dragNode.y = pt.y;
  }
}

function onMouseUp() {
  isDragging = false;
  dragNode = null;
}

function inspectNode(node) {
  const container = document.getElementById('node-inspector-details');
  const prov = node.provenance || {};
  const evType = prov.evidence_type || node.evidence_type || 'unknown';
  const fresh = node.freshness || 'unknown';
  const confText = prov.confidence === null || prov.confidence === undefined ? 'Unmeasured (null)' : `${Math.round(prov.confidence * 100)}%`;

  container.innerHTML = `
    <div class="flex flex-wrap items-center justify-between gap-2 mb-1.5">
      <span class="text-cyan-400 font-bold">${escapeHtml(node.label)}: ${escapeHtml(node.name)}</span>
      <div class="flex gap-1">
        <span class="badge ${evidenceBadgeClass(evType)} text-[9px]">${escapeHtml(evType.toUpperCase())}</span>
        <span class="badge ${freshnessBadgeClass(fresh)} text-[9px]">${escapeHtml(fresh.toUpperCase())}</span>
      </div>
    </div>
    <div class="text-slate-400 text-[11px]">Type: <span class="text-slate-200">${escapeHtml(node.type)}</span> | Source: <span class="text-slate-200">${escapeHtml(prov.source || node.source || 'unknown')}</span></div>
    <div class="text-slate-400 text-[11px]">Last Seen: <span class="text-slate-200">${escapeHtml(prov.last_seen || 'unknown')}</span> | Last Verified: <span class="text-amber-300">${escapeHtml(prov.last_verified || 'Never')}</span></div>
    <div class="text-slate-400 text-[11px]">Confidence: <span class="text-slate-200">${escapeHtml(confText)}</span></div>
    ${node.ip ? `<div class="text-slate-400 text-[11px]">IP Address: <span class="text-slate-200">${escapeHtml(node.ip)}</span></div>` : ''}
    ${node.cvss ? `<div class="text-slate-400 text-[11px]">CVSS Reference: <span class="text-red-400 font-bold">${escapeHtml(node.cvss)} (${escapeHtml(node.severity)})</span></div>` : ''}
    ${node.classification ? `<div class="text-slate-400 text-[11px]">Data Tier: <span class="text-purple-300 font-bold">${escapeHtml(node.classification)}</span></div>` : ''}
  `;
}

function renderLoop() {
  animationTime += 0.03;
  const cssWidth = canvas.width / window.devicePixelRatio;
  const cssHeight = canvas.height / window.devicePixelRatio;
  ctx.clearRect(0, 0, cssWidth, cssHeight);

  ctx.save();
  ctx.translate(offset.x, offset.y);
  ctx.scale(scale, scale);

  // Render edges strictly matching active path edges
  if (graphData.edges) {
    graphData.edges.forEach(edge => {
      const source = graphData.nodes.find(n => n.id === edge.source);
      const target = graphData.nodes.find(n => n.id === edge.target);
      if (!source || !target) return;

      const isPathActive = activeAttackPathEdges.has(`${edge.source}->${edge.target}`);
      const evType = (edge.provenance && edge.provenance.evidence_type) || edge.evidence_type || 'unknown';
      const isVerifiedEdge = evType === 'verified' && !edge.is_stale;

      ctx.beginPath();
      ctx.setLineDash(isVerifiedEdge ? [] : [5, 4]);
      ctx.moveTo(source.x, source.y);
      ctx.lineTo(target.x, target.y);
      ctx.lineWidth = isPathActive ? 2.5 : 1;
      ctx.strokeStyle = isPathActive
        ? (isVerifiedEdge ? '#10b981' : '#f59e0b')
        : 'rgba(51, 65, 85, 0.45)';
      ctx.stroke();
      ctx.setLineDash([]);

      if (isPathActive) {
        const pulseProgress = (animationTime % 1.5) / 1.5;
        const px = source.x + (target.x - source.x) * pulseProgress;
        const py = source.y + (target.y - source.y) * pulseProgress;
        ctx.beginPath();
        ctx.arc(px, py, 4, 0, Math.PI * 2);
        ctx.fillStyle = isVerifiedEdge ? '#10b981' : '#f59e0b';
        ctx.shadowColor = isVerifiedEdge ? '#10b981' : '#f59e0b';
        ctx.shadowBlur = 10;
        ctx.fill();
        ctx.shadowBlur = 0;
      }
    });
  }

  // Render nodes
  if (graphData.nodes) {
    graphData.nodes.forEach(node => {
      const isSelected = selectedNode && selectedNode.id === node.id;
      const isPathActive = activeAttackPathNodeIds.has(node.id);

      let color = '#38bdf8';
      let radius = 18;

      if (node.type === 'crown_jewel') {
        color = '#a855f7';
        radius = 22;
      } else if (node.type === 'cve') {
        color = '#ef4444';
        radius = 16;
      } else if (node.type === 'asset') {
        color = '#06b6d4';
        radius = 17;
      } else if (node.type === 'identity') {
        color = '#f59e0b';
        radius = 15;
      } else if (node.type === 'permission') {
        color = '#10b981';
        radius = 14;
      }

      ctx.beginPath();
      ctx.arc(node.x, node.y, radius, 0, Math.PI * 2);
      ctx.fillStyle = color;
      if (isPathActive) {
        ctx.shadowColor = color;
        ctx.shadowBlur = 14;
      }
      ctx.fill();
      ctx.shadowBlur = 0;

      ctx.lineWidth = isSelected ? 3 : 1.5;
      ctx.strokeStyle = isSelected ? '#ffffff' : 'rgba(255, 255, 255, 0.3)';
      ctx.stroke();

      ctx.font = '10px "JetBrains Mono", monospace';
      ctx.fillStyle = '#f8fafc';
      ctx.textAlign = 'center';
      const displayName = node.name.length > 16 ? node.name.slice(0, 14) + '..' : node.name;
      ctx.fillText(displayName, node.x, node.y + radius + 12);
    });
  }

  ctx.restore();
  requestAnimationFrame(renderLoop);
}

// ----------------- Incident Containment Automation -----------------

async function triggerInvestigation() {
  logTerminal(`[ANALYSIS] Requesting modeled blast radius triage for ${currentService} (${currentCve})...`, 'terminal-action');
  try {
    const res = await fetch(`${API_BASE}/incidents/investigate`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ service_name: currentService, cve_id: currentCve })
    });
    const data = await res.json();
    if (!res.ok) {
      logTerminal(`[REJECTED] ${data.detail || 'Investigation failed validation'}`, 'terminal-danger');
      return;
    }
    const sec = data.security_analysis || {};
    const code = data.code_impact || {};
    logTerminal(`[SECURITY] ${sec.answer || 'Analysis complete (modeled topology)'}`, 'terminal-warning');
    logTerminal(`[CODE IMPACT] ${(code.answer || '').slice(0, 140)}`, 'terminal-success');
  } catch (err) {
    logTerminal(`[ERROR] Investigation dispatch failed: ${err.message}`, 'terminal-danger');
  }
}

async function triggerContainment() {
  const btn = document.getElementById('btn-execute-containment');
  btn.disabled = true;
  document.getElementById('stat-containment-status').textContent = 'SIMULATING...';
  document.getElementById('stat-containment-badge').className = 'badge badge-simulated text-[10px]';
  document.getElementById('stat-containment-badge').textContent = 'SIMULATED RUN';

  logTerminal(`[SIMULATION] Initiating simulated containment runbook for ${currentService} (no live infra changes)`, 'terminal-warning');

  try {
    const res = await fetch(`${API_BASE}/incidents/respond`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ service_name: currentService, cve_id: currentCve })
    });
    const run = await res.json();

    document.getElementById('active-incident-id').textContent = `${run.incident_id || 'INC-SIM'} (SIMULATED)`;

    if (run.actions) {
      for (let i = 0; i < run.actions.length; i++) {
        await new Promise(r => setTimeout(r, 600));
        const act = run.actions[i];
        logTerminal(`[ACTION] ${act.type} -> ${act.target}: ${act.log}`, 'terminal-action');
      }
    }

    if (run.status === 'contained') {
      document.getElementById('stat-containment-status').textContent = 'SIMULATED CONTAINMENT';
      document.getElementById('stat-containment-badge').className = 'badge badge-simulated text-[10px]';
      document.getElementById('stat-containment-badge').textContent = 'DRY-RUN COMPLETE';
      logTerminal(`[SIMULATED] Runbook simulation completed. No external cloud infrastructure was modified.`, 'terminal-success');
    } else {
      document.getElementById('stat-containment-status').textContent = 'ABORTED';
      document.getElementById('stat-containment-badge').className = 'badge badge-critical text-[10px]';
      document.getElementById('stat-containment-badge').textContent = 'REJECTED';
      logTerminal(`[ABORTED] ${run.message || 'Containment preconditions not met.'}`, 'terminal-danger');
    }

    await loadMemory(currentService);
  } catch (err) {
    logTerminal(`[EXCEPTION] Response failed: ${err.message}`, 'terminal-danger');
  } finally {
    btn.disabled = false;
  }
}

function logTerminal(message, cssClass = '') {
  const terminal = document.getElementById('containment-terminal');
  const now = new Date();
  const timeStr = `[${String(now.getHours()).padStart(2,'0')}:${String(now.getMinutes()).padStart(2,'0')}:${String(now.getSeconds()).padStart(2,'0')}]`;

  const line = document.createElement('div');
  line.className = 'terminal-line';
  line.innerHTML = `
    <span class="terminal-timestamp">${timeStr}</span>
    <span class="${cssClass}">${escapeHtml(message)}</span>
  `;
  terminal.appendChild(line);
  terminal.scrollTop = terminal.scrollHeight;
}
