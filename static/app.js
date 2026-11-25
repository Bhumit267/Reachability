/**
 * Reachability — Interactive Operations Deck & Graph Canvas
 * Implements real-time graph rendering, physics, and incident containment automation.
 */

const API_BASE = '/api';

let currentService = 'payments-api';
let currentCve = 'CVE-2024-3094';
let graphData = { nodes: [], edges: [] };
let activeAttackPathNodes = new Set();
let canvas, ctx;
let isDragging = false;
let selectedNode = null;
let dragNode = null;
let offset = { x: 0, y: 0 };
let scale = 1.0;
let animationTime = 0;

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
    if (data.neo4j_connected) {
      dot.className = 'pulse-dot online';
      text.textContent = 'Neo4j Graph Live';
    } else {
      dot.className = 'pulse-dot online';
      text.textContent = 'Simulated Graph Mode';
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
  await loadVulnerabilities(currentService);
  if (currentCve) {
    await loadAttackPaths(currentService, currentCve);
  }
  await loadCodeImpact(currentService);
}

async function loadVulnerabilities(serviceName) {
  try {
    const res = await fetch(`${API_BASE}/services/${serviceName}/vulnerabilities`);
    const vulns = await res.json();
    const container = document.getElementById('vulnerabilities-list');
    container.innerHTML = '';

    document.getElementById('vuln-count-badge').textContent = `${vulns.length} DETECTED`;

    vulns.forEach(v => {
      const isSelected = v.cve_id === currentCve;
      const card = document.createElement('div');
      card.className = `p-3 rounded-lg border transition cursor-pointer ${
        isSelected 
          ? 'bg-slate-900 border-red-500/80 shadow-md shadow-red-950/40' 
          : 'bg-slate-950/60 border-slate-800 hover:border-slate-700'
      }`;
      card.onclick = () => selectVulnerability(v.cve_id);

      card.innerHTML = `
        <div class="flex items-center justify-between mb-1">
          <span class="font-mono text-xs font-bold ${v.severity === 'CRITICAL' ? 'text-red-400' : 'text-amber-400'}">${v.cve_id}</span>
          <span class="badge ${v.severity === 'CRITICAL' ? 'badge-critical' : 'badge-amber'} text-[10px]">CVSS ${v.cvss || 'N/A'}</span>
        </div>
        <div class="text-[11px] text-slate-300 font-medium truncate mb-1">${v.title || 'Vulnerability'}</div>
        <div class="flex items-center justify-between text-[10px] text-slate-500">
          <span>${v.reachable ? '🚨 Path Traversable' : '🛡️ No Reachable Path'}</span>
          <span class="font-mono">${v.asset_id || ''}</span>
        </div>
      `;
      container.appendChild(card);
    });

    if (vulns.length > 0 && !vulns.some(v => v.cve_id === currentCve)) {
      selectVulnerability(vulns[0].cve_id);
    }
  } catch (err) {
    console.error('Failed to load vulnerabilities', err);
  }
}

function selectVulnerability(cveId) {
  currentCve = cveId;
  document.getElementById('stat-active-cve').textContent = cveId;
  loadAttackPaths(currentService, cveId);
  logTerminal(`Selected vulnerability ${cveId}. Calculating blast radius...`, 'terminal-action');
}

async function loadAttackPaths(serviceName, cveId) {
  try {
    const res = await fetch(`${API_BASE}/analysis/attack-paths?service_name=${serviceName}&cve_id=${cveId}`);
    const paths = await res.json();
    
    activeAttackPathNodes.clear();

    if (paths && paths.length > 0) {
      const topPath = paths[0];
      document.getElementById('stat-crown-jewel').textContent = topPath.crown_jewel || 'None';
      document.getElementById('stat-hop-count').textContent = `${topPath.hops || 2} Hops // Verified Path`;
      document.getElementById('badge-reachability').className = 'badge badge-critical text-[10px]';
      document.getElementById('badge-reachability').textContent = 'REACHABLE';
      document.getElementById('path-readable-text').textContent = topPath.path.readable;

      topPath.path.nodes.forEach(n => activeAttackPathNodes.add(n));
    } else {
      document.getElementById('stat-crown-jewel').textContent = 'Protected';
      document.getElementById('stat-hop-count').textContent = '0 Traversable Hops';
      document.getElementById('badge-reachability').className = 'badge badge-contained text-[10px]';
      document.getElementById('badge-reachability').textContent = 'SAFE';
      document.getElementById('path-readable-text').textContent = 'No traversable attack path reaches critical assets.';
    }
  } catch (err) {
    console.error('Failed to load attack paths', err);
  }
}

async function loadCodeImpact(serviceName) {
  try {
    const res = await fetch(`${API_BASE}/analysis/code-impact?service_name=${serviceName}`);
    const data = await res.json();
    document.getElementById('code-repo').textContent = data.repository || `github.com/enterprise/${serviceName}`;
    
    const filesList = document.getElementById('code-files');
    filesList.innerHTML = '';
    (data.files || []).forEach(f => {
      const li = document.createElement('li');
      li.textContent = f;
      filesList.appendChild(li);
    });

    document.getElementById('code-owner').textContent = data.owner || 'Service Core Team';
    document.getElementById('code-oncall').textContent = data.on_call || 'Sarah Chen (@sarah-oncall)';
  } catch (err) {
    console.error('Failed to load code impact', err);
  }
}

async function loadMemory(serviceName) {
  try {
    const res = await fetch(`${API_BASE}/memory/episodes?service_name=${serviceName}`);
    const episodes = await res.json();
    const card = document.getElementById('memory-episode-card');
    if (episodes && episodes.length > 0) {
      const ep = episodes[0];
      card.innerHTML = `
        <div class="text-emerald-400 font-bold">${ep.id || 'MEM-EP-001'}</div>
        <div class="text-slate-300 text-[11px]">${ep.summary || 'Prior attack contained successfully.'}</div>
        <div class="text-slate-500 text-[10px]">Outcome: ${ep.outcome || 'contained'} (${ep.runbook_step || 'isolated'})</div>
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
    
    // Position nodes gracefully in canvas coordinates
    const width = canvas.width;
    const height = canvas.height;
    const count = data.nodes.length;

    data.nodes.forEach((node, i) => {
      const angle = (i / count) * Math.PI * 2;
      const radius = 140 + (i % 3) * 40;
      node.x = width / 2 + Math.cos(angle) * radius;
      node.y = height / 2 + Math.sin(angle) * radius;
      node.vx = 0;
      node.vy = 0;
    });

    graphData = data;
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
}

function resizeCanvas() {
  const rect = canvas.getBoundingClientRect();
  canvas.width = rect.width * window.devicePixelRatio;
  canvas.height = rect.height * window.devicePixelRatio;
  ctx.scale(window.devicePixelRatio, window.devicePixelRatio);
}

function resetCanvasView() {
  offset = { x: 0, y: 0 };
  scale = 1.0;
  loadTopology();
}

function onMouseDown(e) {
  const rect = canvas.getBoundingClientRect();
  const mouseX = e.clientX - rect.left;
  const mouseY = e.clientY - rect.top;

  for (const node of graphData.nodes) {
    const dist = Math.hypot(node.x - mouseX, node.y - mouseY);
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
    const rect = canvas.getBoundingClientRect();
    dragNode.x = e.clientX - rect.left;
    dragNode.y = e.clientY - rect.top;
  }
}

function onMouseUp() {
  isDragging = false;
  dragNode = null;
}

function inspectNode(node) {
  const container = document.getElementById('node-inspector-details');
  container.innerHTML = `
    <div class="text-cyan-400 font-bold mb-1">${node.label}: ${node.name}</div>
    <div class="text-slate-400 text-[11px]">Type: <span class="text-slate-200">${node.type}</span></div>
    ${node.ip ? `<div class="text-slate-400 text-[11px]">IP Address: <span class="text-slate-200">${node.ip}</span></div>` : ''}
    ${node.cvss ? `<div class="text-slate-400 text-[11px]">CVSS Severity: <span class="text-red-400 font-bold">${node.cvss} (${node.severity})</span></div>` : ''}
    ${node.classification ? `<div class="text-slate-400 text-[11px]">Data Tier: <span class="text-purple-300 font-bold">${node.classification}</span></div>` : ''}
  `;
}

function renderLoop() {
  animationTime += 0.03;
  ctx.clearRect(0, 0, canvas.width, canvas.height);

  const cssWidth = canvas.width / window.devicePixelRatio;
  const cssHeight = canvas.height / window.devicePixelRatio;

  // Render edges
  if (graphData.edges) {
    graphData.edges.forEach(edge => {
      const source = graphData.nodes.find(n => n.id === edge.source);
      const target = graphData.nodes.find(n => n.id === edge.target);
      if (!source || !target) return;

      const isPathActive = activeAttackPathNodes.has(source.name) || activeAttackPathNodes.has(source.id);
      
      ctx.beginPath();
      ctx.moveTo(source.x, source.y);
      ctx.lineTo(target.x, target.y);
      ctx.lineWidth = isPathActive ? 2.5 : 1;
      ctx.strokeStyle = isPathActive ? '#ef4444' : 'rgba(51, 65, 85, 0.4)';
      ctx.stroke();

      // Energy pulse for active attack path
      if (isPathActive) {
        const pulseProgress = (animationTime % 1.5) / 1.5;
        const px = source.x + (target.x - source.x) * pulseProgress;
        const py = source.y + (target.y - source.y) * pulseProgress;
        ctx.beginPath();
        ctx.arc(px, py, 4, 0, Math.PI * 2);
        ctx.fillStyle = '#ef4444';
        ctx.shadowColor = '#ef4444';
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
      const isPathActive = activeAttackPathNodes.has(node.name) || activeAttackPathNodes.has(node.id);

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

      // Outer ring
      ctx.lineWidth = isSelected ? 3 : 1.5;
      ctx.strokeStyle = isSelected ? '#ffffff' : 'rgba(255, 255, 255, 0.3)';
      ctx.stroke();

      // Label text
      ctx.font = '10px "JetBrains Mono", monospace';
      ctx.fillStyle = '#f8fafc';
      ctx.textAlign = 'center';
      const displayName = node.name.length > 16 ? node.name.slice(0, 14) + '..' : node.name;
      ctx.fillText(displayName, node.x, node.y + radius + 12);
    });
  }

  requestAnimationFrame(renderLoop);
}

// ----------------- Incident Containment Automation -----------------

async function triggerInvestigation() {
  logTerminal(`[ANALYSIS] Requesting multi-agent blast radius triage...`, 'terminal-action');
  try {
    const res = await fetch(`${API_BASE}/incidents/investigate`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ service_name: currentService, cve_id: currentCve })
    });
    const data = await res.json();
    if (data.success) {
      logTerminal(`[SECURITY AGENT] Attack path confirmed: ${data.security_analysis.path_found ? 'CRITICAL REACH' : 'SAFE'}`, 'terminal-warning');
      logTerminal(`[CODE IMPACT] ${data.code_impact.answer.slice(0, 110)}...`, 'terminal-success');
    }
  } catch (err) {
    logTerminal(`[ERROR] Investigation dispatch failed: ${err.message}`, 'terminal-danger');
  }
}

async function triggerContainment() {
  const btn = document.getElementById('btn-execute-containment');
  btn.disabled = true;
  document.getElementById('stat-containment-status').textContent = 'CONTAINING...';
  document.getElementById('stat-containment-badge').className = 'badge badge-critical text-[10px]';
  document.getElementById('stat-containment-badge').textContent = 'IN PROGRESS';

  logTerminal(`[COMMANDER] Autonomous containment sequence initiated for ${currentService}`, 'terminal-danger');

  try {
    const res = await fetch(`${API_BASE}/incidents/respond`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ service_name: currentService, cve_id: currentCve })
    });
    const run = await res.json();

    document.getElementById('active-incident-id').textContent = run.incident_id || 'INC-109';

    // Stream action telemetry
    if (run.actions) {
      for (let i = 0; i < run.actions.length; i++) {
        await new Promise(r => setTimeout(r, 600));
        const act = run.actions[i];
        logTerminal(`[ACTION] ${act.type} -> ${act.target}: ${act.log}`, 'terminal-action');
      }
    }

    if (run.status === 'contained') {
      document.getElementById('stat-containment-status').textContent = 'CONTAINED';
      document.getElementById('stat-containment-badge').className = 'badge badge-contained text-[10px]';
      document.getElementById('stat-containment-badge').textContent = 'CONTAINED';
      logTerminal(`[SUCCESS] Incident fully contained. Attack vector severed. Memory stored.`, 'terminal-success');
    } else {
      document.getElementById('stat-containment-status').textContent = 'FAILED';
      document.getElementById('stat-containment-badge').className = 'badge badge-critical text-[10px]';
      document.getElementById('stat-containment-badge').textContent = 'FAILED';
      logTerminal(`[FAILED] Containment failed criteria check.`, 'terminal-danger');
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
    <span class="${cssClass}">${message}</span>
  `;
  terminal.appendChild(line);
  terminal.scrollTop = terminal.scrollHeight;
}
