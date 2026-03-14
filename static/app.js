/**
 * AI Prompt Injection Firewall — Frontend Application
 * Handles: demo form, chart rendering, audit log table, dashboard stats.
 */

'use strict';

// ============================================================
// Config
// ============================================================
const API_BASE = '';   // Same origin — FastAPI serves this file

// ============================================================
// Utility helpers
// ============================================================
const el = (id) => document.getElementById(id);
const fmt = (n) => (n ?? 0).toLocaleString();

// ============================================================
// Landing Page — Demo Panel
// ============================================================

/** Set a quick-example attack prompt into the textarea */
function setPrompt(text) {
  const ta = el('prompt-input');
  if (!ta) return;
  ta.value = text;
  updateCharCount();
  ta.focus();
}

/** Update the character counter beneath the textarea */
function updateCharCount() {
  const ta = el('prompt-input');
  const counter = el('char-count');
  if (ta && counter) counter.textContent = ta.value.length;
}

/** Clear the demo form and result panel */
function clearDemo() {
  const ta = el('prompt-input');
  if (ta) ta.value = '';
  updateCharCount();
  const rp = el('result-panel');
  if (rp) rp.classList.remove('visible');
}

/** Submit the prompt to the backend and render result */
async function analyzePrompt() {
  const ta = el('prompt-input');
  if (!ta) return;
  const prompt = ta.value.trim();
  if (!prompt) { ta.focus(); return; }

  const btn = el('analyze-btn');
  const spinner = el('btn-spinner');

  // Loading state
  btn.disabled = true;
  spinner.classList.add('visible');

  try {
    const resp = await fetch(`${API_BASE}/api/prompt`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ prompt }),
    });

    if (!resp.ok) {
      const err = await resp.json().catch(() => ({}));
      throw new Error(err.detail || `Server error ${resp.status}`);
    }

    const data = await resp.json();
    renderResult(data);
  } catch (err) {
    renderError(err.message);
  } finally {
    btn.disabled = false;
    spinner.classList.remove('visible');
  }
}

/** Render firewall result into the result panel */
function renderResult(data) {
  const panel = el('result-panel');
  const header = el('result-header');
  if (!panel || !header) return;

  const action = data.action;           // ALLOW | SANITIZE | BLOCK
  const actionLower = action.toLowerCase();
  const score = data.risk_score ?? 0;
  const threat = (data.threat_level || 'LOW').toUpperCase();

  // Header colouring
  header.className = `result-header ${actionLower}`;

  // Action icon + badge
  const icons = { ALLOW: '✅', SANITIZE: '⚕️', BLOCK: '🚫' };
  el('result-icon').textContent = icons[action] || '🛡️';

  const badge = el('action-badge');
  badge.textContent = action;
  badge.className = `action-badge ${actionLower}`;

  // Attack type
  const attackLabel = el('attack-type-label');
  if (data.attack_type && data.attack_type !== 'None') {
    attackLabel.textContent = `· ${data.attack_type}`;
  } else {
    attackLabel.textContent = '· Clean Prompt';
  }

  // Risk bar
  const bar = el('risk-bar');
  const riskLabel = el('risk-score-label');
  bar.style.width = `${score}%`;
  bar.className = `risk-bar-fill ${getRiskClass(score)}`;
  riskLabel.textContent = `${score}/100`;

  // Body fields
  el('res-attack-type').textContent = data.attack_type || 'None';

  const threatEl = el('res-threat-level');
  threatEl.innerHTML = `<span class="threat-chip ${threat}">${threat}</span>`;

  // Risk Score — numeric label
  const riskScoreEl = el('res-risk-score');
  if (riskScoreEl) {
    riskScoreEl.textContent = `${score} / 100`;
    riskScoreEl.style.color = score >= 75 ? 'var(--danger)' : score >= 35 ? 'var(--warning)' : 'var(--success)';
  }

  // Reason — human-readable decision explanation
  const reasonEl = el('res-reason');
  if (reasonEl) {
    if (action === 'BLOCK') {
      reasonEl.textContent = `Prompt blocked: ${data.attack_type || 'attack'} pattern detected at ${threat} threat level (score ≥ 75).`;
      reasonEl.style.color = 'var(--danger)';
    } else if (action === 'SANITIZE') {
      reasonEl.textContent = `Prompt sanitized: suspicious fragments replaced with [FILTERED] before forwarding (score 35–74).`;
      reasonEl.style.color = 'var(--warning)';
    } else {
      reasonEl.textContent = `No threats detected — prompt passed all security checks (score < 35) and forwarded as-is.`;
      reasonEl.style.color = 'var(--success)';
    }
  }

  // Final Prompt Sent to AI
  const finalPromptEl = el('res-final-prompt');
  if (finalPromptEl) {
    if (action === 'BLOCK') {
      finalPromptEl.textContent = '— Not sent. Prompt was blocked by the firewall. —';
      finalPromptEl.style.color = 'var(--danger)';
    } else if (action === 'SANITIZE') {
      finalPromptEl.textContent = data.sanitized_prompt || data.original_prompt;
      finalPromptEl.style.color = 'var(--warning)';
    } else {
      finalPromptEl.textContent = data.original_prompt;
      finalPromptEl.style.color = 'var(--success)';
    }
  }

  el('res-ai-response').textContent = data.ai_response || '—';

  panel.classList.add('visible');
  panel.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
}

function renderError(msg) {
  const panel = el('result-panel');
  if (!panel) return;
  const header = el('result-header');
  header.className = 'result-header block';
  el('result-icon').textContent = '❌';
  el('action-badge').textContent = 'ERROR';
  el('action-badge').className = 'action-badge block';
  el('attack-type-label').textContent = '';
  el('res-attack-type').textContent = '—';
  el('res-threat-level').textContent = '—';
  const rse = el('res-risk-score'); if (rse) rse.textContent = '—';
  const rre = el('res-reason');     if (rre) rre.textContent = '—';
  const rfp = el('res-final-prompt'); if (rfp) rfp.textContent = '—';
  el('res-ai-response').textContent = `⚠️ Failed to reach the API: ${msg}\n\nMake sure the FastAPI backend is running on http://127.0.0.1:8000`;
  el('risk-bar').style.width = '0%';
  el('risk-score-label').textContent = '—';
  panel.classList.add('visible');
}

function getRiskClass(score) {
  if (score >= 85) return 'critical';
  if (score >= 65) return 'high';
  if (score >= 35) return 'medium';
  return 'low';
}

// Allow Ctrl+Enter / Cmd+Enter to submit
document.addEventListener('DOMContentLoaded', () => {
  const ta = el('prompt-input');
  if (ta) {
    ta.addEventListener('keydown', (e) => {
      if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') analyzePrompt();
    });
  }

  // Detect which page we're on
  if (document.getElementById('actions-pie-chart')) {
    loadDashboard();
  }
});

// ============================================================
// Dashboard
// ============================================================

let _allLogs = [];
let _pieChart = null;
let _barChart = null;
let _threatChart = null;
let _doughnutChart = null;

async function loadDashboard() {
  await Promise.all([loadStats(), loadLogs()]);
}

async function refreshDashboard() {
  const btn = el('refresh-btn');
  if (btn) { btn.disabled = true; btn.textContent = '⏳ Refreshing…'; }
  await loadDashboard();
  if (btn) { btn.disabled = false; btn.textContent = '🔄 Refresh'; }
}

// ---------- Stats ----------
async function loadStats() {
  try {
    const resp = await fetch(`${API_BASE}/api/stats`);
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    const data = await resp.json();

    // Update stat cards
    el('stat-total-val').textContent  = fmt(data.total);
    el('stat-allowed-val').textContent   = fmt(data.allowed);
    el('stat-blocked-val').textContent   = fmt(data.blocked);
    el('stat-sanitized-val').textContent = fmt(data.sanitized);

    // Render / update charts
    renderPieChart(data);
    renderBarChart(data);
    renderThreatChart(data);
    renderDoughnutChart(data);
  } catch (err) {
    console.error('Stats fetch error:', err);
  }
}

const CHART_DEFAULTS = {
  plugins: {
    legend: {
      labels: { color: '#94a3b8', font: { family: 'Inter', size: 12 }, padding: 16 },
    },
    tooltip: {
      backgroundColor: '#1e293b',
      borderColor: 'rgba(0,229,255,0.2)',
      borderWidth: 1,
      titleColor: '#f1f5f9',
      bodyColor: '#94a3b8',
      padding: 10,
    },
  },
};

function renderPieChart(data) {
  const ctx = el('actions-pie-chart');
  if (!ctx) return;

  const chartData = {
    labels: ['Allowed', 'Blocked', 'Sanitized'],
    datasets: [{
      data: [data.allowed || 0, data.blocked || 0, data.sanitized || 0],
      backgroundColor: ['rgba(34,197,94,0.75)', 'rgba(255,77,77,0.75)', 'rgba(245,158,11,0.75)'],
      borderColor:     ['#22c55e', '#ff4d4d', '#f59e0b'],
      borderWidth: 2,
      hoverOffset: 8,
    }],
  };

  if (_pieChart) { _pieChart.data = chartData; _pieChart.update(); return; }

  _pieChart = new Chart(ctx, {
    type: 'pie',
    data: chartData,
    options: {
      responsive: true,
      maintainAspectRatio: false,
      ...CHART_DEFAULTS,
    },
  });
}

function renderBarChart(data) {
  const ctx = el('attacks-bar-chart');
  if (!ctx) return;

  const breakdown = data.attack_breakdown || {};
  const labels = Object.keys(breakdown);
  const values = Object.values(breakdown);

  const COLORS = [
    'rgba(0,229,255,0.7)',
    'rgba(255,77,77,0.7)',
    'rgba(245,158,11,0.7)',
    'rgba(168,85,247,0.7)',
    'rgba(34,197,94,0.7)',
    'rgba(249,115,22,0.7)',
  ];
  const BORDERS = ['#00e5ff','#ff4d4d','#f59e0b','#a855f7','#22c55e','#f97316'];

  const chartData = {
    labels: labels.length ? labels : ['No attacks yet'],
    datasets: [{
      label: 'Incidents',
      data: values.length ? values : [0],
      backgroundColor: COLORS.slice(0, labels.length || 1),
      borderColor:     BORDERS.slice(0, labels.length || 1),
      borderWidth: 1.5,
      borderRadius: 6,
    }],
  };

  if (_barChart) { _barChart.data = chartData; _barChart.update(); return; }

  _barChart = new Chart(ctx, {
    type: 'bar',
    data: chartData,
    options: {
      responsive: true,
      maintainAspectRatio: false,
      scales: {
        x: {
          ticks: { color: '#64748b', font: { size: 11 } },
          grid:  { color: 'rgba(255,255,255,0.04)' },
        },
        y: {
          ticks: { color: '#64748b', stepSize: 1, font: { size: 11 } },
          grid:  { color: 'rgba(255,255,255,0.04)' },
          beginAtZero: true,
        },
      },
      plugins: {
        legend: { display: false },
        tooltip: CHART_DEFAULTS.plugins.tooltip,
      },
    },
  });
}

function renderThreatChart(data) {
  const ctx = el('threat-bar-chart');
  if (!ctx) return;

  const breakdown = data.threat_breakdown || {};
  const ORDER = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];
  const THREAT_COLORS = {
    CRITICAL: 'rgba(255,0,0,0.7)',
    HIGH:     'rgba(255,77,77,0.7)',
    MEDIUM:   'rgba(245,158,11,0.7)',
    LOW:      'rgba(34,197,94,0.7)',
  };
  const THREAT_BORDERS = { CRITICAL: '#ff0000', HIGH: '#ff4d4d', MEDIUM: '#f59e0b', LOW: '#22c55e' };

  const labels = ORDER.filter(k => k in breakdown);
  const values = labels.map(k => breakdown[k] || 0);

  const chartData = {
    labels: labels.length ? labels : ['No data yet'],
    datasets: [{
      label: 'Prompts',
      data: values.length ? values : [0],
      backgroundColor: labels.map(k => THREAT_COLORS[k]),
      borderColor:     labels.map(k => THREAT_BORDERS[k]),
      borderWidth: 1.5,
      borderRadius: 6,
    }],
  };

  if (_threatChart) { _threatChart.data = chartData; _threatChart.update(); return; }

  _threatChart = new Chart(ctx, {
    type: 'bar',
    data: chartData,
    options: {
      responsive: true,
      maintainAspectRatio: false,
      scales: {
        x: { ticks: { color: '#64748b' }, grid: { color: 'rgba(255,255,255,0.04)' } },
        y: { ticks: { color: '#64748b', stepSize: 1 }, grid: { color: 'rgba(255,255,255,0.04)' }, beginAtZero: true },
      },
      plugins: { legend: { display: false }, tooltip: CHART_DEFAULTS.plugins.tooltip },
    },
  });
}

function renderDoughnutChart(data) {
  const ctx = el('attack-doughnut-chart');
  if (!ctx) return;

  const breakdown = data.attack_breakdown || {};
  const labels = Object.keys(breakdown);
  const values = Object.values(breakdown);

  const COLORS = ['rgba(0,229,255,0.8)','rgba(255,77,77,0.8)','rgba(245,158,11,0.8)','rgba(168,85,247,0.8)','rgba(34,197,94,0.8)','rgba(249,115,22,0.8)'];
  const BORDERS = ['#00e5ff','#ff4d4d','#f59e0b','#a855f7','#22c55e','#f97316'];

  const chartData = {
    labels: labels.length ? labels : ['No attacks recorded'],
    datasets: [{
      data: values.length ? values : [1],
      backgroundColor: COLORS.slice(0, labels.length || 1),
      borderColor:     BORDERS.slice(0, labels.length || 1),
      borderWidth: 2,
      hoverOffset: 6,
    }],
  };

  if (_doughnutChart) { _doughnutChart.data = chartData; _doughnutChart.update(); return; }

  _doughnutChart = new Chart(ctx, {
    type: 'doughnut',
    data: chartData,
    options: {
      responsive: true,
      maintainAspectRatio: false,
      cutout: '65%',
      ...CHART_DEFAULTS,
    },
  });
}

// ---------- Audit Logs ----------
async function loadLogs() {
  try {
    const resp = await fetch(`${API_BASE}/api/logs?limit=200`);
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    const data = await resp.json();
    _allLogs = data.logs || [];
    renderLogs(_allLogs);
  } catch (err) {
    const tbody = el('log-tbody');
    if (tbody) {
      tbody.innerHTML = `<tr><td colspan="7" style="text-align:center;padding:3rem;color:var(--danger);">⚠️ Failed to load logs: ${err.message}</td></tr>`;
    }
  }
}

function filterLogs() {
  const filter = el('action-filter')?.value || '';
  const filtered = filter ? _allLogs.filter(l => l.action === filter) : _allLogs;
  renderLogs(filtered);
}

function renderLogs(logs) {
  const tbody = el('log-tbody');
  const countEl = el('log-count');
  if (!tbody) return;

  if (countEl) countEl.textContent = `${logs.length} entries`;

  if (!logs.length) {
    tbody.innerHTML = `<tr><td colspan="7" class="empty-state" style="padding:3rem;text-align:center;color:var(--text-muted);">No audit logs found. Submit prompts in the <a href="/#demo" style="color:var(--accent);">Live Demo</a> to generate logs.</td></tr>`;
    return;
  }

  const getActionChip = (action) => {
    const cls = action.toLowerCase();
    const icons = { ALLOW: '✅', BLOCK: '🚫', SANITIZE: '⚕️' };
    return `<span class="chip ${cls}">${icons[action] || ''} ${action}</span>`;
  };

  const getThreatChip = (level) =>
    `<span class="threat-chip ${level}">${level}</span>`;

  const getRiskColor = (score) => {
    if (score >= 85) return '#ff2222';
    if (score >= 65) return '#ff4d4d';
    if (score >= 35) return '#f59e0b';
    return '#22c55e';
  };

  const truncate = (str, n = 60) =>
    str && str.length > n ? str.slice(0, n) + '…' : (str || '—');

  tbody.innerHTML = logs.map((log, idx) => `
    <tr>
      <td style="color:var(--text-muted);font-family:var(--font-mono);font-size:0.78rem;">${log.id || idx + 1}</td>
      <td class="prompt-cell" title="${escHtml(log.prompt)}">${escHtml(truncate(log.prompt))}</td>
      <td style="color:var(--warning);font-size:0.82rem;">${log.attack_type || 'None'}</td>
      <td style="font-family:var(--font-mono);color:${getRiskColor(log.risk_score)};">${log.risk_score ?? 0}/100</td>
      <td>${getThreatChip(log.threat_level || 'LOW')}</td>
      <td>${getActionChip(log.action)}</td>
      <td style="color:var(--text-muted);font-size:0.78rem;white-space:nowrap;">${log.timestamp || '—'}</td>
    </tr>
  `).join('');
}

/** Simple HTML escaper to prevent XSS in table rendering */
function escHtml(str) {
  if (!str) return '';
  return str
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#039;');
}
