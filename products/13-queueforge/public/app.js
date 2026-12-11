const state = {
  apiKey: localStorage.getItem('qf_api_key') || 'qf_admin_dev_key',
  view: 'overview',
  eventSource: null,
  sseEvents: [],
  selectedWorkflowId: null,
  workflows: [],
  queues: []
};

const $ = (id) => document.getElementById(id);

function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function showToast(msg, isError = false) {
  const el = $('toast');
  el.textContent = msg;
  el.style.borderColor = isError ? '#ef4444' : '#f59e0b';
  el.classList.remove('hidden');
  clearTimeout(showToast._timer);
  showToast._timer = setTimeout(() => el.classList.add('hidden'), 3200);
}

async function api(path, { method = 'GET', body = undefined, raw = false } = {}) {
  const headers = { authorization: `Bearer ${state.apiKey}` };
  if (body !== undefined) headers['content-type'] = 'application/json';
  const res = await fetch(path, {
    method,
    headers,
    body: body !== undefined ? JSON.stringify(body) : undefined
  });
  if (raw) {
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    return res.text();
  }
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data?.error?.message || `HTTP ${res.status}`);
  }
  return data;
}

const VIEW_META = {
  overview: ['Overview & Live Throughput', 'Zero-Redis durable queues, priority lanes, DAG workflows & dead-letter replay'],
  queues: ['Queues & Jobs Explorer', 'Manage per-queue concurrency caps, rate limits, pause/resume & inspect job traces'],
  workflows: ['DAG Workflow Orchestrator', 'Fan-out / fan-in pipelines, cycle detection, upstream result injection & partial retry'],
  dlq: ['Dead-Letter Replay Studio', 'Inspect failed jobs, preview dry-run bulk replays, or mutate payload before re-enqueue'],
  schedules: ['Recurring Cron Scheduler', '5-field UTC cron expressions, overlap guards & live schedule simulator'],
  access: ['Webhooks, Portal & Access Control', 'Least-privilege RBAC tokens, SSRF-guarded HMAC webhooks & zero-leakage customer portals'],
  audit: ['Audit Ledger & Compliance Exports', 'Tamper-evident SHA-256 hash chain, UTF-8 BOM CSV, A4 HTML report & forensic JSON']
};

function switchView(view) {
  state.view = view;
  document.querySelectorAll('.nav-btn').forEach((btn) => {
    btn.classList.toggle('active', btn.dataset.view === view);
  });
  document.querySelectorAll('.view-section').forEach((sec) => {
    sec.classList.toggle('hidden', sec.id !== `view-${view}`);
  });
  const [title, sub] = VIEW_META[view] || VIEW_META.overview;
  $('viewTitle').textContent = title;
  $('viewSubtitle').textContent = sub;
  loadCurrentView();
}

function connectSse() {
  if (state.eventSource) state.eventSource.close();
  const es = new EventSource(`/api/stream?apiKey=${encodeURIComponent(state.apiKey)}`);
  state.eventSource = es;

  es.addEventListener('connected', () => {
    $('sseStatus').textContent = 'SSE Live';
  });

  const handleEvt = (e) => {
    try {
      const payload = JSON.parse(e.data);
      state.sseEvents.unshift(payload);
      if (state.sseEvents.length > 30) state.sseEvents.length = 30;
      renderLiveFeed();
    } catch {
      // ignore parse issue
    }
  };

  ['job.enqueued', 'job.claimed', 'job.completed', 'job.failed', 'job.dead', 'job.replayed', 'workflow.updated', 'worker.heartbeat'].forEach(
    (name) => es.addEventListener(name, handleEvt)
  );

  es.onerror = () => {
    $('sseStatus').textContent = 'SSE Reconnecting...';
  };
}

function renderLiveFeed() {
  $('sseCount').textContent = `${state.sseEvents.length} events`;
  if (state.sseEvents.length === 0) {
    $('liveFeed').innerHTML = '<div class="muted">Listening for real-time queue events...</div>';
    return;
  }
  $('liveFeed').innerHTML = state.sseEvents
    .map(
      (ev) => `<div class="event-item">
        <span><strong style="color:#f59e0b;">${escapeHtml(ev.event)}</strong> ${escapeHtml(ev.jobId || ev.workflowId || '')} ${escapeHtml(ev.queue || ev.status || '')}</span>
        <span class="muted">${escapeHtml((ev.ts || '').slice(11, 19))}</span>
      </div>`
    )
    .join('');
}

async function loadOverview() {
  const data = await api('/api/overview');
  const t = data.metrics.totals;
  $('navDlqCount').textContent = String(t.byStatus.dead);

  const cards = [
    { label: 'Total Jobs', val: t.jobs, sub: `${t.queues} active queues` },
    { label: 'Queued / Delayed', val: `${t.byStatus.queued} / ${t.byStatus.delayed}`, sub: `${t.byStatus.active} active leases` },
    { label: 'Completed', val: t.byStatus.completed, sub: `p95 latency: ${t.p95LatencyMs} ms` },
    { label: 'Dead-Letter (DLQ)', val: t.byStatus.dead, sub: t.byStatus.dead > 0 ? 'Ready for replay' : 'All healthy' },
    { label: 'DAG Workflows', val: t.workflows, sub: `${t.workflowsByStatus.running} running` },
    { label: 'Audit Chain', val: data.auditStatus.valid ? 'VALID' : 'BROKEN', sub: `${data.auditStatus.totalEntries} SHA-256 entries` }
  ];

  $('overviewKpis').innerHTML = cards
    .map(
      (c) => `<div class="card">
        <div class="kpi-label">${escapeHtml(c.label)}</div>
        <div class="kpi-val">${escapeHtml(c.val)}</div>
        <div class="kpi-sub">${escapeHtml(c.sub)}</div>
      </div>`
    )
    .join('');

  $('workersTable').innerHTML =
    data.workers.length === 0
      ? '<tr><td colspan="5" class="muted">No worker nodes registered yet.</td></tr>'
      : data.workers
          .map(
            (w) => `<tr>
              <td class="mono">${escapeHtml(w.id)}</td>
              <td class="mono">${escapeHtml((w.queues || []).join(', '))}</td>
              <td>${w.jobsCompleted}</td>
              <td>${w.jobsFailed}</td>
              <td class="mono muted">${escapeHtml(w.lastSeenAt)}</td>
            </tr>`
          )
          .join('');
}

async function loadQueuesAndJobs() {
  const [{ queues }, jobsRes] = await Promise.all([
    api('/api/queues'),
    api(
      `/api/jobs?queue=${encodeURIComponent($('jobFilterQueue').value)}&status=${encodeURIComponent($('jobFilterStatus').value)}&search=${encodeURIComponent($('jobFilterSearch').value)}`
    )
  ]);

  state.queues = queues;
  const currentQ = $('jobFilterQueue').value;
  $('jobFilterQueue').innerHTML =
    '<option value="">All Queues</option>' +
    queues.map((q) => `<option value="${escapeHtml(q.name)}" ${q.name === currentQ ? 'selected' : ''}>${escapeHtml(q.name)}</option>`).join('');

  $('queuesTable').innerHTML = queues
    .map(
      (q) => `<tr>
        <td><strong>${escapeHtml(q.name)}</strong><div class="muted" style="font-size:11px;">${escapeHtml(q.description || '')}</div></td>
        <td><span class="badge ${q.paused ? 'badge-paused' : 'badge-ok'}">${q.paused ? 'paused' : 'active'}</span></td>
        <td class="mono">${q.counts.queued} / ${q.counts.delayed}</td>
        <td class="mono">${q.counts.active} / ${q.maxConcurrency}</td>
        <td class="mono">${q.counts.completed}</td>
        <td class="mono">${q.counts.dead}</td>
        <td class="mono">${q.p95Ms} ms</td>
        <td>
          <button class="btn btn-sm" data-queue-toggle="${escapeHtml(q.name)}" data-paused="${q.paused ? '1' : '0'}">${q.paused ? 'Resume' : 'Pause'}</button>
        </td>
      </tr>`
    )
    .join('');

  $('jobsTable').innerHTML =
    jobsRes.jobs.length === 0
      ? '<tr><td colspan="8" class="muted">No matching jobs.</td></tr>'
      : jobsRes.jobs
          .map(
            (j) => `<tr>
              <td class="mono">${escapeHtml(j.id)}</td>
              <td class="mono">${escapeHtml(j.queue)}</td>
              <td>${escapeHtml(j.name)}</td>
              <td><span class="badge badge-${escapeHtml(j.status)}">${escapeHtml(j.status)}</span></td>
              <td class="mono">P${j.priority}</td>
              <td class="mono">${j.attempts}/${j.maxAttempts}</td>
              <td class="mono">${j.durationMs != null ? `${j.durationMs}ms` : '-'}</td>
              <td style="display:flex;gap:6px;">
                <button class="btn btn-sm" data-job-inspect="${escapeHtml(j.id)}">Inspect</button>
                ${['queued', 'delayed'].includes(j.status) ? `<button class="btn btn-sm btn-danger" data-job-cancel="${escapeHtml(j.id)}">Cancel</button>` : ''}
                ${['dead', 'cancelled', 'completed'].includes(j.status) ? `<button class="btn btn-sm" data-job-replay="${escapeHtml(j.id)}">Replay</button>` : ''}
              </td>
            </tr>`
          )
          .join('');
}

function renderDagSvg(workflow) {
  if (!workflow) {
    $('dagSvgContainer').innerHTML = 'Select a workflow below to inspect its DAG graph.';
    return;
  }
  $('selectedWfTitle').textContent = `${workflow.name} (${workflow.status})`;
  $('selectedWfActions').innerHTML = `
    <button class="btn btn-sm btn-primary" data-wf-retry="${escapeHtml(workflow.id)}">Retry Failed Nodes</button>
    <button class="btn btn-sm btn-danger" data-wf-cancel="${escapeHtml(workflow.id)}">Cancel</button>
  `;

  const layerGap = 210;
  const rowGap = 76;
  const boxW = 160;
  const boxH = 48;
  const layers = workflow.layers || [];
  const maxRows = Math.max(1, ...layers.map((l) => l.length));
  const width = Math.max(460, layers.length * layerGap + 40);
  const height = Math.max(160, maxRows * rowGap + 40);

  const nodeById = new Map(workflow.nodes.map((n) => [n.id, n]));
  const coords = new Map();
  layers.forEach((layerIds, colIdx) => {
    const startY = (height - layerIds.length * rowGap) / 2 + 12;
    layerIds.forEach((id, rowIdx) => {
      coords.set(id, { x: 24 + colIdx * layerGap, y: startY + rowIdx * rowGap });
    });
  });

  const colorMap = {
    completed: '#10b981',
    queued: '#06b6d4',
    active: '#f59e0b',
    pending: '#64748b',
    dead: '#ef4444',
    failed: '#ef4444',
    skipped: '#94a3b8',
    cancelled: '#94a3b8'
  };

  const edgeSvg = (workflow.edges || [])
    .map((e) => {
      const a = coords.get(e.from);
      const b = coords.get(e.to);
      if (!a || !b) return '';
      const x1 = a.x + boxW;
      const y1 = a.y + boxH / 2;
      const x2 = b.x;
      const y2 = b.y + boxH / 2;
      const cx = (x1 + x2) / 2;
      return `<path d="M ${x1} ${y1} C ${cx} ${y1}, ${cx} ${y2}, ${x2} ${y2}" fill="none" stroke="#334155" stroke-width="2" />`;
    })
    .join('');

  const nodeSvg = workflow.nodes
    .map((n) => {
      const pos = coords.get(n.id);
      if (!pos) return '';
      const stroke = colorMap[n.status] || '#64748b';
      return `<g transform="translate(${pos.x},${pos.y})">
        <rect width="${boxW}" height="${boxH}" rx="8" fill="#111827" stroke="${stroke}" stroke-width="2" />
        <text x="10" y="20" fill="#e2e8f0" font-size="12" font-family="ui-monospace, monospace" font-weight="700">${escapeHtml(n.id)}</text>
        <text x="10" y="36" fill="${stroke}" font-size="10" font-family="ui-monospace, monospace">${escapeHtml(n.status.toUpperCase())} · ${escapeHtml(n.queue.slice(0, 14))}</text>
      </g>`;
    })
    .join('');

  $('dagSvgContainer').innerHTML = `<svg width="${width}" height="${height}" viewBox="0 0 ${width} ${height}">${edgeSvg}${nodeSvg}</svg>`;
}

async function loadWorkflows() {
  const { workflows } = await api('/api/workflows');
  state.workflows = workflows;
  $('workflowsTable').innerHTML = workflows
    .map(
      (w) => `<tr>
        <td class="mono">${escapeHtml(w.id)}</td>
        <td><strong>${escapeHtml(w.name)}</strong></td>
        <td class="mono">${escapeHtml(w.tenantId)}</td>
        <td><span class="badge badge-${escapeHtml(w.status)}">${escapeHtml(w.status)}</span></td>
        <td class="mono">${escapeHtml(w.failurePolicy)}</td>
        <td class="mono">${w.nodes.length} (depth ${w.depth})</td>
        <td class="mono muted">${escapeHtml(w.createdAt.slice(0, 19))}</td>
        <td><button class="btn btn-sm" data-wf-select="${escapeHtml(w.id)}">Graph</button></td>
      </tr>`
    )
    .join('');

  const chosen = workflows.find((w) => w.id === state.selectedWorkflowId) || workflows[0] || null;
  if (chosen) {
    state.selectedWorkflowId = chosen.id;
    renderDagSvg(chosen);
  }
}

async function loadDlq() {
  const { jobs, total } = await api('/api/dlq');
  $('navDlqCount').textContent = String(total);
  $('dlqTable').innerHTML =
    jobs.length === 0
      ? '<tr><td colspan="6" class="muted">Zero dead-letter jobs. Everything succeeded!</td></tr>'
      : jobs
          .map(
            (j) => `<tr>
              <td class="mono">${escapeHtml(j.id)}</td>
              <td class="mono">${escapeHtml(j.queue)}</td>
              <td>${escapeHtml(j.name)}</td>
              <td class="mono">${j.attempts}/${j.maxAttempts}</td>
              <td class="mono" style="color:#fca5a5;">${escapeHtml((j.lastError || '').slice(0, 140))}</td>
              <td><button class="btn btn-sm btn-primary" data-dlq-replay="${escapeHtml(j.id)}">1-Click Replay</button></td>
            </tr>`
          )
          .join('');
}

async function loadSchedules() {
  const { schedules } = await api('/api/schedules');
  $('schedulesTable').innerHTML = schedules
    .map(
      (s) => `<tr>
        <td><strong>${escapeHtml(s.name)}</strong></td>
        <td class="mono">${escapeHtml(s.cron)}</td>
        <td class="mono">${escapeHtml(s.targetType === 'job' ? s.queue : 'DAG workflow')}</td>
        <td><span class="badge ${s.enabled ? 'badge-ok' : 'badge-paused'}">${s.enabled ? 'enabled' : 'disabled'}</span></td>
        <td class="mono">${s.runCount}</td>
        <td class="mono">${escapeHtml(s.nextRunAt || '')}</td>
        <td style="display:flex;gap:6px;">
          <button class="btn btn-sm btn-primary" data-sch-trigger="${escapeHtml(s.id)}">Trigger Now</button>
          <button class="btn btn-sm" data-sch-toggle="${escapeHtml(s.id)}" data-enabled="${s.enabled ? '1' : '0'}">${s.enabled ? 'Disable' : 'Enable'}</button>
          <button class="btn btn-sm btn-danger" data-sch-delete="${escapeHtml(s.id)}">Delete</button>
        </td>
      </tr>`
    )
    .join('');
}

async function loadAccess() {
  const [tokRes, whRes] = await Promise.all([api('/api/tokens'), api('/api/webhooks')]);
  $('tokensTable').innerHTML =
    tokRes.tokens.length === 0
      ? '<tr><td colspan="5" class="muted">No scoped tokens issued yet.</td></tr>'
      : tokRes.tokens
          .map(
            (t) => `<tr>
              <td class="mono">${escapeHtml(t.prefix)}…</td>
              <td>${escapeHtml(t.name)}</td>
              <td><span class="badge badge-queued">${escapeHtml(t.role)}</span></td>
              <td class="mono">${escapeHtml((t.allowedQueues || ['*']).join(', '))}</td>
              <td>${t.revoked ? '<span class="muted">Revoked</span>' : `<button class="btn btn-sm btn-danger" data-tok-revoke="${escapeHtml(t.id)}">Revoke</button>`}</td>
            </tr>`
          )
          .join('');

  $('webhooksTable').innerHTML =
    whRes.webhooks.length === 0
      ? '<tr><td colspan="5" class="muted">No alert webhooks configured yet.</td></tr>'
      : whRes.webhooks
          .map(
            (w) => `<tr>
              <td><strong>${escapeHtml(w.name)}</strong></td>
              <td class="mono">${escapeHtml(w.url)}</td>
              <td class="mono">${escapeHtml(w.events.join(', '))}</td>
              <td><span class="badge ${w.lastStatus === 'failed' ? 'badge-dead' : 'badge-ok'}">${escapeHtml(w.lastStatus || 'ready')}</span></td>
              <td style="display:flex;gap:6px;">
                <button class="btn btn-sm" data-wh-test="${escapeHtml(w.id)}">Test Ping</button>
                <button class="btn btn-sm" data-wh-rotate="${escapeHtml(w.id)}">Rotate Secret</button>
                <button class="btn btn-sm btn-danger" data-wh-delete="${escapeHtml(w.id)}">Delete</button>
              </td>
            </tr>`
          )
          .join('');
}

async function loadAudit() {
  const [auditRes, verifyRes] = await Promise.all([api('/api/audit?limit=50'), api('/api/audit/verify')]);
  const badge = $('auditVerifyBadge');
  badge.textContent = verifyRes.valid ? `VERIFIED (${verifyRes.totalEntries})` : `TAMPERED @ #${verifyRes.brokenAtSeq}`;
  badge.className = `badge ${verifyRes.valid ? 'badge-ok' : 'badge-dead'}`;

  $('auditTable').innerHTML = auditRes.entries
    .map(
      (e) => `<tr>
        <td class="mono">#${e.seq}</td>
        <td class="mono muted">${escapeHtml(e.ts.slice(0, 19))}</td>
        <td class="mono">${escapeHtml(e.action)}</td>
        <td class="mono">${escapeHtml(e.actor)}</td>
        <td>${escapeHtml(e.summary)}</td>
        <td class="mono muted">${escapeHtml(e.hash.slice(0, 14))}…</td>
      </tr>`
    )
    .join('');
}

async function loadCurrentView() {
  try {
    if (state.view === 'overview') await loadOverview();
    else if (state.view === 'queues') await loadQueuesAndJobs();
    else if (state.view === 'workflows') await loadWorkflows();
    else if (state.view === 'dlq') await loadDlq();
    else if (state.view === 'schedules') await loadSchedules();
    else if (state.view === 'access') await loadAccess();
    else if (state.view === 'audit') await loadAudit();
  } catch (err) {
    showToast(err.message, true);
  }
}

function setPresetDag() {
  $('wfNodesJson').value = JSON.stringify(
    [
      { id: 'fetch_profile', queue: 'ai-document-pipeline', payload: { source: 'crm' } },
      { id: 'enrich_billing', queue: 'billing-invoices', dependsOn: ['fetch_profile'], payload: { tier: 'pro' } },
      { id: 'provision_env', queue: 'webhooks-outbound', dependsOn: ['fetch_profile'], payload: { region: 'us-east' } },
      { id: 'send_welcome', queue: 'emails-transactional', dependsOn: ['enrich_billing', 'provision_env'], payload: { template: 'ready' } }
    ],
    null,
    2
  );
}

// Event bindings
$('navMenu').addEventListener('click', (e) => {
  const btn = e.target.closest('.nav-btn');
  if (btn?.dataset.view) switchView(btn.dataset.view);
});

$('saveKeyBtn').addEventListener('click', () => {
  state.apiKey = $('apiKeyInput').value.trim();
  localStorage.setItem('qf_api_key', state.apiKey);
  connectSse();
  loadCurrentView();
  showToast('Studio connected with updated API key');
});

$('refreshBtn').addEventListener('click', () => loadCurrentView());
$('tickBtn').addEventListener('click', async () => {
  try {
    const res = await api('/api/scheduler/tick', { method: 'POST', body: {} });
    showToast(`Tick complete: promoted=${res.summary.promotedDelayed}, reaped=${res.summary.reapedStalled}, cron=${res.summary.schedulesTriggered}`);
    loadCurrentView();
  } catch (err) {
    showToast(err.message, true);
  }
});

$('quickEnqueueForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  try {
    const payload = JSON.parse($('qePayload').value || '{}');
    const res = await api('/api/jobs', {
      method: 'POST',
      body: {
        queue: $('qeQueue').value.trim(),
        name: $('qeName').value.trim(),
        priority: Number($('qePriority').value),
        delayMs: Number($('qeDelay').value) || 0,
        tenantId: $('qeTenant').value.trim() || 'default',
        idempotencyKey: $('qeIdem').value.trim() || undefined,
        payload
      }
    });
    showToast(res.deduplicated ? `Deduplicated -> existing ${res.job.id}` : `Enqueued ${res.job.id} (${res.job.status})`);
    loadOverview();
  } catch (err) {
    showToast(err.message, true);
  }
});

$('createQueueForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  try {
    await api('/api/queues', {
      method: 'POST',
      body: {
        name: $('qName').value.trim(),
        maxConcurrency: Number($('qConcurrency').value) || 10,
        rateLimitPerMin: Number($('qRateLimit').value) || 0,
        description: $('qDesc').value.trim()
      }
    });
    showToast(`Saved queue ${$('qName').value.trim()}`);
    $('qName').value = '';
    loadQueuesAndJobs();
  } catch (err) {
    showToast(err.message, true);
  }
});

$('jobFilterBtn').addEventListener('click', () => loadQueuesAndJobs());

$('loadPresetDagBtn').addEventListener('click', setPresetDag);

$('createWorkflowForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  try {
    const nodes = JSON.parse($('wfNodesJson').value);
    const { workflow } = await api('/api/workflows', {
      method: 'POST',
      body: {
        name: $('wfName').value.trim(),
        tenantId: $('wfTenant').value.trim() || 'default',
        failurePolicy: $('wfPolicy').value,
        nodes
      }
    });
    state.selectedWorkflowId = workflow.id;
    showToast(`Launched DAG workflow ${workflow.id}`);
    loadWorkflows();
  } catch (err) {
    showToast(err.message, true);
  }
});

$('dlqDryRunBtn').addEventListener('click', async () => {
  try {
    const res = await api('/api/dlq/replay', {
      method: 'POST',
      body: {
        queue: $('dlqQueueFilter').value.trim() || null,
        tag: $('dlqTagFilter').value.trim() || null,
        errorPattern: $('dlqErrorFilter').value.trim() || null,
        dryRun: true
      }
    });
    $('dlqDryRunOutput').textContent = JSON.stringify(res, null, 2);
    $('dlqDryRunOutput').classList.remove('hidden');
  } catch (err) {
    showToast(err.message, true);
  }
});

$('dlqBulkReplayBtn').addEventListener('click', async () => {
  try {
    const res = await api('/api/dlq/replay', {
      method: 'POST',
      body: {
        queue: $('dlqQueueFilter').value.trim() || null,
        tag: $('dlqTagFilter').value.trim() || null,
        errorPattern: $('dlqErrorFilter').value.trim() || null,
        dryRun: false
      }
    });
    showToast(`Bulk replayed ${res.replayedCount} jobs`);
    $('dlqDryRunOutput').classList.add('hidden');
    loadDlq();
  } catch (err) {
    showToast(err.message, true);
  }
});

$('previewCronBtn').addEventListener('click', async () => {
  try {
    const res = await api('/api/schedules/preview', {
      method: 'POST',
      body: { cron: $('schCron').value.trim(), count: 5 }
    });
    $('cronPreviewBox').textContent = `Expression: ${res.expression} (${res.expanded})\nNext 5 UTC Runs:\n- ${res.nextRuns.join('\n- ')}`;
  } catch (err) {
    showToast(err.message, true);
  }
});

$('createScheduleForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  try {
    const payload = JSON.parse($('schPayload').value || '{}');
    await api('/api/schedules', {
      method: 'POST',
      body: {
        name: $('schName').value.trim(),
        cron: $('schCron').value.trim(),
        queue: $('schQueue').value.trim(),
        overlapPolicy: $('schOverlap').value,
        tenantId: $('schTenant').value.trim() || 'default',
        payload
      }
    });
    showToast('Created cron schedule');
    $('schName').value = '';
    loadSchedules();
  } catch (err) {
    showToast(err.message, true);
  }
});

$('createTokenForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  try {
    const queues = $('tokQueues').value.split(',').map((s) => s.trim()).filter(Boolean);
    const res = await api('/api/tokens', {
      method: 'POST',
      body: { name: $('tokName').value.trim(), role: $('tokRole').value, allowedQueues: queues.length ? queues : null }
    });
    $('newTokenReveal').textContent = `Copy once (SHA-256 hashed at rest):\n${res.token}`;
    $('newTokenReveal').classList.remove('hidden');
    $('tokName').value = '';
    loadAccess();
  } catch (err) {
    showToast(err.message, true);
  }
});

$('createPortalForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  try {
    const res = await api('/api/portal/links', {
      method: 'POST',
      body: { tenantId: $('portalTenant').value.trim(), label: $('portalLabel').value.trim() }
    });
    const fullUrl = `${window.location.origin}${res.portalPath}`;
    $('portalLinkOutput').innerHTML = `Signed Portal URL (Expires ${escapeHtml(res.expiresAt)}):\n<a href="${escapeHtml(res.portalPath)}" target="_blank" style="color:#f59e0b;">${escapeHtml(fullUrl)}</a>`;
    $('portalLinkOutput').classList.remove('hidden');
  } catch (err) {
    showToast(err.message, true);
  }
});

$('createWebhookForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  try {
    const events = $('whEvents').value.split(',').map((s) => s.trim()).filter(Boolean);
    const res = await api('/api/webhooks', {
      method: 'POST',
      body: { name: $('whName').value.trim(), url: $('whUrl').value.trim(), events }
    });
    $('webhookSecretReveal').textContent = `Webhook Signing Secret (HMAC-SHA256):\n${res.secret}`;
    $('webhookSecretReveal').classList.remove('hidden');
    $('whName').value = '';
    $('whUrl').value = '';
    loadAccess();
  } catch (err) {
    showToast(err.message, true);
  }
});

$('verifyAuditBtn').addEventListener('click', () => loadAudit());

async function downloadExport(endpoint, filename, mime) {
  try {
    const text = await api(endpoint, { raw: true });
    const blob = new Blob([text], { type: mime });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = filename;
    a.click();
    URL.revokeObjectURL(a.href);
  } catch (err) {
    showToast(err.message, true);
  }
}

$('dlCsvBtn').addEventListener('click', () => downloadExport('/api/exports/jobs.csv', 'queueforge-jobs.csv', 'text/csv;charset=utf-8'));
$('dlForensicBtn').addEventListener('click', () => downloadExport('/api/exports/forensic-bundle', 'queueforge-forensic-bundle.json', 'application/json'));
$('dlHtmlBtn').addEventListener('click', async () => {
  try {
    const html = await api('/api/exports/report.html', { raw: true });
    const win = window.open('', '_blank');
    if (win) {
      win.document.write(html);
      win.document.close();
    }
  } catch (err) {
    showToast(err.message, true);
  }
});

// Delegated click actions across tables
document.body.addEventListener('click', async (e) => {
  const btn = e.target.closest('button');
  if (!btn) return;
  try {
    if (btn.dataset.queueToggle) {
      const action = btn.dataset.paused === '1' ? 'resume' : 'pause';
      await api(`/api/queues/${encodeURIComponent(btn.dataset.queueToggle)}/${action}`, { method: 'POST' });
      showToast(`Queue ${btn.dataset.queueToggle} ${action}d`);
      loadQueuesAndJobs();
    } else if (btn.dataset.jobInspect) {
      const { job } = await api(`/api/jobs/${encodeURIComponent(btn.dataset.jobInspect)}`);
      $('jobDetailBox').textContent = JSON.stringify(job, null, 2);
      $('jobDetailBox').classList.remove('hidden');
    } else if (btn.dataset.jobCancel) {
      await api(`/api/jobs/${encodeURIComponent(btn.dataset.jobCancel)}/cancel`, { method: 'POST', body: { reason: 'Cancelled via Studio' } });
      showToast(`Cancelled ${btn.dataset.jobCancel}`);
      loadQueuesAndJobs();
    } else if (btn.dataset.jobReplay || btn.dataset.dlqReplay) {
      const id = btn.dataset.jobReplay || btn.dataset.dlqReplay;
      await api(`/api/jobs/${encodeURIComponent(id)}/replay`, { method: 'POST', body: { resetAttempts: true } });
      showToast(`Replayed job ${id}`);
      loadCurrentView();
    } else if (btn.dataset.wfSelect) {
      state.selectedWorkflowId = btn.dataset.wfSelect;
      const wf = state.workflows.find((w) => w.id === state.selectedWorkflowId);
      renderDagSvg(wf);
    } else if (btn.dataset.wfRetry) {
      await api(`/api/workflows/${encodeURIComponent(btn.dataset.wfRetry)}/retry-failed`, { method: 'POST' });
      showToast('Retried failed DAG nodes');
      loadWorkflows();
    } else if (btn.dataset.wfCancel) {
      await api(`/api/workflows/${encodeURIComponent(btn.dataset.wfCancel)}/cancel`, { method: 'POST' });
      showToast('Cancelled DAG workflow');
      loadWorkflows();
    } else if (btn.dataset.schTrigger) {
      await api(`/api/schedules/${encodeURIComponent(btn.dataset.schTrigger)}/trigger`, { method: 'POST' });
      showToast('Schedule triggered immediately');
      loadSchedules();
    } else if (btn.dataset.schToggle) {
      const enabled = btn.dataset.enabled !== '1';
      await api(`/api/schedules/${encodeURIComponent(btn.dataset.schToggle)}`, { method: 'PATCH', body: { enabled } });
      showToast(`Schedule ${enabled ? 'enabled' : 'disabled'}`);
      loadSchedules();
    } else if (btn.dataset.schDelete) {
      await api(`/api/schedules/${encodeURIComponent(btn.dataset.schDelete)}`, { method: 'DELETE' });
      showToast('Schedule deleted');
      loadSchedules();
    } else if (btn.dataset.tokRevoke) {
      await api(`/api/tokens/${encodeURIComponent(btn.dataset.tokRevoke)}`, { method: 'DELETE' });
      showToast('Token revoked');
      loadAccess();
    } else if (btn.dataset.whTest) {
      const { delivery } = await api(`/api/webhooks/${encodeURIComponent(btn.dataset.whTest)}/test`, { method: 'POST' });
      showToast(delivery.ok ? `Webhook ping delivered (HTTP ${delivery.statusCode})` : `Ping failed: ${delivery.error}`, !delivery.ok);
      loadAccess();
    } else if (btn.dataset.whRotate) {
      const res = await api(`/api/webhooks/${encodeURIComponent(btn.dataset.whRotate)}/rotate-secret`, { method: 'POST', body: {} });
      $('webhookSecretReveal').textContent = `New Rotated Secret (dual-secret grace until ${res.previousSecretExpiresAt}):\n${res.secret}`;
      $('webhookSecretReveal').classList.remove('hidden');
      loadAccess();
    } else if (btn.dataset.whDelete) {
      await api(`/api/webhooks/${encodeURIComponent(btn.dataset.whDelete)}`, { method: 'DELETE' });
      showToast('Webhook deleted');
      loadAccess();
    }
  } catch (err) {
    showToast(err.message, true);
  }
});

// Boot
$('apiKeyInput').value = state.apiKey;
setPresetDag();
connectSse();
loadOverview();
