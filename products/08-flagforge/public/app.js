(function () {
  const state = {
    apiKey: localStorage.getItem('flagforge_api_key') || 'ff_admin_dev_key_2026',
    environment: localStorage.getItem('flagforge_env') || 'production',
    environments: [],
    flags: [],
    evaluationCounts: {},
    segments: [],
    experiments: [],
    sseSource: null,
    liveEvents: []
  };

  const $ = (id) => document.getElementById(id);

  function esc(val) {
    return String(val ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function showToast(msg, isError = false) {
    const el = $('toast');
    el.textContent = msg;
    el.style.borderColor = isError ? '#ef4444' : '#f97316';
    el.classList.add('show');
    clearTimeout(el._timer);
    el._timer = setTimeout(() => el.classList.remove('show'), 3200);
  }

  async function api(path, opts = {}) {
    const res = await fetch(path, {
      method: opts.method || 'GET',
      headers: {
        'content-type': 'application/json',
        'x-api-key': state.apiKey,
        ...(opts.headers || {})
      },
      body: opts.body ? JSON.stringify(opts.body) : undefined
    });
    if (opts.raw) {
      const txt = await res.text();
      if (!res.ok) throw new Error(txt || `HTTP ${res.status}`);
      return txt;
    }
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    return data;
  }

  function connectSse() {
    if (state.sseSource) {
      state.sseSource.close();
      state.sseSource = null;
    }
    const url = `/api/v1/sdk/stream?environment=${encodeURIComponent(state.environment)}&apiKey=${encodeURIComponent(state.apiKey)}&client=studio-ui`;
    const es = new EventSource(url);
    state.sseSource = es;

    const pushEvent = (eventType, payload) => {
      state.liveEvents.unshift({
        type: eventType,
        time: new Date().toLocaleTimeString(),
        summary: payload.flagKey || payload.segmentKey || payload.environment || `rev ${payload.revision ?? ''}`
      });
      if (state.liveEvents.length > 25) state.liveEvents.pop();
      renderLiveEvents();
    };

    es.onopen = () => {
      $('sseDot').classList.add('live');
      $('sseStatusText').textContent = `SSE Live (${state.environment})`;
    };

    es.onerror = () => {
      $('sseDot').classList.remove('live');
      $('sseStatusText').textContent = 'SSE Reconnecting…';
    };

    ['snapshot', 'flag.updated', 'flag.killed', 'flag.deleted', 'segment.updated', 'environment.killswitch', 'experiment.winner.promoted'].forEach(
      (evtName) => {
        es.addEventListener(evtName, (ev) => {
          try {
            const payload = JSON.parse(ev.data);
            pushEvent(evtName, payload);
            if (evtName !== 'snapshot') {
              loadOverview();
              loadFlags();
            }
          } catch {
            // ignore
          }
        });
      }
    );
  }

  function renderLiveEvents() {
    const container = $('liveEventFeed');
    if (state.liveEvents.length === 0) {
      container.innerHTML = '<div class="subtitle">Listening for real-time SSE broadcasts…</div>';
      return;
    }
    container.innerHTML = state.liveEvents
      .map(
        (ev) => `<div class="event-item">
          <span><span class="badge ${ev.type.includes('kill') ? 'badge-danger' : 'badge-indigo'}">${esc(ev.type)}</span> <code>${esc(ev.summary)}</code></span>
          <span class="subtitle">${esc(ev.time)}</span>
        </div>`
      )
      .join('');
  }

  async function loadOverview() {
    const data = await api(`/api/v1/overview?environment=${encodeURIComponent(state.environment)}`);
    state.environments = data.environments || [];

    const envSel = $('envSelect');
    envSel.innerHTML = state.environments
      .map((e) => `<option value="${esc(e.key)}" ${e.key === state.environment ? 'selected' : ''}>${esc(e.name)} (${esc(e.key)})</option>`)
      .join('');

    const isKilled = Boolean(data.environmentMeta?.globalKillSwitch);
    const banner = $('globalKillBanner');
    banner.className = `kill-banner ${isKilled ? '' : 'safe'}`;
    $('globalKillTitle').textContent = isKilled
      ? `GLOBAL KILL-SWITCH ENGAGED (${state.environment.toUpperCase()})`
      : `Environment Status: NOMINAL (${state.environment.toUpperCase()})`;
    $('globalKillDesc').textContent = isKilled
      ? data.environmentMeta?.globalKillSwitchReason || 'All flags in this environment are serving safe fallback variations.'
      : 'All targeting rules, segments & deterministic percentage rollouts are live.';
    const killBtn = $('toggleGlobalKillBtn');
    killBtn.textContent = isKilled ? 'Clear Global Kill-Switch' : 'Engage Global Kill-Switch';
    killBtn.className = isKilled ? 'btn btn-success btn-sm' : 'btn btn-danger btn-sm';
    killBtn.dataset.active = isKilled ? 'true' : 'false';

    const k = data.kpis;
    $('sseClientsBadge').textContent = `${k.connectedSseClients} connected`;
    $('kpiGrid').innerHTML = `
      <div class="kpi-card"><div class="kpi-label">Active Flags</div><div class="kpi-value">${k.enabledFlags} / ${k.totalFlags}</div><div class="kpi-sub">Environment: ${esc(state.environment)}</div></div>
      <div class="kpi-card"><div class="kpi-label">Total Evaluations</div><div class="kpi-value">${Number(k.totalEvaluations).toLocaleString()}</div><div class="kpi-sub">Deterministic MurmurHash3</div></div>
      <div class="kpi-card"><div class="kpi-label">Active Kill-Switches</div><div class="kpi-value" style="color:${k.activeKillSwitches > 0 ? '#ef4444' : '#10b981'}">${k.activeKillSwitches}</div><div class="kpi-sub">Instant SSE propagation</div></div>
      <div class="kpi-card"><div class="kpi-label">Running Experiments</div><div class="kpi-value">${k.runningExperiments}</div><div class="kpi-sub">Z-test + SRM Guard active</div></div>
      <div class="kpi-card"><div class="kpi-label">Audit Ledger</div><div class="kpi-value" style="color:${data.auditVerification.valid ? '#10b981' : '#ef4444'}">${data.auditVerification.valid ? 'INTACT' : 'ALERT'}</div><div class="kpi-sub">${data.auditVerification.totalEntries} SHA-256 entries</div></div>
    `;
  }

  async function loadFlags() {
    const q = $('flagSearchInput')?.value?.trim() || '';
    const data = await api(`/api/v1/flags${q ? `?search=${encodeURIComponent(q)}` : ''}`);
    state.flags = data.flags || [];
    state.evaluationCounts = data.evaluationCounts || {};
    $('navFlagsCount').textContent = state.flags.length;

    const evalSel = $('evalFlagSelect');
    const prevEval = evalSel.value;
    evalSel.innerHTML =
      '<option value="">— Evaluate ALL Flags —</option>' +
      state.flags.map((f) => `<option value="${esc(f.key)}">${esc(f.key)} (${esc(f.type)})</option>`).join('');
    if (prevEval) evalSel.value = prevEval;

    const expSel = $('expFlagSelect');
    expSel.innerHTML = state.flags.map((f) => `<option value="${esc(f.key)}">${esc(f.key)} — ${esc(f.name)}</option>`).join('');

    renderFlagsTable();
    renderQuickCanary();
  }

  function describeRollout(envCfg) {
    if (!envCfg) return '—';
    const rulesCount = (envCfg.rules || []).length;
    const prereqCount = (envCfg.prerequisites || []).length;
    let base = envCfg.fallthrough?.variationKey || 'off';
    if (envCfg.fallthrough?.rollout?.variations) {
      base = envCfg.fallthrough.rollout.variations
        .map((v) => `${v.variationKey}:${(Number(v.weight) / (v.weight <= 100 ? 1 : 100)).toFixed(0)}%`)
        .join(' / ');
    }
    const extras = [];
    if (rulesCount) extras.push(`${rulesCount} rule${rulesCount > 1 ? 's' : ''}`);
    if (prereqCount) extras.push(`${prereqCount} prereq`);
    return `${base}${extras.length ? ` (${extras.join(', ')})` : ''}`;
  }

  function renderQuickCanary() {
    const el = $('quickCanaryList');
    if (state.flags.length === 0) {
      el.innerHTML = '<div class="subtitle">No flags available.</div>';
      return;
    }
    el.innerHTML = state.flags
      .slice(0, 5)
      .map((f) => {
        const cfg = f.environments?.[state.environment] || {};
        const killed = Boolean(cfg.killSwitchActive);
        return `<div class="event-item" style="margin-bottom:6px; align-items:center;">
          <div>
            <code>${esc(f.key)}</code>
            <span class="badge ${killed ? 'badge-danger' : cfg.enabled ? 'badge-ok' : 'badge-muted'}" style="margin-left:6px;">
              ${killed ? 'KILLED' : cfg.enabled ? 'ON' : 'OFF'}
            </span>
          </div>
          <button class="btn btn-sm ${killed ? 'btn-success' : 'btn-danger'}" data-kill-flag="${esc(f.key)}" data-kill-active="${killed ? 'false' : 'true'}">
            ${killed ? 'Restore' : 'Kill-Switch'}
          </button>
        </div>`;
      })
      .join('');
  }

  function renderFlagsTable() {
    const tbody = $('flagsTableBody');
    if (state.flags.length === 0) {
      tbody.innerHTML = '<tr><td colspan="6" class="subtitle">No feature flags match this filter.</td></tr>';
      return;
    }
    tbody.innerHTML = state.flags
      .map((f) => {
        const cfg = f.environments?.[state.environment] || {};
        const killed = Boolean(cfg.killSwitchActive);
        const evals = state.evaluationCounts[`${state.environment}:${f.key}`] || 0;
        return `<tr>
          <td>
            <div><strong><code>${esc(f.key)}</code></strong> ${f.clientSideAvailable ? '<span class="badge badge-indigo">client</span>' : '<span class="badge badge-muted">server-only</span>'}</div>
            <div class="subtitle">${esc(f.name)} · v${esc(f.version)}</div>
          </td>
          <td><span class="badge badge-muted">${esc(f.type)}</span></td>
          <td>
            ${
              killed
                ? '<span class="badge badge-danger">KILL-SWITCH</span>'
                : cfg.enabled
                  ? '<span class="badge badge-ok">ENABLED</span>'
                  : '<span class="badge badge-muted">OFF</span>'
            }
          </td>
          <td><span style="font-size:12px;">${esc(describeRollout(cfg))}</span></td>
          <td>${Number(evals).toLocaleString()}</td>
          <td style="white-space:nowrap;">
            <button class="btn btn-sm ${cfg.enabled ? '' : 'btn-success'}" data-toggle-flag="${esc(f.key)}" data-next-enabled="${!cfg.enabled}">
              ${cfg.enabled ? 'Disable' : 'Enable'}
            </button>
            <button class="btn btn-sm ${killed ? 'btn-success' : 'btn-danger'}" data-kill-flag="${esc(f.key)}" data-kill-active="${!killed}">
              ${killed ? 'Restore' : 'Kill'}
            </button>
            <button class="btn btn-sm" data-edit-flag="${esc(f.key)}">Rollout / History</button>
          </td>
        </tr>`;
      })
      .join('');
  }

  async function openEditFlagModal(flagKey) {
    const { flag } = await api(`/api/v1/flags/${encodeURIComponent(flagKey)}`);
    const cfg = flag.environments?.[state.environment] || {};
    const firstVar = flag.variations[0]?.key || 'on';
    const secondVar = flag.variations[1]?.key || flag.offVariation;
    let currentPct = cfg.fallthrough?.variationKey === firstVar ? 100 : 0;
    if (cfg.fallthrough?.rollout?.variations) {
      const found = cfg.fallthrough.rollout.variations.find((v) => v.variationKey === firstVar);
      if (found) currentPct = Math.round(Number(found.weight) / (found.weight <= 100 ? 1 : 100));
    }

    $('editEnvModalTitle').textContent = `Configure "${flag.key}" (${state.environment}) — v${flag.version}`;
    const revHtml = (flag.revisions || [])
      .slice()
      .reverse()
      .map(
        (r) => `<div class="event-item" style="align-items:center;">
          <div><strong>v${esc(r.version)}</strong> — ${esc(r.comment || 'Snapshot')} <span class="subtitle">(${esc(r.savedAt)})</span></div>
          <button class="btn btn-sm" data-rollback-flag="${esc(flag.key)}" data-rollback-ver="${esc(r.version)}">Rollback</button>
        </div>`
      )
      .join('');

    $('editEnvModalBody').innerHTML = `
      <div class="card" style="margin-bottom:12px;">
        <h3 class="card-title" style="margin-bottom:10px;">Percentage Rollout Split (${esc(firstVar)} vs ${esc(secondVar)})</h3>
        <label>Serve <code>${esc(firstVar)}</code> to <strong id="rolloutPctLabel">${currentPct}%</strong> of traffic</label>
        <input id="rolloutSlider" type="range" min="0" max="100" value="${currentPct}" style="width:100%; margin:8px 0;" />
        <div class="form-grid">
          <div>
            <label>Bucket By Attribute</label>
            <input id="rolloutBucketBy" value="${esc(cfg.fallthrough?.rollout?.bucketBy || 'key')}" placeholder="key or org.id" />
          </div>
          <div style="display:flex; align-items:flex-end;">
            <button id="saveRolloutBtn" class="btn btn-primary" style="width:100%;">Apply Rollout Split</button>
          </div>
        </div>
      </div>
      <div>
        <h3 class="card-title" style="margin-bottom:8px;">Revision History &amp; 1-Click Rollback</h3>
        <div class="event-feed">${revHtml || '<div class="subtitle">No previous revisions yet.</div>'}</div>
      </div>
    `;

    const slider = $('rolloutSlider');
    slider.oninput = () => {
      $('rolloutPctLabel').textContent = `${slider.value}%`;
    };
    $('saveRolloutBtn').onclick = async () => {
      const pct = Number(slider.value);
      const w1 = pct * 100;
      const w2 = 10000 - w1;
      const bucketBy = $('rolloutBucketBy').value.trim() || 'key';
      const fallthrough =
        pct === 100
          ? { variationKey: firstVar }
          : pct === 0
            ? { variationKey: secondVar }
            : {
                rollout: {
                  bucketBy,
                  variations: [
                    { variationKey: firstVar, weight: w1 },
                    { variationKey: secondVar, weight: w2 }
                  ]
                }
              };
      await api(`/api/v1/flags/${encodeURIComponent(flag.key)}/environments/${encodeURIComponent(state.environment)}`, {
        method: 'PUT',
        body: { fallthrough, comment: `Updated rollout to ${pct}% ${firstVar}` }
      });
      showToast(`Rollout updated to ${pct}% ${firstVar}`);
      $('editEnvModal').classList.remove('open');
      await refreshAll();
    };

    $('editEnvModal').classList.add('open');
  }

  async function loadSegments() {
    const data = await api('/api/v1/segments');
    state.segments = data.segments || [];
    const el = $('segmentsList');
    if (state.segments.length === 0) {
      el.innerHTML = '<div class="subtitle">No segments created yet.</div>';
      return;
    }
    el.innerHTML = state.segments
      .map(
        (s) => `<div class="event-item" style="flex-direction:column; margin-bottom:8px;">
          <div style="display:flex; justify-content:space-between; align-items:center;">
            <strong><code>${esc(s.key)}</code> — ${esc(s.name)}</strong>
            <button class="btn btn-danger btn-sm" data-del-seg="${esc(s.key)}">Delete</button>
          </div>
          <div class="subtitle">${esc(s.description || 'Reusable audience segment')}</div>
          <div style="font-size:11.5px; color:#cbd5e1;">
            Included keys: ${(s.includedKeys || []).length} · Rules: ${(s.rules || []).length}
          </div>
        </div>`
      )
      .join('');
  }

  async function loadExperiments() {
    const data = await api('/api/v1/experiments');
    state.experiments = data.experiments || [];
    const container = $('experimentsContainer');
    if (state.experiments.length === 0) {
      container.innerHTML = '<div class="card subtitle">No A/B experiments configured yet.</div>';
      return;
    }

    container.innerHTML = state.experiments
      .map((exp) => {
        const a = exp.analysis;
        const srmBadge = a.srm.detected
          ? `<span class="badge badge-danger">SRM ALERT (p=${a.srm.pValue})</span>`
          : `<span class="badge badge-ok">SRM OK</span>`;
        const rows = a.variants
          .map((v) => {
            const c = v.comparison;
            const verdictClass =
              c.verdict === 'SIGNIFICANT_WIN'
                ? 'badge-ok'
                : c.verdict === 'SIGNIFICANT_LOSS'
                  ? 'badge-danger'
                  : c.verdict === 'CONTROL_BASELINE'
                    ? 'badge-indigo'
                    : 'badge-muted';
            return `<tr>
              <td><code>${esc(v.variationKey)}</code> ${v.isControl ? '<span class="badge badge-indigo">control</span>' : ''}</td>
              <td>${v.exposures}</td>
              <td>${v.conversions}</td>
              <td><strong>${v.conversionRatePct}%</strong></td>
              <td>${v.isControl ? '—' : `${c.relativeLiftPct >= 0 ? '+' : ''}${c.relativeLiftPct}%`}</td>
              <td>${v.isControl ? '—' : `Z=${c.zScore} / χ²=${c.chiSquared}`}</td>
              <td>${v.isControl ? '—' : c.pValue}</td>
              <td><span class="badge ${verdictClass}">${esc(c.verdict)}</span></td>
              <td>
                ${
                  exp.status === 'RUNNING'
                    ? `<button class="btn btn-sm btn-success" data-promote-exp="${esc(exp.id)}" data-promote-var="${esc(v.variationKey)}">Promote 100%</button>`
                    : exp.winnerVariation === v.variationKey
                      ? '<span class="badge badge-ok">PROMOTED</span>'
                      : ''
                }
              </td>
            </tr>`;
          })
          .join('');

        return `<div class="card">
          <div class="card-header">
            <div>
              <h2 class="card-title">${esc(exp.name)}</h2>
              <div class="subtitle">Flag: <code>${esc(exp.flagKey)}</code> · Metric: <code>${esc(exp.metricKey)}</code> · Env: <code>${esc(exp.environment)}</code></div>
            </div>
            <div style="display:flex; gap:8px; align-items:center;">
              <span class="badge ${exp.status === 'CONCLUDED' ? 'badge-indigo' : 'badge-ok'}">${esc(exp.status)}</span>
              ${srmBadge}
              ${
                a.recommendedWinner && exp.status === 'RUNNING'
                  ? `<button class="btn btn-primary btn-sm" data-promote-exp="${esc(exp.id)}" data-promote-var="${esc(a.recommendedWinner)}">1-Click Promote Winner (${esc(a.recommendedWinner)})</button>`
                  : ''
              }
            </div>
          </div>
          <table>
            <thead><tr><th>Variation</th><th>Exposures</th><th>Conversions</th><th>Conv. Rate</th><th>Rel. Lift</th><th>Z / χ²</th><th>p-value</th><th>Verdict</th><th>Action</th></tr></thead>
            <tbody>${rows}</tbody>
          </table>
        </div>`;
      })
      .join('');
  }

  async function loadIntegrations() {
    const [keysData, whData] = await Promise.all([api('/api/v1/sdk-keys'), api('/api/v1/webhooks')]);
    $('sdkKeysBody').innerHTML = (keysData.sdkKeys || [])
      .map(
        (k) => `<tr>
          <td>${esc(k.name)}</td>
          <td><span class="badge ${k.type === 'client' ? 'badge-indigo' : 'badge-ok'}">${esc(k.type)}</span></td>
          <td><code>${esc(k.environment)}</code></td>
          <td><code>${esc(k.prefix)}…</code></td>
          <td>${k.revokedAt ? '<span class="badge badge-danger">REVOKED</span>' : '<span class="badge badge-ok">ACTIVE</span>'}</td>
          <td>${k.revokedAt ? '' : `<button class="btn btn-danger btn-sm" data-revoke-key="${esc(k.id)}">Revoke</button>`}</td>
        </tr>`
      )
      .join('');

    $('webhooksBody').innerHTML =
      (whData.webhooks || [])
        .map(
          (w) => `<tr>
            <td>${esc(w.name)}</td>
            <td><code>${esc(w.url)}</code></td>
            <td><code>${esc((w.events || []).join(', '))}</code></td>
            <td><code>${esc(w.secretPreview)}</code></td>
            <td style="white-space:nowrap;">
              <button class="btn btn-sm" data-test-wh="${esc(w.id)}">Test Ping</button>
              <button class="btn btn-danger btn-sm" data-del-wh="${esc(w.id)}">Delete</button>
            </td>
          </tr>`
        )
        .join('') || '<tr><td colspan="5" class="subtitle">No webhooks configured yet.</td></tr>';
  }

  async function loadGovernance() {
    const [staleData, auditData] = await Promise.all([
      api(`/api/v1/flags-stale?environment=${encodeURIComponent(state.environment)}`),
      api('/api/v1/audit?limit=40')
    ]);
    const stale = staleData.staleFlags || [];
    $('staleCountBadge').textContent = `${stale.length} candidate${stale.length === 1 ? '' : 's'}`;
    $('staleFlagsList').innerHTML =
      stale
        .map(
          (s) => `<div class="event-item" style="flex-direction:column; margin-bottom:6px;">
            <div><strong><code>${esc(s.flagKey)}</code></strong> — ${esc(s.name)} <span class="badge badge-warn">${s.ageDays}d old</span></div>
            <div class="subtitle">${esc(s.reasons.join(' · '))}</div>
          </div>`
        )
        .join('') || '<div class="subtitle">No stale flags detected in this environment.</div>';

    const ver = auditData.verification;
    $('auditIntegrityBadge').textContent = ver.valid ? `VERIFIED (${ver.totalEntries} entries)` : `TAMPER AT #${ver.brokenAtSeq}`;
    $('auditIntegrityBadge').className = `badge ${ver.valid ? 'badge-ok' : 'badge-danger'}`;

    $('auditTableBody').innerHTML = (auditData.entries || [])
      .map(
        (a) => `<tr>
          <td>#${esc(a.seq)}</td>
          <td style="font-size:12px;">${esc(a.timestamp)}</td>
          <td>${esc(a.actor)}</td>
          <td><code>${esc(a.action)}</code></td>
          <td><code>${esc(a.resourceType)}:${esc(a.resourceId)}</code></td>
          <td><code>${esc(a.hash.slice(0, 16))}…</code></td>
        </tr>`
      )
      .join('');
  }

  async function refreshAll() {
    try {
      await Promise.all([loadOverview(), loadFlags(), loadSegments(), loadExperiments(), loadIntegrations(), loadGovernance()]);
    } catch (err) {
      showToast(err.message, true);
    }
  }

  // --- Event Listeners ---
  document.querySelectorAll('.nav-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('.nav-btn').forEach((b) => b.classList.remove('active'));
      document.querySelectorAll('.view').forEach((v) => v.classList.remove('active'));
      btn.classList.add('active');
      $(`view-${btn.dataset.view}`).classList.add('active');
    });
  });

  $('connectBtn').addEventListener('click', () => {
    state.apiKey = $('apiKeyInput').value.trim();
    localStorage.setItem('flagforge_api_key', state.apiKey);
    connectSse();
    refreshAll();
    showToast('Connected to FlagForge API & SSE stream');
  });

  $('envSelect').addEventListener('change', () => {
    state.environment = $('envSelect').value;
    localStorage.setItem('flagforge_env', state.environment);
    connectSse();
    refreshAll();
  });

  $('refreshAllBtn').addEventListener('click', refreshAll);
  $('flagSearchInput').addEventListener('input', loadFlags);

  $('toggleGlobalKillBtn').addEventListener('click', async () => {
    const currentlyActive = $('toggleGlobalKillBtn').dataset.active === 'true';
    await api(`/api/v1/environments/${encodeURIComponent(state.environment)}/killswitch`, {
      method: 'POST',
      body: { active: !currentlyActive, reason: !currentlyActive ? 'Operator emergency global kill-switch' : '' }
    });
    showToast(!currentlyActive ? `GLOBAL KILL-SWITCH ENGAGED on ${state.environment}` : `Global kill-switch cleared on ${state.environment}`);
    await refreshAll();
  });

  // Delegated actions
  document.body.addEventListener('click', async (ev) => {
    const t = ev.target.closest('button');
    if (!t) return;
    try {
      if (t.dataset.toggleFlag) {
        await api(`/api/v1/flags/${encodeURIComponent(t.dataset.toggleFlag)}/toggle`, {
          method: 'POST',
          body: { environment: state.environment, enabled: t.dataset.nextEnabled === 'true' }
        });
        showToast(`Flag "${t.dataset.toggleFlag}" updated`);
        await refreshAll();
      } else if (t.dataset.killFlag) {
        const active = t.dataset.killActive === 'true';
        await api(`/api/v1/flags/${encodeURIComponent(t.dataset.killFlag)}/killswitch`, {
          method: 'POST',
          body: { environment: state.environment, active, reason: active ? 'Studio 1-click canary kill-switch' : '' }
        });
        showToast(active ? `KILL-SWITCH engaged for "${t.dataset.killFlag}"` : `Restored "${t.dataset.killFlag}"`);
        await refreshAll();
      } else if (t.dataset.editFlag) {
        await openEditFlagModal(t.dataset.editFlag);
      } else if (t.dataset.rollbackFlag) {
        await api(`/api/v1/flags/${encodeURIComponent(t.dataset.rollbackFlag)}/rollback`, {
          method: 'POST',
          body: { version: Number(t.dataset.rollbackVer) }
        });
        showToast(`Rolled back "${t.dataset.rollbackFlag}" to v${t.dataset.rollbackVer}`);
        $('editEnvModal').classList.remove('open');
        await refreshAll();
      } else if (t.dataset.delSeg) {
        await api(`/api/v1/segments/${encodeURIComponent(t.dataset.delSeg)}`, { method: 'DELETE' });
        showToast(`Deleted segment "${t.dataset.delSeg}"`);
        await loadSegments();
      } else if (t.dataset.promoteExp) {
        await api(`/api/v1/experiments/${encodeURIComponent(t.dataset.promoteExp)}/promote`, {
          method: 'POST',
          body: { variationKey: t.dataset.promoteVar }
        });
        showToast(`Promoted "${t.dataset.promoteVar}" to 100% rollout!`);
        await refreshAll();
      } else if (t.dataset.revokeKey) {
        await api(`/api/v1/sdk-keys/${encodeURIComponent(t.dataset.revokeKey)}/revoke`, { method: 'POST' });
        showToast('SDK key revoked');
        await loadIntegrations();
      } else if (t.dataset.testWh) {
        const res = await api(`/api/v1/webhooks/${encodeURIComponent(t.dataset.testWh)}/test`, { method: 'POST' });
        showToast(res.delivery?.ok ? 'Signed test webhook delivered (2xx)' : `Webhook failed: ${res.delivery?.error}`, !res.delivery?.ok);
      } else if (t.dataset.delWh) {
        await api(`/api/v1/webhooks/${encodeURIComponent(t.dataset.delWh)}`, { method: 'DELETE' });
        showToast('Webhook deleted');
        await loadIntegrations();
      }
    } catch (err) {
      showToast(err.message, true);
    }
  });

  // Create flag modal
  const openModal = () => $('flagModal').classList.add('open');
  const closeModal = () => $('flagModal').classList.remove('open');
  $('openCreateFlagBtn').addEventListener('click', openModal);
  $('openCreateFlagTopBtn').addEventListener('click', openModal);
  $('closeFlagModalBtn').addEventListener('click', closeModal);
  $('cancelFlagModalBtn').addEventListener('click', closeModal);
  $('closeEditEnvModalBtn').addEventListener('click', () => $('editEnvModal').classList.remove('open'));

  $('createFlagForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      const type = $('newFlagType').value;
      const pct = Math.max(0, Math.min(100, Number($('newFlagRolloutPct').value) || 0));
      const v1 = type === 'boolean' ? 'on' : 'treatment';
      const v2 = type === 'boolean' ? 'off' : 'control';
      const fallthrough =
        pct === 100
          ? { variationKey: v1 }
          : pct === 0
            ? { variationKey: v2 }
            : { rollout: { bucketBy: 'key', variations: [{ variationKey: v1, weight: pct * 100 }, { variationKey: v2, weight: (100 - pct) * 100 }] } };

      await api('/api/v1/flags', {
        method: 'POST',
        body: {
          key: $('newFlagKey').value.trim(),
          name: $('newFlagName').value.trim(),
          type,
          description: $('newFlagDesc').value.trim(),
          clientSideAvailable: $('newFlagClientSide').value === 'true',
          tags: $('newFlagTags').value.split(',').map((s) => s.trim()).filter(Boolean),
          environments: {
            [state.environment]: { enabled: true, fallthrough }
          }
        }
      });
      closeModal();
      $('createFlagForm').reset();
      showToast('Feature flag created & broadcast via SSE!');
      await refreshAll();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  // Live Evaluator Playground
  $('runEvalBtn').addEventListener('click', async () => {
    try {
      const flagKey = $('evalFlagSelect').value || undefined;
      const attrs = JSON.parse($('evalAttrsJson').value || '{}');
      const context = { key: $('evalUserKey').value.trim() || 'anonymous', attributes: attrs };
      const t0 = performance.now();
      const result = await api('/api/v1/evaluate', {
        method: 'POST',
        body: { flagKey, environment: state.environment, context, trackExposure: false }
      });
      const elapsed = (performance.now() - t0).toFixed(1);
      $('evalLatencyBadge').textContent = `${elapsed} ms`;
      $('evalTracePre').textContent = JSON.stringify(result, null, 2);

      if (flagKey) {
        const bucket = result.reason?.bucket;
        const pct = typeof bucket === 'number' ? (bucket / 100).toFixed(2) : null;
        $('evalSummaryBox').innerHTML = `
          <div style="margin-bottom:10px;">
            <div>Served Value: <strong style="color:#fbbf24; font-size:15px;"><code>${esc(JSON.stringify(result.value))}</code></strong>
            <span class="badge badge-indigo" style="margin-left:6px;">${esc(result.reason?.kind)}</span></div>
            ${
              pct !== null
                ? `<div class="subtitle" style="margin-top:6px;">MurmurHash3 Bucket: <strong>${bucket} / 9999</strong> (${pct}%)</div>
                   <div class="bucket-bar"><div class="bucket-fill" style="width:${pct}%"></div></div>`
                : ''
            }
          </div>
        `;
      } else {
        const count = Object.keys(result.flags || {}).length;
        $('evalSummaryBox').innerHTML = `<div class="subtitle" style="margin-bottom:8px;">Evaluated <strong>${count}</strong> flags for context <code>${esc(context.key)}</code>.</div>`;
      }
    } catch (err) {
      showToast(err.message, true);
    }
  });

  // Create Segment
  $('createSegmentForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      const includedKeys = $('segIncluded').value.split(',').map((s) => s.trim()).filter(Boolean);
      const attr = $('segRuleAttr').value.trim();
      const vals = $('segRuleVals').value.split(',').map((s) => s.trim()).filter(Boolean);
      const rules = attr && vals.length > 0 ? [{ id: 'rule-1', clauses: [{ attribute: attr, op: $('segRuleOp').value, values: vals }] }] : [];
      await api('/api/v1/segments', {
        method: 'POST',
        body: { key: $('segKey').value.trim(), name: $('segName').value.trim(), includedKeys, rules }
      });
      $('createSegmentForm').reset();
      showToast('Segment created');
      await loadSegments();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  // Create Experiment
  $('createExpForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      await api('/api/v1/experiments', {
        method: 'POST',
        body: {
          name: $('expName').value.trim(),
          flagKey: $('expFlagSelect').value,
          environment: state.environment,
          metricKey: $('expMetricKey').value.trim(),
          minSampleSize: Number($('expMinSample').value) || 30
        }
      });
      $('createExpForm').reset();
      showToast('Experiment started');
      await loadExperiments();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  // Create SDK Key
  $('createSdkKeyForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      const res = await api('/api/v1/sdk-keys', {
        method: 'POST',
        body: {
          name: $('sdkKeyName').value.trim(),
          type: $('sdkKeyType').value,
          environment: state.environment
        }
      });
      const reveal = $('newKeyReveal');
      reveal.style.display = 'block';
      reveal.innerHTML = `<div class="event-item" style="border-color:#10b981; flex-direction:column;">
        <strong>Copy your new SDK key now (shown once):</strong>
        <code style="word-break:break-all; color:#6ee7b7;">${esc(res.sdkKey.plaintextKey)}</code>
      </div>`;
      $('createSdkKeyForm').reset();
      showToast('Scoped SDK key minted');
      await loadIntegrations();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  // Create Webhook
  $('createWebhookForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      const events = $('whEvents').value.split(',').map((s) => s.trim()).filter(Boolean);
      await api('/api/v1/webhooks', {
        method: 'POST',
        body: { name: $('whName').value.trim(), url: $('whUrl').value.trim(), events }
      });
      $('createWebhookForm').reset();
      showToast('Signed webhook registered');
      await loadIntegrations();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  // Governance & Exports
  $('verifyAuditBtn').addEventListener('click', async () => {
    const ver = await api('/api/v1/audit/verify');
    showToast(ver.valid ? `Audit chain VERIFIED (${ver.totalEntries} entries)` : `TAMPER DETECTED at #${ver.brokenAtSeq}`, !ver.valid);
    await loadGovernance();
  });

  async function downloadWithAuth(url, filename, mimeType) {
    const content = await api(url, { raw: true });
    const blob = new Blob([content], { type: mimeType });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = filename;
    a.click();
    URL.revokeObjectURL(a.href);
  }

  $('exportCsvBtn').addEventListener('click', () =>
    downloadWithAuth(`/api/v1/exports/flags.csv?environment=${encodeURIComponent(state.environment)}`, `flagforge-${state.environment}.csv`, 'text/csv;charset=utf-8')
  );

  $('exportHtmlBtn').addEventListener('click', async () => {
    const html = await api(`/api/v1/exports/governance.html?environment=${encodeURIComponent(state.environment)}`, { raw: true });
    const w = window.open('', '_blank');
    if (w) {
      w.document.open();
      w.document.write(html);
      w.document.close();
    }
  });

  $('exportForensicBtn').addEventListener('click', () =>
    downloadWithAuth('/api/v1/exports/forensic.json', 'flagforge-forensic-bundle.json', 'application/json')
  );

  // Boot
  $('apiKeyInput').value = state.apiKey;
  connectSse();
  refreshAll();
})();
