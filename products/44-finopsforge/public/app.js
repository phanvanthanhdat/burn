'use strict';

(function () {
  const MICROS_PER_USD = 1_000_000;
  let eventSource = null;

  function $(id) {
    return document.getElementById(id);
  }

  function formatUsd(micros) {
    const n = Math.trunc(Number(micros) || 0);
    const sign = n < 0 ? '-' : '';
    const abs = Math.abs(n) / MICROS_PER_USD;
    return `${sign}$${abs.toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;
  }

  function escapeText(v) {
    return String(v ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function getAuthHeaders() {
    return {
      'X-API-Key': $('api-key-input').value.trim(),
      'X-Actor-Email': $('actor-email-input').value.trim()
    };
  }

  function showStatus(msg, type = 'ok') {
    const el = $('status-banner');
    el.textContent = msg;
    el.className = `status-banner ${type}`;
  }

  async function api(method, endpoint, body = null) {
    const headers = getAuthHeaders();
    const opts = { method, headers };
    if (body !== null) {
      headers['Content-Type'] = 'application/json';
      opts.body = JSON.stringify(body);
    }
    const res = await fetch(endpoint, opts);
    const text = await res.text();
    let parsed = null;
    try { parsed = JSON.parse(text); } catch { parsed = { error: text }; }
    if (!res.ok) {
      throw new Error((parsed && parsed.error) || `HTTP ${res.status}`);
    }
    return parsed;
  }

  function appendFeed(label, detail) {
    const ul = $('sse-feed');
    const li = document.createElement('li');
    li.className = 'feed-item';
    li.textContent = `[${new Date().toLocaleTimeString()}] ${label}: ${detail}`;
    ul.prepend(li);
    while (ul.children.length > 25) ul.removeChild(ul.lastChild);
  }

  function connectSse() {
    if (eventSource) eventSource.close();
    const key = encodeURIComponent($('api-key-input').value.trim());
    eventSource = new EventSource(`/api/events?apiKey=${key}`);
    eventSource.addEventListener('connected', () => {
      $('sse-status').textContent = 'Live Stream: Connected';
      appendFeed('SSE', 'Connected to live FinOps telemetry stream');
    });
    for (const evtName of ['cost.ingested', 'ai.usage.metered', 'anomaly.detected', 'budget.killswitch.triggered', 'budget.override.approved', 'savings.verified', 'portal.created']) {
      eventSource.addEventListener(evtName, (ev) => {
        appendFeed(evtName, ev.data.slice(0, 140));
        refreshCurrentView();
      });
    }
    eventSource.onerror = () => {
      $('sse-status').textContent = 'Live Stream: Reconnecting...';
    };
  }

  async function loadOverview() {
    const data = await api('GET', '/api/summary');
    $('workspace-title').textContent = `${data.workspace.name} — FinOpsForge Studio`;
    const k = data.kpis;
    $('overview-kpis').innerHTML = [
      { label: 'Total Cloud + AI Spend', val: formatUsd(k.totalSpendMicros), meta: `AI Share: ${k.aiSharePct}% (${formatUsd(k.aiSpendMicros)})` },
      { label: 'Allocation Coverage', val: `${k.allocationCoveragePct}%`, meta: `Tag Compliance: ${k.tagCompliancePct}%` },
      { label: 'Portfolio Gross Margin', val: `${k.portfolioGrossMarginPct}%`, meta: `Underwater Tenants: ${k.underwaterTenantsCount}` },
      { label: 'Open Anomalies', val: String(k.openAnomaliesCount), meta: `Kill-Switches Triggered: ${k.triggeredKillSwitchesCount}` },
      { label: 'Verified Annual Savings', val: formatUsd(k.verifiedAnnualSavingsMicros), meta: `Pipeline: ${formatUsd(k.pipelineAnnualSavingsMicros)}` }
    ].map((c) => `
      <div class="kpi-card">
        <div class="kpi-label">${escapeText(c.label)}</div>
        <div class="kpi-value">${escapeText(c.val)}</div>
        <div class="kpi-meta">${escapeText(c.meta)}</div>
      </div>
    `).join('');

    $('drift-badge').textContent = `Reconciliation Drift: ${k.reconciliationDriftMicros} micros`;
    $('overview-cc-body').innerHTML = data.costCenters.map((c) => `
      <tr>
        <td><strong>${escapeText(c.costCenter)}</strong></td>
        <td class="num">${escapeText(formatUsd(c.directMicros))}</td>
        <td class="num">${escapeText(formatUsd(c.sharedAllocatedMicros))}</td>
        <td class="num"><strong>${escapeText(formatUsd(c.fullyLoadedMicros))}</strong></td>
        <td class="num">${escapeText(c.shareOfTotalPct)}%</td>
      </tr>
    `).join('');
  }

  async function loadCosts() {
    const kind = $('cost-filter-kind').value;
    const qs = kind ? `?workloadKind=${encodeURIComponent(kind)}&limit=100` : '?limit=100';
    const [costsData, ratesData] = await Promise.all([
      api('GET', `/api/costs${qs}`),
      api('GET', '/api/ai/rates')
    ]);
    const modelSel = $('ai-model');
    if (modelSel.options.length === 0) {
      for (const m of Object.keys(ratesData.rates)) {
        const opt = document.createElement('option');
        opt.value = m;
        opt.textContent = `${m} (${ratesData.rates[m].provider})`;
        modelSel.appendChild(opt);
      }
    }
    $('costs-table-body').innerHTML = costsData.items.map((i) => `
      <tr>
        <td>${escapeText(i.chargeDate)}</td>
        <td><strong>${escapeText(i.provider)}</strong> • ${escapeText(i.serviceName)}${i.aiModel ? ` (${escapeText(i.aiModel)})` : ''}</td>
        <td><span class="badge ${i.workloadKind === 'ai' ? 'badge-info' : 'badge-ok'}">${escapeText(i.workloadKind.toUpperCase())}</span></td>
        <td>${escapeText(i.effectiveCostCenter)}</td>
        <td>${escapeText(i.effectiveTenantId || '—')}</td>
        <td class="num">${escapeText(formatUsd(i.effectiveCostMicros))}</td>
      </tr>
    `).join('');
  }

  async function loadAllocation() {
    const report = await api('GET', '/api/allocation/report');
    $('shared-strategy').value = report.sharedCostPolicy.strategy || 'proportional_direct_spend';
    $('untagged-body').innerHTML = report.untaggedOffenders.map((u) => `
      <tr>
        <td>${escapeText(u.chargeDate)}</td>
        <td>${escapeText(u.provider)} • ${escapeText(u.serviceName)}</td>
        <td><code>${escapeText(u.resourceId)}</code></td>
        <td>${escapeText(u.missingTags.join(', '))}</td>
        <td class="num">${escapeText(formatUsd(u.effectiveCostMicros))}</td>
      </tr>
    `).join('') || '<tr><td colspan="5">100% Tag Compliance — No untagged offenders.</td></tr>';
  }

  async function loadMargins() {
    const data = await api('GET', '/api/tenants/margins');
    $('margins-body').innerHTML = data.tenants.map((t) => {
      const cls = t.marginStatus === 'HEALTHY' ? 'badge-ok' : (t.marginStatus === 'WATCH' ? 'badge-warn' : 'badge-danger');
      return `
        <tr>
          <td><strong>${escapeText(t.tenantName)}</strong><br/><small>${escapeText(t.tenantId)}</small></td>
          <td>${escapeText(t.planTier)}</td>
          <td class="num">${escapeText(formatUsd(t.mrrMicros))}</td>
          <td class="num">${escapeText(formatUsd(t.cloudCogsMicros))}</td>
          <td class="num">${escapeText(formatUsd(t.aiCogsMicros))}</td>
          <td class="num">${escapeText(formatUsd(t.sharedCogsMicros))}</td>
          <td class="num"><strong>${escapeText(t.grossMarginPct)}%</strong></td>
          <td><span class="badge ${cls}">${escapeText(t.marginStatus)}</span></td>
        </tr>
      `;
    }).join('');
  }

  async function loadAnomaliesAndBudgets() {
    const [anomData, bdgData] = await Promise.all([
      api('GET', '/api/anomalies'),
      api('GET', '/api/budgets')
    ]);
    $('anomalies-body').innerHTML = anomData.anomalies.map((a) => `
      <tr>
        <td>${escapeText(a.chargeDate)}</td>
        <td>${escapeText(a.scopeType)}: <strong>${escapeText(a.scopeKey)}</strong></td>
        <td class="num">${escapeText(formatUsd(a.actualMicros))}</td>
        <td class="num">${escapeText(formatUsd(a.baselineMeanMicros))}</td>
        <td class="num">+${escapeText(a.pctIncrease)}% (Z=${escapeText(a.zScore)})</td>
        <td><span class="badge ${a.severity === 'CRITICAL' ? 'badge-danger' : 'badge-warn'}">${escapeText(a.severity)}</span></td>
        <td>${escapeText(a.status)}</td>
        <td>${a.status === 'OPEN' ? `<button type="button" class="btn btn-secondary btn-sm" data-ack-anom="${escapeText(a.id)}">Acknowledge</button>` : '—'}</td>
      </tr>
    `).join('') || '<tr><td colspan="8">No anomalies detected.</td></tr>';

    $('budgets-body').innerHTML = bdgData.budgets.map((b) => {
      const cls = b.killSwitchState === 'TRIGGERED_HARD_STOP' ? 'badge-danger' : (b.status === 'WARNING' ? 'badge-warn' : 'badge-ok');
      return `
        <tr>
          <td><strong>${escapeText(b.name)}</strong></td>
          <td>${escapeText(b.scopeType)}: ${escapeText(b.scopeKey)}</td>
          <td class="num">${escapeText(formatUsd(b.actualMicros))} / ${escapeText(formatUsd(b.limitMicros))}</td>
          <td class="num">${escapeText(b.utilizationPct)}%</td>
          <td class="num">${escapeText(b.forecastPct)}%</td>
          <td><span class="badge ${cls}">${escapeText(b.killSwitchState)}</span></td>
          <td><button type="button" class="btn btn-secondary btn-sm" data-override-budget="${escapeText(b.budgetId)}">CFO Override</button></td>
        </tr>
      `;
    }).join('');
  }

  async function loadSavingsAndVault() {
    const [savData, vaultData] = await Promise.all([
      api('GET', '/api/savings'),
      api('GET', '/api/vault')
    ]);
    $('savings-body').innerHTML = savData.savings.map((s) => {
      let actionHtml = '—';
      if (s.status === 'PROPOSED') {
        actionHtml = `<button type="button" class="btn btn-secondary btn-sm" data-impl-sav="${escapeText(s.id)}">Mark Implemented</button>`;
      } else if (s.status === 'IMPLEMENTED') {
        actionHtml = `<button type="button" class="btn btn-sm" data-verify-sav="${escapeText(s.id)}">Verify (FFSV1)</button>`;
      }
      return `
        <tr>
          <td><strong>${escapeText(s.title)}</strong></td>
          <td>${escapeText(s.category)}</td>
          <td class="num">${escapeText(formatUsd(s.estimatedAnnualSavingsMicros))}</td>
          <td class="num">${escapeText(formatUsd(s.realizedAnnualSavingsMicros))}</td>
          <td>${escapeText(s.status)}</td>
          <td><code>${escapeText(s.savingsCertificate ? s.savingsCertificate.certId : '—')}</code></td>
          <td>${actionHtml}</td>
        </tr>
      `;
    }).join('');

    $('vault-body').innerHTML = vaultData.documents.map((d) => `
      <tr>
        <td><strong>${escapeText(d.title)}</strong></td>
        <td>${escapeText(d.docType)}</td>
        <td>${escapeText(d.provider)}</td>
        <td><code>${escapeText(d.keyId)}</code></td>
        <td><code>${escapeText(d.plaintextSha256.slice(0, 14))}...</code></td>
        <td><button type="button" class="btn btn-secondary btn-sm" data-reveal-doc="${escapeText(d.id)}">Decrypt</button></td>
      </tr>
    `).join('');
  }

  async function loadGovernance() {
    const [portalsData, auditData] = await Promise.all([
      api('GET', '/api/portals'),
      api('GET', '/api/audit?limit=30')
    ]);
    $('portals-body').innerHTML = portalsData.portals.map((p) => `
      <tr>
        <td><a href="${escapeText(p.portalUrl)}" target="_blank" rel="noopener">${escapeText(p.label)}</a></td>
        <td>${escapeText(p.scopeType)}: ${escapeText(p.scopeKey)}</td>
        <td><span class="badge ${p.revoked ? 'badge-danger' : 'badge-ok'}">${p.revoked ? 'REVOKED' : (p.pinRequired ? 'PIN-GATED' : 'ACTIVE')}</span></td>
        <td>${p.revoked ? '—' : `<button type="button" class="btn btn-danger btn-sm" data-revoke-portal="${escapeText(p.id)}">Revoke</button>`}</td>
      </tr>
    `).join('');

    $('audit-body').innerHTML = auditData.entries.map((e) => `
      <tr>
        <td>#${escapeText(e.seq)}</td>
        <td><code>${escapeText(e.action)}</code></td>
        <td>${escapeText(e.actor)}</td>
        <td>${escapeText(e.resourceType)}</td>
        <td>${escapeText(e.timestamp.slice(0, 19))}</td>
      </tr>
    `).join('');
  }

  let activeView = 'overview';
  async function refreshCurrentView() {
    try {
      if (activeView === 'overview') await loadOverview();
      else if (activeView === 'costs') await loadCosts();
      else if (activeView === 'allocation') await loadAllocation();
      else if (activeView === 'margins') await loadMargins();
      else if (activeView === 'anomalies') await loadAnomaliesAndBudgets();
      else if (activeView === 'savings') await loadSavingsAndVault();
      else if (activeView === 'governance') await loadGovernance();
    } catch (err) {
      showStatus(err.message, 'error');
    }
  }

  function downloadWithKey(pathUrl) {
    const key = encodeURIComponent($('api-key-input').value.trim());
    window.open(`${pathUrl}?apiKey=${key}`, '_blank', 'noopener');
  }

  function bindEvents() {
    $('nav-list').addEventListener('click', (ev) => {
      const btn = ev.target.closest('.nav-btn');
      if (!btn) return;
      activeView = btn.dataset.view;
      document.querySelectorAll('.nav-btn').forEach((b) => b.classList.toggle('active', b === btn));
      document.querySelectorAll('.view-panel').forEach((p) => p.classList.toggle('active', p.id === `view-${activeView}`));
      refreshCurrentView();
    });

    $('connect-btn').addEventListener('click', () => {
      connectSse();
      refreshCurrentView();
      showStatus('Connected to workspace and refreshed live metrics.');
    });

    $('btn-run-sweep').addEventListener('click', async () => {
      try {
        const res = await api('POST', '/api/sweep', { force: false });
        showStatus(`Governance sweep completed: ${res.alertsEmittedCount} alerts emitted, ${res.underwaterTenants} underwater tenants.`);
        refreshCurrentView();
      } catch (err) {
        showStatus(err.message, 'error');
      }
    });

    $('btn-export-board').addEventListener('click', () => downloadWithKey('/api/export/board-pack.html'));
    $('btn-export-focus').addEventListener('click', () => downloadWithKey('/api/export/focus.csv'));
    $('btn-export-margins').addEventListener('click', () => downloadWithKey('/api/export/margins.csv'));
    $('btn-export-savings').addEventListener('click', () => downloadWithKey('/api/export/savings.csv'));

    $('cost-filter-kind').addEventListener('change', loadCosts);

    $('ai-meter-form').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      try {
        const out = await api('POST', '/api/ai/meter', {
          model: $('ai-model').value,
          tenantId: $('ai-tenant').value.trim(),
          costCenter: $('ai-cc').value.trim(),
          inputTokens: Number($('ai-in-tokens').value),
          outputTokens: Number($('ai-out-tokens').value),
          feature: $('ai-feature').value.trim()
        });
        showStatus(`Metered ${out.item.aiModel}: ${formatUsd(out.item.effectiveCostMicros)} (${out.item.effectiveCostMicros} micros).`);
        loadCosts();
      } catch (err) {
        showStatus(err.message, 'error');
      }
    });

    $('csv-ingest-form').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      try {
        const fmt = $('csv-format').value;
        const endpoint = fmt === 'aws-cur' ? '/api/ingest/cur' : '/api/ingest/focus';
        const out = await api('POST', endpoint, { csv: $('csv-payload').value });
        showStatus(`Ingested ${out.inserted} rows (${out.duplicatesSkipped} duplicates skipped), total ${formatUsd(out.totalInsertedMicros)}.`);
        loadCosts();
      } catch (err) {
        showStatus(err.message, 'error');
      }
    });

    $('shared-policy-form').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      try {
        await api('POST', '/api/allocation/shared-policy', { strategy: $('shared-strategy').value });
        showStatus('Shared-cost reallocation strategy updated with zero-drift Hamilton apportionment.');
        loadAllocation();
      } catch (err) {
        showStatus(err.message, 'error');
      }
    });

    $('alloc-rule-form').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      try {
        await api('POST', '/api/allocation/rules', {
          name: $('rule-name').value.trim(),
          match: { resourcePrefix: $('rule-prefix').value.trim() },
          assignCostCenter: $('rule-cc').value.trim()
        });
        showStatus('Zero-eval allocation rule saved.');
        loadAllocation();
      } catch (err) {
        showStatus(err.message, 'error');
      }
    });

    $('btn-scan-anomalies').addEventListener('click', async () => {
      try {
        const res = await api('POST', '/api/anomalies/scan', {});
        showStatus(`Scanned ${res.scannedSeries} daily spend series: ${res.newlyDetectedCount} new anomalies detected.`);
        loadAnomaliesAndBudgets();
      } catch (err) {
        showStatus(err.message, 'error');
      }
    });

    $('anomalies-body').addEventListener('click', async (ev) => {
      const btn = ev.target.closest('[data-ack-anom]');
      if (!btn) return;
      try {
        await api('PATCH', `/api/anomalies/${encodeURIComponent(btn.dataset.ackAnom)}`, {
          status: 'ACKNOWLEDGED',
          rootCause: 'Triaged from FinOpsForge Studio'
        });
        showStatus('Anomaly acknowledged.');
        loadAnomaliesAndBudgets();
      } catch (err) {
        showStatus(err.message, 'error');
      }
    });

    $('budgets-body').addEventListener('click', async (ev) => {
      const btn = ev.target.closest('[data-override-budget]');
      if (!btn) return;
      try {
        const out = await api('POST', `/api/budgets/${encodeURIComponent(btn.dataset.overrideBudget)}/override`, {
          reason: 'CFO Break-Glass Override via Studio',
          ttlHours: 24
        });
        showStatus(`Budget override approved. Issued Ed25519 FFBG1 cert: ${out.certificate.certId}`);
        loadAnomaliesAndBudgets();
      } catch (err) {
        showStatus(err.message, 'error');
      }
    });

    $('btn-discover-savings').addEventListener('click', async () => {
      try {
        const out = await api('POST', '/api/savings/discover', {});
        showStatus(`Auto-discovered ${out.discoveredCount} optimization recommendations.`);
        loadSavingsAndVault();
      } catch (err) {
        showStatus(err.message, 'error');
      }
    });

    $('savings-body').addEventListener('click', async (ev) => {
      const implBtn = ev.target.closest('[data-impl-sav]');
      if (implBtn) {
        try {
          await api('POST', `/api/savings/${encodeURIComponent(implBtn.dataset.implSav)}/implement`, {
            notes: 'Implemented via FinOpsForge Studio'
          });
          showStatus('Marked savings initiative as IMPLEMENTED.');
          loadSavingsAndVault();
        } catch (err) {
          showStatus(err.message, 'error');
        }
        return;
      }
      const verBtn = ev.target.closest('[data-verify-sav]');
      if (verBtn) {
        try {
          const out = await api('POST', `/api/savings/${encodeURIComponent(verBtn.dataset.verifySav)}/verify`, {
            verificationNotes: 'Verified via FinOpsForge Studio'
          });
          showStatus(`Savings verified! Issued Ed25519 FFSV1 cert: ${out.certificate.certId}`);
          loadSavingsAndVault();
        } catch (err) {
          showStatus(err.message, 'error');
        }
      }
    });

    $('btn-rotate-kek').addEventListener('click', async () => {
      try {
        const out = await api('POST', '/api/vault/rotate-kek', {});
        showStatus(`Vault KEK rotated to ${out.activeKeyId} (${out.rewrappedCount} docs re-wrapped).`);
        loadSavingsAndVault();
      } catch (err) {
        showStatus(err.message, 'error');
      }
    });

    $('vault-body').addEventListener('click', async (ev) => {
      const btn = ev.target.closest('[data-reveal-doc]');
      if (!btn) return;
      try {
        const out = await api('POST', `/api/vault/${encodeURIComponent(btn.dataset.revealDoc)}/reveal`, {});
        const box = $('vault-reveal-box');
        box.textContent = `${out.title} (Key: ${out.keyId})\n\n${out.content}`;
        box.classList.remove('hidden');
      } catch (err) {
        showStatus(err.message, 'error');
      }
    });

    $('portal-create-form').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      try {
        const out = await api('POST', '/api/portals', {
          scopeType: $('portal-scope-type').value,
          scopeKey: $('portal-scope-key').value.trim(),
          pin: $('portal-pin').value.trim()
        });
        showStatus(`Created Showback Portal ${out.id}. Link: ${out.portalUrl}`);
        loadGovernance();
      } catch (err) {
        showStatus(err.message, 'error');
      }
    });

    $('btn-certify-showback').addEventListener('click', async () => {
      try {
        const out = await api('POST', '/api/showback/certify', {
          scopeType: $('portal-scope-type').value,
          scopeKey: $('portal-scope-key').value.trim()
        });
        showStatus(`Certified FFSH1 Showback Statement: ${out.certificate.certId}`);
      } catch (err) {
        showStatus(err.message, 'error');
      }
    });

    $('portals-body').addEventListener('click', async (ev) => {
      const btn = ev.target.closest('[data-revoke-portal]');
      if (!btn) return;
      try {
        await api('POST', `/api/portals/${encodeURIComponent(btn.dataset.revokePortal)}/revoke`, {});
        showStatus('Showback portal revoked immediately (JTI blacklisted).');
        loadGovernance();
      } catch (err) {
        showStatus(err.message, 'error');
      }
    });

    $('btn-rotate-jwks').addEventListener('click', async () => {
      try {
        const out = await api('POST', '/api/jwks/rotate', {});
        showStatus(`Rotated Ed25519 JWKS active key to ${out.activeKid} (previous key retained for zero-downtime verify).`);
        loadGovernance();
      } catch (err) {
        showStatus(err.message, 'error');
      }
    });

    $('btn-verify-audit').addEventListener('click', async () => {
      try {
        const out = await api('GET', '/api/audit/verify');
        $('audit-status-box').textContent = JSON.stringify(out, null, 2);
      } catch (err) {
        showStatus(err.message, 'error');
      }
    });
  }

  bindEvents();
  connectSse();
  refreshCurrentView();
})();
