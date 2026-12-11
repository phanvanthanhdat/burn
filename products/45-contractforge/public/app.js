'use strict';

(function initContractForgeStudio() {
  const state = {
    currentView: 'overview',
    contracts: [],
    summary: null
  };

  function el(id) {
    return document.getElementById(id);
  }

  function esc(val) {
    return String(val ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function fmtUsd(cents) {
    const n = Math.trunc(Number(cents) || 0);
    const sign = n < 0 ? '-' : '';
    const abs = Math.abs(n);
    const dollars = Math.floor(abs / 100);
    const rem = String(abs % 100).padStart(2, '0');
    return `${sign}$${dollars.toLocaleString('en-US')}.${rem}`;
  }

  function showStatus(msg, isError = false) {
    const box = el('status-banner');
    box.textContent = msg;
    box.classList.remove('is-hidden', 'ok', 'err');
    box.classList.add(isError ? 'err' : 'ok');
  }

  async function api(method, endpoint, body = null) {
    const headers = {
      Authorization: `Bearer ${el('api-key-input').value.trim()}`,
      'X-Actor-Email': el('actor-email-input').value.trim() || 'counsel@acme.example'
    };
    if (body !== null) headers['Content-Type'] = 'application/json';
    const res = await fetch(endpoint, {
      method,
      headers,
      body: body !== null ? JSON.stringify(body) : undefined
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new Error(data.error || `HTTP ${res.status}`);
    }
    return data;
  }

  function populateContractSelects(contracts) {
    const ids = ['diff-contract', 'obl-contract', 'prt-contract', 'gate-contract'];
    for (const selectId of ids) {
      const sel = el(selectId);
      if (!sel) continue;
      const prev = sel.value;
      sel.innerHTML = contracts
        .map((c) => `<option value="${esc(c.id)}">${esc(c.title)} (${esc(c.counterparty)})</option>`)
        .join('');
      if (prev && contracts.some((c) => c.id === prev)) {
        sel.value = prev;
      }
    }
  }

  async function loadOverview() {
    const [summary, renewals, obligations] = await Promise.all([
      api('GET', '/api/summary'),
      api('GET', '/api/radar/renewals'),
      api('GET', '/api/obligations')
    ]);
    state.summary = summary;
    el('workspace-meta').textContent = `${summary.workspace.name} | UTC Date: ${summary.asOfDate} | Audit-Verified CLM`;

    el('overview-kpis').innerHTML = [
      { label: 'Active Sell-Side ACV', val: fmtUsd(summary.sellSideAcvCents), foot: `${summary.executedCount}/${summary.contractsTotal} contracts executed` },
      { label: 'Active Buy-Side Spend', val: fmtUsd(summary.buySideAcvCents), foot: `${summary.optedOutCount} opted out via kill-switch` },
      { label: 'Locked Auto-Renew Risk', val: fmtUsd(summary.buySideLockedExposureCents), foot: `${summary.urgentRenewalsCount} urgent renewal window(s)` },
      { label: 'Spend Avoided (Kill-Switch)', val: fmtUsd(summary.totalAvoidedExposureCents), foot: `${summary.certificatesIssuedCount} Ed25519 certs issued` },
      { label: 'High/Critical Risk Deals', val: String(summary.highRiskCount), foot: `Avg risk score: ${summary.avgRiskScore}/100` },
      { label: 'Overdue Obligations', val: String(summary.overdueObligationsCount), foot: `${summary.fulfilledObligationsCount}/${summary.obligationsTotal} fulfilled` }
    ].map((k) => `<div class="kpi-card"><div class="kpi-label">${esc(k.label)}</div><div class="kpi-value">${esc(k.val)}</div><div class="kpi-foot">${esc(k.foot)}</div></div>`).join('');

    el('overview-renewals').innerHTML = `<table><thead><tr><th>Contract</th><th>Side</th><th>Opt-Out Deadline</th><th>Urgency</th><th>Projected Renewal</th></tr></thead><tbody>${
      renewals.items.slice(0, 6).map((r) => `<tr>
        <td>${esc(r.title)}</td>
        <td>${esc(r.direction)}</td>
        <td>${esc(r.optOutDeadline || 'N/A')} (${esc(r.daysToOptOut ?? '-')}d)</td>
        <td><span class="badge badge-${esc(r.urgency.toLowerCase())}">${esc(r.urgency)}</span></td>
        <td>${esc(fmtUsd(r.projectedRenewalAcvCents))}</td>
      </tr>`).join('')
    }</tbody></table>`;

    el('overview-obligations').innerHTML = `<table><thead><tr><th>Obligation</th><th>Counterparty</th><th>Due</th><th>State</th></tr></thead><tbody>${
      obligations.items.slice(0, 6).map((o) => `<tr>
        <td>${esc(o.title)}</td>
        <td>${esc(o.counterparty)}</td>
        <td>${esc(o.dueDate)}</td>
        <td><span class="badge badge-${esc(o.radarState.toLowerCase())}">${esc(o.radarState)}</span></td>
      </tr>`).join('')
    }</tbody></table>`;
  }

  async function loadContracts() {
    const res = await api('GET', '/api/contracts');
    state.contracts = res.contracts || [];
    populateContractSelects(state.contracts);
    el('contracts-table').innerHTML = `<table><thead><tr><th>Title &amp; Counterparty</th><th>Side / Type</th><th>Status</th><th>ACV</th><th>Risk</th><th>Actions</th></tr></thead><tbody>${
      state.contracts.map((c) => `<tr>
        <td><strong>${esc(c.title)}</strong><br><small>${esc(c.counterparty)} (v${esc(c.currentVersion)})</small></td>
        <td>${esc(c.direction)} / ${esc(c.contractType)}</td>
        <td><span class="badge badge-${esc(c.status.toLowerCase())}">${esc(c.status)}</span></td>
        <td>${esc(fmtUsd(c.financials?.acvCents))}</td>
        <td><span class="badge badge-${esc((c.riskAssessment?.riskBand || 'low').toLowerCase())}">${esc(c.riskAssessment?.riskScore ?? 0)} ${esc(c.riskAssessment?.riskBand || 'LOW')}</span></td>
        <td>
          <div class="btn-row">
            <button type="button" class="btn btn-secondary btn-sm" data-action="approve-legal" data-id="${esc(c.id)}">Approve Legal</button>
            <button type="button" class="btn btn-secondary btn-sm" data-action="approve-finance" data-id="${esc(c.id)}">Approve Finance</button>
            <button type="button" class="btn btn-success btn-sm" data-action="execute" data-id="${esc(c.id)}">Execute</button>
          </div>
        </td>
      </tr>`).join('')
    }</tbody></table>`;
  }

  async function loadPlaybook() {
    const res = await api('GET', '/api/playbook');
    el('playbook-table').innerHTML = `<table><thead><tr><th>Clause Family</th><th>Standard Position</th><th>Fallback Tier 1</th><th>Redline Blocker</th><th>Approver Track</th></tr></thead><tbody>${
      (res.rules || []).map((r) => `<tr>
        <td><strong>${esc(r.title)}</strong><br><small>${esc(r.clauseType)}</small></td>
        <td>${esc(r.standardPosition)}</td>
        <td>${esc(r.fallbackTier1)}</td>
        <td>${esc(r.redlineBlocker)}</td>
        <td><span class="badge badge-info">${esc(r.approverTrack)}</span></td>
      </tr>`).join('')
    }</tbody></table>`;
  }

  async function loadRedlines() {
    const res = await api('GET', '/api/redlines');
    const items = res.redlines || [];
    el('redlines-table').innerHTML = items.length === 0
      ? '<p>No counterparty redline proposals recorded yet.</p>'
      : `<table><thead><tr><th>Clause</th><th>Proposed Change</th><th>Risk Tier</th><th>Status</th><th>Action</th></tr></thead><tbody>${
        items.map((p) => `<tr>
          <td><strong>${esc(p.clauseType)}</strong><br><small>${esc(p.contractId)}</small></td>
          <td>${esc(p.proposedText)}<br><small>Rationale: ${esc(p.rationale || 'N/A')}</small></td>
          <td><span class="badge badge-${esc((p.riskPreview?.tier === 'REDLINE_BLOCKER' ? 'critical' : 'medium'))}">${esc(p.riskPreview?.tier || 'REVIEW')}</span></td>
          <td>${esc(p.status)}</td>
          <td>
            ${p.status === 'OPEN'
              ? `<div class="btn-row"><button type="button" class="btn btn-success btn-sm" data-action="redline-accept" data-id="${esc(p.id)}">Accept</button><button type="button" class="btn btn-danger btn-sm" data-action="redline-reject" data-id="${esc(p.id)}">Reject</button></div>`
              : esc(p.resolvedBy || 'Resolved')}
          </td>
        </tr>`).join('')
      }</tbody></table>`;
  }

  async function loadRadar() {
    const [renewals, obligations] = await Promise.all([
      api('GET', '/api/radar/renewals'),
      api('GET', '/api/obligations')
    ]);
    el('radar-renewals-table').innerHTML = `<table><thead><tr><th>Contract</th><th>End / Opt-Out</th><th>Urgency</th><th>CPI Uplift</th><th>Locked Risk</th><th>Kill-Switch</th></tr></thead><tbody>${
      renewals.items.map((r) => `<tr>
        <td><strong>${esc(r.title)}</strong><br><small>${esc(r.counterparty)} (${esc(r.direction)})</small></td>
        <td>End: ${esc(r.endDate || 'N/A')}<br>Opt-Out: ${esc(r.optOutDeadline || 'N/A')} (${esc(r.daysToOptOut ?? '-')}d)</td>
        <td><span class="badge badge-${esc(r.urgency.toLowerCase())}">${esc(r.urgency)}</span></td>
        <td>${esc((r.cpiCapBps / 100).toFixed(2))}% (+${esc(fmtUsd(r.projectedUpliftCents))})</td>
        <td>${esc(fmtUsd(r.lockedAutoRenewRiskCents))}</td>
        <td>${r.status === 'OPTED_OUT'
          ? '<span class="badge badge-opted_out">OPTED OUT</span>'
          : `<button type="button" class="btn btn-danger btn-sm" data-action="kill-switch" data-id="${esc(r.contractId)}">Trigger Kill-Switch</button>`}</td>
      </tr>`).join('')
    }</tbody></table>`;

    el('radar-obligations-table').innerHTML = `<table><thead><tr><th>Obligation</th><th>Contract</th><th>Due Date</th><th>Severity</th><th>State</th><th>Action</th></tr></thead><tbody>${
      obligations.items.map((o) => `<tr>
        <td><strong>${esc(o.title)}</strong><br><small>${esc(o.category)}</small></td>
        <td>${esc(o.counterparty)}</td>
        <td>${esc(o.dueDate)} (${esc(o.daysUntilDue)}d)</td>
        <td><span class="badge badge-${esc(o.severity.toLowerCase())}">${esc(o.severity)}</span></td>
        <td><span class="badge badge-${esc(o.radarState.toLowerCase())}">${esc(o.radarState)}</span></td>
        <td>${o.status === 'FULFILLED'
          ? `<span class="badge badge-fulfilled">${esc(o.certId || 'CERTIFIED')}</span>`
          : `<button type="button" class="btn btn-success btn-sm" data-action="fulfill-obl" data-id="${esc(o.id)}">Mark Fulfilled</button>`}</td>
      </tr>`).join('')
    }</tbody></table>`;
  }

  async function loadVaultAndPortals() {
    const [vault, portals, certs] = await Promise.all([
      api('GET', '/api/vault/documents'),
      api('GET', '/api/portals'),
      api('GET', '/api/certificates')
    ]);

    el('vault-table').innerHTML = `<table><thead><tr><th>Title</th><th>Type</th><th>Key ID</th><th>Action</th></tr></thead><tbody>${
      (vault.documents || []).map((d) => `<tr>
        <td>${esc(d.title)}</td>
        <td>${esc(d.docType)}</td>
        <td><code>${esc(d.keyId)}</code></td>
        <td><button type="button" class="btn btn-secondary btn-sm" data-action="reveal-vault" data-id="${esc(d.id)}">Decrypt</button></td>
      </tr>`).join('')
    }</tbody></table>`;

    el('portals-table').innerHTML = `<table><thead><tr><th>Counterparty</th><th>Status</th><th>Expires</th><th>Action</th></tr></thead><tbody>${
      (portals.portals || []).map((p) => `<tr>
        <td>${esc(p.counterparty)}<br><small>${esc(p.contractId)}</small></td>
        <td>${p.revoked ? '<span class="badge badge-critical">REVOKED</span>' : '<span class="badge badge-allow">ACTIVE</span>'}</td>
        <td>${esc(p.expiresAt.slice(0, 10))}</td>
        <td>${p.revoked ? '-' : `<button type="button" class="btn btn-danger btn-sm" data-action="revoke-portal" data-id="${esc(p.id)}">Revoke JTI</button>`}</td>
      </tr>`).join('')
    }</tbody></table>`;

    el('certs-table').innerHTML = `<table><thead><tr><th>Cert ID</th><th>Type</th><th>Signing KID</th><th>Issued At</th></tr></thead><tbody>${
      (certs.certificates || []).slice(-12).reverse().map((c) => `<tr>
        <td><code>${esc(c.certId)}</code></td>
        <td><span class="badge badge-info">${esc(c.certType)}</span></td>
        <td><code>${esc(c.kid)}</code></td>
        <td>${esc(c.issuedAt)}</td>
      </tr>`).join('')
    }</tbody></table>`;
  }

  async function loadGovernance() {
    const [webhooks, audit] = await Promise.all([
      api('GET', '/api/webhooks'),
      api('GET', '/api/audit')
    ]);
    el('webhooks-table').innerHTML = (webhooks.webhooks || []).length === 0
      ? '<p>No outbound webhooks registered.</p>'
      : `<table><thead><tr><th>Name</th><th>URL</th><th>Events</th><th>Action</th></tr></thead><tbody>${
        webhooks.webhooks.map((w) => `<tr>
          <td>${esc(w.name)}</td>
          <td><code>${esc(w.url)}</code></td>
          <td>${esc(w.events.join(', '))}</td>
          <td><button type="button" class="btn btn-secondary btn-sm" data-action="rotate-wh" data-id="${esc(w.id)}">Rotate Secret</button></td>
        </tr>`).join('')
      }</tbody></table>`;

    const v = audit.verification;
    el('audit-summary').innerHTML = `<p>Chain Integrity: <span class="badge ${v.valid ? 'badge-allow' : 'badge-block'}">${v.valid ? 'VERIFIED' : 'BROKEN'}</span> | Entries: <strong>${esc(v.count)}</strong> | Head SHA-256: <code>${esc(v.headHash)}</code></p>`;

    el('audit-table').innerHTML = `<table><thead><tr><th>Seq</th><th>Timestamp</th><th>Action</th><th>Actor</th><th>Resource</th></tr></thead><tbody>${
      (audit.entries || []).slice(-15).reverse().map((e) => `<tr>
        <td>#${esc(e.seq)}</td>
        <td>${esc(e.timestamp)}</td>
        <td><code>${esc(e.action)}</code></td>
        <td>${esc(e.actor)}</td>
        <td>${esc(e.resourceType)}:${esc(e.resourceId || '-')}</td>
      </tr>`).join('')
    }</tbody></table>`;
  }

  async function refreshAll() {
    try {
      await loadOverview();
      await loadContracts();
      if (state.currentView === 'playbook') await loadPlaybook();
      if (state.currentView === 'redlines') await loadRedlines();
      if (state.currentView === 'radar') await loadRadar();
      if (state.currentView === 'vault') await loadVaultAndPortals();
      if (state.currentView === 'governance') await loadGovernance();
    } catch (err) {
      showStatus(`Error: ${err.message}`, true);
    }
  }

  async function switchView(viewName) {
    state.currentView = viewName;
    document.querySelectorAll('.studio-view').forEach((sec) => sec.classList.add('is-hidden'));
    const target = el(`view-${viewName}`);
    if (target) target.classList.remove('is-hidden');
    document.querySelectorAll('.nav-btn').forEach((btn) => {
      btn.classList.toggle('active', btn.dataset.view === viewName);
    });
    await refreshAll();
  }

  // Event Delegation (Zero Inline Handlers for Strict CSP)
  el('nav-list').addEventListener('click', (e) => {
    const btn = e.target.closest('.nav-btn');
    if (btn && btn.dataset.view) switchView(btn.dataset.view);
  });

  el('btn-connect').addEventListener('click', () => {
    refreshAll().then(() => showStatus('Workspace telemetry synchronized.'));
  });

  el('btn-run-sweep').addEventListener('click', async () => {
    try {
      const res = await api('POST', '/api/radar/sweep', { force: false });
      showStatus(`Sweep completed: ${res.alertsFired} alerts fired, ${res.suppressedCount} suppressed by 24h cooldown.`);
      await refreshAll();
    } catch (err) {
      showStatus(err.message, true);
    }
  });

  el('btn-certify-posture').addEventListener('click', async () => {
    try {
      const res = await api('POST', '/api/posture/certify', {});
      showStatus(`Issued Ed25519 Posture Certificate ${res.certificate.certId} (KID: ${res.certificate.kid}).`);
      await refreshAll();
    } catch (err) {
      showStatus(err.message, true);
    }
  });

  el('form-create-contract').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const fd = new FormData(e.target);
      const payload = Object.fromEntries(fd.entries());
      payload.acvUsd = Number(payload.acvUsd || 0);
      payload.noticePeriodDays = Number(payload.noticePeriodDays || 30);
      payload.cpiCapBps = Number(payload.cpiCapBps || 500);
      const res = await api('POST', '/api/contracts', payload);
      showStatus(`Created contract ${res.contract.id} — Risk Score: ${res.contract.riskAssessment.riskScore} (${res.contract.riskAssessment.riskBand}).`);
      e.target.reset();
      await refreshAll();
    } catch (err) {
      showStatus(err.message, true);
    }
  });

  el('form-analyze-clause').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const text = el('analyze-text').value;
      const res = await api('POST', '/api/playbook/analyze', { text });
      const out = el('analyze-output');
      out.textContent = JSON.stringify(res.assessment, null, 2);
      out.classList.remove('is-hidden');
    } catch (err) {
      showStatus(err.message, true);
    }
  });

  el('form-diff').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const cid = el('diff-contract').value;
      const from = el('diff-from').value;
      const to = el('diff-to').value;
      const res = await api('GET', `/api/contracts/${encodeURIComponent(cid)}/diff?from=${encodeURIComponent(from)}&to=${encodeURIComponent(to)}`);
      const out = el('diff-output');
      out.textContent = JSON.stringify(res.diff, null, 2);
      out.classList.remove('is-hidden');
    } catch (err) {
      showStatus(err.message, true);
    }
  });

  el('form-create-obligation').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const payload = Object.fromEntries(new FormData(e.target).entries());
      const res = await api('POST', '/api/obligations', payload);
      showStatus(`Created obligation ${res.obligation.id}.`);
      await loadRadar();
    } catch (err) {
      showStatus(err.message, true);
    }
  });

  el('form-create-portal').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const payload = Object.fromEntries(new FormData(e.target).entries());
      const res = await api('POST', '/api/portals', payload);
      const out = el('portal-created-output');
      out.textContent = `Portal URL: ${window.location.origin}${res.portalUrl}\nPIN: ${payload.pin}`;
      out.classList.remove('is-hidden');
      await loadVaultAndPortals();
    } catch (err) {
      showStatus(err.message, true);
    }
  });

  el('form-deal-gate').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const res = await api('POST', '/api/gate/evaluate', {
        contractId: el('gate-contract').value,
        requireExecuted: el('gate-exec').value === 'true'
      });
      const out = el('gate-output');
      out.textContent = JSON.stringify(res, null, 2);
      out.classList.remove('is-hidden');
    } catch (err) {
      showStatus(err.message, true);
    }
  });

  el('form-webhook').addEventListener('submit', async (e) => {
    e.preventDefault();
    try {
      const payload = Object.fromEntries(new FormData(e.target).entries());
      const res = await api('POST', '/api/webhooks', payload);
      showStatus(`Registered webhook ${res.webhook.id}. Secret: ${res.webhook.secret}`);
      e.target.reset();
      await loadGovernance();
    } catch (err) {
      showStatus(err.message, true);
    }
  });

  el('btn-rotate-vault-key').addEventListener('click', async () => {
    try {
      const res = await api('POST', '/api/vault/rotate-key', {});
      showStatus(`Rotated AES-256-GCM Vault KEK to ${res.activeKeyId} (re-wrapped ${res.rewrappedCount} documents).`);
      await loadVaultAndPortals();
    } catch (err) {
      showStatus(err.message, true);
    }
  });

  el('btn-rotate-signing-key').addEventListener('click', async () => {
    try {
      const res = await api('POST', '/api/keys/rotate-signing', {});
      showStatus(`Rotated Ed25519 JWKS active KID to ${res.activeKid} (dual-key verification active).`);
      await loadVaultAndPortals();
    } catch (err) {
      showStatus(err.message, true);
    }
  });

  document.body.addEventListener('click', async (e) => {
    const expBtn = e.target.closest('[data-export]');
    if (expBtn) {
      const url = `${expBtn.dataset.export}?apiKey=${encodeURIComponent(el('api-key-input').value.trim())}`;
      window.open(url, '_blank', 'noopener');
      return;
    }

    const actBtn = e.target.closest('[data-action]');
    if (!actBtn) return;
    const action = actBtn.dataset.action;
    const id = actBtn.dataset.id;

    try {
      if (action === 'approve-legal') {
        await api('POST', `/api/contracts/${encodeURIComponent(id)}/approve`, { track: 'LEGAL', justification: 'Approved in Legal Studio' });
        showStatus(`Legal track approved for ${id}.`);
      } else if (action === 'approve-finance') {
        await api('POST', `/api/contracts/${encodeURIComponent(id)}/approve`, { track: 'FINANCE', justification: 'Approved in Finance Studio' });
        showStatus(`Finance track approved for ${id}.`);
      } else if (action === 'execute') {
        const res = await api('POST', `/api/contracts/${encodeURIComponent(id)}/execute`, {});
        showStatus(`Executed ${id} — Issued Ed25519 Cert ${res.certificate.certId}.`);
      } else if (action === 'redline-accept') {
        await api('POST', `/api/redlines/${encodeURIComponent(id)}/resolve`, { decision: 'ACCEPTED', resolutionNote: 'Accepted via Studio' });
        showStatus(`Accepted redline ${id} and bumped contract version.`);
      } else if (action === 'redline-reject') {
        await api('POST', `/api/redlines/${encodeURIComponent(id)}/resolve`, { decision: 'REJECTED', resolutionNote: 'Rejected per legal playbook' });
        showStatus(`Rejected redline ${id}.`);
      } else if (action === 'kill-switch') {
        const res = await api('POST', `/api/contracts/${encodeURIComponent(id)}/kill-switch`, { actionType: 'NON_RENEWAL_OPT_OUT', reason: 'Triggered via Renewal Radar Kill-Switch' });
        showStatus(`Kill-Switch triggered! Issued Ed25519 Cert ${res.certificate.certId}.`);
      } else if (action === 'fulfill-obl') {
        const res = await api('POST', `/api/obligations/${encodeURIComponent(id)}/fulfill`, { evidenceNote: 'Verified and delivered via ContractForge Studio' });
        showStatus(`Obligation ${id} fulfilled — Issued Ed25519 Cert ${res.certificate.certId}.`);
      } else if (action === 'reveal-vault') {
        const res = await api('POST', `/api/vault/documents/${encodeURIComponent(id)}/reveal`, { reason: 'Legal review in Studio' });
        const out = el('vault-reveal-output');
        out.textContent = `Title: ${res.document.title}\nSHA-256: ${res.document.plaintextSha256}\n\n${res.document.content}`;
        out.classList.remove('is-hidden');
        return;
      } else if (action === 'revoke-portal') {
        await api('POST', `/api/portals/${encodeURIComponent(id)}/revoke`, {});
        showStatus(`Revoked counterparty portal ${id} (JTI invalidated).`);
      } else if (action === 'rotate-wh') {
        const res = await api('POST', `/api/webhooks/${encodeURIComponent(id)}/rotate`, {});
        showStatus(`Rotated webhook secret for ${id}. New secret: ${res.secret}`);
      }
      await refreshAll();
    } catch (err) {
      showStatus(err.message, true);
    }
  });

  refreshAll();
})();
