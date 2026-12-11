(function () {
  'use strict';

  const state = {
    apiKey: '',
    demoKeys: {},
    overview: null,
    ropa: [],
    dpias: [],
    transfers: [],
    schedules: [],
    purges: [],
    vault: [],
    audit: [],
    sse: null
  };

  function el(id) {
    return document.getElementById(id);
  }

  function esc(str) {
    return String(str ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function showToast(msg) {
    const t = el('toast');
    if (!t) return;
    t.textContent = msg;
    t.classList.add('show');
    clearTimeout(t._timer);
    t._timer = setTimeout(() => t.classList.remove('show'), 3200);
  }

  async function api(url, opts = {}) {
    const headers = Object.assign({ 'Content-Type': 'application/json' }, opts.headers || {});
    if (state.apiKey) headers['X-API-Key'] = state.apiKey;
    const res = await fetch(url, Object.assign({}, opts, { headers }));
    const text = await res.text();
    let data;
    try {
      data = text ? JSON.parse(text) : {};
    } catch {
      data = { raw: text };
    }
    if (!res.ok) {
      throw new Error(data.message || data.error || `HTTP ${res.status}`);
    }
    return data;
  }

  function statusBadge(val) {
    const s = String(val || '').toUpperCase();
    let cls = 'badge-info';
    if (['PASS', 'APPROVED', 'COMPLIANT', 'CERTIFIED', 'ACTIVE'].includes(s)) cls = 'badge-ok';
    else if (['DUE_SOON', 'ATTENTION', 'IN_REVIEW', 'PENDING_REVIEW', 'PENDING_CERTIFICATION', 'LEGAL_HOLD_PAUSED', 'MEDIUM'].includes(s)) cls = 'badge-warn';
    else if (['FAIL', 'BLOCKED', 'OVERDUE', 'CRITICAL', 'HIGH', 'REJECTED'].includes(s)) cls = 'badge-danger';
    return `<span class="badge ${cls}">${esc(s)}</span>`;
  }

  function connectSse() {
    if (state.sse) {
      state.sse.close();
      state.sse = null;
    }
    if (!state.apiKey || typeof EventSource === 'undefined') return;
    const sse = new EventSource(`/api/stream?apiKey=${encodeURIComponent(state.apiKey)}`);
    sse.addEventListener('connected', () => {
      el('sse-status').textContent = 'SSE: Live Connected';
    });
    sse.onerror = () => {
      el('sse-status').textContent = 'SSE: Reconnecting...';
    };
    ['ropa.created', 'dpia.decided', 'transfer.approved', 'retention.purge_certified', 'compliance.readiness_certified'].forEach((evt) => {
      sse.addEventListener(evt, () => {
        refreshAll().catch(() => {});
      });
    });
    state.sse = sse;
  }

  function renderOverview() {
    const ov = state.overview;
    if (!ov || !ov.posture) return;
    const p = ov.posture;
    const m = p.metrics;
    el('org-subtitle').textContent = `${ov.org.name} (${ov.role})`;
    el('dpo-meta').textContent = `DPO: ${ov.org.dpoName} (${ov.org.dpoEmail}) · Active Signing Key: ${ov.activeSigningKid} · Vault KEK: ${ov.activeVaultKid}`;

    const kpis = [
      { label: 'Privacy Posture', value: `${p.privacyScore}/100`, sub: `Grade ${p.grade}` },
      { label: 'Art. 30 RoPA', value: String(m.totalRopaActivities), sub: `${m.ropaCompletenessPct}% Launch-Gate Ready` },
      { label: 'Art. 35 DPIA Coverage', value: `${m.dpiaCoveragePct}%`, sub: `${m.approvedDpiaCount}/${m.totalDpias} Approved` },
      { label: 'Cross-Border TIA/SCC', value: `${m.transferCompliancePct}%`, sub: `${m.transferCompliantCount}/${m.totalTransfers} Compliant` },
      { label: 'Retention Purge SLA', value: `${m.retentionSlaPct}%`, sub: `${m.certifiedPurgeCount} PFRP1 Certified` },
      { label: 'Active Legal Holds', value: String(m.activeLegalHolds), sub: `Audit Chain: ${p.auditChainValid ? 'VALID' : 'TAMPERED'}` }
    ];
    el('kpi-grid').innerHTML = kpis.map((k) => `
      <div class="kpi-card">
        <div class="kpi-label">${esc(k.label)}</div>
        <div class="kpi-value">${esc(k.value)}</div>
        <div class="kpi-sub">${esc(k.sub)}</div>
      </div>
    `).join('');

    el('controls-tbody').innerHTML = Object.entries(p.controls || {}).map(([ctrl, st]) => `
      <tr><td>${esc(ctrl)}</td><td>${statusBadge(st)}</td></tr>
    `).join('');

    el('gates-tbody').innerHTML = (p.activityGates || []).map((g) => `
      <tr>
        <td><strong>${esc(g.code)}</strong></td>
        <td>${esc(g.name)}</td>
        <td>${statusBadge(g.gateStatus)}</td>
        <td class="muted">${g.blockers.length === 0 ? 'None' : esc(g.blockers.map((b) => b.code).join(', '))}</td>
      </tr>
    `).join('');

    if (ov.lastReadinessCertificate) {
      el('readiness-cert-box').textContent = `PFRO1 Fingerprint: ${ov.lastReadinessCertificate.fingerprint}\nScore: ${ov.lastReadinessCertificate.privacyScore}/100 (${ov.lastReadinessCertificate.grade})\nIssued: ${ov.lastReadinessCertificate.issuedAt}\nCertificate: ${ov.lastReadinessCertificate.certificate}`;
    }
    el('crypto-status').textContent = `Signing KID: ${ov.activeSigningKid} | Vault KEK: ${ov.activeVaultKid}`;
  }

  function populateSelects() {
    const ropaOpts = state.ropa.map((a) => `<option value="${esc(a.id)}">${esc(a.code)} — ${esc(a.name)}</option>`).join('');
    ['dpia-activity-select', 'transfer-activity-select', 'schedule-activity-select'].forEach((id) => {
      const node = el(id);
      if (node) node.innerHTML = ropaOpts;
    });
    const schOpts = state.schedules.map((s) => `<option value="${esc(s.id)}">${esc(s.activityCode)} — ${esc(s.name)}</option>`).join('');
    const holdSel = el('hold-schedule-select');
    if (holdSel) holdSel.innerHTML = schOpts;
  }

  function renderRopa() {
    el('ropa-tbody').innerHTML = state.ropa.map((a) => `
      <tr>
        <td><strong>${esc(a.code)}</strong></td>
        <td>${esc(a.name)}<div class="muted">${esc(a.ownerEmail)}</div></td>
        <td>${esc(a.department)}</td>
        <td>${esc(a.lawfulBasis)}${a.specialCategoryData ? ' · Art.9' : ''}</td>
        <td>${esc(String(a.retentionDays))}d</td>
        <td>${a.dpiaEvaluation && a.dpiaEvaluation.dpiaMandatory ? statusBadge('REQUIRED') : statusBadge('OPTIONAL')}</td>
        <td>${statusBadge(a.launchGate ? a.launchGate.gateStatus : 'UNKNOWN')}</td>
      </tr>
    `).join('');
  }

  function renderDpias() {
    el('dpias-tbody').innerHTML = state.dpias.map((d) => `
      <tr>
        <td><strong>${esc(d.activityCode)}</strong></td>
        <td>${esc(d.title)}<div class="muted">By ${esc(d.submittedBy)}</div></td>
        <td>${esc(String(d.inherentScore))} (${esc(d.inherentLevel)})</td>
        <td>${esc(String(d.residualScore))} ${statusBadge(d.residualLevel)}</td>
        <td>${statusBadge(d.status)}</td>
        <td><code>${esc(d.certificateFingerprint || '-')}</code></td>
        <td>${d.status !== 'APPROVED' ? `<button type="button" class="btn btn-sm" data-approve-dpia="${esc(d.id)}">DPO Approve</button>` : 'Sealed'}</td>
      </tr>
    `).join('');
  }

  function renderTransfers() {
    el('transfers-tbody').innerHTML = state.transfers.map((t) => `
      <tr>
        <td><strong>${esc(t.activityCode)}</strong></td>
        <td>${esc(t.importerName)}</td>
        <td>${esc(t.destinationCountry)}</td>
        <td>${esc(t.transferMechanism)}</td>
        <td>${esc(String(t.assessment ? t.assessment.riskScore : '-'))}</td>
        <td>${esc(t.assessment ? t.assessment.vnPdpdStatus : '-')}</td>
        <td>${statusBadge(t.status)}</td>
        <td>${t.status !== 'APPROVED' ? `<button type="button" class="btn btn-sm" data-approve-transfer="${esc(t.id)}">Approve TIA</button>` : `<code>${esc(t.certificateFingerprint || '')}</code>`}</td>
      </tr>
    `).join('');
  }

  function renderRetention() {
    el('schedules-tbody').innerHTML = state.schedules.map((s) => `
      <tr>
        <td><strong>${esc(s.activityCode)}</strong></td>
        <td>${esc(s.name)}</td>
        <td>${esc(s.targetSystem)}</td>
        <td>${esc(String(s.retentionDays))}d (${esc(s.deletionMethod)})</td>
        <td>${esc((s.liveStatus && s.liveStatus.nextPurgeDueAt || '').slice(0, 10))}</td>
        <td>${statusBadge(s.liveStatus ? s.liveStatus.status : 'UNKNOWN')}</td>
        <td><button type="button" class="btn btn-secondary btn-sm" data-run-purge="${esc(s.id)}">Log Purge</button></td>
      </tr>
    `).join('');

    el('purges-tbody').innerHTML = state.purges.map((p) => `
      <tr>
        <td><strong>${esc(p.activityCode)}</strong></td>
        <td>${esc(p.targetSystem)}</td>
        <td>${esc(String(p.recordsPurged))} / ${esc(String(p.recordsEvaluated))}</td>
        <td>${esc(p.deletionMethod)}</td>
        <td>${statusBadge(p.status)}</td>
        <td><code>${esc(p.certificateFingerprint || '-')}</code></td>
        <td>${p.status !== 'CERTIFIED' ? `<button type="button" class="btn btn-sm" data-certify-purge="${esc(p.id)}">Certify PFRP1</button>` : 'Certified'}</td>
      </tr>
    `).join('');
  }

  function renderVault() {
    el('vault-tbody').innerHTML = state.vault.map((v) => `
      <tr>
        <td><strong>${esc(v.title)}</strong></td>
        <td>${esc(v.category)}</td>
        <td><code>${esc(v.kid)}</code></td>
        <td>${esc(String(v.sizeBytes))} B</td>
        <td>${esc(v.uploadedBy)}</td>
        <td><button type="button" class="btn btn-secondary btn-sm" data-decrypt-vault="${esc(v.id)}">Decrypt</button></td>
      </tr>
    `).join('');
  }

  function renderAudit() {
    el('audit-tbody').innerHTML = state.audit.map((e) => `
      <tr>
        <td>${esc(String(e.seq))}</td>
        <td>${esc(e.ts.slice(0, 19).replace('T', ' '))}</td>
        <td><strong>${esc(e.action)}</strong></td>
        <td>${esc(e.actor)}</td>
        <td>${esc(e.targetType)}:${esc(e.targetId)}</td>
        <td><code>${esc(e.hash.slice(0, 16))}</code></td>
      </tr>
    `).join('');
  }

  async function refreshAll() {
    const [ov, ropa, dpias, transfers, schedules, purges, vault, audit] = await Promise.all([
      api('/api/overview'),
      api('/api/ropa'),
      api('/api/dpias'),
      api('/api/transfers'),
      api('/api/retention/schedules'),
      api('/api/retention/purges'),
      api('/api/vault/evidence'),
      api('/api/audit?limit=30')
    ]);
    state.overview = ov;
    state.ropa = ropa.items || [];
    state.dpias = dpias.items || [];
    state.transfers = transfers.items || [];
    state.schedules = schedules.items || [];
    state.purges = purges.items || [];
    state.vault = vault.items || [];
    state.audit = audit.items || [];

    renderOverview();
    populateSelects();
    renderRopa();
    renderDpias();
    renderTransfers();
    renderRetention();
    renderVault();
    renderAudit();
  }

  function wireEvents() {
    el('studio-nav').addEventListener('click', (e) => {
      const btn = e.target.closest('.nav-btn');
      if (!btn) return;
      const view = btn.getAttribute('data-view');
      document.querySelectorAll('.nav-btn').forEach((b) => b.classList.remove('active'));
      document.querySelectorAll('.view').forEach((v) => v.classList.remove('active'));
      btn.classList.add('active');
      const target = el(`view-${view}`);
      if (target) target.classList.add('active');
      el('view-title').textContent = btn.textContent.replace(/^\d+\.\s*/, '');
    });

    el('api-key-select').addEventListener('change', (e) => {
      state.apiKey = e.target.value;
      connectSse();
      refreshAll().then(() => showToast('Switched active RBAC role key')).catch((err) => showToast(err.message));
    });

    el('btn-sweep').addEventListener('click', async () => {
      try {
        const res = await api('/api/compliance/sweep', { method: 'POST', body: JSON.stringify({ force: false }) });
        showToast(`Governance sweep complete: ${res.emittedCount} alert(s) emitted`);
        await refreshAll();
      } catch (err) {
        showToast(err.message);
      }
    });

    el('btn-issue-cert').addEventListener('click', async () => {
      try {
        const res = await api('/api/compliance/readiness-certificate', { method: 'POST', body: JSON.stringify({}) });
        showToast(`Issued PFRO1 certificate ${res.fingerprint}`);
        await refreshAll();
      } catch (err) {
        showToast(err.message);
      }
    });

    el('btn-export-html').addEventListener('click', () => {
      window.open(`/api/exports/regulator-pack.html?apiKey=${encodeURIComponent(state.apiKey)}`, '_blank');
    });

    el('btn-export-forensic').addEventListener('click', () => {
      window.open(`/api/exports/forensic.json?apiKey=${encodeURIComponent(state.apiKey)}`, '_blank');
    });

    document.querySelectorAll('[data-csv]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const ds = btn.getAttribute('data-csv');
        window.open(`/api/exports/csv?dataset=${encodeURIComponent(ds)}&apiKey=${encodeURIComponent(state.apiKey)}`, '_blank');
      });
    });

    el('ropa-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      const fd = new FormData(e.target);
      try {
        await api('/api/ropa', {
          method: 'POST',
          body: JSON.stringify({
            name: fd.get('name'),
            department: fd.get('department'),
            ownerEmail: fd.get('ownerEmail'),
            lawfulBasis: fd.get('lawfulBasis'),
            retentionDays: Number(fd.get('retentionDays')),
            estimatedSubjects: Number(fd.get('estimatedSubjects')),
            purposes: String(fd.get('purposes') || '').split(',').map((s) => s.trim()).filter(Boolean),
            dataSubjectCategories: ['Customers'],
            personalDataCategories: String(fd.get('personalDataCategories') || '').split(',').map((s) => s.trim()).filter(Boolean),
            securityMeasures: String(fd.get('securityMeasures') || '').split(',').map((s) => s.trim()).filter(Boolean),
            jurisdictions: String(fd.get('jurisdictions') || '').split(',').map((s) => s.trim()).filter(Boolean),
            specialCategoryData: fd.get('specialCategoryData') === 'on',
            specialCategoryCondition: fd.get('specialCategoryData') === 'on' ? 'explicit_consent' : null,
            dpiaCriteria: {
              systematic_profiling: fd.get('systematic_profiling') === 'on',
              innovative_tech: fd.get('innovative_tech') === 'on',
              large_scale_monitoring: fd.get('large_scale_monitoring') === 'on'
            }
          })
        });
        e.target.reset();
        showToast('Created GDPR Art. 30 RoPA record');
        await refreshAll();
      } catch (err) {
        showToast(err.message);
      }
    });

    el('dpia-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      const fd = new FormData(e.target);
      try {
        await api('/api/dpias', {
          method: 'POST',
          body: JSON.stringify({
            activityId: fd.get('activityId'),
            title: fd.get('title'),
            submittedBy: fd.get('submittedBy'),
            mitigations: [{ title: fd.get('mitigationTitle'), category: 'technical', status: 'IMPLEMENTED', effectiveness: 0.2 }]
          })
        });
        e.target.reset();
        showToast('Created DPIA risk assessment');
        await refreshAll();
      } catch (err) {
        showToast(err.message);
      }
    });

    el('dpias-tbody').addEventListener('click', async (e) => {
      const btn = e.target.closest('[data-approve-dpia]');
      if (!btn) return;
      try {
        const res = await api(`/api/dpias/${encodeURIComponent(btn.getAttribute('data-approve-dpia'))}/decision`, {
          method: 'POST',
          body: JSON.stringify({
            decision: 'APPROVED',
            reviewerEmail: state.overview.org.dpoEmail,
            comments: 'Approved via DPO Command Studio'
          })
        });
        showToast(`DPIA approved — PFDP1 ${res.certificateFingerprint}`);
        await refreshAll();
      } catch (err) {
        showToast(err.message);
      }
    });

    el('transfer-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      const fd = new FormData(e.target);
      try {
        await api('/api/transfers', {
          method: 'POST',
          body: JSON.stringify({
            activityId: fd.get('activityId'),
            importerName: fd.get('importerName'),
            destinationCountry: String(fd.get('destinationCountry') || '').toUpperCase(),
            transferMechanism: fd.get('transferMechanism'),
            supplementaryMeasures: ['e2e_encryption_customer_keys', 'tls_in_transit']
          })
        });
        e.target.reset();
        showToast('Registered cross-border transfer');
        await refreshAll();
      } catch (err) {
        showToast(err.message);
      }
    });

    el('transfers-tbody').addEventListener('click', async (e) => {
      const btn = e.target.closest('[data-approve-transfer]');
      if (!btn) return;
      try {
        const res = await api(`/api/transfers/${encodeURIComponent(btn.getAttribute('data-approve-transfer'))}/approve`, {
          method: 'POST',
          body: JSON.stringify({ reviewerEmail: state.overview.org.dpoEmail })
        });
        showToast(`Transfer approved — PFTR1 ${res.certificateFingerprint}`);
        await refreshAll();
      } catch (err) {
        showToast(err.message);
      }
    });

    el('schedule-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      const fd = new FormData(e.target);
      try {
        await api('/api/retention/schedules', {
          method: 'POST',
          body: JSON.stringify({
            activityId: fd.get('activityId'),
            name: fd.get('name'),
            targetSystem: fd.get('targetSystem'),
            retentionDays: Number(fd.get('retentionDays'))
          })
        });
        e.target.reset();
        showToast('Created retention schedule');
        await refreshAll();
      } catch (err) {
        showToast(err.message);
      }
    });

    el('hold-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      const fd = new FormData(e.target);
      try {
        await api('/api/retention/legal-holds', {
          method: 'POST',
          body: JSON.stringify({
            scheduleId: fd.get('scheduleId'),
            caseReference: fd.get('caseReference'),
            reason: fd.get('reason')
          })
        });
        e.target.reset();
        showToast('Legal hold placed on schedule');
        await refreshAll();
      } catch (err) {
        showToast(err.message);
      }
    });

    el('schedules-tbody').addEventListener('click', async (e) => {
      const btn = e.target.closest('[data-run-purge]');
      if (!btn) return;
      try {
        await api(`/api/retention/schedules/${encodeURIComponent(btn.getAttribute('data-run-purge'))}/purge`, {
          method: 'POST',
          body: JSON.stringify({
            recordsEvaluated: 5000,
            recordsPurged: 1200,
            executedBy: 'ops.engineer@cloudpulse.io',
            executionProofSummary: 'Studio-logged retention batch deletion'
          })
        });
        showToast('Logged purge execution (pending PFRP1 certification)');
        await refreshAll();
      } catch (err) {
        showToast(err.message);
      }
    });

    el('purges-tbody').addEventListener('click', async (e) => {
      const btn = e.target.closest('[data-certify-purge]');
      if (!btn) return;
      try {
        const res = await api(`/api/retention/purges/${encodeURIComponent(btn.getAttribute('data-certify-purge'))}/certify`, {
          method: 'POST',
          body: JSON.stringify({ certifiedBy: state.overview.org.dpoEmail })
        });
        showToast(`Purge certified — PFRP1 ${res.certificateFingerprint}`);
        await refreshAll();
      } catch (err) {
        showToast(err.message);
      }
    });

    el('vault-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      const fd = new FormData(e.target);
      try {
        await api('/api/vault/evidence', {
          method: 'POST',
          body: JSON.stringify({
            title: fd.get('title'),
            category: fd.get('category'),
            content: fd.get('content')
          })
        });
        e.target.reset();
        showToast('Evidence encrypted and stored in AES-256-GCM vault');
        await refreshAll();
      } catch (err) {
        showToast(err.message);
      }
    });

    el('vault-tbody').addEventListener('click', async (e) => {
      const btn = e.target.closest('[data-decrypt-vault]');
      if (!btn) return;
      try {
        const res = await api(`/api/vault/evidence/${encodeURIComponent(btn.getAttribute('data-decrypt-vault'))}/decrypt`, {
          method: 'POST',
          body: JSON.stringify({})
        });
        const box = el('decrypted-box');
        box.textContent = `[DECRYPTED ${res.title} | KEK ${res.kid}]\n${res.content}`;
        box.classList.remove('hidden');
      } catch (err) {
        showToast(err.message);
      }
    });

    el('btn-rotate-signing').addEventListener('click', async () => {
      try {
        const res = await api('/api/crypto/rotate-signing-key', { method: 'POST', body: JSON.stringify({}) });
        showToast(`Rotated Ed25519 key to ${res.activeSigningKid}`);
        await refreshAll();
      } catch (err) {
        showToast(err.message);
      }
    });

    el('btn-rotate-vault').addEventListener('click', async () => {
      try {
        const res = await api('/api/crypto/rotate-vault-key', { method: 'POST', body: JSON.stringify({}) });
        showToast(`Rotated Vault KEK to ${res.activeVaultKid} (${res.rewrappedCount} docs re-wrapped)`);
        await refreshAll();
      } catch (err) {
        showToast(err.message);
      }
    });

    el('btn-verify-cert').addEventListener('click', async () => {
      try {
        const cert = el('verify-cert-input').value.trim();
        const res = await api('/api/crypto/verify-certificate', {
          method: 'POST',
          body: JSON.stringify({ certificate: cert })
        });
        const out = el('verify-cert-output');
        out.textContent = JSON.stringify(res, null, 2);
        out.classList.remove('hidden');
      } catch (err) {
        showToast(err.message);
      }
    });

    el('portal-link-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      const fd = new FormData(e.target);
      try {
        const res = await api('/api/portal-links', {
          method: 'POST',
          body: JSON.stringify({
            department: fd.get('department'),
            ownerEmail: fd.get('ownerEmail'),
            pin: fd.get('pin')
          })
        });
        const out = el('portal-link-output');
        out.textContent = `Portal URL: ${window.location.origin}${res.portalUrl}\nJTI: ${res.jti}\nExpires: ${res.expiresAt}`;
        out.classList.remove('hidden');
        showToast('Issued PFOP1 scoped department portal link');
      } catch (err) {
        showToast(err.message);
      }
    });

    el('webhook-form').addEventListener('submit', async (e) => {
      e.preventDefault();
      const fd = new FormData(e.target);
      try {
        await api('/api/webhooks', {
          method: 'POST',
          body: JSON.stringify({
            url: fd.get('url'),
            events: String(fd.get('events') || '*').split(',').map((s) => s.trim()).filter(Boolean)
          })
        });
        e.target.reset();
        showToast('Webhook registered');
      } catch (err) {
        showToast(err.message);
      }
    });

    el('btn-verify-audit').addEventListener('click', async () => {
      try {
        const res = await api('/api/audit/verify');
        el('audit-verify-status').textContent = res.valid
          ? `VALID (${res.checked} entries, head ${String(res.headHash || '').slice(0, 14)})`
          : `TAMPER DETECTED at seq ${res.brokenAtSeq}`;
      } catch (err) {
        showToast(err.message);
      }
    });
  }

  async function init() {
    wireEvents();
    const boot = await fetch('/api/bootstrap').then((r) => r.json());
    if (boot.demoEnabled && boot.demoKeys) {
      state.demoKeys = boot.demoKeys;
      const sel = el('api-key-select');
      sel.innerHTML = Object.entries(boot.demoKeys)
        .map(([role, key]) => `<option value="${esc(key)}">${esc(role.toUpperCase())}</option>`)
        .join('');
      state.apiKey = boot.demoKeys.admin;
      sel.value = state.apiKey;
      connectSse();
      await refreshAll();
    }
  }

  init().catch((err) => showToast(err.message));
})();
