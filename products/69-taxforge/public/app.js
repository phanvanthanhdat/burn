(function () {
  'use strict';

  function el(tag, attrs, text) {
    const node = document.createElement(tag);
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) {
        if (k === 'className') node.className = v;
        else node.setAttribute(k, v);
      }
    }
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function clear(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function fmtUsd(cents) {
    return '$' + (Number(cents || 0) / 100).toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 });
  }

  function statusBadge(status) {
    let cls = 'badge badge-info';
    if (['REGISTERED_ACTIVE', 'VERIFIED', 'REMITTED', 'LOCKED_FILED', 'APPROVED', 'ALLOW', 'SAFE', 'SAFE_SAAS_EXEMPT', 'EXEMPT_NOMAD'].includes(status)) {
      cls = 'badge badge-ok';
    } else if (['APPROACHING_80', 'EXPIRING_30D', 'PENDING_APPROVAL', 'PENDING_REVIEW'].includes(status)) {
      cls = 'badge badge-warn';
    } else if (['THRESHOLD_EXCEEDED_UNREGISTERED', 'OVERDUE', 'EXPIRED', 'REVOKED', 'BLOCK'].includes(status)) {
      cls = 'badge badge-danger';
    }
    return el('span', { className: cls }, status);
  }

  function getApiKey() {
    return document.getElementById('apiKeyInput').value.trim();
  }

  function setStatus(msg) {
    document.getElementById('statusBanner').textContent = msg;
  }

  async function api(method, url, body) {
    const headers = { 'X-API-Key': getApiKey(), Accept: 'application/json' };
    const opts = { method, headers };
    if (body !== undefined) {
      headers['Content-Type'] = 'application/json';
      opts.body = JSON.stringify(body);
    }
    const res = await fetch(url, opts);
    const text = await res.text();
    let parsed = text;
    try {
      parsed = text ? JSON.parse(text) : {};
    } catch {
      // keep raw text
    }
    if (!res.ok) {
      throw new Error((parsed && parsed.error) || `HTTP ${res.status}`);
    }
    return parsed;
  }

  async function loadOverviewAndNexus() {
    const [ov, nexusResp] = await Promise.all([api('GET', '/api/overview'), api('GET', '/api/nexus')]);
    const kpiGrid = document.getElementById('kpiGrid');
    clear(kpiGrid);
    const cards = [
      ['Compliance Gate', ov.gate.decision],
      ['Gross SaaS Sales', fmtUsd(ov.kpis.grossSalesCents)],
      ['Tax Collected', fmtUsd(ov.kpis.taxCollectedCents)],
      ['Total Exposure', fmtUsd(ov.kpis.totalExposureCents)],
      ['Unregistered Cliffs', String(ov.kpis.unregisteredExceededCount)],
      ['Approaching >=80%', String(ov.kpis.approaching80Count)],
      ['Registered Permits', String(ov.kpis.registeredCount)],
      ['Active Exemptions', String(ov.kpis.exemptionsActive)],
    ];
    for (const [label, val] of cards) {
      const card = el('div', { className: 'card' });
      card.appendChild(el('div', { className: 'kpi-label' }, label));
      card.appendChild(el('div', { className: 'kpi-value' }, val));
      kpiGrid.appendChild(card);
    }

    const tbody = document.getElementById('nexusTableBody');
    clear(tbody);
    const rows = (nexusResp.jurisdictions || []).slice(0, 20);
    for (const j of rows) {
      const tr = el('tr');
      tr.appendChild(el('td', null, j.code));
      tr.appendChild(el('td', null, j.name));
      const tdSt = el('td');
      tdSt.appendChild(statusBadge(j.status));
      tr.appendChild(tdSt);
      tr.appendChild(el('td', null, j.saasTaxable ? 'TAXABLE' : 'EXEMPT'));
      tr.appendChild(el('td', null, j.thresholdCents ? fmtUsd(j.thresholdCents) + (j.txThreshold ? ` (${j.operator} ${j.txThreshold} tx)` : '') : 'NOMAD'));
      tr.appendChild(el('td', null, fmtUsd(j.grossSalesCents)));
      tr.appendChild(el('td', null, String(j.nexusRelevantTxCount)));
      tr.appendChild(el('td', null, (j.effectivePctBps / 100).toFixed(1) + '%'));
      tr.appendChild(el('td', null, fmtUsd(j.totalExposureCents)));
      tbody.appendChild(tr);
    }
  }

  async function loadTransactions() {
    const resp = await api('GET', '/api/transactions');
    const tbody = document.getElementById('txTableBody');
    clear(tbody);
    for (const t of (resp.transactions || []).slice().reverse()) {
      const tr = el('tr');
      tr.appendChild(el('td', null, t.id));
      tr.appendChild(el('td', null, t.periodKey));
      tr.appendChild(el('td', null, t.customerName));
      tr.appendChild(el('td', null, t.jurisdictionCode));
      tr.appendChild(el('td', null, t.treatment));
      tr.appendChild(el('td', null, fmtUsd(t.amountCents)));
      tr.appendChild(el('td', null, fmtUsd(t.taxableBaseCents)));
      tr.appendChild(el('td', null, fmtUsd(t.taxCollectedCents)));
      tr.appendChild(el('td', null, fmtUsd(t.expectedTaxCents)));
      tbody.appendChild(tr);
    }
  }

  async function loadExemptionsAndVault() {
    const [exResp, vaultResp] = await Promise.all([api('GET', '/api/exemptions'), api('GET', '/api/vault')]);
    const exBody = document.getElementById('exemptionTableBody');
    clear(exBody);
    for (const ex of exResp.exemptions || []) {
      const tr = el('tr');
      tr.appendChild(el('td', null, ex.id));
      tr.appendChild(el('td', null, ex.customerName));
      tr.appendChild(el('td', null, ex.jurisdictionCode));
      tr.appendChild(el('td', null, ex.formType));
      const tdSt = el('td');
      tdSt.appendChild(statusBadge(ex.effectiveStatus));
      tr.appendChild(tdSt);
      tr.appendChild(el('td', null, ex.expiresAt ? ex.expiresAt.slice(0, 10) : 'None'));
      const tdAct = el('td');
      if (ex.effectiveStatus === 'PENDING_REVIEW') {
        const vBtn = el('button', { className: 'btn', type: 'button' }, 'Verify');
        vBtn.addEventListener('click', async () => {
          try {
            await api('POST', `/api/exemptions/${encodeURIComponent(ex.id)}/verify`, { notes: 'Verified in Studio' });
            setStatus(`Verified exemption ${ex.id}`);
            await refreshAll();
          } catch (err) {
            setStatus(`Error: ${err.message}`);
          }
        });
        tdAct.appendChild(vBtn);
      } else if (ex.effectiveStatus !== 'REVOKED') {
        const rBtn = el('button', { className: 'btn btn-danger', type: 'button' }, 'Revoke');
        rBtn.addEventListener('click', async () => {
          try {
            await api('POST', `/api/exemptions/${encodeURIComponent(ex.id)}/revoke`, { reason: 'Revoked in Studio' });
            setStatus(`Revoked exemption ${ex.id}`);
            await refreshAll();
          } catch (err) {
            setStatus(`Error: ${err.message}`);
          }
        });
        tdAct.appendChild(rBtn);
      }
      tr.appendChild(tdAct);
      exBody.appendChild(tr);
    }

    const vBody = document.getElementById('vaultTableBody');
    clear(vBody);
    for (const v of vaultResp.artifacts || []) {
      const tr = el('tr');
      tr.appendChild(el('td', null, v.id));
      tr.appendChild(el('td', null, v.title));
      tr.appendChild(el('td', null, v.jurisdictionCode));
      tr.appendChild(el('td', null, v.kekId));
      tr.appendChild(el('td', null, v.legalHold ? 'LOCKED (7Y)' : 'OFF'));
      tr.appendChild(el('td', null, v.shredded ? 'SHREDDED' : 'ENCRYPTED'));
      vBody.appendChild(tr);
    }
  }

  async function loadReturns() {
    const resp = await api('GET', '/api/returns');
    const tbody = document.getElementById('returnsTableBody');
    clear(tbody);
    for (const r of resp.returns || []) {
      const tr = el('tr');
      tr.appendChild(el('td', null, r.id));
      tr.appendChild(el('td', null, r.jurisdictionCode));
      tr.appendChild(el('td', null, r.periodKey));
      const tdSt = el('td');
      tdSt.appendChild(statusBadge(r.effectiveStatus));
      tr.appendChild(tdSt);
      tr.appendChild(el('td', null, fmtUsd(r.grossSalesCents)));
      tr.appendChild(el('td', null, fmtUsd(r.taxCollectedCents)));
      tr.appendChild(el('td', null, fmtUsd(r.varianceCents)));
      tr.appendChild(el('td', null, r.filingCertId || '-'));
      const tdAct = el('td');
      if (r.status === 'PENDING_APPROVAL') {
        const aBtn = el('button', { className: 'btn', type: 'button' }, 'Approve & Lock');
        aBtn.addEventListener('click', async () => {
          try {
            await api('POST', `/api/returns/${encodeURIComponent(r.id)}/approve`, { notes: 'Dual-control approved in Studio' });
            setStatus(`Locked return ${r.id}`);
            await refreshAll();
          } catch (err) {
            setStatus(`Approval blocked: ${err.message}`);
          }
        });
        tdAct.appendChild(aBtn);
      } else if (r.status === 'LOCKED_FILED') {
        const mBtn = el('button', { className: 'btn btn-secondary', type: 'button' }, 'Mark Remitted');
        mBtn.addEventListener('click', async () => {
          try {
            await api('POST', `/api/returns/${encodeURIComponent(r.id)}/remit`, { remittanceRef: `EFT-${Date.now()}` });
            setStatus(`Marked return ${r.id} REMITTED`);
            await refreshAll();
          } catch (err) {
            setStatus(`Error: ${err.message}`);
          }
        });
        tdAct.appendChild(mBtn);
      }
      tr.appendChild(tdAct);
      tbody.appendChild(tr);
    }
  }

  async function loadGovernance() {
    const [wResp, invResp] = await Promise.all([api('GET', '/api/waivers'), api('GET', '/api/portal/invites')]);
    const wBody = document.getElementById('waiversTableBody');
    clear(wBody);
    for (const w of wResp.waivers || []) {
      const tr = el('tr');
      tr.appendChild(el('td', null, w.id));
      tr.appendChild(el('td', null, w.scopeType));
      tr.appendChild(el('td', null, w.targetId));
      const tdSt = el('td');
      tdSt.appendChild(statusBadge(w.status));
      tr.appendChild(tdSt);
      const tdAct = el('td');
      if (w.status === 'PENDING_APPROVAL') {
        const btn = el('button', { className: 'btn', type: 'button' }, 'Approve');
        btn.addEventListener('click', async () => {
          try {
            await api('POST', `/api/waivers/${encodeURIComponent(w.id)}/approve`, { notes: 'Dual-control approved' });
            setStatus(`Approved waiver ${w.id}`);
            await refreshAll();
          } catch (err) {
            setStatus(`Waiver approval blocked: ${err.message}`);
          }
        });
        tdAct.appendChild(btn);
      }
      tr.appendChild(tdAct);
      wBody.appendChild(tr);
    }

    const iBody = document.getElementById('invitesTableBody');
    clear(iBody);
    for (const inv of invResp.invites || []) {
      const tr = el('tr');
      tr.appendChild(el('td', null, inv.id));
      tr.appendChild(el('td', null, inv.cpaFirmName));
      tr.appendChild(el('td', null, inv.contactEmail));
      tr.appendChild(el('td', null, inv.expiresAt.slice(0, 10)));
      iBody.appendChild(tr);
    }
  }

  async function loadWebhooksAndAudit() {
    const [whResp, audResp] = await Promise.all([api('GET', '/api/webhooks'), api('GET', '/api/audit')]);
    const whBody = document.getElementById('webhooksTableBody');
    clear(whBody);
    for (const w of whResp.webhooks || []) {
      const tr = el('tr');
      tr.appendChild(el('td', null, w.id));
      tr.appendChild(el('td', null, w.url));
      tr.appendChild(el('td', null, (w.events || []).join(', ')));
      whBody.appendChild(tr);
    }

    const aBody = document.getElementById('auditTableBody');
    clear(aBody);
    for (const a of (audResp.auditLog || []).slice(0, 25)) {
      const tr = el('tr');
      tr.appendChild(el('td', null, String(a.seq)));
      tr.appendChild(el('td', null, a.ts.slice(0, 19).replace('T', ' ')));
      tr.appendChild(el('td', null, a.actor));
      tr.appendChild(el('td', null, a.action));
      tr.appendChild(el('td', null, `${a.resourceType}:${a.resourceId}`));
      tr.appendChild(el('td', null, a.hash.slice(0, 12)));
      aBody.appendChild(tr);
    }
  }

  async function refreshAll() {
    try {
      await Promise.all([
        loadOverviewAndNexus(),
        loadTransactions(),
        loadExemptionsAndVault(),
        loadReturns(),
        loadGovernance(),
        loadWebhooksAndAudit(),
      ]);
      setStatus(`Synced with TaxForge API at ${new Date().toLocaleTimeString()}`);
    } catch (err) {
      setStatus(`Sync error: ${err.message}`);
    }
  }

  async function downloadWithKey(url, filename) {
    const res = await fetch(url, { headers: { 'X-API-Key': getApiKey() } });
    const blob = await res.blob();
    const objUrl = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = objUrl;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(objUrl);
  }

  function bindEvents() {
    document.querySelectorAll('.nav-btn').forEach((btn) => {
      btn.addEventListener('click', () => {
        document.querySelectorAll('.nav-btn').forEach((b) => b.classList.remove('active'));
        document.querySelectorAll('.view').forEach((v) => v.classList.remove('active'));
        btn.classList.add('active');
        const target = document.getElementById(btn.getAttribute('data-view'));
        if (target) target.classList.add('active');
      });
    });

    document.getElementById('personaSelect').addEventListener('change', (e) => {
      document.getElementById('apiKeyInput').value = e.target.value;
      refreshAll();
    });
    document.getElementById('refreshAllBtn').addEventListener('click', refreshAll);

    document.getElementById('runRadarBtn').addEventListener('click', async () => {
      try {
        const r = await api('POST', '/api/radar/sweep', {});
        setStatus(`Radar sweep complete: ${r.summary.unregisteredExceededCount} exceeded, ${r.summary.approaching80Count} approaching >=80%`);
        await refreshAll();
      } catch (err) {
        setStatus(`Radar error: ${err.message}`);
      }
    });

    document.getElementById('issuePostureBtn').addEventListener('click', async () => {
      try {
        const r = await api('POST', '/api/certificates/posture', {});
        setStatus(`Issued Ed25519 Posture Cert: ${r.certificate.certId}`);
        await refreshAll();
      } catch (err) {
        setStatus(`Error: ${err.message}`);
      }
    });

    document.getElementById('registerJurisdictionForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      const fd = new FormData(e.target);
      try {
        await api('POST', `/api/nexus/${encodeURIComponent(fd.get('jurisdictionCode'))}/register`, {
          permitNumber: fd.get('permitNumber'),
          filingFrequency: fd.get('filingFrequency'),
        });
        setStatus(`Registered permit for ${fd.get('jurisdictionCode')}`);
        await refreshAll();
      } catch (err) {
        setStatus(`Error: ${err.message}`);
      }
    });

    document.getElementById('physicalNexusForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      const fd = new FormData(e.target);
      try {
        await api('POST', `/api/nexus/${encodeURIComponent(fd.get('jurisdictionCode'))}/physical`, {
          active: true,
          reason: fd.get('reason'),
        });
        setStatus(`Marked physical nexus for ${fd.get('jurisdictionCode')}`);
        await refreshAll();
      } catch (err) {
        setStatus(`Error: ${err.message}`);
      }
    });

    document.getElementById('validateIdForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      const fd = new FormData(e.target);
      try {
        const res = await api('POST', '/api/taxid/validate', { type: fd.get('type'), value: fd.get('value') });
        document.getElementById('validateIdOutput').textContent = JSON.stringify(res.validation, null, 2);
      } catch (err) {
        document.getElementById('validateIdOutput').textContent = err.message;
      }
    });

    document.getElementById('calcTaxForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      const fd = new FormData(e.target);
      try {
        const res = await api('POST', '/api/tax/calculate', {
          buyerCountry: fd.get('buyerCountry'),
          buyerState: fd.get('buyerState'),
          buyerType: fd.get('buyerType'),
          amountCents: Number(fd.get('amountCents')),
          taxId: fd.get('taxId'),
        });
        document.getElementById('calcTaxOutput').textContent = JSON.stringify(res.calculation, null, 2);
      } catch (err) {
        document.getElementById('calcTaxOutput').textContent = err.message;
      }
    });

    document.getElementById('recordTxForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      const fd = new FormData(e.target);
      try {
        const res = await api('POST', '/api/transactions', {
          externalInvoiceId: fd.get('externalInvoiceId') || undefined,
          customerId: fd.get('customerId'),
          customerName: fd.get('customerName'),
          buyerCountry: fd.get('buyerCountry'),
          buyerState: fd.get('buyerState'),
          buyerType: fd.get('buyerType'),
          periodKey: fd.get('periodKey'),
          amountCents: Number(fd.get('amountCents')),
          taxId: fd.get('taxId') || undefined,
        });
        setStatus(`Recorded transaction ${res.transaction.id} (${res.transaction.treatment})`);
        await refreshAll();
      } catch (err) {
        setStatus(`Transaction error: ${err.message}`);
      }
    });

    document.getElementById('createExemptionForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      const fd = new FormData(e.target);
      try {
        const res = await api('POST', '/api/exemptions', {
          customerId: fd.get('customerId'),
          customerName: fd.get('customerName'),
          jurisdictionCode: fd.get('jurisdictionCode'),
          formType: fd.get('formType'),
          exemptionNumber: fd.get('exemptionNumber'),
          documentContent: fd.get('documentContent'),
        });
        setStatus(`Stored encrypted exemption ${res.exemption.id}`);
        await refreshAll();
      } catch (err) {
        setStatus(`Exemption error: ${err.message}`);
      }
    });

    document.getElementById('rotateKekBtn').addEventListener('click', async () => {
      try {
        const r = await api('POST', '/api/vault/rotate-kek', {});
        setStatus(`Rotated Vault KEK to ${r.activeKekId} (${r.rewrappedCount} artifacts re-wrapped)`);
        await refreshAll();
      } catch (err) {
        setStatus(`KEK rotate error: ${err.message}`);
      }
    });

    document.getElementById('prepareReturnForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      const fd = new FormData(e.target);
      try {
        const res = await api('POST', '/api/returns', {
          jurisdictionCode: fd.get('jurisdictionCode'),
          periodKey: fd.get('periodKey'),
          notes: fd.get('notes'),
        });
        setStatus(`Prepared tax return ${res.taxReturn.id}`);
        await refreshAll();
      } catch (err) {
        setStatus(`Return error: ${err.message}`);
      }
    });

    document.getElementById('requestWaiverForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      const fd = new FormData(e.target);
      try {
        const res = await api('POST', '/api/waivers', {
          scopeType: fd.get('scopeType'),
          targetId: fd.get('targetId'),
          justification: fd.get('justification'),
        });
        setStatus(`Created waiver request ${res.waiver.id}`);
        await refreshAll();
      } catch (err) {
        setStatus(`Waiver error: ${err.message}`);
      }
    });

    document.getElementById('createPortalInviteForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      const fd = new FormData(e.target);
      try {
        const res = await api('POST', '/api/portal/invites', {
          cpaFirmName: fd.get('cpaFirmName'),
          contactEmail: fd.get('contactEmail'),
          pin: fd.get('pin'),
        });
        setStatus(`Created CPA invite ${res.invite.id}`);
        await refreshAll();
      } catch (err) {
        setStatus(`Invite error: ${err.message}`);
      }
    });

    document.getElementById('evalGateBtn').addEventListener('click', async () => {
      try {
        const res = await fetch('/api/gate/evaluate', {
          method: 'POST',
          headers: { 'X-API-Key': getApiKey(), 'Content-Type': 'application/json' },
          body: '{}',
        });
        const data = await res.json();
        document.getElementById('gateOutput').textContent = JSON.stringify(data, null, 2);
      } catch (err) {
        document.getElementById('gateOutput').textContent = err.message;
      }
    });

    document.getElementById('rotateJwksBtn').addEventListener('click', async () => {
      try {
        const r = await api('POST', '/api/jwks/rotate', {});
        setStatus(`Rotated Ed25519 JWKS active key to ${r.activeKid}`);
      } catch (err) {
        setStatus(`JWKS rotate error: ${err.message}`);
      }
    });

    document.getElementById('registerWebhookForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      const fd = new FormData(e.target);
      try {
        const r = await api('POST', '/api/webhooks', {
          url: fd.get('url'),
          description: fd.get('description'),
          events: ['*'],
        });
        setStatus(`Registered webhook ${r.webhook.id}`);
        await refreshAll();
      } catch (err) {
        setStatus(`Webhook error: ${err.message}`);
      }
    });

    document.getElementById('dlNexusCsvBtn').addEventListener('click', () =>
      downloadWithKey('/api/exports/nexus.csv', 'taxforge-nexus-summary.csv')
    );
    document.getElementById('dlTxCsvBtn').addEventListener('click', () =>
      downloadWithKey('/api/exports/transactions.csv', 'taxforge-transactions.csv')
    );
    document.getElementById('openAuditPackBtn').addEventListener('click', async () => {
      const res = await fetch('/api/exports/audit-pack.html', { headers: { 'X-API-Key': getApiKey() } });
      const html = await res.text();
      const blob = new Blob([html], { type: 'text/html' });
      window.open(URL.createObjectURL(blob), '_blank', 'noopener');
    });
    document.getElementById('verifyAuditBtn').addEventListener('click', async () => {
      const r = await api('GET', '/api/audit/verify');
      document.getElementById('auditVerifyOutput').textContent = JSON.stringify(r, null, 2);
    });
  }

  document.addEventListener('DOMContentLoaded', () => {
    bindEvents();
    refreshAll();
  });
})();
