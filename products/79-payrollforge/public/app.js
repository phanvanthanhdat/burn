'use strict';

(function () {
  const roleSelect = document.getElementById('roleKeySelect');
  const statusBanner = document.getElementById('statusBanner');
  let cachedOverview = null;

  function getApiKey() {
    return roleSelect ? roleSelect.value : 'pf_admin_demo_key_2026';
  }

  function formatUsd(cents) {
    const n = Number(cents || 0);
    const sign = n < 0 ? '-' : '';
    const abs = Math.abs(Math.round(n));
    return `${sign}$${Math.floor(abs / 100).toLocaleString('en-US')}.${String(abs % 100).padStart(2, '0')}`;
  }

  function showStatus(msg, isError = false) {
    statusBanner.textContent = msg;
    statusBanner.classList.remove('hidden');
    statusBanner.dataset.state = isError ? 'error' : 'ok';
  }

  function el(tag, text, cls) {
    const node = document.createElement(tag);
    if (text !== undefined && text !== null) node.textContent = String(text);
    if (cls) node.className = cls;
    return node;
  }

  async function api(method, url, body = null) {
    const opts = {
      method,
      headers: { 'X-API-Key': getApiKey(), 'Accept': 'application/json' },
    };
    if (body !== null) {
      opts.headers['Content-Type'] = 'application/json';
      opts.body = JSON.stringify(body);
    }
    const res = await fetch(url, opts);
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      const err = new Error(data.message || data.error || `HTTP ${res.status}`);
      err.status = res.status;
      err.data = data;
      throw err;
    }
    return data;
  }

  async function downloadWithAuth(url, filename) {
    const res = await fetch(url, { headers: { 'X-API-Key': getApiKey() } });
    if (!res.ok) {
      showStatus(`Export failed (${res.status})`, true);
      return;
    }
    const blob = await res.blob();
    const link = document.createElement('a');
    link.href = URL.createObjectURL(blob);
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    link.remove();
    showStatus(`Downloaded ${filename}`);
  }

  function renderOverview(data) {
    cachedOverview = data;
    const grid = document.getElementById('kpiGrid');
    grid.replaceChildren();
    const k = data.kpis;
    const cards = [
      { label: 'Active Contractors', value: String(k.contractorCount), cls: '' },
      { label: 'Critical Misclass / IR35', value: String(k.criticalMisclassCount), cls: k.criticalMisclassCount > 0 ? 'danger' : 'ok' },
      { label: '24% Backup Withholding', value: String(k.backupWithholdingActiveCount), cls: k.backupWithholdingActiveCount > 0 ? 'warn' : 'ok' },
      { label: 'Penalty Exposure (Est.)', value: formatUsd(k.totalPenaltyExposureCents), cls: k.totalPenaltyExposureCents > 0 ? 'danger' : 'ok' },
      { label: 'Gross Contractor Spend', value: formatUsd(k.totalGrossUsdCents), cls: '' },
      { label: 'IRS Tax Withheld', value: formatUsd(k.totalWithheldUsdCents), cls: 'warn' },
      { label: '1099-NEC Reportable', value: String(k.reportable1099Count), cls: '' },
      { label: 'Audit Chain Integrity', value: data.auditChain.valid ? `VERIFIED (${data.auditChain.count})` : 'BROKEN', cls: data.auditChain.valid ? 'ok' : 'danger' },
    ];
    for (const c of cards) {
      const card = el('div', null, 'card');
      card.append(el('div', c.label, 'kpi-label'), el('div', c.value, `kpi-value ${c.cls}`));
      grid.append(card);
    }

    const tbody = document.querySelector('#contractorsTable tbody');
    tbody.replaceChildren();
    for (const c of data.contractors) {
      const tr = document.createElement('tr');
      tr.append(
        el('td', c.id, 'mono'),
        el('td', c.legalName),
        el('td', c.country),
        el('td', c.taxStatus.status),
        el('td', `${c.taxStatus.withholdingRateBps} bps`),
        el('td', `${c.misclassDetermination || 'UNSCORED'} (${c.misclassScore ?? 0})`)
      );
      const tdGate = document.createElement('td');
      const gateBtn = el('button', 'Check Gate', 'secondary');
      gateBtn.type = 'button';
      gateBtn.addEventListener('click', async () => {
        const res = await fetch(`/api/payouts/gate?contractorId=${encodeURIComponent(c.id)}`, {
          headers: { 'X-API-Key': getApiKey() },
        });
        const gateData = await res.json();
        showStatus(`Gate for ${c.legalName}: ${gateData.decision} (${gateData.reasons.map((r) => r.code).join(', ') || 'CLEARED'})`, !gateData.cleared);
      });
      tdGate.append(gateBtn);
      tr.append(tdGate);
      tbody.append(tr);
    }

    const freezeText = document.getElementById('freezeStatusText');
    freezeText.textContent = data.globalAuditFreeze && data.globalAuditFreeze.active
      ? `ACTIVE — ${data.globalAuditFreeze.reason}`
      : 'INACTIVE (Normal Operations)';
  }

  async function refreshAssessments() {
    const data = await api('GET', '/api/misclass/assessments');
    const tbody = document.querySelector('#assessmentsTable tbody');
    tbody.replaceChildren();
    for (const a of data.assessments) {
      const tr = document.createElement('tr');
      tr.append(
        el('td', a.id, 'mono'),
        el('td', a.contractorName),
        el('td', a.framework),
        el('td', `${a.totalScore}/100`),
        el('td', a.determination),
        el('td', formatUsd(a.estimatedPenaltyExposureCents)),
        el('td', a.status)
      );
      const tdAct = document.createElement('td');
      if (a.status !== 'CERTIFIED') {
        const btn = el('button', 'Certify PFMC1', 'primary');
        btn.type = 'button';
        btn.addEventListener('click', async () => {
          try {
            await api('POST', `/api/misclass/assessments/${encodeURIComponent(a.id)}/certify`, { decisionNote: 'Certified via Studio' });
            showStatus(`Certified ${a.id} with Ed25519 PFMC1`);
            await refreshAll();
          } catch (e) {
            showStatus(e.message, true);
          }
        });
        tdAct.append(btn);
      } else {
        tdAct.append(el('span', a.certificate ? a.certificate.certId : 'CERTIFIED', 'mono'));
      }
      tr.append(tdAct);
      tbody.append(tr);
    }
  }

  async function refreshTax1099() {
    const data = await api('GET', '/api/tax/1099-summary?taxYear=2026');
    const tbody = document.querySelector('#tax1099Table tbody');
    tbody.replaceChildren();
    for (const f of data.filings1099Nec) {
      const tr = document.createElement('tr');
      tr.append(
        el('td', f.form),
        el('td', f.legalName),
        el('td', f.tinMasked, 'mono'),
        el('td', formatUsd(f.box1NonemployeeCompCents)),
        el('td', formatUsd(f.box4FederalTaxWithheldCents)),
        el('td', f.filingRequired ? 'YES' : 'NO'),
        el('td', f.certified ? 'CERTIFIED' : (f.filingId ? 'DRAFT' : 'UNPREPARED'))
      );
      const tdAct = document.createElement('td');
      if (f.filingRequired && !f.certified) {
        if (!f.filingId) {
          const prepBtn = el('button', 'Prepare 1099', 'secondary');
          prepBtn.type = 'button';
          prepBtn.addEventListener('click', async () => {
            try {
              await api('POST', '/api/tax/filings', { contractorId: f.contractorId, taxYear: 2026 });
              showStatus(`Prepared 1099-NEC draft for ${f.legalName}`);
              await refreshTax1099();
            } catch (e) {
              showStatus(e.message, true);
            }
          });
          tdAct.append(prepBtn);
        } else {
          const certBtn = el('button', 'Certify PF1099', 'primary');
          certBtn.type = 'button';
          certBtn.addEventListener('click', async () => {
            try {
              await api('POST', `/api/tax/filings/${encodeURIComponent(f.filingId)}/certify`, {});
              showStatus(`Certified 1099-NEC for ${f.legalName}`);
              await refreshTax1099();
            } catch (e) {
              showStatus(e.message, true);
            }
          });
          tdAct.append(certBtn);
        }
      } else {
        tdAct.append(el('span', f.certificate ? f.certificate.certId : '-', 'mono'));
      }
      tr.append(tdAct);
      tbody.append(tr);
    }
  }

  async function refreshPayouts() {
    const data = await api('GET', '/api/payouts/batches');
    const tbody = document.querySelector('#batchesTable tbody');
    tbody.replaceChildren();
    for (const b of data.batches) {
      const tr = document.createElement('tr');
      tr.append(
        el('td', b.id, 'mono'),
        el('td', b.period),
        el('td', String(b.invoiceCount)),
        el('td', formatUsd(b.totalGrossUsdCents)),
        el('td', formatUsd(b.totalWithheldUsdCents)),
        el('td', formatUsd(b.totalNetUsdCents)),
        el('td', b.status)
      );
      const tdAct = document.createElement('td');
      if (b.status !== 'CERTIFIED') {
        const btn = el('button', 'Certify PFPY1', 'primary');
        btn.type = 'button';
        btn.addEventListener('click', async () => {
          try {
            await api('POST', `/api/payouts/batches/${encodeURIComponent(b.id)}/certify`, {});
            showStatus(`Certified payout batch ${b.id} with balanced JE & Ed25519 PFPY1`);
            await refreshAll();
          } catch (e) {
            showStatus(e.message, true);
          }
        });
        tdAct.append(btn);
      } else {
        tdAct.append(el('span', b.certificate ? b.certificate.certId : 'CERTIFIED', 'mono'));
      }
      tr.append(tdAct);
      tbody.append(tr);
    }
  }

  async function refreshVault() {
    const data = await api('GET', '/api/vault/documents');
    const tbody = document.querySelector('#vaultTable tbody');
    tbody.replaceChildren();
    for (const d of data.documents) {
      const tr = document.createElement('tr');
      tr.append(
        el('td', d.id, 'mono'),
        el('td', d.contractorId, 'mono'),
        el('td', d.docType),
        el('td', d.title),
        el('td', d.kekId, 'mono'),
        el('td', d.legalHold ? '7-YR HOLD' : 'UNLOCKED'),
        el('td', d.shredded ? 'SHREDDED' : 'ENCRYPTED')
      );
      tbody.append(tr);
    }
  }

  async function refreshAudit() {
    try {
      const data = await api('GET', '/api/audit');
      document.getElementById('auditVerifySummary').textContent = `Chain Status: ${data.verification.valid ? 'VALID' : 'BROKEN'} | Entries: ${data.verification.count} | Head: ${data.verification.headHash.slice(0, 16)}...`;
      const tbody = document.querySelector('#auditTable tbody');
      tbody.replaceChildren();
      for (const e of data.entries.slice(0, 30)) {
        const tr = document.createElement('tr');
        tr.append(
          el('td', String(e.seq)),
          el('td', e.timestamp.slice(0, 19)),
          el('td', `${e.actorId} (${e.actorRole})`),
          el('td', e.action, 'mono'),
          el('td', e.targetId || '-', 'mono'),
          el('td', `${e.hash.slice(0, 14)}...`, 'mono')
        );
        tbody.append(tr);
      }
    } catch {
      document.getElementById('auditVerifySummary').textContent = 'Audit trail restricted for current RBAC role.';
    }
  }

  async function refreshAll() {
    try {
      const ov = await api('GET', '/api/overview');
      renderOverview(ov);
      await Promise.all([refreshAssessments(), refreshTax1099(), refreshPayouts(), refreshVault(), refreshAudit()]);
    } catch (e) {
      showStatus(e.message, true);
    }
  }

  // Navigation wiring
  for (const btn of document.querySelectorAll('.nav-btn')) {
    btn.addEventListener('click', () => {
      document.querySelectorAll('.nav-btn').forEach((b) => b.classList.remove('active'));
      document.querySelectorAll('.view').forEach((v) => v.classList.remove('active'));
      btn.classList.add('active');
      const target = document.getElementById(`view-${btn.dataset.view}`);
      if (target) target.classList.add('active');
    });
  }

  roleSelect.addEventListener('change', refreshAll);
  document.getElementById('refreshAllBtn').addEventListener('click', refreshAll);

  document.getElementById('runRadarBtn').addEventListener('click', async () => {
    try {
      const res = await api('POST', '/api/radar/sweep', { force: true });
      document.getElementById('radarOutput').textContent = JSON.stringify(res.sweep, null, 2);
      showStatus(`Compliance Radar Sweep completed — Posture Score: ${res.sweep.postureScore}%`);
      await refreshAll();
    } catch (e) {
      showStatus(e.message, true);
    }
  });

  document.getElementById('exportContractorsBtn').addEventListener('click', () => downloadWithAuth('/api/exports/contractors.csv', 'contractors.csv'));
  document.getElementById('export1099Btn').addEventListener('click', () => downloadWithAuth('/api/exports/1099-nec.csv', '1099-nec-2026.csv'));
  document.getElementById('exportPayoutsBtn').addEventListener('click', () => downloadWithAuth('/api/exports/payouts.csv', 'payouts.csv'));
  document.getElementById('exportJeBtn').addEventListener('click', () => downloadWithAuth('/api/exports/withholding-je.csv', 'withholding-je.csv'));
  document.getElementById('openDossierBtn').addEventListener('click', () => downloadWithAuth('/api/exports/audit-dossier.html', 'payrollforge-audit-dossier-2026.html'));

  document.getElementById('createContractorForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const fd = new FormData(ev.target);
    try {
      await api('POST', '/api/contractors', {
        legalName: fd.get('legalName'),
        email: fd.get('email'),
        country: fd.get('country'),
        entityType: fd.get('entityType'),
        defaultCurrency: fd.get('defaultCurrency'),
        annualContractValueCents: Number(fd.get('annualContractValueCents')),
      });
      ev.target.reset();
      showStatus('Contractor onboarded successfully');
      await refreshAll();
    } catch (e) {
      showStatus(e.message, true);
    }
  });

  document.getElementById('misclassForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const fd = new FormData(ev.target);
    try {
      const res = await api('POST', '/api/misclass/assessments', {
        contractorId: fd.get('contractorId'),
        factors: {
          singleClientShareBps: Number(fd.get('singleClientShareBps')),
          tenureMonths: Number(fd.get('tenureMonths')),
          fixedSchedule: fd.get('fixedSchedule') === 'on',
          directSupervision: fd.get('directSupervision') === 'on',
          noRightOfSubstitution: fd.get('noRightOfSubstitution') === 'on',
          hasSalesContractAuthority: fd.get('hasSalesContractAuthority') === 'on',
        },
      });
      showStatus(`Created assessment ${res.assessment.id} (${res.assessment.determination} — ${res.assessment.totalScore}/100)`);
      await refreshAll();
    } catch (e) {
      showStatus(e.message, true);
    }
  });

  document.getElementById('taxFormSubmit').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const fd = new FormData(ev.target);
    const formType = fd.get('formType');
    try {
      const payload = formType === 'W9'
        ? { formType, tin: fd.get('tin'), tinType: fd.get('tinType'), signedAt: fd.get('signedAt') }
        : { formType, foreignTin: fd.get('tin'), signedAt: fd.get('signedAt') };
      await api('POST', `/api/contractors/${encodeURIComponent(fd.get('contractorId'))}/tax-form`, payload);
      showStatus(`Submitted ${formType} successfully`);
      await refreshAll();
    } catch (e) {
      showStatus(e.message, true);
    }
  });

  document.getElementById('invoiceForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const fd = new FormData(ev.target);
    try {
      const res = await api('POST', '/api/invoices', {
        contractorId: fd.get('contractorId'),
        period: fd.get('period'),
        milestoneTitle: fd.get('milestoneTitle'),
        currency: fd.get('currency'),
        amountMinor: Number(fd.get('amountMinor')),
      });
      showStatus(`Ingested invoice ${res.invoice.id} — Net USD: ${formatUsd(res.invoice.netUsdCents)}`);
      await refreshAll();
    } catch (e) {
      showStatus(e.message, true);
    }
  });

  document.getElementById('createBatchBtn').addEventListener('click', async () => {
    try {
      const period = document.getElementById('batchPeriodInput').value;
      const res = await api('POST', '/api/payouts/batches', { period });
      showStatus(`Drafted payout batch ${res.batch.id} (${res.batch.invoiceCount} invoices)`);
      await refreshAll();
    } catch (e) {
      showStatus(e.message, true);
    }
  });

  document.getElementById('rotateKekBtn').addEventListener('click', async () => {
    try {
      const res = await api('POST', '/api/vault/rotate-kek', {});
      showStatus(`Rotated Vault KEK to ${res.activeKekId} (${res.rewrappedCount} contractor DEKs re-wrapped)`);
      await refreshVault();
    } catch (e) {
      showStatus(e.message, true);
    }
  });

  document.getElementById('rotateJwksBtn').addEventListener('click', async () => {
    try {
      const res = await api('POST', '/api/keys/rotate', {});
      showStatus(`Rotated Ed25519 signing key to ${res.newKid} (previous keys kept in JWKS)`);
    } catch (e) {
      showStatus(e.message, true);
    }
  });

  document.getElementById('toggleFreezeBtn').addEventListener('click', async () => {
    try {
      const currentlyActive = Boolean(cachedOverview && cachedOverview.globalAuditFreeze && cachedOverview.globalAuditFreeze.active);
      await api('POST', '/api/governance/audit-freeze', {
        active: !currentlyActive,
        reason: !currentlyActive ? 'IRS / HMRC Audit Freeze activated via Studio' : null,
      });
      showStatus(!currentlyActive ? 'Global Audit Freeze ACTIVATED' : 'Global Audit Freeze LIFTED');
      await refreshAll();
    } catch (e) {
      showStatus(e.message, true);
    }
  });

  refreshAll();
})();
