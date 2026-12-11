'use strict';

(function () {
  let currentKey = 'pf_admin_key';
  let freezeActive = false;

  const toastEl = document.getElementById('toast');
  const apiKeySelect = document.getElementById('apiKeySelect');

  function showToast(msg) {
    toastEl.textContent = msg;
    toastEl.classList.add('show');
    setTimeout(() => toastEl.classList.remove('show'), 3200);
  }

  function fmtUsd(centsStr) {
    const val = BigInt(centsStr || '0');
    const neg = val < 0n;
    const abs = neg ? -val : val;
    const w = abs / 100n;
    const f = (abs % 100n).toString().padStart(2, '0');
    return `${neg ? '-' : ''}$${w.toLocaleString('en-US')}.${f}`;
  }

  function fmtHours(hStr) {
    const val = BigInt(hStr || '0');
    return `${val / 100n}.${(val % 100n).toString().padStart(2, '0')}h`;
  }

  function td(text) {
    const cell = document.createElement('td');
    cell.textContent = String(text ?? '');
    return cell;
  }

  function badge(text, cls) {
    const span = document.createElement('span');
    span.className = `badge ${cls}`;
    span.textContent = text;
    return span;
  }

  async function api(method, route, body) {
    const headers = { 'X-API-Key': currentKey };
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    const res = await fetch(route, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    const text = await res.text();
    let data = text;
    try {
      data = JSON.parse(text);
    } catch {
      // raw text
    }
    if (!res.ok) {
      throw new Error(data?.message || data?.error || `HTTP ${res.status}`);
    }
    return data;
  }

  function switchView(viewName) {
    document.querySelectorAll('.nav-btn').forEach((b) => {
      b.classList.toggle('active', b.dataset.view === viewName);
    });
    document.querySelectorAll('.view').forEach((v) => {
      v.classList.toggle('active', v.id === `view-${viewName}`);
    });
  }

  async function loadOverview() {
    const data = await api('GET', '/api/overview');
    freezeActive = Boolean(data.kpis.auditFreezeActive);
    const kpiGrid = document.getElementById('kpiGrid');
    kpiGrid.replaceChildren();
    const cards = [
      ['Projects (Compliant)', `${data.kpis.compliantProjects} / ${data.kpis.projectsCount}`],
      ['Certified WH-347s', `${data.kpis.certifiedPayrollsCount} / ${data.kpis.payrollsCount}`],
      ['IRA Apprentice Ratio', `${(data.kpis.portfolioApprenticeBps / 100).toFixed(2)}%`],
      ['Uncured Shortfalls', fmtUsd(data.kpis.totalUncuredShortfallCents)],
      ['5x Tax Credit Protected', fmtUsd(data.kpis.totalTaxCreditProtectedCents)],
      ['Audit Freeze', freezeActive ? 'ACTIVE' : 'CLEAR'],
    ];
    for (const [label, value] of cards) {
      const c = document.createElement('div');
      c.className = 'card';
      const l = document.createElement('div');
      l.className = 'kpi-label';
      l.textContent = label;
      const v = document.createElement('div');
      v.className = 'kpi-value';
      v.textContent = value;
      c.append(l, v);
      kpiGrid.append(c);
    }

    const tbody = document.getElementById('regimesTableBody');
    tbody.replaceChildren();
    for (const r of data.regimes || []) {
      const tr = document.createElement('tr');
      tr.append(
        td(r.code),
        td(r.name),
        td(r.authority),
        td(`${r.weeklyOtThresholdH / 100}h/wk${r.dailyOtThresholdH ? ` | ${r.dailyOtThresholdH / 100}h/day` : ''}`),
        td(r.iraApprenticeshipRequired ? '15% Mandatory' : 'Standard'),
        td(r.statutoryForm)
      );
      tbody.append(tr);
    }
  }

  async function loadProjectsAndWds() {
    const [{ projects }, { wageDeterminations }] = await Promise.all([
      api('GET', '/api/projects'),
      api('GET', '/api/wage-determinations'),
    ]);

    const ptb = document.getElementById('projectsTableBody');
    ptb.replaceChildren();
    for (const p of projects || []) {
      const tr = document.createElement('tr');
      const gateCell = document.createElement('td');
      gateCell.append(badge(p.gate.decision, p.gate.decision === 'PASS' ? 'badge-ok' : 'badge-bad'));
      tr.append(
        td(p.projectCode),
        td(p.name),
        td(p.stateCode),
        td(p.regimeCode),
        td(`${(p.ira.actualRatioBps / 100).toFixed(2)}% / ${(p.ira.targetRatioBps / 100).toFixed(2)}%`),
        gateCell
      );
      ptb.append(tr);
    }

    const wtb = document.getElementById('wdsTableBody');
    wtb.replaceChildren();
    for (const w of wageDeterminations || []) {
      const tr = document.createElement('tr');
      const act = document.createElement('td');
      if (w.status !== 'CERTIFIED') {
        const btn = document.createElement('button');
        btn.className = 'btn-secondary';
        btn.type = 'button';
        btn.textContent = 'Certify (PFWG1)';
        btn.addEventListener('click', async () => {
          try {
            await api('POST', `/api/wage-determinations/${encodeURIComponent(w.id)}/certify`, {});
            showToast(`Certified ${w.wdNumber}`);
            await refreshAll();
          } catch (e) {
            showToast(e.message);
          }
        });
        act.append(btn);
      } else {
        act.append(badge('PFWG1 SEALED', 'badge-ok'));
      }
      tr.append(td(`${w.wdNumber} Mod ${w.modNumber}`), td(w.projectId), td(w.stateCode), td(w.rates.length), td(w.status), act);
      wtb.append(tr);
    }
  }

  async function loadPayrolls() {
    const { payrolls } = await api('GET', '/api/payrolls');
    const tbody = document.getElementById('payrollsTableBody');
    tbody.replaceChildren();
    for (const p of payrolls || []) {
      const tr = document.createElement('tr');
      const act = document.createElement('td');
      const dBtn = document.createElement('button');
      dBtn.className = 'btn-secondary';
      dBtn.type = 'button';
      dBtn.textContent = 'WH-347 Dossier';
      dBtn.addEventListener('click', async () => {
        try {
          const text = await api('GET', `/api/payrolls/${encodeURIComponent(p.id)}/dossier`);
          document.getElementById('dossierOutput').textContent = text;
        } catch (e) {
          showToast(e.message);
        }
      });
      act.append(dBtn);
      if (p.status !== 'CERTIFIED') {
        const cBtn = document.createElement('button');
        cBtn.className = 'btn-secondary';
        cBtn.type = 'button';
        cBtn.textContent = 'Certify (PFPR1)';
        cBtn.addEventListener('click', async () => {
          try {
            await api('POST', `/api/payrolls/${encodeURIComponent(p.id)}/certify`, {});
            showToast(`Certified ${p.id}`);
            await refreshAll();
          } catch (e) {
            showToast(e.message);
          }
        });
        act.append(cBtn);
      }
      const stCell = document.createElement('td');
      stCell.append(badge(p.status, p.status === 'CERTIFIED' ? 'badge-ok' : 'badge-warn'));
      tr.append(
        td(p.id),
        td(p.projectCode),
        td(p.subcontractorName),
        td(p.weekEndingDate),
        td(fmtHours(p.totals?.totalHoursH)),
        td(fmtUsd(p.totals?.totalUnderpaymentCents)),
        stCell,
        act
      );
      tbody.append(tr);
    }
  }

  async function loadIra() {
    const { projects } = await api('GET', '/api/ira/projects');
    const tbody = document.getElementById('iraTableBody');
    tbody.replaceChildren();
    for (const p of projects || []) {
      const tr = document.createElement('tr');
      const statusCell = document.createElement('td');
      statusCell.append(badge(p.overallIraCompliant ? 'COMPLIANT' : 'AT RISK', p.overallIraCompliant ? 'badge-ok' : 'badge-bad'));
      const act = document.createElement('td');
      const btn = document.createElement('button');
      btn.className = 'btn-secondary';
      btn.type = 'button';
      btn.textContent = p.attestation ? 'Re-Attest (PFAP1)' : 'Attest (PFAP1)';
      btn.addEventListener('click', async () => {
        try {
          await api('POST', `/api/ira/projects/${encodeURIComponent(p.projectId)}/attest`, {});
          showToast(`IRA PWA Attested for ${p.projectCode}`);
          await refreshAll();
        } catch (e) {
          showToast(e.message);
        }
      });
      act.append(btn);
      tr.append(
        td(p.projectCode),
        td(fmtHours(p.totalHoursH)),
        td(fmtHours(p.apprenticeHoursH)),
        td(`${(p.actualRatioBps / 100).toFixed(2)}% / ${(p.targetRatioBps / 100).toFixed(2)}%`),
        td(p.projectHasValidGfe ? 'YES' : 'NO'),
        td(fmtUsd(p.effectivePenaltyCents)),
        statusCell,
        act
      );
      tbody.append(tr);
    }
  }

  async function loadVault() {
    const { documents } = await api('GET', '/api/vault');
    const tbody = document.getElementById('vaultTableBody');
    tbody.replaceChildren();
    for (const d of documents || []) {
      const tr = document.createElement('tr');
      const act = document.createElement('td');
      if (!d.shredded) {
        const btn = document.createElement('button');
        btn.className = 'btn-secondary';
        btn.type = 'button';
        btn.textContent = 'Decrypt';
        btn.addEventListener('click', async () => {
          try {
            const out = await api('POST', `/api/vault/${encodeURIComponent(d.id)}/decrypt`, {});
            document.getElementById('vaultOutput').textContent = JSON.stringify(out, null, 2);
          } catch (e) {
            showToast(e.message);
          }
        });
        act.append(btn);
      } else {
        act.append(badge('SHREDDED', 'badge-bad'));
      }
      tr.append(
        td(d.id),
        td(d.stateCode),
        td(d.docType),
        td(d.title),
        td(d.legalHold ? 'HELD' : 'NONE'),
        td(d.shredded ? 'SHREDDED' : 'ENCRYPTED'),
        act
      );
      tbody.append(tr);
    }
  }

  async function loadAudit() {
    const { chain, entries } = await api('GET', '/api/audit');
    const st = document.getElementById('auditChainStatus');
    st.replaceChildren();
    st.append(badge(chain.valid ? `SHA-256 CHAIN VALID (${chain.count} entries)` : 'CHAIN TAMPERED', chain.valid ? 'badge-ok' : 'badge-bad'));
    const tbody = document.getElementById('auditTableBody');
    tbody.replaceChildren();
    for (const e of (entries || []).slice(-25).reverse()) {
      const tr = document.createElement('tr');
      tr.append(
        td(e.seq),
        td(e.timestamp),
        td(e.action),
        td(e.actor),
        td(e.stateCode || 'ALL'),
        td(String(e.hash || '').slice(0, 14))
      );
      tbody.append(tr);
    }
  }

  async function refreshAll() {
    try {
      await Promise.all([loadOverview(), loadProjectsAndWds(), loadPayrolls(), loadIra(), loadVault(), loadAudit()]);
    } catch (e) {
      showToast(e.message);
    }
  }

  document.querySelectorAll('.nav-btn').forEach((btn) => {
    btn.addEventListener('click', () => switchView(btn.dataset.view));
  });

  apiKeySelect.addEventListener('change', () => {
    currentKey = apiKeySelect.value;
    refreshAll();
  });

  document.getElementById('refreshAllBtn').addEventListener('click', refreshAll);

  document.getElementById('createProjectForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const fd = new FormData(ev.target);
    try {
      await api('POST', '/api/projects', {
        projectCode: fd.get('projectCode'),
        name: fd.get('name'),
        stateCode: fd.get('stateCode'),
        regimeCode: fd.get('regimeCode'),
        constructionStartYear: Number(fd.get('constructionStartYear')),
        taxCreditValueCents: fd.get('taxCreditValueCents'),
      });
      showToast('Project created');
      ev.target.reset();
      await refreshAll();
    } catch (e) {
      showToast(e.message);
    }
  });

  document.getElementById('submitPayrollForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const fd = new FormData(ev.target);
    try {
      await api('POST', '/api/payrolls', {
        projectId: fd.get('projectId'),
        subcontractorId: fd.get('subcontractorId'),
        weekEndingDate: fd.get('weekEndingDate'),
        statementOfComplianceSigned: true,
        lines: [
          {
            workerId: `W-${Date.now().toString().slice(-4)}`,
            workerName: fd.get('workerName'),
            craftCode: fd.get('craftCode'),
            straightHoursH: Number(fd.get('straightHoursH')),
            otHoursH: 0,
            dtHoursH: 0,
            paidBaseRateCents: Number(fd.get('paidBaseRateCents')),
            paidBonaFideFringeCents: Number(fd.get('paidBonaFideFringeCents')),
            paidCashInLieuCents: 0,
          },
        ],
      });
      showToast('Weekly WH-347 payroll submitted');
      await refreshAll();
    } catch (e) {
      showToast(e.message);
    }
  });

  document.getElementById('rapForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const fd = new FormData(ev.target);
    try {
      await api('POST', '/api/ira/rap-requests', {
        projectId: fd.get('projectId'),
        subcontractorId: fd.get('subcontractorId'),
        rapName: fd.get('rapName'),
        responseStatus: fd.get('responseStatus'),
        businessDaysWaited: 5,
      });
      showToast('RAP Good-Faith Effort recorded');
      await refreshAll();
    } catch (e) {
      showToast(e.message);
    }
  });

  document.getElementById('fringeCalcForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const fd = new FormData(ev.target);
    try {
      const out = await api('POST', '/api/calculators/annualize-fringe', {
        planType: fd.get('planType'),
        annualEmployerContributionCents: fd.get('annualEmployerContributionCents'),
        totalAnnualHoursH: fd.get('totalAnnualHoursH'),
        publicWorksHoursH: fd.get('publicWorksHoursH'),
      });
      document.getElementById('fringeCalcOutput').textContent = JSON.stringify(out, null, 2);
    } catch (e) {
      showToast(e.message);
    }
  });

  document.getElementById('iraCureForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const fd = new FormData(ev.target);
    try {
      const out = await api('POST', '/api/calculators/ira-cure', {
        underpaymentCents: fd.get('underpaymentCents'),
        daysLate: fd.get('daysLate'),
        affectedWorkers: fd.get('affectedWorkers'),
        intentionalDisregard: fd.get('intentionalDisregard') === 'true',
      });
      document.getElementById('iraCureOutput').textContent = JSON.stringify(out, null, 2);
    } catch (e) {
      showToast(e.message);
    }
  });

  document.getElementById('vaultForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const fd = new FormData(ev.target);
    try {
      await api('POST', '/api/vault', {
        projectId: fd.get('projectId'),
        subcontractorId: fd.get('subcontractorId'),
        docType: fd.get('docType'),
        title: fd.get('title'),
        content: fd.get('content'),
      });
      showToast('Document encrypted into 7-year vault');
      await refreshAll();
    } catch (e) {
      showToast(e.message);
    }
  });

  document.getElementById('rotateKekBtn').addEventListener('click', async () => {
    try {
      const out = await api('POST', '/api/vault/rotate-kek', {});
      document.getElementById('vaultOutput').textContent = JSON.stringify(out, null, 2);
      showToast('Vault KEK rotated');
    } catch (e) {
      showToast(e.message);
    }
  });

  document.getElementById('checkGateBtn').addEventListener('click', async () => {
    try {
      const code = document.getElementById('gateProjectCodeInput').value.trim();
      const out = await api('GET', `/api/gate/compliance?projectCode=${encodeURIComponent(code)}`);
      document.getElementById('gateOutput').textContent = JSON.stringify(out, null, 2);
    } catch (e) {
      showToast(e.message);
    }
  });

  document.getElementById('runRadarBtn').addEventListener('click', async () => {
    try {
      const out = await api('POST', '/api/radar/sweep', { force: true });
      document.getElementById('gateOutput').textContent = JSON.stringify(out, null, 2);
      showToast('Posture radar sweep sealed (PFPS1)');
    } catch (e) {
      showToast(e.message);
    }
  });

  document.getElementById('rotateJwksBtn').addEventListener('click', async () => {
    try {
      const out = await api('POST', '/api/keys/rotate', {});
      document.getElementById('gateOutput').textContent = JSON.stringify(out, null, 2);
      showToast('Ed25519 JWKS rotated');
    } catch (e) {
      showToast(e.message);
    }
  });

  document.getElementById('toggleFreezeBtn').addEventListener('click', async () => {
    try {
      const out = await api('POST', '/api/governance/audit-freeze', {
        active: !freezeActive,
        reason: 'DOL WHD Investigation Hold',
      });
      document.getElementById('gateOutput').textContent = JSON.stringify(out, null, 2);
      await refreshAll();
    } catch (e) {
      showToast(e.message);
    }
  });

  document.getElementById('exportPayrollsBtn').addEventListener('click', async () => {
    try {
      document.getElementById('exportPreview').textContent = await api('GET', '/api/exports/payrolls.csv');
    } catch (e) {
      showToast(e.message);
    }
  });

  document.getElementById('exportIraBtn').addEventListener('click', async () => {
    try {
      document.getElementById('exportPreview').textContent = await api('GET', '/api/exports/ira-apprenticeship.csv');
    } catch (e) {
      showToast(e.message);
    }
  });

  document.getElementById('exportJeBtn').addEventListener('click', async () => {
    try {
      document.getElementById('exportPreview').textContent = await api('GET', '/api/exports/journal-entries.csv');
    } catch (e) {
      showToast(e.message);
    }
  });

  document.getElementById('exportAuditHtmlBtn').addEventListener('click', async () => {
    try {
      document.getElementById('exportPreview').textContent = await api('GET', '/api/exports/audit-pack.html');
    } catch (e) {
      showToast(e.message);
    }
  });

  refreshAll();
})();
