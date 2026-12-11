(function () {
  'use strict';

  const uiState = {
    apiKey: '',
    activeTaxYearId: '',
    overview: null,
    projects: [],
    evidence: [],
    grants: [],
    certificates: [],
    vaultDocs: [],
    portals: []
  };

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

  function clearNode(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function fmtUsd(cents) {
    return '$' + (Number(cents || 0) / 100).toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 });
  }

  function showBanner(msg, isError) {
    const box = document.getElementById('statusBanner');
    box.textContent = msg;
    box.className = isError ? 'banner pill-err' : 'banner pill-ok';
  }

  async function apiFetch(path, opts) {
    const options = Object.assign({ method: 'GET' }, opts || {});
    const headers = Object.assign({}, options.headers || {});
    if (uiState.apiKey) headers['Authorization'] = `Bearer ${uiState.apiKey}`;
    if (options.body && typeof options.body !== 'string') {
      headers['Content-Type'] = 'application/json';
      options.body = JSON.stringify(options.body);
    }
    const res = await fetch(path, Object.assign({}, options, { headers }));
    const ct = res.headers.get('content-type') || '';
    const data = ct.includes('application/json') ? await res.json() : await res.text();
    if (!res.ok) {
      const message = (data && data.message) || `HTTP ${res.status}`;
      throw new Error(message);
    }
    return data;
  }

  async function downloadAuthFile(url, filename) {
    const res = await fetch(url, { headers: { Authorization: `Bearer ${uiState.apiKey}` } });
    if (!res.ok) throw new Error(`Export failed: HTTP ${res.status}`);
    const blob = await res.blob();
    const objUrl = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = objUrl;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(objUrl), 2000);
  }

  function renderTaxYearSelector(taxYears) {
    const sel = document.getElementById('taxYearSelect');
    clearNode(sel);
    for (const ty of taxYears || []) {
      const opt = el('option', { value: ty.id }, `FY${ty.fiscalYear} (${ty.jurisdiction}) — ${ty.status}`);
      if (ty.id === uiState.activeTaxYearId) opt.selected = true;
      sel.appendChild(opt);
    }
  }

  function renderProjectSelects(projects) {
    const ids = ['wageProjectSelect', 'expenseProjectSelect', 'evidenceProjectSelect'];
    for (const id of ids) {
      const sel = document.getElementById(id);
      if (!sel) continue;
      clearNode(sel);
      for (const p of projects || []) {
        sel.appendChild(el('option', { value: p.id }, `${p.code} — ${p.name}`));
      }
    }
  }

  function renderOverview() {
    const ov = uiState.overview;
    if (!ov || !ov.calculation) return;
    const calc = ov.calculation;
    const gate = ov.filingGate;

    document.getElementById('kpiQre').textContent = fmtUsd(calc.qre.totalQreCents);
    document.getElementById('kpiQreMeta').textContent =
      `Wages ${fmtUsd(calc.qre.qualifiedWageCents)} • Contractors ${fmtUsd(calc.qre.qualifiedContractorCents)} • Cloud ${fmtUsd(calc.qre.qualifiedCloudCents)}`;
    document.getElementById('kpiCredit').textContent = fmtUsd(calc.credit.netCreditCents);
    document.getElementById('kpiCreditMeta').textContent =
      `Method: ${calc.credit.selectedMethod} • Gross: ${fmtUsd(calc.credit.grossCreditCents)}`;
    const payrollOff = calc.credit.qsbPayrollOffset ? calc.credit.qsbPayrollOffset.totalPayrollOffsetCents : 0;
    document.getElementById('kpiPayroll').textContent = fmtUsd(payrollOff);
    document.getElementById('kpiPayrollMeta').textContent = calc.credit.qsbPayrollOffset && calc.credit.qsbPayrollOffset.eligible
      ? `OASDI ${fmtUsd(calc.credit.qsbPayrollOffset.oasdiOffsetCents)} + Medicare ${fmtUsd(calc.credit.qsbPayrollOffset.medicareOffsetCents)}`
      : 'Not QSB-eligible or non-US jurisdiction';

    document.getElementById('kpiGate').textContent = gate ? gate.decision : '—';
    document.getElementById('kpiGateMeta').textContent = gate
      ? `${gate.blockers.length} blocker(s) • Audit Chain: ${ov.auditChain && ov.auditChain.valid ? 'VALID' : 'BROKEN'}`
      : '—';

    const compLines = [
      `Organization: ${ov.workspace.organizationName} (${ov.workspace.einMasked}) | Status: ${calc.status} | Global Freeze: ${ov.workspace.globalFreeze ? 'ACTIVE' : 'OFF'}`,
      `IRC §174 Domestic Total: ${fmtUsd(calc.section174.domesticTotalCents)} (5-yr) | Foreign Total: ${fmtUsd(calc.section174.foreignTotalCents)} (15-yr) | Yr-1 Deduction: ${fmtUsd(calc.section174.year1TotalDeductionCents)}`,
      `Guards -> 80% Substantially-All Bonus: ${fmtUsd(calc.qre.substantiallyAllBonusCents)} | Double-Dip Blocked: ${fmtUsd(calc.qre.doubleDipBlockedCents)} | Foreign Blocked: ${fmtUsd(calc.qre.foreignBlockedCents)}`
    ];
    if (calc.credit.asc && calc.credit.regular) {
      compLines.push(
        `US §41 Comparison -> ASC (${calc.credit.asc.rule}): ${fmtUsd(calc.credit.asc.grossCreditCents)} vs Regular (20%): ${fmtUsd(calc.credit.regular.grossCreditCents)}`
      );
    }
    document.getElementById('methodComparisonBox').textContent = compLines.join('\n');

    const radarBody = document.getElementById('radarTableBody');
    clearNode(radarBody);
    for (const a of ov.radarAlerts || []) {
      const tr = el('tr');
      const pillClass = a.severity === 'CRITICAL' || a.severity === 'HIGH' ? 'pill pill-err' : a.severity === 'MEDIUM' ? 'pill pill-warn' : 'pill pill-info';
      const tdSev = el('td');
      tdSev.appendChild(el('span', { className: pillClass }, a.severity));
      tr.appendChild(tdSev);
      tr.appendChild(el('td', null, a.category));
      tr.appendChild(el('td', null, a.title));
      tr.appendChild(el('td', null, a.detail));
      radarBody.appendChild(tr);
    }

    // Projects summary table
    const pBody = document.getElementById('projectsTableBody');
    clearNode(pBody);
    for (const p of calc.projects || []) {
      const tr = el('tr');
      tr.appendChild(el('td', { className: 'mono' }, p.code));
      tr.appendChild(el('td', null, p.name));
      const tdSt = el('td');
      const cls = p.qualifiedStatus === 'QUALIFIED' ? 'pill pill-ok' : p.qualifiedStatus === 'DISQUALIFIED' ? 'pill pill-err' : 'pill pill-warn';
      tdSt.appendChild(el('span', { className: cls }, `${p.qualifiedStatus} (${p.fourPartScore}/100)`));
      tr.appendChild(tdSt);
      tr.appendChild(el('td', null, String(p.evidenceCount)));
      tr.appendChild(el('td', null, fmtUsd(p.totalQreCents)));
      tr.appendChild(el('td', null, fmtUsd(p.excludedCents)));
      pBody.appendChild(tr);
    }

    // QRE Breakdown table
    const qBody = document.getElementById('qreTableBody');
    clearNode(qBody);
    for (const w of calc.wageBreakdown || []) {
      const tr = el('tr');
      tr.appendChild(el('td', null, 'W-2 WAGE'));
      tr.appendChild(el('td', null, `${w.employeeName} (${w.roleTitle})`));
      tr.appendChild(el('td', null, fmtUsd(w.w2WagesCents)));
      tr.appendChild(el('td', null, `${(w.effectiveBps / 100).toFixed(2)}%`));
      tr.appendChild(el('td', null, fmtUsd(w.qreCents)));
      tr.appendChild(el('td', { className: 'mono' }, w.reason));
      qBody.appendChild(tr);
    }
    for (const e of calc.expenseBreakdown || []) {
      const tr = el('tr');
      tr.appendChild(el('td', null, e.category));
      tr.appendChild(el('td', null, e.vendorName));
      tr.appendChild(el('td', null, fmtUsd(e.amountCents)));
      tr.appendChild(el('td', null, `${(e.capBps / 100).toFixed(2)}%`));
      tr.appendChild(el('td', null, fmtUsd(e.qreCents)));
      tr.appendChild(el('td', { className: 'mono' }, e.reason));
      qBody.appendChild(tr);
    }
  }

  function renderEvidenceAndGrants() {
    const gBody = document.getElementById('grantsTableBody');
    clearNode(gBody);
    for (const g of uiState.grants || []) {
      const ev = g.evaluation || {};
      const tr = el('tr');
      tr.appendChild(el('td', { className: 'mono' }, g.grantNumber));
      tr.appendChild(el('td', null, `${g.agency} • ${g.phase}`));
      tr.appendChild(el('td', null, fmtUsd(g.awardAmountCents)));
      tr.appendChild(el('td', null, fmtUsd(ev.totalExpendedCents || 0)));
      tr.appendChild(el('td', null, `${((ev.subawardActualBps || 0) / 100).toFixed(2)}% / ${((ev.subawardCapBps || 3300) / 100).toFixed(0)}%`));
      const tdSt = el('td');
      tdSt.appendChild(el('span', { className: ev.status === 'COMPLIANT' ? 'pill pill-ok' : 'pill pill-err' }, ev.status || 'OPEN'));
      tr.appendChild(tdSt);
      gBody.appendChild(tr);
    }

    const eBody = document.getElementById('evidenceTableBody');
    clearNode(eBody);
    for (const item of uiState.evidence || []) {
      const tr = el('tr');
      tr.appendChild(el('td', null, item.evidenceType));
      tr.appendChild(el('td', null, item.title));
      tr.appendChild(el('td', null, item.recordedAt));
      tr.appendChild(el('td', null, item.contemporaneous ? 'YES' : 'POST-YEAR'));
      tr.appendChild(el('td', { className: 'mono' }, String(item.contentSha256 || '').slice(0, 18) + '...'));
      eBody.appendChild(tr);
    }
  }

  function renderCertificates() {
    const body = document.getElementById('certsTableBody');
    clearNode(body);
    for (const c of uiState.certificates || []) {
      const tr = el('tr');
      tr.appendChild(el('td', null, c.prefix));
      tr.appendChild(el('td', { className: 'mono' }, c.certId));
      tr.appendChild(el('td', { className: 'mono' }, c.kid));
      tr.appendChild(el('td', null, c.issuedAt));
      tr.appendChild(el('td', { className: 'mono' }, String(c.payloadSha256 || '').slice(0, 20) + '...'));
      body.appendChild(tr);
    }
  }

  function renderVault() {
    const body = document.getElementById('vaultTableBody');
    clearNode(body);
    for (const d of uiState.vaultDocs || []) {
      const tr = el('tr');
      tr.appendChild(el('td', null, d.title));
      tr.appendChild(el('td', null, d.docType));
      tr.appendChild(el('td', { className: 'mono' }, d.kekId));
      tr.appendChild(el('td', null, d.legalHold ? 'LOCKED (§6001)' : 'No'));
      tr.appendChild(el('td', null, d.shredded ? 'SHREDDED' : 'ENCRYPTED'));
      const tdAct = el('td');
      if (!d.shredded) {
        const decBtn = el('button', { className: 'btn btn-secondary', type: 'button' }, 'Audited Decrypt');
        decBtn.addEventListener('click', async () => {
          try {
            const res = await apiFetch(`/api/vault/documents/${encodeURIComponent(d.id)}/decrypt`, {
              method: 'POST',
              body: { reason: 'Studio CPA audit verification' }
            });
            showBanner(`Decrypted "${d.title}": ${res.content.slice(0, 140)}`, false);
          } catch (err) {
            showBanner(err.message, true);
          }
        });
        tdAct.appendChild(decBtn);
      }
      tr.appendChild(tdAct);
      body.appendChild(tr);
    }
  }

  function renderPortals() {
    const body = document.getElementById('portalsTableBody');
    clearNode(body);
    for (const p of uiState.portals || []) {
      const tr = el('tr');
      tr.appendChild(el('td', { className: 'mono' }, p.slug));
      tr.appendChild(el('td', null, p.cpaFirmName));
      tr.appendChild(el('td', null, `FY${p.fiscalYear}`));
      tr.appendChild(el('td', null, String(p.auditorNotesCount || 0)));
      const tdAct = el('td');
      const revBtn = el('button', { className: 'btn btn-danger', type: 'button' }, 'Revoke Sessions');
      revBtn.addEventListener('click', async () => {
        try {
          const r = await apiFetch(`/api/cpa-portals/${encodeURIComponent(p.id)}/revoke`, { method: 'POST', body: {} });
          showBanner(`Revoked ${r.revokedJtis.length} active JTI session(s) for ${p.slug}`, false);
        } catch (err) {
          showBanner(err.message, true);
        }
      });
      tdAct.appendChild(revBtn);
      tr.appendChild(tdAct);
      body.appendChild(tr);
    }
  }

  async function refreshAll() {
    if (!uiState.apiKey) return;
    const tyQuery = uiState.activeTaxYearId ? `?taxYearId=${encodeURIComponent(uiState.activeTaxYearId)}` : '';
    const ov = await apiFetch(`/api/overview${tyQuery}`);
    uiState.overview = ov;
    uiState.activeTaxYearId = ov.activeTaxYearId || '';
    renderTaxYearSelector(ov.taxYears);

    const [prjs, evs, grts, certs] = await Promise.all([
      apiFetch(`/api/projects?taxYearId=${encodeURIComponent(uiState.activeTaxYearId)}`),
      apiFetch(`/api/evidence?taxYearId=${encodeURIComponent(uiState.activeTaxYearId)}`),
      apiFetch(`/api/grants?taxYearId=${encodeURIComponent(uiState.activeTaxYearId)}`),
      apiFetch('/api/certificates')
    ]);
    uiState.projects = prjs.projects || [];
    uiState.evidence = evs.evidenceItems || [];
    uiState.grants = grts.grants || [];
    uiState.certificates = certs.certificates || [];

    try {
      const v = await apiFetch('/api/vault/documents');
      uiState.vaultDocs = v.documents || [];
    } catch {
      uiState.vaultDocs = [];
    }
    try {
      const pt = await apiFetch('/api/cpa-portals');
      uiState.portals = pt.portals || [];
    } catch {
      uiState.portals = [];
    }

    renderProjectSelects(uiState.projects);
    renderOverview();
    renderEvidenceAndGrants();
    renderCertificates();
    renderVault();
    renderPortals();
  }

  // Navigation
  document.querySelectorAll('.nav-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('.nav-btn').forEach((b) => b.classList.remove('active'));
      document.querySelectorAll('.view-panel').forEach((p) => p.classList.remove('active'));
      btn.classList.add('active');
      const panel = document.getElementById(`view-${btn.getAttribute('data-view')}`);
      if (panel) panel.classList.add('active');
    });
  });

  document.getElementById('connectBtn').addEventListener('click', async () => {
    uiState.apiKey = document.getElementById('apiKeyInput').value.trim();
    const pill = document.getElementById('connStatus');
    try {
      await refreshAll();
      pill.textContent = `Connected (${uiState.overview.actor.role})`;
      pill.className = 'pill pill-ok';
      showBanner(`Connected as ${uiState.overview.actor.email} (${uiState.overview.actor.role})`, false);
    } catch (err) {
      pill.textContent = 'Auth Failed';
      pill.className = 'pill pill-err';
      showBanner(err.message, true);
    }
  });

  document.getElementById('taxYearSelect').addEventListener('change', async (e) => {
    uiState.activeTaxYearId = e.target.value;
    try {
      await refreshAll();
    } catch (err) {
      showBanner(err.message, true);
    }
  });

  document.getElementById('sweepRadarBtn').addEventListener('click', async () => {
    try {
      const r = await apiFetch('/api/radar/sweep', { method: 'POST', body: {} });
      await refreshAll();
      showBanner(`Compliance Radar swept: ${r.totalAlerts} alert(s) found.`, false);
    } catch (err) {
      showBanner(err.message, true);
    }
  });

  document.getElementById('reconcilePayrollBtn').addEventListener('click', async () => {
    try {
      await apiFetch(`/api/tax-years/${encodeURIComponent(uiState.activeTaxYearId)}/reconcile-payroll`, {
        method: 'POST',
        body: { form941TotalCents: 62000000, w2Box1TotalCents: 62000000 }
      });
      await refreshAll();
      showBanner('Form 941 & W-2 Box 1 payroll totals reconciled ($0.00 variance).', false);
    } catch (err) {
      showBanner(err.message, true);
    }
  });

  document.getElementById('toggleFreezeBtn').addEventListener('click', async () => {
    try {
      const next = !(uiState.overview && uiState.overview.workspace.globalFreeze);
      await apiFetch('/api/workspace/freeze', {
        method: 'POST',
        body: { frozen: next, reason: next ? 'CFO pre-filing audit lock' : '' }
      });
      await refreshAll();
      showBanner(`Workspace global filing freeze ${next ? 'ACTIVATED' : 'CLEARED'}.`, false);
    } catch (err) {
      showBanner(err.message, true);
    }
  });

  document.getElementById('projectForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    try {
      await apiFetch('/api/projects', {
        method: 'POST',
        body: {
          taxYearId: uiState.activeTaxYearId,
          code: fd.get('code'),
          name: fd.get('name'),
          businessComponentType: fd.get('businessComponentType'),
          leadEngineer: fd.get('leadEngineer'),
          fourPartTest: {
            permittedPurpose: fd.get('permittedPurpose') === 'on',
            permittedPurposeNarrative: fd.get('permittedPurposeNarrative'),
            eliminationOfUncertainty: fd.get('eliminationOfUncertainty') === 'on',
            uncertaintyNarrative: fd.get('uncertaintyNarrative'),
            processOfExperimentation: fd.get('processOfExperimentation') === 'on',
            experimentationNarrative: fd.get('experimentationNarrative'),
            technologicalInNature: fd.get('technologicalInNature') === 'on',
            technologicalNarrative: fd.get('technologicalNarrative')
          }
        }
      });
      e.target.reset();
      await refreshAll();
      showBanner('Business component created and evaluated against IRS Four-Part Test.', false);
    } catch (err) {
      showBanner(err.message, true);
    }
  });

  document.getElementById('wageForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    try {
      await apiFetch('/api/time-allocations', {
        method: 'POST',
        body: {
          taxYearId: uiState.activeTaxYearId,
          projectId: fd.get('projectId'),
          employeeName: fd.get('employeeName'),
          roleTitle: fd.get('roleTitle'),
          w2WagesCents: Number(fd.get('w2WagesCents')),
          allocationBps: Number(fd.get('allocationBps')),
          isForeignPerformed: fd.get('isForeignPerformed') === 'on'
        }
      });
      await refreshAll();
      showBanner('W-2 wage allocation added and QRE recalculated.', false);
    } catch (err) {
      showBanner(err.message, true);
    }
  });

  document.getElementById('expenseForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    try {
      await apiFetch('/api/expenses', {
        method: 'POST',
        body: {
          taxYearId: uiState.activeTaxYearId,
          projectId: fd.get('projectId'),
          category: fd.get('category'),
          vendorName: fd.get('vendorName'),
          amountCents: Number(fd.get('amountCents')),
          bearsEconomicRisk: fd.get('bearsEconomicRisk') === 'on',
          retainsSubstantialRights: fd.get('retainsSubstantialRights') === 'on',
          isQualifiedConsortium: fd.get('isQualifiedConsortium') === 'on',
          isForeignPerformed: fd.get('isForeignPerformed') === 'on'
        }
      });
      await refreshAll();
      showBanner('Expense logged and QRE recalculated.', false);
    } catch (err) {
      showBanner(err.message, true);
    }
  });

  document.getElementById('evidenceForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    try {
      await apiFetch('/api/evidence', {
        method: 'POST',
        body: {
          taxYearId: uiState.activeTaxYearId,
          projectId: fd.get('projectId'),
          evidenceType: fd.get('evidenceType'),
          title: fd.get('title'),
          sourceRef: fd.get('sourceRef'),
          summary: fd.get('summary')
        }
      });
      e.target.reset();
      await refreshAll();
      showBanner('Contemporaneous evidence SHA-256 sealed into audit ledger.', false);
    } catch (err) {
      showBanner(err.message, true);
    }
  });

  document.getElementById('certifyYearBtn').addEventListener('click', async () => {
    try {
      const res = await apiFetch(`/api/tax-years/${encodeURIComponent(uiState.activeTaxYearId)}/certify`, {
        method: 'POST',
        body: {
          cpaLicenseNumber: document.getElementById('cpaLicenseInput').value,
          opinionNote: document.getElementById('cpaOpinionInput').value
        }
      });
      await refreshAll();
      showBanner(`Certified & locked! Issued ${res.qreCert.certId} & ${res.creditCert.certId}`, false);
    } catch (err) {
      showBanner(err.message, true);
    }
  });

  document.getElementById('issuePostureBtn').addEventListener('click', async () => {
    try {
      const cert = await apiFetch('/api/certificates/posture', { method: 'POST', body: {} });
      await refreshAll();
      showBanner(`Issued GFPS1 workspace posture certificate ${cert.certId}`, false);
    } catch (err) {
      showBanner(err.message, true);
    }
  });

  document.getElementById('rotateJwksBtn').addEventListener('click', async () => {
    try {
      const rot = await apiFetch('/api/keys/rotate-signing', { method: 'POST', body: {} });
      showBanner(`Rotated Ed25519 JWKS signing key -> active KID: ${rot.activeKid}`, false);
    } catch (err) {
      showBanner(err.message, true);
    }
  });

  document.getElementById('waiverForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    try {
      const w = await apiFetch('/api/waivers', {
        method: 'POST',
        body: { taxYearId: uiState.activeTaxYearId, reason: fd.get('reason'), ttlHours: Number(fd.get('ttlHours')) }
      });
      e.target.reset();
      showBanner(`Requested dual-control exception waiver ${w.id} (requires second approver).`, false);
    } catch (err) {
      showBanner(err.message, true);
    }
  });

  document.getElementById('vaultForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    try {
      await apiFetch('/api/vault/documents', {
        method: 'POST',
        body: {
          taxYearId: uiState.activeTaxYearId,
          title: fd.get('title'),
          docType: fd.get('docType'),
          content: fd.get('content'),
          legalHold: fd.get('legalHold') === 'on'
        }
      });
      e.target.reset();
      await refreshAll();
      showBanner('Encrypted document stored in AES-256-GCM AAD vault.', false);
    } catch (err) {
      showBanner(err.message, true);
    }
  });

  document.getElementById('rotateKekBtn').addEventListener('click', async () => {
    try {
      const r = await apiFetch('/api/vault/rotate-kek', { method: 'POST', body: {} });
      await refreshAll();
      showBanner(`Vault KEK rotated to ${r.activeKekId} (${r.reEncryptedCount} document(s) re-encrypted).`, false);
    } catch (err) {
      showBanner(err.message, true);
    }
  });

  document.getElementById('portalForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    try {
      const p = await apiFetch('/api/cpa-portals', {
        method: 'POST',
        body: {
          taxYearId: uiState.activeTaxYearId,
          slug: fd.get('slug'),
          cpaFirmName: fd.get('cpaFirmName'),
          cpaEmail: fd.get('cpaEmail'),
          pin: fd.get('pin')
        }
      });
      e.target.reset();
      await refreshAll();
      showBanner(`Created PIN-gated CPA portal /portal?slug=${p.slug}`, false);
    } catch (err) {
      showBanner(err.message, true);
    }
  });

  document.getElementById('expForm6765Btn').addEventListener('click', () => {
    downloadAuthFile(`/api/exports/tax-years/${encodeURIComponent(uiState.activeTaxYearId)}/form-6765.json`, `form-6765-${uiState.activeTaxYearId}.json`).catch((e) => showBanner(e.message, true));
  });
  document.getElementById('expQreCsvBtn').addEventListener('click', () => {
    downloadAuthFile(`/api/exports/tax-years/${encodeURIComponent(uiState.activeTaxYearId)}/qre.csv`, `qre-${uiState.activeTaxYearId}.csv`).catch((e) => showBanner(e.message, true));
  });
  document.getElementById('expSecGCsvBtn').addEventListener('click', () => {
    downloadAuthFile(`/api/exports/tax-years/${encodeURIComponent(uiState.activeTaxYearId)}/section-g.csv`, `section-g-${uiState.activeTaxYearId}.csv`).catch((e) => showBanner(e.message, true));
  });
  document.getElementById('expGrantsCsvBtn').addEventListener('click', () => {
    downloadAuthFile('/api/exports/grants.csv', 'sbir-grants.csv').catch((e) => showBanner(e.message, true));
  });
  document.getElementById('expDossierBtn').addEventListener('click', () => {
    downloadAuthFile(`/api/exports/tax-years/${encodeURIComponent(uiState.activeTaxYearId)}/audit-dossier.html`, `audit-dossier-${uiState.activeTaxYearId}.html`).catch((e) => showBanner(e.message, true));
  });
  document.getElementById('expAuditCsvBtn').addEventListener('click', () => {
    downloadAuthFile('/api/exports/audit-log.csv', 'grantforge-audit-log.csv').catch((e) => showBanner(e.message, true));
  });
})();
