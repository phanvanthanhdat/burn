'use strict';

(function () {
  const state = {
    apiKey: '',
    overview: null,
    programs: [],
    researchers: [],
    reports: [],
    budgets: [],
    payouts: [],
    disclosures: [],
    waivers: [],
    vault: [],
    portals: [],
    alerts: [],
    audit: null
  };

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function clearNode(node) {
    while (node && node.firstChild) node.removeChild(node.firstChild);
  }

  function fmtCents(cents) {
    return `$${(Number(cents || 0) / 100).toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;
  }

  function showStatus(msg) {
    const banner = document.getElementById('statusBanner');
    banner.textContent = msg;
    banner.classList.remove('hidden');
  }

  async function api(method, path, body, rawText = false) {
    const headers = {};
    if (state.apiKey) headers.Authorization = `Bearer ${state.apiKey}`;
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    const res = await fetch(path, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined
    });
    if (rawText) {
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      return res.text();
    }
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    return data;
  }

  function renderKpis() {
    const wrap = document.getElementById('overviewKpis');
    clearNode(wrap);
    if (!state.overview) return;
    const ov = state.overview;
    const items = [
      { label: 'VDP Compliance Gate', val: `${ov.gate.status} (${ov.gate.complianceScore}/100)` },
      { label: 'Active Programs', val: String(ov.counts.programs) },
      { label: 'Vulnerability Reports', val: String(ov.counts.reports) },
      { label: 'Remaining Bounty Pool', val: fmtCents(ov.budgets.totalRemainingCents) }
    ];
    for (const item of items) {
      const card = el('div', 'card');
      card.appendChild(el('div', 'kpi-label', item.label));
      card.appendChild(el('div', 'kpi-value', item.val));
      wrap.appendChild(card);
    }
    document.getElementById('orgTitle').textContent = `${ov.workspace.organizationName} — BountyForge Studio`;
    document.getElementById('cryptoMeta').textContent = `Ed25519 Kid: ${ov.activeSigningKid} | Vault KEK: ${ov.activeKekId} | Freeze: ${ov.workspace.globalFreeze ? 'ACTIVE' : 'OFF'}`;
    document.getElementById('gateResultPre').textContent = JSON.stringify(ov.gate, null, 2);
  }

  function renderRadarAlerts() {
    const tbody = document.getElementById('radarAlertsBody');
    clearNode(tbody);
    if (state.alerts.length === 0) {
      const tr = el('tr');
      const td = el('td', '', 'No active SLA or embargo alerts.');
      td.colSpan = 5;
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }
    for (const a of state.alerts) {
      const tr = el('tr');
      const sevTd = el('td');
      sevTd.appendChild(el('span', `badge ${a.severity === 'critical' ? 'badge-danger' : 'badge-warn'}`, a.severity));
      tr.appendChild(sevTd);
      tr.appendChild(el('td', '', a.category));
      tr.appendChild(el('td', '', a.resourceId));
      tr.appendChild(el('td', '', a.message));
      tr.appendChild(el('td', '', a.createdAt));
      tbody.appendChild(tr);
    }
  }

  function renderPrograms() {
    const tbody = document.getElementById('programsTableBody');
    clearNode(tbody);
    const progSelect = document.getElementById('repProgramId');
    clearNode(progSelect);
    for (const p of state.programs) {
      const tr = el('tr');
      tr.appendChild(el('td', '', p.id));
      tr.appendChild(el('td', '', p.name));
      tr.appendChild(el('td', '', p.type));
      tr.appendChild(el('td', '', p.safeHarbor && p.safeHarbor.enabled ? p.safeHarbor.standard : 'disabled'));
      tr.appendChild(el('td', '', String((p.scopeAssets || []).length)));
      tr.appendChild(el('td', '', fmtCents(p.payoutMatrix.critical.maxCents)));
      tbody.appendChild(tr);

      const opt = el('option', '', `${p.name} (${p.id})`);
      opt.value = p.id;
      progSelect.appendChild(opt);
    }
  }

  function renderReports() {
    const tbody = document.getElementById('reportsTableBody');
    clearNode(tbody);
    const payRepSelect = document.getElementById('payReportId');
    clearNode(payRepSelect);
    const resSelect = document.getElementById('repResearcherId');
    clearNode(resSelect);

    for (const r of state.researchers) {
      const opt = el('option', '', `${r.handle} (${r.displayName})`);
      opt.value = r.id;
      resSelect.appendChild(opt);
    }

    for (const r of state.reports) {
      const tr = el('tr');
      tr.appendChild(el('td', '', r.id));
      tr.appendChild(el('td', '', r.title));
      tr.appendChild(el('td', '', r.researcherHandle));
      const scopeTd = el('td');
      scopeTd.appendChild(el('span', `badge ${r.scopeEvaluation && r.scopeEvaluation.inScope ? 'badge-ok' : 'badge-danger'}`, r.scopeEvaluation && r.scopeEvaluation.inScope ? 'IN SCOPE' : 'OUT OF SCOPE'));
      tr.appendChild(scopeTd);
      tr.appendChild(el('td', '', r.cvss ? `${r.severity} (${r.cvss.baseScore})` : (r.severity || 'pending')));
      tr.appendChild(el('td', '', r.status));

      const actTd = el('td');
      if (r.status === 'new') {
        const btn = el('button', 'btn btn-sm', 'Triage High');
        btn.type = 'button';
        btn.addEventListener('click', async () => {
          try {
            await api('POST', `/api/v1/reports/${encodeURIComponent(r.id)}/triage`, {
              status: 'triaged',
              cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:L/A:N'
            });
            showStatus(`Triaged report ${r.id}`);
            await loadAll();
          } catch (err) {
            showStatus(`Error: ${err.message}`);
          }
        });
        actTd.appendChild(btn);
      } else if (r.status === 'triaged' || r.status === 'remediating') {
        const btn = el('button', 'btn btn-sm btn-secondary', 'Resolve Fix');
        btn.type = 'button';
        btn.addEventListener('click', async () => {
          try {
            await api('POST', `/api/v1/reports/${encodeURIComponent(r.id)}/resolve`, {
              fixCommitSha: 'verified-patch-sha',
              fixedVersion: 'v4.13.0'
            });
            showStatus(`Resolved report ${r.id} & issued BFVD1`);
            await loadAll();
          } catch (err) {
            showStatus(`Error: ${err.message}`);
          }
        });
        actTd.appendChild(btn);
      } else {
        actTd.textContent = r.cveId || '-';
      }
      tr.appendChild(actTd);
      tbody.appendChild(tr);

      const opt = el('option', '', `${r.id} — ${r.title.slice(0, 48)}`);
      opt.value = r.id;
      payRepSelect.appendChild(opt);
    }
  }

  function renderBudgetsAndPayouts() {
    const bBody = document.getElementById('budgetsTableBody');
    clearNode(bBody);
    const poolSelect = document.getElementById('payPoolId');
    clearNode(poolSelect);
    for (const b of state.budgets) {
      const tr = el('tr');
      tr.appendChild(el('td', '', b.name));
      tr.appendChild(el('td', '', b.fiscalPeriod));
      tr.appendChild(el('td', '', fmtCents(b.allocatedCents)));
      tr.appendChild(el('td', '', fmtCents(b.encumberedCents)));
      tr.appendChild(el('td', '', fmtCents(b.paidCents)));
      tr.appendChild(el('td', '', fmtCents(b.remainingCents)));
      bBody.appendChild(tr);

      const opt = el('option', '', `${b.name} (${fmtCents(b.remainingCents)} left)`);
      opt.value = b.id;
      poolSelect.appendChild(opt);
    }

    const pBody = document.getElementById('payoutsTableBody');
    clearNode(pBody);
    for (const p of state.payouts) {
      const tr = el('tr');
      tr.appendChild(el('td', '', p.id));
      tr.appendChild(el('td', '', p.reportId));
      tr.appendChild(el('td', '', p.researcherHandle));
      tr.appendChild(el('td', '', fmtCents(p.amountCents)));
      tr.appendChild(el('td', '', p.status));
      tr.appendChild(el('td', '', p.proposedBy));
      tr.appendChild(el('td', '', p.certId || '-'));
      const actTd = el('td');
      if (p.status === 'pending_approval') {
        const btn = el('button', 'btn btn-sm', 'Approve & Settle');
        btn.type = 'button';
        btn.addEventListener('click', async () => {
          try {
            await api('POST', `/api/v1/payouts/${encodeURIComponent(p.id)}/approve`, {});
            showStatus(`Settled payout ${p.id} & issued BFPT1`);
            await loadAll();
          } catch (err) {
            showStatus(`SoD/Tax Guard: ${err.message}`);
          }
        });
        actTd.appendChild(btn);
      } else {
        actTd.textContent = p.approvedBy || '-';
      }
      tr.appendChild(actTd);
      pBody.appendChild(tr);
    }
  }

  function renderDisclosuresAndHof(hofList) {
    const dBody = document.getElementById('disclosuresTableBody');
    clearNode(dBody);
    for (const d of state.disclosures) {
      const tr = el('tr');
      tr.appendChild(el('td', '', d.advisoryId));
      tr.appendChild(el('td', '', d.cveId || '-'));
      tr.appendChild(el('td', '', d.severity || '-'));
      tr.appendChild(el('td', '', d.creditedResearcher));
      tr.appendChild(el('td', '', d.fixedVersion || '-'));
      dBody.appendChild(tr);
    }

    const hBody = document.getElementById('hofTableBody');
    clearNode(hBody);
    (hofList || []).forEach((h, idx) => {
      const tr = el('tr');
      tr.appendChild(el('td', '', `#${idx + 1}`));
      tr.appendChild(el('td', '', h.handle));
      tr.appendChild(el('td', '', h.displayName));
      tr.appendChild(el('td', '', String(h.validReportsCount)));
      tr.appendChild(el('td', '', `${h.reputationPoints} pts`));
      hBody.appendChild(tr);
    });
  }

  function renderVaultAndWaivers() {
    const vBody = document.getElementById('vaultTableBody');
    clearNode(vBody);
    for (const d of state.vault) {
      const tr = el('tr');
      tr.appendChild(el('td', '', d.id));
      tr.appendChild(el('td', '', d.title));
      tr.appendChild(el('td', '', d.docType));
      tr.appendChild(el('td', '', d.kekId));
      tr.appendChild(el('td', '', d.legalHold ? 'LOCKED' : 'No'));
      tr.appendChild(el('td', '', d.shredded ? 'SHREDDED' : 'ENCRYPTED'));
      vBody.appendChild(tr);
    }

    const wBody = document.getElementById('waiversTableBody');
    clearNode(wBody);
    for (const w of state.waivers) {
      const tr = el('tr');
      tr.appendChild(el('td', '', w.id));
      tr.appendChild(el('td', '', w.reportId));
      tr.appendChild(el('td', '', w.waiverType));
      tr.appendChild(el('td', '', w.status));
      tr.appendChild(el('td', '', w.requestedBy));
      tr.appendChild(el('td', '', w.certId || '-'));
      wBody.appendChild(tr);
    }
  }

  function renderGovernance(jwks) {
    document.getElementById('jwksPre').textContent = JSON.stringify(jwks, null, 2);
    const pBody = document.getElementById('portalsTableBody');
    clearNode(pBody);
    for (const p of state.portals) {
      const tr = el('tr');
      tr.appendChild(el('td', '', p.slug));
      tr.appendChild(el('td', '', p.researcherHandle));
      tr.appendChild(el('td', '', p.active ? 'ACTIVE' : 'REVOKED'));
      const linkTd = el('td');
      const a = el('a', '', p.portalPath);
      a.href = p.portalPath;
      a.target = '_blank';
      a.rel = 'noopener noreferrer';
      linkTd.appendChild(a);
      tr.appendChild(linkTd);
      const actTd = el('td');
      if (p.active) {
        const btn = el('button', 'btn btn-sm btn-danger', 'Revoke');
        btn.type = 'button';
        btn.addEventListener('click', async () => {
          await api('POST', `/api/v1/portals/${encodeURIComponent(p.id)}/revoke`, {});
          showStatus(`Revoked portal ${p.slug}`);
          await loadAll();
        });
        actTd.appendChild(btn);
      } else {
        actTd.textContent = '-';
      }
      tr.appendChild(actTd);
      pBody.appendChild(tr);
    }

    if (state.audit) {
      const v = state.audit.verification;
      document.getElementById('auditChainStatus').textContent = `Audit Chain: ${v.valid ? 'VERIFIED' : 'BROKEN'} (${v.totalEntries} entries | Head: ${String(v.headHash || '').slice(0, 16)}...)`;
      const aBody = document.getElementById('auditTableBody');
      clearNode(aBody);
      for (const e of state.audit.entries.slice(-25).reverse()) {
        const tr = el('tr');
        tr.appendChild(el('td', '', String(e.seq)));
        tr.appendChild(el('td', '', e.action));
        tr.appendChild(el('td', '', e.actorEmail));
        tr.appendChild(el('td', '', `${e.resourceType}:${e.resourceId}`));
        tr.appendChild(el('td', '', String(e.entryHash).slice(0, 16)));
        aBody.appendChild(tr);
      }
    }
  }

  async function loadAll() {
    const [ov, progs, ress, reps, buds, pays, discs, wavs, vlt, prts, rad, aud, jwks, hof, secTxt] = await Promise.all([
      api('GET', '/api/v1/overview'),
      api('GET', '/api/v1/programs'),
      api('GET', '/api/v1/researchers'),
      api('GET', '/api/v1/reports'),
      api('GET', '/api/v1/budgets'),
      api('GET', '/api/v1/payouts'),
      api('GET', '/api/v1/disclosures'),
      api('GET', '/api/v1/waivers'),
      api('GET', '/api/v1/vault'),
      api('GET', '/api/v1/portals'),
      api('GET', '/api/v1/radar/alerts'),
      api('GET', '/api/v1/audit'),
      api('GET', '/.well-known/jwks.json'),
      api('GET', '/api/v1/public/hall-of-fame'),
      api('GET', '/.well-known/security.txt', undefined, true)
    ]);
    state.overview = ov;
    state.programs = progs.programs;
    state.researchers = ress.researchers;
    state.reports = reps.reports;
    state.budgets = buds.budgets;
    state.payouts = pays.payouts;
    state.disclosures = discs.disclosures;
    state.waivers = wavs.waivers;
    state.vault = vlt.documents;
    state.portals = prts.portals;
    state.alerts = rad.alerts;
    state.audit = aud;

    renderKpis();
    renderRadarAlerts();
    renderPrograms();
    document.getElementById('securityTxtPre').textContent = secTxt;
    renderReports();
    renderBudgetsAndPayouts();
    renderDisclosuresAndHof(hof.researchers);
    renderVaultAndWaivers();
    renderGovernance(jwks);
  }

  async function downloadWithAuth(route, filename) {
    const text = await api('GET', route, undefined, true);
    const blob = new Blob([text], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  function wireEvents() {
    document.querySelectorAll('.nav-btn').forEach((btn) => {
      btn.addEventListener('click', () => {
        document.querySelectorAll('.nav-btn').forEach((b) => b.classList.remove('active'));
        document.querySelectorAll('.view-panel').forEach((v) => v.classList.remove('active'));
        btn.classList.add('active');
        const target = document.getElementById(`view-${btn.dataset.view}`);
        if (target) target.classList.add('active');
      });
    });

    document.getElementById('connectBtn').addEventListener('click', async () => {
      state.apiKey = document.getElementById('apiKeyInput').value.trim();
      try {
        await loadAll();
        showStatus('Connected to BountyForge Command Studio.');
      } catch (err) {
        showStatus(`Auth failed: ${err.message}`);
      }
    });

    document.getElementById('refreshBtn').addEventListener('click', () => loadAll().catch((e) => showStatus(e.message)));

    document.getElementById('certifyGateBtn').addEventListener('click', async () => {
      const gate = await api('GET', '/api/v1/governance/vdp-gate?certify=true');
      document.getElementById('gateResultPre').textContent = JSON.stringify(gate, null, 2);
      showStatus(`Certified VDP Posture: ${gate.status} (${gate.certificate.certId})`);
      await loadAll();
    });

    document.getElementById('runRadarBtn').addEventListener('click', async () => {
      const res = await api('POST', '/api/v1/radar/sweep', {});
      showStatus(`Radar sweep completed: ${res.newAlertsCount} new alert(s).`);
      await loadAll();
    });

    document.getElementById('exportReportsCsvBtn').addEventListener('click', () => downloadWithAuth('/api/v1/exports/reports.csv', 'bountyforge-reports.csv'));
    document.getElementById('exportPayoutsCsvBtn').addEventListener('click', () => downloadWithAuth('/api/v1/exports/payouts.csv', 'bountyforge-payouts.csv'));
    document.getElementById('exportPackHtmlBtn').addEventListener('click', () => downloadWithAuth('/api/v1/exports/executive-pack.html', 'bountyforge-audit-pack.html'));

    document.getElementById('createProgramForm').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      try {
        await api('POST', '/api/v1/programs', {
          name: document.getElementById('progName').value.trim(),
          type: document.getElementById('progType').value,
          scopeAssets: [{ identifier: document.getElementById('progScope').value.trim(), assetType: 'wildcard', inScope: true, bountyEligible: true }],
          securityTxt: { contact: document.getElementById('progContact').value.trim() }
        });
        showStatus('Created VDP / Bug Bounty program.');
        ev.target.reset();
        await loadAll();
      } catch (err) {
        showStatus(`Error: ${err.message}`);
      }
    });

    document.getElementById('cvssCalcForm').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      try {
        const res = await api('POST', '/api/v1/cvss/calculate', { vector: document.getElementById('cvssVectorInput').value.trim() });
        document.getElementById('cvssCalcOutput').textContent = JSON.stringify(res, null, 2);
      } catch (err) {
        document.getElementById('cvssCalcOutput').textContent = `Error: ${err.message}`;
      }
    });

    document.getElementById('submitReportForm').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      try {
        const res = await api('POST', '/api/v1/reports', {
          programId: document.getElementById('repProgramId').value,
          researcherId: document.getElementById('repResearcherId').value,
          title: document.getElementById('repTitle').value.trim(),
          targetAsset: document.getElementById('repTargetAsset').value.trim(),
          cweId: document.getElementById('repCwe').value.trim(),
          proofOfConcept: document.getElementById('repPoc').value
        });
        showStatus(`Submitted report ${res.report.id}${res.safeHarborCertificate ? ` | Safe Harbor ${res.safeHarborCertificate.certId}` : ''}`);
        ev.target.reset();
        await loadAll();
      } catch (err) {
        showStatus(`Error: ${err.message}`);
      }
    });

    document.getElementById('proposePayoutForm').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      try {
        const res = await api('POST', '/api/v1/payouts', {
          reportId: document.getElementById('payReportId').value,
          budgetPoolId: document.getElementById('payPoolId').value,
          amountCents: Number(document.getElementById('payAmountCents').value),
          rationale: document.getElementById('payRationale').value.trim()
        });
        showStatus(`Proposed payout ${res.payout.id} (${fmtCents(res.payout.amountCents)})`);
        await loadAll();
      } catch (err) {
        showStatus(`Payout Guard: ${err.message}`);
      }
    });

    document.getElementById('rotateKekBtn').addEventListener('click', async () => {
      const res = await api('POST', '/api/v1/vault/rotate-kek', {});
      showStatus(`Vault KEK rotated to ${res.activeKekId} (${res.rewrappedDocuments} docs re-wrapped).`);
      await loadAll();
    });

    document.getElementById('rotateSigningKeyBtn').addEventListener('click', async () => {
      const res = await api('POST', '/api/v1/governance/rotate-signing-key', {});
      showStatus(`Ed25519 Signing Key rotated to ${res.activeKid} (${res.jwksCount} keys active in JWKS).`);
      await loadAll();
    });

    document.getElementById('toggleFreezeBtn').addEventListener('click', async () => {
      const next = !(state.overview && state.overview.workspace.globalFreeze);
      await api('POST', '/api/v1/governance/freeze', { enabled: next, reason: next ? 'Emergency VDP Governance Freeze' : '' });
      showStatus(`Global VDP Freeze ${next ? 'ENABLED' : 'RELEASED'}.`);
      await loadAll();
    });
  }

  async function init() {
    wireEvents();
    try {
      const res = await fetch('/api/v1/demo-bootstrap');
      if (res.ok) {
        const demo = await res.json();
        state.apiKey = demo.adminKey;
        document.getElementById('apiKeyInput').value = demo.adminKey;
        await loadAll();
      }
    } catch {
      // manual API key entry
    }
  }

  init();
})();
