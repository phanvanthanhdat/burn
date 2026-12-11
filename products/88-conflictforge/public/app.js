'use strict';

(function () {
  const roleSelect = document.getElementById('role-select');
  const kpiGrid = document.getElementById('kpi-grid');
  const overviewOut = document.getElementById('overview-output');
  const formsdOut = document.getElementById('formsd-output');
  const govOut = document.getElementById('governance-output');

  let auditFreezeActive = false;

  function apiKey() {
    return roleSelect ? roleSelect.value : 'cf_admin_key';
  }

  async function apiFetch(url, opts = {}) {
    const headers = Object.assign({ 'X-Api-Key': apiKey() }, opts.headers || {});
    if (opts.body && typeof opts.body !== 'string') {
      headers['Content-Type'] = 'application/json';
      opts.body = JSON.stringify(opts.body);
    }
    const res = await fetch(url, Object.assign({}, opts, { headers }));
    const ct = res.headers.get('content-type') || '';
    const data = ct.includes('application/json') ? await res.json() : await res.text();
    if (!res.ok) {
      throw new Error((data && data.error) || `HTTP ${res.status}`);
    }
    return data;
  }

  function clearEl(el) {
    while (el.firstChild) el.removeChild(el.firstChild);
  }

  function makeCell(text, badgeClass) {
    const td = document.createElement('td');
    if (badgeClass) {
      const span = document.createElement('span');
      span.className = `badge ${badgeClass}`;
      span.textContent = String(text ?? '');
      td.appendChild(span);
    } else {
      td.textContent = String(text ?? '');
    }
    return td;
  }

  function renderKpis(kpis) {
    clearEl(kpiGrid);
    const items = [
      ['OECD 5-Step Readiness', `${kpis.oecdReadinessPct}%`],
      ['Products Passing Gate', `${kpis.productsPassingGate} / ${kpis.productsTotal}`],
      ['RMAP Conformant Smelters', `${kpis.rmapConformantSmelters} / ${kpis.smeltersTotal}`],
      ['UFLPA Flagged Smelters', kpis.uflpaFlaggedSmelters],
      ['Certified Declarations', `${kpis.declarationsCertified} / ${kpis.declarationsTotal}`],
      ['Open 90d CAPs', kpis.openCaps],
    ];
    for (const [label, val] of items) {
      const card = document.createElement('div');
      card.className = 'kpi-card';
      const l = document.createElement('div');
      l.className = 'kpi-label';
      l.textContent = label;
      const v = document.createElement('div');
      v.className = 'kpi-val';
      v.textContent = String(val);
      card.appendChild(l);
      card.appendChild(v);
      kpiGrid.appendChild(card);
    }
  }

  async function refreshAll() {
    try {
      const [overview, prods, smelters, decls, caps, fsd, vault, audit] = await Promise.all([
        apiFetch('/api/overview?year=2026'),
        apiFetch('/api/products?year=2026'),
        apiFetch('/api/smelters'),
        apiFetch('/api/declarations'),
        apiFetch('/api/caps'),
        apiFetch('/api/form-sd?year=2026'),
        apiFetch('/api/vault'),
        apiFetch('/api/audit'),
      ]);

      auditFreezeActive = Boolean(overview.auditFreeze && overview.auditFreeze.active);
      renderKpis(overview.kpis);
      overviewOut.textContent = JSON.stringify(
        {
          actor: overview.actor,
          auditFreeze: overview.auditFreeze,
          oecdSteps: overview.scorecard.steps,
        },
        null,
        2
      );

      const prodBody = document.querySelector('#tbl-products tbody');
      clearEl(prodBody);
      for (const p of prods.products || []) {
        const c = p.compliance || { gateStatus: 'UNKNOWN', rollup: {} };
        const tr = document.createElement('tr');
        tr.appendChild(makeCell(p.sku));
        tr.appendChild(makeCell(p.name));
        tr.appendChild(makeCell(p.regionCode));
        tr.appendChild(makeCell(c.gateStatus, c.gateStatus === 'PASS' ? 'badge-ok' : 'badge-danger'));
        tr.appendChild(makeCell(c.rollup.secDetermination));
        tr.appendChild(makeCell(`${c.rollup.coverageBps || 0} bps`));
        tr.appendChild(makeCell(`${c.rollup.rmapConformantBps || 0} bps`));
        prodBody.appendChild(tr);
      }

      const smBody = document.querySelector('#tbl-smelters tbody');
      clearEl(smBody);
      for (const s of smelters.smelters || []) {
        const tr = document.createElement('tr');
        tr.appendChild(makeCell(s.cid));
        tr.appendChild(makeCell(s.name));
        tr.appendChild(makeCell(s.mineral));
        tr.appendChild(makeCell(s.countryCode));
        const bCls =
          s.rmapStatus === 'RMAP_CONFORMANT'
            ? 'badge-ok'
            : s.rmapStatus === 'RMAP_ACTIVE'
              ? 'badge-warn'
              : 'badge-danger';
        tr.appendChild(makeCell(s.rmapStatus, bCls));
        tr.appendChild(makeCell(s.status));
        const actTd = document.createElement('td');
        if (s.status !== 'VERIFIED') {
          const btn = document.createElement('button');
          btn.type = 'button';
          btn.className = 'secondary';
          btn.textContent = 'Certify CFSM1';
          btn.addEventListener('click', async () => {
            try {
              await apiFetch(`/api/smelters/${encodeURIComponent(s.id)}/certify`, { method: 'POST', body: {} });
              await refreshAll();
            } catch (err) {
              overviewOut.textContent = `Certify smelter error: ${err.message}`;
            }
          });
          actTd.appendChild(btn);
        } else {
          actTd.textContent = 'Sealed';
        }
        tr.appendChild(actTd);
        smBody.appendChild(tr);
      }

      const declBody = document.querySelector('#tbl-declarations tbody');
      clearEl(declBody);
      for (const d of decls.declarations || []) {
        const tr = document.createElement('tr');
        tr.appendChild(makeCell(d.supplierCode));
        tr.appendChild(makeCell(d.reportingYear));
        tr.appendChild(makeCell(`${d.templateType} ${d.templateVersion}`));
        tr.appendChild(makeCell((d.smelterCids || []).length));
        tr.appendChild(makeCell(d.drcCoveredCountrySourcing ? 'YES' : 'NO'));
        tr.appendChild(makeCell(d.uflpaRiskDetected ? 'HIT' : 'CLEAR', d.uflpaRiskDetected ? 'badge-danger' : 'badge-ok'));
        tr.appendChild(makeCell(d.status, d.status === 'CERTIFIED' ? 'badge-ok' : 'badge-warn'));
        const actTd = document.createElement('td');
        if (d.status !== 'CERTIFIED') {
          const btn = document.createElement('button');
          btn.type = 'button';
          btn.className = 'secondary';
          btn.textContent = 'Certify CFCM1';
          btn.addEventListener('click', async () => {
            try {
              await apiFetch(`/api/declarations/${encodeURIComponent(d.id)}/certify`, { method: 'POST', body: {} });
              await refreshAll();
            } catch (err) {
              overviewOut.textContent = `Certify declaration error: ${err.message}`;
            }
          });
          actTd.appendChild(btn);
        } else {
          actTd.textContent = 'Certified';
        }
        tr.appendChild(actTd);
        declBody.appendChild(tr);
      }

      const capBody = document.querySelector('#tbl-caps tbody');
      clearEl(capBody);
      for (const c of caps.caps || []) {
        const tr = document.createElement('tr');
        tr.appendChild(makeCell(c.id));
        tr.appendChild(makeCell(c.supplierCode));
        tr.appendChild(makeCell(c.smelterCid));
        tr.appendChild(makeCell(c.dueDate));
        tr.appendChild(makeCell(c.status, c.status === 'VERIFIED_CLOSED' ? 'badge-ok' : 'badge-warn'));
        capBody.appendChild(tr);
      }

      const filBody = document.querySelector('#tbl-filings tbody');
      clearEl(filBody);
      for (const f of fsd.filings || []) {
        const tr = document.createElement('tr');
        tr.appendChild(makeCell(f.reportingYear));
        tr.appendChild(makeCell(f.issuerName));
        tr.appendChild(makeCell(f.cik));
        tr.appendChild(makeCell(f.productsPassing));
        tr.appendChild(makeCell(f.productsBlocked));
        tr.appendChild(makeCell(f.status, f.status === 'CERTIFIED_LOCKED' ? 'badge-ok' : 'badge-warn'));
        filBody.appendChild(tr);
      }

      const vBody = document.querySelector('#tbl-vault tbody');
      clearEl(vBody);
      for (const doc of vault.documents || []) {
        const tr = document.createElement('tr');
        tr.appendChild(makeCell(doc.id));
        tr.appendChild(makeCell(doc.title));
        tr.appendChild(makeCell(doc.docType));
        tr.appendChild(makeCell(doc.regionCode));
        tr.appendChild(makeCell(doc.legalHold ? 'LOCKED' : 'NONE', doc.legalHold ? 'badge-warn' : 'badge-ok'));
        tr.appendChild(makeCell(doc.shredded ? 'SHREDDED' : 'ACTIVE'));
        vBody.appendChild(tr);
      }

      govOut.textContent = JSON.stringify(
        {
          auditChainVerification: audit.verification,
          recentAuditCount: (audit.entries || []).length,
          vaultActiveKekId: vault.activeKekId,
        },
        null,
        2
      );
    } catch (err) {
      overviewOut.textContent = `Studio refresh error: ${err.message}`;
    }
  }

  // Navigation switching
  for (const btn of document.querySelectorAll('.nav-btn[data-view]')) {
    btn.addEventListener('click', () => {
      for (const b of document.querySelectorAll('.nav-btn[data-view]')) b.classList.remove('active');
      for (const v of document.querySelectorAll('.view')) v.classList.remove('active');
      btn.classList.add('active');
      const target = document.getElementById(btn.dataset.view);
      if (target) target.classList.add('active');
    });
  }

  document.getElementById('btn-refresh').addEventListener('click', refreshAll);
  roleSelect.addEventListener('change', refreshAll);

  document.getElementById('btn-run-radar').addEventListener('click', async () => {
    try {
      const res = await apiFetch('/api/radar/sweep', { method: 'POST', body: { reportingYear: 2026 } });
      overviewOut.textContent = JSON.stringify(res, null, 2);
    } catch (err) {
      overviewOut.textContent = `Radar error: ${err.message}`;
    }
  });

  document.getElementById('btn-toggle-freeze').addEventListener('click', async () => {
    try {
      const res = await apiFetch('/api/governance/audit-freeze', {
        method: 'POST',
        body: { active: !auditFreezeActive, reason: 'Executive studio toggle' },
      });
      overviewOut.textContent = JSON.stringify(res, null, 2);
      await refreshAll();
    } catch (err) {
      overviewOut.textContent = `Audit freeze error: ${err.message}`;
    }
  });

  document.getElementById('form-product').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      await apiFetch('/api/products', {
        method: 'POST',
        body: {
          sku: document.getElementById('prod-sku').value,
          name: document.getElementById('prod-name').value,
          regionCode: document.getElementById('prod-region').value,
          uflpaSector: document.getElementById('prod-uflpa').value,
        },
      });
      ev.target.reset();
      await refreshAll();
    } catch (err) {
      overviewOut.textContent = `Register product error: ${err.message}`;
    }
  });

  document.getElementById('form-smelter').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    try {
      await apiFetch('/api/smelters', {
        method: 'POST',
        body: {
          cid: document.getElementById('sm-cid').value,
          name: document.getElementById('sm-name').value,
          mineral: document.getElementById('sm-mineral').value,
          countryCode: document.getElementById('sm-country').value,
          rmapStatus: document.getElementById('sm-status').value,
        },
      });
      ev.target.reset();
      await refreshAll();
    } catch (err) {
      overviewOut.textContent = `Register smelter error: ${err.message}`;
    }
  });

  document.getElementById('btn-check-gate').addEventListener('click', async () => {
    const sku = document.getElementById('gate-sku').value;
    try {
      const res = await apiFetch(`/api/gate/release?productSku=${encodeURIComponent(sku)}&year=2026`);
      formsdOut.textContent = JSON.stringify(res, null, 2);
    } catch (err) {
      formsdOut.textContent = `Gate check error: ${err.message}`;
    }
  });

  document.getElementById('btn-load-dossier').addEventListener('click', async () => {
    try {
      const text = await apiFetch('/api/reports/form-sd-dossier?year=2026');
      formsdOut.textContent = text;
    } catch (err) {
      formsdOut.textContent = `Dossier error: ${err.message}`;
    }
  });

  document.getElementById('btn-rotate-kek').addEventListener('click', async () => {
    try {
      const res = await apiFetch('/api/vault/rotate-kek', { method: 'POST', body: {} });
      govOut.textContent = JSON.stringify(res, null, 2);
      await refreshAll();
    } catch (err) {
      govOut.textContent = `KEK rotate error: ${err.message}`;
    }
  });

  document.getElementById('btn-rotate-jwks').addEventListener('click', async () => {
    try {
      const res = await apiFetch('/api/keys/rotate', { method: 'POST', body: {} });
      govOut.textContent = JSON.stringify(res, null, 2);
    } catch (err) {
      govOut.textContent = `JWKS rotate error: ${err.message}`;
    }
  });

  document.getElementById('btn-export-smelters').addEventListener('click', async () => {
    try {
      const csv = await apiFetch('/api/exports/smelters.csv');
      govOut.textContent = csv;
    } catch (err) {
      govOut.textContent = `Export error: ${err.message}`;
    }
  });

  document.getElementById('btn-export-bom').addEventListener('click', async () => {
    try {
      const csv = await apiFetch('/api/exports/bom-rollup.csv?year=2026');
      govOut.textContent = csv;
    } catch (err) {
      govOut.textContent = `Export error: ${err.message}`;
    }
  });

  refreshAll();
})();
