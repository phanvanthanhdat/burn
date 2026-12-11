'use strict';

(function () {
  const roleSelect = document.getElementById('roleKeySelect');
  const statusBanner = document.getElementById('statusBanner');
  let freezeActive = false;

  function apiKey() {
    return roleSelect ? roleSelect.value : 'rf_admin_demo_key_2026';
  }

  function showStatus(msg, isError) {
    if (!statusBanner) return;
    statusBanner.textContent = msg;
    statusBanner.classList.remove('hidden', 'error');
    if (isError) statusBanner.classList.add('error');
  }

  function fmtUsd(cents) {
    return '$' + (Number(cents || 0) / 100).toLocaleString('en-US', {
      minimumFractionDigits: 2,
      maximumFractionDigits: 2,
    });
  }

  async function apiFetch(url, options) {
    const opts = Object.assign({ method: 'GET', headers: {} }, options || {});
    opts.headers = Object.assign({ 'X-API-Key': apiKey() }, opts.headers);
    if (opts.body && typeof opts.body !== 'string') {
      opts.headers['Content-Type'] = 'application/json';
      opts.body = JSON.stringify(opts.body);
    }
    const res = await fetch(url, opts);
    const ct = res.headers.get('content-type') || '';
    const data = ct.includes('application/json') ? await res.json() : await res.text();
    if (!res.ok) {
      const errMsg = (data && data.error) ? `${data.code || res.status}: ${data.error}` : `HTTP ${res.status}`;
      throw new Error(errMsg);
    }
    return data;
  }

  function el(tag, text, cls) {
    const node = document.createElement(tag);
    if (text !== undefined && text !== null) node.textContent = String(text);
    if (cls) node.className = cls;
    return node;
  }

  function td(text, cls) {
    const cell = document.createElement('td');
    if (cls) {
      cell.appendChild(el('span', text, cls));
    } else {
      cell.textContent = String(text === undefined || text === null ? '' : text);
    }
    return cell;
  }

  async function loadOverview() {
    const data = await apiFetch('/api/overview');
    freezeActive = Boolean(data.governance && data.governance.auditFreezeActive);
    const grid = document.getElementById('kpiGrid');
    grid.replaceChildren();
    const cards = [
      ['Active Licensors', data.kpis.licensorsCount],
      ['Active IP Agreements', `${data.kpis.activeAgreementsCount} / ${data.kpis.agreementsCount}`],
      ['Gross Royalty Earned', fmtUsd(data.kpis.totalGrossRoyaltyCents)],
      ['Advances Recouped', fmtUsd(data.kpis.totalRecoupedCents)],
      ['Unrecouped Balance', fmtUsd(data.kpis.totalUnrecoupedAdvanceCents)],
      ['Net Payable', fmtUsd(data.kpis.totalNetPayableCents)],
      ['Payout Gate', `${data.gate.decision} (${data.gate.blockerCount} blockers)`],
      ['Audit Chain', data.auditIntegrity.valid ? `VALID (${data.auditIntegrity.count})` : 'BROKEN'],
    ];
    for (const [label, val] of cards) {
      const c = el('div', null, 'kpi-card');
      c.appendChild(el('span', label));
      c.appendChild(el('strong', val));
      grid.appendChild(c);
    }
  }

  async function loadLicensors() {
    const data = await apiFetch('/api/licensors');
    const tbody = document.querySelector('#licensorsTable tbody');
    tbody.replaceChildren();
    for (const lic of data.licensors || []) {
      const tr = document.createElement('tr');
      const wht = lic.whtProfile || {};
      tr.appendChild(td(lic.id));
      tr.appendChild(td(lic.legalName));
      tr.appendChild(td(lic.country));
      tr.appendChild(td(lic.region));
      tr.appendChild(td(wht.formValid ? `${wht.taxFormType} VALID` : `${wht.taxFormType} MISSING`, wht.formValid ? 'badge badge-ok' : 'badge badge-danger'));
      tr.appendChild(td(`${(Number(wht.whtRateBps || 0) / 100).toFixed(2)}%`));
      tr.appendChild(td(lic.payoutMethod));
      tbody.appendChild(tr);
    }
  }

  async function loadAgreements() {
    const data = await apiFetch('/api/agreements');
    const tbody = document.querySelector('#agreementsTable tbody');
    tbody.replaceChildren();
    for (const a of data.agreements || []) {
      const tr = document.createElement('tr');
      tr.appendChild(td(a.id));
      tr.appendChild(td(a.title));
      tr.appendChild(td(a.ipType));
      tr.appendChild(td(`${a.tierMode} / ${a.calculationBasis}`));
      tr.appendChild(td(`${fmtUsd(a.advanceCents)} / ${fmtUsd(a.unrecoupedAdvanceCents)}`));
      tr.appendChild(td(fmtUsd(a.minimumGuaranteeCents)));
      tr.appendChild(td(a.status, a.status === 'ACTIVE' ? 'badge badge-ok' : 'badge badge-warn'));
      const act = document.createElement('td');
      if (a.status !== 'ACTIVE') {
        const btn = el('button', 'Certify (RFAG1)', 'secondary');
        btn.type = 'button';
        btn.addEventListener('click', async () => {
          try {
            await apiFetch(`/api/agreements/${encodeURIComponent(a.id)}/certify`, { method: 'POST', body: {} });
            showStatus(`Certified agreement ${a.id} with Ed25519 RFAG1`);
            await refreshAll();
          } catch (e) {
            showStatus(e.message, true);
          }
        });
        act.appendChild(btn);
      } else {
        act.textContent = a.certifiedBy || 'Certified';
      }
      tr.appendChild(act);
      tbody.appendChild(tr);
    }
  }

  async function loadSales() {
    const data = await apiFetch('/api/sales');
    const tbody = document.querySelector('#salesTable tbody');
    tbody.replaceChildren();
    for (const s of data.sales || []) {
      const tr = document.createElement('tr');
      tr.appendChild(td(s.id));
      tr.appendChild(td(s.agreementId));
      tr.appendChild(td(s.period));
      tr.appendChild(td(s.country));
      tr.appendChild(td(s.channel));
      tr.appendChild(td(fmtUsd(s.grossSalesCents)));
      tr.appendChild(td(fmtUsd(s.netReceiptsCents)));
      const flags = (s.complianceFlags || []).join(', ') || 'CLEAN';
      tr.appendChild(td(flags, flags === 'CLEAN' ? 'badge badge-ok' : 'badge badge-danger'));
      tbody.appendChild(tr);
    }
  }

  async function loadStatements() {
    const data = await apiFetch('/api/statements');
    const tbody = document.querySelector('#statementsTable tbody');
    tbody.replaceChildren();
    for (const st of data.statements || []) {
      const tr = document.createElement('tr');
      tr.appendChild(td(st.id));
      tr.appendChild(td(st.agreementId));
      tr.appendChild(td(st.period));
      tr.appendChild(td(fmtUsd(st.grossRoyaltyCents)));
      tr.appendChild(td(fmtUsd(st.totalRecoupedCents)));
      tr.appendChild(td(fmtUsd(st.whtWithheldCents)));
      tr.appendChild(td(fmtUsd(st.netPayableCents)));
      const jeOk = st.journalEntry && st.journalEntry.balanced;
      tr.appendChild(td(jeOk ? 'BALANCED' : 'ERR', jeOk ? 'badge badge-ok' : 'badge badge-danger'));
      tr.appendChild(td(st.status, st.status === 'CERTIFIED' ? 'badge badge-ok' : 'badge badge-warn'));
      const act = document.createElement('td');
      if (st.status !== 'CERTIFIED') {
        const btn = el('button', 'Certify (RFST1)', 'secondary');
        btn.type = 'button';
        btn.addEventListener('click', async () => {
          try {
            await apiFetch(`/api/statements/${encodeURIComponent(st.id)}/certify`, { method: 'POST', body: {} });
            showStatus(`Certified & locked statement ${st.id} (RFST1)`);
            await refreshAll();
          } catch (e) {
            showStatus(e.message, true);
          }
        });
        act.appendChild(btn);
      } else {
        act.textContent = st.certifiedBy || 'Certified';
      }
      tr.appendChild(act);
      tbody.appendChild(tr);
    }
  }

  async function loadVault() {
    const data = await apiFetch('/api/vault');
    const tbody = document.querySelector('#vaultTable tbody');
    tbody.replaceChildren();
    for (const d of data.documents || []) {
      const tr = document.createElement('tr');
      tr.appendChild(td(d.id));
      tr.appendChild(td(d.licensorId));
      tr.appendChild(td(d.docType));
      tr.appendChild(td(d.title));
      tr.appendChild(td(d.legalHold ? 'HELD' : 'RELEASED', d.legalHold ? 'badge badge-warn' : 'badge badge-ok'));
      tr.appendChild(td(d.shredded ? 'SHREDDED' : 'SEALED'));
      const act = document.createElement('td');
      if (!d.shredded) {
        const decBtn = el('button', 'Decrypt', 'secondary');
        decBtn.type = 'button';
        decBtn.addEventListener('click', async () => {
          try {
            const dec = await apiFetch(`/api/vault/${encodeURIComponent(d.id)}/decrypt`);
            document.getElementById('vaultOutput').textContent = JSON.stringify(dec, null, 2);
            showStatus(`Decrypted AES-256-GCM vault doc ${d.id}`);
          } catch (e) {
            showStatus(e.message, true);
          }
        });
        act.appendChild(decBtn);
      }
      tr.appendChild(act);
      tbody.appendChild(tr);
    }
  }

  async function loadGovernance() {
    try {
      const dsp = await apiFetch('/api/disputes');
      const tbody = document.querySelector('#disputesTable tbody');
      tbody.replaceChildren();
      for (const d of dsp.disputes || []) {
        const tr = document.createElement('tr');
        tr.appendChild(td(d.id));
        tr.appendChild(td(d.agreementId));
        tr.appendChild(td(d.category));
        tr.appendChild(td(fmtUsd(d.claimedUnderpaymentCents)));
        tr.appendChild(td(fmtUsd(d.approvedAdjustmentCents)));
        tr.appendChild(td(d.auditFeeShifted ? 'SHIFTED' : 'NO', d.auditFeeShifted ? 'badge badge-danger' : 'badge badge-ok'));
        tr.appendChild(td(d.status, d.status === 'RESOLVED' ? 'badge badge-ok' : 'badge badge-warn'));
        const act = document.createElement('td');
        if (d.status !== 'RESOLVED') {
          const btn = el('button', 'Resolve (RFRT1)', 'secondary');
          btn.type = 'button';
          btn.addEventListener('click', async () => {
            try {
              await apiFetch(`/api/disputes/${encodeURIComponent(d.id)}/resolve`, {
                method: 'POST',
                body: { approvedAdjustmentCents: d.claimedUnderpaymentCents, resolutionNotes: 'Studio certified true-up' },
              });
              showStatus(`Resolved dispute ${d.id} with RFRT1 certificate`);
              await refreshAll();
            } catch (e) {
              showStatus(e.message, true);
            }
          });
          act.appendChild(btn);
        } else {
          act.textContent = d.resolvedBy || 'Resolved';
        }
        tr.appendChild(act);
        tbody.appendChild(tr);
      }
    } catch {
      // role may lack dispute read
    }

    try {
      const aud = await apiFetch('/api/audit?limit=25');
      const tbody = document.querySelector('#auditTable tbody');
      tbody.replaceChildren();
      for (const rec of aud.auditLog || []) {
        const tr = document.createElement('tr');
        tr.appendChild(td(rec.seq));
        tr.appendChild(td(rec.ts));
        tr.appendChild(td(rec.action));
        tr.appendChild(td(rec.actor));
        tr.appendChild(td(rec.targetId || ''));
        tr.appendChild(td(String(rec.hash || '').slice(0, 16) + '...'));
        tbody.appendChild(tr);
      }
    } catch {
      // role may lack audit:read
    }
  }

  async function refreshAll() {
    try {
      await loadOverview();
      await loadLicensors();
      await loadAgreements();
      await loadSales();
      await loadStatements();
      await loadVault();
      await loadGovernance();
    } catch (e) {
      showStatus(e.message, true);
    }
  }

  async function downloadWithAuth(path, filename) {
    try {
      const res = await fetch(path, { headers: { 'X-API-Key': apiKey() } });
      if (!res.ok) throw new Error(`Export failed (${res.status})`);
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      showStatus(`Exported ${filename}`);
    } catch (e) {
      showStatus(e.message, true);
    }
  }

  // Navigation
  document.querySelectorAll('.nav-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('.nav-btn').forEach((b) => b.classList.remove('active'));
      document.querySelectorAll('.view').forEach((v) => v.classList.remove('active'));
      btn.classList.add('active');
      const target = document.getElementById(`view-${btn.dataset.view}`);
      if (target) target.classList.add('active');
    });
  });

  if (roleSelect) roleSelect.addEventListener('change', refreshAll);
  document.getElementById('refreshAllBtn').addEventListener('click', refreshAll);

  document.getElementById('runRadarBtn').addEventListener('click', async () => {
    try {
      const sweep = await apiFetch('/api/radar/sweep', { method: 'POST', body: { force: true } });
      document.getElementById('radarOutput').textContent = JSON.stringify(sweep, null, 2);
      showStatus(`Radar Sweep ${sweep.id} certified with RFPS1`);
      await loadOverview();
    } catch (e) {
      showStatus(e.message, true);
    }
  });

  document.getElementById('exportStatementsBtn').addEventListener('click', () => downloadWithAuth('/api/exports/statements.csv', 'royaltyforge-statements.csv'));
  document.getElementById('exportSalesBtn').addEventListener('click', () => downloadWithAuth('/api/exports/sales.csv', 'royaltyforge-sales.csv'));
  document.getElementById('exportRecoupmentBtn').addEventListener('click', () => downloadWithAuth('/api/exports/recoupment.csv', 'royaltyforge-recoupment.csv'));
  document.getElementById('exportJeBtn').addEventListener('click', () => downloadWithAuth('/api/exports/journal-entries.csv', 'royaltyforge-journal-entries.csv'));
  document.getElementById('openDossierBtn').addEventListener('click', () => downloadWithAuth('/api/exports/dossier.html', 'royaltyforge-audit-dossier.html'));

  document.getElementById('createLicensorForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const fd = new FormData(ev.target);
    try {
      await apiFetch('/api/licensors', {
        method: 'POST',
        body: {
          legalName: fd.get('legalName'),
          email: fd.get('email'),
          country: fd.get('country'),
          entityType: fd.get('entityType'),
          taxTreatyRateBps: Number(fd.get('taxTreatyRateBps')),
          w8BenOnFile: fd.get('w8BenOnFile') === 'on',
          w8BenExpiresAt: '2029-12-31T23:59:59.000Z',
        },
      });
      ev.target.reset();
      showStatus('Licensor created');
      await refreshAll();
    } catch (e) {
      showStatus(e.message, true);
    }
  });

  document.getElementById('createAgreementForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const fd = new FormData(ev.target);
    try {
      const basis = fd.get('calculationBasis');
      const rateBps = Number(fd.get('rateBps'));
      await apiFetch('/api/agreements', {
        method: 'POST',
        body: {
          licensorId: fd.get('licensorId'),
          title: fd.get('title'),
          ipType: fd.get('ipType'),
          calculationBasis: basis,
          tierMode: fd.get('tierMode'),
          tiers: basis === 'PER_UNIT_FIXED' ? [] : [{ minCents: 0, maxCents: null, rateBps }],
          perUnitRateCents: basis === 'PER_UNIT_FIXED' ? rateBps : 0,
          advanceCents: Number(fd.get('advanceCents') || 0),
          minimumGuaranteeCents: Number(fd.get('minimumGuaranteeCents') || 0),
          effectiveFrom: fd.get('effectiveFrom'),
          effectiveTo: fd.get('effectiveTo'),
        },
      });
      ev.target.reset();
      showStatus('Draft IP Agreement created — ready for independent RFAG1 certification');
      await refreshAll();
    } catch (e) {
      showStatus(e.message, true);
    }
  });

  document.getElementById('ingestSaleForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const fd = new FormData(ev.target);
    try {
      await apiFetch('/api/sales', {
        method: 'POST',
        body: {
          agreementId: fd.get('agreementId'),
          period: fd.get('period'),
          saleDate: fd.get('saleDate'),
          country: fd.get('country'),
          channel: fd.get('channel'),
          unitsSold: Number(fd.get('unitsSold')),
          grossSalesCents: Number(fd.get('grossSalesCents')),
          platformFeeCents: Number(fd.get('platformFeeCents') || 0),
        },
      });
      showStatus('Sales event ingested and validated');
      await refreshAll();
    } catch (e) {
      showStatus(e.message, true);
    }
  });

  document.getElementById('prepareStatementForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const fd = new FormData(ev.target);
    try {
      await apiFetch('/api/statements', {
        method: 'POST',
        body: {
          agreementId: fd.get('agreementId'),
          period: fd.get('period'),
          isAnnualTrueUp: fd.get('isAnnualTrueUp') === 'on',
        },
      });
      showStatus('Draft royalty statement & balanced ASC 606 JE prepared');
      await refreshAll();
    } catch (e) {
      showStatus(e.message, true);
    }
  });

  document.getElementById('storeVaultForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const fd = new FormData(ev.target);
    try {
      await apiFetch('/api/vault', {
        method: 'POST',
        body: {
          licensorId: fd.get('licensorId'),
          docType: fd.get('docType'),
          title: fd.get('title'),
          content: fd.get('content'),
        },
      });
      ev.target.reset();
      showStatus('Encrypted document sealed in 7-Year AES-256-GCM Vault');
      await refreshAll();
    } catch (e) {
      showStatus(e.message, true);
    }
  });

  document.getElementById('rotateKekBtn').addEventListener('click', async () => {
    try {
      const r = await apiFetch('/api/vault/rotate-kek', { method: 'POST', body: {} });
      showStatus(`Vault KEK rotated to ${r.activeKekId} (${r.rewrappedDeks} DEKs re-wrapped)`);
      await loadVault();
    } catch (e) {
      showStatus(e.message, true);
    }
  });

  document.getElementById('toggleFreezeBtn').addEventListener('click', async () => {
    try {
      const r = await apiFetch('/api/governance/freeze', {
        method: 'POST',
        body: { active: !freezeActive, reason: !freezeActive ? 'Manual Royalty Audit Freeze' : 'Audit Freeze Lifted' },
      });
      showStatus(`Audit Freeze is now ${r.auditFreezeActive ? 'ACTIVE' : 'OFF'}`);
      await refreshAll();
    } catch (e) {
      showStatus(e.message, true);
    }
  });

  document.getElementById('rotateJwksBtn').addEventListener('click', async () => {
    try {
      const r = await apiFetch('/api/security/jwks/rotate', { method: 'POST', body: {} });
      showStatus(`Ed25519 JWKS rotated — active KID: ${r.activeKid}`);
    } catch (e) {
      showStatus(e.message, true);
    }
  });

  document.getElementById('verifyAuditBtn').addEventListener('click', async () => {
    try {
      const r = await apiFetch('/api/audit/verify');
      showStatus(`Audit chain verified: ${r.valid ? 'VALID' : 'TAMPERED'} (${r.count} entries)`);
    } catch (e) {
      showStatus(e.message, true);
    }
  });

  document.getElementById('createInviteForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const fd = new FormData(ev.target);
    try {
      const inv = await apiFetch('/api/portal/invites', {
        method: 'POST',
        body: { licensorId: fd.get('licensorId'), pin: fd.get('pin') },
      });
      showStatus(`Portal invite created for ${inv.contactEmail} (PIN: ${inv.pin})`);
    } catch (e) {
      showStatus(e.message, true);
    }
  });

  refreshAll();
})();
