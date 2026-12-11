'use strict';

(function () {
  const state = {
    apiKey: 'ff_admin_key',
    overview: null,
    rateCards: [],
    shipments: [],
    invoices: [],
    claims: [],
    settlements: [],
    exceptions: [],
    vault: [],
    invites: [],
    webhooks: [],
    auditLog: [],
    frameworks: [],
    sse: null,
  };

  function el(tag, text, cls) {
    const node = document.createElement(tag);
    if (text !== undefined && text !== null) node.textContent = String(text);
    if (cls) node.className = cls;
    return node;
  }

  function clear(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function fmtUsd(cents) {
    const n = Number(cents || 0);
    return `${n < 0 ? '-' : ''}$${(Math.abs(n) / 100).toFixed(2)}`;
  }

  function showBanner(msg, isError = false) {
    const banner = document.getElementById('statusBanner');
    banner.textContent = msg;
    banner.className = isError ? 'status-banner error' : 'status-banner';
  }

  async function api(method, endpoint, body = null, { raw = false } = {}) {
    const headers = { 'X-API-Key': state.apiKey };
    if (body !== null) headers['Content-Type'] = 'application/json';
    const res = await fetch(endpoint, {
      method,
      headers,
      body: body !== null ? JSON.stringify(body) : undefined,
    });
    if (raw) {
      const text = await res.text();
      if (!res.ok) throw new Error(text || `HTTP ${res.status}`);
      return text;
    }
    const data = await res.json();
    if (!res.ok) throw new Error(data.message || data.error || `HTTP ${res.status}`);
    return data;
  }

  function fillSelect(selectId, items, valueFn, labelFn) {
    const sel = document.getElementById(selectId);
    if (!sel) return;
    clear(sel);
    for (const item of items) {
      const opt = document.createElement('option');
      opt.value = valueFn(item);
      opt.textContent = labelFn(item);
      sel.appendChild(opt);
    }
  }

  function renderOverview() {
    const ov = state.overview;
    if (!ov) return;
    document.getElementById('actorBadge').textContent = `${ov.actor.name} · ${ov.actor.role} (${ov.actor.regionScope})`;
    const freezeBadge = document.getElementById('freezeBadge');
    freezeBadge.textContent = `Audit Freeze: ${ov.governance?.globalAuditFreeze ? 'ON' : 'OFF'}`;
    freezeBadge.className = ov.governance?.globalAuditFreeze ? 'badge badge-danger' : 'badge badge-ok';

    const chainBadge = document.getElementById('chainBadge');
    chainBadge.textContent = `Audit Chain: ${ov.auditChain?.valid ? `Verified (${ov.auditChain.count})` : 'BROKEN'}`;
    chainBadge.className = ov.auditChain?.valid ? 'badge badge-ok' : 'badge badge-danger';

    const kpiGrid = document.getElementById('kpiGrid');
    clear(kpiGrid);
    const k = ov.kpis;
    const cards = [
      ['Audited Freight Spend', fmtUsd(k.totalBilledCents)],
      ['Overcharges Caught', fmtUsd(k.totalOverchargeCents)],
      ['Carrier Credits Recovered', fmtUsd(k.totalRecoveredCents)],
      ['Carrier Billing Accuracy', `${(k.carrierAccuracyBps / 100).toFixed(1)}%`],
      ['OSRA 30d Invalid Bills', String(k.osraBlockedCount)],
      ['Active Claims', String(k.openClaims)],
      ['Certified AP Batches', String(k.certifiedSettlements)],
      ['Carrier Rate Cards', String(k.carrierRateCards)],
    ];
    for (const [label, val] of cards) {
      const card = el('div', null, 'kpi-card');
      card.appendChild(el('div', label, 'kpi-label'));
      card.appendChild(el('div', val, 'kpi-value'));
      kpiGrid.appendChild(card);
    }

    const fwBody = document.getElementById('frameworksBody');
    clear(fwBody);
    for (const f of state.frameworks) {
      const tr = el('tr');
      tr.appendChild(el('td', f.code));
      tr.appendChild(el('td', f.citation));
      tr.appendChild(el('td', f.scope));
      tr.appendChild(el('td', `${f.filingWindowDays}d`));
      tr.appendChild(el('td', `${f.carrierDispositionDays}d`));
      tr.appendChild(el('td', f.summary));
      fwBody.appendChild(tr);
    }
  }

  function renderRateCardsAndShipments() {
    const rcBody = document.getElementById('rateCardsBody');
    clear(rcBody);
    for (const r of state.rateCards) {
      const tr = el('tr');
      tr.appendChild(el('td', r.scac));
      tr.appendChild(el('td', r.carrierName));
      tr.appendChild(el('td', r.mode));
      tr.appendChild(el('td', r.regionCode));
      tr.appendChild(el('td', r.dimDivisor));
      tr.appendChild(el('td', `${r.contractFscBps} bps`));
      tr.appendChild(el('td', fmtUsd(r.autoApproveToleranceCents)));
      rcBody.appendChild(tr);
    }

    const shpBody = document.getElementById('shipmentsBody');
    clear(shpBody);
    for (const s of state.shipments) {
      const tr = el('tr');
      tr.appendChild(el('td', s.id));
      tr.appendChild(el('td', s.scac));
      tr.appendChild(el('td', s.mode));
      tr.appendChild(el('td', s.regionCode));
      tr.appendChild(el('td', s.proNumber || s.trackingNumber || s.bolNumber || ''));
      tr.appendChild(el('td', `${s.actualWeightLbs} lbs`));
      tr.appendChild(el('td', `Class ${s.trueNmfcClass}`));
      tr.appendChild(el('td', fmtUsd(s.contractedLinehaulCents)));
      shpBody.appendChild(tr);
    }

    fillSelect('shpRateCardId', state.rateCards, (r) => r.id, (r) => `${r.scac} - ${r.carrierName} (${r.mode}/${r.regionCode})`);
    fillSelect('vaultCarrierId', state.rateCards, (r) => r.id, (r) => `${r.scac} - ${r.carrierName}`);
    fillSelect('invCarrierId', state.rateCards, (r) => r.id, (r) => `${r.scac} - ${r.carrierName}`);
    fillSelect('invShipmentId', state.shipments, (s) => s.id, (s) => `${s.id} (${s.scac} ${s.mode} - ${s.bolNumber || s.proNumber || s.trackingNumber})`);
  }

  function renderInvoices() {
    const body = document.getElementById('invoicesBody');
    clear(body);
    for (const inv of state.invoices) {
      const tr = el('tr');
      tr.appendChild(el('td', `${inv.invoiceNumber} (${inv.id})`));
      tr.appendChild(el('td', inv.scac));
      tr.appendChild(el('td', inv.mode));
      tr.appendChild(el('td', inv.regionCode));
      tr.appendChild(el('td', fmtUsd(inv.billedTotalCents)));
      tr.appendChild(el('td', fmtUsd(inv.auditedPayableCents)));
      tr.appendChild(el('td', fmtUsd(inv.overchargeCents)));
      tr.appendChild(el('td', `${inv.status}${inv.certified ? ' [FFAU1]' : ''}`));
      const tdAct = el('td');
      const btnCert = el('button', 'Certify FFAU1', 'btn btn-sm');
      btnCert.type = 'button';
      btnCert.addEventListener('click', async () => {
        try {
          await api('POST', `/api/invoices/${encodeURIComponent(inv.id)}/certify`, {});
          showBanner(`Certified invoice ${inv.invoiceNumber} (FFAU1 issued).`);
          await refreshAll();
        } catch (err) {
          showBanner(err.message, true);
        }
      });
      const btnGate = el('button', 'AP Gate', 'btn btn-secondary btn-sm');
      btnGate.type = 'button';
      btnGate.addEventListener('click', async () => {
        try {
          const g = await api('GET', `/api/gate/ap-release?invoiceId=${encodeURIComponent(inv.id)}`);
          showBanner(`AP Gate [${g.invoiceNumber}]: ${g.decision} (${g.blockerCount} blockers).`, g.decision !== 'PASS');
        } catch (err) {
          showBanner(err.message, true);
        }
      });
      const row = el('div', null, 'btn-row');
      row.appendChild(btnCert);
      row.appendChild(btnGate);
      tdAct.appendChild(row);
      tr.appendChild(tdAct);
      body.appendChild(tr);
    }

    fillSelect('clmInvoiceId', state.invoices, (i) => i.id, (i) => `${i.invoiceNumber} (${i.scac} - Overcharge ${fmtUsd(i.overchargeCents)})`);
    fillSelect('wvrInvoiceId', state.invoices, (i) => i.id, (i) => `${i.invoiceNumber} (${i.scac} - ${i.status})`);
  }

  function renderClaims() {
    const body = document.getElementById('claimsBody');
    clear(body);
    for (const c of state.claims) {
      const tr = el('tr');
      tr.appendChild(el('td', c.claimNumber));
      tr.appendChild(el('td', c.claimType));
      tr.appendChild(el('td', c.scac));
      tr.appendChild(el('td', `${c.filingDeadlineDate} (${c.daysRemaining}d)`));
      tr.appendChild(el('td', fmtUsd(c.claimedAmountCents)));
      tr.appendChild(el('td', fmtUsd(c.recoveredAmountCents)));
      tr.appendChild(el('td', c.status));
      const td = el('td');
      const row = el('div', null, 'btn-row');
      if (c.status === 'DRAFT') {
        const bSub = el('button', 'Submit FFCL1', 'btn btn-sm');
        bSub.type = 'button';
        bSub.addEventListener('click', async () => {
          try {
            await api('POST', `/api/claims/${encodeURIComponent(c.id)}/submit`, {});
            showBanner(`Submitted claim ${c.claimNumber} with Ed25519 FFCL1 certificate.`);
            await refreshAll();
          } catch (err) {
            showBanner(err.message, true);
          }
        });
        row.appendChild(bSub);
      }
      if (c.status === 'SUBMITTED') {
        const bSet = el('button', 'Settle Credit', 'btn btn-sm');
        bSet.type = 'button';
        bSet.addEventListener('click', async () => {
          try {
            await api('POST', `/api/claims/${encodeURIComponent(c.id)}/resolve`, {
              outcome: 'SETTLED',
              recoveredAmountCents: c.recoverableCapCents,
              carrierCreditMemoRef: `CM-${c.scac}-${Date.now().toString().slice(-4)}`,
            });
            showBanner(`Settled claim ${c.claimNumber} for ${fmtUsd(c.recoverableCapCents)}.`);
            await refreshAll();
          } catch (err) {
            showBanner(err.message, true);
          }
        });
        row.appendChild(bSet);
      }
      const bDos = el('button', 'Dossier', 'btn btn-secondary btn-sm');
      bDos.type = 'button';
      bDos.addEventListener('click', async () => {
        try {
          const text = await api('GET', `/api/exports/claim-dossier/${encodeURIComponent(c.id)}`, null, { raw: true });
          const box = document.getElementById('dossierOutput');
          box.textContent = text;
          box.classList.remove('hidden');
        } catch (err) {
          showBanner(err.message, true);
        }
      });
      row.appendChild(bDos);
      td.appendChild(row);
      tr.appendChild(td);
      body.appendChild(tr);
    }
  }

  function renderSettlementsAndWaivers() {
    const sBody = document.getElementById('settlementsBody');
    clear(sBody);
    for (const s of state.settlements) {
      const tr = el('tr');
      tr.appendChild(el('td', s.batchCode));
      tr.appendChild(el('td', s.regionCode));
      tr.appendChild(el('td', String(s.invoiceCount)));
      tr.appendChild(el('td', fmtUsd(s.totalBilledCents)));
      tr.appendChild(el('td', fmtUsd(s.totalPayableCents)));
      tr.appendChild(el('td', fmtUsd(s.totalShortPaySavedCents)));
      tr.appendChild(el('td', s.status));
      const td = el('td');
      if (s.status === 'PREPARED') {
        const b = el('button', 'Certify FFST1', 'btn btn-sm');
        b.type = 'button';
        b.addEventListener('click', async () => {
          try {
            await api('POST', `/api/settlements/${encodeURIComponent(s.id)}/certify`, {});
            showBanner(`Certified AP Settlement Batch ${s.batchCode} (FFST1 issued).`);
            await refreshAll();
          } catch (err) {
            showBanner(err.message, true);
          }
        });
        td.appendChild(b);
      }
      tr.appendChild(td);
      sBody.appendChild(tr);
    }

    const wBody = document.getElementById('waiversBody');
    clear(wBody);
    for (const w of state.exceptions) {
      const tr = el('tr');
      tr.appendChild(el('td', w.id));
      tr.appendChild(el('td', w.invoiceNumber));
      tr.appendChild(el('td', w.waiverType));
      tr.appendChild(el('td', w.status));
      tr.appendChild(el('td', w.requestedBy));
      const td = el('td');
      const row = el('div', null, 'btn-row');
      if (w.status === 'PENDING_APPROVAL') {
        const bApp = el('button', 'Approve FFWA1', 'btn btn-sm');
        bApp.type = 'button';
        bApp.addEventListener('click', async () => {
          try {
            await api('POST', `/api/exceptions/${encodeURIComponent(w.id)}/approve`, {});
            showBanner(`Approved waiver ${w.id} (FFWA1).`);
            await refreshAll();
          } catch (err) {
            showBanner(err.message, true);
          }
        });
        row.appendChild(bApp);
      }
      if (!w.revoked) {
        const bRev = el('button', 'Revoke', 'btn btn-danger btn-sm');
        bRev.type = 'button';
        bRev.addEventListener('click', async () => {
          try {
            await api('POST', `/api/exceptions/${encodeURIComponent(w.id)}/revoke`, { reason: 'Manual audit revocation' });
            showBanner(`Revoked waiver ${w.id}.`);
            await refreshAll();
          } catch (err) {
            showBanner(err.message, true);
          }
        });
        row.appendChild(bRev);
      }
      td.appendChild(row);
      tr.appendChild(td);
      wBody.appendChild(tr);
    }
  }

  function renderVault() {
    const vBody = document.getElementById('vaultBody');
    clear(vBody);
    for (const d of state.vault) {
      const tr = el('tr');
      tr.appendChild(el('td', d.id));
      tr.appendChild(el('td', d.carrierId));
      tr.appendChild(el('td', d.regionCode));
      tr.appendChild(el('td', d.docType));
      tr.appendChild(el('td', d.title));
      tr.appendChild(el('td', d.legalHold ? 'ACTIVE' : 'OFF'));
      tr.appendChild(el('td', d.shredded ? 'SHREDDED' : 'ENCRYPTED'));
      const td = el('td');
      const row = el('div', null, 'btn-row');
      if (!d.shredded) {
        const bDec = el('button', 'Decrypt', 'btn btn-sm');
        bDec.type = 'button';
        bDec.addEventListener('click', async () => {
          try {
            const res = await api('POST', `/api/vault/${encodeURIComponent(d.id)}/decrypt`, {});
            const out = document.getElementById('vaultDecryptOutput');
            out.textContent = JSON.stringify(res, null, 2);
            out.classList.remove('hidden');
          } catch (err) {
            showBanner(err.message, true);
          }
        });
        const bHold = el('button', d.legalHold ? 'Release Hold' : 'Set Hold', 'btn btn-secondary btn-sm');
        bHold.type = 'button';
        bHold.addEventListener('click', async () => {
          try {
            await api('POST', `/api/vault/${encodeURIComponent(d.id)}/legal-hold`, { enabled: !d.legalHold });
            showBanner(`Updated Legal Hold on ${d.id}.`);
            await refreshAll();
          } catch (err) {
            showBanner(err.message, true);
          }
        });
        const bShred = el('button', 'Shred', 'btn btn-danger btn-sm');
        bShred.type = 'button';
        bShred.addEventListener('click', async () => {
          try {
            await api('POST', `/api/vault/${encodeURIComponent(d.id)}/shred`, { reason: 'Retention expired' });
            showBanner(`Cryptographically shredded ${d.id}.`);
            await refreshAll();
          } catch (err) {
            showBanner(err.message, true);
          }
        });
        row.appendChild(bDec);
        row.appendChild(bHold);
        row.appendChild(bShred);
      }
      td.appendChild(row);
      tr.appendChild(td);
      vBody.appendChild(tr);
    }
  }

  function renderGovernance() {
    const iBody = document.getElementById('invitesBody');
    clear(iBody);
    for (const inv of state.invites) {
      const tr = el('tr');
      tr.appendChild(el('td', inv.id));
      tr.appendChild(el('td', inv.scac));
      tr.appendChild(el('td', inv.carrierName));
      tr.appendChild(el('td', inv.contactEmail));
      tr.appendChild(el('td', inv.active ? 'ACTIVE' : 'INACTIVE'));
      iBody.appendChild(tr);
    }

    const wBody = document.getElementById('webhooksBody');
    clear(wBody);
    for (const wh of state.webhooks) {
      const tr = el('tr');
      tr.appendChild(el('td', wh.id));
      tr.appendChild(el('td', wh.name));
      tr.appendChild(el('td', wh.url));
      tr.appendChild(el('td', wh.active ? 'ACTIVE' : 'DISABLED'));
      const td = el('td');
      const b = el('button', 'Rotate Secret', 'btn btn-secondary btn-sm');
      b.type = 'button';
      b.addEventListener('click', async () => {
        try {
          await api('POST', `/api/webhooks/${encodeURIComponent(wh.id)}/rotate-secret`, {});
          showBanner(`Rotated webhook secret for ${wh.id}.`);
          await refreshAll();
        } catch (err) {
          showBanner(err.message, true);
        }
      });
      td.appendChild(b);
      tr.appendChild(td);
      wBody.appendChild(tr);
    }

    const aBody = document.getElementById('auditBody');
    clear(aBody);
    for (const e of [...state.auditLog].reverse().slice(0, 40)) {
      const tr = el('tr');
      tr.appendChild(el('td', e.seq));
      tr.appendChild(el('td', e.timestamp));
      tr.appendChild(el('td', e.action));
      tr.appendChild(el('td', `${e.actor} (${e.actorRole})`));
      tr.appendChild(el('td', e.regionCode || 'GLOBAL'));
      tr.appendChild(el('td', e.targetId || ''));
      tr.appendChild(el('td', (e.hash || '').slice(0, 14)));
      aBody.appendChild(tr);
    }
  }

  async function safeFetch(fn, fallback) {
    try {
      return await fn();
    } catch {
      return fallback;
    }
  }

  async function refreshAll() {
    try {
      const [ov, st, rc, shp, inv, clm, stl, ex, vlt, aud] = await Promise.all([
        api('GET', '/api/overview'),
        api('GET', '/api/statutes'),
        api('GET', '/api/rate-cards'),
        api('GET', '/api/shipments'),
        api('GET', '/api/invoices'),
        api('GET', '/api/claims'),
        api('GET', '/api/settlements'),
        api('GET', '/api/exceptions'),
        safeFetch(() => api('GET', '/api/vault'), { documents: [] }),
        api('GET', '/api/audit-log'),
      ]);
      const invitesRes = await safeFetch(() => api('GET', '/api/portal/invites'), { invites: [] });
      const whRes = await safeFetch(() => api('GET', '/api/webhooks'), { webhooks: [] });

      state.overview = ov;
      state.frameworks = st.frameworks || [];
      state.rateCards = rc.rateCards || [];
      state.shipments = shp.shipments || [];
      state.invoices = inv.invoices || [];
      state.claims = clm.claims || [];
      state.settlements = stl.settlements || [];
      state.exceptions = ex.exceptions || [];
      state.vault = vlt.documents || [];
      state.invites = invitesRes.invites || [];
      state.webhooks = whRes.webhooks || [];
      state.auditLog = aud.entries || [];

      renderOverview();
      renderRateCardsAndShipments();
      renderInvoices();
      renderClaims();
      renderSettlementsAndWaivers();
      renderVault();
      renderGovernance();
    } catch (err) {
      showBanner(`Refresh failed: ${err.message}`, true);
    }
  }

  function downloadBlob(text, filename, mime) {
    const blob = new Blob([text], { type: mime });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
  }

  function bindEvents() {
    document.querySelectorAll('.nav-btn[data-view]').forEach((btn) => {
      btn.addEventListener('click', () => {
        document.querySelectorAll('.nav-btn[data-view]').forEach((b) => b.classList.remove('active'));
        document.querySelectorAll('.view').forEach((v) => v.classList.remove('active'));
        btn.classList.add('active');
        document.getElementById(`view-${btn.dataset.view}`).classList.add('active');
        document.getElementById('viewTitle').textContent = btn.textContent;
      });
    });

    document.getElementById('apiKeySelect').addEventListener('change', (e) => {
      state.apiKey = e.target.value;
      refreshAll();
    });
    document.getElementById('refreshAllBtn').addEventListener('click', () => refreshAll());

    document.getElementById('dimCalcForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        const res = await api('POST', '/api/tariffs/calc-dim-nmfc', {
          lengthIn: Number(document.getElementById('calcLen').value),
          widthIn: Number(document.getElementById('calcWid').value),
          heightIn: Number(document.getElementById('calcHgt').value),
          actualWeightLbs: Number(document.getElementById('calcWt').value),
          contractDimDivisor: Number(document.getElementById('calcContractDiv').value),
          billedDimDivisor: Number(document.getElementById('calcBilledDiv').value),
        });
        const box = document.getElementById('dimCalcOutput');
        box.textContent = JSON.stringify(res, null, 2);
        box.classList.remove('hidden');
      } catch (err) {
        showBanner(err.message, true);
      }
    });

    document.getElementById('createRateCardForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        await api('POST', '/api/rate-cards', {
          scac: document.getElementById('rcScac').value,
          carrierName: document.getElementById('rcName').value,
          mode: document.getElementById('rcMode').value,
          regionCode: document.getElementById('rcRegion').value,
          dimDivisor: Number(document.getElementById('rcDimDiv').value),
          ratePerLbCents: Number(document.getElementById('rcRateLb').value),
          contractFscBps: Number(document.getElementById('rcFscBps').value),
        });
        showBanner('Carrier rate card registered.');
        await refreshAll();
      } catch (err) {
        showBanner(err.message, true);
      }
    });

    document.getElementById('createShipmentForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        await api('POST', '/api/shipments', {
          rateCardId: document.getElementById('shpRateCardId').value,
          bolNumber: document.getElementById('shpBol').value,
          proNumber: document.getElementById('shpPro').value,
          actualWeightLbs: Number(document.getElementById('shpWeight').value),
          contractedLinehaulCents: Number(document.getElementById('shpLinehaul').value),
          costCenter: document.getElementById('shpCostCenter').value,
        });
        showBanner('Canonical shipment registered.');
        await refreshAll();
      } catch (err) {
        showBanner(err.message, true);
      }
    });

    document.getElementById('auditInvoiceForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        const body = {
          shipmentId: document.getElementById('invShipmentId').value,
          invoiceNumber: document.getElementById('invNumber').value,
          invoiceIssuedDate: document.getElementById('invIssuedDate').value,
          billedLinehaulCents: Number(document.getElementById('invBilledLinehaul').value),
          billedFscCents: Number(document.getElementById('invBilledFsc').value || 0),
          billedDetentionDemurrageCents: Number(document.getElementById('invBilledDd').value || 0),
        };
        const dimDiv = document.getElementById('invBilledDimDiv').value;
        const nmfc = document.getElementById('invBilledNmfc').value;
        if (dimDiv) body.billedDimDivisor = Number(dimDiv);
        if (nmfc) body.billedNmfcClass = Number(nmfc);
        const res = await api('POST', '/api/invoices/audit', body);
        showBanner(`Audited ${res.invoice.invoiceNumber}: Overcharge ${fmtUsd(res.invoice.overchargeCents)} (${res.invoice.status}).`);
        await refreshAll();
      } catch (err) {
        showBanner(err.message, true);
      }
    });

    document.getElementById('createClaimForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        const res = await api('POST', '/api/claims', {
          claimType: document.getElementById('clmType').value,
          invoiceId: document.getElementById('clmInvoiceId').value,
          claimedAmountCents: Number(document.getElementById('clmAmountCents').value),
          reason: document.getElementById('clmReason').value,
        });
        showBanner(`Created claim ${res.claim.claimNumber} (${res.claim.citation}).`);
        await refreshAll();
      } catch (err) {
        showBanner(err.message, true);
      }
    });

    document.getElementById('prepareSettlementForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        const ids = document.getElementById('stlInvoiceIds').value.split(',').map((s) => s.trim()).filter(Boolean);
        const res = await api('POST', '/api/settlements/prepare', {
          batchCode: document.getElementById('stlBatchCode').value,
          invoiceIds: ids,
        });
        showBanner(`Prepared settlement batch ${res.settlement.batchCode}.`);
        await refreshAll();
      } catch (err) {
        showBanner(err.message, true);
      }
    });

    document.getElementById('createWaiverForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        await api('POST', '/api/exceptions', {
          invoiceId: document.getElementById('wvrInvoiceId').value,
          waiverType: document.getElementById('wvrType').value,
          justification: document.getElementById('wvrJustification').value,
        });
        showBanner('Governance exception waiver requested.');
        await refreshAll();
      } catch (err) {
        showBanner(err.message, true);
      }
    });

    document.getElementById('storeVaultForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        const res = await api('POST', '/api/vault', {
          carrierId: document.getElementById('vaultCarrierId').value,
          docType: document.getElementById('vaultDocType').value,
          title: document.getElementById('vaultTitle').value,
          content: document.getElementById('vaultContent').value,
          legalHold: true,
        });
        showBanner(`Encrypted document ${res.document.id} stored under 7-year AES-256-GCM AAD vault.`);
        await refreshAll();
      } catch (err) {
        showBanner(err.message, true);
      }
    });

    document.getElementById('rotateKekBtn').addEventListener('click', async () => {
      try {
        const res = await api('POST', '/api/vault/rotate-kek', {});
        showBanner(`Rotated Vault KEK to ${res.activeKekId} (${res.rewrappedCarrierDeks} DEKs re-wrapped).`);
        await refreshAll();
      } catch (err) {
        showBanner(err.message, true);
      }
    });

    document.getElementById('runRadarBtn').addEventListener('click', async () => {
      try {
        const res = await api('POST', '/api/radar/run', {});
        showBanner(`Recovery Radar: ${res.posture.status} | Overcharges ${fmtUsd(res.posture.totalOverchargeDetectedCents)} (FFPS1 issued).`);
        await refreshAll();
      } catch (err) {
        showBanner(err.message, true);
      }
    });

    document.getElementById('toggleFreezeBtn').addEventListener('click', async () => {
      try {
        const next = !state.overview?.governance?.globalAuditFreeze;
        await api('POST', '/api/governance/freeze', { active: next, reason: 'Studio toggle' });
        showBanner(`Global Freight Audit Freeze set to ${next ? 'ON' : 'OFF'}.`);
        await refreshAll();
      } catch (err) {
        showBanner(err.message, true);
      }
    });

    document.getElementById('rotateJwksBtn').addEventListener('click', async () => {
      try {
        const jwks = await api('POST', '/api/security/rotate-jwks', {});
        showBanner(`Rotated Ed25519 JWKS (${jwks.keys.length} active keys retained).`);
        await refreshAll();
      } catch (err) {
        showBanner(err.message, true);
      }
    });

    document.getElementById('exportInvoicesBtn').addEventListener('click', async () => {
      const csv = await api('GET', '/api/exports/invoices.csv', null, { raw: true });
      downloadBlob(csv, 'freightforge-invoices.csv', 'text/csv;charset=utf-8');
    });
    document.getElementById('exportClaimsBtn').addEventListener('click', async () => {
      const csv = await api('GET', '/api/exports/claims.csv', null, { raw: true });
      downloadBlob(csv, 'freightforge-claims.csv', 'text/csv;charset=utf-8');
    });
    document.getElementById('exportJeBtn').addEventListener('click', async () => {
      const csv = await api('GET', '/api/exports/journal-entries.csv', null, { raw: true });
      downloadBlob(csv, 'freightforge-journal-entries.csv', 'text/csv;charset=utf-8');
    });
    document.getElementById('exportScorecardBtn').addEventListener('click', async () => {
      const csv = await api('GET', '/api/exports/carrier-scorecard.csv', null, { raw: true });
      downloadBlob(csv, 'freightforge-carrier-scorecard.csv', 'text/csv;charset=utf-8');
    });
    document.getElementById('exportPackBtn').addEventListener('click', async () => {
      const html = await api('GET', '/api/exports/audit-pack.html', null, { raw: true });
      const blob = new Blob([html], { type: 'text/html;charset=utf-8' });
      window.open(URL.createObjectURL(blob), '_blank', 'noopener');
    });

    document.getElementById('createInviteForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        const res = await api('POST', '/api/portal/invites', {
          carrierId: document.getElementById('invCarrierId').value,
          contactEmail: document.getElementById('invContactEmail').value,
        });
        showBanner(`Issued Carrier Portal Invite ${res.invite.id} | One-Time PIN: ${res.invite.pin}`);
        await refreshAll();
      } catch (err) {
        showBanner(err.message, true);
      }
    });

    document.getElementById('createWebhookForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        await api('POST', '/api/webhooks', {
          name: document.getElementById('whName').value,
          url: document.getElementById('whUrl').value,
        });
        showBanner('Webhook registered.');
        await refreshAll();
      } catch (err) {
        showBanner(err.message, true);
      }
    });
  }

  bindEvents();
  refreshAll();
})();
