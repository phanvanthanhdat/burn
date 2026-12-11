(function () {
  'use strict';

  const state = {
    meta: null,
    vendors: [],
    templates: [],
    eventSource: null,
  };

  function el(tag, text, className) {
    const node = document.createElement(tag);
    if (text !== undefined && text !== null) node.textContent = String(text);
    if (className) node.className = className;
    return node;
  }

  function clearEl(node) {
    while (node && node.firstChild) node.removeChild(node.firstChild);
  }

  function getApiKey() {
    return document.getElementById('ctrl-api-key').value.trim();
  }

  function getEntityFilter() {
    return document.getElementById('ctrl-entity').value;
  }

  function showBanner(msg, isError = false) {
    const b = document.getElementById('status-banner');
    b.textContent = msg;
    b.className = isError ? 'status-banner error' : 'status-banner';
  }

  async function api(method, path, body) {
    const headers = { Authorization: `Bearer ${getApiKey()}` };
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    const res = await fetch(path, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    const text = await res.text();
    let data = null;
    try {
      data = text ? JSON.parse(text) : null;
    } catch {
      data = { raw: text };
    }
    if (!res.ok) {
      const err = new Error((data && data.error) || `HTTP ${res.status}`);
      err.status = res.status;
      err.body = data;
      throw err;
    }
    return data;
  }

  function statusBadge(status) {
    let cls = 'badge';
    if (status === 'EXPIRED_LAPSED' || status === 'NON_COMPLIANT' || status === 'CRITICAL') cls = 'badge badge-danger';
    else if (status === 'EXPIRING_SOON' || status === 'PENDING_VERIFICATION' || status === 'PENDING_APPROVAL') cls = 'badge badge-warn';
    else if (status === 'COMPLIANT_WITH_WAIVER') cls = 'badge badge-info';
    return el('span', status, cls);
  }

  function populateSelect(selectId, items, valueKey, labelFn, includeAll) {
    const sel = document.getElementById(selectId);
    if (!sel) return;
    const prev = sel.value;
    clearEl(sel);
    if (includeAll) {
      const opt = el('option', includeAll);
      opt.value = '';
      sel.appendChild(opt);
    }
    for (const item of items) {
      const opt = el('option', labelFn(item));
      opt.value = item[valueKey];
      sel.appendChild(opt);
    }
    if (prev && Array.from(sel.options).some((o) => o.value === prev)) {
      sel.value = prev;
    }
  }

  function connectSse() {
    if (state.eventSource) {
      state.eventSource.close();
      state.eventSource = null;
    }
    const feed = document.getElementById('sse-feed');
    const es = new EventSource(`/api/events?apiKey=${encodeURIComponent(getApiKey())}`);
    state.eventSource = es;
    const logEvent = (ev) => {
      const line = el('div', `[${new Date().toISOString().slice(11, 19)}] ${ev.type}: ${ev.data}`);
      feed.prepend(line);
    };
    es.addEventListener('connected', logEvent);
    es.addEventListener('coi.submitted', logEvent);
    es.addEventListener('coi.verified', logEvent);
    es.addEventListener('coi.broker_renewal_submitted', logEvent);
    es.addEventListener('waiver.approved', logEvent);
    es.addEventListener('radar.sweep_completed', logEvent);
    es.addEventListener('governance.ap_freeze', logEvent);
  }

  async function refreshAll() {
    try {
      const meta = await api('GET', '/api/meta');
      state.meta = meta;
      const banner = document.getElementById('actor-banner');
      const freezeNote = meta.governance && meta.governance.globalApFreeze ? ' | GLOBAL AP FREEZE ACTIVE' : '';
      banner.textContent = `Actor: ${meta.actor.name} (${meta.actor.role})${freezeNote}`;

      populateSelect('ctrl-entity', meta.entities, 'id', (e) => `${e.name} (${e.id})`, 'All Authorized Entities');
      populateSelect('v-entity', meta.entities, 'id', (e) => e.name);
      populateSelect('vt-entity', meta.entities, 'id', (e) => e.name);

      const entityParam = getEntityFilter();
      const eq = entityParam ? `?entityId=${encodeURIComponent(entityParam)}` : '';

      const [summary, vendorsRes, templatesRes, carriersRes, coisRes, waiversRes, radarRes, vaultRes, invitesRes, webhooksRes, auditRes] =
        await Promise.all([
          api('GET', `/api/portfolio/summary${eq}`),
          api('GET', `/api/vendors${eq}`),
          api('GET', '/api/templates'),
          api('GET', '/api/carriers'),
          api('GET', `/api/cois${eq}`),
          api('GET', `/api/waivers${eq}`),
          api('GET', '/api/radar/history'),
          api('GET', `/api/vault/artifacts${eq}`),
          api('GET', '/api/portal/invites').catch(() => ({ invites: [] })),
          api('GET', '/api/webhooks').catch(() => ({ webhooks: [], deliveries: [] })),
          api('GET', '/api/audit').catch(() => ({ verification: { valid: true, count: 0 }, entries: [] })),
        ]);

      state.vendors = vendorsRes.vendors || [];
      state.templates = templatesRes.templates || [];

      populateSelect('v-template', state.templates, 'id', (t) => `${t.name} (${t.minAmBestRating}+)`);
      populateSelect('inspect-vendor', state.vendors, 'id', (v) => `${v.name} [${v.compliance.status}]`);
      populateSelect('c-vendor', state.vendors, 'id', (v) => v.name);
      populateSelect('g-vendor', state.vendors, 'id', (v) => `${v.name} [${v.compliance.status}]`);
      populateSelect('w-vendor', state.vendors, 'id', (v) => v.name);
      populateSelect('vt-vendor', state.vendors, 'id', (v) => v.name);
      populateSelect('bi-vendor', state.vendors, 'id', (v) => v.name);

      renderKpis(summary);
      renderRadarVendors(summary.vendors || []);
      renderRadarHistory(radarRes.history || []);
      renderCois(coisRes.cois || []);
      renderTemplates(state.templates);
      renderCarriers(carriersRes.carriers || []);
      renderWaivers(waiversRes.waivers || []);
      renderVault(vaultRes);
      renderInvites(invitesRes.invites || []);
      renderWebhooks(webhooksRes.webhooks || []);
      renderAudit(auditRes);

      if (state.vendors.length > 0) {
        await inspectSelectedVendor();
      }
      connectSse();
    } catch (err) {
      showBanner(`Error: ${err.message}`, true);
    }
  }

  function renderKpis(s) {
    const grid = document.getElementById('kpi-grid');
    clearEl(grid);
    const cards = [
      { label: 'Compliance Rate', val: `${(s.complianceRateBps / 100).toFixed(1)}%`, sub: `${s.compliantCount}/${s.vendorCount} vendors fully compliant` },
      { label: 'Uninsured Exposure Gap', val: s.totalUninsuredExposureFormatted, sub: `${s.nonCompliantCount} non-compliant | ${s.expiredLapsedCount} lapsed` },
      { label: 'Expiring <= 30 Days', val: String(s.expiringSoonCount), sub: 'Renewal cure window active' },
      { label: 'Active AP Holds', val: String(s.apHoldCount), sub: `Total spend: ${s.totalAnnualSpendFormatted}` },
    ];
    for (const c of cards) {
      const card = el('div', null, 'kpi-card');
      card.appendChild(el('div', c.label, 'kpi-label'));
      card.appendChild(el('div', c.val, 'kpi-value'));
      card.appendChild(el('div', c.sub, 'kpi-sub'));
      grid.appendChild(card);
    }
  }

  function renderRadarVendors(list) {
    const body = document.getElementById('radar-vendors-body');
    clearEl(body);
    for (const v of list) {
      const tr = el('tr');
      tr.appendChild(el('td', v.vendorName));
      const tdSt = el('td');
      tdSt.appendChild(statusBadge(v.status));
      tr.appendChild(tdSt);
      tr.appendChild(el('td', `${(v.complianceScoreBps / 100).toFixed(1)}%`));
      tr.appendChild(el('td', v.minDaysToExpiry !== null && v.minDaysToExpiry !== undefined ? `${v.minDaysToExpiry}d` : 'N/A'));
      tr.appendChild(el('td', v.uninsuredExposureFormatted));
      tr.appendChild(el('td', v.verifiedSeal ? 'CIVR1' : 'Pending'));
      body.appendChild(tr);
    }
  }

  function renderRadarHistory(list) {
    const body = document.getElementById('radar-history-body');
    clearEl(body);
    for (const r of list.slice(0, 8)) {
      const tr = el('tr');
      tr.appendChild(el('td', r.ts.slice(0, 19)));
      tr.appendChild(el('td', r.entityId));
      tr.appendChild(el('td', `${(r.summary.complianceRateBps / 100).toFixed(1)}%`));
      tr.appendChild(el('td', `$${(r.summary.totalUninsuredExposureCents / 100).toLocaleString()}`));
      body.appendChild(tr);
    }
  }

  async function inspectSelectedVendor() {
    const vendorId = document.getElementById('inspect-vendor').value;
    if (!vendorId) return;
    const data = await api('GET', `/api/vendors/${encodeURIComponent(vendorId)}/compliance`);
    const c = data.compliance;
    document.getElementById('vendor-gap-summary').textContent =
      `Status: ${c.status} | Score: ${(c.complianceScoreBps / 100).toFixed(1)}% | Uninsured Gap: ${c.uninsuredExposureFormatted} | Blocking Findings: ${c.blockingFindingsCount}`;

    const lBody = document.getElementById('vendor-lines-body');
    clearEl(lBody);
    for (const l of c.lineEvaluations || []) {
      const tr = el('tr');
      tr.appendChild(el('td', l.line));
      tr.appendChild(el('td', l.present ? `${l.carrierNaic} (${l.carrierRating})` : 'MISSING'));
      tr.appendChild(el('td', `$${(l.directPerOccurrenceCents / 100).toLocaleString()} / $${(l.directAggregateCents / 100).toLocaleString()}`));
      tr.appendChild(el('td', `+$${(l.umbrellaStackPerOccurrenceCents / 100).toLocaleString()}`));
      tr.appendChild(el('td', `$${(l.effectivePerOccurrenceCents / 100).toLocaleString()} / $${(l.effectiveAggregateCents / 100).toLocaleString()}`));
      tr.appendChild(el('td', `$${(l.shortfallCents / 100).toLocaleString()}`));
      lBody.appendChild(tr);
    }

    const fBody = document.getElementById('vendor-findings-body');
    clearEl(fBody);
    for (const f of c.findings || []) {
      const tr = el('tr');
      tr.appendChild(el('td', f.code, 'mono'));
      const tdSev = el('td');
      tdSev.appendChild(statusBadge(f.severity));
      tr.appendChild(tdSev);
      tr.appendChild(el('td', f.waived ? `YES (${f.waiverId})` : 'NO'));
      tr.appendChild(el('td', f.message));
      fBody.appendChild(tr);
    }
  }

  function renderCois(cois) {
    const body = document.getElementById('cois-body');
    clearEl(body);
    for (const c of cois.slice().reverse()) {
      const tr = el('tr');
      tr.appendChild(el('td', c.id, 'mono'));
      tr.appendChild(el('td', c.vendorId));
      tr.appendChild(el('td', `v${c.revision}`));
      tr.appendChild(el('td', c.source));
      tr.appendChild(el('td', c.submittedBy));
      const tdSt = el('td');
      tdSt.appendChild(statusBadge(c.verificationStatus));
      tr.appendChild(tdSt);
      const tdAct = el('td');
      if (c.verificationStatus !== 'VERIFIED') {
        const btn = el('button', 'Verify & Seal CIVR1', 'btn btn-secondary');
        btn.type = 'button';
        btn.addEventListener('click', async () => {
          try {
            await api('POST', `/api/cois/${encodeURIComponent(c.id)}/verify`, {});
            showBanner(`COI ${c.id} verified and sealed with Ed25519 CIVR1 certificate.`);
            await refreshAll();
          } catch (err) {
            showBanner(err.message, true);
          }
        });
        tdAct.appendChild(btn);
      } else {
        tdAct.appendChild(el('span', 'Sealed', 'badge'));
      }
      tr.appendChild(tdAct);
      body.appendChild(tr);
    }
  }

  function renderTemplates(templates) {
    const body = document.getElementById('templates-body');
    clearEl(body);
    for (const t of templates) {
      const tr = el('tr');
      tr.appendChild(el('td', t.id, 'mono'));
      tr.appendChild(el('td', t.name));
      tr.appendChild(el('td', t.minAmBestRating));
      tr.appendChild(el('td', t.allowUmbrellaStacking ? 'Allowed' : 'No'));
      tr.appendChild(el('td', t.requiredLines.map((l) => l.line).join(', ')));
      body.appendChild(tr);
    }
  }

  function renderCarriers(carriers) {
    const body = document.getElementById('carriers-body');
    clearEl(body);
    for (const c of carriers) {
      const tr = el('tr');
      tr.appendChild(el('td', c.naic, 'mono'));
      tr.appendChild(el('td', c.name));
      tr.appendChild(el('td', c.amBestRating));
      tr.appendChild(el('td', c.admitted ? 'Admitted' : 'Surplus'));
      body.appendChild(tr);
    }
  }

  function renderWaivers(waivers) {
    const body = document.getElementById('waivers-body');
    clearEl(body);
    for (const w of waivers.slice().reverse()) {
      const tr = el('tr');
      tr.appendChild(el('td', w.id, 'mono'));
      tr.appendChild(el('td', w.vendorId));
      tr.appendChild(el('td', w.findingCode, 'mono'));
      const tdSt = el('td');
      tdSt.appendChild(statusBadge(w.status));
      tr.appendChild(tdSt);
      const tdAct = el('td');
      if (w.status === 'PENDING_APPROVAL') {
        const btn = el('button', 'Approve (SoD)', 'btn');
        btn.type = 'button';
        btn.addEventListener('click', async () => {
          try {
            await api('POST', `/api/waivers/${encodeURIComponent(w.id)}/approve`, {});
            showBanner(`Waiver ${w.id} approved and sealed with CIWA1.`);
            await refreshAll();
          } catch (err) {
            showBanner(err.message, true);
          }
        });
        tdAct.appendChild(btn);
      } else if (w.status === 'APPROVED') {
        const btn = el('button', 'Revoke', 'btn btn-danger');
        btn.type = 'button';
        btn.addEventListener('click', async () => {
          try {
            await api('POST', `/api/waivers/${encodeURIComponent(w.id)}/revoke`, { reason: 'Revoked from studio' });
            showBanner(`Waiver ${w.id} revoked.`);
            await refreshAll();
          } catch (err) {
            showBanner(err.message, true);
          }
        });
        tdAct.appendChild(btn);
      }
      tr.appendChild(tdAct);
      body.appendChild(tr);
    }
  }

  function renderVault(vaultRes) {
    document.getElementById('vault-kek-label').textContent = `Active KEK: ${vaultRes.activeKekId}`;
    const body = document.getElementById('vault-body');
    clearEl(body);
    for (const a of vaultRes.artifacts || []) {
      const tr = el('tr');
      tr.appendChild(el('td', a.id, 'mono'));
      tr.appendChild(el('td', a.vendorId));
      tr.appendChild(el('td', a.filename));
      tr.appendChild(el('td', a.shredded ? 'SHREDDED' : a.legalHold ? '7-YR HOLD' : 'Unlocked'));
      const tdAct = el('td', null, 'action-row');
      if (!a.shredded) {
        const btnDec = el('button', 'Decrypt', 'btn btn-secondary');
        btnDec.type = 'button';
        btnDec.addEventListener('click', async () => {
          try {
            const dec = await api('POST', `/api/vault/artifacts/${encodeURIComponent(a.id)}/decrypt`, { reason: 'Studio inspection' });
            showBanner(`Decrypted ${a.filename}: ${dec.artifact.content.slice(0, 120)}`);
          } catch (err) {
            showBanner(err.message, true);
          }
        });
        const btnHold = el('button', a.legalHold ? 'Release Hold' : 'Set Hold', 'btn btn-secondary');
        btnHold.type = 'button';
        btnHold.addEventListener('click', async () => {
          try {
            await api('POST', `/api/vault/artifacts/${encodeURIComponent(a.id)}/legal-hold`, { legalHold: !a.legalHold });
            await refreshAll();
          } catch (err) {
            showBanner(err.message, true);
          }
        });
        const btnShred = el('button', 'Shred', 'btn btn-danger');
        btnShred.type = 'button';
        btnShred.addEventListener('click', async () => {
          try {
            await api('POST', `/api/vault/artifacts/${encodeURIComponent(a.id)}/shred`, { reason: 'Retention expired' });
            showBanner(`Artifact ${a.id} irreversibly crypto-shredded.`);
            await refreshAll();
          } catch (err) {
            showBanner(err.message, true);
          }
        });
        tdAct.appendChild(btnDec);
        tdAct.appendChild(btnHold);
        tdAct.appendChild(btnShred);
      }
      tr.appendChild(tdAct);
      body.appendChild(tr);
    }
  }

  function renderInvites(invites) {
    const body = document.getElementById('invites-body');
    clearEl(body);
    for (const inv of invites) {
      const tr = el('tr');
      tr.appendChild(el('td', inv.id, 'mono'));
      tr.appendChild(el('td', inv.vendorId));
      tr.appendChild(el('td', inv.brokerEmail));
      tr.appendChild(el('td', inv.active ? 'YES' : 'REVOKED'));
      const tdAct = el('td');
      if (inv.active) {
        const btn = el('button', 'Revoke Portal Access', 'btn btn-danger');
        btn.type = 'button';
        btn.addEventListener('click', async () => {
          try {
            await api('POST', '/api/portal/revoke', { inviteId: inv.id });
            showBanner(`Broker invite ${inv.id} and all issued CIBP1 tokens revoked.`);
            await refreshAll();
          } catch (err) {
            showBanner(err.message, true);
          }
        });
        tdAct.appendChild(btn);
      }
      tr.appendChild(tdAct);
      body.appendChild(tr);
    }
  }

  function renderWebhooks(webhooks) {
    const body = document.getElementById('webhooks-body');
    clearEl(body);
    for (const w of webhooks) {
      const tr = el('tr');
      tr.appendChild(el('td', w.id, 'mono'));
      tr.appendChild(el('td', w.url, 'mono'));
      tr.appendChild(el('td', w.hasPreviousSecret ? 'Dual-Secret' : 'Single'));
      const tdAct = el('td');
      const btn = el('button', 'Rotate Secret', 'btn btn-secondary');
      btn.type = 'button';
      btn.addEventListener('click', async () => {
        try {
          await api('POST', `/api/webhooks/${encodeURIComponent(w.id)}/rotate`, {});
          showBanner(`Rotated HMAC secret for webhook ${w.id}.`);
          await refreshAll();
        } catch (err) {
          showBanner(err.message, true);
        }
      });
      tdAct.appendChild(btn);
      tr.appendChild(tdAct);
      body.appendChild(tr);
    }
  }

  function renderAudit(auditRes) {
    const v = auditRes.verification || { valid: false, count: 0 };
    document.getElementById('audit-verify-label').textContent = `SHA-256 Chain: ${v.valid ? 'INTACT' : 'TAMPERED'} (${v.count} entries)`;
    const body = document.getElementById('audit-body');
    clearEl(body);
    for (const e of (auditRes.entries || []).slice(0, 20)) {
      const tr = el('tr');
      tr.appendChild(el('td', e.seq));
      tr.appendChild(el('td', e.action, 'mono'));
      tr.appendChild(el('td', e.actor));
      tr.appendChild(el('td', e.targetId || '-', 'mono'));
      body.appendChild(tr);
    }
  }

  function downloadExport(path) {
    const entity = getEntityFilter();
    const q = new URLSearchParams({ apiKey: getApiKey() });
    if (entity) q.set('entityId', entity);
    window.open(`${path}?${q.toString()}`, '_blank', 'noopener');
  }

  function bindEvents() {
    document.querySelectorAll('.nav-btn').forEach((btn) => {
      btn.addEventListener('click', () => {
        document.querySelectorAll('.nav-btn').forEach((b) => b.classList.remove('active'));
        document.querySelectorAll('.view-section').forEach((s) => s.classList.remove('active'));
        btn.classList.add('active');
        const target = document.getElementById(btn.getAttribute('data-view'));
        if (target) target.classList.add('active');
      });
    });

    document.getElementById('btn-refresh-all').addEventListener('click', refreshAll);
    document.getElementById('ctrl-entity').addEventListener('change', refreshAll);

    document.getElementById('btn-run-radar').addEventListener('click', async () => {
      try {
        const res = await api('POST', '/api/radar/sweep', { entityId: getEntityFilter() || undefined, force: true });
        showBanner(`Radar sweep ${res.radar.id} sealed (CIPS1, ${(res.radar.summary.complianceRateBps / 100).toFixed(1)}% compliant).`);
        await refreshAll();
      } catch (err) {
        showBanner(err.message, true);
      }
    });

    document.getElementById('btn-toggle-freeze').addEventListener('click', async () => {
      try {
        const cur = Boolean(state.meta && state.meta.governance && state.meta.governance.globalApFreeze);
        await api('POST', '/api/governance/ap-freeze', { freeze: !cur, reason: 'Studio executive toggle' });
        showBanner(!cur ? 'Global AP Freeze ENABLED.' : 'Global AP Freeze LIFTED.');
        await refreshAll();
      } catch (err) {
        showBanner(err.message, true);
      }
    });

    document.getElementById('btn-inspect-vendor').addEventListener('click', inspectSelectedVendor);
    document.getElementById('btn-hold-vendor').addEventListener('click', async () => {
      const vid = document.getElementById('inspect-vendor').value;
      const curVendor = state.vendors.find((v) => v.id === vid);
      if (!curVendor) return;
      try {
        await api('POST', `/api/vendors/${encodeURIComponent(vid)}/ap-hold`, {
          apHold: !curVendor.apHold,
          reason: 'Manual compliance toggle',
        });
        showBanner(`AP Hold updated for ${curVendor.name}.`);
        await refreshAll();
      } catch (err) {
        showBanner(err.message, true);
      }
    });

    document.getElementById('form-register-vendor').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        await api('POST', '/api/vendors', {
          entityId: document.getElementById('v-entity').value,
          name: document.getElementById('v-name').value,
          templateId: document.getElementById('v-template').value,
          contractStartDate: document.getElementById('v-start').value,
          annualSpendCents: Number(document.getElementById('v-spend').value || 0),
          brokerEmail: document.getElementById('v-broker').value,
        });
        showBanner('Vendor registered.');
        await refreshAll();
      } catch (err) {
        showBanner(err.message, true);
      }
    });

    document.getElementById('form-submit-coi').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        const res = await api('POST', '/api/cois', {
          vendorId: document.getElementById('c-vendor').value,
          certificateNumber: document.getElementById('c-certnum').value,
          certificateHolderName: document.getElementById('c-holder').value,
          policies: [
            {
              line: document.getElementById('c-line').value,
              policyNumber: document.getElementById('c-polnum').value,
              carrierNaic: document.getElementById('c-naic').value,
              effectiveDate: document.getElementById('c-eff').value,
              expirationDate: document.getElementById('c-exp').value,
              perOccurrenceCents: Number(document.getElementById('c-occ').value),
              aggregateCents: Number(document.getElementById('c-agg').value),
              endorsements: ['CG_20_10', 'CG_20_01', 'CG_24_04', 'NOC_30'],
            },
          ],
        });
        showBanner(`ACORD 25 ${res.coi.id} ingested (${res.evaluation.status}).`);
        await refreshAll();
      } catch (err) {
        showBanner(err.message, true);
      }
    });

    document.getElementById('form-add-carrier').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        await api('POST', '/api/carriers', {
          naic: document.getElementById('car-naic').value,
          name: document.getElementById('car-name').value,
          amBestRating: document.getElementById('car-rating').value,
        });
        showBanner('Carrier upserted.');
        await refreshAll();
      } catch (err) {
        showBanner(err.message, true);
      }
    });

    document.getElementById('form-payment-gate').addEventListener('submit', async (e) => {
      e.preventDefault();
      const box = document.getElementById('gate-result');
      try {
        const res = await api('POST', '/api/gate/payment-check', {
          vendorId: document.getElementById('g-vendor').value,
          invoiceId: document.getElementById('g-invoice').value,
          amountCents: Number(document.getElementById('g-amount').value || 0),
        });
        box.textContent = JSON.stringify(res, null, 2);
        showBanner('AP Payment ALLOWED (Ed25519 CIGT1 issued).');
      } catch (err) {
        box.textContent = JSON.stringify(err.body || { error: err.message }, null, 2);
        showBanner(`AP Payment BLOCKED (HTTP ${err.status}): ${err.message}`, true);
      }
    });

    document.getElementById('form-request-waiver').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        await api('POST', '/api/waivers', {
          vendorId: document.getElementById('w-vendor').value,
          findingCode: document.getElementById('w-code').value,
          durationDays: Number(document.getElementById('w-days').value),
          justification: document.getElementById('w-just').value,
        });
        showBanner('Waiver requested (awaiting distinct Risk Manager Dual-Control approval).');
        await refreshAll();
      } catch (err) {
        showBanner(err.message, true);
      }
    });

    document.getElementById('form-vault-store').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        await api('POST', '/api/vault/artifacts', {
          entityId: document.getElementById('vt-entity').value,
          vendorId: document.getElementById('vt-vendor').value,
          filename: document.getElementById('vt-file').value,
          content: document.getElementById('vt-content').value,
          legalHold: true,
        });
        showBanner('ACORD 25 artifact encrypted with AES-256-GCM AAD.');
        await refreshAll();
      } catch (err) {
        showBanner(err.message, true);
      }
    });

    document.getElementById('btn-rotate-kek').addEventListener('click', async () => {
      try {
        const r = await api('POST', '/api/vault/rotate-kek', {});
        showBanner(`Vault KEK rotated to ${r.activeKekId} (${r.rewrappedDeks} entity DEKs re-wrapped).`);
        await refreshAll();
      } catch (err) {
        showBanner(err.message, true);
      }
    });

    document.getElementById('form-broker-invite').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        const r = await api('POST', '/api/portal/invites', {
          vendorId: document.getElementById('bi-vendor').value,
          brokerEmail: document.getElementById('bi-email').value,
          pin: document.getElementById('bi-pin').value,
        });
        showBanner(`Created Broker Portal Invite ${r.invite.id} (PIN: ${r.invite.pin}).`);
        await refreshAll();
      } catch (err) {
        showBanner(err.message, true);
      }
    });

    document.getElementById('form-add-webhook').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        await api('POST', '/api/webhooks', { url: document.getElementById('wh-url').value, events: ['*'] });
        showBanner('Webhook registered.');
        await refreshAll();
      } catch (err) {
        showBanner(err.message, true);
      }
    });

    document.getElementById('btn-rotate-ed25519').addEventListener('click', async () => {
      try {
        const r = await api('POST', '/api/security/rotate-signing-key', {});
        showBanner(`Ed25519 JWKS rotated cleanly. Active kid: ${r.activeKid}`);
        await refreshAll();
      } catch (err) {
        showBanner(err.message, true);
      }
    });

    document.getElementById('btn-dl-compliance').addEventListener('click', () => downloadExport('/api/exports/compliance.csv'));
    document.getElementById('btn-dl-expiries').addEventListener('click', () => downloadExport('/api/exports/expiries.csv'));
    document.getElementById('btn-dl-audit').addEventListener('click', () => downloadExport('/api/exports/audit.csv'));
    document.getElementById('btn-open-a4').addEventListener('click', () => downloadExport('/api/exports/compliance-pack.html'));
  }

  bindEvents();
  refreshAll();
})();
