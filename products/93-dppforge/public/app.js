'use strict';

(function () {
  const els = {
    roleSelect: document.getElementById('roleSelect'),
    actorIdInput: document.getElementById('actorIdInput'),
    yearInput: document.getElementById('yearInput'),
    refreshBtn: document.getElementById('refreshBtn'),
    statusBanner: document.getElementById('statusBanner'),
    kpiGrid: document.getElementById('kpiGrid'),
    esprGroupsBody: document.getElementById('esprGroupsBody'),
    operatorsBody: document.getElementById('operatorsBody'),
    productsBody: document.getElementById('productsBody'),
    passportsBody: document.getElementById('passportsBody'),
    assessmentsBody: document.getElementById('assessmentsBody'),
    unsoldBody: document.getElementById('unsoldBody'),
    disclosuresBody: document.getElementById('disclosuresBody'),
    vaultBody: document.getElementById('vaultBody'),
    invitesBody: document.getElementById('invitesBody'),
    webhooksBody: document.getElementById('webhooksBody'),
    auditBody: document.getElementById('auditBody'),
    auditStatus: document.getElementById('auditStatus'),
    marketGateOutput: document.getElementById('marketGateOutput'),
    simRepairOutput: document.getElementById('simRepairOutput'),
    governanceOutput: document.getElementById('governanceOutput'),
    passportPreviewMeta: document.getElementById('passportPreviewMeta'),
    qrPreviewContainer: document.getElementById('qrPreviewContainer'),
    jsonLdPreview: document.getElementById('jsonLdPreview'),
    sseLog: document.getElementById('sseLog'),
  };

  let currentFreeze = false;

  function setStatus(msg, isError = false) {
    els.statusBanner.textContent = msg;
    els.statusBanner.style.borderColor = isError ? '#ef4444' : '#243456';
  }

  function authHeaders(extra = {}) {
    const role = els.roleSelect.value;
    const actorId = els.actorIdInput.value.trim() || `usr_${role.toLowerCase()}`;
    return {
      'X-Role': role,
      'X-Actor-Id': actorId,
      'X-Actor-Email': `${actorId}@dppforge.eu`,
      ...extra,
    };
  }

  async function api(method, url, body) {
    const opts = { method, headers: authHeaders() };
    if (body !== undefined) {
      opts.headers['Content-Type'] = 'application/json';
      opts.body = JSON.stringify(body);
    }
    const res = await fetch(url, opts);
    const ct = res.headers.get('content-type') || '';
    const data = ct.includes('json') ? await res.json() : await res.text();
    if (!res.ok) {
      const msg = typeof data === 'object' ? `${data.code || res.status}: ${data.error}` : String(data);
      throw new Error(msg);
    }
    return data;
  }

  function makeCell(text) {
    const td = document.createElement('td');
    td.textContent = text === null || text === undefined ? '' : String(text);
    return td;
  }

  function makeBadge(text, variant = '') {
    const span = document.createElement('span');
    span.className = `badge ${variant}`.trim();
    span.textContent = text;
    return span;
  }

  function renderKpis(overview) {
    const items = [
      ['Sealed DPPs', `${overview.sealedPassportCount} / ${overview.passportCount}`],
      ['Avg Repairability', overview.avgRepairabilityDisplay],
      ['Regulated SKUs', String(overview.productCount)],
      ['Operators', String(overview.operatorCount)],
      ['Unsold Ban Breaches', String(overview.prohibitedDestructionCount)],
      ['Art. 24 Certified', String(overview.certifiedDisclosureCount)],
      ['Vault Docs', String(overview.vaultDocumentCount)],
      ['Global Freeze', overview.globalFreezeActive ? 'ACTIVE' : 'CLEAR'],
    ];
    const frag = document.createDocumentFragment();
    for (const [label, value] of items) {
      const card = document.createElement('div');
      card.className = 'kpi-card';
      const l = document.createElement('div');
      l.className = 'kpi-label';
      l.textContent = label;
      const v = document.createElement('div');
      v.className = 'kpi-value';
      v.textContent = value;
      card.appendChild(l);
      card.appendChild(v);
      frag.appendChild(card);
    }
    els.kpiGrid.replaceChildren(frag);
  }

  async function previewPassport(passportId) {
    try {
      const jsonLd = await api('GET', `/api/passports/${encodeURIComponent(passportId)}/jsonld?tier=AUTHORITY_CUSTOMS`);
      els.passportPreviewMeta.textContent = `GS1 Digital Link: ${jsonLd['@id']} | EU Registry URI: ${jsonLd.regulatoryAuthorityData?.euRegistryUri || 'N/A'}`;
      const img = document.createElement('img');
      img.src = `/api/public/passports/${encodeURIComponent(passportId)}/qr.svg`;
      img.alt = `QR code for ${passportId}`;
      els.qrPreviewContainer.replaceChildren(img);
      els.jsonLdPreview.textContent = JSON.stringify(jsonLd, null, 2);
    } catch (err) {
      setStatus(err.message, true);
    }
  }

  async function refreshAll() {
    const year = Number(els.yearInput.value) || 2026;
    try {
      const [ov, grp, ops, prods, asms, dpps, uns, discs, gov, vault, aud] = await Promise.all([
        api('GET', `/api/overview?year=${year}`),
        api('GET', '/api/espr/groups'),
        api('GET', '/api/operators'),
        api('GET', '/api/products'),
        api('GET', '/api/assessments'),
        api('GET', '/api/passports'),
        api('GET', `/api/unsold?year=${year}`),
        api('GET', '/api/disclosures'),
        api('GET', '/api/governance'),
        api('GET', '/api/vault'),
        api('GET', '/api/audit'),
      ]);

      renderKpis(ov.overview);
      currentFreeze = Boolean(gov.governance?.globalFreeze?.active);
      els.governanceOutput.textContent = JSON.stringify(gov.governance, null, 2);

      // Groups
      const grpFrag = document.createDocumentFragment();
      for (const g of grp.groups || []) {
        const tr = document.createElement('tr');
        tr.appendChild(makeCell(g.code));
        tr.appendChild(makeCell(g.defaultGranularity));
        tr.appendChild(makeCell(`${(g.minRepairabilityHundredths / 100).toFixed(2)}/10`));
        tr.appendChild(makeCell(g.annexVIIBanCovered ? `Large: ${g.banEffectiveLarge}` : 'Not Annex VII'));
        grpFrag.appendChild(tr);
      }
      els.esprGroupsBody.replaceChildren(grpFrag);

      // Operators
      const opFrag = document.createDocumentFragment();
      for (const o of ops.operators || []) {
        const tr = document.createElement('tr');
        tr.appendChild(makeCell(o.id));
        tr.appendChild(makeCell(o.legalName));
        tr.appendChild(makeCell(o.eori));
        tr.appendChild(makeCell(o.memberState));
        tr.appendChild(makeCell(o.companySize));
        opFrag.appendChild(tr);
      }
      els.operatorsBody.replaceChildren(opFrag);

      // Products
      const prodFrag = document.createDocumentFragment();
      for (const p of prods.products || []) {
        const tr = document.createElement('tr');
        tr.appendChild(makeCell(p.id));
        tr.appendChild(makeCell(p.sku));
        tr.appendChild(makeCell(p.name));
        tr.appendChild(makeCell(p.gtin14));
        tr.appendChild(makeCell(p.productGroup));
        tr.appendChild(makeCell(p.defaultGranularity));
        prodFrag.appendChild(tr);
      }
      els.productsBody.replaceChildren(prodFrag);

      // Passports
      const dppFrag = document.createDocumentFragment();
      for (const d of dpps.passports || []) {
        const tr = document.createElement('tr');
        tr.appendChild(makeCell(d.id));
        tr.appendChild(makeCell(d.euRegistryUri));
        tr.appendChild(makeCell(d.gtin14));
        tr.appendChild(makeCell(d.granularity));
        const stTd = document.createElement('td');
        stTd.appendChild(makeBadge(d.status, d.status === 'SEALED' ? 'ok' : 'warn'));
        tr.appendChild(stTd);
        tr.appendChild(makeCell(String((d.repairEvents || []).length)));
        const actTd = document.createElement('td');
        const viewBtn = document.createElement('button');
        viewBtn.type = 'button';
        viewBtn.className = 'secondary';
        viewBtn.textContent = 'Inspect QR/JSON-LD';
        viewBtn.addEventListener('click', () => previewPassport(d.id));
        actTd.appendChild(viewBtn);
        if (d.status !== 'SEALED') {
          const sealBtn = document.createElement('button');
          sealBtn.type = 'button';
          sealBtn.textContent = 'Seal DPPP1';
          sealBtn.addEventListener('click', async () => {
            try {
              await api('POST', `/api/passports/${encodeURIComponent(d.id)}/seal`, {});
              setStatus(`Sealed passport ${d.id}`);
              await refreshAll();
            } catch (err) {
              setStatus(err.message, true);
            }
          });
          actTd.appendChild(sealBtn);
        }
        tr.appendChild(actTd);
        dppFrag.appendChild(tr);
      }
      els.passportsBody.replaceChildren(dppFrag);

      // Assessments
      const asmFrag = document.createDocumentFragment();
      for (const a of asms.assessments || []) {
        const tr = document.createElement('tr');
        tr.appendChild(makeCell(a.id));
        tr.appendChild(makeCell(a.productId));
        tr.appendChild(makeCell(a.repairability.indexDisplay));
        tr.appendChild(makeCell(a.repairability.grade));
        tr.appendChild(makeCell(a.circularity.recycledContentPct));
        const stTd = document.createElement('td');
        stTd.appendChild(makeBadge(a.status, a.status === 'VERIFIED' ? 'ok' : 'warn'));
        tr.appendChild(stTd);
        const actTd = document.createElement('td');
        if (a.status !== 'VERIFIED') {
          const vBtn = document.createElement('button');
          vBtn.type = 'button';
          vBtn.textContent = 'Verify DPPR1';
          vBtn.addEventListener('click', async () => {
            try {
              await api('POST', `/api/assessments/${encodeURIComponent(a.id)}/verify`, {});
              setStatus(`Verified assessment ${a.id}`);
              await refreshAll();
            } catch (err) {
              setStatus(err.message, true);
            }
          });
          actTd.appendChild(vBtn);
        }
        tr.appendChild(actTd);
        asmFrag.appendChild(tr);
      }
      els.assessmentsBody.replaceChildren(asmFrag);

      // Unsold Events
      const unsFrag = document.createDocumentFragment();
      for (const e of uns.events || []) {
        const tr = document.createElement('tr');
        tr.appendChild(makeCell(e.id));
        tr.appendChild(makeCell(e.operatorId));
        tr.appendChild(makeCell(e.eventDate));
        tr.appendChild(makeCell(e.productGroup));
        tr.appendChild(makeCell(e.units));
        tr.appendChild(makeCell(e.treatmentOutcome));
        const stTd = document.createElement('td');
        const variant = e.prohibitedDestruction
          ? 'danger'
          : e.complianceStatus === 'DEROGATION_PENDING_APPROVAL'
            ? 'warn'
            : 'ok';
        stTd.appendChild(makeBadge(e.complianceStatus, variant));
        tr.appendChild(stTd);
        const actTd = document.createElement('td');
        if (e.complianceStatus === 'DEROGATION_PENDING_APPROVAL') {
          const apBtn = document.createElement('button');
          apBtn.type = 'button';
          apBtn.textContent = 'Approve Art. 25(5)';
          apBtn.addEventListener('click', async () => {
            try {
              await api('POST', `/api/unsold/${encodeURIComponent(e.id)}/approve`, {});
              setStatus(`Approved derogation ${e.id}`);
              await refreshAll();
            } catch (err) {
              setStatus(err.message, true);
            }
          });
          actTd.appendChild(apBtn);
        }
        tr.appendChild(actTd);
        unsFrag.appendChild(tr);
      }
      els.unsoldBody.replaceChildren(unsFrag);

      // Disclosures
      const discFrag = document.createDocumentFragment();
      for (const d of discs.disclosures || []) {
        const tr = document.createElement('tr');
        tr.appendChild(makeCell(d.id));
        tr.appendChild(makeCell(d.operatorId));
        tr.appendChild(makeCell(String(d.reportingYear)));
        tr.appendChild(makeCell(d.summary?.circularDiversionRatePct || '100%'));
        const stTd = document.createElement('td');
        stTd.appendChild(makeBadge(d.status, d.status === 'CERTIFIED_LOCKED' ? 'ok' : 'warn'));
        tr.appendChild(stTd);
        const actTd = document.createElement('td');
        if (d.status !== 'CERTIFIED_LOCKED') {
          const cBtn = document.createElement('button');
          cBtn.type = 'button';
          cBtn.textContent = 'Certify DPUD1';
          cBtn.addEventListener('click', async () => {
            try {
              await api('POST', `/api/disclosures/${encodeURIComponent(d.id)}/certify`, {});
              setStatus(`Certified & locked disclosure ${d.id}`);
              await refreshAll();
            } catch (err) {
              setStatus(err.message, true);
            }
          });
          actTd.appendChild(cBtn);
        }
        tr.appendChild(actTd);
        discFrag.appendChild(tr);
      }
      els.disclosuresBody.replaceChildren(discFrag);

      // Vault
      const vaultFrag = document.createDocumentFragment();
      for (const v of vault.documents || []) {
        const tr = document.createElement('tr');
        tr.appendChild(makeCell(v.id));
        tr.appendChild(makeCell(v.title));
        tr.appendChild(makeCell(v.operatorId));
        tr.appendChild(makeCell(v.legalHold ? 'LEGAL HOLD' : 'Active'));
        vaultFrag.appendChild(tr);
      }
      els.vaultBody.replaceChildren(vaultFrag);

      // Admin-optional sections (invites & webhooks)
      try {
        const inv = await api('GET', '/api/portal/invites');
        const invFrag = document.createDocumentFragment();
        for (const i of inv.invites || []) {
          const tr = document.createElement('tr');
          tr.appendChild(makeCell(i.id));
          tr.appendChild(makeCell(i.partnerName));
          tr.appendChild(makeCell(i.stakeholderType));
          tr.appendChild(makeCell(i.operatorId));
          tr.appendChild(makeCell(i.active ? 'ACTIVE' : 'REVOKED'));
          const actTd = document.createElement('td');
          if (i.active) {
            const rBtn = document.createElement('button');
            rBtn.type = 'button';
            rBtn.className = 'danger';
            rBtn.textContent = 'Revoke';
            rBtn.addEventListener('click', async () => {
              try {
                await api('POST', `/api/portal/invites/${encodeURIComponent(i.id)}/revoke`, {});
                setStatus(`Revoked portal invite ${i.id}`);
                await refreshAll();
              } catch (err) {
                setStatus(err.message, true);
              }
            });
            actTd.appendChild(rBtn);
          }
          tr.appendChild(actTd);
          invFrag.appendChild(tr);
        }
        els.invitesBody.replaceChildren(invFrag);
      } catch {
        els.invitesBody.replaceChildren();
      }

      try {
        const wh = await api('GET', '/api/webhooks');
        const whFrag = document.createDocumentFragment();
        for (const w of wh.webhooks || []) {
          const tr = document.createElement('tr');
          tr.appendChild(makeCell(w.id));
          tr.appendChild(makeCell(w.name));
          tr.appendChild(makeCell(w.url));
          tr.appendChild(makeCell(w.active ? 'YES' : 'NO'));
          whFrag.appendChild(tr);
        }
        els.webhooksBody.replaceChildren(whFrag);
      } catch {
        els.webhooksBody.replaceChildren();
      }

      // Audit Chain
      els.auditStatus.textContent = `SHA-256 Chain: ${aud.verification.valid ? 'VALID' : 'BROKEN'} (${aud.verification.count} entries | head=${String(aud.verification.headHash || '').slice(0, 16)}...)`;
      const audFrag = document.createDocumentFragment();
      for (const a of (aud.entries || []).slice(0, 25)) {
        const tr = document.createElement('tr');
        tr.appendChild(makeCell(String(a.seq)));
        tr.appendChild(makeCell(a.action));
        tr.appendChild(makeCell(a.actor));
        tr.appendChild(makeCell(a.targetId || '-'));
        tr.appendChild(makeCell(String(a.hash || '').slice(0, 16)));
        audFrag.appendChild(tr);
      }
      els.auditBody.replaceChildren(audFrag);

      setStatus(`Synced EU ESPR studio (${ov.overview.sealedPassportCount} sealed DPPs, year ${year}).`);
    } catch (err) {
      setStatus(err.message, true);
    }
  }

  // Navigation switching
  document.querySelectorAll('.nav-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      document.querySelectorAll('.nav-btn').forEach((b) => b.classList.remove('active'));
      document.querySelectorAll('.view').forEach((v) => v.classList.remove('active'));
      btn.classList.add('active');
      const target = document.getElementById(btn.getAttribute('data-view'));
      if (target) target.classList.add('active');
    });
  });

  // Form bindings
  document.getElementById('marketGateForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const fd = new FormData(ev.target);
    const qs = new URLSearchParams();
    for (const [k, v] of fd.entries()) {
      if (String(v).trim()) qs.set(k, String(v).trim());
    }
    qs.set('year', String(els.yearInput.value || 2026));
    try {
      const res = await api('GET', `/api/market-gate?${qs.toString()}`);
      els.marketGateOutput.textContent = JSON.stringify(res.gate, null, 2);
    } catch (err) {
      els.marketGateOutput.textContent = err.message;
    }
  });

  document.getElementById('operatorForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const body = Object.fromEntries(new FormData(ev.target).entries());
    try {
      await api('POST', '/api/operators', body);
      ev.target.reset();
      await refreshAll();
    } catch (err) {
      setStatus(err.message, true);
    }
  });

  document.getElementById('productForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const body = Object.fromEntries(new FormData(ev.target).entries());
    try {
      await api('POST', '/api/products', body);
      ev.target.reset();
      await refreshAll();
    } catch (err) {
      setStatus(err.message, true);
    }
  });

  document.getElementById('passportForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const body = Object.fromEntries(new FormData(ev.target).entries());
    try {
      const res = await api('POST', '/api/passports', body);
      await previewPassport(res.passport.id);
      await refreshAll();
    } catch (err) {
      setStatus(err.message, true);
    }
  });

  document.getElementById('assessmentForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const fd = Object.fromEntries(new FormData(ev.target).entries());
    const body = {
      productId: fd.productId,
      documentationHundredths: Number(fd.documentationHundredths),
      disassemblyHundredths: Number(fd.disassemblyHundredths),
      sparePartsAvailabilityHundredths: Number(fd.sparePartsAvailabilityHundredths),
      sparePartsPriceRatioHundredths: Number(fd.sparePartsPriceRatioHundredths),
      durabilityReliabilityHundredths: Number(fd.durabilityReliabilityHundredths),
      cradleToGateGramsCo2e: Number(fd.cradleToGateGramsCo2e),
      materials: [
        {
          name: 'Primary Product Material',
          massGrams: Number(fd.massGrams),
          recycledGrams: Number(fd.recycledGrams),
          recyclableGrams: Number(fd.massGrams),
        },
      ],
    };
    try {
      await api('POST', '/api/assessments', body);
      await refreshAll();
    } catch (err) {
      setStatus(err.message, true);
    }
  });

  document.getElementById('simRepairForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const fd = Object.fromEntries(new FormData(ev.target).entries());
    try {
      const res = await api('POST', '/api/calculate-repairability', {
        productGroup: fd.productGroup,
        productPriceEurCents: Number(fd.productPriceEurCents),
        sparePartsBasketEurCents: Number(fd.sparePartsBasketEurCents),
        sparePartsCommitmentYears: Number(fd.sparePartsCommitmentYears),
      });
      els.simRepairOutput.textContent = JSON.stringify(res.calculation, null, 2);
    } catch (err) {
      els.simRepairOutput.textContent = err.message;
    }
  });

  document.getElementById('unsoldForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const fd = Object.fromEntries(new FormData(ev.target).entries());
    try {
      await api('POST', '/api/unsold', {
        operatorId: fd.operatorId,
        productGroup: fd.productGroup,
        eventDate: fd.eventDate,
        units: Number(fd.units),
        unitMassGrams: Number(fd.unitMassGrams),
        unitFairValueEurCents: Number(fd.unitFairValueEurCents),
        treatmentOutcome: fd.treatmentOutcome,
        derogationReason: fd.derogationReason || undefined,
        evidenceVaultDocId: fd.evidenceVaultDocId || undefined,
      });
      await refreshAll();
    } catch (err) {
      setStatus(err.message, true);
    }
  });

  document.getElementById('disclosureForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const fd = Object.fromEntries(new FormData(ev.target).entries());
    try {
      await api('POST', '/api/disclosures', {
        operatorId: fd.operatorId,
        reportingYear: Number(fd.reportingYear),
      });
      await refreshAll();
    } catch (err) {
      setStatus(err.message, true);
    }
  });

  document.getElementById('toggleFreezeBtn').addEventListener('click', async () => {
    try {
      await api('POST', '/api/governance/freeze', {
        active: !currentFreeze,
        reason: !currentFreeze ? 'Market surveillance audit freeze triggered from studio' : null,
      });
      await refreshAll();
    } catch (err) {
      setStatus(err.message, true);
    }
  });

  document.getElementById('runRadarBtn').addEventListener('click', async () => {
    try {
      const res = await api('POST', '/api/radar/run', { reportingYear: Number(els.yearInput.value) || 2026 });
      els.governanceOutput.textContent = JSON.stringify(res.sweep, null, 2);
      await refreshAll();
    } catch (err) {
      setStatus(err.message, true);
    }
  });

  document.getElementById('rotateKeysBtn').addEventListener('click', async () => {
    try {
      const res = await api('POST', '/api/keys/rotate', {});
      els.governanceOutput.textContent = JSON.stringify(res.jwks, null, 2);
    } catch (err) {
      setStatus(err.message, true);
    }
  });

  document.getElementById('vaultForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const body = Object.fromEntries(new FormData(ev.target).entries());
    try {
      await api('POST', '/api/vault', body);
      ev.target.reset();
      await refreshAll();
    } catch (err) {
      setStatus(err.message, true);
    }
  });

  document.getElementById('rotateKekBtn').addEventListener('click', async () => {
    try {
      const res = await api('POST', '/api/vault/rotate-kek', {});
      setStatus(`Rotated Vault KEK: ${res.activeKekId}`);
    } catch (err) {
      setStatus(err.message, true);
    }
  });

  document.getElementById('portalInviteForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const body = Object.fromEntries(new FormData(ev.target).entries());
    try {
      await api('POST', '/api/portal/invites', body);
      ev.target.reset();
      await refreshAll();
    } catch (err) {
      setStatus(err.message, true);
    }
  });

  document.getElementById('webhookForm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const body = Object.fromEntries(new FormData(ev.target).entries());
    try {
      await api('POST', '/api/webhooks', body);
      ev.target.reset();
      await refreshAll();
    } catch (err) {
      setStatus(err.message, true);
    }
  });

  els.refreshBtn.addEventListener('click', refreshAll);
  els.roleSelect.addEventListener('change', refreshAll);

  // Live SSE feed
  if (typeof EventSource !== 'undefined') {
    const es = new EventSource('/api/events');
    const lines = [];
    const pushLine = (label, data) => {
      lines.unshift(`[${new Date().toISOString()}] ${label}: ${data}`);
      els.sseLog.textContent = lines.slice(0, 12).join('\n');
    };
    es.addEventListener('connected', (e) => pushLine('connected', e.data));
    es.addEventListener('passport.sealed', (e) => pushLine('passport.sealed', e.data));
    es.addEventListener('unsold.event_recorded', (e) => pushLine('unsold.event_recorded', e.data));
    es.addEventListener('governance.freeze_toggled', (e) => pushLine('governance.freeze_toggled', e.data));
  }

  refreshAll();
})();
