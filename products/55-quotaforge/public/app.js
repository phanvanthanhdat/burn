'use strict';

(function () {
  const state = {
    apiKey: '',
    workspace: null,
    radar: null,
    features: [],
    plans: [],
    addons: [],
    customers: [],
    overrides: [],
    vaultArtifacts: [],
    portals: [],
    webhooks: [],
    certificates: [],
  };

  function el(id) {
    return document.getElementById(id);
  }

  function clearNode(node) {
    while (node && node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function makeCell(text, className) {
    const td = document.createElement('td');
    if (className) td.className = className;
    td.textContent = text === null || text === undefined ? '' : String(text);
    return td;
  }

  function makeBadge(text, variant) {
    const span = document.createElement('span');
    span.className = `badge badge-${variant}`;
    span.textContent = String(text);
    return span;
  }

  function showToast(msg, isError) {
    const toast = el('toast');
    toast.textContent = msg;
    toast.classList.toggle('error', Boolean(isError));
    toast.classList.add('visible');
    window.clearTimeout(toast._timer);
    toast._timer = window.setTimeout(() => {
      toast.classList.remove('visible');
    }, 3400);
  }

  function formatUsd(cents) {
    return '$' + (Number(cents || 0) / 100).toLocaleString('en-US', {
      minimumFractionDigits: 2,
      maximumFractionDigits: 2,
    });
  }

  async function api(method, url, body, opts) {
    const headers = {};
    if (state.apiKey) headers.Authorization = `Bearer ${state.apiKey}`;
    const init = { method, headers };
    if (body !== undefined) {
      headers['Content-Type'] = 'application/json';
      init.body = JSON.stringify(body);
    }
    const res = await fetch(url, init);
    if (opts && opts.rawText) {
      const txt = await res.text();
      if (!res.ok) throw new Error(txt || `HTTP ${res.status}`);
      return txt;
    }
    const data = await res.json().catch(() => ({}));
    if (!res.ok && !(opts && opts.allowError)) {
      throw new Error(data.error || `HTTP ${res.status}`);
    }
    return data;
  }

  function switchView(viewId) {
    const panels = document.querySelectorAll('.view-panel');
    for (const p of panels) {
      p.classList.toggle('active', p.id === `view-${viewId}`);
    }
    const buttons = document.querySelectorAll('.nav-btn');
    for (const b of buttons) {
      b.classList.toggle('active', b.dataset.view === viewId);
    }
  }

  function renderOverview() {
    const kpis = el('overviewKpis');
    clearNode(kpis);
    if (!state.radar) return;
    const s = state.radar.summary;
    const cards = [
      { label: 'Posture Score', value: `${state.radar.postureScore}/100`, sub: state.radar.globalEntitlementFreeze ? 'FROZEN' : 'Healthy' },
      { label: 'Tracked MRR', value: formatUsd(s.totalMrrCents), sub: `${s.totalCustomers} active tenants` },
      { label: 'Expansion Signals', value: String(s.expansionSignalsCount), sub: '>=80% quota utilization' },
      { label: 'Active Overrides', value: String(s.activeOverrides), sub: `${s.pendingOverrides} pending SoD` },
      { label: 'Allocated Seats', value: String(s.totalActiveSeats), sub: `${s.totalPlans} versioned plans` },
    ];
    for (const item of cards) {
      const card = document.createElement('div');
      card.className = 'kpi-card';
      const lbl = document.createElement('div');
      lbl.className = 'kpi-label';
      lbl.textContent = item.label;
      const val = document.createElement('div');
      val.className = 'kpi-value';
      val.textContent = item.value;
      const sub = document.createElement('div');
      sub.className = 'kpi-sub';
      sub.textContent = item.sub;
      card.append(lbl, val, sub);
      kpis.appendChild(card);
    }

    const expBody = el('expansionSignalsBody');
    clearNode(expBody);
    for (const sig of state.radar.expansionSignals || []) {
      const tr = document.createElement('tr');
      tr.appendChild(makeCell(`${sig.companyName} (${sig.tenantId})`));
      tr.appendChild(makeCell(sig.featureKey));
      tr.appendChild(makeCell(`${sig.used} / ${sig.limit} (${sig.utilizationPct}%)`));
      const tdSev = document.createElement('td');
      tdSev.appendChild(makeBadge(sig.severity, sig.utilizationPct >= 95 ? 'danger' : 'warn'));
      tr.appendChild(tdSev);
      expBody.appendChild(tr);
    }
    if ((state.radar.expansionSignals || []).length === 0) {
      const tr = document.createElement('tr');
      tr.appendChild(makeCell('No tenants above 80% quota threshold'));
      expBody.appendChild(tr);
    }

    const ovBody = el('radarOverridesBody');
    clearNode(ovBody);
    for (const ov of state.overrides.filter((o) => o.status === 'requested' || o.status === 'approved')) {
      const tr = document.createElement('tr');
      tr.appendChild(makeCell(ov.contractRef));
      tr.appendChild(makeCell(ov.tenantId));
      const tdSt = document.createElement('td');
      tdSt.appendChild(makeBadge(ov.status, ov.status === 'approved' ? 'ok' : 'warn'));
      tr.appendChild(tdSt);
      tr.appendChild(makeCell((ov.expiresAt || '').slice(0, 10)));
      ovBody.appendChild(tr);
    }
  }

  function renderCatalog() {
    const fBody = el('featuresTableBody');
    clearNode(fBody);
    for (const f of state.features) {
      const tr = document.createElement('tr');
      tr.appendChild(makeCell(f.key));
      tr.appendChild(makeCell(f.name));
      const tdType = document.createElement('td');
      tdType.appendChild(makeBadge(f.type, 'info'));
      tr.appendChild(tdType);
      tr.appendChild(makeCell(f.type === 'boolean' ? 'on/off' : `${f.defaultOverageMode} (${f.defaultGraceBufferPct}% grace)`));
      const tdSt = document.createElement('td');
      tdSt.appendChild(makeBadge(f.frozen ? 'frozen' : 'active', f.frozen ? 'danger' : 'ok'));
      tr.appendChild(tdSt);
      fBody.appendChild(tr);
    }

    const pBody = el('plansTableBody');
    clearNode(pBody);
    for (const p of state.plans) {
      const tr = document.createElement('tr');
      tr.appendChild(makeCell(`${p.name} (${p.key})`));
      tr.appendChild(makeCell(p.extendsPlanKey || '—'));
      tr.appendChild(makeCell(formatUsd(p.monthlyPriceCents)));
      tr.appendChild(makeCell(`v${p.version}`));
      tr.appendChild(makeCell((p.matrixVersionSha256 || '').slice(0, 14)));
      pBody.appendChild(tr);
    }
  }

  function renderCustomers() {
    const cBody = el('customersTableBody');
    clearNode(cBody);
    for (const c of state.customers) {
      const tr = document.createElement('tr');
      tr.appendChild(makeCell(c.tenantId));
      tr.appendChild(makeCell(c.companyName));
      tr.appendChild(makeCell(`${c.planKey} v${c.planVersion}`));
      tr.appendChild(makeCell(formatUsd(c.mrrCents)));
      const tdSt = document.createElement('td');
      tdSt.appendChild(makeBadge(c.status, c.status === 'active' ? 'ok' : 'warn'));
      tr.appendChild(tdSt);

      const tdAct = document.createElement('td');
      const inspectBtn = document.createElement('button');
      inspectBtn.type = 'button';
      inspectBtn.className = 'btn btn-sm';
      inspectBtn.textContent = 'Inspect';
      inspectBtn.addEventListener('click', async () => {
        try {
          const data = await api('GET', `/api/customers/${encodeURIComponent(c.tenantId)}/entitlements`);
          el('tenantDetailOutput').textContent = JSON.stringify(data, null, 2);
        } catch (err) {
          showToast(err.message, true);
        }
      });

      const snapBtn = document.createElement('button');
      snapBtn.type = 'button';
      snapBtn.className = 'btn btn-primary btn-sm';
      snapBtn.textContent = 'Seal QFEN1';
      snapBtn.addEventListener('click', async () => {
        try {
          const data = await api('POST', `/api/customers/${encodeURIComponent(c.tenantId)}/snapshot`, { ttlSeconds: 3600 });
          el('tenantDetailOutput').textContent = JSON.stringify(data.certificate, null, 2);
          showToast(`Sealed QFEN1 certificate for ${c.tenantId}`);
          await loadAll();
        } catch (err) {
          showToast(err.message, true);
        }
      });

      const wrap = document.createElement('div');
      wrap.className = 'action-row';
      wrap.append(inspectBtn, snapBtn);
      tdAct.appendChild(wrap);
      tr.appendChild(tdAct);
      cBody.appendChild(tr);
    }
  }

  function renderOverrides() {
    const body = el('overridesTableBody');
    clearNode(body);
    for (const ov of state.overrides) {
      const tr = document.createElement('tr');
      tr.appendChild(makeCell(ov.contractRef));
      tr.appendChild(makeCell(ov.tenantId));
      tr.appendChild(makeCell(ov.title));
      const tdSt = document.createElement('td');
      const v = ov.status === 'approved' ? 'ok' : ov.status === 'requested' ? 'warn' : 'danger';
      tdSt.appendChild(makeBadge(ov.status, v));
      tr.appendChild(tdSt);
      tr.appendChild(makeCell(`${ov.requestedBy} -> ${ov.approvedBy || 'Pending'}`));

      const tdAct = document.createElement('td');
      const row = document.createElement('div');
      row.className = 'action-row';
      if (ov.status === 'requested') {
        const approveBtn = document.createElement('button');
        approveBtn.type = 'button';
        approveBtn.className = 'btn btn-primary btn-sm';
        approveBtn.textContent = 'Approve';
        approveBtn.addEventListener('click', async () => {
          try {
            await api('POST', `/api/overrides/${encodeURIComponent(ov.id)}/approve`, { notes: 'Approved via Studio' });
            showToast(`Approved override ${ov.contractRef}`);
            await loadAll();
          } catch (err) {
            showToast(err.message, true);
          }
        });
        row.appendChild(approveBtn);
      }
      if (ov.status === 'approved') {
        const revokeBtn = document.createElement('button');
        revokeBtn.type = 'button';
        revokeBtn.className = 'btn btn-danger btn-sm';
        revokeBtn.textContent = 'Revoke';
        revokeBtn.addEventListener('click', async () => {
          try {
            await api('POST', `/api/overrides/${encodeURIComponent(ov.id)}/revoke`, { reason: 'Revoked via Studio' });
            showToast(`Revoked override ${ov.contractRef}`);
            await loadAll();
          } catch (err) {
            showToast(err.message, true);
          }
        });
        row.appendChild(revokeBtn);
      }
      tdAct.appendChild(row);
      tr.appendChild(tdAct);
      body.appendChild(tr);
    }
  }

  function renderVaultAndPortals() {
    const vBody = el('vaultTableBody');
    clearNode(vBody);
    for (const a of state.vaultArtifacts) {
      const tr = document.createElement('tr');
      tr.appendChild(makeCell(a.title));
      tr.appendChild(makeCell(a.tenantId || 'workspace'));
      const tdCl = document.createElement('td');
      tdCl.appendChild(makeBadge(a.classification, 'info'));
      tr.appendChild(tdCl);
      const tdAct = document.createElement('td');
      const decBtn = document.createElement('button');
      decBtn.type = 'button';
      decBtn.className = 'btn btn-sm';
      decBtn.textContent = 'Decrypt';
      decBtn.addEventListener('click', async () => {
        try {
          const res = await api('POST', `/api/vault/artifacts/${encodeURIComponent(a.id)}/decrypt`, { reason: 'Studio audit inspection' });
          el('vaultOutput').textContent = JSON.stringify(res.artifact, null, 2);
        } catch (err) {
          showToast(err.message, true);
        }
      });
      tdAct.appendChild(decBtn);
      tr.appendChild(tdAct);
      vBody.appendChild(tr);
    }

    const pBody = el('portalsTableBody');
    clearNode(pBody);
    for (const p of state.portals) {
      const tr = document.createElement('tr');
      tr.appendChild(makeCell(`/portal/${p.slug}`));
      tr.appendChild(makeCell(p.tenantId));
      tr.appendChild(makeCell(String(p.issuedTokenCount || 0)));
      const tdAct = document.createElement('td');
      const revBtn = document.createElement('button');
      revBtn.type = 'button';
      revBtn.className = 'btn btn-danger btn-sm';
      revBtn.textContent = 'Revoke JTIs';
      revBtn.addEventListener('click', async () => {
        try {
          const res = await api('POST', `/api/portals/${encodeURIComponent(p.id)}/revoke-tokens`, {});
          showToast(`Revoked ${res.revokedCount} portal token(s)`);
          await loadAll();
        } catch (err) {
          showToast(err.message, true);
        }
      });
      tdAct.appendChild(revBtn);
      tr.appendChild(tdAct);
      pBody.appendChild(tr);
    }
  }

  function renderGovernance() {
    const wBody = el('webhooksTableBody');
    clearNode(wBody);
    for (const w of state.webhooks) {
      const tr = document.createElement('tr');
      tr.appendChild(makeCell(w.name));
      tr.appendChild(makeCell(w.url));
      tr.appendChild(makeCell((w.events || []).join(', ')));
      wBody.appendChild(tr);
    }

    const cBody = el('certsTableBody');
    clearNode(cBody);
    for (const c of state.certificates.slice(0, 20)) {
      const tr = document.createElement('tr');
      const tdType = document.createElement('td');
      tdType.appendChild(makeBadge(c.certType, 'ok'));
      tr.appendChild(tdType);
      tr.appendChild(makeCell(c.certId));
      tr.appendChild(makeCell(c.kid));
      tr.appendChild(makeCell((c.issuedAt || '').slice(0, 19)));
      tr.appendChild(makeCell((c.payloadSha256 || '').slice(0, 16)));
      cBody.appendChild(tr);
    }
  }

  async function loadAll() {
    if (!state.apiKey) return;
    try {
      const [wsRes, radarRes, featRes, planRes, addonRes, custRes, ovRes, vaultRes, prtRes, whRes, certRes] = await Promise.all([
        api('GET', '/api/workspace'),
        api('GET', '/api/radar'),
        api('GET', '/api/features'),
        api('GET', '/api/plans'),
        api('GET', '/api/addons'),
        api('GET', '/api/customers'),
        api('GET', '/api/overrides'),
        api('GET', '/api/vault/artifacts'),
        api('GET', '/api/portals'),
        api('GET', '/api/webhooks'),
        api('GET', '/api/certificates'),
      ]);
      state.workspace = wsRes.workspace;
      state.radar = radarRes;
      state.features = featRes.features || [];
      state.plans = planRes.plans || [];
      state.addons = addonRes.addons || [];
      state.customers = custRes.customers || [];
      state.overrides = ovRes.overrides || [];
      state.vaultArtifacts = vaultRes.artifacts || [];
      state.portals = prtRes.portals || [];
      state.webhooks = whRes.webhooks || [];
      state.certificates = certRes.certificates || [];

      el('workspaceTitle').textContent = state.workspace.name;
      el('sessionStatus').textContent = `Connected (${wsRes.actor.role})`;
      el('toggleFreezeBtn').textContent = state.workspace.globalEntitlementFreeze ? 'Unfreeze Workspace' : 'Global Freeze';

      renderOverview();
      renderCatalog();
      renderCustomers();
      renderOverrides();
      renderVaultAndPortals();
      renderGovernance();
    } catch (err) {
      showToast(err.message, true);
    }
  }

  async function init() {
    for (const btn of document.querySelectorAll('.nav-btn')) {
      btn.addEventListener('click', () => switchView(btn.dataset.view));
    }

    el('connectBtn').addEventListener('click', async () => {
      state.apiKey = el('apiKeyInput').value.trim();
      await loadAll();
    });

    el('refreshAllBtn').addEventListener('click', () => loadAll());

    el('sweepRadarBtn').addEventListener('click', async () => {
      try {
        const res = await api('POST', '/api/radar/sweep', {});
        showToast(`Sweep done: ${res.revertedOverrides.length} expired, ${res.alertsFired.length} alerts`);
        await loadAll();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    el('toggleFreezeBtn').addEventListener('click', async () => {
      try {
        const nextFrozen = !(state.workspace && state.workspace.globalEntitlementFreeze);
        await api('POST', '/api/workspace/freeze', { frozen: nextFrozen, reason: 'Toggled from Studio UI' });
        showToast(nextFrozen ? 'Workspace entitlements frozen' : 'Workspace entitlements unfrozen');
        await loadAll();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    el('issuePostureBtn').addEventListener('click', async () => {
      try {
        const res = await api('POST', '/api/posture/certificate', {});
        showToast(`Issued QFPS1 certificate ${res.certificate.certId}`);
        await loadAll();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    el('createFeatureForm').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      try {
        await api('POST', '/api/features', {
          key: el('featKey').value.trim(),
          name: el('featName').value.trim(),
          type: el('featType').value,
          defaultOverageMode: el('featOverage').value,
        });
        el('createFeatureForm').reset();
        showToast('Feature registered');
        await loadAll();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    el('migrationPreviewForm').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      try {
        const fromKey = el('migFrom').value.trim();
        const toPlanKey = el('migTo').value.trim();
        const res = await api('POST', `/api/plans/${encodeURIComponent(fromKey)}/migrate/preview`, { toPlanKey });
        el('migrationOutput').textContent = JSON.stringify(res, null, 2);
      } catch (err) {
        showToast(err.message, true);
      }
    });

    el('createCustomerForm').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      try {
        await api('POST', '/api/customers', {
          tenantId: el('custTenantId').value.trim(),
          companyName: el('custCompany').value.trim(),
          planKey: el('custPlan').value.trim(),
          contactEmail: el('custEmail').value.trim(),
        });
        el('createCustomerForm').reset();
        showToast('Customer provisioned');
        await loadAll();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    el('allocateSeatForm').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      try {
        const tenantId = el('seatTenantId').value.trim();
        const res = await api('POST', `/api/customers/${encodeURIComponent(tenantId)}/seats/allocate`, {
          featureKey: el('seatFeatureKey').value.trim(),
          userId: el('seatUserId').value.trim(),
          userEmail: el('seatUserEmail').value.trim(),
        });
        el('tenantDetailOutput').textContent = JSON.stringify(res, null, 2);
        showToast('Seat allocated');
        await loadAll();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    el('requestOverrideForm').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      try {
        const days = Number(el('ovDays').value) || 90;
        const expiresAt = new Date(Date.now() + days * 86400 * 1000).toISOString();
        const fKey = el('ovFeatureKey').value.trim();
        await api('POST', '/api/overrides', {
          tenantId: el('ovTenantId').value.trim(),
          contractRef: el('ovContractRef').value.trim(),
          title: el('ovTitle').value.trim(),
          justification: el('ovJustification').value.trim(),
          featureOverrides: {
            [fKey]: { enabled: true, limit: Number(el('ovLimit').value) },
          },
          expiresAt,
        });
        showToast('Override requested (awaiting independent SoD approval)');
        await loadAll();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    el('simulatorForm').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      try {
        const mode = el('simMode').value;
        const payload = {
          tenantId: el('simTenant').value.trim(),
          featureKey: el('simFeature').value.trim(),
          amount: Number(el('simAmount').value),
        };
        const route = mode === 'consume'
          ? '/api/entitlements/consume'
          : mode === 'gate'
            ? '/api/gates/evaluate'
            : '/api/entitlements/check';
        const res = await api('POST', route, payload, { allowError: true });
        el('simulatorOutput').textContent = JSON.stringify(res, null, 2);
        await loadAll();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    el('storeVaultForm').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      try {
        await api('POST', '/api/vault/artifacts', {
          title: el('vTitle').value.trim(),
          tenantId: el('vTenant').value.trim() || null,
          classification: el('vClass').value,
          content: el('vContent').value,
        });
        el('storeVaultForm').reset();
        showToast('Encrypted & stored in AES-256-GCM vault');
        await loadAll();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    el('rotateKekBtn').addEventListener('click', async () => {
      try {
        const res = await api('POST', '/api/vault/rotate-kek', {});
        showToast(`Rotated vault KEK (${res.rewrappedCount} artifacts re-wrapped)`);
        await loadAll();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    el('createPortalForm').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      try {
        await api('POST', '/api/portals', {
          tenantId: el('pTenant').value.trim(),
          slug: el('pSlug').value.trim(),
          pin: el('pPin').value.trim(),
        });
        el('createPortalForm').reset();
        showToast('Customer Plan Inspector portal created');
        await loadAll();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    el('rotateJwksBtn').addEventListener('click', async () => {
      try {
        const res = await api('POST', '/api/jwks/rotate', {});
        el('govOutput').textContent = JSON.stringify(res, null, 2);
        showToast(`Rotated Ed25519 signing key to ${res.activeKid}`);
      } catch (err) {
        showToast(err.message, true);
      }
    });

    el('verifyAuditBtn').addEventListener('click', async () => {
      try {
        const res = await api('GET', '/api/audit/verify');
        el('govOutput').textContent = JSON.stringify(res, null, 2);
        showToast(res.valid ? 'Audit chain verified intact' : 'Audit chain tamper detected!', !res.valid);
      } catch (err) {
        showToast(err.message, true);
      }
    });

    el('exportEntCsvBtn').addEventListener('click', async () => {
      try {
        const csv = await api('GET', '/api/exports/entitlements.csv', undefined, { rawText: true });
        el('govOutput').textContent = csv.slice(0, 2000);
        showToast('Loaded Entitlements CSV preview');
      } catch (err) {
        showToast(err.message, true);
      }
    });

    el('exportOvCsvBtn').addEventListener('click', async () => {
      try {
        const csv = await api('GET', '/api/exports/overrides.csv', undefined, { rawText: true });
        el('govOutput').textContent = csv.slice(0, 2000);
        showToast('Loaded Overrides CSV preview');
      } catch (err) {
        showToast(err.message, true);
      }
    });

    el('exportPackHtmlBtn').addEventListener('click', async () => {
      try {
        const html = await api('GET', '/api/exports/entitlement-pack.html', undefined, { rawText: true });
        const blob = new Blob([html], { type: 'text/html;charset=utf-8' });
        const url = URL.createObjectURL(blob);
        window.open(url, '_blank', 'noopener');
      } catch (err) {
        showToast(err.message, true);
      }
    });

    el('registerWebhookForm').addEventListener('submit', async (ev) => {
      ev.preventDefault();
      try {
        const res = await api('POST', '/api/webhooks', {
          name: el('whName').value.trim(),
          url: el('whUrl').value.trim(),
        });
        el('registerWebhookForm').reset();
        el('govOutput').textContent = JSON.stringify({ registered: res.webhook.id, secret: res.webhook.secret }, null, 2);
        showToast('Webhook registered');
        await loadAll();
      } catch (err) {
        showToast(err.message, true);
      }
    });

    // Auto-connect demo key if exposed in local demo mode
    try {
      const pub = await fetch('/api/public/summary').then((r) => r.json());
      if (pub.demoCredentials && pub.demoCredentials.adminKey) {
        state.apiKey = pub.demoCredentials.adminKey;
        el('apiKeyInput').value = state.apiKey;
        await loadAll();
      }
    } catch {
      // ignore offline boot
    }
  }

  document.addEventListener('DOMContentLoaded', init);
})();
