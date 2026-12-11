// ScopeGuard — Agency Command Console Frontend (Zero-Dependency Vanilla JS)

const state = {
  dashboard: null,
  projects: [],
  requests: [],
  changeOrders: [],
  audit: [],
  webhooks: [],
  settings: null
};

const CURRENCY_SYMBOL = {
  USD: '$',
  EUR: '€',
  GBP: '£',
  AUD: 'A$',
  CAD: 'C$',
  SGD: 'S$',
  VND: '₫'
};

function fmtMoney(val, cur = 'USD') {
  const num = Number(val || 0);
  const sym = CURRENCY_SYMBOL[cur] || '$';
  const decimals = cur === 'VND' ? 0 : 2;
  const formatted = num.toLocaleString('en-US', {
    minimumFractionDigits: decimals,
    maximumFractionDigits: decimals
  });
  return cur === 'VND' ? `${formatted} ${sym}` : `${sym}${formatted}`;
}

function fmtMultiCurrency(map = {}) {
  const entries = Object.entries(map).filter(([, v]) => Number(v) > 0);
  if (entries.length === 0) return '$0.00';
  return entries.map(([cur, v]) => fmtMoney(v, cur)).join(' + ');
}

function esc(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function showToast(msg, isError = false) {
  const el = document.getElementById('toast');
  el.textContent = msg;
  el.className = `toast ${isError ? 'error' : ''}`;
  setTimeout(() => {
    el.className = 'toast hidden';
  }, 3600);
}

async function api(method, url, body = null) {
  const opts = { method, headers: { Accept: 'application/json' } };
  if (body !== null) {
    opts.headers['Content-Type'] = 'application/json';
    opts.body = JSON.stringify(body);
  }
  const res = await fetch(url, opts);
  const data = await res.json();
  if (!res.ok) {
    throw new Error(data.error || `HTTP ${res.status}`);
  }
  return data;
}

const VIEW_META = {
  dashboard: {
    title: 'Executive Dashboard',
    subtitle: 'Real-time visibility into recovered revenue, unbilled scope creep, and client sign-offs.'
  },
  projects: {
    title: 'Projects & SOW Baselines',
    subtitle: 'Define baseline contract fees, hourly rates, deliverables, and explicit exclusions.'
  },
  intake: {
    title: 'Scope Creep Intake & Triage',
    subtitle: 'Classify raw client Slack/email requests against SOW boundaries and convert in 1 click.'
  },
  'change-orders': {
    title: 'Change Orders & 1-Click Portals',
    subtitle: 'Build itemized change orders, issue signed magic links, and download legal addenda.'
  },
  audit: {
    title: 'SHA-256 Audit Chain & Webhooks',
    subtitle: 'Tamper-evident ledger of every scope event and signed client approval certificate.'
  },
  settings: {
    title: 'Branding & Integrations',
    subtitle: 'Configure white-label agency branding, legal terms, and HMAC webhook endpoints.'
  }
};

function switchView(viewId) {
  document.querySelectorAll('.nav-item').forEach((btn) => {
    btn.classList.toggle('active', btn.dataset.view === viewId);
  });
  document.querySelectorAll('.view').forEach((sec) => {
    sec.classList.toggle('active', sec.id === `view-${viewId}`);
  });
  const meta = VIEW_META[viewId] || VIEW_META.dashboard;
  document.getElementById('viewTitle').textContent = meta.title;
  document.getElementById('viewSubtitle').textContent = meta.subtitle;
}

async function refreshAll() {
  try {
    const [dashboard, reqRes, coRes, auditRes, verifyRes, whRes, settings] = await Promise.all([
      api('GET', '/api/dashboard'),
      api('GET', '/api/requests'),
      api('GET', '/api/change-orders'),
      api('GET', '/api/audit?limit=80'),
      api('GET', '/api/audit/verify'),
      api('GET', '/api/webhooks/deliveries'),
      api('GET', '/api/settings')
    ]);

    state.dashboard = dashboard;
    state.projects = dashboard.projects || [];
    state.requests = reqRes.requests || [];
    state.changeOrders = coRes.changeOrders || [];
    state.audit = auditRes.entries || [];
    state.webhooks = whRes.deliveries || [];
    state.settings = settings;

    renderHeaderBranding();
    renderDashboard();
    renderProjects();
    renderRequests();
    renderChangeOrders();
    renderAudit(verifyRes);
    renderSettings();
    populateProjectSelects();
  } catch (err) {
    showToast(err.message, true);
  }
}

function renderHeaderBranding() {
  const s = state.settings;
  if (!s) return;
  document.getElementById('sidebarAgencyName').textContent = s.agencyName || 'ScopeGuard';
  document.getElementById('sidebarInitials').textContent = s.agencyInitials || 'SG';
  const pill = document.getElementById('sidebarIntegrity');
  const valid = state.dashboard?.kpis?.auditIntegrityValid;
  pill.textContent = valid
    ? `SHA-256 Chain Verified (${state.dashboard.kpis.auditEntriesCount} events)`
    : 'WARNING: Audit Chain Mismatch!';
  pill.className = `integrity-pill ${valid ? '' : 'bad'}`;
}

function renderDashboard() {
  const k = state.dashboard.kpis;
  const kpisHtml = `
    <div class="kpi-card">
      <div class="kpi-label">Revenue Protected (Approved)</div>
      <div class="kpi-value accent">${esc(fmtMultiCurrency(k.approvedByCurrency))}</div>
      <div class="kpi-sub">${k.approvedChangeOrders} signed change orders</div>
    </div>
    <div class="kpi-card">
      <div class="kpi-label">Pending Client Sign-Off</div>
      <div class="kpi-value">${esc(fmtMultiCurrency(k.pendingByCurrency))}</div>
      <div class="kpi-sub">${k.pendingChangeOrders} active change orders</div>
    </div>
    <div class="kpi-card">
      <div class="kpi-label">Unbilled Scope Creep Risk</div>
      <div class="kpi-value warn">${esc(fmtMultiCurrency(k.unbilledCreepByCurrency))}</div>
      <div class="kpi-sub">${k.openScopeRequests} open requests in triage</div>
    </div>
    <div class="kpi-card">
      <div class="kpi-label">Avg Gross Margin Saved</div>
      <div class="kpi-value accent">+${k.avgMarginPointsSaved}%</div>
      <div class="kpi-sub">Avg client approval: ${k.avgTurnaroundMinutes} min</div>
    </div>
  `;
  document.getElementById('dashboardKpis').innerHTML = kpisHtml;

  const projRows = state.projects
    .map((p) => {
      const h = p.health;
      return `
        <tr>
          <td>
            <strong>${esc(p.name)}</strong>
            <div class="muted">${esc(p.code)} · ${esc(p.clientName)}</div>
          </td>
          <td>${esc(fmtMoney(h.baselineValue, p.currency))}<div class="muted">${h.baselineHours}h</div></td>
          <td><strong>${esc(fmtMoney(h.approvedValue, p.currency))}</strong><div class="muted">${h.approvedChangeOrderCount} COs (+${h.approvedHours}h)</div></td>
          <td>
            ${esc(fmtMoney(h.pendingValue + h.unbilledCreepValue, p.currency))}
            <div class="muted">${h.openScopeRequestCount} open reqs · ${h.unapprovedExposurePct}% exposure</div>
          </td>
          <td>
            <strong>${h.protectedMarginPct}%</strong> protected
            <div class="muted">vs ${h.erodedMarginIfAbsorbedPct}% if absorbed (+${h.marginPointsSaved} pts)</div>
          </td>
          <td>
            ${esc(h.revisedEndDate || p.baselineEndDate)}
            <div class="muted">+${h.approvedImpactDays}d approved</div>
          </td>
          <td><span class="badge badge-${esc(h.healthStatus)}">${esc(h.healthStatus)} (${h.riskScore})</span></td>
        </tr>`;
    })
    .join('');
  document.getElementById('dashboardProjectsBody').innerHTML = projRows;

  const coRows = state.changeOrders.slice(0, 6).map(renderCoRow).join('');
  document.getElementById('dashboardCoBody').innerHTML = coRows;
}

function renderCoRow(co) {
  const portalUrl = co.portalToken ? `${window.location.origin}/portal/${co.portalToken}` : '';
  const actions = [];
  if (co.status === 'DRAFT' || co.status === 'REVISION_REQUESTED') {
    actions.push(`<button class="btn btn-sm btn-primary" data-action="send-co" data-id="${esc(co.id)}">Issue Magic Link</button>`);
  }
  if (co.status === 'REVISION_REQUESTED') {
    actions.push(`<button class="btn btn-sm btn-secondary" data-action="revise-co" data-id="${esc(co.id)}">Bump to v${co.version + 1}</button>`);
  }
  if (portalUrl) {
    actions.push(`<a class="btn btn-sm btn-secondary" href="/portal/${encodeURIComponent(co.portalToken)}" target="_blank">Open Client Portal</a>`);
    actions.push(`<button class="btn btn-sm btn-secondary" data-action="copy-link" data-url="${esc(portalUrl)}">Copy Link</button>`);
  }
  actions.push(`<a class="btn btn-sm btn-secondary" href="/api/change-orders/${encodeURIComponent(co.id)}/document" target="_blank">Addendum HTML</a>`);

  return `
    <tr>
      <td><strong>${esc(co.code)}</strong><div class="muted">v${co.version}</div></td>
      <td>${esc(co.projectName)}<div class="muted">${esc(co.clientName)}</div></td>
      <td>${esc(co.title)}</td>
      <td><strong>${esc(fmtMoney(co.financials.grandTotal, co.financials.currency))}</strong><div class="muted">${co.financials.totalHours}h · ${esc(co.rushLevel)}</div></td>
      <td>+${co.scheduleImpactDays} bus. days</td>
      <td><span class="badge badge-${esc(co.status)}">${esc(co.status)}</span></td>
      <td><div class="actions-row">${actions.join('')}</div></td>
    </tr>`;
}

function renderProjects() {
  const html = state.projects
    .map((p) => {
      const h = p.health;
      return `
        <div class="item-card">
          <div class="item-card-top">
            <div>
              <strong>${esc(p.name)}</strong>
              <div class="muted">${esc(p.code)} · ${esc(p.clientName)} (${esc(p.clientContactName || 'No contact')})</div>
            </div>
            <span class="badge badge-${esc(h.healthStatus)}">${esc(h.healthStatus)}</span>
          </div>
          <div class="muted" style="margin-bottom:8px;">
            Baseline: <strong>${esc(fmtMoney(p.contractValue, p.currency))}</strong> (${p.estimatedHours}h @ ${esc(fmtMoney(p.hourlyRate, p.currency))}/hr) ·
            Revised: <strong>${esc(fmtMoney(h.revisedContractValue, p.currency))}</strong> ·
            End Date: <strong>${esc(h.revisedEndDate)}</strong>
          </div>
          <div class="muted" style="margin-bottom:8px;">
            <strong>Explicit Exclusions (${(p.exclusions || []).length}):</strong> ${(p.exclusions || []).map(esc).join(' · ') || 'None'}
          </div>
          <div class="actions-row">
            <a class="btn btn-sm btn-secondary" href="/api/projects/${encodeURIComponent(p.id)}/audit-bundle" target="_blank">Download Audit Bundle JSON</a>
          </div>
        </div>`;
    })
    .join('');
  document.getElementById('projectsCards').innerHTML = html || '<p class="muted">No projects yet.</p>';
}

function renderRequests() {
  const html = state.requests
    .map((r) => {
      const t = r.triage || {};
      return `
        <div class="item-card">
          <div class="item-card-top">
            <div>
              <strong>${esc(r.title)}</strong>
              <div class="muted">${esc(r.projectCode)} · ${esc(r.requestedBy)} via ${esc(r.sourceChannel)} · Est. ${r.estimatedHours}h (${esc(fmtMoney(t.estimatedCost, r.currency))})</div>
            </div>
            <span class="badge badge-${esc(t.classification || 'BOUNDARY_REVIEW')}">${esc(t.classification || 'TRIAGED')}</span>
          </div>
          <p class="muted" style="margin:6px 0;">${esc(r.description)}</p>
          <div class="muted" style="margin-bottom:10px;">
            <strong>Triage Verdict:</strong> ${(t.reasons || []).map(esc).join(' ')}
          </div>
          <div class="actions-row">
            ${
              r.convertedChangeOrderId
                ? `<span class="badge badge-CONVERTED">Converted to ${esc(r.convertedChangeOrderId)}</span>`
                : `<button class="btn btn-sm btn-primary" data-action="convert-req" data-id="${esc(r.id)}">1-Click Convert to Change Order</button>`
            }
          </div>
        </div>`;
    })
    .join('');
  document.getElementById('requestsList').innerHTML = html || '<p class="muted">No scope requests logged.</p>';
}

function renderChangeOrders() {
  document.getElementById('coTableBody').innerHTML = state.changeOrders.map(renderCoRow).join('');
}

function renderAudit(verifyRes) {
  const banner = document.getElementById('auditVerificationBanner');
  if (verifyRes.valid) {
    banner.className = 'verify-banner';
    banner.textContent = `VERIFIED INTACT — ${verifyRes.auditChain.checked} hash-chained ledger entries & ${verifyRes.certificatesChecked} cryptographic client approval certificates passed SHA-256 verification. Head: ${verifyRes.auditChain.headHash.slice(0, 16)}...`;
  } else {
    banner.className = 'verify-banner bad';
    banner.textContent = `INTEGRITY ALERT — ${verifyRes.auditChain.error || 'Certificate mismatch detected!'}`;
  }

  document.getElementById('auditTableBody').innerHTML = state.audit
    .map(
      (a) => `
      <tr>
        <td class="mono">${esc(a.timestamp)}</td>
        <td><span class="badge badge-DRAFT">${esc(a.eventType)}</span></td>
        <td>${esc(a.actorName)} <span class="muted">(${esc(a.actorType)})</span></td>
        <td>${esc(a.summary)}</td>
        <td class="mono">${esc(a.entryHash.slice(0, 20))}...</td>
      </tr>`
    )
    .join('');

  document.getElementById('webhooksTableBody').innerHTML =
    state.webhooks
      .map(
        (w) => `
      <tr>
        <td class="mono">${esc(w.timestamp)}</td>
        <td>${esc(w.event)}</td>
        <td class="mono">${esc(w.url || '—')}</td>
        <td><span class="badge badge-${esc(w.status)}">${esc(w.status)}</span></td>
        <td class="muted">${esc(w.httpStatus || w.error || '—')}</td>
      </tr>`
      )
      .join('') || '<tr><td colspan="5" class="muted">No webhook deliveries yet. Configure a Webhook URL in Settings.</td></tr>';
}

function renderSettings() {
  const form = document.getElementById('settingsForm');
  const s = state.settings;
  if (!s) return;
  for (const key of [
    'agencyName',
    'agencyInitials',
    'agencyEmail',
    'agencyWebsite',
    'defaultHourlyRate',
    'defaultExpiryDays',
    'webhookUrl',
    'webhookSecret',
    'defaultTerms'
  ]) {
    if (form.elements[key]) {
      form.elements[key].value = s[key] ?? '';
    }
  }
}

function populateProjectSelects() {
  const opts = state.projects
    .map((p) => `<option value="${esc(p.id)}">${esc(p.code)} — ${esc(p.name)} (${esc(p.currency)} ${p.hourlyRate}/hr)</option>`)
    .join('');
  document.getElementById('reqProjectSelect').innerHTML = opts;
  document.getElementById('coProjectSelect').innerHTML = opts;
}

function addLineItemRow(defaults = {}) {
  const container = document.getElementById('coLineItems');
  const row = document.createElement('div');
  row.className = 'line-item-row';
  row.innerHTML = `
    <input type="text" class="li-title" placeholder="Deliverable title" required value="${esc(defaults.title || '')}" />
    <select class="li-type">
      <option value="hourly">Hourly</option>
      <option value="fixed">Fixed Fee</option>
      <option value="milestone">Milestone</option>
    </select>
    <input type="number" class="li-qty" min="0.5" step="0.5" placeholder="Qty/Hrs" required value="${esc(defaults.quantity || 8)}" />
    <input type="number" class="li-rate" min="0" step="1" placeholder="Rate" required value="${esc(defaults.unitRate || 165)}" />
    <button type="button" class="btn btn-sm btn-secondary li-remove">×</button>
  `;
  row.querySelector('.li-remove').addEventListener('click', () => {
    if (container.children.length > 1) row.remove();
  });
  container.appendChild(row);
}

function bindEvents() {
  document.querySelectorAll('.nav-item').forEach((btn) => {
    btn.addEventListener('click', () => switchView(btn.dataset.view));
  });

  document.getElementById('btnRefresh').addEventListener('click', () => {
    refreshAll().then(() => showToast('Workspace synced.'));
  });

  document.getElementById('btnQuickCO').addEventListener('click', () => {
    switchView('change-orders');
  });

  document.getElementById('btnAddLineItem').addEventListener('click', () => addLineItemRow());

  document.getElementById('btnVerifyAudit').addEventListener('click', async () => {
    const res = await api('GET', '/api/audit/verify');
    renderAudit(res);
    showToast(res.valid ? 'SHA-256 ledger & certificates verified!' : 'Integrity check failed!', !res.valid);
  });

  document.getElementById('projectForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    const payload = {
      name: fd.get('name'),
      clientName: fd.get('clientName'),
      clientContactName: fd.get('clientContactName'),
      clientContactEmail: fd.get('clientContactEmail'),
      currency: fd.get('currency'),
      contractValue: Number(fd.get('contractValue')),
      hourlyRate: Number(fd.get('hourlyRate')),
      blendedCostRate: Number(fd.get('blendedCostRate')),
      estimatedHours: Number(fd.get('estimatedHours')),
      baselineEndDate: fd.get('baselineEndDate'),
      includedDeliverables: String(fd.get('includedDeliverables') || '').split('\n').filter(Boolean),
      exclusions: String(fd.get('exclusions') || '').split('\n').filter(Boolean)
    };
    try {
      await api('POST', '/api/projects', payload);
      e.target.reset();
      showToast('Project SOW baseline registered.');
      await refreshAll();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById('requestForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    try {
      const created = await api('POST', '/api/requests', {
        projectId: fd.get('projectId'),
        title: fd.get('title'),
        description: fd.get('description'),
        requestedBy: fd.get('requestedBy'),
        sourceChannel: fd.get('sourceChannel'),
        estimatedHours: Number(fd.get('estimatedHours'))
      });
      e.target.reset();
      showToast(`Triaged as ${created.triage.classification}`);
      await refreshAll();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById('coForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    const items = Array.from(document.querySelectorAll('#coLineItems .line-item-row')).map((row) => ({
      title: row.querySelector('.li-title').value,
      billingType: row.querySelector('.li-type').value,
      quantity: Number(row.querySelector('.li-qty').value),
      unitRate: Number(row.querySelector('.li-rate').value)
    }));
    try {
      const co = await api('POST', '/api/change-orders', {
        projectId: fd.get('projectId'),
        title: fd.get('title'),
        summary: fd.get('summary'),
        rushLevel: fd.get('rushLevel'),
        scheduleImpactDays: Number(fd.get('scheduleImpactDays')),
        discountPct: Number(fd.get('discountPct')),
        taxPct: Number(fd.get('taxPct')),
        items
      });
      e.target.reset();
      showToast(`Created ${co.code} (${fmtMoney(co.financials.grandTotal, co.financials.currency)}).`);
      await refreshAll();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  document.getElementById('settingsForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    const payload = Object.fromEntries(fd.entries());
    try {
      await api('PATCH', '/api/settings', payload);
      showToast('Agency settings updated.');
      await refreshAll();
    } catch (err) {
      showToast(err.message, true);
    }
  });

  // Delegated actions for tables & cards
  document.body.addEventListener('click', async (e) => {
    const btn = e.target.closest('[data-action]');
    if (!btn) return;
    const action = btn.dataset.action;
    const id = btn.dataset.id;

    try {
      if (action === 'convert-req') {
        const co = await api('POST', `/api/requests/${encodeURIComponent(id)}/convert`, {});
        showToast(`Converted to Draft Change Order ${co.code}!`);
        await refreshAll();
        switchView('change-orders');
      } else if (action === 'send-co') {
        const res = await api('POST', `/api/change-orders/${encodeURIComponent(id)}/send`, {});
        showToast(`Issued 1-click magic link for ${res.changeOrder.code}!`);
        await refreshAll();
      } else if (action === 'revise-co') {
        const res = await api('POST', `/api/change-orders/${encodeURIComponent(id)}/revise`, {});
        showToast(`Bumped ${res.code} to v${res.version} (previous link invalidated).`);
        await refreshAll();
      } else if (action === 'copy-link') {
        const url = btn.dataset.url;
        if (navigator.clipboard) {
          await navigator.clipboard.writeText(url);
          showToast('1-Click client approval link copied!');
        } else {
          showToast(url);
        }
      }
    } catch (err) {
      showToast(err.message, true);
    }
  });
}

// Initialize
const defaultEnd = new Date(Date.now() + 45 * 86400000).toISOString().slice(0, 10);
const dateInput = document.querySelector('#projectForm input[name="baselineEndDate"]');
if (dateInput) dateInput.value = defaultEnd;

addLineItemRow({ title: 'Additional Scope Implementation', quantity: 12, unitRate: 165 });
bindEvents();
refreshAll();
