(function () {
  'use strict';

  const state = {
    apiKey: 'pfg_adm_demo_master_key_2026_proposalforge',
    workspace: null,
    analytics: null,
    proposals: [],
    catalog: [],
    blocks: [],
    templates: [],
    webhooks: [],
    webhookDeliveries: [],
    apiKeys: [],
    signingKeys: [],
    auditEntries: [],
    selectedProposalId: null,
    sse: null,
    liveEvents: []
  };

  const VIEW_TITLES = {
    overview: 'Pipeline & Buyer Intent Overview',
    proposals: 'Proposals & Interactive CPQ Builder',
    approvals: 'Deal Desk Margin Guardrails & Approvals',
    catalog: 'CPQ Product Catalog & Volume Tiers',
    templates: 'Proposal Templates & Reusable Blocks',
    integrations: 'Webhooks, RBAC API Keys & Ed25519 Signing',
    audit: 'Compliance Exports, Certificates & SHA-256 Audit'
  };

  function esc(str) {
    return String(str == null ? '' : str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function fmtMoney(cents, currency = 'USD') {
    const sym = currency === 'EUR' ? '€' : currency === 'GBP' ? '£' : '$';
    const num = Number(cents || 0) / 100;
    return `${num < 0 ? '-' : ''}${sym}${Math.abs(num).toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;
  }

  function toast(msg, isErr = false) {
    const el = document.getElementById('toast');
    el.textContent = msg;
    el.style.borderColor = isErr ? '#f43f5e' : '#10b981';
    el.classList.add('show');
    clearTimeout(toast._t);
    toast._t = setTimeout(() => el.classList.remove('show'), 3600);
  }

  async function api(url, opts = {}) {
    const headers = {
      'X-API-Key': state.apiKey,
      ...(opts.body ? { 'Content-Type': 'application/json' } : {}),
      ...(opts.headers || {})
    };
    const res = await fetch(url, {
      method: opts.method || 'GET',
      headers,
      body: opts.body ? JSON.stringify(opts.body) : undefined
    });
    const text = await res.text();
    let json = null;
    try { json = JSON.parse(text); } catch { json = null; }
    if (!res.ok) {
      throw new Error((json && json.error) || `HTTP ${res.status}`);
    }
    return json;
  }

  function switchView(view) {
    document.querySelectorAll('.view-pane').forEach((p) => p.classList.remove('active'));
    document.querySelectorAll('.nav-btn').forEach((b) => b.classList.remove('active'));
    const pane = document.getElementById(`view-${view}`);
    if (pane) pane.classList.add('active');
    const btn = document.querySelector(`.nav-btn[data-view="${view}"]`);
    if (btn) btn.classList.add('active');
    document.getElementById('viewHeading').textContent = VIEW_TITLES[view] || 'ProposalForge';
  }

  function connectSse() {
    if (state.sse) {
      try { state.sse.close(); } catch {}
    }
    const dot = document.getElementById('sseDot');
    const label = document.getElementById('sseStatusText');
    try {
      const es = new EventSource(`/api/stream?apiKey=${encodeURIComponent(state.apiKey)}`);
      state.sse = es;
      es.addEventListener('connected', () => {
        dot.style.background = '#10b981';
        label.textContent = 'Live SSE Connected';
      });
      const events = [
        'proposal.sent',
        'proposal.viewed',
        'proposal.telemetry',
        'proposal.hot_intent',
        'proposal.selection_changed',
        'proposal.comment_added',
        'proposal.approval_requested',
        'proposal.approved',
        'proposal.accepted',
        'proposal.declined',
        'proposal.expired'
      ];
      events.forEach((evName) => {
        es.addEventListener(evName, (e) => {
          let data = {};
          try { data = JSON.parse(e.data); } catch {}
          state.liveEvents.unshift({ event: evName, data, ts: new Date().toLocaleTimeString() });
          if (state.liveEvents.length > 25) state.liveEvents.length = 25;
          renderLiveFeed();
          refreshAll().catch(() => {});
        });
      });
      es.onerror = () => {
        dot.style.background = '#f59e0b';
        label.textContent = 'Reconnecting SSE...';
      };
    } catch {
      dot.style.background = '#f43f5e';
      label.textContent = 'SSE Unavailable';
    }
  }

  function renderLiveFeed() {
    const wrap = document.getElementById('liveFeedList');
    if (state.liveEvents.length === 0) {
      wrap.innerHTML = '<div class="muted">No live buyer events yet. Open a Deal Room link to watch real-time telemetry arrive here.</div>';
      return;
    }
    wrap.innerHTML = state.liveEvents
      .map(
        (ev) => `
      <div style="padding:8px 0;border-bottom:1px solid var(--border);display:flex;justify-content:space-between;gap:8px;">
        <div>
          <span class="pill pill-viewed">${esc(ev.event)}</span>
          <span style="margin-left:8px;">${esc(ev.data.number || ev.data.proposalId || '')} ${esc(ev.data.clientCompany || '')}</span>
        </div>
        <span class="muted">${esc(ev.ts)}</span>
      </div>`
      )
      .join('');
  }

  function renderOverview() {
    const a = state.analytics;
    if (!a) return;
    document.getElementById('navPendingBadge').textContent = String(a.pendingApprovals || 0);
    document.getElementById('overviewKpis').innerHTML = `
      <div class="kpi-card">
        <div class="kpi-label">Open Pipeline (TCV)</div>
        <div class="kpi-value">${fmtMoney(a.openPipelineTcvCents)}</div>
        <div class="kpi-sub">ACV: ${fmtMoney(a.openPipelineAcvCents)} • ${(a.countsByStatus.sent || 0) + (a.countsByStatus.viewed || 0)} active deals</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Closed-Won (TCV)</div>
        <div class="kpi-value" style="color:#34d399;">${fmtMoney(a.wonTcvCents)}</div>
        <div class="kpi-sub">MRR: ${fmtMoney(a.wonMrrCents)} • Win Rate: ${a.winRatePct}%</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Weighted Gross Margin</div>
        <div class="kpi-value">${a.avgGrossMarginPct}%</div>
        <div class="kpi-sub">Discount Erosion: ${a.avgDiscountErosionPct}%</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Avg Time to Close</div>
        <div class="kpi-value">${a.avgTimeToCloseHours}h</div>
        <div class="kpi-sub">Add-On Attach Rate: ${a.addOnAttachRatePct}%</div>
      </div>
    `;

    const hotWrap = document.getElementById('hotDealsList');
    if (!a.hotDeals || a.hotDeals.length === 0) {
      hotWrap.innerHTML = '<div class="muted">No high-intent open deals yet.</div>';
    } else {
      hotWrap.innerHTML = `<table><thead><tr><th>Deal</th><th>Value</th><th>Intent</th><th>Signals</th></tr></thead><tbody>${a.hotDeals
        .map(
          (d) => `
        <tr>
          <td><strong>${esc(d.clientCompany)}</strong><div class="muted">${esc(d.number)} • ${esc(d.title)}</div></td>
          <td class="num"><strong>${fmtMoney(d.grandTotalTcvCents)}</strong></td>
          <td><span class="pill pill-${esc(d.temperature)}">${d.intentScore}/100 ${esc(d.temperature)}</span></td>
          <td class="muted">${esc((d.signals || []).join(' • ') || 'Active views')}</td>
        </tr>`
        )
        .join('')}</tbody></table>`;
    }

    document.getElementById('repLeaderboard').innerHTML = `<table><thead><tr><th>Rep</th><th class="num">Open</th><th class="num">Won</th><th class="num">Won TCV</th></tr></thead><tbody>${(a.repLeaderboard || [])
      .map(
        (r) => `
      <tr>
        <td><strong>${esc(r.ownerName)}</strong><div class="muted">${esc(r.ownerEmail)}</div></td>
        <td class="num">${r.openCount}</td>
        <td class="num">${r.wonCount}</td>
        <td class="num"><strong>${fmtMoney(r.wonTcvCents)}</strong></td>
      </tr>`
      )
      .join('')}</tbody></table>`;

    document.getElementById('templatePerf').innerHTML = `<table><thead><tr><th>Template</th><th class="num">Used</th><th class="num">Won</th><th class="num">Won TCV</th></tr></thead><tbody>${(a.templatePerformance || [])
      .map(
        (t) => `
      <tr>
        <td><strong>${esc(t.templateName)}</strong></td>
        <td class="num">${t.totalCount}</td>
        <td class="num">${t.wonCount}</td>
        <td class="num"><strong>${fmtMoney(t.wonTcvCents)}</strong></td>
      </tr>`
      )
      .join('')}</tbody></table>`;
  }

  function renderProposals() {
    const q = (document.getElementById('proposalSearchInput').value || '').trim().toLowerCase();
    const st = document.getElementById('proposalStatusFilter').value;
    const filtered = state.proposals.filter((p) => {
      if (st && p.status !== st) return false;
      if (q && !(p.title.toLowerCase().includes(q) || p.clientCompany.toLowerCase().includes(q) || p.number.toLowerCase().includes(q))) return false;
      return true;
    });

    const wrap = document.getElementById('proposalsTableWrap');
    if (filtered.length === 0) {
      wrap.innerHTML = '<div class="muted">No proposals match filter.</div>';
      return;
    }

    wrap.innerHTML = `<table><thead><tr>
      <th>Number &amp; Deal</th>
      <th>Status</th>
      <th class="num">TCV</th>
      <th class="num">Margin</th>
      <th>Intent</th>
      <th>Actions</th>
    </tr></thead><tbody>${filtered
      .map((p) => {
        const active = (p.pricing && p.pricing.active) || {};
        const guard = (p.pricing && p.pricing.guardrails) || {};
        const tel = p.telemetry || {};
        const marginColor = guard.requiresApproval ? '#fbbf24' : '#34d399';
        const actions = [];
        actions.push(`<button class="btn btn-sm" data-inspect="${esc(p.id)}">Inspect</button>`);
        if (['draft', 'approved'].includes(p.status)) {
          if (guard.requiresApproval && p.approval.status !== 'approved') {
            actions.push(`<button class="btn btn-amber btn-sm" data-req-approval="${esc(p.id)}">Request Approval</button>`);
          } else {
            actions.push(`<button class="btn btn-primary btn-sm" data-send="${esc(p.id)}">Send Link</button>`);
          }
        }
        if (p.portalPath && ['sent', 'viewed', 'accepted'].includes(p.status)) {
          actions.push(`<a class="btn btn-emerald btn-sm" href="${esc(p.portalPath)}" target="_blank">Deal Room</a>`);
        }
        if (['sent', 'viewed'].includes(p.status)) {
          actions.push(`<button class="btn btn-rose btn-sm" data-revoke="${esc(p.id)}">Revoke</button>`);
        }
        return `<tr>
          <td>
            <strong>${esc(p.number)}</strong> — ${esc(p.title)}
            <div class="muted">${esc(p.clientCompany)} • ${esc(p.clientName)} ${p.pinProtected ? '• PIN Locked' : ''}</div>
          </td>
          <td><span class="pill pill-${esc(p.status)}">${esc(p.status)}</span></td>
          <td class="num"><strong>${fmtMoney(active.grandTotalTcvCents, p.currency)}</strong><div class="muted">${esc(active.name || '')}</div></td>
          <td class="num" style="color:${marginColor};"><strong>${active.marginPct ?? 0}%</strong><div class="muted">Disc ${((active.effectiveTotalDiscountBps || 0) / 100).toFixed(1)}%</div></td>
          <td><span class="pill pill-${esc(tel.temperature || 'cold')}">${tel.intentScore || 0}/100</span></td>
          <td><div class="row-actions">${actions.join('')}</div></td>
        </tr>`;
      })
      .join('')}</tbody></table>`;

    wrap.querySelectorAll('[data-inspect]').forEach((b) =>
      b.addEventListener('click', () => inspectProposal(b.getAttribute('data-inspect')))
    );
    wrap.querySelectorAll('[data-send]').forEach((b) =>
      b.addEventListener('click', async () => {
        try {
          const res = await api(`/api/proposals/${b.getAttribute('data-send')}/send`, { method: 'POST', body: { ttlDays: 30 } });
          toast(`Proposal sent! Deal Room ready at ${res.portalPath}`);
          await refreshAll();
          inspectProposal(res.proposal.id);
        } catch (err) {
          toast(err.message, true);
        }
      })
    );
    wrap.querySelectorAll('[data-req-approval]').forEach((b) =>
      b.addEventListener('click', async () => {
        try {
          await api(`/api/proposals/${b.getAttribute('data-req-approval')}/request-approval`, {
            method: 'POST',
            body: { notes: 'Requested via Revenue Command Studio' }
          });
          toast('Submitted to Deal Desk approval queue.');
          await refreshAll();
        } catch (err) {
          toast(err.message, true);
        }
      })
    );
    wrap.querySelectorAll('[data-revoke]').forEach((b) =>
      b.addEventListener('click', async () => {
        try {
          await api(`/api/proposals/${b.getAttribute('data-revoke')}/revoke`, {
            method: 'POST',
            body: { reason: 'Revoked by account team' }
          });
          toast('Proposal link revoked (410 Gone).');
          await refreshAll();
        } catch (err) {
          toast(err.message, true);
        }
      })
    );
  }

  async function inspectProposal(id) {
    state.selectedProposalId = id;
    try {
      const [pRes, tRes] = await Promise.all([
        api(`/api/proposals/${id}`),
        api(`/api/proposals/${id}/telemetry`)
      ]);
      const p = pRes.proposal;
      const tel = tRes.summary;
      const active = p.pricing.active || {};
      document.getElementById('inspectorSubtitle').textContent = `${p.number} • v${p.version} • ${p.status.toUpperCase()}`;

      const sectionsTelemetryHtml = (tel.sections || []).length
        ? tel.sections
            .map((s) => `<div style="display:flex;justify-content:space-between;padding:4px 0;border-bottom:1px solid var(--border);"><span>${esc(s.sectionTitle)}</span><span class="mono">${Math.round(s.dwellMs / 1000)}s (${s.views} views)</span></div>`)
            .join('')
        : '<div class="muted">No section dwell events yet.</div>';

      const certHtml = p.acceptance && p.acceptance.certificate
        ? `<div class="alert-box alert-ok">
            <strong>Ed25519 Certificate Sealed:</strong> ${esc(p.acceptance.certificate.claims.certId)}<br/>
            Signer: ${esc(p.acceptance.signerName)} (${esc(p.acceptance.signerEmail)}) • PO: ${esc(p.acceptance.poNumber || 'N/A')}
            <div class="mono" style="margin-top:6px;word-break:break-all;">${esc(p.acceptance.certificate.certificate)}</div>
          </div>`
        : '';

      const commentsHtml = (p.comments || []).length
        ? p.comments
            .map((c) => `<div style="padding:6px 0;border-bottom:1px solid var(--border);"><strong>${esc(c.authorName)}</strong> <span class="pill ${c.visibility === 'internal' ? 'pill-pending_approval' : 'pill-viewed'}">${esc(c.visibility)}</span><div>${esc(c.body)}</div></div>`)
            .join('')
        : '<div class="muted">No comments yet.</div>';

      document.getElementById('proposalInspectorBody').innerHTML = `
        <div style="margin-bottom:12px;">
          <strong>${esc(p.title)}</strong> (${esc(p.clientCompany)})
          <div class="muted">TCV: ${fmtMoney(active.grandTotalTcvCents, p.currency)} • Internal Cost: ${fmtMoney(active.totalCostCents, p.currency)} • Gross Profit: ${fmtMoney(active.grossProfitCents, p.currency)} (${active.marginPct}%)</div>
        </div>
        ${certHtml}
        <div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:12px;">
          ${p.portalPath ? `<a class="btn btn-emerald btn-sm" href="${esc(p.portalPath)}" target="_blank">Open Buyer Deal Room</a>` : ''}
          <button class="btn btn-sm" id="inspPrintBtn">Open Printable A4 HTML</button>
        </div>
        <h3 style="margin:12px 0 6px;">Buyer Telemetry (Intent ${tel.intentScore}/100 • ${esc(tel.temperature)})</h3>
        ${sectionsTelemetryHtml}
        <h3 style="margin:14px 0 6px;">Comments &amp; Internal Whisper Notes</h3>
        ${commentsHtml}
        <form id="inspCommentForm" style="margin-top:10px;display:flex;gap:6px;flex-wrap:wrap;">
          <input id="inspCommentBody" placeholder="Add internal whisper note or reply to buyer..." style="flex:1;min-width:180px;" required />
          <select id="inspCommentVis" style="width:120px;">
            <option value="external">External</option>
            <option value="internal">Internal</option>
          </select>
          <button type="submit" class="btn btn-primary btn-sm">Post</button>
        </form>
      `;

      document.getElementById('inspPrintBtn').addEventListener('click', async () => {
        const res = await fetch(`/api/proposals/${p.id}/print`, { headers: { 'X-API-Key': state.apiKey } });
        const html = await res.text();
        const w = window.open('', '_blank');
        if (w) {
          w.document.write(html);
          w.document.close();
        }
      });

      document.getElementById('inspCommentForm').addEventListener('submit', async (e) => {
        e.preventDefault();
        try {
          await api(`/api/proposals/${p.id}/comments`, {
            method: 'POST',
            body: {
              body: document.getElementById('inspCommentBody').value,
              visibility: document.getElementById('inspCommentVis').value
            }
          });
          toast('Comment posted.');
          await inspectProposal(p.id);
        } catch (err) {
          toast(err.message, true);
        }
      });
    } catch (err) {
      toast(err.message, true);
    }
  }

  function renderApprovals() {
    if (state.workspace) {
      document.getElementById('wsNameInput').value = state.workspace.name || '';
      document.getElementById('wsMarginFloorInput').value = state.workspace.marginFloorBps ?? 3500;
      document.getElementById('wsMaxDiscountInput').value = state.workspace.maxRepDiscountBps ?? 1500;
    }
    const queue = state.proposals.filter(
      (p) => p.status === 'pending_approval' || (p.pricing && p.pricing.guardrails && p.pricing.guardrails.requiresApproval && p.approval.status !== 'approved' && p.status === 'draft')
    );
    const wrap = document.getElementById('approvalsQueueWrap');
    if (queue.length === 0) {
      wrap.innerHTML = '<div class="muted">No proposals currently blocked by margin or discount guardrails.</div>';
      return;
    }
    wrap.innerHTML = `<table><thead><tr><th>Deal</th><th>Guardrail Breach</th><th class="num">TCV / Margin</th><th>Decision</th></tr></thead><tbody>${queue
      .map((p) => {
        const active = p.pricing.active || {};
        const reasons = (p.pricing.guardrails.approvalReasons || []).map((r) => r.message).join(' • ');
        return `<tr>
          <td><strong>${esc(p.number)}</strong> — ${esc(p.clientCompany)}<div class="muted">${esc(p.title)} • Rep: ${esc(p.ownerName)}</div></td>
          <td style="color:#fde68a;">${esc(reasons || 'Manual exception requested')}</td>
          <td class="num"><strong>${fmtMoney(active.grandTotalTcvCents, p.currency)}</strong><div class="muted">Margin ${active.marginPct}%</div></td>
          <td>
            <div class="row-actions">
              <button class="btn btn-emerald btn-sm" data-approve="${esc(p.id)}">Approve</button>
              <button class="btn btn-rose btn-sm" data-reject="${esc(p.id)}">Reject</button>
            </div>
          </td>
        </tr>`;
      })
      .join('')}</tbody></table>`;

    wrap.querySelectorAll('[data-approve]').forEach((b) =>
      b.addEventListener('click', async () => {
        try {
          await api(`/api/proposals/${b.getAttribute('data-approve')}/approve`, {
            method: 'POST',
            body: { notes: 'Approved by Deal Desk Admin' }
          });
          toast('Deal Desk exception approved! Rep may now send the proposal.');
          await refreshAll();
        } catch (err) {
          toast(err.message, true);
        }
      })
    );
    wrap.querySelectorAll('[data-reject]').forEach((b) =>
      b.addEventListener('click', async () => {
        try {
          await api(`/api/proposals/${b.getAttribute('data-reject')}/reject-approval`, {
            method: 'POST',
            body: { notes: 'Margin too low — reduce discount and resubmit' }
          });
          toast('Approval rejected and returned to draft.');
          await refreshAll();
        } catch (err) {
          toast(err.message, true);
        }
      })
    );
  }

  function renderCatalog() {
    const wrap = document.getElementById('catalogTableWrap');
    wrap.innerHTML = `<table><thead><tr><th>SKU &amp; Item</th><th>Cycle</th><th class="num">Price</th><th class="num">Cost</th><th>Tiers</th><th></th></tr></thead><tbody>${state.catalog
      .map(
        (c) => `<tr>
        <td><strong>${esc(c.sku)}</strong> — ${esc(c.name)}<div class="muted">${esc(c.category)} ${c.allowOptional ? '• Optional Add-On' : ''}</div></td>
        <td>${esc(c.billingCycle)}</td>
        <td class="num"><strong>${fmtMoney(c.unitPriceCents)}</strong>/${esc(c.unitLabel)}</td>
        <td class="num muted">${fmtMoney(c.unitCostCents)}</td>
        <td class="muted">${(c.volumeTiers || []).map((t) => `${t.minQty}+: -${(t.discountBps / 100).toFixed(0)}%`).join(', ') || '—'}</td>
        <td><button class="btn btn-rose btn-sm" data-del-cat="${esc(c.id)}">Del</button></td>
      </tr>`
      )
      .join('')}</tbody></table>`;

    wrap.querySelectorAll('[data-del-cat]').forEach((b) =>
      b.addEventListener('click', async () => {
        try {
          await api(`/api/catalog/${b.getAttribute('data-del-cat')}`, { method: 'DELETE' });
          toast('Catalog SKU deleted.');
          await refreshAll();
        } catch (err) {
          toast(err.message, true);
        }
      })
    );

    const skuSelect = document.getElementById('propPrimarySkuSelect');
    skuSelect.innerHTML = state.catalog
      .map((c) => `<option value="${esc(c.id)}">${esc(c.sku)} — ${esc(c.name)} (${fmtMoney(c.unitPriceCents)}/${esc(c.billingCycle)})</option>`)
      .join('');
  }

  function renderTemplatesAndBlocks() {
    const tplSelect = document.getElementById('propTemplateSelect');
    tplSelect.innerHTML = '<option value="">Custom Proposal (Use SKU below)</option>' +
      state.templates.map((t) => `<option value="${esc(t.id)}">${esc(t.name)}</option>`).join('');

    document.getElementById('templatesListWrap').innerHTML = state.templates
      .map(
        (t) => `<div style="padding:10px 0;border-bottom:1px solid var(--border);display:flex;justify-content:space-between;gap:10px;">
        <div><strong>${esc(t.name)}</strong><div class="muted">${esc(t.description)} • ${t.contractTermMonths}mo • ${t.pricingOptions.length} tiers</div></div>
        <button class="btn btn-rose btn-sm" data-del-tpl="${esc(t.id)}">Del</button>
      </div>`
      )
      .join('') || '<div class="muted">No templates yet.</div>';

    document.querySelectorAll('[data-del-tpl]').forEach((b) =>
      b.addEventListener('click', async () => {
        try {
          await api(`/api/templates/${b.getAttribute('data-del-tpl')}`, { method: 'DELETE' });
          toast('Template deleted.');
          await refreshAll();
        } catch (err) {
          toast(err.message, true);
        }
      })
    );

    document.getElementById('blocksListWrap').innerHTML = state.blocks
      .map(
        (b) => `<div style="padding:8px 0;border-bottom:1px solid var(--border);display:flex;justify-content:space-between;gap:10px;">
        <div><strong>${esc(b.title)}</strong> <span class="pill pill-draft">${esc(b.category)}</span><div class="muted">${esc(b.body.slice(0, 120))}</div></div>
        <button class="btn btn-rose btn-sm" data-del-blk="${esc(b.id)}">Del</button>
      </div>`
      )
      .join('') || '<div class="muted">No content blocks yet.</div>';

    document.querySelectorAll('[data-del-blk]').forEach((b) =>
      b.addEventListener('click', async () => {
        try {
          await api(`/api/blocks/${b.getAttribute('data-del-blk')}`, { method: 'DELETE' });
          toast('Content block deleted.');
          await refreshAll();
        } catch (err) {
          toast(err.message, true);
        }
      })
    );
  }

  function renderIntegrations() {
    const whWrap = document.getElementById('webhooksListWrap');
    whWrap.innerHTML = state.webhooks.length
      ? state.webhooks
          .map(
            (w) => `<div style="padding:10px 0;border-bottom:1px solid var(--border);">
          <div style="display:flex;justify-content:space-between;gap:8px;align-items:center;">
            <strong class="mono">${esc(w.url)}</strong>
            <div class="row-actions">
              <button class="btn btn-sm" data-wh-test="${esc(w.id)}">Test</button>
              <button class="btn btn-amber btn-sm" data-wh-rot="${esc(w.id)}">Rotate</button>
              <button class="btn btn-rose btn-sm" data-wh-del="${esc(w.id)}">Del</button>
            </div>
          </div>
          <div class="muted">Secret: ${esc(w.secretPrefix)}... • Events: ${esc((w.events || []).join(', '))}</div>
        </div>`
          )
          .join('')
      : '<div class="muted">No outbound webhooks registered.</div>';

    whWrap.querySelectorAll('[data-wh-test]').forEach((b) =>
      b.addEventListener('click', async () => {
        try {
          const r = await api(`/api/webhooks/${b.getAttribute('data-wh-test')}/test`, { method: 'POST' });
          toast(`Webhook test ${r.delivery.status} (${r.delivery.httpStatus || r.delivery.error})`);
          await refreshAll();
        } catch (err) {
          toast(err.message, true);
        }
      })
    );
    whWrap.querySelectorAll('[data-wh-rot]').forEach((b) =>
      b.addEventListener('click', async () => {
        try {
          const r = await api(`/api/webhooks/${b.getAttribute('data-wh-rot')}/rotate`, { method: 'POST', body: { graceHours: 24 } });
          toast(`Secret rotated! New secret: ${r.secret.slice(0, 18)}...`);
          await refreshAll();
        } catch (err) {
          toast(err.message, true);
        }
      })
    );
    whWrap.querySelectorAll('[data-wh-del]').forEach((b) =>
      b.addEventListener('click', async () => {
        try {
          await api(`/api/webhooks/${b.getAttribute('data-wh-del')}`, { method: 'DELETE' });
          toast('Webhook removed.');
          await refreshAll();
        } catch (err) {
          toast(err.message, true);
        }
      })
    );

    const kWrap = document.getElementById('apiKeysListWrap');
    kWrap.innerHTML = `<table><thead><tr><th>Key</th><th>Role</th><th>Status</th><th></th></tr></thead><tbody>${state.apiKeys
      .map(
        (k) => `<tr>
        <td><strong>${esc(k.name)}</strong><div class="mono muted">${esc(k.prefix)}...</div></td>
        <td><span class="pill pill-viewed">${esc(k.role)}</span></td>
        <td>${k.active ? '<span class="pill pill-accepted">active</span>' : '<span class="pill pill-revoked">revoked</span>'}</td>
        <td>${k.active ? `<button class="btn btn-rose btn-sm" data-rev-key="${esc(k.id)}">Revoke</button>` : ''}</td>
      </tr>`
      )
      .join('')}</tbody></table>
      <div class="muted" style="margin-top:12px;">Active Ed25519 Signing Keys: ${state.signingKeys.map((s) => `${esc(s.kid)} (${esc(s.status)})`).join(', ')}</div>`;

    kWrap.querySelectorAll('[data-rev-key]').forEach((b) =>
      b.addEventListener('click', async () => {
        try {
          await api(`/api/keys/${b.getAttribute('data-rev-key')}`, { method: 'DELETE' });
          toast('API key revoked.');
          await refreshAll();
        } catch (err) {
          toast(err.message, true);
        }
      })
    );
  }

  function renderAudit() {
    document.getElementById('auditLogWrap').innerHTML = `<table><thead><tr><th>Seq</th><th>Actor</th><th>Action</th><th>Hash</th></tr></thead><tbody>${state.auditEntries
      .slice(0, 40)
      .map(
        (a) => `<tr>
        <td class="mono">#${a.seq}</td>
        <td>${esc(a.actor)}<div class="muted">${esc(a.ts.slice(0, 19))}</div></td>
        <td><strong>${esc(a.action)}</strong><div class="muted">${esc(a.resourceType)} ${esc(a.resourceId || '')}</div></td>
        <td class="mono muted">${esc(a.hash.slice(0, 14))}…</td>
      </tr>`
      )
      .join('')}</tbody></table>`;
  }

  async function refreshAll() {
    const [wsRes, anRes, propRes, catRes, blkRes, tplRes] = await Promise.all([
      api('/api/workspace'),
      api('/api/analytics'),
      api('/api/proposals'),
      api('/api/catalog'),
      api('/api/blocks'),
      api('/api/templates')
    ]);
    state.workspace = wsRes.workspace;
    state.analytics = anRes.analytics;
    state.proposals = propRes.proposals || [];
    state.catalog = catRes.items || [];
    state.blocks = blkRes.blocks || [];
    state.templates = tplRes.templates || [];

    document.getElementById('workspaceSubline').textContent =
      `${state.workspace.name} • Margin Floor ${(state.workspace.marginFloorBps / 100).toFixed(1)}% • Max Rep Discount ${(state.workspace.maxRepDiscountBps / 100).toFixed(1)}% • Role: ${wsRes.role}`;

    // Admin/Observer optional endpoints
    try {
      const whRes = await api('/api/webhooks');
      state.webhooks = whRes.webhooks || [];
      state.webhookDeliveries = whRes.deliveries || [];
    } catch {
      state.webhooks = [];
    }
    try {
      const kRes = await api('/api/keys');
      state.apiKeys = kRes.apiKeys || [];
      state.signingKeys = kRes.signingKeys || [];
    } catch {
      state.apiKeys = [];
      state.signingKeys = [];
    }
    try {
      const audRes = await api('/api/audit?limit=50');
      state.auditEntries = audRes.entries || [];
    } catch {
      state.auditEntries = [];
    }

    renderOverview();
    renderProposals();
    renderApprovals();
    renderCatalog();
    renderTemplatesAndBlocks();
    renderIntegrations();
    renderAudit();
  }

  function buildCustomPricingOptionsFromForm() {
    const skuId = document.getElementById('propPrimarySkuSelect').value;
    const qty = Number(document.getElementById('propPrimaryQtyInput').value || 1);
    const discountBps = Number(document.getElementById('propDiscountBpsInput').value || 0);
    return [
      {
        id: 'opt_custom',
        name: 'Custom Commercial Package',
        recommended: true,
        discountBps,
        items: [{ catalogId: skuId, qty, editableQty: true }]
      }
    ];
  }

  function wireEvents() {
    document.querySelectorAll('.nav-btn').forEach((btn) =>
      btn.addEventListener('click', () => switchView(btn.getAttribute('data-view')))
    );

    document.getElementById('applyKeyBtn').addEventListener('click', async () => {
      state.apiKey = document.getElementById('apiKeyInput').value.trim();
      try {
        await refreshAll();
        connectSse();
        toast('Connected with API key.');
      } catch (err) {
        toast(err.message, true);
      }
    });

    document.getElementById('refreshAllBtn').addEventListener('click', () =>
      refreshAll().then(() => toast('Synced.')).catch((e) => toast(e.message, true))
    );

    document.getElementById('quickNewProposalBtn').addEventListener('click', () => {
      switchView('proposals');
      document.getElementById('propTitleInput').focus();
    });

    document.getElementById('sweepExpiryBtn').addEventListener('click', async () => {
      try {
        const res = await api('/api/proposals/sweep-expiry', { method: 'POST' });
        toast(`Expiry sweep checked ${res.checked} proposals, expired ${res.expiredCount}.`);
        await refreshAll();
      } catch (err) {
        toast(err.message, true);
      }
    });

    document.getElementById('proposalSearchInput').addEventListener('input', renderProposals);
    document.getElementById('proposalStatusFilter').addEventListener('change', renderProposals);

    document.getElementById('previewCpqBtn').addEventListener('click', async () => {
      try {
        const res = await api('/api/proposals/preview-pricing', {
          method: 'POST',
          body: {
            contractTermMonths: Number(document.getElementById('propTermInput').value || 12),
            taxBps: Number(document.getElementById('propTaxInput').value || 0),
            pricingOptions: buildCustomPricingOptionsFromForm()
          }
        });
        const a = res.pricing.active;
        const g = res.pricing.guardrails;
        document.getElementById('cpqPreviewBox').innerHTML = `
          <div class="alert-box ${g.requiresApproval ? 'alert-warn' : 'alert-ok'}">
            <strong>Live CPQ Preview:</strong> TCV ${fmtMoney(a.grandTotalTcvCents)} • MRR ${fmtMoney(a.mrrCents)} • Gross Margin <strong>${a.marginPct}%</strong>
            ${g.requiresApproval ? `<br/>⚠️ Deal Desk Approval Required: ${esc(g.approvalReasons.map((r) => r.message).join('; '))}` : '<br/>✓ Passes all margin &amp; discount guardrails.'}
          </div>`;
      } catch (err) {
        toast(err.message, true);
      }
    });

    document.getElementById('createProposalForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        const templateId = document.getElementById('propTemplateSelect').value || undefined;
        const payload = {
          templateId,
          title: document.getElementById('propTitleInput').value,
          clientCompany: document.getElementById('propCompanyInput').value,
          clientName: document.getElementById('propClientNameInput').value,
          clientEmail: document.getElementById('propClientEmailInput').value,
          contractTermMonths: Number(document.getElementById('propTermInput').value || 12),
          taxBps: Number(document.getElementById('propTaxInput').value || 0),
          pin: document.getElementById('propPinInput').value || undefined,
          internalNotes: document.getElementById('propInternalNotesInput').value
        };
        if (!templateId) {
          payload.pricingOptions = buildCustomPricingOptionsFromForm();
        }
        const res = await api('/api/proposals', { method: 'POST', body: payload });
        toast(`Created ${res.proposal.number}!`);
        e.target.reset();
        document.getElementById('cpqPreviewBox').innerHTML = '';
        await refreshAll();
        inspectProposal(res.proposal.id);
      } catch (err) {
        toast(err.message, true);
      }
    });

    document.getElementById('workspacePolicyForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        await api('/api/workspace', {
          method: 'PATCH',
          body: {
            name: document.getElementById('wsNameInput').value,
            marginFloorBps: Number(document.getElementById('wsMarginFloorInput').value),
            maxRepDiscountBps: Number(document.getElementById('wsMaxDiscountInput').value)
          }
        });
        toast('Workspace guardrail policy saved.');
        await refreshAll();
      } catch (err) {
        toast(err.message, true);
      }
    });

    document.getElementById('createCatalogForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        await api('/api/catalog', {
          method: 'POST',
          body: {
            sku: document.getElementById('catSkuInput').value,
            name: document.getElementById('catNameInput').value,
            billingCycle: document.getElementById('catCycleInput').value,
            unitPriceCents: Number(document.getElementById('catPriceInput').value),
            unitCostCents: Number(document.getElementById('catCostInput').value),
            unitLabel: document.getElementById('catUnitInput').value,
            minQty: Number(document.getElementById('catMinQtyInput').value),
            maxQty: Number(document.getElementById('catMaxQtyInput').value),
            description: document.getElementById('catDescInput').value,
            allowOptional: document.getElementById('catOptionalInput').checked
          }
        });
        toast('Catalog SKU created.');
        e.target.reset();
        await refreshAll();
      } catch (err) {
        toast(err.message, true);
      }
    });

    document.getElementById('createBlockForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        await api('/api/blocks', {
          method: 'POST',
          body: {
            title: document.getElementById('blockTitleInput').value,
            category: document.getElementById('blockCategoryInput').value,
            body: document.getElementById('blockBodyInput').value
          }
        });
        toast('Content block saved.');
        e.target.reset();
        await refreshAll();
      } catch (err) {
        toast(err.message, true);
      }
    });

    document.getElementById('createWebhookForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        const r = await api('/api/webhooks', {
          method: 'POST',
          body: { url: document.getElementById('whUrlInput').value, events: ['*'] }
        });
        toast(`Webhook registered (secret ${r.webhook.secret.slice(0, 14)}...).`);
        e.target.reset();
        await refreshAll();
      } catch (err) {
        toast(err.message, true);
      }
    });

    document.getElementById('createApiKeyForm').addEventListener('submit', async (e) => {
      e.preventDefault();
      try {
        const r = await api('/api/keys', {
          method: 'POST',
          body: {
            name: document.getElementById('newKeyNameInput').value,
            role: document.getElementById('newKeyRoleInput').value
          }
        });
        document.getElementById('newKeyReveal').innerHTML =
          `<div class="alert-box alert-ok">New API Key (copy once): <code class="mono">${esc(r.secretKey)}</code></div>`;
        e.target.reset();
        await refreshAll();
      } catch (err) {
        toast(err.message, true);
      }
    });

    document.getElementById('rotateSigningKeyBtn').addEventListener('click', async () => {
      try {
        const r = await api('/api/keys/rotate-signing', { method: 'POST' });
        toast(`Ed25519 signing key rotated! New kid: ${r.kid}`);
        await refreshAll();
      } catch (err) {
        toast(err.message, true);
      }
    });

    document.querySelectorAll('[data-export]').forEach((btn) =>
      btn.addEventListener('click', async () => {
        try {
          const endpoint = btn.getAttribute('data-export');
          const filename = btn.getAttribute('data-filename');
          const res = await fetch(endpoint, { headers: { 'X-API-Key': state.apiKey } });
          if (!res.ok) throw new Error(`Export failed (${res.status})`);
          const blob = await res.blob();
          const a = document.createElement('a');
          a.href = URL.createObjectURL(blob);
          a.download = filename;
          a.click();
          toast(`Downloaded ${filename}`);
        } catch (err) {
          toast(err.message, true);
        }
      })
    );

    document.getElementById('verifyCertBtn').addEventListener('click', async () => {
      const token = document.getElementById('verifyCertInput').value.trim();
      try {
        const r = await api('/api/certificates/verify', { method: 'POST', body: { certificate: token } });
        document.getElementById('verifyCertResult').innerHTML =
          `<div class="alert-box alert-ok">✓ VALID Ed25519 Signature (${esc(r.kid)}) • Deal: ${esc(r.claims.proposalNumber)} • Signer: ${esc(r.claims.signerName)} • TCV: ${fmtMoney(r.claims.grandTotalTcvCents, r.claims.currency)}</div>`;
      } catch (err) {
        document.getElementById('verifyCertResult').innerHTML =
          `<div class="alert-box alert-warn">✗ INVALID CERTIFICATE: ${esc(err.message)}</div>`;
      }
    });

    document.getElementById('verifyAuditBtn').addEventListener('click', async () => {
      try {
        const r = await api('/api/audit/verify');
        document.getElementById('auditVerifyResult').innerHTML = r.valid
          ? `<div class="alert-box alert-ok">✓ Audit Chain INTACT (${r.checked} entries verified • Head: <span class="mono">${esc(r.headHash.slice(0, 16))}…</span>)</div>`
          : `<div class="alert-box alert-warn">✗ TAMPER DETECTED at seq #${r.brokenAtSeq}: ${esc(r.reason)}</div>`;
      } catch (err) {
        toast(err.message, true);
      }
    });
  }

  wireEvents();
  refreshAll()
    .then(() => connectSse())
    .catch((err) => toast(err.message, true));
})();
