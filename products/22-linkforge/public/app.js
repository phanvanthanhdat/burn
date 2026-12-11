(() => {
  const state = {
    apiKey: document.getElementById('apiKeyInput')?.value || 'lf_admin_demo_key_2026',
    workspaceId: '',
    workspaces: [],
    links: [],
    templates: [],
    lastQrSvg: '',
    sse: null
  };

  const VIEW_META = {
    overview: ['Executive Overview', 'Real-time human clicks, dynamic QR scans, smart routing & zero-leakage client attribution'],
    links: ['Links & Smart Routing', 'Create branded short links, geo/device overrides, password gates & dry-run route simulations'],
    qr: ['QR Code Studio', 'Pure-JS ISO/IEC 18004 vector SVG QR designer with custom colors, badges & frame CTAs'],
    attribution: ['Attribution & A/B Lab', 'Weighted sticky A/B lift analysis, server-side conversion tracking & 1-line embeddable widget'],
    domains: ['Domains & UTM Presets', 'Branded CNAME/TXT custom domains and reusable agency UTM campaign templates'],
    portal: ['Client Portal & Webhooks', 'Zero-leakage PIN-gated client attribution portals, scoped RBAC keys & HMAC webhooks'],
    compliance: ['Compliance & Exports', 'Tamper-evident SHA-256 audit chain, UTF-8 BOM CSV exports, A4 HTML reports & forensic bundles']
  };

  function toast(msg) {
    const el = document.getElementById('toast');
    if (!el) return;
    el.textContent = msg;
    el.classList.remove('hidden');
    clearTimeout(toast._t);
    toast._t = setTimeout(() => el.classList.add('hidden'), 3200);
  }

  function esc(v) {
    return String(v ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
  }

  function money(cents) {
    return `$${(Number(cents || 0) / 100).toFixed(2)}`;
  }

  async function api(path, opts = {}) {
    const headers = { Accept: 'application/json', Authorization: `Bearer ${state.apiKey}`, ...(opts.headers || {}) };
    if (opts.body !== undefined) headers['Content-Type'] = 'application/json';
    const res = await fetch(path, {
      method: opts.method || 'GET',
      headers,
      body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined
    });
    const text = await res.text();
    let data = {};
    try { data = text ? JSON.parse(text) : {}; } catch { data = { raw: text }; }
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    return data;
  }

  function wsQuery(prefix = '?') {
    return state.workspaceId ? `${prefix}workspaceId=${encodeURIComponent(state.workspaceId)}` : '';
  }

  function connectSse() {
    if (state.sse) state.sse.close();
    const pill = document.getElementById('sseStatus');
    const es = new EventSource(`/api/stream?apiKey=${encodeURIComponent(state.apiKey)}`);
    state.sse = es;
    es.addEventListener('connected', () => {
      pill.classList.add('connected');
      pill.innerHTML = '<span class="dot"></span> Live SSE: Connected';
    });
    es.addEventListener('click.recorded', (ev) => {
      try {
        const clk = JSON.parse(ev.data);
        prependLiveClick(clk);
      } catch { /* ignore */ }
    });
    es.addEventListener('link.conversion', () => {
      loadOverview();
      loadConversions();
    });
    es.onerror = () => {
      pill.classList.remove('connected');
      pill.innerHTML = '<span class="dot"></span> Live SSE: Reconnecting';
    };
  }

  function prependLiveClick(clk) {
    const feed = document.getElementById('liveClickFeed');
    if (!feed) return;
    const li = document.createElement('li');
    li.innerHTML = `<span><strong>/${esc(clk.slug)}</strong> &bull; ${esc(clk.country)} / ${esc(clk.os)} ${clk.isQrScan ? '<span class="badge badge-live">QR</span>' : ''}</span><span class="muted">${esc((clk.ts || '').slice(11, 19))}</span>`;
    feed.prepend(li);
    while (feed.children.length > 8) feed.lastChild.remove();
  }

  async function loadWorkspaces() {
    const { workspaces } = await api('/api/workspaces');
    state.workspaces = workspaces;
    const sel = document.getElementById('workspaceSelect');
    sel.innerHTML = workspaces.map((w) => `<option value="${esc(w.id)}">${esc(w.name)} (${esc(w.defaultDomain)})</option>`).join('');
    if (!state.workspaceId || !workspaces.some((w) => w.id === state.workspaceId)) {
      state.workspaceId = workspaces[0]?.id || '';
    }
    sel.value = state.workspaceId;
    const curWs = workspaces.find((w) => w.id === state.workspaceId);
    const snippet = document.getElementById('widgetSnippet');
    if (curWs && snippet) {
      snippet.textContent = `<script src="${location.origin}/widget/${curWs.widgetKey}.js" defer></script>\n<div data-linkforge-qr="launch" data-size="180" data-label="SCAN ME"></div>\n<script>window.LinkForge?.trackConversion({ eventName: 'signup', valueCents: 4900 });</script>`;
    }
  }

  async function loadOverview() {
    const { analytics } = await api(`/api/analytics/overview${wsQuery()}`);
    const t = analytics.totals;
    document.getElementById('overviewKpis').innerHTML = `
      <div class="kpi"><div class="kpi-label">Human Clicks</div><div class="kpi-value">${t.humanClicks}</div><div class="kpi-sub">${t.uniqueVisitors} unique visitors</div></div>
      <div class="kpi"><div class="kpi-label">Dynamic QR Scans</div><div class="kpi-value">${t.qrScans}</div><div class="kpi-sub">${t.activeLinks}/${t.totalLinks} active links</div></div>
      <div class="kpi"><div class="kpi-label">Conversions</div><div class="kpi-value">${t.conversions}</div><div class="kpi-sub">${t.conversionRatePct}% CVR</div></div>
      <div class="kpi"><div class="kpi-label">Attributed Revenue</div><div class="kpi-value">${money(t.revenueCents)}</div><div class="kpi-sub">${money(t.revenuePerClickCents)} RPC</div></div>
    `;
    document.getElementById('botFilterBadge').textContent = `${t.botClicksFiltered} bots filtered`;
    document.getElementById('topLinksBody').innerHTML = (analytics.topLinks || []).map((l) => `
      <tr>
        <td><strong>/${esc(l.slug)}</strong><br/><span class="muted">${esc(l.title)}</span></td>
        <td>${esc(l.campaign)}</td>
        <td>${l.humanClicks}</td>
        <td>${l.qrScans}</td>
        <td>${l.conversions} (${l.conversionRatePct}%)</td>
        <td>${money(l.revenueCents)}</td>
      </tr>`).join('') || '<tr><td colspan="6" class="muted">No links yet</td></tr>';

    document.getElementById('countriesList').innerHTML = (analytics.breakdowns.countries || []).slice(0, 5)
      .map((c) => `<li><span>${esc(c.key)}</span><strong>${c.count}</strong></li>`).join('') || '<li><span class="muted">No data</span></li>';
    document.getElementById('devicesList').innerHTML = (analytics.breakdowns.devices || []).slice(0, 5)
      .map((d) => `<li><span>${esc(d.key)}</span><strong>${d.count}</strong></li>`).join('') || '<li><span class="muted">No data</span></li>';

    document.getElementById('abTableBody').innerHTML = (analytics.abBreakdown || []).map((v) => `
      <tr>
        <td><strong>${esc(v.label)}</strong><br/><span class="muted">${esc(v.variantId)}</span></td>
        <td>${v.weight}%</td>
        <td>${v.clicks}</td>
        <td>${v.conversions}</td>
        <td>${v.conversionRatePct}%</td>
        <td>${money(v.revenueCents)}</td>
        <td>${v.vsControl ? `${v.vsControl.liftPct >= 0 ? '+' : ''}${v.vsControl.liftPct}% (z=${v.vsControl.zScore})` : 'Control'}</td>
      </tr>`).join('') || '<tr><td colspan="7" class="muted">Create a link with A/B variants to track lift</td></tr>';

    const { clicks } = await api(`/api/clicks${wsQuery()}${wsQuery() ? '&' : '?'}limit=8`);
    const feed = document.getElementById('liveClickFeed');
    feed.innerHTML = '';
    clicks.reverse().forEach(prependLiveClick);
  }

  async function loadLinks() {
    const q = document.getElementById('linkSearchInput')?.value?.trim() || '';
    const params = new URLSearchParams();
    if (state.workspaceId) params.set('workspaceId', state.workspaceId);
    if (q) params.set('search', q);
    const { links } = await api(`/api/links?${params.toString()}`);
    state.links = links;

    const optsHtml = links.map((l) => `<option value="${esc(l.id)}">/${esc(l.slug)} — ${esc(l.title)}</option>`).join('');
    ['simLinkSelect', 'qrLinkSelect', 'convLinkSelect'].forEach((id) => {
      const el = document.getElementById(id);
      if (el) el.innerHTML = optsHtml;
    });

    document.getElementById('linksTableBody').innerHTML = links.map((l) => {
      const badges = [];
      if (l.abVariants?.length) badges.push(`<span class="badge">A/B (${l.abVariants.length})</span>`);
      if (l.routingRules?.length) badges.push(`<span class="badge badge-live">${l.routingRules.length} rules</span>`);
      if (l.passwordProtected) badges.push('<span class="badge badge-warn">PIN/Pass</span>');
      return `<tr>
        <td><a href="/r/${encodeURIComponent(l.slug)}" target="_blank" style="color:#a5b4fc;text-decoration:none;font-weight:700">${esc(l.domain)}/${esc(l.slug)}</a><br/><span class="muted">${esc(l.title)}</span></td>
        <td style="max-width:220px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(l.destinationUrl)}</td>
        <td>${badges.join(' ') || '<span class="muted">Direct</span>'}</td>
        <td>${l.stats?.humanClicks || 0} / ${l.stats?.qrScans || 0}</td>
        <td>${l.stats?.conversions || 0} (${money(l.stats?.revenueCents || 0)})</td>
        <td>
          <button class="btn btn-ghost btn-sm" data-open-qr="${esc(l.id)}">QR</button>
          <button class="btn btn-danger btn-sm" data-del-link="${esc(l.id)}">Del</button>
        </td>
      </tr>`;
    }).join('') || '<tr><td colspan="6" class="muted">No links found</td></tr>';

    if (links.length > 0) renderQrForSelected();
  }

  async function renderQrForSelected(saveConfig = false) {
    const linkId = document.getElementById('qrLinkSelect')?.value;
    if (!linkId) return;
    const cfg = {
      ecLevel: document.getElementById('qrEc').value,
      moduleStyle: document.getElementById('qrStyle').value,
      darkColor: document.getElementById('qrDark').value,
      accentColor: document.getElementById('qrAccent').value,
      badgeText: document.getElementById('qrBadge').value,
      frameLabel: document.getElementById('qrLabel').value
    };
    if (saveConfig) {
      await api(`/api/links/${encodeURIComponent(linkId)}`, { method: 'PATCH', body: { qrConfig: cfg } });
      toast('QR style saved to link');
    }
    const qs = new URLSearchParams({
      ec: cfg.ecLevel, style: cfg.moduleStyle, dark: cfg.darkColor,
      accent: cfg.accentColor, badge: cfg.badgeText, label: cfg.frameLabel, size: '280'
    });
    const qr = await api(`/api/links/${encodeURIComponent(linkId)}/qr?${qs.toString()}`);
    state.lastQrSvg = qr.svg;
    document.getElementById('qrPreviewStage').innerHTML = qr.svg;
    document.getElementById('qrMetaBadge').textContent = `ISO v${qr.version} • ${qr.matrixSize}x${qr.matrixSize} • EC ${qr.ecLevel}`;
    document.getElementById('qrPublicUrl').textContent = `Public SVG Endpoint: ${location.origin}/qr/${qr.slug}.svg`;
  }

  async function loadConversions() {
    const { conversions } = await api(`/api/conversions${wsQuery()}`);
    document.getElementById('conversionsBody').innerHTML = conversions.slice(0, 20).map((c) => `
      <tr>
        <td><code>${esc(c.id)}</code></td>
        <td>/${esc(c.slug)}</td>
        <td>${esc(c.eventName)}</td>
        <td>${esc(c.variantId || '-')}</td>
        <td><strong>${money(c.valueCents)}</strong></td>
        <td>${esc(c.orderId || '-')}</td>
        <td class="muted">${esc((c.ts || '').slice(0, 19).replace('T', ' '))}</td>
      </tr>`).join('') || '<tr><td colspan="7" class="muted">No conversions recorded yet</td></tr>';
  }

  async function loadDomainsAndUtm() {
    const [{ domains }, { templates }] = await Promise.all([
      api(`/api/domains${wsQuery()}`),
      api(`/api/utm-templates${wsQuery()}`)
    ]);
    state.templates = templates;
    document.getElementById('domainsBody').innerHTML = domains.map((d) => `
      <tr>
        <td><strong>${esc(d.domain)}</strong></td>
        <td><span class="badge ${d.status === 'verified' ? 'badge-live' : 'badge-warn'}">${esc(d.status)}</span></td>
        <td><code>${esc(d.txtValue)}</code></td>
        <td>${d.status !== 'verified' ? `<button class="btn btn-secondary btn-sm" data-verify-dom="${esc(d.id)}" data-txt="${esc(d.txtValue)}">Verify</button>` : '<span class="muted">Active</span>'}</td>
      </tr>`).join('') || '<tr><td colspan="4" class="muted">No custom domains registered</td></tr>';

    document.getElementById('utmList').innerHTML = templates.map((t) => `
      <li><span><strong>${esc(t.name)}</strong> (${esc(t.utm?.utm_source)} / ${esc(t.utm?.utm_medium)} / ${esc(t.utm?.utm_campaign)})</span>
      <button class="btn btn-danger btn-sm" data-del-utm="${esc(t.id)}">Remove</button></li>`).join('') || '<li><span class="muted">No UTM presets</span></li>';

    const sel = document.getElementById('linkUtmSelect');
    if (sel) {
      sel.innerHTML = '<option value="">None</option>' + templates.map((t) => `<option value="${esc(t.id)}">${esc(t.name)}</option>`).join('');
    }
  }

  async function loadPortalAndWebhooks() {
    const [{ portalTokens }, { webhooks }, { tokens }] = await Promise.all([
      api('/api/portal/tokens'),
      api('/api/webhooks'),
      api('/api/tokens')
    ]);
    document.getElementById('portalTokensBody').innerHTML = portalTokens.filter((p) => !state.workspaceId || p.workspaceId === state.workspaceId).map((p) => `
      <tr>
        <td>${esc(p.label)}</td>
        <td>${p.pinRequired ? 'PIN Gated' : 'Open'}</td>
        <td class="muted">${esc((p.expiresAt || '').slice(0, 10))}</td>
        <td><span class="badge ${p.revoked ? 'badge-warn' : 'badge-live'}">${p.revoked ? 'Revoked' : 'Active'}</span></td>
        <td>${!p.revoked ? `<button class="btn btn-danger btn-sm" data-revoke-portal="${esc(p.jti)}">Revoke</button>` : '-'}</td>
      </tr>`).join('') || '<tr><td colspan="5" class="muted">No client portal links issued</td></tr>';

    document.getElementById('webhooksBody').innerHTML = webhooks.map((w) => `
      <tr>
        <td><strong>${esc(w.name)}</strong><br/><span class="muted">${esc(w.url)}</span></td>
        <td>${esc(w.format)}</td>
        <td><code>${esc(w.secretPreview)}</code></td>
        <td>
          <button class="btn btn-secondary btn-sm" data-rotate-wh="${esc(w.id)}">Rotate</button>
          <button class="btn btn-danger btn-sm" data-del-wh="${esc(w.id)}">Del</button>
        </td>
      </tr>`).join('') || '<tr><td colspan="4" class="muted">No webhooks configured</td></tr>';

    document.getElementById('apiTokensBody').innerHTML = tokens.map((t) => `
      <tr>
        <td>${esc(t.name)}</td>
        <td><span class="badge">${esc(t.role)}</span></td>
        <td><code>${esc(t.prefix)}...</code></td>
        <td>${t.revoked ? 'Revoked' : 'Active'}</td>
        <td>${!t.revoked ? `<button class="btn btn-danger btn-sm" data-revoke-tok="${esc(t.id)}">Revoke</button>` : '-'}</td>
      </tr>`).join('') || '<tr><td colspan="5" class="muted">No scoped tokens issued yet</td></tr>';
  }

  async function loadAudit() {
    const { entries } = await api(`/api/audit${wsQuery()}`);
    document.getElementById('auditBody').innerHTML = entries.slice(0, 40).map((e) => `
      <tr>
        <td>#${e.seq}</td>
        <td class="muted">${esc((e.ts || '').slice(0, 19).replace('T', ' '))}</td>
        <td>${esc(e.actor)}</td>
        <td><strong>${esc(e.action)}</strong></td>
        <td><code>${esc((e.hash || '').slice(0, 16))}...</code></td>
      </tr>`).join('');
  }

  async function syncAll() {
    try {
      await loadWorkspaces();
      await Promise.all([loadOverview(), loadLinks(), loadConversions(), loadDomainsAndUtm(), loadPortalAndWebhooks(), loadAudit()]);
    } catch (err) {
      toast(`Error: ${err.message}`);
    }
  }

  // Navigation
  document.getElementById('mainNav').addEventListener('click', (e) => {
    const btn = e.target.closest('[data-view]');
    if (!btn) return;
    const view = btn.dataset.view;
    document.querySelectorAll('.nav-item').forEach((b) => b.classList.toggle('active', b === btn));
    document.querySelectorAll('.view').forEach((v) => v.classList.toggle('active', v.id === `view-${view}`));
    document.getElementById('viewTitle').textContent = VIEW_META[view][0];
    document.getElementById('viewSubtitle').textContent = VIEW_META[view][1];
  });

  document.getElementById('workspaceSelect').addEventListener('change', (e) => {
    state.workspaceId = e.target.value;
    syncAll();
  });
  document.getElementById('connectBtn').addEventListener('click', () => {
    state.apiKey = document.getElementById('apiKeyInput').value.trim();
    connectSse();
    syncAll();
    toast('Connected to LinkForge');
  });
  document.getElementById('refreshBtn').addEventListener('click', syncAll);

  document.getElementById('newWorkspaceBtn').addEventListener('click', async () => {
    const name = window.prompt('New Client Workspace Name:');
    if (!name) return;
    const defaultDomain = window.prompt('Default Branded Domain (e.g. go.client.com):', 'go.client.io');
    const portalPin = window.prompt('Client Portal PIN (optional):', '2026');
    await api('/api/workspaces', { method: 'POST', body: { name, defaultDomain, portalPin } });
    toast('Workspace created');
    syncAll();
  });

  // Forms
  document.getElementById('createLinkForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    const routingRules = [];
    if (fd.get('iosUrl')) routingRules.push({ name: 'iOS Override', oses: ['ios'], destinationUrl: fd.get('iosUrl') });
    if (fd.get('vnUrl')) routingRules.push({ name: 'Vietnam Geo', countries: ['VN'], destinationUrl: fd.get('vnUrl') });
    const abVariants = [];
    if (fd.get('abChallengerUrl')) {
      abVariants.push({ id: 'var_a', label: 'Control', url: fd.get('destinationUrl'), weight: 50 });
      abVariants.push({ id: 'var_b', label: 'Challenger', url: fd.get('abChallengerUrl'), weight: 50 });
    }
    try {
      await api('/api/links', {
        method: 'POST',
        body: {
          workspaceId: state.workspaceId,
          title: fd.get('title'),
          slug: fd.get('slug') || undefined,
          destinationUrl: fd.get('destinationUrl'),
          utmTemplateId: fd.get('utmTemplateId') || undefined,
          redirectCode: Number(fd.get('redirectCode') || 302),
          password: fd.get('password') || undefined,
          maxClicks: fd.get('maxClicks') ? Number(fd.get('maxClicks')) : undefined,
          routingRules,
          abVariants
        }
      });
      e.target.reset();
      toast('Branded short link created');
      await Promise.all([loadLinks(), loadOverview(), loadAudit()]);
    } catch (err) {
      toast(err.message);
    }
  });

  document.getElementById('linkSearchInput').addEventListener('input', () => loadLinks());

  document.getElementById('simulateForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    const res = await api(`/api/links/${encodeURIComponent(fd.get('linkId'))}/simulate`, {
      method: 'POST',
      body: {
        country: fd.get('country'),
        os: fd.get('os'),
        device: fd.get('device'),
        visitorKey: fd.get('visitorKey')
      }
    });
    document.getElementById('simOutput').textContent = JSON.stringify(res.decision, null, 2);
  });

  document.getElementById('qrDesignerForm').addEventListener('submit', (e) => {
    e.preventDefault();
    renderQrForSelected(true);
  });
  document.getElementById('qrLinkSelect').addEventListener('change', () => renderQrForSelected(false));
  document.getElementById('downloadQrBtn').addEventListener('click', () => {
    if (!state.lastQrSvg) return;
    const blob = new Blob([state.lastQrSvg], { type: 'image/svg+xml' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = 'linkforge-qr.svg';
    a.click();
  });

  document.getElementById('conversionForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    await api('/api/conversions', {
      method: 'POST',
      body: {
        linkId: fd.get('linkId'),
        eventName: fd.get('eventName'),
        valueCents: Number(fd.get('valueCents') || 0),
        orderId: fd.get('orderId') || undefined
      }
    });
    toast('Conversion recorded');
    await Promise.all([loadOverview(), loadConversions(), loadLinks()]);
  });

  document.getElementById('domainForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    await api('/api/domains', { method: 'POST', body: { workspaceId: state.workspaceId, domain: fd.get('domain') } });
    e.target.reset();
    toast('Domain registered');
    loadDomainsAndUtm();
  });

  document.getElementById('utmForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    await api('/api/utm-templates', {
      method: 'POST',
      body: {
        workspaceId: state.workspaceId,
        name: fd.get('name'),
        utm: { utm_source: fd.get('utm_source'), utm_medium: fd.get('utm_medium'), utm_campaign: fd.get('utm_campaign') }
      }
    });
    e.target.reset();
    toast('UTM template saved');
    loadDomainsAndUtm();
  });

  document.getElementById('portalTokenForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    const res = await api('/api/portal/tokens', {
      method: 'POST',
      body: { workspaceId: state.workspaceId, label: fd.get('label'), ttlHours: Number(fd.get('ttlHours') || 168) }
    });
    document.getElementById('portalUrlOutput').innerHTML = `Zero-Leakage Client Portal URL:\n<a href="${esc(res.portalUrl)}" target="_blank" style="color:#6ee7b7">${esc(res.portalUrl)}</a>`;
    toast('Client portal link issued');
    loadPortalAndWebhooks();
  });

  document.getElementById('webhookForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    try {
      await api('/api/webhooks', {
        method: 'POST',
        body: { workspaceId: state.workspaceId, name: fd.get('name'), format: fd.get('format'), url: fd.get('url'), events: ['*'] }
      });
      e.target.reset();
      toast('Webhook added');
      loadPortalAndWebhooks();
    } catch (err) {
      toast(err.message);
    }
  });

  document.getElementById('apiTokenForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    const fd = new FormData(e.target);
    const res = await api('/api/tokens', {
      method: 'POST',
      body: { name: fd.get('name'), role: fd.get('role'), workspaceIds: state.workspaceId ? [state.workspaceId] : [] }
    });
    const box = document.getElementById('issuedApiKeyBox');
    box.classList.remove('hidden');
    box.textContent = `Copy this scoped API key now (shown once):\n${res.token}`;
    e.target.reset();
    loadPortalAndWebhooks();
  });

  // Delegated table actions
  document.body.addEventListener('click', async (e) => {
    const delLink = e.target.closest('[data-del-link]');
    if (delLink) {
      await api(`/api/links/${encodeURIComponent(delLink.dataset.delLink)}`, { method: 'DELETE' });
      toast('Link deleted');
      return syncAll();
    }
    const openQr = e.target.closest('[data-open-qr]');
    if (openQr) {
      document.querySelector('[data-view="qr"]').click();
      document.getElementById('qrLinkSelect').value = openQr.dataset.openQr;
      return renderQrForSelected(false);
    }
    const verifyDom = e.target.closest('[data-verify-dom]');
    if (verifyDom) {
      await api(`/api/domains/${encodeURIComponent(verifyDom.dataset.verifyDom)}/verify`, { method: 'POST', body: { txtValue: verifyDom.dataset.txt } });
      toast('Domain verified');
      return loadDomainsAndUtm();
    }
    const delUtm = e.target.closest('[data-del-utm]');
    if (delUtm) {
      await api(`/api/utm-templates/${encodeURIComponent(delUtm.dataset.delUtm)}`, { method: 'DELETE' });
      return loadDomainsAndUtm();
    }
    const revPortal = e.target.closest('[data-revoke-portal]');
    if (revPortal) {
      await api(`/api/portal/tokens/${encodeURIComponent(revPortal.dataset.revokePortal)}/revoke`, { method: 'POST' });
      toast('Portal token revoked');
      return loadPortalAndWebhooks();
    }
    const rotWh = e.target.closest('[data-rotate-wh]');
    if (rotWh) {
      await api(`/api/webhooks/${encodeURIComponent(rotWh.dataset.rotateWh)}/rotate`, { method: 'POST' });
      toast('Webhook secret rotated (dual-secret active)');
      return loadPortalAndWebhooks();
    }
    const delWh = e.target.closest('[data-del-wh]');
    if (delWh) {
      await api(`/api/webhooks/${encodeURIComponent(delWh.dataset.delWh)}`, { method: 'DELETE' });
      return loadPortalAndWebhooks();
    }
    const revTok = e.target.closest('[data-revoke-tok]');
    if (revTok) {
      await api(`/api/tokens/${encodeURIComponent(revTok.dataset.revokeTok)}/revoke`, { method: 'POST' });
      toast('API token revoked');
      return loadPortalAndWebhooks();
    }
    const expBtn = e.target.closest('[data-export]');
    if (expBtn) {
      const url = `${expBtn.dataset.export}${wsQuery()}&apiKey=${encodeURIComponent(state.apiKey)}`.replace('?&', '?');
      window.open(url, '_blank');
    }
  });

  document.getElementById('verifyAuditBtn').addEventListener('click', async () => {
    const res = await api('/api/audit/verify');
    document.getElementById('auditVerifyResult').textContent = JSON.stringify(res, null, 2);
  });
  document.getElementById('openReportBtn').addEventListener('click', () => {
    window.open(`/api/reports/attribution.html?workspaceId=${encodeURIComponent(state.workspaceId)}&apiKey=${encodeURIComponent(state.apiKey)}`, '_blank');
  });
  document.getElementById('downloadForensicBtn').addEventListener('click', async () => {
    const bundle = await api(`/api/forensic/bundle${wsQuery()}`);
    const blob = new Blob([JSON.stringify(bundle, null, 2)], { type: 'application/json' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = 'linkforge-forensic-bundle.json';
    a.click();
  });
  document.getElementById('retentionSweepBtn').addEventListener('click', async () => {
    const res = await api('/api/maintenance/retention-sweep', { method: 'POST', body: { workspaceId: state.workspaceId } });
    toast(`Retention sweep done: ${res.purgedClicks} old clicks purged`);
    loadAudit();
  });

  connectSse();
  syncAll();
})();
