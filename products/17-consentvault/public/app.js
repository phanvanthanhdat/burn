(function () {
  'use strict';

  const VIEW_META = {
    overview: ['Privacy Operations Overview', 'Ed25519 cryptographically signed proof-of-consent ledger, GPC enforcement & DSAR SLA monitoring.'],
    domains: ['Domains & Cookie Banner Studio', 'Multi-jurisdiction policies (GDPR, CCPA/CPRA, VN Decree 13 PDPD), Google Consent Mode v2 & 1-line script-blocking widget.'],
    receipts: ['Proof-of-Consent Receipt Ledger', 'Immutable Ed25519-signed & hash-chained consent receipts with instant verification.'],
    dsars: ['DSAR & 72h VN PDPD Workflow', 'Automated 30d GDPR, 45d CCPA & 72h VN Decree 13 SLA tracking with signed Erasure Certificates.'],
    portal: ['Zero-Leakage Data Subject Portal', 'Issue revocable HMAC-signed privacy self-service links bound strictly to one subject and domain.'],
    security: ['Webhooks & Scoped RBAC Tokens', 'SSRF-guarded dual-secret HMAC compliance webhooks and least-privilege API keys.'],
    exports: ['Audit Chain, Ed25519 Keys & Exports', 'Zero-downtime Ed25519 key rotation, SHA-256 audit verification & regulatory A4/CSV/Forensic bundles.']
  };

  let sseSource = null;
  let cachedSites = [];

  function esc(str) {
    return String(str ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function showToast(msg) {
    const el = document.getElementById('toast');
    el.textContent = msg;
    el.style.display = 'block';
    clearTimeout(showToast._t);
    showToast._t = setTimeout(() => { el.style.display = 'none'; }, 3500);
  }

  function getApiKey() {
    return document.getElementById('api-key-input').value.trim();
  }

  async function api(method, path, body = null, extraHeaders = {}) {
    const headers = {
      Authorization: `Bearer ${getApiKey()}`,
      Accept: 'application/json',
      ...extraHeaders
    };
    const init = { method, headers };
    if (body !== null && method !== 'GET') {
      headers['Content-Type'] = 'application/json';
      init.body = JSON.stringify(body);
    }
    const res = await fetch(path, init);
    const text = await res.text();
    let data;
    try { data = text ? JSON.parse(text) : {}; } catch { data = { raw: text }; }
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    return data;
  }

  function connectSse() {
    if (sseSource) sseSource.close();
    const badge = document.getElementById('sse-status');
    sseSource = new EventSource(`/api/stream?apiKey=${encodeURIComponent(getApiKey())}`);
    sseSource.addEventListener('connected', () => {
      badge.textContent = 'SSE Live';
      badge.className = 'pill ok';
    });
    const logEvent = (name, ev) => {
      const feed = document.getElementById('live-feed');
      const div = document.createElement('div');
      div.style.cssText = 'padding:6px 0;border-bottom:1px solid rgba(148,163,184,0.12);';
      div.innerHTML = `<span class="pill info">${esc(name)}</span> <code style="margin-left:6px;">${esc(ev.data)}</code>`;
      feed.prepend(div);
    };
    ['consent.recorded', 'consent.withdrawn', 'policy.published', 'dsar.submitted', 'dsar.fulfilled'].forEach((evt) => {
      sseSource.addEventListener(evt, (ev) => {
        logEvent(evt, ev);
        loadOverview();
      });
    });
    sseSource.onerror = () => {
      badge.textContent = 'SSE Reconnecting';
      badge.className = 'pill warn';
    };
  }

  function populateSiteSelects(sites) {
    cachedSites = sites;
    const ids = ['policy-site-select', 'rcpt-site', 'dsar-site', 'portal-site', 'tok-site'];
    for (const id of ids) {
      const el = document.getElementById(id);
      if (!el) continue;
      const cur = el.value;
      const opts = (id === 'tok-site' ? '<option value="">All Sites</option>' : '') +
        sites.map((s) => `<option value="${esc(s.id)}">${esc(s.name)} (${esc(s.defaultJurisdiction)})</option>`).join('');
      el.innerHTML = opts;
      if (cur) el.value = cur;
    }
  }

  async function loadOverview() {
    const data = await api('GET', '/api/analytics');
    const a = data.analytics;
    const ok = data.integrity.receiptChain.valid && data.integrity.auditChain.valid;
    const badge = document.getElementById('chain-badge');
    badge.textContent = ok ? `Chains Verified (${data.integrity.receiptChain.checked} Receipts)` : 'INTEGRITY ALERT';
    badge.className = `pill ${ok ? 'ok' : 'bad'}`;

    document.getElementById('kpi-grid').innerHTML = `
      <div class="kpi-card"><div class="label">Managed Domains</div><div class="value">${esc(a.totalSites)}</div><div class="sub">Multi-jurisdiction policies</div></div>
      <div class="kpi-card"><div class="label">Signed Receipts</div><div class="value">${esc(a.totalReceipts)}</div><div class="sub">${esc(a.uniqueSubjects)} unique subjects</div></div>
      <div class="kpi-card"><div class="label">Overall Opt-In Rate</div><div class="value">${esc(a.overallOptInRatePct)}%</div><div class="sub">Accept All: ${esc(a.acceptAllCount)} · Custom: ${esc(a.customCount)}</div></div>
      <div class="kpi-card"><div class="label">GPC Signals Honored</div><div class="value">${esc(a.gpcHonoredCount)}</div><div class="sub">Auto Do-Not-Sell / AI opt-out</div></div>
      <div class="kpi-card"><div class="label">Open / Overdue DSARs</div><div class="value">${esc(a.dsarSummary.open)} / ${esc(a.dsarSummary.overdue)}</div><div class="sub">Fulfilled: ${esc(a.dsarSummary.fulfilled)} (Avg ${esc(a.dsarSummary.avgFulfillmentHours)}h)</div></div>
    `;

    const rates = Object.entries(a.categoryRates || {}).map(([cat, st]) => `
      <div style="margin-bottom:10px;">
        <div style="display:flex;justify-content:space-between;font-size:12.5px;margin-bottom:4px;">
          <strong>${esc(cat)}</strong><span>${esc(st.ratePct)}% (${esc(st.granted)} granted / ${esc(st.denied)} denied)</span>
        </div>
        <div style="height:8px;border-radius:999px;background:#1e293b;overflow:hidden;">
          <div style="height:100%;width:${Math.min(100, st.ratePct)}%;background:linear-gradient(90deg,#2563eb,#10b981);"></div>
        </div>
      </div>
    `).join('');
    document.getElementById('category-rates-box').innerHTML = rates || '<div style="color:var(--muted);">No receipts yet.</div>';
  }

  async function loadSites() {
    const data = await api('GET', '/api/sites');
    populateSiteSelects(data.sites || []);
    const origin = window.location.origin;
    document.getElementById('sites-tbody').innerHTML = (data.sites || []).map((s) => {
      const pol = (s.policies || [])[s.policies.length - 1];
      const snippet = `<script src="${origin}/widget/${s.siteKey}.js" async></script>`;
      return `<tr>
        <td><strong>${esc(s.name)}</strong><br><small style="color:var(--muted);">${esc(s.domain)} · <code>${esc(s.siteKey)}</code></small></td>
        <td><span class="pill info">${esc(s.defaultJurisdiction)}</span></td>
        <td>v${esc(pol?.version || 0)}<br><small style="color:var(--muted);">${pol?.requireReconsent ? 'Re-prompt enabled' : 'Standard'}</small></td>
        <td>${esc(s.bannerTheme?.layout || 'bottom-bar')} (${esc(s.bannerTheme?.locale || 'en')})</td>
        <td><code style="font-size:11px;word-break:break-all;">${esc(snippet)}</code></td>
      </tr>`;
    }).join('');

    if (data.sites && data.sites.length) {
      const s = data.sites[0];
      const pol = s.policies[s.policies.length - 1];
      document.getElementById('banner-preview-host').innerHTML = `
        <div class="banner-preview" style="background:${esc(s.bannerTheme.backgroundColor)};color:${esc(s.bannerTheme.textColor)};">
          <div style="font-size:11px;opacity:0.75;margin-bottom:4px;">LIVE BANNER PREVIEW — ${esc(s.name)} (v${esc(pol?.version)})</div>
          <div style="font-weight:700;font-size:14px;">${esc(pol?.title)}</div>
          <div style="font-size:12.5px;opacity:0.85;margin:6px 0 10px;">${esc(pol?.summary)}</div>
          <div style="display:flex;gap:8px;justify-content:flex-end;">
            <span class="pill">Customize</span>
            <span class="pill">Reject Non-Essential</span>
            <span class="pill" style="background:${esc(s.bannerTheme.primaryColor)};color:#fff;border:none;">Accept All</span>
          </div>
        </div>
      `;
    }
  }

  async function loadReceipts() {
    const data = await api('GET', '/api/receipts');
    document.getElementById('receipts-tbody').innerHTML = (data.receipts || []).slice(0, 40).map((r) => {
      const granted = Object.entries(r.categories || {}).filter(([, v]) => v).map(([k]) => k).join(', ');
      return `<tr>
        <td><code>${esc(r.receiptId)}</code><br><small style="color:var(--muted);">${esc(r.recordedAt)}</small></td>
        <td><strong>${esc(r.siteId)}</strong><br><small>${esc(r.subjectId)}</small></td>
        <td><span class="pill info">${esc(r.jurisdiction)}</span>${r.gpcActive ? ' <span class="pill ok">GPC</span>' : ''}</td>
        <td><small>Granted: ${esc(granted)}</small><br><small style="color:var(--muted);">GCM ad_storage=${esc(r.googleConsentModeV2?.ad_storage)}</small></td>
        <td><code>${esc(r.signingKeyId)}</code><br><small style="color:var(--muted);">${esc(r.receiptHash.slice(0, 14))}...</small></td>
        <td><button class="btn sm" data-verify-receipt="${esc(r.receiptId)}">Verify Ed25519</button></td>
      </tr>`;
    }).join('');

    document.querySelectorAll('[data-verify-receipt]').forEach((btn) => {
      btn.onclick = async () => {
        try {
          const id = btn.getAttribute('data-verify-receipt');
          const res = await api('POST', '/api/receipts/verify', { receiptId: id });
          showToast(res.verification.valid ? `Receipt ${id} Ed25519 VALID (${res.verification.keyId})` : `INVALID: ${res.verification.reason}`);
        } catch (err) {
          showToast(err.message);
        }
      };
    });
  }

  async function loadDsars() {
    const data = await api('GET', '/api/dsars');
    document.getElementById('dsars-tbody').innerHTML = (data.dsars || []).map((d) => {
      const pillClass = d.status === 'fulfilled' ? 'ok' : (d.sla?.overdue ? 'bad' : 'warn');
      return `<tr>
        <td><code>${esc(d.id)}</code><br><small style="color:var(--muted);">Due: ${esc(d.dueAt)}</small></td>
        <td><strong>${esc(d.siteId)}</strong><br><small>${esc(d.subjectId)}</small></td>
        <td><span class="pill info">${esc(d.type)}</span><br><small>${esc(d.jurisdiction)} (${esc(d.slaHours)}h SLA)</small></td>
        <td><span class="pill ${pillClass}">${esc(d.status)} · ${esc(d.sla?.slaState || '')}</span></td>
        <td><small>${(d.tasks || []).filter((t) => t.status === 'completed').length}/${(d.tasks || []).length} systems</small>${d.fulfillmentCertificate ? `<br><span class="pill ok">Cert: ${esc(d.fulfillmentCertificate.certificateId)}</span>` : ''}</td>
        <td style="display:flex;gap:6px;flex-wrap:wrap;">
          ${d.status === 'submitted' ? `<button class="btn sm" data-verify-dsar="${esc(d.id)}" data-code="${esc(d.verificationCode)}">Verify (${esc(d.verificationCode)})</button>` : ''}
          ${d.status !== 'fulfilled' ? `<button class="btn sm emerald" data-fulfill-dsar="${esc(d.id)}">Fulfill &amp; Sign Cert</button>` : '<span style="color:var(--muted);font-size:11px;">Closed</span>'}
        </td>
      </tr>`;
    }).join('');

    document.querySelectorAll('[data-verify-dsar]').forEach((btn) => {
      btn.onclick = async () => {
        try {
          await api('POST', `/api/dsars/${encodeURIComponent(btn.dataset.verifyDsar)}/verify`, { code: btn.dataset.code });
          showToast('DSAR identity verified');
          loadDsars();
        } catch (err) { showToast(err.message); }
      };
    });
    document.querySelectorAll('[data-fulfill-dsar]').forEach((btn) => {
      btn.onclick = async () => {
        try {
          const res = await api('PATCH', `/api/dsars/${encodeURIComponent(btn.dataset.fulfillDsar)}`, { status: 'fulfilled' });
          showToast(`DSAR fulfilled! Cert: ${res.dsar.fulfillmentCertificate?.certificateId}`);
          loadDsars();
          loadReceipts();
          loadOverview();
        } catch (err) { showToast(err.message); }
      };
    });
  }

  async function loadSecurity() {
    const [whData, tokData] = await Promise.all([
      api('GET', '/api/webhooks'),
      api('GET', '/api/tokens').catch(() => ({ tokens: [] }))
    ]);
    document.getElementById('webhooks-tbody').innerHTML = (whData.webhooks || []).map((w) => `
      <tr>
        <td><strong>${esc(w.name)}</strong><br><small style="color:var(--muted);">${esc(w.url)}</small></td>
        <td><span class="pill ${w.enabled ? 'ok' : 'warn'}">${esc(w.lastStatus)}</span></td>
        <td style="display:flex;gap:6px;">
          <button class="btn sm" data-rot-wh="${esc(w.id)}">Rotate Secret</button>
          <button class="btn sm danger" data-del-wh="${esc(w.id)}">Delete</button>
        </td>
      </tr>
    `).join('');

    document.querySelectorAll('[data-rot-wh]').forEach((btn) => {
      btn.onclick = async () => {
        try {
          const r = await api('POST', `/api/webhooks/${encodeURIComponent(btn.dataset.rotWh)}/rotate-secret`, {});
          showToast(`Rotated webhook secret: ${r.newSigningSecret.slice(0, 14)}...`);
          loadSecurity();
        } catch (err) { showToast(err.message); }
      };
    });
    document.querySelectorAll('[data-del-wh]').forEach((btn) => {
      btn.onclick = async () => {
        try {
          await api('DELETE', `/api/webhooks/${encodeURIComponent(btn.dataset.delWh)}`);
          showToast('Webhook deleted');
          loadSecurity();
        } catch (err) { showToast(err.message); }
      };
    });

    document.getElementById('tokens-tbody').innerHTML = (tokData.tokens || []).map((t) => `
      <tr>
        <td><strong>${esc(t.name)}</strong><br><code>${esc(t.tokenPrefix)}</code></td>
        <td><span class="pill info">${esc(t.role)}</span></td>
        <td><span class="pill ${t.revokedAt ? 'bad' : 'ok'}">${t.revokedAt ? 'revoked' : 'active'}</span></td>
        <td>${t.revokedAt ? '' : `<button class="btn sm danger" data-rev-tok="${esc(t.id)}">Revoke</button>`}</td>
      </tr>
    `).join('');

    document.querySelectorAll('[data-rev-tok]').forEach((btn) => {
      btn.onclick = async () => {
        try {
          await api('POST', `/api/tokens/${encodeURIComponent(btn.dataset.revTok)}/revoke`, {});
          showToast('API token revoked');
          loadSecurity();
        } catch (err) { showToast(err.message); }
      };
    });
  }

  async function loadExportsAndAudit() {
    const [keysData, auditData] = await Promise.all([
      api('GET', '/api/keys'),
      api('GET', '/api/audit')
    ]);
    document.getElementById('keys-tbody').innerHTML = (keysData.keys || []).map((k) => `
      <tr>
        <td><code>${esc(k.keyId)}</code></td>
        <td><code>${esc(k.fingerprint)}</code></td>
        <td><span class="pill ${k.status === 'active' ? 'ok' : 'warn'}">${esc(k.status)}</span></td>
        <td><small>${esc(k.createdAt)}</small></td>
      </tr>
    `).join('');

    document.getElementById('audit-tbody').innerHTML = (auditData.auditLog || []).slice(0, 40).map((e) => `
      <tr>
        <td>#${esc(e.seq)}</td>
        <td><small>${esc(e.ts)}</small></td>
        <td>${esc(e.actor)}</td>
        <td><span class="pill info">${esc(e.action)}</span></td>
        <td><code>${esc(e.resourceType)}:${esc(e.resourceId || '')}</code></td>
        <td><code>${esc(e.hash.slice(0, 16))}...</code></td>
      </tr>
    `).join('');
  }

  async function refreshAll() {
    try {
      await Promise.all([loadOverview(), loadSites(), loadReceipts(), loadDsars(), loadSecurity(), loadExportsAndAudit()]);
    } catch (err) {
      showToast(`Sync error: ${err.message}`);
    }
  }

  // Navigation switching
  document.querySelectorAll('#main-nav button').forEach((btn) => {
    btn.onclick = () => {
      const view = btn.dataset.view;
      document.querySelectorAll('#main-nav button').forEach((b) => b.classList.toggle('active', b === btn));
      document.querySelectorAll('.view').forEach((v) => v.classList.toggle('active', v.id === `view-${view}`));
      const [title, sub] = VIEW_META[view] || ['', ''];
      document.getElementById('view-title').textContent = title;
      document.getElementById('view-subtitle').textContent = sub;
    };
  });

  // Event bindings
  document.getElementById('btn-reconnect').onclick = () => { connectSse(); refreshAll(); showToast('Reconnected'); };
  document.getElementById('btn-refresh').onclick = () => { refreshAll(); showToast('Refreshed'); };

  document.getElementById('btn-create-site').onclick = async () => {
    try {
      await api('POST', '/api/sites', {
        name: document.getElementById('site-name').value.trim(),
        domain: document.getElementById('site-domain').value.trim(),
        defaultJurisdiction: document.getElementById('site-jurisdiction').value,
        bannerTheme: { locale: document.getElementById('site-locale').value }
      });
      showToast('Domain registered');
      loadSites();
      loadOverview();
    } catch (err) { showToast(err.message); }
  };

  document.getElementById('btn-publish-policy').onclick = async () => {
    try {
      const siteId = document.getElementById('policy-site-select').value;
      const res = await api('POST', `/api/sites/${encodeURIComponent(siteId)}/policies`, {
        title: document.getElementById('policy-title').value.trim() || undefined,
        changeNotes: document.getElementById('policy-notes').value.trim() || undefined,
        requireReconsent: document.getElementById('policy-reconsent').value === 'true'
      });
      showToast(`Published policy v${res.policy.version}`);
      loadSites();
    } catch (err) { showToast(err.message); }
  };

  document.getElementById('btn-record-consent').onclick = async () => {
    try {
      const gpc = document.getElementById('rcpt-gpc').value === 'true';
      const action = document.getElementById('rcpt-action').value;
      const categories = action === 'custom' ? { functional: true, analytics: true, marketing: false, ai_training: false } : {};
      const res = await api('POST', '/api/consents', {
        siteId: document.getElementById('rcpt-site').value,
        subjectId: document.getElementById('rcpt-subject').value.trim(),
        country: document.getElementById('rcpt-country').value.trim(),
        action,
        categories,
        gpcActive: gpc
      }, gpc ? { 'Sec-GPC': '1' } : {});
      showToast(`Signed receipt recorded: ${res.receipt.receiptId}`);
      loadReceipts();
      loadOverview();
    } catch (err) { showToast(err.message); }
  };

  document.getElementById('btn-verify-chain').onclick = async () => {
    try {
      const res = await api('GET', '/api/receipts/verify-chain');
      showToast(res.valid ? `All ${res.checked} Ed25519 receipts VALID!` : `TAMPER DETECTED: ${res.reason}`);
    } catch (err) { showToast(err.message); }
  };

  document.getElementById('btn-create-dsar').onclick = async () => {
    try {
      const res = await api('POST', '/api/dsars', {
        siteId: document.getElementById('dsar-site').value,
        subjectId: document.getElementById('dsar-subject').value.trim(),
        subjectEmail: document.getElementById('dsar-email').value.trim(),
        type: document.getElementById('dsar-type').value,
        country: document.getElementById('dsar-country').value.trim()
      });
      showToast(`DSAR created (${res.dsar.jurisdiction} ${res.dsar.slaHours}h SLA)`);
      loadDsars();
      loadOverview();
    } catch (err) { showToast(err.message); }
  };

  document.getElementById('btn-issue-portal').onclick = async () => {
    try {
      const res = await api('POST', '/api/portal-links', {
        siteId: document.getElementById('portal-site').value,
        subjectId: document.getElementById('portal-subject').value.trim(),
        ttlSec: Number(document.getElementById('portal-ttl').value || 604800)
      });
      document.getElementById('portal-output').innerHTML = `
        <div class="card" style="background:#020617;">
          <div style="margin-bottom:8px;"><strong>Signed Subject Portal URL</strong> (JTI: <code>${esc(res.jti)}</code>)</div>
          <a href="${esc(res.portalUrl)}" target="_blank" style="color:#6ee7b7;word-break:break-all;font-size:13px;">${esc(res.portalUrl)}</a>
          <div style="margin-top:10px;"><button class="btn sm danger" id="btn-revoke-portal-now">Revoke This Link</button></div>
        </div>
      `;
      document.getElementById('btn-revoke-portal-now').onclick = async () => {
        await api('POST', '/api/portal-links/revoke', { jti: res.jti });
        showToast('Portal link revoked immediately');
      };
    } catch (err) { showToast(err.message); }
  };

  document.getElementById('btn-create-webhook').onclick = async () => {
    try {
      const res = await api('POST', '/api/webhooks', {
        name: document.getElementById('wh-name').value.trim(),
        url: document.getElementById('wh-url').value.trim()
      });
      showToast(`Webhook created! Secret: ${res.signingSecret.slice(0, 14)}...`);
      loadSecurity();
    } catch (err) { showToast(err.message); }
  };

  document.getElementById('btn-create-token').onclick = async () => {
    try {
      const siteVal = document.getElementById('tok-site').value;
      const res = await api('POST', '/api/tokens', {
        name: document.getElementById('tok-name').value.trim() || 'Scoped Token',
        role: document.getElementById('tok-role').value,
        siteAllowlist: siteVal ? [siteVal] : []
      });
      document.getElementById('token-created-box').innerHTML = `<pre class="code-box">Copy once: ${esc(res.rawToken)}</pre>`;
      loadSecurity();
    } catch (err) { showToast(err.message); }
  };

  document.getElementById('btn-rotate-key').onclick = async () => {
    try {
      const res = await api('POST', '/api/keys/rotate', {});
      showToast(`New active Ed25519 key: ${res.key.keyId}`);
      loadExportsAndAudit();
    } catch (err) { showToast(err.message); }
  };

  document.getElementById('btn-exp-csv').onclick = () => {
    window.open(`/api/export/receipts.csv?apiKey=${encodeURIComponent(getApiKey())}`, '_blank');
  };
  document.getElementById('btn-exp-html').onclick = () => {
    window.open(`/api/export/compliance.html?apiKey=${encodeURIComponent(getApiKey())}`, '_blank');
  };
  document.getElementById('btn-exp-forensic').onclick = async () => {
    const data = await api('GET', '/api/export/forensic.json');
    const pre = document.getElementById('export-preview');
    pre.style.display = 'block';
    pre.textContent = JSON.stringify(data, null, 2).slice(0, 5000);
  };
  document.getElementById('btn-exp-prom').onclick = async () => {
    const text = await fetch('/metrics').then((r) => r.text());
    const pre = document.getElementById('export-preview');
    pre.style.display = 'block';
    pre.textContent = text;
  };
  document.getElementById('btn-verify-audit').onclick = async () => {
    const data = await api('GET', '/api/audit/verify');
    const pre = document.getElementById('export-preview');
    pre.style.display = 'block';
    pre.textContent = JSON.stringify(data, null, 2);
    showToast(data.auditChain.valid && data.receiptChain.valid ? 'Both cryptographic chains VALID!' : 'Integrity error!');
  };

  connectSse();
  refreshAll();
})();
