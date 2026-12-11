(() => {
  const tokenInput = document.getElementById('admin-token');
  const healthPill = document.getElementById('health-pill');
  const viewTitle = document.getElementById('view-title');
  const sseStream = document.getElementById('sse-stream');

  let indicesCache = [];
  let sseSource = null;
  let lastQueryId = null;

  const VIEW_TITLES = {
    overview: 'Overview & Live Telemetry',
    playground: 'Search Playground & BM25F Explain',
    indices: 'Indices & Document Catalog',
    merchandising: 'Synonyms & Merchandising Query Rules',
    analytics: 'Search Analytics & Zero-Result Intelligence',
    security: 'API Keys, Multi-Tenant Portal & Embeddable Widget',
    webhooks: 'SSRF-Guarded Webhooks & SHA-256 Audit Chain'
  };

  function esc(str) {
    return String(str ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function getToken() {
    return tokenInput.value.trim();
  }

  async function api(method, path, body = null) {
    const res = await fetch(path, {
      method,
      headers: {
        Authorization: `Bearer ${getToken()}`,
        ...(body !== null ? { 'Content-Type': 'application/json' } : {})
      },
      body: body !== null ? JSON.stringify(body) : undefined
    });
    const text = await res.text();
    let json = null;
    try { json = text ? JSON.parse(text) : null; } catch { json = { raw: text }; }
    if (!res.ok) throw new Error(json?.error || `HTTP ${res.status}`);
    return json;
  }

  // Navigation
  document.querySelectorAll('.nav-btn').forEach((btn) => {
    btn.addEventListener('click', () => {
      const target = btn.dataset.view;
      document.querySelectorAll('.nav-btn').forEach((b) => b.classList.toggle('active', b === btn));
      document.querySelectorAll('.view').forEach((v) => v.classList.toggle('active', v.id === `view-${target}`));
      viewTitle.textContent = VIEW_TITLES[target] || 'SearchForge';
      if (target === 'playground') runPlaygroundSearch();
      if (target === 'indices') loadDocuments();
      if (target === 'merchandising') loadMerchandising();
      if (target === 'analytics') loadAnalytics();
      if (target === 'security') loadSecurity();
      if (target === 'webhooks') loadWebhooksAndAudit();
    });
  });

  function populateIndexSelects() {
    const selects = [
      document.getElementById('pg-index'),
      document.getElementById('doc-target-index'),
      document.getElementById('merch-index')
    ];
    for (const sel of selects) {
      const prev = sel.value;
      sel.innerHTML = indicesCache.map((i) => `<option value="${esc(i.name)}">${esc(i.name)} (${i.documentCount})</option>`).join('');
      if (prev && indicesCache.some((i) => i.name === prev)) sel.value = prev;
    }
    const activeIdx = indicesCache[0]?.name || 'catalog';
    const origin = window.location.origin;
    document.getElementById('widget-snippet').textContent =
      `<script src="${origin}/widget/${activeIdx}.js" data-key="sf_pub_demo_public_search_key_2026"></script>`;
  }

  async function refreshAll() {
    try {
      const [health, idxRes, anaRes] = await Promise.all([
        api('GET', '/api/health'),
        api('GET', '/api/indices'),
        api('GET', '/api/analytics/summary')
      ]);
      indicesCache = idxRes.indices || [];
      populateIndexSelects();

      healthPill.textContent = `Healthy | Audit ${health.auditChainValid ? 'Verified' : 'Tampered'}`;
      const a = anaRes.analytics;
      document.getElementById('kpi-indices').textContent = indicesCache.length;
      document.getElementById('kpi-docs').textContent = health.totalDocuments;
      document.getElementById('kpi-queries').textContent = a.totalQueries;
      document.getElementById('kpi-zero-rate').textContent = `Zero-Result Rate: ${a.zeroResultRatePct}% (${a.zeroResultQueriesCount})`;
      document.getElementById('kpi-ctr').textContent = `${a.ctrPct}% CTR`;
      document.getElementById('kpi-latency').textContent = `p95: ${a.latencyMs.p95} ms | Conversions: ${a.conversionCount}`;

      document.getElementById('overview-indices-body').innerHTML = indicesCache.map((i) => `
        <tr>
          <td><strong>${esc(i.name)}</strong></td>
          <td>${i.documentCount}</td>
          <td>${i.vocabularySize}</td>
          <td>${i.synonymCount}</td>
          <td>${i.ruleCount}</td>
        </tr>
      `).join('');

      connectSse();
    } catch (err) {
      healthPill.textContent = `Auth Error: ${err.message}`;
    }
  }

  function connectSse() {
    if (sseSource) sseSource.close();
    sseSource = new EventSource(`/api/stream?token=${encodeURIComponent(getToken())}`);
    const appendLine = (label, data) => {
      const div = document.createElement('div');
      div.className = 'stream-item';
      div.textContent = `[${new Date().toLocaleTimeString()}] ${label}: ${JSON.stringify(data)}`;
      sseStream.prepend(div);
      while (sseStream.children.length > 30) sseStream.lastChild.remove();
    };
    sseSource.addEventListener('search.query', (e) => appendLine('QUERY', JSON.parse(e.data)));
    sseSource.addEventListener('search.event', (e) => appendLine('EVENT', JSON.parse(e.data)));
    sseSource.addEventListener('index.updated', (e) => appendLine('INDEX', JSON.parse(e.data)));
  }

  // --- VIEW 2: PLAYGROUND ---
  async function runPlaygroundSearch() {
    const idx = document.getElementById('pg-index').value;
    if (!idx) return;
    const q = document.getElementById('pg-query').value.trim();
    const filter = document.getElementById('pg-filter').value.trim();
    const sortVal = document.getElementById('pg-sort').value;
    const explain = document.getElementById('pg-explain').checked;

    try {
      const [data, sugData] = await Promise.all([
        api('POST', `/api/indices/${encodeURIComponent(idx)}/search`, {
          q,
          filter,
          facets: ['*'],
          sort: sortVal ? [sortVal] : [],
          explain
        }),
        q ? api('POST', `/api/indices/${encodeURIComponent(idx)}/suggest`, { q, limit: 5 }) : Promise.resolve({ suggestions: [] })
      ]);
      lastQueryId = data.queryId;

      document.getElementById('pg-suggestions').innerHTML = (sugData.suggestions || []).length
        ? `<span style="font-size:11px;color:var(--muted);">Autocomplete:</span>` +
          sugData.suggestions.map((s) => `<button class="btn btn-secondary btn-sm pg-sug-btn" data-q="${esc(s.text)}">${esc(s.text)}</button>`).join('')
        : '';
      document.querySelectorAll('.pg-sug-btn').forEach((b) => {
        b.addEventListener('click', () => {
          document.getElementById('pg-query').value = b.dataset.q;
          runPlaygroundSearch();
        });
      });

      const rulesTxt = (data.appliedRules || []).length
        ? ` | Rules Applied: ${data.appliedRules.map((r) => typeof r === 'string' ? r : r.name).join(', ')}`
        : '';
      const redirTxt = data.redirect ? ` | Redirect Intent: ${data.redirect}` : '';
      document.getElementById('pg-meta').textContent = `${data.nbHits} hit(s) in ${data.processingTimeMs} ms${rulesTxt}${redirTxt}`;

      document.getElementById('pg-banners').innerHTML = (data.banners || []).map((b) => `
        <div class="banner-box">
          <span class="badge badge-amber">MERCHANDISING BANNER</span>
          <div style="font-weight:700;margin-top:4px;">${esc(b.title)}</div>
          <div style="font-size:13px;color:#e2e8f0;">${esc(b.body)}</div>
        </div>
      `).join('');

      // Facets
      const facetsEl = document.getElementById('pg-facets');
      const facetKeys = Object.keys(data.facets || {});
      facetsEl.innerHTML = facetKeys.length ? facetKeys.map((f) => {
        const stats = data.facetsStats?.[f];
        const statsHtml = stats ? `<div style="font-size:11px;color:var(--green);margin-bottom:4px;">min ${stats.min} — max ${stats.max} (avg ${stats.avg})</div>` : '';
        const items = Object.entries(data.facets[f]).slice(0, 8).map(([val, cnt]) =>
          `<div class="facet-item" data-field="${esc(f)}" data-val="${esc(val)}"><span>${esc(val)}</span><span class="badge">${cnt}</span></div>`
        ).join('');
        return `<div class="facet-group"><h4>${esc(f)}</h4>${statsHtml}${items}</div>`;
      }).join('') : 'No facets available.';

      facetsEl.querySelectorAll('.facet-item').forEach((el) => {
        el.addEventListener('click', () => {
          const f = el.dataset.field;
          const v = el.dataset.val;
          const expr = v === 'true' || v === 'false' || !Number.isNaN(Number(v)) ? `${f} = ${v}` : `${f} = "${v}"`;
          document.getElementById('pg-filter').value = expr;
          runPlaygroundSearch();
        });
      });

      // Hits
      document.getElementById('pg-hits').innerHTML = data.hits.length ? data.hits.map((h, i) => `
        <div class="hit-card ${h._pinned ? 'pinned' : ''}">
          <div class="row" style="justify-content:space-between;margin-bottom:4px;">
            <div class="hit-title">${h._highlightResult?.title || esc(h.title || h.name || h.objectID)}</div>
            <div>
              ${h._pinned ? '<span class="badge badge-amber">PINNED</span>' : ''}
              <span class="badge">BM25F ${h._score}</span>
              <button class="btn btn-secondary btn-sm btn-track-click" data-id="${esc(h.objectID)}" data-pos="${i}">Simulate Click</button>
            </div>
          </div>
          <div class="hit-meta">
            <span>ID: ${esc(h.objectID)}</span>
            ${h.sku ? `<span>SKU: ${esc(h.sku)}</span>` : ''}
            ${h.category ? `<span>Category: ${esc(h.category)}</span>` : ''}
            ${h.price != null ? `<span>Price: $${h.price}</span>` : ''}
            ${h.rating != null ? `<span>Rating: ${h.rating}</span>` : ''}
          </div>
          <div style="font-size:13px;color:#cbd5e1;">${h._highlightResult?.description || h._highlightResult?.body || esc(h.description || h.body || '')}</div>
          ${h._explain ? `<div style="margin-top:8px;font-size:11px;color:var(--muted);">Explain: terms=[${esc(h._explain.matchedTerms.join(', '))}] | exact=${h._explain.exactMatches} | typos=${h._explain.typoCount} | fields=${esc(JSON.stringify(h._explain.fieldHits))}</div>` : ''}
        </div>
      `).join('') : '<div class="card" style="color:var(--muted);">0 results found — logged to Zero-Result Intelligence.</div>';

      document.querySelectorAll('.btn-track-click').forEach((btn) => {
        btn.addEventListener('click', async () => {
          await api('POST', '/api/events', {
            type: 'click',
            index: idx,
            queryId: lastQueryId,
            objectID: btn.dataset.id,
            position: Number(btn.dataset.pos)
          });
          btn.textContent = 'Clicked!';
        });
      });
    } catch (err) {
      document.getElementById('pg-hits').innerHTML = `<div class="card" style="color:var(--red);">${esc(err.message)}</div>`;
    }
  }

  document.getElementById('btn-pg-search').addEventListener('click', runPlaygroundSearch);
  document.getElementById('pg-query').addEventListener('keydown', (e) => { if (e.key === 'Enter') runPlaygroundSearch(); });

  // --- VIEW 3: INDICES & DOCS ---
  async function loadDocuments() {
    const idx = document.getElementById('doc-target-index').value;
    if (!idx) return;
    const data = await api('GET', `/api/indices/${encodeURIComponent(idx)}/documents?limit=50`);
    document.getElementById('docs-table-body').innerHTML = (data.documents || []).map((d) => `
      <tr>
        <td><code>${esc(d.objectID)}</code></td>
        <td>${esc(d.title || d.name || '-')}</td>
        <td>${esc(d.category || d.section || '-')}</td>
        <td style="font-size:12px;color:var(--muted);">${d.price != null ? `$${d.price}` : ''} ${d.tenantId ? `tenant:${esc(d.tenantId)}` : ''}</td>
        <td><button class="btn btn-danger btn-sm btn-del-doc" data-id="${esc(d.objectID)}">Delete</button></td>
      </tr>
    `).join('');
    document.querySelectorAll('.btn-del-doc').forEach((btn) => {
      btn.addEventListener('click', async () => {
        await api('DELETE', `/api/indices/${encodeURIComponent(idx)}/documents/${encodeURIComponent(btn.dataset.id)}`);
        await refreshAll();
        await loadDocuments();
      });
    });
  }

  document.getElementById('btn-create-index').addEventListener('click', async () => {
    const name = document.getElementById('idx-new-name').value.trim();
    const description = document.getElementById('idx-new-desc').value.trim();
    const unret = document.getElementById('idx-new-unret').value.split(',').map((s) => s.trim()).filter(Boolean);
    await api('POST', '/api/indices', { name, description, settings: { unretrievableAttributes: unret } });
    document.getElementById('idx-new-name').value = '';
    await refreshAll();
    await loadDocuments();
  });

  document.getElementById('btn-upsert-docs').addEventListener('click', async () => {
    const idx = document.getElementById('doc-target-index').value;
    const docs = JSON.parse(document.getElementById('doc-upsert-json').value);
    await api('POST', `/api/indices/${encodeURIComponent(idx)}/documents`, { documents: Array.isArray(docs) ? docs : [docs] });
    await refreshAll();
    await loadDocuments();
  });

  document.getElementById('btn-export-index-csv').addEventListener('click', () => {
    const idx = document.getElementById('doc-target-index').value;
    window.open(`/api/indices/${encodeURIComponent(idx)}/export/csv?token=${encodeURIComponent(getToken())}`, '_blank');
  });
  document.getElementById('btn-refresh-docs').addEventListener('click', loadDocuments);
  document.getElementById('doc-target-index').addEventListener('change', loadDocuments);

  // --- VIEW 4: MERCHANDISING ---
  async function loadMerchandising() {
    const idx = document.getElementById('merch-index').value;
    if (!idx) return;
    const [synRes, ruleRes] = await Promise.all([
      api('GET', `/api/indices/${encodeURIComponent(idx)}/synonyms`),
      api('GET', `/api/indices/${encodeURIComponent(idx)}/rules`)
    ]);
    document.getElementById('synonyms-table-body').innerHTML = (synRes.synonyms || []).map((s) => `
      <tr>
        <td><span class="badge">${esc(s.type)}</span></td>
        <td>${s.input ? `<strong>${esc(s.input)}</strong> &rarr; ` : ''}${esc(s.synonyms.join(', '))}</td>
        <td><button class="btn btn-danger btn-sm btn-del-syn" data-id="${esc(s.id)}">Delete</button></td>
      </tr>
    `).join('');
    document.querySelectorAll('.btn-del-syn').forEach((b) => {
      b.addEventListener('click', async () => {
        await api('DELETE', `/api/indices/${encodeURIComponent(idx)}/synonyms/${encodeURIComponent(b.dataset.id)}`);
        await loadMerchandising();
      });
    });

    document.getElementById('rules-table-body').innerHTML = (ruleRes.rules || []).map((r) => `
      <tr>
        <td><strong>${esc(r.name)}</strong></td>
        <td><code>${esc(r.condition.anchoring)}</code> "${esc(r.condition.pattern)}"</td>
        <td style="font-size:12px;">
          ${r.consequence.pin?.length ? `Pin(${r.consequence.pin.length}) ` : ''}
          ${r.consequence.hide?.length ? `Hide(${r.consequence.hide.length}) ` : ''}
          ${r.consequence.boostFilters?.length ? `Boost(${r.consequence.boostFilters.length}) ` : ''}
          ${r.consequence.banner ? 'Banner ' : ''}
          ${r.consequence.redirect ? `Redirect(${esc(r.consequence.redirect)})` : ''}
        </td>
        <td><button class="btn btn-danger btn-sm btn-del-rule" data-id="${esc(r.id)}">Delete</button></td>
      </tr>
    `).join('');
    document.querySelectorAll('.btn-del-rule').forEach((b) => {
      b.addEventListener('click', async () => {
        await api('DELETE', `/api/indices/${encodeURIComponent(idx)}/rules/${encodeURIComponent(b.dataset.id)}`);
        await loadMerchandising();
      });
    });
  }

  document.getElementById('btn-save-synonym').addEventListener('click', async () => {
    const idx = document.getElementById('merch-index').value;
    const type = document.getElementById('syn-type').value;
    const input = document.getElementById('syn-input').value.trim();
    const synonyms = document.getElementById('syn-terms').value.split(',').map((s) => s.trim()).filter(Boolean);
    await api('POST', `/api/indices/${encodeURIComponent(idx)}/synonyms`, { type, input, synonyms });
    await loadMerchandising();
  });

  document.getElementById('btn-save-rule').addEventListener('click', async () => {
    const idx = document.getElementById('merch-index').value;
    const pinId = document.getElementById('rule-pin').value.trim();
    const hideIds = document.getElementById('rule-hide').value.split(',').map((s) => s.trim()).filter(Boolean);
    const boostFilter = document.getElementById('rule-boost-filter').value.trim();
    const bannerTitle = document.getElementById('rule-banner-title').value.trim();
    const redirect = document.getElementById('rule-redirect').value.trim();
    await api('POST', `/api/indices/${encodeURIComponent(idx)}/rules`, {
      name: document.getElementById('rule-name').value.trim() || 'Custom Rule',
      condition: {
        anchoring: document.getElementById('rule-anchoring').value,
        pattern: document.getElementById('rule-pattern').value.trim()
      },
      consequence: {
        pin: pinId ? [{ objectID: pinId, position: 0 }] : [],
        hide: hideIds,
        boostFilters: boostFilter ? [{ filter: boostFilter, multiplier: 1.8 }] : [],
        banner: bannerTitle ? { title: bannerTitle, body: 'Promoted via SearchForge Merchandising Rules' } : null,
        redirect: redirect || null
      }
    });
    await loadMerchandising();
  });
  document.getElementById('btn-refresh-merch').addEventListener('click', loadMerchandising);
  document.getElementById('merch-index').addEventListener('change', loadMerchandising);

  // --- VIEW 5: ANALYTICS ---
  async function loadAnalytics() {
    const { analytics } = await api('GET', '/api/analytics/summary');
    document.getElementById('top-queries-body').innerHTML = (analytics.topQueries || []).map((q) => `
      <tr><td><strong>${esc(q.query)}</strong></td><td>${q.count}</td><td>${q.avgHits}</td><td>${q.avgLatencyMs} ms</td></tr>
    `).join('');
    document.getElementById('zero-queries-body').innerHTML = (analytics.zeroResultQueries || []).map((q) => `
      <tr><td><strong style="color:var(--amber);">${esc(q.query)}</strong></td><td>${esc(q.index)}</td><td>${q.count}</td><td style="font-size:12px;">${esc(q.recommendation)}</td></tr>
    `).join('');
  }
  document.getElementById('btn-dl-analytics-csv').addEventListener('click', () => {
    window.open(`/api/exports/analytics.csv?token=${encodeURIComponent(getToken())}`, '_blank');
  });
  document.getElementById('btn-open-report-html').addEventListener('click', () => {
    window.open(`/api/exports/report.html?token=${encodeURIComponent(getToken())}`, '_blank');
  });

  // --- VIEW 6: SECURITY & PORTAL ---
  async function loadSecurity() {
    const { keys } = await api('GET', '/api/keys');
    document.getElementById('keys-table-body').innerHTML = (keys || []).map((k) => `
      <tr>
        <td>${esc(k.label)}<div style="font-size:11px;color:var(--muted);">${esc(k.keyPrefix)}</div></td>
        <td><span class="badge">${esc(k.role)}</span></td>
        <td>${esc((k.allowedIndices || []).join(', '))}</td>
        <td>${k.revoked ? '<span class="badge badge-red">Revoked</span>' : '<span class="badge badge-green">Active</span>'}</td>
        <td>${k.revoked ? '' : `<button class="btn btn-danger btn-sm btn-revoke-key" data-id="${esc(k.id)}">Revoke</button>`}</td>
      </tr>
    `).join('');
    document.querySelectorAll('.btn-revoke-key').forEach((b) => {
      b.addEventListener('click', async () => {
        await api('POST', `/api/keys/${encodeURIComponent(b.dataset.id)}/revoke`);
        await loadSecurity();
      });
    });
  }

  document.getElementById('btn-create-key').addEventListener('click', async () => {
    const allowedIndices = document.getElementById('key-indices').value.split(',').map((s) => s.trim()).filter(Boolean);
    const res = await api('POST', '/api/keys', {
      label: document.getElementById('key-label').value.trim(),
      role: document.getElementById('key-role').value,
      allowedIndices: allowedIndices.length ? allowedIndices : ['*'],
      restrictFilter: document.getElementById('key-filter').value.trim()
    });
    const box = document.getElementById('key-created-box');
    box.style.display = 'block';
    box.textContent = `Save this raw key (shown once):\n${res.rawKey}`;
    await loadSecurity();
  });

  document.getElementById('btn-issue-portal').addEventListener('click', async () => {
    const allowedIndices = document.getElementById('portal-indices').value.split(',').map((s) => s.trim()).filter(Boolean);
    const res = await api('POST', '/api/portal/tokens', {
      tenantId: document.getElementById('portal-tenant').value.trim(),
      allowedIndices: allowedIndices.length ? allowedIndices : ['docs'],
      restrictFilter: document.getElementById('portal-filter').value.trim()
    });
    const out = document.getElementById('portal-output');
    out.style.display = 'block';
    out.innerHTML = `JTI: ${esc(res.claims.jti)}\nURL: <a href="${esc(res.portalUrl)}" target="_blank" style="color:var(--accent);">${esc(window.location.origin + res.portalUrl)}</a>`;
  });

  // --- VIEW 7: WEBHOOKS & AUDIT ---
  async function loadWebhooksAndAudit() {
    const [whRes, audRes] = await Promise.all([
      api('GET', '/api/webhooks'),
      api('GET', '/api/audit')
    ]);
    document.getElementById('webhooks-table-body').innerHTML = (whRes.webhooks || []).map((w) => `
      <tr>
        <td>${esc(w.label)}</td>
        <td style="font-size:12px;">${esc(w.url)}</td>
        <td>${w.dualSecretActive ? '<span class="badge badge-green">Dual Active</span>' : '<span class="badge">Single</span>'}</td>
        <td>
          <button class="btn btn-secondary btn-sm btn-rot-wh" data-id="${esc(w.id)}">Rotate</button>
          <button class="btn btn-danger btn-sm btn-del-wh" data-id="${esc(w.id)}">Delete</button>
        </td>
      </tr>
    `).join('');
    document.querySelectorAll('.btn-rot-wh').forEach((b) => {
      b.addEventListener('click', async () => {
        const r = await api('POST', `/api/webhooks/${encodeURIComponent(b.dataset.id)}/rotate`);
        const box = document.getElementById('wh-secret-box');
        box.style.display = 'block';
        box.textContent = `Rotated Secret (Dual-Secret Active):\n${r.webhook.secret}`;
        await loadWebhooksAndAudit();
      });
    });
    document.querySelectorAll('.btn-del-wh').forEach((b) => {
      b.addEventListener('click', async () => {
        await api('DELETE', `/api/webhooks/${encodeURIComponent(b.dataset.id)}`);
        await loadWebhooksAndAudit();
      });
    });

    const v = audRes.verification;
    document.getElementById('audit-status').innerHTML = v.valid
      ? `<span class="badge badge-green">SHA-256 CHAIN VERIFIED (${v.total} entries)</span>`
      : `<span class="badge badge-red">TAMPER DETECTED AT SEQ ${v.brokenAtSeq}: ${esc(v.reason)}</span>`;

    document.getElementById('audit-table-body').innerHTML = (audRes.entries || []).slice(0, 20).map((e) => `
      <tr><td>#${e.seq}</td><td>${esc(e.actor)}</td><td><code>${esc(e.action)}</code></td><td>${esc(e.resource)}</td></tr>
    `).join('');
  }

  document.getElementById('btn-create-wh').addEventListener('click', async () => {
    const events = document.getElementById('wh-events').value.split(',').map((s) => s.trim()).filter(Boolean);
    const res = await api('POST', '/api/webhooks', {
      label: document.getElementById('wh-label').value.trim() || 'SearchForge Webhook',
      url: document.getElementById('wh-url').value.trim(),
      events
    });
    const box = document.getElementById('wh-secret-box');
    box.style.display = 'block';
    box.textContent = `Webhook Signing Secret:\n${res.webhook.secret}`;
    await loadWebhooksAndAudit();
  });

  document.getElementById('btn-dl-forensic').addEventListener('click', () => {
    window.open(`/api/exports/forensic?token=${encodeURIComponent(getToken())}`, '_blank');
  });

  document.getElementById('btn-reconnect').addEventListener('click', refreshAll);
  refreshAll();
})();
