(() => {
  const params = new URLSearchParams(window.location.search);
  const token = params.get('token') || '';
  const statusEl = document.getElementById('portal-status');
  const scopeEl = document.getElementById('portal-scope');
  const indexEl = document.getElementById('portal-index');
  const queryEl = document.getElementById('portal-q');
  const metaEl = document.getElementById('portal-meta');
  const bannersEl = document.getElementById('portal-banners');
  const resultsEl = document.getElementById('portal-results');

  let lastQueryId = null;

  function esc(str) {
    return String(str ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  async function portalApi(method, path, body = null) {
    const res = await fetch(path, {
      method,
      headers: {
        Authorization: `Bearer ${token}`,
        ...(body ? { 'Content-Type': 'application/json' } : {})
      },
      body: body ? JSON.stringify(body) : undefined
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
    return data;
  }

  async function init() {
    if (!token) {
      statusEl.textContent = 'Missing Token';
      scopeEl.textContent = 'Open this portal using a signed ?token=... link issued by your SearchForge Admin.';
      return;
    }
    try {
      const { session } = await portalApi('GET', '/api/portal/session');
      statusEl.textContent = `Scoped: ${session.tenantId || 'Secured'}`;
      scopeEl.textContent = `${session.label} | Allowed Indices: ${session.allowedIndices.join(', ')} | Expires: ${session.expiresAt}`;
      indexEl.innerHTML = session.allowedIndices.map((idx) => `<option value="${esc(idx)}">${esc(idx)}</option>`).join('');
      await runSearch();
    } catch (err) {
      statusEl.textContent = 'Access Denied';
      scopeEl.textContent = err.message;
    }
  }

  async function runSearch() {
    if (!token) return;
    try {
      const index = indexEl.value;
      const data = await portalApi('POST', '/api/portal/search', {
        index,
        q: queryEl.value.trim(),
        facets: ['*']
      });
      lastQueryId = data.queryId;
      metaEl.textContent = `${data.nbHits} isolated result(s) in ${data.processingTimeMs} ms`;
      bannersEl.innerHTML = (data.banners || []).map((b) =>
        `<div class="banner-box"><strong>${esc(b.title)}</strong><div>${esc(b.body)}</div></div>`
      ).join('');

      if (!data.hits.length) {
        resultsEl.innerHTML = '<div class="card" style="color:var(--muted);">No matching documents found within your tenant scope.</div>';
        return;
      }

      resultsEl.innerHTML = data.hits.map((h, i) => `
        <div class="hit-card" data-id="${esc(h.objectID)}" data-pos="${i}">
          <div class="hit-title">${h._highlightResult?.title || esc(h.title || h.name || h.objectID)}</div>
          <div class="hit-meta">
            <span>ID: ${esc(h.objectID)}</span>
            ${h.section ? `<span>Section: ${esc(h.section)}</span>` : ''}
            ${h.category ? `<span>Category: ${esc(h.category)}</span>` : ''}
            <span>Score: ${h._score}</span>
          </div>
          <div style="font-size:13px;color:#cbd5e1;">${h._highlightResult?.body || h._highlightResult?.description || esc(h.body || h.description || '')}</div>
        </div>
      `).join('');

      resultsEl.querySelectorAll('.hit-card').forEach((card) => {
        card.addEventListener('click', () => {
          portalApi('POST', '/api/portal/events', {
            type: 'click',
            index: indexEl.value,
            queryId: lastQueryId,
            objectID: card.dataset.id,
            position: Number(card.dataset.pos)
          }).catch(() => {});
        });
      });
    } catch (err) {
      resultsEl.innerHTML = `<div class="card" style="color:var(--red);">${esc(err.message)}</div>`;
    }
  }

  document.getElementById('portal-search-btn').addEventListener('click', runSearch);
  queryEl.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') runSearch();
  });

  init();
})();
