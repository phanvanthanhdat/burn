/**
 * SearchForge Embeddable 1-Line Zero-Dependency Instant Search Widget (Cmd+K / Ctrl+K Modal).
 * Usage: <script src="http://host/widget/catalog.js" data-key="sf_pub_..."></script>
 */
(() => {
  if (window.__SEARCHFORGE_WIDGET_LOADED__) return;
  window.__SEARCHFORGE_WIDGET_LOADED__ = true;

  const scriptEl = document.currentScript;
  const defaults = window.__SEARCHFORGE_WIDGET_DEFAULTS__ || {};
  const indexName = (scriptEl && scriptEl.getAttribute('data-index')) || defaults.index || 'catalog';
  const baseUrl = ((scriptEl && scriptEl.getAttribute('data-url')) || defaults.baseUrl || window.location.origin).replace(/\/+$/, '');
  const apiKey = (scriptEl && scriptEl.getAttribute('data-key')) || '';

  function esc(str) {
    return String(str ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  const style = document.createElement('style');
  style.textContent = `
    .sf-w-trigger { position: fixed; bottom: 20px; right: 20px; z-index: 99990; background: #0f172a; color: #f8fafc; border: 1px solid #38bdf8; border-radius: 999px; padding: 10px 16px; font: 600 13px system-ui, sans-serif; cursor: pointer; box-shadow: 0 10px 30px rgba(0,0,0,0.35); }
    .sf-w-backdrop { position: fixed; inset: 0; background: rgba(2,6,23,0.72); z-index: 99999; display: none; align-items: flex-start; justify-content: center; padding-top: 10vh; font-family: system-ui, sans-serif; }
    .sf-w-backdrop.open { display: flex; }
    .sf-w-modal { width: min(640px, 92vw); background: #0f172a; color: #f1f5f9; border: 1px solid rgba(148,163,184,0.25); border-radius: 14px; overflow: hidden; box-shadow: 0 24px 60px rgba(0,0,0,0.5); }
    .sf-w-input { width: 100%; border: none; border-bottom: 1px solid rgba(148,163,184,0.2); background: transparent; color: #fff; padding: 16px 18px; font-size: 16px; outline: none; }
    .sf-w-body { max-height: 420px; overflow-y: auto; padding: 10px 14px; }
    .sf-w-item { padding: 10px 12px; border-radius: 8px; cursor: pointer; border-bottom: 1px solid rgba(148,163,184,0.12); }
    .sf-w-item:hover { background: rgba(56,189,248,0.12); }
    .sf-w-item mark { background: rgba(56,189,248,0.3); color: #e0f2fe; border-radius: 3px; padding: 0 2px; }
    .sf-w-foot { padding: 8px 14px; font-size: 11px; color: #94a3b8; border-top: 1px solid rgba(148,163,184,0.15); display: flex; justify-content: space-between; }
  `;
  document.head.appendChild(style);

  const trigger = document.createElement('button');
  trigger.className = 'sf-w-trigger';
  trigger.type = 'button';
  trigger.textContent = 'Search (Ctrl+K)';

  const backdrop = document.createElement('div');
  backdrop.className = 'sf-w-backdrop';
  backdrop.innerHTML = `
    <div class="sf-w-modal">
      <input class="sf-w-input" type="text" placeholder="Instant typo-tolerant search..." />
      <div class="sf-w-body"></div>
      <div class="sf-w-foot"><span class="sf-w-stat">Powered by SearchForge</span><span>ESC to close</span></div>
    </div>
  `;

  document.body.appendChild(trigger);
  document.body.appendChild(backdrop);

  const input = backdrop.querySelector('.sf-w-input');
  const body = backdrop.querySelector('.sf-w-body');
  const stat = backdrop.querySelector('.sf-w-stat');
  let debounceTimer = null;
  let lastQueryId = null;

  function openModal() {
    backdrop.classList.add('open');
    input.focus();
    runQuery(input.value);
  }

  function closeModal() {
    backdrop.classList.remove('open');
  }

  async function runQuery(q) {
    try {
      const res = await fetch(`${baseUrl}/api/indices/${encodeURIComponent(indexName)}/search`, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          ...(apiKey ? { Authorization: `Bearer ${apiKey}` } : {})
        },
        body: JSON.stringify({ q: String(q || ''), hitsPerPage: 8, source: 'widget' })
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Search failed');
      lastQueryId = data.queryId;
      stat.textContent = `${data.nbHits} results in ${data.processingTimeMs} ms | SearchForge`;

      let html = '';
      if (data.banners && data.banners.length) {
        html += data.banners.map((b) =>
          `<div style="padding:8px 10px;margin-bottom:8px;border-radius:8px;background:rgba(251,191,36,0.16);border:1px solid rgba(251,191,36,0.4);font-size:12px;"><strong>${esc(b.title)}</strong> — ${esc(b.body)}</div>`
        ).join('');
      }
      if (!data.hits.length) {
        html += '<div style="padding:14px;color:#94a3b8;font-size:13px;">No matching results found.</div>';
      } else {
        html += data.hits.map((h, i) => `
          <div class="sf-w-item" data-id="${esc(h.objectID)}" data-pos="${i}">
            <div style="font-weight:600;font-size:14px;">${h._highlightResult?.title || esc(h.title || h.name || h.objectID)}</div>
            <div style="font-size:12px;color:#94a3b8;margin-top:2px;">${h._highlightResult?.description || h._highlightResult?.body || ''}</div>
          </div>
        `).join('');
      }
      body.innerHTML = html;
      body.querySelectorAll('.sf-w-item').forEach((el) => {
        el.addEventListener('click', () => {
          fetch(`${baseUrl}/api/events`, {
            method: 'POST',
            headers: {
              'Content-Type': 'application/json',
              ...(apiKey ? { Authorization: `Bearer ${apiKey}` } : {})
            },
            body: JSON.stringify({
              type: 'click',
              index: indexName,
              queryId: lastQueryId,
              objectID: el.dataset.id,
              position: Number(el.dataset.pos)
            })
          }).catch(() => {});
        });
      });
    } catch (err) {
      body.innerHTML = `<div style="padding:12px;color:#f87171;font-size:13px;">${esc(err.message)}</div>`;
    }
  }

  trigger.addEventListener('click', openModal);
  backdrop.addEventListener('click', (e) => { if (e.target === backdrop) closeModal(); });
  input.addEventListener('input', () => {
    clearTimeout(debounceTimer);
    debounceTimer = setTimeout(() => runQuery(input.value), 120);
  });
  document.addEventListener('keydown', (e) => {
    if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
      e.preventDefault();
      openModal();
    } else if (e.key === 'Escape') {
      closeModal();
    }
  });

  window.SearchForgeWidget = { open: openModal, close: closeModal, search: runQuery };
})();
