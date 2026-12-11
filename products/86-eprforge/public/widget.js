'use strict';

(function () {
  const scriptEl = document.currentScript;
  const baseUrl = (scriptEl && scriptEl.dataset && scriptEl.dataset.baseUrl) || '';
  const mountId = (scriptEl && scriptEl.dataset && scriptEl.dataset.mount) || 'eprforge-badge';

  function renderBadge(host, summary) {
    const shadow = host.shadowRoot || host.attachShadow({ mode: 'open' });
    shadow.textContent = '';

    const style = document.createElement('style');
    style.textContent = [
      '.ef-pill{font-family:system-ui,sans-serif;display:inline-flex;align-items:center;gap:10px;padding:10px 14px;border-radius:10px;background:#0e1e26;color:#e6f4f1;border:1px solid #14b8a6;font-size:12px;}',
      '.ef-dot{width:9px;height:9px;border-radius:50%;background:#22c55e;flex-shrink:0;}',
      '.ef-dot.frozen{background:#ef4444;}',
      '.ef-title{font-weight:700;color:#14b8a6;}',
      '.ef-meta{color:#8fb1bd;}',
    ].join('');

    const pill = document.createElement('div');
    pill.className = 'ef-pill';

    const dot = document.createElement('span');
    dot.className = summary.auditFreeze ? 'ef-dot frozen' : 'ef-dot';

    const textWrap = document.createElement('div');
    const title = document.createElement('div');
    title.className = 'ef-title';
    title.textContent = 'EPRForge Verified Producer Compliance';

    const meta = document.createElement('div');
    meta.className = 'ef-meta';
    const codes = (summary.jurisdictionsCovered || []).map((j) => j.code).join(', ') || 'Pending';
    meta.textContent = `Active PRO Markets: ${codes} | Certified SKUs: ${summary.certifiedSkuCount}/${summary.totalSkuCount} | Certified Filings: ${summary.certifiedDeclarations}`;

    textWrap.appendChild(title);
    textWrap.appendChild(meta);
    pill.appendChild(dot);
    pill.appendChild(textWrap);
    shadow.appendChild(style);
    shadow.appendChild(pill);
  }

  async function init() {
    let host = document.getElementById(mountId);
    if (!host && typeof document !== 'undefined' && document.body) {
      host = document.createElement('div');
      host.id = mountId;
      document.body.appendChild(host);
    }
    if (!host) return;
    try {
      const res = await fetch(`${baseUrl}/api/widget/summary`);
      const summary = await res.json();
      renderBadge(host, summary);
    } catch {
      renderBadge(host, { jurisdictionsCovered: [], certifiedSkuCount: 0, totalSkuCount: 0, certifiedDeclarations: 0, auditFreeze: true });
    }
  }

  if (typeof document !== 'undefined') {
    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
    else init();
  }
})();
