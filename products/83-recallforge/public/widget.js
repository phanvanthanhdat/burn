'use strict';

(function initRecallForgeWidget() {
  if (typeof document === 'undefined' || typeof customElements === 'undefined') return;
  const scriptEl = document.currentScript;
  const baseUrl = (scriptEl && scriptEl.getAttribute('data-url')) || window.location.origin;

  const host = document.createElement('div');
  host.setAttribute('data-recallforge-widget', 'true');
  const shadow = host.attachShadow({ mode: 'open' });

  const style = document.createElement('style');
  style.textContent = [
    ':host { display: block; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; }',
    '.rf-box { background: #111827; color: #e2e8f0; border: 1px solid #334155; border-radius: 10px; padding: 14px; max-width: 440px; }',
    '.rf-title { font-weight: 700; font-size: 14px; margin-bottom: 6px; }',
    '.rf-meta { font-size: 12px; color: #94a3b8; margin-bottom: 10px; }',
    '.rf-row { display: flex; gap: 6px; }',
    '.rf-input { flex: 1; padding: 6px 8px; border-radius: 6px; border: 1px solid #475569; background: #0f172a; color: #f8fafc; font-size: 12px; }',
    '.rf-btn { padding: 6px 10px; border-radius: 6px; border: none; background: #ef4444; color: #fff; font-weight: 600; font-size: 12px; cursor: pointer; }',
    '.rf-res { margin-top: 8px; font-size: 12px; }',
  ].join('\n');

  const box = document.createElement('div');
  box.className = 'rf-box';

  const title = document.createElement('div');
  title.className = 'rf-title';
  title.textContent = 'Product Safety & Recall Lookup';

  const meta = document.createElement('div');
  meta.className = 'rf-meta';
  meta.textContent = 'Loading active public safety advisories...';

  const row = document.createElement('div');
  row.className = 'rf-row';

  const input = document.createElement('input');
  input.className = 'rf-input';
  input.placeholder = 'Enter Lot Number (e.g. LOT-2026-B01)';

  const btn = document.createElement('button');
  btn.className = 'rf-btn';
  btn.type = 'button';
  btn.textContent = 'Check Lot';

  const result = document.createElement('div');
  result.className = 'rf-res';

  btn.addEventListener('click', async () => {
    const lot = input.value.trim();
    if (!lot) return;
    result.textContent = 'Checking lot...';
    try {
      const res = await fetch(`${baseUrl}/api/widget/lot-check?lotNumber=${encodeURIComponent(lot)}`);
      const data = await res.json();
      result.textContent = data.recalled
        ? `RECALLED (${data.recallClass} — ${data.recallCode}): ${data.productName}`
        : `CLEAR: Lot ${data.lotNumber} is not under an active recall.`;
    } catch {
      result.textContent = 'Unable to verify lot status right now.';
    }
  });

  row.appendChild(input);
  row.appendChild(btn);
  box.appendChild(title);
  box.appendChild(meta);
  box.appendChild(row);
  box.appendChild(result);
  shadow.appendChild(style);
  shadow.appendChild(box);

  if (scriptEl && scriptEl.parentNode) {
    scriptEl.parentNode.insertBefore(host, scriptEl.nextSibling);
  } else if (document.body) {
    document.body.appendChild(host);
  }

  fetch(`${baseUrl}/api/widget/posture`)
    .then((r) => r.json())
    .then((d) => {
      meta.textContent = `${d.company} | Active Public Alerts: ${d.activePublicAlertsCount} | Readiness Grade: ${d.postureGrade}`;
    })
    .catch(() => {
      meta.textContent = 'Safety posture service unavailable.';
    });
})();
