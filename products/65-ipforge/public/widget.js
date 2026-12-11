'use strict';

(function mountIpForgeWidget() {
  const scriptEl = document.currentScript;
  if (!scriptEl) return;
  const baseUrl = (scriptEl.getAttribute('data-url') || window.location.origin).replace(/\/$/, '');
  const host = document.createElement('div');
  scriptEl.parentNode.insertBefore(host, scriptEl.nextSibling);
  const shadow = host.attachShadow({ mode: 'open' });

  const style = document.createElement('style');
  style.textContent =
    '.ipf-badge{display:inline-flex;align-items:center;gap:8px;padding:6px 12px;border-radius:999px;background:#0f172a;color:#f8fafc;border:1px solid #334155;font-family:system-ui,sans-serif;font-size:12px;font-weight:600}' +
    '.ipf-dot{width:8px;height:8px;border-radius:50%;background:#22c55e}' +
    '.ipf-dot.warn{background:#f59e0b}' +
    '.ipf-dot.block{background:#ef4444}';
  shadow.appendChild(style);

  const badge = document.createElement('div');
  badge.className = 'ipf-badge';
  const dot = document.createElement('span');
  dot.className = 'ipf-dot';
  const label = document.createElement('span');
  label.textContent = 'IPForge Chain-of-Title: Checking...';
  badge.appendChild(dot);
  badge.appendChild(label);
  shadow.appendChild(badge);

  fetch(`${baseUrl}/api/public/posture`)
    .then((r) => r.json())
    .then((data) => {
      const pct = ((Number(data.commitCoverageBps || 0)) / 100).toFixed(1);
      if (data.gateDecision === 'ALLOW') {
        dot.className = 'ipf-dot';
        label.textContent = `${data.legalEntityName} — IP Chain-of-Title Verified (${pct}%)`;
      } else {
        dot.className = 'ipf-dot block';
        label.textContent = `${data.legalEntityName} — IP Diligence Review Required (${pct}%)`;
      }
    })
    .catch(() => {
      dot.className = 'ipf-dot warn';
      label.textContent = 'IPForge Chain-of-Title: Offline';
    });
})();
