(function () {
  'use strict';

  const currentScript = document.currentScript;
  const serverBase = (currentScript && currentScript.getAttribute('data-server')) || window.location.origin;

  const host = document.createElement('div');
  host.setAttribute('data-evidenceforge-widget', 'true');
  const shadow = host.attachShadow({ mode: 'open' });

  const style = document.createElement('style');
  style.textContent = [
    '.ef-badge{display:inline-flex;align-items:center;gap:10px;padding:10px 14px;border-radius:10px;background:#0f172a;color:#f8fafc;border:1px solid rgba(59,130,246,0.45);font-family:-apple-system,BlinkMacSystemFont,Segoe UI,sans-serif;font-size:12px;box-shadow:0 4px 16px rgba(0,0,0,0.25);}',
    '.ef-dot{width:10px;height:10px;border-radius:50%;background:#10b981;flex-shrink:0;}',
    '.ef-dot.warn{background:#f59e0b;}',
    '.ef-title{font-weight:700;font-size:12.5px;}',
    '.ef-meta{color:#94a3b8;font-size:11px;margin-top:2px;}',
  ].join('');
  shadow.appendChild(style);

  const card = document.createElement('div');
  card.className = 'ef-badge';
  const dot = document.createElement('span');
  dot.className = 'ef-dot';
  const textWrap = document.createElement('div');
  const titleEl = document.createElement('div');
  titleEl.className = 'ef-title';
  titleEl.textContent = 'Continuous Compliance Verified';
  const metaEl = document.createElement('div');
  metaEl.className = 'ef-meta';
  metaEl.textContent = 'Loading EvidenceForge posture...';
  textWrap.appendChild(titleEl);
  textWrap.appendChild(metaEl);
  card.appendChild(dot);
  card.appendChild(textWrap);
  shadow.appendChild(card);

  if (currentScript && currentScript.parentNode) {
    currentScript.parentNode.insertBefore(host, currentScript.nextSibling);
  } else if (document.body) {
    document.body.appendChild(host);
  }

  fetch(`${serverBase.replace(/\/$/, '')}/api/public/summary`)
    .then((r) => r.json())
    .then((data) => {
      titleEl.textContent = `${data.organizationName || 'EvidenceForge'} · ${data.overallReadinessScore}% Compliant`;
      if (Number(data.overallReadinessScore) < 85) dot.classList.add('warn');
      const fws = (data.frameworks || []).map((f) => `${f.framework} ${f.readinessScore}%`).join(' · ');
      metaEl.textContent = fws || `${data.passingControls}/${data.totalControls} controls passing`;
    })
    .catch(() => {
      metaEl.textContent = 'Compliance posture endpoint unreachable';
    });
})();
