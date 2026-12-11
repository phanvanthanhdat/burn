'use strict';

(function () {
  const script = document.currentScript;
  const apiBase = (script && script.getAttribute('data-api-base')) || '';
  const period = (script && script.getAttribute('data-period')) || '2026-Q3';
  const targetId = (script && script.getAttribute('data-target')) || null;

  const host = targetId ? document.getElementById(targetId) : document.createElement('div');
  if (!targetId && script && script.parentNode) {
    script.parentNode.insertBefore(host, script.nextSibling);
  }
  if (!host) return;

  const shadow = host.attachShadow({ mode: 'open' });
  const style = document.createElement('style');
  style.textContent = [
    ':host { display: inline-block; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; }',
    '.wf-badge { background: #0f172a; color: #e2e8f0; border: 1px solid #0891b2; border-radius: 10px; padding: 10px 14px; min-width: 260px; }',
    '.wf-head { display: flex; justify-content: space-between; align-items: center; gap: 10px; font-weight: 700; font-size: 13px; }',
    '.wf-pill { padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 700; }',
    '.wf-pass { background: rgba(16,185,129,0.2); color: #34d399; }',
    '.wf-block { background: rgba(245,158,11,0.2); color: #fbbf24; }',
    '.wf-meta { margin-top: 6px; font-size: 11px; color: #94a3b8; }',
  ].join('\n');
  shadow.appendChild(style);

  const box = document.createElement('div');
  box.className = 'wf-badge';
  box.textContent = 'Loading WarrantyForge Trust Posture...';
  shadow.appendChild(box);

  fetch(`${apiBase}/api/widget/posture?period=${encodeURIComponent(period)}`)
    .then((r) => r.json())
    .then((d) => {
      while (box.firstChild) box.removeChild(box.firstChild);
      const head = document.createElement('div');
      head.className = 'wf-head';
      const title = document.createElement('span');
      title.textContent = `${d.workspace || 'WarrantyForge'} Quality & ASC 460`;
      const pill = document.createElement('span');
      pill.className = `wf-pill ${d.gateStatus === 'PASS' ? 'wf-pass' : 'wf-block'}`;
      pill.textContent = `${d.grade || 'A'} (${d.score ?? 90}) · ${d.gateStatus || 'PASS'}`;
      head.appendChild(title);
      head.appendChild(pill);

      const meta = document.createElement('div');
      meta.className = 'wf-meta';
      meta.textContent = `Units: ${d.totalRegisteredUnits ?? 0} · Certified RMAs: ${d.certifiedClaims ?? 0} · Audit Chain: ${d.auditChainVerified ? 'Verified' : 'Check'}`;
      box.appendChild(head);
      box.appendChild(meta);
    })
    .catch(() => {
      box.textContent = 'WarrantyForge Posture Unavailable';
    });
})();
