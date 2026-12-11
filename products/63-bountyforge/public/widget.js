'use strict';

(function () {
  const script = document.currentScript;
  if (!script) return;
  const programId = script.getAttribute('data-program') || 'prg_flagship';
  const host = (script.getAttribute('data-host') || new URL(script.src).origin).replace(/\/+$/, '');

  const container = document.createElement('div');
  script.parentNode.insertBefore(container, script.nextSibling);
  const shadow = container.attachShadow({ mode: 'open' });

  const style = document.createElement('style');
  style.textContent = [
    '.bf-badge{font-family:system-ui,-apple-system,sans-serif;display:inline-flex;align-items:center;gap:10px;padding:10px 14px;border-radius:10px;background:#0f172a;color:#f8fafc;border:1px solid #334155;font-size:13px;}',
    '.bf-dot{width:10px;height:10px;border-radius:50%;background:#22c55e;}',
    '.bf-dot.fail{background:#ef4444;}',
    '.bf-title{font-weight:700;color:#38bdf8;}',
    '.bf-meta{font-size:12px;color:#94a3b8;}',
    '.bf-link{color:#7dd3fc;text-decoration:none;font-weight:600;margin-left:6px;}'
  ].join('');
  shadow.appendChild(style);

  const badge = document.createElement('div');
  badge.className = 'bf-badge';
  const loading = document.createElement('span');
  loading.textContent = 'Loading VDP Safe-Harbor Status...';
  badge.appendChild(loading);
  shadow.appendChild(badge);

  fetch(`${host}/api/v1/public/widget/${encodeURIComponent(programId)}`)
    .then((r) => r.json())
    .then((data) => {
      while (badge.firstChild) badge.removeChild(badge.firstChild);
      const dot = document.createElement('span');
      dot.className = data.gateStatus === 'PASS' ? 'bf-dot' : 'bf-dot fail';
      badge.appendChild(dot);

      const textWrap = document.createElement('div');
      const title = document.createElement('div');
      title.className = 'bf-title';
      title.textContent = `${data.organization} — ${data.safeHarbor ? 'Safe Harbor Active' : 'VDP Active'}`;
      textWrap.appendChild(title);

      const meta = document.createElement('div');
      meta.className = 'bf-meta';
      const maxUsd = (Number(data.maxBountyCents || 0) / 100).toLocaleString('en-US');
      meta.textContent = `ISO 29147 Gate: ${data.gateStatus} (${data.complianceScore}/100) · Max Bounty $${maxUsd} · ${data.hallOfFameCount} Hall of Fame`;
      textWrap.appendChild(meta);
      badge.appendChild(textWrap);

      const link = document.createElement('a');
      link.className = 'bf-link';
      link.href = `${host}${data.securityTxtUrl || '/.well-known/security.txt'}`;
      link.target = '_blank';
      link.rel = 'noopener noreferrer';
      link.textContent = 'security.txt';
      badge.appendChild(link);
    })
    .catch(() => {
      loading.textContent = 'VDP status unavailable';
    });
})();
