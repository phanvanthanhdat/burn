'use strict';

(function () {
  const script = document.currentScript;
  if (!script) return;
  const server = (script.getAttribute('data-server') || window.location.origin).replace(/\/+$/, '');
  const portalSlug = script.getAttribute('data-portal') || '';

  const host = document.createElement('div');
  script.parentNode.insertBefore(host, script.nextSibling);
  const shadow = host.attachShadow({ mode: 'open' });

  const style = document.createElement('style');
  style.textContent = [
    '.ef-badge{font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;display:inline-flex;align-items:center;gap:10px;background:#0f172a;color:#f8fafc;border:1px solid #334155;border-radius:10px;padding:10px 14px;font-size:13px;}',
    '.ef-dot{width:10px;height:10px;border-radius:50%;background:#22c55e;display:inline-block;}',
    '.ef-title{font-weight:700;color:#38bdf8;}',
    '.ef-meta{font-size:11px;color:#94a3b8;}',
    '.ef-link{color:#38bdf8;text-decoration:none;font-weight:600;margin-left:8px;}',
  ].join('');
  shadow.appendChild(style);

  const box = document.createElement('div');
  box.className = 'ef-badge';
  const dot = document.createElement('span');
  dot.className = 'ef-dot';
  const body = document.createElement('div');
  const title = document.createElement('div');
  title.className = 'ef-title';
  title.textContent = 'ExportForge Verified Reports';
  const meta = document.createElement('div');
  meta.className = 'ef-meta';
  meta.textContent = 'Loading governance posture...';
  body.appendChild(title);
  body.appendChild(meta);
  box.appendChild(dot);
  box.appendChild(body);

  if (portalSlug) {
    const link = document.createElement('a');
    link.className = 'ef-link';
    link.href = `${server}/portal/${encodeURIComponent(portalSlug)}`;
    link.target = '_blank';
    link.rel = 'noopener';
    link.textContent = 'Open Report Portal';
    box.appendChild(link);
  }
  shadow.appendChild(box);

  fetch(`${server}/api/public/summary`)
    .then((r) => r.json())
    .then((d) => {
      meta.textContent = `Posture ${d.postureScore}/100 · ${d.blueprintsCount} Blueprints · ${d.runsCount} Certified Exports`;
    })
    .catch(() => {
      meta.textContent = 'Posture unavailable';
    });
})();
