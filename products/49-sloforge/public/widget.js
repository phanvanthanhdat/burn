'use strict';

(() => {
  const script = document.currentScript;
  if (!script) return;
  const baseUrl = script.getAttribute('data-url') || new URL(script.src).origin;
  const serviceSlug = script.getAttribute('data-service') || '';
  const mountId = script.getAttribute('data-mount') || '';

  const host = mountId ? document.getElementById(mountId) : document.createElement('div');
  if (!mountId && script.parentNode) {
    script.parentNode.insertBefore(host, script.nextSibling);
  }
  if (!host) return;

  const shadow = host.attachShadow({ mode: 'open' });
  const style = document.createElement('style');
  style.textContent = [
    '.sf-badge{display:inline-flex;align-items:center;gap:10px;padding:8px 14px;border-radius:999px;background:#0f172a;border:1px solid #334155;color:#f8fafc;font-family:-apple-system,BlinkMacSystemFont,Segoe UI,sans-serif;font-size:12px;line-height:1.2;}',
    '.sf-dot{width:9px;height:9px;border-radius:50%;background:#10b981;}',
    '.sf-dot.warn{background:#f59e0b;}',
    '.sf-dot.danger{background:#f43f5e;}',
    '.sf-meta{color:#94a3b8;font-family:ui-monospace,monospace;}'
  ].join('');
  shadow.appendChild(style);

  const box = document.createElement('div');
  box.className = 'sf-badge';
  box.textContent = 'Loading SLOForge reliability status...';
  shadow.appendChild(box);

  const qs = serviceSlug ? `?service=${encodeURIComponent(serviceSlug)}` : '';
  fetch(`${baseUrl}/api/v1/public/widget-summary${qs}`)
    .then((r) => r.json())
    .then((data) => {
      box.textContent = '';
      const dot = document.createElement('span');
      dot.className =
        data.status === 'OPERATIONAL'
          ? 'sf-dot'
          : data.status === 'DEGRADED'
            ? 'sf-dot warn'
            : 'sf-dot danger';
      const label = document.createElement('strong');
      label.textContent = `SLOForge: ${data.status}`;
      const meta = document.createElement('span');
      meta.className = 'sf-meta';
      meta.textContent = `${data.averageSliPercent}% SLI (${data.healthySlos}/${data.totalSlos} SLOs healthy)`;
      box.appendChild(dot);
      box.appendChild(label);
      box.appendChild(meta);
    })
    .catch(() => {
      box.textContent = 'SLOForge status unavailable';
    });
})();
